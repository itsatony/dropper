package dropper

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dropperroot "github.com/vAudience/dropper"
)

// stubIssuer is an in-process OIDC provider with a generated RSA key (no network).
type stubIssuer struct {
	t        *testing.T
	srv      *httptest.Server
	key      *rsa.PrivateKey
	signer   jose.Signer
	mu       sync.Mutex
	codes    map[string]stubCode
	claims   stubClaims // what the next login will assert
	clientID string
	redirect string
}

type stubCode struct {
	nonce, challenge string
	claims           stubClaims
}

type stubClaims struct {
	Email         string
	EmailVerified bool
	IDRoles       []string // realm_access.roles in the ID token
	AccessRoles   []string // realm_access.roles in the access token
	OpaqueAccess  bool     // access token is not a JWT
	WrongNonce    bool
	AccessAzp     string // "" -> client id
}

func newStubIssuer(t *testing.T, clientID string) *stubIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, (&jose.SignerOptions{}).WithType("JWT"))
	require.NoError(t, err)
	s := &stubIssuer{t: t, key: key, signer: signer, codes: map[string]stubCode{}, clientID: clientID}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": s.srv.URL, "authorization_endpoint": s.srv.URL + "/authorize", "token_endpoint": s.srv.URL + "/token",
			"jwks_uri": s.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
			"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", s.authorize)
	mux.HandleFunc("/token", s.token)
	s.srv = httptest.NewServer(mux)
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubIssuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	assert.Equal(s.t, "S256", q.Get("code_challenge_method"), "PKCE S256 is required")
	assert.NotEmpty(s.t, q.Get("code_challenge"))
	assert.NotEmpty(s.t, q.Get("state"))
	assert.NotEmpty(s.t, q.Get("nonce"))
	assert.Equal(s.t, "code", q.Get("response_type"))
	code := "code-" + q.Get("state")
	s.mu.Lock()
	s.codes[code] = stubCode{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), claims: s.claims}
	s.mu.Unlock()
	u, _ := url.Parse(q.Get("redirect_uri"))
	vals := u.Query()
	vals.Set("code", code)
	vals.Set("state", q.Get("state"))
	u.RawQuery = vals.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (s *stubIssuer) jwt(claims map[string]any) string {
	raw, err := jwt.Signed(s.signer).Claims(claims).Serialize()
	require.NoError(s.t, err)
	return raw
}

func (s *stubIssuer) token(w http.ResponseWriter, r *http.Request) {
	require.NoError(s.t, r.ParseForm())
	s.mu.Lock()
	c, ok := s.codes[r.PostForm.Get("code")]
	s.mu.Unlock()
	if !ok {
		s.t.Logf("stub: unknown code %q form=%v", r.PostForm.Get("code"), r.PostForm)
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		s.t.Logf("stub: pkce mismatch verifier=%q challenge=%q", r.PostForm.Get("code_verifier"), c.challenge)
		http.Error(w, `{"error":"invalid_grant","error_description":"pkce"}`, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	delete(s.codes, r.PostForm.Get("code"))
	s.mu.Unlock()
	now := time.Now()
	nonce := c.nonce
	if c.claims.WrongNonce {
		nonce = "other"
	}
	idClaims := map[string]any{"iss": s.srv.URL, "sub": "user-1", "aud": s.clientID, "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
		"nonce": nonce, "email": c.claims.Email, "email_verified": c.claims.EmailVerified}
	if c.claims.IDRoles != nil {
		idClaims["realm_access"] = map[string]any{"roles": c.claims.IDRoles}
	}
	access := "opaque-access-token"
	if !c.claims.OpaqueAccess {
		azp := c.claims.AccessAzp
		if azp == "" {
			azp = s.clientID
		}
		access = s.jwt(map[string]any{"iss": s.srv.URL, "sub": "user-1", "aud": "account", "azp": azp, "exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
			"realm_access": map[string]any{"roles": c.claims.AccessRoles}})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300, "id_token": s.jwt(idClaims)})
}

// loginResult drives the whole browser flow against a relay with this issuer.
type loginResult struct {
	session *http.Cookie
	jar     *cookiejar.Jar
	env     *testEnv
}

func runLogin(t *testing.T, claims stubClaims, tamper func(callback *url.URL, jar *cookiejar.Jar, relayURL *url.URL)) *loginResult {
	t.Helper()
	return runLoginFull(t, claims, nil, tamper)
}

func runLoginWith(t *testing.T, claims stubClaims, cfgMut func(*Config)) *loginResult {
	t.Helper()
	return runLoginFull(t, claims, cfgMut, nil)
}

func runLoginFull(t *testing.T, claims stubClaims, cfgMut func(*Config), tamper func(callback *url.URL, jar *cookiejar.Jar, relayURL *url.URL)) *loginResult {
	t.Helper()
	e := newTestRelay(t)
	iss := newStubIssuer(t, e.cfg.Relay.OIDC.ClientID)
	iss.claims = claims
	// the listener address is needed for the redirect URL before the relay exists
	srv := httptest.NewUnstartedServer(nil)
	e.cfg.Relay.OIDC.IssuerURL = iss.srv.URL
	e.cfg.Relay.OIDC.RedirectURL = "http://" + srv.Listener.Addr().String() + RouteOIDCCallback
	if cfgMut != nil {
		cfgMut(e.cfg)
	}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	rl, err := NewRelay(e.cfg, logger, dropperroot.StaticFS, dropperroot.TemplateFS, RelayOptions{Now: e.clock.Now, WorkTick: testPoll})
	require.NoError(t, err)
	srv.Config.Handler = rl.Router()
	srv.Start()
	t.Cleanup(srv.Close)
	e.relay, e.srv = rl, srv

	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	relayURL, _ := url.Parse(srv.URL)

	// 1. unauthenticated visit -> /login -> IdP
	resp, err := client.Get(srv.URL + RouteRoot)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	resp, err = client.Get(srv.URL + RouteLogin)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	authURL := resp.Header.Get("Location")
	require.Contains(t, authURL, iss.srv.URL+"/authorize")
	var flow *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == FlowCookieName {
			flow = c
		}
	}
	require.NotNil(t, flow, "flow cookie is set")
	assert.True(t, flow.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, flow.SameSite, "flow cookie is Lax so it survives the IdP redirect")

	// 2. IdP authorizes and redirects back
	idpResp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(authURL)
	require.NoError(t, err)
	_ = idpResp.Body.Close()
	cb, err := url.Parse(idpResp.Header.Get("Location"))
	require.NoError(t, err)
	if tamper != nil {
		tamper(cb, jar, relayURL)
	}

	// 3. callback
	resp, err = client.Get(cb.String())
	require.NoError(t, err)
	_ = resp.Body.Close()
	res := &loginResult{jar: jar, env: e}
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookieName {
			res.session = c
		}
	}
	t.Cleanup(func() { _ = rl.Shutdown(t.Context()) })
	return res
}

func (r *loginResult) admitted(t *testing.T) bool {
	t.Helper()
	u, _ := url.Parse(r.env.srv.URL)
	for _, c := range r.jar.Cookies(u) {
		if c.Name == SessionCookieName {
			resp, err := (&http.Client{Jar: r.jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Get(r.env.srv.URL + RouteRoot)
			require.NoError(t, err)
			_ = resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		}
	}
	return false
}

func TestOIDCAdmissionRules(t *testing.T) {
	ownerRoles := []string{"offline_access", testRole}
	tests := []struct {
		name   string
		claims stubClaims
		admit  bool
	}{
		{"owner with role in access token", stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: ownerRoles}, true},
		{"email compared case-insensitively", stubClaims{Email: "Owner@Example.com", EmailVerified: true, AccessRoles: ownerRoles}, true},
		{"opaque access token: roles from verified ID token", stubClaims{Email: testOwner, EmailVerified: true, OpaqueAccess: true, IDRoles: ownerRoles}, true},
		{"wrong email", stubClaims{Email: "mallory@example.com", EmailVerified: true, AccessRoles: ownerRoles}, false},
		{"email not verified", stubClaims{Email: testOwner, EmailVerified: false, AccessRoles: ownerRoles}, false},
		{"role missing", stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: []string{"offline_access"}}, false},
		{"no roles at all", stubClaims{Email: testOwner, EmailVerified: true}, false},
		{"access token authoritative: role only in ID token is not enough", stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: nil, IDRoles: ownerRoles}, false},
		{"look-alike role", stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: []string{"dropper-owner-x", "Dropper-Owner"}}, false},
		{"opaque access token and no ID-token role", stubClaims{Email: testOwner, EmailVerified: true, OpaqueAccess: true}, false},
		{"nonce mismatch", stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: ownerRoles, WrongNonce: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runLogin(t, tt.claims, nil)
			assert.Equal(t, tt.admit, res.admitted(t))
			if tt.admit {
				require.NotNil(t, res.session)
				assert.True(t, res.session.HttpOnly)
				assert.Equal(t, http.SameSiteStrictMode, res.session.SameSite, "session cookie is Strict")
				assert.Equal(t, int(SessionMaxAge.Seconds()), res.session.MaxAge)
				d, err := ParseSession(res.env.cfg.Relay.SessionKeyBytes(), res.session.Value, res.env.clock.Now())
				require.NoError(t, err)
				assert.Equal(t, tt.claims.Email, d.Email)
			} else {
				assert.Nil(t, res.session, "no session cookie on refusal")
			}
		})
	}
}

func TestOIDCStateAndFlowTampering(t *testing.T) {
	good := stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: []string{testRole}}
	t.Run("state mismatch", func(t *testing.T) {
		res := runLogin(t, good, func(cb *url.URL, _ *cookiejar.Jar, _ *url.URL) {
			q := cb.Query()
			q.Set("state", "attacker-state")
			cb.RawQuery = q.Encode()
		})
		assert.False(t, res.admitted(t))
		assert.Nil(t, res.session)
	})
	t.Run("missing flow cookie", func(t *testing.T) {
		res := runLogin(t, good, func(_ *url.URL, jar *cookiejar.Jar, relay *url.URL) {
			cbURL := *relay
			cbURL.Path = RouteOIDCCallback
			jar.SetCookies(&cbURL, []*http.Cookie{{Name: FlowCookieName, Value: "", Path: RouteOIDCCallback, MaxAge: -1}})
		})
		assert.False(t, res.admitted(t))
	})
	t.Run("forged flow cookie", func(t *testing.T) {
		res := runLogin(t, good, func(_ *url.URL, jar *cookiejar.Jar, relay *url.URL) {
			cbURL := *relay
			cbURL.Path = RouteOIDCCallback
			jar.SetCookies(&cbURL, []*http.Cookie{{Name: FlowCookieName, Value: "e30.AAAA", Path: RouteOIDCCallback}})
		})
		assert.False(t, res.admitted(t))
	})
	t.Run("idp error", func(t *testing.T) {
		res := runLogin(t, good, func(cb *url.URL, _ *cookiejar.Jar, _ *url.URL) { cb.RawQuery = "error=access_denied" })
		assert.False(t, res.admitted(t))
	})
	t.Run("wrong PKCE verifier is rejected by the issuer", func(t *testing.T) {
		res := runLogin(t, good, func(cb *url.URL, jar *cookiejar.Jar, relay *url.URL) {
			// replace the flow cookie with a validly signed one carrying another verifier
			// but the same state, as a stolen-state attacker could not do without the key
			var f FlowData
			cbURL := *relay
			cbURL.Path = RouteOIDCCallback
			for _, c := range jar.Cookies(&cbURL) {
				if c.Name == FlowCookieName {
					require.NoError(t, VerifyValue([]byte(testSessKey), purposeFlow, c.Value, &f))
				}
			}
			f.Verifier = "x" + f.Verifier[1:]
			v, _ := SignValue([]byte(testSessKey), purposeFlow, f)
			jar.SetCookies(&cbURL, []*http.Cookie{{Name: FlowCookieName, Value: v, Path: RouteOIDCCallback}})
		})
		assert.False(t, res.admitted(t))
	})
}

func TestAdmitOwnerPureRule(t *testing.T) {
	mk := func(email string, verified bool, roles ...string) *tokenClaims {
		c := &tokenClaims{Sub: "u", Email: email, EmailVerified: verified}
		c.RealmAccess.Roles = roles
		return c
	}
	assert.NoError(t, AdmitOwner(mk(testOwner, true), mk("", false, testRole), "u", testOwner, testRole))
	assert.NoError(t, AdmitOwner(mk(testOwner, true, testRole), nil, "u", testOwner, testRole))
	assert.Error(t, AdmitOwner(mk(testOwner, true, testRole), mk("", false), "u", testOwner, testRole), "access token wins")
	assert.Error(t, AdmitOwner(mk(testOwner, true, testRole), nil, "other-sub", testOwner, testRole), "pinned sub must match")
	assert.Error(t, AdmitOwner(mk(testOwner, true, testRole), nil, "", testOwner, testRole), "empty pinned sub never matches")
	assert.Error(t, AdmitOwner(mk(testOwner, false, testRole), nil, "u", testOwner, testRole))
	assert.Error(t, AdmitOwner(mk("x@y.z", true, testRole), nil, "u", testOwner, testRole))
	assert.Error(t, AdmitOwner(nil, nil, "u", testOwner, testRole))
	assert.Error(t, AdmitOwner(&tokenClaims{}, nil, "u", testOwner, testRole))
	assert.Error(t, AdmitOwner(mk("", true, testRole), nil, "u", "", testRole), "empty owner email never matches")
}

func TestLogoutClearsSession(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+RouteLogout, nil)
	req.AddCookie(e.cookie)
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	var cleared bool
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	assert.True(t, cleared)
}
