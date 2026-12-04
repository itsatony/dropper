package dropper

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// Cookie purposes keep a flow cookie from ever validating as a session.
const (
	purposeSession = "session"
	purposeFlow    = "flow"
)

// SessionData is the payload of the owner's session cookie.
type SessionData struct {
	SID       string `json:"s"`
	Email     string `json:"e"`
	IssuedAt  int64  `json:"i"`
	ExpiresAt int64  `json:"x"`
}

// FlowData is the short-lived OIDC login state (state, nonce, PKCE verifier, return path).
type FlowData struct {
	State     string `json:"s"`
	Nonce     string `json:"n"`
	Verifier  string `json:"v"`
	ExpiresAt int64  `json:"x"`
}

// ErrBadCookie means a signed cookie failed verification or has expired.
var ErrBadCookie = errors.New(ErrMsgSessionInvalid)

var b64 = base64.RawURLEncoding

func macFor(key []byte, purpose string, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write(payload)
	return m.Sum(nil)
}

// SignValue returns base64(json) "." base64(hmac-sha256) for v under the given purpose.
func SignValue(key []byte, purpose string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return b64.EncodeToString(raw) + SessionSigSeparator + b64.EncodeToString(macFor(key, purpose, raw)), nil
}

// VerifyValue checks the signature in constant time and unmarshals the payload into v.
func VerifyValue(key []byte, purpose, value string, v any) error {
	parts := strings.SplitN(value, SessionSigSeparator, 2)
	if len(parts) != 2 {
		return ErrBadCookie
	}
	raw, err := b64.DecodeString(parts[0])
	if err != nil {
		return ErrBadCookie
	}
	sig, err := b64.DecodeString(parts[1])
	if err != nil || !hmac.Equal(sig, macFor(key, purpose, raw)) {
		return ErrBadCookie
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return ErrBadCookie
	}
	return nil
}

// MintSession creates a signed session cookie value valid for SessionMaxAge. The sid
// must also exist in the store (CreateSession) or the cookie is rejected.
// Tests use it as the OIDC bypass; production calls it only after admission.
func MintSession(key []byte, email, sid string, now time.Time) (string, error) {
	return SignValue(key, purposeSession, SessionData{
		SID: sid, Email: email, IssuedAt: now.Unix(), ExpiresAt: now.Add(SessionMaxAge).Unix(),
	})
}

// ParseSession verifies a session cookie value and returns its data.
func ParseSession(key []byte, value string, now time.Time) (*SessionData, error) {
	var d SessionData
	if err := VerifyValue(key, purposeSession, value, &d); err != nil {
		return nil, err
	}
	if now.Unix() >= d.ExpiresAt || d.Email == "" || d.SID == "" {
		return nil, ErrBadCookie
	}
	return &d, nil
}

// sessionCookie builds the Strict session cookie.
// SessionCookieNameFor returns the session cookie name: __Host- prefixed when Secure
// (the browser then guarantees Secure, Path=/ and no Domain).
func SessionCookieNameFor(secure bool) string {
	if secure {
		return CookieHostPrefix + SessionCookieName
	}
	return SessionCookieName
}

func sessionCookie(value string, secure bool) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // Secure follows config (off only for local http dev)
		Name: SessionCookieNameFor(secure), Value: value, Path: CookiePath, MaxAge: int(SessionMaxAge.Seconds()),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	}
}

// flowCookie builds the Lax flow cookie (it must survive the cross-site redirect back).
func flowCookie(value string, secure bool) *http.Cookie {
	return &http.Cookie{ //nolint:gosec // Secure follows config (off only for local http dev)
		Name: FlowCookieName, Value: value, Path: RouteOIDCCallback, MaxAge: int(FlowMaxAge.Seconds()),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	}
}

func clearCookie(name, path string, secure bool, same http.SameSite) *http.Cookie {
	return &http.Cookie{Name: name, //nolint:gosec // clearing cookie; Secure follows config
		Value: "", Path: path, MaxAge: CookieDeleteMaxAge, HttpOnly: true, Secure: secure, SameSite: same}
}
