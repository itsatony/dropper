package dropper

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// tokenClaims are the claims dropper reads from a verified ID or access token
// (Keycloak places realm roles under realm_access.roles).
type tokenClaims struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Azp           string `json:"azp"`
	RealmAccess   struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

// ErrAdmission is returned when a verified login is not the owner.
var ErrAdmission = errors.New(ErrMsgForbidden)

// AdmitOwner is the pure admission rule. The owner is admitted only if the ID token's
// email is verified and equals ownerEmail, and the required realm role is present.
//
// Role source: the ACCESS token (signature verified against the provider's JWKS, azp
// bound to our client, sub equal to the ID token's) when it is a verifiable JWT; if the
// access token is opaque or fails verification, the roles are read from the verified ID
// token's realm_access claim (Keycloak "realm roles" mapper with "Add to ID token").
// accessClaims may be nil.
func AdmitOwner(id *tokenClaims, access *tokenClaims, ownerSub, ownerEmail, role string) error {
	if id == nil || id.Sub == "" {
		return fmt.Errorf("%w: %s", ErrAdmission, ErrMsgOIDCIDToken)
	}
	if ownerSub == "" || subtle.ConstantTimeCompare([]byte(id.Sub), []byte(ownerSub)) != 1 {
		return fmt.Errorf("%w: %s", ErrAdmission, ErrMsgOIDCSub)
	}
	if !id.EmailVerified || !strings.EqualFold(id.Email, ownerEmail) || ownerEmail == "" {
		return fmt.Errorf("%w: %s", ErrAdmission, ErrMsgOIDCEmail)
	}
	roles := id.RealmAccess.Roles
	if access != nil {
		roles = access.RealmAccess.Roles
	}
	for _, r := range roles {
		if r == role {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrAdmission, ErrMsgOIDCRole)
}

// OIDCAuth is the relay's OIDC relying party (authorization code + PKCE).
type OIDCAuth struct {
	cfg    OIDCConfig
	client *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
	oauth    oauth2.Config
	idV      *oidc.IDTokenVerifier
	accessV  *oidc.IDTokenVerifier
}

// NewOIDCAuth creates the relying party. Provider discovery is lazy so the relay can
// start while the issuer is temporarily unreachable.
func NewOIDCAuth(cfg OIDCConfig, client *http.Client) *OIDCAuth {
	if client == nil {
		client = &http.Client{Timeout: OIDCHTTPTimeout}
	}
	return &OIDCAuth{cfg: cfg, client: client}
}

func (a *OIDCAuth) init(ctx context.Context) error {
	a.mu.Lock()
	ready := a.provider != nil
	a.mu.Unlock()
	if ready {
		return nil
	}
	// Discovery runs WITHOUT the lock so a slow issuer cannot stall every login.
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, a.client), a.cfg.IssuerURL)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOIDCProvider, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider != nil {
		return nil
	}
	a.oauth = oauth2.Config{
		ClientID:     a.cfg.ClientID,
		ClientSecret: a.cfg.ClientSecret,
		RedirectURL:  a.cfg.RedirectURL,
		Endpoint:     p.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, OIDCScopeProfile, OIDCScopeEmail},
	}
	a.idV = p.Verifier(&oidc.Config{ClientID: a.cfg.ClientID})
	a.accessV = p.Verifier(&oidc.Config{SkipClientIDCheck: true})
	a.provider = p
	return nil
}

// Begin starts a login: it returns the IdP redirect URL and the flow state for the cookie.
func (a *OIDCAuth) Begin(ctx context.Context, now time.Time) (string, *FlowData, error) {
	if err := a.init(ctx); err != nil {
		return "", nil, err
	}
	state, err := RandomHex(OIDCRandBytes)
	if err != nil {
		return "", nil, err
	}
	nonce, err := RandomHex(OIDCRandBytes)
	if err != nil {
		return "", nil, err
	}
	verifier := oauth2.GenerateVerifier()
	u := a.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oidc.Nonce(nonce))
	return u, &FlowData{State: state, Nonce: nonce, Verifier: verifier, ExpiresAt: now.Add(FlowMaxAge).Unix()}, nil
}

// Complete finishes a login: state check, code exchange with the PKCE verifier, ID token
// verification, nonce check and owner admission. It returns the admitted email.
func (a *OIDCAuth) Complete(ctx context.Context, flow *FlowData, gotState, code string, now time.Time) (string, error) {
	if flow == nil || now.Unix() >= flow.ExpiresAt || subtle.ConstantTimeCompare([]byte(flow.State), []byte(gotState)) != 1 || code == "" {
		return "", fmt.Errorf("%w: %s", ErrAdmission, ErrMsgFlowInvalid)
	}
	if err := a.init(ctx); err != nil {
		return "", err
	}
	ctx = oidc.ClientContext(ctx, a.client)
	tok, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgOIDCExchange, err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return "", fmt.Errorf("%s", ErrMsgOIDCNoIDToken)
	}
	idTok, err := a.idV.Verify(ctx, rawID)
	if err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgOIDCIDToken, err)
	}
	if subtle.ConstantTimeCompare([]byte(idTok.Nonce), []byte(flow.Nonce)) != 1 {
		return "", fmt.Errorf("%w: %s", ErrAdmission, ErrMsgOIDCNonce)
	}
	var idc tokenClaims
	if err := idTok.Claims(&idc); err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgOIDCIDToken, err)
	}
	var access *tokenClaims
	if at, err := a.accessV.Verify(ctx, tok.AccessToken); err == nil {
		var ac tokenClaims
		if err := at.Claims(&ac); err == nil && ac.Azp == a.cfg.ClientID && ac.Sub == idc.Sub {
			access = &ac
		}
	}
	if err := AdmitOwner(&idc, access, a.cfg.OwnerSub, a.cfg.OwnerEmail, a.cfg.RequiredRealmRole); err != nil {
		return "", err
	}
	return idc.Email, nil
}
