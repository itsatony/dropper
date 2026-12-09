package dropper

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSecurityHeaders_ReferrerPolicyKeepsSameOriginFormPostsWorking pins the 2026-12-09 fix:
// with Referrer-Policy no-referrer, browsers send "Origin: null" on a plain HTML form POST
// (the text-drop page) and CSRFMiddleware refused every submission. same-origin keeps the
// token out of any cross-site Referer while same-origin POSTs carry their real Origin.
func TestSecurityHeaders_ReferrerPolicyKeepsSameOriginFormPostsWorking(t *testing.T) {
	rec := httptest.NewRecorder()
	securityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/token", nil))
	got := rec.Header().Get(HeaderReferrerPolicy)
	require.NotEqual(t, "no-referrer", got, "no-referrer makes browsers send Origin: null on form POSTs")
	assert.Equal(t, "same-origin", got)
}

// TestCSRFMiddleware_OriginNullStaysRefused: the fix is the header, not loosening CSRF.
// "null" is also what a sandboxed iframe sends, so it must never be accepted.
func TestCSRFMiddleware_OriginNullStaysRefused(t *testing.T) {
	mw := CSRFMiddleware(testLogger())(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	req := httptest.NewRequest(http.MethodPost, "/s/token", nil)
	req.Host = "dropper.example"
	req.Header.Set(HeaderOrigin, "null")
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	req2 := httptest.NewRequest(http.MethodPost, "/s/token", nil)
	req2.Host = "dropper.example"
	req2.Header.Set(HeaderOrigin, "https://dropper.example")
	rec2 := httptest.NewRecorder()
	mw.ServeHTTP(rec2, req2)
	assert.Equal(t, http.StatusOK, rec2.Code)
}
