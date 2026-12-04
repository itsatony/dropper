package dropper

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionRoundTripAndExpiry(t *testing.T) {
	key := []byte(testSessKey)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	v, err := MintSession(key, testOwner, "sid", now)
	require.NoError(t, err)
	d, err := ParseSession(key, v, now.Add(11*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, testOwner, d.Email)
	_, err = ParseSession(key, v, now.Add(12*time.Hour))
	assert.Error(t, err, "expires after 12h")
	_, err = ParseSession([]byte("another-key-another-key-another-key"), v, now)
	assert.Error(t, err, "wrong key")
}

func TestSessionRejectsTampering(t *testing.T) {
	key := []byte(testSessKey)
	now := time.Now()
	v, _ := MintSession(key, testOwner, "sid", now)
	for name, bad := range map[string]string{
		"empty": "", "no dot": "abc", "flipped sig": flipAt(v, strings.Index(v, ".")+1), "flipped payload": flipAt(v, 0),
		"extra part": v + ".x", "only dot": ".",
	} {
		_, err := ParseSession(key, bad, now)
		assert.Error(t, err, name)
	}
}

func TestCookiePurposeSeparation(t *testing.T) {
	key := []byte(testSessKey)
	flow, err := SignValue(key, purposeFlow, FlowData{State: "s", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	require.NoError(t, err)
	_, err = ParseSession(key, flow, time.Now())
	assert.Error(t, err, "a flow cookie is not a session")
	sess, _ := MintSession(key, testOwner, "sid", time.Now())
	var f FlowData
	assert.Error(t, VerifyValue(key, purposeFlow, sess, &f), "a session is not a flow cookie")
}

func TestCookieAttributes(t *testing.T) {
	s := sessionCookie("v", true)
	assert.True(t, s.HttpOnly)
	assert.True(t, s.Secure)
	assert.Equal(t, 12*3600, s.MaxAge)
	assert.Equal(t, http.SameSiteStrictMode, s.SameSite)
	assert.Equal(t, http.SameSiteLaxMode, flowCookie("v", true).SameSite)
	f := flowCookie("v", true)
	assert.True(t, f.HttpOnly)
	assert.Equal(t, RouteOIDCCallback, f.Path)
	assert.Equal(t, 600, f.MaxAge)
}

// flipAt changes the character at i to a different base64url character.
func flipAt(s string, i int) string {
	c := byte('A')
	if s[i] == 'A' {
		c = 'B'
	}
	return s[:i] + string(c) + s[i+1:]
}
