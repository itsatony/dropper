package dropper

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIngestAbortsOnManyRefusedPartsAndClipsNames(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	var files []uploadFile
	for i := 0; i < 40; i++ {
		files = append(files, uploadFile{fmt.Sprintf("bad/%d", i), []byte("x")})
	}
	code, resp := e.ownerUpload(testAgentA, RootKeyCode, files)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.LessOrEqual(t, resp.Refused, MaxRefusedParts+1, "request aborted after 20 refused parts")
	assert.LessOrEqual(t, len(resp.Results), MaxRefusedParts+2)

	huge := strings.Repeat("a/", 3000) // invalid and long
	code, resp = e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{huge, []byte("x")}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	require.NotEmpty(t, resp.Results)
	assert.LessOrEqual(t, len(resp.Results[0].Name), NameMaxBytes+len(ClipMarker), "echoed name is clipped")
	assert.NotContains(t, e.auditText(), huge[:1000], "audit never carries the full name")
	assert.NotContains(t, e.logs.String(), huge[:1000])
}

func TestIngestCapsTotalParts(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.MaxPartsPerRequest = 5
	e.start(RelayOptions{})
	var files []uploadFile
	for i := 0; i < 8; i++ {
		files = append(files, uploadFile{fmt.Sprintf("f%d", i), []byte("x")})
	}
	code, resp := e.ownerUpload(testAgentA, RootKeyCode, files)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.LessOrEqual(t, resp.Accepted, 5)

	token, _ := e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "cap", "max_file_mib": "1", "max_files": "1", "expiry_days": "1"})
	var many []uploadFile
	for i := 0; i < MaxRefusedParts+3; i++ {
		many = append(many, uploadFile{fmt.Sprintf("bad/%d", i), []byte("x")})
	}
	code, _ = e.shareUpload(token, many)
	assert.Equal(t, http.StatusUnprocessableEntity, code, "share request aborted after too many refused parts")
}

func TestListenAddrDefaultsToLoopbackAndMetricsSeparate(t *testing.T) {
	cfg, err := LoadConfig(relayYAML(t, t.TempDir(), nil))
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", cfg.Relay.ListenAddr)
	assert.Equal(t, "127.0.0.1:9310", cfg.Relay.MetricsListen)
	e := newTestRelay(t)
	e.start(RelayOptions{})
	assert.True(t, strings.HasPrefix(e.relay.srv.Addr, "127.0.0.1:"))
}

func TestOwnerSubRequiredInConfig(t *testing.T) {
	_, err := LoadConfig(relayYAML(t, t.TempDir(), func(y string) string { return strings.Replace(y, `    owner_sub: "sub-123"`+"\n", "", 1) }))
	assert.Error(t, err)
}

func TestLoginRejectsOtherSubject(t *testing.T) {
	// the stub issuer asserts sub "user-1"; pin another subject
	res := runLoginWith(t, stubClaims{Email: testOwner, EmailVerified: true, AccessRoles: []string{testRole}}, func(c *Config) { c.Relay.OIDC.OwnerSub = "someone-else" })
	assert.False(t, res.admitted(t))
	assert.Nil(t, res.session)
}

func TestRateLimiterSweepsStaleKeys(t *testing.T) {
	rl := NewRateLimiter(5, 20*time.Millisecond)
	for i := 0; i < 500; i++ {
		rl.Allow(fmt.Sprintf("10.0.%d.%d", i/250, i%250))
	}
	time.Sleep(60 * time.Millisecond)
	rl.Allow("fresh")
	rl.mu.Lock()
	n := len(rl.windows)
	rl.mu.Unlock()
	assert.LessOrEqual(t, n, 2, "stale keys are swept, the map stays bounded")
}

func TestSpoolFullReturns507(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.MaxSpoolBytes = 1500
	e.start(RelayOptions{})
	code, _ := e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"big", randBytes(t, 300)}})
	require.Equal(t, http.StatusOK, code)
	code, _ = e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"more", []byte("x")}})
	assert.Equal(t, http.StatusInsufficientStorage, code)
	token, _ := e.createLink(map[string]string{"kind": "files", "machine": testAgentB, "root": RootKeyCode, "subdir": "x", "max_file_mib": "1", "max_files": "1", "expiry_days": "1"})
	code, _ = e.shareUpload(token, []uploadFile{{"a", []byte("a")}})
	assert.Equal(t, http.StatusInsufficientStorage, code)
	ttoken, tid := e.createLink(map[string]string{"kind": "text", "machine": testAgentB, "root": RootKeyCode, "subdir": "t", "max_text_kib": "1", "max_submissions": "1", "expiry_days": "1"})
	assert.Equal(t, http.StatusInsufficientStorage, e.shareText(ttoken, "x"))
	l, err := e.relay.Store().LinkByID(tid)
	require.NoError(t, err)
	assert.Equal(t, 0, l.UsedSubmiss, "the submission slot is given back")
}

func TestLinkCeilings(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	base := func() map[string]string {
		return map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "c", "max_file_mib": "1", "max_files": "2", "expiry_days": "1"}
	}
	m := base()
	m["max_files"] = "1001"
	c, _ := e.ownerPost(RouteLinks, m)
	assert.Equal(t, http.StatusBadRequest, c)
	m = base()
	m["max_total_mib"] = fmt.Sprint(101 * 1024)
	c, _ = e.ownerPost(RouteLinks, m)
	assert.Equal(t, http.StatusBadRequest, c)
	_, id := e.createLink(base())
	l, err := e.relay.Store().LinkByID(id)
	require.NoError(t, err)
	assert.Equal(t, int64(2<<20), l.MaxTotalBytes, "total 0 becomes files x size, never unbounded")
}

func TestAckStatusWhitelist(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	_, _ = e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"x", []byte("x")}})
	var cid string
	require.NoError(t, e.relay.Store().db.QueryRow(`SELECT id FROM commands`).Scan(&cid))
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+PathAgentAck+cid, strings.NewReader(`{"status":"evil\"label{x}"}`))
	req.Header.Set(HeaderAuthorization, BearerPrefix+e.tokens[testAgentA])
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	_, body := e.get(RouteHealthz, false)
	_ = body
	mresp, err := http.Get(startMetrics(t, e) + RouteMetrics)
	require.NoError(t, err)
	defer func() { _ = mresp.Body.Close() }()
	raw := make([]byte, 1<<16)
	n, _ := mresp.Body.Read(raw)
	assert.NotContains(t, string(raw[:n]), "evil")
	assert.Contains(t, string(raw[:n]), `status="`+AckStatusError+`"`)
}

func TestAuthRateLimits(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	var last int
	for i := 0; i <= RateLimitAuth; i++ {
		last, _ = e.get(RouteLogin, false)
	}
	assert.Equal(t, http.StatusTooManyRequests, last, "/login is rate limited per IP")
	last = 0
	for i := 0; i <= RateLimitAgentFail+1; i++ {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+PathAgentWork+"?wait=0s", nil)
		req.Header.Set(HeaderAuthorization, "Bearer wrong")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		last = resp.StatusCode
	}
	assert.Equal(t, http.StatusTooManyRequests, last, "repeated agent auth failures are limited")
}

func TestSessionCookieHostPrefixAndStaticNoListing(t *testing.T) {
	assert.Equal(t, "__Host-"+SessionCookieName, SessionCookieNameFor(true))
	assert.Equal(t, SessionCookieName, SessionCookieNameFor(false))
	c := sessionCookie("v", true)
	assert.Equal(t, "__Host-"+SessionCookieName, c.Name)
	assert.Equal(t, "/", c.Path)
	assert.Empty(t, c.Domain)
	assert.True(t, c.Secure)

	e := newTestRelay(t)
	e.start(RelayOptions{})
	code, _ := e.get("/static/", false)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = e.get("/static/dropper.css", false)
	assert.Equal(t, http.StatusOK, code)
}

func TestStartupSweepsOrphanSpoolFilesAndPrunesSessions(t *testing.T) {
	e := newTestRelay(t)
	spool := e.cfg.Relay.SpoolDir
	require.NoError(t, os.MkdirAll(spool, 0o700))
	orphan := filepath.Join(spool, "orphan"+SpoolFileSuffix)
	require.NoError(t, os.WriteFile(orphan, []byte("junk"), 0o600))
	e.start(RelayOptions{})
	_, err := os.Stat(orphan)
	assert.True(t, os.IsNotExist(err), "unreferenced spool file removed at startup")
	_, _ = e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"keep", []byte("k")}})
	assert.Len(t, spoolFiles(t, e), 1, "referenced files are kept")

	require.NoError(t, e.relay.Store().CreateSession("old", testOwner, e.clock.Now(), e.clock.Now().Add(time.Hour)))
	e.clock.Advance(2 * time.Hour)
	e.relay.purgeOnce()
	assert.False(t, e.relay.Store().SessionValid("old", testOwner, e.clock.Now().Add(-90*time.Minute)), "expired sessions are pruned")
}

func TestCheckRelayURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://drop.example.com": true, "http://127.0.0.1:8080": true, "http://localhost:1": true, "http://[::1]:1": true,
		"http://drop.example.com": false, "ftp://x": false, "drop.example.com": false, "https://": false,
	} {
		assert.Equal(t, ok, checkRelayURL(u) == nil, u)
	}
}

func TestWriterSizeLimits(t *testing.T) {
	e := newWriterEnv(t)
	e.w.maxFile = 10
	e.w.maxBatch = 15
	assert.Equal(t, AckStatusRejected, e.deliver("b1", "s1", "big", []byte("12345678901"), true).Status)
	assert.NoDirExists(t, filepath.Join(e.code, "s1"), "refused before anything is written")
	require.Equal(t, AckStatusOK, e.deliver("b2", "s2", "a", []byte("1234567890"), true).Status)
	assert.Equal(t, AckStatusRejected, e.deliver("b2", "s2", "b", []byte("123456"), true).Status, "batch total exceeds the limit")
}

func TestWriterKnownBatchUsesManifestRoot(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	c, r := e.cmd("b1", "s1", "b", []byte("b"), true)
	c.Root = RootKeyTmp // the relay lies about the root of a batch the agent already recorded
	res := e.w.Deliver(c, r)
	require.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.FileExists(t, filepath.Join(e.code, "s1", "b"))
	assert.NoDirExists(t, e.cfg.AllowedRoots[RootKeyTmp])
}

func TestSpoolCapEnforcedWhileStreamingUnderConcurrency(t *testing.T) {
	e := newTestRelay(t)
	const capBytes = 1 << 20
	e.cfg.Relay.MaxSpoolBytes = capBytes
	e.start(RelayOptions{})
	const uploaders = 8
	codes := make(chan int, uploaders)
	var wg sync.WaitGroup
	for i := 0; i < uploaders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, _ := e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{fmt.Sprintf("f%d", i), randBytes(t, 400<<10)}})
			codes <- c
		}(i)
	}
	wg.Wait()
	close(codes)
	ok, full := 0, 0
	for c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusInsufficientStorage, http.StatusUnprocessableEntity:
			full++
		}
	}
	assert.GreaterOrEqual(t, ok, 1)
	assert.LessOrEqual(t, ok, 2, "400 KiB files: at most two fit under a 1 MiB cap")
	assert.GreaterOrEqual(t, full, uploaders-2, "the others get 507")
	stored, _, err := e.relay.Store().SpoolStats(e.clock.Now())
	require.NoError(t, err)
	assert.LessOrEqual(t, stored, int64(capBytes), "stored ciphertext never exceeds the cap")
	files := spoolFiles(t, e)
	assert.Len(t, files, ok, "no partial spool files are left behind")
	var inflight int64
	e.relay.gate.mu.Lock()
	inflight = e.relay.gate.inflight
	e.relay.gate.mu.Unlock()
	assert.Zero(t, inflight, "all reservations are released")
}

func TestSpoolCapReleasesShareSlot(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.MaxSpoolBytes = 100 << 10
	e.start(RelayOptions{})
	token, id := e.createLink(map[string]string{"kind": "files", "machine": testAgentB, "root": RootKeyCode, "subdir": "q", "max_file_mib": "1", "max_files": "3", "expiry_days": "1"})
	code, _ := e.shareUpload(token, []uploadFile{{"big", randBytes(t, 400<<10)}})
	assert.Equal(t, http.StatusInsufficientStorage, code)
	l, err := e.relay.Store().LinkByID(id)
	require.NoError(t, err)
	assert.Equal(t, 0, l.UsedFiles, "the reserved slot is given back")
	assert.Equal(t, int64(0), l.UsedBytes)
	assert.Empty(t, spoolFiles(t, e))
}
