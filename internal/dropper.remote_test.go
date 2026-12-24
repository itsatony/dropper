package dropper

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startRemote runs a relay and agent alpha with a home folder, one dev-server port and actions.
func startRemote(t *testing.T, tweak func(*AgentConfig)) (*testEnv, string, *testAgent) {
	t.Helper()
	e := newTestRelay(t)
	e.start(RelayOptions{PreviewRecheck: 50 * time.Millisecond})
	home := t.TempDir()
	writeTree(t, home, map[string]string{"code/a b.txt": "hello world", "code/sub/x.js": "x", "code/.env": "S=1", "code/.git/HEAD": "x", "code/server.key": "k", "private/p.txt": "p"})
	require.NoError(t, os.Symlink(filepath.Join(home, "private"), filepath.Join(home, "code/link")))
	cfg := e.newAgentConfig(testAgentA, home)
	cfg.ServeRoots, cfg.MaxBatchBytes = []string{filepath.Join(home, "code")}, 1<<20
	if tweak != nil {
		tweak(cfg)
	}
	require.NoError(t, cfg.resolveRemote())
	ag := e.runAgent(cfg)
	eventually(t, func() bool { return e.relay.tunnels.get(testAgentA) != nil }, "tunnel up")
	return e, home, ag
}

func filesURL(route, machine, path string) string {
	return route + "?" + url.Values{QueryParamMachine: {machine}, QueryParamPath: {path}}.Encode()
}

func TestRemoteRoutesAreOwnerOnly(t *testing.T) {
	e, _, _ := startRemote(t, nil)
	for _, p := range []string{RouteFiles, filesURL(RouteFilesDownload, testAgentA, "~/code/a b.txt"), RouteMachines, RouteClipboard} {
		r := e.do(http.MethodGet, "", p, nil, nil)
		assert.Equal(t, http.StatusSeeOther, r.StatusCode, p)
		assert.Equal(t, RouteLogin, r.Header.Get("Location"), p)
	}
	posts := []string{RoutePreviews, "/machines/alpha/actions/x", RouteClipboard, "/clipboard/x/remove"}
	for _, p := range posts {
		assert.Equal(t, http.StatusUnauthorized, e.do(http.MethodPost, "", p, nil, jsonForm).StatusCode, p)
		// another website under the same domain is same-site: only the Origin check stops it
		assert.Equal(t, http.StatusForbidden, e.do(http.MethodPost, testServeDomain, p, nil, map[string]string{HeaderOrigin: "https://x." + testServeDomain}, e.cookie).StatusCode, p)
	}
	// none of it exists on a website host, and the tunnel needs an agent token
	for _, p := range []string{RouteFiles, RouteMachines, RouteClipboard, PathAgentTunnel} {
		assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "x."+testServeDomain, p, nil, nil, e.cookie).StatusCode, p)
	}
	assert.Equal(t, http.StatusUnauthorized, e.do(http.MethodGet, "", PathAgentTunnel, nil, map[string]string{HeaderConnection: HeaderUpgrade, HeaderUpgrade: TunnelProtocol}, e.cookie).StatusCode)
	assert.Equal(t, http.StatusUpgradeRequired, e.do(http.MethodGet, "", PathAgentTunnel, nil, map[string]string{HeaderAuthorization: BearerPrefix + e.tokens[testAgentA]}).StatusCode)
}

func TestBrowseAndDownload(t *testing.T) {
	e, home, _ := startRemote(t, nil)
	_, page := e.get(filesURL(RouteFiles, testAgentA, ""), true)
	assert.Contains(t, page, "~/code")
	_, page = e.get(filesURL(RouteFiles, testAgentA, "~/code"), true)
	assert.Contains(t, page, "a b.txt")
	assert.Contains(t, page, "sub/")
	for _, no := range []string{".env", ".git/", "server.key", "link"} {
		assert.NotContains(t, page, "path=~%2fcode%2f"+no)
	}
	assert.Contains(t, page, "4 entries are left out")

	r := e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, "~/code/a b.txt"), nil, nil, e.cookie)
	assert.Equal(t, "hello world", bodyOf(t, r))
	assert.Contains(t, r.Header.Get(HeaderContentDisp), "a b.txt")
	assert.Contains(t, r.Header.Get(HeaderCSP), "sandbox")
	r = e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, "~/code/a b.txt"), nil, map[string]string{HeaderRange: "bytes=6-"}, e.cookie)
	assert.Equal(t, http.StatusPartialContent, r.StatusCode)
	assert.Equal(t, "world", bodyOf(t, r))

	raw := bodyOf(t, e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, "~/code"), nil, nil, e.cookie))
	zr, err := zip.NewReader(strings.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	assert.ElementsMatch(t, []string{"a b.txt", "sub/x.js"}, names)

	for _, bad := range []string{"/etc/passwd", "~/private/p.txt", "~/code/../private/p.txt", "~/code/link/p.txt", "~/code/.env", "~/code/server.key", "~/code/.git/HEAD", filepath.Join(home, "private"), "code/a b.txt"} {
		assert.Equal(t, http.StatusBadGateway, e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, bad), nil, nil, e.cookie).StatusCode, bad)
		_, page := e.get(filesURL(RouteFiles, testAgentA, bad), true)
		assert.NotContains(t, page, "p.txt</a>", bad)
	}
	_, page = e.get(filesURL(RouteFiles, testAgentB, ""), true)
	assert.Contains(t, page, "not connected")
	_, page = e.get(filesURL(RouteFiles, "nosuch", ""), true)
	assert.Contains(t, page, ErrMsgUnknownTarget)
	assert.Contains(t, e.auditText(), AuditActionFetchFile)
}

func TestNothingIsAllowedByDefault(t *testing.T) {
	e, _, _ := startRemote(t, func(c *AgentConfig) { c.ServeRoots = nil })
	_, page := e.get(filesURL(RouteFiles, testAgentA, ""), true)
	assert.Contains(t, page, ErrMsgFetchDisabled)
	assert.Equal(t, http.StatusBadGateway, e.do(http.MethodPost, "", "/machines/alpha/actions/x", nil, jsonForm, e.cookie).StatusCode)
	_, page = e.get(RouteMachines, true)
	assert.Contains(t, page, "connected")
	assert.Contains(t, page, "Load")
	assert.Contains(t, page, "not connected", "bravo has no agent")
}

func devServer(t *testing.T) (port string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Add("Set-Cookie", "app=1; Path=/; Domain="+testServeDomain)
		w.Header().Add("Set-Cookie", "dropper_site=stolen; Path=/")
		w.Header().Set("Clear-Site-Data", `"cookies"`)
		_ = json.NewEncoder(w).Encode(map[string]string{"method": r.Method, "uri": r.RequestURI, "host": r.Host, "cookie": r.Header.Get("Cookie"),
			"origin": r.Header.Get(HeaderOrigin), "fwd": r.Header.Get("X-Forwarded-Host"), "port": r.Header.Get(HeaderPreview), "body": string(b)})
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/there?x=1", http.StatusFound)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) { // an upgraded echo, like hot reload
		c, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"))
		for {
			line, err := buf.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("echo " + line))
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	_, port, err := net.SplitHostPort(s.Listener.Addr().String())
	require.NoError(t, err)
	return port
}

// openPreview creates a preview and returns its row, host and the owner's cookie for it.
func openPreview(t *testing.T, e *testEnv, port string) (*Served, string, *http.Cookie) {
	t.Helper()
	return openPreviewAs(t, e, port, "dev")
}

func openPreviewAs(t *testing.T, e *testEnv, port, slug string) (*Served, string, *http.Cookie) {
	t.Helper()
	form := url.Values{"machine": {testAgentA}, "port": {port}, "slug": {slug}, "public": {"1"}}
	r := e.do(http.MethodPost, "", RoutePreviews, strings.NewReader(form.Encode()), jsonForm, e.cookie)
	require.Equal(t, http.StatusOK, r.StatusCode, r.body)
	var sr ServeResponse
	require.NoError(t, json.Unmarshal([]byte(r.body), &sr))
	loc, err := url.Parse(e.do(http.MethodGet, "", "/serve/"+sr.ID+"/open", nil, nil, e.cookie).Header.Get("Location"))
	require.NoError(t, err)
	enter := e.do(http.MethodGet, loc.Host, loc.RequestURI(), nil, nil)
	require.Len(t, enter.Cookies(), 1)
	return e.item(sr.ID), loc.Host, enter.Cookies()[0]
}

func TestLivePreview(t *testing.T) {
	port := devServer(t)
	e, _, ag := startRemote(t, func(c *AgentConfig) { c.PreviewPorts = []string{port} })
	v, host, grant := openPreview(t, e, port)
	assert.False(t, v.Public, "a preview cannot be created public")

	r := e.do(http.MethodPost, host, "/a%2Fb?q=1", strings.NewReader("data"), map[string]string{HeaderOrigin: "https://" + host, HeaderPreview: "22", "Cookie": "app=2"}, grant)
	require.Equal(t, http.StatusOK, r.StatusCode, r.body)
	var got map[string]string
	require.NoError(t, json.Unmarshal([]byte(r.body), &got))
	assert.Equal(t, map[string]string{"method": "POST", "uri": "/a%2Fb?q=1", "host": "localhost:" + port, "cookie": "app=2", "origin": "http://localhost:" + port,
		"fwd": host, "port": "", "body": "data"}, got, "own cookies and headers do not reach the dev server")
	assert.Equal(t, []string{"app=1; Path=/"}, r.Header.Values("Set-Cookie"), "no cookie for sibling hosts, none of dropper's names")
	assert.Empty(t, r.Header.Get("Clear-Site-Data"))
	assert.Contains(t, r.Header.Values(HeaderCSP), "frame-ancestors 'self'")
	assert.Equal(t, "/there?x=1", e.do(http.MethodGet, host, "/go", nil, nil, grant).Header.Get("Location"))

	// private in every way, even when the row or the edit form says public
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil).StatusCode)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, e.cookie).StatusCode)
	require.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/update", url.Values{"slug": {"dev"}, "public": {"1"}, "zip": {"1"}, "expiry_hours": {"keep"}}))
	assert.False(t, e.item(v.ID).Public)
	_, err := e.relay.store.db.Exec(`UPDATE served SET public=1`)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil).StatusCode)
	for _, p := range []string{"", "/zip", "/f/dropper.db"} {
		assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "", RouteDownloadPrefix+v.Token+p, nil, nil, e.cookie).StatusCode, p)
	}
	code, _ := e.servePut(v.ID, []servedPart{{"index.html", "x"}})
	assert.Equal(t, http.StatusNotFound, code)

	// a sibling website carries the cookie (same-site) but not the origin
	for _, o := range []string{"https://evil." + testServeDomain, "null"} {
		assert.Equal(t, http.StatusForbidden, e.do(http.MethodPost, host, "/", nil, map[string]string{HeaderOrigin: o}, grant).StatusCode, o)
		assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/ws", nil, map[string]string{HeaderOrigin: o, HeaderConnection: HeaderUpgrade, HeaderUpgrade: "websocket"}, grant).StatusCode, o)
	}
	for _, o := range []string{"https://evil." + testServeDomain, "null"} {
		assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, map[string]string{HeaderOrigin: o}, grant).StatusCode, o)
	}
	fetch := func(site, mode, dest string) int {
		return e.do(http.MethodGet, host, "/", nil, map[string]string{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest}, grant).StatusCode
	}
	assert.Equal(t, http.StatusForbidden, fetch("same-site", "no-cors", "image"))
	assert.Equal(t, http.StatusForbidden, fetch("same-site", "navigate", "iframe"))
	assert.Equal(t, http.StatusOK, fetch("same-site", "navigate", "document"), "following a link")
	assert.Equal(t, http.StatusOK, fetch("same-origin", "cors", "empty"))
	assert.Equal(t, http.StatusOK, e.do(http.MethodGet, "127.0.0.1", RouteTLSAsk+"?domain="+host, nil, nil).StatusCode)

	// WebSocket end to end
	c, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintf(c, "GET /ws HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nCookie: %s=%s\r\n\r\n", host, host, grant.Name, grant.Value)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode)
	_, _ = c.Write([]byte("ping\n"))
	line, err := br.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo ping\n", line)

	// an open WebSocket outlives the recheck, but not the login it came from
	time.Sleep(200 * time.Millisecond)
	_, _ = c.Write([]byte("again\n"))
	line, err = br.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "echo again\n", line)
	require.Equal(t, http.StatusSeeOther, e.do(http.MethodPost, "", RouteLogout, nil, jsonForm, e.cookie).StatusCode)
	_, err = br.ReadString('\n')
	require.ErrorIs(t, err, io.EOF, "closed by the relay, not by the test deadline")
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode)
	e.cookie.Value = e.mintValid(testOwner)
	v, host, grant = openPreviewAs(t, e, port, "dev2")

	// stop and a vanished machine end it too
	ag.Stop()
	eventually(t, func() bool {
		return e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode == http.StatusBadGateway
	}, "offline page")
	require.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/stop", nil))
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode)
	assert.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/remove", nil))
}

func TestPreviewPortIsDecidedByTheMachine(t *testing.T) {
	port := devServer(t)
	e, _, _ := startRemote(t, func(c *AgentConfig) { c.PreviewPorts = []string{"1024-1030"} })
	_, host, grant := openPreview(t, e, port)
	r := e.do(http.MethodGet, host, "/", nil, nil, grant)
	assert.Equal(t, http.StatusForbidden, r.StatusCode)
	assert.Contains(t, r.body, ErrMsgPreviewDenied)
	for _, bad := range []string{"", "22", "0", "-1", "70000", "x"} {
		assert.Equal(t, http.StatusBadRequest, e.act(RoutePreviews, url.Values{"machine": {testAgentA}, "port": {bad}}), bad)
	}
	assert.Equal(t, http.StatusBadRequest, e.act(RoutePreviews, url.Values{"machine": {"nosuch"}, "port": {"3000"}}))
}

func TestActions(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	e, _, _ := startRemote(t, func(c *AgentConfig) {
		c.Actions = []AgentAction{
			{Name: "ok", Label: "Say hi", Command: []string{"/bin/sh", "-c", "echo hi; echo err >&2; echo x >> " + marker}},
			{Name: "bad", Command: []string{"/bin/sh", "-c", "exit 3"}},
			{Name: "slow", Command: []string{"/bin/sh", "-c", "sleep 30 & sleep 30"}, Timeout: "150ms"},
			{Name: "big", Command: []string{"/bin/sh", "-c", "head -c 100000 /dev/zero | tr '\\0' a"}},
			{Name: "missing", Command: []string{"/nonexistent/tool"}},
		}
	})
	run := func(name string) (int, ActionResult) {
		r := e.do(http.MethodPost, "", "/machines/alpha/actions/"+name, nil, jsonForm, e.cookie)
		var res ActionResult
		_ = json.Unmarshal([]byte(r.body), &res)
		return r.StatusCode, res
	}
	code, res := run("ok")
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "hi\nerr\n", res.Output)
	_, res = run("bad")
	assert.Equal(t, 3, res.Exit)
	start := time.Now()
	_, res = run("slow")
	assert.Equal(t, ErrMsgActionTimeout, res.Error)
	assert.Less(t, time.Since(start), 5*time.Second, "the whole process group is killed")
	_, res = run("big")
	assert.True(t, res.Truncated)
	assert.Len(t, res.Output, MaxActionOutput)
	_, res = run("missing")
	assert.Contains(t, res.Error, ErrMsgActionStart)

	for _, bad := range []string{"nope", "ok%3Btouch%20x", "..%2Fstatus", "ok%20x"} {
		code, _ := run(bad)
		assert.Equal(t, http.StatusBadGateway, code, bad)
	}
	assert.Equal(t, http.StatusSeeOther, e.do(http.MethodGet, "", "/machines", nil, nil).StatusCode)
	raw, err := os.ReadFile(marker)
	require.NoError(t, err)
	assert.Equal(t, "x\n", string(raw), "ran exactly once")
	_, logs := e.get(RouteLogs+"?filter="+LogFilterActions, true)
	assert.Contains(t, logs, ">"+AuditActionRun+"<")
	assert.Contains(t, logs, "exit 3")
	_, page := e.get(RouteMachines, true)
	assert.Contains(t, page, "Say hi")
}

func TestAgentRemoteConfig(t *testing.T) {
	for _, bad := range [][]string{{"80"}, {"3000-2000"}, {"x"}, {"1024-70000"}, {""}, {"1-2-3"}} {
		_, err := parsePortRanges(bad)
		assert.Error(t, err, bad)
	}
	for _, bad := range [][]AgentAction{
		{{Name: "", Command: []string{"x"}}}, {{Name: "a b", Command: []string{"x"}}}, {{Name: "a"}}, {{Name: "a", Command: []string{""}}},
		{{Name: "a", Command: []string{"x"}}, {Name: "a", Command: []string{"y"}}}, {{Name: "a", Command: []string{"x"}, Timeout: "1h"}}, {{Name: "a", Command: []string{"x"}, Timeout: "soon"}},
	} {
		assert.Error(t, (&AgentConfig{Actions: bad}).resolveRemote(), bad)
	}
}

func TestClipboard(t *testing.T) {
	e := startServeRelay(t)
	add := func(text, hours string) int {
		return e.act(RouteClipboard, url.Values{"text": {text}, "expiry_hours": {hours}})
	}
	secret := "pass<b>word\nzwei ü"
	require.Equal(t, http.StatusSeeOther, add(secret, "1"))
	require.Equal(t, http.StatusSeeOther, add("https://example.com/x?a=1", ""))
	require.Equal(t, http.StatusSeeOther, add("javascript:alert(1)", ""))
	_, page := e.get(RouteClipboard, true)
	assert.Contains(t, page, "pass&lt;b&gt;word\nzwei ü")
	assert.Contains(t, page, `href="https://example.com/x?a=1"`)
	assert.NotContains(t, page, `href="javascript`)
	assert.NotContains(t, e.auditText(), "zwei")
	for _, f := range []string{DefaultDBFile, DefaultDBFile + "-wal"} {
		raw, _ := os.ReadFile(filepath.Join(e.stateDir, f))
		assert.NotContains(t, string(raw), "zwei", "encrypted at rest")
	}
	for _, bad := range [][2]string{{" ", "1"}, {strings.Repeat("a", MaxClipBytes+1), "1"}, {"x", "0"}, {"x", "999"}, {"x", "y"}} {
		assert.Equal(t, http.StatusBadRequest, add(bad[0], bad[1]), bad[1])
	}
	e.clock.Advance(2 * time.Hour)
	clips, err := e.relay.clips(e.clock.Now())
	require.NoError(t, err)
	require.Len(t, clips, 2, "the one-hour entry is gone")
	assert.Equal(t, http.StatusSeeOther, e.act("/clipboard/"+clips[0].ID+"/remove", nil))
	assert.Equal(t, http.StatusNotFound, e.act("/clipboard/"+clips[0].ID+"/remove", nil))
	for i := 1; i < MaxClips; i++ {
		require.Equal(t, http.StatusSeeOther, add("n"+strconv.Itoa(i), ""))
	}
	assert.Equal(t, http.StatusBadRequest, add("one too many", ""))
	e.clock.Advance(25 * time.Hour)
	e.relay.purgeOnce()
	var n int
	require.NoError(t, e.relay.store.db.QueryRow(`SELECT COUNT(1) FROM clips`).Scan(&n))
	assert.Zero(t, n)
}

func TestInstallableApp(t *testing.T) {
	e := startServeRelay(t)
	r := e.do(http.MethodGet, "", RouteManifest, nil, nil)
	assert.Equal(t, ContentTypeManifest, r.Header.Get(HeaderContentType))
	var m struct {
		Icons []struct{ Src string }
		Share struct{ Action string } `json:"share_target"`
	}
	require.NoError(t, json.Unmarshal([]byte(r.body), &m))
	assert.Equal(t, RouteShareTarget, m.Share.Action)
	for _, i := range m.Icons {
		assert.Equal(t, http.StatusOK, e.do(http.MethodGet, "", i.Src, nil, nil).StatusCode, i.Src)
	}
	r = e.do(http.MethodGet, "", RouteServiceWorker, nil, nil)
	assert.Equal(t, ContentTypeJavaScript, r.Header.Get(HeaderContentType))
	assert.Contains(t, r.body, RouteShareTarget)
}

func TestTunnelReconnectsAndNewestWins(t *testing.T) {
	e, _, ag := startRemote(t, nil)
	first := e.relay.tunnels.get(testAgentA)
	_ = first.Close()
	eventually(t, func() bool { s := e.relay.tunnels.get(testAgentA); return s != nil && s != first }, "reconnected")
	ag.Stop()
	eventually(t, func() bool { return e.relay.tunnels.get(testAgentA) == nil }, "gone")
}

// A response that outlasts the read deadline must neither be cut nor break the next request
// on the same connection (Caddy pools connections across visitors).
func TestSlowResponsesKeepTheConnectionUsable(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{ReadTimeout: 300 * time.Millisecond})
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "code"), 0o755))
	const size = 60 << 20
	require.NoError(t, os.WriteFile(filepath.Join(home, "code/big"), make([]byte, size), 0o600))
	cfg := e.newAgentConfig(testAgentA, home)
	cfg.ServeRoots, cfg.MaxBatchBytes = []string{filepath.Join(home, "code")}, 1<<30
	cfg.Actions = []AgentAction{{Name: "slow", Command: []string{"/bin/sleep", "1"}}}
	require.NoError(t, cfg.resolveRemote())
	e.runAgent(cfg)
	eventually(t, func() bool { return e.relay.tunnels.get(testAgentA) != nil }, "up")
	require.Equal(t, http.StatusOK, e.do(http.MethodPost, "", "/machines/alpha/actions/slow", nil, jsonForm, e.cookie).StatusCode)
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+filesURL(RouteFilesDownload, testAgentA, "~/code/big"), nil)
	require.NoError(t, err)
	req.AddCookie(e.cookie)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	time.Sleep(time.Second)
	n, err := io.Copy(io.Discard, resp.Body)
	require.NoError(t, err)
	require.EqualValues(t, size, n)
}

func TestAgentSecretsAreNeverReadable(t *testing.T) {
	e, home, _ := startRemote(t, func(c *AgentConfig) {
		dir := c.ServeRoots[0]
		c.TokenFile, c.IdentityFile = filepath.Join(dir, "my-token"), filepath.Join(dir, "sub", "identity")
		writeTree(t, dir, map[string]string{"my-token": "TOK", "sub/identity": "AGE"})
	})
	require.NoError(t, os.Link(filepath.Join(home, "code/my-token"), filepath.Join(home, "code/alias")))
	for _, p := range []string{"~/code/my-token", "~/code/sub/identity", "~/code/alias"} {
		assert.Equal(t, http.StatusBadGateway, e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, p), nil, nil, e.cookie).StatusCode, p)
	}
	_, page := e.get(filesURL(RouteFiles, testAgentA, "~/code"), true)
	assert.NotContains(t, page, "my-token")
	raw := bodyOf(t, e.do(http.MethodGet, "", filesURL(RouteFilesDownload, testAgentA, "~/code"), nil, nil, e.cookie))
	zr, err := zip.NewReader(strings.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	assert.Len(t, zr.File, 2)
}
