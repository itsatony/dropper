package dropper

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testServeDomain = "drop.example.test"

type servedPart struct{ path, body string }

// reply is a finished response: do has read and closed the body.
type reply struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
	body       string
}

func (r *reply) Cookies() []*http.Cookie { return r.cookies }

// do sends a request to the test server under any Host, without following redirects.
func (e *testEnv) do(method, host, path string, body io.Reader, hdr map[string]string, cookies ...*http.Cookie) *reply {
	e.t.Helper()
	req, err := http.NewRequest(method, e.srv.URL+path, body)
	require.NoError(e.t, err)
	if host != "" {
		req.Host = host
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return &reply{StatusCode: resp.StatusCode, Header: resp.Header, cookies: resp.Cookies(), body: string(b)}
}

func bodyOf(t *testing.T, r *reply) string {
	t.Helper()
	return r.body
}

var jsonForm = map[string]string{HeaderAccept: ContentTypeJSON, HeaderContentType: ContentTypeForm}

func (e *testEnv) serveCreate(form url.Values) (int, ServeResponse) {
	e.t.Helper()
	r := e.do(http.MethodPost, "", RouteServe, strings.NewReader(form.Encode()), jsonForm, e.cookie)
	var sr ServeResponse
	_ = json.Unmarshal([]byte(r.body), &sr)
	return r.StatusCode, sr
}

func (e *testEnv) servePut(id string, files []servedPart) (int, string) {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range files {
		require.NoError(e.t, mw.WriteField(FormFieldPath, f.path))
		p, err := mw.CreateFormFile(FormFieldFiles, "f")
		require.NoError(e.t, err)
		_, _ = p.Write([]byte(f.body))
	}
	require.NoError(e.t, mw.Close())
	r := e.do(http.MethodPost, "", "/serve/"+id+"/files", &buf, map[string]string{HeaderAccept: ContentTypeJSON, HeaderContentType: mw.FormDataContentType()}, e.cookie)
	return r.StatusCode, bodyOf(e.t, r)
}

func (e *testEnv) serve(form url.Values, files []servedPart) *Served {
	e.t.Helper()
	form.Set(FormFieldSource, ServeSourceUpload)
	code, sr := e.serveCreate(form)
	require.Equal(e.t, http.StatusOK, code)
	code, body := e.servePut(sr.ID, files)
	require.Equal(e.t, http.StatusOK, code, body)
	return e.item(sr.ID)
}

func (e *testEnv) item(id string) *Served {
	e.t.Helper()
	v, err := e.relay.store.ServedByID(id)
	require.NoError(e.t, err)
	return v
}

func (e *testEnv) act(path string, form url.Values) int {
	e.t.Helper()
	r := e.do(http.MethodPost, "", path, strings.NewReader(form.Encode()), jsonForm, e.cookie)
	return r.StatusCode
}

func contentDirs(t *testing.T, e *testEnv) []string { return dirNames(t, e.relay.sitesDir()) }

func startServeRelay(t *testing.T) *testEnv {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	return e
}

func TestServePublicWebsite(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"SuperDemo"}, "public": {"1"}}, []servedPart{
		{"demo/index.html", "<h1>home</h1>"}, {"demo/css/a.css", "b{}"}, {"demo/docs/index.html", "docs"}, {"demo/about.html", "about"},
		{"demo/.env", "SECRET=1"}, {"demo/.git/config", "x"}, {"demo/server.key", "k"},
	})
	assert.Equal(t, "superdemo", v.Slug)
	assert.Equal(t, 4, v.Files, "secrets are left out")
	host := "superdemo." + testServeDomain

	r := e.do(http.MethodGet, host, "/", nil, nil)
	assert.Equal(t, http.StatusOK, r.StatusCode)
	assert.Equal(t, "<h1>home</h1>", bodyOf(t, r), "the single wrapping folder is served as the root")
	assert.Empty(t, r.Header.Get(HeaderCSP), "pages keep their own scripts and styles")
	assert.Equal(t, ValueRobotsNone, r.Header.Get(HeaderRobots))

	for path, want := range map[string]int{
		"/css/a.css": 200, "/about": 200, "/docs/": 200, "/docs": 302, "/css/": 404, "/nope": 404,
		"/.env": 404, "/.git/config": 404, "/server.key": 404, "/../../dropper.db": 404, "/%2e%2e/%2e%2e/dropper.db": 404,
		"/login": 404, "/serve": 404, "/agent/v1/work": 404, "/healthz": 404,
	} {
		assert.Equal(t, want, e.do(http.MethodGet, host, path, nil, nil).StatusCode, path)
	}
	assert.Equal(t, "/docs/", e.do(http.MethodGet, host, "/docs", nil, nil).Header.Get("Location"))
	assert.Equal(t, http.StatusMethodNotAllowed, e.do(http.MethodPost, host, "/", nil, nil).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "other."+testServeDomain, "/", nil, nil).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "a.superdemo."+testServeDomain, "/", nil, nil).StatusCode)
	assert.EqualValues(t, 3, e.item(v.ID).Views, "only delivered pages count")
}

func TestServeSingleHTMLFileIsTheStartPage(t *testing.T) {
	e := startServeRelay(t)
	e.serve(url.Values{"as": {"web"}, "slug": {"one"}, "public": {"1"}}, []servedPart{{"report.html", "hello"}})
	assert.Equal(t, "hello", bodyOf(t, e.do(http.MethodGet, "one."+testServeDomain, "/", nil, nil)))

	_, sr := e.serveCreate(url.Values{"as": {"web"}, "source": {"upload"}})
	code, body := e.servePut(sr.ID, []servedPart{{"a.txt", "x"}})
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Contains(t, body, ErrMsgServeNoIndex)
	assert.Len(t, contentDirs(t, e), 1, "refused content is removed")
}

func TestServePrivateWebsiteNeedsOwnerTicket(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"priv"}}, []servedPart{{"index.html", "secret"}})
	other := e.serve(url.Values{"as": {"web"}, "slug": {"other"}}, []servedPart{{"index.html", "other"}})
	host := "priv." + testServeDomain

	r := e.do(http.MethodGet, host, "/", nil, nil)
	assert.Equal(t, http.StatusForbidden, r.StatusCode)
	assert.NotContains(t, bodyOf(t, r), "secret")
	// the owner's session cookie means nothing on a website host
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, e.cookie).StatusCode)
	assert.Equal(t, http.StatusSeeOther, e.do(http.MethodGet, "", "/serve/"+v.ID+"/open", nil, nil).StatusCode)
	assert.Equal(t, RouteLogin, e.do(http.MethodGet, "", "/serve/"+v.ID+"/open", nil, nil).Header.Get("Location"))

	loc, err := url.Parse(e.do(http.MethodGet, "", "/serve/"+v.ID+"/open", nil, nil, e.cookie).Header.Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, host, loc.Host)
	enter := e.do(http.MethodGet, host, loc.RequestURI(), nil, nil)
	require.Equal(t, http.StatusSeeOther, enter.StatusCode)
	require.Len(t, enter.Cookies(), 1)
	grant := enter.Cookies()[0]
	assert.True(t, grant.HttpOnly)
	assert.Equal(t, "secret", bodyOf(t, e.do(http.MethodGet, host, "/", nil, nil, grant)))

	// neither ticket nor cookie opens another site, and a cookie is not a ticket
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, "other."+testServeDomain, loc.RequestURI(), nil, nil).StatusCode)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, "other."+testServeDomain, "/", nil, nil, grant).StatusCode)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, SiteEnterPath+"?t="+url.QueryEscape(grant.Value), nil, nil).StatusCode)
	_ = other

	e.clock.Advance(SiteTicketMaxAge)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, loc.RequestURI(), nil, nil).StatusCode, "tickets are short-lived")
	e.clock.Advance(SiteCookieMaxAge)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode)
}

func TestLogoutClosesPrivateWebsites(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"priv"}}, []servedPart{{"index.html", "secret"}})
	host := "priv." + testServeDomain
	open := func() string {
		loc, err := url.Parse(e.do(http.MethodGet, "", "/serve/"+v.ID+"/open", nil, nil, e.cookie).Header.Get("Location"))
		require.NoError(t, err)
		return loc.RequestURI()
	}
	grant := e.do(http.MethodGet, host, open(), nil, nil).Cookies()[0]
	require.Equal(t, http.StatusOK, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode)
	unused := open()

	require.Equal(t, http.StatusSeeOther, e.do(http.MethodPost, "", "/logout", nil, nil, e.cookie).StatusCode)
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode, "the cookie ends with the session")
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, unused, nil, nil).StatusCode, "so does an unused ticket")

	// a new login does not revive the old grant
	e.refreshSession()
	assert.Equal(t, http.StatusForbidden, e.do(http.MethodGet, host, "/", nil, nil, grant).StatusCode)
}

func TestServeFilesDownloadsAndZip(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"files"}, "title": {"My <b>files</b>"}, "public": {"1"}, "zip": {"1"}},
		[]servedPart{{"pack/a page.html", "<script>1</script>"}, {"pack/sub/ü 100%.txt", "zwei"}})
	base := RouteDownloadPrefix + v.Token
	assert.Empty(t, v.Slug)

	page := bodyOf(t, e.do(http.MethodGet, "", base, nil, nil))
	assert.Contains(t, page, "a page.html")
	assert.NotContains(t, page, "<b>files</b>")

	r := e.do(http.MethodGet, "", base+"/f/a%20page.html", nil, nil)
	assert.Equal(t, http.StatusOK, r.StatusCode)
	assert.Contains(t, r.Header.Get(HeaderContentDisp), DispositionAttachment, "uploaded html never renders on the app host")
	assert.Equal(t, ContentTypeOctet, r.Header.Get(HeaderContentType))
	assert.Contains(t, r.Header.Get(HeaderCSP), "sandbox")
	r = e.do(http.MethodGet, "", base+"/f/sub/"+url.PathEscape("ü 100%.txt"), nil, nil)
	assert.Equal(t, "zwei", bodyOf(t, r))
	assert.EqualValues(t, 2, e.item(v.ID).Downloads)

	// a resumed range and HEAD are not new downloads
	e.do(http.MethodGet, "", base+"/f/a%20page.html", nil, map[string]string{HeaderRange: "bytes=3-"})
	e.do(http.MethodHead, "", base+"/f/a%20page.html", nil, nil)
	assert.EqualValues(t, 2, e.item(v.ID).Downloads)
	for _, bad := range []string{"/f/../../../dropper.db", "/f/%2e%2e%2f%2e%2e%2fdropper.db", "/f/", "/f/sub", "/f/nope"} {
		assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "", base+bad, nil, nil).StatusCode, bad)
	}

	raw := bodyOf(t, e.do(http.MethodGet, "", base+"/zip", nil, nil))
	zr, err := zip.NewReader(strings.NewReader(raw), int64(len(raw)))
	require.NoError(t, err)
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	assert.Equal(t, map[string]bool{"a page.html": true, "sub/ü 100%.txt": true}, names)
	assert.EqualValues(t, 3, e.item(v.ID).Downloads)

	// make it private and switch zip off: anonymous gets nothing, the owner still can
	require.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/update", url.Values{"title": {"x"}, "expiry_hours": {"keep"}}))
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "", base, nil, nil).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "", base+"/f/a%20page.html", nil, nil).StatusCode)
	assert.Equal(t, http.StatusOK, e.do(http.MethodGet, "", base+"/f/a%20page.html", nil, nil, e.cookie).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "", base+"/zip", nil, nil, e.cookie).StatusCode)
}

func TestServeExpiryStopAndRemove(t *testing.T) {
	e := startServeRelay(t)
	form := func(slug string, extra ...string) url.Values {
		f := url.Values{"as": {"web"}, "slug": {slug}, "public": {"1"}}
		for i := 0; i+1 < len(extra); i += 2 {
			f.Set(extra[i], extra[i+1])
		}
		return f
	}
	page := []servedPart{{"index.html", "x"}}
	day := e.serve(form("day"), page)
	never := e.serve(form("never", "expiry_hours", "0"), page)
	assert.Equal(t, day.CreatedAt.Add(24*time.Hour), day.ExpiresAt, "24 h is the default")
	assert.True(t, never.ExpiresAt.IsZero())

	assert.Equal(t, http.StatusConflict, e.act("/serve/"+day.ID+"/remove", nil), "live items cannot be removed")
	e.clock.Advance(24 * time.Hour)
	e.refreshSession()
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "day."+testServeDomain, "/", nil, nil).StatusCode, "expired at once, before the purge runs")
	e.relay.purgeOnce()
	assert.Equal(t, ServeStatusExpired, e.item(day.ID).Status)
	assert.Len(t, contentDirs(t, e), 1, "expired content is deleted")

	assert.Equal(t, http.StatusOK, e.act("/serve/"+never.ID+"/stop", nil))
	assert.Equal(t, http.StatusNotFound, e.do(http.MethodGet, "never."+testServeDomain, "/", nil, nil).StatusCode)
	assert.Empty(t, contentDirs(t, e))
	code, _ := e.servePut(never.ID, page)
	assert.Equal(t, http.StatusNotFound, code, "a stopped item takes no new content")

	_, html := e.get(RouteServe, true)
	assert.Contains(t, html, "Remove from list")
	for _, id := range []string{day.ID, never.ID} {
		assert.Equal(t, http.StatusOK, e.act("/serve/"+id+"/remove", nil))
	}
	items, err := e.relay.store.ListServed()
	require.NoError(t, err)
	assert.Empty(t, items)
}

func TestServeSlugRules(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"taken"}}, []servedPart{{"index.html", "x"}})
	for slug, want := range map[string]int{"taken": 409, "TAKEN": 409, "-a": 400, "a-": 400, "a.b": 400, "a_b": 400, "xn--a": 400, strings.Repeat("a", 64): 400, "": 200, "ok-1": 200} {
		code, _ := e.serveCreate(url.Values{"as": {"web"}, "source": {"upload"}, "slug": {slug}})
		assert.Equal(t, want, code, slug)
	}
	assert.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/stop", nil))
	code, _ := e.serveCreate(url.Values{"as": {"web"}, "source": {"upload"}, "slug": {"taken"}})
	assert.Equal(t, http.StatusOK, code, "a stopped site frees its name")
}

func TestServeReplaceIsAllOrNothing(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"rep"}, "public": {"1"}}, []servedPart{{"index.html", "v1"}})
	read := func() string { return bodyOf(t, e.do(http.MethodGet, "rep."+testServeDomain, "/", nil, nil)) }
	for _, bad := range [][]servedPart{
		{{"index.html", "v2"}, {"../evil", "x"}}, {{"index.html", "v2"}, {"/abs", "x"}}, {{"index.html", "v2"}, {"index.html", "v3"}},
		{{"index.html", "v2"}, {"index.html/x", "x"}}, {{"index.html", "v2"}, {`a\b`, "x"}}, {{"index.html", "v2"}, {"", "x"}}, {},
	} {
		code, _ := e.servePut(v.ID, bad)
		assert.Equal(t, http.StatusBadRequest, code, bad)
		assert.Equal(t, "v1", read())
	}
	code, _ := e.servePut(v.ID, []servedPart{{"index.html", "v2"}})
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "v2", read())
	assert.Len(t, contentDirs(t, e), 1, "old content is deleted")
}

func TestServeStorageLimit(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.MaxServeBytes = 1000
	e.start(RelayOptions{})
	e.serve(url.Values{"as": {"files"}}, []servedPart{{"a", strings.Repeat("a", 600)}})
	_, sr := e.serveCreate(url.Values{"as": {"files"}, "source": {"upload"}})
	code, _ := e.servePut(sr.ID, []servedPart{{"b", strings.Repeat("b", 300)}, {"c", strings.Repeat("c", 300)}})
	assert.Equal(t, http.StatusInsufficientStorage, code)
	assert.Zero(t, e.relay.serveInflight.Load())
	code, _ = e.servePut(sr.ID, []servedPart{{"b", strings.Repeat("b", 300)}})
	assert.Equal(t, http.StatusOK, code)
}

func TestServeRoutesNeedOwnerAndSameOrigin(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"x"}}, []servedPart{{"index.html", "x"}})
	for _, p := range []string{RouteServe, "/serve/" + v.ID + "/files", "/serve/" + v.ID + "/stop", "/serve/" + v.ID + "/remove", "/serve/" + v.ID + "/update", "/links/x/remove", "/batches/x/remove"} {
		assert.Equal(t, http.StatusUnauthorized, e.do(http.MethodPost, "", p, nil, jsonForm).StatusCode, p)
	}
	for _, p := range []string{RouteServe, RouteLogs, RouteLinksPage} {
		assert.Equal(t, RouteLogin, e.do(http.MethodGet, "", p, nil, nil).Header.Get("Location"), p)
	}
	// a served page is same-site with dropper, so its script WOULD send the Strict cookie:
	// the Origin check is what stops it
	for _, origin := range []string{"https://x." + testServeDomain, "null"} {
		r := e.do(http.MethodPost, testServeDomain, "/serve/"+v.ID+"/stop", nil, map[string]string{HeaderOrigin: origin}, e.cookie)
		assert.Equal(t, http.StatusForbidden, r.StatusCode, origin)
	}
	assert.Equal(t, ServeStatusReady, e.item(v.ID).Status)
}

func TestTLSAsk(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"web"}, "slug": {"live"}}, []servedPart{{"index.html", "x"}})
	ask := func(d string) int {
		return e.do(http.MethodGet, "127.0.0.1", RouteTLSAsk+"?domain="+url.QueryEscape(d), nil, nil).StatusCode
	}
	assert.Equal(t, 200, ask("live."+testServeDomain))
	for _, d := range []string{"", "nope." + testServeDomain, testServeDomain, "live.example.com", "a.live." + testServeDomain} {
		assert.Equal(t, 404, ask(d), d)
	}
	e.act("/serve/"+v.ID+"/stop", nil)
	assert.Equal(t, 404, ask("live."+testServeDomain))
}

// --- from a machine ---

func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(c), 0o644))
	}
}

func TestServeFromMachine(t *testing.T) {
	e := startServeRelay(t)
	home := t.TempDir()
	writeTree(t, home, map[string]string{"code/site/index.html": "v1", "code/site/js/a.js": "1", "code/site/.env": "S=1", "code/site/.git/HEAD": "x", "private/p.txt": "p"})
	require.NoError(t, os.Symlink(filepath.Join(home, "private/p.txt"), filepath.Join(home, "code/site/leak.txt")))
	cfg := e.newAgentConfig(testAgentA, home)
	cfg.ServeRoots = []string{filepath.Join(home, "code")}
	cfg.MaxBatchBytes = 1 << 20
	e.runAgent(cfg)
	settled := func(id string) *Served {
		eventually(t, func() bool { return e.item(id).FetchID == "" }, "transfer finished")
		return e.item(id)
	}
	create := func(path, as string) *Served {
		code, sr := e.serveCreate(url.Values{"as": {as}, "source": {"machine"}, "machine": {testAgentA}, "path": {path}, "slug": {""}, "public": {"1"}})
		require.Equal(t, http.StatusOK, code)
		return settled(sr.ID)
	}
	v := create("~/code/site", ServeAsWeb)
	require.Equal(t, ServeStatusReady, v.Status, v.Detail)
	assert.Equal(t, 2, v.Files, "no secrets, no symlinks")
	host := v.Slug + "." + testServeDomain
	assert.Equal(t, "v1", bodyOf(t, e.do(http.MethodGet, host, "/", nil, nil)))

	// refresh takes the new state; a failed refresh keeps the old content online
	writeTree(t, home, map[string]string{"code/site/index.html": "v2"})
	require.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/refresh", nil))
	settled(v.ID)
	assert.Equal(t, "v2", bodyOf(t, e.do(http.MethodGet, host, "/", nil, nil)))
	require.NoError(t, os.Rename(filepath.Join(home, "code/site"), filepath.Join(home, "code/moved")))
	require.Equal(t, http.StatusOK, e.act("/serve/"+v.ID+"/refresh", nil))
	assert.Equal(t, ErrMsgFetchMissing, settled(v.ID).Detail)
	assert.Equal(t, "v2", bodyOf(t, e.do(http.MethodGet, host, "/", nil, nil)))

	one := create(filepath.Join(home, "code/moved/js/a.js"), ServeAsFiles)
	assert.Equal(t, 1, one.Files)
	outside := create(filepath.Join(home, "private/p.txt"), ServeAsFiles)
	assert.Equal(t, ServeStatusFailed, outside.Status)
	assert.Equal(t, ErrMsgFetchOutside, outside.Detail)
	noindex := create("~/code/moved/js", ServeAsWeb)
	assert.Contains(t, noindex.Detail, ErrMsgServeNoIndex)
	assert.Len(t, contentDirs(t, e), 2)
}

func TestOpenServeSourceLocalRules(t *testing.T) {
	home := t.TempDir()
	writeTree(t, home, map[string]string{"code/a.txt": "a", "code/.ssh/id": "k", "code/x.pem": "k", "code/ID_RSA": "k", "code/empty/.env": "s", "other/o.txt": "o"})
	require.NoError(t, os.Symlink(filepath.Join(home, "other"), filepath.Join(home, "code/link")))
	require.NoError(t, os.Symlink(filepath.Join(home, "code/x.pem"), filepath.Join(home, "code/fine.txt")))
	cfg := &AgentConfig{home: home, MaxBatchBytes: 1 << 20}
	_, err := openServeSource(cfg, "~/code/a.txt")
	require.EqualError(t, err, ErrMsgFetchDisabled, "off unless this machine opts in")
	cfg.ServeRoots = []string{filepath.Join(home, "code")}
	for p, want := range map[string]string{
		"~/code/a.txt": "", "~/code": "", "~/code/../other/o.txt": ErrMsgFetchOutside, "~/code/link/o.txt": ErrMsgFetchOutside, "~/code/link": ErrMsgFetchOutside,
		"/etc/passwd": ErrMsgFetchOutside, "/nonexistent": ErrMsgFetchOutside, "~/code/nope": ErrMsgFetchMissing, "~/code/.ssh": ErrMsgFetchDenied, "~/code/.ssh/id": ErrMsgFetchDenied,
		"~/code/x.pem": ErrMsgFetchDenied, "~/code/ID_RSA": ErrMsgFetchDenied, "~/code/fine.txt": ErrMsgFetchDenied, "~/code/empty": ErrMsgServeEmpty, "code/a.txt": ErrMsgServePathAbs,
	} {
		src, err := openServeSource(cfg, p)
		if want == "" {
			require.NoError(t, err, p)
			assert.Equal(t, []string{"a.txt"}, src.files, p)
			src.close()
			continue
		}
		assert.EqualError(t, err, want, p)
	}
}

func TestAgentServeRefusesHostileTransfers(t *testing.T) {
	e := startServeRelay(t)
	_, sr := e.serveCreate(url.Values{"as": {"files"}, "source": {"machine"}, "machine": {testAgentA}, "path": {"/srv/x"}})
	fetch := e.item(sr.ID).FetchID
	send := func(agent, id string, hdrs ...tar.Header) int {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for i := range hdrs {
			hdrs[i].Mode = 0o644
			require.NoError(t, tw.WriteHeader(&hdrs[i]))
			_, _ = tw.Write(bytes.Repeat([]byte("x"), int(hdrs[i].Size)))
		}
		_ = tw.Close()
		return e.do(http.MethodPost, "", PathAgentServe+id, &buf, map[string]string{HeaderAuthorization: BearerPrefix + e.tokens[agent]}).StatusCode
	}
	good := tar.Header{Typeflag: tar.TypeReg, Name: "ok", Size: 1}
	for _, h := range []tar.Header{
		{Typeflag: tar.TypeReg, Name: "../../dropper.db", Size: 1}, {Typeflag: tar.TypeReg, Name: "/etc/x", Size: 1},
		{Typeflag: tar.TypeSymlink, Name: "l", Linkname: "/etc/passwd"}, {Typeflag: tar.TypeLink, Name: "l", Linkname: "ok"}, {Typeflag: tar.TypeDir, Name: "d/"},
	} {
		assert.Equal(t, http.StatusUnprocessableEntity, send(testAgentA, fetch, good, h), h.Name)
	}
	assert.Equal(t, http.StatusNotFound, send(testAgentB, fetch, good), "another machine cannot fill it")
	assert.Equal(t, http.StatusNotFound, send(testAgentA, "00", good))
	assert.Empty(t, contentDirs(t, e))
	assert.Equal(t, http.StatusOK, send(testAgentA, fetch, good))
	assert.Equal(t, http.StatusNotFound, send(testAgentA, fetch, good), "a transfer id works once")
}

func TestOldAgentRejectionEndsTheFetch(t *testing.T) {
	e := startServeRelay(t)
	_, sr := e.serveCreate(url.Values{"as": {"files"}, "source": {"machine"}, "machine": {testAgentA}, "path": {"/srv/x"}})
	body := `{"status":"rejected","detail":"` + ErrMsgAgentBadCommand + `"}`
	r := e.do(http.MethodPost, "", PathAgentAck+e.item(sr.ID).FetchID, strings.NewReader(body), map[string]string{HeaderAuthorization: BearerPrefix + e.tokens[testAgentA]})
	assert.Equal(t, http.StatusOK, r.StatusCode)
	v := e.item(sr.ID)
	assert.Equal(t, ServeStatusFailed, v.Status)
	assert.Equal(t, ErrMsgServeAgentOld, v.Detail)
	left, err := e.relay.store.PendingFetches(testAgentA)
	require.NoError(t, err)
	assert.Empty(t, left)
}

// --- lists and logs ---

func TestRemoveRevokedLinkAndDeletedBatch(t *testing.T) {
	e := startServeRelay(t)
	_, id := e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "gone-soon", "max_file_mib": "1", "max_files": "2"})
	assert.Equal(t, http.StatusConflict, e.act("/links/"+id+"/remove", nil), "an active link must be revoked first")
	assert.Equal(t, http.StatusSeeOther, e.act("/links/"+id+"/revoke", nil))
	_, page := e.get(RouteLinksPage, true)
	assert.Contains(t, page, "/links/"+id+"/remove")
	assert.Equal(t, http.StatusSeeOther, e.act("/links/"+id+"/remove", nil))
	_, page = e.get(RouteLinksPage, true)
	assert.NotContains(t, page, "gone-soon")

	// delivered batch: the agent still has to delete the files after the entry left the list
	ag := e.startAgent(testAgentA)
	_, up := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"f.txt", []byte("x")}})
	file := filepath.Join(ag.CodeRoot, up.Subdir, "f.txt")
	eventually(t, func() bool {
		b, err := e.relay.store.RecentBatches(testOwner, e.clock.Now().Add(-time.Hour))
		return err == nil && len(b) == 1 && b[0].Delivered == 1
	}, "delivered")
	ag.Stop()
	assert.Equal(t, http.StatusConflict, e.act("/batches/"+up.Batch+"/remove", nil), "live files must be deleted first")
	e.act("/batches/"+up.Batch+"/delete", nil)
	_, page = e.get(RouteRoot, true)
	assert.Contains(t, page, "/batches/"+up.Batch+"/remove")
	assert.Equal(t, http.StatusSeeOther, e.act("/batches/"+up.Batch+"/remove", nil))
	_, page = e.get(RouteRoot, true)
	assert.NotContains(t, page, up.Batch)
	_, err := os.Stat(file)
	require.NoError(t, err)
	e.runAgent(ag.Cfg)
	eventually(t, func() bool { _, err := os.Stat(file); return os.IsNotExist(err) }, "the pending delete still ran")
	eventually(t, func() bool {
		_ = e.relay.store.PurgeHidden()
		_, err := e.relay.store.GetBatch(up.Batch)
		return err != nil
	}, "rows are really gone")
}

func TestLogsPage(t *testing.T) {
	e := startServeRelay(t)
	v := e.serve(url.Values{"as": {"files"}, "public": {"1"}}, []servedPart{{"dl.bin", "x"}})
	e.do(http.MethodGet, "", RouteDownloadPrefix+v.Token+"/f/dl.bin", nil, nil)
	e.act("/serve/"+v.ID+"/stop", nil)
	_, all := e.get(RouteLogs, true)
	for _, a := range []string{AuditActionServeCreate, AuditActionServeContent, AuditActionDownload, AuditActionServeStop} {
		assert.Contains(t, all, ">"+a+"<")
	}
	_, dl := e.get(RouteLogs+"?filter=downloads", true)
	assert.Contains(t, dl, "dl.bin")
	assert.NotContains(t, dl, AuditActionServeStop)
	assert.Contains(t, all, `aria-current="page"`)
	assert.NotContains(t, all, v.Token, "the log never shows an address that opens something")
}

func TestStoreMigratesAndSweepsOrphans(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	st, err := OpenStore(path)
	require.NoError(t, err)
	_, err = st.db.Exec(`ALTER TABLE batches DROP COLUMN hidden; DROP TABLE served;`)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	st, err = OpenStore(path)
	require.NoError(t, err)
	defer func() { _ = st.Close() }()
	_, err = st.RecentBatches("x", time.Unix(0, 0))
	require.NoError(t, err)
	_, err = st.ListServed()
	require.NoError(t, err)

	e := startServeRelay(t)
	e.serve(url.Values{"as": {"files"}}, []servedPart{{"a", "a"}})
	keep := contentDirs(t, e)
	writeTree(t, e.relay.sitesDir(), map[string]string{strings.Repeat("0", 32) + "/x": "x", "notes/x": "x"})
	e.relay.sweepOrphanContent()
	assert.ElementsMatch(t, append(keep, "notes"), contentDirs(t, e), "only directories dropper names itself are swept")
}
