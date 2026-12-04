package dropper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/stretchr/testify/require"

	dropperroot "github.com/vAudience/dropper"
)

const (
	testOwner      = "owner@example.com"
	testRole       = "dropper-owner"
	testAgentA     = "alpha"
	testAgentB     = "bravo"
	testSessKey    = "0123456789abcdef0123456789abcdef-test-session-key"
	testPoll       = 20 * time.Millisecond
	testEventually = 10 * time.Second
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// testClock is a controllable clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// mintValid creates a server-side session record and returns its signed cookie value.
func (e *testEnv) mintValid(email string) string {
	sid, err := RandomHex(RandomIDBytes)
	require.NoError(e.t, err)
	require.NoError(e.t, e.relay.Store().CreateSession(sid, email, e.clock.Now(), e.clock.Now().Add(SessionMaxAge)))
	v, err := MintSession(e.cfg.Relay.SessionKeyBytes(), email, sid, e.clock.Now())
	require.NoError(e.t, err)
	return v
}

func (e *testEnv) refreshSession() {
	e.cookie.Value = e.mintValid(testOwner)
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// testEnv is a running relay plus its identities.
type testEnv struct {
	t        *testing.T
	relay    *Relay
	srv      *httptest.Server
	cfg      *Config
	logs     *syncBuffer
	clock    *testClock
	stateDir string
	ids      map[string]*age.X25519Identity // agent name -> identity
	tokens   map[string]string              // agent name -> bearer token
	textID   *age.X25519Identity
	cookie   *http.Cookie
}

// newTestRelay builds a relay (OIDC bypassed by a minted session) behind httptest.
func newTestRelay(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{t: t, logs: &syncBuffer{}, clock: &testClock{t: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)},
		ids: map[string]*age.X25519Identity{}, tokens: map[string]string{}, stateDir: t.TempDir()}
	var err error
	env.textID, err = age.GenerateX25519Identity()
	require.NoError(t, err)
	rc := RelayConfig{
		ListenPort: 1, MaxUploadDuration: "2h", ListenAddr: "127.0.0.1", MaxSpoolBytes: 1 << 30, MaxPartsPerRequest: 200, PublicURL: "https://drop.example.test", StateDir: env.stateDir,
		MaxUploadBytes: 8 << 20, MaxBatchBytes: 64 << 20, DeleteWindow: "24h", SpoolTTL: "168h",
		RateLimitShare: 1000, SessionKey: testSessKey, CookieSecure: false,
		TextRecipient: env.textID.Recipient().String(),
		OIDC: OIDCConfig{IssuerURL: "http://127.0.0.1:1", ClientID: "dropper", ClientSecret: "s3cret",
			RedirectURL: "http://127.0.0.1:1/oidc/callback", OwnerEmail: testOwner, OwnerSub: "user-1", RequiredRealmRole: testRole},
		Logging: LoggingConfig{Level: "debug", Format: "json", Output: "stdout"},
	}
	for _, name := range []string{testAgentA, testAgentB} {
		id, err := age.GenerateX25519Identity()
		require.NoError(t, err)
		env.ids[name] = id
		env.tokens[name] = "token-for-" + name
		rc.Agents = append(rc.Agents, AgentEntry{Name: name, TokenSHA256: HashToken(env.tokens[name]), Recipient: id.Recipient().String()})
	}
	env.cfg = &Config{Relay: rc}
	require.NoError(t, env.cfg.Relay.resolve())
	return env
}

// start wires the relay; tweak may adjust the config before NewRelay.
func (e *testEnv) start(opts RelayOptions) {
	e.t.Helper()
	logger := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	opts.Now = e.clock.Now
	opts.WorkTick = testPoll
	rl, err := NewRelay(e.cfg, logger, dropperroot.StaticFS, dropperroot.TemplateFS, opts)
	require.NoError(e.t, err)
	e.relay = rl
	e.srv = httptest.NewServer(rl.Router())
	e.cookie = &http.Cookie{Name: SessionCookieName, Value: e.mintValid(testOwner)}
	e.t.Cleanup(func() {
		e.srv.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rl.Shutdown(ctx)
	})
}

// uploadFile is one part of a multipart upload.
type uploadFile struct {
	Name    string
	Content []byte
}

func multipartBody(t *testing.T, files []uploadFile) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, f := range files {
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, FormFieldFiles, f.Name))
		h.Set("Content-Type", "application/octet-stream")
		p, err := mw.CreatePart(h)
		require.NoError(t, err)
		_, err = p.Write(f.Content)
		require.NoError(t, err)
	}
	require.NoError(t, mw.Close())
	return &buf, mw.FormDataContentType()
}

// ownerUpload POSTs files to /uploads as the owner and decodes the JSON response.
func (e *testEnv) ownerUpload(target, root string, files []uploadFile) (int, UploadResponse) {
	e.t.Helper()
	body, ct := multipartBody(e.t, files)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteUploads+"?target="+target+"&root="+root, body)
	require.NoError(e.t, err)
	req.Header.Set(HeaderContentType, ct)
	req.Header.Set(HeaderAccept, ContentTypeJSON)
	req.AddCookie(e.cookie)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	var ur UploadResponse
	_ = json.NewDecoder(resp.Body).Decode(&ur)
	return resp.StatusCode, ur
}

// ownerPost POSTs a form as the owner without following redirects.
func (e *testEnv) ownerPost(path string, form map[string]string) (int, string) {
	e.t.Helper()
	vals := make([]string, 0, len(form))
	for k, v := range form {
		vals = append(vals, k+"="+urlQueryEscape(v))
	}
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(strings.Join(vals, "&")))
	require.NoError(e.t, err)
	req.Header.Set(HeaderContentType, ContentTypeForm)
	req.AddCookie(e.cookie)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func urlQueryEscape(s string) string {
	return strings.NewReplacer("%", "%25", "&", "%26", "=", "%3D", "+", "%2B", " ", "+", "\n", "%0A").Replace(s)
}

// createLink creates a link through the owner form and returns its token and id.
func (e *testEnv) createLink(form map[string]string) (token, id string) {
	e.t.Helper()
	code, body := e.ownerPost(RouteLinks, form)
	require.Equal(e.t, http.StatusOK, code, body)
	i := strings.Index(body, RouteSharePrefix)
	require.GreaterOrEqual(e.t, i, 0, "new link URL missing from page")
	rest := body[i+len(RouteSharePrefix):]
	token = rest[:strings.IndexAny(rest, `"<& `)]
	link, err := e.relay.Store().LinkByTokenHash(HashToken(token))
	require.NoError(e.t, err)
	return token, link.ID
}

// shareUpload POSTs files to a share link anonymously.
func (e *testEnv) shareUpload(token string, files []uploadFile) (int, UploadResponse) {
	e.t.Helper()
	body, ct := multipartBody(e.t, files)
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteSharePrefix+token, body)
	require.NoError(e.t, err)
	req.Header.Set(HeaderContentType, ct)
	req.Header.Set(HeaderAccept, ContentTypeJSON)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	var ur UploadResponse
	_ = json.NewDecoder(resp.Body).Decode(&ur)
	return resp.StatusCode, ur
}

func (e *testEnv) shareText(token, text string) int {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteSharePrefix+token, strings.NewReader("text="+urlQueryEscape(text)))
	require.NoError(e.t, err)
	req.Header.Set(HeaderContentType, ContentTypeForm)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (e *testEnv) get(path string, cookie bool) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	require.NoError(e.t, err)
	if cookie {
		req.AddCookie(e.cookie)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// testAgent is a running agent in temp dirs.
type testAgent struct {
	Name     string
	CodeRoot string
	TmpRoot  string
	Cfg      *AgentConfig
	cancel   context.CancelFunc
	done     chan struct{}
	agent    *Agent
}

func (e *testEnv) newAgentConfig(name string, dir string) *AgentConfig {
	e.t.Helper()
	cfg := &AgentConfig{
		RelayURL: e.srv.URL, AgentName: name,
		AllowedRoots: map[string]string{RootKeyCode: filepath.Join(dir, "code-uploads"), RootKeyTmp: filepath.Join(dir, "tmp-uploads")},
		ManifestPath: filepath.Join(dir, "state", "manifest.jsonl"),
		token:        e.tokens[name], identity: e.ids[name], home: dir,
	}
	return cfg
}

// startAgent starts an agent for name in a fresh temp dir.
func (e *testEnv) startAgent(name string) *testAgent {
	e.t.Helper()
	dir := e.t.TempDir()
	cfg := e.newAgentConfig(name, dir)
	return e.runAgent(cfg)
}

func (e *testEnv) runAgent(cfg *AgentConfig) *testAgent {
	e.t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := NewAgent(cfg, logger, AgentOptions{Wait: 200 * time.Millisecond, BackoffMin: 10 * time.Millisecond, BackoffMax: 50 * time.Millisecond})
	require.NoError(e.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ta := &testAgent{Name: cfg.AgentName, CodeRoot: cfg.AllowedRoots[RootKeyCode], TmpRoot: cfg.AllowedRoots[RootKeyTmp], Cfg: cfg, cancel: cancel, done: make(chan struct{}), agent: a}
	go func() { defer close(ta.done); _ = a.Run(ctx) }()
	e.t.Cleanup(ta.Stop)
	return ta
}

// Stop stops the agent and waits for it.
func (a *testAgent) Stop() {
	a.cancel()
	<-a.done
	_ = a.agent.Close()
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func eventually(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(testEventually)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", msg)
}

func fileSHA(t *testing.T, path string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return sha(b), true
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range es {
		if strings.HasPrefix(e.Name(), TempFilePrefix) {
			continue // in-flight temp file of the agent
		}
		out = append(out, e.Name())
	}
	return out
}

// startMetrics serves the relay's metrics handler on a throwaway listener and returns its URL.
func startMetrics(t *testing.T, e *testEnv) string {
	t.Helper()
	ms := httptest.NewServer(e.relay.metricsMux())
	t.Cleanup(ms.Close)
	return ms.URL
}
