package dropper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/itsatony/go-version"
)

// Relay is the dropper relay server: owner UI, share pages and the agent API.
type Relay struct {
	cfg            *Config
	logger         *slog.Logger
	store          *Store
	spool          *Spool
	audit          *AuditLogger
	oidc           *OIDCAuth
	ts             *TemplateSet
	shareRL        *RateLimiter
	authRL         *RateLimiter
	agentRL        *RateLimiter
	router         *chi.Mux
	siteRouter     *chi.Mux
	tunnels        tunnels
	tunnelRT       *http.Transport
	previewProxy   *httputil.ReverseProxy
	previewRecheck time.Duration
	serveInflight  atomic.Int64
	srv            *http.Server
	now            func() time.Time
	workTick       time.Duration
	readTimeout    time.Duration
	uploadIdle     time.Duration
	uploadCeiling  time.Duration
	uploadHardMax  time.Duration

	msrv       *http.Server
	gate       spoolGate
	afterStage func() // test hook: runs after all parts are staged, before the commit
	authDenied atomic.Int64
	stopOnce   sync.Once
	stop       chan struct{}
	wg         sync.WaitGroup
}

// RelayOptions allows tests to inject collaborators.
type RelayOptions struct {
	OIDC     *OIDCAuth
	Now      func() time.Time
	WorkTick time.Duration
	// ReadTimeout, UploadIdle, UploadCeiling and PreviewRecheck override the defaults (tests).
	ReadTimeout, UploadIdle, UploadCeiling, UploadHardMax, PreviewRecheck time.Duration
}

// NewRelay wires the relay: state, spool, audit, templates, routes and middleware.
func NewRelay(cfg *Config, logger *slog.Logger, staticFS, templateFS fs.FS, opts RelayOptions) (*Relay, error) {
	rc := &cfg.Relay
	if err := ensureDir(rc.StateDir); err != nil {
		return nil, err
	}
	store, err := OpenStore(filepath.Join(rc.StateDir, DefaultDBFile))
	if err != nil {
		return nil, err
	}
	spool, err := NewSpool(rc.SpoolDir)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	audit, err := NewAuditLogger(rc.AuditLogPath, logger)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("%s: %w", ErrMsgAuditInit, err)
	}
	ts, err := NewTemplateSet(templateFS)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	rl := &Relay{
		cfg: cfg, logger: logger, store: store, spool: spool, audit: audit, ts: ts,
		oidc:    opts.OIDC,
		shareRL: NewRateLimiter(rc.RateLimitShare, RateLimitWindow),
		authRL:  NewRateLimiter(RateLimitAuth, RateLimitWindow),
		agentRL: NewRateLimiter(RateLimitAgentFail, RateLimitWindow),
		now:     opts.Now, workTick: opts.WorkTick, stop: make(chan struct{}),
	}
	if rl.now == nil {
		rl.now = time.Now
	}
	rl.readTimeout, rl.uploadIdle, rl.uploadCeiling = opts.ReadTimeout, opts.UploadIdle, opts.UploadCeiling
	rl.uploadHardMax = opts.UploadHardMax
	if rl.uploadHardMax <= 0 {
		rl.uploadHardMax = cfg.Relay.uploadHardMax
	}
	if rl.readTimeout <= 0 {
		rl.readTimeout = RequestReadTimeout
	}
	if rl.uploadIdle <= 0 {
		rl.uploadIdle = UploadIdleTimeout
	}
	if rl.uploadCeiling <= 0 {
		rl.uploadCeiling = UploadCeilingMin
	}
	if rl.workTick <= 0 {
		rl.workTick = WorkPollTick
	}
	if rl.oidc == nil {
		rl.oidc = NewOIDCAuth(rc.OIDC, nil)
	}
	rl.tunnelRT = rl.newTunnelTransport()
	rl.previewProxy = rl.newPreviewProxy()
	rl.previewRecheck = opts.PreviewRecheck
	if rl.previewRecheck <= 0 {
		rl.previewRecheck = PreviewRecheck
	}
	if err := ensureDir(rl.sitesDir()); err != nil {
		_ = store.Close()
		return nil, err
	}
	rl.sweepOrphanSpool()
	rl.sweepOrphanContent()
	if err := rl.buildRouter(staticFS); err != nil {
		_ = store.Close()
		return nil, err
	}
	rl.srv = &http.Server{
		Addr:              net.JoinHostPort(rc.ListenAddr, strconv.Itoa(rc.ListenPort)),
		Handler:           rl.Router(),
		ReadHeaderTimeout: DefaultReadHeaderTimeout,
		IdleTimeout:       DefaultIdleTimeout,
	}
	setMetricsRelay(rl)
	return rl, nil
}

func (rl *Relay) buildRouter(staticFS fs.FS) error {
	site := chi.NewRouter()
	site.Use(rl.readDeadlines)
	site.Use(chiMiddleware.Recoverer)
	site.Use(trustedRealIP(rl.cfg.Relay.trustedNets))
	site.Use(MetricsMiddleware)
	site.Use(siteHeaders)
	site.Use(requestLoggingMiddleware(nil, rl.logger))
	site.HandleFunc(RouteSiteAll, rl.handleSite)
	rl.siteRouter = site

	r := chi.NewRouter()
	r.Use(rl.readDeadlines)
	r.Use(chiMiddleware.Recoverer)
	r.Use(chiMiddleware.RequestID)
	r.Use(trustedRealIP(rl.cfg.Relay.trustedNets))
	r.Use(MetricsMiddleware)
	r.Use(securityHeadersMiddleware)
	r.Use(requestLoggingMiddleware(rl.cfg.Relay.Logging.NoLogPaths, rl.logger))
	r.Use(CSRFMiddleware(rl.logger))

	r.Get(RouteHealthz, rl.handleHealthz)
	r.Handle(RouteVersion, version.Handler())
	r.Get(RouteTLSAsk, rl.handleTLSAsk)
	r.Get(RouteFavicon, rl.handleFavicon)
	if staticFS != nil {
		sub, err := fs.Sub(staticFS, StaticFSPrefix)
		if err != nil {
			return fmt.Errorf("%s: %w", ErrMsgStaticFSSub, err)
		}
		r.Get(RouteManifest, staticFile(staticFS, StaticManifest, ContentTypeManifest))
		r.Get(RouteServiceWorker, staticFile(staticFS, StaticServiceWorker, ContentTypeJavaScript))
		r.Handle(RouteStatic, http.StripPrefix(StaticURLPrefix, http.FileServer(noListFS{http.FS(sub)})))
	}

	// OIDC flow (public).
	r.Get(RouteLogin, rl.handleLogin)
	r.Get(RouteOIDCCallback, rl.handleOIDCCallback)

	// Owner routes (session cookie).
	r.Group(func(r chi.Router) {
		r.Use(rl.ownerAuth)
		r.Get(RouteRoot, rl.ownerPageHandler(PageOwner))
		r.Post(RouteLogout, rl.handleLogout)
		r.Post(RouteUploads, rl.handleOwnerUpload)
		r.Post(RouteBatchDelete, rl.handleBatchDelete)
		r.Post(RouteLinks, rl.handleLinkCreate)
		r.Post(RouteLinkRevoke, rl.handleLinkRevoke)
		r.Post(RouteLinkRemove, rl.handleLinkRemove)
		r.Post(RouteBatchRemove, rl.handleBatchRemove)
		r.Get(RouteLinksPage, rl.ownerPageHandler(PageLinks))
		r.Get(RouteLogs, rl.handleLogsPage)
		r.Get(RouteServe, rl.ownerPageHandler(PageServe))
		r.Post(RouteServe, rl.handleServeCreate)
		r.Post(RouteServeFiles, rl.handleServeFiles)
		r.Post(RouteServeUpdate, rl.handleServeUpdate)
		r.Post(RouteServeRefresh, rl.handleServeRefresh)
		r.Post(RouteServeStop, rl.handleServeStop)
		r.Post(RouteServeRemove, rl.handleServeRemove)
		r.Get(RouteServeOpen, rl.handleServeOpen)
		r.Post(RoutePreviews, rl.handlePreviewCreate)
		r.Get(RouteFiles, rl.handleFilesPage)
		r.Get(RouteFilesDownload, rl.handleFilesDownload)
		r.Get(RouteMachines, rl.handleMachinesPage)
		r.Post(RouteMachineAction, rl.handleMachineAction)
		r.Get(RouteClipboard, rl.ownerPageHandler(PageClipboard))
		r.Post(RouteClipboard, rl.handleClipAdd)
		r.Post(RouteClipRemove, rl.handleClipRemove)
	})

	// Download pages (public items for everyone, private ones for the owner).
	for route, h := range map[string]http.HandlerFunc{RouteDownload: rl.handleDownloadPage,
		RouteDownloadFile: rl.handleDownloadFile, RouteDownloadZip: rl.handleDownloadZip} {
		r.Get(route, h)
		r.Head(route, h)
	}

	// Share routes (token only, anonymous).
	r.Get(RouteShare, rl.handleSharePage)
	r.Post(RouteShare, rl.handleShareSubmit)

	// Agent API (per-agent bearer).
	r.Route(RouteAgentPrefix, func(r chi.Router) {
		r.Use(rl.agentAuth)
		r.Get(RouteAgentWork, rl.handleAgentWork)
		r.Get(RouteAgentBlob, rl.handleAgentBlob)
		r.Post(RouteAgentAck, rl.handleAgentAck)
		r.Post(RouteAgentHeartbeat, rl.handleAgentHeartbeat)
		r.Post(RouteAgentServe, rl.handleAgentServe)
		r.Get(RouteAgentTunnel, rl.handleAgentTunnel)
	})
	rl.router = r
	return nil
}

// metricsMux serves /metrics only; it is bound to a separate (loopback) listener.
func (rl *Relay) metricsMux() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(RouteMetrics, MetricsHandler())
	return mux
}

// Router returns the complete handler: the app plus the website hosts.
func (rl *Relay) Router() http.Handler { return http.HandlerFunc(rl.dispatch) }

// handleFavicon answers browsers that ask for /favicon.ico without reading the page.
func (rl *Relay) handleFavicon(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/"+FaviconFile, http.StatusFound)
}

// Store returns the state store (for tests).
func (rl *Relay) Store() *Store { return rl.store }

// Start runs the purge loop and serves HTTP until stopped.
func (rl *Relay) Start() error {
	rl.wg.Add(1)
	go rl.purgeLoop()
	if addr := rl.cfg.Relay.MetricsListen; addr != "" {
		rl.msrv = &http.Server{Addr: addr, Handler: rl.metricsMux(), ReadHeaderTimeout: DefaultReadHeaderTimeout}
		go func() {
			if err := rl.msrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				rl.logger.Error(ErrMsgServerStart, LogFieldError, err)
			}
		}()
	}
	rl.logger.Info(LogMsgServerListening, LogFieldAddr, rl.srv.Addr)
	if err := rl.srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// StartBackground runs only the purge loop (tests that use httptest).
func (rl *Relay) StartBackground() {
	rl.wg.Add(1)
	go rl.purgeLoop()
}

// Shutdown stops background work, drains HTTP and closes state.
func (rl *Relay) Shutdown(ctx context.Context) error {
	rl.logger.Info(LogMsgShutdownStarted)
	rl.stopOnce.Do(func() { close(rl.stop) })
	rl.tunnels.closeAll()
	err := rl.srv.Shutdown(ctx)
	if rl.msrv != nil {
		_ = rl.msrv.Shutdown(ctx)
	}
	rl.wg.Wait()
	if cerr := rl.audit.Close(); cerr != nil {
		rl.logger.Error(ErrMsgAuditClose, LogFieldError, cerr)
	}
	_ = rl.store.Close()
	setMetricsRelay(nil)
	return err
}

func ensureDir(dir string) error {
	return os.MkdirAll(dir, DirPermissions)
}

// purgeLoop expires undelivered spool entries older than spool_ttl.
func (rl *Relay) purgeLoop() {
	defer rl.wg.Done()
	t := time.NewTicker(PurgeInterval)
	defer t.Stop()
	for {
		rl.purgeOnce()
		select {
		case <-rl.stop:
			return
		case <-t.C:
		}
	}
}

func (rl *Relay) purgeOnce() {
	rl.expireServed()
	if err := rl.store.PurgeClips(rl.now()); err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
	}
	if err := rl.store.PurgeHidden(); err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
	}
	if err := rl.store.PruneSessions(rl.now()); err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
	}
	files, err := rl.store.ExpiredSpool(rl.now(), rl.cfg.Relay.SpoolTTLDuration())
	if err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
		return
	}
	for _, f := range files {
		rl.spool.Remove(f.SpoolPath)
		rl.gate.release(0)
		size := f.Size
		rl.audit.Log(AuditEntry{Action: AuditActionSpoolPurge, Path: f.Name, FileSize: &size, BatchID: f.BatchID, Success: true})
		rl.logger.Info(LogMsgSpoolPurged, LogFieldFileID, f.ID, LogFieldBatch, f.BatchID)
	}
}

// --- middleware ---

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set(HeaderXContentTypeOpts, ValueNoSniff)
		h.Set(HeaderXFrameOptions, ValueFrameDeny)
		h.Set(HeaderCSP, ValueCSPDefault)
		h.Set(HeaderReferrerPolicy, ValueReferrerPolicy)
		h.Set(HeaderPermissionsPolicy, ValuePermissionsPolicy)
		h.Set(HeaderXPermittedCDP, ValueXPermittedCDP)
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.statusCode = code
	sr.ResponseWriter.WriteHeader(code)
}

// Unwrap supports http.ResponseController (Flusher etc.).
func (sr *statusRecorder) Unwrap() http.ResponseWriter { return sr.ResponseWriter }

// requestLoggingMiddleware logs method, ROUTE PATTERN (never the raw path: share tokens
// live in /s/{token}), status and duration.
func requestLoggingMiddleware(noLogPaths []string, logger *slog.Logger) func(http.Handler) http.Handler {
	skip := make(map[string]bool, len(noLogPaths))
	for _, p := range noLogPaths {
		skip[p] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if skip[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
			next.ServeHTTP(rec, r)
			pattern := MetricRouteUnknown
			if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePattern() != "" {
				pattern = rctx.RoutePattern()
			}
			logger.Info(LogMsgRequestCompleted,
				LogFieldMethod, r.Method, LogFieldURLPath, pattern,
				LogFieldStatus, rec.statusCode, LogFieldDuration, time.Since(start).Milliseconds())
		})
	}
}

// trustedRealIP replaces r.RemoteAddr by X-Real-IP, but ONLY when the socket peer is in a
// trusted proxy network. Everyone else is identified by the socket peer, so a spoofed
// header cannot dodge per-IP rate limits. True-Client-IP and X-Forwarded-For are ignored.
func trustedRealIP(nets []*net.IPNet) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			peer := net.ParseIP(clientIP(r))
			if peer != nil {
				for _, n := range nets {
					if n.Contains(peer) {
						if ip := net.ParseIP(strings.TrimSpace(r.Header.Get(HeaderXRealIP))); ip != nil {
							r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
						}
						break
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// clientIP returns the host part of RemoteAddr (set by trustedRealIP behind a proxy).
func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (rl *Relay) handleHealthz(w http.ResponseWriter, r *http.Request) {
	status := HealthStatusOK
	code := http.StatusOK
	if err := rl.store.Ping(r.Context()); err != nil {
		status, code = HealthStatusDegraded, http.StatusServiceUnavailable
	}
	RespondJSON(w, code, map[string]string{"status": status})
}

// ReopenAudit reopens the audit log (SIGHUP, logrotate-friendly).
func (rl *Relay) ReopenAudit() error { return rl.audit.Reopen() }

var spoolNameRE = regexp.MustCompile(`^[0-9a-f]{32}\.age$`)

// sweepOrphanSpool removes (only files named like spool entries) spool files no store row references (crash leftovers).
// It runs before the server accepts traffic, so no upload is in flight.
func (rl *Relay) sweepOrphanSpool() {
	refs, err := rl.store.SpoolRefs()
	if err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
		return
	}
	entries, err := os.ReadDir(rl.spool.Dir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && spoolNameRE.MatchString(e.Name()) && !refs[e.Name()] {
			rl.spool.Remove(e.Name())
			rl.audit.Log(AuditEntry{Action: AuditActionSpoolPurge, Path: e.Name(), Error: ErrMsgOrphanSpool, Success: true})
		}
	}
}

// spoolFull reports whether the spool reached max_spool_bytes or the disk is nearly full.
func (rl *Relay) spoolFull() bool {
	if bytes, _, err := rl.store.SpoolStats(rl.now()); err == nil && bytes >= rl.cfg.Relay.MaxSpoolBytes {
		return true
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(rl.spool.Dir(), &st); err == nil && st.Bavail*uint64(st.Bsize) < MinFreeSpoolBytes {
		return true
	}
	return false
}

func (rl *Relay) respondSpoolFull(w http.ResponseWriter) {
	RespondError(w, http.StatusInsufficientStorage, ErrCodeInternal, ErrMsgSpoolFull)
}

// idleBody extends the read deadline on every Read (idle cut-off) but never beyond an
// absolute per-request ceiling, so a slow drip cannot hold a connection forever.
type idleBody struct {
	rc       *http.ResponseController
	body     io.ReadCloser
	idle     time.Duration
	absolute time.Time
}

func (b *idleBody) Read(p []byte) (int, error) {
	d := time.Now().Add(b.idle)
	if d.After(b.absolute) {
		d = b.absolute
	}
	_ = b.rc.SetReadDeadline(d)
	n, err := b.body.Read(p)
	if errors.Is(err, io.EOF) {
		// body complete: the rest of the handler must not be cut off by a stale deadline.
		// On any OTHER error the (expired) deadline stays, so the server's post-handler
		// body discard cannot block on a stalled client.
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (b *idleBody) Close() error { return b.body.Close() }

// absoluteUploadDeadline is the absolute time allowed for an upload body: at least the
// minimum ceiling, or the declared size at a floor of 50 KiB/s, but NEVER more than the hard
// maximum. The declared length is client-controlled, so it is clamped to maxBody before use
// and the arithmetic is done in seconds (no Duration overflow).
func (rl *Relay) absoluteUploadDeadline(r *http.Request, maxBody int64) time.Time {
	total := rl.uploadCeiling
	if n := min(r.ContentLength, maxBody); n > 0 {
		secs := n / UploadMinRate
		if hard := int64(rl.uploadHardMax / time.Second); secs > hard {
			secs = hard
		}
		if need := time.Duration(secs) * time.Second; need > total {
			total = need
		}
	}
	if total > rl.uploadHardMax {
		total = rl.uploadHardMax
	}
	return time.Now().Add(total)
}

// isUploadRequest reports the requests whose body may be large and slow.
func isUploadRequest(r *http.Request) bool {
	p := r.URL.Path
	return r.Method == http.MethodPost && (p == RouteUploads || strings.HasPrefix(p, RouteSharePrefix) || strings.HasPrefix(p, PathAgentServe) ||
		(strings.HasPrefix(p, RouteServePrefix) && strings.HasSuffix(p, RouteServeFilesTail)))
}

// readDeadlines bounds how long a client may take to deliver a request. Uploads get a
// per-read idle deadline plus an absolute ceiling; every other request with a body,
// including every /agent/v1 request before authentication, gets a fixed deadline.
func (rl *Relay) readDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		switch {
		case isUploadRequest(r):
			// until the handler reads the body, the fixed deadline applies (e.g. a refused request)
			_ = rc.SetReadDeadline(time.Now().Add(rl.readTimeout))
			maxBody := rl.cfg.Relay.MaxBatchBytes
			if r.ContentLength > maxBody { // the declared size alone is already too large
				w.Header().Set("Connection", "close")
				RespondError(w, http.StatusRequestEntityTooLarge, ErrCodeTooLarge, ErrMsgRequestTooLarge)
				return
			}
			absolute := rl.absoluteUploadDeadline(r, maxBody)
			if strings.HasPrefix(r.URL.Path, PathAgentServe) {
				absolute = time.Now().Add(rl.uploadHardMax) // an agent streams a folder without declaring its size
			}
			r.Body = &idleBody{rc: rc, body: r.Body, idle: rl.uploadIdle, absolute: absolute}
		case r.Body == http.NoBody:
			// Nothing left to read. A deadline passing during a long response would cancel the
			// context of this request AND of later ones on the same (proxy-pooled) connection.
			_ = rc.SetReadDeadline(time.Time{})
		default:
			_ = rc.SetReadDeadline(time.Now().Add(rl.readTimeout))
		}
		next.ServeHTTP(w, r)
	})
}

// noListFS serves files but never a directory listing.
type noListFS struct{ fs http.FileSystem }

func (n noListFS) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || st.IsDir() {
		_ = f.Close()
		return nil, os.ErrNotExist
	}
	return f, nil
}

// ErrSpoolFull aborts a streaming write that would exceed max_spool_bytes or the disk floor.
var ErrSpoolFull = errors.New(ErrMsgSpoolFull)

// spoolGate enforces max_spool_bytes and the free-disk floor WHILE bytes stream in, so
// parallel uploads cannot each pass a pre-check and overshoot. inflight counts bytes of
// files being written; the stored base is re-read from the store whenever a file was
// committed or removed (gen changed). Counting is conservative (bytes may be counted in
// both inflight and the base for a moment).
type spoolGate struct {
	mu       sync.Mutex
	inflight int64
	gen      uint64
	base     int64
	baseGen  uint64
	haveBase bool
}

func (g *spoolGate) reserve(rl *Relay, n int64) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.haveBase || g.baseGen != g.gen {
		bytes, _, err := rl.store.SpoolStats(rl.now())
		if err != nil {
			return err
		}
		g.base, g.baseGen, g.haveBase = bytes, g.gen, true
	}
	if g.base+g.inflight+n > rl.cfg.Relay.MaxSpoolBytes {
		return ErrSpoolFull
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(rl.spool.Dir(), &st); err == nil && int64(st.Bavail*uint64(st.Bsize))-g.inflight-n < int64(MinFreeSpoolBytes) {
		return ErrSpoolFull
	}
	g.inflight += n
	return nil
}

// release returns reserved bytes and invalidates the cached base (a commit or failure happened).
func (g *spoolGate) release(n int64) {
	g.mu.Lock()
	g.inflight -= n
	g.gen++
	g.mu.Unlock()
}

// gatedReader reserves ciphertext-sized bytes (plaintext plus an encryption overhead
// margin) for every chunk it hands to the spool writer.
type gatedReader struct {
	rl       *Relay
	r        io.Reader
	reserved int64
	done     bool
}

func (g *spoolGate) reader(rl *Relay, r io.Reader) *gatedReader { return &gatedReader{rl: rl, r: r} }

func (gr *gatedReader) Read(p []byte) (int, error) {
	n, err := gr.r.Read(p)
	if n > 0 {
		cost := int64(n) + int64(n)/SpoolOverheadDivisor
		if gr.reserved == 0 {
			cost += SpoolHeaderMargin
		}
		if rerr := gr.rl.gate.reserve(gr.rl, cost); rerr != nil {
			return 0, rerr
		}
		gr.reserved += cost
	}
	return n, err
}

// finish releases the reservation once the file is committed to (or removed from) the
// store. It is idempotent.
func (gr *gatedReader) finish() {
	if gr.done {
		return
	}
	gr.done = true
	gr.rl.gate.release(gr.reserved)
}
