package dropper

import (
	"archive/zip"
	"html"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const purposeSiteTicket, purposeSiteCookie = "site-ticket", "site-cookie"

// siteGrant lets the owner's browser open one private website. A website runs on its own
// host, so it never sees the owner's session cookie. The grant names the session it came
// from and ends with it: logout closes private websites too. (The session id alone opens
// nothing; the session cookie is signed for its own purpose.)
type siteGrant struct {
	ID        string `json:"s"`
	SID       string `json:"i"`
	ExpiresAt int64  `json:"x"`
}

// hostName returns the lower-case request host without its port.
func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// siteSlug returns the subdomain when host is a website host.
func (rl *Relay) siteSlug(host string) (string, bool) {
	slug, ok := strings.CutSuffix(hostName(host), "."+rl.cfg.Relay.ServeDomain)
	return slug, ok && slug != ""
}

// dispatch sends website hosts to the site router and everything else to the app. App
// routes (login, owner pages, agent API) therefore do not exist on website hosts.
func (rl *Relay) dispatch(w http.ResponseWriter, r *http.Request) {
	if _, ok := rl.siteSlug(r.Host); ok {
		rl.siteRouter.ServeHTTP(w, r)
		return
	}
	rl.router.ServeHTTP(w, r)
}

func siteHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set(HeaderXContentTypeOpts, ValueNoSniff)
		h.Set(HeaderRobots, ValueRobotsNone)
		h.Set(HeaderReferrerPolicy, ValueSiteReferrer)
		h.Set(HeaderCacheControl, ValueNoCache)
		next.ServeHTTP(w, r)
	})
}

// siteMessage is a tiny self-contained page (website hosts have no dropper assets).
func (rl *Relay) siteMessage(w http.ResponseWriter, status int, msg string) {
	w.Header().Set(HeaderContentType, ContentTypeHTML)
	w.Header().Set(HeaderCacheControl, ValueNoStore)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>dropper</title>`+
		`<body style="font:16px system-ui;background:#11151d;color:#e8eaee;display:grid;place-items:center;min-height:90vh"><p>`+
		html.EscapeString(msg)+` <a style="color:#ff7a4d" href="`+html.EscapeString(rl.cfg.Relay.PublicURL+RouteServe)+`">dropper</a></p>`)
}

func (rl *Relay) handleSite(w http.ResponseWriter, r *http.Request) {
	slug, _ := rl.siteSlug(r.Host)
	v, err := rl.store.ServedBySlug(slug)
	preview := err == nil && v.Preview()
	if !preview && r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set(HeaderAllow, http.MethodGet+", "+http.MethodHead)
		rl.siteMessage(w, http.StatusMethodNotAllowed, ErrMsgMethod)
		return
	}
	if err != nil || !v.Openable(rl.now()) {
		rl.siteMessage(w, http.StatusNotFound, ErrMsgServeGone)
		return
	}
	if r.URL.Path == SiteEnterPath {
		rl.enterSite(w, r, v)
		return
	}
	if preview {
		rl.servePreview(w, r, v)
		return
	}
	if !v.Public && !rl.siteAllowed(r, v) {
		rl.siteMessage(w, http.StatusForbidden, ErrMsgServePrivate)
		return
	}
	root, err := os.OpenRoot(filepath.Join(rl.sitesDir(), v.ContentDir))
	if err != nil {
		rl.siteMessage(w, http.StatusNotFound, ErrMsgServeGone)
		return
	}
	defer func() { _ = root.Close() }()
	rl.serveSiteFile(w, r, v, root)
}

func (rl *Relay) siteCookieName() string {
	if rl.cfg.Relay.CookieSecure {
		return CookieHostPrefix + SiteCookieName
	}
	return SiteCookieName
}

func (rl *Relay) siteAllowed(r *http.Request, v *Served) bool {
	c, err := r.Cookie(rl.siteCookieName())
	if err != nil {
		return false
	}
	_, ok := rl.validGrant(purposeSiteCookie, c.Value, v)
	return ok
}

func (rl *Relay) validGrant(purpose, value string, v *Served) (g siteGrant, ok bool) {
	ok = VerifyValue(rl.cfg.Relay.SessionKeyBytes(), purpose, value, &g) == nil && g.ID == v.ID && rl.now().Unix() < g.ExpiresAt &&
		rl.store.SessionValid(g.SID, rl.cfg.Relay.OIDC.OwnerEmail, rl.now())
	return g, ok
}

// enterSite swaps a one-minute ticket for a cookie on the website's own host.
func (rl *Relay) enterSite(w http.ResponseWriter, r *http.Request, v *Served) {
	g, ok := rl.validGrant(purposeSiteTicket, r.URL.Query().Get(QueryParamTicket), v)
	if !ok {
		rl.siteMessage(w, http.StatusForbidden, ErrMsgServePrivate)
		return
	}
	val, err := SignValue(rl.cfg.Relay.SessionKeyBytes(), purposeSiteCookie, siteGrant{ID: v.ID, SID: g.SID, ExpiresAt: rl.now().Add(SiteCookieMaxAge).Unix()})
	if err != nil {
		rl.siteMessage(w, http.StatusInternalServerError, ErrMsgInternal)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: rl.siteCookieName(), Value: val, Path: CookiePath, MaxAge: int(SiteCookieMaxAge.Seconds()), //nolint:gosec // Secure follows config
		HttpOnly: true, Secure: rl.cfg.Relay.CookieSecure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, RouteRoot, http.StatusSeeOther)
}

// handleServeOpen sends the signed-in owner to an item, private or not.
func (rl *Relay) handleServeOpen(w http.ResponseWriter, r *http.Request) {
	v, err := rl.store.ServedByID(chi.URLParam(r, URLParamID))
	if err != nil || !v.Openable(rl.now()) {
		rl.renderGone(w, http.StatusNotFound, ErrMsgServeGone)
		return
	}
	target := rl.shareURL(v)
	if v.Web && (!v.Public || v.Preview()) {
		sid, _ := r.Context().Value(ctxSession).(string)
		t, err := SignValue(rl.cfg.Relay.SessionKeyBytes(), purposeSiteTicket, siteGrant{ID: v.ID, SID: sid, ExpiresAt: rl.now().Add(SiteTicketMaxAge).Unix()})
		if err != nil {
			RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
			return
		}
		target = strings.TrimSuffix(target, "/") + SiteEnterPath + "?" + url.Values{QueryParamTicket: {t}}.Encode()
	}
	w.Header().Set(HeaderCacheControl, ValueNoStore)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// resolveSitePath maps a URL path to a file: "/" and folders to their index page, "/about"
// to about.html. redirect is set when a folder was requested without its trailing slash.
func resolveSitePath(root *os.Root, urlPath string) (name string, redirect bool) {
	rel := strings.TrimPrefix(path.Clean("/"+urlPath), "/")
	if rel == "" {
		return siteIndex(root), false
	}
	st, err := root.Stat(rel)
	switch {
	case err == nil && st.Mode().IsRegular():
		return rel, false
	case err == nil && st.IsDir():
		if ist, err := root.Stat(path.Join(rel, ServeIndexFile)); err != nil || !ist.Mode().IsRegular() {
			return "", false
		}
		return path.Join(rel, ServeIndexFile), !strings.HasSuffix(urlPath, "/")
	}
	if st, err := root.Stat(rel + ServeHTMLSuffix); err == nil && st.Mode().IsRegular() {
		return rel + ServeHTMLSuffix, false
	}
	return "", false
}

func (rl *Relay) serveSiteFile(w http.ResponseWriter, r *http.Request, v *Served, root *os.Root) {
	name, redirect := resolveSitePath(root, r.URL.Path)
	if redirect {
		to := url.URL{Path: "/" + path.Dir(name) + "/", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, to.String(), http.StatusFound)
		return
	}
	if name == "" {
		if f, _, err := openRegular(root, ServeNotFoundFile); err == nil {
			defer func() { _ = f.Close() }()
			w.Header().Set(HeaderContentType, ContentTypeHTML)
			w.WriteHeader(http.StatusNotFound)
			if r.Method == http.MethodGet {
				_, _ = io.Copy(w, f)
			}
			return
		}
		rl.siteMessage(w, http.StatusNotFound, ErrMsgNotFound)
		return
	}
	f, st, err := openRegular(root, name)
	if err != nil {
		rl.siteMessage(w, http.StatusNotFound, ErrMsgNotFound)
		return
	}
	defer func() { _ = f.Close() }()
	if r.Method == http.MethodGet && strings.HasSuffix(strings.ToLower(name), ServeHTMLSuffix) {
		_ = rl.store.CountView(v.ID)
	}
	http.ServeContent(w, r, name, st.ModTime(), f)
}

func openRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fs.ErrNotExist
	}
	return f, st, nil
}

// handleTLSAsk answers Caddy's on-demand TLS question: may a certificate be issued for this
// host? Only names of live websites, so nobody can make the edge request certificates at will.
func (rl *Relay) handleTLSAsk(w http.ResponseWriter, r *http.Request) {
	if slug, ok := rl.siteSlug(r.URL.Query().Get(QueryParamDomain)); ok {
		if v, err := rl.store.ServedBySlug(slug); err == nil && v.Live(rl.now()) {
			w.WriteHeader(http.StatusOK)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// --- download pages ---

// DownloadPage is the template data of /d/<token>.
type DownloadPage struct {
	Served
	Name   string
	Base   string
	Site   string
	Listed []ServedFile
	More   int
}

// downloadItem resolves the token. A private item exists only for the signed-in owner. It
// writes the error page itself and returns nil when the request must stop.
func (rl *Relay) downloadItem(w http.ResponseWriter, r *http.Request) (*Served, *os.Root) {
	v, err := rl.store.ServedByToken(chi.URLParam(r, URLParamToken))
	if err == nil && v.Servable(rl.now()) {
		if _, _, owner := rl.sessionOwner(r); v.Public || owner {
			if root, err := os.OpenRoot(filepath.Join(rl.sitesDir(), v.ContentDir)); err == nil {
				return v, root
			}
		}
	}
	if !rl.shareRL.Allow(clientIP(r)) {
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return nil, nil
	}
	rl.renderGone(w, http.StatusNotFound, ErrMsgServeGone)
	return nil, nil
}

func displayName(v *Served) string {
	switch {
	case v.Title != "":
		return v.Title
	case v.Slug != "":
		return v.Slug
	case v.SourcePath != "":
		return path.Base(v.SourcePath)
	}
	return ServeDefaultZipName
}

func (rl *Relay) handleDownloadPage(w http.ResponseWriter, r *http.Request) {
	v, root := rl.downloadItem(w, r)
	if v == nil {
		return
	}
	defer func() { _ = root.Close() }()
	p := DownloadPage{Served: *v, Name: displayName(v), Base: RouteDownloadPrefix + v.Token}
	if v.Web {
		p.Site = rl.siteURL(v)
	} else {
		_ = walkContent(root, func(name string, info fs.FileInfo) error {
			if len(p.Listed) < MaxServeListed {
				p.Listed = append(p.Listed, ServedFile{Path: name, Size: info.Size()})
			} else {
				p.More++
			}
			return nil
		})
	}
	if err := rl.ts.RenderPage(w, PageDownload, http.StatusOK, p); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
	}
}

// attachmentHeaders make sure uploaded content is saved, never rendered, on dropper's own host.
func attachmentHeaders(w http.ResponseWriter, name, contentType string) {
	h := w.Header()
	h.Set(HeaderContentDisp, mime.FormatMediaType(DispositionAttachment, map[string]string{DispositionFilenameKey: name}))
	h.Set(HeaderCSP, ValueCSPDownload)
	h.Set(HeaderContentType, contentType)
	h.Set(HeaderCacheControl, ValueNoCache)
}

// countDownload counts a transfer once: resumed ranges and HEAD requests are not new downloads.
func (rl *Relay) countDownload(r *http.Request, v *Served, action, name string, size int64) {
	if rg := r.Header.Get(HeaderRange); r.Method != http.MethodGet || (rg != "" && !strings.HasPrefix(rg, RangeFromStart)) {
		return
	}
	if err := rl.store.CountDownload(v.ID); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
	}
	actor, _, _ := rl.sessionOwner(r)
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: action, Actor: actor, ServeID: v.ID, Path: name, FileSize: &size, Success: true})
}

func (rl *Relay) handleDownloadFile(w http.ResponseWriter, r *http.Request) {
	v, root := rl.downloadItem(w, r)
	if v == nil {
		return
	}
	defer func() { _ = root.Close() }()
	name := chi.URLParam(r, "*")
	if un, err := url.PathUnescape(name); err == nil && r.URL.RawPath != "" {
		name = un
	}
	if v.Web || ValidateServePath(name) != nil {
		rl.renderGone(w, http.StatusNotFound, ErrMsgNotFound)
		return
	}
	f, st, err := openRegular(root, name)
	if err != nil {
		rl.renderGone(w, http.StatusNotFound, ErrMsgNotFound)
		return
	}
	defer func() { _ = f.Close() }()
	rl.countDownload(r, v, AuditActionDownload, name, st.Size())
	attachmentHeaders(w, path.Base(name), ContentTypeOctet)
	http.ServeContent(w, r, "", st.ModTime(), f)
}

// handleDownloadZip streams the whole item as a zip archive.
func (rl *Relay) handleDownloadZip(w http.ResponseWriter, r *http.Request) {
	if !rl.shareRL.Allow(clientIP(r)) {
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return
	}
	v, root := rl.downloadItem(w, r)
	if v == nil {
		return
	}
	defer func() { _ = root.Close() }()
	if !v.Zip {
		rl.renderGone(w, http.StatusNotFound, ErrMsgNotFound)
		return
	}
	name := strings.NewReplacer("/", "-", `\`, "-").Replace(displayName(v)) + ServeZipSuffix
	rl.countDownload(r, v, AuditActionDownloadZip, name, v.Bytes)
	attachmentHeaders(w, name, ContentTypeZip)
	zw := zip.NewWriter(w)
	err := walkContent(root, func(p string, info fs.FileInfo) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		f, err := root.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		out, err := zw.CreateHeader(&zip.FileHeader{Name: p, Method: zip.Deflate, Modified: info.ModTime()})
		if err != nil {
			return err
		}
		_, err = io.Copy(out, f)
		return err
	})
	if err != nil {
		rl.logger.Warn(LogMsgInternalError, LogFieldError, err)
		panic(http.ErrAbortHandler) // cut the connection: a truncated archive must not look complete
	}
	_ = zw.Close()
}

// ServedView is one row of the serve page.
type ServedView struct {
	Served
	Name        string
	Link        string
	DownloadURL string
	Live        bool
	Ready       bool
	Fetching    bool
	ExpiresIn   string
}

func (rl *Relay) servedViews(now time.Time) ([]ServedView, error) {
	items, err := rl.store.ListServed()
	if err != nil {
		return nil, err
	}
	out := make([]ServedView, 0, len(items))
	for i := range items {
		v := &items[i]
		if v.Expired(now) && v.Status != ServeStatusStopped {
			v.Status = ServeStatusExpired
		}
		sv := ServedView{Served: *v, Name: displayName(v), Link: rl.shareURL(v), DownloadURL: rl.downloadURL(v),
			Live: v.Live(now) || v.Status == ServeStatusFailed, Ready: v.Openable(now), Fetching: v.FetchID != ""}
		if sv.Live && !v.ExpiresAt.IsZero() {
			sv.ExpiresIn = shortDuration(v.ExpiresAt.Sub(now))
		}
		out = append(out, sv)
	}
	return out, nil
}
