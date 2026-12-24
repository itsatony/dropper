package dropper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
)

// Owner-only handlers that reach into a connected machine. Every route here sits behind
// ownerAuth; a live preview additionally runs on its own host and needs the owner's grant.

func agentURL(agent, path string, q url.Values) string {
	return (&url.URL{Scheme: "http", Host: agent + TunnelHostSuffix, Path: path, RawQuery: q.Encode()}).String()
}

// callAgent sends one request through the tunnel. The caller closes the body.
func (rl *Relay) callAgent(ctx context.Context, method, agent, path string, q url.Values, hdr http.Header) (*http.Response, error) {
	if _, ok := rl.cfg.Relay.AgentByName(agent); !ok {
		return nil, servePolicyError(ErrMsgUnknownTarget)
	}
	req, err := http.NewRequestWithContext(ctx, method, agentURL(agent, path, q), nil) //nolint:gosec // the host is a configured agent and the transport only dials tunnels
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	resp, err := rl.tunnelRT.RoundTrip(req)
	if errors.Is(err, ErrAgentOffline) {
		return nil, servePolicyError(ErrMsgAgentOffline)
	}
	if err != nil {
		return nil, servePolicyError(ErrMsgAgentCall)
	}
	return resp, nil
}

func (rl *Relay) agentJSON(ctx context.Context, timeout time.Duration, method, agent, path string, q url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := rl.callAgent(ctx, method, agent, path, q, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return agentError(resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxAgentJSON)).Decode(out); err != nil {
		return servePolicyError(ErrMsgAgentCall)
	}
	return nil
}

// --- files ---

func (rl *Relay) handleFilesPage(w http.ResponseWriter, r *http.Request) {
	machine, p := r.URL.Query().Get(QueryParamMachine), r.URL.Query().Get(QueryParamPath)
	var l *Listing
	msg := ""
	if machine != "" {
		l = &Listing{}
		q := url.Values{}
		if p != "" {
			q.Set(QueryParamPath, p)
		}
		if err := rl.agentJSON(r.Context(), TunnelRequestTimeout, http.MethodGet, machine, AgentPathList, q, l); err != nil {
			l, msg = nil, err.Error()
		}
	}
	rl.renderOwner(w, r, PageFiles, http.StatusOK, func(o *OwnerPage) { o.Machine, o.Path, o.Listing, o.Error = machine, p, l, msg })
}

// handleFilesDownload streams a file, or a folder as zip, from a machine to the owner.
func (rl *Relay) handleFilesDownload(w http.ResponseWriter, r *http.Request) {
	machine, p := r.URL.Query().Get(QueryParamMachine), r.URL.Query().Get(QueryParamPath)
	hdr := http.Header{}
	for _, k := range []string{HeaderRange, "If-Range"} {
		if v := r.Header.Get(k); v != "" {
			hdr.Set(k, v)
		}
	}
	resp, err := rl.callAgent(r.Context(), http.MethodGet, machine, AgentPathRead, url.Values{QueryParamPath: {p}}, hdr)
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusRequestedRangeNotSatisfiable {
			err = agentError(resp)
		}
	}
	if err != nil {
		rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionFetchFile, Actor: ownerEmail(r), Target: machine, Path: p, Error: err.Error()})
		rl.renderOwner(w, r, PageFiles, http.StatusBadGateway, func(o *OwnerPage) { o.Machine, o.Error = machine, err.Error() })
		return
	}
	if rg := r.Header.Get(HeaderRange); rg == "" || strings.HasPrefix(rg, RangeFromStart) {
		e := AuditEntry{ClientIP: clientIP(r), Action: AuditActionFetchFile, Actor: ownerEmail(r), Target: machine, Path: p, Success: true}
		if resp.ContentLength >= 0 {
			e.FileSize = &resp.ContentLength
		}
		rl.audit.Log(e)
	}
	// Only known headers pass, and always as an attachment: a machine's file never renders here.
	name := ServeDefaultZipName
	if _, params, err := mime.ParseMediaType(resp.Header.Get(HeaderContentDisp)); err == nil && ValidateName(params[DispositionFilenameKey]) == nil {
		name = params[DispositionFilenameKey]
	}
	attachmentHeaders(w, name, ContentTypeOctet)
	for _, k := range []string{"Content-Length", "Content-Range", "Accept-Ranges", "Last-Modified"} {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		panic(http.ErrAbortHandler) // cut the connection: a truncated file must not look complete
	}
}

// --- machines ---

// MachineView is one card of the machines page.
type MachineView struct {
	AgentView
	Status *MachineStatus
	Err    string
	Uptime string
}

func (rl *Relay) machineViews(ctx context.Context, agents []AgentView) []MachineView {
	out := make([]MachineView, len(agents))
	var wg sync.WaitGroup
	for i, a := range agents {
		out[i].AgentView = a
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := &MachineStatus{}
			if err := rl.agentJSON(ctx, TunnelStatusTimeout, http.MethodGet, a.Name, AgentPathStatus, nil, s); err != nil {
				out[i].Err = err.Error()
				return
			}
			out[i].Status, out[i].Uptime = s, uptimeText(time.Duration(s.Uptime)*time.Second)
		}()
	}
	wg.Wait()
	return out
}

func uptimeText(d time.Duration) string {
	if days := int(d.Hours()) / 24; days > 0 {
		return fmt.Sprintf("%d d", days)
	}
	return shortDuration(d)
}

func (rl *Relay) handleMachinesPage(w http.ResponseWriter, r *http.Request) {
	rl.renderOwner(w, r, PageMachines, http.StatusOK, func(o *OwnerPage) { o.Machines = rl.machineViews(r.Context(), o.Agents) })
}

// handleMachineAction runs one saved action. Only its name crosses the wire.
func (rl *Relay) handleMachineAction(w http.ResponseWriter, r *http.Request) {
	agent, name := chi.URLParam(r, URLParamAgent), chi.URLParam(r, URLParamName)
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{}) // the answer may take minutes
	res := &ActionResult{}
	err := error(servePolicyError(ErrMsgActionUnknown))
	if actionNameRE.MatchString(name) {
		// The action goes on if the browser leaves, so its result must reach the audit log too.
		err = rl.agentJSON(context.WithoutCancel(r.Context()), MaxActionTimeout+TunnelRequestTimeout, http.MethodPost, agent, AgentPathAction+name, nil, res)
	}
	e := AuditEntry{ClientIP: clientIP(r), Action: AuditActionRun, Actor: ownerEmail(r), Target: agent, Path: truncate(cleanDetail(name), MaxLabelLen)}
	switch {
	case err != nil:
		e.Error = err.Error()
	case res.Error != "":
		e.Error = cleanDetail(res.Error)
	case res.Exit != 0:
		e.Error = "exit " + strconv.Itoa(res.Exit)
	default:
		e.Success = true
	}
	rl.audit.Log(e)
	if err != nil {
		if wantsJSON(r) {
			RespondError(w, http.StatusBadGateway, ErrCodeBadRequest, err.Error())
			return
		}
		rl.renderOwner(w, r, PageMachines, http.StatusBadGateway, func(o *OwnerPage) { o.Error, o.Machines = err.Error(), rl.machineViews(r.Context(), o.Agents) })
		return
	}
	if wantsJSON(r) {
		RespondOK(w, res)
		return
	}
	rl.renderOwner(w, r, PageMachines, http.StatusOK, func(o *OwnerPage) {
		o.Result, o.ResultName, o.Machines = res, agent+": "+name, rl.machineViews(r.Context(), o.Agents)
	})
}

// --- live previews ---

// handlePreviewCreate gives a running dev server on a machine its own private address.
func (rl *Relay) handlePreviewCreate(w http.ResponseWriter, r *http.Request) {
	f, err := rl.parseServeForm(w, r)
	var v *Served
	if err == nil {
		v, err = rl.buildPreview(f, ownerEmail(r))
	}
	if err == nil {
		err = rl.store.CreateServed(*v)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.serveAudit(r, AuditActionPreview, v)
	rl.serveDone(w, r, v, nil)
}

func (rl *Relay) buildPreview(f url.Values, owner string) (*Served, error) {
	now := rl.now().UTC()
	v := &Served{Status: ServeStatusReady, Source: ServeSourceLive, Web: true, Creator: owner, CreatedAt: now, Agent: f.Get(FormFieldMachine)}
	if _, ok := rl.cfg.Relay.AgentByName(v.Agent); !ok {
		return nil, servePolicyError(ErrMsgUnknownTarget)
	}
	port, err := strconv.Atoi(strings.TrimSpace(f.Get(FormFieldPort)))
	if err != nil || port < MinPreviewPort || port > MaxPreviewPort {
		return nil, servePolicyError(ErrMsgPreviewPort)
	}
	v.SourcePath = strconv.Itoa(port)
	if v.Slug, err = parseSlug(f.Get(FormFieldSlug)); err != nil {
		return nil, err
	}
	if v.Title, err = cleanTitle(f.Get(FormFieldTitle)); err != nil {
		return nil, err
	}
	if v.ExpiresAt, err = parseServeExpiry(f, now); err != nil {
		return nil, err
	}
	if v.ID, err = RandomHex(RandomIDBytes); err != nil {
		return nil, err
	}
	v.Token, err = RandomHex(ServeTokenBytes)
	return v, err
}

// Preview reports a live preview: requests go to a port on a machine, nothing is stored.
func (s *Served) Preview() bool { return s.Source == ServeSourceLive }

// Openable reports whether the item's address works right now.
func (s *Served) Openable(now time.Time) bool {
	return s.Servable(now) || (s.Preview() && s.Status == ServeStatusReady && !s.Expired(now))
}

// foreignRequest reports a request that another website made the browser send. Websites under
// the same domain are same-site, so their requests carry the preview's cookie. Following a
// link to the preview (a top-level GET navigation) is fine.
func foreignRequest(r *http.Request) bool {
	if o := r.Header.Get(HeaderOrigin); o != "" && extractHostFromURL(o) != r.Host {
		return true
	}
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-site", "cross-site":
		return !isSafeMethod(r.Method) || r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document"
	}
	return false
}

// watchPreview ends a long-running stream or WebSocket soon after the preview is stopped or
// expires, or the login it belongs to ends.
func (rl *Relay) watchPreview(ctx context.Context, cancel context.CancelFunc, r *http.Request, id string) {
	t := time.NewTicker(rl.previewRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if v, err := rl.store.ServedByID(id); err != nil || !v.Openable(rl.now()) || !rl.siteAllowed(r, v) {
				cancel()
				return
			}
		}
	}
}

// servePreview forwards a request on a preview host. It is ALWAYS private, whatever the row
// says, and only for requests from the preview's own pages.
func (rl *Relay) servePreview(w http.ResponseWriter, r *http.Request, v *Served) {
	if !rl.siteAllowed(r, v) {
		rl.siteMessage(w, http.StatusForbidden, ErrMsgServePrivate)
		return
	}
	if foreignRequest(r) {
		rl.siteMessage(w, http.StatusForbidden, ErrMsgPreviewOrigin)
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{}) // streams and WebSockets stay open
	for _, h := range []string{HeaderCacheControl, HeaderReferrerPolicy, HeaderXContentTypeOpts} {
		w.Header().Del(h) // the dev server decides
	}
	ctx, cancel := context.WithCancel(context.WithValue(r.Context(), ctxPreview, v))
	defer cancel()
	go rl.watchPreview(ctx, cancel, r.Clone(ctx), v.ID)
	rl.previewProxy.ServeHTTP(w, r.WithContext(ctx))
}

const ctxPreview ctxKey = 200

func (rl *Relay) newPreviewProxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport:     rl.tunnelRT,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			v, _ := pr.In.Context().Value(ctxPreview).(*Served)
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", v.Agent+TunnelHostSuffix
			pr.Out.Header.Set(HeaderPreview, v.SourcePath)
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			if u, err := url.Parse(rl.cfg.Relay.PublicURL); err == nil {
				pr.Out.Header.Set("X-Forwarded-Proto", u.Scheme)
			}
			// the dev server must not see dropper's own cookies
			cookies := pr.In.Cookies()
			pr.Out.Header.Del("Cookie")
			for _, c := range cookies {
				if !ownCookie(c.Name) {
					pr.Out.AddCookie(c)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			set := resp.Header.Values("Set-Cookie")
			resp.Header.Del("Set-Cookie")
			for _, c := range set {
				if name, _, _ := strings.Cut(c, "="); !ownCookie(strings.TrimSpace(name)) {
					resp.Header.Add("Set-Cookie", hostOnlyCookie(c))
				}
			}
			resp.Header.Del(HeaderRobots)
			resp.Header.Del("Clear-Site-Data")                   // would also clear dropper's own login
			resp.Header.Add(HeaderCSP, "frame-ancestors 'self'") // no clickjacking from a sibling website
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			msg := ErrMsgAgentCall
			if errors.Is(err, ErrAgentOffline) {
				msg = ErrMsgAgentOffline
			}
			rl.siteMessage(w, http.StatusBadGateway, msg)
		},
	}
}

func ownCookie(name string) bool {
	return strings.HasPrefix(strings.TrimPrefix(name, CookieHostPrefix), "dropper_")
}

// hostOnlyCookie drops a Domain attribute, so a preview cannot set cookies for its siblings.
func hostOnlyCookie(c string) string {
	parts := strings.Split(c, ";")
	out := parts[:1]
	for _, p := range parts[1:] {
		if k, _, _ := strings.Cut(strings.TrimSpace(p), "="); !strings.EqualFold(k, "domain") {
			out = append(out, p)
		}
	}
	return strings.Join(out, ";")
}

// --- installable app ---

// staticFile serves one embedded file at a fixed address (a service worker only controls
// pages at or below its own path, so it cannot live under /static/).
func staticFile(staticFS fs.FS, name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		b, err := fs.ReadFile(staticFS, name)
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set(HeaderContentType, contentType)
		w.Header().Set(HeaderCacheControl, ValueNoCache)
		_, _ = w.Write(b)
	}
}
