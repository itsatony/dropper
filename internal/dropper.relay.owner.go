package dropper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/itsatony/go-version"
)

type ctxKey int

const (
	ctxOwner ctxKey = iota
	ctxSession
)

// ownerEmail returns the admitted owner of the request (empty if none).
func ownerEmail(r *http.Request) string {
	v, _ := r.Context().Value(ctxOwner).(string)
	return v
}

// sessionOwner checks the session cookie of any request.
func (rl *Relay) sessionOwner(r *http.Request) (email, sid string, ok bool) {
	c, err := r.Cookie(SessionCookieNameFor(rl.cfg.Relay.CookieSecure))
	if err != nil {
		return "", "", false
	}
	d, err := ParseSession(rl.cfg.Relay.SessionKeyBytes(), c.Value, rl.now())
	if err != nil || !strings.EqualFold(d.Email, rl.cfg.Relay.OIDC.OwnerEmail) || !rl.store.SessionValid(d.SID, d.Email, rl.now()) {
		return "", "", false
	}
	return d.Email, d.SID, true
}

// ownerAuth admits only requests with a valid signed session cookie. Browsers navigating
// are redirected to /login; everything else gets 401.
func (rl *Relay) ownerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if email, sid, ok := rl.sessionOwner(r); ok {
			ctx := context.WithValue(r.Context(), ctxOwner, email)
			ctx = context.WithValue(ctx, ctxSession, sid)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if r.Method == http.MethodGet && !strings.Contains(r.Header.Get(HeaderAccept), ContentTypeJSON) {
			http.Redirect(w, r, RouteLogin, http.StatusSeeOther)
			return
		}
		RespondError(w, http.StatusUnauthorized, ErrCodeUnauthorized, ErrMsgUnauthorized)
	})
}

// --- OIDC routes ---

func (rl *Relay) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !rl.authRL.Allow(clientIP(r)) {
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return
	}
	secure := rl.cfg.Relay.CookieSecure
	u, flow, err := rl.oidc.Begin(r.Context(), rl.now())
	if err != nil {
		rl.logger.Error(LogMsgOIDCFailed, LogFieldError, err)
		RespondError(w, http.StatusBadGateway, ErrCodeInternal, ErrMsgInternal)
		return
	}
	val, err := SignValue(rl.cfg.Relay.SessionKeyBytes(), purposeFlow, flow)
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	http.SetCookie(w, flowCookie(val, secure))
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func (rl *Relay) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !rl.authRL.Allow(clientIP(r)) {
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return
	}
	secure := rl.cfg.Relay.CookieSecure
	http.SetCookie(w, clearCookie(FlowCookieName, RouteOIDCCallback, secure, http.SameSiteLaxMode))
	refuse := func(err error) {
		rl.logger.Warn(LogMsgOwnerRefused, LogFieldIP, clientIP(r), LogFieldError, err)
		e := AuditEntry{ClientIP: clientIP(r), Action: AuditActionLoginRefused, Path: RouteOIDCCallback, Error: err.Error()}
		rl.audit.Log(e)
		RespondError(w, http.StatusForbidden, ErrCodeForbidden, ErrMsgForbidden)
	}
	if r.URL.Query().Get(OIDCParamError) != "" {
		refuse(fmt.Errorf("%w: idp error", ErrAdmission))
		return
	}
	var flow FlowData
	c, err := r.Cookie(FlowCookieName)
	if err != nil || VerifyValue(rl.cfg.Relay.SessionKeyBytes(), purposeFlow, c.Value, &flow) != nil {
		refuse(fmt.Errorf("%w: %s", ErrAdmission, ErrMsgFlowInvalid))
		return
	}
	email, err := rl.oidc.Complete(r.Context(), &flow, r.URL.Query().Get(OIDCParamState), r.URL.Query().Get(OIDCParamCode), rl.now())
	if err != nil {
		if errors.Is(err, ErrAdmission) {
			refuse(err)
		} else {
			rl.logger.Error(LogMsgOIDCFailed, LogFieldError, err)
			RespondError(w, http.StatusBadGateway, ErrCodeInternal, ErrMsgInternal)
		}
		return
	}
	sid, err := RandomHex(RandomIDBytes)
	if err == nil {
		err = rl.store.CreateSession(sid, email, rl.now(), rl.now().Add(SessionMaxAge))
	}
	var val string
	if err == nil {
		val, err = MintSession(rl.cfg.Relay.SessionKeyBytes(), email, sid, rl.now())
	}
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	http.SetCookie(w, sessionCookie(val, secure))
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLogin, Actor: email, Success: true})
	rl.logger.Info(LogMsgOwnerAdmitted, LogFieldIP, clientIP(r))
	// The session cookie is SameSite=Strict, so it is not sent on the redirect that
	// continues a cross-site navigation. Hand over with a same-site page instead.
	w.Header().Set(HeaderContentType, ContentTypeHTML)
	w.Header().Set(HeaderCacheControl, ValueNoStore)
	_, _ = io.WriteString(w, `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/"><a href="/">continue</a>`)
}

func (rl *Relay) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get(QueryParamAll) != "" {
		_ = rl.store.DeleteAllSessions() // logout everywhere
	} else if sid, _ := r.Context().Value(ctxSession).(string); sid != "" {
		_ = rl.store.DeleteSession(sid)
	}
	http.SetCookie(w, clearCookie(SessionCookieNameFor(rl.cfg.Relay.CookieSecure), CookiePath, rl.cfg.Relay.CookieSecure, http.SameSiteStrictMode))
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLogout, Actor: ownerEmail(r), Success: true})
	http.Redirect(w, r, RouteLogin, http.StatusSeeOther)
}

// --- owner page ---

// AgentView is one target machine on the owner page.
type AgentView struct {
	Name     string
	Label    string
	Online   bool
	LastSeen string
}

// RootView is one selectable root.
type RootView struct{ Key, Label string }

// LinkView is a share link plus whether it still works.
type LinkView struct {
	Link
	Active bool
}

// OwnerPage is the template data of every signed-in page.
type OwnerPage struct {
	Nav          string
	Version      string
	ServeDomain  string
	Served       []ServedView
	Logs         []LogRow
	Filter       string
	Filters      []string
	Owner        string
	Agents       []AgentView
	Roots        []RootView
	Batches      []BatchView
	Links        []LinkView
	Banner       string
	Error        string
	NewLinkURL   string
	Machine      string // files page
	Path         string
	Listing      *Listing
	Machines     []MachineView
	Result       *ActionResult
	ResultName   string
	Clips        []Clip
	SpoolWarn    string
	DeleteWindow string
}

func (rl *Relay) ownerPage(r *http.Request, page string, mut func(*OwnerPage)) (*OwnerPage, error) {
	now := rl.now()
	seen, err := rl.store.AgentLastSeen()
	if err != nil {
		return nil, err
	}
	p := &OwnerPage{
		Nav:          page,
		Version:      appVersion(),
		ServeDomain:  rl.cfg.Relay.ServeDomain,
		Owner:        ownerEmail(r),
		Roots:        []RootView{{RootKeyCode, RootLabelCode}, {RootKeyTmp, RootLabelTmp}},
		DeleteWindow: shortDuration(rl.cfg.Relay.DeleteWindowDuration()),
	}
	for _, a := range rl.cfg.Relay.Agents {
		v := AgentView{Name: a.Name, Label: a.Label, LastSeen: LastSeenNever}
		if t, ok := seen[a.Name]; ok {
			v.Online = now.Sub(t) < AgentOnlineThreshold
			v.LastSeen = t.UTC().Format(ModTimeDisplay)
		}
		p.Agents = append(p.Agents, v)
	}
	switch page {
	case PageOwner:
		p.Batches, err = rl.store.RecentBatches(p.Owner, now.Add(-rl.cfg.Relay.DeleteWindowDuration()))
	case PageLinks:
		var links []Link
		links, err = rl.store.ListLinks()
		for _, l := range links {
			p.Links = append(p.Links, LinkView{Link: l, Active: l.Usable(now)})
		}
	case PageServe:
		p.Served, err = rl.servedViews(now)
	case PageClipboard:
		p.Clips, err = rl.clips(now)
	}
	if err != nil {
		return nil, err
	}
	if _, oldest, err := rl.store.SpoolStats(now); err == nil && oldest > SpoolOldestWarnAge {
		p.SpoolWarn = fmt.Sprintf("Undelivered files are waiting for %s", oldest.Round(time.Minute))
	}
	if mut != nil {
		mut(p)
	}
	return p, nil
}

func (rl *Relay) renderOwner(w http.ResponseWriter, r *http.Request, page string, status int, mut func(*OwnerPage)) {
	p, err := rl.ownerPage(r, page, mut)
	if err == nil {
		err = rl.ts.RenderPage(w, page, status, p)
	}
	if err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
	}
}

func (rl *Relay) ownerPageHandler(page string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { rl.renderOwner(w, r, page, http.StatusOK, nil) }
}

func appVersion() string {
	if info, err := version.Get(); err == nil && info.Project.Version != "" {
		return info.Project.Version
	}
	return VersionUnknown
}

// --- uploads ---

// UploadFileResult is the outcome of one file in an upload request.
type UploadFileResult struct {
	Name   string `json:"name"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

// UploadResponse is the JSON response of an upload.
type UploadResponse struct {
	Batch    string             `json:"batch,omitempty"`
	Subdir   string             `json:"subdir,omitempty"`
	Accepted int                `json:"accepted"`
	Refused  int                `json:"refused"`
	Results  []UploadFileResult `json:"results"`
}

// rawPartFilename extracts the filename of a multipart part WITHOUT Go's filepath.Base
// rewriting (Part.FileName would silently turn "a/b" into "b"). A backslash anywhere in
// the header is refused, because the quoted-string parser would silently drop it.
func rawPartFilename(h textproto.MIMEHeader) (name string, isFile bool, err error) {
	cd := h.Get(HeaderContentDisp)
	if cd == "" {
		return "", false, nil
	}
	if strings.Contains(cd, `\`) {
		return "", true, fmt.Errorf("%w: %s", ErrInvalidName, NameErrBackslash)
	}
	_, params, perr := mime.ParseMediaType(cd)
	if perr != nil {
		return "", true, fmt.Errorf("%w: %s", ErrInvalidName, perr.Error())
	}
	fn, ok := params[DispositionFilenameKey]
	if !ok {
		return "", false, nil
	}
	return fn, true, nil
}

func parseIntDefault(s string, def int64) (int64, bool) {
	if strings.TrimSpace(s) == "" {
		return def, true
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	return n, err == nil
}

func (rl *Relay) handleOwnerUpload(w http.ResponseWriter, r *http.Request) {
	rc := &rl.cfg.Relay
	target := r.URL.Query().Get(QueryParamTarget)
	root := r.URL.Query().Get(QueryParamRoot)
	agent, ok := rc.AgentByName(target)
	if !ok {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgUnknownTarget)
		return
	}
	if !IsValidRootKey(root) {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgUnknownRoot)
		return
	}
	if !strings.HasPrefix(r.Header.Get(HeaderContentType), MultipartFormPrefix) {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgNotMultipart)
		return
	}
	if rl.spoolFull() {
		rl.respondSpoolFull(w)
		return
	}
	now := rl.now()
	id, err := NewBatchID(now)
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	owner := ownerEmail(r)
	batch := &Batch{ID: id, Target: target, Root: root, Subdir: id, Kind: BatchKindOwner, CreatedAt: now.UTC(), Creator: owner, State: BatchStateActive}

	r.Body = http.MaxBytesReader(w, r.Body, rc.MaxBatchBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgNotMultipart)
		return
	}
	resp := &UploadResponse{Results: []UploadFileResult{}}
	seen := map[string]bool{}
	parts := 0
	// All-or-nothing: every part is staged (spooled, not yet in the store) and the batch
	// plus all its files are committed in ONE transaction only after the multipart stream
	// ended cleanly. Any error discards every staged blob and writes no rows.
	var staged []stagedFile
	aborted := false // policy abort (too many parts): staged files are kept, the answer says so
	committed := false
	// Panic safety: unless the commit succeeded, staged blobs are always removed.
	defer func() {
		if !committed {
			rl.discardStaged(nil, &staged)
		}
	}()
	fail := func(f func()) {
		rl.discardStaged(nil, &staged)
		f()
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			fail(func() { rl.respondIngestError(w, err, resp) })
			return
		}
		parts++
		if parts > rc.MaxPartsPerRequest || resp.Refused > MaxRefusedParts {
			aborted = true
			break
		}
		name, isFile, nerr := rawPartFilename(part.Header)
		if !isFile || part.FormName() != FormFieldFiles {
			_ = part.Close()
			continue
		}
		res := UploadFileResult{Name: clipName(name)}
		switch {
		case nerr != nil:
			res.Error = nerr.Error()
		default:
			if verr := ValidateName(name); verr != nil {
				res.Error = verr.Error()
			} else if seen[name] {
				res.Error = ErrMsgNameDuplicate
			}
		}
		if res.Error != "" {
			rl.refuseFile(r, resp, res, batch, AuditActionUploadRefused)
			_ = part.Close()
			continue
		}
		seen[name] = true
		fileID, _ := RandomHex(RandomIDBytes)
		rcpt := agent.recipient
		gr := rl.gate.reader(rl, limitedPart(w, part, rc.MaxUploadBytes))
		sr, serr := rl.spool.Store(fileID, gr, rcpt)
		if serr != nil {
			gr.finish()
			var mbe *http.MaxBytesError
			if errors.As(serr, &mbe) {
				res.Error = ErrMsgFileTooLarge
				rl.refuseFile(r, resp, res, batch, AuditActionUploadRefused)
				_ = part.Close()
				continue
			}
			fail(func() { rl.respondIngestError(w, serr, resp) })
			return
		}
		res.Size, res.SHA256 = sr.Size, sr.SHA256
		if len(resp.Results) < MaxResultsEcho {
			resp.Results = append(resp.Results, res) // in arrival order; a failed commit answers with an error only
		}
		resp.Accepted++
		staged = append(staged, stagedFile{gr: gr, res: res, rec: FileRec{ID: fileID, BatchID: batch.ID, Name: name, Size: sr.Size,
			SHA256: sr.SHA256, SpoolPath: sr.Name, CipherSize: sr.CipherSize, CreatedAt: rl.now().UTC()}})
	}
	if rl.afterStage != nil {
		rl.afterStage()
	}
	if len(staged) > 0 {
		if err := rl.store.CommitBatch(batch, true, stagedRecs(staged)); err != nil {
			rl.discardStaged(nil, &staged)
			if errors.Is(err, ErrNameExists) {
				RespondError(w, http.StatusConflict, ErrCodeConflict, ErrMsgNameExists)
				return
			}
			rl.logger.Error(LogMsgInternalError, LogFieldError, err)
			RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
			return
		}
		committed = true
		resp.Batch, resp.Subdir = batch.ID, batch.Subdir
		for _, sf := range staged {
			sf.gr.finish()
			UploadsTotal.Inc()
			UploadBytesTotal.Add(float64(sf.rec.Size))
			size := sf.rec.Size
			rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionUpload, Path: batch.Root + "/" + batch.Subdir + "/" + sf.rec.Name,
				FileSize: &size, Actor: owner, Target: target, BatchID: batch.ID, Success: true})
		}
	}
	if aborted {
		rl.abortIngest(w, resp)
		return
	}
	status := http.StatusOK
	if resp.Accepted == 0 {
		status = http.StatusUnprocessableEntity
		if len(resp.Results) == 0 {
			status = http.StatusBadRequest
			resp.Results = append(resp.Results, UploadFileResult{Error: ErrMsgNoFiles})
		}
	}
	RespondJSON(w, status, resp)
}

// stagedFile is a part that is spooled but not yet recorded in the store.
type stagedFile struct {
	rec FileRec
	res UploadFileResult
	gr  *gatedReader
}

func stagedRecs(sf []stagedFile) []FileRec {
	out := make([]FileRec, len(sf))
	for i := range sf {
		out[i] = sf[i].rec
	}
	return out
}

// discardStaged removes every staged blob and releases its gate reservation; for a share
// link it also gives back the reserved file slot and bytes (no count consumed).
func (rl *Relay) discardStaged(link *Link, staged *[]stagedFile) {
	list := *staged
	*staged = nil // idempotent: the panic-safety defer may run after an explicit discard
	for _, sf := range list {
		rl.spool.Remove(sf.rec.SpoolPath)
		sf.gr.finish()
		if link != nil {
			_ = rl.store.ReleaseFile(link.ID)
			_ = rl.store.ReleaseBytes(link.ID, sf.rec.Size)
		}
	}
}

// limitedPart caps one part at max bytes with http.MaxBytesReader (per-file limit).
func limitedPart(w http.ResponseWriter, part *multipart.Part, max int64) io.Reader {
	return http.MaxBytesReader(w, part, max)
}

// clipName bounds a client-supplied name before it is echoed into results, audit or logs.
func clipName(s string) string {
	if len(s) <= NameMaxBytes {
		return s
	}
	return strings.ToValidUTF8(s[:NameMaxBytes], "") + ClipMarker
}

// abortIngest ends a request that carries too many parts or too many refused files.
// If files were already accepted the answer is 200 (the accepted files are queued and must
// NOT be resent; the refusal is listed in the results), otherwise 422.
func (rl *Relay) abortIngest(w http.ResponseWriter, resp *UploadResponse) {
	resp.Results = append(resp.Results, UploadFileResult{Error: ErrMsgTooManyParts})
	status := http.StatusUnprocessableEntity
	if resp.Accepted > 0 {
		status = http.StatusOK
	}
	RespondJSON(w, status, resp)
}

func (rl *Relay) refuseFile(r *http.Request, resp *UploadResponse, res UploadFileResult, b *Batch, action string) {
	res.Error = clipName(res.Error)
	if len(resp.Results) < MaxResultsEcho {
		resp.Results = append(resp.Results, res)
	}
	resp.Refused++
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: action, Path: res.Name, Error: res.Error, Target: b.Target, BatchID: b.ID, LinkID: b.LinkID})
	rl.logger.Info(LogMsgUploadRejected, LogFieldBatch, b.ID)
}

func (rl *Relay) respondIngestError(w http.ResponseWriter, err error, resp *UploadResponse) {
	if errors.Is(err, ErrSpoolFull) {
		rl.respondSpoolFull(w)
		return
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		RespondError(w, http.StatusRequestEntityTooLarge, ErrCodeTooLarge, ErrMsgFileTooLarge)
		return
	}
	rl.logger.Warn(LogMsgUploadRejected, LogFieldError, err)
	RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgMalformedMultipart)
}

// --- batch delete ---

func (rl *Relay) handleBatchDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, URLParamID)
	owner := ownerEmail(r)
	cmdID, _ := RandomHex(RandomIDBytes)
	plan, err := rl.store.DeleteBatch(id, owner, rl.now(), rl.cfg.Relay.DeleteWindowDuration(), cmdID)
	switch {
	case errors.Is(err, ErrStoreNotFound):
		RespondError(w, http.StatusNotFound, ErrCodeNotFound, ErrMsgBatchNotFound)
		return
	case errors.Is(err, ErrNotDeletable):
		RespondError(w, http.StatusConflict, ErrCodeConflict, ErrMsgBatchNotDeletable)
		return
	case err != nil:
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	for _, p := range plan.SpoolPaths {
		rl.spool.Remove(p)
	}
	rl.gate.release(0)
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionBatchDelete, Actor: owner, BatchID: id, Success: true})
	if strings.Contains(r.Header.Get(HeaderAccept), ContentTypeJSON) {
		RespondOK(w, map[string]any{"batch": id, "agent_notified": plan.EnqueuedAgent})
		return
	}
	http.Redirect(w, r, RouteRoot, http.StatusSeeOther)
}

// --- links ---

func (rl *Relay) handleLinkCreate(w http.ResponseWriter, r *http.Request) {
	rc := &rl.cfg.Relay
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBytes)
	if err := r.ParseForm(); err != nil {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgBadRequest)
		return
	}
	f := r.PostForm
	num := func(key string, def int64) int64 {
		n, ok := parseIntDefault(f.Get(key), def)
		if !ok {
			return -1
		}
		return clampFlag(n) // huge numbers must not wrap in the MiB/KiB multiplications
	}
	p := LinkParams{
		Kind: f.Get(FormFieldKind), Target: f.Get(FormFieldMachine), Root: f.Get(FormFieldRoot),
		Subdir: f.Get(FormFieldSubdir), Label: f.Get(FormFieldLabel),
		MaxFileBytes:   num(FormFieldMaxSize, int64(DefaultLinkMaxFileBytes/BytesPerMiB)) * BytesPerMiB,
		MaxFiles:       int(num(FormFieldMaxCnt, DefaultLinkMaxFiles)),
		MaxTotalBytes:  num(FormFieldMaxTot, 0) * BytesPerMiB,
		MaxTextLen:     int(num(FormFieldMaxText, int64(DefaultTextMaxLen/BytesPerKiB)) * BytesPerKiB),
		MaxSubmissions: int(num(FormFieldMaxSubm, DefaultTextMaxSubmissions)),
		Expiry:         time.Duration(min(num(FormFieldExpiry, int64(DefaultLinkExpiry/time.Hour/HoursPerDay)), MaxExpiryDaysClamp)) * HoursPerDay * time.Hour,
	}
	owner := ownerEmail(r)
	link, batch, token, err := BuildLink(p, rl.now().UTC(), owner, rc.MaxUploadBytes, func(n string) bool { _, ok := rc.AgentByName(n); return ok })
	if err != nil {
		rl.renderOwner(w, r, PageLinks, http.StatusBadRequest, func(pg *OwnerPage) { pg.Error = err.Error() })
		return
	}
	if err := rl.store.CreateLink(*link, *batch); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkCreate, Actor: owner, Target: link.Target, LinkID: link.ID, Path: link.Root + "/" + link.Subdir, Success: true})
	url := rc.PublicURL + RouteSharePrefix + token
	rl.renderOwner(w, r, PageLinks, http.StatusOK, func(pg *OwnerPage) { pg.NewLinkURL = url })
}

func (rl *Relay) handleLinkRevoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, URLParamID)
	if err := rl.store.RevokeLink(id); err != nil {
		if errors.Is(err, ErrLinkNotFound) {
			RespondError(w, http.StatusNotFound, ErrCodeNotFound, ErrMsgLinkNotFound)
			return
		}
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkRevoke, Actor: ownerEmail(r), LinkID: id, Success: true})
	http.Redirect(w, r, RouteLinksPage, http.StatusSeeOther)
}
