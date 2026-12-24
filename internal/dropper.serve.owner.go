package dropper

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
)

// ServeResponse is the JSON answer to creating or filling a served item.
type ServeResponse struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	URL     string   `json:"url,omitempty"`
	Files   int      `json:"files,omitempty"`
	Bytes   int64    `json:"bytes,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

// siteURL is the public address of a website.
func (rl *Relay) siteURL(v *Served) string {
	u, err := url.Parse(rl.cfg.Relay.PublicURL)
	if err != nil {
		return ""
	}
	host := v.Slug + "." + rl.cfg.Relay.ServeDomain
	if p := u.Port(); p != "" {
		host += ":" + p
	}
	return (&url.URL{Scheme: u.Scheme, Host: host, Path: "/"}).String()
}

func (rl *Relay) downloadURL(v *Served) string {
	return rl.cfg.Relay.PublicURL + RouteDownloadPrefix + v.Token
}

// shareURL is what the owner hands out: the website, or the download page.
func (rl *Relay) shareURL(v *Served) string {
	if v.Web {
		return rl.siteURL(v)
	}
	return rl.downloadURL(v)
}

// serveError answers a failed serve action: JSON for scripts, the page with a banner otherwise.
func (rl *Relay) serveError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := http.StatusBadRequest, ErrCodeBadRequest
	msg := err.Error()
	var mbe *http.MaxBytesError
	switch {
	case errors.Is(err, ErrServeNotFound), errors.Is(err, ErrStoreNotFound), errors.Is(err, ErrLinkNotFound):
		status, code = http.StatusNotFound, ErrCodeNotFound
	case errors.Is(err, ErrServeSlugTaken), errors.Is(err, ErrStillActive):
		status, code = http.StatusConflict, ErrCodeConflict
	case errors.Is(err, ErrServeFull):
		status, code = http.StatusInsufficientStorage, ErrCodeInternal
	case errors.As(err, &mbe):
		status, code, msg = http.StatusRequestEntityTooLarge, ErrCodeTooLarge, ErrMsgRequestTooLarge
	case !isServePolicyError(err):
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		status, code, msg = http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal
	}
	if wantsJSON(r) {
		RespondError(w, status, code, msg)
		return
	}
	rl.renderOwner(w, r, PageServe, status, func(p *OwnerPage) { p.Error = msg })
}

// servePolicyError carries a message that is safe and useful to show.
type servePolicyError string

func (e servePolicyError) Error() string { return string(e) }

func isServePolicyError(err error) bool {
	var pe servePolicyError
	if errors.As(err, &pe) {
		return true
	}
	for _, known := range []error{ErrServePath, ErrServeTooMany, ErrServeEmpty, ErrServeNoIndex, ErrServeDuplicate, ErrServeTar,
		ErrServeFull, ErrServeSlugTaken} {
		if errors.Is(err, known) {
			return true
		}
	}
	return false
}

func formBool(f url.Values, key string) bool { return f.Get(key) != "" }

// parseServeExpiry reads the expiry in hours: default 24, "0" = never.
func parseServeExpiry(f url.Values, now time.Time) (time.Time, error) {
	h, ok := parseIntDefault(f.Get(FormFieldHours), DefaultServeExpiryHours)
	if !ok || h < 0 || h > MaxServeExpiryHours {
		return time.Time{}, servePolicyError(ErrMsgServeExpiry)
	}
	if h == 0 {
		return time.Time{}, nil
	}
	return now.Add(time.Duration(h) * time.Hour), nil
}

func cleanTitle(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > MaxLabelLen || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || isSpoofingRune(r) }) >= 0 {
		return "", servePolicyError(ErrMsgServeTitle)
	}
	return s, nil
}

// parseSlug validates the wanted subdomain; an empty one gets a random name.
func parseSlug(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return randomSuffix(ServeSlugRandChars)
	}
	if !ValidSlug(s) {
		return "", servePolicyError(ErrMsgServeSlug)
	}
	return s, nil
}

func (rl *Relay) parseServeForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBytes)
	if err := r.ParseForm(); err != nil {
		return nil, servePolicyError(ErrMsgBadRequest)
	}
	return r.PostForm, nil
}

// buildServed validates the create form.
func (rl *Relay) buildServed(f url.Values, owner string) (*Served, error) {
	now := rl.now().UTC()
	v := &Served{Status: ServeStatusPending, Creator: owner, CreatedAt: now, Public: formBool(f, FormFieldPublic), Zip: formBool(f, FormFieldZip)}
	var err error
	switch f.Get(FormFieldAs) {
	case ServeAsWeb:
		v.Web = true
		if v.Slug, err = parseSlug(f.Get(FormFieldSlug)); err != nil {
			return nil, err
		}
	case ServeAsFiles:
	default:
		return nil, servePolicyError(ErrMsgServeKind)
	}
	if v.Title, err = cleanTitle(f.Get(FormFieldTitle)); err != nil {
		return nil, err
	}
	if v.ExpiresAt, err = parseServeExpiry(f, now); err != nil {
		return nil, err
	}
	switch v.Source = f.Get(FormFieldSource); v.Source {
	case ServeSourceUpload:
	case ServeSourceMachine:
		v.Agent = f.Get(FormFieldMachine)
		if _, ok := rl.cfg.Relay.AgentByName(v.Agent); !ok {
			return nil, servePolicyError(ErrMsgUnknownTarget)
		}
		v.SourcePath = strings.TrimSpace(f.Get(FormFieldPath))
		if !validSourcePath(v.SourcePath) {
			return nil, servePolicyError(ErrMsgServePathAbs)
		}
		if v.FetchID, err = RandomHex(RandomIDBytes); err != nil {
			return nil, err
		}
	default:
		return nil, servePolicyError(ErrMsgServeSource)
	}
	if v.ID, err = RandomHex(RandomIDBytes); err != nil {
		return nil, err
	}
	v.Token, err = RandomHex(ServeTokenBytes)
	return v, err
}

// validSourcePath checks the form only; the agent decides what may be read.
func validSourcePath(p string) bool {
	if len(p) > MaxServePathLen || (!strings.HasPrefix(p, "/") && !strings.HasPrefix(p, HomePrefix)) {
		return false
	}
	return strings.IndexFunc(p, func(r rune) bool { return unicode.IsControl(r) || isSpoofingRune(r) }) < 0
}

func (rl *Relay) serveAudit(r *http.Request, action string, v *Served) {
	size := v.Bytes
	p := v.Title
	switch {
	case v.SourcePath != "":
		p = v.SourcePath
	case v.Slug != "":
		p = v.Slug
	}
	e := AuditEntry{Action: action, Actor: v.Creator, Target: v.Agent, ServeID: v.ID, Path: p, FileSize: &size, Success: true}
	if r != nil {
		e.ClientIP, e.Actor = clientIP(r), ownerEmail(r)
	}
	rl.audit.Log(e)
}

func (rl *Relay) handleServeCreate(w http.ResponseWriter, r *http.Request) {
	f, err := rl.parseServeForm(w, r)
	var v *Served
	if err == nil {
		v, err = rl.buildServed(f, ownerEmail(r))
	}
	if err == nil {
		err = rl.store.CreateServed(*v)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.serveAudit(r, AuditActionServeCreate, v)
	rl.serveDone(w, r, v, nil)
}

// serveDone answers a successful action.
func (rl *Relay) serveDone(w http.ResponseWriter, r *http.Request, v *Served, skipped []string) {
	if wantsJSON(r) {
		RespondOK(w, ServeResponse{ID: v.ID, Status: v.Status, URL: rl.shareURL(v), Files: v.Files, Bytes: v.Bytes, Skipped: skipped})
		return
	}
	http.Redirect(w, r, RouteServe, http.StatusSeeOther)
}

// handleServeFiles receives the content of an item from the browser. Each file part is
// preceded by a "path" field, because a multipart file name cannot carry folders reliably.
// The upload replaces all earlier content, and only if every file arrived.
func (rl *Relay) handleServeFiles(w http.ResponseWriter, r *http.Request) {
	v, err := rl.store.ServedByID(chi.URLParam(r, URLParamID))
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	if v.Source != ServeSourceUpload || v.Expired(rl.now()) || v.Status == ServeStatusStopped || v.Status == ServeStatusExpired {
		rl.serveError(w, r, ErrServeNotFound)
		return
	}
	cw, err := rl.newContentWriter()
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	defer cw.close()
	if err = rl.ingestServeUpload(w, r, cw); err == nil {
		err = cw.commit(v)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	v.Status, v.Files, v.Bytes = ServeStatusReady, cw.files, cw.bytes
	rl.serveAudit(r, AuditActionServeContent, v)
	rl.serveDone(w, r, v, cw.skipped)
}

func (rl *Relay) ingestServeUpload(w http.ResponseWriter, r *http.Request, cw *contentWriter) error {
	r.Body = http.MaxBytesReader(w, r.Body, rl.cfg.Relay.MaxBatchBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		return servePolicyError(ErrMsgNotMultipart)
	}
	rel := ""
	for parts := 0; ; parts++ {
		part, err := mr.NextPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return uploadReadError(err)
		}
		if parts > 2*MaxServeFiles {
			return ErrServeTooMany
		}
		switch part.FormName() {
		case FormFieldPath:
			raw, err := io.ReadAll(io.LimitReader(part, MaxServePathLen+1))
			if err != nil {
				return uploadReadError(err)
			}
			rel = string(raw)
		case FormFieldFiles:
			if err := cw.add(rel, limitedPart(w, part, rl.cfg.Relay.MaxUploadBytes)); err != nil {
				return err
			}
			rel = ""
		}
	}
}

func uploadReadError(err error) error {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return err
	}
	return servePolicyError(ErrMsgMalformedMultipart)
}

func (rl *Relay) handleServeUpdate(w http.ResponseWriter, r *http.Request) {
	f, err := rl.parseServeForm(w, r)
	var v *Served
	if err == nil {
		v, err = rl.store.ServedByID(chi.URLParam(r, URLParamID))
	}
	if err == nil && v.Web {
		v.Slug, err = parseSlug(f.Get(FormFieldSlug))
	}
	if err == nil {
		v.Title, err = cleanTitle(f.Get(FormFieldTitle))
	}
	if err == nil && f.Get(FormFieldHours) != FormFieldKeep {
		v.ExpiresAt, err = parseServeExpiry(f, rl.now().UTC())
	}
	if err == nil {
		// a live preview reaches into a machine: it can never be made public
		v.Public = formBool(f, FormFieldPublic) && !v.Preview()
		v.Zip = formBool(f, FormFieldZip) && !v.Preview()
		err = rl.store.UpdateServed(v)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.serveAudit(r, AuditActionServeUpdate, v)
	rl.serveDone(w, r, v, nil)
}

func (rl *Relay) handleServeRefresh(w http.ResponseWriter, r *http.Request) {
	v, err := rl.store.ServedByID(chi.URLParam(r, URLParamID))
	if err == nil && v.Source != ServeSourceMachine {
		err = servePolicyError(ErrMsgServeNotMachine)
	}
	id := ""
	if err == nil {
		id, err = RandomHex(RandomIDBytes)
	}
	if err == nil {
		err = rl.store.RefreshServed(v.ID, id)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.serveAudit(r, AuditActionServeUpdate, v)
	rl.serveDone(w, r, v, nil)
}

// handleServeStop takes an item offline and deletes its content from the relay.
func (rl *Relay) handleServeStop(w http.ResponseWriter, r *http.Request) {
	v, err := rl.store.ServedByID(chi.URLParam(r, URLParamID))
	dir := ""
	if err == nil {
		dir, err = rl.store.EndServed(v.ID, ServeStatusStopped)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.removeContent(dir)
	v.Status = ServeStatusStopped
	rl.serveAudit(r, AuditActionServeStop, v)
	rl.serveDone(w, r, v, nil)
}

func (rl *Relay) handleServeRemove(w http.ResponseWriter, r *http.Request) {
	v, err := rl.store.ServedByID(chi.URLParam(r, URLParamID))
	if err == nil {
		err = rl.store.RemoveServed(v.ID)
	}
	if err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.serveAudit(r, AuditActionServeRemove, v)
	rl.serveDone(w, r, v, nil)
}

// expireServed takes expired items offline and deletes their content.
func (rl *Relay) expireServed() {
	items, err := rl.store.ExpiredServed(rl.now())
	if err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
		return
	}
	for i := range items {
		dir, err := rl.store.EndServed(items[i].ID, ServeStatusExpired)
		if err != nil {
			rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
			continue
		}
		rl.removeContent(dir)
		rl.serveAudit(nil, AuditActionServeExpire, &items[i])
	}
}

// --- removal of finished links and batches ---

func (rl *Relay) handleLinkRemove(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, URLParamID)
	if err := rl.store.RemoveLink(id, rl.now()); err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkRemove, Actor: ownerEmail(r), LinkID: id, Success: true})
	http.Redirect(w, r, RouteLinksPage, http.StatusSeeOther)
}

func (rl *Relay) handleBatchRemove(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, URLParamID)
	if err := rl.store.RemoveBatch(id, ownerEmail(r), rl.now()); err != nil {
		rl.serveError(w, r, err)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionBatchRemove, Actor: ownerEmail(r), BatchID: id, Success: true})
	http.Redirect(w, r, RouteRoot, http.StatusSeeOther)
}
