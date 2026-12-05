package dropper

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// SharePage is the template data of the anonymous share page.
type SharePage struct {
	Link
	Action   string
	Message  string
	Problems []string
	// Kind, Remaining etc. come from the embedded Link.
}

// goneData is the template data of the unavailable page.
type goneData struct{ Message string }

// lookupLink resolves a token to a usable link. It writes the 410/404/429 itself and
// returns nil when the request must stop.
func (rl *Relay) lookupLink(w http.ResponseWriter, r *http.Request) *Link {
	if !rl.shareRL.Allow(clientIP(r)) {
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return nil
	}
	token := chi.URLParam(r, URLParamToken)
	link, err := rl.store.LinkByTokenHash(HashToken(token))
	if err != nil {
		rl.renderGone(w, http.StatusNotFound, ErrMsgLinkNotFound)
		return nil
	}
	if !link.Usable(rl.now()) {
		rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkRefused, LinkID: link.ID, Error: ErrMsgLinkGone})
		rl.renderGone(w, http.StatusGone, ErrMsgLinkGone)
		return nil
	}
	return link
}

func (rl *Relay) renderGone(w http.ResponseWriter, status int, msg string) {
	if err := rl.ts.RenderPage(w, PageGone, status, goneData{Message: msg}); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		w.WriteHeader(status)
	}
}

func (rl *Relay) handleSharePage(w http.ResponseWriter, r *http.Request) {
	link := rl.lookupLink(w, r)
	if link == nil {
		return
	}
	rl.renderShare(w, link, http.StatusOK, "", nil, r)
}

func (rl *Relay) renderShare(w http.ResponseWriter, link *Link, status int, msg string, problems []string, r *http.Request) {
	data := SharePage{Link: *link, Action: RouteSharePrefix + chi.URLParam(r, URLParamToken), Message: msg, Problems: problems}
	if err := rl.ts.RenderPage(w, PageShare, status, data); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
	}
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get(HeaderAccept), ContentTypeJSON)
}

func (rl *Relay) handleShareSubmit(w http.ResponseWriter, r *http.Request) {
	link := rl.lookupLink(w, r)
	if link == nil {
		return
	}
	if link.Kind == LinkKindText {
		rl.shareText(w, r, link)
		return
	}
	rl.shareFiles(w, r, link)
}

func (rl *Relay) shareFiles(w http.ResponseWriter, r *http.Request, link *Link) {
	rc := &rl.cfg.Relay
	agent, ok := rc.AgentByName(link.Target)
	if !ok {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	if rl.spoolFull() {
		rl.respondSpoolFull(w)
		return
	}
	if !strings.HasPrefix(r.Header.Get(HeaderContentType), MultipartFormPrefix) {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgNotMultipart)
		return
	}
	batch, err := rl.store.GetBatch(link.BatchID)
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	bodyCap := int64(link.MaxFiles-link.UsedFiles)*link.MaxFileBytes + MaxMultipartOverhead
	if link.MaxTotalBytes > 0 && link.MaxTotalBytes-link.UsedBytes+MaxMultipartOverhead < bodyCap {
		bodyCap = link.MaxTotalBytes - link.UsedBytes + MaxMultipartOverhead
	}
	if r.ContentLength > bodyCap {
		RespondError(w, http.StatusRequestEntityTooLarge, ErrCodeTooLarge, ErrMsgRequestTooLarge)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
	mr, err := r.MultipartReader()
	if err != nil {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgNotMultipart)
		return
	}
	resp := &UploadResponse{Results: []UploadFileResult{}}
	seen := map[string]bool{}
	parts := 0
	// All-or-nothing, as for owner uploads: stage every part, commit in one transaction
	// at clean EOF; on any error discard the blobs and give back the reserved counters.
	var staged []stagedFile
	aborted := false // policy abort (too many parts): staged files are kept, the answer says so
	committed := false
	// Panic safety: unless the commit succeeded, staged blobs and counters are given back.
	defer func() {
		if !committed {
			rl.discardStaged(link, &staged)
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			rl.discardStaged(link, &staged)
			rl.respondIngestError(w, err, resp)
			return
		}
		parts++
		if parts > link.MaxFiles+MaxRefusedParts || resp.Refused > MaxRefusedParts {
			aborted = true
			break
		}
		name, isFile, nerr := rawPartFilename(part.Header)
		if !isFile || part.FormName() != FormFieldFiles {
			_ = part.Close()
			continue
		}
		res := UploadFileResult{Name: clipName(name)}
		if nerr != nil {
			res.Error = nerr.Error()
		} else if verr := ValidateName(name); verr != nil {
			res.Error = verr.Error()
		} else if seen[name] {
			res.Error = ErrMsgNameDuplicate
		} else if taken, _ := rl.store.NameTaken(batch.Target, batch.Root, batch.Subdir, name); taken {
			res.Error = ErrMsgNameExists
		}
		if res.Error != "" {
			rl.refuseShare(r, resp, res, batch)
			_ = part.Close()
			continue
		}
		seen[name] = true

		// Counters are enforced atomically BEFORE the file is accepted.
		budget, rerr := rl.store.ReserveFile(link.ID, rl.now())
		if rerr != nil {
			res.Error = reserveMessage(rerr)
			rl.refuseShare(r, resp, res, batch)
			_ = part.Close()
			if errors.Is(rerr, ErrLinkGone) || errors.Is(rerr, ErrTooManyFiles) || errors.Is(rerr, ErrTotalTooBig) {
				break
			}
			continue
		}
		fileID, _ := RandomHex(RandomIDBytes)
		gr := rl.gate.reader(rl, limitedPart(w, part, budget))
		sr, serr := rl.spool.Store(fileID, gr, agent.recipient)
		if serr != nil {
			gr.finish()
			_ = rl.store.ReleaseFile(link.ID)
			var mbe *http.MaxBytesError
			if errors.As(serr, &mbe) {
				res.Error = ErrMsgFileTooLarge
				rl.refuseShare(r, resp, res, batch)
				_ = part.Close()
				continue
			}
			rl.discardStaged(link, &staged)
			rl.respondIngestError(w, serr, resp)
			return
		}
		if cerr := rl.store.CommitBytes(link.ID, sr.Size); cerr != nil {
			rl.spool.Remove(sr.Name)
			gr.finish()
			_ = rl.store.ReleaseFile(link.ID)
			res.Error = ErrMsgTotalTooLarge
			rl.refuseShare(r, resp, res, batch)
			continue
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
		if cerr := rl.store.CommitBatch(batch, false, stagedRecs(staged)); cerr != nil {
			rl.discardStaged(link, &staged)
			if errors.Is(cerr, ErrNameExists) {
				RespondError(w, http.StatusConflict, ErrCodeConflict, ErrMsgNameExists)
				return
			}
			rl.logger.Error(LogMsgInternalError, LogFieldError, cerr)
			RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
			return
		}
		committed = true
		for _, sf := range staged {
			sf.gr.finish()
			UploadsTotal.Inc()
			UploadBytesTotal.Add(float64(sf.rec.Size))
			LinkUsesTotal.WithLabelValues(LinkKindFiles).Inc()
			size := sf.rec.Size
			rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkUse, Path: batch.Root + "/" + batch.Subdir + "/" + sf.rec.Name,
				FileSize: &size, Target: batch.Target, BatchID: batch.ID, LinkID: link.ID, Success: true})
		}
	}
	if aborted {
		rl.abortIngest(w, resp)
		return
	}
	rl.finishShare(w, r, link, resp)
}

func reserveMessage(err error) string {
	switch {
	case errors.Is(err, ErrTooManyFiles):
		return ErrMsgTooManyFiles
	case errors.Is(err, ErrTotalTooBig):
		return ErrMsgTotalTooLarge
	case errors.Is(err, ErrLinkGone), errors.Is(err, ErrLinkNotFound):
		return ErrMsgLinkGone
	}
	return ErrMsgInternal
}

func (rl *Relay) refuseShare(r *http.Request, resp *UploadResponse, res UploadFileResult, b *Batch) {
	rl.refuseFile(r, resp, res, b, AuditActionLinkRefused)
}

func (rl *Relay) finishShare(w http.ResponseWriter, r *http.Request, link *Link, resp *UploadResponse) {
	status := http.StatusOK
	if resp.Accepted == 0 {
		status = http.StatusUnprocessableEntity
		if len(resp.Results) == 0 {
			status = http.StatusBadRequest
			resp.Results = append(resp.Results, UploadFileResult{Error: ErrMsgNoFiles})
		}
	}
	if wantsJSON(r) {
		RespondJSON(w, status, resp)
		return
	}
	var problems []string
	for _, res := range resp.Results {
		if res.Error != "" {
			problems = append(problems, fmt.Sprintf(MsgFileRefusedFmt, res.Name, res.Error))
		}
	}
	msg := ""
	if resp.Accepted > 0 {
		msg = MsgShareFilesOK
	}
	fresh, err := rl.store.LinkByID(link.ID)
	if err != nil {
		fresh = link
	}
	rl.renderShare(w, fresh, status, msg, problems, r)
}

func (rl *Relay) shareText(w http.ResponseWriter, r *http.Request, link *Link) {
	rc := &rl.cfg.Relay
	agent, ok := rc.AgentByName(link.Target)
	if !ok {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	if rl.spoolFull() {
		rl.respondSpoolFull(w)
		return
	}
	// A urlencoded body can be ~3x the text; bound it before parsing.
	r.Body = http.MaxBytesReader(w, r.Body, int64(link.MaxTextLen)*TextFormExpansion+MaxFormBytes)
	if err := r.ParseForm(); err != nil {
		RespondError(w, http.StatusRequestEntityTooLarge, ErrCodeTooLarge, ErrMsgTextTooLong)
		return
	}
	text := r.PostForm.Get(FormFieldText)
	problem := ""
	switch {
	case text == "":
		problem = ErrMsgTextEmpty
	case len(text) > link.MaxTextLen:
		problem = ErrMsgTextTooLong
	}
	if problem != "" { // refused before any counter or encryption work
		rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionLinkRefused, LinkID: link.ID, Error: problem})
		if wantsJSON(r) {
			RespondError(w, http.StatusUnprocessableEntity, ErrCodeBadRequest, problem)
			return
		}
		rl.renderShare(w, link, http.StatusUnprocessableEntity, "", []string{problem}, r)
		return
	}
	length := len(text)
	if err := rl.store.ReserveSubmission(link.ID, rl.now()); err != nil {
		rl.renderGone(w, http.StatusGone, ErrMsgLinkGone)
		return
	}
	fail := func(err error) {
		_ = rl.store.ReleaseSubmission(link.ID)
		if errors.Is(err, ErrSpoolFull) {
			rl.respondSpoolFull(w)
			return
		}
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
	}
	now := rl.now().UTC()
	// Inner layer: only the vsec-held identity can open it. The relay never holds it.
	inner, err := EncryptBytes([]byte(text), rc.textRecipient)
	text = ""
	if err != nil {
		fail(err)
		return
	}
	name, err := NewTextFileName(now)
	if err != nil {
		fail(err)
		return
	}
	batch, err := rl.store.GetBatch(link.BatchID)
	if err != nil {
		fail(err)
		return
	}
	fileID, _ := RandomHex(RandomIDBytes)
	// Outer layer: the same spool path as any file (to the agent's recipient).
	gr := rl.gate.reader(rl, bytes.NewReader(inner))
	sr, err := rl.spool.Store(fileID, gr, agent.recipient)
	if err != nil {
		gr.finish()
		fail(err)
		return
	}
	cmdID, _ := RandomHex(RandomIDBytes)
	frec := FileRec{ID: fileID, BatchID: batch.ID, Name: name, Size: sr.Size, SHA256: sr.SHA256,
		SpoolPath: sr.Name, CipherSize: sr.CipherSize, CreatedAt: now}
	if err := rl.store.AddFileAndDeliver(batch, frec, cmdID); err != nil {
		rl.spool.Remove(sr.Name)
		gr.finish()
		fail(err)
		return
	}
	gr.finish()
	UploadsTotal.Inc()
	LinkUsesTotal.WithLabelValues(LinkKindText).Inc()
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionTextSubmit, LinkID: link.ID, Target: batch.Target,
		BatchID: batch.ID, Length: &length, Success: true})
	if wantsJSON(r) {
		RespondOK(w, map[string]bool{"ok": true})
		return
	}
	// Nothing about the submission is shown back.
	fresh := rl.freshLink(link)
	if !fresh.Usable(rl.now()) {
		rl.renderGone(w, http.StatusOK, MsgShareTextOK)
		return
	}
	rl.renderShare(w, fresh, http.StatusOK, MsgShareTextOK, nil, r)
}

func (rl *Relay) freshLink(l *Link) *Link {
	if f, err := rl.store.LinkByID(l.ID); err == nil {
		return f
	}
	return l
}
