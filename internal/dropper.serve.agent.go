package dropper

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

// --- relay side ---

// handleAgentServe receives the tar stream an agent sends for a fetch command.
func (rl *Relay) handleAgentServe(w http.ResponseWriter, r *http.Request) {
	agent := agentName(r)
	v, err := rl.store.ServedByFetch(agent, chi.URLParam(r, URLParamID))
	if err != nil || v.Expired(rl.now()) {
		RespondError(w, http.StatusNotFound, ErrCodeNotFound, ErrMsgCommandNotFound)
		return
	}
	cw, err := rl.newContentWriter()
	if err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	defer cw.close()
	r.Body = http.MaxBytesReader(w, r.Body, rl.cfg.Relay.MaxBatchBytes)
	if err = cw.addTar(r.Body, rl.cfg.Relay.MaxUploadBytes); err == nil {
		err = cw.commit(v)
	}
	if err != nil {
		// The agent acks the failure with this text; a dropped connection is simply retried.
		rl.logger.Warn(LogMsgDeliveryFailedAck, LogFieldAgent, agent, LogFieldError, err)
		msg := ErrMsgServeTar
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			msg = ErrMsgFetchTooBig
		case isServePolicyError(err):
			msg = err.Error()
		}
		RespondError(w, http.StatusUnprocessableEntity, ErrCodeBadRequest, msg)
		return
	}
	v.Files, v.Bytes = cw.files, cw.bytes
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionServeContent, Actor: agent, Target: agent, ServeID: v.ID,
		Path: v.SourcePath, FileSize: &v.Bytes, Success: true})
	RespondOK(w, map[string]int{"files": cw.files})
}

// ackFetch handles an ack that belongs to a fetch command. It reports false when the id is
// not an outstanding fetch. An agent older than 1.3.0 rejects the unknown command kind.
func (rl *Relay) ackFetch(w http.ResponseWriter, r *http.Request, id string, ack AckRequest) bool {
	v, err := rl.store.ServedByFetch(agentName(r), id)
	if err != nil {
		return false
	}
	detail := cleanDetail(ack.Detail)
	if ack.Status == AckStatusRejected && detail == ErrMsgAgentBadCommand {
		detail = ErrMsgServeAgentOld
	}
	if err := rl.store.FailServed(v.ID, detail); err != nil {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return true
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionServeFail, Actor: v.Agent, Target: v.Agent, ServeID: v.ID,
		Path: v.SourcePath, Error: detail})
	RespondOK(w, map[string]string{"status": AckStatusError})
	return true
}

// cleanDetail bounds an agent-supplied message for display.
func cleanDetail(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isSpoofingRune(r) {
			return -1
		}
		return r
	}, s)
	return strings.ToValidUTF8(truncate(s, MaxAckDetailLen), "")
}

// --- agent side ---

// serveSource is a file or folder this machine agreed to serve.
type serveSource struct {
	root   *os.Root // the folder, or the folder that holds the file
	files  []string
	single bool // one file was asked for, not a folder
}

func (s *serveSource) close() { _ = s.root.Close() }

// openServeSource opens a path this machine agrees to serve. Inside a folder, symlinks and
// special files are left out.
func openServeSource(cfg *AgentConfig, p string) (*serveSource, error) {
	base, rel, err := resolveServePath(cfg, p)
	if err != nil {
		return nil, err
	}
	return listServeSource(cfg, base, rel)
}

// resolveServePath decides LOCALLY whether path may be read: it must resolve (symlinks
// included) to a place below one of this machine's serve_roots and must not touch the
// never-serve list. It returns the root and the path below it.
func resolveServePath(cfg *AgentConfig, p string) (base, rel string, err error) {
	if len(cfg.ServeRoots) == 0 {
		return "", "", errors.New(ErrMsgFetchDisabled)
	}
	p = ExpandHome(p, cfg.home)
	if !filepath.IsAbs(p) {
		return "", "", errors.New(ErrMsgServePathAbs)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		if !withinAny(cfg.ServeRoots, filepath.Clean(p)) {
			return "", "", errors.New(ErrMsgFetchOutside) // do not reveal what exists elsewhere
		}
		return "", "", errors.New(ErrMsgFetchMissing)
	}
	for _, sr := range cfg.ServeRoots {
		base, err := filepath.EvalSymlinks(sr)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(base, real)
		if err != nil || !filepath.IsLocal(rel) {
			continue
		}
		st, err := os.Stat(real) //nolint:gosec // just checked to lie below a serve root
		if err != nil {
			return "", "", errors.New(ErrMsgFetchMissing)
		}
		if NeverServe(filepath.ToSlash(rel)) || cfg.ownSecret(st) {
			return "", "", errors.New(ErrMsgFetchDenied)
		}
		return base, rel, nil
	}
	return "", "", errors.New(ErrMsgFetchOutside)
}

func withinAny(roots []string, p string) bool {
	for _, r := range roots {
		if rel, err := filepath.Rel(r, p); err == nil && filepath.IsLocal(rel) {
			return true
		}
	}
	return false
}

// ownSecret reports whether a file is the agent's token or age identity, whatever its name.
func (c *AgentConfig) ownSecret(st fs.FileInfo) bool {
	for _, p := range []string{c.TokenFile, c.IdentityFile} {
		if own, err := os.Stat(p); err == nil && os.SameFile(own, st) {
			return true
		}
	}
	return false
}

func listServeSource(cfg *AgentConfig, base, rel string) (*serveSource, error) {
	outer, err := os.OpenRoot(base)
	if err != nil {
		return nil, errors.New(ErrMsgFetchMissing)
	}
	defer func() { _ = outer.Close() }()
	st, err := outer.Stat(rel)
	if err != nil {
		return nil, errors.New(ErrMsgFetchMissing)
	}
	dir, single := rel, ""
	switch {
	case st.Mode().IsRegular():
		dir, single = filepath.Dir(rel), filepath.Base(rel)
	case !st.IsDir():
		return nil, errors.New(ErrMsgFetchType)
	}
	root, err := outer.OpenRoot(dir)
	if err != nil {
		return nil, errors.New(ErrMsgFetchMissing)
	}
	src := &serveSource{root: root}
	if single != "" {
		src.files, src.single = []string{single}, true
		return src, nil
	}
	var total int64
	err = fs.WalkDir(root.FS(), NameDot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != NameDot && NeverServe(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if err := ValidateServePath(p); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if cfg.ownSecret(info) {
			return nil
		}
		if total += info.Size(); total > cfg.MaxBatchBytes {
			return errors.New(ErrMsgFetchTooBig)
		}
		if len(src.files) >= MaxServeFiles {
			return ErrServeTooMany
		}
		src.files = append(src.files, p)
		return nil
	})
	if err == nil && len(src.files) == 0 {
		err = ErrServeEmpty
	}
	if err != nil {
		src.close()
		return nil, err
	}
	return src, nil
}

func (s *serveSource) writeTar(w io.Writer) error {
	tw := tar.NewWriter(w)
	for _, name := range s.files {
		if err := s.writeFile(tw, name); err != nil {
			return err
		}
	}
	return tw.Close()
}

func (s *serveSource) writeFile(tw *tar.Writer, name string) error {
	f, st, err := openRegular(s.root, name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: st.Size(), Mode: int64(AgentFileMode), ModTime: st.ModTime().Truncate(time.Second)}); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, st.Size())
	return err
}

// fetch streams a local file or folder to the relay.
func (a *Agent) fetch(ctx context.Context, c WorkCommand) *AckResult {
	src, err := openServeSource(a.cfg, c.Path)
	if err != nil {
		return &AckResult{Status: AckStatusError, Detail: err.Error()}
	}
	defer src.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	written := make(chan struct{})
	go func() {
		defer close(written)
		_ = pw.CloseWithError(src.writeTar(pw))
	}()
	defer func() { _ = pr.Close(); <-written }()
	req, err := a.newRequest(ctx, http.MethodPost, PathAgentServe+url.PathEscape(c.ID), pr)
	if err != nil {
		return &AckResult{Status: AckStatusError, Detail: err.Error()}
	}
	req.Header.Set(HeaderContentType, ContentTypeTar)
	resp, err := a.client.Do(req)
	if err != nil {
		return &AckResult{Status: AckStatusError, Detail: fmt.Sprintf("%s: %v", ErrMsgFetchSend, err)}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		var eb ErrorBody
		_ = json.NewDecoder(io.LimitReader(resp.Body, MaxAckBodyBytes)).Decode(&eb)
		return &AckResult{Status: AckStatusError, Detail: fmt.Sprintf("%s (%d): %s", ErrMsgFetchSend, resp.StatusCode, eb.Message)}
	}
	return &AckResult{Status: AckStatusOK}
}
