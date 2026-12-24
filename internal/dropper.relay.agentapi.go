package dropper

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
)

// ctxAgent must differ from every owner key: agent and owner identity never mix.
const ctxAgent ctxKey = 100

func agentName(r *http.Request) string {
	v, _ := r.Context().Value(ctxAgent).(string)
	return v
}

// agentAuth authenticates a per-agent bearer token. Tokens are configured as sha256
// hashes; the comparison is constant time over every configured agent.
func (rl *Relay) agentAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get(HeaderAuthorization)
		if !strings.HasPrefix(h, BearerPrefix) {
			rl.agentAuthFailed(w, r)
			return
		}
		sum := sha256.Sum256([]byte(strings.TrimPrefix(h, BearerPrefix)))
		matched := ""
		for i := range rl.cfg.Relay.Agents {
			a := &rl.cfg.Relay.Agents[i]
			if subtle.ConstantTimeCompare(sum[:], a.tokenHash) == 1 {
				matched = a.Name
			}
		}
		if matched == "" {
			rl.agentAuthFailed(w, r)
			return
		}
		if r.Method == http.MethodGet {
			// authenticated long-poll / blob stream: no read deadline
			_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxAgent, matched)))
	})
}

func (rl *Relay) agentAuthFailed(w http.ResponseWriter, r *http.Request) {
	if rl.agentRL.Allow(clientIP(r)) {
		rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionAgentAuthFail, Error: ErrMsgAgentTokenInvalid})
	} else {
		// limited: audit only every AuditSampleEvery-th denial so a flood cannot fill the log
		if n := rl.authDenied.Add(1); n == 1 || n%AuditSampleEvery == 0 {
			rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionAgentAuthFail, Error: ErrMsgRateLimited})
		}
		RespondError(w, http.StatusTooManyRequests, ErrCodeTooManyReqs, ErrMsgRateLimited)
		return
	}
	RespondError(w, http.StatusUnauthorized, ErrCodeUnauthorized, ErrMsgAgentTokenInvalid)
}

// WorkCommand is one command in the long-poll response. For writes the agent never receives
// a path: only the batch id, the root KEY, the subdir name and the file name. A fetch command
// carries the path the owner typed; the agent checks it against its own serve_roots.
type WorkCommand struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	BatchID         string `json:"batch_id"`
	Root            string `json:"root"`
	Subdir          string `json:"subdir"`
	ExclusiveSubdir bool   `json:"exclusive_subdir"`
	Name            string `json:"name,omitempty"`
	Size            int64  `json:"size,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Path            string `json:"path,omitempty"`
}

// WorkResponse is the body of GET /agent/v1/work.
type WorkResponse struct {
	Commands []WorkCommand `json:"commands"`
}

// AckRequest is the body of POST /agent/v1/ack/{id}.
type AckRequest struct {
	Status      string `json:"status"`
	SHA256      string `json:"sha256,omitempty"`
	WrittenPath string `json:"written_path,omitempty"`
	LocalPath   string `json:"local_path,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

func (rl *Relay) handleAgentWork(w http.ResponseWriter, r *http.Request) {
	agent := agentName(r)
	wait := DefaultWorkWait
	if v := r.URL.Query().Get(QueryParamWait); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= 0 {
			wait = d
		}
	}
	if wait > MaxWorkWait {
		wait = MaxWorkWait
	}
	_ = rl.store.TouchAgent(agent, rl.now())
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(rl.workTick)
	defer tick.Stop()
	for {
		items, err := rl.store.PendingWork(agent, MaxWorkCommands)
		if err != nil {
			rl.logger.Error(LogMsgAgentWorkFailed, LogFieldError, err)
			RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
			return
		}
		fetches, err := rl.store.PendingFetches(agent)
		if err != nil {
			rl.logger.Error(LogMsgAgentWorkFailed, LogFieldError, err)
			RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
			return
		}
		if len(items)+len(fetches) > 0 || wait == 0 {
			resp := WorkResponse{Commands: make([]WorkCommand, 0, len(items)+len(fetches))}
			for _, it := range items {
				resp.Commands = append(resp.Commands, WorkCommand{
					ID: it.ID, Kind: it.Kind, BatchID: it.BatchID, Root: it.Root, Subdir: it.Subdir,
					ExclusiveSubdir: it.BatchKind == BatchKindOwner, Name: it.Name, Size: it.Size, SHA256: it.SHA256,
				})
			}
			for _, f := range fetches {
				resp.Commands = append(resp.Commands, WorkCommand{ID: f.FetchID, Kind: CmdKindFetch, Path: f.SourcePath})
			}
			RespondOK(w, resp)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-rl.stop:
			RespondOK(w, WorkResponse{Commands: []WorkCommand{}})
			return
		case <-deadline.C:
			_ = rl.store.TouchAgent(agent, rl.now())
			RespondOK(w, WorkResponse{Commands: []WorkCommand{}})
			return
		case <-tick.C:
		}
	}
}

func (rl *Relay) handleAgentBlob(w http.ResponseWriter, r *http.Request) {
	agent := agentName(r)
	it, err := rl.store.GetWork(agent, chi.URLParam(r, URLParamID))
	if err != nil || it.Kind != CmdKindDeliver || (it.Status != CmdStatusPending && it.Status != CmdStatusSent) {
		RespondError(w, http.StatusNotFound, ErrCodeNotFound, ErrMsgCommandNotFound)
		return
	}
	f, err := rl.spool.Open(it.SpoolPath)
	if err != nil {
		RespondError(w, http.StatusGone, ErrCodeGone, ErrMsgBlobGone)
		return
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err == nil {
		w.Header().Set(HeaderContentLength, strconv.FormatInt(st.Size(), 10))
	}
	w.Header().Set(HeaderContentType, ContentTypeOctet)
	_, _ = io.Copy(w, f)
}

var validAckStatus = map[string]bool{
	AckStatusOK: true, AckStatusExists: true, AckStatusForeignContent: true, AckStatusUnknownBatch: true,
	AckStatusRejected: true, AckStatusError: true, AckStatusShaMismatch: true,
}

func (rl *Relay) handleAgentAck(w http.ResponseWriter, r *http.Request) {
	agent := agentName(r)
	r.Body = http.MaxBytesReader(w, r.Body, MaxAckBodyBytes)
	var ack AckRequest
	if err := json.NewDecoder(r.Body).Decode(&ack); err != nil || ack.Status == "" {
		RespondError(w, http.StatusBadRequest, ErrCodeBadRequest, ErrMsgAckInvalid)
		return
	}
	if rl.ackFetch(w, r, chi.URLParam(r, URLParamID), ack) {
		return
	}
	it, err := rl.store.GetWork(agent, chi.URLParam(r, URLParamID))
	if err != nil {
		RespondError(w, http.StatusNotFound, ErrCodeNotFound, ErrMsgCommandNotFound)
		return
	}
	status := ack.Status
	if !validAckStatus[status] {
		status = AckStatusError // never use a client-supplied string as a metric label
	}
	if it.Kind == CmdKindDeliver && status == AckStatusOK && !strings.EqualFold(ack.SHA256, it.SHA256) {
		status = AckStatusShaMismatch
	}
	detail := status
	if ack.Detail != "" {
		detail += ": " + truncate(ack.Detail, MaxAckDetailLen)
	}
	spoolName, err := rl.store.CompleteCommand(it, status, detail, rl.now(), ackPaths(it, status, ack))
	if err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	rl.spool.Remove(spoolName) // spool entry is deleted on ack (terminal either way)
	rl.gate.release(0)
	DeliveriesTotal.WithLabelValues(agent, status).Inc()
	action, ok := AuditActionDelivered, status == AckStatusOK
	switch {
	case it.Kind == CmdKindDelete && (ok || status == AckStatusUnknownBatch):
		action, ok = AuditActionDeleteDone, true
	case it.Kind == CmdKindDelete:
		action = AuditActionDeleteRefused
	case !ok:
		action = AuditActionDeliveryFailed
	}
	size := it.Size
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: action, Path: ack.WrittenPath, FileSize: &size, Actor: agent,
		Target: agent, BatchID: it.BatchID, Success: ok, Error: errString(ok, status)})
	if !ok {
		rl.logger.Warn(LogMsgDeliveryFailedAck, LogFieldAgent, agent, LogFieldBatch, it.BatchID, LogFieldStatus, status)
	}
	RespondOK(w, map[string]string{"status": status})
}

func errString(ok bool, status string) string {
	if ok {
		return ""
	}
	return status
}

func (rl *Relay) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	if err := rl.store.TouchAgent(agentName(r), rl.now()); err != nil && !errors.Is(err, context.Canceled) {
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	RespondOK(w, map[string]string{"status": HealthStatusOK})
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ackPaths sanitises the agent-reported paths for storage. They are agent-supplied and
// only ever displayed: an over-long value, a non-absolute local path or one with control
// characters is dropped, and nothing is stored for a failed delivery.
func ackPaths(it *WorkItem, status string, ack AckRequest) AckPaths {
	if it.Kind != CmdKindDeliver || status != AckStatusOK {
		return AckPaths{}
	}
	return AckPaths{Written: cleanDisplayPath(ack.WrittenPath, false), Local: cleanDisplayPath(ack.LocalPath, true)}
}

func cleanDisplayPath(p string, mustBeAbs bool) string {
	if p == "" || len(p) > MaxAckPathLen || (mustBeAbs && !strings.HasPrefix(p, "/")) {
		return ""
	}
	if filepath.Clean(p) != p { // no "..", "//", "/./" or trailing slash
		return ""
	}
	for _, r := range p {
		// control characters and Unicode format characters (bidi overrides, zero-width,
		// BOM) plus line/paragraph separators could disguise the path on screen
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ""
		}
	}
	return p
}
