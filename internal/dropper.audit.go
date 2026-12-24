package dropper

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"
)

// AuditEntry represents a single audit log entry written as one JSON line.
type AuditEntry struct {
	Timestamp string `json:"timestamp"`
	ClientIP  string `json:"client_ip"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	FileSize  *int64 `json:"file_size,omitempty"` // nil = not applicable; 0 = zero-byte file
	Success   bool   `json:"success"`
	Error     string `json:"error,omitempty"`
	Actor     string `json:"actor,omitempty"`    // owner email or agent name
	Target    string `json:"target,omitempty"`   // target machine
	BatchID   string `json:"batch_id,omitempty"` // delivery batch
	LinkID    string `json:"link_id,omitempty"`  // share link id (never the token)
	ServeID   string `json:"serve_id,omitempty"` // served website or file share
	Length    *int   `json:"length,omitempty"`   // text length only, never the text
	Via       string `json:"via,omitempty"`      // "operator-cli" for actions from the host CLI
	OSUser    string `json:"os_user,omitempty"`  // OS user of the CLI process (inside the container)
	UID       string `json:"uid,omitempty"`      // OS uid of the CLI process
	AsName    string `json:"as,omitempty"`       // self-asserted operator name (--as)
}

// AuditLogger writes audit entries as JSON lines to an append-only log file.
// It is safe for concurrent use.
type AuditLogger struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	logger  *slog.Logger
	enabled bool
}

// NewAuditLogger creates an AuditLogger that appends JSON lines to the file at
// path. If path is empty, the logger is disabled and all Log calls are no-ops.
func NewAuditLogger(path string, logger *slog.Logger) (*AuditLogger, error) {
	if path == "" {
		logger.Info(LogMsgAuditDisabled)
		return &AuditLogger{logger: logger, enabled: false}, nil
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, FilePermissions)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgAuditOpen, err)
	}

	logger.Info(LogMsgAuditStarted, LogFieldAudit, path)

	return &AuditLogger{
		file:    f,
		path:    path,
		logger:  logger,
		enabled: true,
	}, nil
}

// Log writes an audit entry as a single JSON line. If the logger is disabled or
// closed, this is a no-op. The timestamp is auto-set to the current time in
// RFC3339Nano format if not already populated. Errors are logged via slog and
// never returned — audit failures must not break request handling.
func (a *AuditLogger) Log(entry AuditEntry) {
	a.mu.Lock()
	enabled := a.enabled
	a.mu.Unlock()
	if !enabled {
		return
	}

	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(AuditTimestampFormat)
	}

	data, err := json.Marshal(entry)
	if err != nil {
		a.logger.Error(LogMsgAuditWriteErr, LogFieldError, err)
		return
	}

	data = append(data, '\n')

	a.mu.Lock()
	if a.file == nil {
		a.mu.Unlock()
		return
	}
	_, err = a.file.Write(data)
	a.mu.Unlock()

	if err != nil {
		a.logger.Error(LogMsgAuditWriteErr, LogFieldError, err)
	}
}

// NewAuditEntry creates an AuditEntry pre-populated with client IP (extracted
// from the request via chi's RealIP middleware), the given action, and path.
// Timestamp is left empty so that Log fills it at write time.
func NewAuditEntry(r *http.Request, action, path string) AuditEntry {
	return AuditEntry{
		ClientIP: clientIP(r),
		Action:   action,
		Path:     path,
	}
}

// Reopen opens a fresh handle at the same path and swaps it in (logrotate: an external tool
// renames the file, then signals the process). The new file is opened FIRST and the old
// handle is closed after the swap, so no entry is lost and a failed reopen keeps logging to
// the old handle. File I/O is performed outside the mutex.
func (a *AuditLogger) Reopen() error {
	a.mu.Lock()
	enabled := a.enabled
	path := a.path
	a.mu.Unlock()
	if !enabled {
		return nil
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, FilePermissions)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgAuditOpen, err)
	}

	a.mu.Lock()
	old := a.file
	a.file = f
	a.mu.Unlock()

	if old != nil {
		if err := old.Close(); err != nil {
			return fmt.Errorf("%s: %w", ErrMsgAuditClose, err)
		}
	}
	a.logger.Info(LogMsgAuditReopened, LogFieldAudit, path)
	return nil
}

// Close closes the audit log file. It is safe to call on a disabled logger or
// after a previous Close call. After Close returns, all subsequent Log calls
// are no-ops. File I/O and logging are performed outside the mutex.
func (a *AuditLogger) Close() error {
	a.mu.Lock()
	if !a.enabled || a.file == nil {
		a.mu.Unlock()
		return nil
	}
	a.enabled = false
	f := a.file
	a.file = nil
	a.mu.Unlock()

	// Close file and log outside the lock.
	a.logger.Info(LogMsgAuditClosed)
	err := f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgAuditClose, err)
	}
	return nil
}

// OpenExistingAuditLogger opens an audit log that must already exist (no O_CREATE), so a
// wrong config or uid can never mint a fresh audit file. Used by the operator CLI.
func OpenExistingAuditLogger(path string, logger *slog.Logger) (*AuditLogger, error) {
	if path == "" {
		return nil, fmt.Errorf("%s: empty path", ErrMsgAuditOpen)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, FilePermissions)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgAuditOpen, err)
	}
	return &AuditLogger{file: f, path: path, logger: logger, enabled: true}, nil
}

// LogErr is Log that reports a failed write, for callers that must not lose the line.
func (a *AuditLogger) LogErr(entry AuditEntry) error {
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(AuditTimestampFormat)
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled || a.file == nil {
		return fmt.Errorf("%s: closed", ErrMsgAuditOpen)
	}
	_, err = a.file.Write(data)
	return err
}
