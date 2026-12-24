package dropper

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"time"
)

// logCategories groups audit actions for the filter on the logs page.
var logCategories = map[string]string{
	AuditActionUpload: LogFilterUploads, AuditActionUploadRefused: LogFilterUploads, AuditActionDelivered: LogFilterUploads,
	AuditActionDeliveryFailed: LogFilterUploads, AuditActionLinkUse: LogFilterUploads, AuditActionTextSubmit: LogFilterUploads,
	AuditActionServeContent: LogFilterUploads, AuditActionServeFail: LogFilterUploads,
	AuditActionFetchFile: LogFilterDownloads, AuditActionPreview: LogFilterShares, AuditActionRun: LogFilterActions,
	AuditActionClipAdd: LogFilterActions, AuditActionClipRemove: LogFilterDeletes,
	AuditActionDownload: LogFilterDownloads, AuditActionDownloadZip: LogFilterDownloads,
	AuditActionLinkCreate: LogFilterShares, AuditActionLinkRefused: LogFilterShares,
	AuditActionServeCreate: LogFilterShares, AuditActionServeUpdate: LogFilterShares,
	AuditActionLinkRevoke: LogFilterDeletes, AuditActionLinkRemove: LogFilterDeletes, AuditActionBatchDelete: LogFilterDeletes,
	AuditActionBatchRemove: LogFilterDeletes, AuditActionDeleteDone: LogFilterDeletes, AuditActionDeleteRefused: LogFilterDeletes,
	AuditActionSpoolPurge: LogFilterDeletes, AuditActionServeStop: LogFilterDeletes, AuditActionServeRemove: LogFilterDeletes,
	AuditActionServeExpire: LogFilterDeletes,
	AuditActionLogin:       LogFilterAuth, AuditActionLoginRefused: LogFilterAuth, AuditActionLogout: LogFilterAuth, AuditActionAgentAuthFail: LogFilterAuth,
}

var logFilters = []string{LogFilterAll, LogFilterUploads, LogFilterDownloads, LogFilterShares, LogFilterDeletes, LogFilterActions, LogFilterAuth}

// LogRow is one audit entry on the logs page.
type LogRow struct {
	AuditEntry
	When string
	Ref  string
}

// readAuditTail returns the newest entries of the audit file first. Only the last
// AuditTailBytes are read, so a large log cannot make the page slow.
func readAuditTail(path, filter string, limit int) ([]LogRow, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	off := max(st.Size()-AuditTailBytes, 0)
	raw, err := io.ReadAll(io.NewSectionReader(f, off, st.Size()-off))
	if err != nil {
		return nil, err
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if off > 0 {
		lines = lines[1:] // first line is cut
	}
	var out []LogRow
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		var e AuditEntry
		if len(lines[i]) == 0 || json.Unmarshal(lines[i], &e) != nil {
			continue
		}
		if filter != LogFilterAll && logCategories[e.Action] != filter {
			continue
		}
		row := LogRow{AuditEntry: e, When: e.Timestamp}
		if t, err := time.Parse(AuditTimestampFormat, e.Timestamp); err == nil {
			row.When = t.UTC().Format(LogTimeDisplay)
		}
		for _, id := range []string{e.BatchID, e.LinkID, e.ServeID} {
			if id != "" {
				row.Ref = id
				break
			}
		}
		out = append(out, row)
	}
	return out, nil
}

func (rl *Relay) handleLogsPage(w http.ResponseWriter, r *http.Request) {
	filter := LogFilterAll
	for _, f := range logFilters {
		if f == r.URL.Query().Get(QueryParamFilter) {
			filter = f
		}
	}
	rows, err := readAuditTail(rl.cfg.Relay.AuditLogPath, filter, LogsPageLimit)
	if err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		RespondError(w, http.StatusInternalServerError, ErrCodeInternal, ErrMsgInternal)
		return
	}
	rl.renderOwner(w, r, PageLogs, http.StatusOK, func(p *OwnerPage) { p.Logs, p.Filter, p.Filters = rows, filter, logFilters })
}
