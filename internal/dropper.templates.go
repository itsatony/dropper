package dropper

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"path"
	"strings"
	"time"
)

// TemplateSet holds the page templates. Each page is the layout cloned with the page
// template parsed into it, so {{define "content"}} blocks never collide.
type TemplateSet struct {
	pages map[string]*template.Template
}

func templateFuncMap() template.FuncMap {
	return template.FuncMap{
		"formatSize":    FormatFileSize,
		"formatBytes":   func(n uint64) string { return FormatFileSize(int64(min(n, math.MaxInt64))) }, //nolint:gosec // clamped
		"formatSizePtr": func(n *int64) string { return FormatFileSize(*n) },
		"formatTime":    func(t time.Time) string { return t.UTC().Format(ModTimeDisplay) },
		"rootLabel":     RootLabel,
		"batchURL":      func(id string) string { return fmt.Sprintf(RouteBatchDeleteFmt, id) },
		"mib":           func(b int64) int64 { return b / BytesPerMiB },
		"kib":           func(n int) int { return n / int(BytesPerKiB) },
	}
}

// FormatFileSize formats a byte count for display (binary units).
func FormatFileSize(size int64) string {
	units := []string{SizeUnitB, SizeUnitKB, SizeUnitMB, SizeUnitGB, SizeUnitTB}
	if size < SizeStep {
		return fmt.Sprintf(SizeFormatBytes, size, SizeUnitB)
	}
	f := float64(size)
	i := 0
	for f >= SizeStep && i < len(units)-1 {
		f /= SizeStep
		i++
	}
	return fmt.Sprintf(SizeFormatDec, f, units[i])
}

// shortDuration formats a duration to the minute without zero units: 24h, 1h30m, 5m.
func shortDuration(d time.Duration) string {
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	if s == "" {
		return "less than 1m"
	}
	return s
}

// NewTemplateSet parses all templates from the (embedded) filesystem.
func NewTemplateSet(templateFS fs.FS) (*TemplateSet, error) {
	if templateFS == nil {
		return nil, fmt.Errorf("%s: nil filesystem", ErrMsgTemplateSet)
	}
	layout := path.Join(TemplateBaseDir, TemplateLayout)
	base, err := template.New(TemplateLayout).Funcs(templateFuncMap()).ParseFS(templateFS, layout, path.Join(TemplateBaseDir, TemplateShell))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgTemplateParse, err)
	}
	pageFiles := map[string]string{
		PageOwner:     TemplateOwner,
		PageLinks:     TemplateLinks,
		PageServe:     TemplateServe,
		PageLogs:      TemplateLogs,
		PageFiles:     TemplateFiles,
		PageMachines:  TemplateMachines,
		PageClipboard: TemplateClipboard,
		PageDownload:  TemplateDownload,
		PageShare:     TemplateShare,
		PageGone:      TemplateGone,
	}
	pages := make(map[string]*template.Template, len(pageFiles))
	for name, file := range pageFiles {
		clone, err := base.Clone()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ErrMsgTemplateParse, err)
		}
		if _, err := clone.ParseFS(templateFS, path.Join(TemplateBaseDir, file)); err != nil {
			return nil, fmt.Errorf("%s: page %s: %w", ErrMsgTemplateParse, name, err)
		}
		pages[name] = clone
	}
	return &TemplateSet{pages: pages}, nil
}

// RenderPage renders a full page into a buffer first, so a template error never
// commits a half-written response.
func (ts *TemplateSet) RenderPage(w http.ResponseWriter, page string, status int, data any) error {
	tmpl, ok := ts.pages[page]
	if !ok {
		return fmt.Errorf("%s: unknown page %q", ErrMsgTemplateRender, page)
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, TemplateLayout, data); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgTemplateRender, err)
	}
	w.Header().Set(HeaderContentType, ContentTypeHTML)
	w.Header().Set(HeaderCacheControl, ValueNoStore)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
	return nil
}
