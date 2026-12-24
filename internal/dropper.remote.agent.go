package dropper

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// This file is everything the relay can ask of a machine through the tunnel. Each request is
// checked against THIS machine's configuration: serve_roots, preview_ports and actions. All
// three are empty by default, so a relay (even a compromised one) gets only the status.

// agentAPI answers the relay's requests on the agent.
type agentAPI struct {
	cfg    *AgentConfig
	logger *slog.Logger
	proxy  *httputil.ReverseProxy
	mu     sync.Mutex
	busy   map[string]bool
}

func newAgentAPI(cfg *AgentConfig, logger *slog.Logger) http.Handler {
	a := &agentAPI{cfg: cfg, logger: logger, busy: map[string]bool{}}
	a.proxy = a.previewProxy()
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+AgentPathStatus, a.status)
	mux.HandleFunc("GET "+AgentPathList, a.list)
	mux.HandleFunc("GET "+AgentPathRead, a.read)
	mux.HandleFunc("POST "+AgentPathAction+"{name}", a.action)
	sem := make(chan struct{}, TunnelMaxStreams)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sem <- struct{}{}
		defer func() { <-sem }()
		// The relay always sets or removes this header itself; its presence selects the preview.
		if r.Header.Get(HeaderPreview) != "" {
			a.preview(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func agentRefuse(w http.ResponseWriter, status int, msg string) {
	RespondJSON(w, status, ErrorBody{Code: ErrCodeBadRequest, Message: msg})
}

// --- status ---

// ActionInfo describes one saved action (never its environment or output).
type ActionInfo struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Command string `json:"command"`
	Confirm bool   `json:"confirm"`
}

// DiskInfo is the usage of one filesystem.
type DiskInfo struct {
	Path  string `json:"path"`
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`
}

// UsedPercent is the share of the disk in use.
func (d DiskInfo) UsedPercent() int { return percentUsed(d.Total, d.Free) }

// MachineStatus is what the machines page shows.
type MachineStatus struct {
	Host         string       `json:"host"`
	OS           string       `json:"os"`
	Version      string       `json:"version"`
	Uptime       int64        `json:"uptime"`
	CPUs         int          `json:"cpus"`
	Load         [3]float64   `json:"load"`
	MemTotal     uint64       `json:"mem_total"`
	MemAvailable uint64       `json:"mem_available"`
	Disks        []DiskInfo   `json:"disks"`
	Failed       []string     `json:"failed"`
	Actions      []ActionInfo `json:"actions"`
	Roots        []string     `json:"roots"`
	Ports        []string     `json:"ports"`
}

// MemUsedPercent is the share of memory in use.
func (m *MachineStatus) MemUsedPercent() int { return percentUsed(m.MemTotal, m.MemAvailable) }

func percentUsed(total, free uint64) int {
	if total == 0 || free > total {
		return 0
	}
	return int((total - free) * 100 / total)
}

func (a *agentAPI) status(w http.ResponseWriter, r *http.Request) {
	s := MachineStatus{Version: appVersion(), CPUs: runtime.NumCPU(), OS: osName(), Ports: a.cfg.PreviewPorts}
	s.Host, _ = os.Hostname()
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		_, _ = fmt.Sscan(string(raw), &s.Load[0], &s.Load[1], &s.Load[2])
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		var up float64
		_, _ = fmt.Sscan(string(raw), &up)
		s.Uptime = int64(up)
	}
	s.MemTotal, s.MemAvailable = memInfo()
	s.Disks = diskInfo("/", a.cfg.home)
	for _, sr := range a.cfg.ServeRoots {
		s.Roots = append(s.Roots, a.display(sr))
	}
	s.Failed = failedUnits(r.Context())
	for _, x := range a.cfg.Actions {
		s.Actions = append(s.Actions, ActionInfo{Name: x.Name, Label: x.Label, Command: strings.Join(x.Command, " "), Confirm: x.Confirm})
	}
	RespondOK(w, s)
}

func osName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func memInfo() (total, available uint64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var key string
		var kib uint64
		if n, _ := fmt.Sscan(sc.Text(), &key, &kib); n != 2 {
			continue
		}
		switch key {
		case "MemTotal:":
			total = kib << 10
		case "MemAvailable:":
			available = kib << 10
		}
	}
	return total, available
}

// diskInfo reports each distinct filesystem once.
func diskInfo(paths ...string) []DiskInfo {
	var out []DiskInfo
	seen := map[uint64]bool{}
	for _, p := range paths {
		var st syscall.Stat_t
		var fsst syscall.Statfs_t
		if p == "" || syscall.Stat(p, &st) != nil || seen[st.Dev] || syscall.Statfs(p, &fsst) != nil {
			continue
		}
		seen[st.Dev] = true
		out = append(out, DiskInfo{Path: p, Total: fsst.Blocks * uint64(fsst.Bsize), Free: fsst.Bavail * uint64(fsst.Bsize)})
	}
	return out
}

// failedUnits lists failed systemd units of the system and of this user.
func failedUnits(ctx context.Context) []string {
	var out []string
	for _, scope := range []string{"--system", "--user"} {
		cctx, cancel := context.WithTimeout(ctx, StatusCmdTimeout)
		raw, err := exec.CommandContext(cctx, "systemctl", scope, "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager").Output() //nolint:gosec // fixed arguments
		cancel()
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(l); len(f) > 0 && len(out) < MaxFailedUnits {
				out = append(out, f[0])
			}
		}
	}
	return out
}

// --- browsing ---

// FileEntry is one row of a folder listing.
type FileEntry struct {
	Name string    `json:"name"`
	Path string    `json:"path"`
	Dir  bool      `json:"dir"`
	Size int64     `json:"size"`
	Time time.Time `json:"time"`
}

// Listing is a folder on a machine. Hidden counts entries left out by the never-serve list.
type Listing struct {
	Path    string      `json:"path"`
	Parent  string      `json:"parent"`
	Entries []FileEntry `json:"entries"`
	Hidden  int         `json:"hidden"`
	More    int         `json:"more"`
}

// display shortens the home directory to ~.
func (a *agentAPI) display(p string) string {
	if rel, err := filepath.Rel(a.cfg.home, p); a.cfg.home != "" && err == nil && filepath.IsLocal(rel) {
		if rel == NameDot {
			return HomeOnly
		}
		return HomePrefix + rel
	}
	return p
}

func (a *agentAPI) list(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get(QueryParamPath)
	if p == "" {
		l := Listing{}
		for _, sr := range a.cfg.ServeRoots {
			l.Entries = append(l.Entries, FileEntry{Name: a.display(sr), Path: a.display(sr), Dir: true})
		}
		if len(l.Entries) == 0 {
			agentRefuse(w, http.StatusForbidden, ErrMsgFetchDisabled)
			return
		}
		RespondOK(w, l)
		return
	}
	base, rel, err := resolveServePath(a.cfg, p)
	if err != nil {
		agentRefuse(w, http.StatusForbidden, err.Error())
		return
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		agentRefuse(w, http.StatusNotFound, ErrMsgFetchMissing)
		return
	}
	defer func() { _ = root.Close() }()
	d, err := root.Open(rel)
	if err != nil {
		agentRefuse(w, http.StatusNotFound, ErrMsgFetchMissing)
		return
	}
	defer func() { _ = d.Close() }()
	des, err := d.ReadDir(-1)
	if err != nil {
		agentRefuse(w, http.StatusBadRequest, ErrMsgFetchType)
		return
	}
	l := Listing{Path: a.display(filepath.Join(base, rel)), Entries: []FileEntry{}}
	if rel != NameDot {
		l.Parent = a.display(filepath.Join(base, filepath.Dir(rel)))
	}
	sort.Slice(des, func(i, j int) bool {
		if des[i].IsDir() != des[j].IsDir() {
			return des[i].IsDir()
		}
		return strings.ToLower(des[i].Name()) < strings.ToLower(des[j].Name())
	})
	for _, e := range des {
		if NeverServe(e.Name()) || (!e.IsDir() && !e.Type().IsRegular()) || ValidateName(e.Name()) != nil {
			l.Hidden++
			continue
		}
		info, err := e.Info()
		if err == nil && a.cfg.ownSecret(info) {
			l.Hidden++
			continue
		}
		if len(l.Entries) >= MaxListEntries {
			l.More++
			continue
		}
		fe := FileEntry{Name: e.Name(), Path: a.display(filepath.Join(base, rel, e.Name())), Dir: e.IsDir()}
		if err == nil {
			fe.Time = info.ModTime().UTC()
			if !fe.Dir {
				fe.Size = info.Size()
			}
		}
		l.Entries = append(l.Entries, fe)
	}
	RespondOK(w, l)
}

// read sends a file as it is, or a folder as a zip archive.
func (a *agentAPI) read(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get(QueryParamPath)
	src, err := openServeSource(a.cfg, p)
	if err != nil {
		agentRefuse(w, http.StatusForbidden, err.Error())
		return
	}
	defer src.close()
	if src.single {
		f, st, err := openRegular(src.root, src.files[0])
		if err != nil {
			agentRefuse(w, http.StatusNotFound, ErrMsgFetchMissing)
			return
		}
		defer func() { _ = f.Close() }()
		attachmentHeaders(w, src.files[0], ContentTypeOctet)
		http.ServeContent(w, r, "", st.ModTime(), f)
		return
	}
	name := filepath.Base(filepath.Clean(p))
	if ValidateName(name) != nil || name == HomeOnly {
		name = ServeDefaultZipName
	}
	attachmentHeaders(w, name+ServeZipSuffix, ContentTypeZip)
	zw := zip.NewWriter(w)
	for _, n := range src.files {
		if err := zipFile(zw, src.root, n); err != nil {
			a.logger.Warn(LogMsgInternalError, LogFieldError, err)
			panic(http.ErrAbortHandler) // a truncated archive must not look complete
		}
	}
	_ = zw.Close()
}

func zipFile(zw *zip.Writer, root *os.Root, name string) error {
	f, st, err := openRegular(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil // removed since the folder was listed
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	out, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: st.ModTime()})
	if err != nil {
		return err
	}
	_, err = io.Copy(out, f)
	return err
}

// --- live previews ---

// portRange is an inclusive range of ports.
type portRange struct{ lo, hi int }

func parsePortRanges(in []string) ([]portRange, error) {
	var out []portRange
	for _, s := range in {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < MinPreviewPort || b > MaxPreviewPort || a > b {
			return nil, fmt.Errorf("%s: %q", ErrMsgConfigPorts, s)
		}
		out = append(out, portRange{a, b})
	}
	return out, nil
}

func (c *AgentConfig) previewAllowed(port int) bool {
	for _, r := range c.ports {
		if port >= r.lo && port <= r.hi {
			return true
		}
	}
	return false
}

func (a *agentAPI) preview(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.Header.Get(HeaderPreview))
	if err != nil || !a.cfg.previewAllowed(port) {
		agentRefuse(w, http.StatusForbidden, ErrMsgPreviewDenied)
		return
	}
	a.proxy.ServeHTTP(w, r)
}

// previewProxy forwards to a server on this machine's loopback, never to another host.
func (a *agentAPI) previewProxy() *httputil.ReverseProxy {
	d := &net.Dialer{Timeout: PreviewDialTime}
	return &httputil.ReverseProxy{
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(a.logger.Handler(), slog.LevelDebug),
		Transport: &http.Transport{
			DisableCompression: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				c, err := d.DialContext(ctx, network, net.JoinHostPort(PreviewLoopback4, port))
				if err != nil { // many dev servers listen on ::1 only
					c, err = d.DialContext(ctx, network, net.JoinHostPort(PreviewLoopback6, port))
				}
				return c, err
			},
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			host := net.JoinHostPort("localhost", pr.In.Header.Get(HeaderPreview))
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "http", host, host
			pr.Out.Header.Del(HeaderPreview)
			for _, h := range []string{"X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header.Get(h); v != "" {
					pr.Out.Header.Set(h, v)
				}
			}
			if pr.In.Header.Get(HeaderOrigin) != "" { // the relay let only the preview's own origin through
				pr.Out.Header.Set(HeaderOrigin, "http://"+host)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if loc, err := url.Parse(resp.Header.Get("Location")); err == nil && loc.Host != "" && loc.Host == resp.Request.URL.Host {
				loc.Scheme, loc.Host = "", ""
				resp.Header.Set("Location", loc.String())
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			agentRefuse(w, http.StatusBadGateway, ErrMsgPreviewDown)
		},
	}
}

// --- saved actions ---

// AgentAction is one command the owner may start from the web UI. The relay sends only its
// name; the command line comes from this machine's configuration and takes no input.
type AgentAction struct {
	Name    string   `mapstructure:"name"`
	Label   string   `mapstructure:"label"`
	Command []string `mapstructure:"command"`
	Timeout string   `mapstructure:"timeout"`
	Confirm bool     `mapstructure:"confirm"`

	timeout time.Duration
}

var actionNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (c *AgentConfig) resolveRemote() (err error) {
	if c.ports, err = parsePortRanges(c.PreviewPorts); err != nil {
		return err
	}
	seen := map[string]bool{}
	for i := range c.Actions {
		x := &c.Actions[i]
		if !actionNameRE.MatchString(x.Name) || seen[x.Name] || len(x.Command) == 0 || x.Command[0] == "" || len(c.Actions) > MaxActions {
			return fmt.Errorf("%s: %q", ErrMsgConfigActions, x.Name)
		}
		seen[x.Name] = true
		x.Command[0] = ExpandHome(x.Command[0], c.home)
		if x.Label == "" {
			x.Label = x.Name
		}
		x.timeout = DefaultActionTimeout
		if x.Timeout != "" {
			if x.timeout, err = time.ParseDuration(x.Timeout); err != nil || x.timeout <= 0 || x.timeout > MaxActionTimeout {
				return fmt.Errorf("%s: %q", ErrMsgConfigActionTime, x.Name)
			}
		}
	}
	return nil
}

// ActionResult is the outcome of a saved action.
type ActionResult struct {
	Exit      int    `json:"exit"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
	Error     string `json:"error,omitempty"`
	Millis    int64  `json:"millis"`
}

func (a *agentAPI) claim(name string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy[name] {
		return false
	}
	a.busy[name] = true
	return true
}

func (a *agentAPI) release(name string) {
	a.mu.Lock()
	delete(a.busy, name)
	a.mu.Unlock()
}

func (a *agentAPI) action(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for i := range a.cfg.Actions {
		if a.cfg.Actions[i].Name != name {
			continue
		}
		if !a.claim(name) {
			agentRefuse(w, http.StatusConflict, ErrMsgActionBusy)
			return
		}
		defer a.release(name)
		// Not tied to the request: closing the browser tab must not kill a half-done restart.
		res := runAction(context.WithoutCancel(r.Context()), &a.cfg.Actions[i], a.cfg.home)
		a.logger.Info(AuditActionRun, LogFieldAction, name, LogFieldStatus, res.Exit)
		RespondOK(w, res)
		return
	}
	agentRefuse(w, http.StatusNotFound, ErrMsgActionUnknown)
}

func runAction(ctx context.Context, x *AgentAction, dir string) ActionResult {
	ctx, cancel := context.WithTimeout(ctx, x.timeout)
	defer cancel()
	out := &cappedBuffer{max: MaxActionOutput}
	cmd := exec.CommandContext(ctx, x.Command[0], x.Command[1:]...) //nolint:gosec // the command line is this machine's own configuration
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // the whole group
	cmd.WaitDelay = ActionKillGrace
	start := time.Now()
	err := cmd.Run()
	res := ActionResult{Output: strings.ToValidUTF8(out.String(), "\uFFFD"), Truncated: out.cut, Millis: time.Since(start).Milliseconds()}
	var ee *exec.ExitError
	switch {
	case ctx.Err() != nil:
		res.Exit, res.Error = -1, ErrMsgActionTimeout
	case errors.As(err, &ee):
		res.Exit = ee.ExitCode()
	case err != nil && !errors.Is(err, exec.ErrWaitDelay):
		res.Exit, res.Error = -1, ErrMsgActionStart+": "+err.Error()
	}
	return res
}

// cappedBuffer keeps the first max bytes and drops the rest.
type cappedBuffer struct {
	mu  sync.Mutex
	b   bytes.Buffer
	max int
	cut bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.b.Len(); room < len(p) {
		c.cut = true
		c.b.Write(p[:room])
		return len(p), nil
	}
	return c.b.Write(p)
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

// agentError reads the message of a refused agent request.
func agentError(resp *http.Response) error {
	var eb ErrorBody
	_ = json.NewDecoder(io.LimitReader(resp.Body, MaxAckBodyBytes)).Decode(&eb)
	if msg := cleanDetail(eb.Message); msg != "" {
		return servePolicyError(msg)
	}
	return servePolicyError(ErrMsgAgentCall)
}
