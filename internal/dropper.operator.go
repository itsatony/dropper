package dropper

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"
)

// OperatorEnv carries everything the operator CLI takes from the process, so tests can
// replace it. The CLI always runs against the relay's own config and state directory.
type OperatorEnv struct {
	StdinIsTTY bool
	Stdout     io.Writer
	Stderr     io.Writer
	Now        func() time.Time
	// Who returns the OS user name and uid of this process.
	Who func() (name, uid string)
	// Getuid returns the uid of this process.
	Getuid func() int
	// LoadConfig loads the relay config (the same loader `dropper relay` uses).
	LoadConfig func(path string) (*Config, error)
}

// DefaultOperatorEnv wires the real process environment.
func DefaultOperatorEnv() OperatorEnv {
	return OperatorEnv{
		StdinIsTTY: isCharDevice(os.Stdin),
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Now:        time.Now,
		Who: func() (string, string) {
			if u, err := user.Current(); err == nil {
				return u.Username, u.Uid
			}
			return "", fmt.Sprint(os.Getuid())
		},
		Getuid:     os.Getuid,
		LoadConfig: LoadConfig,
	}
}

func isCharDevice(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// RunLink dispatches `dropper link <create|list|revoke>`.
func RunLink(args []string, env OperatorEnv) error {
	if len(args) == 0 {
		_, _ = fmt.Fprint(env.Stderr, LinkUsage)
		return errors.New("missing link subcommand")
	}
	switch args[0] {
	case LinkSubCreate:
		return runLinkCreate(args[1:], env)
	case LinkSubList:
		return runLinkList(args[1:], env)
	case LinkSubRevoke:
		return runLinkRevoke(args[1:], env)
	default:
		_, _ = fmt.Fprint(env.Stderr, LinkUsage)
		return fmt.Errorf("unknown link subcommand %q", args[0])
	}
}

// operatorGuard enforces explicit operator intent for state-changing verbs.
func operatorGuard(operator, yes bool, env OperatorEnv) error {
	if !operator {
		return errors.New(ErrMsgOperatorFlag)
	}
	if !env.StdinIsTTY && !yes {
		return errors.New(ErrMsgOperatorTTY)
	}
	return nil
}

func newFlagSet(name string, env OperatorEnv) *flag.FlagSet {
	fs := flag.NewFlagSet(ModeLink+" "+name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	return fs
}

// clampFlag bounds an operator-supplied number so the int conversions and the MiB/KiB
// multiplications below cannot wrap into a valid-looking value; BuildLink then refuses it.
func clampFlag(n int64) int64 { return max(-1, min(n, FlagNumberCeiling)) }

func validateAs(s string) error {
	if len(s) > OperatorAsMaxLen || !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return errors.New(ErrMsgOperatorAs)
	}
	return nil
}

// parseExpiry accepts "7d" (days) or any Go duration ("36h"). It must be positive; the
// 30-day cap is enforced by BuildLink, the same code the owner route uses.
func parseExpiry(s string) (time.Duration, error) {
	var d time.Duration
	if n, ok := strings.CutSuffix(s, DaysSuffix); ok {
		days, err := parseIntStrict(n)
		if err != nil || days > int64(MaxLinkExpiry/(HoursPerDay*time.Hour))+1 {
			return 0, errors.New(ErrMsgOperatorExpires)
		}
		d = time.Duration(days) * HoursPerDay * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, errors.New(ErrMsgOperatorExpires)
		}
	}
	if d <= 0 {
		return 0, errors.New(ErrMsgOperatorExpires)
	}
	return d, nil
}

func parseIntStrict(s string) (int64, error) {
	var n int64
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int64(r-'0')
		if n > 1<<40 {
			return 0, errors.New("too large")
		}
	}
	return n, nil
}

// loadRelayConfig loads the relay config and requires the relay's own state to exist.
func loadRelayConfig(env OperatorEnv, configPath string) (*Config, string, error) {
	cfg, err := env.LoadConfig(configPath)
	if err != nil {
		return nil, "", err
	}
	rc := &cfg.Relay
	// A missing state dir or database means this is not the relay's state: never create one.
	if st, err := os.Stat(rc.StateDir); err != nil || !st.IsDir() {
		return nil, "", fmt.Errorf("%s: %s", ErrMsgStoreOpen, rc.StateDir)
	}
	dbPath := filepath.Join(rc.StateDir, DefaultDBFile)
	if st, err := os.Stat(dbPath); err != nil || !st.Mode().IsRegular() {
		return nil, "", errors.New(ErrMsgOperatorNoDB)
	}
	return cfg, dbPath, nil
}

func fileOwnerUID(path string) (int, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(sys.Uid), true
}

// requireStateOwner refuses a uid that does not own both the state dir and the database.
func requireStateOwner(env OperatorEnv, stateDir, dbPath string) error {
	me := env.Getuid()
	for _, p := range []string{stateDir, dbPath} {
		if owner, ok := fileOwnerUID(p); !ok || owner != me {
			return errors.New(ErrMsgOperatorUID)
		}
	}
	return nil
}

// openOperatorState opens the relay's own store and (existing) audit log for a state-changing
// verb. It never starts the relay (no listener, no spool sweep) and never creates state: it
// refuses a uid that owns neither the state dir nor the database (root would create root-owned
// -wal/-shm files the relay cannot use), a missing database and a missing audit file.
func openOperatorState(env OperatorEnv, configPath string) (*Config, *Store, *AuditLogger, error) {
	cfg, dbPath, err := loadRelayConfig(env, configPath)
	if err != nil {
		return nil, nil, nil, err
	}
	rc := &cfg.Relay
	if err := requireStateOwner(env, rc.StateDir, dbPath); err != nil {
		return nil, nil, nil, err
	}
	audit, err := OpenExistingAuditLogger(rc.AuditLogPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", ErrMsgOperatorAudit, err)
	}
	store, err := OpenStore(dbPath)
	if err != nil {
		_ = audit.Close()
		return nil, nil, nil, err
	}
	return cfg, store, audit, nil
}

// openOperatorReadOnly opens the store read-only: no schema, no migration, no audit logger.
func openOperatorReadOnly(env OperatorEnv, configPath string) (*Store, error) {
	cfg, dbPath, err := loadRelayConfig(env, configPath)
	if err != nil {
		return nil, err
	}
	// Even read-only, SQLite may create -shm/-wal next to a WAL db when the relay is down.
	if err := requireStateOwner(env, cfg.Relay.StateDir, dbPath); err != nil {
		return nil, err
	}
	return OpenStoreReadOnly(dbPath)
}

func (env OperatorEnv) auditBase(asName string) AuditEntry {
	name, uid := env.Who()
	return AuditEntry{Via: OperatorVia, Actor: OperatorCreator, OSUser: name, UID: uid, AsName: asName, Success: true}
}

func runLinkCreate(args []string, env OperatorEnv) error {
	fs := newFlagSet(LinkSubCreate, env)
	configPath := fs.String(FlagConfigName, "", FlagConfigUsage)
	operator := fs.Bool(FlagOperator, false, FlagOperatorUsage)
	yes := fs.Bool(FlagYes, false, FlagYesUsage)
	as := fs.String(FlagAs, "", FlagAsUsage)
	kind := fs.String(FlagKind, "", FlagKindUsage)
	target := fs.String(FlagTarget, "", "target machine name")
	root := fs.String(FlagRoot, "", "upload root key: code or tmp")
	subdir := fs.String(FlagSubdir, "", "predefined subdir name")
	label := fs.String(FlagLabel, "", "label shown on the share page")
	maxSize := fs.Int64(FlagMaxSize, DefaultLinkMaxFileBytes/BytesPerMiB, "files: max size per file in MiB")
	maxCount := fs.Int64(FlagMaxCount, DefaultLinkMaxFiles, "files: max number of files")
	maxTotal := fs.Int64(FlagMaxTotal, 0, "files: max total MiB (0 = files x size)")
	maxLength := fs.Int64(FlagMaxLength, DefaultTextMaxLen/BytesPerKiB, "text: max length in KiB")
	maxSubm := fs.Int64(FlagMaxSubmissions, DefaultTextMaxSubmissions, "text: max submissions")
	expires := fs.String(FlagExpires, "7d", "expiry: 7d, 36h ... (max 30d)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New(ErrMsgOperatorArgs)
	}
	if err := operatorGuard(*operator, *yes, env); err != nil {
		return err
	}
	if err := validateAs(*as); err != nil {
		return err
	}
	k := *kind
	switch k {
	case OperatorKindFile:
		k = LinkKindFiles
	case LinkKindText:
	default:
		return errors.New(ErrMsgOperatorKind)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	fileOnly, textOnly := []string{FlagMaxSize, FlagMaxCount, FlagMaxTotal}, []string{FlagMaxLength, FlagMaxSubmissions}
	wrong := textOnly
	if k == LinkKindText {
		wrong = fileOnly
	}
	for _, n := range wrong {
		if set[n] {
			return fmt.Errorf("--%s: %s", n, ErrMsgOperatorMix)
		}
	}
	exp, err := parseExpiry(*expires)
	if err != nil {
		return err
	}

	cfg, store, audit, err := openOperatorState(env, *configPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close(); _ = audit.Close() }()
	rc := &cfg.Relay

	// Same unit conversions as handleLinkCreate (MiB, KiB), then the same BuildLink.
	p := LinkParams{
		Kind: k, Target: *target, Root: *root, Subdir: *subdir, Label: *label,
		MaxFileBytes: clampFlag(*maxSize) * BytesPerMiB, MaxFiles: int(clampFlag(*maxCount)), MaxTotalBytes: clampFlag(*maxTotal) * BytesPerMiB,
		MaxTextLen: int(clampFlag(*maxLength) * BytesPerKiB), MaxSubmissions: int(clampFlag(*maxSubm)), Expiry: exp,
	}
	link, batch, token, err := BuildLink(p, env.Now().UTC(), OperatorCreator, rc.MaxUploadBytes, func(n string) bool { _, ok := rc.AgentByName(n); return ok })
	if err != nil {
		return err
	}
	// Audit first: no link can exist without its line. A failed write aborts before any change.
	e := env.auditBase(*as)
	e.Action, e.Target, e.LinkID, e.Path = AuditActionLinkCreate, link.Target, link.ID, link.Root+"/"+link.Subdir
	if err := audit.LogErr(e); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOperatorAudit, err)
	}
	if err := store.CreateLink(*link, *batch); err != nil {
		e.Success, e.Error = false, "create failed"
		if aerr := audit.LogErr(e); aerr != nil {
			_, _ = fmt.Fprintf(env.Stderr, "%s (link %s)\n", ErrMsgOperatorAuditLost, link.ID)
		}
		return err
	}
	_, _ = fmt.Fprintf(env.Stderr, OperatorSummaryFormat, link.ID, link.Kind, link.Target, link.Root, link.Subdir, link.ExpiresAt.Format(time.RFC3339))
	if _, err := fmt.Fprintln(env.Stdout, rc.PublicURL+RouteSharePrefix+token); err != nil {
		return fmt.Errorf("%s: %s: %w", ErrMsgOperatorStdout, link.ID, err)
	}
	return nil
}

func runLinkList(args []string, env OperatorEnv) error {
	fs := newFlagSet(LinkSubList, env)
	configPath := fs.String(FlagConfigName, "", FlagConfigUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New(ErrMsgOperatorArgs)
	}
	store, err := openOperatorReadOnly(env, *configPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	links, err := store.ListLinks()
	if err != nil {
		return err
	}
	now := env.Now()
	tw := tabwriter.NewWriter(env.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprint(tw, OperatorListHeader)
	for _, l := range links {
		state := OperatorStateActive
		switch {
		case l.Revoked:
			state = OperatorStateRevoked
		case !now.Before(l.ExpiresAt):
			state = OperatorStateExpired
		case !l.Usable(now):
			state = OperatorStateUsedUp
		}
		used, max := l.UsedFiles, l.MaxFiles
		if l.Kind == LinkKindText {
			used, max = l.UsedSubmiss, l.MaxSubmissions
		}
		_, _ = fmt.Fprintf(tw, OperatorListRowFormat, l.ID, l.Kind, l.Target, l.Root, l.Subdir, used, max, l.ExpiresAt.Format(time.RFC3339), state, tsvSafe(l.Label))
	}
	return tw.Flush()
}

// tsvSafe keeps a label from breaking the table or injecting terminal escapes.
func tsvSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}

func runLinkRevoke(args []string, env OperatorEnv) error {
	fs := newFlagSet(LinkSubRevoke, env)
	configPath := fs.String(FlagConfigName, "", FlagConfigUsage)
	operator := fs.Bool(FlagOperator, false, FlagOperatorUsage)
	yes := fs.Bool(FlagYes, false, FlagYesUsage)
	as := fs.String(FlagAs, "", FlagAsUsage)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(ErrMsgOperatorLinkID)
	}
	if err := operatorGuard(*operator, *yes, env); err != nil {
		return err
	}
	if err := validateAs(*as); err != nil {
		return err
	}
	_, store, audit, err := openOperatorState(env, *configPath)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close(); _ = audit.Close() }()
	id := fs.Arg(0)
	l, err := store.LinkByID(id)
	if err != nil {
		return err
	}
	if l.Revoked {
		_, _ = fmt.Fprintf(env.Stderr, OperatorAlreadyRevokedFormat, id)
		return nil
	}
	e := env.auditBase(*as)
	e.Action, e.LinkID = AuditActionLinkRevoke, id
	if err := audit.LogErr(e); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOperatorAudit, err)
	}
	if err := store.RevokeLink(id); err != nil {
		e.Success, e.Error = false, "revoke failed"
		if aerr := audit.LogErr(e); aerr != nil {
			_, _ = fmt.Fprintf(env.Stderr, "%s (link %s)\n", ErrMsgOperatorAuditLost, id)
		}
		return err
	}
	_, _ = fmt.Fprintf(env.Stderr, OperatorRevokedFormat, id)
	return nil
}
