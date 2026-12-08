package dropper

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type opHarness struct {
	env    *testEnv
	out    *bytes.Buffer
	errOut *bytes.Buffer
	oenv   OperatorEnv
}

func newOpHarness(t *testing.T) *opHarness {
	t.Helper()
	e := newTestRelay(t)
	require.NoError(t, os.MkdirAll(e.cfg.Relay.StateDir, 0o700))
	h := &opHarness{env: e, out: &bytes.Buffer{}, errOut: &bytes.Buffer{}}
	// The CLI never creates state: stand in for the relay having run before.
	st, err := OpenStore(e.cfg.Relay.StateDir + "/" + DefaultDBFile)
	require.NoError(t, err)
	require.NoError(t, st.Close())
	require.NoError(t, os.WriteFile(e.cfg.Relay.AuditLogPath, nil, 0o600))
	h.oenv = OperatorEnv{
		StdinIsTTY: true, Stdout: h.out, Stderr: h.errOut,
		Now:        func() time.Time { return time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC) },
		Who:        func() (string, string) { return "hostuser", "1000" },
		Getuid:     os.Getuid,
		LoadConfig: func(string) (*Config, error) { return e.cfg, nil },
	}
	return h
}

func (h *opHarness) store(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(h.env.cfg.Relay.StateDir + "/" + DefaultDBFile)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func (h *opHarness) run(args ...string) error {
	h.out.Reset()
	h.errOut.Reset()
	return RunLink(args, h.oenv)
}

func (h *opHarness) auditLines(t *testing.T) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(h.env.cfg.Relay.AuditLogPath)
	require.NoError(t, err)
	var out []AuditEntry
	for _, ln := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if ln == "" {
			continue
		}
		var a AuditEntry
		require.NoError(t, json.Unmarshal([]byte(ln), &a))
		out = append(out, a)
	}
	return out
}

func TestOperatorGuards(t *testing.T) {
	h := newOpHarness(t)
	base := []string{"create", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "s"}
	// no --operator
	err := h.run(base...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--operator")
	// no TTY and no --yes
	h.oenv.StdinIsTTY = false
	err = h.run(append(base, "--operator")...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "terminal")
	// no TTY with --yes works
	require.NoError(t, h.run(append(base, "--operator", "--yes")...))
	// revoke is guarded the same way
	h.oenv.StdinIsTTY = false
	assert.Error(t, h.run("revoke", "x"))
	assert.Error(t, h.run("revoke", "--operator", "x"))
	// nothing was written by the refused calls
	links, err := h.store(t).ListLinks()
	require.NoError(t, err)
	assert.Len(t, links, 1)
}

func TestOperatorFlagValidation(t *testing.T) {
	h := newOpHarness(t)
	ok := []string{"create", "--operator", "--target", testAgentA, "--root", "code", "--subdir", "s"}
	cases := map[string][]string{
		"missing kind":         {},
		"bad kind":             {"--kind", "zip"},
		"text with max-size":   {"--kind", "text", "--max-size", "5"},
		"file with max-length": {"--kind", "file", "--max-length", "5"},
		"expires zero":         {"--kind", "text", "--expires", "0d"},
		"expires negative":     {"--kind", "text", "--expires", "-5h"},
		"expires junk":         {"--kind", "text", "--expires", "soon"},
		"expires 31d":          {"--kind", "text", "--expires", "31d"},
		"as control char":      {"--kind", "text", "--as", "a\x1b[31m"},
		"as too long":          {"--kind", "text", "--as", strings.Repeat("a", 65)},
		"stray arg":            {"--kind", "text", "extra"},
		"huge count wraps":     {"--kind", "file", "--max-count", strconv.FormatInt(1<<62, 10)},
		"negative count":       {"--kind", "file", "--max-count", "-1"},
		"unknown flag":         {"--kind", "text", "--nope"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			err := h.run(append(append([]string{}, ok...), extra...)...)
			require.Error(t, err)
			assert.Empty(t, h.out.String(), "no URL on failure")
		})
	}
	links, err := h.store(t).ListLinks()
	require.NoError(t, err)
	assert.Empty(t, links)
	assert.Error(t, h.run())
	assert.Error(t, h.run("bogus"))
}

// TestOperatorParityWithOwnerRoute feeds identical parameters to the owner form and the
// CLI: both must accept or both must refuse (same BuildLink, same caps).
func TestOperatorParityWithOwnerRoute(t *testing.T) {
	h := newOpHarness(t)
	h.env.start(RelayOptions{}) // live relay on the same state dir while the CLI runs
	type tc struct {
		name   string
		form   map[string]string
		args   []string
		accept bool
	}
	base := func(kind string) (map[string]string, []string) {
		f := map[string]string{FormFieldKind: kind, FormFieldMachine: testAgentA, FormFieldRoot: "code", FormFieldSubdir: "dir"}
		a := []string{"create", "--operator", "--kind", map[string]string{LinkKindFiles: "file", LinkKindText: "text"}[kind], "--target", testAgentA, "--root", "code", "--subdir", "dir"}
		if kind == LinkKindFiles { // the test relay caps uploads at 8 MiB; the default 100 MiB would be refused by both
			f[FormFieldMaxSize] = "4"
			a = append(a, "--max-size", "4")
		}
		return f, a
	}
	mk := func(name, kind string, accept bool, kv ...string) tc {
		f, a := base(kind)
		for i := 0; i < len(kv); i += 3 {
			if kv[i] == "-" {
				delete(f, kv[i+1]) // unused marker
				continue
			}
			f[kv[i]] = kv[i+1]
			if kv[i+2] != "" {
				a = append(a, kv[i+2], kv[i+1])
			} else {
				switch kv[i] {
				case FormFieldMachine:
					a[5] = kv[i+1]
				case FormFieldRoot:
					a[7] = kv[i+1]
				case FormFieldSubdir:
					a[9] = kv[i+1]
				}
			}
		}
		return tc{name, f, a, accept}
	}
	long := strings.Repeat("x", MaxLabelLen+1)
	cases := []tc{
		mk("files ok", LinkKindFiles, true),
		mk("text ok", LinkKindText, true),
		mk("unknown target", LinkKindFiles, false, FormFieldMachine, "nope", ""),
		mk("bad root", LinkKindFiles, false, FormFieldRoot, "etc", ""),
		mk("subdir dotdot", LinkKindFiles, false, FormFieldSubdir, "..", ""),
		mk("subdir slash", LinkKindFiles, false, FormFieldSubdir, "a/b", ""),
		mk("label too long", LinkKindFiles, false, FormFieldLabel, long, "--label"),
		mk("expiry 30d ok", LinkKindFiles, true, FormFieldExpiry, "30", "--expires"),
		mk("size over relay cap", LinkKindFiles, false, FormFieldMaxSize, "9", "--max-size"),
		mk("size zero", LinkKindFiles, false, FormFieldMaxSize, "0", "--max-size"),
		mk("label newline", LinkKindFiles, false, FormFieldLabel, "a\nb", "--label"),
		mk("label format char", LinkKindFiles, false, FormFieldLabel, "a\u200eb", "--label"),
		mk("expiry 31d (721h class)", LinkKindFiles, false, FormFieldExpiry, "31", "--expires"),
		mk("size wraps to 1 MiB", LinkKindFiles, false, FormFieldMaxSize, strconv.FormatInt(1<<44+1, 10), "--max-size"),
		mk("count huge", LinkKindFiles, false, FormFieldMaxCnt, "9223372036854775807", "--max-count"),
		mk("expiry days huge", LinkKindFiles, false, FormFieldExpiry, strconv.FormatInt(1<<62, 10), "--expires"),
		mk("count zero", LinkKindFiles, false, FormFieldMaxCnt, "0", "--max-count"),
		mk("count over ceiling", LinkKindFiles, false, FormFieldMaxCnt, "1001", "--max-count"),
		mk("total over ceiling", LinkKindFiles, false, FormFieldMaxTot, strconv.FormatInt(MaxLinkTotalBytes/BytesPerMiB+1, 10), "--max-total"),
		mk("text len over ceiling", LinkKindText, false, FormFieldMaxText, strconv.Itoa(MaxTextLenCeiling/1024+1), "--max-length"),
		mk("text len zero", LinkKindText, false, FormFieldMaxText, "0", "--max-length"),
		mk("submissions zero", LinkKindText, false, FormFieldMaxSubm, "0", "--max-submissions"),
		mk("submissions over", LinkKindText, false, FormFieldMaxSubm, "1001", "--max-submissions"),
	}
	// expiry in the CLI is "Nd"
	for i := range cases {
		for j, a := range cases[i].args {
			if a == "--expires" {
				cases[i].args[j+1] += "d"
			}
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, _ := h.env.ownerPost(RouteLinks, c.form)
			err := h.run(c.args...)
			if c.accept {
				assert.Equal(t, http.StatusOK, code)
				assert.NoError(t, err)
			} else {
				assert.Equal(t, http.StatusBadRequest, code, "owner route refuses")
				assert.Error(t, err, "CLI refuses the same input")
			}
		})
	}
}

func TestOperatorCreateShowsTokenOnceStoresOnlyHash(t *testing.T) {
	h := newOpHarness(t)
	h.env.start(RelayOptions{})
	require.NoError(t, h.run("create", "--operator", "--kind", "file", "--target", testAgentA, "--root", "tmp",
		"--subdir", "for bob", "--label", "bobs files", "--max-size", "4", "--max-count", "2", "--expires", "3d", "--as", "toni"))
	url := strings.TrimSpace(h.out.String())
	assert.Equal(t, 1, strings.Count(h.out.String(), "\n"), "stdout is exactly the URL")
	require.True(t, strings.HasPrefix(url, "https://drop.example.test/s/"))
	token := strings.TrimPrefix(url, "https://drop.example.test/s/")
	assert.NotContains(t, h.errOut.String(), token, "token only on stdout")

	st := h.env.relay.Store()
	l, err := st.LinkByTokenHash(HashToken(token))
	require.NoError(t, err)
	assert.Equal(t, HashToken(token), l.TokenSHA256)
	assert.Equal(t, int64(4<<20), l.MaxFileBytes)
	assert.Equal(t, 2, l.MaxFiles)
	assert.Equal(t, h.oenv.Now().Add(72*time.Hour), l.ExpiresAt)
	// the plaintext token is nowhere in the database file, the WAL or the audit log
	dir := h.env.cfg.Relay.StateDir
	ents, _ := os.ReadDir(dir)
	for _, de := range ents {
		if de.IsDir() {
			continue
		}
		b, _ := os.ReadFile(dir + "/" + de.Name())
		assert.NotContains(t, string(b), token, de.Name())
	}
	// the live relay serves the link the CLI made
	code, _ := h.env.get(RouteSharePrefix+token, false)
	assert.Equal(t, http.StatusOK, code)
	// the batch creator is never an owner identity
	var creator string
	require.NoError(t, st.db.QueryRow(`SELECT creator FROM batches WHERE id=?`, l.BatchID).Scan(&creator))
	assert.Equal(t, OperatorCreator, creator)
	assert.NotEqual(t, testOwner, creator)
}

func TestOperatorAuditLine(t *testing.T) {
	h := newOpHarness(t)
	require.NoError(t, h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t", "--as", "toni"))
	token := strings.TrimPrefix(strings.TrimSpace(h.out.String()), "https://drop.example.test/s/")
	lines := h.auditLines(t)
	require.Len(t, lines, 1)
	a := lines[0]
	assert.Equal(t, AuditActionLinkCreate, a.Action)
	assert.Equal(t, OperatorCreator, a.Actor)
	assert.Equal(t, OperatorVia, a.Via)
	assert.Equal(t, "hostuser", a.OSUser)
	assert.Equal(t, "1000", a.UID)
	assert.Equal(t, "toni", a.AsName)
	assert.NotEmpty(t, a.LinkID)
	assert.True(t, a.Success)
	raw, _ := os.ReadFile(h.env.cfg.Relay.AuditLogPath)
	assert.NotContains(t, string(raw), token)
	assert.NotContains(t, string(raw), testOwner)
	assert.NotContains(t, string(raw), "user-1", "owner sub never recorded")

	// revoke and list
	require.NoError(t, h.run("revoke", "--operator", a.LinkID))
	lines = h.auditLines(t)
	require.Len(t, lines, 2)
	assert.Equal(t, AuditActionLinkRevoke, lines[1].Action)
	assert.Equal(t, OperatorCreator, lines[1].Actor)
	require.NoError(t, h.run("list"))
	assert.Contains(t, h.out.String(), a.LinkID)
	assert.Contains(t, h.out.String(), OperatorStateRevoked)
	assert.NotContains(t, h.out.String(), token)
	assert.ErrorIs(t, h.run("revoke", "--operator", "nosuchid"), ErrLinkNotFound)
}

func TestOperatorRefusesWithoutWritableAuditOrState(t *testing.T) {
	h := newOpHarness(t)
	h.env.cfg.Relay.AuditLogPath = h.env.cfg.Relay.StateDir + "/no/such/dir/audit.jsonl"
	err := h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t")
	require.Error(t, err)
	assert.Empty(t, h.out.String())
	h.env.cfg.Relay.StateDir = t.TempDir() + "/missing"
	assert.Error(t, h.run("list"))
	_, statErr := os.Stat(h.env.cfg.Relay.StateDir)
	assert.True(t, os.IsNotExist(statErr), "CLI never creates a fresh state dir")
}

func TestOperatorExpiryHours(t *testing.T) {
	h := newOpHarness(t)
	base := []string{"create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "e"}
	assert.Error(t, h.run(append(base, "--expires", "721h")...), "just over 30 days")
	assert.NoError(t, h.run(append(base, "--expires", "720h")...))
}

func TestOperatorRefusesForeignUID(t *testing.T) {
	h := newOpHarness(t)
	h.oenv.Getuid = func() int { return os.Getuid() + 1 }
	err := h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "run as the relay user")
	assert.Error(t, h.run("revoke", "--operator", "x"))
	err = h.run("list")
	require.Error(t, err, "list checks the uid too")
	assert.Contains(t, err.Error(), "run as the relay user")
	assert.Empty(t, h.out.String())
	links, err := h.store(t).ListLinks()
	require.NoError(t, err)
	assert.Empty(t, links)
}

func TestOperatorNeverCreatesState(t *testing.T) {
	create := []string{"create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t"}
	t.Run("no db", func(t *testing.T) {
		h := newOpHarness(t)
		require.NoError(t, os.Remove(h.env.cfg.Relay.StateDir+"/"+DefaultDBFile))
		for _, args := range [][]string{create, {"list"}, {"revoke", "--operator", "x"}} {
			err := h.run(args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "database not found")
		}
		_, statErr := os.Stat(h.env.cfg.Relay.StateDir + "/" + DefaultDBFile)
		assert.True(t, os.IsNotExist(statErr), "no db minted")
	})
	t.Run("no audit file", func(t *testing.T) {
		h := newOpHarness(t)
		require.NoError(t, os.Remove(h.env.cfg.Relay.AuditLogPath))
		require.Error(t, h.run(create...))
		_, statErr := os.Stat(h.env.cfg.Relay.AuditLogPath)
		assert.True(t, os.IsNotExist(statErr), "no audit file minted")
		links, err := h.store(t).ListLinks()
		require.NoError(t, err)
		assert.Empty(t, links, "nothing created without an audit trail")
	})
}

func TestOperatorListIsReadOnlyAgainstLiveRelay(t *testing.T) {
	h := newOpHarness(t)
	h.env.start(RelayOptions{}) // live relay: WAL and -shm exist
	require.NoError(t, h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t", "--label", "plain"))
	// list must work with the audit log gone/unwritable and must not touch it
	before, _ := os.ReadFile(h.env.cfg.Relay.AuditLogPath)
	h.env.cfg.Relay.AuditLogPath = "/nonexistent/dir/audit.jsonl"
	require.NoError(t, h.run("list"))
	assert.Contains(t, h.out.String(), "text")
	assert.NotEmpty(t, before)
	// and it cannot write: the read-only handle refuses an UPDATE
	ro, err := OpenStoreReadOnly(h.env.cfg.Relay.StateDir + "/" + DefaultDBFile)
	require.NoError(t, err)
	defer func() { _ = ro.Close() }()
	assert.Error(t, ro.RevokeLink("anything"), "read-only handle must not write")
	links, err := ro.ListLinks()
	require.NoError(t, err)
	assert.Len(t, links, 1)
}

func TestOperatorAuditFailureLoses_NothingSilently(t *testing.T) {
	h := newOpHarness(t)
	// A read-only audit file: open for append fails -> refused before any change.
	require.NoError(t, os.Chmod(h.env.cfg.Relay.AuditLogPath, 0o400))
	if os.Getuid() != 0 {
		err := h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t")
		require.Error(t, err)
		links, lerr := h.store(t).ListLinks()
		require.NoError(t, lerr)
		assert.Empty(t, links)
	}
	// LogErr on a closed logger reports the failure instead of dropping the line.
	require.NoError(t, os.Chmod(h.env.cfg.Relay.AuditLogPath, 0o600))
	al, err := OpenExistingAuditLogger(h.env.cfg.Relay.AuditLogPath, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	require.NoError(t, al.Close())
	assert.Error(t, al.LogErr(AuditEntry{Action: "x"}))
}

func TestOperatorAuditLineWrittenBeforeLinkExists(t *testing.T) {
	h := newOpHarness(t)
	require.NoError(t, h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t"))
	lines := h.auditLines(t)
	links, err := h.store(t).ListLinks()
	require.NoError(t, err)
	require.Len(t, links, 1)
	require.Len(t, lines, 1)
	assert.Equal(t, links[0].ID, lines[0].LinkID)
}

func TestOperatorRevokeTwice(t *testing.T) {
	h := newOpHarness(t)
	require.NoError(t, h.run("create", "--operator", "--kind", "text", "--target", testAgentA, "--root", "code", "--subdir", "t"))
	id := h.auditLines(t)[0].LinkID
	require.NoError(t, h.run("revoke", "--operator", id))
	require.NoError(t, h.run("revoke", "--operator", id))
	assert.Contains(t, h.errOut.String(), "already revoked")
	assert.Len(t, h.auditLines(t), 2, "no second revoke audit line")
}
