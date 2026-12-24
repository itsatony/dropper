package dropper

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// commandRows returns (kind,status,detail) of every command of an agent.
func commandRows(t *testing.T, e *testEnv, agent string) [][3]string {
	t.Helper()
	rows, err := e.relay.Store().db.Query(`SELECT kind,status,detail FROM commands WHERE agent=? ORDER BY rowid`, agent)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var out [][3]string
	for rows.Next() {
		var r [3]string
		require.NoError(t, rows.Scan(&r[0], &r[1], &r[2]))
		out = append(out, r)
	}
	return out
}

func spoolFiles(t *testing.T, e *testEnv) []string {
	return dirNames(t, e.cfg.Relay.SpoolDir)
}

func TestE2E_OwnerUploadByteIdenticalUnicodeNames(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)

	big := randBytes(t, 3<<20+17)
	files := []uploadFile{
		{"Müller Übersicht 2026 ✓.txt", []byte("hello unicode")},
		{"with  double  spaces.md", []byte("spaces kept")},
		{"big.bin", big},
		{"日本語のファイル.dat", randBytes(t, 1000)},
		{".hidden", []byte("dotfile")},
	}
	code, resp := e.ownerUpload(testAgentA, RootKeyCode, files)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, len(files), resp.Accepted)
	require.Regexp(t, `^\d{8}-\d{6}-[a-z2-7]{4}$`, resp.Subdir)

	for _, f := range files {
		f := f
		eventually(t, func() bool {
			got, ok := fileSHA(t, filepath.Join(ag.CodeRoot, resp.Subdir, f.Name))
			return ok && got == sha(f.Content)
		}, "file delivered byte-identical: "+f.Name)
	}
	assert.ElementsMatch(t, []string{"Müller Übersicht 2026 ✓.txt", "with  double  spaces.md", "big.bin", "日本語のファイル.dat", ".hidden"}, dirNames(t, filepath.Join(ag.CodeRoot, resp.Subdir)))

	// root dir is 0700, files and spool are cleaned on ack.
	st, err := os.Stat(ag.CodeRoot)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
	eventually(t, func() bool { return len(spoolFiles(t, e)) == 0 }, "spool emptied after ack")
	st, err = os.Stat(e.cfg.Relay.SpoolDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
}

// assertNothingStored proves a refused request left no trace: no pending command, no batch or
// file row, no spool blob, and the owner page does not list the name.
func (e *testEnv) assertNothingStored(agent, name string) {
	e.t.Helper()
	items, err := e.relay.Store().PendingWork(agent, 10)
	require.NoError(e.t, err)
	assert.Empty(e.t, items, "no delivery queued")
	var nb, nf, nc int
	require.NoError(e.t, e.relay.Store().db.QueryRow(`SELECT (SELECT COUNT(1) FROM batches WHERE link_id=''),(SELECT COUNT(1) FROM files),(SELECT COUNT(1) FROM commands)`).Scan(&nb, &nf, &nc))
	assert.Zero(e.t, nb, "no owner batch row")
	assert.Zero(e.t, nf, "no file row")
	assert.Zero(e.t, nc, "no command row")
	assert.Empty(e.t, spoolFiles(e.t, e), "no spool blob")
	_, page := e.get(RouteRoot, true)
	assert.NotContains(e.t, page, name)
}

func TestE2E_OversizedLaterPartRefusedWholesale(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.MaxBatchBytes = 1 << 20
	e.start(RelayOptions{})
	// Chunked body (no Content-Length) so the up-front declared-size 413 cannot fire: the
	// 413 must come from the LATER part overflowing the batch cap, after fine.txt was staged.
	body, ct := multipartBody(t, []uploadFile{{"fine.txt", []byte("1")}, {"huge.bin", randBytes(t, 2<<20)}})
	pr, pw := io.Pipe()
	go func() { _, _ = io.Copy(pw, body); _ = pw.Close() }()
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteUploads+"?target="+testAgentA+"&root="+RootKeyCode, pr)
	require.NoError(t, err)
	req.Header.Set(HeaderContentType, ct)
	req.Header.Set(HeaderAccept, ContentTypeJSON)
	req.AddCookie(e.cookie)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	e.assertNothingStored(testAgentA, "fine.txt")
}

func TestOwnerUploadPanicAfterStagingLeavesNothing(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	e.relay.afterStage = func() { panic("boom") }
	body, ct := multipartBody(t, []uploadFile{{"fine.txt", []byte("1")}})
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteUploads+"?target="+testAgentA+"&root="+RootKeyCode, body)
	require.NoError(t, err)
	req.Header.Set(HeaderContentType, ct)
	req.AddCookie(e.cookie)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	e.relay.afterStage = nil
	e.assertNothingStored(testAgentA, "fine.txt")
}

func TestSharePanicAfterStagingReleasesCounters(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	token, id := e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "shared", "max_file_mib": "1", "max_files": "5", "expiry_days": "2"})
	e.relay.afterStage = func() { panic("boom") }
	body, ct := multipartBody(t, []uploadFile{{"fine.txt", []byte("12345")}})
	req, err := http.NewRequest(http.MethodPost, e.srv.URL+RouteSharePrefix+token, body)
	require.NoError(t, err)
	req.Header.Set(HeaderContentType, ct)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_ = resp.Body.Close()
	}
	e.relay.afterStage = nil
	assert.Empty(t, spoolFiles(t, e))
	l, err := e.relay.Store().LinkByID(id)
	require.NoError(t, err)
	assert.Zero(t, l.UsedFiles)
	assert.Zero(t, l.UsedBytes)
}

func TestE2E_ShareMalformedLaterPartRefusedWholesale(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	token, id := e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "shared", "max_file_mib": "1", "max_files": "5", "expiry_days": "2"})
	code, _ := e.shareUpload(token, []uploadFile{{"fine.txt", []byte("1")}, {"del\x7fchar.txt", []byte("x")}})
	assert.Equal(t, http.StatusBadRequest, code)
	items, err := e.relay.Store().PendingWork(testAgentA, 10)
	require.NoError(t, err)
	assert.Empty(t, items)
	var nf int
	require.NoError(t, e.relay.Store().db.QueryRow(`SELECT COUNT(1) FROM files`).Scan(&nf))
	assert.Zero(t, nf)
	assert.Empty(t, spoolFiles(t, e))
	l, err := e.relay.Store().LinkByID(id)
	require.NoError(t, err)
	assert.Zero(t, l.UsedFiles, "no count consumed by a refused request")
	assert.Zero(t, l.UsedBytes)
}

func TestE2E_MalformedMultipartHeaderRefusedWholesale(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	code, resp := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"fine.txt", []byte("1")}, {"del\x7fchar.txt", []byte("x")}})
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, 0, resp.Accepted)
	e.assertNothingStored(testAgentA, "fine.txt")
}

func TestE2E_TmpRootAndRefusedNames(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	files := []uploadFile{
		{"ok.txt", []byte("1")},
		{"ok.txt", []byte("dup")},               // duplicate in batch
		{"../escape.txt", []byte("x")},          // separator
		{"..", []byte("x")},                     // dotdot
		{"back\\slash.txt", []byte("x")},        // backslash
		{strings.Repeat("a", 256), []byte("x")}, // too long
	}
	code, resp := e.ownerUpload(testAgentA, RootKeyTmp, files)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 1, resp.Accepted)
	assert.Equal(t, 5, resp.Refused)
	eventually(t, func() bool {
		_, ok := fileSHA(t, filepath.Join(ag.TmpRoot, resp.Subdir, "ok.txt"))
		return ok
	}, "ok.txt delivered to tmp root")
	assert.Equal(t, []string{"ok.txt"}, dirNames(t, filepath.Join(ag.TmpRoot, resp.Subdir)))
	_, err := os.Stat(filepath.Join(ag.TmpRoot, "escape.txt"))
	assert.True(t, os.IsNotExist(err))
}

func TestE2E_AgentOfflineThenOnline(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	content := randBytes(t, 4096)
	code, resp := e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"later.bin", content}})
	require.Equal(t, http.StatusOK, code)
	require.Len(t, spoolFiles(t, e), 1)

	// owner page shows the agent as offline
	_, page := e.get(RouteRoot, true)
	assert.Contains(t, page, "offline")

	dir := t.TempDir()
	cfg := e.newAgentConfig(testAgentB, dir)
	ag := e.runAgent(cfg)
	eventually(t, func() bool {
		got, ok := fileSHA(t, filepath.Join(ag.CodeRoot, resp.Subdir, "later.bin"))
		return ok && got == sha(content)
	}, "delivered after agent came online")
	eventually(t, func() bool { return len(spoolFiles(t, e)) == 0 }, "spool entry removed after ack")

	_, page = e.get(RouteRoot, true)
	assert.Contains(t, page, "online")
	ag.Stop()

	// restart: nothing is delivered twice, nothing breaks
	ag2 := e.runAgent(cfg)
	time.Sleep(300 * time.Millisecond)
	assert.Equal(t, []string{"later.bin"}, dirNames(t, filepath.Join(ag2.CodeRoot, resp.Subdir)))
}

func TestE2E_DeleteOnlyThatBatch(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)

	_, b1 := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"one.txt", []byte("1")}, {"two.txt", []byte("2")}})
	e.clock.Advance(2 * time.Second) // distinct batch id timestamps
	_, b2 := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"three.txt", []byte("3")}})
	require.NotEqual(t, b1.Subdir, b2.Subdir)
	eventually(t, func() bool {
		_, a := fileSHA(t, filepath.Join(ag.CodeRoot, b1.Subdir, "two.txt"))
		_, b := fileSHA(t, filepath.Join(ag.CodeRoot, b2.Subdir, "three.txt"))
		return a && b
	}, "both batches delivered")

	// a bystander folder next to the batches must survive
	require.NoError(t, os.MkdirAll(filepath.Join(ag.CodeRoot, "mine"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(ag.CodeRoot, "mine", "keep.txt"), []byte("k"), 0o600))

	code, _ := e.ownerPost("/batches/"+b1.Batch+"/delete", nil)
	require.Equal(t, http.StatusSeeOther, code)
	eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(ag.CodeRoot, b1.Subdir))
		return os.IsNotExist(err)
	}, "batch 1 removed")
	assert.FileExists(t, filepath.Join(ag.CodeRoot, b2.Subdir, "three.txt"))
	assert.FileExists(t, filepath.Join(ag.CodeRoot, "mine", "keep.txt"))

	// deleting again is refused (already deleted)
	code, _ = e.ownerPost("/batches/"+b1.Batch+"/delete", nil)
	assert.Equal(t, http.StatusConflict, code)
	// unknown batch
	code, _ = e.ownerPost("/batches/20200101-000000-aaaa/delete", nil)
	assert.Equal(t, http.StatusNotFound, code)
}

func TestE2E_DeleteWhileStillSpooled(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	_, b := e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"never.txt", []byte("n")}})
	require.Len(t, spoolFiles(t, e), 1)
	code, _ := e.ownerPost("/batches/"+b.Batch+"/delete", nil)
	require.Equal(t, http.StatusSeeOther, code)
	assert.Empty(t, spoolFiles(t, e))

	ag := e.startAgent(testAgentB)
	time.Sleep(300 * time.Millisecond)
	assert.Empty(t, dirNames(t, ag.CodeRoot), "a dropped delivery never reaches the agent")
}

func TestE2E_DeleteOutsideWindowRefused(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	_, b := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"old.txt", []byte("o")}})
	eventually(t, func() bool { _, ok := fileSHA(t, filepath.Join(ag.CodeRoot, b.Subdir, "old.txt")); return ok }, "delivered")
	e.clock.Advance(25 * time.Hour)
	// a fresh session is needed: the session cookie lasts 12 h
	e.refreshSession()
	code, _ := e.ownerPost("/batches/"+b.Batch+"/delete", nil)
	assert.Equal(t, http.StatusConflict, code)
	assert.FileExists(t, filepath.Join(ag.CodeRoot, b.Subdir, "old.txt"))
}

func TestE2E_ForeignFileBlocksDelete(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	_, b := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"mine.txt", []byte("m")}})
	eventually(t, func() bool { _, ok := fileSHA(t, filepath.Join(ag.CodeRoot, b.Subdir, "mine.txt")); return ok }, "delivered")
	foreign := filepath.Join(ag.CodeRoot, b.Subdir, "someone-elses.txt")
	require.NoError(t, os.WriteFile(foreign, []byte("not dropper's"), 0o600))

	code, _ := e.ownerPost("/batches/"+b.Batch+"/delete", nil)
	require.Equal(t, http.StatusSeeOther, code)
	eventually(t, func() bool {
		for _, r := range commandRows(t, e, testAgentA) {
			if r[0] == CmdKindDelete && r[1] == CmdStatusFailed {
				return true
			}
		}
		return false
	}, "delete command acked as failed")
	rows := commandRows(t, e, testAgentA)
	assert.Contains(t, rows[len(rows)-1][2], AckStatusForeignContent)
	assert.FileExists(t, filepath.Join(ag.CodeRoot, b.Subdir, "mine.txt"), "nothing is deleted when foreign content exists")
	assert.FileExists(t, foreign)
	// the relay writes the audit line after it has stored the command status
	eventually(t, func() bool { return strings.Contains(e.auditText(), AuditActionDeleteRefused) }, "refusal audited")
}

func (e *testEnv) auditText() string {
	b, _ := os.ReadFile(e.cfg.Relay.AuditLogPath)
	return string(b)
}

func TestE2E_ShareLinkFilesLimits(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	token, id := e.createLink(map[string]string{
		"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "for alice ü",
		"label": "Alice's files", "max_file_mib": "1", "max_files": "3", "max_total_mib": "0", "expiry_days": "7",
	})
	// the stored form is only the hash
	_, page := e.get(RouteSharePrefix+token, false)
	assert.Contains(t, page, "Alice")
	link, err := e.relay.Store().LinkByTokenHash(HashToken(token))
	require.NoError(t, err)
	assert.NotContains(t, link.TokenSHA256, token)

	// over-size file refused, slot not consumed
	code, resp := e.shareUpload(token, []uploadFile{{"toobig.bin", randBytes(t, 1<<20+10)}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, ErrMsgFileTooLarge, resp.Results[0].Error)
	l, _ := e.relay.Store().LinkByID(id)
	assert.Equal(t, 0, l.UsedFiles)

	// two good files, one collision within the batch, then the count limit
	code, resp = e.shareUpload(token, []uploadFile{{"a.txt", []byte("a")}, {"b.txt", []byte("b")}})
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 2, resp.Accepted)
	code, resp = e.shareUpload(token, []uploadFile{{"a.txt", []byte("again")}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, ErrMsgNameExists, resp.Results[0].Error)
	code, resp = e.shareUpload(token, []uploadFile{{"c.txt", []byte("c")}, {"d.txt", []byte("d")}})
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, 1, resp.Accepted)
	assert.Equal(t, 1, resp.Refused)
	assert.Equal(t, ErrMsgTooManyFiles, resp.Results[len(resp.Results)-1].Error)

	// exhausted -> 410
	code, _ = e.shareUpload(token, []uploadFile{{"e.txt", []byte("e")}})
	assert.Equal(t, http.StatusGone, code)

	folder := filepath.Join(ag.CodeRoot, "for alice ü")
	eventually(t, func() bool { return len(dirNames(t, folder)) == 3 }, "three files delivered into the predefined subdir")
	assert.ElementsMatch(t, []string{"a.txt", "b.txt", "c.txt"}, dirNames(t, folder))
	got, _ := fileSHA(t, filepath.Join(folder, "a.txt"))
	assert.Equal(t, sha([]byte("a")), got)
}

func TestE2E_ShareLinkTotalBytes(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	token, _ := e.createLink(map[string]string{
		"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "tot",
		"max_file_mib": "1", "max_files": "10", "max_total_mib": "1", "expiry_days": "7",
	})
	code, resp := e.shareUpload(token, []uploadFile{{"one.bin", randBytes(t, 700<<10)}})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, 1, resp.Accepted)
	code, resp = e.shareUpload(token, []uploadFile{{"two.bin", randBytes(t, 700<<10)}})
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Equal(t, 1, resp.Refused)
}

func TestE2E_ShareLinkExpiryAndRevoke(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	token, id := e.createLink(map[string]string{
		"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "exp",
		"max_file_mib": "1", "max_files": "5", "expiry_days": "1",
	})
	code, _ := e.get(RouteSharePrefix+token, false)
	assert.Equal(t, http.StatusOK, code)

	e.clock.Advance(25 * time.Hour)
	e.refreshSession()
	code, _ = e.get(RouteSharePrefix+token, false)
	assert.Equal(t, http.StatusGone, code, "expired link")
	code, _ = e.shareUpload(token, []uploadFile{{"x", []byte("x")}})
	assert.Equal(t, http.StatusGone, code)

	token2, id2 := e.createLink(map[string]string{
		"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "rev",
		"max_file_mib": "1", "max_files": "5", "expiry_days": "7",
	})
	require.NotEqual(t, id, id2)
	code, _ = e.shareUpload(token2, []uploadFile{{"x", []byte("x")}})
	require.Equal(t, http.StatusOK, code)
	c, _ := e.ownerPost("/links/"+id2+"/revoke", nil)
	require.Equal(t, http.StatusSeeOther, c)
	code, _ = e.shareUpload(token2, []uploadFile{{"y", []byte("y")}})
	assert.Equal(t, http.StatusGone, code, "revoked link")

	// unknown token
	code, _ = e.get(RouteSharePrefix+"does-not-exist", false)
	assert.Equal(t, http.StatusNotFound, code)
}

func TestE2E_LinkCreateRejectsBadParams(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	base := func() map[string]string {
		return map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "ok", "max_file_mib": "1", "max_files": "2", "expiry_days": "7"}
	}
	cases := map[string]func(map[string]string){
		"subdir dotdot":     func(m map[string]string) { m["subdir"] = ".." },
		"subdir slash":      func(m map[string]string) { m["subdir"] = "a/b" },
		"unknown machine":   func(m map[string]string) { m["machine"] = "nope" },
		"bad root":          func(m map[string]string) { m["root"] = "etc" },
		"expiry over 30d":   func(m map[string]string) { m["expiry_days"] = "31" },
		"zero files":        func(m map[string]string) { m["max_files"] = "0" },
		"file above server": func(m map[string]string) { m["max_file_mib"] = "9999" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			m := base()
			mut(m)
			code, _ := e.ownerPost(RouteLinks, m)
			assert.Equal(t, http.StatusBadRequest, code)
		})
	}
}

func TestE2E_TextLinkEncryptedNoPlaintextAnywhere(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	const canary = "CANARY-7f3a9c-do-not-leak äöü"
	token, id := e.createLink(map[string]string{
		"kind": "text", "machine": testAgentA, "root": RootKeyCode, "subdir": "texts",
		"max_text_kib": "1", "max_submissions": "1", "expiry_days": "7",
	})
	// over-length text is refused BEFORE a submission is consumed
	code := e.shareText(token, strings.Repeat("x", 1025))
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	l, _ := e.relay.Store().LinkByID(id)
	assert.Equal(t, 0, l.UsedSubmiss)

	code = e.shareText(token, canary)
	require.Equal(t, http.StatusOK, code)
	// one-shot: the second submit is refused
	assert.Equal(t, http.StatusGone, e.shareText(token, "second"))

	folder := filepath.Join(ag.CodeRoot, "texts")
	eventually(t, func() bool { return len(dirNames(t, folder)) == 1 }, ".txt.age delivered")
	name := dirNames(t, folder)[0]
	assert.Regexp(t, `^\d{8}-\d{6}-[a-z2-7]{8}\.txt\.age$`, name)
	delivered, err := os.ReadFile(filepath.Join(folder, name))
	require.NoError(t, err)
	assert.False(t, bytes.Contains(delivered, []byte(canary)), "delivered file must be ciphertext")

	// the canary appears nowhere on the relay: spool, state dir, logs, audit
	eventually(t, func() bool { return len(spoolFiles(t, e)) == 0 }, "spool empty")
	require.NoError(t, filepath.WalkDir(e.stateDir, func(p string, d os.DirEntry, err error) error {
		require.NoError(t, err)
		if !d.IsDir() {
			raw, _ := os.ReadFile(p)
			assert.False(t, bytes.Contains(raw, []byte(canary)), "plaintext found in %s", p)
		}
		return nil
	}))
	assert.NotContains(t, e.logs.String(), canary)
	assert.NotContains(t, e.logs.String(), token, "share token must not be logged")
	audit := e.auditText()
	assert.NotContains(t, audit, canary)
	assert.Contains(t, audit, AuditActionTextSubmit)
	assert.Contains(t, audit, `"length":`)

	// the owner decrypts with the vsec-style export line on stdin
	var out bytes.Buffer
	stdin := strings.NewReader("export DROPPER_TEXTDROP_IDENTITY='" + e.textID.String() + "'\n")
	require.NoError(t, Open(filepath.Join(folder, name), stdin, &out))
	assert.Equal(t, canary, out.String())

	// the agent identity can NOT open the inner layer
	var out2 bytes.Buffer
	err = Open(filepath.Join(folder, name), strings.NewReader(e.ids[testAgentA].String()+"\n"), &out2)
	assert.Error(t, err)
	assert.Empty(t, out2.String())
}

func TestOwnerAndAgentAuthBoundaries(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})

	code, _ := e.get(RouteRoot, false)
	assert.Equal(t, http.StatusSeeOther, code, "no cookie redirects to login")
	for _, p := range []string{RouteUploads, RouteLinks} {
		resp, err := http.Post(e.srv.URL+p, ContentTypeForm, strings.NewReader(""))
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, p)
	}

	// forged / tampered / expired session cookies
	good := e.cookie.Value
	for name, v := range map[string]string{
		"tampered": good[:len(good)-2] + "AA",
		"garbage":  "nope",
		"wrongkey": mustSession(t, []byte("another-key-another-key-another-key!"), e.clock.Now()),
	} {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+RouteRoot, nil)
		req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: v})
		resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, name)
	}
	e.clock.Advance(13 * time.Hour)
	code, _ = e.get(RouteRoot, true)
	assert.Equal(t, http.StatusSeeOther, code, "session older than 12h is rejected")

	// a flow cookie can never act as a session (purpose separation)
	flow, _ := SignValue(e.cfg.Relay.SessionKeyBytes(), purposeFlow, SessionData{Email: testOwner, ExpiresAt: e.clock.Now().Add(time.Hour).Unix()})
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+RouteRoot, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: flow})
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)

	// agent API: missing / wrong token, wrong agent scope
	for _, h := range []string{"", "Bearer wrong", "Basic abc", "Bearer "} {
		req, _ := http.NewRequest(http.MethodGet, e.srv.URL+PathAgentWork+"?wait=0s", nil)
		if h != "" {
			req.Header.Set(HeaderAuthorization, h)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, h)
	}
	// the agent token is not an owner credential and the owner cookie is no agent credential
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+PathAgentWork+"?wait=0s", nil)
	req.AddCookie(e.cookie)
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// an agent cannot fetch or ack another agent's command
	e.clock.Advance(-13 * time.Hour)
	_, ur := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"x", []byte("x")}})
	require.Equal(t, 1, ur.Accepted)
	cmd := commandRows(t, e, testAgentA)
	require.Len(t, cmd, 1)
	var cid string
	require.NoError(t, e.relay.Store().db.QueryRow(`SELECT id FROM commands`).Scan(&cid))
	req, _ = http.NewRequest(http.MethodGet, e.srv.URL+PathAgentBlob+cid, nil)
	req.Header.Set(HeaderAuthorization, BearerPrefix+e.tokens[testAgentB])
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	// healthz, version stay public
	code, _ = e.get(RouteHealthz, false)
	assert.Equal(t, http.StatusOK, code)
}

func mustSession(t *testing.T, key []byte, now time.Time) string {
	t.Helper()
	v, err := MintSession(key, testOwner, "sid-x", now)
	require.NoError(t, err)
	return v
}

func TestMetricsExposeRelayGauges(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	e.startAgent(testAgentA)
	_, _ = e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"w.txt", []byte("waiting")}})
	time.Sleep(300 * time.Millisecond)
	code, _ := e.get(RouteMetrics, false)
	assert.Equal(t, http.StatusNotFound, code, "/metrics is not on the public listener")
	ms := httptest.NewServer(e.relay.metricsMux())
	defer ms.Close()
	resp, err := http.Get(ms.URL + RouteMetrics)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)
	for _, m := range []string{"dropper_spool_bytes", "dropper_spool_oldest_age_seconds", "dropper_agent_last_seen_timestamp_seconds", "dropper_deliveries_total", "dropper_link_uses_total"} {
		assert.Contains(t, body, m)
	}
}

func TestSpoolTTLPurgeWritesAuditLine(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	_, _ = e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"stale.txt", []byte("stale")}})
	require.Len(t, spoolFiles(t, e), 1)
	e.clock.Advance(8 * 24 * time.Hour)
	e.relay.purgeOnce()
	assert.Empty(t, spoolFiles(t, e))
	assert.Contains(t, e.auditText(), AuditActionSpoolPurge)
}

func TestCSRFOriginCheckAppliesToOwnerAndShareForms(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	token, _ := e.createLink(map[string]string{"kind": "text", "machine": testAgentA, "root": RootKeyCode, "subdir": "c", "max_text_kib": "1", "max_submissions": "3", "expiry_days": "1"})
	for _, tc := range []struct {
		path   string
		cookie bool
	}{{RouteSharePrefix + token, false}, {RouteLinks, true}} {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+tc.path, strings.NewReader("text=hi"))
		req.Header.Set(HeaderContentType, ContentTypeForm)
		req.Header.Set(HeaderOrigin, "https://evil.example.com")
		if tc.cookie {
			req.AddCookie(e.cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, tc.path)
	}
}

func TestOwnerPageListsLinksAndBatches(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	_, _ = e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyTmp, "subdir": "listed", "label": "<b>x</b>", "max_file_mib": "1", "max_files": "2", "expiry_days": "2"})
	_, ur := e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"p.txt", []byte("p")}})
	_, page := e.get(RouteRoot, true)
	assert.Contains(t, page, ur.Subdir)
	assert.Contains(t, page, "Delete")
	_, page = e.get(RouteLinksPage, true)
	assert.Contains(t, page, "listed")
	assert.NotContains(t, page, "<b>x</b>", "labels are HTML-escaped")
	assert.Contains(t, page, "Revoke")
}

func shareStatus(t *testing.T, e *testEnv, token string, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+RouteSharePrefix+token, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestRateLimitIgnoresSpoofedClientIPHeaders(t *testing.T) {
	// peer 127.0.0.1 is NOT trusted: spoofed headers must not create new rate-limit buckets
	e := newTestRelay(t)
	e.cfg.Relay.RateLimitShare = 2
	e.cfg.Relay.TrustedProxies = []string{"10.0.0.0/8"}
	require.NoError(t, e.cfg.Relay.resolve())
	e.start(RelayOptions{})
	for i, want := range []int{http.StatusNotFound, http.StatusNotFound, http.StatusTooManyRequests, http.StatusTooManyRequests} {
		got := shareStatus(t, e, "nope", map[string]string{
			HeaderXRealIP: fmt.Sprintf("203.0.113.%d", i+1), "True-Client-IP": fmt.Sprintf("198.51.100.%d", i+1), "X-Forwarded-For": fmt.Sprintf("192.0.2.%d", i+1),
		})
		assert.Equal(t, want, got, "request %d", i)
	}
}

func TestRateLimitUsesXRealIPFromTrustedProxy(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.RateLimitShare = 2
	e.cfg.Relay.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
	require.NoError(t, e.cfg.Relay.resolve())
	e.start(RelayOptions{})
	// distinct X-Real-IP values are distinct clients
	for i := 1; i <= 4; i++ {
		assert.Equal(t, http.StatusNotFound, shareStatus(t, e, "nope", map[string]string{HeaderXRealIP: fmt.Sprintf("203.0.113.%d", i)}))
	}
	// the same X-Real-IP is limited; True-Client-IP / XFF cannot dodge it
	codes := []int{}
	for i := 0; i < 4; i++ {
		codes = append(codes, shareStatus(t, e, "nope", map[string]string{HeaderXRealIP: "203.0.113.99", "True-Client-IP": fmt.Sprintf("198.51.100.%d", i), "X-Forwarded-For": fmt.Sprintf("192.0.2.%d", i)}))
	}
	assert.Equal(t, []int{404, 404, 429, 429}, codes)
	// a garbage X-Real-IP falls back to the socket peer
	assert.Equal(t, http.StatusNotFound, shareStatus(t, e, "nope", map[string]string{HeaderXRealIP: "not-an-ip"}))
}

func TestLoginTrustedProxiesConfigValidated(t *testing.T) {
	e := newTestRelay(t)
	e.cfg.Relay.TrustedProxies = []string{"not-a-cidr"}
	assert.ErrorContains(t, e.cfg.Relay.resolve(), ErrMsgConfigProxy)
}

func TestLogoutInvalidatesCapturedCookie(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	captured := e.cookie.Value
	code, _ := e.get(RouteRoot, true)
	require.Equal(t, http.StatusOK, code)

	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+RouteLogout, nil)
	req.AddCookie(e.cookie)
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)

	// replaying the copied cookie after logout is rejected
	e.cookie.Value = captured
	code, _ = e.get(RouteRoot, true)
	assert.Equal(t, http.StatusSeeOther, code)
	c, _ := e.ownerPost(RouteLinks, map[string]string{"kind": "files"})
	assert.Equal(t, http.StatusUnauthorized, c)
}

func TestLogoutEverywhereEndsAllSessions(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	other := e.mintValid(testOwner)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+RouteLogout+"?all=1", nil)
	req.AddCookie(e.cookie)
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	e.cookie.Value = other
	code, _ := e.get(RouteRoot, true)
	assert.Equal(t, http.StatusSeeOther, code)
}

func TestSessionForOtherEmailRejectedEvenIfSigned(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	e.cookie.Value = e.mintValid("mallory@example.com") // valid signature AND a live server-side record
	code, _ := e.get(RouteRoot, true)
	assert.Equal(t, http.StatusSeeOther, code)
	// a validly signed cookie whose sid was never recorded is rejected too
	v, err := MintSession(e.cfg.Relay.SessionKeyBytes(), testOwner, "never-recorded", e.clock.Now())
	require.NoError(t, err)
	e.cookie.Value = v
	code, _ = e.get(RouteRoot, true)
	assert.Equal(t, http.StatusSeeOther, code)
}

func TestReservedTempPrefixRefusedEverywhere(t *testing.T) {
	assert.Error(t, ValidateName(TempFilePrefix+"abc"))
	e := newTestRelay(t)
	e.start(RelayOptions{})
	code, resp := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{TempFilePrefix + "x", []byte("1")}, {"ok", []byte("2")}})
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, 1, resp.Refused)
	token, _ := e.createLink(map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": "s", "max_file_mib": "1", "max_files": "3", "expiry_days": "1"})
	_, sr := e.shareUpload(token, []uploadFile{{TempFilePrefix + "y", []byte("1")}})
	assert.Equal(t, 1, sr.Refused)
	c, _ := e.ownerPost(RouteLinks, map[string]string{"kind": "files", "machine": testAgentA, "root": RootKeyCode, "subdir": TempFilePrefix + "d", "max_file_mib": "1", "max_files": "1", "expiry_days": "1"})
	assert.Equal(t, http.StatusBadRequest, c)
}

// --- copy-local-path (1.1.0) ---

func TestOwnerPageCopyPathDeliveredAndUndelivered(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	ag := e.startAgent(testAgentA)
	code, delivered := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"here.txt", []byte("x")}})
	require.Equal(t, http.StatusOK, code)
	want := filepath.Join(ag.CodeRoot, delivered.Subdir, "here.txt")
	eventually(t, func() bool { _, ok := fileSHA(t, want); return ok }, "delivered")
	eventually(t, func() bool {
		_, page := e.get(RouteRoot, true)
		return strings.Contains(page, `data-path="`+want+`"`)
	}, "owner page carries the agent's absolute path")
	_, page := e.get(RouteRoot, true)
	assert.Contains(t, page, `aria-label="Copy full local path of here.txt"`)

	// undelivered (agent B never runs): disabled, tooltip, no path
	code, _ = e.ownerUpload(testAgentB, RootKeyCode, []uploadFile{{"waiting.txt", []byte("y")}})
	require.Equal(t, http.StatusOK, code)
	_, page = e.get(RouteRoot, true)
	i := strings.Index(page, `Copy full local path of waiting.txt`)
	require.Greater(t, i, 200)
	seg := page[i-200 : i+200]
	assert.Contains(t, seg, "disabled")
	assert.Contains(t, seg, "path known after delivery")
	assert.NotContains(t, seg, "data-path")
}

func TestOwnerPageCopyPathIsEscaped(t *testing.T) {
	e := newTestRelay(t)
	e.start(RelayOptions{})
	code, _ := e.ownerUpload(testAgentA, RootKeyCode, []uploadFile{{"evil.txt", []byte("x")}})
	require.Equal(t, http.StatusOK, code)
	items, err := e.relay.Store().PendingWork(testAgentA, 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	evil := `/home/u/<script>alert("x")</script>'"&.txt`
	_, err = e.relay.Store().CompleteCommand(&items[0], AckStatusOK, "ok", e.clock.Now(), AckPaths{Written: "code/a/evil.txt", Local: evil})
	require.NoError(t, err)
	_, page := e.get(RouteRoot, true)
	assert.NotContains(t, page, "<script>alert")
	assert.NotContains(t, page, `alert("x")`)
	assert.Contains(t, page, `data-path="/home/u/&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;&#39;&#34;&amp;.txt"`)
}

func TestAckPathsSanitised(t *testing.T) {
	deliver := &WorkItem{Command: Command{Kind: CmdKindDeliver}}
	assert.Equal(t, AckPaths{Written: "code/a/b", Local: "/h/a/b"}, ackPaths(deliver, AckStatusOK, AckRequest{WrittenPath: "code/a/b", LocalPath: "/h/a/b"}))
	assert.Empty(t, ackPaths(deliver, AckStatusOK, AckRequest{LocalPath: "relative/p"}).Local)
	assert.Empty(t, ackPaths(deliver, AckStatusOK, AckRequest{LocalPath: "/h/\nx"}).Local)
	assert.Empty(t, ackPaths(deliver, AckStatusOK, AckRequest{LocalPath: "/" + strings.Repeat("a", MaxAckPathLen)}).Local)
	assert.Equal(t, AckPaths{}, ackPaths(deliver, AckStatusError, AckRequest{LocalPath: "/h/a"}))
	assert.Equal(t, AckPaths{}, ackPaths(&WorkItem{Command: Command{Kind: CmdKindDelete}}, AckStatusOK, AckRequest{LocalPath: "/h/a"}))
}

func TestStoreWrittenPathRoundTripAndMigration(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "s.db")
	st, err := OpenStore(db)
	require.NoError(t, err)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	b := &Batch{ID: "b1", Target: "ag", Root: RootKeyCode, Subdir: "b1", Kind: BatchKindOwner, CreatedAt: now, Creator: "o@x"}
	require.NoError(t, st.CreateBatch(*b))
	require.NoError(t, st.AddFileAndDeliver(b, FileRec{ID: "f1", BatchID: "b1", Name: "n.txt", Size: 1, SHA256: "ab", SpoolPath: "s", CreatedAt: now}, "c1"))
	vs, err := st.RecentBatches("o@x", now.Add(-time.Hour))
	require.NoError(t, err)
	require.Len(t, vs[0].Items, 1)
	assert.Empty(t, vs[0].Items[0].LocalPath)
	assert.False(t, vs[0].Items[0].Delivered)
	w, err := st.GetWork("ag", "c1")
	require.NoError(t, err)
	_, err = st.CompleteCommand(w, AckStatusOK, "ok", now, AckPaths{Written: "code/b1/n.txt", Local: "/home/u/code/uploads/b1/n.txt"})
	require.NoError(t, err)
	vs, err = st.RecentBatches("o@x", now.Add(-time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "/home/u/code/uploads/b1/n.txt", vs[0].Items[0].LocalPath)
	assert.True(t, vs[0].Items[0].Delivered)
	var written string
	require.NoError(t, st.db.QueryRow(`SELECT written_path FROM files WHERE id='f1'`).Scan(&written))
	assert.Equal(t, "code/b1/n.txt", written)
	require.NoError(t, st.Close())

	// a pre-1.1.0 database (files without the new columns) is migrated in place
	old := filepath.Join(dir, "old.db")
	odb, err := sql.Open(SQLiteDriver, fmt.Sprintf(SQLiteDSN, old))
	require.NoError(t, err)
	_, err = odb.Exec(strings.ReplaceAll(strings.ReplaceAll(SQLSchema, ",\n  written_path TEXT NOT NULL DEFAULT ''", ""), ",\n  local_path TEXT NOT NULL DEFAULT ''", ""))
	require.NoError(t, err)
	require.NoError(t, odb.Close())
	st2, err := OpenStore(old)
	require.NoError(t, err)
	require.NoError(t, st2.Close())
	st3, err := OpenStore(old) // idempotent
	require.NoError(t, err)
	require.NoError(t, st3.Close())
}

func TestCleanDisplayPathRejectsOddPaths(t *testing.T) {
	assert.Equal(t, "/home/u/a b/ü.txt", cleanDisplayPath("/home/u/a b/ü.txt", true))
	for _, bad := range []string{
		"/home/u/../etc/x", "/home//u/x", "/home/u/./x", "/home/u/x/",
		"/a\u2028b", "/a\u2029b", "/a\u202eb", "/a\u202ab", "/a\u2066b", "/a\u2069b", "/a\u200eb", "/a\u200fb", "/a\ufeffb", "/a\u200bb",
	} {
		assert.Empty(t, cleanDisplayPath(bad, true), "%q", bad)
	}
}
