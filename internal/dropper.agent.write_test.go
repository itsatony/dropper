package dropper

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type writerEnv struct {
	t    *testing.T
	dir  string
	cfg  *AgentConfig
	w    *Writer
	m    *Manifest
	id   *age.X25519Identity
	code string
}

func newWriterEnv(t *testing.T) *writerEnv {
	t.Helper()
	dir := t.TempDir()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	cfg := &AgentConfig{
		AgentName:    "w",
		AllowedRoots: map[string]string{RootKeyCode: filepath.Join(dir, "code"), RootKeyTmp: filepath.Join(dir, "tmp")},
		ManifestPath: filepath.Join(dir, "state", "manifest.jsonl"),
		identity:     id,
	}
	m, err := OpenManifest(cfg.ManifestPath, testLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = m.Close() })
	return &writerEnv{t: t, dir: dir, cfg: cfg, w: NewWriter(cfg, m), m: m, id: id, code: cfg.AllowedRoots[RootKeyCode]}
}

func (e *writerEnv) cmd(batch, subdir, name string, content []byte, exclusive bool) (WorkCommand, *bytes.Reader) {
	ct, err := EncryptBytes(content, e.id.Recipient())
	require.NoError(e.t, err)
	return WorkCommand{ID: "c-" + name, Kind: CmdKindDeliver, BatchID: batch, Root: RootKeyCode, Subdir: subdir, ExclusiveSubdir: exclusive,
		Name: name, Size: int64(len(content)), SHA256: sha(content)}, bytes.NewReader(ct)
}

func (e *writerEnv) deliver(batch, subdir, name string, content []byte, exclusive bool) *AckResult {
	c, r := e.cmd(batch, subdir, name, content, exclusive)
	return e.w.Deliver(c, r)
}

func TestWriterDeliverBasics(t *testing.T) {
	e := newWriterEnv(t)
	res := e.deliver("b1", "20261205-000000-aaaa", "Grüße Welt.txt", []byte("hi"), true)
	require.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.Equal(t, sha([]byte("hi")), res.SHA256)
	got, err := os.ReadFile(filepath.Join(e.code, "20261205-000000-aaaa", "Grüße Welt.txt"))
	require.NoError(t, err)
	assert.Equal(t, []byte("hi"), got)
	st, _ := os.Stat(e.code)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
	st, _ = os.Stat(filepath.Join(e.code, "20261205-000000-aaaa"))
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
	assert.Equal(t, []string{"Grüße Welt.txt"}, dirNames(t, filepath.Join(e.code, "20261205-000000-aaaa")), "no temp file left")

	// a second file of the same batch reuses the subdir; re-delivery of the same file is idempotent
	require.Equal(t, AckStatusOK, e.deliver("b1", "20261205-000000-aaaa", "second", []byte("2"), true).Status)
	require.Equal(t, AckStatusOK, e.deliver("b1", "20261205-000000-aaaa", "second", []byte("2"), true).Status)
}

func TestWriterExclusiveSubdirMustNotExist(t *testing.T) {
	e := newWriterEnv(t)
	require.NoError(t, os.MkdirAll(filepath.Join(e.code, "taken"), 0o700))
	res := e.deliver("b1", "taken", "f", []byte("x"), true)
	assert.Equal(t, AckStatusExists, res.Status)
	assert.Empty(t, dirNames(t, filepath.Join(e.code, "taken")))
	assert.Nil(t, e.m.Batch("b1"))
}

func TestWriterRefusesSymlinkedRoot(t *testing.T) {
	e := newWriterEnv(t)
	elsewhere := filepath.Join(e.dir, "elsewhere")
	require.NoError(t, os.MkdirAll(elsewhere, 0o700))
	require.NoError(t, os.Symlink(elsewhere, e.code))
	res := e.deliver("b1", "sub", "f", []byte("x"), true)
	assert.Equal(t, AckStatusError, res.Status)
	assert.Empty(t, dirNames(t, elsewhere))
}

func TestWriterRefusesGroupWritableRoot(t *testing.T) {
	e := newWriterEnv(t)
	require.NoError(t, os.MkdirAll(e.code, 0o700))
	require.NoError(t, os.Chmod(e.code, 0o770))
	assert.Equal(t, AckStatusError, e.deliver("b1", "sub", "f", []byte("x"), true).Status)
}

func TestWriterRefusesSymlinkedShareSubdir(t *testing.T) {
	e := newWriterEnv(t)
	victim := filepath.Join(e.dir, "victim")
	require.NoError(t, os.MkdirAll(victim, 0o700))
	require.NoError(t, os.MkdirAll(e.code, 0o700))
	require.NoError(t, os.Symlink(victim, filepath.Join(e.code, "share")))
	res := e.deliver("link-1", "share", "f", []byte("x"), false)
	assert.Equal(t, AckStatusError, res.Status)
	assert.Empty(t, dirNames(t, victim), "the symlink target is never written to")
}

func TestWriterShareSubdirMayPreExistAsRealDir(t *testing.T) {
	e := newWriterEnv(t)
	require.NoError(t, os.MkdirAll(filepath.Join(e.code, "share"), 0o700))
	res := e.deliver("link-1", "share", "f", []byte("x"), false)
	require.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.Equal(t, []string{"f"}, dirNames(t, filepath.Join(e.code, "share")))
	b := e.m.Batch("link-1")
	require.NotNil(t, b)
	assert.False(t, b.Created, "a pre-existing folder is not ours to remove")
}

func TestWriterNeverOverwrites(t *testing.T) {
	e := newWriterEnv(t)
	sub := filepath.Join(e.code, "share")
	require.NoError(t, os.MkdirAll(sub, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "exists"), []byte("original"), 0o600))
	res := e.deliver("link-1", "share", "exists", []byte("new"), false)
	assert.Equal(t, AckStatusExists, res.Status)
	got, _ := os.ReadFile(filepath.Join(sub, "exists"))
	assert.Equal(t, []byte("original"), got)

	// a symlink at the final name (even dangling) is not followed and not replaced
	outside := filepath.Join(e.dir, "outside.txt")
	require.NoError(t, os.Symlink(outside, filepath.Join(sub, "link")))
	res = e.deliver("link-1", "share", "link", []byte("new"), false)
	assert.Equal(t, AckStatusExists, res.Status)
	_, err := os.Stat(outside)
	assert.True(t, os.IsNotExist(err), "symlink target was not created")
	assert.Equal(t, []string{"exists", "link"}, dirNames(t, sub), "no temp file left behind")
}

func TestWriterShaMismatchAndSizeBound(t *testing.T) {
	e := newWriterEnv(t)
	c, r := e.cmd("b1", "s1", "f", []byte("payload"), true)
	c.SHA256 = sha([]byte("something else"))
	res := e.w.Deliver(c, r)
	assert.Equal(t, AckStatusShaMismatch, res.Status)
	assert.Empty(t, dirNames(t, filepath.Join(e.code, "s1")), "unverified data never becomes visible")

	c, r = e.cmd("b2", "s2", "f", []byte("payload"), true)
	c.Size = 3 // relay announced less than the ciphertext holds
	res = e.w.Deliver(c, r)
	assert.Equal(t, AckStatusError, res.Status)
	assert.Empty(t, dirNames(t, filepath.Join(e.code, "s2")))

	c, _ = e.cmd("b3", "s3", "f", []byte("x"), true)
	res = e.w.Deliver(c, bytes.NewReader([]byte("not an age file")))
	assert.Equal(t, AckStatusError, res.Status)
}

func TestWriterRejectsUnsafeNamesFromRelay(t *testing.T) {
	e := newWriterEnv(t)
	for _, tc := range []struct{ subdir, name string }{
		{"..", "f"}, {"a/b", "f"}, {"ok", ".."}, {"ok", "../x"}, {"ok", "a/b"}, {"ok", ""}, {"", "f"}, {"ok", "bad\x00"}, {"ok", `back\slash`},
	} {
		res := e.deliver("b", tc.subdir, tc.name, []byte("x"), true)
		assert.Equal(t, AckStatusRejected, res.Status, "%q %q", tc.subdir, tc.name)
	}
	assert.NoDirExists(t, e.code, "nothing was created")
	c, r := e.cmd("a/../b", "ok", "f", []byte("x"), true)
	assert.Equal(t, AckStatusRejected, e.w.Deliver(c, r).Status)
	bad, r := e.cmd("b", "ok", "f", []byte("x"), true)
	bad.SHA256 = "nothex"
	assert.Equal(t, AckStatusRejected, e.w.Deliver(bad, r).Status)
	bad.Root = "etc"
	bad.SHA256 = sha([]byte("x"))
	assert.Equal(t, AckStatusError, e.w.Deliver(bad, r).Status, "unknown root key")
}

func TestWriterDeleteOnlyOwnManifest(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "b", []byte("b"), true).Status)
	require.NoError(t, os.MkdirAll(filepath.Join(e.code, "mine"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(e.code, "mine", "keep"), []byte("k"), 0o600))

	// unknown batch: nothing happens
	res := e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "never-seen", Subdir: "mine"})
	assert.Equal(t, AckStatusUnknownBatch, res.Status)
	assert.FileExists(t, filepath.Join(e.code, "mine", "keep"))

	// the relay's Subdir is ignored: location comes from the manifest
	res = e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1", Subdir: "mine", Root: RootKeyTmp})
	assert.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.NoDirExists(t, filepath.Join(e.code, "s1"))
	assert.FileExists(t, filepath.Join(e.code, "mine", "keep"))
	assert.Nil(t, e.m.Batch("b1"))

	// deleting twice is "unknown batch": harmless
	assert.Equal(t, AckStatusUnknownBatch, e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"}).Status)

	// path-like batch ids are rejected
	assert.Equal(t, AckStatusRejected, e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "../b1"}).Status)
}

func TestWriterDeleteRefusesForeignContent(t *testing.T) {
	cases := map[string]func(t *testing.T, sub string){
		"extra file": func(t *testing.T, sub string) {
			require.NoError(t, os.WriteFile(filepath.Join(sub, "foreign"), []byte("f"), 0o600))
		},
		"extra directory": func(t *testing.T, sub string) { require.NoError(t, os.Mkdir(filepath.Join(sub, "dir"), 0o700)) },
		"extra symlink": func(t *testing.T, sub string) {
			require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(sub, "ln")))
		},
		"recorded file modified": func(t *testing.T, sub string) {
			require.NoError(t, os.WriteFile(filepath.Join(sub, "a"), []byte("edited by the user, longer"), 0o600))
		},
		"recorded file replaced by symlink": func(t *testing.T, sub string) {
			require.NoError(t, os.Remove(filepath.Join(sub, "a")))
			require.NoError(t, os.Symlink("/etc/hostname", filepath.Join(sub, "a")))
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := newWriterEnv(t)
			require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
			require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "b", []byte("b"), true).Status)
			sub := filepath.Join(e.code, "s1")
			mut(t, sub)
			before := dirNames(t, sub)
			res := e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"})
			assert.Equal(t, AckStatusForeignContent, res.Status)
			assert.Equal(t, before, dirNames(t, sub), "nothing at all is deleted")
			assert.NotNil(t, e.m.Batch("b1"), "batch stays recorded")
		})
	}
}

func TestWriterDeleteSharedFolderKeepsOtherBatches(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("link-1", "share", "one", []byte("1"), false).Status)
	require.Equal(t, AckStatusOK, e.deliver("link-2", "share", "two", []byte("2"), false).Status)
	res := e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "link-1"})
	assert.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.Equal(t, []string{"two"}, dirNames(t, filepath.Join(e.code, "share")), "the other batch's file survives")
	assert.Equal(t, AckStatusOK, e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "link-2"}).Status)
	assert.NoDirExists(t, filepath.Join(e.code, "share"))
}

func TestWriterDeleteAlreadyGoneSubdir(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	require.NoError(t, os.RemoveAll(filepath.Join(e.code, "s1")))
	assert.Equal(t, AckStatusOK, e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"}).Status)
	assert.Nil(t, e.m.Batch("b1"))
}

func TestManifestPersistsAcrossRestart(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	require.NoError(t, e.m.Close())

	m2, err := OpenManifest(e.cfg.ManifestPath, testLogger())
	require.NoError(t, err)
	defer func() { _ = m2.Close() }()
	b := m2.Batch("b1")
	require.NotNil(t, b)
	assert.Equal(t, "s1", b.Subdir)
	assert.Contains(t, b.Files, "a")
	st, err := os.Stat(e.cfg.ManifestPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())

	w2 := NewWriter(e.cfg, m2)
	assert.Equal(t, AckStatusOK, w2.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"}).Status)
	assert.NoDirExists(t, filepath.Join(e.code, "s1"))
}

func TestWriterPrefixedForeignFileBlocksDelete(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	sub := filepath.Join(e.code, "s1")
	foreign := filepath.Join(sub, TempFilePrefix+"someone-elses")
	require.NoError(t, os.WriteFile(foreign, []byte("f"), 0o600))
	res := e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"})
	assert.Equal(t, AckStatusForeignContent, res.Status)
	assert.FileExists(t, foreign)
	assert.FileExists(t, filepath.Join(sub, "a"))
	// the agent refuses such a name from the relay as well
	assert.Equal(t, AckStatusRejected, e.deliver("b2", "s2", TempFilePrefix+"x", []byte("x"), true).Status)
}

func TestWriterDeleteRemovesOnlyRecordedTempLeftovers(t *testing.T) {
	e := newWriterEnv(t)
	require.Equal(t, AckStatusOK, e.deliver("b1", "s1", "a", []byte("a"), true).Status)
	sub := filepath.Join(e.code, "s1")
	require.NoError(t, e.m.RecordTemp("b1", TempFilePrefix+"crashed"))
	require.NoError(t, os.WriteFile(filepath.Join(sub, TempFilePrefix+"crashed"), []byte("partial"), 0o600))
	res := e.w.Delete(WorkCommand{Kind: CmdKindDelete, BatchID: "b1"})
	assert.Equal(t, AckStatusOK, res.Status, res.Detail)
	assert.NoDirExists(t, sub)
}
