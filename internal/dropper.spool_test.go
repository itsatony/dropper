package dropper

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSpoolRoundTripAndHash(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	sp, err := NewSpool(filepath.Join(t.TempDir(), "spool"))
	require.NoError(t, err)

	plain := randBytes(t, 1<<20+123)
	res, err := sp.Store("f1", bytes.NewReader(plain), id.Recipient())
	require.NoError(t, err)
	assert.Equal(t, int64(len(plain)), res.Size)
	assert.Equal(t, sha(plain), res.SHA256)
	assert.Greater(t, res.CipherSize, res.Size)

	st, err := os.Stat(filepath.Join(sp.Dir(), res.Name))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	dst, err := os.Stat(sp.Dir())
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), dst.Mode().Perm())

	raw, _ := os.ReadFile(filepath.Join(sp.Dir(), res.Name))
	assert.False(t, bytes.Contains(raw, plain[:64]), "spool holds ciphertext only")

	f, err := sp.Open(res.Name)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	r, err := age.Decrypt(f, id)
	require.NoError(t, err)
	back, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, plain, back)

	other, _ := age.GenerateX25519Identity()
	f2, _ := sp.Open(res.Name)
	defer func() { _ = f2.Close() }()
	_, err = age.Decrypt(f2, other)
	assert.Error(t, err, "another identity cannot decrypt")

	sp.Remove(res.Name)
	_, err = os.Stat(filepath.Join(sp.Dir(), res.Name))
	assert.True(t, os.IsNotExist(err))
}

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	f.n -= len(p)
	return len(p), nil
}

func TestSpoolRemovesPartialFileOnError(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	sp, err := NewSpool(t.TempDir())
	require.NoError(t, err)
	_, err = sp.Store("bad", &failingReader{n: 100}, id.Recipient())
	require.Error(t, err)
	_, err = os.Stat(filepath.Join(sp.Dir(), "bad"+SpoolFileSuffix))
	assert.True(t, os.IsNotExist(err))
}

func TestSpoolStoreIsExclusive(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	sp, _ := NewSpool(t.TempDir())
	_, err := sp.Store("dup", strings.NewReader("a"), id.Recipient())
	require.NoError(t, err)
	_, err = sp.Store("dup", strings.NewReader("b"), id.Recipient())
	assert.Error(t, err)
}

func TestSpoolOpenCannotEscapeDir(t *testing.T) {
	sp, _ := NewSpool(t.TempDir())
	_, err := sp.Open("../../etc/passwd")
	assert.Error(t, err)
}
