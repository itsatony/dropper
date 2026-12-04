package dropper

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseAgeIdentity(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	key := id.String()
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"raw line", key + "\n", true},
		{"raw no newline", key, true},
		{"age-keygen file", "# created: 2026-12-04\n# public key: " + id.Recipient().String() + "\n" + key + "\n", true},
		{"export single quotes", "export DROPPER_TEXTDROP_IDENTITY='" + key + "'\n", true},
		{"export double quotes", `export X="` + key + `"` + "\n", true},
		{"export unquoted", "export X=" + key + "\n", true},
		{"export with spaces", "  export   FOO_1 = '" + key + "'  \n", true},
		{"crlf", "export X='" + key + "'\r\n", true},
		{"unmatched quote is not unwrapped", "export X='" + key + "\n", false},
		{"mismatched quotes", "export X='" + key + `"` + "\n", false},
		{"bad var name", "export 1X='" + key + "'\n", false},
		{"no export keyword", "X='" + key + "'\n", false},
		{"other value", "export X='hunter2'\n", false},
		{"public key only", id.Recipient().String() + "\n", false},
		{"empty", "", false},
		{"key embedded mid-line is not guessed", "foo " + key + "\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAgeIdentity(tt.in)
			if !tt.ok {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, key, got.String())
		})
	}
}

func TestOpenDecryptsToStdoutOnly(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	ct, err := EncryptBytes([]byte("geheim ✓"), id.Recipient())
	require.NoError(t, err)
	dir := t.TempDir()
	path := filepath.Join(dir, "f.txt.age")
	require.NoError(t, os.WriteFile(path, ct, 0o600))

	var out bytes.Buffer
	require.NoError(t, Open(path, strings.NewReader("export V='"+id.String()+"'\n"), &out))
	assert.Equal(t, "geheim ✓", out.String())
	assert.Equal(t, []string{"f.txt.age"}, dirNames(t, dir), "no plaintext file is written")

	var out2 bytes.Buffer
	other, _ := age.GenerateX25519Identity()
	assert.Error(t, Open(path, strings.NewReader(other.String()), &out2))
	assert.Empty(t, out2.String())
	assert.ErrorContains(t, Open(path, strings.NewReader("nothing"), &out2), ErrMsgOpenNoKey)
	assert.Error(t, Open(filepath.Join(dir, "missing"), strings.NewReader(id.String()), &out2))
}

func TestEnsureIdentityFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.key")
	r1, err := EnsureIdentityFile(path)
	require.NoError(t, err)
	assert.Regexp(t, `^age1[a-z0-9]+$`, r1)
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	raw, _ := os.ReadFile(path)
	assert.NotContains(t, r1, "AGE-SECRET-KEY")

	// second call: same recipient, file untouched
	r2, err := EnsureIdentityFile(path)
	require.NoError(t, err)
	assert.Equal(t, r1, r2)
	raw2, _ := os.ReadFile(path)
	assert.Equal(t, raw, raw2)
	_, err = ParseAgeIdentity(string(raw))
	assert.NoError(t, err)

	// a loose existing file is refused
	require.NoError(t, os.Chmod(path, 0o644))
	_, err = EnsureIdentityFile(path)
	assert.Error(t, err)
}
