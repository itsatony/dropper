package dropper

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

// ParseAgeIdentity finds an age X25519 identity in text read from stdin. It accepts
//   - a raw AGE-SECRET-KEY-1... line (also inside an age-keygen file with comments), and
//   - the vsec shell format  export VAR='AGE-SECRET-KEY-1...'  (single or double quotes).
//
// The export wrapper is removed only when that exact shape is present (it is PARSED:
// "export", a valid variable name, "=", one matching pair of quotes around the whole
// value). Anything else is not guessed at.
func ParseAgeIdentity(text string) (*age.X25519Identity, error) {
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, OpenIdentityMaxLen), OpenIdentityMaxLen*4)
	for sc.Scan() {
		if key, ok := extractKeyFromLine(strings.TrimSpace(sc.Text())); ok {
			return age.ParseX25519Identity(key)
		}
	}
	return nil, errors.New(ErrMsgOpenNoKey)
}

func extractKeyFromLine(line string) (string, bool) {
	if strings.HasPrefix(line, AgeSecretKeyPrefix) {
		return line, true
	}
	rest, ok := strings.CutPrefix(line, ExportPrefix)
	if !ok {
		return "", false
	}
	name, value, ok := strings.Cut(strings.TrimSpace(rest), "=")
	if !ok || !isShellVarName(strings.TrimSpace(name)) {
		return "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
		value = value[1 : len(value)-1]
	}
	if strings.HasPrefix(value, AgeSecretKeyPrefix) {
		return value, true
	}
	return "", false
}

func isShellVarName(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// Open decrypts the age file at path with the identity read from stdin and streams the
// plaintext to out. The plaintext is never written to disk.
func Open(path string, stdin io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(stdin, OpenIdentityMaxLen*4))
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOpenStdin, err)
	}
	id, err := ParseAgeIdentity(string(raw))
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOpenRead, err)
	}
	defer func() { _ = f.Close() }()
	r, err := age.Decrypt(f, id)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOpenDecrypt, err)
	}
	if _, err := io.Copy(out, r); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgOpenDecrypt, err)
	}
	return nil
}

// EnsureIdentityFile creates an age identity file (mode 0600, O_EXCL) if it does not
// exist and returns the PUBLIC recipient. An existing file is never overwritten; it must
// be mode 0600 and is only read to derive the recipient. The secret is never printed.
func EnsureIdentityFile(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, FilePermissions)
	if err == nil {
		id, gerr := age.GenerateX25519Identity()
		if gerr == nil {
			_, gerr = fmt.Fprintf(f, KeygenFileFormat, id.Recipient().String(), id.String())
		}
		if cerr := f.Close(); gerr == nil {
			gerr = cerr
		}
		if gerr != nil {
			_ = os.Remove(path)
			return "", gerr
		}
		return id.Recipient().String(), nil
	}
	if !errors.Is(err, os.ErrExist) {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&SecretFilePermMask != 0 {
		return "", fmt.Errorf("%s: %s", ErrMsgConfigIdentityPerm, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	id, err := ParseAgeIdentity(string(raw))
	if err != nil {
		return "", err
	}
	return id.Recipient().String(), nil
}
