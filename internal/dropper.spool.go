package dropper

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"filippo.io/age"
)

// Spool is the relay's on-disk queue of age-encrypted files (mode 0700 directory).
type Spool struct {
	dir string
}

// SpoolResult describes a file that was streamed into the spool.
type SpoolResult struct {
	Name       string // file name inside the spool dir
	Size       int64  // plaintext bytes
	CipherSize int64
	SHA256     string // hex sha256 of the plaintext
}

// NewSpool creates the spool directory (0700) if needed.
func NewSpool(dir string) (*Spool, error) {
	if err := os.MkdirAll(dir, DirPermissions); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolDir, err)
	}
	if err := os.Chmod(dir, DirPermissions); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolDir, err)
	}
	return &Spool{dir: dir}, nil
}

// countingHasher hashes and counts the plaintext while it streams.
type countingHasher struct {
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func (c *countingHasher) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return c.h.Write(p)
}

// Store streams r through age encryption to recipient into <fileID>.age (0600).
// It never buffers the whole file. The plaintext sha256 is computed while streaming.
// On any error the partial file is removed.
func (s *Spool) Store(fileID string, r io.Reader, recipient age.Recipient) (res *SpoolResult, err error) {
	name := fileID + SpoolFileSuffix
	full := filepath.Join(s.dir, name)
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_CREATE|os.O_EXCL, FilePermissions)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolOpen, err)
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(full)
		}
	}()
	w, err := age.Encrypt(f, recipient)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolEncrypt, err)
	}
	ch := &countingHasher{h: sha256.New()}
	if _, err = io.Copy(io.MultiWriter(w, ch), r); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolEncrypt, err)
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	return &SpoolResult{Name: name, Size: ch.n, CipherSize: st.Size(), SHA256: hex.EncodeToString(ch.h.Sum(nil))}, nil
}

// Open opens a spool entry for reading.
func (s *Spool) Open(name string) (*os.File, error) {
	return os.Open(filepath.Join(s.dir, filepath.Base(name)))
}

// Remove deletes a spool entry; a missing entry is not an error.
func (s *Spool) Remove(name string) {
	if name == "" {
		return
	}
	_ = os.Remove(filepath.Join(s.dir, filepath.Base(name)))
}

// Dir returns the spool directory.
func (s *Spool) Dir() string { return s.dir }

// EncryptBytes age-encrypts a small plaintext (text drops) to one recipient.
func EncryptBytes(plain []byte, recipient age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolEncrypt, err)
	}
	if _, err := w.Write(plain); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolEncrypt, err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgSpoolEncrypt, err)
	}
	return buf.Bytes(), nil
}
