package dropper

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

// AckResult is the outcome the agent reports to the relay.
type AckResult struct {
	Status      string
	SHA256      string
	WrittenPath string
	LocalPath   string // absolute path on this machine
	Detail      string
}

// Writer performs the agent's filesystem operations. Every operation is relative to a
// directory file descriptor opened with O_NOFOLLOW, so a planted symlink is never followed.
type Writer struct {
	roots    map[string]string // root key -> absolute dir
	manifest *Manifest
	identity age.Identity
	uid      int
	maxFile  int64
	maxBatch int64
}

// NewWriter builds a Writer for the agent configuration.
func NewWriter(cfg *AgentConfig, m *Manifest) *Writer {
	w := &Writer{roots: cfg.AllowedRoots, manifest: m, identity: cfg.Identity(), uid: os.Getuid(), maxFile: cfg.MaxFileBytes, maxBatch: cfg.MaxBatchBytes}
	if w.maxFile <= 0 {
		w.maxFile = DefaultMaxUploadBytes
	}
	if w.maxBatch <= 0 {
		w.maxBatch = DefaultMaxBatchBytes
	}
	return w
}

func (w *Writer) errAck(status string, err error) *AckResult {
	return &AckResult{Status: status, Detail: err.Error()}
}

// openDirNoFollow opens name inside dirFd as a directory without following symlinks and
// checks it belongs to the agent user and is not group/world writable.
func (w *Writer) openDirNoFollow(dirFd int, name string) (int, error) {
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if int(st.Uid) != w.uid || st.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
		_ = unix.Close(fd)
		return -1, errors.New("wrong owner or mode")
	}
	return fd, nil
}

// openRoot opens (creating 0700 if absent) the root for key and returns its fd.
func (w *Writer) openRoot(key string) (int, error) {
	dir, ok := w.roots[key]
	if !ok {
		return -1, errors.New(ErrMsgAgentRootKey)
	}
	if err := os.MkdirAll(dir, AgentDirMode); err != nil {
		return -1, fmt.Errorf("%s: %w", ErrMsgAgentRoot, err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("%s: %w", ErrMsgAgentRoot, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != w.uid || st.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
		_ = unix.Close(fd)
		return -1, errors.New(ErrMsgAgentRoot)
	}
	return fd, nil
}

func validateCommandNames(c WorkCommand) error {
	if err := ValidateName(c.Subdir); err != nil {
		return err
	}
	if c.Kind == CmdKindDeliver {
		if err := ValidateName(c.Name); err != nil {
			return err
		}
		if _, err := hex.DecodeString(c.SHA256); err != nil || len(c.SHA256) != sha256.Size*2 {
			return errors.New(ErrMsgAgentBadCommand)
		}
	}
	if c.BatchID == "" || strings.ContainsAny(c.BatchID, "/\\\x00") {
		return errors.New(ErrMsgAgentBadCommand)
	}
	return nil
}

// Deliver decrypts blob (the age ciphertext) into <root>/<subdir>/<name>:
// temp file in the subdir, fsync, sha256 verified, then a no-overwrite rename.
func (w *Writer) Deliver(c WorkCommand, blob io.Reader) *AckResult {
	if err := validateCommandNames(c); err != nil {
		return w.errAck(AckStatusRejected, err)
	}
	// A batch the agent already knows lives where the MANIFEST says, never where the relay says.
	rootKey := c.Root
	known := w.manifest.Batch(c.BatchID)
	if known != nil {
		rootKey = known.Root
	}
	if c.Size > w.maxFile {
		return w.errAck(AckStatusRejected, errors.New(ErrMsgAgentTooBig))
	}
	if known != nil {
		var sum int64
		for _, f := range known.Files {
			sum += f.Size
		}
		if sum+c.Size > w.maxBatch {
			return w.errAck(AckStatusRejected, errors.New(ErrMsgAgentTooBig))
		}
	}
	rootFd, err := w.openRoot(rootKey)
	if err != nil {
		return w.errAck(AckStatusError, err)
	}
	defer func() { _ = unix.Close(rootFd) }()

	subFd, err := w.prepareSubdir(rootFd, c)
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return w.errAck(AckStatusExists, errors.New(ErrMsgAgentSubdirExist))
		}
		return w.errAck(AckStatusError, err)
	}
	defer func() { _ = unix.Close(subFd) }()

	display := rootKey + "/" + c.Subdir + "/" + c.Name
	subdir := c.Subdir
	if known != nil {
		display = known.Root + "/" + known.Subdir + "/" + c.Name
		subdir = known.Subdir
	}
	local := filepath.Join(w.roots[rootKey], subdir, c.Name)
	// Idempotent re-delivery: same name, recorded by this batch with the same hash.
	if b := w.manifest.Batch(c.BatchID); b != nil {
		if rec, ok := b.Files[c.Name]; ok && rec.SHA256 == strings.ToLower(c.SHA256) && regularFileExists(subFd, c.Name) {
			return &AckResult{Status: AckStatusOK, SHA256: rec.SHA256, WrittenPath: display, LocalPath: local}
		}
	}
	if existsNoFollow(subFd, c.Name) {
		return w.errAck(AckStatusExists, errors.New(ErrMsgNameExists))
	}
	tmpRand, err := RandomHex(TempFileRandBytes)
	if err != nil {
		return w.errAck(AckStatusError, err)
	}
	tmpName := TempFilePrefix + tmpRand
	if err := w.manifest.RecordTemp(c.BatchID, tmpName); err != nil {
		return w.errAck(AckStatusError, err)
	}
	tfd, err := unix.Openat(subFd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, AgentTempMode)
	if err != nil {
		return w.errAck(AckStatusError, err)
	}
	tmp := os.NewFile(uintptr(tfd), tmpName)
	cleanup := func() { _ = unix.Unlinkat(subFd, tmpName, 0) }

	dec, err := age.Decrypt(blob, w.identity)
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return w.errAck(AckStatusError, fmt.Errorf("%s: %w", ErrMsgAgentDecrypt, err))
	}
	h := sha256.New()
	// Bound the plaintext by the announced size (+1 to detect overrun).
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(dec, c.Size+1))
	if err == nil && n != c.Size {
		err = errors.New(ErrMsgAgentSizeBound)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		cleanup()
		return w.errAck(AckStatusError, err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != strings.ToLower(c.SHA256) {
		cleanup()
		return &AckResult{Status: AckStatusShaMismatch, SHA256: sum, Detail: "sha256 differs from the relay value"}
	}
	if err := unix.Fchmodat(subFd, tmpName, AgentFileMode, 0); err != nil {
		cleanup()
		return w.errAck(AckStatusError, err)
	}
	if err := renameNoReplace(subFd, tmpName, c.Name); err != nil {
		cleanup()
		if errors.Is(err, unix.EEXIST) {
			return w.errAck(AckStatusExists, errors.New(ErrMsgNameExists))
		}
		return w.errAck(AckStatusError, err)
	}
	var st unix.Stat_t
	mtime := int64(0)
	if unix.Fstatat(subFd, c.Name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
		mtime = st.Mtim.Nano()
	}
	if err := w.manifest.RecordFile(c.BatchID, c.Name, sum, c.Size, mtime); err != nil {
		return w.errAck(AckStatusError, err)
	}
	return &AckResult{Status: AckStatusOK, SHA256: sum, WrittenPath: display, LocalPath: local}
}

// prepareSubdir creates (exclusive) or verifies (share) the batch subdir and records it.
func (w *Writer) prepareSubdir(rootFd int, c WorkCommand) (fd int, err error) {
	known := w.manifest.Batch(c.BatchID)
	if known != nil {
		// Our own batch from an earlier file: reuse the recorded location, never the relay's.
		return w.openDirNoFollow(rootFd, known.Subdir)
	}
	created := false
	merr := unix.Mkdirat(rootFd, c.Subdir, AgentDirMode)
	switch {
	case merr == nil:
		created = true
	case errors.Is(merr, unix.EEXIST) && !c.ExclusiveSubdir:
		// A predefined share folder may already exist; it is verified below.
	default:
		return -1, merr
	}
	fd, err = w.openDirNoFollow(rootFd, c.Subdir)
	if err != nil {
		if created {
			_ = unix.Unlinkat(rootFd, c.Subdir, unix.AT_REMOVEDIR)
		}
		return -1, fmt.Errorf("%s: %w", ErrMsgAgentSubdir, err)
	}
	if err := w.manifest.RecordBatch(c.BatchID, c.Root, c.Subdir, created); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func existsNoFollow(dirFd int, name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil
}

func regularFileExists(dirFd int, name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(dirFd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG
}

// renameNoReplace moves oldName to newName inside dirFd without overwriting. It prefers
// renameat2(RENAME_NOREPLACE) and falls back to linkat+unlinkat (which also refuses to
// overwrite) on filesystems without renameat2 support.
func renameNoReplace(dirFd int, oldName, newName string) error {
	err := unix.Renameat2(dirFd, oldName, dirFd, newName, unix.RENAME_NOREPLACE)
	if err == nil || errors.Is(err, unix.EEXIST) {
		return err
	}
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTSUP) {
		if lerr := unix.Linkat(dirFd, oldName, dirFd, newName, 0); lerr != nil {
			return lerr
		}
		return unix.Unlinkat(dirFd, oldName, 0)
	}
	return err
}

// Delete removes ONE batch: only a batch recorded in the local manifest, only the files
// recorded there, then the subdir if empty (and created by the agent). If anything
// unrecorded is in the subdir nothing is deleted and the result is foreign_content.
// The relay's command carries only the batch id; location and names come from the manifest.
func (w *Writer) Delete(c WorkCommand) *AckResult {
	if c.BatchID == "" || strings.ContainsAny(c.BatchID, "/\\\x00") {
		return w.errAck(AckStatusRejected, errors.New(ErrMsgAgentBadCommand))
	}
	b := w.manifest.Batch(c.BatchID)
	if b == nil {
		return &AckResult{Status: AckStatusUnknownBatch}
	}
	rootFd, err := w.openRoot(b.Root)
	if err != nil {
		return w.errAck(AckStatusError, err)
	}
	defer func() { _ = unix.Close(rootFd) }()
	subFd, err := w.openDirNoFollow(rootFd, b.Subdir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			_ = w.manifest.RecordDeleted(c.BatchID)
			return &AckResult{Status: AckStatusOK, Detail: "already gone"}
		}
		return w.errAck(AckStatusError, err)
	}
	defer func() { _ = unix.Close(subFd) }()

	dirFile := os.NewFile(uintptr(mustDup(subFd)), b.Subdir)
	entries, err := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if err != nil {
		return w.errAck(AckStatusError, err)
	}
	recorded := w.manifest.RecordedInFolder(b.Root, b.Subdir)
	foreign := 0
	for _, e := range entries {
		if recorded[e.Name()] {
			continue
		}
		foreign++
	}
	// A recorded file that was modified or replaced is also not ours to delete.
	for name, rec := range b.Files {
		var st unix.Stat_t
		if err := unix.Fstatat(subFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size != rec.Size || (rec.MtimeNS != 0 && st.Mtim.Nano() != rec.MtimeNS) {
			foreign++
		}
	}
	if foreign > 0 {
		return &AckResult{Status: AckStatusForeignContent, Detail: fmt.Sprintf(DetailForeignFmt, foreign)}
	}
	for _, e := range entries {
		name := e.Name()
		if _, ours := b.Files[name]; ours || b.Temps[name] {
			if err := unix.Unlinkat(subFd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return w.errAck(AckStatusError, err)
			}
		}
	}
	if b.Created {
		// Fails with ENOTEMPTY when other batches still live in a shared folder: fine.
		_ = unix.Unlinkat(rootFd, b.Subdir, unix.AT_REMOVEDIR)
	}
	if b.Created {
		if err := w.manifest.HandOverFolder(c.BatchID, b.Root, b.Subdir); err != nil {
			return w.errAck(AckStatusError, err)
		}
	}
	if err := w.manifest.RecordDeleted(c.BatchID); err != nil {
		return w.errAck(AckStatusError, err)
	}
	return &AckResult{Status: AckStatusOK, WrittenPath: b.Root + "/" + b.Subdir}
}

func mustDup(fd int) int {
	n, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1
	}
	return n
}
