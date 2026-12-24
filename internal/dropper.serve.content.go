package dropper

import (
	"archive/tar"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Content ingest errors.
var (
	ErrServeFull      = errors.New(ErrMsgServeFull)
	ErrServeTooMany   = errors.New(ErrMsgServeTooMany)
	ErrServeEmpty     = errors.New(ErrMsgServeEmpty)
	ErrServeNoIndex   = errors.New(ErrMsgServeNoIndex)
	ErrServeDuplicate = errors.New(ErrMsgServeDuplicate)
	ErrServeTar       = errors.New(ErrMsgServeTar)
)

var contentDirRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (rl *Relay) sitesDir() string { return filepath.Join(rl.cfg.Relay.StateDir, ServeDirName) }

// removeContent deletes one content directory. Only names this relay generates are accepted.
func (rl *Relay) removeContent(name string) {
	if !contentDirRE.MatchString(name) {
		return
	}
	if err := os.RemoveAll(filepath.Join(rl.sitesDir(), name)); err != nil {
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
	}
}

// sweepOrphanContent removes content directories no item references (crash leftovers). It
// runs before the server accepts traffic.
func (rl *Relay) sweepOrphanContent() {
	refs, err := rl.store.ServedDirs()
	if err != nil {
		rl.logger.Error(LogMsgPurgeFailed, LogFieldError, err)
		return
	}
	entries, err := os.ReadDir(rl.sitesDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() && !refs[e.Name()] {
			rl.removeContent(e.Name())
		}
	}
}

// contentWriter collects the files of one upload or transfer in a new content directory.
// Nothing is reachable before commit; discard removes everything. All file access goes
// through os.Root, so no path can leave the directory.
type contentWriter struct {
	rl      *Relay
	name    string
	root    *os.Root
	files   int
	bytes   int64
	held    int64
	base    int64
	skipped []string
	done    bool
}

func (rl *Relay) newContentWriter() (*contentWriter, error) {
	name, err := RandomHex(RandomIDBytes)
	if err != nil {
		return nil, err
	}
	full := filepath.Join(rl.sitesDir(), name)
	if err := os.MkdirAll(full, DirPermissions); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(full)
	if err != nil {
		return nil, err
	}
	return &contentWriter{rl: rl, name: name, root: root}, nil
}

// quotaReader enforces the serve storage limit and the free-disk floor while bytes stream in.
type quotaReader struct {
	cw *contentWriter
	r  io.Reader
}

func (q *quotaReader) Read(p []byte) (int, error) {
	n, err := q.r.Read(p)
	if n > 0 {
		q.cw.held += int64(n)
		total := q.cw.rl.serveInflight.Add(int64(n))
		if q.cw.base+total > q.cw.rl.cfg.Relay.MaxServeBytes {
			return 0, ErrServeFull
		}
	}
	return n, err
}

// add stores one file. Paths on the never-serve list are skipped and reported.
func (cw *contentWriter) add(rel string, r io.Reader) error {
	if err := ValidateServePath(rel); err != nil {
		return err
	}
	if NeverServe(rel) {
		if len(cw.skipped) < MaxServeSkippedEcho {
			cw.skipped = append(cw.skipped, rel)
		}
		return nil
	}
	if cw.files >= MaxServeFiles {
		return ErrServeTooMany
	}
	base, err := cw.rl.store.ServedBytes()
	if err != nil {
		return err
	}
	cw.base = base
	var st syscall.Statfs_t
	if err := syscall.Statfs(cw.rl.sitesDir(), &st); err == nil && st.Bavail*uint64(st.Bsize) < MinFreeSpoolBytes {
		return ErrServeFull
	}
	if dir := path.Dir(rel); dir != NameDot {
		if err := cw.root.MkdirAll(dir, DirPermissions); err != nil {
			return ErrServeDuplicate // a file already has the name of this folder
		}
	}
	f, err := cw.root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, FilePermissions)
	if errors.Is(err, fs.ErrExist) {
		return ErrServeDuplicate
	}
	if err != nil {
		return err
	}
	n, err := io.Copy(f, &quotaReader{cw: cw, r: r})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	cw.files++
	cw.bytes += n
	return nil
}

// addTar stores every file of an agent transfer.
func (cw *contentWriter) addTar(r io.Reader, maxFile int64) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			return ErrServeTar
		}
		if h.Size > maxFile {
			return errors.New(ErrMsgFileTooLarge)
		}
		if err := cw.add(h.Name, tr); err != nil {
			return err
		}
	}
}

// unwrapFolder lifts the content of a single top-level folder one level up: choosing the
// folder "demo" in a browser sends demo/index.html, which should be served at "/".
func (cw *contentWriter) unwrapFolder() error {
	entries, err := fs.ReadDir(cw.root.FS(), NameDot)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		return err
	}
	name, err := RandomHex(RandomIDBytes)
	if err != nil {
		return err
	}
	outer := cw.name
	if err := os.Rename(filepath.Join(cw.rl.sitesDir(), outer, entries[0].Name()), filepath.Join(cw.rl.sitesDir(), name)); err != nil {
		return err
	}
	_ = cw.root.Close()
	cw.rl.removeContent(outer)
	cw.name = name
	cw.root, err = os.OpenRoot(filepath.Join(cw.rl.sitesDir(), name))
	return err
}

// commit makes the collected files the item's content.
func (cw *contentWriter) commit(item *Served) error {
	if cw.files == 0 {
		return ErrServeEmpty
	}
	if err := cw.unwrapFolder(); err != nil {
		return err
	}
	if item.Web && siteIndex(cw.root) == "" {
		return ErrServeNoIndex
	}
	old, err := cw.rl.store.SetServedContent(item.ID, item.FetchID, cw.name, cw.files, cw.bytes)
	if err != nil {
		return err
	}
	cw.done = true
	cw.rl.removeContent(old)
	return nil
}

// close releases the quota and, unless committed, deletes everything that was written.
func (cw *contentWriter) close() {
	if cw.root != nil {
		_ = cw.root.Close()
	}
	cw.rl.serveInflight.Add(-cw.held)
	cw.held = 0
	if !cw.done {
		cw.rl.removeContent(cw.name)
	}
}

// siteIndex returns the start page of a website: index.html, or the only top-level .html file.
func siteIndex(root *os.Root) string {
	if st, err := root.Stat(ServeIndexFile); err == nil && st.Mode().IsRegular() {
		return ServeIndexFile
	}
	entries, err := fs.ReadDir(root.FS(), NameDot)
	if err != nil {
		return ""
	}
	found := ""
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(strings.ToLower(e.Name()), ServeHTMLSuffix) {
			if found != "" {
				return ""
			}
			found = e.Name()
		}
	}
	return found
}

// ServedFile is one file on a download page.
type ServedFile struct {
	Path string
	Size int64
}

// walkContent calls fn for every regular file, in lexical order.
func walkContent(root *os.Root, fn func(p string, info fs.FileInfo) error) error {
	return fs.WalkDir(root.FS(), NameDot, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return fn(p, info)
	})
}
