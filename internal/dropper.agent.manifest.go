package dropper

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ManifestRecord is one line of the agent's local manifest (JSONL).
type ManifestRecord struct {
	Op      string `json:"op"`
	Batch   string `json:"batch"`
	Root    string `json:"root,omitempty"`   // root KEY
	Subdir  string `json:"subdir,omitempty"` // subdir name
	Created bool   `json:"created,omitempty"`
	Name    string `json:"name,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size,omitempty"`
	MtimeNS int64  `json:"mtime_ns,omitempty"`
	At      string `json:"at"`
}

// manifestFile is a recorded file of a batch.
type manifestFile struct {
	SHA256  string
	Size    int64
	MtimeNS int64
}

// manifestBatch is the replayed state of one batch.
type manifestBatch struct {
	Root    string
	Subdir  string
	Created bool
	Files   map[string]manifestFile
	Temps   map[string]bool
}

// Manifest records every subdir and file the agent wrote. A batch can only be deleted
// if it appears here; only the files recorded here are ever removed.
type Manifest struct {
	mu      sync.Mutex
	path    string
	f       *os.File
	batches map[string]*manifestBatch
	logger  *slog.Logger
}

// OpenManifest opens (creating 0600/0700) and replays the manifest.
func OpenManifest(path string, logger *slog.Logger) (*Manifest, error) {
	if err := os.MkdirAll(filepath.Dir(path), ManifestDirPerm); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgManifestOpen, err)
	}
	m := &Manifest{path: path, batches: map[string]*manifestBatch{}, logger: logger}
	if rf, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(rf)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			var rec ManifestRecord
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				logger.Warn(LogMsgManifestCorrupt, LogFieldError, err)
				continue
			}
			m.apply(rec)
		}
		_ = rf.Close()
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, ManifestFilePerm)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgManifestOpen, err)
	}
	m.f = f
	return m, nil
}

func (m *Manifest) apply(rec ManifestRecord) {
	switch rec.Op {
	case ManifestOpBatch:
		m.batches[rec.Batch] = &manifestBatch{Root: rec.Root, Subdir: rec.Subdir, Created: rec.Created, Files: map[string]manifestFile{}, Temps: map[string]bool{}}
	case ManifestOpFile:
		if b := m.batches[rec.Batch]; b != nil {
			b.Files[rec.Name] = manifestFile{SHA256: rec.SHA256, Size: rec.Size, MtimeNS: rec.MtimeNS}
		}
	case ManifestOpTemp:
		if b := m.batches[rec.Batch]; b != nil {
			b.Temps[rec.Name] = true
		}
	case ManifestOpAdopt:
		if b := m.batches[rec.Batch]; b != nil {
			b.Created = true
		}
	case ManifestOpDelete:
		delete(m.batches, rec.Batch)
	}
}

// Close closes the manifest file.
func (m *Manifest) Close() error { return m.f.Close() }

// append writes and fsyncs one record. Caller holds mu.
func (m *Manifest) append(rec ManifestRecord) error {
	rec.At = time.Now().UTC().Format(AuditTimestampFormat)
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := m.f.Write(append(raw, '\n')); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgManifestWrite, err)
	}
	if err := m.f.Sync(); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgManifestWrite, err)
	}
	m.apply(rec)
	return nil
}

// RecordBatch records a batch subdir.
func (m *Manifest) RecordBatch(batch, root, subdir string, created bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.append(ManifestRecord{Op: ManifestOpBatch, Batch: batch, Root: root, Subdir: subdir, Created: created})
}

// RecordFile records a file written into a batch.
func (m *Manifest) RecordFile(batch, name, sha string, size, mtimeNS int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.append(ManifestRecord{Op: ManifestOpFile, Batch: batch, Name: name, SHA256: sha, Size: size, MtimeNS: mtimeNS})
}

// RecordTemp records the exact name of a temp file the agent is about to create.
func (m *Manifest) RecordTemp(batch, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.append(ManifestRecord{Op: ManifestOpTemp, Batch: batch, Name: name})
}

// RecordDeleted records that a batch was removed.
func (m *Manifest) RecordDeleted(batch string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.append(ManifestRecord{Op: ManifestOpDelete, Batch: batch})
}

// Batch returns a copy of a batch's state (nil if the agent never recorded it).
func (m *Manifest) Batch(id string) *manifestBatch {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := m.batches[id]
	if b == nil {
		return nil
	}
	cp := &manifestBatch{Root: b.Root, Subdir: b.Subdir, Created: b.Created, Files: make(map[string]manifestFile, len(b.Files)), Temps: make(map[string]bool, len(b.Temps))}
	for k, v := range b.Files {
		cp.Files[k] = v
	}
	for k := range b.Temps {
		cp.Temps[k] = true
	}
	return cp
}

// RecordedInFolder returns every recorded file name (any live batch) for a root+subdir.
func (m *Manifest) RecordedInFolder(root, subdir string) map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]bool{}
	for _, b := range m.batches {
		if b.Root == root && b.Subdir == subdir {
			for n := range b.Files {
				out[n] = true
			}
			for n := range b.Temps {
				out[n] = true
			}
		}
	}
	return out
}

// HandOverFolder passes "created by the agent" to another live batch of the same folder,
// so the folder is still removed once the last batch is deleted.
func (m *Manifest) HandOverFolder(fromBatch, root, subdir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, b := range m.batches {
		if id != fromBatch && b.Root == root && b.Subdir == subdir && !b.Created {
			return m.append(ManifestRecord{Op: ManifestOpAdopt, Batch: id})
		}
	}
	return nil
}
