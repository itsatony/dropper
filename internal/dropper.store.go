package dropper

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go sqlite driver
)

// Store is the relay's persistent state (SQLite).
type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises multi-statement read-modify-write sequences
}

// Batch is one delivery unit: an owner upload, a share link's folder or a text link's folder.
type Batch struct {
	ID        string
	Target    string
	Root      string
	Subdir    string
	Kind      string
	CreatedAt time.Time
	Creator   string
	LinkID    string
	State     string
}

// FileRec is one file of a batch.
type FileRec struct {
	ID         string
	BatchID    string
	Name       string
	Size       int64
	SHA256     string
	SpoolPath  string
	CipherSize int64
	Status     string
	CreatedAt  time.Time
}

// Command is one unit of work for an agent.
type Command struct {
	ID        string
	Agent     string
	Kind      string
	BatchID   string
	FileID    string
	Status    string
	Detail    string
	CreatedAt time.Time
}

// Link is a share link; only sha256(token) is stored.
type Link struct {
	ID             string
	TokenSHA256    string
	Kind           string
	Label          string
	Target         string
	Root           string
	Subdir         string
	BatchID        string
	MaxFileBytes   int64
	MaxFiles       int
	MaxTotalBytes  int64
	MaxTextLen     int
	MaxSubmissions int
	UsedFiles      int
	UsedBytes      int64
	UsedSubmiss    int
	CreatedAt      time.Time
	ExpiresAt      time.Time
	Revoked        bool
}

// Link reservation errors.
var (
	ErrLinkGone      = errors.New(ErrMsgLinkGone)
	ErrLinkNotFound  = errors.New(ErrMsgLinkNotFound)
	ErrNameExists    = errors.New(ErrMsgNameExists)
	ErrTooManyFiles  = errors.New(ErrMsgTooManyFiles)
	ErrTotalTooBig   = errors.New(ErrMsgTotalTooLarge)
	ErrStoreNotFound = errors.New(ErrMsgNotFound)
)

// OpenStore opens (and migrates) the SQLite database at path.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open(SQLiteDriver, fmt.Sprintf(SQLiteDSN, path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgStoreOpen, err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(SQLSchema + SQLSchemaServed + SQLSchemaClips); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", ErrMsgStoreOpen, err)
	}
	if err := migrateColumns(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", ErrMsgStoreOpen, err)
	}
	return &Store{db: db}, nil
}

// OpenStoreReadOnly opens an existing database read-only: no schema, no migration, no
// journal-mode change. With WAL it needs the -wal/-shm files of a live relay (or a clean db).
func OpenStoreReadOnly(path string) (*Store, error) {
	db, err := sql.Open(SQLiteDriver, fmt.Sprintf(SQLiteDSNReadOnly, path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgStoreOpen, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", ErrMsgStoreOpen, err)
	}
	return &Store{db: db}, nil
}

// migrateColumns adds columns that newer versions need to an existing database
// (CREATE TABLE IF NOT EXISTS leaves an older table untouched).
func migrateColumns(db *sql.DB) error {
	var n int
	if err := db.QueryRow(SQLMigrateFilesPathsCheck).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		for _, q := range []string{SQLMigrateFilesWritten, SQLMigrateFilesLocal} {
			if _, err := db.Exec(q); err != nil {
				return err
			}
		}
	}
	// 1.3.0: batches the owner removed from the list
	if err := db.QueryRow(SQLMigrateBatchHiddenCheck).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		_, err := db.Exec(SQLMigrateBatchHidden)
		return err
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks database liveness.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func ts(t time.Time) int64 { return t.Unix() }

// --- agents ---

// TouchAgent records that an agent was seen now.
func (s *Store) TouchAgent(name string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO agents(name,last_seen) VALUES(?,?)
		ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen`, name, ts(now))
	return err
}

// AgentLastSeen returns the last-seen time of every known agent.
func (s *Store) AgentLastSeen() (map[string]time.Time, error) {
	rows, err := s.db.Query(`SELECT name,last_seen FROM agents`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]time.Time{}
	for rows.Next() {
		var n string
		var t int64
		if err := rows.Scan(&n, &t); err != nil {
			return nil, err
		}
		out[n] = time.Unix(t, 0).UTC()
	}
	return out, rows.Err()
}

// --- batches and files ---

// CreateBatch inserts a batch.
func (s *Store) CreateBatch(b Batch) error {
	_, err := s.db.Exec(`INSERT INTO batches(id,target,root,subdir,kind,created_at,creator,link_id,state)
		VALUES(?,?,?,?,?,?,?,?,?)`, b.ID, b.Target, b.Root, b.Subdir, b.Kind, ts(b.CreatedAt), b.Creator, b.LinkID, BatchStateActive)
	return err
}

// GetBatch returns a batch by id.
func (s *Store) GetBatch(id string) (*Batch, error) {
	var b Batch
	var created int64
	err := s.db.QueryRow(`SELECT id,target,root,subdir,kind,created_at,creator,link_id,state FROM batches WHERE id=?`, id).
		Scan(&b.ID, &b.Target, &b.Root, &b.Subdir, &b.Kind, &created, &b.Creator, &b.LinkID, &b.State)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrStoreNotFound
	}
	if err != nil {
		return nil, err
	}
	b.CreatedAt = time.Unix(created, 0).UTC()
	return &b, nil
}

// nameTakenTx reports whether a live file with that name exists in the same target folder.
func nameTakenTx(q interface {
	QueryRow(string, ...any) *sql.Row
}, target, root, subdir, name string) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT COUNT(1) FROM files f JOIN batches b ON b.id=f.batch_id
		WHERE b.target=? AND b.root=? AND b.subdir=? AND f.name=? AND f.status IN (?,?)`,
		target, root, subdir, name, FileStatusSpooled, FileStatusDelivered).Scan(&n)
	return n > 0, err
}

// NameTaken reports whether name is already in the relay-side ledger for that folder.
func (s *Store) NameTaken(target, root, subdir, name string) (bool, error) {
	return nameTakenTx(s.db, target, root, subdir, name)
}

// AddFileAndDeliver atomically checks the name ledger, inserts the file as spooled and
// enqueues its deliver command. It returns ErrNameExists on a ledger collision.
func (s *Store) AddFileAndDeliver(b *Batch, f FileRec, cmdID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	taken, err := nameTakenTx(tx, b.Target, b.Root, b.Subdir, f.Name)
	if err != nil {
		return err
	}
	if taken {
		return ErrNameExists
	}
	if _, err := tx.Exec(`INSERT INTO files(id,batch_id,name,size,sha256,spool_path,cipher_size,status,created_at)
		VALUES(?,?,?,?,?,?,?,?,?)`, f.ID, f.BatchID, f.Name, f.Size, f.SHA256, f.SpoolPath, f.CipherSize, FileStatusSpooled, ts(f.CreatedAt)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO commands(id,agent,kind,batch_id,file_id,status,created_at) VALUES(?,?,?,?,?,?,?)`,
		cmdID, b.Target, CmdKindDeliver, b.ID, f.ID, CmdStatusPending, ts(f.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}

// CommitBatch atomically (one transaction) optionally creates the batch, checks the name
// ledger and records every staged file with its deliver command. Any error rolls back
// everything: no batch, file or command row survives.
func (s *Store) CommitBatch(b *Batch, createBatch bool, files []FileRec) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if createBatch {
		if _, err := tx.Exec(`INSERT INTO batches(id,target,root,subdir,kind,created_at,creator,link_id,state)
			VALUES(?,?,?,?,?,?,?,?,?)`, b.ID, b.Target, b.Root, b.Subdir, b.Kind, ts(b.CreatedAt), b.Creator, b.LinkID, BatchStateActive); err != nil {
			return err
		}
	}
	for _, f := range files {
		cmdID, err := RandomHex(RandomIDBytes)
		if err != nil {
			return err
		}
		taken, err := nameTakenTx(tx, b.Target, b.Root, b.Subdir, f.Name)
		if err != nil {
			return err
		}
		if taken {
			return ErrNameExists
		}
		if _, err := tx.Exec(`INSERT INTO files(id,batch_id,name,size,sha256,spool_path,cipher_size,status,created_at)
			VALUES(?,?,?,?,?,?,?,?,?)`, f.ID, f.BatchID, f.Name, f.Size, f.SHA256, f.SpoolPath, f.CipherSize, FileStatusSpooled, ts(f.CreatedAt)); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO commands(id,agent,kind,batch_id,file_id,status,created_at) VALUES(?,?,?,?,?,?,?)`,
			cmdID, b.Target, CmdKindDeliver, b.ID, f.ID, CmdStatusPending, ts(f.CreatedAt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// BatchView is a batch with aggregate file information for the owner page.
type BatchView struct {
	Batch
	Files     int
	Bytes     int64
	Delivered int
	Failed    int
	Spooled   int
	LastAt    time.Time
	Deletable bool
	Removable bool
	Items     []FileView
}

// FileView is one live file of a batch for the owner page. LocalPath is the absolute
// path the agent reported (agent-supplied: display only, never used in a path operation);
// it is empty until the file is delivered.
type FileView struct {
	Name      string
	Status    string
	LocalPath string
	Delivered bool
}

// RecentBatches lists a creator's batches with activity at or after since. The folder of a
// share link appears only while it holds files.
func (s *Store) RecentBatches(creator string, since time.Time) ([]BatchView, error) {
	rows, err := s.db.Query(`SELECT b.id,b.target,b.root,b.subdir,b.kind,b.created_at,b.creator,b.link_id,b.state,
		COUNT(f.id), COALESCE(SUM(CASE WHEN f.status!=? THEN f.size END),0),
		COALESCE(SUM(f.status=?),0), COALESCE(SUM(f.status=?),0), COALESCE(SUM(f.status=?),0),
		COALESCE(MAX(f.created_at), b.created_at)
		FROM batches b LEFT JOIN files f ON f.batch_id=b.id AND f.status!=?
		WHERE b.creator=? AND b.hidden=0 GROUP BY b.id
		HAVING COALESCE(MAX(f.created_at), b.created_at) >= ? AND (b.kind=? OR COUNT(f.id)>0)
		ORDER BY 15 DESC`,
		FileStatusDeleted, FileStatusDelivered, FileStatusFailed, FileStatusSpooled, FileStatusDeleted, creator, ts(since), BatchKindOwner)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []BatchView
	for rows.Next() {
		var v BatchView
		var created, last int64
		if err := rows.Scan(&v.ID, &v.Target, &v.Root, &v.Subdir, &v.Kind, &created, &v.Creator, &v.LinkID, &v.State,
			&v.Files, &v.Bytes, &v.Delivered, &v.Failed, &v.Spooled, &last); err != nil {
			return nil, err
		}
		v.CreatedAt = time.Unix(created, 0).UTC()
		v.LastAt = time.Unix(last, 0).UTC()
		v.Deletable = v.State == BatchStateActive && v.Files > 0
		v.Removable = !v.Deletable && v.Delivered+v.Spooled == 0
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	for i := range out {
		if out[i].Items, err = s.fileViews(out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) fileViews(batchID string) ([]FileView, error) {
	rows, err := s.db.Query(`SELECT name,status,local_path FROM files WHERE batch_id=? AND status!=? ORDER BY created_at, rowid`,
		batchID, FileStatusDeleted)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []FileView
	for rows.Next() {
		var f FileView
		if err := rows.Scan(&f.Name, &f.Status, &f.LocalPath); err != nil {
			return nil, err
		}
		f.Delivered = f.Status == FileStatusDelivered
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeletePlan is what the caller must do after DeleteBatch committed.
type DeletePlan struct {
	SpoolPaths    []string
	EnqueuedAgent bool
}

// DeleteBatch deletes a creator's batch within the delete window. Spooled files are
// dropped; if any file may have reached the agent a delete command is enqueued.
func (s *Store) DeleteBatch(id, creator string, now time.Time, window time.Duration, cmdID string) (*DeletePlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var target, kind, state, owner string
	var created int64
	err = tx.QueryRow(`SELECT target,kind,state,creator,created_at FROM batches WHERE id=?`, id).Scan(&target, &kind, &state, &owner, &created)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && owner != creator) {
		return nil, ErrStoreNotFound
	}
	if err != nil {
		return nil, err
	}
	var last int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(created_at),?) FROM files WHERE batch_id=? AND status!=?`, created, id, FileStatusDeleted).Scan(&last); err != nil {
		return nil, err
	}
	if state != BatchStateActive || now.Sub(time.Unix(last, 0)) > window {
		return nil, ErrNotDeletable
	}

	plan := &DeletePlan{}
	rows, err := tx.Query(`SELECT f.id,f.spool_path,f.status,
		COALESCE((SELECT c.status FROM commands c WHERE c.file_id=f.id AND c.kind=?),'')
		FROM files f WHERE f.batch_id=? AND f.status!=?`, CmdKindDeliver, id, FileStatusDeleted)
	if err != nil {
		return nil, err
	}
	type fr struct{ id, spool, status, cmd string }
	var frs []fr
	for rows.Next() {
		var x fr
		if err := rows.Scan(&x.id, &x.spool, &x.status, &x.cmd); err != nil {
			_ = rows.Close()
			return nil, err
		}
		frs = append(frs, x)
	}
	_ = rows.Close()
	needAgent := false
	for _, x := range frs {
		switch {
		case x.status == FileStatusSpooled && x.cmd == CmdStatusPending:
			// never fetched by the agent: drop it from the spool
			if _, err := tx.Exec(`UPDATE commands SET status=?,done_at=? WHERE file_id=? AND kind=?`, CmdStatusDropped, ts(now), x.id, CmdKindDeliver); err != nil {
				return nil, err
			}
			plan.SpoolPaths = append(plan.SpoolPaths, x.spool)
		case x.status == FileStatusDelivered, x.status == FileStatusSpooled && x.cmd == CmdStatusSent:
			// on the agent, or possibly being written right now
			needAgent = true
		}
		if _, err := tx.Exec(`UPDATE files SET status=? WHERE id=?`, FileStatusDeleted, x.id); err != nil {
			return nil, err
		}
	}
	if kind == BatchKindOwner {
		if _, err := tx.Exec(`UPDATE batches SET state=? WHERE id=?`, BatchStateDeleted, id); err != nil {
			return nil, err
		}
	}
	if needAgent {
		if _, err := tx.Exec(`INSERT INTO commands(id,agent,kind,batch_id,file_id,status,created_at) VALUES(?,?,?,?,?,?,?)`,
			cmdID, target, CmdKindDelete, id, "", CmdStatusPending, ts(now)); err != nil {
			return nil, err
		}
		plan.EnqueuedAgent = true
	}
	return plan, tx.Commit()
}

// ErrNotDeletable means the batch is outside the delete window or already deleted.
var ErrNotDeletable = errors.New(ErrMsgBatchNotDeletable)

// --- commands ---

// WorkItem is a pending command joined with batch and file details.
type WorkItem struct {
	Command
	Root      string
	Subdir    string
	BatchKind string
	Name      string
	Size      int64
	SHA256    string
	SpoolPath string
}

// PendingWork returns pending/sent commands for an agent (oldest first) and marks
// deliver commands as sent.
func (s *Store) PendingWork(agent string, limit int) ([]WorkItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT c.id,c.agent,c.kind,c.batch_id,c.file_id,c.status,c.created_at,
		b.root,b.subdir,b.kind,COALESCE(f.name,''),COALESCE(f.size,0),COALESCE(f.sha256,''),COALESCE(f.spool_path,'')
		FROM commands c JOIN batches b ON b.id=c.batch_id LEFT JOIN files f ON f.id=c.file_id
		WHERE c.agent=? AND c.status IN (?,?) ORDER BY c.created_at, c.rowid LIMIT ?`,
		agent, CmdStatusPending, CmdStatusSent, limit)
	if err != nil {
		return nil, err
	}
	var out []WorkItem
	for rows.Next() {
		var w WorkItem
		var created int64
		if err := rows.Scan(&w.ID, &w.Agent, &w.Kind, &w.BatchID, &w.FileID, &w.Status, &created,
			&w.Root, &w.Subdir, &w.BatchKind, &w.Name, &w.Size, &w.SHA256, &w.SpoolPath); err != nil {
			_ = rows.Close()
			return nil, err
		}
		w.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, w)
	}
	_ = rows.Close()
	for _, w := range out {
		if w.Kind == CmdKindDeliver && w.Status == CmdStatusPending {
			if _, err := s.db.Exec(`UPDATE commands SET status=? WHERE id=? AND status=?`, CmdStatusSent, w.ID, CmdStatusPending); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// GetWork returns one command (with file details) if it belongs to the agent.
func (s *Store) GetWork(agent, id string) (*WorkItem, error) {
	var w WorkItem
	var created int64
	err := s.db.QueryRow(`SELECT c.id,c.agent,c.kind,c.batch_id,c.file_id,c.status,c.created_at,
		b.root,b.subdir,b.kind,COALESCE(f.name,''),COALESCE(f.size,0),COALESCE(f.sha256,''),COALESCE(f.spool_path,'')
		FROM commands c JOIN batches b ON b.id=c.batch_id LEFT JOIN files f ON f.id=c.file_id
		WHERE c.id=? AND c.agent=?`, id, agent).Scan(&w.ID, &w.Agent, &w.Kind, &w.BatchID, &w.FileID, &w.Status, &created,
		&w.Root, &w.Subdir, &w.BatchKind, &w.Name, &w.Size, &w.SHA256, &w.SpoolPath)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrStoreNotFound
	}
	w.CreatedAt = time.Unix(created, 0).UTC()
	return &w, err
}

// AckPaths are the agent-reported paths of a delivered file (display only).
type AckPaths struct {
	Written string
	Local   string
}

// CompleteCommand records an agent's ack. It returns the spool path to delete (if any).
func (s *Store) CompleteCommand(w *WorkItem, ackStatus, detail string, now time.Time, paths AckPaths) (spoolPath string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	cmdStatus := CmdStatusDone
	if ackStatus != AckStatusOK && (w.Kind != CmdKindDelete || ackStatus != AckStatusUnknownBatch) {
		cmdStatus = CmdStatusFailed
	}
	if _, err := tx.Exec(`UPDATE commands SET status=?,detail=?,done_at=? WHERE id=?`, cmdStatus, detail, ts(now), w.ID); err != nil {
		return "", err
	}
	if w.Kind == CmdKindDeliver && w.FileID != "" {
		var cur string
		if err := tx.QueryRow(`SELECT status FROM files WHERE id=?`, w.FileID).Scan(&cur); err != nil {
			return "", err
		}
		if cur != FileStatusDeleted {
			fs := FileStatusDelivered
			if cmdStatus == CmdStatusFailed {
				fs = FileStatusFailed
			}
			if _, err := tx.Exec(`UPDATE files SET status=?,written_path=?,local_path=? WHERE id=?`, fs, paths.Written, paths.Local, w.FileID); err != nil {
				return "", err
			}
		}
		spoolPath = w.SpoolPath
	}
	return spoolPath, tx.Commit()
}

// --- spool ---

// SpoolStats returns bytes held and the age of the oldest undelivered entry.
func (s *Store) SpoolStats(now time.Time) (bytes int64, oldest time.Duration, err error) {
	var minAt sql.NullInt64
	err = s.db.QueryRow(`SELECT COALESCE(SUM(cipher_size),0), MIN(created_at) FROM files WHERE status=?`, FileStatusSpooled).Scan(&bytes, &minAt)
	if err == nil && minAt.Valid {
		oldest = now.Sub(time.Unix(minAt.Int64, 0))
	}
	return
}

// ExpiredSpool marks spooled files older than ttl as expired and returns them.
func (s *Store) ExpiredSpool(now time.Time, ttl time.Duration) ([]FileRec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id,batch_id,name,size,spool_path FROM files WHERE status=? AND created_at<=?`,
		FileStatusSpooled, ts(now.Add(-ttl)))
	if err != nil {
		return nil, err
	}
	var out []FileRec
	for rows.Next() {
		var f FileRec
		if err := rows.Scan(&f.ID, &f.BatchID, &f.Name, &f.Size, &f.SpoolPath); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, f)
	}
	_ = rows.Close()
	for _, f := range out {
		if _, err := s.db.Exec(`UPDATE files SET status=? WHERE id=?`, FileStatusExpired, f.ID); err != nil {
			return nil, err
		}
		if _, err := s.db.Exec(`UPDATE commands SET status=?,done_at=? WHERE file_id=? AND status IN (?,?)`,
			CmdStatusDropped, ts(now), f.ID, CmdStatusPending, CmdStatusSent); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// --- links ---

// CreateLink inserts a link together with its batch.
func (s *Store) CreateLink(l Link, b Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO batches(id,target,root,subdir,kind,created_at,creator,link_id,state) VALUES(?,?,?,?,?,?,?,?,?)`,
		b.ID, b.Target, b.Root, b.Subdir, b.Kind, ts(b.CreatedAt), b.Creator, b.LinkID, BatchStateActive); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO links(id,token_sha256,kind,label,target,root,subdir,batch_id,max_file_bytes,max_files,
		max_total_bytes,max_text_len,max_submissions,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		l.ID, l.TokenSHA256, l.Kind, l.Label, l.Target, l.Root, l.Subdir, l.BatchID, l.MaxFileBytes, l.MaxFiles,
		l.MaxTotalBytes, l.MaxTextLen, l.MaxSubmissions, ts(l.CreatedAt), ts(l.ExpiresAt)); err != nil {
		return err
	}
	return tx.Commit()
}

const linkCols = `id,token_sha256,kind,label,target,root,subdir,batch_id,max_file_bytes,max_files,max_total_bytes,
	max_text_len,max_submissions,used_files,used_bytes,used_submissions,created_at,expires_at,revoked`

type rowScanner interface{ Scan(...any) error }

func scanLink(r rowScanner) (*Link, error) {
	var l Link
	var created, expires int64
	var revoked int
	if err := r.Scan(&l.ID, &l.TokenSHA256, &l.Kind, &l.Label, &l.Target, &l.Root, &l.Subdir, &l.BatchID,
		&l.MaxFileBytes, &l.MaxFiles, &l.MaxTotalBytes, &l.MaxTextLen, &l.MaxSubmissions,
		&l.UsedFiles, &l.UsedBytes, &l.UsedSubmiss, &created, &expires, &revoked); err != nil {
		return nil, err
	}
	l.CreatedAt = time.Unix(created, 0).UTC()
	l.ExpiresAt = time.Unix(expires, 0).UTC()
	l.Revoked = revoked != 0
	return &l, nil
}

// LinkByTokenHash finds a link by sha256(token).
func (s *Store) LinkByTokenHash(hash string) (*Link, error) {
	l, err := scanLink(s.db.QueryRow(`SELECT `+linkCols+` FROM links WHERE token_sha256=?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLinkNotFound
	}
	return l, err
}

// LinkByID finds a link by id.
func (s *Store) LinkByID(id string) (*Link, error) {
	l, err := scanLink(s.db.QueryRow(`SELECT `+linkCols+` FROM links WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLinkNotFound
	}
	return l, err
}

// ListLinks returns all links, newest first.
func (s *Store) ListLinks() ([]Link, error) {
	rows, err := s.db.Query(`SELECT ` + linkCols + ` FROM links ORDER BY created_at DESC, rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Link
	for rows.Next() {
		l, err := scanLink(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// RevokeLink marks a link revoked.
func (s *Store) RevokeLink(id string) error {
	res, err := s.db.Exec(`UPDATE links SET revoked=1 WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLinkNotFound
	}
	return nil
}

// ReserveFile atomically reserves one file slot on a files link before the file is
// accepted. It returns the byte budget for this file (min of per-file and remaining total).
func (s *Store) ReserveFile(linkID string, now time.Time) (budget int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	l, err := scanLink(tx.QueryRow(`SELECT `+linkCols+` FROM links WHERE id=?`, linkID))
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrLinkNotFound
	}
	if err != nil {
		return 0, err
	}
	if l.Kind != LinkKindFiles || l.Revoked || !now.Before(l.ExpiresAt) {
		return 0, ErrLinkGone
	}
	if l.UsedFiles >= l.MaxFiles {
		return 0, ErrTooManyFiles
	}
	budget = l.MaxFileBytes
	if l.MaxTotalBytes > 0 {
		rem := l.MaxTotalBytes - l.UsedBytes
		if rem <= 0 {
			return 0, ErrTotalTooBig
		}
		if rem < budget {
			budget = rem
		}
	}
	if _, err := tx.Exec(`UPDATE links SET used_files=used_files+1 WHERE id=?`, linkID); err != nil {
		return 0, err
	}
	return budget, tx.Commit()
}

// ReleaseFile gives back a reserved file slot (the file was refused after reservation).
func (s *Store) ReleaseFile(linkID string) error {
	_, err := s.db.Exec(`UPDATE links SET used_files=used_files-1 WHERE id=? AND used_files>0`, linkID)
	return err
}

// CommitBytes adds accepted bytes to the link total, enforcing max_total_bytes atomically.
func (s *Store) CommitBytes(linkID string, n int64) error {
	res, err := s.db.Exec(`UPDATE links SET used_bytes=used_bytes+? WHERE id=? AND (max_total_bytes=0 OR used_bytes+?<=max_total_bytes)`, n, linkID, n)
	if err != nil {
		return err
	}
	if c, _ := res.RowsAffected(); c == 0 {
		return ErrTotalTooBig
	}
	return nil
}

// ReserveSubmission atomically reserves one text submission.
func (s *Store) ReserveSubmission(linkID string, now time.Time) error {
	res, err := s.db.Exec(`UPDATE links SET used_submissions=used_submissions+1
		WHERE id=? AND kind=? AND revoked=0 AND expires_at>? AND used_submissions<max_submissions`,
		linkID, LinkKindText, ts(now))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLinkGone
	}
	return nil
}

// ReleaseSubmission gives back a reserved text submission.
func (s *Store) ReleaseSubmission(linkID string) error {
	_, err := s.db.Exec(`UPDATE links SET used_submissions=used_submissions-1 WHERE id=? AND used_submissions>0`, linkID)
	return err
}

// ReleaseBytes gives back bytes committed for a file that was refused afterwards.
func (s *Store) ReleaseBytes(linkID string, n int64) error {
	_, err := s.db.Exec(`UPDATE links SET used_bytes=MAX(used_bytes-?,0) WHERE id=?`, n, linkID)
	return err
}

// --- owner sessions (server-side record; logout invalidates a copied cookie) ---

// CreateSession records a session id (and prunes expired ones).
func (s *Store) CreateSession(id, email string, now, expires time.Time) error {
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at<=?`, ts(now)); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO sessions(id,email,created_at,expires_at) VALUES(?,?,?,?)`, id, email, ts(now), ts(expires))
	return err
}

// SessionValid reports whether the session id exists, is unexpired and belongs to email.
func (s *Store) SessionValid(id, email string, now time.Time) bool {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM sessions WHERE id=? AND email=? AND expires_at>?`, id, email, ts(now)).Scan(&n)
	return err == nil && n > 0
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id=?`, id)
	return err
}

// DeleteAllSessions ends every session ("logout everywhere").
func (s *Store) DeleteAllSessions() error {
	_, err := s.db.Exec(`DELETE FROM sessions`)
	return err
}

// PruneSessions deletes expired session records.
func (s *Store) PruneSessions(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at<=?`, ts(now))
	return err
}

// SpoolRefs returns the spool file names still referenced by undelivered files.
func (s *Store) SpoolRefs() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT spool_path FROM files WHERE status=?`, FileStatusSpooled)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		out[p] = true
	}
	return out, rows.Err()
}
