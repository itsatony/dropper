package dropper

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Served is one website or file share hosted by the relay.
type Served struct {
	ID         string
	Token      string // address of the download page /d/<token>; kept so the link can be shown again
	Slug       string // subdomain (websites only)
	Title      string
	Web        bool
	Public     bool
	Zip        bool
	Source     string
	Agent      string
	SourcePath string
	Status     string
	Detail     string
	ContentDir string // directory name below <state_dir>/sites
	FetchID    string // outstanding agent transfer
	Files      int
	Bytes      int64
	Views      int64
	Downloads  int64
	Creator    string
	CreatedAt  time.Time
	ExpiresAt  time.Time // zero = never
}

// Serve store errors.
var (
	ErrServeNotFound  = errors.New(ErrMsgServeNotFound)
	ErrServeSlugTaken = errors.New(ErrMsgServeSlugTaken)
	ErrStillActive    = errors.New(ErrMsgServeActive)
)

// Expired reports whether the expiry time has passed.
func (s *Served) Expired(now time.Time) bool {
	return !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt)
}

// Live reports whether the item is (or is about to be) reachable.
func (s *Served) Live(now time.Time) bool {
	return (s.Status == ServeStatusReady || s.Status == ServeStatusPending) && !s.Expired(now)
}

// Servable reports whether content can be delivered right now.
func (s *Served) Servable(now time.Time) bool {
	return s.Status == ServeStatusReady && s.ContentDir != "" && !s.Expired(now)
}

const servedCols = `id,token,slug,title,web,public,zip,source,agent,source_path,status,detail,content_dir,fetch_id,
	files,bytes,views,downloads,creator,created_at,expires_at`

func scanServed(r rowScanner) (*Served, error) {
	var s Served
	var created, expires int64
	err := r.Scan(&s.ID, &s.Token, &s.Slug, &s.Title, &s.Web, &s.Public, &s.Zip, &s.Source, &s.Agent, &s.SourcePath,
		&s.Status, &s.Detail, &s.ContentDir, &s.FetchID, &s.Files, &s.Bytes, &s.Views, &s.Downloads, &s.Creator, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrServeNotFound
	}
	if err != nil {
		return nil, err
	}
	s.CreatedAt = time.Unix(created, 0).UTC()
	if expires > 0 {
		s.ExpiresAt = time.Unix(expires, 0).UTC()
	}
	return &s, nil
}

func expiryUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func slugErr(err error) error {
	if err != nil && strings.Contains(err.Error(), SQLUniqueMarker) {
		return ErrServeSlugTaken
	}
	return err
}

// affected maps "no row changed" to ErrServeNotFound.
func affected(res sql.Result, err error) error {
	if err != nil {
		return slugErr(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrServeNotFound
	}
	return nil
}

// CreateServed inserts an item. A subdomain in use by a live item gives ErrServeSlugTaken.
func (s *Store) CreateServed(v Served) error {
	_, err := s.db.Exec(`INSERT INTO served(`+servedCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		v.ID, v.Token, v.Slug, v.Title, v.Web, v.Public, v.Zip, v.Source, v.Agent, v.SourcePath, v.Status, v.Detail,
		v.ContentDir, v.FetchID, v.Files, v.Bytes, v.Views, v.Downloads, v.Creator, ts(v.CreatedAt), expiryUnix(v.ExpiresAt))
	return slugErr(err)
}

// ServedByID finds an item by id.
func (s *Store) ServedByID(id string) (*Served, error) {
	return scanServed(s.db.QueryRow(`SELECT `+servedCols+` FROM served WHERE id=?`, id))
}

// ServedByToken finds an item by its download token.
func (s *Store) ServedByToken(token string) (*Served, error) {
	return scanServed(s.db.QueryRow(`SELECT `+servedCols+` FROM served WHERE token=?`, token))
}

// ServedBySlug finds the live website with that subdomain.
func (s *Store) ServedBySlug(slug string) (*Served, error) {
	return scanServed(s.db.QueryRow(`SELECT `+servedCols+` FROM served WHERE slug=? AND slug!='' AND status IN (?,?)`,
		slug, ServeStatusPending, ServeStatusReady))
}

// ServedByFetch finds the item an agent transfer belongs to.
func (s *Store) ServedByFetch(agent, fetchID string) (*Served, error) {
	return scanServed(s.db.QueryRow(`SELECT `+servedCols+` FROM served WHERE fetch_id=? AND fetch_id!='' AND agent=?`, fetchID, agent))
}

func (s *Store) queryServed(q string, args ...any) ([]Served, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Served
	for rows.Next() {
		v, err := scanServed(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *v)
	}
	return out, rows.Err()
}

// ListServed returns all items, newest first.
func (s *Store) ListServed() ([]Served, error) {
	return s.queryServed(`SELECT ` + servedCols + ` FROM served ORDER BY created_at DESC, rowid DESC`)
}

// PendingFetches returns the outstanding transfers of one agent.
func (s *Store) PendingFetches(agent string) ([]Served, error) {
	return s.queryServed(`SELECT `+servedCols+` FROM served WHERE agent=? AND fetch_id!='' ORDER BY created_at, rowid`, agent)
}

// ServedBytes is the storage used by all content.
func (s *Store) ServedBytes() (n int64, err error) {
	err = s.db.QueryRow(`SELECT COALESCE(SUM(bytes),0) FROM served WHERE content_dir!=''`).Scan(&n)
	return
}

// SetServedContent switches an item to new content and returns the directory it replaces.
// It fails with ErrServeNotFound when the item was stopped meanwhile or, for an agent
// transfer, when fetchID is no longer the outstanding one.
func (s *Store) SetServedContent(id, fetchID, dir string, files int, bytes int64) (old string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	v, err := scanServed(tx.QueryRow(`SELECT `+servedCols+` FROM served WHERE id=? AND fetch_id=? AND status IN (?,?,?)`,
		id, fetchID, ServeStatusPending, ServeStatusReady, ServeStatusFailed))
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE served SET status=?,detail='',fetch_id='',content_dir=?,files=?,bytes=? WHERE id=?`,
		ServeStatusReady, dir, files, bytes, id); err != nil {
		return "", slugErr(err)
	}
	return v.ContentDir, tx.Commit()
}

// FailServed records a failed transfer. Content from an earlier transfer stays online.
func (s *Store) FailServed(id, detail string) error {
	return affected(s.db.Exec(`UPDATE served SET fetch_id='',detail=?,
		status=CASE WHEN status=? AND content_dir='' THEN ? ELSE status END WHERE id=?`,
		detail, ServeStatusPending, ServeStatusFailed, id))
}

// RefreshServed asks the item's machine for the content again.
func (s *Store) RefreshServed(id, fetchID string) error {
	return affected(s.db.Exec(`UPDATE served SET fetch_id=?,detail='',status=CASE WHEN status=? THEN ? ELSE status END
		WHERE id=? AND source=? AND status IN (?,?,?)`, fetchID, ServeStatusFailed, ServeStatusPending,
		id, ServeSourceMachine, ServeStatusPending, ServeStatusReady, ServeStatusFailed))
}

// UpdateServed changes the editable settings of a live item.
func (s *Store) UpdateServed(v *Served) error {
	return affected(s.db.Exec(`UPDATE served SET slug=?,title=?,public=?,zip=?,expires_at=? WHERE id=? AND status IN (?,?,?)`,
		v.Slug, v.Title, v.Public, v.Zip, expiryUnix(v.ExpiresAt), v.ID, ServeStatusPending, ServeStatusReady, ServeStatusFailed))
}

// EndServed takes an item offline (stopped or expired) and returns its content directory.
func (s *Store) EndServed(id, status string) (dir string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.ServedByID(id)
	if err != nil {
		return "", err
	}
	return v.ContentDir, affected(s.db.Exec(`UPDATE served SET status=?,content_dir='',fetch_id='' WHERE id=?`, status, id))
}

// ExpiredServed lists items whose expiry passed but that are not marked yet.
func (s *Store) ExpiredServed(now time.Time) ([]Served, error) {
	return s.queryServed(`SELECT `+servedCols+` FROM served WHERE expires_at>0 AND expires_at<=? AND status IN (?,?,?)`,
		ts(now), ServeStatusPending, ServeStatusReady, ServeStatusFailed)
}

// RemoveServed deletes the row of an item that is no longer live.
func (s *Store) RemoveServed(id string) error {
	if _, err := s.ServedByID(id); err != nil {
		return err
	}
	err := affected(s.db.Exec(`DELETE FROM served WHERE id=? AND status IN (?,?,?) AND content_dir=''`,
		id, ServeStatusStopped, ServeStatusExpired, ServeStatusFailed))
	if errors.Is(err, ErrServeNotFound) {
		return ErrStillActive
	}
	return err
}

// CountView and CountDownload increment an item's counters.
func (s *Store) CountView(id string) error {
	_, err := s.db.Exec(`UPDATE served SET views=views+1 WHERE id=?`, id)
	return err
}

// CountDownload increments the download counter.
func (s *Store) CountDownload(id string) error {
	_, err := s.db.Exec(`UPDATE served SET downloads=downloads+1 WHERE id=?`, id)
	return err
}

// ServedDirs returns every content directory still referenced.
func (s *Store) ServedDirs() (map[string]bool, error) {
	items, err := s.queryServed(`SELECT ` + servedCols + ` FROM served WHERE content_dir!=''`)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(items))
	for _, v := range items {
		out[v.ContentDir] = true
	}
	return out, nil
}

// --- removing finished links and batches from the lists ---

// RemoveLink deletes the row of a link that can no longer be used. Files that arrived
// through it stay on the target machine and in the upload list.
func (s *Store) RemoveLink(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.LinkByID(id)
	if err != nil {
		return err
	}
	if l.Usable(now) {
		return ErrStillActive
	}
	_, err = s.db.Exec(`DELETE FROM links WHERE id=?`, id)
	return err
}

// RemoveBatch takes a batch without live files off the list. Its rows are deleted at once,
// or by PurgeHidden when the agent still has to carry out the delete.
func (s *Store) RemoveBatch(id, creator string, now time.Time) error {
	b, err := s.GetBatch(id)
	if err != nil {
		return err
	}
	if b.Creator != creator {
		return ErrStoreNotFound
	}
	var live int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM files WHERE batch_id=? AND status IN (?,?)`,
		id, FileStatusSpooled, FileStatusDelivered).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrStillActive
	}
	if b.LinkID != "" { // an open link would add files to a hidden batch
		if l, err := s.LinkByID(b.LinkID); err == nil && l.Usable(now) {
			return ErrStillActive
		}
	}
	if _, err := s.db.Exec(`UPDATE batches SET hidden=1 WHERE id=?`, id); err != nil {
		return err
	}
	return s.PurgeHidden()
}

// PurgeHidden deletes the rows of hidden batches that have no command left to run.
func (s *Store) PurgeHidden() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	const done = `(SELECT id FROM batches b WHERE hidden=1 AND NOT EXISTS
		(SELECT 1 FROM commands c WHERE c.batch_id=b.id AND c.status IN ('` + CmdStatusPending + `','` + CmdStatusSent + `')))`
	for _, q := range []string{
		`DELETE FROM files WHERE batch_id IN ` + done,
		`DELETE FROM batches WHERE id IN ` + done,
		`DELETE FROM commands WHERE batch_id NOT IN (SELECT id FROM batches)`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}
