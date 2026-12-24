package dropper

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
)

// The clipboard moves short text between the owner's devices. Entries are encrypted in the
// database with a key derived from the session key, so a copied database does not reveal
// them (the running relay can read them, unlike text drops).

// Clip is one clipboard entry.
type Clip struct {
	ID        string
	Text      string
	URL       string // set when the whole text is one http(s) address
	ExpiresIn string
}

func (rl *Relay) clipAEAD() (cipher.AEAD, error) {
	b, err := aes.NewCipher(macFor(rl.cfg.Relay.SessionKeyBytes(), purposeClipKey, nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

type clipRow struct {
	id      string
	body    []byte
	expires int64
}

// Clips lists the unexpired entries, newest first.
func (s *Store) Clips(now time.Time) ([]clipRow, error) {
	rows, err := s.db.Query(`SELECT id,body,expires_at FROM clips WHERE expires_at>? ORDER BY created_at DESC, rowid DESC`, ts(now))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []clipRow
	for rows.Next() {
		var c clipRow
		if err := rows.Scan(&c.id, &c.body, &c.expires); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddClip stores an entry unless the clipboard is full.
func (s *Store) AddClip(id string, body []byte, now, expires time.Time) error {
	res, err := s.db.Exec(`INSERT INTO clips(id,body,created_at,expires_at) SELECT ?,?,?,? WHERE (SELECT COUNT(1) FROM clips WHERE expires_at>?)<?`,
		id, body, ts(now), ts(expires), ts(now), MaxClips)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return servePolicyError(ErrMsgClipFull)
	}
	return nil
}

// RemoveClip deletes an entry.
func (s *Store) RemoveClip(id string) error {
	return affected(s.db.Exec(`DELETE FROM clips WHERE id=?`, id))
}

// PurgeClips deletes expired entries.
func (s *Store) PurgeClips(now time.Time) error {
	_, err := s.db.Exec(`DELETE FROM clips WHERE expires_at<=?`, ts(now))
	return err
}

func (rl *Relay) clips(now time.Time) ([]Clip, error) {
	rows, err := rl.store.Clips(now)
	if err != nil {
		return nil, err
	}
	aead, err := rl.clipAEAD()
	if err != nil {
		return nil, err
	}
	var out []Clip
	for _, r := range rows {
		if len(r.body) < aead.NonceSize() {
			continue
		}
		text, err := aead.Open(nil, r.body[:aead.NonceSize()], r.body[aead.NonceSize():], []byte(r.id))
		if err != nil {
			continue // written under an earlier session key
		}
		c := Clip{ID: r.id, Text: string(text), ExpiresIn: shortDuration(time.Unix(r.expires, 0).Sub(now))}
		if u, err := url.Parse(strings.TrimSpace(c.Text)); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && !strings.ContainsAny(strings.TrimSpace(c.Text), " \n\t") {
			c.URL = u.String()
		}
		out = append(out, c)
	}
	return out, nil
}

func (rl *Relay) clipError(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := http.StatusBadRequest, err.Error()
	var pe servePolicyError
	switch {
	case errors.Is(err, ErrServeNotFound):
		status, msg = http.StatusNotFound, ErrMsgNotFound
	case !errors.As(err, &pe):
		rl.logger.Error(LogMsgInternalError, LogFieldError, err)
		status, msg = http.StatusInternalServerError, ErrMsgInternal
	}
	rl.renderOwner(w, r, PageClipboard, status, func(o *OwnerPage) { o.Error = msg })
}

func (rl *Relay) addClip(f url.Values) (length int, err error) {
	text := strings.ReplaceAll(f.Get(FormFieldText), "\r\n", "\n")
	switch {
	case strings.TrimSpace(text) == "":
		return 0, servePolicyError(ErrMsgClipEmpty)
	case len(text) > MaxClipBytes || !utf8.ValidString(text):
		return 0, servePolicyError(ErrMsgClipBig)
	}
	h, ok := parseIntDefault(f.Get(FormFieldHours), DefaultClipHours)
	if !ok || h < 1 || h > MaxClipHours {
		return 0, servePolicyError(ErrMsgClipExpiry)
	}
	id, err := RandomHex(RandomIDBytes)
	if err != nil {
		return 0, err
	}
	aead, err := rl.clipAEAD()
	if err != nil {
		return 0, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return 0, err
	}
	now := rl.now()
	return utf8.RuneCountInString(text), rl.store.AddClip(id, aead.Seal(nonce, nonce, []byte(text), []byte(id)), now, now.Add(time.Duration(h)*time.Hour))
}

func (rl *Relay) handleClipAdd(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4*MaxClipBytes) // form encoding can triple the size
	if err := r.ParseForm(); err != nil {
		rl.clipError(w, r, servePolicyError(ErrMsgClipBig))
		return
	}
	n, err := rl.addClip(r.PostForm)
	if err != nil {
		rl.clipError(w, r, err)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionClipAdd, Actor: ownerEmail(r), Length: &n, Success: true}) // never the text
	http.Redirect(w, r, RouteClipboard, http.StatusSeeOther)
}

func (rl *Relay) handleClipRemove(w http.ResponseWriter, r *http.Request) {
	if err := rl.store.RemoveClip(chi.URLParam(r, URLParamID)); err != nil {
		rl.clipError(w, r, err)
		return
	}
	rl.audit.Log(AuditEntry{ClientIP: clientIP(r), Action: AuditActionClipRemove, Actor: ownerEmail(r), Success: true})
	http.Redirect(w, r, RouteClipboard, http.StatusSeeOther)
}
