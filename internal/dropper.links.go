package dropper

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// LinkParams are the owner-supplied parameters of a new share link.
type LinkParams struct {
	Kind           string
	Target         string
	Root           string
	Subdir         string
	Label          string
	MaxFileBytes   int64
	MaxFiles       int
	MaxTotalBytes  int64
	MaxTextLen     int
	MaxSubmissions int
	Expiry         time.Duration
}

// IsValidRootKey reports whether key is one of the two fixed upload roots.
func IsValidRootKey(key string) bool { return key == RootKeyCode || key == RootKeyTmp }

// RootLabel returns the human-readable root for a key.
func RootLabel(key string) string {
	if key == RootKeyTmp {
		return RootLabelTmp
	}
	return RootLabelCode
}

// NewShareToken returns a 256-bit random URL-safe token.
func NewShareToken() (string, error) {
	buf := make([]byte, TokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgRandom, err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// BuildLink validates the parameters and returns the link, its batch and the plaintext
// token (shown once; only its sha256 is stored). maxUpload caps the per-file size.
func BuildLink(p LinkParams, now time.Time, creator string, maxUpload int64, knownTarget func(string) bool) (*Link, *Batch, string, error) {
	bad := func(msg string) (*Link, *Batch, string, error) {
		return nil, nil, "", fmt.Errorf("%s: %s", ErrMsgBadLinkParams, msg)
	}
	if p.Kind != LinkKindFiles && p.Kind != LinkKindText {
		return bad(FormFieldKind)
	}
	if !knownTarget(p.Target) {
		return bad(ErrMsgUnknownTarget)
	}
	if !IsValidRootKey(p.Root) {
		return bad(ErrMsgUnknownRoot)
	}
	if err := ValidateName(p.Subdir); err != nil {
		return bad(err.Error())
	}
	if len(p.Label) > MaxLabelLen || strings.IndexFunc(p.Label, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) >= 0 {
		return bad(FormFieldLabel)
	}
	if p.Expiry <= 0 {
		p.Expiry = DefaultLinkExpiry
	}
	if p.Expiry > MaxLinkExpiry {
		return bad(FormFieldExpiry)
	}
	l := &Link{Kind: p.Kind, Label: p.Label, Target: p.Target, Root: p.Root, Subdir: p.Subdir, CreatedAt: now, ExpiresAt: now.Add(p.Expiry)}
	switch p.Kind {
	case LinkKindFiles:
		if p.MaxFileBytes <= 0 || p.MaxFileBytes > maxUpload {
			return bad(FormFieldMaxSize)
		}
		if p.MaxFiles <= 0 || p.MaxFiles > MaxLinkFilesCeiling {
			return bad(FormFieldMaxCnt)
		}
		if p.MaxTotalBytes < 0 || p.MaxTotalBytes > MaxLinkTotalBytes {
			return bad(FormFieldMaxTot)
		}
		if p.MaxTotalBytes == 0 { // "none" means files x size, never unbounded
			p.MaxTotalBytes = min(int64(p.MaxFiles)*p.MaxFileBytes, MaxLinkTotalBytes)
		}
		l.MaxFileBytes, l.MaxFiles, l.MaxTotalBytes = p.MaxFileBytes, p.MaxFiles, p.MaxTotalBytes
	case LinkKindText:
		if p.MaxTextLen <= 0 || p.MaxTextLen > MaxTextLenCeiling {
			return bad(FormFieldMaxText)
		}
		if p.MaxSubmissions <= 0 || p.MaxSubmissions > MaxLinkFilesCeiling {
			return bad(FormFieldMaxSubm)
		}
		l.MaxTextLen, l.MaxSubmissions = p.MaxTextLen, p.MaxSubmissions
	}
	id, err := RandomHex(RandomIDBytes)
	if err != nil {
		return nil, nil, "", err
	}
	token, err := NewShareToken()
	if err != nil {
		return nil, nil, "", err
	}
	l.ID, l.TokenSHA256 = id, HashToken(token)
	l.BatchID = ShareBatchPrefix + id
	bk := BatchKindShare
	if p.Kind == LinkKindText {
		bk = BatchKindText
	}
	b := &Batch{ID: l.BatchID, Target: p.Target, Root: p.Root, Subdir: p.Subdir, Kind: bk, CreatedAt: now, Creator: creator, LinkID: id, State: BatchStateActive}
	return l, b, token, nil
}

// Remaining returns how many uploads/submissions a link still allows.
func (l Link) Remaining() int {
	if l.Kind == LinkKindText {
		return l.MaxSubmissions - l.UsedSubmiss
	}
	return l.MaxFiles - l.UsedFiles
}

// Usable reports whether the link accepts anything right now.
func (l Link) Usable(now time.Time) bool {
	return !l.Revoked && now.Before(l.ExpiresAt) && l.Remaining() > 0 &&
		(l.Kind != LinkKindFiles || l.MaxTotalBytes == 0 || l.UsedBytes < l.MaxTotalBytes)
}
