package dropper

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func knownAll(string) bool { return true }

func TestHashToken(t *testing.T) {
	h := HashToken("abc")
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", h)
	assert.NotEqual(t, HashToken("abd"), h)
}

func TestNewShareTokenIsRandom256Bit(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		tok, err := NewShareToken()
		require.NoError(t, err)
		assert.Len(t, tok, 43, "32 bytes base64url without padding")
		seen[tok] = true
	}
	assert.Len(t, seen, 100)
}

func TestBuildLink(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	ok := LinkParams{Kind: LinkKindFiles, Target: "a", Root: RootKeyCode, Subdir: "for bob", MaxFileBytes: 1 << 20, MaxFiles: 3}
	l, b, tok, err := BuildLink(ok, now, testOwner, 1<<30, knownAll)
	require.NoError(t, err)
	assert.Equal(t, HashToken(tok), l.TokenSHA256)
	assert.NotContains(t, l.TokenSHA256, tok)
	assert.Equal(t, now.Add(DefaultLinkExpiry), l.ExpiresAt, "default expiry is 7 days")
	assert.Equal(t, ShareBatchPrefix+l.ID, b.ID)
	assert.Equal(t, "for bob", b.Subdir)
	assert.Equal(t, BatchKindShare, b.Kind)

	text := LinkParams{Kind: LinkKindText, Target: "a", Root: RootKeyTmp, Subdir: "t", MaxTextLen: DefaultTextMaxLen, MaxSubmissions: 1, Expiry: MaxLinkExpiry}
	l, b, _, err = BuildLink(text, now, testOwner, 1<<30, knownAll)
	require.NoError(t, err)
	assert.Equal(t, now.Add(MaxLinkExpiry), l.ExpiresAt)
	assert.Equal(t, BatchKindText, b.Kind)

	bad := map[string]func(*LinkParams){
		"kind":            func(p *LinkParams) { p.Kind = "zip" },
		"root":            func(p *LinkParams) { p.Root = "/etc" },
		"subdir dotdot":   func(p *LinkParams) { p.Subdir = ".." },
		"subdir slash":    func(p *LinkParams) { p.Subdir = "a/b" },
		"subdir empty":    func(p *LinkParams) { p.Subdir = "" },
		"expiry too long": func(p *LinkParams) { p.Expiry = MaxLinkExpiry + time.Hour },
		"zero file size":  func(p *LinkParams) { p.MaxFileBytes = 0 },
		"size over cap":   func(p *LinkParams) { p.MaxFileBytes = 2 << 30 },
		"zero count":      func(p *LinkParams) { p.MaxFiles = 0 },
		"negative total":  func(p *LinkParams) { p.MaxTotalBytes = -1 },
		"label control":   func(p *LinkParams) { p.Label = "a\nb" },
	}
	for name, mut := range bad {
		t.Run(name, func(t *testing.T) {
			p := ok
			mut(&p)
			_, _, _, err := BuildLink(p, now, testOwner, 1<<30, knownAll)
			assert.Error(t, err)
		})
	}
	_, _, _, err = BuildLink(ok, now, testOwner, 1<<30, func(string) bool { return false })
	assert.Error(t, err, "unknown target")
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenStore(t.TempDir() + "/t.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func storeLink(t *testing.T, s *Store, p LinkParams, now time.Time) *Link {
	t.Helper()
	l, b, _, err := BuildLink(p, now, testOwner, 1<<30, knownAll)
	require.NoError(t, err)
	require.NoError(t, s.CreateLink(*l, *b))
	return l
}

func TestReserveFileCountersAreAtomic(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()
	l := storeLink(t, s, LinkParams{Kind: LinkKindFiles, Target: "a", Root: RootKeyCode, Subdir: "x", MaxFileBytes: 100, MaxFiles: 5}, now)

	var ok, refused atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ReserveFile(l.ID, now); err == nil {
				ok.Add(1)
			} else {
				assert.ErrorIs(t, err, ErrTooManyFiles)
				refused.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(5), ok.Load(), "never more than max_files reservations succeed")
	assert.Equal(t, int32(35), refused.Load())

	got, err := s.LinkByID(l.ID)
	require.NoError(t, err)
	assert.Equal(t, 5, got.UsedFiles)
	require.NoError(t, s.ReleaseFile(l.ID))
	_, err = s.ReserveFile(l.ID, now)
	assert.NoError(t, err, "a released slot is reusable")
}

func TestReserveFileBudgetAndTotal(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()
	l := storeLink(t, s, LinkParams{Kind: LinkKindFiles, Target: "a", Root: RootKeyCode, Subdir: "x", MaxFileBytes: 100, MaxFiles: 10, MaxTotalBytes: 150}, now)
	b, err := s.ReserveFile(l.ID, now)
	require.NoError(t, err)
	assert.Equal(t, int64(100), b, "budget is the per-file cap while total allows")
	require.NoError(t, s.CommitBytes(l.ID, 100))
	b, err = s.ReserveFile(l.ID, now)
	require.NoError(t, err)
	assert.Equal(t, int64(50), b, "budget shrinks to the remaining total")
	assert.ErrorIs(t, s.CommitBytes(l.ID, 51), ErrTotalTooBig)
	require.NoError(t, s.CommitBytes(l.ID, 50))
	_, err = s.ReserveFile(l.ID, now)
	assert.ErrorIs(t, err, ErrTotalTooBig)
}

func TestReserveFileExpiredRevokedKind(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()
	l := storeLink(t, s, LinkParams{Kind: LinkKindFiles, Target: "a", Root: RootKeyCode, Subdir: "x", MaxFileBytes: 100, MaxFiles: 10}, now)
	_, err := s.ReserveFile(l.ID, now.Add(8*24*time.Hour))
	assert.ErrorIs(t, err, ErrLinkGone, "expired")
	require.NoError(t, s.RevokeLink(l.ID))
	_, err = s.ReserveFile(l.ID, now)
	assert.ErrorIs(t, err, ErrLinkGone, "revoked")
	_, err = s.ReserveFile("missing", now)
	assert.ErrorIs(t, err, ErrLinkNotFound)

	tl := storeLink(t, s, LinkParams{Kind: LinkKindText, Target: "a", Root: RootKeyCode, Subdir: "t", MaxTextLen: 10, MaxSubmissions: 1}, now)
	_, err = s.ReserveFile(tl.ID, now)
	assert.ErrorIs(t, err, ErrLinkGone, "a text link takes no files")
}

func TestReserveSubmissionOneShotConcurrent(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()
	l := storeLink(t, s, LinkParams{Kind: LinkKindText, Target: "a", Root: RootKeyCode, Subdir: "t", MaxTextLen: 10, MaxSubmissions: 1}, now)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.ReserveSubmission(l.ID, now) == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load(), "exactly one submission wins on a one-shot link")
	require.NoError(t, s.ReleaseSubmission(l.ID))
	assert.NoError(t, s.ReserveSubmission(l.ID, now))
	assert.ErrorIs(t, s.ReserveSubmission(l.ID, now.Add(8*24*time.Hour)), ErrLinkGone)
}

func TestLinkUsable(t *testing.T) {
	now := time.Now()
	l := Link{Kind: LinkKindFiles, MaxFiles: 2, UsedFiles: 1, ExpiresAt: now.Add(time.Hour)}
	assert.True(t, l.Usable(now))
	l.UsedFiles = 2
	assert.False(t, l.Usable(now), "exhausted")
	l.UsedFiles = 0
	l.Revoked = true
	assert.False(t, l.Usable(now), "revoked")
	l.Revoked = false
	assert.False(t, l.Usable(now.Add(2*time.Hour)), "expired")
}
