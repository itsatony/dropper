package dropper

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateName(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr string // substring of the reason, "" = valid
	}{
		{"plain", "report.pdf", ""},
		{"unicode kept", "Müller Übersicht ✓.txt", ""},
		{"cjk", "日本語.dat", ""},
		{"emoji ZWJ family", "👨\u200d👩\u200d👧\u200d👦.png", ""},
		{"emoji ZWJ family with VS16", "👨\u200d👩\u200d👧\ufe0f.png", ""},
		{"ZWNJ kept", "a\u200cb", ""},
		{"variation selector kept", "❤\ufe0f.txt", ""},
		{"emoji", "🎉party.png", ""},
		{"spaces kept", "  leading and  double  spaces  ", ""},
		{"dotfile", ".bashrc", ""},
		{"triple dot", "...", ""},
		{"percent and quotes", `a%22b'c"d`, ""},
		{"exactly 255 bytes", strings.Repeat("a", 255), ""},
		{"255 bytes multibyte", strings.Repeat("ü", 127) + "a", ""},
		{"empty", "", NameErrEmpty},
		{"256 bytes", strings.Repeat("a", 256), NameErrTooLong},
		{"128 two-byte runes = 256 bytes", strings.Repeat("ü", 128), NameErrTooLong},
		{"dot", ".", NameErrDot},
		{"dotdot", "..", NameErrDot},
		{"slash", "a/b", NameErrSeparator},
		{"leading slash", "/etc/passwd", NameErrSeparator},
		{"traversal", "../x", NameErrSeparator},
		{"backslash", `a\b`, NameErrBackslash},
		{"nul", "a\x00b", NameErrControl},
		{"newline", "a\nb", NameErrControl},
		{"tab", "a\tb", NameErrControl},
		{"del", "a\x7fb", NameErrControl},
		{"c1 control", "a\u0085b", NameErrControl},
		{"bidi override", "a\u202eb", NameErrControl},
		{"left-to-right mark", "a\u200eb", NameErrControl},
		{"right-to-left mark", "a\u200fb", NameErrControl},
		{"arabic letter mark", "a\u061cb", NameErrControl},
		{"RLO", "a\u202eb", NameErrControl},
		{"LRI", "a\u2066b", NameErrControl},
		{"PDI", "a\u2069b", NameErrControl},
		{"BOM", "\ufeffa", NameErrControl},
		{"word joiner", "a\u2060b", NameErrControl},
		{"soft hyphen", "a\u00adb", NameErrControl},
		{"invisible times", "a\u2062b", NameErrControl},
		{"line separator", "a\u2028b", NameErrControl},
		{"paragraph separator", "a\u2029b", NameErrControl},
		{"reserved temp prefix", TempFilePrefix + "x", NameErrReserved},
		{"invalid utf8", "a\xffb", NameErrUTF8},
		{"truncated utf8", "a\xc3", NameErrUTF8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateName(tt.in)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidName)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestNewBatchID(t *testing.T) {
	now := time.Date(2026, 12, 5, 13, 4, 5, 0, time.FixedZone("CET", 3600))
	seen := map[string]bool{}
	for range 200 {
		id, err := NewBatchID(now)
		require.NoError(t, err)
		assert.Regexp(t, `^20261205-120405-[a-z2-7]{4}$`, id, "UTC time, 4 base32 chars")
		assert.NoError(t, ValidateName(id))
		seen[id] = true
	}
	assert.Greater(t, len(seen), 150, "suffixes are random")
}

func TestNewTextFileName(t *testing.T) {
	n, err := NewTextFileName(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	require.NoError(t, err)
	assert.Regexp(t, `^20260102-030405-[a-z2-7]{8}\.txt\.age$`, n)
	assert.NoError(t, ValidateName(n))
}
