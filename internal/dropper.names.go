package dropper

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ErrInvalidName is returned (wrapped) when a name fails the filename rule.
var ErrInvalidName = errors.New(ErrMsgName)

// base32Lower is the lower-case, unpadded base32 alphabet used for random suffixes.
var base32Lower = base32.StdEncoding.WithPadding(base32.NoPadding)

// ValidateName enforces the filename rule. It REJECTS, it never rewrites:
// valid UTF-8, 1-255 bytes, no '/', no '\', no NUL or other control characters,
// not "." or "..". Unicode and spaces are kept as they are. The same rule
// applies to predefined subdir names.
func ValidateName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrEmpty)
	case len(name) > NameMaxBytes:
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrTooLong)
	case !utf8.ValidString(name):
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrUTF8)
	case strings.HasPrefix(name, TempFilePrefix):
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrReserved)
	case name == NameDot || name == NameDotDot:
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrDot)
	case strings.ContainsRune(name, '/'):
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrSeparator)
	case strings.ContainsRune(name, '\\'):
		return fmt.Errorf("%w: %s", ErrInvalidName, NameErrBackslash)
	}
	for _, r := range name {
		if r == 0 || unicode.IsControl(r) || isSpoofingRune(r) {
			return fmt.Errorf("%w: %s", ErrInvalidName, NameErrControl)
		}
	}
	return nil
}

// randomSuffix returns n lower-case base32 characters.
func randomSuffix(n int) (string, error) {
	buf := make([]byte, BatchIDSuffixBytes+n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgRandom, err)
	}
	return strings.ToLower(base32Lower.EncodeToString(buf))[:n], nil
}

// NewBatchID returns a subdir/batch id of the form YYYYMMDD-HHMMSS-<4 base32> (UTC).
func NewBatchID(now time.Time) (string, error) { return newTimeID(now, BatchIDSuffixChars) }

func newTimeID(now time.Time, chars int) (string, error) {
	suffix, err := randomSuffix(chars)
	if err != nil {
		return "", err
	}
	return now.UTC().Format(BatchIDTimeFormat) + TextNameSeparator + suffix, nil
}

// NewTextFileName returns the generated name of a delivered text drop:
// <YYYYMMDD-HHMMSS>-<8 base32>.txt.age.
func NewTextFileName(now time.Time) (string, error) {
	id, err := newTimeID(now, TextSuffixChars)
	if err != nil {
		return "", err
	}
	return id + TextFileSuffix, nil
}

// RandomHex returns n random bytes hex-encoded.
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgRandom, err)
	}
	return fmt.Sprintf("%x", buf), nil
}

// isSpoofingRune reports the characters that can make a name display differently from its
// bytes: bidi controls (U+061C, U+200E/F, U+202A-E, U+2066-9), the line/paragraph
// separators U+2028/2029 and the BOM U+FEFF. Other format characters (ZWJ, ZWNJ, variation
// selectors) are legitimate in emoji and scripts and are kept.
func isSpoofingRune(r rune) bool {
	switch {
	case r == 0x061C, r == 0x200E, r == 0x200F, r == 0x2028, r == 0x2029, r == 0xFEFF:
		return true
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
