package dropper

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// neverServeNames and neverServeGlobs are matched, case-insensitively, against EVERY
// component of a path. The agent applies them before reading and the relay again before
// storing, so a careless folder choice cannot publish keys, credentials or git history.
var (
	neverServeNames = map[string]bool{
		".ssh": true, ".gnupg": true, ".aws": true, ".azure": true, ".kube": true, ".docker": true,
		".git": true, ".hg": true, ".svn": true, ".netrc": true, ".creds": true, ".pgpass": true,
		".npmrc": true, ".pypirc": true, ".vault-token": true, ".htpasswd": true, ".git-credentials": true,
		".credentials": true, "credentials": true, "credentials.json": true, ".env": true, ".envrc": true,
		".bash_history": true, ".zsh_history": true,
	}
	neverServeGlobs = []string{".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*"}
	slugRE          = regexp.MustCompile(SlugPattern)

	// ErrServePath means a relative path is malformed.
	ErrServePath = errors.New(ErrMsgServePath)
)

// NeverServe reports whether any component of a slash-separated path is on the deny list.
func NeverServe(p string) bool {
	for _, c := range strings.Split(strings.ToLower(p), "/") {
		if neverServeNames[c] {
			return true
		}
		for _, g := range neverServeGlobs {
			if ok, _ := path.Match(g, c); ok {
				return true
			}
		}
	}
	return false
}

// ValidateServePath accepts a relative slash path whose components all pass ValidateName.
// Like ValidateName it rejects and never rewrites.
func ValidateServePath(p string) error {
	if p == "" || len(p) > MaxServePathLen {
		return ErrServePath
	}
	parts := strings.Split(p, "/")
	if len(parts) > MaxServeDepth {
		return ErrServePath
	}
	for _, c := range parts {
		if err := ValidateName(c); err != nil {
			return fmt.Errorf("%w: %w", ErrServePath, err)
		}
	}
	return nil
}

// ValidSlug reports whether s can be used as one DNS label.
func ValidSlug(s string) bool { return slugRE.MatchString(s) && !strings.HasPrefix(s, SlugIDNA) }
