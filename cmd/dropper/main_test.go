package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/itsatony/go-version"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetVersion(t *testing.T) {
	t.Helper()
	version.Reset()
	t.Cleanup(version.Reset)
}

func TestRunRejectsMissingAndUnknownMode(t *testing.T) {
	resetVersion(t)
	assert.Error(t, run(nil))
	version.Reset()
	assert.Error(t, run([]string{"bogus"}))
}

func TestRunKeygenCreatesPrivateIdentity(t *testing.T) {
	resetVersion(t)
	path := filepath.Join(t.TempDir(), "agent.key")
	require.NoError(t, run([]string{"keygen", path}))
	st, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	version.Reset()
	assert.Error(t, run([]string{"keygen"}), "needs exactly one argument")
}

func TestRunOpenNeedsExactlyOneArgument(t *testing.T) {
	resetVersion(t)
	assert.Error(t, run([]string{"open"}))
	version.Reset()
	assert.Error(t, run([]string{"open", "a", "b"}))
}

func TestRunLinkNeedsSubcommandAndOperatorFlag(t *testing.T) {
	resetVersion(t)
	assert.Error(t, run([]string{"link"}))
	version.Reset()
	assert.Error(t, run([]string{"link", "create", "--kind", "text"}), "refused without --operator")
}
