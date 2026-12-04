package dropper

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	return path
}

func relayYAML(t *testing.T, dir string, mutate func(string) string) string {
	t.Helper()
	text, _ := age.GenerateX25519Identity()
	agentID, _ := age.GenerateX25519Identity()
	keyFile := writeFile(t, filepath.Join(dir, "session.key"), testSessKey, 0o600)
	secFile := writeFile(t, filepath.Join(dir, "oidc.secret"), "topsecret\n", 0o600)
	y := fmt.Sprintf(`relay:
  public_url: "https://drop.example.test/"
  state_dir: %q
  session_key_file: %q
  text_recipient: %q
  oidc:
    issuer_url: "https://sso.example.test/realms/x"
    client_id: "dropper"
    client_secret_file: %q
    redirect_url: "https://drop.example.test/oidc/callback"
    owner_email: "owner@example.com"
    owner_sub: "sub-123"
  agents:
    - name: babylon
      label: "Babylon"
      token_sha256: %q
      recipient: %q
`, filepath.Join(dir, "state"), keyFile, text.Recipient().String(), secFile, HashToken("tok"), agentID.Recipient().String())
	if mutate != nil {
		y = mutate(y)
	}
	return writeFile(t, filepath.Join(dir, "relay.yaml"), y, 0o600)
}

func TestLoadRelayConfigDefaultsAndSecrets(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadConfig(relayYAML(t, dir, nil))
	require.NoError(t, err)
	rc := cfg.Relay
	assert.Equal(t, "https://drop.example.test", rc.PublicURL, "trailing slash trimmed")
	assert.Equal(t, DefaultRequiredRealmRole, rc.OIDC.RequiredRealmRole)
	assert.Equal(t, "topsecret", rc.OIDC.ClientSecret, "secret file is trimmed")
	assert.Equal(t, int64(2<<30), rc.MaxUploadBytes)
	assert.Equal(t, DefaultMaxUploadBytes, rc.MaxUploadBytes)
	assert.Equal(t, 24*3600, int(rc.DeleteWindowDuration().Seconds()))
	assert.Equal(t, 7*24*3600, int(rc.SpoolTTLDuration().Seconds()))
	assert.True(t, rc.CookieSecure, "Secure cookies by default")
	assert.Equal(t, filepath.Join(dir, "state", DefaultSpoolSubdir), rc.SpoolDir)
	assert.Len(t, rc.SessionKeyBytes(), len(testSessKey))
	a, ok := rc.AgentByName("babylon")
	require.True(t, ok)
	assert.NotNil(t, a.recipient)
}

func TestLoadRelayConfigEnvOverridesSecrets(t *testing.T) {
	dir := t.TempDir()
	path := relayYAML(t, dir, func(y string) string {
		y = strings.Replace(y, "session_key_file", "unused_key_file", 1)
		return y
	})
	t.Setenv(EnvRelaySessionKey, strings.Repeat("k", 40))
	t.Setenv(EnvRelayOIDCSecret, "from-env")
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, strings.Repeat("k", 40), string(cfg.Relay.SessionKeyBytes()))
	assert.Equal(t, "from-env", cfg.Relay.OIDC.ClientSecret)
}

func TestLoadRelayConfigRejects(t *testing.T) {
	cases := map[string]func(string) string{
		"bad recipient":      func(y string) string { return strings.Replace(y, "age1", "age9", 1) },
		"no agents":          func(y string) string { before, _, _ := strings.Cut(y, "  agents:"); return before },
		"bad token hash":     func(y string) string { return strings.Replace(y, HashToken("tok"), "abc", 1) },
		"bad public url":     func(y string) string { return strings.Replace(y, "https://drop.example.test/", "drop.example.test", 1) },
		"bad delete window":  func(y string) string { return strings.Replace(y, "oidc:", "delete_window: soon\n  oidc:", 1) },
		"missing owner mail": func(y string) string { return strings.Replace(y, `owner_email: "owner@example.com"`, "", 1) },
		"dot agent name":     func(y string) string { return strings.Replace(y, "name: babylon", "name: ..", 1) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadConfig(relayYAML(t, t.TempDir(), mut))
			assert.Error(t, err)
		})
	}
}

func TestLoadRelayConfigRefusesLooseSecretFiles(t *testing.T) {
	dir := t.TempDir()
	path := relayYAML(t, dir, nil)
	require.NoError(t, os.Chmod(filepath.Join(dir, "oidc.secret"), 0o644))
	_, err := LoadConfig(path)
	assert.ErrorContains(t, err, ErrMsgConfigSecretFile)

	require.NoError(t, os.Chmod(filepath.Join(dir, "oidc.secret"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "session.key"), []byte("short"), 0o600))
	_, err = LoadConfig(path)
	assert.ErrorContains(t, err, ErrMsgConfigSessionKey)
}

func TestLoadRelayConfigDuplicateAgent(t *testing.T) {
	dir := t.TempDir()
	path := relayYAML(t, dir, func(y string) string {
		i := strings.Index(y, "    - name: babylon")
		return y + y[i:]
	})
	_, err := LoadConfig(path)
	assert.ErrorContains(t, err, ErrMsgConfigAgentDup)
}

func agentYAML(t *testing.T, dir string, idPerm os.FileMode) string {
	t.Helper()
	id, _ := age.GenerateX25519Identity()
	idFile := writeFile(t, filepath.Join(dir, "agent.key"), "# pub\n"+id.String()+"\n", idPerm)
	tokFile := writeFile(t, filepath.Join(dir, "agent.token"), "tok-123\n", 0o600)
	return writeFile(t, filepath.Join(dir, "agent.yaml"), fmt.Sprintf(`agent:
  relay_url: "https://drop.example.test/"
  agent_name: babylon
  token_file: %q
  identity_file: %q
`, tokFile, idFile), 0o600)
}

func TestLoadAgentConfig(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadAgentConfig(agentYAML(t, dir, 0o600))
	require.NoError(t, err)
	home, _ := os.UserHomeDir()
	assert.Equal(t, "https://drop.example.test", cfg.RelayURL)
	assert.Equal(t, "tok-123", cfg.Token())
	assert.NotNil(t, cfg.Identity())
	assert.Equal(t, filepath.Join(home, "code", "uploads"), cfg.AllowedRoots[RootKeyCode], "~ expands to the agent user's home")
	assert.Equal(t, "/tmp/uploads", cfg.AllowedRoots[RootKeyTmp])
	assert.Equal(t, filepath.Join(home, ".local/state/dropper/manifest.jsonl"), cfg.ManifestPath)
}

func TestLoadAgentConfigRefusesWorldReadableIdentity(t *testing.T) {
	_, err := LoadAgentConfig(agentYAML(t, t.TempDir(), 0o644))
	assert.ErrorContains(t, err, ErrMsgConfigIdentityPerm)
}

func TestLoadAgentConfigRejectsUnknownRootKey(t *testing.T) {
	dir := t.TempDir()
	path := agentYAML(t, dir, 0o600)
	b, _ := os.ReadFile(path)
	require.NoError(t, os.WriteFile(path, append(b, []byte("  allowed_roots:\n    etc: /etc\n")...), 0o600))
	_, err := LoadAgentConfig(path)
	assert.ErrorContains(t, err, ErrMsgConfigRoots)
}

func TestExpandHome(t *testing.T) {
	assert.Equal(t, "/h", ExpandHome("~", "/h"))
	assert.Equal(t, "/h/code/uploads", ExpandHome("~/code/uploads", "/h"))
	assert.Equal(t, "/tmp/uploads", ExpandHome("/tmp/uploads", "/h"))
	assert.Equal(t, "~other/x", ExpandHome("~other/x", "/h"))
}
