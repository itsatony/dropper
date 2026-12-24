package dropper

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/go-playground/validator/v10"
	"github.com/spf13/viper"
)

// Config is the top-level configuration for relay mode.
type Config struct {
	Relay RelayConfig `mapstructure:"relay" validate:"required"`
}

// RelayConfig holds all relay configuration.
type RelayConfig struct {
	ListenPort         int           `mapstructure:"listen_port" validate:"required,min=1,max=65535"`
	PublicURL          string        `mapstructure:"public_url" validate:"required"`
	StateDir           string        `mapstructure:"state_dir" validate:"required"`
	SpoolDir           string        `mapstructure:"spool_dir"`
	AuditLogPath       string        `mapstructure:"audit_log_path"`
	MaxUploadBytes     int64         `mapstructure:"max_upload_bytes" validate:"required,min=1024"`
	MaxBatchBytes      int64         `mapstructure:"max_batch_bytes" validate:"required,min=1024"`
	MaxUploadDuration  string        `mapstructure:"max_upload_duration" validate:"required"`
	DeleteWindow       string        `mapstructure:"delete_window" validate:"required"`
	SpoolTTL           string        `mapstructure:"spool_ttl" validate:"required"`
	RateLimitShare     int           `mapstructure:"rate_limit_share" validate:"required,min=1,max=10000"`
	SessionKey         string        `mapstructure:"session_key"`
	SessionKeyFile     string        `mapstructure:"session_key_file"`
	CookieSecure       bool          `mapstructure:"cookie_secure"`
	TrustedProxies     []string      `mapstructure:"trusted_proxies"`
	MetricsListen      string        `mapstructure:"metrics_listen"`
	ListenAddr         string        `mapstructure:"listen_addr" validate:"required"`
	MaxSpoolBytes      int64         `mapstructure:"max_spool_bytes" validate:"required,min=1024"`
	MaxPartsPerRequest int           `mapstructure:"max_parts_per_request" validate:"required,min=1"`
	ServeDomain        string        `mapstructure:"serve_domain"`
	MaxServeBytes      int64         `mapstructure:"max_serve_bytes"`
	TextRecipient      string        `mapstructure:"text_recipient" validate:"required"`
	OIDC               OIDCConfig    `mapstructure:"oidc" validate:"required"`
	Agents             []AgentEntry  `mapstructure:"agents" validate:"required,min=1,dive"`
	Logging            LoggingConfig `mapstructure:"logging" validate:"required"`

	// Resolved at load time (not from YAML).
	sessionKey    []byte
	deleteWindow  time.Duration
	uploadHardMax time.Duration
	spoolTTL      time.Duration
	textRecipient age.Recipient
	trustedNets   []*net.IPNet
}

// OIDCConfig is the owner login configuration (authorization code + PKCE).
type OIDCConfig struct {
	IssuerURL         string `mapstructure:"issuer_url" validate:"required"`
	ClientID          string `mapstructure:"client_id" validate:"required"`
	ClientSecret      string `mapstructure:"client_secret"`
	ClientSecretFile  string `mapstructure:"client_secret_file"`
	RedirectURL       string `mapstructure:"redirect_url" validate:"required"`
	OwnerEmail        string `mapstructure:"owner_email" validate:"required"`
	OwnerSub          string `mapstructure:"owner_sub" validate:"required"`
	RequiredRealmRole string `mapstructure:"required_realm_role" validate:"required"`
}

// AgentEntry registers one target machine on the relay.
type AgentEntry struct {
	Name        string `mapstructure:"name" validate:"required"`
	Label       string `mapstructure:"label"`
	TokenSHA256 string `mapstructure:"token_sha256" validate:"required"`
	Recipient   string `mapstructure:"recipient" validate:"required"`

	recipient age.Recipient
	tokenHash []byte
}

// LoggingConfig contains logging configuration.
type LoggingConfig struct {
	Level      string   `mapstructure:"level" validate:"required,oneof=debug info warn error"`
	Format     string   `mapstructure:"format" validate:"required,oneof=json console"`
	Output     string   `mapstructure:"output" validate:"required,oneof=stdout stderr"`
	NoLogPaths []string `mapstructure:"no_log_paths"`
}

// DeleteWindowDuration returns the parsed delete window.
func (c *RelayConfig) DeleteWindowDuration() time.Duration { return c.deleteWindow }

// SpoolTTLDuration returns the parsed spool TTL.
func (c *RelayConfig) SpoolTTLDuration() time.Duration { return c.spoolTTL }

// SessionKeyBytes returns the HMAC key for cookies.
func (c *RelayConfig) SessionKeyBytes() []byte { return c.sessionKey }

// AgentByName returns the agent entry with the given name.
func (c *RelayConfig) AgentByName(name string) (*AgentEntry, bool) {
	for i := range c.Agents {
		if c.Agents[i].Name == name {
			return &c.Agents[i], true
		}
	}
	return nil, false
}

// HashToken returns the lower-case hex sha256 of a bearer/share token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newViper(path, name string) *viper.Viper {
	v := viper.New()
	v.SetConfigType(ConfigFileType)
	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.SetConfigName(name)
		v.AddConfigPath(ConfigSearchPathLocal)
		v.AddConfigPath(ConfigSearchPathEtc)
	}
	v.SetEnvPrefix(EnvPrefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	return v
}

func readConfigFile(v *viper.Viper) error {
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
		}
	}
	return nil
}

// LoadConfig loads relay configuration from file plus environment overrides.
func LoadConfig(path string) (*Config, error) {
	v := newViper(path, ConfigNameRelay)
	bindRelayEnv(v)
	setRelayDefaults(v)
	if err := readConfigFile(v); err != nil {
		return nil, err
	}
	cfg := &Config{}
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
	}
	if err := cfg.Relay.resolve(); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgConfigValidation, err)
	}
	return cfg, nil
}

// resolve validates and derives secrets, durations and recipients.
func (c *RelayConfig) resolve() error {
	if c.SpoolDir == "" {
		c.SpoolDir = filepath.Join(c.StateDir, DefaultSpoolSubdir)
	}
	if c.AuditLogPath == "" {
		c.AuditLogPath = filepath.Join(c.StateDir, DefaultAuditLogName)
	}
	if err := validator.New().Struct(c); err != nil {
		return err
	}
	if err := checkSpoolDir(c); err != nil {
		return err
	}
	for _, cidr := range c.TrustedProxies {
		_, n, perr := net.ParseCIDR(cidr)
		if perr != nil {
			return fmt.Errorf("%s: %q", ErrMsgConfigProxy, cidr)
		}
		c.trustedNets = append(c.trustedNets, n)
	}
	var err error
	if c.deleteWindow, err = time.ParseDuration(c.DeleteWindow); err != nil {
		return fmt.Errorf("%s: delete_window: %w", ErrMsgConfigDuration, err)
	}
	if c.uploadHardMax, err = time.ParseDuration(c.MaxUploadDuration); err != nil || c.uploadHardMax <= 0 {
		return fmt.Errorf("%s: max_upload_duration", ErrMsgConfigDuration)
	}
	if c.spoolTTL, err = time.ParseDuration(c.SpoolTTL); err != nil {
		return fmt.Errorf("%s: spool_ttl: %w", ErrMsgConfigDuration, err)
	}
	if u, perr := url.Parse(c.PublicURL); perr != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("%s", ErrMsgConfigPublicURL)
	}
	c.PublicURL = strings.TrimRight(c.PublicURL, "/")
	if err := c.resolveServe(); err != nil {
		return err
	}

	key, err := secretValue(c.SessionKey, c.SessionKeyFile)
	if err != nil {
		return err
	}
	if len(key) < MinSessionKeyBytes {
		return fmt.Errorf("%s", ErrMsgConfigSessionKey)
	}
	c.sessionKey = []byte(key)

	secret, err := secretValue(c.OIDC.ClientSecret, c.OIDC.ClientSecretFile)
	if err != nil {
		return err
	}
	if secret == "" {
		return fmt.Errorf("%s", ErrMsgConfigOIDCMissing)
	}
	c.OIDC.ClientSecret = secret

	if c.textRecipient, err = age.ParseX25519Recipient(c.TextRecipient); err != nil {
		return fmt.Errorf("%s: text_recipient: %w", ErrMsgConfigRecipient, err)
	}
	seen := make(map[string]bool, len(c.Agents))
	for i := range c.Agents {
		a := &c.Agents[i]
		if err := ValidateName(a.Name); err != nil {
			return fmt.Errorf("agent %q: %w", a.Name, err)
		}
		if seen[a.Name] {
			return fmt.Errorf("%s: %s", ErrMsgConfigAgentDup, a.Name)
		}
		seen[a.Name] = true
		a.tokenHash, err = hex.DecodeString(strings.ToLower(a.TokenSHA256))
		if err != nil || len(a.tokenHash) != sha256.Size {
			return fmt.Errorf("%s: %s", ErrMsgConfigAgentHash, a.Name)
		}
		if a.recipient, err = age.ParseX25519Recipient(a.Recipient); err != nil {
			return fmt.Errorf("%s: agent %s: %w", ErrMsgConfigRecipient, a.Name, err)
		}
	}
	return nil
}

// resolveServe defaults the website parent domain to the host of public_url.
func (c *RelayConfig) resolveServe() error {
	if c.ServeDomain == "" {
		u, err := url.Parse(c.PublicURL)
		if err != nil {
			return err
		}
		c.ServeDomain = u.Hostname()
	}
	for _, label := range strings.Split(c.ServeDomain, ".") {
		if !slugRE.MatchString(label) {
			return fmt.Errorf("%s: %q", ErrMsgConfigServeDomain, c.ServeDomain)
		}
	}
	if c.MaxServeBytes <= 0 {
		c.MaxServeBytes = DefaultMaxServeBytes
	}
	return nil
}

// secretValue returns the inline value, or the trimmed content of the secret file.
// A secret file must not be group or world accessible. The value is never logged.
func secretValue(inline, file string) (string, error) {
	if inline != "" {
		return inline, nil
	}
	if file == "" {
		return "", nil
	}
	info, err := os.Stat(file)
	if err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
	}
	if info.Mode().Perm()&SecretFilePermMask != 0 {
		return "", fmt.Errorf("%s: %s", ErrMsgConfigSecretFile, file)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
	}
	return strings.TrimSpace(string(raw)), nil
}

func bindRelayEnv(v *viper.Viper) {
	for key, env := range map[string]string{
		ConfigKeyRelayListenPort:      EnvRelayListenPort,
		ConfigKeyRelaySessionKey:      EnvRelaySessionKey,
		ConfigKeyRelayOIDCSecret:      EnvRelayOIDCSecret,
		ConfigKeyRelayLoggingLevel:    EnvRelayLoggingLevel,
		ConfigKeyRelayLoggingFormat:   EnvRelayLoggingFormat,
		ConfigKeyRelayStateDir:        EnvRelayStateDir,
		ConfigKeyRelayPublicURL:       EnvRelayPublicURL,
		ConfigKeyRelayAuditLogPath:    EnvRelayAuditLogPath,
		ConfigKeyRelayTextRecipient:   EnvRelayTextRecipient,
		ConfigKeyRelayOIDCIssuer:      EnvRelayOIDCIssuer,
		ConfigKeyRelayOIDCClientID:    EnvRelayOIDCClientID,
		ConfigKeyRelayOIDCRedirectURL: EnvRelayOIDCRedirectURL,
		ConfigKeyRelayOIDCOwnerEmail:  EnvRelayOIDCOwnerEmail,
		ConfigKeyRelayListenAddr:      EnvRelayListenAddr,
		ConfigKeyRelayOIDCOwnerSub:    EnvRelayOIDCOwnerSub,
	} {
		_ = v.BindEnv(key, env)
	}
}

func setRelayDefaults(v *viper.Viper) {
	v.SetDefault(ConfigKeyRelayListenPort, DefaultListenPort)
	v.SetDefault(ConfigKeyRelayStateDir, DefaultStateDir)
	v.SetDefault(ConfigKeyRelayMaxUploadBytes, DefaultMaxUploadBytes)
	v.SetDefault(ConfigKeyRelayMaxBatchBytes, DefaultMaxBatchBytes)
	v.SetDefault(ConfigKeyRelayDeleteWindow, DefaultDeleteWindow)
	v.SetDefault(ConfigKeyRelayMaxUploadDuration, DefaultMaxUploadDuration)
	v.SetDefault(ConfigKeyRelaySpoolTTL, DefaultSpoolTTL)
	v.SetDefault(ConfigKeyRelayRateLimitShare, DefaultRateLimitShare)
	v.SetDefault(ConfigKeyRelayCookieSecure, DefaultCookieSecure)
	v.SetDefault(ConfigKeyRelayMetricsListen, DefaultMetricsListen)
	v.SetDefault(ConfigKeyRelayMaxParts, DefaultMaxPartsPerRequest)
	v.SetDefault(ConfigKeyRelayListenAddr, DefaultListenAddr)
	v.SetDefault(ConfigKeyRelayMaxSpool, DefaultMaxSpoolBytes)
	v.SetDefault(ConfigKeyRelayServeDomain, "")
	v.SetDefault(ConfigKeyRelayMaxServeBytes, DefaultMaxServeBytes)
	v.SetDefault(ConfigKeyRelayTrustedProxies, []string{"127.0.0.1/32", "::1/128"})
	v.SetDefault(ConfigKeyRelayOIDCRequiredRole, DefaultRequiredRealmRole)
	v.SetDefault(ConfigKeyRelayLoggingLevel, DefaultLogLevel)
	v.SetDefault(ConfigKeyRelayLoggingFormat, DefaultLogFormat)
	v.SetDefault(ConfigKeyRelayLoggingOutput, DefaultLogOutput)
}

// --- Agent configuration ---

// AgentConfig is the configuration of `dropper agent`.
type AgentConfig struct {
	RelayURL      string            `mapstructure:"relay_url" validate:"required"`
	AgentName     string            `mapstructure:"agent_name" validate:"required"`
	TokenFile     string            `mapstructure:"token_file" validate:"required"`
	IdentityFile  string            `mapstructure:"identity_file" validate:"required"`
	AllowedRoots  map[string]string `mapstructure:"allowed_roots"`
	ServeRoots    []string          `mapstructure:"serve_roots"`   // folders this machine may serve from; empty = none
	PreviewPorts  []string          `mapstructure:"preview_ports"` // local ports for live previews; empty = none
	Actions       []AgentAction     `mapstructure:"actions"`       // commands the owner may start; empty = none
	ManifestPath  string            `mapstructure:"manifest_path"`
	MaxFileBytes  int64             `mapstructure:"max_file_bytes"`
	MaxBatchBytes int64             `mapstructure:"max_batch_bytes"`
	Logging       LoggingConfig     `mapstructure:"logging" validate:"required"`

	token    string
	identity age.Identity
	home     string
	ports    []portRange
}

// AgentFileConfig wraps the agent section.
type AgentFileConfig struct {
	Agent AgentConfig `mapstructure:"agent" validate:"required"`
}

// Token returns the bearer token (never log it).
func (c *AgentConfig) Token() string { return c.token }

// Identity returns the age identity used to decrypt deliveries.
func (c *AgentConfig) Identity() age.Identity { return c.identity }

// DefaultAgentConfigPath returns ~/.config/dropper/agent.yaml.
func DefaultAgentConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, AgentConfigRelDir, ConfigNameAgent+"."+ConfigFileType), nil
}

// LoadAgentConfig loads and validates the agent configuration.
func LoadAgentConfig(path string) (*AgentConfig, error) {
	if path == "" {
		p, err := DefaultAgentConfigPath()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
		}
		path = p
	}
	v := newViper(path, ConfigNameAgent)
	for key, env := range map[string]string{
		ConfigKeyAgentRelayURL:     EnvAgentRelayURL,
		ConfigKeyAgentName:         EnvAgentName,
		ConfigKeyAgentTokenFile:    EnvAgentTokenFile,
		ConfigKeyAgentIdentityFile: EnvAgentIdentityFile,
		ConfigKeyAgentLogLevel:     EnvAgentLogLevel,
	} {
		_ = v.BindEnv(key, env)
	}
	v.SetDefault(ConfigKeyAgentLogLevel, DefaultLogLevel)
	v.SetDefault(ConfigKeyAgentLogFormat, DefaultLogFormat)
	v.SetDefault(ConfigKeyAgentLogOutput, DefaultLogOutput)
	if err := readConfigFile(v); err != nil {
		return nil, err
	}
	fc := &AgentFileConfig{}
	if err := v.Unmarshal(fc); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgConfigLoad, err)
	}
	cfg := &fc.Agent
	if err := cfg.resolve(); err != nil {
		return nil, fmt.Errorf("%s: %w", ErrMsgConfigValidation, err)
	}
	return cfg, nil
}

func (c *AgentConfig) resolve() error {
	if err := validator.New().Struct(c); err != nil {
		return fmt.Errorf("%s: %w", ErrMsgConfigAgentRequired, err)
	}
	if err := ValidateName(c.AgentName); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	c.home = home
	c.RelayURL = strings.TrimRight(c.RelayURL, "/")
	if err := checkRelayURL(c.RelayURL); err != nil {
		return err
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = DefaultMaxUploadBytes
	}
	if c.MaxBatchBytes <= 0 {
		c.MaxBatchBytes = DefaultMaxBatchBytes
	}

	if len(c.AllowedRoots) == 0 {
		c.AllowedRoots = map[string]string{RootKeyCode: DefaultRootCode, RootKeyTmp: DefaultRootTmp}
	}
	for k, p := range c.AllowedRoots {
		if k != RootKeyCode && k != RootKeyTmp {
			return fmt.Errorf("%s: %s", ErrMsgConfigRoots, k)
		}
		c.AllowedRoots[k] = ExpandHome(p, home)
	}
	for i, p := range c.ServeRoots {
		if c.ServeRoots[i] = filepath.Clean(ExpandHome(p, home)); !filepath.IsAbs(c.ServeRoots[i]) {
			return fmt.Errorf("%s: %q", ErrMsgConfigServeRoot, p)
		}
	}
	if err := c.resolveRemote(); err != nil {
		return err
	}
	if c.ManifestPath == "" {
		c.ManifestPath = filepath.Join(home, DefaultAgentManifestRel)
	} else {
		c.ManifestPath = ExpandHome(c.ManifestPath, home)
	}
	c.TokenFile = ExpandHome(c.TokenFile, home)
	c.IdentityFile = ExpandHome(c.IdentityFile, home)

	tok, err := secretValue("", c.TokenFile)
	if err != nil || tok == "" {
		return fmt.Errorf("%s: %s", ErrMsgConfigTokenFile, c.TokenFile)
	}
	c.token = tok

	info, err := os.Stat(c.IdentityFile)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgConfigIdentityFile, err)
	}
	if info.Mode().Perm()&SecretFilePermMask != 0 {
		return fmt.Errorf("%s: %s", ErrMsgConfigIdentityPerm, c.IdentityFile)
	}
	f, err := os.Open(c.IdentityFile)
	if err != nil {
		return fmt.Errorf("%s: %w", ErrMsgConfigIdentityFile, err)
	}
	defer func() { _ = f.Close() }()
	ids, err := age.ParseIdentities(bufio.NewReader(f))
	if err != nil || len(ids) == 0 {
		return fmt.Errorf("%s", ErrMsgConfigIdentity)
	}
	c.identity = ids[0]
	return nil
}

// checkRelayURL requires https; plain http is only allowed for loopback hosts (tests, local dev).
func checkRelayURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s", ErrMsgConfigRelayURL)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if h := u.Hostname(); h == "localhost" || net.ParseIP(h).IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("%s", ErrMsgConfigRelayURL)
}

// ExpandHome expands a leading "~" or "~/" to the given home directory.
func ExpandHome(p, home string) string {
	if p == HomeOnly {
		return home
	}
	if strings.HasPrefix(p, HomePrefix) {
		return filepath.Join(home, p[len(HomePrefix):])
	}
	return p
}

// checkSpoolDir refuses a spool directory that is the state dir or that contains the
// database or audit log (the orphan sweep and purge must never be able to touch them).
func checkSpoolDir(c *RelayConfig) error {
	spool := filepath.Clean(c.SpoolDir)
	if spool == filepath.Clean(c.StateDir) {
		return fmt.Errorf("%s", ErrMsgConfigSpoolDir)
	}
	for _, p := range []string{filepath.Join(c.StateDir, DefaultDBFile), c.AuditLogPath} {
		if rel, err := filepath.Rel(spool, filepath.Clean(p)); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s", ErrMsgConfigSpoolDir)
		}
	}
	return nil
}
