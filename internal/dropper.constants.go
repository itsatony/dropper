package dropper

import (
	"os"
	"time"
)

// All constants of dropper live in this file and, for the serve feature, in
// dropper.serve.constants.go. No magic literals elsewhere.

// --- Service identity ---

const (
	ServiceName      = "dropper"
	ModeRelay        = "relay"
	ModeAgent        = "agent"
	ModeOpen         = "open"
	ModeKeygen       = "keygen"
	ModeLink         = "link"
	KeygenUsage      = "usage: dropper keygen <identity-file>   (prints only the public recipient)\n"
	KeygenFileFormat = "# public key: %s\n%s\n"
	ModeVersion      = "version"
	UsageFormat      = "usage: dropper <relay|agent|open|keygen|link|version> [flags]\n"
	FatalFormat      = "fatal: %v\n"
	FlagConfigName   = "config"
	FlagConfigUsage  = "path to config file"
	EnvPrefix        = "DROPPER"
)

// --- Config file ---

const (
	ConfigFileType        = "yaml"
	ConfigSearchPathLocal = "./configs"
	ConfigSearchPathEtc   = "/etc/dropper"
	ConfigNameRelay       = "relay"
	ConfigNameAgent       = "agent"
	AgentConfigRelDir     = ".config/dropper"
)

// --- Relay config keys (viper) ---

const (
	ConfigKeyRelayListenPort        = "relay.listen_port"
	ConfigKeyRelayTrustedProxies    = "relay.trusted_proxies"
	ConfigKeyRelayMetricsListen     = "relay.metrics_listen"
	ConfigKeyRelayMaxParts          = "relay.max_parts_per_request"
	ConfigKeyRelayListenAddr        = "relay.listen_addr"
	ConfigKeyRelayMaxSpool          = "relay.max_spool_bytes"
	ConfigKeyRelayMaxUploadDuration = "relay.max_upload_duration"
	ConfigKeyRelayPublicURL         = "relay.public_url"
	ConfigKeyRelayStateDir          = "relay.state_dir"
	ConfigKeyRelayAuditLogPath      = "relay.audit_log_path"
	ConfigKeyRelayMaxUploadBytes    = "relay.max_upload_bytes"
	ConfigKeyRelayMaxBatchBytes     = "relay.max_batch_bytes"
	ConfigKeyRelayDeleteWindow      = "relay.delete_window"
	ConfigKeyRelaySpoolTTL          = "relay.spool_ttl"
	ConfigKeyRelayRateLimitShare    = "relay.rate_limit_share"
	ConfigKeyRelaySessionKey        = "relay.session_key"
	ConfigKeyRelayCookieSecure      = "relay.cookie_secure"
	ConfigKeyRelayTextRecipient     = "relay.text_recipient"
	ConfigKeyRelayOIDCIssuer        = "relay.oidc.issuer_url"
	ConfigKeyRelayOIDCClientID      = "relay.oidc.client_id"
	ConfigKeyRelayOIDCSecret        = "relay.oidc.client_secret"
	ConfigKeyRelayOIDCRedirectURL   = "relay.oidc.redirect_url"
	ConfigKeyRelayOIDCOwnerSub      = "relay.oidc.owner_sub"
	ConfigKeyRelayOIDCOwnerEmail    = "relay.oidc.owner_email"
	ConfigKeyRelayOIDCRequiredRole  = "relay.oidc.required_realm_role"
	ConfigKeyRelayLoggingLevel      = "relay.logging.level"
	ConfigKeyRelayLoggingFormat     = "relay.logging.format"
	ConfigKeyRelayLoggingOutput     = "relay.logging.output"
)

// --- Relay env bindings (secrets and a few operational overrides) ---

const (
	EnvRelayListenPort      = "DROPPER_RELAY_LISTEN_PORT"
	EnvRelaySessionKey      = "DROPPER_RELAY_SESSION_KEY"
	EnvRelayOIDCSecret      = "DROPPER_RELAY_OIDC_CLIENT_SECRET"
	EnvRelayLoggingLevel    = "DROPPER_RELAY_LOGGING_LEVEL"
	EnvRelayLoggingFormat   = "DROPPER_RELAY_LOGGING_FORMAT"
	EnvRelayStateDir        = "DROPPER_RELAY_STATE_DIR"
	EnvRelayListenAddr      = "DROPPER_RELAY_LISTEN_ADDR"
	EnvRelayOIDCOwnerSub    = "DROPPER_RELAY_OIDC_OWNER_SUB"
	EnvRelayPublicURL       = "DROPPER_RELAY_PUBLIC_URL"
	EnvRelayAuditLogPath    = "DROPPER_RELAY_AUDIT_LOG_PATH"
	EnvRelayTextRecipient   = "DROPPER_RELAY_TEXT_RECIPIENT"
	EnvRelayOIDCIssuer      = "DROPPER_RELAY_OIDC_ISSUER_URL"
	EnvRelayOIDCClientID    = "DROPPER_RELAY_OIDC_CLIENT_ID"
	EnvRelayOIDCRedirectURL = "DROPPER_RELAY_OIDC_REDIRECT_URL"
	EnvRelayOIDCOwnerEmail  = "DROPPER_RELAY_OIDC_OWNER_EMAIL"
)

// --- Relay defaults ---

const (
	DefaultListenPort         = 8080
	DefaultMetricsListen      = "127.0.0.1:9310"
	DefaultMaxPartsPerRequest = 200
	MaxRefusedParts           = 20
	MaxResultsEcho            = 100
	ClipMarker                = "…"
	DefaultListenAddr         = "127.0.0.1"
	DefaultMaxSpoolBytes      = int64(50) << 30
	SpoolOverheadDivisor      = 512
	SpoolHeaderMargin         = 1024
	MinFreeSpoolBytes         = uint64(1) << 30
	MaxLinkTotalBytes         = int64(100) << 30
	UploadCeilingMin          = 10 * time.Minute
	UploadMinRate             = int64(50) << 10
	AuditSampleEvery          = 100
	UploadIdleTimeout         = 60 * time.Second
	RequestReadTimeout        = 30 * time.Second
	RateLimitAuth             = 30
	RateLimitAgentFail        = 10
	CookieHostPrefix          = "__Host-"
	DefaultMaxUploadDuration  = "2h"
	DefaultStateDir           = "/var/lib/dropper"
	DefaultSpoolSubdir        = "spool"
	DefaultDBFile             = "dropper.db"
	DefaultAuditLogName       = "audit.jsonl"
	DefaultMaxUploadBytes     = int64(2) << 30
	DefaultMaxBatchBytes      = int64(16) << 30
	DefaultDeleteWindow       = "24h"
	DefaultSpoolTTL           = "168h"
	DefaultRateLimitShare     = 30
	DefaultCookieSecure       = true
	DefaultRequiredRealmRole  = "dropper-owner"
	DefaultLogLevel           = "info"
	DefaultLogFormat          = "json"
	DefaultLogOutput          = "stdout"
	DefaultLinkExpiry         = 7 * 24 * time.Hour
	MaxLinkExpiry             = 30 * 24 * time.Hour
	DefaultLinkMaxFiles       = 10
	DefaultLinkMaxFileBytes   = int64(100) << 20
	DefaultTextMaxLen         = 64 * 1024
	MaxTextLenCeiling         = 1024 * 1024
	DefaultTextMaxSubmissions = 1
	MaxFormBytes              = 64 * 1024
	MaxMultipartOverhead      = int64(1) << 20
	TextFormExpansion         = 4
	MaxLabelLen               = 200
	MaxLinkFilesCeiling       = 1000
	MinSessionKeyBytes        = 32
	AgentOnlineThreshold      = 90 * time.Second
	SpoolOldestWarnAge        = 24 * time.Hour
)

// --- Server timeouts ---

const (
	DefaultReadHeaderTimeout = 15 * time.Second
	DefaultIdleTimeout       = 120 * time.Second
	DefaultShutdownTimeout   = 15 * time.Second
	OIDCHTTPTimeout          = 15 * time.Second
	PurgeInterval            = 10 * time.Minute
)

// --- Routes ---

const (
	RouteHealthz        = "/healthz"
	RouteVersion        = "/version"
	RouteMetrics        = "/metrics"
	RouteStatic         = "/static/*"
	RouteLogin          = "/login"
	RouteOIDCCallback   = "/oidc/callback"
	RouteLogout         = "/logout"
	RouteRoot           = "/"
	RouteUploads        = "/uploads"
	RouteBatchDelete    = "/batches/{id}/delete"
	RouteBatchDeleteFmt = "/batches/%s/delete"
	RouteLinks          = "/links"
	RouteLinkRevoke     = "/links/{id}/revoke"
	RouteShare          = "/s/{token}"
	RouteSharePrefix    = "/s/"
	RouteAgentPrefix    = "/agent/v1"
	RouteAgentWork      = "/work"
	RouteAgentBlob      = "/blob/{id}"
	RouteAgentAck       = "/ack/{id}"
	RouteAgentHeartbeat = "/heartbeat"
	PathAgentWork       = "/agent/v1/work"
	PathAgentBlob       = "/agent/v1/blob/"
	PathAgentAck        = "/agent/v1/ack/"
	PathAgentHeartbeat  = "/agent/v1/heartbeat"
	URLParamID          = "id"
	URLParamToken       = "token"
	StaticFSPrefix      = "static"
	StaticURLPrefix     = "/static/"
)

// --- Query and form field names ---

const (
	QueryParamTarget = "target"
	QueryParamRoot   = "root"
	QueryParamAll    = "all"
	QueryParamWait   = "wait"
	FormFieldFiles   = "files"
	FormFieldText    = "text"
	FormFieldKind    = "kind"
	FormFieldMachine = "machine"
	FormFieldRoot    = "root"
	FormFieldSubdir  = "subdir"
	FormFieldLabel   = "label"
	FormFieldMaxSize = "max_file_mib"
	FormFieldMaxCnt  = "max_files"
	FormFieldMaxTot  = "max_total_mib"
	FormFieldMaxText = "max_text_kib"
	FormFieldMaxSubm = "max_submissions"
	FormFieldExpiry  = "expiry_days"
	BytesPerMiB      = int64(1) << 20
	BytesPerKiB      = int64(1) << 10
	HoursPerDay      = 24
)

// --- Roots (relay sends only the key; the agent maps key -> directory) ---

const (
	RootKeyCode     = "code"
	RootKeyTmp      = "tmp"
	RootLabelCode   = "~/code/uploads"
	RootLabelTmp    = "/tmp/uploads"
	DefaultRootCode = "~/code/uploads"
	DefaultRootTmp  = "/tmp/uploads"
	HomePrefix      = "~/"
	HomeOnly        = "~"
)

// --- Names (filename rule) ---

const (
	NameMaxBytes       = 255
	BatchIDTimeFormat  = "20060102-150405"
	BatchIDSuffixBytes = 3 // 3 random bytes -> 5 base32 chars, truncated to BatchIDSuffixChars
	TextSuffixChars    = 8
	BatchIDSuffixChars = 4
	TextFileSuffix     = ".txt.age"
	TextNameSeparator  = "-"
	TempFilePrefix     = ".dropper-tmp-"
	TempFileRandBytes  = 8
	RandomIDBytes      = 16
	TokenBytes         = 32
	NameDot            = "."
	NameDotDot         = ".."
	ShareBatchPrefix   = "link-"
)

// --- Spool ---

const (
	SpoolFileSuffix = ".age"
)

// --- Statuses ---

const (
	FileStatusSpooled   = "spooled"
	FileStatusDelivered = "delivered"
	FileStatusFailed    = "failed"
	FileStatusDeleted   = "deleted"
	FileStatusExpired   = "expired"

	CmdKindDeliver = "deliver"
	CmdKindDelete  = "delete"

	CmdStatusPending = "pending"
	CmdStatusSent    = "sent"
	CmdStatusDone    = "done"
	CmdStatusFailed  = "failed"
	CmdStatusDropped = "dropped"

	AckStatusOK             = "ok"
	AckStatusExists         = "exists"
	AckStatusForeignContent = "foreign_content"
	AckStatusUnknownBatch   = "unknown_batch"
	AckStatusRejected       = "rejected"
	AckStatusError          = "error"
	AckStatusShaMismatch    = "sha_mismatch"

	BatchKindOwner = "owner"
	BatchKindShare = "share"
	BatchKindText  = "text"

	LinkKindFiles = "files"
	LinkKindText  = "text"

	BatchStateActive  = "active"
	BatchStateDeleted = "deleted"
)

// --- Auth, session, cookies ---

const (
	SessionCookieName   = "dropper_session"
	FlowCookieName      = "dropper_oidc_flow"
	SessionMaxAge       = 12 * time.Hour
	FlowMaxAge          = 10 * time.Minute
	CookiePath          = "/"
	CookieDeleteMaxAge  = -1
	SessionSigSeparator = "."
	OIDCScopeEmail      = "email"
	OIDCScopeProfile    = "profile"
	OIDCRandBytes       = 32
	OIDCParamState      = "state"
	OIDCParamCode       = "code"
	OIDCParamError      = "error"
	BearerPrefix        = "Bearer "
	HeaderAuthorization = "Authorization"
	HeaderCacheControl  = "Cache-Control"
	ValueNoStore        = "no-store"
)

// --- HTTP headers and values ---

const (
	HeaderContentType       = "Content-Type"
	HeaderContentLength     = "Content-Length"
	HeaderXContentTypeOpts  = "X-Content-Type-Options"
	HeaderXFrameOptions     = "X-Frame-Options"
	HeaderCSP               = "Content-Security-Policy"
	HeaderReferrerPolicy    = "Referrer-Policy"
	HeaderPermissionsPolicy = "Permissions-Policy"
	HeaderXPermittedCDP     = "X-Permitted-Cross-Domain-Policies"
	HeaderOrigin            = "Origin"
	HeaderReferer           = "Referer"
	HeaderContentDisp       = "Content-Disposition"
	HeaderXRealIP           = "X-Real-IP"
	HeaderAccept            = "Accept"
	ContentTypeJSON         = "application/json"
	ContentTypeHTML         = "text/html; charset=utf-8"
	ContentTypeOctet        = "application/octet-stream"
	ContentTypeForm         = "application/x-www-form-urlencoded"
	ValueNoSniff            = "nosniff"
	ValueFrameDeny          = "DENY"
	ValueCSPDefault         = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
	// ValueReferrerPolicy is same-origin, NOT no-referrer: under no-referrer a browser serialises
	// the Origin of a plain HTML form POST as "null" (Fetch spec, "serializing a request origin"),
	// which CSRFMiddleware rightly refuses, so every text-drop submit and logout failed with csrf_rejected
	// (2026-12-09). same-origin still sends no Referer to any other site, so the link token in
	// /s/<token> never leaves dropper; same-origin requests keep their real Origin.
	ValueReferrerPolicy    = "same-origin"
	ValuePermissionsPolicy = "camera=(), microphone=(), geolocation=()"
	ValueXPermittedCDP     = "none"
	DispositionFilenameKey = "filename"
	MultipartFormPrefix    = "multipart/"
)

// --- Logging ---

const (
	LogFormatJSON    = "json"
	LogFormatConsole = "console"
	LogOutputStdout  = "stdout"
	LogLevelInfo     = "info"
	LogOutputStderr  = "stderr"
	LogLevelDebug    = "debug"
	LogLevelWarn     = "warn"
	LogLevelError    = "error"
	LogFieldService  = "service"
	LogFieldVersion  = "version"
	LogFieldAddr     = "addr"
	LogFieldError    = "error"
	LogFieldPort     = "port"
	LogFieldMethod   = "method"
	LogFieldURLPath  = "url_path"
	LogFieldStatus   = "status"
	LogFieldDuration = "duration_ms"
	LogFieldIP       = "client_ip"
	LogFieldOrigin   = "origin"
	LogFieldReferer  = "referer"
	LogFieldExpected = "expected_host"
	LogFieldAudit    = "audit_path"
	LogFieldAgent    = "agent"
	LogFieldBatch    = "batch"
	LogFieldFileID   = "file_id"
	LogFieldPath     = "path"
	LogFieldCommand  = "command"

	LogMsgStarting          = "starting dropper"
	LogMsgServerListening   = "http server listening"
	LogMsgShutdownSignal    = "received shutdown signal"
	LogMsgShutdownStarted   = "graceful shutdown started"
	LogMsgShutdownComplete  = "dropper shutdown complete"
	LogMsgRequestCompleted  = "request completed"
	LogMsgCSRFRejected      = "CSRF origin validation failed"
	LogMsgAuditStarted      = "audit log started"
	LogMsgAuditDisabled     = "audit log disabled"
	LogMsgAuditClosed       = "audit log closed"
	LogMsgAuditReopened     = "audit log reopened"
	LogMsgAuditWriteErr     = "failed to write audit entry"
	LogMsgOwnerAdmitted     = "owner admitted"
	LogMsgOwnerRefused      = "owner admission refused"
	LogMsgOIDCFailed        = "oidc login failed"
	LogMsgSpoolPurged       = "spool entry expired and purged"
	LogMsgPurgeFailed       = "spool purge failed"
	LogMsgAgentWorkFailed   = "agent work poll failed"
	LogMsgAgentStarted      = "agent started"
	LogMsgAgentCommandErr   = "agent command failed"
	LogMsgAgentWritten      = "agent wrote file"
	LogMsgAgentDeleted      = "agent deleted batch"
	LogMsgAgentBackoff      = "agent backing off"
	LogMsgAgentServed       = "agent served a local path"
	LogMsgUploadRejected    = "upload file rejected"
	LogMsgInternalError     = "internal error"
	LogMsgManifestCorrupt   = "manifest line skipped"
	LogMsgDeliveryFailedAck = "delivery failed on agent"
)

// --- Audit ---

const (
	AuditTimestampFormat = time.RFC3339Nano

	AuditActionLogin          = "login"
	AuditActionLoginRefused   = "login_refused"
	AuditActionLogout         = "logout"
	AuditActionUpload         = "upload"
	AuditActionUploadRefused  = "upload_refused"
	AuditActionBatchDelete    = "batch_delete"
	AuditActionLinkCreate     = "link_create"
	AuditActionLinkRevoke     = "link_revoke"
	AuditActionLinkUse        = "link_use"
	AuditActionLinkRefused    = "link_refused"
	AuditActionTextSubmit     = "text_submit"
	AuditActionDelivered      = "delivered"
	AuditActionDeliveryFailed = "delivery_failed"
	AuditActionDeleteDone     = "delete_done"
	AuditActionDeleteRefused  = "delete_refused"
	AuditActionSpoolPurge     = "spool_purge"
	AuditActionAgentAuthFail  = "agent_auth_failed"
	AuditActionSessionPrune   = "session_prune"
)

// --- Permissions ---

const (
	DirPermissions     os.FileMode = 0o700
	FilePermissions    os.FileMode = 0o600
	SecretFilePermMask os.FileMode = 0o077
)

// --- Rate limiting ---

const (
	RateLimitWindow = 1 * time.Minute
)

// --- Errors (messages) ---

const (
	ErrMsgConfigLoad          = "failed to load configuration"
	ErrMsgConfigValidation    = "configuration validation failed"
	ErrMsgServerStart         = "failed to start http server"
	ErrMsgVersionInit         = "failed to initialize version"
	ErrMsgStaticFSSub         = "failed to create static sub-fs"
	ErrMsgJSONEncode          = "failed to encode json response"
	ErrMsgShutdownError       = "graceful shutdown error"
	ErrMsgAuditOpen           = "failed to open audit log"
	ErrMsgAuditClose          = "failed to close audit log"
	ErrMsgAuditInit           = "failed to initialize audit logger"
	ErrMsgTemplateSet         = "failed to create template set"
	ErrMsgTemplateParse       = "failed to parse templates"
	ErrMsgTemplateRender      = "failed to render template"
	ErrMsgInternal            = "internal server error"
	ErrMsgCSRFOriginMismatch  = "request origin does not match server host"
	ErrMsgUnauthorized        = "authentication required"
	ErrMsgForbidden           = "forbidden"
	ErrMsgNotFound            = "not found"
	ErrMsgBadRequest          = "bad request"
	ErrMsgRateLimited         = "too many requests, try again later"
	ErrMsgLinkGone            = "this link is expired, revoked or used up"
	ErrMsgLinkNotFound        = "link not found"
	ErrMsgFileTooLarge        = "file exceeds the maximum size"
	ErrMsgTooManyFiles        = "too many files for this link"
	ErrMsgTotalTooLarge       = "total size limit reached for this link"
	ErrMsgTextTooLong         = "text exceeds the maximum length"
	ErrMsgTextEmpty           = "text is empty"
	ErrMsgNameExists          = "a file with this name already exists in the target folder"
	ErrMsgNameDuplicate       = "duplicate name in this batch"
	ErrMsgMalformedMultipart  = "malformed upload request (a file name contains characters HTTP cannot carry?)"
	ErrMsgTooManyParts        = "too many parts or too many refused files in one request"
	ErrMsgSpoolFull           = "relay storage is full, try again later"
	ErrMsgOrphanSpool         = "orphan spool file removed at startup"
	ErrMsgRequestTooLarge     = "request body exceeds the maximum allowed size"
	ErrMsgNoFiles             = "no files in request"
	ErrMsgNotMultipart        = "request is not multipart"
	ErrMsgUnknownTarget       = "unknown target machine"
	ErrMsgUnknownRoot         = "unknown root"
	ErrMsgBatchNotFound       = "batch not found"
	ErrMsgBatchNotDeletable   = "batch is not deletable (outside the delete window or already deleted)"
	ErrMsgBadLinkParams       = "invalid link parameters"
	ErrMsgSessionInvalid      = "invalid session"
	ErrMsgFlowInvalid         = "invalid or expired login flow"
	ErrMsgOIDCExchange        = "oidc token exchange failed"
	ErrMsgOIDCIDToken         = "oidc id token verification failed"
	ErrMsgOIDCNoIDToken       = "oidc response has no id_token"
	ErrMsgOIDCNonce           = "oidc nonce mismatch"
	ErrMsgOIDCSub             = "subject is not the pinned owner"
	ErrMsgOIDCEmail           = "email is not the verified owner email"
	ErrMsgOIDCRole            = "required realm role is missing"
	ErrMsgOIDCProvider        = "failed to create oidc provider"
	ErrMsgSpoolEncrypt        = "failed to encrypt into spool"
	ErrMsgSpoolOpen           = "failed to open spool file"
	ErrMsgSpoolDir            = "failed to create spool directory"
	ErrMsgStoreOpen           = "failed to open state database"
	ErrMsgRandom              = "failed to read randomness"
	ErrMsgAgentTokenInvalid   = "invalid agent token"
	ErrMsgCommandNotFound     = "command not found"
	ErrMsgAckInvalid          = "invalid ack"
	ErrMsgBlobGone            = "blob is no longer available"
	ErrMsgConfigSessionKey    = "session key must be at least 32 bytes"
	ErrMsgConfigSecretFile    = "secret file must not be group or world accessible"
	ErrMsgConfigRecipient     = "invalid age recipient"
	ErrMsgConfigAgentHash     = "agent token_sha256 must be 64 hex characters"
	ErrMsgConfigAgentDup      = "duplicate agent name"
	ErrMsgConfigProxy         = "invalid trusted_proxies CIDR"
	ErrMsgConfigRelayURL      = "agent relay_url must be https (http only for loopback)"
	ErrMsgAgentTooBig         = "file or batch exceeds the agent size limit"
	ErrMsgConfigSpoolDir      = "spool_dir must be a dedicated directory (not state_dir, not containing the database or audit log)"
	ErrMsgConfigDuration      = "invalid duration"
	ErrMsgConfigOIDCMissing   = "oidc issuer_url, client_id, client_secret, redirect_url and owner_email are required"
	ErrMsgConfigAgentRequired = "agent relay_url, agent_name, token_file and identity_file are required"
	ErrMsgConfigIdentityPerm  = "age identity file must be mode 0600"
	ErrMsgConfigTokenFile     = "failed to read token file"
	ErrMsgConfigIdentityFile  = "failed to read age identity file"
	ErrMsgConfigIdentity      = "invalid age identity"
	ErrMsgConfigRoots         = "allowed_roots must contain only the keys code and tmp"
	ErrMsgConfigPublicURL     = "public_url must be an absolute https/http URL"
	ErrMsgName                = "invalid name"
)

// --- Name validation reasons ---

const (
	NameErrEmpty     = "name is empty"
	NameErrTooLong   = "name is longer than 255 bytes"
	NameErrUTF8      = "name is not valid UTF-8"
	NameErrSeparator = "name contains a path separator"
	NameErrControl   = "name contains a control, format (bidi) or line-separator character"
	NameErrReserved  = "name uses the reserved dropper temp prefix"
	NameErrDot       = "name is . or .."
	NameErrBackslash = "name contains a backslash"
)

// --- Error codes ---

const (
	ErrCodeInternal     = "internal_error"
	ErrCodeUnauthorized = "unauthorized"
	ErrCodeForbidden    = "forbidden"
	ErrCodeBadRequest   = "bad_request"
	ErrCodeNotFound     = "not_found"
	ErrCodeTooManyReqs  = "too_many_requests"
	ErrCodeCSRF         = "csrf_rejected"
	ErrCodeGone         = "gone"
	ErrCodeTooLarge     = "file_too_large"
	ErrCodeConflict     = "conflict"
)

// --- Health ---

const (
	HealthStatusOK       = "ok"
	HealthStatusDegraded = "degraded"
)

// --- Metrics ---

const (
	MetricsNamespace         = "dropper"
	MetricNameRequestsTotal  = "requests_total"
	MetricNameUploadsTotal   = "uploads_total"
	MetricNameUploadBytes    = "upload_bytes_total"
	MetricNameErrorsTotal    = "errors_total"
	MetricNameSpoolBytes     = "spool_bytes"
	MetricNameSpoolOldestAge = "spool_oldest_age_seconds"
	MetricNameAgentLastSeen  = "agent_last_seen_timestamp_seconds"
	MetricNameDeliveries     = "deliveries_total"
	MetricNameLinkUses       = "link_uses_total"
	MetricHelpRequests       = "Total HTTP requests by method, route and status."
	MetricHelpUploads        = "Total files accepted into the spool."
	MetricHelpUploadBytes    = "Total plaintext bytes accepted into the spool."
	MetricHelpErrors         = "Total error responses by error code."
	MetricHelpSpoolBytes     = "Bytes currently held in the spool."
	MetricHelpSpoolOldestAge = "Age in seconds of the oldest undelivered spool entry."
	MetricHelpAgentLastSeen  = "Unix time an agent was last seen."
	MetricHelpDeliveries     = "Deliveries acked by agents, by agent and status."
	MetricHelpLinkUses       = "Share-link submissions accepted, by kind."
	MetricLabelMethod        = "method"
	MetricLabelRoute         = "route"
	MetricLabelStatus        = "status"
	MetricLabelErrorCode     = "code"
	MetricLabelAgent         = "agent"
	MetricLabelKind          = "kind"
	MetricRouteUnknown       = "unknown"
)

// --- Templates ---

const (
	TemplateBaseDir = "templates"
	TemplateLayout  = "layout.html"
	TemplateOwner   = "owner.html"
	TemplateShare   = "share.html"
	TemplateGone    = "gone.html"
	PageOwner       = "owner"
	PageShare       = "share"
	PageGone        = "gone"
	ModTimeDisplay  = "2006-01-02 15:04"
	LastSeenNever   = "never"
	SizeFormatBytes = "%d %s"
	SizeFormatDec   = "%.1f %s"
	SizeUnitB       = "B"
	SizeUnitKB      = "KiB"
	SizeUnitMB      = "MiB"
	SizeUnitGB      = "GiB"
	SizeUnitTB      = "TiB"
	SizeStep        = 1024
)

// --- Share page messages ---

const (
	MsgShareFilesOK   = "Upload received."
	MsgShareTextOK    = "Thank you. Your text was received."
	MsgFileRefusedFmt = "%s: refused (%s)"
)

// --- Agent protocol ---

const (
	DefaultWorkWait     = 30 * time.Second
	MaxWorkWait         = 60 * time.Second
	WorkPollTick        = 500 * time.Millisecond
	AgentHTTPSlack      = 30 * time.Second
	AgentBackoffMin     = 1 * time.Second
	AgentBackoffMax     = 60 * time.Second
	AgentHeartbeatEvery = 60 * time.Second
	MaxAckBodyBytes     = 64 * 1024
	MaxWorkBodyBytes    = 4 * 1024 * 1024
	AckAttempts         = 5
	MaxAckDetailLen     = 500
	MaxAckPathLen       = 4096
	MaxWorkCommands     = 50
)

// --- Agent config ---

const (
	ConfigKeyAgentRelayURL                 = "agent.relay_url"
	ConfigKeyAgentName                     = "agent.agent_name"
	ConfigKeyAgentTokenFile                = "agent.token_file"
	ConfigKeyAgentIdentityFile             = "agent.identity_file"
	ConfigKeyAgentLogLevel                 = "agent.logging.level"
	ConfigKeyAgentLogFormat                = "agent.logging.format"
	ConfigKeyAgentLogOutput                = "agent.logging.output"
	EnvAgentRelayURL                       = "DROPPER_AGENT_RELAY_URL"
	EnvAgentName                           = "DROPPER_AGENT_AGENT_NAME"
	EnvAgentTokenFile                      = "DROPPER_AGENT_TOKEN_FILE"
	EnvAgentIdentityFile                   = "DROPPER_AGENT_IDENTITY_FILE"
	EnvAgentLogLevel                       = "DROPPER_AGENT_LOGGING_LEVEL"
	DefaultAgentManifestRel                = ".local/state/dropper/manifest.jsonl"
	ManifestDirPerm            os.FileMode = 0o700
	ManifestFilePerm           os.FileMode = 0o600
)

// --- Agent manifest ---

const (
	ManifestOpBatch  = "batch"
	ManifestOpFile   = "file"
	ManifestOpDelete = "deleted"
	ManifestOpTemp   = "temp"
	ManifestOpAdopt  = "adopt"
)

// --- Agent write errors / log fields ---

const (
	ErrMsgAgentRoot        = "root directory is not usable (must be a real directory owned by the agent user)"
	ErrMsgAgentSubdir      = "subdir is not usable (must be a real directory owned by the agent user)"
	ErrMsgAgentSubdirExist = "batch subdir already exists"
	ErrMsgAgentRootKey     = "root key is not allowed on this agent"
	ErrMsgAgentBadCommand  = "command failed validation"
	ErrMsgAgentSizeBound   = "decrypted data exceeds the announced size"
	ErrMsgAgentDecrypt     = "failed to decrypt blob"
	ErrMsgAgentFetch       = "failed to fetch blob"
	ErrMsgManifestOpen     = "failed to open manifest"
	ErrMsgManifestWrite    = "failed to write manifest"
	AgentDirMode           = 0o700
	AgentFileMode          = 0o644
	AgentTempMode          = 0o600
	AgentUserAgent         = "dropper-agent"
	HeaderUserAgent        = "User-Agent"
	DetailForeignFmt       = "unrecorded entry in batch folder: %d"
)

// --- Text open (vsec identity parsing) ---

const (
	AgeSecretKeyPrefix = "AGE-SECRET-KEY-1"
	ExportPrefix       = "export "
	OpenIdentityMaxLen = 4096
	OpenUsage          = "usage: dropper open <file.age>   (age identity on stdin)\n"
	ErrMsgOpenNoKey    = "no AGE-SECRET-KEY found on stdin"
	ErrMsgOpenDecrypt  = "failed to decrypt"
	ErrMsgOpenRead     = "failed to read ciphertext file"
	ErrMsgOpenStdin    = "failed to read identity from stdin"
)

// --- SQL (state store) ---

const (
	SQLiteDriver              = "sqlite"
	SQLiteDSNReadOnly         = "file:%s?mode=ro&_pragma=busy_timeout(5000)"
	SQLiteDSN                 = "file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	SQLMigrateFilesPathsCheck = `SELECT COUNT(1) FROM pragma_table_info('files') WHERE name='local_path'`
	SQLMigrateFilesWritten    = `ALTER TABLE files ADD COLUMN written_path TEXT NOT NULL DEFAULT ''`
	SQLMigrateFilesLocal      = `ALTER TABLE files ADD COLUMN local_path TEXT NOT NULL DEFAULT ''`
	SQLSchema                 = `
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
  name TEXT PRIMARY KEY,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS batches (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  root TEXT NOT NULL,
  subdir TEXT NOT NULL,
  kind TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  creator TEXT NOT NULL,
  link_id TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY,
  batch_id TEXT NOT NULL REFERENCES batches(id),
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  spool_path TEXT NOT NULL,
  cipher_size INTEGER NOT NULL,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  written_path TEXT NOT NULL DEFAULT '',
  local_path TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS files_batch ON files(batch_id);
CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY,
  agent TEXT NOT NULL,
  kind TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  file_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  done_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS commands_agent ON commands(agent, status);
CREATE TABLE IF NOT EXISTS links (
  id TEXT PRIMARY KEY,
  token_sha256 TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  target TEXT NOT NULL,
  root TEXT NOT NULL,
  subdir TEXT NOT NULL,
  batch_id TEXT NOT NULL,
  max_file_bytes INTEGER NOT NULL,
  max_files INTEGER NOT NULL,
  max_total_bytes INTEGER NOT NULL,
  max_text_len INTEGER NOT NULL,
  max_submissions INTEGER NOT NULL,
  used_files INTEGER NOT NULL DEFAULT 0,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  used_submissions INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
`
)

// --- Operator CLI (dropper link ...) ---

const (
	OperatorCreator              = "operator-cli"
	OperatorVia                  = "operator-cli"
	LinkSubCreate                = "create"
	LinkSubList                  = "list"
	LinkSubRevoke                = "revoke"
	LinkUsage                    = "usage: dropper link create --operator --config <relay.yaml> --kind text|file --target <machine> --root code|tmp --subdir <name> [flags]\n       dropper link list --config <relay.yaml>\n       dropper link revoke --operator --config <relay.yaml> <link-id>\n"
	FlagOperator                 = "operator"
	FlagOperatorUsage            = "confirm this is an operator action on the relay's own state (required)"
	FlagYes                      = "yes"
	FlagYesUsage                 = "allow running without a terminal on stdin (scripts)"
	FlagAs                       = "as"
	FlagAsUsage                  = "free-text name of the human running this (recorded in the audit line, self-asserted)"
	FlagKind                     = "kind"
	FlagKindUsage                = "text or file"
	FlagTarget                   = "target"
	FlagRoot                     = "root"
	FlagSubdir                   = "subdir"
	FlagLabel                    = "label"
	FlagMaxSize                  = "max-size"
	FlagMaxCount                 = "max-count"
	FlagMaxTotal                 = "max-total"
	FlagMaxLength                = "max-length"
	FlagMaxSubmissions           = "max-submissions"
	FlagExpires                  = "expires"
	OperatorKindFile             = "file"
	OperatorAsMaxLen             = 64
	FlagNumberCeiling            = int64(1) << 40
	DaysSuffix                   = "d"
	ErrMsgOperatorFlag           = "refusing: pass --operator to confirm this is an operator action"
	ErrMsgOperatorTTY            = "refusing: stdin is not a terminal; run with a TTY (podman exec -it) or pass --yes"
	ErrMsgOperatorKind           = "--kind must be text or file"
	ErrMsgOperatorExpires        = "--expires must be a positive duration such as 7d, 36h or 90m"
	ErrMsgOperatorAs             = "--as must be printable text of at most 64 bytes"
	ErrMsgOperatorMix            = "flag does not apply to this link kind"
	ErrMsgOperatorArgs           = "unexpected arguments"
	ErrMsgOperatorLinkID         = "expected exactly one link id"
	ErrMsgOperatorUID            = "refusing: run as the relay user (podman exec -u 10001 ...); this process uid does not own the relay state"
	ErrMsgOperatorNoDB           = "refusing: relay database not found in state_dir (wrong --config?)"
	ErrMsgOperatorAuditLost      = "AUDIT LINE NOT WRITTEN; the action may have happened, check the link id and the audit log"
	OperatorAlreadyRevokedFormat = "link %s was already revoked; nothing changed\n"
	MaxExpiryDaysClamp           = int64(1000)
	ErrMsgOperatorAudit          = "audit log is not writable; refusing to change state without an audit trail"
	ErrMsgOperatorStdout         = "link was created but could not be printed; revoke it by id"
	OperatorSummaryFormat        = "link %s created (%s -> %s:%s/%s, expires %s); URL follows on stdout, it is shown once\n"
	OperatorRevokedFormat        = "link %s revoked\n"
	OperatorListHeader           = "ID\tKIND\tTARGET\tPATH\tUSED\tEXPIRES\tSTATE\tLABEL\n"
	OperatorListRowFormat        = "%s\t%s\t%s\t%s/%s\t%d/%d\t%s\t%s\t%s\n"
	OperatorStateActive          = "active"
	OperatorStateRevoked         = "revoked"
	OperatorStateExpired         = "expired"
	OperatorStateUsedUp          = "used-up"
)
