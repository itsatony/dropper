package dropper

import "time"

// Constants of the remote features (1.4.0): agent tunnel, browsing, live previews, machine
// status, saved actions, clipboard and the installable web app.

// --- Routes ---

const (
	RouteFiles            = "/files"
	RouteFilesDownload    = "/files/download"
	RouteMachines         = "/machines"
	RouteMachineAction    = "/machines/{agent}/actions/{name}"
	RoutePreviews         = "/previews"
	RouteClipboard        = "/clipboard"
	RouteClipRemove       = "/clipboard/{id}/remove"
	RouteManifest         = "/manifest.webmanifest"
	RouteServiceWorker    = "/sw.js"
	RouteShareTarget      = "/share-target"
	RouteAgentTunnel      = "/tunnel"
	PathAgentTunnel       = "/agent/v1/tunnel"
	StaticManifest        = "static/manifest.webmanifest"
	StaticServiceWorker   = "static/sw.js"
	ContentTypeManifest   = "application/manifest+json"
	ContentTypeJavaScript = "text/javascript; charset=utf-8"
	QueryParamMachine     = "machine"
	QueryParamPath        = "path"
	URLParamAgent         = "agent"
	URLParamName          = "name"
	FormFieldPort         = "port"
)

// --- Tunnel ---

const (
	TunnelProtocol         = "dropper-tunnel/1"
	HeaderUpgrade          = "Upgrade"
	HeaderConnection       = "Connection"
	TunnelHostSuffix       = ".agent"
	TunnelMaxStreams       = 256
	TunnelRequestTimeout   = 10 * time.Second
	TunnelStatusTimeout    = 4 * time.Second
	TunnelRetryUnsupported = 5 * time.Minute
	TunnelHandshakeTimeout = 20 * time.Second
	TunnelStableAfter      = time.Minute

	AgentPathStatus  = "/status"
	AgentPathList    = "/list"
	AgentPathRead    = "/read"
	AgentPathAction  = "/action/"
	HeaderPreview    = "X-Dropper-Preview-Port"
	MaxAgentJSON     = int64(4) << 20
	MaxListEntries   = 2000
	PreviewLoopback4 = "127.0.0.1"
	PreviewLoopback6 = "::1"
	PreviewDialTime  = 3 * time.Second
	PreviewRecheck   = 10 * time.Second

	ServeSourceLive = "live"
	MinPreviewPort  = 1024
	MaxPreviewPort  = 65535
)

// --- Actions ---

const (
	DefaultActionTimeout = time.Minute
	MaxActionTimeout     = 10 * time.Minute
	ActionKillGrace      = 2 * time.Second
	MaxActionOutput      = 64 << 10
	MaxActions           = 50
	StatusCmdTimeout     = 2 * time.Second
	MaxFailedUnits       = 20
)

// --- Clipboard ---

const (
	MaxClipBytes     = 64 << 10
	MaxClips         = 100
	MaxClipHours     = 24 * 7
	DefaultClipHours = 24
	purposeClipKey   = "clipboard-key"
	SQLSchemaClips   = `
CREATE TABLE IF NOT EXISTS clips (
  id TEXT PRIMARY KEY,
  body BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
`
)

// --- Messages ---

const (
	ErrMsgAgentOffline     = "this machine is not connected right now (or its agent is older than 1.4.0)"
	ErrMsgAgentCall        = "the machine did not answer"
	ErrMsgPreviewPort      = "enter a port between 1024 and 65535"
	ErrMsgPreviewDenied    = "this port is not in the machine's preview_ports"
	ErrMsgPreviewDown      = "nothing answers on this port"
	ErrMsgPreviewOrigin    = "request from another site refused"
	ErrMsgActionUnknown    = "this machine has no such action"
	ErrMsgActionBusy       = "this action is already running"
	ErrMsgActionStart      = "could not start"
	ErrMsgActionTimeout    = "timed out"
	ErrMsgClipEmpty        = "nothing to save"
	ErrMsgClipBig          = "text is too long (at most 64 KiB)"
	ErrMsgClipFull         = "the clipboard is full; delete something first"
	ErrMsgClipExpiry       = "invalid expiry"
	ErrMsgConfigPorts      = "preview_ports entries must be a port or a range such as 3000-3010, from 1024 up"
	ErrMsgConfigActions    = "actions need a unique name (letters, digits, . _ -) and a command with an absolute path or a name in PATH"
	ErrMsgConfigActionTime = "action timeout must be a duration of at most 10m"
	LogMsgTunnelUp         = "agent tunnel connected"
	LogMsgTunnelDown       = "agent tunnel closed"
	LogFieldAction         = "action"
)

// --- Audit ---

const (
	AuditActionPreview    = "preview_create"
	AuditActionFetchFile  = "machine_download"
	AuditActionRun        = "action_run"
	AuditActionClipAdd    = "clip_add"
	AuditActionClipRemove = "clip_remove"
	LogFilterActions      = "actions"
)

// --- Pages ---

const (
	TemplateFiles     = "files.html"
	TemplateMachines  = "machines.html"
	TemplateClipboard = "clipboard.html"
	PageFiles         = "files"
	PageMachines      = "machines"
	PageClipboard     = "clipboard"
)
