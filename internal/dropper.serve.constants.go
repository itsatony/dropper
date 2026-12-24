package dropper

import "time"

// Constants of the serve feature (websites, file shares), the logs page and list removal.
// They continue dropper.constants.go; no magic literals elsewhere.

// --- Config ---

const (
	ConfigKeyRelayServeDomain   = "relay.serve_domain"
	ConfigKeyRelayMaxServeBytes = "relay.max_serve_bytes"
	DefaultMaxServeBytes        = int64(20) << 30
	ErrMsgConfigServeDomain     = "serve_domain must be a bare lower-case host name"
	ErrMsgConfigServeRoot       = "serve_roots entries must be absolute paths or start with ~/"
)

// --- Routes ---

const (
	RouteLinksPage      = "/links"
	RouteLinkRemove     = "/links/{id}/remove"
	RouteBatchRemove    = "/batches/{id}/remove"
	RouteLogs           = "/logs"
	RouteServe          = "/serve"
	RouteServeFiles     = "/serve/{id}/files"
	RouteServeUpdate    = "/serve/{id}/update"
	RouteServeStop      = "/serve/{id}/stop"
	RouteServeRemove    = "/serve/{id}/remove"
	RouteServeRefresh   = "/serve/{id}/refresh"
	RouteServeOpen      = "/serve/{id}/open"
	RouteServePrefix    = "/serve/"
	RouteServeFilesTail = "/files"
	RouteDownload       = "/d/{token}"
	RouteDownloadFile   = "/d/{token}/f/*"
	RouteDownloadZip    = "/d/{token}/zip"
	RouteDownloadPrefix = "/d/"
	RouteFavicon        = "/favicon.ico"
	FaviconFile         = "static/favicon.svg"
	RouteTLSAsk         = "/internal/tls-ask"
	QueryParamDomain    = "domain"
	RouteAgentServe     = "/serve/{id}"
	PathAgentServe      = "/agent/v1/serve/"
	RouteSiteAll        = "/*"
	SiteEnterPath       = "/.dropper/enter"
	QueryParamTicket    = "t"
	QueryParamFilter    = "filter"
)

// --- Form fields ---

const (
	FormFieldPath   = "path"
	FormFieldSource = "source"
	FormFieldAs     = "as"
	FormFieldSlug   = "slug"
	FormFieldTitle  = "title"
	FormFieldPublic = "public"
	FormFieldZip    = "zip"
	FormFieldHours  = "expiry_hours"
	FormFieldKeep   = "keep"
)

// --- Served items ---

const (
	ServeAsWeb         = "web"
	ServeAsFiles       = "files"
	ServeSourceUpload  = "upload"
	ServeSourceMachine = "machine"

	ServeStatusPending = "pending"
	ServeStatusReady   = "ready"
	ServeStatusFailed  = "failed"
	ServeStatusStopped = "stopped"
	ServeStatusExpired = "expired"

	CmdKindFetch = "fetch"

	DefaultServeExpiryHours = 24
	MaxServeExpiryHours     = 24 * 365
	MaxServeFiles           = 5000
	MaxServeDepth           = 32
	MaxServePathLen         = 1024
	MaxServeListed          = 500
	MaxServeSkippedEcho     = 20
	ServeTokenBytes         = 18
	ServeSlugRandChars      = 8
	ServeDirName            = "sites"
	ServeIndexFile          = "index.html"
	ServeNotFoundFile       = "404.html"
	ServeHTMLSuffix         = ".html"
	ServeZipSuffix          = ".zip"
	ServeDefaultZipName     = "dropper"
	SiteTicketMaxAge        = 60 * time.Second
	SiteCookieMaxAge        = 12 * time.Hour
	SiteCookieName          = "dropper_site"
	ContentTypeTar          = "application/x-tar"
	ContentTypeZip          = "application/zip"
	ContentTypeText         = "text/plain; charset=utf-8"
	HeaderRobots            = "X-Robots-Tag"
	HeaderRange             = "Range"
	HeaderAllow             = "Allow"
	ValueRobotsNone         = "noindex, nofollow"
	ValueNoCache            = "no-cache"
	ValueSiteReferrer       = "strict-origin-when-cross-origin"
	ValueCSPDownload        = "default-src 'none'; sandbox"
	RangeFromStart          = "bytes=0-"
	DispositionAttachment   = "attachment"

	SlugPattern = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`
	SlugIDNA    = "xn--"
)

// --- Serve messages ---

const (
	ErrMsgServeNotFound   = "served item not found"
	ErrMsgServeGone       = "this page is not available (it expired, was stopped or never existed)"
	ErrMsgServePrivate    = "This page is private. Open it from dropper while signed in."
	ErrMsgServeSlug       = "subdomain must be 1-63 characters: a-z, 0-9 and inner hyphens"
	ErrMsgServeSlugTaken  = "this subdomain is already in use"
	ErrMsgServeKind       = "choose webpage or files"
	ErrMsgServeSource     = "choose an upload or a machine"
	ErrMsgServePathAbs    = "enter an absolute path, or one that starts with ~/"
	ErrMsgServeTitle      = "title is too long or contains control characters"
	ErrMsgServeExpiry     = "invalid expiry"
	ErrMsgServeNoIndex    = "a webpage needs an index.html (or exactly one .html file) at its top level"
	ErrMsgServeEmpty      = "nothing to serve (no usable files)"
	ErrMsgServeTooMany    = "too many files (at most 5000)"
	ErrMsgServeFull       = "serve storage is full; stop something first"
	ErrMsgServePath       = "invalid file path"
	ErrMsgServeDuplicate  = "duplicate file path"
	ErrMsgServeActive     = "still active; stop or revoke it first"
	ErrMsgServeNotMachine = "only items from a machine can be refreshed"
	ErrMsgServeAgentOld   = "the agent refused (older than 1.3.0, or a bad command)"
	ErrMsgServeTar        = "malformed transfer from the agent"
	ErrMsgMethod          = "method not allowed"

	ErrMsgFetchDisabled = "serving from this machine is disabled (set agent.serve_roots)"
	ErrMsgFetchOutside  = "path is outside this machine's serve_roots"
	ErrMsgFetchDenied   = "path is on the never-serve list (keys, credentials, .git, .env)"
	ErrMsgFetchMissing  = "path does not exist or is not readable"
	ErrMsgFetchType     = "path is not a regular file or folder"
	ErrMsgFetchTooBig   = "folder exceeds the size limit"
	ErrMsgFetchSend     = "transfer to the relay failed"
)

// --- Audit actions, categories and the logs page ---

const (
	AuditActionLinkRemove   = "link_remove"
	AuditActionBatchRemove  = "batch_remove"
	AuditActionServeCreate  = "serve_create"
	AuditActionServeContent = "serve_content"
	AuditActionServeFail    = "serve_failed"
	AuditActionServeUpdate  = "serve_update"
	AuditActionServeStop    = "serve_stop"
	AuditActionServeRemove  = "serve_remove"
	AuditActionServeExpire  = "serve_expire"
	AuditActionServeOpen    = "serve_open"
	AuditActionDownload     = "download"
	AuditActionDownloadZip  = "download_zip"

	LogFilterAll       = "all"
	LogFilterUploads   = "uploads"
	LogFilterDownloads = "downloads"
	LogFilterShares    = "shares"
	LogFilterDeletes   = "deletes"
	LogFilterAuth      = "sign-in"

	AuditTailBytes = int64(8) << 20
	LogsPageLimit  = 500
	LogTimeDisplay = "2006-01-02 15:04:05"
)

// --- Pages ---

const (
	TemplateShell    = "shell.html"
	TemplateLinks    = "links.html"
	TemplateServe    = "serve.html"
	TemplateLogs     = "logs.html"
	TemplateDownload = "download.html"
	PageLinks        = "links"
	PageServe        = "serve"
	PageLogs         = "logs"
	PageDownload     = "download"
	VersionUnknown   = "dev"
)

// --- SQL ---

const (
	SQLMigrateBatchHiddenCheck = `SELECT COUNT(1) FROM pragma_table_info('batches') WHERE name='hidden'`
	SQLMigrateBatchHidden      = `ALTER TABLE batches ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0`
	SQLUniqueMarker            = "UNIQUE constraint failed"
	SQLSchemaServed            = `
CREATE TABLE IF NOT EXISTS served (
  id TEXT PRIMARY KEY,
  token TEXT NOT NULL UNIQUE,
  slug TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  web INTEGER NOT NULL,
  public INTEGER NOT NULL,
  zip INTEGER NOT NULL,
  source TEXT NOT NULL,
  agent TEXT NOT NULL DEFAULT '',
  source_path TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  content_dir TEXT NOT NULL DEFAULT '',
  fetch_id TEXT NOT NULL DEFAULT '',
  files INTEGER NOT NULL DEFAULT 0,
  bytes INTEGER NOT NULL DEFAULT 0,
  views INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0,
  creator TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS served_slug ON served(slug) WHERE slug!='' AND status IN ('pending','ready');
`
)
