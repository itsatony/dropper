# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.4.0] - 2026-12-24

Everything new here is for the signed-in owner only.

### Added
- **Files**: browse the `serve_roots` of a connected machine and download a file (resumable) or a folder as zip
- **Live preview**: open a dev server running on a machine at `https://<name>.<serve_domain>/`, WebSockets and hot reload included. Never public. The machine must list the port in `preview_ports`
- **Machines**: load, memory, disk, failed systemd units, uptime and agent version of every machine
- **Saved actions**: buttons for fixed commands from `actions` in the machine's own `agent.yaml`, with output and an optional confirmation. The relay sends only the name
- **Clipboard**: text and links shared between your devices, 1 h to 7 d, encrypted in the database
- **Installable app**: add dropper to the home screen; on Android, share photos, files and links to it from any app
- An agent never serves or lists its own token and age identity, even when `serve_roots` covers them
- An outbound tunnel from each agent (`GET /agent/v1/tunnel`), so machines still open no port. An older agent keeps working without the new features

### Fixed
- A response that took longer than 30 s could cancel the next request on the same connection. Requests without a body no longer have a read deadline

## [1.3.1] - 2026-12-24

### Security
- Access to a private website ends when the login it came from ends. In 1.3.0 a browser that had opened a private website kept access for up to 12 h after logout

## [1.3.0] - 2026-12-24

### Added
- **Serve**: host a webpage at `https://<name>.<serve_domain>/` (freely chosen or random subdomain) or files at `/d/<token>`. Content comes from the browser (files or a folder, drag and drop) or from a connected machine by entering a path. Create, edit, replace/refresh, stop, remove; expiry 24 h by default (1 h to 30 d, or never); private (owner only) unless made public; view and download counters; copy-link buttons; optional zip download
- Agent `serve_roots`: folders a machine agrees to serve from. Off when unset, so an updated agent reads nothing until its config says so
- Logs page: the action log (uploads, downloads, shares, revokes, deletes, sign-ins) with filters, owner only
- "Remove from list" for revoked/ended links, deleted uploads and stopped/expired served items. The audit log keeps its lines
- Left navigation (a bottom bar on phones), dropper version in the top bar, favicon and vAudience colours
- `GET /internal/tls-ask?domain=` for Caddy on-demand TLS: 200 only for live website names

### Changed
- The upload machine and folder are remembered in the browser
- The empty folder of an unused share link no longer appears under recent uploads

### Fixed
- After a delete or revoke the upload zone stopped working until a reload (htmx swapped the page without re-binding it). htmx is removed; the forms are plain forms

### Security
- Served content is stored in plaintext on the relay (ADR-011); uploads to machines stay encrypted in the spool
- `.env`, key files, credential files, `.git` and similar are never served: refused by the agent and again by the relay. Symlinks are not followed inside a folder and a path must resolve inside `serve_roots`
- Uploaded files on the app host are always attachments with a sandbox CSP; websites run on their own host, where no app route exists and the owner session is not sent

## [1.2.1] - 2026-12-09

### Fixed
- Text-drop submissions and logout (and the owner forms when htmx did not load) failed with `csrf_rejected` / "request origin does not match server host": the relay sent `Referrer-Policy: no-referrer`, under which browsers serialise a form POST's Origin as `null`. The policy is now `same-origin`: the link token still never reaches another site in a Referer, and same-origin POSTs carry their real Origin. CSRF is unchanged and still refuses `Origin: null`. A refused Referer is now logged by host only, so a share-link token can never reach the log.

## [1.2.0] - 2026-12-08

### Added
- `dropper link create|list|revoke`: operator CLI for creating share/text links without the owner SSO session. It runs inside the relay container (`podman exec -it dropper-relay dropper link ...`) against the relay's own config, SQLite store and audit log, and calls the same `BuildLink` and `Store.CreateLink` the owner route uses (same caps: 30 d expiry, size/count/text ceilings, name rule, known target)
- `create` prints the full link URL once on stdout (nothing else secret anywhere); only sha256(token) is stored. Flags mirror the owner form: `--kind text|file --target --root --subdir --label --max-size (MiB) --max-count --max-total (MiB) --max-length (KiB) --max-submissions --expires (7d default)`
- Explicit operator intent: `create` and `revoke` need `--operator`, and refuse when stdin is not a terminal unless `--yes` is given; `list` is read-only and needs neither
- Audit lines for CLI actions carry `actor: operator-cli`, `via`, `os_user`, `uid` and the self-asserted `--as` name; the batch creator is `operator-cli`, never the owner sub. The CLI refuses to change anything when the audit log is not writable
- The CLI never creates state (missing db or audit file is refused), requires the relay uid, audits first (no link without its line), opens `list` read-only, and says "already revoked" on a second revoke
- Fixed: the owner form clamps huge numbers before the MiB/KiB/day multiplications (a value like 2^44+1 MiB used to wrap to 1 MiB); link labels with Unicode format characters are refused like control characters
- ADR-010 records why this is `podman exec` and not an admin socket

## [1.1.0] - 2026-12-05

### Added
- Owner page: every file of a recent batch (owner upload, share-link folder, text drop `.txt.age`) has a "Copy path" button that copies the file's full absolute path on the target machine; undelivered files show it disabled ("path known after delivery")
- Agent ack carries `local_path` (absolute, built from the agent's own allowed root); the relay stores it with `written_path` per file (`files.written_path`, `files.local_path`, migrated in place on startup) and shows it on the owner page
- `static/dropper.js`: clipboard copy via `navigator.clipboard.writeText` with a hidden-textarea `execCommand` fallback; no inline script, CSP unchanged

### Fixed
- Owner and share-link uploads are all-or-nothing: parts are staged in the spool and the batch plus every file are committed in one transaction only after the multipart stream ended cleanly. A malformed or oversized later part (400/413), a too-many-parts abort or spool-full no longer leaves earlier files spooled, recorded and delivered; staged blobs are removed and share-link counters are given back

### Security
- The agent-supplied paths are display only: control characters, Unicode format/bidi/line-separator characters, relative, non-canonical (`..`, `//`) or over-long values are dropped, nothing is stored for failed deliveries, the value is rendered through html/template attribute escaping and never used in a server-side path operation
- Agents older than 1.1.0 send no `local_path`: their files show the button disabled ("path not reported by the agent")

## [1.0.0] - 2026-12-05

Breaking release: dropper is now an owner upload relay plus pull agents. The single
drop-zone server, the pre-shared-secret login and the browse/rename UI are gone.

### Added
- `dropper relay`: owner UI (target machine, root `~/code/uploads` or `/tmp/uploads`, multi-file drag/drop/paste upload), each upload batch in its own `YYYYMMDD-HHMMSS-<4 base32>` subdir, recent batches with Delete inside `delete_window`
- `dropper agent`: systemd-user pull agent (long-poll with backoff); writes with temp file + fsync + sha256 verify + no-overwrite rename, never follows symlinks (dirfd + O_NOFOLLOW), local manifest of everything it wrote
- `dropper open <file.age>`: decrypts a text drop with the identity read from STDIN (raw key or vsec `export VAR='...'` line, parsed not guessed); plaintext only to stdout
- `dropper keygen <file>`: creates a 0600 age identity and prints only the public recipient
- Owner login via in-app OIDC (authorization code + PKCE, go-oidc): verified owner email + realm role (default `dropper-owner`) in the access token; HMAC-signed 12 h session cookie
- Share links `/s/{token}`: `files` links (predefined subdir, max file size/count/total, expiry default 7 d, max 30 d) and `text` links (max length, max submissions, one-shot by default); counters enforced atomically before accepting; per-IP rate limit; 410 when expired/revoked/exhausted; only sha256(token) stored
- Text drops encrypted to a separate `text_recipient` whose identity never touches the relay or the agents; plaintext is never logged, stored or audited (length and link id only)
- Spool: files stream through age (filippo.io/age) to the target agent's X25519 recipient (0700 spool, sha256 of the plaintext computed while streaming, deleted on ack, purged after `spool_ttl` with an audit line)
- SQLite state (modernc.org/sqlite, pure Go): agents, batches, files, command queue, links
- Agent API `/agent/v1/{work,blob/{id},ack/{id},heartbeat}` with per-agent bearer tokens (sha256 in config, constant-time compare)
- Metrics: spool bytes, oldest spool age, agent last-seen, deliveries, link uses
- `dropper.names.go`: reject-never-rewrite filename rule (unicode and spaces kept byte for byte)
- `configs/relay.example.yaml`, `configs/agent.example.yaml`, `deploy/dropper-agent.service`, `deploy/install-agent.sh`, relay Dockerfile (non-root, state volume)
- ADR-007 (relay and pull agents), ADR-008 (spool encryption, no renaming), ADR-009 (in-app OIDC, signed cookies)

### Security
- Client IP comes from `X-Real-IP` only when the socket peer is in `trusted_proxies` (default loopback); chi RealIP removed
- Sessions have a server-side record; logout (and `?all=1`) invalidates copied cookies; the owner email is re-checked on every request

- `/metrics` moved to a separate `metrics_listen` listener (default 127.0.0.1:9310); not served publicly
- Names starting with the reserved temp prefix are refused everywhere; agent delete removes only manifest-recorded files and temp names, any other entry (prefixed or not) is `foreign_content`

- Request abuse limits: abort after 20 refused parts, `max_parts_per_request`, name clipping in results/audit/logs, capped result echo
- `listen_addr` (default 127.0.0.1); `max_spool_bytes` + free-space floor (507); upload idle deadline and per-request read deadlines; link ceilings (1000 files, 100 GiB)
- `owner_sub` pinned (required); `__Host-` session cookie; login/callback/agent-failure rate limits; no `/static/` listing; rate-limiter sweep
- Agent: https-only relay URL, `max_file_bytes`/`max_batch_bytes`, known batches always use the manifest root
- Names: Unicode Cf (except ZWJ/ZWNJ) and U+2028/2029 refused; max_spool_bytes and the free-disk floor are enforced while streaming (in-flight byte gate, 507); text drop names use 8 base32 characters
- SIGHUP reopens the audit log; startup orphan-spool sweep; periodic session pruning; ack status whitelist
- `install-agent.sh` validates inputs, writes config with printf, creates the identity before the token; unit sandboxed with `ProtectSystem=strict`

- Every `/agent/v1` request has a read deadline until an authenticated GET; uploads have an absolute ceiling; audit reopen swaps the new handle in before closing the old one (race-free); orphan sweep limited to spool-named files; `spool_dir` guarded; abort after accepted files answers 200

- Declared Content-Length above the cap is rejected with 413 up front; the upload deadline clamps the declared length to the cap, is overflow-safe and bounded by `max_upload_duration` (default 2h)

### Changed
- Configuration moved from `dropper:` to `relay:` / `agent:` sections; secrets only via files or environment
- Request logs carry the route pattern instead of the raw path (share tokens never reach logs)
- `.golangci.yml` migrated to golangci-lint v2 format
- Dependencies pinned to versions that build with Go 1.25

### Removed
- Pre-shared-secret login, in-memory sessions, directory browsing, rename-on-collision sanitiser, bookmarks, previews, mkdir, extension filter, readonly mode, `scripts/setup.sh`, `scripts/smoke_test.sh`

## [0.11.0] - 2026-04-06

### Added
- CSRF protection middleware: Origin/Referer validation on state-changing requests (POST, PUT, DELETE, PATCH)
- `Referrer-Policy: strict-origin-when-cross-origin` security header
- `Permissions-Policy: camera=(), microphone=(), geolocation=()` security header
- `X-Permitted-Cross-Domain-Policies: none` security header
- `dropper.csrf.go` — CSRF middleware with host:port comparison (scheme-agnostic)
- `ErrCSRFRejected` sentinel error and `NewCSRFError()` constructor
- `ErrDirExists` sentinel error and `NewDirExistsError()` constructor (409 Conflict)
- ADR-006: CSRF approach documentation (SameSite=Strict primary, Origin validation defense-in-depth)
- E2E smoke tests expanded from 9 to 25+ assertions: file upload, download, browse, mkdir, security headers, CSRF rejection, readonly mode enforcement, extension filtering
- Container restart helper in smoke test for multi-config E2E scenarios
- CSRF middleware unit tests (16 tests: safe methods, matching/mismatched Origin/Referer, lenient missing headers, port mismatch, malformed Origin)
- `extractHostFromURL` and `isSafeMethod` unit tests
- Full Playwright browser E2E verification (login, upload, download, mkdir, navigation, bookmarks, sorting, dark mode, responsive, CSRF, auth protection)

### Fixed
- `CreateDirectory` now returns 409 Conflict when directory already exists (was 500 Internal Server Error)

### Changed
- `securityHeadersMiddleware` extended with 3 additional security headers (6 total)
- Smoke test POST requests include `Origin` header for CSRF compliance
- CSP `'unsafe-inline'` for styles documented with rationale in constants
- `.gitignore` updated with Playwright artifact exclusions

## [0.10.0] - 2026-04-06

### Added
- Directory upload with folder structure preservation via `webkitGetAsEntry` API
- `SafeWriteFileWithRelPath` for secure nested directory creation during uploads
- `relpath` multipart form field for directory upload relative path preservation
- Disk usage footer in main view (async HTMX load from `/healthz`)
- HTMX content negotiation on `/healthz` endpoint (HTML partial for HTMX, JSON for API)
- Last-directory auto-navigation on page load (localStorage-based)
- Upload progress bar with real-time percentage (XHR `upload.onprogress`)
- `.golangci.yml` linting configuration (errcheck, govet, staticcheck, gosec, gocritic, gofmt, misspell)
- `diskusage.html` template partial with disk bar visualization
- Progress bar container in dropzone template
- `ErrInvalidRelPath` sentinel error and constructor
- DC-10 unit tests: `SafeWriteFileWithRelPath` (10 cases), directory upload handlers (4 cases)
- DC-10 integration tests: directory upload workflow, disk usage HTMX rendering
- DC-10 health tests: HTMX response, JSON preservation, invalid path handling

### Changed
- `HandleHealthz` now accepts `*TemplateSet` parameter for HTMX partial rendering
- `HandleUpload` reads parallel `relpath` form fields for directory structure uploads
- `dropper.js` rewritten upload function from `fetch()` to `XMLHttpRequest` for progress events
- `dropper.js` drop handler uses `webkitGetAsEntry` with recursive directory traversal
- Dropzone text updated to mention folder support
- `PageData` struct includes optional `DiskUsage` field
- Test template FS updated with `diskusage.html` partial

## [0.9.0] - 2026-04-06

### Added
- Request logging middleware with configurable `no_log_paths` exclusion
- `DROPPER_LOGGING_NO_LOG_PATHS` env var for request log path filtering
- Path length guard in SafePath (reject paths > 4096 chars)
- Config validation: `root_dir` must exist, `allowed_extensions` must start with `.`, `audit_log_path` parent must exist
- ADR-005: Symlink TOCTOU limitation documented
- Integration tests: full mkdir+upload+list+download workflow, concurrent uploads, clipboard upload, extension rejection, null byte injection, path traversal, security headers on all route types, request logging NoLogPaths
- Filesystem tests: path length guard, concurrent writes, sequential collision resolution, non-existent nested paths
- Audit tests: heavy concurrent writes (10 goroutines x 100 entries)
- Config tests: extension format validation, root dir existence, audit log path parent, NoLogPaths env var binding

### Changed
- Test coverage increased from 87.5% to 88.2% (218 tests, up from 176)
- Config loading now validates filesystem state (root_dir, audit_log_path parent)
- `ErrPathTooLong` sentinel error and `NewPathTooLongError()` constructor added

## [0.8.0] - 2026-04-06

### Added
- Dockerfile with multi-stage build (golang:1.25-alpine build, alpine:3.21 runtime)
- docker-compose.yaml with healthcheck, volume mounts, env var substitution
- Interactive setup script (`scripts/setup.sh`) with runtime detection, config generation
- Container E2E smoke test (`scripts/smoke_test.sh`)
- README.md with full project documentation
- CHANGELOG.md (this file)
- ADRs.md with architecture decision records
- Makefile targets: docker-stop, docker-logs, smoke-test
- .dockerignore for minimal image size

### Changed
- Makefile docker-build target now passes version build args
- Makefile docker-run target uses named container
- Makefile setup target now runs scripts/setup.sh

## [0.7.0] - 2026-04-05

### Added
- Custom `DropperError` type with sentinel errors, HTTP status codes, and safe messages
- Prometheus custom metrics: `dropper_http_requests_total`, `dropper_uploads_total`, `dropper_upload_bytes_total`, `dropper_errors_total`
- `MetricsMiddleware` for automatic request counting with method/route/status labels
- Error count instrumentation in `RespondError`
- Upload metrics instrumentation in `HandleUpload`
- HTMX content negotiation tests, sorting tests, breadcrumb tests

### Removed
- Obsolete `fsErrorMapping` / `mapFSError` / `safeUploadErrorMessage` (replaced by DropperError)

## [0.6.0] - 2026-04-04

### Added
- File upload handler (`POST /files/upload`) with multipart support, MaxBytesReader
- File download handler (`GET /files/download`) with Content-Disposition
- Directory creation handler (`POST /files/mkdir`) with sanitization
- Clipboard paste mode via `?clipboard=true` parameter
- Read-only mode enforcement on all write operations
- Per-file `io.LimitReader` for defense-in-depth upload size limiting
- `dropper.js` upload XHR, drop handler, file input, clipboard confirm, mkdir button
- Integration tests for full upload-list-download flow
- Audit logging in all file operation handlers

## [0.5.0] - 2026-04-03

### Added
- `TemplateSet` with pre-compiled page clones and FuncMap helpers
- `templates/layout.html` base layout with scripts, toast container
- `templates/login.html` login form
- `templates/main.html` main file browser view
- Partials: breadcrumbs, filelist, dropzone, bookmarks, toast
- Components: image preview modal
- Static assets: vendored HTMX, dropper.css (light/dark mode), dropper.js
- Security headers middleware (CSP, X-Frame-Options, X-Content-Type-Options)
- HTMX partial page updates for directory navigation

## [0.4.0] - 2026-04-02

### Added
- Append-only JSON lines audit logger (`dropper.audit.go`)
- Configurable audit log path (empty = disabled)
- Audit entries: timestamp, client IP, action, path, file size, success/failure
- Log rotation support via `Reopen()` method
- Thread-safe concurrent write handling

## [0.3.0] - 2026-04-01

### Added
- In-memory session store with TTL and background cleanup
- Per-IP sliding window rate limiter (configurable, default 5/min)
- Session token generation via `crypto/rand` (32-byte hex)
- Login page handler, login POST handler, logout handler
- Session middleware with content negotiation (JSON 401 / HTML 303)
- `crypto/subtle.ConstantTimeCompare` for timing-safe secret validation
- Rate limiting on login endpoint

## [0.2.0] - 2026-03-31

### Added
- Path jail algorithm: Clean, Abs, HasPrefix, EvalSymlinks, re-check
- Filename sanitization to `[a-zA-Z0-9_.-]`
- Collision resolution with `{YYYYMMDD}-{HHmmss}_` prefix
- Safe file write: temp dir write then rename into place
- Extension whitelist validation
- Directory listing with file metadata (name, size, mod time, is-dir)
- Human-readable file size formatting

## [0.1.0] - 2026-03-30

### Added
- Project skeleton with Go module setup
- Config system (viper + validator, YAML + env overrides)
- Structured logging via slog (JSON/console, stdout/stderr)
- Chi router setup with middleware chain (Recoverer, RequestID, RealIP)
- Health endpoint (`/healthz`) with disk usage reporting
- Version endpoint (`/version`) via go-version
- Prometheus metrics endpoint (`/metrics`)
- JSON response helpers
- Constants file (zero magic literals)
- Embedded assets via go:embed (versions.yaml, static/*, templates/*)
- Makefile with build, run, test, lint targets
