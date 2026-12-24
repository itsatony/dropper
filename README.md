# dropper

Upload files from anywhere to your own dev machines, and hand out upload links to other people.

dropper is **one binary, several modes**:

| Mode | Where | What it does |
|------|-------|--------------|
| `dropper relay` | public edge host (container) | owner UI, share pages, encrypted spool, agent API |
| `dropper agent` | each target machine (systemd **user** service) | pulls deliveries over outbound HTTPS and writes them to disk |
| `dropper open <file.age>` | anywhere you hold the text identity | decrypts a text drop, plaintext to stdout only |
| `dropper keygen <file>` | target machine | creates a 0600 age identity, prints only the public recipient |

**Stack:** Go 1.25+ / chi/v5 / server-rendered templates / SQLite (pure Go) / age
**Module:** `github.com/vAudience/dropper` **License:** Apache 2.0

```
browser --HTTPS--> relay  (owner UI after OIDC login, or /s/{token} share page)
                     |  file streams through age, encrypted to the TARGET agent's recipient
                     v
                   spool (0700, ciphertext only) <--- long-poll, per-agent bearer token ---- agent (outbound only)
                                                                |
                                       decrypt, sha256 check, write <root>/<subdir>/<name>, ack -> relay deletes the spool entry
```

## What you get

- Upload (drag and drop, paste, multi-file) to a machine into `~/code/uploads` or `/tmp/uploads`
- **No renaming.** Names are kept byte for byte; an unusable name is refused, never rewritten
- Every owner upload lands in its own auto-named subdir `YYYYMMDD-HHMMSS-<4 base32>` (UTC)
- **Delete what you just uploaded, nothing else:** your own batches of the last `delete_window` (default 24 h). The agent removes only files it recorded in its own manifest, and refuses (`foreign_content`) if anything else is in that folder
- **Share links** (`/s/{token}`): `files` links with a predefined subdir, max file size, max file count, optional total bytes, expiry (default 7 d, max 30 d); `text` links with a text box, max length (default 64 KiB), max submissions (default 1)
- **Text drops are encrypted** to a separate age recipient whose private identity is only in your vault. Neither the relay nor the target machine can read them
- **Serve** a webpage at `https://<name>.<serve_domain>/` or files at `/d/{token}`, from the browser or from a path on a connected machine; expires after 24 h unless you choose otherwise; private or public; counters, copy-link, zip download
- **Files**: browse the allowed folders of any connected machine and download files, or folders as zip
- **Live preview** of a dev server running on a machine at `https://<name>.<serve_domain>/`, only for the owner, WebSockets included
- **Machines**: load, memory, disk, failed services; plus **saved actions**, fixed commands you define per machine
- **Clipboard** shared between your devices, with expiry
- **Install as an app** on a phone; on Android the share menu can send files and links to dropper (iOS has no share target for web apps)
- **Logs** page with every upload, download, share, revoke and delete
- Offline machines get their files when they return (spool is kept up to `spool_ttl`, default 7 d)
- Prometheus metrics (separate loopback listener), JSON audit log of every action, `/healthz`, `/version`

## Filename rule

`ValidateName` (`internal/dropper.names.go`): valid UTF-8, 1-255 bytes, no `/`, no `\`, no NUL or other control characters, not `.` or `..`. Unicode and spaces are kept. The same rule applies to predefined share subdirs. A duplicate name inside one batch refuses the later file. Notes: browsers percent-encode `"` as `%22` in multipart file names; the relay stores what it receives. A name with control characters that MIME headers cannot carry makes the whole request fail with 400 (no partial batch).

## Security model

- **Owner auth:** in-app OIDC (authorization code + PKCE). Admitted only if the ID token has `email_verified`, the email equals `owner_email`, and the realm role (`required_realm_role`, default `dropper-owner`) is in the **access token** (`realm_access.roles`, signature checked against the issuer's JWKS, `azp` must be this client, `sub` must match the ID token). If the access token is opaque or does not verify, the roles are read from the verified **ID token's** `realm_access` claim (Keycloak realm-roles mapper with "add to ID token"). Session: HMAC-signed cookie, HttpOnly, Secure, SameSite=Strict, 12 h. The OIDC state, nonce and PKCE verifier live in a signed, short-lived SameSite=Lax flow cookie. Each session also has a server-side record (SQLite) that is checked on every request together with the configured owner email: `POST /logout` deletes it, so a copied cookie stops working immediately; `POST /logout?all=1` ends every session.
- **Share links:** 256-bit random token; only `sha256(token)` is stored; the token never appears in logs (request logs carry the route pattern). Per-IP rate limit, Origin/Referer CSRF check on POST, counters enforced in one SQLite transaction before a file or text is accepted.
- **Agent API:** per-agent bearer token configured as sha256, constant-time compare. An agent only sees its own commands.
- **Agent reads:** only for "Serve" and "Files", only below the agent's own `serve_roots` (unset = nothing), never keys, credentials, `.env` or `.git`. See ADR-011.
- **Tunnel:** the agent keeps one outbound, authenticated connection open; the relay sends requests through it. The agent alone decides: `serve_roots` for files, `preview_ports` (loopback only) for previews, `actions` for commands. All are off when unset. Status is always available. See ADR-012.
- **Agent writes:** it never accepts a path to write to from the relay, only batch id, root key (`code`/`tmp`), subdir name and file name, each validated again. Roots must be real directories (no symlinks) owned by the agent user and not group/world writable. Subdirs and files are opened relative to directory file descriptors with `O_NOFOLLOW`; a new batch subdir is created exclusively; the final rename is `renameat2(RENAME_NOREPLACE)` (link+unlink fallback), so nothing is ever overwritten.
- **Client IP:** only a socket peer inside `trusted_proxies` (default loopback) may supply the client IP, via a single `X-Real-IP` (the proxy must overwrite it); `X-Forwarded-For` and `True-Client-IP` are ignored, so spoofed headers cannot dodge per-IP rate limits. Bind the relay to loopback behind your TLS proxy. **Behind Docker** the proxy reaches the relay from the bridge network, so add the bridge CIDR to `trusted_proxies` (the example config includes `172.16.0.0/12`) and have Caddy send `header_up X-Real-IP {remote_host}` (and strip `True-Client-IP`). `/metrics` is served only on `metrics_listen` (default `127.0.0.1:9310`, empty disables), never on the public listener; `/healthz` and `/version` stay public.

### Limits and hardening

- Uploads: per-file `max_upload_bytes`, per-request `max_parts_per_request` (default 200; share links: `max_files` + 20), a request is aborted after 20 refused parts, echoed names are clipped to 255 bytes, `max_spool_bytes` (default 50 GiB) and a 1 GiB free-disk floor answer 507, slow-drip bodies are cut off after 60 s without data, other requests have a 30 s read deadline (the agent long-poll is exempt). Share links are capped at 1000 files and 100 GiB total (a total of 0 means files x size).
- Owner admission pins `owner_sub` (required) in addition to verified email and role. The session cookie is `__Host-` prefixed when `cookie_secure` is on. `/login`, `/oidc/callback` and repeated agent auth failures are rate limited per IP. `/static/` has no directory listing.
- Agent: `relay_url` must be https (http only for loopback); `max_file_bytes` and `max_batch_bytes` are enforced before anything is written; a known batch is always written where the local manifest says, never where the relay says.
- Names containing any Unicode format character except ZWJ/ZWNJ (bidi controls, word joiner, BOM, ...) or U+2028/2029 are refused (ZWJ, ZWNJ and variation selectors are kept).
- Audit log: append-only JSONL, no built-in rotation. Rotate with logrotate and send `SIGHUP` to the relay (`kill -HUP <pid>` or `docker kill -s HUP dropper-relay`) to reopen the file; plan for roughly one line (about 300 bytes) per file or action.
- Abuse handling of multipart requests: a request is aborted after too many refused parts. If at least one file was already accepted the answer is **200** and the abort is listed in the results (the accepted files are queued; do not resend them), otherwise 422. Upload bodies have a 60 s idle deadline and an absolute ceiling of max(10 min, declared size at 50 KiB/s); a declared `Content-Length` above `max_batch_bytes` (share links: the link's remaining limits) is answered 413 immediately; the ceiling uses the declared length only after clamping it to that cap and never exceeds `max_upload_duration` (default 2h); every `/agent/v1` request has a 30 s read deadline until an authenticated GET clears it for the long-poll.
- `spool_dir` must be a dedicated directory (never `state_dir`, never containing the database or audit log); the startup sweep only deletes files named like spool entries (`<32 hex>.age`).
- Agent auth failures are audited only while the per-IP limiter allows (then every 100th denial).
- **systemd sandbox:** `ProtectSystem=strict` makes the filesystem read-only except `ReadWritePaths`; the allowed roots must lie under those paths. The unit allows `~/code`, `/tmp` and the state dir; if you move a root (`allowed_roots`) add its parent to `ReadWritePaths`.
- **Proxy trust:** caddy must send `header_up X-Real-IP {remote_host}` and drop `True-Client-IP`; tighten `trusted_proxies` to the real bridge/proxy CIDR (e.g. the exact docker network subnet) instead of a broad `172.16.0.0/12`.
- Startup removes spool files no database row references; expired sessions are pruned every 10 minutes.

## Install

### Relay

1. Create a Keycloak confidential client (`dropper`), redirect URI `https://<site>/oidc/callback`, a realm role `dropper-owner` granted to the owner only.
2. Create `text_recipient`: `age-keygen -o textdrop.key`, store the private key in your vault, put only the `age1...` public key in the relay config, shred the local copy.
3. `cp configs/relay.example.yaml configs/relay.yaml`, fill it in; put the session key (>= 32 random bytes) and OIDC secret in 0600 files under `secrets/`.
4. `make docker-build && docker compose up -d` (state volume `/var/lib/dropper` holds the sqlite db, spool, audit log).
5. Per target: `printf '%s' "$TOKEN" | sha256sum` into `agents[].token_sha256`, the agent's printed recipient into `agents[].recipient`.

### Serving

Needs DNS for `<serve_domain>` and `*.<serve_domain>`, and TLS for the website names: see `deploy/Caddyfile.example`. If `public_url` changes, register the new `https://<host>/oidc/callback` at the identity provider first and set `oidc.redirect_url` to it.

Machines installed before 1.3.0 need the new binary AND `serve_roots` in `~/.config/dropper/agent.yaml` (the installer never overwrites an existing config).

### Files, previews and actions (1.4.0)

Per machine, in `~/.config/dropper/agent.yaml`, then `systemctl --user restart dropper-agent`:

```yaml
  serve_roots: ["~/code"]
  preview_ports: ["3000-3010", "5173", "8080"]
  actions:
    - name: "agent-log"
      label: "Agent log"
      command: ["journalctl", "--user", "-u", "dropper-agent", "-n", "50", "--no-pager"]
    - name: "restart-demo"
      label: "Restart demo"
      command: ["systemctl", "--user", "restart", "demo.service"]
      confirm: true
      timeout: "2m"
```

A command is a list of arguments, not a shell line. Actions run inside the unit's sandbox: no `sudo`, and writes only below `ReadWritePaths`. A dev server that checks the Host header sees `localhost:<port>`.

### Agent (each target machine, as the normal user)

```bash
make build
printf '%s' "$AGENT_TOKEN" | bash deploy/install-agent.sh --relay https://drop.example.com --name babylon --binary bin/dropper
```

The script copies the binary to `~/.local/bin`, writes `~/.config/dropper/agent.yaml`, creates the age identity (0600) if absent and **prints only the public recipient**, reads the token from stdin (never argv), and enables `dropper-agent.service` (`systemctl --user`). Use `loginctl enable-linger` so it survives logout.

### Decrypting a text drop

```bash
vsec get dropper.textdrop.identity | dropper open 20261205-101500-abcd.txt.age
```

`dropper open` accepts a raw `AGE-SECRET-KEY-1...` line or vsec's `export VAR='AGE-SECRET-KEY-1...'` line (parsed, not guessed) on stdin and prints the plaintext to stdout; it never writes it to disk.

### Operator CLI: links without the owner session

For an operator with a shell on the relay host. It runs inside the relay container, against the relay's own config, database and audit log, with the same validation and caps as the owner form. The CLI refuses a uid that does not own the state (default exec user is the image's 10001; never `-u root`) and never creates a database or audit file.

```bash
# on the relay host (howard): text invite, one submission, 7 days
podman exec -it dropper-relay dropper link create --operator --config /etc/dropper/relay.yaml \
  --kind text --target babylon --root code --subdir invite-bob --label "bob's note" --as "$USER"

# file link: 4 files of at most 50 MiB, 3 days
podman exec -it dropper-relay dropper link create --operator --config /etc/dropper/relay.yaml \
  --kind file --target babylon --root tmp --subdir from-bob --max-size 50 --max-count 4 --expires 3d --as "$USER"

podman exec dropper-relay dropper link list --config /etc/dropper/relay.yaml
podman exec -it dropper-relay dropper link revoke --operator --config /etc/dropper/relay.yaml <link-id>
```

`create` prints the full URL once on stdout (the store keeps only its sha256; it cannot be shown again, only revoked). Flags: `--kind text|file`, `--target`, `--root code|tmp`, `--subdir`, `--label`, `--max-size` (MiB) / `--max-count` / `--max-total` (MiB) for files, `--max-length` (KiB) / `--max-submissions` for text, `--expires` (`7d` default, max `30d`, or e.g. `36h`). `--operator` is required; without a terminal on stdin (`-it` missing) it refuses unless `--yes`. The audit line has `actor: operator-cli`, `os_user`, `uid` and `--as`. See ADR-010.

## Configuration

See `configs/relay.example.yaml` and `configs/agent.example.yaml` (every key is commented). Environment overrides (relay): `DROPPER_RELAY_LISTEN_PORT`, `_PUBLIC_URL`, `_STATE_DIR`, `_AUDIT_LOG_PATH`, `_SESSION_KEY`, `_TEXT_RECIPIENT`, `_OIDC_ISSUER_URL`, `_OIDC_CLIENT_ID`, `_OIDC_CLIENT_SECRET`, `_OIDC_REDIRECT_URL`, `_OIDC_OWNER_EMAIL`, `_LOGGING_LEVEL`, `_LOGGING_FORMAT`. Agent: `DROPPER_AGENT_RELAY_URL`, `_AGENT_NAME`, `_TOKEN_FILE`, `_IDENTITY_FILE`, `_LOGGING_LEVEL`. Secrets never appear in logs.

## Development

```bash
make test          # go test -race -cover ./internal/... ./cmd/...
make lint          # golangci-lint v2
make build         # bin/dropper
```

Tests include table tests (names, ids, token hashing, link limits and atomic counters, OIDC admission against an in-process stub issuer with a generated key, vsec line parsing, age round trips, delete-only-own-manifest) and an end-to-end suite that runs a relay (`httptest`) and agents in temp dirs: byte-identical delivery with unicode names, offline-then-online, delete scoping, foreign-file refusal, share-link limits/expiry/revoke, text-drop canary checks.

Files: `internal/dropper.{names,spool,store,links,oidc,session,relay*,agent*,open,config,...}.go`, all constants in `internal/dropper.constants.go`. Decisions: `ADRs.md`.
