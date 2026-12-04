# dropper

Upload files from anywhere to your own dev machines, and hand out upload links to other people.

dropper 1.0 is **one binary, several modes**:

| Mode | Where | What it does |
|------|-------|--------------|
| `dropper relay` | public edge host (container) | owner UI, share pages, encrypted spool, agent API |
| `dropper agent` | each target machine (systemd **user** service) | pulls deliveries over outbound HTTPS and writes them to disk |
| `dropper open <file.age>` | anywhere you hold the text identity | decrypts a text drop, plaintext to stdout only |
| `dropper keygen <file>` | target machine | creates a 0600 age identity, prints only the public recipient |

**Stack:** Go 1.25+ / chi/v5 / HTMX / server-rendered templates / SQLite (pure Go) / age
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
- Offline machines get their files when they return (spool is kept up to `spool_ttl`, default 7 d)
- Prometheus metrics (separate loopback listener), JSON audit log of every action, `/healthz`, `/version`

## Filename rule

`ValidateName` (`internal/dropper.names.go`): valid UTF-8, 1-255 bytes, no `/`, no `\`, no NUL or other control characters, not `.` or `..`. Unicode and spaces are kept. The same rule applies to predefined share subdirs. A duplicate name inside one batch refuses the later file. Notes: browsers percent-encode `"` as `%22` in multipart file names; the relay stores what it receives. A name with control characters that MIME headers cannot carry makes the whole request fail with 400 (no partial batch).

## Security model

- **Owner auth:** in-app OIDC (authorization code + PKCE). Admitted only if the ID token has `email_verified`, the email equals `owner_email`, and the realm role (`required_realm_role`, default `dropper-owner`) is in the **access token** (`realm_access.roles`, signature checked against the issuer's JWKS, `azp` must be this client, `sub` must match the ID token). If the access token is opaque or does not verify, the roles are read from the verified **ID token's** `realm_access` claim (Keycloak realm-roles mapper with "add to ID token"). Session: HMAC-signed cookie, HttpOnly, Secure, SameSite=Strict, 12 h. The OIDC state, nonce and PKCE verifier live in a signed, short-lived SameSite=Lax flow cookie. Each session also has a server-side record (SQLite) that is checked on every request together with the configured owner email: `POST /logout` deletes it, so a copied cookie stops working immediately; `POST /logout?all=1` ends every session.
- **Share links:** 256-bit random token; only `sha256(token)` is stored; the token never appears in logs (request logs carry the route pattern). Per-IP rate limit, Origin/Referer CSRF check on POST, counters enforced in one SQLite transaction before a file or text is accepted.
- **Agent API:** per-agent bearer token configured as sha256, constant-time compare. An agent only sees its own commands.
- **Agent writes:** it never accepts a path from the relay, only batch id, root key (`code`/`tmp`), subdir name and file name, each validated again. Roots must be real directories (no symlinks) owned by the agent user and not group/world writable. Subdirs and files are opened relative to directory file descriptors with `O_NOFOLLOW`; a new batch subdir is created exclusively; the final rename is `renameat2(RENAME_NOREPLACE)` (link+unlink fallback), so nothing is ever overwritten.
- **Client IP:** only a socket peer inside `trusted_proxies` (default loopback) may supply the client IP, via a single `X-Real-IP` (the proxy must overwrite it); `X-Forwarded-For` and `True-Client-IP` are ignored, so spoofed headers cannot dodge per-IP rate limits. Bind the relay to loopback behind your TLS proxy. `/metrics` is served only on `metrics_listen` (default `127.0.0.1:9310`, empty disables), never on the public listener; `/healthz` and `/version` stay public.

## Install

### Relay

1. Create a Keycloak confidential client (`dropper`), redirect URI `https://<site>/oidc/callback`, a realm role `dropper-owner` granted to the owner only.
2. Create `text_recipient`: `age-keygen -o textdrop.key`, store the private key in your vault, put only the `age1...` public key in the relay config, shred the local copy.
3. `cp configs/relay.example.yaml configs/relay.yaml`, fill it in; put the session key (>= 32 random bytes) and OIDC secret in 0600 files under `secrets/`.
4. `make docker-build && docker compose up -d` (state volume `/var/lib/dropper` holds the sqlite db, spool, audit log).
5. Per target: `printf '%s' "$TOKEN" | sha256sum` into `agents[].token_sha256`, the agent's printed recipient into `agents[].recipient`.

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
