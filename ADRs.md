# Architecture Decision Records

## ADR-001: No SFTP -- Local Filesystem Only

**Date:** 2026-03-30
**Status:** Accepted (still true: no SSH/SFTP code; reach is by agents pulling over HTTPS, see ADR-007)

**Context:** Initial design considered including an SFTP client to push files to a remote host. This would require SSH key management, credential storage, connection pooling, and a significant security surface.

**Decision:** Dropper operates on its local filesystem only. The "remote" is achieved by mounting the target volume into the container (bind mount, NFS, PVC, etc.).

**Consequences:**
- Zero network file transfer code
- Security surface reduced to path traversal prevention
- Deployment topology determines reach (bind mounts, NFS, PVCs)
- No SSH key management or credential storage

## ADR-002: In-Memory Sessions

**Date:** 2026-03-30
**Status:** Superseded by ADR-009 (stateless signed cookies; durable state is SQLite)

**Context:** Sessions could be stored in Redis, SQLite, or on disk for persistence across container restarts.

**Decision:** Sessions are stored in an in-memory map with mutex protection. Sessions are lost on restart.

**Consequences:**
- Restart = all users must re-authenticate
- No additional infrastructure dependencies
- Acceptable trade-off for a tool of this scope
- Background cleanup goroutine handles TTL expiration

## ADR-003: No Private Dependencies

**Date:** 2026-03-30
**Status:** Accepted

**Context:** The vAudience ecosystem uses several private Go libraries. Dropper is open-source (Apache 2.0).

**Decision:** All dependencies must be publicly available on GitHub/pkg.go.dev. No private vAudience libraries. Config uses `spf13/viper` + `go-playground/validator` instead of private `vaiconfig`.

**Consequences:**
- Dropper is fully self-contained and buildable by anyone with Go 1.25+
- No private module proxy configuration required
- Version management uses the public `itsatony/go-version` library

## ADR-004: HTMX Over SPA Framework (htmx removed in 1.3.0; still server-rendered, no SPA)

**Date:** 2026-03-30
**Status:** Accepted

**Context:** The frontend could use React, Vue, or Svelte for richer client-side behavior and a more interactive experience.

**Decision:** Use HTMX with server-rendered Go HTML templates. JavaScript is limited to clipboard paste, drag-drop, localStorage bookmarks, and toast notifications.

**Consequences:**
- Single binary serves everything (API + templates + static assets)
- No frontend build step, no node_modules
- Minimal JavaScript surface area
- Aligns with Go server-side rendering strengths
- Slightly less interactive than a full SPA, but sufficient for the use case

## ADR-005: Symlink TOCTOU Limitation

**Date:** 2026-04-06
**Status:** Accepted

**Context:** The SafePath function implements a 5-step path jail algorithm that resolves symlinks via `filepath.EvalSymlinks` and verifies the resolved path is within the root directory. However, there is an inherent time-of-check-to-time-of-use (TOCTOU) gap: between the SafePath validation and the actual file operation (e.g., `http.ServeFile`, `os.CreateTemp`, `os.Mkdir`), a symlink target could theoretically be changed by another process to point outside the root directory.

**Decision:** Accept this as a known limitation of userspace path jails. The TOCTOU window is extremely narrow (microseconds within the same goroutine), and exploitation requires a concurrent process with write access to the mounted volume — which already implies full compromise of the data directory.

**Consequences:**
- No mitigation code added — the complexity and performance cost outweigh the risk
- Deployments should restrict write access to the data volume to the dropper process
- Container deployments with dedicated volumes are inherently protected (no other process modifying symlinks)
- Documented here for transparency; standard practice across Go path jail implementations

## ADR-006: CSRF Protection Strategy

**Date:** 2026-04-06
**Status:** Accepted

**Context:** POST endpoints (login, logout, upload, mkdir) accept session cookies. While `SameSite=Strict` on session cookies prevents cross-site cookie attachment in modern browsers, defense-in-depth recommends an additional CSRF mitigation. Two approaches were considered: (a) synchronizer token pattern (CSRF tokens embedded in forms) and (b) Origin/Referer header validation.

**Decision:** Use Origin/Referer header validation middleware (OWASP "Verifying Origin with Standard Headers" approach). SameSite=Strict is the primary defense; Origin validation is defense-in-depth. The middleware is lenient when neither Origin nor Referer is present — browsers always send Origin on POST, so missing headers indicate CLI tools, API clients, or privacy proxies.

**Consequences:**
- No CSRF tokens needed in forms or JavaScript — simpler implementation, no template changes
- Browsers are fully protected: cross-origin POSTs always include an Origin header that will mismatch
- CLI tools (curl, API scripts) work without modification — they don't send Origin
- Comparison is host:port only (scheme-agnostic) to support reverse proxy TLS termination
- Synchronizer tokens would provide stronger protection at the cost of template complexity and state management; accepted trade-off given SameSite=Strict as the primary defense

## ADR-007: Relay and Pull Agents (1.0)

**Date:** 2026-12-04
**Status:** Accepted

**Context:** The owner wants to upload from anywhere to dev machines that sit behind NAT. Only the edge host is publicly reachable.

**Decision:** One binary, two modes. `dropper relay` runs on the edge host and queues deliveries; `dropper agent` runs as a systemd user service on each target and PULLS work over outbound HTTPS (long-poll). A machine that is offline receives its files when it returns.

**Consequences:**
- No inbound connectivity, no SSH keys, no mounts to targets
- A delivery is addressed by command id; the relay never sends a path, only batch id, root KEY, subdir name and file name, which the agent validates again
- Undelivered files wait in the spool up to `spool_ttl` (default 7 days) and are purged with an audit line

## ADR-008: Encrypt in the Spool, Never Rewrite Names

**Date:** 2026-12-04
**Status:** Accepted

**Context:** The relay host is shared infrastructure; files in transit must not be readable there. The old sanitiser silently renamed files.

**Decision:** Every upload is streamed through age (X25519) to the target agent's recipient while the plaintext sha256 is computed; the relay stores only ciphertext in a 0700 spool and deletes it on ack. Text drops are additionally encrypted to a separate `text_recipient` whose identity exists only in the owner's vault (`dropper open` decrypts). File names follow a REJECT rule (valid UTF-8, 1-255 bytes, no `/`, `\`, NUL or control chars, not `.`/`..`): a name is kept byte for byte or the file is refused.

**Consequences:**
- A relay compromise exposes metadata (names, sizes, hashes), not content
- Text drops are unreadable even by the target agent
- Browsers percent-encode `"` in multipart filenames (`%22`) and the relay stores what it receives; a name containing a backslash is refused rather than silently altered
- A name containing control characters that the MIME header cannot carry makes the whole request fail (400); no partial batch is created

## ADR-009: In-App OIDC for the Owner, Signed Cookies

**Date:** 2026-12-04
**Status:** Accepted (supersedes ADR-002)

**Context:** The pre-shared secret login is removed. A forward-auth login gate cannot front a loopback container on the edge host.

**Decision:** The relay is itself an OIDC relying party (authorization code + PKCE, `go-oidc`). Admission requires `email_verified`, email equal to the configured owner address, and the realm role (default `dropper-owner`) in the ACCESS token (signature verified against the provider's JWKS, `azp` bound to the client, `sub` equal to the ID token's). If the access token is opaque or fails verification, the roles are read from the verified ID token's `realm_access` claim. The session is an HMAC-signed cookie (HttpOnly, Secure, SameSite=Strict, 12 h); the OIDC state/nonce/PKCE verifier travel in a short-lived Lax flow cookie signed with a different purpose label. Share routes use only an unguessable token (256 bit, only its sha256 stored) and per-IP rate limits; agent routes use per-agent bearer tokens stored as sha256 and compared in constant time.

**Consequences:**
- Sessions survive restarts (stateless) and die after 12 h
- Share-link tokens appear in no log: request logs carry the route pattern, not the path
- The callback hands over to `/` through a same-site meta refresh so the Strict cookie is sent

## ADR-010: Operator CLI via `podman exec`, not an admin socket

**Date:** 2026-12-08
**Status:** Accepted

**Context:** Links can only be created behind the owner's OIDC session. An operator with a shell on the relay host needs a way to create (and list/revoke) links without it.

**Decision:** `dropper link create|list|revoke` is a subcommand of the same binary, run with `podman exec -it dropper-relay dropper link ...`. It loads the relay's own config, opens the same SQLite file and audit log, and calls `BuildLink` and `Store.CreateLink` (the owner handler's code), never the relay server (no listener, no spool sweep).

**Why not an admin unix socket:** a socket adds a second server surface, a second auth model and an always-on code path in the public relay for a rare action; reachability would be filesystem permissions on a socket inside a container, which `podman exec` already gives with less code. The attack surface of the relay does not change at all with the exec design.

**Why exec is safe with a live relay:** the store opens SQLite with `journal_mode(WAL)` and `busy_timeout(5000)`; both processes run in the same container, so they share the same `-shm` mapping and file locks; `CreateLink` is one transaction and a concurrent writer waits up to 5 s. The audit log is opened `O_APPEND` and each entry is one `write`, so lines interleave without tearing; logrotate's SIGHUP reopen only concerns the relay's handle. The CLI refuses unless its uid owns the state dir and `dropper.db` (run as the relay user: `podman exec -u 10001 ...`, which is also the image default); root would create root-owned `-wal`/`-shm` files the relay cannot use.

**Never creates state:** a missing `dropper.db` or audit file is refused (the audit file is opened without `O_CREATE`), so a wrong `--config` or uid cannot mint a fresh database or audit log. `list` opens SQLite `mode=ro` (no schema, no migration, no audit logger) and works with an unwritable audit log.

**Audit completeness:** for `create` and `revoke` the audit line is written FIRST with a write that reports errors; if it cannot be written nothing is changed. If the change then fails, a second line with `success:false` follows. So a `link_create` or `link_revoke` line with no later failure line means the action was attempted and no failure was recorded; it does not prove the action happened (a crash between the line and the change leaves no trace). After a crash, verify with `dropper link list`. No link can exist without its line. Refused attempts (missing `--operator`, validation errors, wrong uid) are not audited. Re-revoking an already revoked link says so on stderr, exits 0 and writes no second line.

**Operator intent:** `--operator` is required for `create` and `revoke`, and stdin must be a terminal unless `--yes` is given. This stops an accidental pipe or cron job from minting links, and makes every use deliberate in shell history. `--operator`/`--yes` is an intent guard, NOT a security boundary: anyone who can `podman exec` into the container already has full write access to the database, config and secrets; host-level access is the boundary. The creator is recorded as `operator-cli` with the container-side OS user/uid and a self-asserted `--as` (the user can type anything; `os_user`/`uid` are the container-side user, normally `dropper`/10001, not the human); the owner sub is never used.

**Consequences:** operator-created links show on the owner page's link list (Revoke works), but their batches do not appear in "recent batches" (that list is filtered by creator); they are not deletable from the owner UI, only revocable.

## ADR-011: Serving Websites and Files

**Date:** 2026-12-24
**Status:** Accepted

**Context:** The owner wants to publish a folder or file, from a browser or from any connected machine, under a chosen subdomain, for a limited time.

**Decision:**
- Content is copied to the relay and served from there, so a page stays up when the source machine is off. It is plaintext on the relay: a web server must be able to read what it serves. This is an exception to ADR-008, limited to what the owner chooses to serve.
- For a path on a machine the relay sends a `fetch` command and the agent streams a tar back. The relay is not trusted with the choice: the agent reads only below its own `serve_roots` (unset = nothing), resolves symlinks first, and applies a never-serve list. A compromised relay could therefore read non-secret files below `serve_roots`, which it could not do before 1.3.0. Keep that list short.
- Each website has its own host. The host dispatcher runs before the app router, so login, owner and agent routes do not exist there. A private website is opened through a 60 s signed ticket that is exchanged for a cookie on that host.
- Websites are same-site with the app, so SameSite=Strict does not stop a served page from sending the owner's cookie to the app. The Origin check (ADR-006) does, which makes it load-bearing: every state change must stay a POST.

**Consequences:** `served` rows keep the download token in plaintext so the link can be shown again (unlike `/s/` tokens); the content sits next to it anyway. Subdomain names become public through certificate transparency when certificates are issued per name.

---

## ADR-012: Agent Tunnel for Files, Previews, Status and Actions

**Date:** 2026-12-24
**Status:** Accepted

**Context:** The owner works from browsers and phones and wants to look at files, dev servers and the state of all machines, and to run a few routine commands. The long-poll of ADR-007 delivers commands one at a time and cannot carry streams or WebSockets.

**Decision:**
- Each agent keeps one outbound HTTP/1.1 connection, upgraded to a multiplexed stream (yamux). The relay sends plain HTTP requests through it. Machines still open no port, and the long-poll stays for uploads and deletes.
- The agent decides everything locally: files below `serve_roots` minus the never-serve list, previews only to loopback ports in `preview_ports`, commands only from `actions`. A relay sends a path, a port or a name, never a command line. The last two are off when unset.
- No web terminal. One stolen session would then be a shell on every machine; with actions it can only press buttons the machines already offer.
- A live preview uses the website hosts and the private-site ticket of ADR-011, and is never public, whatever its row says. Other websites below the same domain are same-site and would send its cookie, so writes and WebSockets need the preview's own Origin.
- Clipboard entries are encrypted with a key derived from the session key. This protects a copied database, not a compromised relay, unlike text drops.

**Consequences:** A compromised relay can now read the status of every machine, browse `serve_roots`, reach the listed ports and press the listed buttons. Keep these lists short and never list an action whose repeated use does harm. Changing the session key makes existing clipboard entries unreadable.
