#!/usr/bin/env bash
# install-agent.sh - install the dropper agent for the CURRENT user.
#
#   printf '%s' "$TOKEN" | bash deploy/install-agent.sh --relay https://drop.example.com --name babylon [--binary ./bin/dropper]
#
# - copies the binary to ~/.local/bin/dropper
# - writes ~/.config/dropper/agent.yaml (never overwrites an existing one)
# - generates an age identity (0600) if absent; prints ONLY THE PUBLIC RECIPIENT
# - reads the bearer token from STDIN (never from argv) into a 0600 file
# - installs and starts the systemd user unit
# Runs as the normal user, no sudo.
set -euo pipefail

readonly BIN_DIR="${HOME}/.local/bin"
readonly CONF_DIR="${HOME}/.config/dropper"
readonly STATE_DIR="${HOME}/.local/state/dropper"
readonly UNIT_DIR="${HOME}/.config/systemd/user"
readonly IDENTITY_FILE="${CONF_DIR}/agent.key"
readonly TOKEN_FILE="${CONF_DIR}/agent.token"
readonly CONF_FILE="${CONF_DIR}/agent.yaml"
readonly UNIT_NAME="dropper-agent.service"

die() { printf 'error: %s\n' "$*" >&2; exit 1; }

relay="" name="" binary=""
while [ $# -gt 0 ]; do
  case "$1" in
    --relay)  relay="${2:?}"; shift 2 ;;
    --name)   name="${2:?}"; shift 2 ;;
    --binary) binary="${2:?}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$relay" ] && [ -n "$name" ] || die "usage: ... | install-agent.sh --relay URL --name NAME [--binary PATH]"
[ -n "$binary" ] || binary="$(dirname "$0")/../bin/dropper"
[ -x "$binary" ] || die "binary not found or not executable: $binary"
script_dir="$(cd "$(dirname "$0")" && pwd)"
# strict validation: these values are written into a config file
[[ "$name" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "invalid --name (allowed: letters, digits, . _ -)"
[[ "$relay" =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] || die "invalid --relay (must be an https:// URL without special characters)"

umask 077
mkdir -p "$BIN_DIR" "$CONF_DIR" "$STATE_DIR" "$UNIT_DIR"
chmod 700 "$CONF_DIR" "$STATE_DIR"

# token: from stdin only (read before anything is written)
if [ -t 0 ]; then die "pass the agent token on stdin (printf '%s' \"\$TOKEN\" | ...)"; fi
token="$(head -c 4096 | tr -d '\r\n')"
[ -n "$token" ] || die "empty token on stdin"

install -m 0755 "$binary" "${BIN_DIR}/dropper"

# age identity first: created 0600 if absent (never overwritten); only the PUBLIC recipient is printed
recipient="$("${BIN_DIR}/dropper" keygen "$IDENTITY_FILE")"

printf '%s\n' "$token" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
unset token

if [ ! -f "$CONF_FILE" ]; then
  # written with printf from validated values (no sed substitution of untrusted text)
  printf 'agent:\n  relay_url: "%s"\n  agent_name: "%s"\n  token_file: "~/.config/dropper/agent.token"\n  identity_file: "~/.config/dropper/agent.key"\n  allowed_roots:\n    code: "~/code/uploads"\n    tmp: "/tmp/uploads"\n  serve_roots: ["~/code"]\n  logging:\n    level: "info"\n    format: "json"\n    output: "stdout"\n' "$relay" "$name" > "$CONF_FILE"
  chmod 600 "$CONF_FILE"
fi

install -m 0644 "${script_dir}/dropper-agent.service" "${UNIT_DIR}/${UNIT_NAME}"
systemctl --user daemon-reload
systemctl --user enable --now "$UNIT_NAME"

printf 'agent installed. Register this PUBLIC recipient on the relay (agents[].recipient):\n%s\n' "$recipient"
printf 'Also register the sha256 of the token as agents[].token_sha256.\n'
