#!/usr/bin/env bash
# Proton Bridge container entrypoint.
#   init : one-time keychain setup + interactive CLI to `login` your accounts
#   run  : headless Bridge + IMAP forwarder (+ SMTP if EXPOSE_SMTP=1) + cert export for pinning
set -euo pipefail

BRIDGE=/opt/proton/bridge

init_keychain() {
  # A fresh container runs no gpg process, so locks/sockets in the persistent home
  # are stale (left by `init` or a crash) and would make keyboxd hang on them.
  rm -f "$HOME"/.gnupg/S.* "$HOME"/.gnupg/.#lk* \
        "$HOME"/.gnupg/public-keys.d/*.lock "$HOME"/.gnupg/public-keys.d/.#lk*
  # Already initialized: never generate a new key (it would orphan the vault's secrets).
  [ -f "$HOME/.password-store/.gpg-id" ] && return 0
  if ! gpg --batch --list-secret-keys pass-key >/dev/null 2>&1; then
    echo "[entrypoint] generating GPG key for pass keychain"
    gpg --batch --generate-key /opt/proton/gpgparams
  fi
  pass init pass-key
}

export_cert() {
  # Bridge v3 keeps its self-signed IMAP cert inside the encrypted vault (no
  # cert.pem on disk), so read it from Bridge's own loopback listener and share
  # it on the /cert volume: the MCP pins its exact SHA-256. Public cert only.
  for _ in $(seq 1 90); do
    if pem="$(openssl s_client -starttls imap -connect 127.0.0.1:1143 </dev/null 2>/dev/null | openssl x509 2>/dev/null)" \
       && [ -n "$pem" ]; then
      printf '%s\n' "$pem" > /cert/cert.pem.tmp && mv /cert/cert.pem.tmp /cert/cert.pem
      echo "[entrypoint] exported Bridge cert for pinning"
      return 0
    fi
    sleep 2
  done
  echo "[entrypoint] WARNING: could not read Bridge's IMAP cert; MCP will refuse to connect" >&2
}

case "${1:-run}" in
  init)
    init_keychain
    echo
    echo "=== Proton Bridge CLI ==="
    echo "  login    -> add an account (repeat for each account)"
    echo "  info     -> shows the IMAP username/password Bridge generated per account"
    echo "  exit     -> when done"
    echo
    exec "$BRIDGE" --cli
    ;;
  run)
    init_keychain
    # Bridge only accepts connections from 127.0.0.1; socat makes the forwarded
    # connection appear local. IMAP always; SMTP only with EXPOSE_SMTP=1 (send_draft).
    socat TCP-LISTEN:2143,fork,reuseaddr TCP:127.0.0.1:1143 &
    fwd_pids=($!)
    if [ "${EXPOSE_SMTP:-0}" = 1 ]; then
      socat TCP-LISTEN:2025,fork,reuseaddr TCP:127.0.0.1:1025 &
      fwd_pids+=($!)
      echo "[entrypoint] SMTP forwarded on :2025 (EXPOSE_SMTP=1)"
    fi
    "$BRIDGE" --noninteractive &
    bridge_pid=$!
    export_cert &
    # bash as PID 1 ignores SIGTERM unless trapped: forward it so `docker stop`
    # shuts Bridge down cleanly instead of SIGKILL after the grace period.
    trap 'kill -TERM "$bridge_pid" "${fwd_pids[@]}" 2>/dev/null; wait "$bridge_pid" || true; exit 0' TERM INT
    # If Bridge or a forwarder dies, exit so Docker restarts the container.
    wait -n "${fwd_pids[@]}" "$bridge_pid" || true
    echo "[entrypoint] bridge or socat exited; stopping container" >&2
    exit 1
    ;;
  *)
    exec "$@"
    ;;
esac
