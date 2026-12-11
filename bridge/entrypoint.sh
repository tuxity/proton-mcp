#!/usr/bin/env bash
# Proton Bridge container entrypoint.
#   init : one-time keychain setup + interactive CLI to `login` your accounts
#   run  : headless Bridge + IMAP-only forwarder + cert export for pinning
set -euo pipefail

BRIDGE=/opt/proton/bridge

init_keychain() {
  if ! gpg --batch --list-secret-keys pass-key >/dev/null 2>&1; then
    echo "[entrypoint] generating GPG key for pass keychain"
    gpg --batch --generate-key /opt/proton/gpgparams
  fi
  if [ ! -f "$HOME/.password-store/.gpg-id" ]; then
    pass init pass-key
  fi
}

export_cert() {
  # Copy Bridge's self-signed IMAP cert to the shared /cert volume so the MCP
  # can pin its exact fingerprint. Only the public cert is shared, never the key.
  for _ in $(seq 1 90); do
    cert="$(find "$HOME/.config/protonmail" -name cert.pem 2>/dev/null | head -n1 || true)"
    if [ -n "$cert" ]; then
      cp "$cert" /cert/cert.pem.tmp && mv /cert/cert.pem.tmp /cert/cert.pem
      echo "[entrypoint] exported Bridge cert for pinning"
      return 0
    fi
    sleep 2
  done
  echo "[entrypoint] WARNING: Bridge cert.pem not found; MCP will refuse to connect" >&2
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
    # connection appear local. ONLY IMAP is forwarded; SMTP (1025) stays loopback.
    socat TCP-LISTEN:2143,fork,reuseaddr TCP:127.0.0.1:1143 &
    socat_pid=$!
    "$BRIDGE" --noninteractive &
    bridge_pid=$!
    export_cert &
    # If either Bridge or socat dies, exit so Docker restarts the container.
    wait -n "$socat_pid" "$bridge_pid" || true
    echo "[entrypoint] bridge or socat exited; stopping container" >&2
    exit 1
    ;;
  *)
    exec "$@"
    ;;
esac
