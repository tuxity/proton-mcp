# proton-mcp

Remote [MCP](https://modelcontextprotocol.io) servers for Proton services. Today: **Proton Mail**,
through Proton Mail Bridge (Proton Drive is planned). Any MCP client can search and read your mail
and write drafts. Organizing (labels, folders, read/starred), moving to trash and sending drafts are
available too, but **off by default**.

- **Tools:** `list_accounts`, `list_folders`, `search_emails`, `read_email`, `get_thread`,
  `get_attachment`, `create_draft`, `update_draft`.
  Optional:
  - `ENABLE_ORGANIZE=1`: `label_email`, `unlabel_email`, `move_email` (INBOX, Archive, Spam,
    `Folders/*`), `mark_email` (read, starred), `create_label` (label, folder or `Parent/Child` subfolder), `rename_label`. No mail is deleted.
    `delete_label` removes a label (mail keeps everything else; folders can't be deleted) and is
    annotated as destructive, so clients ask first.
  - `ENABLE_TRASH=1`: `move_to_trash`. `ENABLE_SEND=1`: `send_draft`.
  - `ENABLE_ATTACHMENT_LINKS=1`: `get_attachment_link` (see Attachments).
- **Editing drafts:** `update_draft` changes recipients, subject, body, sender or attachments. IMAP
  can't edit in place, so it saves a new version and moves the old one to Trash (recoverable).
- **Search:** sender, recipient, subject, text, dates, unread, starred and minimum size
  (`search_emails`), in any folder or label.
- **Conversations:** `get_thread` returns every message of an email's thread (sent ones included),
  oldest first, matched on Message-ID/References in All Mail (Bridge has no IMAP THREAD).
- **Replies and forwards:** `create_draft` with `reply_to_uid` writes a reply; with `forward_uid` it
  quotes the original and carries its attachments. Bridge stores IMAP drafts without `In-Reply-To`/
  `References` ([proton-bridge#526](https://github.com/ProtonMail/proton-bridge/pull/526)), so the
  reply draft carries its parent in its own Message-ID and `send_draft` restores the headers: sent
  with `send_draft`, the reply joins its conversation. Sent from Proton's apps, it doesn't.
- **Attachments:** `read_email` lists them; `get_attachment` returns text, HTML, CSV/JSON, PDF
  (extracted text) and attached emails as text, and PNG/JPEG/GIF/WebP as images (up to 15 MB).
  To move the original file elsewhere (e.g. a remote client downloads it, then uploads it to a
  Drive connector), `get_attachment_link` returns `https://PUBLIC_HOSTNAME/files/<token>`: a random
  token, valid once within 10 minutes, minted only behind the JWT check. The download itself skips
  the JWT (the token is the credential), so your proxy must let `GET /files/*` through without
  login; everything else still requires it. Copying bytes through the model as base64 corrupts them.
  `create_draft` attaches new files (text or base64) and attachments copied from other emails
  (`attach_from`), up to 25 MB.
- **Unread counts:** `list_folders(with_counts=true)` returns each folder's total and unread messages.
- **Batches:** `label_email`, `unlabel_email`, `move_email`, `mark_email` and `move_to_trash` take a
  list of UIDs (up to 200) and report any that weren't found.
- **Several addresses per account:** `list_accounts` returns each account's sending addresses
  (the ones found in Sent, plus optional `addresses` in `accounts.toml`); `create_draft` takes a
  `from_address`, and replies and forwards default to the address the original was sent to. Bridge refuses to
  send from an address the account doesn't own.
- **Not reachable through Bridge:** Proton's filters (Sieve), auto-forwarding and other account
  settings. Bridge only speaks IMAP/SMTP, so no tool here can create a forwarding rule.
- **Typed outputs:** every tool but `get_attachment` (which can return an image) declares an output
  schema and returns structured content.
- **Read-only by default:** IMAP `EXAMINE` + `BODY.PEEK` (nothing is marked as read); drafts via
  IMAP `APPEND`. With sending off, Bridge's SMTP port is not even reachable from the MCP.
- **Safe writes when enabled:** `move_to_trash`, `send_draft` and `delete_label` are annotated as
  destructive, so clients ask before each call. `move_to_trash` never expunges (always recoverable). `send_draft` only sends a draft that
  already exists, in two steps: a preview with a confirm token, then the send. The token is bound to
  the draft's exact content, expires after 10 minutes and works once (once sent, the draft leaves Drafts).
  The token stops blind or changed-draft sends, but the model can read it: **the human check is
  your client's per-call approval prompt.** Enable `send_draft` only in clients that ask before
  destructive tools, and never set it to "always allow".
- **Proxy-agnostic auth:** put any authenticating reverse proxy or tunnel in front that forwards a
  signed JWT. The server re-validates it on every request (signature via JWKS, `aud`, `iss`, `exp`,
  optional email allowlist). No ports are published.
- **MCP ↔ Bridge link:** STARTTLS pinned to Bridge's exact certificate (SHA-256), TLS 1.3 with
  post-quantum hybrid key exchange only (`X25519MLKEM768`). Mail content comes back wrapped in
  random per-response markers and flagged as untrusted input (prompt-injection hygiene).
- **Hardened containers:** non-root, read-only root filesystem (MCP), all capabilities dropped,
  `no-new-privileges`, segmented networks (Bridge's internet access is separate from the MCP's).

```
docker-compose.yml   bridge + proton-mail-mcp
bridge/              Bridge compiled from Proton's official source, headless
mail/                Proton Mail MCP server (Python, Streamable HTTP, stateless)
.github/             multi-arch builds, Dependabot + a Bridge watcher, safe auto-merge
```

## Images
| Image | Tags |
|---|---|
| `ghcr.io/tuxity/proton-bridge` | `<bridge version>` (e.g. `v3.27.2`), `latest` |
| `ghcr.io/tuxity/proton-mail-mcp` | `sha-<commit>`, `latest` |

`linux/amd64` + `linux/arm64`, Alpine-based, built on native runners with Docker's
[github-builder](https://github.com/docker/github-builder), with GitHub build provenance
attestations (`gh attestation verify oci://ghcr.io/tuxity/proton-mail-mcp:latest -R tuxity/proton-mcp`).
Bridge is pinned in `bridge/Dockerfile`. Dependabot can't follow Proton's releases, so
`watch-bridge.yml` does its job: once a day, if Proton released a newer
[Bridge](https://github.com/ProtonMail/proton-bridge/releases), it opens a PR that bumps the pin.
Dependabot tracks base images, Python dependencies and Actions. The same policy applies to both:
patch updates (Bridge, Python packages, base images) merge automatically once both images build;
everything else, Actions included, waits for review. Images are published from `main` only. To build your own: fork and set `IMAGE_PREFIX=ghcr.io/<you>`.

## Requirements
- Docker with Compose, on any amd64 or arm64 host.
- A paid Proton plan (Bridge requires it).
- An authenticating proxy or tunnel that forwards `https://<your-hostname>` to
  `http://proton-mail-mcp:8000` and adds a signed JWT header to each request. Its container joins the
  external Docker network named by `EDGE_NETWORK` (default `edge`).

## Deploy
No need to clone: the host only needs `docker-compose.yml`, `.env` and `secrets/accounts.toml`.

```sh
mkdir -p proton-mcp/secrets && cd proton-mcp
base=https://raw.githubusercontent.com/tuxity/proton-mcp/main
curl -fsSO $base/docker-compose.yml
curl -fsS $base/.env.example -o .env && chmod 600 .env      # edit: hostname, JWT settings, emails
curl -fsS $base/secrets/accounts.toml.example -o secrets/accounts.toml

docker network create edge                  # once, unless your proxy's network already exists
docker compose pull
docker compose run --rm bridge init         # interactive: login (per account), info, telemetry disable, exit
# put the IMAP credentials shown by `info` in secrets/accounts.toml, then:
sudo chown 10001:10001 secrets/accounts.toml && sudo chmod 400 secrets/accounts.toml

docker compose up -d
docker compose logs bridge | grep "exported Bridge cert"
```

Then add `https://<your-hostname>/mcp` to your MCP client as a remote (Streamable HTTP) server.

## Update
`docker compose pull && docker compose up -d`. Bridge follows the version pinned in
`docker-compose.yml`, unless `BRIDGE_VERSION` in `.env` overrides it. Each Bridge bump arrives as a PR
here (watch the repo to be notified).
After changing `ENABLE_SEND`, run `docker compose up -d` so Bridge's SMTP forward follows.

## Troubleshooting
- 403 from the MCP although the proxy let you in: `docker compose logs proton-mail-mcp` shows
  "missing <header> header", "invalid JWT (…)" or "email claim not allowed (claims present: …)".
- "Bridge's certificate does not match the pin": `docker compose restart bridge` re-exports it.
- Bridge asks to log in again (Proton session expired): rerun `docker compose run --rm bridge init`.
- Drafts or Trash folder has another name: set `DRAFTS_FOLDER` / `TRASH_FOLDER` on `proton-mail-mcp`.
- `get_thread` can't open All Mail: in `bridge init`, run `all-mail-visibility show`.

## Tests
`docker build --target test mail` runs the unit tests (pytest) in the image's own Python and
dependencies, against an in-memory IMAP server that behaves like Bridge; CI runs them on every
change. Test data is synthetic (`example.com` addresses only).

Local testing without a proxy: `DANGEROUSLY_DISABLE_AUTH=1`, against a test IMAP server only.
