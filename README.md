# proton-mcp

Remote [MCP](https://modelcontextprotocol.io) server for Proton Mail, through Proton Mail Bridge,
published behind Cloudflare Tunnel + Cloudflare Access. Lets Claude (or any MCP client) search and
read your mail and write drafts, **without being able to send or delete anything**.

- **Tools:** `list_accounts`, `list_folders`, `search_emails`, `read_email`, `create_draft`.
- **Read-only by construction:** IMAP `EXAMINE` + `BODY.PEEK` (nothing is marked as read); drafts
  via IMAP `APPEND`. The MCP has no SMTP code and Bridge's SMTP port is never reachable from it.
- **Auth in depth:** Cloudflare Access (managed OAuth) in front; the server re-validates the Access
  JWT itself (signature, `aud`, `iss`, `exp`, optional email allowlist). No ports are published.
- **MCP ↔ Bridge link:** STARTTLS pinned to Bridge's exact certificate (SHA-256), TLS 1.3 with
  post-quantum hybrid key exchange only (`X25519MLKEM768`). Mail content is returned wrapped in
  random per-response markers and flagged as untrusted input (prompt-injection hygiene).
- **Hardened containers:** non-root, read-only root filesystem (MCP), all capabilities dropped,
  `no-new-privileges`, segmented networks (Bridge's internet access is separate from the MCP's).

```
docker-compose.yml   bridge + proton-mcp
bridge/              Bridge compiled from Proton's official source, headless, IMAP only
mcp/                 MCP server (Python, Streamable HTTP, stateless)
.github/             multi-arch builds, daily Bridge release check, Dependabot + safe auto-merge
```

## Images
| Image | Tags |
|---|---|
| `ghcr.io/tuxity/proton-bridge` | `<bridge version>` (e.g. `v3.27.2`), `latest` |
| `ghcr.io/tuxity/proton-mcp` | `sha-<commit>`, `latest` |

`linux/amd64` + `linux/arm64` (Raspberry Pi 5 included), Alpine-based, built on native runners
with Docker's [github-builder](https://github.com/docker/github-builder), with signed SLSA
provenance. New Bridge releases from
[ProtonMail/proton-bridge](https://github.com/ProtonMail/proton-bridge/releases) are built within a
day. Dependabot tracks base images, Python dependencies and Actions; patch/minor updates merge
automatically once both images build, majors and base-image minors wait for review.
Building your own: fork and set `IMAGE_PREFIX=ghcr.io/<you>` in `.env`.

## Requirements
- A paid Proton plan (Bridge requires it).
- A Cloudflare Tunnel whose public hostname routes to `http://proton-mcp:8000`, with its
  `cloudflared` connector on a Docker network shared with this stack (`EDGE_NETWORK`, default `edge`).
- A Cloudflare Access application on that hostname (note its AUD tag).

## Deploy
```sh
docker network create edge          # once; attach your cloudflared container to it

cp .env.example .env && chmod 600 .env        # hostname, Access team domain + AUD, emails
docker compose pull
docker compose run --rm bridge init           # interactive: login (per account), info, exit

cp secrets/accounts.toml.example secrets/accounts.toml   # IMAP credentials shown by `info`
sudo chown 10001:10001 secrets/accounts.toml && sudo chmod 400 secrets/accounts.toml

docker compose up -d
docker compose logs bridge | grep "exported Bridge cert"
curl -sI https://<your-hostname>/mcp          # expect 401/302 from Access, not 502
```

Then add `https://<your-hostname>/mcp` as a custom connector in Claude, or
`claude mcp add --transport http proton https://<your-hostname>/mcp`.

## Update
`docker compose pull && docker compose up -d` (bump `BRIDGE_VERSION` in `.env` for a new Bridge).

## Troubleshooting
- 403 after a successful Access login: `docker compose logs proton-mcp` shows
  "missing Cf-Access-Jwt-Assertion" or "email claim not allowed (claims present: …)".
- "El certificado de Bridge no coincide con el pin": `docker compose restart bridge` re-exports it.
- Bridge asks to log in again (Proton session expired): rerun `docker compose run --rm bridge init`.
- Drafts folder has another name: set `DRAFTS_FOLDER` on the `proton-mcp` service.

Local testing without Access: `DANGEROUSLY_DISABLE_ACCESS_JWT=1`, against a test IMAP server only.
