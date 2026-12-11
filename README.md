# proton-mcp

Remote MCP server for Proton Mail, through Proton Mail Bridge, behind Cloudflare Tunnel + Access.
Runs on any Docker host: multi-arch images for linux/amd64 and linux/arm64 (e.g. Raspberry Pi 5).

- Tools: `list_accounts`, `list_folders`, `search_emails`, `read_email`, `create_draft`.
- **Cannot send or delete.** Reads use IMAP EXAMINE + BODY.PEEK (nothing gets marked as read).
  Drafts are written via IMAP APPEND. Bridge SMTP is never exposed to the MCP container.
- Only reachable through Cloudflare Tunnel + Access (managed OAuth). The server validates the
  Access JWT again (signature, aud, iss, exp, email allowlist) and pins Bridge's TLS cert.
  No ports are published.

```
docker-compose.yml     bridge + proton-mcp, segmented networks
cloudflared/           the tunnel, as its own compose project (creates network cloudflared-tunnel)
bridge/                Bridge compiled from Proton's official source, headless, IMAP only
mcp/server.py          MCP server (Streamable HTTP, stateless)
.github/workflows/     amd64 + arm64 image builds to GHCR; daily check for new Bridge releases
```

## Images
`ghcr.io/tuxity/proton-bridge:<bridge tag>` and `ghcr.io/tuxity/proton-mcp:latest`, built by
GitHub Actions on native amd64 and arm64 runners. A new Bridge release on
[ProtonMail/proton-bridge](https://github.com/ProtonMail/proton-bridge/releases) is built within a
day; Dependabot keeps base images, Python deps, Actions and cloudflared current.
To use your own fork's images, set `IMAGE_PREFIX=ghcr.io/<you>` in `.env`.

## Deploy
Prerequisites: a Cloudflare Tunnel whose public hostname routes to `http://proton-mcp:8000`,
and a Cloudflare Access application on that hostname (note its AUD tag). A paid Proton plan (Bridge).

```sh
# 1. tunnel
cd cloudflared && cp .env.example .env && chmod 600 .env   # set CF_TUNNEL_TOKEN
docker compose up -d && cd ..

# 2. config + Bridge login (interactive: Proton password + 2FA)
cp .env.example .env && chmod 600 .env                     # set hostname, Access team/AUD, emails
docker compose pull
docker compose run --rm bridge init                        # login (per account), info, exit

# 3. IMAP credentials shown by `info`
cp secrets/accounts.toml.example secrets/accounts.toml     # fill in
sudo chown 10001:10001 secrets/accounts.toml && sudo chmod 400 secrets/accounts.toml

# 4. start + check
docker compose up -d
docker compose logs bridge | grep "exported Bridge cert"
curl -sI https://<your-hostname>/mcp                       # expect 401/302 from Access, not 502
```

Then add `https://<your-hostname>/mcp` as a custom connector in Claude
(or `claude mcp add --transport http proton https://<your-hostname>/mcp`).

## Update
`docker compose pull && docker compose up -d` (bump `BRIDGE_VERSION` in `.env` for a new Bridge).

## Troubleshooting
- 403 with a successful Access login: `docker compose logs proton-mcp` shows
  "missing Cf-Access-Jwt-Assertion" or "email claim not allowed (claims present: …)".
- "certificate does not match the pin": `docker compose restart bridge` re-exports the cert.
- Bridge asks to log in again: rerun `docker compose run --rm bridge init`.
- Different drafts folder name: set `DRAFTS_FOLDER` on the proton-mcp service.

Local testing without Access: `DANGEROUSLY_DISABLE_ACCESS_JWT=1` against a test IMAP server only.
