# frps-deploy-manager — Runbook

## Run locally

```bash
make bootstrap-go     # one-time: Go toolchain into ~/go-sdk
make build            # -> bin/frps-deploy-manager
make run              # http://127.0.0.1:2050 (set FDM_ADMIN_INITIAL_PASSWORD or read generated initial password from stderr on first boot)
make ui               # rebuild embedded Tailwind CSS after editing input.css
make test             # unit tests (build tests need ~/ksp-frp + toolchain)
```

Config via env (all optional): `FDM_ADDR` (default `127.0.0.1:2050`), `FDM_DATA_DIR`
(`data/`), `FDM_FRP_SRC` (`~/ksp-frp`), `FDM_FPMU_SRC` (`third_party/fp-multiuser`),
`FDM_GO_BIN` (`~/go-sdk/bin/go`), `ADMIN_INITIAL_PASSWORD`.

State lives under `data/`: `app.db` (SQLite, source of truth), `master.key`
(AES key for sealed tokens, mode 0600), `build-cache/` (cross-compiled binaries),
`known_hosts`. Back up `data/` to preserve servers, users and the master key.

Architecture, trust boundaries, and the RBAC matrix are documented in
[`docs/architecture.md`](architecture.md).

The repeatable VPN-to-public deployment procedure is captured in the project
skill [`skills/deploy-frps-over-vpn/SKILL.md`](../skills/deploy-frps-over-vpn/SKILL.md).

## Current Internet deployment

The production admin UI is available at:

```text
https://fdm.baotoantech.io.vn
```

The application itself listens only on `127.0.0.1:2050`. A dedicated FRPC
service publishes the local HTTP service as subdomain `fdm` through the
`baotoantech` FRPS server; nginx on that server terminates the wildcard TLS
certificate for `*.baotoantech.io.vn`.

```text
Internet HTTPS
  -> nginx on baotoantech FRPS
  -> FRPS vhost HTTP
  -> frpc-fdm-baotoantech.service
  -> 127.0.0.1:2050
```

User services:

```bash
systemctl --user status frps-deploy-manager
systemctl --user status frpc-fdm-baotoantech
journalctl --user -u frps-deploy-manager -f
journalctl --user -u frpc-fdm-baotoantech -f
```

The tunnel credential is stored in the gitignored file
`data/frpc-baotoantech.ini` with mode `0600`. Never commit this file. Install
the reproducible service templates with:

```bash
cp deploy/frps-deploy-manager.service ~/.config/systemd/user/
cp deploy/frpc-fdm-baotoantech.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now frps-deploy-manager frpc-fdm-baotoantech
```

## Upgrade an existing installation

```bash
git pull --ff-only
make test
make build
sudo systemctl restart frps-deploy-manager
sudo systemctl status --no-pager frps-deploy-manager
```

Database migrations run automatically when the manager starts. Back up
`data/` before upgrading. After the NAT safety migration, open each existing
server, verify the default range `10000-60000` and limit `50`, then redeploy the
server so `allow_ports` and `max_ports_per_client` reach remote `frps.ini`.

## Account operations

- The oldest/root admin is the single full administrator.
- Every account created in **Tài khoản site** is a manager, regardless of form
  manipulation, and must change its temporary password on first login.
- Assign one or more sites to each manager. Removing an assignment takes effect
  on the next request.
- Managers can create FP users on assigned sites, but can only see tokens and
  rotate/delete users they created themselves.
- Deleting a manager preserves their FP users and transfers effective control
  to the root admin.
- **Admin API Keys (`fdm_ak_...`)**: Created/revoked either in the interactive **Tài khoản site** UI (`/accounts`) or locally via CLI:
  - `./bin/frps-deploy-manager --mint-api-key <name>` — prints only the raw `fdm_ak_...` token to stdout once (stored SHA-256 hashed in `api_keys`).
  - `./bin/frps-deploy-manager --list-api-keys` — lists ID, name, prefix, creation timestamp, and `last_used_at`.
  - `./bin/frps-deploy-manager --revoke-api-key <id-or-name>` — revokes the key immediately.
  - `./bin/frps-deploy-manager --reset-admin-password` — resets the `admin` UI password from `FDM_NEW_ADMIN_PASSWORD` (min 8 chars) or a generated random 20-char password, clearing `must_change_password` and active UI sessions.

## JSON REST API (`/api/v1/*`)

Authenticate with `Authorization: Bearer fdm_ak_...` or `X-API-Key: fdm_ak_...` (or an active session cookie + CSRF token for browser requests). API keys are blocked from interactive account/password mutation endpoints (`/accounts*`, `/change-password`, `/logout`).

| Method & Path | Description |
|---|---|
| `GET /api/v1/whoami` | Returns `username`, `role`, `authMethod` (`api_key` or `session`), `apiKeyId` |
| `GET /api/v1/servers` | Lists accessible servers (optional filters `?domain=` and `?name=`, no secrets) |
| `GET /api/v1/servers/{id}` | Single server metadata (pass `?live=1` to include live FRPS dashboard stats) |
| `GET /api/v1/servers/{id}/status` | Live FRPS dashboard stats (`online`, `clientCounts`, `curConns`, `proxyTypeCounts`) |
| `GET /api/v1/servers/{id}/proxies?type=http` | Admin-only live FRPS proxy list (`tcp`, `udp`, `http`, `https`, `stcp`, `sudp`, `xtcp`) |
| `GET /api/v1/servers/{id}/frp-users` | Server FRPS connection metadata + owned FP users & unsealed tokens |
| `POST /api/v1/servers/{id}/frp-users` | Create (or idempotent `{"username":"...","ensure":true}`) FP user and sync `tokens.txt` |
| `POST /api/v1/servers/{id}/frp-users/{uid}/rotate` | Rotate FP user token (by numeric `id` or `username`) and sync `tokens.txt` |
| `DELETE /api/v1/servers/{id}/frp-users/{uid}` | Delete FP user (by numeric `id` or `username`, also accepts `POST .../delete`) |

## Deploy a server (UI flow)

1. **New server** → host, SSH port, domain, cert email. SSH auth defaults to
   ssh-agent, falling back to `~/.ssh/id_ed25519|id_ecdsa|id_rsa`; or choose
   `key_path` and give a key file. (SSH keys onto the VPS are your responsibility.)
2. **Test SSH & scan ports** — pins the host key (TOFU), reports nginx/certbot/
   systemd presence and any conflicts on ports 9000–9003.
3. **Deploy frps** — builds frps + fp-multiuser (cached), uploads, writes
   `frps.toml` + systemd units under `/root/inut-jsc/<project>`, starts
   fp-multiuser then frps, verifies both active and bindPort listening. A random
   dashboard password is generated and shown in the deploy log.
4. **frps users** — add/rotate/delete. Token is auto-generated if blank and
   shown once (unrecoverable after — it is stored AES-GCM sealed). Adding syncs
   `tokens.txt` to the remote and restarts fp-multiuser (live tunnels unaffected).
   frpc connects with `serverPort=<bindPort>, user=<name>, metadatas.token=<token>`.
5. **HTTPS certificate** — Issue/Renew runs `certbot --nginx --redirect
   --keep-until-expiring`; `io.vnmap3d.com` (:443) proxies to the frps dashboard
   on `127.0.0.1:<dashboardPort>`. Expiry is parsed and shown as a green/amber/red
   badge; a background job refreshes it every 12h. certbot's own timer renews.

Re-deploy is idempotent: binaries upload atomically (`.new`+rename), and the
port-conflict guard aborts only when a port is held by a process other than our
own frps unit.

## Ports (per server, configurable)

| Port | Role |
|------|------|
| 9000 | frps `bindPort` — frpc control, public |
| 9001 | frps dashboard (`webServer`, 127.0.0.1; nginx :443 proxies here) |
| 9002 | frps `vhostHTTPPort` |
| 9003 | fp-multiuser plugin (127.0.0.1, internal) |
| 10000–60000 | Default shared TCP/UDP NAT range (`allow_ports`) |

Each FRPC client is limited to 50 remote ports by default. Both values are
editable per server. The NAT range must not overlap control/dashboard/vhost or
plugin ports.

## Troubleshooting

- **`ss`/facts return empty:** the programmatic SSH session uses a minimal PATH;
  `ss` calls are prefixed with `PATH=/usr/sbin:/sbin:$PATH` for this reason.
- **certbot fails HTTP-01:** ensure the domain's A record routes to the VPS
  (the target VPS may have both a public and a management IP on the same box).
  Use the `--staging` path first if testing to avoid LE rate limits.
- **Host key mismatch:** the pinned key changed — investigate before clearing
  `servers.host_key`; it is a possible MITM signal.
- **fp-multiuser not active after add:** check `journalctl -u fp-multiuser-<proj>`;
  a malformed `tokens.txt` line is the usual cause.

## Cloudflare (automatic wildcard cert + DNS) — recommended

If the server's domain is in a Cloudflare zone, the tool automates everything.
Put the Cloudflare **API token** in `data/cloudflare.token` (gitignored, mode
0600) or env `FDM_CLOUDFLARE_TOKEN`. The token needs Zone:DNS:Edit on the zone.

On the server detail page → HTTPS certificate → Cloudflare box:
- **Point DNS → VPS**: upserts A records `<domain>` and `*.<domain>` at the VPS
  public IP (DNS-only / grey cloud — required for non-HTTP frps ports).
- **Issue wildcard cert**: installs `certbot-dns-cloudflare` on the VPS, writes
  the credentials ini (0600), issues a DNS-01 cert for `<domain>` + `*.<domain>`
  (**auto-renews** via certbot's timer), then installs an nginx block:
  `<domain>` → dashboard (9001), `*.<domain>` → frps vhost (9002) for frpc
  subdomain tunnels. frps is configured with `subdomain_host = <domain>`, so a
  frpc registering `subdomain = foo` is served at `foo.<domain>` over HTTPS.

Example verified live: `a.vnmap3d.io.vn` (dashboard) + `*.a.vnmap3d.io.vn`
(frpc tunnels), single wildcard cert, auto-renew.

### VPN management address versus Floating IP

When a VPS has a VPN address and an OpenStack Floating IP, use the VPN address
only for SSH/management and point public DNS at the Floating IP. For the
reference `a.inut.io.vn` deployment:

```text
VPN/SSH:       77.88.208.17
Public DNS A:  103.226.248.95
```

Both `a.inut.io.vn` and `*.a.inut.io.vn` must remain DNS-only (grey cloud) so
FRPS control and tunnel ports can reach the VPS. If the records resolve but
public ports time out while nginx/FRPS listen and guest firewalls allow them,
check the OpenStack Floating IP association and security group instead of
adding the Floating IP to the guest interface.

## frps config format

frps is configured with **legacy INI** (`conf/frps.ini`, `[common]` +
`[plugin.multiuser]`). systemd runs `frps -c .../conf/frps.ini`.

## Manual wildcard DNS-01 (only if DNS is NOT on Cloudflare)

DNS for `vnmap3d.com` is at vdconline.vn (no API), so the wildcard cert is issued
**manually** via DNS-01 and **must be renewed manually** (~every 60 days). It is a
separate cert from the HTTP-01 `io.vnmap3d.com` dashboard cert.

To issue/renew, run on the VPS and add the printed `_acme-challenge.io.vnmap3d.com`
TXT record in the vdconline panel, wait for propagation, then press Enter:

```bash
certbot certonly --manual --preferred-challenges dns \
  -d '*.io.vnmap3d.com' --cert-name io-wildcard \
  --agree-tos -m kspprovn@gmail.com --no-eff-email
# verify TXT first:  dig +short TXT _acme-challenge.io.vnmap3d.com @ns1.vdconline.vn
```

Cert lives at `/etc/letsencrypt/live/io-wildcard/`. For automatic wildcard renewal,
move/delegate `io.vnmap3d.com` DNS to a provider with an API (e.g. Cloudflare) and
switch to `certbot --dns-cloudflare`.

To route frpc subdomain tunnels over HTTPS with this cert, add an nginx vhost
`server_name *.io.vnmap3d.com;` (ssl_certificate → `io-wildcard`) proxying to the
frps `vhostHTTPPort` (9002), and set `subDomainHost = "io.vnmap3d.com"` in
`frps.toml`.

## Pre-Acceptance CI & Live Verification

Run the full local pre-acceptance CI gate before merging or restarting production:

```bash
make ci           # gofmt, go vet (main + fp-multiuser), CSP & secret hygiene, Tailwind sync check, go test -race -cover (>= 78%), build + 8-scenario Playwright Chromium E2E
make test-race    # Go race detector across all packages + third_party/fp-multiuser
make test-e2e-ui  # build bin/frps-deploy-manager + run scripts/e2e-playwright.mjs
make verify-live  # 100% read-only check of systemd units, /healthz, /login headers, 0600 data files, SQLite PRAGMA quick_check, and live :443 TLS expiry (>= 30d)
```

## Known follow-ups

- Deploy currently runs synchronously (~45s); a job + SSE live-log stream is a
  planned enhancement (M11 in the plan).
- The shared NAT range prevents out-of-range use and active collisions, but it
  does not reserve a released port permanently for one FP user.
