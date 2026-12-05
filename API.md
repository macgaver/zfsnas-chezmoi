# ZFS NAS Portal — REST API Reference

All API endpoints are served over HTTPS. The portal runs on port `8443` by default.

---

## Authentication

Two authentication methods are supported:

### 1. Session cookie
Log in via `POST /api/auth/login`. The server sets a `zfsnas_session` HttpOnly cookie that is sent automatically by browsers.

### 2. Bearer token (API key)
Generate a key in **Users → API Keys** (admin only). Pass it in every request:

```
Authorization: Bearer <your-api-key>
```

Bearer tokens work on all `/api/v2.0/` integration endpoints. They provide read-only access and do not grant access to the internal `/api/` endpoints.

---

## Response format

All responses are JSON. Successful responses return HTTP `200` with a body of the requested data (object or array). Errors return a non-2xx status with:

```json
{ "error": "description" }
```

---

## Internal API (`/api/…`)

Requires a valid session cookie. Admin-only endpoints are marked **[admin]**.

### Auth

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/auth/login` | Log in — body: `{"username":"…","password":"…"}` |
| `POST` | `/api/auth/logout` | Invalidate current session |
| `GET` | `/api/auth/me` | Current session info (username, role) |
| `GET` | `/api/auth/sessions` | **[admin]** List all active sessions |
| `DELETE` | `/api/auth/sessions/{token}` | **[admin]** Revoke a session |
| `POST` | `/api/auth/setup` | First-run admin account creation |
| `PUT` | `/api/prefs` | Save UI preferences for current user |

### Users

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/users` | List all users |
| `POST` | `/api/users` | **[admin]** Create a user |
| `PUT` | `/api/users/{id}` | **[admin]** Update user (email, role, password) |
| `DELETE` | `/api/users/{id}` | **[admin]** Delete a user |

### API Keys

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/settings/api-keys` | **[admin]** List API keys (key values are masked) |
| `POST` | `/api/settings/api-keys` | **[admin]** Generate a new key — body: `{"name":"…"}`. The full key is returned once. |
| `DELETE` | `/api/settings/api-keys/{id}` | **[admin]** Delete a key |

### ZFS Pool

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/pool` | Pool info (name, size, health, members) |
| `POST` | `/api/pool` | **[admin]** Create a new pool |
| `GET` | `/api/pool/detect` | **[admin]** Detect importable pools |
| `POST` | `/api/pool/import` | **[admin]** Import a pool |
| `GET` | `/api/pool/status` | `zpool status` output |
| `GET` | `/api/pool/zfs-version` | ZFS kernel module version |
| `POST` | `/api/pool/grow` | **[admin]** Add a device to the pool |
| `POST` | `/api/pool/destroy` | **[admin]** Destroy the pool |
| `POST` | `/api/pool/upgrade` | **[admin]** Upgrade pool feature flags |

### Scrub

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/pool/scrub/status` | Scrub progress and history |
| `POST` | `/api/pool/scrub/start` | **[admin]** Start a scrub |
| `POST` | `/api/pool/scrub/stop` | **[admin]** Stop a running scrub |
| `GET` | `/api/pool/scrub/schedule` | Auto-scrub schedule config |
| `PUT` | `/api/pool/scrub/schedule` | **[admin]** Update auto-scrub schedule |

### Datasets

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/datasets` | List all datasets (recursive, pool root first) |
| `POST` | `/api/datasets` | **[admin]** Create a dataset |
| `PUT` | `/api/datasets/{path}` | **[admin]** Update dataset properties |
| `DELETE` | `/api/datasets/{path}` | **[admin]** Destroy a dataset |

### Snapshots

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/snapshots` | List all snapshots |
| `POST` | `/api/snapshots` | **[admin]** Create a snapshot |
| `POST` | `/api/snapshots/restore` | **[admin]** Roll back a dataset to a snapshot |
| `POST` | `/api/snapshots/clone` | **[admin]** Clone a snapshot to a new dataset |
| `POST` | `/api/snapshots/delete` | **[admin]** Delete a snapshot |

### Snapshot Schedules

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/snapshot-schedules` | List all snapshot policies |
| `POST` | `/api/snapshot-schedules` | **[admin]** Create a policy |
| `PUT` | `/api/snapshot-schedules/{id}` | **[admin]** Update a policy |
| `DELETE` | `/api/snapshot-schedules/{id}` | **[admin]** Delete a policy |
| `POST` | `/api/snapshot-schedules/{id}/run-now` | **[admin]** Trigger a policy immediately. `?confirm=remote` or `?confirm=local`: the user confirmed deleting what that replication needs gone on its destination (see `last_rep_confirm` / `last_local_repl_confirm`) |

### Disks

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/disks` | List all physical disks with SMART data |
| `POST` | `/api/disks/scan` | **[admin]** Run `smartctl` scan on all disks |
| `POST` | `/api/disks/refresh` | **[admin]** Re-read disk SMART data |

### SMB Shares

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/shares` | List SMB shares |
| `POST` | `/api/shares` | **[admin]** Create a share |
| `PUT` | `/api/shares/{name}` | **[admin]** Update a share |
| `DELETE` | `/api/shares/{name}` | **[admin]** Delete a share |
| `GET` | `/api/shares/status` | Samba service status |
| `POST` | `/api/shares/service` | **[admin]** Start/stop Samba |
| `POST` | `/api/shares/set-password` | **[admin]** Set an SMB user password |

### NFS Shares

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/nfs/shares` | List NFS exports |
| `POST` | `/api/nfs/shares` | **[admin]** Create an export |
| `PUT` | `/api/nfs/shares/{id}` | **[admin]** Update an export |
| `DELETE` | `/api/nfs/shares/{id}` | **[admin]** Delete an export |
| `GET` | `/api/nfs/status` | NFS service status |
| `POST` | `/api/nfs/service` | **[admin]** Start/stop NFS |

### Alerts (SMTP)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/alerts` | Get alert configuration |
| `PUT` | `/api/alerts` | **[admin]** Update alert configuration |
| `POST` | `/api/alerts/test` | **[admin]** Send a test alert email |

### Settings

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/settings` | Get app settings (port, storage unit, etc.) |
| `PUT` | `/api/settings` | **[admin]** Update app settings |
| `GET` | `/api/settings/timezone` | Get current timezone and available list |
| `PUT` | `/api/settings/timezone` | **[admin]** Set system timezone |

### System

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/version` | App version, server IP, releases URL |
| `GET` | `/api/net/ifaces` | Network interfaces with IPv4 addresses |
| `GET` | `/api/sysinfo/diskio` | Live disk I/O snapshot (5 s rolling) |
| `GET` | `/api/dashboard/metrics` | 24 h RRD time-series (CPU, RAM, net, disk I/O) |
| `POST` | `/api/system/reboot` | **[admin]** Reboot the host |
| `POST` | `/api/system/shutdown` | **[admin]** Shut down the host |
| `GET` | `/api/audit` | Append-only activity log |

### Firewall (SDN) — gateway latency and event history

Need the Firewall view permission. Session cookie only (internal API).

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/sdn/gateway-rtt` | Latency of the gateway carrying the default route over the last 15 minutes, from the gateway monitor's own checks (no extra pings). `?id=<gateway id>` for another gateway, `?points=0` to leave the points out. 404 when no gateway carries the default route. |
| `GET` | `/api/sdn/events` | Firewall event history, newest first: PPPoE down (with the reason) / reconnect failed / up (downtime, new IP), gateway monitor down/up/failover, dynamic DNS updates, safe mode, auto-revert. `?category=all\|gateway\|ddns\|system`, `?limit=` (default 200, max 1000). |

`/api/sdn/gateway-rtt` response (`*_ms` are `null` when nothing answered; `points[].ms` is `null` for a check that got no answer; with checks every `probe_every` seconds there are about 900/probe_every points):

```json
{
  "gateway_id": "09115dfb", "name": "BELL-PPPoE", "monitored": true, "active": true,
  "target": "10.11.16.145", "target_is_peer": true,
  "now_ms": 1.4, "ts": 1793980000,
  "avg_ms": 1.6, "min_ms": 0.9, "max_ms": 3.2,
  "loss_pct": 0, "checks": 45, "window_s": 900,
  "points": [{ "ts": 1793979100, "ms": 1.5 }, { "ts": 1793979120, "ms": null }]
}
```

When the gateway is not monitored, `monitored` is `false` and there are no figures: monitoring is turned on per gateway in Firewall → Routing (and applied).

### Web Proxy — web addresses, certificates, access report

Reads: admin, read-only, or standard users with the Firewall view permission. Writes: admin only. Session cookie (internal API). The Web Proxy is an optional feature: while it is disabled every endpoint below answers `409` except `status`, `enable`, `disable` and `jobs`. Every change saves `config/webproxy.json` and returns a `job_id`; follow it with `GET /api/webproxy/jobs/{id}` (`log`, `warnings`, `done`, `error`). Validation errors are `400` with `fields: [{path, message}]`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/webproxy/status` | Configuration (password hashes removed; `config.enabled` = feature enabled), proxy container state, live generation, certificates, DNS providers, home networks, `virt_enabled`. |
| `POST` | `/api/webproxy/enable` | `{pool}`: enable the optional feature (needs VMs & Containers), keep logs on `<pool>/znas-webproxy`, create the proxy container. |
| `POST` | `/api/webproxy/disable` | Disable the feature: stop the proxy container. Settings, certificates and logs are kept. |
| `PUT` | `/api/webproxy/settings` | `{stats_dir, retention_days, keep_query, weekly_digest, auto_update, acme_email, acme_staging, acme_directory, acme_roots_pem, local_dns, listen_ips, listen_ifaces, https_port, http_port, auto_block, block_logins, block_errors, block_minutes, block_max_minutes, block_doubling}` — any subset. Automatic blocking: `auto_block` (default true); within 10 minutes on one web address, `block_logins` failed logins (3–1000, default 10) or `block_errors` refused/missing pages (10–10000, default 50) block the address for `block_minutes` (5–527040, default 60; `-1` = until lifted by hand), doubled on each repeat up to `block_max_minutes` (default 10080) unless `block_doubling` is false. New values apply to new blocks. `listen_ips`: addresses of this server the proxy listens on; `listen_ifaces`: Firewall internet interfaces (interface forwards, dynamic addresses/PPPoE); both empty = the main address. `https_port`/`http_port` (default 443/80) may not be the portal's port. `local_dns`: `[{interface, ip}]`, Firewall networks (interface ids where its DNS answers) whose DNS answers the web addresses with `ip` (one of this server's addresses there); refused without the Firewall feature or its DNS server. `weekly_digest`: e-mail every Monday morning to the e-mail alert recipients (e-mail only, not the other channels). |
| `POST` | `/api/webproxy/digest/send` | E-mail the summary of the last 7 days now to the e-mail alert recipients. `502` with the reason when e-mail is not set up or the SMTP server refuses. `GET /api/webproxy/status` has `email_ready`. |
| `POST` | `/api/webproxy/stats-location` | `{pool}`: keep logs and location databases on dataset `<pool>/znas-webproxy`. |
| `POST` | `/api/webproxy/domains` | Add or replace a domain: `{name, challenge: "dns01"\|"http01", dns_provider, wildcard, challenge_alias, public_https_port, public_http_port, behind_cloudflare, cloudflare_only, credentials: {…}}`. Credentials are stored encrypted and never returned. `challenge_alias` (optional): the name `_acme-challenge.<name>` is a CNAME to, written through `dns_provider` (DNS host without an API). Providers: duckdns, cloudflare, desec, gandi, ovh, porkbun, digitalocean, hetzner, route53, dynu, linode, vultr, rfc2136. |
| `POST` | `/api/webproxy/domains/test` | Same body: creates and removes a test TXT record with the provider. |
| `DELETE` | `/api/webproxy/domains/{name}` | Refused while an address uses it. |
| `POST` | `/api/webproxy/hosts` | Add (`id` empty) or update a web address: `{fqdn, aliases, target: {kind: "app"\|"service"\|"instance"\|"portal"\|"url", ref, scheme, addr, port}, group, block_reputation, options: {max_body_mb, timeout_s, hsts, disable_websocket, disable_chunked, force_http11, headers: [{name, value, secret, value_set}]}, enabled}`. New addresses default to group `home`. `headers`: sent to the app, replacing the proxy's own of the same name; values may use `$host`, `$http_host`, `$remote_addr`, `$remote_port`, `$proxy_add_x_forwarded_for`, `$scheme`, `$request_uri`, `$uri`, `$server_port`, `$server_name`, `$ssl_server_name`, `$http_<header>` and `$znas_user` (signed-in proxy user, never a visitor-supplied name). Secret values are returned empty with `value_set: true`; sending one back that way keeps the stored value. |
| `DELETE` | `/api/webproxy/hosts/{id}` | |
| `GET` | `/api/webproxy/targets` | What an address can go to: discovered services, running VMs/containers, the portal. |
| `POST` | `/api/webproxy/targets/test` | `{scheme, addr, port, skip_verify}` → `{ok, status, title, ms}`. An https certificate the proxy would refuse (not publicly signed, wrong name, expired) gives `{ok:false, cert_untrusted:true, error, status, title}`; status/title come from a second try without the check. |
| `POST` | `/api/webproxy/groups` | Add/update an access group: `{id, name, entries: [{action: "allow"\|"auth"\|"form"\|"deny", kind: "ip"\|"subnet"\|"country"\|"lan"\|"fwgroup", value, label}]}`. Entries are read in order and the **first match decides**: `allow` lets in, `auth` asks for a proxy user with the browser's Basic Auth prompt, `form` shows a login page (session cookie for 7 days, optional 2FA), `deny` refuses; no match is refused. At least one `allow`, `auth` or `form`; a group uses `auth` or `form`, not both; at most 64 entries. Built-ins `home` and `all` cannot be changed. Older `{allow, deny}` bodies are still accepted (converted: every deny first, then every allow), and a host's old `require_login` becomes a `<group>-login` copy whose allow entries are `auth`. |
| `DELETE` | `/api/webproxy/groups/{id}?move_to=home` | Addresses using it move to `move_to`. |
| `POST` | `/api/webproxy/groups/test` | `{group, ip}` → `{allowed, action, entry, reason}`: `action` is `allow`, `auth`, `form`, `deny` or `""` (nothing matched), `entry` the deciding entry's index (-1 when none). |
| `GET` | `/api/webproxy/countries` | Country list for access groups: `[["CA","Canada"], …]` (built in; no Firewall needed). |
| `GET` | `/api/webproxy/fwgroups` | Firewall host groups and auto groups usable in access groups. |
| `POST` | `/api/webproxy/users` | Add/update a proxy user (Basic Auth or Login Screen, independent of portal users): `{username, label, enabled, hosts: [address ids], password, require_2fa}` (password ≥ 12 characters, required for a new user). `require_2fa`: the Login Screen asks for an authenticator code; the user sets the app up at the next login (`totp_since` set once done). |
| `DELETE` | `/api/webproxy/users/{name}` | Also removes the user's 2FA secret and signs them out everywhere. |
| `POST` | `/api/webproxy/users/{name}/reset-2fa` | Lost phone: forget the 2FA set-up (set up again at the next login) and sign the user out everywhere. |
| `GET` | `/api/webproxy/logins?days=7&limit=200` | Login Screen sign-in attempts, newest first: `{events: [{t, h, user, ip, r, ua, cc, city, org, local}], sessions: {user: count}}`. `r`: `ok`, `bad_password`, `unknown_user`, `no_access` (right password, no right on that address), `code_asked`, `bad_2fa` (right password, wrong code: also an alert), `2fa_setup`, `code_expired`, `throttled`, `logout`. |
| `PUT` | `/api/webproxy/rights` | `{username: [address ids], …}`: the rights grid in one call. |
| `POST` | `/api/webproxy/certs/{name}/renew` | Issue or renew one certificate now. |
| `POST` | `/api/webproxy/rebuild` | Delete and re-create the proxy container from the configuration. |
| `POST` | `/api/webproxy/container/{action}` | `stop`, `start` or `restart` the proxy container (job). A stop is kept: the watchdog, configuration changes and host reboots leave the proxy stopped until `start` or `restart`. |
| `GET` | `/api/webproxy/listen` | Listening section: `{addresses: [{ip, device, name, kind}], interfaces: [{id, name, device, kind, address}], firewall, primary_ip, direct_ip, ips, ifaces, https_port, http_port, portal_port}`. |
| `GET` | `/api/webproxy/local-dns` | Local DNS section: `{available, reason, interfaces: [{id, name, device, ips, selected, ip}], names, direct_ip}`. `available` is false (with `reason`) without the Firewall feature or when its DNS server answers on no network. |
| `POST` | `/api/webproxy/update` | Update nginx and the container's other packages now and reload nginx (job). The same runs nightly between 03:00 and 06:00 unless `settings.no_auto_update` is set (`PUT /api/webproxy/settings {"auto_update": false}`). Result in `state.updated_at` / `update_summary` / `update_error`; `container.nginx_package` is the Debian package version. |
| `GET` | `/api/webproxy/report/summary?range=24h\|7d\|30d\|90d&host=` | Totals, chart series (every hour/day of the range) and top lists: `country`, `city`, `geo`, `asn`, `device`, `software`, `user`, `path`, `ip`, `decision`, `net`. |
| `GET` | `/api/webproxy/report/visits?range&host&q&hide_local=1&proto&offset&limit` | Visits (one visitor address + software, 30-minute gap), going-on ones first. `proto=https`: visits with HTTPS requests; `proto=http`: visits with plain-HTTP (port 80) requests; empty: all. Each visit has `http`, its plain-HTTP request count. |
| `GET` | `/api/webproxy/report/requests?ip&from&to` | Requests of one address in a window (RFC 3339), newest first, at most 500. |
| `GET` | `/api/webproxy/report/live?since=<unix ms>&host&hide_local=1&proto` | Newest requests after `since` (the Live tab polls it), filtered like the visits. A request without `tls` came over plain HTTP. |
| `GET` | `/api/webproxy/report/export?range&host&q&hide_local` | Visits as CSV. |
| `GET` / `POST` | `/api/webproxy/bans` | Active blocks / block `{ip, reason}` by hand (home addresses refused). `GET ?ended=N` (N ≤ 30 days) returns `{active, ended}`: also the blocks that ended in the last N days. |
| `DELETE` | `/api/webproxy/bans/{ip}` | Lift a block. |
| `GET` / `PUT` | `/api/webproxy/labels` | Known visitors: `{key: ip or cidr, label}` (empty label deletes). |

### Portal certificate from a Web Proxy (Let's Encrypt)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/certs/acme-options` | Names this portal can get: `<hostname>.<domain>` for each domain of this server's Web Proxy and of every InterLink peer whose Web Proxy is enabled: `{options: [{fqdn, domain, challenge, provider, via, via_name, in_use}], current, hostname, port, unreachable}`. `via` is `""` (this server) or the link ID. Admin. |
| `POST` | `/api/certs/acme-use` | `{fqdn, via}` → job: request the certificate (locally, or through the peer), then switch the portal to it without a restart, only once received. Every InterLink peer is told the new fingerprint first. Renewals are taken automatically (hourly check; from the peer for `via` ≠ `""`). Admin. |
| `DELETE` | `/api/webproxy/portal-certs/{fqdn}` | On the issuing server: stop renewing a portal certificate (refused while this server's own portal uses it). |

Server-to-server, HMAC with the link's shared secret (`wpportal|<action>|<subject>|<ts>|<nonce>`): `POST /api/interlink/wp-portal/options`, `/request` (only `<caller's hostname>.<domain>`), `/fetch` (only the caller's own certificate), and `POST /api/interlink/tls-announce {fingerprint}`: the peer now presents that certificate; its previous fingerprints stay accepted (`tls_fingerprint_alt`).

### Prerequisites & Binary Updates

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/prereqs` | Check required package install status |
| `POST` | `/api/prereqs/install-service` | **[admin]** Register and enable the systemd service |
| `GET` | `/api/updates/check` | **[admin]** Check for available apt updates |
| `GET` | `/api/binary-update/check` | **[admin]** Check for a new binary release on GitHub |

### WebSocket endpoints

| Path | Description |
|---|---|
| `GET /ws/prereqs-install` | **[admin]** Stream `apt-get install` output |
| `GET /ws/updates-apply` | **[admin]** Stream `apt-get upgrade` output |
| `GET /ws/binary-update-apply` | **[admin]** Stream in-place binary self-update |
| `GET /ws/terminal` | **[admin]** Interactive PTY terminal (xterm.js) |

---

## Integration API (`/api/v2.0/…`)

Read-only endpoints for use by external integrations and dashboard tools.

Authentication: session cookie **or** `Authorization: Bearer <api-key>`.

### System

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/system/info` | `{"loadavg":[1m,5m,15m], "uptime_seconds":N}` |
| `GET` | `/api/v2.0/system/version` | Version string, e.g. `"ZFS-NAS-3.2.0"` |

### Pool & Datasets

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/pool` | Array of pools with `name`, `healthy`, `status`, `size`, `allocated`, `free` |
| `GET` | `/api/v2.0/pool/dataset` | All datasets with `pool`, `name`, `used.parsed`, `available.parsed`, `quota.parsed`, `compression`, `mountpoint` |
| `GET` | `/api/v2.0/pool/snapshottask` | Snapshot policies with schedule and retention info |

### Snapshots

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/snapshot` | All snapshots with `id`, `dataset`, `snapshot_name`, `properties.used`, `properties.creation` |

### Disks

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/disk` | Physical disks with `name`, `serial`, `model`, `size`, `type`, `rotational`, `temperature`, `in_use` |

### Shares

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/sharing/smb` | SMB shares with `id`, `name`, `path`, `ro`, `browsable`, `guestok`, `timemachine` |
| `GET` | `/api/v2.0/sharing/nfs` | NFS exports with `id`, `paths`, `hosts`, `ro`, `maproot_squash` |

### Services

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/service` | `[{service:"cifs",state:"RUNNING"},{service:"nfs",state:"STOPPED"}]` |

### Alerts

| Method | Path | Returns |
|---|---|---|
| `GET` | `/api/v2.0/alert/list` | Empty array (no persistent alert log) |

### homepage.dev widget

This API is compatible with the **TrueNAS** widget on [homepage.dev](https://gethomepage.dev/widgets/services/truenas/). Add the following to your `services.yaml`:

```yaml
- My NAS:
    href: https://192.168.1.10:8443
    widget:
      type: truenas
      url: https://192.168.1.10:8443
      key: <your-api-key>
      version: 1        # required — forces HTTP REST mode
      enablePools: true
```

> `version: 1` is required. The WebSocket transport (v2 default) is not implemented.

### Web Proxy login page (called by nginx only)

`/wpauth/check`, `/wpauth/login`, `/wpauth/2fa`, `/wpauth/logout`, `/wpauth/qr.js` serve the Login Screen of access groups. nginx in the proxy container reaches them as `/__auth/*` on each address. They answer only requests from the proxy container's address carrying the shared key (`config/webproxy/auth.key`); anything else gets `404`. Sessions are kept hashed in `config/webproxy/sessions.json` (not in configuration backups); sign-in attempts in `<stats>/webproxy/logins/<day>.jsonl` (same retention as the access logs).
