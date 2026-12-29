# CE Panel v1.1

Modern hosting control panel by **codEEnum**. Own code, AGPL-3.0.
Single Go binary, zero dependencies, built for hard limits:
**1 CPU, panel ≤150MB RAM, whole server 1GB maximum — panel, web, database, mail and DNS together, never exceed**.

![CE Panel](web/logo.webp)

## Features (v1.1)

- **Websites, real**: creating a site writes an Nginx vhost and a per-site
  PHP-FPM pool (`pm = ondemand`, so idle sites use no worker RAM), validates
  with `nginx -t`, reloads Nginx, and rolls back to the previous config if
  validation fails.
- **Databases, real**: MariaDB database + user creation/removal via the agent.
- **Let's Encrypt, real**: certificates via certbot; `certbot.timer` handles
  renewal. DNS must point at the server and port 80 must be reachable
  (HTTP-01 challenge) before requesting a certificate.
- **File manager**: browse/edit under `/var/www` (`CE_WWW_DIR`), path
  traversal blocked.
- **Services**: status and start/stop/restart of Nginx, PHP-FPM, MariaDB and
  friends, through the agent. Mail/DNS units (postfix/dovecot/bind9) are
  shown as `not live (not provisioned)` with no actions.
- **Dashboard**: CPU / RAM / disk / load / uptime / panel RSS.
- **Email accounts and DNS records**: not live today; the UI shows a
  not-live banner with Add disabled, and the API blocks every method
  (`/api/emails` and `/api/dns` return 501 for GET/POST/DELETE until
  real provisioning exists; legacy records are never listed, and any
  legacy email password is stripped from the store on load).
  There is no mail server or authoritative DNS server yet — do not
  point MX/NS records at CE Panel expecting it to answer. Planned basic
  phase: Cloudflare API DNS mode first (zero extra RAM; own authoritative
  DNS later as an option) and light mail with IMAP + POP3, webmail later,
  light antispam, no ClamAV in the 1GB profile, sending via a relay
  (provider/cost chosen by the operator before install).
- **First-run setup + login**: no default password. You choose the admin username
  (1-64 characters: letters, digits, dot, underscore or hyphen) and set
  a 12+ character password in the setup screen on the server
  (`GET/POST /api/setup`, 409 once an admin exists). Passwords are hashed
  with PBKDF2-HMAC-SHA256, 600,000 iterations, per-password salt,
  constant-time compare; older hashes are transparently rehashed on
  login. Login throttling locks an IP+username for 5 minutes after
  5 failures in 15 minutes (HTTP 429). HttpOnly, SameSite=Strict session
  cookie, audit log.
- **Settings**: panel name/port. Audit log page.

## Architecture

One binary, two processes, split by privilege:

```
browser ──HTTP──> panel  (cepanel user, CE_BIND:12321, MemoryMax 150M)
                     │  typed actions only, JSON over Unix socket
                     ▼
                  agent  (root, /run/ce-panel/agent.sock, MemoryMax 64M)
                     │
                     ▼
        Nginx · PHP-FPM pools · MariaDB · certbot · systemctl
```

- `ce-panel` — the panel. Unprivileged (`cepanel` system user,
  `ProtectSystem=strict`, `NoNewPrivileges=true`), JSON store in
  `CE_DATA_DIR/store.json` (0600). It never runs shell commands.
- `ce-panel agent` — the root agent. Listens on the Unix socket
  `CE_AGENT_SOCKET` (default `/run/ce-panel/agent.sock`), performs the
  privileged work: vhost/pool files, `nginx -t` + reload, MariaDB
  database/user, certbot, service control.
- `/var/www` (`CE_WWW_DIR`) is `cepanel:www-data`, mode `2775`: the file
  manager writes, Nginx/PHP read.

## Security model

- **Typed actions, no shell**: the panel sends the agent structured,
  allow-listed operations (create website, create database, issue
  certificate, restart service, …) with validated fields. There is no
  "run this command" action and no shell string is ever built from user
  input; the agent invokes fixed binaries with fixed argument shapes.
- **Socket is the trust boundary**: `/run/ce-panel` is `root:cepanel` 0750
  and the socket file is `root:cepanel` 0660 (the agent unit runs
  `User=root` with `Group=cepanel`, which is what gives the socket that
  group). Only the panel user can connect; other local users cannot.
- **Config changes are validated and reversible**: new Nginx config is
  checked with `nginx -t` before reload; on failure the previous config is
  restored and Nginx keeps serving the old one.
- **Panel stays unprivileged**: a panel compromise does not give root; it
  gives only the typed actions the agent exposes.
- **Plain HTTP login — loopback/Tailscale binds only**: `CE_BIND`
  defaults to `127.0.0.1`. Only loopback, `localhost`, Tailscale/CGNAT
  (`100.64.0.0/10`) or Tailscale IPv6 (`fd7a:115c:a1e0::/48`) are
  accepted; private LAN, link-local, `0.0.0.0`, `::`, public IPs and
  hostnames are refused. Reach it through an SSH tunnel or Tailscale;
  for public access put a TLS reverse proxy on loopback. There is no
  built-in TLS for the panel yet.
- **Body/record limits**: JSON bodies are capped (16KB auth/setup/
  settings, 64KB ordinary API, 1MB file-write; oversized → 413),
  uploads stay 32MB, agent socket messages 1MB, and record creation
  caps at 200 websites / 200 databases.
- **Timeouts**: HTTP server read/write/idle timeouts and per-command agent
  exec timeouts, so a hung stack command cannot wedge the panel/agent.
- **No default password, none in chat/env**: choose the admin username and set its password in
  first-run setup on the server. The optional `CE_ADMIN_PASSWORD` install
  path is wiped from disk by the installer after first run; only the hash
  is stored. Updates back up `store.json` first and restore it if the
  admin would be lost.

## Install (Ubuntu 22.04/24.04/26.04 VPS)

Build, then run the installer as root on the target server:

```bash
go build -o ce-panel .

# Panel + agent only (fast; use this for panel updates):
sudo ./install.sh

# Panel + agent + hosting stack (Nginx, PHP-FPM, php-mysql, MariaDB, certbot):
CE_INSTALL_STACK=1 sudo -E ./install.sh

# Optional: bind a Tailscale IP instead of localhost:
CE_BIND=100.x.x.x sudo -E ./install.sh
```

Then tunnel in and open the panel:

```bash
ssh -L 12321:127.0.0.1:12321 user@host
# open http://localhost:12321 — first run: choose the admin username and set its password (12+)
```

What the installer does:

- Creates the `cepanel` group/user, `/opt/ce-panel/data` (0700, owned by
  `cepanel`), `/var/www` (`cepanel:www-data` 2775, default index page if
  empty), and two systemd units: `ce-panel.service`
  (`MemoryMax=150M`, `CPUQuota=100%`, after/wants the agent) and
  `ce-panel-agent.service` (`User=root`, `Group=cepanel`,
  `MemoryMax=64M`, `CPUQuota=100%`, `RuntimeDirectory=ce-panel` 0750,
  `PrivateTmp=true`; `NoNewPrivileges=false`/`ProtectSystem=false` because
  the agent must run `systemctl` and write stack config).
- With `CE_INSTALL_STACK=1`: `apt-get install --no-install-recommends
  nginx php-fpm php-mysql mariadb-server certbot` (non-interactive).
  Default is off so panel-only updates stay fast; the installer prints the
  hint when the stack is missing.
- Low-memory tuning whenever the stack is present (guarded, idempotent,
  originals backed up once as `*.ce-panel.bak`, services restarted only
  when their config actually changed):
  - Nginx: `worker_processes 1;`, `worker_connections 256;`
  - MariaDB: `/etc/mysql/mariadb.conf.d/99-ce-panel.cnf` with
    `innodb_buffer_pool_size = 128M`, `max_connections = 30`,
    `performance_schema = OFF`
  - PHP-FPM: no global `pm` tuning — per-site `ondemand` pools are the
    tuning; idle sites hold no workers.
  - Enables/starts Nginx, the detected `php*-fpm` unit and MariaDB, and
    enables `certbot.timer` for renewal when present.
- Update safety: existing `store.json` is backed up before anything
  changes, the env password (if given) is wiped after first run, and if an
  update ever lost the existing admin the backup is restored and
  the installer fails loudly instead of resetting setup.
- Prints the panel URL/bind, agent socket, stack status and next steps.

## 1GB RAM budget

Caps are enforced by systemd where shown; stack figures are the tuned
targets/typical use on a small site, not guarantees under load.

| Component | Budget | Notes |
| --- | ---: | --- |
| OS + systemd + SSH | ~250MB | Ubuntu base |
| CE Panel | ≤150MB cap | typical RSS ~7–11MB |
| CE Panel agent | ≤64MB cap | idle most of the time |
| Nginx | ~40MB | 1 worker, 256 connections |
| PHP-FPM | ~150MB | ondemand pools; idle sites = 0 workers |
| MariaDB | ~300MB | 128M buffer pool, 30 connections, no performance schema |
| Headroom / page cache | ~70MB | |
| **Total** | **~1024MB** | 1 CPU shared by all of the above |

## Environment variables

| Variable | Default | Used by |
| --- | --- | --- |
| `CE_BIND` | `127.0.0.1` | panel bind address (installer + panel); loopback/Tailscale only, LAN/public/`0.0.0.0` refused |
| `CE_PORT` | `12321` | initial panel port; seeds stored Settings `panel_port` on first run, stored port wins on restart |
| `CE_DATA_DIR` | `data` (`/opt/ce-panel/data` installed) | panel store |
| `CE_ADMIN_PASSWORD` | unset | optional first-run password, 12+ chars; installer wipes it from disk after first run. Prefer first-run setup. |
| `CE_AGENT_SOCKET` | `/run/ce-panel/agent.sock` | panel ↔ agent Unix socket |
| `CE_WWW_DIR` | `/var/www` | web root for sites + file manager |
| `CE_INSTALL_STACK` | `0` | installer only: `1` installs Nginx/PHP-FPM/MariaDB/certbot |

## Run locally (development)

```bash
export PATH=$HOME/workspace/tools/go/bin:$PATH   # if Go is not installed system-wide
go build -o ce-panel .
./ce-panel            # panel on http://localhost:12321
./ce-panel agent      # root agent (needs root + the stack for real actions)
```

Without the agent/stack, the dashboard, records and settings still work;
website/database/SSL/service actions need the agent running against a real
Nginx/PHP-FPM/MariaDB/certbot install. With no agent socket those actions
are dry-run only: website/database records are saved as
`pending (dry-run)` (never `active`), website SSL stays `No`/`false`
until a certificate is really issued, and no database password is shown
for a database that was not created.

## API

All `/api/*` routes except setup/login require the session cookie.
Mutating `/api/*` requests may send an `Idempotency-Key` header
(contract v0.3.1): scope is (user, method, concrete path, key),
same body replays the first result (any `password` field omitted),
different body is 409, entries expire after 24h (in-memory; a
restart clears them). Username is capped at 64 and password at 256
characters on setup/login; audit entries are sanitised and truncated.

| Route | Methods | Purpose |
| --- | --- | --- |
| `/api/setup` | GET, POST | first-run admin username/password setup (409 once set) |
| `/api/login` | POST | login |
| `/api/logout` | POST | logout |
| `/api/stats` | GET | CPU / RAM / disk / load / uptime / panel RSS |
| `/api/websites` | GET, POST, DELETE | sites; create/delete drives Nginx vhost + PHP-FPM pool via the agent |
| `/api/websites/ssl` | POST | issue Let's Encrypt certificate for a site via the agent |
| `/api/files/read`, `/api/files/write`, `/api/files/mkdir`, `/api/files/rename`, `/api/files/upload` | GET/POST | file manager edit/create/rename/upload under `CE_WWW_DIR` |
| `/api/databases` | GET, POST, DELETE | MariaDB databases/users via the agent |
| `/api/emails` | GET, POST, DELETE | all blocked 501 (not live, no mailbox created, legacy records never listed) |
| `/api/dns` | GET, POST, DELETE | all blocked 501 (not live, no record published, legacy records never listed) |
| `/api/files` | GET, POST | file manager under `CE_WWW_DIR` |
| `/api/services` | GET, POST | service status; start/stop/restart via the agent |
| `/api/settings` | GET, POST | panel name/port |
| `/api/audit` | GET | audit log |

## Limits and untested notes

- Not yet tested end-to-end on a fresh 1GB VPS; test the stack install,
  first site, database and certificate on a throwaway server before
  trusting it with production sites.
- Email/DNS are blocked today (no mail/DNS server, all methods 501); Cloudflare DNS
  mode and light IMAP+POP3 relay mail are planned basic-phase work.
  Panel has no built-in
  TLS — tunnel, loopback or Tailscale bind only.
- Password hashing is PBKDF2-HMAC-SHA256 at 600,000 iterations with login
  throttling. CSRF tokens and 2FA are still TODO before any wider than
  loopback/Tailscale exposure. Single admin with a chosen username, no multi-user yet.
- JSON file store (zero dependencies, offline-friendly); SQLite migration
  is a later step if record counts grow.
- PHP version is whatever the distro `php-fpm` package provides; one
  version per server. MariaDB tuning assumes small sites — raise
  `innodb_buffer_pool_size`/`max_connections` in `99-ce-panel.cnf` if the
  server grows beyond 1GB.

## Licence

AGPL-3.0 — see `LICENSE`. Copyright (C) 2026 **codEEnum** / Anam Haq — see `NOTICE`.
