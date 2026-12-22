# CE Panel v0.1 (MVP)

Modern hosting control panel by **codEEnum**. Own code, AGPL-3.0.
Built for hard limits: **1 CPU, panel ≤150MB RAM, whole server 1GB**.

![CE Panel](web/logo.webp)

## Run locally
```bash
export PATH=$HOME/workspace/tools/go/bin:$PATH   # if Go is not installed system-wide
go build -o ce-panel .
./ce-panel
# open http://localhost:12321 — first run shows setup: set Agent password (username Agent) (12+) on the server, then login
```
Env: `CE_BIND` (default `127.0.0.1`, localhost only), `CE_PORT` (default 12321),
`CE_DATA_DIR` (default `data`), `CE_ADMIN_PASSWORD` (optional, first run only,
12+ characters; without it first-run setup in the UI sets the password directly
on the server — no default password either way).

## What works in v0.1
- First-run setup (`GET/POST /api/setup`, 409 once Agent exists) + login:
  salted SHA-256 hash, HttpOnly session cookie, audit log
  (TODO: bcrypt/argon2 + 2FA before public release)
- Dashboard: CPU / RAM / disk / load / uptime / panel RSS
- Websites, Databases, Email Accounts, DNS Records: CRUD records
  (Email/DNS are basic-phase records; real mail/DNS services are v1)
- File manager: safe list under `data/www`, path traversal blocked
- Services status list (nginx, php-fpm, mariadb, postfix, …)
- Settings: panel name/port. Audit log page.
- Agent stub: typed ops only, no shell strings; website create writes a
  **dry-run** Nginx vhost to `data/generated/<domain>.conf` (not applied).
  Rollback = delete the file. TODO v1: root agent over Unix socket,
  `nginx -t` validation, apply + rollback, PHP-FPM pools, MariaDB, SSL.

## Storage
JSON file store (`data/store.json`, 0600) for MVP — zero dependencies,
offline-friendly. TODO: migrate to SQLite (pure-Go driver) in v1.

## Install on Ubuntu VPS (later, with Anam approval)
```bash
go build -o ce-panel . && sudo ./install.sh
# optional: CE_BIND=100.x.x.x sudo -E ./install.sh  (Tailscale IP; default 127.0.0.1)
# optional env password instead of setup screen: CE_ADMIN_PASSWORD='...' sudo -E ./install.sh
```
Creates `cepanel` system user + systemd unit with `MemoryMax=150M`,
`CPUQuota=100%`, bound to `CE_BIND:12321` (default `127.0.0.1`). The env
password, if given, is wiped from disk after first run. Reach it through an SSH tunnel
(`ssh -L 12321:127.0.0.1:12321 user@host`); do not open 12321 publicly — v0.1
login is plain HTTP. Not deployed anywhere yet.

## Licence
AGPL-3.0 — see `LICENSE` (full text to be added before public release).
GitHub: public from day 1 (repo prepared locally; push pending Anam account).
