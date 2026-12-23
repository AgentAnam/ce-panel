#!/usr/bin/env bash
# CE Panel v1.1 installer (Ubuntu 22.04/24.04/26.04). Run as root on the
# target VPS only. Single Go binary, two processes:
#   panel  /opt/ce-panel/ce-panel        as cepanel, CE_BIND:12321
#   agent  /opt/ce-panel/ce-panel agent  as root, Unix socket
#          /run/ce-panel/agent.sock (typed actions only, no shell)
# Admin password: by default set it yourself in the first-run setup screen
# on the server (username Agent, 12+ chars) — it never goes via env or chat.
# Optional env path still works:
#   CE_ADMIN_PASSWORD='...' sudo -E ./install.sh
# Bind address: CE_BIND, default 127.0.0.1 (localhost only). Reach it through
# an SSH/Tailscale tunnel, or set CE_BIND to a Tailscale/private IP.
# Public/all-interface CE_BIND (0.0.0.0, ::, public IP) is refused: plain HTTP.
# Hosting stack (Nginx + PHP-FPM + MariaDB + certbot) is opt-in so a
# panel-only update stays fast:
#   CE_INSTALL_STACK=1 sudo -E ./install.sh
# Without it, an already-present stack still gets the low-memory configs
# below and is enabled/started; a missing stack is left missing (hint shown).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
pw="${CE_ADMIN_PASSWORD:-}"
bind="${CE_BIND:-127.0.0.1}"
port="${CE_PORT:-12321}"
install_stack="${CE_INSTALL_STACK:-0}"
agent_socket=/run/ce-panel/agent.sock
www_dir=/var/www
if [ -n "$pw" ] && [ "${#pw}" -lt 12 ]; then
  echo "CE_ADMIN_PASSWORD is set but under 12 characters. Use 12+ or unset it and use first-run setup."
  exit 1
fi
case "$bind" in
  *[!0-9A-Za-z.:_-]*|"") echo "Bad CE_BIND: $bind"; exit 1 ;;
esac
# Refuse public/all-interface binds: login is plain HTTP, no panel TLS yet.
# Allowed: localhost, loopback, RFC1918 private, Tailscale CGNAT
# 100.64.0.0/10, link-local, IPv6 ::1 / ULA (fc00::/7) / fe80::/10.
# The panel binary enforces the same rule (validateBind in main.go).
bind_ok=0
case "$bind" in
  localhost|127.*|10.*|192.168.*|169.254.*|::1|[Ff][Ee]80:*|[Ff][CcDd]*:*) bind_ok=1 ;;
  172.*)
    _o2=$(printf %s "$bind" | cut -d. -f2)
    case "$_o2" in ''|*[!0-9]*) ;; *) [ "$_o2" -ge 16 ] && [ "$_o2" -le 31 ] && bind_ok=1 ;; esac ;;
  100.*)
    _o2=$(printf %s "$bind" | cut -d. -f2)
    case "$_o2" in ''|*[!0-9]*) ;; *) [ "$_o2" -ge 64 ] && [ "$_o2" -le 127 ] && bind_ok=1 ;; esac ;;
esac
if [ "$bind_ok" != 1 ]; then
  echo "Refusing CE_BIND=$bind: public/all-interface/hostname binds are not allowed (plain-HTTP login)."
  echo "Use 127.0.0.1 (SSH tunnel), a private LAN IP, or a Tailscale IP (100.64.0.0/10)."
  exit 1
fi
if [ "$install_stack" != 0 ] && [ "$install_stack" != 1 ]; then
  echo "NOTE: CE_INSTALL_STACK=$install_stack is not 1; treating it as off."
  install_stack=0
fi
# Group cepanel must exist before the units reference it: the agent runs as
# root with Group=cepanel, so /run/ce-panel (0750) and the socket file the
# agent chmods 0660 are both root:cepanel and the panel user (primary group
# cepanel) can traverse the directory and connect. A root:root 0660 socket
# would lock the panel out, so do not drop Group=cepanel from the agent unit.
getent group cepanel >/dev/null 2>&1 || groupadd --system cepanel
id cepanel >/dev/null 2>&1 || useradd --system --gid cepanel --home /opt/ce-panel --shell /usr/sbin/nologin cepanel
if [ "$(id -gn cepanel)" != cepanel ]; then
  usermod --gid cepanel cepanel
fi
# Update safety: back up an existing store (admin hash + panel data) before
# touching anything, and remember whether an admin already exists so the
# end of this script can verify the update preserved it. Never delete data.
store=/opt/ce-panel/data/store.json
had_admin=0
backup=""
if [ -f "$store" ] && grep -q '"user": "Agent"' "$store"; then
  had_admin=1
  backup="$store.bak-$(date +%Y%m%d%H%M%S)"
  cp -a "$store" "$backup"
  chmod 0600 "$backup"
  echo "Existing admin/data backed up to $backup"
fi

backup_once() {
  # Keep the first pre-CE-Panel original; never overwrite that backup.
  if [ -f "$1" ] && [ ! -f "$1.ce-panel.bak" ]; then
    cp -a "$1" "$1.ce-panel.bak"
    echo "Backed up $1 to $1.ce-panel.bak"
  fi
}
unit_exists() {
  systemctl list-unit-files --no-legend "$1" 2>/dev/null | grep -q "^$1"
}
enable_service() {
  # $1 = unit, $2 = 1 if its config changed (restart a running unit so the
  # low-memory settings apply; otherwise just make sure it is started).
  # A stack service failing must not take the panel down with it: warn
  # loudly, keep installing, and report the status again at the end.
  systemctl enable "$1" >/dev/null 2>&1 || echo "WARNING: could not enable $1"
  if [ "$2" = 1 ] && systemctl is-active --quiet "$1"; then
    systemctl restart "$1" || echo "WARNING: $1 failed to restart; check: journalctl -u $1"
  else
    systemctl start "$1" || echo "WARNING: $1 failed to start; check: journalctl -u $1"
  fi
}

# --- Optional hosting stack -------------------------------------------------
# Done before stopping the panel: if apt fails, the old panel keeps running.
if [ "$install_stack" = 1 ]; then
  echo "Installing hosting stack (nginx, php-fpm, php-mysql, mariadb-server, certbot)..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends nginx php-fpm php-mysql mariadb-server certbot
fi

# --- Low-memory stack configs (1 CPU / 1GB whole-server budget) -------------
# Applied whenever the stack is present, with or without CE_INSTALL_STACK,
# so a panel-only update on a stacked server keeps the tuned settings.
# Every step is guarded and idempotent; services restart only on change.
nginx_changed=0
if [ -f /etc/nginx/nginx.conf ]; then
  nginx_tmp="$(mktemp)"
  sed -E \
    -e 's/^[[:space:]]*worker_processes[[:space:]][^;]*;/worker_processes 1;/' \
    -e 's/^([[:space:]]*)worker_connections[[:space:]][^;]*;/\1worker_connections 256;/' \
    /etc/nginx/nginx.conf > "$nginx_tmp"
  if ! grep -Eq '^[[:space:]]*worker_processes[[:space:]]' "$nginx_tmp"; then
    # worker_processes is a top-level directive: prepend it.
    { echo "worker_processes 1;"; cat "$nginx_tmp"; } > "$nginx_tmp.new"
    mv "$nginx_tmp.new" "$nginx_tmp"
  fi
  if ! grep -Eq '^[[:space:]]*worker_connections[[:space:]]' "$nginx_tmp"; then
    if grep -Eq '^[[:space:]]*events[[:space:]]*\{' "$nginx_tmp"; then
      sed -E '0,/^[[:space:]]*events[[:space:]]*\{/s//events {\n    worker_connections 256;/' \
        "$nginx_tmp" > "$nginx_tmp.new"
    else
      { cat "$nginx_tmp"; printf 'events {\n    worker_connections 256;\n}\n'; } > "$nginx_tmp.new"
    fi
    mv "$nginx_tmp.new" "$nginx_tmp"
  fi
  if ! cmp -s "$nginx_tmp" /etc/nginx/nginx.conf; then
    backup_once /etc/nginx/nginx.conf
    cat "$nginx_tmp" > /etc/nginx/nginx.conf
    nginx_changed=1
    echo "Nginx tuned for low memory: worker_processes 1, worker_connections 256"
  fi
  rm -f "$nginx_tmp"
fi

mariadb_changed=0
mariadb_unit=""
if command -v mariadbd >/dev/null 2>&1 || command -v mysqld >/dev/null 2>&1 \
   || [ -d /etc/mysql/mariadb.conf.d ]; then
  install -d /etc/mysql/mariadb.conf.d
  mariadb_cnf=/etc/mysql/mariadb.conf.d/99-ce-panel.cnf
  mariadb_tmp="$(mktemp)"
  cat > "$mariadb_tmp" <<'CNF'
# CE Panel by codEEnum: low-memory MariaDB defaults for a 1GB server.
# Managed by install.sh; edit values here and re-running install.sh will
# back this file up once (99-ce-panel.cnf.ce-panel.bak) before rewriting.
[mysqld]
innodb_buffer_pool_size = 128M
max_connections = 30
performance_schema = OFF
CNF
  if ! cmp -s "$mariadb_tmp" "$mariadb_cnf" 2>/dev/null; then
    backup_once "$mariadb_cnf"
    install -m 0644 "$mariadb_tmp" "$mariadb_cnf"
    mariadb_changed=1
    echo "MariaDB tuned for low memory: $mariadb_cnf"
  fi
  rm -f "$mariadb_tmp"
  if unit_exists mariadb.service; then
    mariadb_unit=mariadb.service
  elif unit_exists mysql.service; then
    mariadb_unit=mysql.service
  fi
fi

# PHP-FPM: no global pm tuning here. The agent creates one ondemand pool per
# site, so idle sites cost no worker RAM; a global pool would defeat that.

php_units="$(systemctl list-unit-files --no-legend 'php*-fpm.service' 2>/dev/null | awk '{print $1}' || true)"
if command -v nginx >/dev/null 2>&1 && unit_exists nginx.service; then
  enable_service nginx.service "$nginx_changed"
fi
for php_unit in $php_units; do
  enable_service "$php_unit" 0
done
if [ -n "$mariadb_unit" ]; then
  enable_service "$mariadb_unit" "$mariadb_changed"
fi
if unit_exists certbot.timer; then
  systemctl enable --now certbot.timer >/dev/null 2>&1 \
    || echo "WARNING: could not enable certbot.timer (Let's Encrypt auto-renewal)"
fi

# Web root: the panel file manager (cepanel) writes, Nginx/PHP (www-data)
# read. Setgid 2775 keeps new entries group www-data. Only the directory
# itself is re-owned; existing site files are never touched recursively.
www_group=www-data
getent group www-data >/dev/null 2>&1 || www_group=cepanel
install -d -o cepanel -g "$www_group" -m 2775 "$www_dir"
if [ -z "$(ls -A "$www_dir")" ]; then
  cat > "$www_dir/index.html" <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CE Panel</title></head>
<body><h1>It works</h1><p>Default page created by CE Panel by codEEnum.
Add a website in the panel to replace it.</p></body></html>
HTML
  chown cepanel:"$www_group" "$www_dir/index.html"
  chmod 0664 "$www_dir/index.html"
fi

# Stop a running panel/agent before replacing the binary, so the update
# actually loads (systemctl enable --now does not restart a running unit).
if systemctl is-active --quiet ce-panel 2>/dev/null; then
  systemctl stop ce-panel
fi
if systemctl is-active --quiet ce-panel-agent 2>/dev/null; then
  systemctl stop ce-panel-agent
fi
# The data dir itself must be owned by the service user. Creating only the
# www/generated subdirs left /opt/ce-panel/data root-owned on 2026-12-22:
# the panel could not write store.json, the setup admin lived only in
# memory, and the next restart demanded first-run setup again.
install -d -o cepanel -g cepanel -m 0700 /opt/ce-panel/data
install -d -o cepanel -g cepanel /opt/ce-panel/data/www /opt/ce-panel/data/generated
chown -R cepanel:cepanel /opt/ce-panel/data
[ -n "$backup" ] && chown cepanel:cepanel "$backup"
install -m 0755 "$(dirname "$0")/ce-panel" /opt/ce-panel/ce-panel
install -d -m 0700 /etc/ce-panel
umask 077
printf 'CE_ADMIN_PASSWORD=%s\n' "$pw" > /etc/ce-panel/ce-panel.env
chmod 0600 /etc/ce-panel/ce-panel.env
# Root agent: the only privileged process. Group=cepanel (not root) is what
# makes the runtime dir and the 0660 socket root:cepanel; see note at top.
# NoNewPrivileges=false / ProtectSystem=false because it must run systemctl
# and write Nginx/PHP-FPM/MariaDB/certbot config; its safety comes from the
# typed-action protocol (no shell strings), not from the sandbox. The
# ExecStartPre lines re-assert dir group/mode in case systemd created the
# runtime directory before the group existed.
cat > /etc/systemd/system/ce-panel-agent.service <<UNIT
[Unit]
Description=CE Panel Agent by codEEnum
After=network.target
Before=ce-panel.service
[Service]
User=root
Group=cepanel
WorkingDirectory=/opt/ce-panel
Environment=CE_AGENT_SOCKET=$agent_socket
Environment=CE_WWW_DIR=$www_dir
ExecStartPre=/usr/bin/chgrp cepanel /run/ce-panel
ExecStartPre=/usr/bin/chmod 0750 /run/ce-panel
ExecStart=/opt/ce-panel/ce-panel agent
Restart=on-failure
RestartSec=2
RuntimeDirectory=ce-panel
RuntimeDirectoryMode=0750
MemoryMax=64M
CPUQuota=100%
NoNewPrivileges=false
ProtectSystem=false
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
# SupplementaryGroups=www-data lets the file manager edit group-writable
# files PHP created under /var/www; socket access itself needs no extra
# group (cepanel is already the panel user's primary group). Only added
# when the group exists, or systemd would refuse to start the unit.
supp_groups=""
if getent group www-data >/dev/null 2>&1; then
  supp_groups="SupplementaryGroups=www-data"
fi
cat > /etc/systemd/system/ce-panel.service <<UNIT
[Unit]
Description=CE Panel by codEEnum
After=network.target ce-panel-agent.service
Wants=ce-panel-agent.service
[Service]
User=cepanel
$supp_groups
WorkingDirectory=/opt/ce-panel
Environment=CE_BIND=$bind
Environment=CE_PORT=$port
Environment=CE_DATA_DIR=/opt/ce-panel/data
Environment=CE_AGENT_SOCKET=$agent_socket
Environment=CE_WWW_DIR=$www_dir
EnvironmentFile=/etc/ce-panel/ce-panel.env
ExecStart=/opt/ce-panel/ce-panel
Restart=on-failure
MemoryMax=150M
CPUQuota=100%
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/ce-panel/data $www_dir -/run/ce-panel
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable ce-panel-agent ce-panel
systemctl restart ce-panel-agent
for _ in $(seq 1 10); do
  [ -S "$agent_socket" ] && break
  sleep 1
done
if [ -S "$agent_socket" ]; then
  echo "Agent socket ready: $agent_socket"
else
  echo "WARNING: agent socket $agent_socket did not appear; check: journalctl -u ce-panel-agent"
  echo "The panel will still start, but website/database/SSL/service actions need the agent."
fi
systemctl restart ce-panel
# First run creates the store (and the hashed admin, if CE_ADMIN_PASSWORD
# was given). The plain password must not stay on disk: wait for the store,
# wipe the env file, and restart so the running process also drops it.
# Later starts read the hash from store.json, or wait for first-run setup.
for _ in $(seq 1 30); do
  [ -f /opt/ce-panel/data/store.json ] && break
  sleep 1
done
[ -f /opt/ce-panel/data/store.json ] || { echo "CE Panel did not create its store; check: journalctl -u ce-panel"; exit 1; }
: > /etc/ce-panel/ce-panel.env
chmod 0600 /etc/ce-panel/ce-panel.env
unset CE_ADMIN_PASSWORD pw
systemctl restart ce-panel
systemctl is-active --quiet ce-panel || { echo "CE Panel failed to restart; check: journalctl -u ce-panel"; exit 1; }
# An update must never lose the existing admin. If it somehow did, restore
# the pre-update store and fail loudly instead of silently resetting setup.
if [ "$had_admin" = 1 ] && ! grep -q '"user": "Agent"' "$store"; then
  echo "ERROR: update lost the existing admin; restoring $backup"
  systemctl stop ce-panel
  cp -a "$backup" "$store"
  chown cepanel:cepanel "$store"
  chmod 0600 "$store"
  systemctl restart ce-panel
  echo "Previous admin/data restored. Investigate before updating again."
  exit 1
fi

svc_state() {
  if systemctl is-active --quiet "$1" 2>/dev/null; then echo active; else echo inactive; fi
}
stack_parts=""
command -v nginx >/dev/null 2>&1 && stack_parts="$stack_parts nginx($(svc_state nginx.service))"
for php_unit in $php_units; do
  stack_parts="$stack_parts ${php_unit%.service}($(svc_state "$php_unit"))"
done
[ -n "$mariadb_unit" ] && stack_parts="$stack_parts ${mariadb_unit%.service}($(svc_state "$mariadb_unit"))"
command -v certbot >/dev/null 2>&1 && stack_parts="$stack_parts certbot(timer $(svc_state certbot.timer))"

echo "CE Panel v1.1 installed."
echo "Panel:  http://$bind:$port  (bind $bind, plain HTTP — tunnel/Tailscale only, do not open $port publicly)"
echo "Agent:  $agent_socket ($(svc_state ce-panel-agent.service), root, MemoryMax 64M)"
if [ -n "$stack_parts" ]; then
  echo "Stack:$stack_parts"
else
  echo "Stack:  not installed (panel-only). Websites/databases/SSL need the stack:"
  echo "        CE_INSTALL_STACK=1 sudo -E ./install.sh"
fi
if grep -q '"user": "Agent"' /opt/ce-panel/data/store.json; then
  echo "Admin password stored only as a hash. Login user: Agent"
else
  echo "First-run setup: open the panel and set the Agent password yourself (12+ characters)."
fi
echo "Next steps:"
echo "  1. Tunnel example: ssh -L $port:127.0.0.1:$port user@host, then http://localhost:$port"
echo "  2. Log in as Agent, add a website (Nginx vhost + PHP-FPM pool), then a database and Let's Encrypt SSL."
echo "  3. Point DNS at this server before requesting SSL; certbot.timer handles renewal."
