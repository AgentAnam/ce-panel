#!/usr/bin/env bash
# CE Panel installer (Ubuntu 22.04/24.04/26.04). Run as root on the target VPS only.
# Admin password: by default set it yourself in the first-run setup screen
# on the server (username Agent, 12+ chars) — it never goes via env or chat.
# Optional env path still works:
#   CE_ADMIN_PASSWORD='...' sudo -E ./install.sh
# Bind address: CE_BIND, default 127.0.0.1 (localhost only). Reach it through
# an SSH/Tailscale tunnel, or set CE_BIND to a Tailscale/private IP.
# Do not bind 0.0.0.0 / open port 12321 to the internet: v0.1 login is plain HTTP.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
pw="${CE_ADMIN_PASSWORD:-}"
bind="${CE_BIND:-127.0.0.1}"
port="${CE_PORT:-12321}"
if [ -n "$pw" ] && [ "${#pw}" -lt 12 ]; then
  echo "CE_ADMIN_PASSWORD is set but under 12 characters. Use 12+ or unset it and use first-run setup."
  exit 1
fi
case "$bind" in
  *[!0-9A-Za-z.:_-]*|"") echo "Bad CE_BIND: $bind"; exit 1 ;;
esac
if [ "$bind" = "0.0.0.0" ] || [ "$bind" = "::" ]; then
  echo "WARNING: CE_BIND=$bind exposes the plain-HTTP panel on all interfaces."
  echo "Use 127.0.0.1 (tunnel) or a Tailscale/private IP instead, unless a TLS proxy/firewall protects it."
fi
id cepanel >/dev/null 2>&1 || useradd --system --home /opt/ce-panel --shell /usr/sbin/nologin cepanel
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
# Stop a running panel before replacing its binary, so the update actually
# loads (systemctl enable --now does not restart an already-running unit).
if systemctl is-active --quiet ce-panel 2>/dev/null; then
  systemctl stop ce-panel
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
cat > /etc/systemd/system/ce-panel.service <<UNIT
[Unit]
Description=CE Panel by codEEnum
After=network.target
[Service]
User=cepanel
WorkingDirectory=/opt/ce-panel
Environment=CE_BIND=$bind
Environment=CE_PORT=$port
Environment=CE_DATA_DIR=/opt/ce-panel/data
EnvironmentFile=/etc/ce-panel/ce-panel.env
ExecStart=/opt/ce-panel/ce-panel
Restart=on-failure
MemoryMax=150M
CPUQuota=100%
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/ce-panel/data
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable ce-panel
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
echo "CE Panel installed on $bind:$port."
if grep -q '"user": "Agent"' /opt/ce-panel/data/store.json; then
  echo "Admin password stored only as a hash. Login user: Agent"
else
  echo "First-run setup: open the panel and set the Agent password yourself (12+ characters)."
fi
echo "Tunnel example: ssh -L $port:127.0.0.1:$port user@host, then http://localhost:$port"
