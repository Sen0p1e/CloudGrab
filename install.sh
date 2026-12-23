#!/usr/bin/env bash
#
# CloudGrab installer for native Ubuntu (nginx -> gunicorn/systemd ->
# /opt/cloudgrab). Run as root:
#
#     sudo bash install.sh
#
# The script is idempotent: it can be re-run to update code/venv and will
# not overwrite an existing /etc/cloudgrab/cloudgrab.env.
#
set -euo pipefail

APP_DIR="/opt/cloudgrab"
APP_USER="cloudgrab"
SCAN_DIR="$APP_DIR/scan"
ENV_DIR="/etc/cloudgrab"
UNIT_DIR="/etc/systemd/system"
LOG_DIR="/var/log/cloudgrab"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

APP_FILES=(
  auth.py
  downloader.py
  safe_http.py
  extractor.py
  webapp.py
  avscan.py
  notify.py
  scan_watcher.py
  requirements.txt
)

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run this script as root (sudo ./install.sh)" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 not found" >&2
  exit 1
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
  echo "ERROR: python3-venv is not installed (apt-get install python3-venv)" >&2
  exit 1
fi

echo "==> user/group: $APP_USER"
if ! getent group "$APP_USER" >/dev/null 2>&1; then
  groupadd --system "$APP_USER"
fi
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system \
    --gid "$APP_USER" \
    --home-dir "$APP_DIR" \
    --no-create-home \
    --shell /usr/sbin/nologin \
    "$APP_USER"
fi

echo "==> directories"
install -d -m 0750 -o root -g "$APP_USER" "$APP_DIR"
install -d -m 0750 -o root -g "$APP_USER" "$SCAN_DIR"
install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$SCAN_DIR/pending"
install -d -m 0700 -o "$APP_USER" -g "$APP_USER" "$SCAN_DIR/staging"
# setgid + no group write: watcher (root) writes verdicts, webapp only reads.
install -d -m 2750 -o root -g "$APP_USER" "$SCAN_DIR/results"
# Private root-only copies are scanned instead of following pending paths.
install -d -m 0700 -o root -g root "$SCAN_DIR/watcher-work"
install -d -m 0750 -o root -g "$APP_USER" "$ENV_DIR"
install -d -m 0750 -o "$APP_USER" -g "$APP_USER" "$LOG_DIR"

# install -d does not always reset attributes on existing directories, so be
# explicit for idempotent re-runs.
chown root:"$APP_USER" "$APP_DIR" "$SCAN_DIR" "$SCAN_DIR/results" "$ENV_DIR"
chmod 0750 "$APP_DIR" "$SCAN_DIR" "$ENV_DIR"
chmod 2750 "$SCAN_DIR/results"
chown root:root "$SCAN_DIR/watcher-work"
chmod 0700 "$SCAN_DIR/watcher-work"
chown "$APP_USER":"$APP_USER" "$SCAN_DIR/pending" "$SCAN_DIR/staging" "$LOG_DIR"
chmod 0750 "$SCAN_DIR/pending"
chmod 0700 "$SCAN_DIR/staging"
chmod 0750 "$LOG_DIR"

echo "==> application files"
for file in "${APP_FILES[@]}"; do
  if [ ! -f "$SRC_DIR/$file" ]; then
    echo "ERROR: missing $SRC_DIR/$file" >&2
    exit 1
  fi
  install -m 0640 -o root -g "$APP_USER" "$SRC_DIR/$file" "$APP_DIR/$file"
done

echo "==> virtualenv"
if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
  # Also handles a broken/relocated venv left by an older installation.
  rm -rf "$APP_DIR/.venv"
  python3 -m venv "$APP_DIR/.venv"
fi
"$APP_DIR/.venv/bin/python" -m pip install --upgrade pip
"$APP_DIR/.venv/bin/python" -m pip install -r "$APP_DIR/requirements.txt"
chown -R root:"$APP_USER" "$APP_DIR/.venv"
# group must be able to read and execute everything in the venv
chmod -R g+rX "$APP_DIR/.venv"

echo "==> environment file"
if [ ! -f "$ENV_DIR/cloudgrab.env" ]; then
  SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  cat > "$ENV_DIR/cloudgrab.env" <<EOF
# CloudGrab runtime configuration. Keep this file private.
CLOUDGRAB_SECRET_KEY=$SECRET_KEY

# --- Active Directory authentication (mandatory) -------------------------
# There are no local accounts and no break-glass login: if AD is unreachable,
# nobody can sign in.
#
# Укажите DNS-имя или IP контроллера домена и порт LDAPS.
# Предпочтительно DNS-имя из сертификата: ldaps://dc.example.test:636
# Для LDAP + StartTLS: ldap://dc.example.test:389 и CLOUDGRAB_AD_STARTTLS=1.
CLOUDGRAB_AD_URL=
# Укажите UPN-суффикс учётных записей AD, например example.test.
CLOUDGRAB_AD_DOMAIN=
# Internal CA used to sign the DC certificate (PEM). Without this, the system
# trust store is used and login fails if the DC certificate is not trusted.
# Install the trusted CA chain provided and verified by the administrator.
CLOUDGRAB_AD_CA_CERT=/etc/cloudgrab/ad-ca-chain.crt
# При подключении по IP укажите DNS-имя из сертификата КД, если IP нет в SAN.
# CLOUDGRAB_AD_TLS_VALID_NAMES=dc.example.test
# CLOUDGRAB_AD_STARTTLS=0
# CLOUDGRAB_AD_TIMEOUT=5

# Session / login limits.
# HTTPS with the self-signed certificate is part of the production setup.
# Use 0 only for local HTTP debugging.
CLOUDGRAB_COOKIE_SECURE=1
CLOUDGRAB_SESSION_HOURS=8
CLOUDGRAB_LOGIN_MAX_FAILURES=5
CLOUDGRAB_LOGIN_WINDOW_SECONDS=300
CLOUDGRAB_LOGIN_LOCKOUT_SECONDS=900

# Forwarding headers are accepted only from these proxies (nginx on the same
# host by default). Add the nginx address/CIDR if it runs elsewhere.
CLOUDGRAB_TRUSTED_PROXIES=127.0.0.1/32,::1/128

# HTTP reliability and AV wait timeout.
CLOUDGRAB_HTTP_RETRIES=2
CLOUDGRAB_HTTP_BACKOFF=0.5
CLOUDGRAB_HTTP_MAX_REDIRECTS=20
CLOUDGRAB_AV_SCAN_TIMEOUT=120

# --- Zabbix trapper notifications (see README) ---------------------------
ZABBIX_NOTIFY=0
# Укажите IP или DNS-имя сервера Zabbix (или прокси) перед включением.
# ZABBIX_SERVER=zabbix.example.test
# ZABBIX_PORT=10051
# ZABBIX_HOST=cloudgrab
# ZABBIX_ITEM_KEY=cloudgrab.download.request
EOF
  chown root:root "$ENV_DIR/cloudgrab.env"
  chmod 0600 "$ENV_DIR/cloudgrab.env"
  echo "    created $ENV_DIR/cloudgrab.env"
else
  echo "    keeping existing $ENV_DIR/cloudgrab.env"
fi

# systemd reads cloudgrab.env as root, but ldap3 opens the CA file later as
# the cloudgrab user. Do not leave it root:root 0600.
if [ -f "$ENV_DIR/ad-ca-chain.crt" ]; then
  chown root:"$APP_USER" "$ENV_DIR/ad-ca-chain.crt"
  chmod 0640 "$ENV_DIR/ad-ca-chain.crt"
fi

# Optional host-side watcher overrides (password policy, preflight interval).
if [ ! -f "$ENV_DIR/scan-watcher.env" ]; then
  cat > "$ENV_DIR/scan-watcher.env" <<EOF
# Host-side scan_watcher.py overrides.
CLOUDGRAB_AV_ALLOW_PASSWORD_PROTECTED=1
KESL_PREFLIGHT_INTERVAL=60
# Keep below the webapp CLOUDGRAB_AV_SCAN_TIMEOUT=120.
KESL_SCAN_TIMEOUT=110
EOF
  chown root:root "$ENV_DIR/scan-watcher.env"
  chmod 0600 "$ENV_DIR/scan-watcher.env"
fi

echo "==> systemd units"
install -m 0644 "$SRC_DIR/cloudgrab.service" "$UNIT_DIR/cloudgrab.service"
install -m 0644 "$SRC_DIR/cloudgrab-scan-watcher.service" "$UNIT_DIR/cloudgrab-scan-watcher.service"
systemctl daemon-reload

echo
echo "Installed CloudGrab to $APP_DIR"
echo
echo "Next steps:"
echo "  1) review $ENV_DIR/cloudgrab.env (AD URL/CA, Zabbix, HTTPS settings)"
echo "  2) generate HTTPS certificate: sudo bash generate_self_signed_cert.sh cloudgrab.example.test"
echo "     substitute your CloudGrab address and client subnet in nginx-https.conf.example, then install the site"
echo "  3) systemctl enable --now cloudgrab cloudgrab-scan-watcher"
echo "  4) smoke-test: curl -I http://127.0.0.1:8000/login"
echo
echo "The watcher requires KESL on this host: kesl-control --app-info"
