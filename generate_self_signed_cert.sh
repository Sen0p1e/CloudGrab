#!/usr/bin/env bash
# Generate a self-signed HTTPS certificate for CloudGrab on the production host.
#
#   sudo bash generate_self_signed_cert.sh cloudgrab.example.test 192.0.2.10
#   sudo bash generate_self_signed_cert.sh 192.0.2.10
#
# The first argument is the DNS name OR IP users open in the browser. The
# optional second argument adds an IP SAN. Existing files are backed up first.
set -euo pipefail

OUT_DIR="${CLOUDGRAB_SSL_DIR:-/etc/nginx/ssl}"
CRT="$OUT_DIR/cloudgrab.crt"
KEY="$OUT_DIR/cloudgrab.key"
BACKUP_DIR="$OUT_DIR/backup"

# A custom output directory is useful for an unprivileged generation test;
# the production /etc/nginx/ssl path always requires root.
if [ "$(id -u)" -ne 0 ] && [ "$OUT_DIR" = "/etc/nginx/ssl" ]; then
  echo "ERROR: run as root (sudo $0 ...)" >&2
  exit 1
fi
OWNER_ARGS=()
if [ "$(id -u)" -eq 0 ]; then
  OWNER_ARGS=(-o root -g root)
fi
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "Usage: $0 <dns-name-or-ip> [additional-ip]" >&2
  exit 2
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is not installed" >&2
  exit 1
fi

NAME="$1"
EXTRA_IP="${2:-}"

is_ip() {
  python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$1" >/dev/null 2>&1
}

SAN=""
if is_ip "$NAME"; then
  SAN="IP:$NAME"
elif [[ "$NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
  SAN="DNS:$NAME"
else
  echo "ERROR: invalid DNS name or IP: $NAME" >&2
  exit 2
fi
if [ -n "$EXTRA_IP" ]; then
  if ! is_ip "$EXTRA_IP"; then
    echo "ERROR: invalid additional IP: $EXTRA_IP" >&2
    exit 2
  fi
  SAN="$SAN,IP:$EXTRA_IP"
fi

install -d -m 0755 "$OUT_DIR"
install -d -m 0700 "$BACKUP_DIR"

if [ -e "$CRT" ] || [ -e "$KEY" ]; then
  TS="$(date +%Y%m%d_%H%M%S)"
  if [ -e "$CRT" ]; then
    cp -a "$CRT" "$BACKUP_DIR/cloudgrab_pre_https_${TS}.crt"
  fi
  if [ -e "$KEY" ]; then
    cp -a "$KEY" "$BACKUP_DIR/cloudgrab_pre_https_${TS}.key"
    chmod 0600 "$BACKUP_DIR/cloudgrab_pre_https_${TS}.key"
  fi
  echo "Existing certificate/key backed up to $BACKUP_DIR (pre_https_$TS)"
fi

TMP_CRT="$(mktemp "$OUT_DIR/.cloudgrab.XXXXXX.crt")"
TMP_KEY="$(mktemp "$OUT_DIR/.cloudgrab.XXXXXX.key")"
cleanup() {
  rm -f "$TMP_CRT" "$TMP_KEY"
}
trap cleanup EXIT
chmod 0600 "$TMP_KEY"

openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes \
  -keyout "$TMP_KEY" \
  -out "$TMP_CRT" \
  -subj "/CN=$NAME" \
  -addext "subjectAltName=$SAN" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth"

install -m 0644 "${OWNER_ARGS[@]}" "$TMP_CRT" "$CRT"
install -m 0600 "${OWNER_ARGS[@]}" "$TMP_KEY" "$KEY"

echo "Created self-signed certificate:"
echo "  certificate: $CRT"
echo "  private key: $KEY"
echo "  SAN:         $SAN"
echo
openssl x509 -in "$CRT" -noout -subject -issuer -dates -fingerprint -sha256
echo
echo "Next:"
echo "  1) configure nginx-https.conf.example with this DNS/IP"
echo "  2) nginx -t && systemctl reload nginx"
echo "  3) distribute ONLY cloudgrab.crt to domain clients as a trusted root"
echo "     (GPO: Computer Configuration → Windows Settings → Security Settings"
echo "      → Public Key Policies → Trusted Root Certification Authorities)"
echo "  4) set CLOUDGRAB_COOKIE_SECURE=1 and restart cloudgrab"
echo "Never copy cloudgrab.key to user workstations or into backups shared with users."
