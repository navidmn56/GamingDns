#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
API_SRC="${SCRIPT_DIR}/foreign_dns_api.py"

IRAN_URL=""
PAIR_CODE=""
API_SECRET=""
XUI_DB="/etc/x-ui/x-ui.db"
LISTEN_HOST=""
LISTEN_PORT="8787"
MAX_IPS="2"
SSL_CERT=""
SSL_KEY=""
AUTO_XUI_SSL="0"
SERVER_IP=""

usage() {
  cat <<EOF
Usage: sudo bash install-foreign.sh [options]
  --pair <CODE>        Pairing code printed by install-iran.sh (sets URL + secret)
  --iran-url <URL>     Iran agent URL (alternative to --pair)
  --secret <HEX>       Shared HMAC secret (alternative to --pair)
  --xui-db <PATH>      Path to x-ui.db (default: /etc/x-ui/x-ui.db)
  --host <IP>          Listen host (default: 127.0.0.1, or 0.0.0.0 if SSL enabled)
  --port <PORT>        Listen port (default: 8787)
  --max-ips <N>        Max active IPs per subscription (default: 2)
  --ssl-cert <PATH>    Optional TLS certificate path (for direct HTTPS without Nginx)
  --ssl-key <PATH>     Optional TLS private key path (for direct HTTPS without Nginx)
  --auto-xui-ssl       Auto-read sub/web TLS cert paths directly from x-ui.db
  --server-ip <IP>     Optional: extra IP to treat as a VPN/server IP (own IPs are auto-detected)
  -h, --help           Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pair)       PAIR_CODE="${2:-}"; shift 2 ;;
    --iran-url)   IRAN_URL="${2:-}"; shift 2 ;;
    --secret)     API_SECRET="${2:-}"; shift 2 ;;
    --xui-db)     XUI_DB="${2:-}"; shift 2 ;;
    --host)       LISTEN_HOST="${2:-}"; shift 2 ;;
    --port)       LISTEN_PORT="${2:-}"; shift 2 ;;
    --max-ips)    MAX_IPS="${2:-}"; shift 2 ;;
    --ssl-cert)     SSL_CERT="${2:-}"; shift 2 ;;
    --ssl-key)      SSL_KEY="${2:-}"; shift 2 ;;
    --auto-xui-ssl) AUTO_XUI_SSL="1"; shift ;;
    --server-ip)    SERVER_IP="${2:-}"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash install-foreign.sh)." >&2
  exit 1
fi

for bin in python3 systemctl; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: Required command '${bin}' not found." >&2
    exit 1
  fi
done

if [[ ! -f "${API_SRC}" ]]; then
  echo "ERROR: ${API_SRC} not found beside install-foreign.sh." >&2
  exit 1
fi

if [[ -n "${PAIR_CODE}" ]]; then
  PAIR_OUT="$(python3 -c "import base64,json,sys; d=json.loads(base64.urlsafe_b64decode(sys.argv[1].encode())); print(d['u']); print(d['s'])" "${PAIR_CODE}")" || {
    echo "ERROR: Invalid --pair code." >&2
    exit 1
  }
  IRAN_URL="$(echo "${PAIR_OUT}" | sed -n '1p')"
  API_SECRET="$(echo "${PAIR_OUT}" | sed -n '2p')"
fi

if [[ -z "${IRAN_URL}" ]] && [[ -t 0 ]]; then
  read -r -p "Iran agent URL (e.g. http://<IRAN_IP>:9853): " IRAN_URL
fi
if [[ -z "${IRAN_URL}" ]]; then
  echo "ERROR: Provide --pair <CODE> (recommended) or --iran-url." >&2
  exit 1
fi

if [[ -z "${API_SECRET}" ]] && [[ -t 0 ]]; then
  read -r -p "Paste API_SECRET from your Iran server: " API_SECRET
fi

API_SECRET="$(echo "${API_SECRET}" | tr -d '[:space:]')"
if [[ "${#API_SECRET}" -lt 16 ]]; then
  echo "ERROR: --secret is required and must be at least 16 characters." >&2
  exit 1
fi

if [[ ! -f "${XUI_DB}" ]]; then
  echo "ERROR: x-ui.db not found at '${XUI_DB}'. Pass --xui-db <PATH>." >&2
  exit 1
fi

if [[ "${AUTO_XUI_SSL}" == "1" && -z "${SSL_CERT}" && -z "${SSL_KEY}" ]]; then
  SSL_PAIR="$(python3 - "${XUI_DB}" <<'PYEOF'
import os, sqlite3, sys
from pathlib import Path

db_path = Path(sys.argv[1]).resolve()
conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=5.0)
conn.execute("PRAGMA query_only = ON;")
try:
    rows = dict(conn.execute(
        "SELECT key, value FROM settings WHERE key IN ('subCertFile','subKeyFile','webCertFile','webKeyFile');"
    ).fetchall())
finally:
    conn.close()

for c_key, k_key in (("subCertFile", "subKeyFile"), ("webCertFile", "webKeyFile")):
    cert = (rows.get(c_key) or "").strip()
    key = (rows.get(k_key) or "").strip()
    if cert and key and os.path.isfile(cert) and os.path.isfile(key):
        print(cert)
        print(key)
        sys.exit(0)
sys.exit(1)
PYEOF
  )" || {
    echo "ERROR: --auto-xui-ssl could not find valid SSL cert/key paths in '${XUI_DB}'." >&2
    exit 1
  }
  SSL_CERT="$(echo "${SSL_PAIR}" | sed -n '1p')"
  SSL_KEY="$(echo "${SSL_PAIR}" | sed -n '2p')"
  echo "Detected TLS cert from x-ui.db: ${SSL_CERT}"
fi

echo "WARNING: install-foreign.sh is legacy mode. Prefer unified install.sh (HTTPS + TLS pinning + strict headers)." >&2
if [[ -n "${SSL_CERT}" || -n "${SSL_KEY}" ]]; then
  if [[ ! -f "${SSL_CERT}" || ! -f "${SSL_KEY}" ]]; then
    echo "ERROR: Both --ssl-cert and --ssl-key must exist for TLS mode." >&2
    exit 1
  fi
  if [[ -z "${LISTEN_HOST}" ]]; then
    LISTEN_HOST="0.0.0.0"
  fi
else
  if [[ -z "${LISTEN_HOST}" ]]; then
    LISTEN_HOST="127.0.0.1"
  fi
fi

echo "[1/4] Installing Foreign DNS API to /opt/gaming-dns-foreign/..."
install -d -m 0755 /opt/gaming-dns-foreign /etc/gaming-dns-foreign
install -m 0755 "${API_SRC}" /opt/gaming-dns-foreign/foreign_dns_api.py

cat > /etc/gaming-dns-foreign/config.env <<EOF
LISTEN_HOST=${LISTEN_HOST}
LISTEN_PORT=${LISTEN_PORT}
SSL_CERT_FILE=${SSL_CERT}
SSL_KEY_FILE=${SSL_KEY}
XUI_DB_PATH=${XUI_DB}
IRAN_AGENT_URL=${IRAN_URL}
API_SECRET=${API_SECRET}
DNS_PRIMARY_IP=
DNS_SECONDARY_IP=
MAX_IPS_PER_SUB=${MAX_IPS}
TRUST_PROXY_HEADERS=false
TRUSTED_PROXY_IPS=127.0.0.1,::1
TRUST_CLOUDFLARE_HEADERS=false
KNOWN_VPN_IPS=
SERVER_PUBLIC_IP=${SERVER_IP}
CORS_ALLOW_ORIGIN=
SYNC_INTERVAL_SECONDS=300
RATE_LIMIT_PER_MIN=30
EOF
chmod 0600 /etc/gaming-dns-foreign/config.env

echo "[2/4] Installing systemd service gaming-dns-foreign.service..."
cat > /etc/systemd/system/gaming-dns-foreign.service <<EOF
[Unit]
Description=Gaming DNS Foreign 3X-UI Validator API
After=network-online.target x-ui.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/gaming-dns-foreign/foreign_dns_api.py --config /etc/gaming-dns-foreign/config.env
Restart=always
RestartSec=3
RestartPreventExitStatus=2 98

[Install]
WantedBy=multi-user.target
EOF

echo "[3/4] Starting gaming-dns-foreign.service..."
systemctl daemon-reload
systemctl enable --now gaming-dns-foreign.service
systemctl restart gaming-dns-foreign.service

echo "[4/4] Checking /api/dns/health (x-ui.db + Iran agent)..."
sleep 1
SCHEME="http"
if [[ -n "${SSL_CERT}" && -n "${SSL_KEY}" ]]; then
  SCHEME="https"
fi

python3 - "${SCHEME}" "${LISTEN_PORT}" <<'PYEOF'
import ssl, sys, urllib.request
scheme, port = sys.argv[1], sys.argv[2]
ctx = ssl._create_unverified_context() if scheme == "https" else None
url = f"{scheme}://127.0.0.1:{port}/api/dns/health"
try:
    with urllib.request.urlopen(url, timeout=8, context=ctx) as resp:
        print("HEALTH:", resp.read().decode())
except urllib.error.HTTPError as exc:
    print("HEALTH_STATUS:", exc.code, exc.read().decode())
    sys.exit(1)
PYEOF

echo ""
echo "Foreign Gaming DNS API installed on ${SCHEME}://${LISTEN_HOST}:${LISTEN_PORT}"
if [[ "${LISTEN_HOST}" == "127.0.0.1" ]]; then
  echo "Next: add nginx-snippet.conf 'location /api/dns/' inside your Nginx SSL server block and reload nginx."
else
  echo "Direct TLS mode enabled: open TCP ${LISTEN_PORT} in firewall (if ufw/iptables enabled) and set apiPort: '${LISTEN_PORT}' in index.html."
fi
