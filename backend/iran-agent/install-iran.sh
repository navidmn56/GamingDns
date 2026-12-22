#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_SRC="${SCRIPT_DIR}/iran_dns_agent.py"

FOREIGN_IP=""
API_SECRET=""
PUBLIC_IP=""
LISTEN_PORT="9853"
IPSET_NAME="dns_users"
MAX_IPS="2"

usage() {
  cat <<EOF
Usage: sudo bash install-iran.sh [options]
  --foreign-ip <IP[,IP2]>   Main foreign 3X-UI server IPv4 allowed to call this agent
  --secret <HEX>            Shared HMAC secret (auto-generated if omitted)
  --port <PORT>             Agent TCP listen port (default: 9853)
  --ipset <NAME>            ipset name (default: dns_users)
  --max-ips <N>             Default max active IPs per subscription (default: 2)
  --public-ip <IP>          This server's public IPv4 (auto-detected if omitted)
  -h, --help                Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --foreign-ip) FOREIGN_IP="${2:-}"; shift 2 ;;
    --secret)     API_SECRET="${2:-}"; shift 2 ;;
    --port)       LISTEN_PORT="${2:-}"; shift 2 ;;
    --ipset)      IPSET_NAME="${2:-}"; shift 2 ;;
    --max-ips)    MAX_IPS="${2:-}"; shift 2 ;;
    --public-ip)  PUBLIC_IP="${2:-}"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Please run as root (sudo bash install-iran.sh)." >&2
  exit 1
fi

for bin in python3 ipset iptables systemctl; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    echo "ERROR: Required command '${bin}' not found." >&2
    exit 1
  fi
done

if [[ ! -f "${AGENT_SRC}" ]]; then
  echo "ERROR: ${AGENT_SRC} not found beside install-iran.sh." >&2
  exit 1
fi

if [[ -z "${FOREIGN_IP}" ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Enter your main Foreign 3X-UI Server IPv4: " FOREIGN_IP
  fi
fi

FOREIGN_IP="$(echo "${FOREIGN_IP}" | tr -d '[:space:]')"
if [[ -z "${FOREIGN_IP}" ]]; then
  echo "ERROR: --foreign-ip is required so iptables can restrict TCP ${LISTEN_PORT} safely." >&2
  exit 1
fi

if [[ -z "${API_SECRET}" ]]; then
  API_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
fi

if [[ "${#API_SECRET}" -lt 16 ]]; then
  echo "ERROR: --secret must be at least 16 characters." >&2
  exit 1
fi

# Detect this server's public IPv4 live (nothing is hardcoded in the repo).
detect_public_ip() {
  local ip=""
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')" || true
  if python3 -c "import ipaddress,sys; a=ipaddress.IPv4Address(sys.argv[1]); sys.exit(0 if a.is_global else 1)" "${ip}" 2>/dev/null; then
    echo "${ip}"; return
  fi
  for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(python3 -c "import urllib.request,sys; print(urllib.request.urlopen(sys.argv[1], timeout=5).read().decode().strip())" "${url}" 2>/dev/null)" || true
    if python3 -c "import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])" "${ip}" 2>/dev/null; then
      echo "${ip}"; return
    fi
  done
}

if [[ -z "${PUBLIC_IP}" ]]; then
  PUBLIC_IP="$(detect_public_ip || true)"
fi
if [[ -z "${PUBLIC_IP}" ]]; then
  echo "ERROR: Could not detect this server's public IPv4. Pass --public-ip <IP>." >&2
  exit 1
fi
echo "WARNING: install-iran.sh is legacy plaintext HTTP mode. Prefer unified install.sh (HTTPS + TLS pinning + DROP firewall)." >&2
echo "Detected public IPv4: ${PUBLIC_IP}"

# Validate foreign IP(s)
IFS=',' read -ra FOREIGN_IP_LIST <<< "${FOREIGN_IP}"
for ip in "${FOREIGN_IP_LIST[@]}"; do
  python3 -c "import ipaddress, sys; ipaddress.IPv4Address(sys.argv[1])" "${ip}" || {
    echo "ERROR: Invalid IPv4 in --foreign-ip: ${ip}" >&2
    exit 1
  }
done

echo "[1/5] Ensuring ipset '${IPSET_NAME}' exists..."
ipset create "${IPSET_NAME}" hash:ip -exist

echo "[2/5] Installing agent to /opt/gaming-dns-agent/..."
install -d -m 0755 /opt/gaming-dns-agent /etc/gaming-dns-agent /var/lib/gaming-dns-agent
install -m 0755 "${AGENT_SRC}" /opt/gaming-dns-agent/iran_dns_agent.py

cat > /etc/gaming-dns-agent/config.env <<EOF
LISTEN_HOST=0.0.0.0
LISTEN_PORT=${LISTEN_PORT}
API_SECRET=${API_SECRET}
ALLOWED_FOREIGN_IPS=${FOREIGN_IP}
IPSET_NAME=${IPSET_NAME}
IPSET_TTL_SECONDS=86400
DB_PATH=/var/lib/gaming-dns-agent/state.db
MAX_IPS_PER_SUB=${MAX_IPS}
PERSIST_IPSET_FILE=/etc/iptables/ipsets
BLOCKED_IPS=
DRY_RUN_IPSET=0
EOF
chmod 0600 /etc/gaming-dns-agent/config.env

echo "[3/5] Configuring isolated iptables chain GAMING_DNS_API on TCP ${LISTEN_PORT}..."
iptables -N GAMING_DNS_API 2>/dev/null || true
iptables -F GAMING_DNS_API
iptables -A GAMING_DNS_API -s 127.0.0.1 -j ACCEPT
for ip in "${FOREIGN_IP_LIST[@]}"; do
  iptables -A GAMING_DNS_API -s "${ip}" -j ACCEPT
done
iptables -A GAMING_DNS_API -j DROP

while iptables -C INPUT -p tcp --dport "${LISTEN_PORT}" -j GAMING_DNS_API 2>/dev/null; do
  iptables -D INPUT -p tcp --dport "${LISTEN_PORT}" -j GAMING_DNS_API
done
iptables -I INPUT 1 -p tcp --dport "${LISTEN_PORT}" -j GAMING_DNS_API

if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save || true
fi
if [[ -d /etc/iptables ]]; then
  ipset save > /etc/iptables/ipsets || true
fi

echo "[4/5] Installing systemd service gaming-dns-iran.service..."
cat > /etc/systemd/system/gaming-dns-iran.service <<EOF
[Unit]
Description=Gaming DNS Iran ipset Agent
After=network-online.target netfilter-persistent.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/gaming-dns-agent/iran_dns_agent.py --config /etc/gaming-dns-agent/config.env
Restart=always
RestartSec=3
RestartPreventExitStatus=2 98
NoNewPrivileges=false
ProtectSystem=full
ReadWritePaths=/var/lib/gaming-dns-agent /etc/iptables

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now gaming-dns-iran.service
systemctl restart gaming-dns-iran.service

echo "[5/5] Verifying local health endpoint..."
sleep 1
python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:${LISTEN_PORT}/health', timeout=5).read().decode())"

PAIR_CODE="$(python3 -c "import base64,json,sys; print(base64.urlsafe_b64encode(json.dumps({'u': 'http://%s:%s' % (sys.argv[1], sys.argv[2]), 's': sys.argv[3]}, separators=(',', ':')).encode()).decode())" "${PUBLIC_IP}" "${LISTEN_PORT}" "${API_SECRET}")"

cat <<EOF

====================================================================
Iran Gaming DNS Agent installed and running on TCP ${LISTEN_PORT}!
Public IP (DNS server): ${PUBLIC_IP}
Allowed caller IP(s):   ${FOREIGN_IP}
ipset name:             ${IPSET_NAME}

On your FOREIGN (3X-UI) server run this single command
(the pairing code contains the secret - keep it private, never commit it):

  sudo bash install-foreign.sh --pair ${PAIR_CODE}
====================================================================
EOF
