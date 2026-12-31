#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/navidmn56/GamingDns.git"
RAW_VERSION_URL="https://raw.githubusercontent.com/navidmn56/GamingDns/main/VERSION"
SRC_DIR="/opt/gaming-dns-src"
VELORA_DIR="/etc/3x-ui/sub_templates/velora"
VELORA_HTML="${VELORA_DIR}/index.html"
BACKUP_DIR="/var/backups/gaming-dns"
LOG_DIR="/var/log/gaming-dns"
SETUP_LOG="${LOG_DIR}/setup.log"
STATE_META_DIR="/etc/gaming-dns"
INSTALLED_VER_FILE="${STATE_META_DIR}/version"
INSTALLED_REV_FILE="${STATE_META_DIR}/rev"
XUI_DB_DEFAULT="/etc/x-ui/x-ui.db"
UNINSTALLING=0

read_repo_version() {
  local repo_dir="${1:-}"
  local ver=""
  if [[ -n "${repo_dir}" && -f "${repo_dir}/VERSION" ]]; then
    ver="$(tr -d '[:space:]' < "${repo_dir}/VERSION" 2>/dev/null || true)"
  fi
  if [[ "${ver}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "${ver}"
  else
    echo "0.1.0"
  fi
}

read_repo_rev() {
  local repo_dir="${1:-}"
  if [[ -n "${repo_dir}" && -d "${repo_dir}/.git" ]] && command -v git >/dev/null 2>&1; then
    git -C "${repo_dir}" rev-parse --short HEAD 2>/dev/null || echo "local"
  else
    echo "local"
  fi
}

read_installed_version() {
  if [[ -f "${INSTALLED_VER_FILE}" ]]; then
    tr -d '[:space:]' < "${INSTALLED_VER_FILE}" 2>/dev/null || true
  fi
}

read_installed_rev() {
  if [[ -f "${INSTALLED_REV_FILE}" ]]; then
    tr -d '[:space:]' < "${INSTALLED_REV_FILE}" 2>/dev/null || true
  fi
}

fetch_remote_version() {
  local repo_dir="${1:-}"
  local remote=""
  if command -v curl >/dev/null 2>&1; then
    remote="$(curl -fsSL --max-time 3 "${RAW_VERSION_URL}" 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  if [[ "${remote}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "${remote}"
  else
    read_repo_version "${repo_dir}"
  fi
}

compare_update_state() {
  local inst_ver="$1"
  local latest_ver="$2"
  local inst_rev="$3"
  local latest_rev="$4"
  local has_role="$5"
  python3 - "${inst_ver}" "${latest_ver}" "${inst_rev}" "${latest_rev}" "${has_role}" <<'PYEOF'
import re, sys
inst_v, lat_v, inst_r, lat_r, has_role = [a.strip() for a in sys.argv[1:6]]
if has_role != "1":
    print("NOT_INSTALLED")
    sys.exit(0)
if not inst_v:
    print("LEGACY_UNVERSIONED")
    sys.exit(0)
def parse_v(v):
    return tuple(int(x) for x in v.split(".")) if re.fullmatch(r"\d+\.\d+\.\d+", v) else None
iv, lv = parse_v(inst_v), parse_v(lat_v)
if iv and lv and lv > iv:
    print("NEW_VERSION")
elif inst_r and lat_r and inst_r != "local" and lat_r != "local" and inst_r != lat_r:
    print("NEW_PATCH")
else:
    print("UP_TO_DATE")
PYEOF
}

record_installed_version() {
  local repo_dir="${1:-}"
  local ver rev
  ver="$(read_repo_version "${repo_dir}")"
  rev="$(read_repo_rev "${repo_dir}")"
  mkdir -p "${STATE_META_DIR}"
  printf '%s\n' "${ver}" > "${INSTALLED_VER_FILE}"
  printf '%s\n' "${rev}" > "${INSTALLED_REV_FILE}"
  chmod 0644 "${INSTALLED_VER_FILE}" "${INSTALLED_REV_FILE}"
  if [[ -f "${SRC_DIR}/install.sh" ]]; then
    chmod 0755 "${SRC_DIR}/install.sh" 2>/dev/null || true
    ln -sf "${SRC_DIR}/install.sh" /usr/local/bin/gaming-dns 2>/dev/null || true
  fi
}

# ANSI color palette (auto-disabled when stdout is not a TTY or NO_COLOR is set)
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_CYAN=$'\033[36m'
  C_BCYAN=$'\033[96m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_RED=$'\033[31m'
  C_MAGENTA=$'\033[35m'
else
  C_RESET="" C_BOLD="" C_DIM="" C_CYAN="" C_BCYAN="" C_GREEN="" C_YELLOW="" C_RED="" C_MAGENTA=""
fi

redact_text() {
  sed -E \
    -e 's/(--setup-(iran|foreign-sni|foreign|sni)[[:space:]]+"?)[^[:space:]"]+("?)/\1<REDACTED>\3/g' \
    -e 's/(API_SECRET|X-Signature|IRAN_TLS_FINGERPRINT|X-Gaming-Edge-Key)([[:space:]]*[:=][[:space:]]*|[[:space:]]+)"?[^[:space:]";]+"?/\1\2<REDACTED>/g'
}

log_event() {
  if [[ "${UNINSTALLING}" -eq 1 ]]; then
    return 0
  fi
  local level="$1"
  local code="$2"
  shift 2
  local msg="$*"
  local safe_msg ts
  safe_msg="$(printf '%s' "${msg}" | redact_text)"
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'unknown')"
  if mkdir -p "${LOG_DIR}" 2>/dev/null; then
    chmod 0750 "${LOG_DIR}" 2>/dev/null || true
    touch "${SETUP_LOG}" 2>/dev/null || true
    chmod 0600 "${SETUP_LOG}" 2>/dev/null || true
    printf '%s [%s] [%s] %s\n' "${ts}" "${level}" "${code}" "${safe_msg}" >> "${SETUP_LOG}" 2>/dev/null || true
  fi
}

die_code() {
  local code="$1"
  local msg="$2"
  local hint="${3:-}"
  log_event "ERROR" "${code}" "${msg}${hint:+ | Hint: ${hint}}"
  echo "" >&2
  echo "${C_RED}${C_BOLD}[ERROR ${code}]${C_RESET} ${msg}" >&2
  if [[ -n "${hint}" ]]; then
    echo "${C_YELLOW}[HINT]${C_RESET} ${hint}" >&2
  fi
  echo "${C_DIM}[LOG]  ${SETUP_LOG}  |  Details: install.sh --logs${C_RESET}" >&2
  exit 1
}

on_err_trap() {
  local ec=$?
  local line="${1:-?}"
  local cmd="${2:-?}"
  log_event "ERROR" "E_UNEXPECTED" "Exit ${ec} at line ${line}: ${cmd}"
  echo "" >&2
  echo "${C_RED}${C_BOLD}[ERROR E_UNEXPECTED]${C_RESET} Installer stopped at line ${line} (exit ${ec})." >&2
  echo "${C_DIM}[LOG] ${SETUP_LOG}  |  Run: install.sh --logs${C_RESET}" >&2
}

trap 'on_err_trap "${LINENO}" "${BASH_COMMAND}"' ERR

preflight_ports() {
  local repo_dir="$1"
  local role="$2"
  local out=""
  if [[ -f "${repo_dir}/backend/shared/diagnostics.py" ]] && command -v python3 >/dev/null 2>&1; then
    if ! out="$(python3 "${repo_dir}/backend/shared/diagnostics.py" --mode check-ports --role "${role}" 2>&1)"; then
      log_event "ERROR" "E_PORT_CONFLICT" "${out}"
      echo "${out}" >&2
      echo "  Log: ${SETUP_LOG}  |  Details: install.sh --logs" >&2
      exit 1
    fi
  fi
}

verify_service_active() {
  local svc="$1"
  sleep 1
  if ! systemctl is-active --quiet "${svc}" 2>/dev/null; then
    local jtail=""
    jtail="$(journalctl -u "${svc}.service" -n 15 --no-pager 2>/dev/null | redact_text || true)"
    echo "  --- Recent journal for ${svc} ---" >&2
    echo "${jtail}" >&2
    log_event "ERROR" "E_SERVICE_START" "Service ${svc} failed to stay active: ${jtail}"
    die_code "E_SERVICE_START" "Service '${svc}' failed to start or crashed." "Check the journal lines above or run 'install.sh --logs'."
  fi
  log_event "INFO" "SVC_OK" "Service ${svc} is active."
}

find_diagnostics_py() {
  local repo_dir="${1:-}"
  for cand in \
    "${repo_dir}/backend/shared/diagnostics.py" \
    "/opt/gaming-dns-agent/diagnostics.py" \
    "/opt/gaming-dns-foreign/diagnostics.py" \
    "/opt/gaming-dns-sni/diagnostics.py"; do
    if [[ -n "${cand}" && -f "${cand}" ]]; then
      echo "${cand}"
      return 0
    fi
  done
  return 1
}

# Resolve script directory cleanly even under `bash <(curl ...)`
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
SCRIPT_DIR=""
if [[ -n "${SCRIPT_PATH}" && -f "${SCRIPT_PATH}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
fi

ensure_repo_sources() {
  if [[ -n "${SCRIPT_DIR}" && "${SCRIPT_DIR}" != "${SRC_DIR}" && -f "${SCRIPT_DIR}/backend/shared/render_dns_configs.py" ]]; then
    echo "${SCRIPT_DIR}"
    return 0
  fi

  echo "[*] Syncing latest files from GitHub..." >&2
  if ! command -v git >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get update -qq
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git ca-certificates curl python3
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q git ca-certificates curl python3
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q git ca-certificates curl python3
    else
      echo "ERROR: git not found and unsupported package manager." >&2
      exit 1
    fi
  fi

  if [[ -d "${SRC_DIR}/.git" ]]; then
    if git -C "${SRC_DIR}" fetch --depth 1 origin main -q; then
      git -C "${SRC_DIR}" reset --hard origin/main -q
    else
      echo "  [!] Warning: failed to refresh repository cache; using existing files in ${SRC_DIR}." >&2
    fi
  else
    rm -rf "${SRC_DIR}"
    git clone --depth 1 -q "${REPO_URL}" "${SRC_DIR}"
  fi
  echo "${SRC_DIR}"
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die_code "E_ROOT" "Please run this script as root." "Run: sudo bash install.sh"
  fi
}

install_pkg() {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q "$@"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q "$@"
  else
    echo "ERROR: Unsupported package manager. Install manually: $*" >&2
    exit 1
  fi
}

validate_ipv4() {
  python3 -c "import ipaddress, sys; a=ipaddress.IPv4Address(sys.argv[1].strip()); sys.exit(0 if a.is_global else 1)" "$1" 2>/dev/null
}

detect_public_ip() {
  local ip=""
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')" || true
  if validate_ipv4 "${ip}"; then
    echo "${ip}"; return 0
  fi
  for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(python3 -c "import urllib.request,sys; print(urllib.request.urlopen(sys.argv[1], timeout=5).read().decode().strip())" "${url}" 2>/dev/null)" || true
    if validate_ipv4 "${ip}"; then
      echo "${ip}"; return 0
    fi
  done
  return 1
}

prompt_ipv4() {
  local prompt_msg="$1"
  local default_val="${2:-}"
  local val=""
  while true; do
    if [[ -n "${default_val}" ]]; then
      read -r -p "${prompt_msg} [${default_val}]: " val </dev/tty
      val="${val:-${default_val}}"
    else
      read -r -p "${prompt_msg}: " val </dev/tty
    fi
    val="$(echo "${val}" | tr -d '[:space:]')"
    if validate_ipv4 "${val}"; then
      echo "${val}"
      return 0
    fi
    echo "  [!] Invalid public IPv4 address. Try again." >&2
  done
}

make_setup_token() {
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "${7:-}" <<'PYEOF'
import base64, json, sys
payload = {
    "u": sys.argv[1],
    "s": sys.argv[2],
    "fp": sys.argv[3],
    "iran_ip": sys.argv[4],
    "foreign_ip": sys.argv[5],
    "sni_ip": sys.argv[6],
    "doh": sys.argv[7].strip(),
}
print(base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode())
PYEOF
}

parse_setup_token() {
  python3 - "$1" <<'PYEOF'
import base64, json, sys
raw = sys.argv[1].strip()
if not raw:
    sys.exit(2)
try:
    pad = "=" * ((4 - len(raw) % 4) % 4)
    data = json.loads(base64.urlsafe_b64decode((raw + pad).encode()).decode())
    if not isinstance(data, dict):
        sys.exit(2)
except Exception:
    sys.exit(2)
for key in ("u", "s", "fp", "iran_ip", "foreign_ip", "sni_ip", "doh"):
    print(str(data.get(key, "")).strip())
PYEOF
}

free_port_53_safely() {
  if ss -tulnp 2>/dev/null | grep -E ':(53)\b' | grep -qi 'systemd-resolved'; then
    echo "[*] Disabling systemd-resolved stub listener on port 53..."
    mkdir -p /etc/systemd/resolved.conf.d
    cat > /etc/systemd/resolved.conf.d/99-gaming-dns.conf <<'EOF'
[Resolve]
DNS=1.1.1.1 8.8.8.8
DNSStubListener=no
EOF
    systemctl restart systemd-resolved || true
    if [[ -L /etc/resolv.conf ]] && readlink /etc/resolv.conf | grep -q 'stub-resolv.conf'; then
      rm -f /etc/resolv.conf
      printf "nameserver 1.1.1.1\nnameserver 8.8.8.8\n" > /etc/resolv.conf
    fi
  fi
  local host_name
  host_name="$(hostname)"
  python3 - "${host_name}" <<'PYEOF'
import sys
from pathlib import Path

host = sys.argv[1].strip()
if not host:
    sys.exit(0)
p = Path("/etc/hosts")
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines() if p.is_file() else []
for line in lines:
    stripped = line.split("#", 1)[0].strip()
    if not stripped:
        continue
    parts = stripped.split()
    if len(parts) >= 2 and parts[0] == "127.0.0.1" and host in parts[1:]:
        sys.exit(0)
with p.open("a", encoding="utf-8") as fh:
    if lines and lines[-1] != "":
        fh.write("\n")
    fh.write(f"127.0.0.1 {host}\n")
PYEOF
}

write_iran_self_uninstall() {
  cat > /opt/gaming-dns-agent/self-uninstall.sh <<'EOF'
#!/usr/bin/env bash
set -u
sleep 1
systemctl stop gaming-dns-iran.service 2>/dev/null || true
systemctl disable gaming-dns-iran.service 2>/dev/null || true
rm -f /etc/systemd/system/gaming-dns-iran.service
systemctl daemon-reload 2>/dev/null || true

for proto in tcp udp; do
  while iptables -C INPUT -p "${proto}" --dport 53 -j GAMING_DNS_53 2>/dev/null; do
    iptables -D INPUT -p "${proto}" --dport 53 -j GAMING_DNS_53 2>/dev/null || true
  done
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -C INPUT -p "${proto}" --dport 53 -j DROP 2>/dev/null; do
      ip6tables -D INPUT -p "${proto}" --dport 53 -j DROP 2>/dev/null || true
    done
  fi
done
iptables -F GAMING_DNS_53 2>/dev/null || true
iptables -X GAMING_DNS_53 2>/dev/null || true
ipset destroy dns_users 2>/dev/null || true

while iptables -C INPUT -p tcp --dport 9853 -j GAMING_DNS_API 2>/dev/null; do
  iptables -D INPUT -p tcp --dport 9853 -j GAMING_DNS_API 2>/dev/null || true
done
if command -v ip6tables >/dev/null 2>&1; then
  while ip6tables -C INPUT -p tcp --dport 9853 -j DROP 2>/dev/null; do
    ip6tables -D INPUT -p tcp --dport 9853 -j DROP 2>/dev/null || true
  done
fi
iptables -F GAMING_DNS_API 2>/dev/null || true
iptables -X GAMING_DNS_API 2>/dev/null || true

if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save 2>/dev/null || true
fi
if command -v ipset >/dev/null 2>&1 && [[ -d /etc/iptables ]]; then
  ipset save > /etc/iptables/ipsets 2>/dev/null || true
fi

systemctl stop dnsdist 2>/dev/null || true
rm -f /etc/unbound/unbound.conf.d/gaming-dns.conf
rm -f /etc/systemd/resolved.conf.d/99-gaming-dns.conf
systemctl restart unbound 2>/dev/null || true
sleep 1
if [[ -f /var/backups/gaming-dns/dnsdist.conf.orig ]]; then
  cp -a /var/backups/gaming-dns/dnsdist.conf.orig /etc/dnsdist/dnsdist.conf
  if getent group _dnsdist >/dev/null 2>&1; then
    chown root:_dnsdist /etc/dnsdist/dnsdist.conf 2>/dev/null || true
    chmod 0640 /etc/dnsdist/dnsdist.conf 2>/dev/null || true
  else
    chmod 0644 /etc/dnsdist/dnsdist.conf 2>/dev/null || true
  fi
  rm -f /var/backups/gaming-dns/dnsdist.conf.orig
fi
# Prevent dnsdist crash-loop if unbound reclaimed :53 or restored config fails check
if ss -tuln 2>/dev/null | grep -qE ':53[[:space:]]'; then
  systemctl disable dnsdist 2>/dev/null || true
elif [[ -f /etc/dnsdist/dnsdist.conf ]] && (dnsdist --check-config -C /etc/dnsdist/dnsdist.conf >/dev/null 2>&1 || dnsdist --check-config >/dev/null 2>&1); then
  systemctl restart dnsdist 2>/dev/null || true
else
  systemctl disable dnsdist 2>/dev/null || true
fi
rm -f /etc/nginx/sites-enabled/gaming-dns-doh.conf /etc/nginx/sites-available/gaming-dns-doh.conf
rm -rf /etc/dnsdist/certs
rm -f /etc/dnsdist/gaming-dns-state.lua
rm -f /etc/systemd/system/dnsdist.service.d/gaming-dns.conf
rm -f /etc/letsencrypt/renewal-hooks/deploy/gaming-dns-doh-reload.sh
if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
  systemctl reload nginx 2>/dev/null || true
fi
rm -rf /opt/gaming-dns-agent /etc/gaming-dns-agent /var/lib/gaming-dns-agent /var/lib/gaming-dns-canary
rm -rf /var/backups/gaming-dns /var/log/gaming-dns /opt/gaming-dns-src /etc/gaming-dns
rm -f /usr/local/bin/gaming-dns
EOF
  chmod 0700 /opt/gaming-dns-agent/self-uninstall.sh
}

setup_iran() {
  local repo_dir="$1"
  local token="${2:-}"
  local interactive=1

  local iran_ip="" foreign_ip="" sni_ip="" api_secret="" doh_domain=""
  local listen_port="9853"
  local doh_enabled=0
  local doh_listen_port="8053"
  local doh_cert="" doh_key=""

  if [[ -n "${token}" ]]; then
    interactive=0
    local parsed
    if ! parsed="$(parse_setup_token "${token}")"; then
      die_code "E_TOKEN_INVALID" "Invalid or truncated --setup-iran token." "Copy the full quoted token printed by step [1] without missing characters."
    fi
    api_secret="$(echo "${parsed}" | sed -n '2p')"
    iran_ip="$(echo "${parsed}" | sed -n '4p')"
    foreign_ip="$(echo "${parsed}" | sed -n '5p')"
    sni_ip="$(echo "${parsed}" | sed -n '6p')"
    doh_domain="$(echo "${parsed}" | sed -n '7p' | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
    if [[ -n "${doh_domain}" ]]; then
      if python3 -c "import re,sys; sys.exit(0 if re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', sys.argv[1]) else 1)" "${doh_domain}"; then
        doh_enabled=1
      else
        echo "  [!] Invalid DoH domain in token; skipping DoH setup." >&2
        doh_domain=""
      fi
    fi
  fi

  local detected_ip=""
  detected_ip="$(detect_public_ip || true)"
  if [[ "${interactive}" -eq 1 ]]; then
    iran_ip="$(prompt_ipv4 "Iran DNS server IP" "${iran_ip:-${detected_ip}}")"
    foreign_ip="$(prompt_ipv4 "Foreign 3X-UI server IP" "${foreign_ip}")"
    sni_ip="$(prompt_ipv4 "Destination SNI proxy IP (Enter = same as Foreign for 2-server mode)" "${sni_ip:-${foreign_ip}}")"
    read -r -p "Optional DoH domain pointing to ${iran_ip} (leave blank to skip DoH): " doh_domain </dev/tty
    doh_domain="$(echo "${doh_domain}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
    if [[ -n "${doh_domain}" ]]; then
      if python3 -c "import re,sys; sys.exit(0 if re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', sys.argv[1]) else 1)" "${doh_domain}"; then
        doh_enabled=1
      else
        echo "  [!] Invalid domain format; skipping DoH setup." >&2
        doh_domain=""
      fi
    fi
  else
    iran_ip="${iran_ip:-${detected_ip}}"
    if ! validate_ipv4 "${iran_ip}" || ! validate_ipv4 "${foreign_ip}"; then
      echo "ERROR: Invalid IPs in setup token." >&2
      exit 1
    fi
    sni_ip="${sni_ip:-${foreign_ip}}"
  fi

  if [[ -z "${api_secret}" ]]; then
    api_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  fi

  log_event "INFO" "IRAN_START" "Starting Iran DNS setup (foreign=${foreign_ip}, sni=${sni_ip})"
  echo "[1/7] Checking ports & freeing port 53 safely (without touching xray/x-ui/kariz/backpack)..."
  preflight_ports "${repo_dir}" "iran"
  free_port_53_safely

  echo "[2/7] Installing required packages (unbound, dnsdist, ipset, openssl, python3)..."
  install_pkg python3 ipset iptables netfilter-persistent ipset-persistent unbound dnsdist openssl ca-certificates
  if [[ "${doh_enabled}" -eq 1 ]]; then
    echo "  -> Installing Nginx + Certbot for DoH (${doh_domain})..."
    install_pkg nginx certbot
  fi

  echo "  -> Probing DNS upstreams (DoT :853 -> alt UDP ports -> standard UDP :53)..."
  local probe_json probe_parsed dot_ok=0 upstream_mode="udp-53-fallback" forward_addrs="1.1.1.1,8.8.8.8" upstream_intercepted=0
  probe_json="$(python3 "${repo_dir}/backend/iran-agent/iran_dns_agent.py" --probe-upstreams 2>/dev/null || echo '{}')"
  probe_parsed="$(python3 - "${probe_json}" <<'PYEOF'
import json, sys
try:
    data = json.loads(sys.argv[1] or "{}")
except Exception:
    data = {}
print(data.get("mode", "udp-53-fallback"))
print("1" if data.get("enable_dot") else "0")
addrs = data.get("forward_addrs") or ["1.1.1.1", "8.8.8.8"]
print(",".join(str(a) for a in addrs))
print("1" if data.get("intercepted") else "0")
PYEOF
)"
  upstream_mode="$(echo "${probe_parsed}" | sed -n '1p')"
  dot_ok="$(echo "${probe_parsed}" | sed -n '2p')"
  forward_addrs="$(echo "${probe_parsed}" | sed -n '3p')"
  upstream_intercepted="$(echo "${probe_parsed}" | sed -n '4p')"

  case "${upstream_mode}" in
    dot)
      echo "  -> Verified DNS-over-TLS (:853) upstreams: ${forward_addrs}"
      ;;
    udp-alt-port)
      echo "  -> DoT blocked; verified unintercepted non-53 UDP upstreams: ${forward_addrs}"
      ;;
    udp-53)
      echo "  -> DoT/alt ports unavailable; verified unintercepted UDP :53 upstreams: ${forward_addrs}"
      ;;
    *)
      echo "  [!] Warning: all tested upstreams failed DNSSEC check (intercepted=${upstream_intercepted})."
      echo "      Falling back to ${forward_addrs} with DNSSEC validation kept ENABLED globally."
      ;;
  esac

  echo "[3/7] Rendering Unbound & dnsdist configs with curated gaming domains..."
  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode unbound \
    --domains-file "${repo_dir}/backend/shared/gaming_domains.txt" \
    --sni-ip "${sni_ip}" \
    --enable-dot "${dot_ok}" \
    --forward-addrs "${forward_addrs}" \
    --output /etc/unbound/unbound.conf.d/gaming-dns.conf

  if [[ -f /etc/dnsdist/dnsdist.conf && ! -f "${BACKUP_DIR}/dnsdist.conf.orig" ]] && ! grep -q "Auto-generated by GamingDns" /etc/dnsdist/dnsdist.conf; then
    mkdir -p "${BACKUP_DIR}"
    cp -a /etc/dnsdist/dnsdist.conf "${BACKUP_DIR}/dnsdist.conf.orig"
  fi
  local dnsdist_grp=""
  if getent group _dnsdist >/dev/null 2>&1; then
    dnsdist_grp="_dnsdist"
  elif getent group dnsdist >/dev/null 2>&1; then
    dnsdist_grp="dnsdist"
  fi
  if [[ "${doh_enabled}" -eq 1 ]]; then
    echo "  -> Configuring Let's Encrypt certificate & Iran Edge Nginx :443 (DoH + /api/dns/) for ${doh_domain}..."
    mkdir -p /var/www/certbot /etc/nginx/sites-available /etc/nginx/sites-enabled
    if [[ ! -f "/etc/letsencrypt/live/${doh_domain}/fullchain.pem" ]]; then
      cat > /etc/nginx/sites-available/gaming-dns-doh.conf <<EOF
server {
    listen 80;
    server_name ${doh_domain};
    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }
    location / {
        return 444;
    }
}
EOF
      chmod 0644 /etc/nginx/sites-available/gaming-dns-doh.conf
      ln -sf /etc/nginx/sites-available/gaming-dns-doh.conf /etc/nginx/sites-enabled/gaming-dns-doh.conf
      rm -f /etc/nginx/sites-enabled/default
      if nginx -t >/dev/null 2>&1; then
        systemctl enable --now nginx
        systemctl reload nginx || systemctl restart nginx
      fi
      if ! certbot certonly --webroot -w /var/www/certbot -d "${doh_domain}" --agree-tos --register-unsafely-without-email --non-interactive; then
        log_event "WARN" "E_DOH_CERT" "Certbot failed for ${doh_domain}; continuing without DoH TLS."
        echo "  [!] Warning: Certbot failed for ${doh_domain}. Verify A record points to ${iran_ip} and port 80 is reachable." >&2
        doh_enabled=0
        doh_domain=""
        rm -f /etc/nginx/sites-enabled/gaming-dns-doh.conf
      fi
    fi
    if [[ "${doh_enabled}" -eq 1 && -f "/etc/letsencrypt/live/${doh_domain}/fullchain.pem" ]]; then
      # Keep doh_cert/doh_key empty so dnsdist listens strictly on loopback 127.0.0.1:8053 behind Nginx :443.
      doh_cert=""
      doh_key=""
      mkdir -p /var/lib/gaming-dns-canary /etc/systemd/system/dnsdist.service.d /etc/letsencrypt/renewal-hooks/deploy
      touch /var/lib/gaming-dns-canary/canary.log
      if [[ -n "${dnsdist_grp}" ]]; then
        chown -R "root:${dnsdist_grp}" /var/lib/gaming-dns-canary
        chmod 0770 /var/lib/gaming-dns-canary
        chmod 0660 /var/lib/gaming-dns-canary/canary.log
      else
        chmod 0750 /var/lib/gaming-dns-canary
        chmod 0640 /var/lib/gaming-dns-canary/canary.log
      fi
      cat > /etc/systemd/system/dnsdist.service.d/gaming-dns.conf <<'EOF'
[Service]
ReadWritePaths=/var/lib/gaming-dns-canary
EOF
      systemctl daemon-reload
      if [[ ! -f /etc/dnsdist/gaming-dns-state.lua ]]; then
        printf -- "-- ver=0\nreturn { service_enabled = true, allowed_ips = {}, tokens = {} }\n" > /etc/dnsdist/gaming-dns-state.lua
        if [[ -n "${dnsdist_grp}" ]]; then
          chown "root:${dnsdist_grp}" /etc/dnsdist/gaming-dns-state.lua
        fi
        chmod 0640 /etc/dnsdist/gaming-dns-state.lua
      fi
      local edge_key=""
      edge_key="$(python3 -c 'import hashlib,hmac,sys; print(hmac.new(sys.argv[1].encode("utf-8"), b"gaming-dns-edge", hashlib.sha256).hexdigest())' "${api_secret}")"
      python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
        --mode nginx-doh-conf \
        --doh-domain "${doh_domain}" \
        --doh-cert "/etc/letsencrypt/live/${doh_domain}/fullchain.pem" \
        --doh-key "/etc/letsencrypt/live/${doh_domain}/privkey.pem" \
        --doh-listen-port "${doh_listen_port}" \
        --foreign-api-upstream "https://${foreign_ip}:8787" \
        --edge-key "${edge_key}" \
        --output /etc/nginx/sites-available/gaming-dns-doh.conf
      chown root:root /etc/nginx/sites-available/gaming-dns-doh.conf
      chmod 0600 /etc/nginx/sites-available/gaming-dns-doh.conf
      ln -sf /etc/nginx/sites-available/gaming-dns-doh.conf /etc/nginx/sites-enabled/gaming-dns-doh.conf
      rm -f /etc/nginx/sites-enabled/default
      cat > /etc/letsencrypt/renewal-hooks/deploy/gaming-dns-doh-reload.sh <<'EOF'
#!/usr/bin/env bash
set -e
systemctl reload nginx 2>/dev/null || true
EOF
      chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/gaming-dns-doh-reload.sh
      if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        ufw allow 80/tcp >/dev/null 2>&1 || true
        ufw allow 443/tcp >/dev/null 2>&1 || true
      fi
    fi
  fi
  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode dnsdist \
    --doh-enabled "${doh_enabled}" \
    --doh-domain "${doh_domain}" \
    --doh-listen-port "${doh_listen_port}" \
    --doh-cert "${doh_cert}" \
    --doh-key "${doh_key}" \
    --state-lua-file /etc/dnsdist/gaming-dns-state.lua \
    --canary-log-file /var/lib/gaming-dns-canary/canary.log \
    --output /etc/dnsdist/dnsdist.conf
  if [[ -n "${dnsdist_grp}" ]]; then
    chown "root:${dnsdist_grp}" /etc/dnsdist/dnsdist.conf
    chmod 0640 /etc/dnsdist/dnsdist.conf
  else
    chmod 0644 /etc/dnsdist/dnsdist.conf
  fi

  local chk_out=""
  if ! chk_out="$(unbound-checkconf 2>&1)"; then
    die_code "E_UNBOUND_CHECK" "Unbound config check failed: ${chk_out}" "Inspect /etc/unbound/unbound.conf.d/gaming-dns.conf and fix the reported error."
  fi
  if ! chk_out="$(dnsdist --check-config -C /etc/dnsdist/dnsdist.conf 2>&1)"; then
    if ! chk_out="$(dnsdist --check-config 2>&1)"; then
      die_code "E_DNSDIST_CHECK" "dnsdist config check failed: ${chk_out}" "Inspect /etc/dnsdist/dnsdist.conf and fix the reported error."
    fi
  fi
  # Stop dnsdist first so port 53 and any legacy native :443 listener are freed before restarting unbound & nginx.
  systemctl stop dnsdist 2>/dev/null || true
  systemctl enable --now unbound
  systemctl restart unbound
  verify_service_active "unbound"
  systemctl enable --now dnsdist
  systemctl restart dnsdist
  verify_service_active "dnsdist"
  if [[ "${doh_enabled}" -eq 1 ]]; then
    local nginx_chk=""
    if ! nginx_chk="$(nginx -t 2>&1)"; then
      die_code "E_NGINX_TEST" "Nginx DoH/Edge config check failed: ${nginx_chk}" "Inspect /etc/nginx/sites-available/gaming-dns-doh.conf and run 'nginx -t'."
    fi
    systemctl enable --now nginx
    systemctl restart nginx
    verify_service_active "nginx"
    echo "  -> Iran Edge :443 active for DoH (https://${doh_domain}/dq/<token>, https://${doh_domain}/dns-query) & API (/api/dns/)"
  fi

  echo "[4/7] Configuring ipset 'dns_users' (TTL 24h) & atomic DROP firewall chains..."
  if ipset list -t dns_users >/dev/null 2>&1; then
    if ! ipset list -t dns_users 2>/dev/null | grep -qi 'timeout'; then
      ipset create dns_users_new hash:ip timeout 86400 -exist
      ipset flush dns_users_new
      while read -r existing_ip; do
        [[ -n "${existing_ip}" ]] && ipset add dns_users_new "${existing_ip}" timeout 86400 -exist || true
      done < <(ipset list dns_users 2>/dev/null | awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/{print $1}')
      ipset swap dns_users_new dns_users
      ipset destroy dns_users_new 2>/dev/null || true
    fi
  else
    ipset create dns_users hash:ip timeout 86400 -exist || ipset create dns_users hash:ip -exist
  fi

  # Atomic chain replacement so port 53 never briefly opens during re-runs.
  local tmp53="GAMING_DNS_53_NEW"
  iptables -N "${tmp53}" 2>/dev/null || iptables -F "${tmp53}"
  iptables -A "${tmp53}" -i lo -j ACCEPT
  iptables -A "${tmp53}" -m set --match-set dns_users src -j ACCEPT
  iptables -A "${tmp53}" -j DROP
  for proto in udp tcp; do
    iptables -I INPUT 1 -p "${proto}" --dport 53 -j "${tmp53}"
    while iptables -C INPUT -p "${proto}" --dport 53 -j GAMING_DNS_53 2>/dev/null; do
      iptables -D INPUT -p "${proto}" --dport 53 -j GAMING_DNS_53
    done
    if command -v ip6tables >/dev/null 2>&1; then
      while ip6tables -C INPUT -p "${proto}" --dport 53 -j DROP 2>/dev/null; do
        ip6tables -D INPUT -p "${proto}" --dport 53 -j DROP
      done
      ip6tables -I INPUT 1 -p "${proto}" --dport 53 -j DROP
    fi
  done
  iptables -F GAMING_DNS_53 2>/dev/null || true
  iptables -X GAMING_DNS_53 2>/dev/null || true
  iptables -E "${tmp53}" GAMING_DNS_53

  local tmpapi="GAMING_DNS_API_NEW"
  iptables -N "${tmpapi}" 2>/dev/null || iptables -F "${tmpapi}"
  iptables -A "${tmpapi}" -s 127.0.0.1 -j ACCEPT
  iptables -A "${tmpapi}" -s "${foreign_ip}" -j ACCEPT
  if [[ "${sni_ip}" != "${foreign_ip}" ]]; then
    iptables -A "${tmpapi}" -s "${sni_ip}" -j ACCEPT
  fi
  iptables -A "${tmpapi}" -j DROP
  iptables -I INPUT 1 -p tcp --dport "${listen_port}" -j "${tmpapi}"
  while iptables -C INPUT -p tcp --dport "${listen_port}" -j GAMING_DNS_API 2>/dev/null; do
    iptables -D INPUT -p tcp --dport "${listen_port}" -j GAMING_DNS_API
  done
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -C INPUT -p tcp --dport "${listen_port}" -j DROP 2>/dev/null; do
      ip6tables -D INPUT -p tcp --dport "${listen_port}" -j DROP
    done
    ip6tables -I INPUT 1 -p tcp --dport "${listen_port}" -j DROP
  fi
  iptables -F GAMING_DNS_API 2>/dev/null || true
  iptables -X GAMING_DNS_API 2>/dev/null || true
  iptables -E "${tmpapi}" GAMING_DNS_API

  netfilter-persistent save || true
  mkdir -p /etc/iptables
  ipset save > /etc/iptables/ipsets || true

  echo "[5/7] Generating TLS certificate & installing Iran Agent..."
  install -d -m 0755 /opt/gaming-dns-agent /etc/gaming-dns-agent /var/lib/gaming-dns-agent
  install -m 0755 "${repo_dir}/backend/iran-agent/iran_dns_agent.py" /opt/gaming-dns-agent/iran_dns_agent.py
  install -m 0755 "${repo_dir}/backend/shared/render_dns_configs.py" /opt/gaming-dns-agent/render_dns_configs.py
  install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-agent/diagnostics.py
  install -m 0644 "${repo_dir}/backend/shared/gaming_domains.txt" /opt/gaming-dns-agent/gaming_domains.txt

  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout /etc/gaming-dns-agent/agent.key \
    -out /etc/gaming-dns-agent/agent.crt \
    -subj "/CN=gaming-dns-iran" \
    -addext "subjectAltName=IP:${iran_ip},IP:127.0.0.1" >/dev/null 2>&1
  chmod 0600 /etc/gaming-dns-agent/agent.key
  chmod 0644 /etc/gaming-dns-agent/agent.crt

  local tls_fp
  tls_fp="$(python3 - <<'PYEOF'
import hashlib, ssl
pem = open("/etc/gaming-dns-agent/agent.crt", "r", encoding="utf-8").read()
der = ssl.PEM_cert_to_DER_cert(pem)
print(hashlib.sha256(der).hexdigest())
PYEOF
)"

  local allowed_callers="${foreign_ip}"
  if [[ "${sni_ip}" != "${foreign_ip}" ]]; then
    allowed_callers="${foreign_ip},${sni_ip}"
  fi

  cat > /etc/gaming-dns-agent/config.env <<EOF
LISTEN_HOST=0.0.0.0
LISTEN_PORT=${listen_port}
API_SECRET=${api_secret}
ALLOWED_FOREIGN_IPS=${allowed_callers}
IPSET_NAME=dns_users
IPSET_TTL_SECONDS=86400
DB_PATH=/var/lib/gaming-dns-agent/state.db
MAX_IPS_PER_SUB=2
DNS_QUOTA_GB=10
SNI_PROXY_IP=${sni_ip}
SSL_CERT_FILE=/etc/gaming-dns-agent/agent.crt
SSL_KEY_FILE=/etc/gaming-dns-agent/agent.key
PERSIST_IPSET_FILE=/etc/iptables/ipsets
DOH_DOMAIN=${doh_domain}
DNSDIST_STATE_FILE=/etc/dnsdist/gaming-dns-state.lua
CANARY_LOG_FILE=/var/lib/gaming-dns-canary/canary.log
BLOCKED_IPS=
DRY_RUN_IPSET=0
EOF
  chmod 0600 /etc/gaming-dns-agent/config.env
  write_iran_self_uninstall

  cat > /etc/systemd/system/gaming-dns-iran.service <<'EOF'
[Unit]
Description=Gaming DNS Iran ipset & Quota Agent
After=network-online.target netfilter-persistent.service unbound.service dnsdist.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/gaming-dns-agent/iran_dns_agent.py --config /etc/gaming-dns-agent/config.env
Restart=always
RestartSec=3
RestartPreventExitStatus=2 98

[Install]
WantedBy=multi-user.target
EOF

  echo "[6/7] Starting gaming-dns-iran.service..."
  systemctl daemon-reload
  systemctl enable --now gaming-dns-iran.service
  systemctl restart gaming-dns-iran.service
  verify_service_active "gaming-dns-iran"

  echo "[7/7] Verifying Iran Agent TLS health & local split-DNS resolution..."
  local dns_rc=0
  if python3 - "${listen_port}" "${sni_ip}" <<'PYEOF'
import json, ssl, sys, urllib.request
sys.path.insert(0, "/opt/gaming-dns-agent")
import iran_dns_agent

port, sni_ip = int(sys.argv[1]), sys.argv[2]
ctx = ssl._create_unverified_context()
with urllib.request.urlopen(f"https://127.0.0.1:{port}/health", timeout=5, context=ctx) as resp:
    data = json.loads(resp.read().decode())
assert data.get("ok") is True, data

game = iran_dns_agent.udp_dns_query_detail("127.0.0.1", 53, "ea.com")
signed = iran_dns_agent.udp_dns_query_detail("127.0.0.1", 53, "example.com", dnssec_ok=True)
unsigned = iran_dns_agent.udp_dns_query_detail("127.0.0.1", 53, "apple.com")
google = iran_dns_agent.udp_dns_query_detail("127.0.0.1", 53, "google.com")

assert game["rcode"] == 0 and sni_ip in game["ips"], (
    f"ea.com failed: rcode={game['rcode_name']} ips={game['ips']} expected={sni_ip}"
)
assert signed["rcode"] == 0 and signed["ips"], (
    f"example.com (DNSSEC signed) failed: rcode={signed['rcode_name']} ips={signed['ips']}"
)
assert unsigned["rcode"] == 0 and unsigned["ips"] and sni_ip not in unsigned["ips"], (
    f"apple.com (normal unsigned) failed: rcode={unsigned['rcode_name']} ips={unsigned['ips']}"
)

if google["rcode"] == 0 and google["ips"] and sni_ip not in google["ips"]:
    print(
        f"VERIFIED: health=OK | ea.com->{game['ips'][0]} ({game['elapsed_ms']}ms) | "
        f"example.com->{signed['ips'][0]} ({signed['elapsed_ms']}ms) | "
        f"apple.com->{unsigned['ips'][0]} ({unsigned['elapsed_ms']}ms) | "
        f"google.com->{google['ips'][0]} ({google['elapsed_ms']}ms)"
    )
else:
    print(
        f"VERIFIED (with upstream warning): health=OK | ea.com->{game['ips'][0]} ({game['elapsed_ms']}ms) | "
        f"example.com->{signed['ips'][0]} ({signed['elapsed_ms']}ms) | "
        f"apple.com->{unsigned['ips'][0]} ({unsigned['elapsed_ms']}ms)"
    )
    print(
        f"WARNING [E_DNS_INTERCEPT]: google.com returned rcode={google['rcode_name']} ips={google['ips']}. "
        "Transparent DNS/SafeSearch interception detected on upstream port 53; DNSSEC stays ENABLED globally."
    )
    sys.exit(10)
PYEOF
  then
    dns_rc=0
  else
    dns_rc=$?
  fi
  if [[ "${dns_rc}" -eq 10 ]]; then
    log_event "WARN" "E_DNS_INTERCEPT" "google.com returned non-NOERROR while example.com and apple.com passed."
  elif [[ "${dns_rc}" -ne 0 ]]; then
    die_code "E_DNS_HEALTH" "Iran DNS verification failed (exit ${dns_rc})." "Run 'install.sh --status' or 'install.sh --logs' for details."
  else
    log_event "INFO" "IRAN_OK" "Iran DNS setup verified cleanly (upstream=${upstream_mode})."
  fi
  record_installed_version "${repo_dir}"

  if [[ "${doh_enabled}" -eq 1 ]]; then
    python3 - "${doh_domain}" <<'PYEOF'
import http.client, ssl, sys
dom = sys.argv[1]
ctx = ssl._create_unverified_context()
conn = http.client.HTTPSConnection("127.0.0.1", 443, timeout=5, context=ctx)
try:
    conn.request("GET", "/dns-query", headers={"Host": dom, "Accept": "application/dns-message"})
    resp = conn.getresponse()
    resp.read()
    if resp.status not in (200, 400, 403, 405, 501):
        print(f"ERROR: Local Nginx->dnsdist DoH check returned unexpected HTTP {resp.status}", file=sys.stderr)
        sys.exit(1)
    print(f"VERIFIED DoH Edge: https://127.0.0.1/dns-query (Host: {dom}) -> HTTP {resp.status} (auth active)")
finally:
    conn.close()
PYEOF
  fi

  if [[ "${interactive}" -eq 1 ]]; then
    local setup_tok
    setup_tok="$(make_setup_token "https://${iran_ip}:${listen_port}" "${api_secret}" "${tls_fp}" "${iran_ip}" "${foreign_ip}" "${sni_ip}" "${doh_domain}")"
    echo ""
    echo "============================================================"
    echo "  Iran DNS ready. Run next:"
    echo ""
    if [[ "${sni_ip}" == "${foreign_ip}" ]]; then
      echo "  [2] Combined Foreign 3X-UI + SNI Proxy server (${foreign_ip}) [2-Server Mode]:"
      echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-foreign-sni \"${setup_tok}\""
    else
      echo "  [2] Foreign 3X-UI server (${foreign_ip}):"
      echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-foreign \"${setup_tok}\""
      echo ""
      echo "  [3] Destination SNI proxy server (${sni_ip}):"
      echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-sni \"${setup_tok}\""
    fi
    echo "============================================================"
  fi
}

inspect_xui_readonly() {
  local db_path="$1"
  python3 - "${db_path}" <<'PYEOF'
import sqlite3, sys
from pathlib import Path

p = Path(sys.argv[1]).resolve()
if not p.is_file():
    print(f"ERROR: x-ui.db not found at {p}", file=sys.stderr)
    sys.exit(1)

conn = sqlite3.connect(p.as_uri() + "?mode=ro", uri=True, timeout=5.0)
conn.execute("PRAGMA query_only = ON;")
try:
    inbounds = conn.execute("SELECT COUNT(*) FROM inbounds;").fetchone()[0]
    settings = dict(conn.execute("SELECT key, value FROM settings;").fetchall())
finally:
    conn.close()

print("3X-UI Read-Only Inspection:")
print(f"  inbounds count: {inbounds}")
for k in ("subEnable", "subPort", "subPath", "subDomain", "subURI", "subCertFile", "subKeyFile", "subTheme", "subJsonEnable"):
    if k in settings and str(settings[k]).strip():
        print(f"  {k}: {settings[k]}")
PYEOF
}

setup_foreign() {
  local repo_dir="$1"
  local token="${2:-}"
  local interactive=1

  local iran_url="" api_secret="" tls_fp="" iran_ip="" foreign_ip="" sni_ip="" doh_domain=""
  if [[ -n "${token}" ]]; then
    interactive=0
    local parsed
    if ! parsed="$(parse_setup_token "${token}")"; then
      die_code "E_TOKEN_INVALID" "Invalid or truncated --setup-foreign token." "Copy the full quoted token printed by step [1] without missing characters."
    fi
    iran_url="$(echo "${parsed}" | sed -n '1p')"
    api_secret="$(echo "${parsed}" | sed -n '2p')"
    tls_fp="$(echo "${parsed}" | sed -n '3p')"
    iran_ip="$(echo "${parsed}" | sed -n '4p')"
    foreign_ip="$(echo "${parsed}" | sed -n '5p')"
    sni_ip="$(echo "${parsed}" | sed -n '6p')"
    doh_domain="$(echo "${parsed}" | sed -n '7p' | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
    if [[ -n "${doh_domain}" ]]; then
      if ! python3 -c "import re,sys; sys.exit(0 if re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', sys.argv[1]) else 1)" "${doh_domain}"; then
        echo "  [!] Invalid DoH/Edge domain in token; ignoring." >&2
        doh_domain=""
      fi
    fi
  fi

  local detected_ip=""
  detected_ip="$(detect_public_ip || true)"
  if [[ "${interactive}" -eq 1 ]]; then
    foreign_ip="$(prompt_ipv4 "Foreign 3X-UI server IP" "${foreign_ip:-${detected_ip}}")"
    iran_ip="$(prompt_ipv4 "Iran DNS server IP" "${iran_ip}")"
    sni_ip="$(prompt_ipv4 "Destination SNI proxy IP (Enter = same as Foreign for 2-server mode)" "${sni_ip:-${foreign_ip}}")"
    read -r -p "Optional Iran DoH/Edge domain pointing to ${iran_ip} (leave blank to skip): " doh_domain </dev/tty
    doh_domain="$(echo "${doh_domain}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
    if [[ -n "${doh_domain}" ]]; then
      if ! python3 -c "import re,sys; sys.exit(0 if re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', sys.argv[1]) else 1)" "${doh_domain}"; then
        echo "  [!] Invalid domain format; skipping Iran Edge domain." >&2
        doh_domain=""
      fi
    fi
    iran_url="https://${iran_ip}:9853"
    api_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    while [[ -z "${tls_fp}" ]]; do
      read -r -p "Iran TLS fingerprint (64-char SHA-256 hex from Iran step [1]): " tls_fp </dev/tty
      tls_fp="$(echo "${tls_fp}" | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')"
      if [[ ! "${tls_fp}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "  [!] Enter a valid 64-character SHA-256 hex fingerprint (required for TLS pinning)." >&2
        tls_fp=""
      fi
    done
  else
    foreign_ip="${foreign_ip:-${detected_ip}}"
  fi

  log_event "INFO" "FOREIGN_START" "Starting Foreign 3X-UI setup (iran=${iran_ip}, sni=${sni_ip})"
  local xui_db="${XUI_DB_DEFAULT}"
  if [[ ! -f "${xui_db}" ]]; then
    die_code "E_XUI_MISSING" "Sanaei 3X-UI database not found at ${xui_db}." "Install 3X-UI first or run option 2 on the server hosting x-ui.db."
  fi

  echo "[1/6] Checking python3, ports & inspecting 3X-UI read-only..."
  install_pkg python3
  if [[ -f "${repo_dir}/backend/shared/diagnostics.py" ]]; then
    local xui_chk=""
    if ! xui_chk="$(python3 "${repo_dir}/backend/shared/diagnostics.py" --mode check-xui --xui-db "${xui_db}" 2>&1)"; then
      die_code "E_XUI_DB_CORRUPT" "${xui_chk}" "Verify x-ui.db permissions and SQLite integrity."
    fi
  fi
  preflight_ports "${repo_dir}" "foreign"
  inspect_xui_readonly "${xui_db}"

  # Read subCertFile / subKeyFile read-only
  local ssl_pair ssl_cert="" ssl_key=""
  ssl_pair="$(python3 - "${xui_db}" <<'PYEOF'
import os, sqlite3, sys
from pathlib import Path
conn = sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
conn.execute("PRAGMA query_only = ON;")
try:
    rows = dict(conn.execute("SELECT key, value FROM settings WHERE key IN ('subCertFile','subKeyFile','webCertFile','webKeyFile');").fetchall())
finally:
    conn.close()
for ck, kk in (("subCertFile", "subKeyFile"), ("webCertFile", "webKeyFile")):
    c, k = (rows.get(ck) or "").strip(), (rows.get(kk) or "").strip()
    if c and k and os.path.isfile(c) and os.path.isfile(k):
        print(c); print(k); sys.exit(0)
PYEOF
)" || true
  if [[ -n "${ssl_pair}" ]]; then
    ssl_cert="$(echo "${ssl_pair}" | sed -n '1p')"
    ssl_key="$(echo "${ssl_pair}" | sed -n '2p')"
  fi

  local listen_host="127.0.0.1"
  local listen_port="8787"
  local api_port_html=""
  local api_base_url_html=""
  local trusted_proxy_ips="127.0.0.1,::1"
  local use_nginx=0

  if [[ -n "${doh_domain}" ]]; then
    # Iran Edge :443 terminates public TLS and proxies /api/dns/ to this server with X-Gaming-Edge-Key.
    use_nginx=0
    listen_host="0.0.0.0"
    api_port_html=""
    api_base_url_html="https://${doh_domain}"
    trusted_proxy_ips="127.0.0.1,::1,${iran_ip}"
    if [[ -z "${ssl_cert}" || -z "${ssl_key}" ]]; then
      echo "  -> No TLS cert in x-ui.db; generating self-signed TLS cert for Iran Edge upstream :${listen_port}..."
      install_pkg openssl
      mkdir -p /etc/gaming-dns-foreign
      openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
        -keyout /etc/gaming-dns-foreign/api.key \
        -out /etc/gaming-dns-foreign/api.crt \
        -subj "/CN=gaming-dns-foreign" \
        -addext "subjectAltName=IP:${foreign_ip},IP:127.0.0.1" >/dev/null 2>&1
      chmod 0600 /etc/gaming-dns-foreign/api.key
      chmod 0644 /etc/gaming-dns-foreign/api.crt
      ssl_cert="/etc/gaming-dns-foreign/api.crt"
      ssl_key="/etc/gaming-dns-foreign/api.key"
    else
      echo "  -> Iran Edge (${doh_domain}) active; enabling HTTPS upstream on :${listen_port} with verified X-Gaming-Edge-Key."
    fi
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
      ufw allow "${listen_port}/tcp" >/dev/null 2>&1 || true
    fi
  else
    if systemctl is-active --quiet nginx 2>/dev/null && ! grep -q "Auto-generated by GamingDns" /etc/nginx/nginx.conf 2>/dev/null; then
      if [[ -z "${ssl_cert}" ]]; then
        use_nginx=1
      elif python3 - <<'PYEOF'
import re, subprocess, sys
out = subprocess.run(["nginx", "-T"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True).stdout
has_http = bool(re.search(r"^\s*http\s*\{", out, re.M))
has_sub = bool(re.search(r"(?:location\s+[^\{]*sub|proxy_pass\s+[^\s;]*sub)", out, re.I))
has_http_443 = bool(has_http and re.search(r"listen\s+[^;]*\b443\b[^;]*ssl", out, re.I))
sys.exit(0 if (has_sub or has_http_443) else 1)
PYEOF
      then
        use_nginx=1
      fi
    fi

    if [[ "${use_nginx}" -eq 1 ]]; then
      listen_host="127.0.0.1"
      api_port_html=""
    elif [[ -n "${ssl_cert}" && -n "${ssl_key}" ]]; then
      listen_host="0.0.0.0"
      api_port_html="${listen_port}"
      echo "  -> Direct 3X-UI TLS detected (${ssl_cert}); enabling HTTPS API on port ${listen_port}."
      if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        ufw allow "${listen_port}/tcp" >/dev/null 2>&1 || true
      fi
    else
      echo "  -> No Nginx or TLS cert found in x-ui.db; binding 127.0.0.1:${listen_port}."
    fi
  fi

  echo "[2/6] Backing up & deploying template to ${VELORA_HTML}..."
  mkdir -p "${VELORA_DIR}" "${BACKUP_DIR}"
  if [[ -f "${VELORA_HTML}" ]] && ! grep -q "GAMING_DNS_CONFIG" "${VELORA_HTML}" && [[ ! -f "${BACKUP_DIR}/velora_index.orig.html" ]]; then
    cp -a "${VELORA_HTML}" "${BACKUP_DIR}/velora_index.orig.html"
    echo "1" > "${BACKUP_DIR}/velora_had_orig"
  elif [[ ! -f "${BACKUP_DIR}/velora_index.orig.html" && ! -f "${BACKUP_DIR}/velora_had_orig" ]]; then
    echo "0" > "${BACKUP_DIR}/velora_had_orig"
  fi
  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode disable-html \
    --input "${repo_dir}/index.html" \
    --announce-en-file /etc/gaming-dns-foreign/announce_en.txt \
    --brand-en-file /etc/gaming-dns-foreign/brand_en.txt \
    --output "${BACKUP_DIR}/velora_index.nodns.html"
  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode enable-html \
    --input "${repo_dir}/index.html" \
    --api-port "${api_port_html}" \
    --api-base-url "${api_base_url_html}" \
    --announce-en-file /etc/gaming-dns-foreign/announce_en.txt \
    --brand-en-file /etc/gaming-dns-foreign/brand_en.txt \
    --output "${VELORA_HTML}"
  chmod 0644 "${VELORA_HTML}"
  local html_ver
  html_ver="$(python3 - "${repo_dir}/index.html" <<'PYEOF'
import hashlib, sys
from pathlib import Path
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()[:12])
PYEOF
)"
  local src_rev="local"
  if [[ -d "${repo_dir}/.git" ]] && command -v git >/dev/null 2>&1; then
    src_rev="$(git -C "${repo_dir}" rev-parse --short HEAD 2>/dev/null || echo "local")"
  fi
  echo "  -> Deployed latest index.html (commit=${src_rev}, sha256=${html_ver}) to ${VELORA_HTML}"
  echo "  -> x-ui.db untouched (read-only)."

  echo "[3/6] Installing Foreign DNS API..."
  install -d -m 0755 /opt/gaming-dns-foreign /etc/gaming-dns-foreign
  install -m 0755 "${repo_dir}/backend/foreign-api/foreign_dns_api.py" /opt/gaming-dns-foreign/foreign_dns_api.py
  install -m 0755 "${repo_dir}/backend/shared/render_dns_configs.py" /opt/gaming-dns-foreign/render_dns_configs.py
  install -m 0755 "${repo_dir}/backend/shared/set_announce_en.py" /opt/gaming-dns-foreign/set_announce_en.py
  install -m 0755 "${repo_dir}/backend/shared/set_brand_en.py" /opt/gaming-dns-foreign/set_brand_en.py
  install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-foreign/diagnostics.py
  install -m 0644 "${repo_dir}/backend/shared/gaming_domains.txt" /opt/gaming-dns-foreign/gaming_domains.txt
  install -m 0644 "${repo_dir}/backend/shared/iran_ipv4.txt" /opt/gaming-dns-foreign/iran_ipv4.txt
  install -m 0644 "${repo_dir}/index.html" /opt/gaming-dns-foreign/index.html.template
  ln -sf /opt/gaming-dns-foreign/set_announce_en.py /usr/local/bin/gaming-dns-announce
  ln -sf /opt/gaming-dns-foreign/set_brand_en.py /usr/local/bin/gaming-dns-brand

  local trust_proxy_headers="false"
  local cors_allow_origin=""
  if [[ "${listen_host}" == "127.0.0.1" || -n "${doh_domain}" ]]; then
    trust_proxy_headers="true"
  fi
  if [[ "${listen_host}" != "127.0.0.1" ]]; then
    cors_allow_origin="$(python3 - "${xui_db}" "${foreign_ip}" "${doh_domain}" <<'PYEOF'
import sqlite3, sys, urllib.parse
from pathlib import Path
foreign_ip = sys.argv[2].strip()
doh_dom = sys.argv[3].strip().lower()
origins: list[str] = []
def add(o: str) -> None:
    o = o.strip().rstrip("/")
    if o and o not in origins and " " not in o:
        origins.append(o)
conn = sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
conn.execute("PRAGMA query_only = ON;")
try:
    rows = dict(conn.execute(
        "SELECT key, value FROM settings WHERE key IN ('subDomain','subPort','subURI','webDomain');"
    ).fetchall())
    sub_dom = (rows.get("subDomain") or "").strip().lower()
    web_dom = (rows.get("webDomain") or "").strip().lower()
    sub_port = (rows.get("subPort") or "").strip()
    sub_uri = (rows.get("subURI") or "").strip()
    if sub_uri:
        p = urllib.parse.urlsplit(sub_uri)
        if p.scheme in ("http", "https") and p.netloc:
            add(f"{p.scheme}://{p.netloc}")
    if sub_dom and "/" not in sub_dom:
        add(f"https://{sub_dom}")
        if sub_port.isdigit():
            add(f"https://{sub_dom}:{sub_port}")
    if web_dom and "/" not in web_dom:
        add(f"https://{web_dom}")
    if doh_dom and "/" not in doh_dom:
        add(f"https://{doh_dom}")
        if sub_port.isdigit():
            add(f"https://{doh_dom}:{sub_port}")
    if foreign_ip and sub_port.isdigit():
        add(f"https://{foreign_ip}:{sub_port}")
finally:
    conn.close()
print(",".join(origins))
PYEOF
)" || true
  fi

  cat > /etc/gaming-dns-foreign/config.env <<EOF
LISTEN_HOST=${listen_host}
LISTEN_PORT=${listen_port}
SSL_CERT_FILE=${ssl_cert}
SSL_KEY_FILE=${ssl_key}
XUI_DB_PATH=${xui_db}
IRAN_AGENT_URL=${iran_url}
IRAN_TLS_FINGERPRINT=${tls_fp}
API_SECRET=${api_secret}
DNS_PRIMARY_IP=${iran_ip}
DNS_SECONDARY_IP=
DOH_EDGE_DOMAIN=${doh_domain}
MAX_IPS_PER_SUB=2
TRUST_PROXY_HEADERS=${trust_proxy_headers}
TRUSTED_PROXY_IPS=${trusted_proxy_ips}
TRUST_CLOUDFLARE_HEADERS=false
KNOWN_VPN_IPS=${sni_ip}
SERVER_PUBLIC_IP=${foreign_ip}
CORS_ALLOW_ORIGIN=${cors_allow_origin}
SYNC_INTERVAL_SECONDS=300
RATE_LIMIT_PER_MIN=30
EOF
  chmod 0600 /etc/gaming-dns-foreign/config.env

  if [[ "${use_nginx}" -eq 1 && -d /etc/nginx ]]; then
    mkdir -p /etc/nginx/snippets
    install -m 0644 "${repo_dir}/backend/foreign-api/nginx-snippet.conf" /etc/nginx/snippets/gaming-dns-api.conf
    echo "  -> Saved Nginx snippet to /etc/nginx/snippets/gaming-dns-api.conf"
    echo "     Add 'include /etc/nginx/snippets/gaming-dns-api.conf;' inside your sub server {} block and reload nginx."
  fi

  echo "[4/6] Starting gaming-dns-foreign.service..."
  cat > /etc/systemd/system/gaming-dns-foreign.service <<'EOF'
[Unit]
Description=Gaming DNS Foreign 3X-UI Read-Only Validator API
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

  systemctl daemon-reload
  systemctl enable --now gaming-dns-foreign.service
  systemctl restart gaming-dns-foreign.service
  verify_service_active "gaming-dns-foreign"

  echo "[5/6] Checking /api/dns/health..."
  local scheme="http"
  [[ -n "${ssl_cert}" && "${listen_host}" == "0.0.0.0" ]] && scheme="https"
  python3 - "${scheme}" "${listen_port}" <<'PYEOF' || true
import json, ssl, sys, urllib.error, urllib.request
scheme, port = sys.argv[1], sys.argv[2]
ctx = ssl._create_unverified_context() if scheme == "https" else None
try:
    with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/api/dns/health", timeout=5, context=ctx) as resp:
        print("HEALTH:", resp.read().decode())
except urllib.error.HTTPError as exc:
    raw = exc.read().decode(errors="replace")
    try:
        info = json.loads(raw)
        print(f"HEALTH ({exc.code}): xui_db={info.get('xui_db')} ({info.get('xui_error') or 'ok'}), iran_agent={info.get('iran_agent')} ({info.get('iran_error') or 'ok'})")
    except Exception:
        print(f"HEALTH ({exc.code}): {raw}")
except Exception as exc:
    print("HEALTH ERROR:", exc)
PYEOF
  log_event "INFO" "FOREIGN_OK" "Foreign 3X-UI setup complete (host=${listen_host}:${listen_port})."
  record_installed_version "${repo_dir}"

  echo "[6/6] Foreign 3X-UI setup complete!"
  if [[ "${interactive}" -eq 1 ]]; then
    local setup_tok
    setup_tok="$(make_setup_token "${iran_url}" "${api_secret}" "${tls_fp}" "${iran_ip}" "${foreign_ip}" "${sni_ip}" "${doh_domain}")"
    echo ""
    echo "============================================================"
    echo "  Foreign 3X-UI ready. Run next:"
    echo ""
    echo "  [1] Iran DNS server (${iran_ip}):"
    echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-iran \"${setup_tok}\""
    echo ""
    if [[ "${sni_ip}" == "${foreign_ip}" ]]; then
      echo "  [3] Destination SNI proxy on THIS same server (${foreign_ip}) [2-Server Mode]:"
      echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-sni \"${setup_tok}\""
      echo "    (Tip: next time you can run option 2 'Foreign + SNI Combined' in one step.)"
    else
      echo "  [3] Destination SNI proxy server (${sni_ip}):"
      echo "    bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-sni \"${setup_tok}\""
    fi
    echo "============================================================"
  fi
}

resolve_nginx_user() {
  python3 - <<'PYEOF'
import pwd
for name in ("www-data", "nginx", "nobody"):
    try:
        pwd.getpwnam(name)
        print(name)
        break
    except KeyError:
        continue
PYEOF
}

configure_sni_logrotate() {
  local nginx_user="${1:-www-data}"
  local usage_log="${2:-/var/log/nginx/sni-usage.log}"
  if [[ -f /etc/logrotate.d/nginx ]] && grep -Eq "^[[:space:]]*/var/log/nginx/(\*|sni-usage)\.log([[:space:]]|\{|$)" /etc/logrotate.d/nginx; then
    if [[ -f /etc/logrotate.d/gaming-dns-sni ]]; then
      rm -f /etc/logrotate.d/gaming-dns-sni
      log_event "INFO" "LOGROTATE_DEDUP" "Removed duplicate /etc/logrotate.d/gaming-dns-sni (already covered by /etc/logrotate.d/nginx)."
    fi
    return 0
  fi
  if [[ "${usage_log}" == /var/log/nginx/* ]]; then
    if grep -Eqs --exclude='gaming-dns-sni' "^[[:space:]]*/var/log/nginx/(\*|sni-usage)\.log([[:space:]]|\{|$)" /etc/logrotate.d/* 2>/dev/null; then
      if [[ -f /etc/logrotate.d/gaming-dns-sni ]]; then
        rm -f /etc/logrotate.d/gaming-dns-sni
        log_event "INFO" "LOGROTATE_DEDUP" "Removed duplicate /etc/logrotate.d/gaming-dns-sni (already covered by existing logrotate rule)."
      fi
      return 0
    fi
  fi
  cat > /etc/logrotate.d/gaming-dns-sni <<EOF
${usage_log} {
    daily
    missingok
    rotate 7
    compress
    delaycompress
    notifempty
    create 0640 ${nginx_user} adm
    sharedscripts
    postrotate
        [ -s /run/nginx.pid ] && kill -USR1 "\$(cat /run/nginx.pid)" 2>/dev/null || true
    endscript
}
EOF
}

setup_sni() {
  local repo_dir="$1"
  local token="${2:-}"
  local iran_url="" api_secret="" tls_fp="" iran_ip=""

  if [[ -n "${token}" ]]; then
    local parsed
    if ! parsed="$(parse_setup_token "${token}")"; then
      die_code "E_TOKEN_INVALID" "Invalid or truncated --setup-sni token." "Copy the full quoted token printed by step [1] without missing characters."
    fi
    iran_url="$(echo "${parsed}" | sed -n '1p')"
    api_secret="$(echo "${parsed}" | sed -n '2p')"
    tls_fp="$(echo "${parsed}" | sed -n '3p')"
    iran_ip="$(echo "${parsed}" | sed -n '4p')"
  else
    iran_ip="$(prompt_ipv4 "Iran DNS server IP")"
    read -r -p "API_SECRET: " api_secret </dev/tty
    while [[ -z "${tls_fp}" ]]; do
      read -r -p "Iran TLS fingerprint (SHA-256 hex from step [1]): " tls_fp </dev/tty
      tls_fp="$(echo "${tls_fp}" | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')"
      if [[ ! "${tls_fp}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "  [!] Enter a valid 64-character SHA-256 hex fingerprint (required for TLS pinning)." >&2
        tls_fp=""
      fi
    done
    iran_url="https://${iran_ip}:9853"
  fi

  log_event "INFO" "SNI_START" "Starting Destination SNI proxy setup (iran=${iran_ip})"
  echo "[1/4] Checking port 443 & installing Nginx + libnginx-mod-stream + ipset + iptables + python3..."
  preflight_ports "${repo_dir}" "sni"
  install_pkg python3 nginx libnginx-mod-stream ipset iptables netfilter-persistent ipset-persistent

  echo "[2/4] Checking existing Nginx configuration & setting up SNI proxy..."
  if ! python3 - <<'PYEOF'
import re, sys
from pathlib import Path

conf = Path("/etc/nginx/nginx.conf")
raw = conf.read_text(encoding="utf-8", errors="ignore") if conf.is_file() else ""
if "# Auto-generated by GamingDns" in raw:
    sys.exit(0)

def uncommented(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())

conflicts: list[str] = []
sites_enabled = Path("/etc/nginx/sites-enabled")
if sites_enabled.is_dir():
    for entry in sorted(sites_enabled.iterdir()):
        if entry.name != "default":
            conflicts.append(str(entry))
        elif entry.is_file():
            body = uncommented(entry.read_text(encoding="utf-8", errors="ignore"))
            if re.search(r"\b(proxy_pass|fastcgi_pass|ssl_certificate)\b|listen\s+[^;]*\b443\b", body, re.I):
                conflicts.append(str(entry))

conf_d = Path("/etc/nginx/conf.d")
if conf_d.is_dir():
    for entry in sorted(conf_d.glob("*.conf")):
        conflicts.append(str(entry))

raw_active = uncommented(raw)
if re.search(r"^\s*stream\s*\{", raw_active, re.M):
    conflicts.append("/etc/nginx/nginx.conf (existing stream {} block)")
if re.search(r"\b(proxy_pass|fastcgi_pass|ssl_certificate)\b|^\s*server\s*\{", raw_active, re.M | re.I):
    conflicts.append("/etc/nginx/nginx.conf (existing server/proxy directives)")

if conflicts:
    print("ERROR [E_NGINX_CONFLICT]: Refusing to overwrite existing Nginx configuration:", file=sys.stderr)
    for item in conflicts:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)
PYEOF
  then
    die_code "E_NGINX_CONFLICT" "Existing active Nginx sites or custom stream {} block detected." "Use a dedicated SNI server or merge /etc/nginx/sni-domains.map manually."
  fi

  mkdir -p "${BACKUP_DIR}" /var/log/nginx
  if [[ -f /etc/nginx/nginx.conf && ! -f "${BACKUP_DIR}/nginx.conf.orig" ]] && ! grep -q "Auto-generated by GamingDns" /etc/nginx/nginx.conf; then
    cp -a /etc/nginx/nginx.conf "${BACKUP_DIR}/nginx.conf.orig"
  fi
  rm -f /etc/nginx/sites-enabled/default

  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode nginx-map \
    --domains-file "${repo_dir}/backend/shared/gaming_domains.txt" \
    --output /etc/nginx/sni-domains.map

  python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
    --mode nginx-stream-conf \
    --map-file /etc/nginx/sni-domains.map \
    --usage-log /var/log/nginx/sni-usage.log \
    --output /etc/nginx/nginx.conf

  local nginx_chk=""
  if ! nginx_chk="$(nginx -t 2>&1)"; then
    die_code "E_NGINX_TEST" "Nginx config test failed: ${nginx_chk}" "Inspect /etc/nginx/nginx.conf and run 'nginx -t'."
  fi
  systemctl enable --now nginx
  systemctl restart nginx
  verify_service_active "nginx"

  local nginx_user="www-data"
  nginx_user="$(resolve_nginx_user)"
  configure_sni_logrotate "${nginx_user:-www-data}" "/var/log/nginx/sni-usage.log"

  echo "[3/4] Configuring 'sni_users' DROP firewall on TCP 443 & installing SNI Usage/Sync Agent..."
  ipset create sni_users hash:ip timeout 86400 -exist || ipset create sni_users hash:ip -exist
  local tmpsni="GAMING_DNS_SNI_NEW"
  iptables -N "${tmpsni}" 2>/dev/null || iptables -F "${tmpsni}"
  iptables -A "${tmpsni}" -i lo -j ACCEPT
  iptables -A "${tmpsni}" -s "${iran_ip}" -j ACCEPT
  iptables -A "${tmpsni}" -m set --match-set sni_users src -j ACCEPT
  iptables -A "${tmpsni}" -j DROP
  iptables -I INPUT 1 -p tcp --dport 443 -j "${tmpsni}"
  while iptables -C INPUT -p tcp --dport 443 -j GAMING_DNS_SNI 2>/dev/null; do
    iptables -D INPUT -p tcp --dport 443 -j GAMING_DNS_SNI
  done
  if command -v ip6tables >/dev/null 2>&1; then
    while ip6tables -C INPUT -p tcp --dport 443 -j DROP 2>/dev/null; do
      ip6tables -D INPUT -p tcp --dport 443 -j DROP
    done
    ip6tables -I INPUT 1 -p tcp --dport 443 -j DROP
  fi
  iptables -F GAMING_DNS_SNI 2>/dev/null || true
  iptables -X GAMING_DNS_SNI 2>/dev/null || true
  iptables -E "${tmpsni}" GAMING_DNS_SNI
  netfilter-persistent save || true
  mkdir -p /etc/iptables
  ipset save > /etc/iptables/ipsets || true

  install -d -m 0755 /opt/gaming-dns-sni /etc/gaming-dns-sni /var/lib/gaming-dns-sni
  install -m 0755 "${repo_dir}/backend/sni-agent/sni_usage_agent.py" /opt/gaming-dns-sni/sni_usage_agent.py
  install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-sni/diagnostics.py

  cat > /etc/gaming-dns-sni/config.env <<EOF
IRAN_AGENT_URL=${iran_url}
API_SECRET=${api_secret}
IRAN_TLS_FINGERPRINT=${tls_fp}
NGINX_USAGE_LOG=/var/log/nginx/sni-usage.log
STATE_OFFSET_FILE=/var/lib/gaming-dns-sni/offset.json
FLUSH_INTERVAL_SECONDS=20
ENFORCE_SNI_IPSET=1
SNI_IPSET_NAME=sni_users
SNI_IPSET_TIMEOUT_SECONDS=86400
SYNC_INTERVAL_SECONDS=5
PERSIST_IPSET_FILE=/etc/iptables/ipsets
DRY_RUN_IPSET=0
EOF
  chmod 0600 /etc/gaming-dns-sni/config.env

  cat > /etc/systemd/system/gaming-dns-sni.service <<'EOF'
[Unit]
Description=Gaming DNS SNI Proxy Usage Meter Agent
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /opt/gaming-dns-sni/sni_usage_agent.py --config /etc/gaming-dns-sni/config.env
Restart=always
RestartSec=3
RestartPreventExitStatus=2 98

[Install]
WantedBy=multi-user.target
EOF

  echo "[4/4] Starting gaming-dns-sni.service..."
  systemctl daemon-reload
  systemctl enable --now gaming-dns-sni.service
  systemctl restart gaming-dns-sni.service
  verify_service_active "gaming-dns-sni"
  record_installed_version "${repo_dir}"
  log_event "INFO" "SNI_OK" "SNI Proxy and 10 GB usage meter are active."
  echo "SNI Proxy + 10 GB Usage Meter is active!"
}

setup_foreign_sni() {
  local repo_dir="$1"
  local token="${2:-}"
  local combined_tok="${token}"

  echo ""
  echo "${C_BCYAN}${C_BOLD}── Combined 2-Server Setup: Foreign 3X-UI + SNI Proxy ──${C_RESET}"
  echo "${C_DIM}Preflight checking both Foreign API (:8787) and SNI Proxy (:443) before making changes...${C_RESET}"
  if [[ ! -f "${XUI_DB_DEFAULT}" ]]; then
    die_code "E_XUI_MISSING" "Sanaei 3X-UI database not found at ${XUI_DB_DEFAULT}." "Run combined mode on the Foreign server hosting x-ui.db."
  fi
  preflight_ports "${repo_dir}" "foreign"
  preflight_ports "${repo_dir}" "sni"

  if [[ -z "${combined_tok}" ]]; then
    local detected_ip="" foreign_ip="" iran_ip="" doh_domain="" api_secret="" tls_fp=""
    detected_ip="$(detect_public_ip || true)"
    foreign_ip="$(prompt_ipv4 "Combined Foreign+SNI server IP" "${detected_ip}")"
    iran_ip="$(prompt_ipv4 "Iran DNS server IP" "")"
    read -r -p "Optional Iran DoH/Edge domain pointing to ${iran_ip} (leave blank to skip): " doh_domain </dev/tty
    doh_domain="$(echo "${doh_domain}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"
    if [[ -n "${doh_domain}" ]]; then
      if ! python3 -c "import re,sys; sys.exit(0 if re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', sys.argv[1]) else 1)" "${doh_domain}"; then
        echo "  [!] Invalid domain format; skipping Iran Edge domain." >&2
        doh_domain=""
      fi
    fi
    read -r -p "API_SECRET from Iran step [1] (Enter to generate new): " api_secret </dev/tty
    api_secret="$(echo "${api_secret}" | tr -d '[:space:]')"
    if [[ -z "${api_secret}" ]]; then
      api_secret="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
    fi
    while [[ -z "${tls_fp}" ]]; do
      read -r -p "Iran TLS fingerprint (64-char SHA-256 hex from Iran step [1]): " tls_fp </dev/tty
      tls_fp="$(echo "${tls_fp}" | tr -d '[:space:]:' | tr '[:upper:]' '[:lower:]')"
      if [[ ! "${tls_fp}" =~ ^[0-9a-f]{64}$ ]]; then
        echo "  [!] Enter a valid 64-character SHA-256 hex fingerprint (required for TLS pinning)." >&2
        tls_fp=""
      fi
    done
    combined_tok="$(make_setup_token "https://${iran_ip}:9853" "${api_secret}" "${tls_fp}" "${iran_ip}" "${foreign_ip}" "${foreign_ip}" "${doh_domain}")"
  fi

  echo ""
  echo "${C_CYAN}[Part 1/2] Installing Foreign 3X-UI API (read-only x-ui.db + sub UI)...${C_RESET}"
  setup_foreign "${repo_dir}" "${combined_tok}"

  echo ""
  echo "${C_CYAN}[Part 2/2] Installing Destination SNI Proxy (Nginx stream :443 + sni_users + 10 GB meter)...${C_RESET}"
  setup_sni "${repo_dir}" "${combined_tok}"

  echo ""
  echo "============================================================"
  echo "  ${C_GREEN}${C_BOLD}✔ 2-Server Combined Setup Complete!${C_RESET}"
  echo "  - Foreign API: gaming-dns-foreign (:8787, read-only x-ui.db)"
  echo "  - SNI Proxy:   Nginx stream :443 + sni_users DROP + 10 GB meter"
  echo "============================================================"
}

setup_foreign_wizard() {
  local repo_dir="$1"
  echo ""
  echo "${C_BCYAN}${C_BOLD}── Foreign Server Setup ──${C_RESET}"
  echo "  What should be installed on THIS Foreign server?"
  echo "    ${C_GREEN}1)${C_RESET} Combined: 3X-UI Panel + SNI Proxy  ${C_DIM}(2-Server Mode; needs TCP :443 free)${C_RESET}"
  echo "    ${C_GREEN}2)${C_RESET} 3X-UI Panel Only                   ${C_DIM}(3-Server Mode; read-only x-ui.db + sub UI)${C_RESET}"
  echo "    ${C_GREEN}3)${C_RESET} SNI Proxy Only                     ${C_DIM}(3-Server Mode; dedicated Nginx :443 + 10 GB meter)${C_RESET}"
  echo "    ${C_DIM}0) Back / Cancel${C_RESET}"
  echo ""
  local mode_opt=""
  read -r -p "  Select mode [1-3]: " mode_opt </dev/tty
  case "${mode_opt}" in
    0|"") return 0 ;;
    1|2|3) ;;
    *) echo "${C_RED}Invalid selection.${C_RESET}"; return 1 ;;
  esac
  local pasted_tok=""
  read -r -p "  Paste Pairing Token from Iran step [1] (Enter for manual setup): " pasted_tok </dev/tty
  pasted_tok="$(echo "${pasted_tok}" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; s/^"//; s/"$//; s/^'"'"'//; s/'"'"'$//')"
  case "${mode_opt}" in
    1) setup_foreign_sni "${repo_dir}" "${pasted_tok}" ;;
    2) setup_foreign "${repo_dir}" "${pasted_tok}" ;;
    3) setup_sni "${repo_dir}" "${pasted_tok}" ;;
  esac
}

diagnostics_menu() {
  local repo_dir="$1"
  echo ""
  echo "${C_BCYAN}${C_BOLD}── Test, Status & Logs ──${C_RESET}"
  echo "    ${C_CYAN}1)${C_RESET} Full Connection, Ping & Games Test ${C_DIM}(2-Server / 3-Server Auto-Detect)${C_RESET}"
  echo "    ${C_CYAN}2)${C_RESET} Local Status & VPN Conflict Check  ${C_DIM}(Services, Ports, ipset & x-ui.db)${C_RESET}"
  echo "    ${C_CYAN}3)${C_RESET} View Logs & Error Details          ${C_DIM}(Redacted Setup & Service Logs)${C_RESET}"
  echo "    ${C_DIM}0) Back / Cancel${C_RESET}"
  echo ""
  local sub_opt=""
  read -r -p "  Select option: " sub_opt </dev/tty
  case "${sub_opt}" in
    1) run_3server_test "${repo_dir}" ;;
    2) show_status "${repo_dir}" ;;
    3) show_logs "${repo_dir}" ;;
    0|"") return 0 ;;
    *) echo "${C_RED}Invalid selection.${C_RESET}"; return 1 ;;
  esac
}

toggle_service_menu() {
  local repo_dir="$1"
  echo ""
  echo "${C_BCYAN}${C_BOLD}── Pause / Resume Service ──${C_RESET}"
  echo "    ${C_YELLOW}1)${C_RESET} Pause Service Temporarily          ${C_DIM}(Stop DNS/SNI & Hide Card — Keep Config)${C_RESET}"
  echo "    ${C_GREEN}2)${C_RESET} Resume Service                     ${C_DIM}(Restart Services & Show Card)${C_RESET}"
  echo "    ${C_DIM}0) Back / Cancel${C_RESET}"
  echo ""
  local tog_opt=""
  read -r -p "  Select option: " tog_opt </dev/tty
  case "${tog_opt}" in
    1) disable_service ;;
    2) enable_service "${repo_dir}" ;;
    0|"") return 0 ;;
    *) echo "${C_RED}Invalid selection.${C_RESET}"; return 1 ;;
  esac
}

remote_iran_admin_call() {
  local endpoint="$1"
  local payload_json="$2"
  [[ -f /etc/gaming-dns-foreign/config.env ]] || return 1
  python3 - "$endpoint" "$payload_json" <<'PYEOF'
import sys
sys.path.insert(0, "/opt/gaming-dns-foreign")
import foreign_dns_api
cfg = foreign_dns_api.ForeignConfig.load("/etc/gaming-dns-foreign/config.env")
client = foreign_dns_api.IranAgentClient(cfg.iran_agent_url, cfg.api_secret, timeout=6.0, tls_fingerprint=cfg.iran_tls_fingerprint)
import json
res = client._request("POST", sys.argv[1], json.loads(sys.argv[2]))
print(res)
PYEOF
}

disable_service() {
  echo "[*] Disabling Gaming DNS cleanly (x-ui.db untouched)..."
  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    remote_iran_admin_call "/v1/admin/state" '{"enabled": false}' || true
    systemctl stop gaming-dns-foreign.service 2>/dev/null || true
    systemctl disable gaming-dns-foreign.service 2>/dev/null || true
    if [[ -f "${BACKUP_DIR}/velora_index.orig.html" ]]; then
      cp -a "${BACKUP_DIR}/velora_index.orig.html" "${VELORA_HTML}"
    elif [[ -f "${BACKUP_DIR}/velora_index.nodns.html" ]]; then
      cp -a "${BACKUP_DIR}/velora_index.nodns.html" "${VELORA_HTML}"
    fi
    touch "${VELORA_HTML}" 2>/dev/null || true
    echo "  -> Foreign API stopped & ${VELORA_HTML} restored to normal mode."
  fi

  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    ipset flush dns_users 2>/dev/null || true
    systemctl stop gaming-dns-iran.service 2>/dev/null || true
    systemctl disable gaming-dns-iran.service 2>/dev/null || true
    echo "  -> Iran Agent stopped & ipset dns_users flushed."
  fi

  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    ipset flush sni_users 2>/dev/null || true
    systemctl stop gaming-dns-sni.service 2>/dev/null || true
    systemctl disable gaming-dns-sni.service 2>/dev/null || true
    echo "  -> SNI usage meter stopped & ipset sni_users flushed."
  fi
}

enable_service() {
  local repo_dir="$1"
  echo "[*] Re-enabling Gaming DNS..."
  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    systemctl enable --now gaming-dns-iran.service
    systemctl restart gaming-dns-iran.service
    echo "  -> Iran Agent started."
  fi

  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    local doh_edge_dom=""
    doh_edge_dom="$(grep -E '^DOH_EDGE_DOMAIN=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- || true)"
    local ssl_cert_val=""
    ssl_cert_val="$(grep -E '^SSL_CERT_FILE=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- || true)"
    local api_port_html=""
    local api_base_url_html=""
    if [[ -n "${doh_edge_dom}" ]]; then
      api_base_url_html="https://${doh_edge_dom}"
      api_port_html=""
    elif [[ -n "${ssl_cert_val}" ]] && grep -q '^LISTEN_HOST=0.0.0.0' /etc/gaming-dns-foreign/config.env; then
      api_port_html="$(grep -E '^LISTEN_PORT=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- || true)"
    fi
    python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
      --mode enable-html \
      --input "${repo_dir}/index.html" \
      --api-port "${api_port_html}" \
      --api-base-url "${api_base_url_html}" \
      --announce-en-file /etc/gaming-dns-foreign/announce_en.txt \
      --brand-en-file /etc/gaming-dns-foreign/brand_en.txt \
      --output "${VELORA_HTML}"
    chmod 0644 "${VELORA_HTML}"
    local html_ver
    html_ver="$(python3 - "${repo_dir}/index.html" <<'PYEOF'
import hashlib, sys
from pathlib import Path
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest()[:12])
PYEOF
)"
    local src_rev="local"
    if [[ -d "${repo_dir}/.git" ]] && command -v git >/dev/null 2>&1; then
      src_rev="$(git -C "${repo_dir}" rev-parse --short HEAD 2>/dev/null || echo "local")"
    fi
    echo "  -> Deployed latest index.html (commit=${src_rev}, sha256=${html_ver}) to ${VELORA_HTML}"
    echo "  -> x-ui.db untouched (read-only)."
    systemctl enable --now gaming-dns-foreign.service
    systemctl restart gaming-dns-foreign.service
    sleep 1
    remote_iran_admin_call "/v1/admin/state" '{"enabled": true}' || true
    echo "  -> Foreign API started."
  fi

  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    systemctl enable --now gaming-dns-sni.service
    echo "  -> SNI usage meter started."
  fi
}

update_service() {
  local repo_dir="$1"
  local has_iran=0 has_foreign=0 has_sni=0
  local roles=()
  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    has_iran=1
    roles+=("Iran DNS")
  fi
  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    has_foreign=1
    roles+=("Foreign 3X-UI")
  fi
  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    has_sni=1
    roles+=("SNI Proxy")
  fi

  if [[ "${has_iran}" -eq 0 && "${has_foreign}" -eq 0 && "${has_sni}" -eq 0 ]]; then
    echo "${C_YELLOW}[!] No GamingDns role is installed on this server yet.${C_RESET}"
    echo "    Run setup options 1 or 2 first."
    return 0
  fi

  local role_txt=""
  local IFS=" + "
  role_txt="${roles[*]}"
  unset IFS

  local old_ver old_rev new_ver new_rev
  old_ver="$(read_installed_version)"
  old_rev="$(read_installed_rev)"
  new_ver="$(read_repo_version "${repo_dir}")"
  new_rev="$(read_repo_rev "${repo_dir}")"

  echo ""
  echo "${C_BCYAN}${C_BOLD}── GamingDns Smart In-Place Update ──${C_RESET}"
  echo "  Detected Server Role: ${C_BOLD}${role_txt}${C_RESET}"
  echo "  Version: ${C_DIM}${old_ver:-legacy} [${old_rev:-unknown}]${C_RESET}  →  ${C_GREEN}${C_BOLD}v${new_ver} [${new_rev}]${C_RESET}"
  echo "  ${C_DIM}(Existing API_SECRET, TLS pins, ipset memberships & x-ui.db are preserved untouched.)${C_RESET}"
  echo ""

  local bak_dir
  bak_dir="$(mktemp -d /tmp/gaming-dns-upd.XXXXXX)"
  local sub_updated="n/a"

  if [[ "${has_iran}" -eq 1 ]]; then
    echo "${C_CYAN}[Iran DNS]${C_RESET} Updating agent, gaming domains, Unbound (serve-expired), dnsdist & Edge Nginx..."
    local iran_env="/etc/gaming-dns-agent/config.env"
    local sni_ip doh_domain api_secret foreign_ip
    sni_ip="$(grep -E '^SNI_PROXY_IP=' "${iran_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    doh_domain="$(grep -E '^DOH_DOMAIN=' "${iran_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    api_secret="$(grep -E '^API_SECRET=' "${iran_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    foreign_ip="$(grep -E '^ALLOWED_FOREIGN_IPS=' "${iran_env}" | cut -d= -f2- | cut -d, -f1 | tr -d '[:space:]' || true)"
    sni_ip="${sni_ip:-${foreign_ip}}"

    [[ -f /etc/unbound/unbound.conf.d/gaming-dns.conf ]] && cp -a /etc/unbound/unbound.conf.d/gaming-dns.conf "${bak_dir}/unbound.conf"
    [[ -f /etc/dnsdist/dnsdist.conf ]] && cp -a /etc/dnsdist/dnsdist.conf "${bak_dir}/dnsdist.conf"
    [[ -f /etc/nginx/sites-available/gaming-dns-doh.conf ]] && cp -a /etc/nginx/sites-available/gaming-dns-doh.conf "${bak_dir}/nginx-doh.conf"

    install -m 0755 "${repo_dir}/backend/iran-agent/iran_dns_agent.py" /opt/gaming-dns-agent/iran_dns_agent.py
    install -m 0755 "${repo_dir}/backend/shared/render_dns_configs.py" /opt/gaming-dns-agent/render_dns_configs.py
    install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-agent/diagnostics.py
    install -m 0644 "${repo_dir}/backend/shared/gaming_domains.txt" /opt/gaming-dns-agent/gaming_domains.txt
    write_iran_self_uninstall

    local fwd_parsed dot_ok="0" forward_addrs=""
    fwd_parsed="$(python3 - <<'PYEOF'
import re
from pathlib import Path
PROV = {
    "1.1.1.1": "cloudflare", "1.0.0.1": "cloudflare",
    "9.9.9.9": "quad9", "149.112.112.112": "quad9",
    "8.8.8.8": "google", "8.8.4.4": "google",
    "208.67.222.222": "opendns", "208.67.220.220": "opendns",
    "94.140.14.14": "adguard", "94.140.15.15": "adguard",
}
p = Path("/etc/unbound/unbound.conf.d/gaming-dns.conf")
if not p.is_file():
    print("0"); print(""); raise SystemExit(0)
txt = p.read_text(encoding="utf-8", errors="ignore")
dot = "1" if re.search(r"^\s*forward-tls-upstream:\s*yes\b", txt, re.M | re.I) else "0"
addrs = re.findall(r"^\s*forward-addr:\s*(\S+)", txt, re.M)
provs = {PROV.get(a.split("@", 1)[0].split("#", 1)[0].strip(), a.split("@", 1)[0].strip()) for a in addrs}
# Auto-reprobe legacy mixed-provider upstreams (e.g. OpenDNS + Quad9) so DNS leak shows 1 clean provider.
if len(provs) != 1:
    print("0"); print("")
else:
    print(dot)
    print(",".join(addrs))
PYEOF
)"
    dot_ok="$(echo "${fwd_parsed}" | sed -n '1p')"
    forward_addrs="$(echo "${fwd_parsed}" | sed -n '2p')"
    if [[ -z "${forward_addrs}" ]]; then
      local probe_json probe_parsed
      probe_json="$(python3 "${repo_dir}/backend/iran-agent/iran_dns_agent.py" --probe-upstreams 2>/dev/null || echo '{}')"
      probe_parsed="$(python3 - "${probe_json}" <<'PYEOF'
import json, sys
try:
    d = json.loads(sys.argv[1] or "{}")
except Exception:
    d = {}
print("1" if d.get("enable_dot") else "0")
print(",".join(str(a) for a in (d.get("forward_addrs") or ["1.1.1.1", "8.8.8.8"])))
PYEOF
)"
      dot_ok="$(echo "${probe_parsed}" | sed -n '1p')"
      forward_addrs="$(echo "${probe_parsed}" | sed -n '2p')"
    fi

    python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
      --mode unbound \
      --domains-file "${repo_dir}/backend/shared/gaming_domains.txt" \
      --sni-ip "${sni_ip}" \
      --enable-dot "${dot_ok}" \
      --forward-addrs "${forward_addrs}" \
      --output /etc/unbound/unbound.conf.d/gaming-dns.conf

    local doh_enabled=0
    local dnsdist_grp=""
    if getent group _dnsdist >/dev/null 2>&1; then
      dnsdist_grp="_dnsdist"
    elif getent group dnsdist >/dev/null 2>&1; then
      dnsdist_grp="dnsdist"
    fi
    if [[ -n "${doh_domain}" && -f "/etc/letsencrypt/live/${doh_domain}/fullchain.pem" ]]; then
      doh_enabled=1
      mkdir -p /var/lib/gaming-dns-canary /etc/systemd/system/dnsdist.service.d /etc/letsencrypt/renewal-hooks/deploy
      touch /var/lib/gaming-dns-canary/canary.log
      if [[ -n "${dnsdist_grp}" ]]; then
        chown -R "root:${dnsdist_grp}" /var/lib/gaming-dns-canary
        chmod 0770 /var/lib/gaming-dns-canary
        chmod 0660 /var/lib/gaming-dns-canary/canary.log
      else
        chmod 0750 /var/lib/gaming-dns-canary
        chmod 0640 /var/lib/gaming-dns-canary/canary.log
      fi
      cat > /etc/systemd/system/dnsdist.service.d/gaming-dns.conf <<'EOF'
[Service]
ReadWritePaths=/var/lib/gaming-dns-canary
EOF
      systemctl daemon-reload
      if [[ ! -f /etc/dnsdist/gaming-dns-state.lua ]]; then
        printf -- "-- ver=0\nreturn { service_enabled = true, allowed_ips = {}, tokens = {} }\n" > /etc/dnsdist/gaming-dns-state.lua
        [[ -n "${dnsdist_grp}" ]] && chown "root:${dnsdist_grp}" /etc/dnsdist/gaming-dns-state.lua
        chmod 0640 /etc/dnsdist/gaming-dns-state.lua
      fi
      local edge_key=""
      edge_key="$(python3 -c 'import hashlib,hmac,sys; print(hmac.new(sys.argv[1].encode("utf-8"), b"gaming-dns-edge", hashlib.sha256).hexdigest())' "${api_secret}")"
      python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
        --mode nginx-doh-conf \
        --doh-domain "${doh_domain}" \
        --doh-cert "/etc/letsencrypt/live/${doh_domain}/fullchain.pem" \
        --doh-key "/etc/letsencrypt/live/${doh_domain}/privkey.pem" \
        --doh-listen-port 8053 \
        --foreign-api-upstream "https://${foreign_ip}:8787" \
        --edge-key "${edge_key}" \
        --output /etc/nginx/sites-available/gaming-dns-doh.conf
      chown root:root /etc/nginx/sites-available/gaming-dns-doh.conf
      chmod 0600 /etc/nginx/sites-available/gaming-dns-doh.conf
      ln -sf /etc/nginx/sites-available/gaming-dns-doh.conf /etc/nginx/sites-enabled/gaming-dns-doh.conf
      cat > /etc/letsencrypt/renewal-hooks/deploy/gaming-dns-doh-reload.sh <<'EOF'
#!/usr/bin/env bash
set -e
systemctl reload nginx 2>/dev/null || true
EOF
      chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/gaming-dns-doh-reload.sh
    fi

    python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
      --mode dnsdist \
      --doh-enabled "${doh_enabled}" \
      --doh-domain "${doh_domain}" \
      --doh-listen-port 8053 \
      --state-lua-file /etc/dnsdist/gaming-dns-state.lua \
      --canary-log-file /var/lib/gaming-dns-canary/canary.log \
      --output /etc/dnsdist/dnsdist.conf
    if [[ -n "${dnsdist_grp}" ]]; then
      chown "root:${dnsdist_grp}" /etc/dnsdist/dnsdist.conf
      chmod 0640 /etc/dnsdist/dnsdist.conf
    else
      chmod 0644 /etc/dnsdist/dnsdist.conf
    fi

    local chk=""
    if ! chk="$(unbound-checkconf 2>&1)"; then
      [[ -f "${bak_dir}/unbound.conf" ]] && cp -a "${bak_dir}/unbound.conf" /etc/unbound/unbound.conf.d/gaming-dns.conf
      [[ -f "${bak_dir}/dnsdist.conf" ]] && cp -a "${bak_dir}/dnsdist.conf" /etc/dnsdist/dnsdist.conf
      [[ -f "${bak_dir}/nginx-doh.conf" ]] && cp -a "${bak_dir}/nginx-doh.conf" /etc/nginx/sites-available/gaming-dns-doh.conf
      rm -rf "${bak_dir}"
      die_code "E_UNBOUND_CHECK" "Update rolled back (Unbound check failed): ${chk}" "Old config restored cleanly."
    fi
    if ! chk="$(dnsdist --check-config -C /etc/dnsdist/dnsdist.conf 2>&1)"; then
      if ! chk="$(dnsdist --check-config 2>&1)"; then
        [[ -f "${bak_dir}/unbound.conf" ]] && cp -a "${bak_dir}/unbound.conf" /etc/unbound/unbound.conf.d/gaming-dns.conf
        [[ -f "${bak_dir}/dnsdist.conf" ]] && cp -a "${bak_dir}/dnsdist.conf" /etc/dnsdist/dnsdist.conf
        [[ -f "${bak_dir}/nginx-doh.conf" ]] && cp -a "${bak_dir}/nginx-doh.conf" /etc/nginx/sites-available/gaming-dns-doh.conf
        rm -rf "${bak_dir}"
        die_code "E_DNSDIST_CHECK" "Update rolled back (dnsdist check failed): ${chk}" "Old config restored cleanly."
      fi
    fi
    if [[ "${doh_enabled}" -eq 1 ]]; then
      if ! chk="$(nginx -t 2>&1)"; then
        [[ -f "${bak_dir}/unbound.conf" ]] && cp -a "${bak_dir}/unbound.conf" /etc/unbound/unbound.conf.d/gaming-dns.conf
        [[ -f "${bak_dir}/dnsdist.conf" ]] && cp -a "${bak_dir}/dnsdist.conf" /etc/dnsdist/dnsdist.conf
        [[ -f "${bak_dir}/nginx-doh.conf" ]] && cp -a "${bak_dir}/nginx-doh.conf" /etc/nginx/sites-available/gaming-dns-doh.conf
        rm -rf "${bak_dir}"
        die_code "E_NGINX_TEST" "Update rolled back (Nginx check failed): ${chk}" "Old config restored cleanly."
      fi
    fi

    systemctl stop dnsdist 2>/dev/null || true
    systemctl restart unbound
    verify_service_active "unbound"
    systemctl restart dnsdist
    verify_service_active "dnsdist"
    if [[ "${doh_enabled}" -eq 1 ]]; then
      systemctl restart nginx
      verify_service_active "nginx"
    fi
    systemctl restart gaming-dns-iran.service
    verify_service_active "gaming-dns-iran"
    echo "  ${C_GREEN}✔${C_RESET} Iran DNS updated & restarted."
  fi

  if [[ "${has_foreign}" -eq 1 ]]; then
    echo "${C_CYAN}[Foreign 3X-UI]${C_RESET} Updating validator API, gaming domains & sub template (x-ui.db untouched)..."
    local f_env="/etc/gaming-dns-foreign/config.env"
    local doh_edge_dom ssl_cert_val api_port_html="" api_base_url_html=""
    doh_edge_dom="$(grep -E '^DOH_EDGE_DOMAIN=' "${f_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    ssl_cert_val="$(grep -E '^SSL_CERT_FILE=' "${f_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    if [[ -n "${doh_edge_dom}" ]]; then
      api_base_url_html="https://${doh_edge_dom}"
      api_port_html=""
    elif [[ -n "${ssl_cert_val}" ]] && grep -q '^LISTEN_HOST=0.0.0.0' "${f_env}"; then
      api_port_html="$(grep -E '^LISTEN_PORT=' "${f_env}" | cut -d= -f2- | tr -d '[:space:]' || true)"
    fi

    [[ -f "${VELORA_HTML}" ]] && cp -a "${VELORA_HTML}" "${bak_dir}/velora_index.html"
    install -m 0755 "${repo_dir}/backend/foreign-api/foreign_dns_api.py" /opt/gaming-dns-foreign/foreign_dns_api.py
    install -m 0755 "${repo_dir}/backend/shared/render_dns_configs.py" /opt/gaming-dns-foreign/render_dns_configs.py
    install -m 0755 "${repo_dir}/backend/shared/set_announce_en.py" /opt/gaming-dns-foreign/set_announce_en.py
    install -m 0755 "${repo_dir}/backend/shared/set_brand_en.py" /opt/gaming-dns-foreign/set_brand_en.py
    install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-foreign/diagnostics.py
    install -m 0644 "${repo_dir}/backend/shared/gaming_domains.txt" /opt/gaming-dns-foreign/gaming_domains.txt
    install -m 0644 "${repo_dir}/backend/shared/iran_ipv4.txt" /opt/gaming-dns-foreign/iran_ipv4.txt
    install -m 0644 "${repo_dir}/index.html" /opt/gaming-dns-foreign/index.html.template
    ln -sf /opt/gaming-dns-foreign/set_announce_en.py /usr/local/bin/gaming-dns-announce
    ln -sf /opt/gaming-dns-foreign/set_brand_en.py /usr/local/bin/gaming-dns-brand

    mkdir -p "${VELORA_DIR}" "${BACKUP_DIR}"
    if ! (
      python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
        --mode disable-html \
        --input "${repo_dir}/index.html" \
        --announce-en-file /etc/gaming-dns-foreign/announce_en.txt \
        --brand-en-file /etc/gaming-dns-foreign/brand_en.txt \
        --output "${BACKUP_DIR}/velora_index.nodns.html" &&
      python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
        --mode enable-html \
        --input "${repo_dir}/index.html" \
        --api-port "${api_port_html}" \
        --api-base-url "${api_base_url_html}" \
        --announce-en-file /etc/gaming-dns-foreign/announce_en.txt \
        --brand-en-file /etc/gaming-dns-foreign/brand_en.txt \
        --output "${VELORA_HTML}"
    ); then
      [[ -f "${bak_dir}/velora_index.html" ]] && cp -a "${bak_dir}/velora_index.html" "${VELORA_HTML}"
      rm -rf "${bak_dir}"
      die_code "E_HTML_UPDATE" "Failed rendering updated subscription template; previous template restored."
    fi
    chmod 0644 "${VELORA_HTML}"
    if [[ -f /etc/nginx/snippets/gaming-dns-api.conf && -f "${repo_dir}/backend/foreign-api/nginx-snippet.conf" ]]; then
      install -m 0644 "${repo_dir}/backend/foreign-api/nginx-snippet.conf" /etc/nginx/snippets/gaming-dns-api.conf
    fi
    sub_updated="UPDATED (v${new_ver} / ${new_rev})"
    systemctl restart gaming-dns-foreign.service
    verify_service_active "gaming-dns-foreign"
    echo "  ${C_GREEN}✔${C_RESET} Foreign API & sub page (${VELORA_HTML}) updated."
  fi

  if [[ "${has_sni}" -eq 1 ]]; then
    echo "${C_CYAN}[SNI Proxy]${C_RESET} Updating stream map, tcp_nodelay/resolver tuning & usage meter..."
    [[ -f /etc/nginx/sni-domains.map ]] && cp -a /etc/nginx/sni-domains.map "${bak_dir}/sni-domains.map"
    [[ -f /etc/nginx/nginx.conf ]] && cp -a /etc/nginx/nginx.conf "${bak_dir}/nginx.conf"

    install -m 0755 "${repo_dir}/backend/sni-agent/sni_usage_agent.py" /opt/gaming-dns-sni/sni_usage_agent.py
    install -m 0755 "${repo_dir}/backend/shared/diagnostics.py" /opt/gaming-dns-sni/diagnostics.py

    python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
      --mode nginx-map \
      --domains-file "${repo_dir}/backend/shared/gaming_domains.txt" \
      --output /etc/nginx/sni-domains.map
    python3 "${repo_dir}/backend/shared/render_dns_configs.py" \
      --mode nginx-stream-conf \
      --map-file /etc/nginx/sni-domains.map \
      --usage-log /var/log/nginx/sni-usage.log \
      --output /etc/nginx/nginx.conf

    local sni_chk=""
    if ! sni_chk="$(nginx -t 2>&1)"; then
      [[ -f "${bak_dir}/sni-domains.map" ]] && cp -a "${bak_dir}/sni-domains.map" /etc/nginx/sni-domains.map
      [[ -f "${bak_dir}/nginx.conf" ]] && cp -a "${bak_dir}/nginx.conf" /etc/nginx/nginx.conf
      rm -rf "${bak_dir}"
      die_code "E_NGINX_TEST" "Update rolled back (SNI Nginx check failed): ${sni_chk}" "Old SNI config restored cleanly."
    fi
    systemctl restart nginx
    verify_service_active "nginx"
    local sni_nginx_user="www-data"
    sni_nginx_user="$(resolve_nginx_user)"
    configure_sni_logrotate "${sni_nginx_user:-www-data}" "/var/log/nginx/sni-usage.log"
    systemctl restart gaming-dns-sni.service
    verify_service_active "gaming-dns-sni"
    echo "  ${C_GREEN}✔${C_RESET} SNI Proxy & 10 GB usage meter updated."
  fi

  rm -rf "${bak_dir}"
  record_installed_version "${repo_dir}"
  log_event "INFO" "UPDATE_OK" "Updated role='${role_txt}' from ${old_ver:-legacy}/${old_rev:-?} to v${new_ver}/${new_rev}"

  echo ""
  echo "${C_BCYAN}${C_BOLD}── Post-Update Full Health Verification ──${C_RESET}"
  local diag_py=""
  local test_rc=0
  if diag_py="$(find_diagnostics_py "${repo_dir}")" && command -v python3 >/dev/null 2>&1; then
    python3 "${diag_py}" --mode status || true
    echo ""
    local t_iran="" t_foreign="" t_sni="" t_doh="" det_ip=""
    det_ip="$(detect_public_ip || true)"
    if [[ "${has_iran}" -eq 1 ]]; then
      t_iran="${det_ip}"
      t_sni="$(grep -E '^SNI_PROXY_IP=' /etc/gaming-dns-agent/config.env | cut -d= -f2- | tr -d '[:space:]' || true)"
      t_doh="$(grep -E '^DOH_DOMAIN=' /etc/gaming-dns-agent/config.env | cut -d= -f2- | tr -d '[:space:]' || true)"
      t_foreign="$(grep -E '^ALLOWED_FOREIGN_IPS=' /etc/gaming-dns-agent/config.env | cut -d= -f2- | cut -d, -f1 | tr -d '[:space:]' || true)"
    fi
    if [[ "${has_foreign}" -eq 1 ]]; then
      t_iran="${t_iran:-$(grep -E '^DNS_PRIMARY_IP=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- | tr -d '[:space:]' || true)}"
      t_foreign="${t_foreign:-$(grep -E '^SERVER_PUBLIC_IP=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- | tr -d '[:space:]' || true)}"
      t_sni="${t_sni:-$(grep -E '^KNOWN_VPN_IPS=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- | cut -d, -f1 | tr -d '[:space:]' || true)}"
      t_doh="${t_doh:-$(grep -E '^DOH_EDGE_DOMAIN=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- | tr -d '[:space:]' || true)}"
    fi
    if [[ "${has_sni}" -eq 1 ]]; then
      t_sni="${t_sni:-${det_ip}}"
      local s_url=""
      s_url="$(grep -E '^IRAN_AGENT_URL=' /etc/gaming-dns-sni/config.env | cut -d= -f2- | tr -d '[:space:]' || true)"
      if [[ -z "${t_iran}" && -n "${s_url}" ]]; then
        t_iran="$(python3 -c "import sys,urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or '')" "${s_url}" 2>/dev/null || true)"
      fi
    fi
    if [[ -n "${t_iran}" && -n "${t_foreign}" && -n "${t_sni}" ]]; then
      if python3 "${diag_py}" --mode test-3server --iran-ip "${t_iran}" --foreign-ip "${t_foreign}" --sni-ip "${t_sni}" --doh-domain "${t_doh}"; then
        test_rc=0
      else
        test_rc=$?
      fi
    else
      echo "${C_DIM}(Tip: run option 4 to execute the full cross-server ping/games test with all server IPs.)${C_RESET}"
    fi
  fi

  local remote_badge="${C_GREEN}${C_BOLD}✔ ALL SERVERS WORKING${C_RESET}"
  [[ "${test_rc}" -ne 0 ]] && remote_badge="${C_YELLOW}${C_BOLD}⚠ Local update succeeded — a remote server (e.g. offline SNI) needs attention${C_RESET}"
  echo ""
  echo "════════════════════════════════════════════════════════════"
  echo "  ${C_GREEN}${C_BOLD}✔ Update Summary${C_RESET}"
  echo "  Server Role  : ${C_BOLD}${role_txt}${C_RESET}"
  echo "  Version      : ${old_ver:-legacy} [${old_rev:-?}] → v${new_ver} [${new_rev}]"
  echo "  Sub Template : ${sub_updated}"
  echo "  Local Update : ${C_GREEN}${C_BOLD}✔ SUCCESS${C_RESET} ${C_DIM}(code, configs & local services updated)${C_RESET}"
  echo "  Remote Check : ${remote_badge}"
  echo "  Shortcut     : Run ${C_BCYAN}gaming-dns${C_RESET} anytime to open this panel"
  echo "════════════════════════════════════════════════════════════"
}

uninstall_service() {
  local both="${1:-0}"
  UNINSTALLING=1
  if [[ "${both}" -eq 0 && -t 0 && -f /etc/gaming-dns-foreign/config.env ]]; then
    echo ""
    echo "${C_BOLD}Uninstall Scope:${C_RESET}"
    echo "  1) Remove from THIS server only (Foreign 3X-UI)"
    echo "  2) Remove from BOTH servers (Foreign + Remote Iran)"
    read -r -p "  Select [1]: " choice </dev/tty
    [[ "${choice}" == "2" ]] && both=1
  fi

  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    if [[ "${both}" -eq 1 ]]; then
      echo "${C_CYAN}[*]${C_RESET} Requesting remote self-uninstall on Iran server..."
      remote_iran_admin_call "/v1/admin/self-uninstall" '{"confirm": "UNINSTALL_GAMING_DNS"}' || \
        echo "  ${C_YELLOW}[!]${C_RESET} Could not reach Iran Agent remotely; run 'sudo bash install.sh --uninstall' on Iran server."
      sleep 2
    fi

    systemctl stop gaming-dns-foreign.service 2>/dev/null || true
    systemctl disable gaming-dns-foreign.service 2>/dev/null || true
    rm -f /etc/systemd/system/gaming-dns-foreign.service
    systemctl daemon-reload 2>/dev/null || true

    # Automatic sub template handling (zero prompt):
    # - If user had a custom sub template before install -> restore exact original.
    # - If user did NOT have a sub template -> delete our deployed index.html so 3X-UI returns to default.
    if [[ -f "${BACKUP_DIR}/velora_index.orig.html" ]]; then
      mkdir -p "${VELORA_DIR}"
      cp -a "${BACKUP_DIR}/velora_index.orig.html" "${VELORA_HTML}"
      chmod 0644 "${VELORA_HTML}" 2>/dev/null || true
      touch "${VELORA_HTML}" 2>/dev/null || true
      echo "  ${C_GREEN}[+]${C_RESET} Restored your previous subscription template: ${VELORA_HTML}"
    elif [[ -f "${VELORA_HTML}" ]] && (grep -q "GAMING_DNS_CONFIG" "${VELORA_HTML}" || [[ "$(cat "${BACKUP_DIR}/velora_had_orig" 2>/dev/null || true)" == "0" ]]); then
      rm -f "${VELORA_HTML}"
      rmdir "${VELORA_DIR}" 2>/dev/null || true
      echo "  ${C_GREEN}[+]${C_RESET} Removed GamingDns index.html (3X-UI reverted to its default subscription page)."
    fi

    rm -rf /opt/gaming-dns-foreign /etc/gaming-dns-foreign /etc/nginx/snippets/gaming-dns-api.conf /usr/local/bin/gaming-dns-announce /usr/local/bin/gaming-dns-brand
    if command -v nginx >/dev/null 2>&1 && nginx -t >/dev/null 2>&1; then
      systemctl reload nginx 2>/dev/null || true
    fi
    echo "${C_GREEN}[+]${C_RESET} Foreign Gaming DNS removed completely (x-ui.db untouched)."
  elif [[ -f "${VELORA_HTML}" ]] && grep -q "GAMING_DNS_CONFIG" "${VELORA_HTML}"; then
    # Handle leftover GamingDns template even if config.env was already removed.
    if [[ -f "${BACKUP_DIR}/velora_index.orig.html" ]]; then
      cp -a "${BACKUP_DIR}/velora_index.orig.html" "${VELORA_HTML}"
      chmod 0644 "${VELORA_HTML}" 2>/dev/null || true
      echo "  ${C_GREEN}[+]${C_RESET} Restored your previous subscription template: ${VELORA_HTML}"
    else
      rm -f "${VELORA_HTML}"
      rmdir "${VELORA_DIR}" 2>/dev/null || true
      echo "  ${C_GREEN}[+]${C_RESET} Removed leftover GamingDns index.html."
    fi
  fi

  if [[ -f /etc/gaming-dns-agent/config.env || -x /opt/gaming-dns-agent/self-uninstall.sh ]]; then
    if [[ "${both}" -eq 1 && -f /etc/gaming-dns-agent/config.env ]]; then
      local foreign_ip=""
      foreign_ip="$(grep -E '^ALLOWED_FOREIGN_IPS=' /etc/gaming-dns-agent/config.env | cut -d= -f2- | cut -d, -f1)"
      if [[ -n "${foreign_ip}" ]]; then
        echo "  ${C_CYAN}[i]${C_RESET} Note: On Foreign server (${foreign_ip}), run: bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --uninstall"
      fi
    fi
    if [[ -x /opt/gaming-dns-agent/self-uninstall.sh ]]; then
      bash /opt/gaming-dns-agent/self-uninstall.sh
    fi
    echo "${C_GREEN}[+]${C_RESET} Iran Gaming DNS removed completely (ports, firewall, certs, logs & source wiped)."
  fi

  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    systemctl stop gaming-dns-sni.service 2>/dev/null || true
    systemctl disable gaming-dns-sni.service 2>/dev/null || true
    rm -f /etc/systemd/system/gaming-dns-sni.service
    systemctl daemon-reload 2>/dev/null || true
    while iptables -C INPUT -p tcp --dport 443 -j GAMING_DNS_SNI 2>/dev/null; do
      iptables -D INPUT -p tcp --dport 443 -j GAMING_DNS_SNI 2>/dev/null || true
    done
    if command -v ip6tables >/dev/null 2>&1; then
      while ip6tables -C INPUT -p tcp --dport 443 -j DROP 2>/dev/null; do
        ip6tables -D INPUT -p tcp --dport 443 -j DROP 2>/dev/null || true
      done
    fi
    iptables -F GAMING_DNS_SNI 2>/dev/null || true
    iptables -X GAMING_DNS_SNI 2>/dev/null || true
    ipset destroy sni_users 2>/dev/null || true
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save 2>/dev/null || true
    fi
    if command -v ipset >/dev/null 2>&1 && [[ -d /etc/iptables ]]; then
      ipset save > /etc/iptables/ipsets 2>/dev/null || true
    fi
    if [[ -f "${BACKUP_DIR}/nginx.conf.orig" ]]; then
      cp -a "${BACKUP_DIR}/nginx.conf.orig" /etc/nginx/nginx.conf
      if nginx -t >/dev/null 2>&1; then
        systemctl restart nginx || true
      else
        echo "  ${C_YELLOW}[!]${C_RESET} Restored nginx.conf.orig failed nginx -t; nginx not restarted."
      fi
    fi
    rm -f /etc/nginx/sni-domains.map
    rm -rf /opt/gaming-dns-sni /etc/gaming-dns-sni /var/lib/gaming-dns-sni /etc/logrotate.d/gaming-dns-sni
    echo "${C_GREEN}[+]${C_RESET} SNI Proxy & usage meter removed completely."
  fi

  # Final spotless wipe of all GamingDns backups, logs, version metadata, and synced source cache
  rm -rf "${BACKUP_DIR}" "${LOG_DIR}" "${SRC_DIR}" "${STATE_META_DIR}"
  rm -f /usr/local/bin/gaming-dns
  echo "${C_GREEN}${C_BOLD}✔ Uninstall complete — server cleaned.${C_RESET}"
}

run_3server_test() {
  local repo_dir="${1:-}"
  local def_iran="" def_foreign="" def_sni="" def_doh=""
  local detected_ip=""
  detected_ip="$(detect_public_ip || true)"

  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    def_iran="${detected_ip}"
    def_sni="$(grep -E '^SNI_PROXY_IP=' /etc/gaming-dns-agent/config.env | cut -d= -f2- || true)"
    def_doh="$(grep -E '^DOH_DOMAIN=' /etc/gaming-dns-agent/config.env | cut -d= -f2- || true)"
    def_foreign="$(grep -E '^ALLOWED_FOREIGN_IPS=' /etc/gaming-dns-agent/config.env | cut -d= -f2- | cut -d, -f1 || true)"
  fi
  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    def_iran="${def_iran:-$(grep -E '^DNS_PRIMARY_IP=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- || true)}"
    def_foreign="${def_foreign:-$(grep -E '^SERVER_PUBLIC_IP=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- || true)}"
    def_sni="${def_sni:-$(grep -E '^KNOWN_VPN_IPS=' /etc/gaming-dns-foreign/config.env | cut -d= -f2- | cut -d, -f1 || true)}"
  fi
  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    def_sni="${def_sni:-${detected_ip}}"
    local sni_iran_url=""
    sni_iran_url="$(grep -E '^IRAN_AGENT_URL=' /etc/gaming-dns-sni/config.env | cut -d= -f2- || true)"
    if [[ -z "${def_iran}" && -n "${sni_iran_url}" ]]; then
      def_iran="$(python3 -c "import sys,urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname or '')" "${sni_iran_url}" 2>/dev/null || true)"
    fi
  fi

  echo ""
  echo "${C_BCYAN}${C_BOLD}── Full Connection, Port, Ping & Metering Test (2-Server / 3-Server) ──${C_RESET}"
  local iran_ip foreign_ip sni_ip doh_domain
  iran_ip="$(prompt_ipv4 "  Iran DNS server IP" "${def_iran}")"
  foreign_ip="$(prompt_ipv4 "  Foreign 3X-UI server IP" "${def_foreign}")"
  sni_ip="$(prompt_ipv4 "  Destination SNI Proxy IP (Enter = same as Foreign)" "${def_sni:-${foreign_ip}}")"
  read -r -p "  DoH domain (optional, Enter to skip) [${def_doh}]: " doh_domain </dev/tty
  doh_domain="$(echo "${doh_domain:-${def_doh}}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]' | sed 's/\.$//')"

  local diag_py=""
  diag_py="$(find_diagnostics_py "${repo_dir}")" || die_code "E_DIAG_MISSING" "diagnostics.py not found." "Re-run installer with internet access."
  echo ""
  python3 "${diag_py}" \
    --mode test-3server \
    --iran-ip "${iran_ip}" \
    --foreign-ip "${foreign_ip}" \
    --sni-ip "${sni_ip}" \
    --doh-domain "${doh_domain}" || true
}

term_cols() {
  local cols=""
  if command -v tput >/dev/null 2>&1; then
    cols="$(tput cols 2>/dev/null || true)"
  fi
  if [[ -z "${cols}" || ! "${cols}" =~ ^[0-9]+$ ]]; then
    cols="${COLUMNS:-80}"
  fi
  if [[ "${cols}" -lt 36 ]]; then
    cols=36
  fi
  echo "${cols}"
}

print_banner() {
  local repo_dir="${1:-}"
  local repo_ver latest_ver rev inst_ver inst_rev has_any="0"
  repo_ver="$(read_repo_version "${repo_dir}")"
  latest_ver="$(fetch_remote_version "${repo_dir}")"
  rev="$(read_repo_rev "${repo_dir}")"
  inst_ver="$(read_installed_version)"
  inst_rev="$(read_installed_rev)"

  local roles=()
  local running=0 total=0
  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    has_any="1"
    roles+=("Iran DNS")
    total=$((total + 1))
    systemctl is-active --quiet gaming-dns-iran 2>/dev/null && running=$((running + 1))
  fi
  if [[ -f /etc/gaming-dns-foreign/config.env ]]; then
    has_any="1"
    roles+=("Foreign 3X-UI")
    total=$((total + 1))
    systemctl is-active --quiet gaming-dns-foreign 2>/dev/null && running=$((running + 1))
  fi
  if [[ -f /etc/gaming-dns-sni/config.env ]]; then
    has_any="1"
    roles+=("SNI Proxy")
    total=$((total + 1))
    systemctl is-active --quiet gaming-dns-sni 2>/dev/null && running=$((running + 1))
  fi

  UPDATE_STATE="$(compare_update_state "${inst_ver}" "${latest_ver}" "${inst_rev}" "${rev}" "${has_any}")"
  local upd_plain="" upd_badge=""
  case "${UPDATE_STATE}" in
    NEW_VERSION)
      upd_plain="UPDATE AVAILABLE: v${inst_ver} -> v${latest_ver} (Option 3)"
      upd_badge="${C_YELLOW}${C_BOLD}UPDATE AVAILABLE: v${inst_ver} -> v${latest_ver} (Option 3)${C_RESET}"
      ;;
    LEGACY_UNVERSIONED)
      upd_plain="UPDATE AVAILABLE: legacy -> v${latest_ver} (Option 3)"
      upd_badge="${C_YELLOW}${C_BOLD}UPDATE AVAILABLE: legacy -> v${latest_ver} (Option 3)${C_RESET}"
      ;;
    NEW_PATCH)
      upd_plain="New update ready (${inst_rev} -> ${rev}) (Option 3)"
      upd_badge="${C_BCYAN}${C_BOLD}New update ready (${inst_rev} -> ${rev}) (Option 3)${C_RESET}"
      ;;
    UP_TO_DATE)
      upd_plain="Up to date (v${inst_ver})"
      upd_badge="${C_GREEN}Up to date (v${inst_ver})${C_RESET}"
      ;;
    *)
      upd_plain="Latest GitHub release: v${latest_ver}"
      upd_badge="${C_DIM}Latest GitHub release: v${latest_ver}${C_RESET}"
      ;;
  esac

  local role_txt="Not Installed"
  local state_plain="READY TO SETUP"
  local state_badge="${C_DIM}READY TO SETUP${C_RESET}"
  if [[ "${#roles[@]}" -gt 0 ]]; then
    local IFS=" + "
    role_txt="${roles[*]}"
    unset IFS
    if [[ "${running}" -eq "${total}" ]]; then
      state_plain="RUNNING"
      state_badge="${C_GREEN}${C_BOLD}RUNNING${C_RESET}"
    elif [[ "${running}" -gt 0 ]]; then
      state_plain="PARTIAL (${running}/${total})"
      state_badge="${C_YELLOW}${C_BOLD}PARTIAL (${running}/${total})${C_RESET}"
    else
      state_plain="PAUSED / STOPPED"
      state_badge="${C_YELLOW}${C_BOLD}PAUSED / STOPPED${C_RESET}"
    fi
  fi

  local doh_d="" ip_cnt=""
  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    doh_d="$(grep -E '^DOH_DOMAIN=' /etc/gaming-dns-agent/config.env | cut -d= -f2- || true)"
    if command -v ipset >/dev/null 2>&1; then
      ip_cnt="$(ipset list dns_users 2>/dev/null | awk '/Number of entries:/{print $4}' || true)"
    fi
  fi

  local cols
  cols="$(term_cols)"
  echo ""
  if [[ "${cols}" -lt 70 ]]; then
    echo "${C_BCYAN}=== ${C_BOLD}GamingDns v${repo_ver}${C_RESET}${C_BCYAN} [${rev}] ===${C_RESET}"
    echo "  Server: ${C_BOLD}${role_txt}${C_RESET} | Status: ${state_badge}"
    echo "  ${upd_badge}"
    if [[ -f /etc/gaming-dns-agent/config.env ]]; then
      echo "  DoH: ${C_BCYAN}${doh_d:-off}${C_RESET} | IPs: ${C_BOLD}${ip_cnt:-0}${C_RESET}"
    fi
    echo "${C_DIM}----------------------------------------${C_RESET}"
    return 0
  fi

  local inner=66
  local sep=""
  printf -v sep '%*s' "${inner}" ''
  sep="${sep// /═}"

  local row_a_plain="  GAMING DNS v${repo_ver}  |  Hybrid DoH  |  SNI :443  |  [${rev}]"
  local row_a_pad=$((inner - ${#row_a_plain}))
  [[ "${row_a_pad}" -lt 0 ]] && row_a_pad=0
  local pad_a=""
  printf -v pad_a '%*s' "${row_a_pad}" ''

  local row_b_plain="  Server: ${role_txt}  |  Status: ${state_plain}"
  local row_b_pad=$((inner - ${#row_b_plain}))
  [[ "${row_b_pad}" -lt 0 ]] && row_b_pad=0
  local pad_b=""
  printf -v pad_b '%*s' "${row_b_pad}" ''

  local row_u_plain="  ${upd_plain}"
  local row_u_pad=$((inner - ${#row_u_plain}))
  [[ "${row_u_pad}" -lt 0 ]] && row_u_pad=0
  local pad_u=""
  printf -v pad_u '%*s' "${row_u_pad}" ''

  echo "${C_BCYAN}╔${sep}╗${C_RESET}"
  echo "${C_BCYAN}║${C_RESET}  ${C_BOLD}${C_GREEN}GAMING DNS v${repo_ver}${C_RESET}  ${C_DIM}|${C_RESET}  Hybrid DoH  ${C_DIM}|${C_RESET}  SNI :443  ${C_DIM}|${C_RESET}  ${C_CYAN}[${rev}]${C_RESET}${pad_a}${C_BCYAN}║${C_RESET}"
  echo "${C_BCYAN}╠${sep}╣${C_RESET}"
  echo "${C_BCYAN}║${C_RESET}  Server: ${C_BOLD}${role_txt}${C_RESET}  |  Status: ${state_badge}${pad_b}${C_BCYAN}║${C_RESET}"
  echo "${C_BCYAN}║${C_RESET}  ${upd_badge}${pad_u}${C_BCYAN}║${C_RESET}"
  if [[ -f /etc/gaming-dns-agent/config.env ]]; then
    local doh_show="${doh_d:-off}"
    local ip_show="${ip_cnt:-0}"
    local row_c_plain="  DoH: ${doh_show}  |  Registered IPs: ${ip_show}"
    local row_c_pad=$((inner - ${#row_c_plain}))
    [[ "${row_c_pad}" -lt 0 ]] && row_c_pad=0
    local pad_c=""
    printf -v pad_c '%*s' "${row_c_pad}" ''
    echo "${C_BCYAN}║${C_RESET}  DoH: ${C_BCYAN}${doh_show}${C_RESET}  |  Registered IPs: ${C_BOLD}${ip_show}${C_RESET}${pad_c}${C_BCYAN}║${C_RESET}"
  fi
  echo "${C_BCYAN}╚${sep}╝${C_RESET}"
}

show_status() {
  local repo_dir="${1:-}"
  local diag_py=""
  if diag_py="$(find_diagnostics_py "${repo_dir}")" && command -v python3 >/dev/null 2>&1; then
    python3 "${diag_py}" --mode status
    return 0
  fi
  echo "=== Gaming DNS Service Status ==="
  for svc in gaming-dns-iran gaming-dns-foreign gaming-dns-sni unbound dnsdist nginx x-ui; do
    if systemctl list-unit-files | grep -q "^${svc}\.service"; then
      printf "  %-22s %s\n" "${svc}:" "$(systemctl is-active "${svc}" 2>/dev/null || echo inactive)"
    fi
  done
  if [[ -f "${XUI_DB_DEFAULT}" ]]; then
    inspect_xui_readonly "${XUI_DB_DEFAULT}"
    echo "  velora template: $( [[ -f "${VELORA_HTML}" ]] && echo "PRESENT (${VELORA_HTML})" || echo "MISSING" )"
  fi
  if command -v ipset >/dev/null 2>&1 && ipset list dns_users >/dev/null 2>&1; then
    echo "  ipset dns_users count: $(ipset list dns_users | awk '/Number of entries:/{print $4}')"
  fi
}

show_logs() {
  local repo_dir="${1:-}"
  local diag_py=""
  if diag_py="$(find_diagnostics_py "${repo_dir}")" && command -v python3 >/dev/null 2>&1; then
    python3 "${diag_py}" --mode logs --lines 40
    return 0
  fi
  echo "=== GamingDns Setup Log (${SETUP_LOG}) ==="
  if [[ -f "${SETUP_LOG}" ]]; then
    tail -n 40 "${SETUP_LOG}" | redact_text
  else
    echo "  (no setup log entries yet)"
  fi
}

manage_announce_en() {
  local repo_dir="$1"
  local tool="/opt/gaming-dns-foreign/set_announce_en.py"
  if [[ ! -f "${tool}" ]]; then
    if [[ -f "${repo_dir}/backend/shared/set_announce_en.py" ]]; then
      tool="${repo_dir}/backend/shared/set_announce_en.py"
    else
      die_code "E_ANNOUNCE_TOOL" "set_announce_en.py not found. Run setup on the Foreign 3X-UI server first."
    fi
  fi
  if [[ ! -f /etc/gaming-dns-foreign/config.env ]]; then
    echo "${C_YELLOW}[!]${C_RESET} Foreign 3X-UI config not found on this server (/etc/gaming-dns-foreign/config.env)."
    echo "    Run this on the Foreign 3X-UI server where the subscription page is hosted."
    return 1
  fi
  python3 "${tool}" \
    --file /etc/gaming-dns-foreign/announce_en.txt \
    --brand-file /etc/gaming-dns-foreign/brand_en.txt \
    --config-env /etc/gaming-dns-foreign/config.env \
    --template /opt/gaming-dns-foreign/index.html.template \
    --renderer /opt/gaming-dns-foreign/render_dns_configs.py \
    --output "${VELORA_HTML}" \
    --nodns-output "${BACKUP_DIR}/velora_index.nodns.html"
}

manage_brand_en() {
  local repo_dir="$1"
  local tool="/opt/gaming-dns-foreign/set_brand_en.py"
  if [[ ! -f "${tool}" ]]; then
    if [[ -f "${repo_dir}/backend/shared/set_brand_en.py" ]]; then
      tool="${repo_dir}/backend/shared/set_brand_en.py"
    else
      die_code "E_BRAND_TOOL" "set_brand_en.py not found. Run setup on the Foreign 3X-UI server first."
    fi
  fi
  if [[ ! -f /etc/gaming-dns-foreign/config.env ]]; then
    echo "${C_YELLOW}[!]${C_RESET} Foreign 3X-UI config not found on this server (/etc/gaming-dns-foreign/config.env)."
    echo "    Run this on the Foreign 3X-UI server where the subscription page is hosted."
    return 1
  fi
  python3 "${tool}" \
    --file /etc/gaming-dns-foreign/brand_en.txt \
    --announce-file /etc/gaming-dns-foreign/announce_en.txt \
    --config-env /etc/gaming-dns-foreign/config.env \
    --template /opt/gaming-dns-foreign/index.html.template \
    --renderer /opt/gaming-dns-foreign/render_dns_configs.py \
    --output "${VELORA_HTML}" \
    --nodns-output "${BACKUP_DIR}/velora_index.nodns.html"
}

manage_en_branding_menu() {
  local repo_dir="$1"
  echo ""
  echo "  ── English Branding & Announcement ──"
  echo "    ${C_CYAN}1)${C_RESET} English Brand Name           ${C_DIM}(Shown in EN/LTR mode; panel title used in FA)${C_RESET}"
  echo "    ${C_CYAN}2)${C_RESET} English Announcement         ${C_DIM}(Set/Edit EN Notice for LTR Sub Page)${C_RESET}"
  echo "    ${C_DIM}0) Back${C_RESET}"
  read -r -p "  Select option: " br_opt </dev/tty
  case "${br_opt}" in
    1) manage_brand_en "${repo_dir}" ;;
    2) manage_announce_en "${repo_dir}" ;;
    0|"") return 0 ;;
    *) echo "${C_RED}Invalid option!${C_RESET}"; return 1 ;;
  esac
}

main() {
  require_root
  local old_self_sha="" new_self_sha=""
  if [[ -n "${SCRIPT_PATH}" && -f "${SCRIPT_PATH}" ]]; then
    old_self_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${SCRIPT_PATH}" 2>/dev/null || true)"
  fi
  local repo_dir
  repo_dir="$(ensure_repo_sources)"
  if [[ -z "${GAMING_DNS_REEXEC:-}" && "${repo_dir}" == "${SRC_DIR}" && -f "${SRC_DIR}/install.sh" && -n "${old_self_sha}" ]]; then
    new_self_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${SRC_DIR}/install.sh" 2>/dev/null || true)"
    if [[ -n "${new_self_sha}" && "${new_self_sha}" != "${old_self_sha}" ]]; then
      GAMING_DNS_REEXEC=1 exec bash "${SRC_DIR}/install.sh" "$@"
    fi
  fi

  local action=""
  local token=""
  local both=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --setup-iran)        action="iran"; token="${2:-}"; shift 2 ;;
      --setup-foreign-sni) action="foreign_sni"; token="${2:-}"; shift 2 ;;
      --setup-foreign)     action="foreign"; token="${2:-}"; shift 2 ;;
      --setup-sni)         action="sni"; token="${2:-}"; shift 2 ;;
      --update)             action="update"; shift ;;
      --version|-v)         echo "GamingDns v$(read_repo_version "${repo_dir}") [$(read_repo_rev "${repo_dir}")]"; exit 0 ;;
      --disable)            action="disable"; shift ;;
      --enable)             action="enable"; shift ;;
      --announce-en)        action="announce_en"; shift ;;
      --brand-en)           action="brand_en"; shift ;;
      --uninstall)          action="uninstall"; shift ;;
      --both)               both=1; shift ;;
      --status)             action="status"; shift ;;
      --logs)               action="logs"; shift ;;
      --test|--test-3server) action="test"; shift ;;
      -h|--help)
        cat <<EOF
Usage: sudo bash install.sh [option]
  (no args)                     Interactive menu
  --setup-iran <TOKEN>          Configure Iran server from pairing token
  --setup-foreign-sni <TOKEN>   Combined 2-Server setup (Foreign 3X-UI + SNI on 1 server)
  --setup-foreign <TOKEN>       Configure Foreign 3X-UI server only from pairing token
  --setup-sni <TOKEN>           Configure SNI Proxy only (:443 + 10GB meter)
  --update                      Smart in-place update from GitHub + auto health check
  --version | -v                Show GamingDns version
  --test | --test-3server       Run live 2-server / 3-server connection, ping, games & metering test
  --status                      Services, ports, DNS health, 3X-UI read-only & VPN conflict check
  --logs                        View redacted setup log & recent service journal entries
  --disable                     Pause service temporarily (keep config & hide DNS card)
  --enable                      Resume service & re-show DNS card
  --announce-en                 Set/clear the English announcement shown in LTR mode
  --brand-en                    Set/clear the English brand name shown in LTR mode
  --uninstall [--both]          Complete uninstall & auto-restore/remove sub template
EOF
        exit 0
        ;;
      *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
  done

  if [[ -z "${action}" ]]; then
    if [[ -t 1 ]]; then
      clear 2>/dev/null || printf '\033[2J\033[H'
    fi
    UPDATE_STATE=""
    print_banner "${repo_dir}"
    local upd_tag=""
    if [[ "${UPDATE_STATE}" == "NEW_VERSION" || "${UPDATE_STATE}" == "LEGACY_UNVERSIONED" || "${UPDATE_STATE}" == "NEW_PATCH" ]]; then
      upd_tag=" ${C_YELLOW}${C_BOLD}[UPDATE]${C_RESET}"
    fi
    echo ""
    echo "    ${C_GREEN}1)${C_RESET} Setup Iran Server            ${C_DIM}(DNS :53 + DoH/Edge :443 + Firewall)${C_RESET}"
    echo "    ${C_GREEN}2)${C_RESET} Setup Foreign Server         ${C_DIM}(3X-UI Panel / SNI Proxy / Combined 2-Server)${C_RESET}"
    echo "    ${C_MAGENTA}3)${C_RESET} Update to Latest Version${upd_tag}     ${C_DIM}(GitHub In-Place + Auto Health Check)${C_RESET}"
    echo "    ${C_CYAN}4)${C_RESET} Test, Status & Logs          ${C_DIM}(Connection, Ping, Games, VPN Check & Logs)${C_RESET}"
    echo "    ${C_YELLOW}5)${C_RESET} Pause / Resume Service       ${C_DIM}(Temporarily Stop or Restart Service)${C_RESET}"
    echo "    ${C_CYAN}6)${C_RESET} EN Brand & Announcement      ${C_DIM}(Set EN Brand Title & Notice for LTR Mode)${C_RESET}"
    echo "    ${C_RED}7)${C_RESET} Complete Uninstall           ${C_DIM}(Wipe Everything & Restore Sub Panel)${C_RESET}"
    echo ""
    echo "    ${C_DIM}0) Exit${C_RESET}"
    echo "  ${C_DIM}────────────────────────────────────────────────────────────────${C_RESET}"
    read -r -p "  ${C_BOLD}Select option:${C_RESET} " opt </dev/tty
    case "${opt}" in
      1) action="iran" ;;
      2) action="foreign_wizard" ;;
      3) action="update" ;;
      4) action="diag_menu" ;;
      5) action="toggle_menu" ;;
      6) action="en_branding_menu" ;;
      7) action="uninstall" ;;
      0) exit 0 ;;
      *) echo "${C_RED}Invalid option!${C_RESET}"; exit 1 ;;
    esac
  fi

  case "${action}" in
    iran)           setup_iran "${repo_dir}" "${token}" ;;
    foreign_wizard) setup_foreign_wizard "${repo_dir}" ;;
    foreign_sni)    setup_foreign_sni "${repo_dir}" "${token}" ;;
    foreign)        setup_foreign "${repo_dir}" "${token}" ;;
    sni)            setup_sni "${repo_dir}" "${token}" ;;
    update)         update_service "${repo_dir}" ;;
    diag_menu)      diagnostics_menu "${repo_dir}" ;;
    toggle_menu)    toggle_service_menu "${repo_dir}" ;;
    announce_en)    manage_announce_en "${repo_dir}" ;;
    brand_en)       manage_brand_en "${repo_dir}" ;;
    en_branding_menu) manage_en_branding_menu "${repo_dir}" ;;
    test)           run_3server_test "${repo_dir}" ;;
    status)         show_status "${repo_dir}" ;;
    logs)           show_logs "${repo_dir}" ;;
    disable)        disable_service ;;
    enable)         enable_service "${repo_dir}" ;;
    uninstall)      uninstall_service "${both}" ;;
  esac
}

main "$@"
