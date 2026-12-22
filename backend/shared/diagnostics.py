#!/usr/bin/env python3
"""Zero-dependency diagnostics, port conflict detection, and log inspection for GamingDns."""

from __future__ import annotations

import argparse
import contextlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

SETUP_LOG_FILE = Path("/var/log/gaming-dns/setup.log")
XUI_DB_DEFAULT = "/etc/x-ui/x-ui.db"
VELORA_HTML = "/etc/3x-ui/sub_templates/velora/index.html"

ERROR_HINTS: dict[str, str] = {
    "E_ROOT": "Run the installer as root (sudo bash install.sh).",
    "E_TOKEN_INVALID": "Copy the full quoted pairing token printed by step [1] without truncating characters.",
    "E_XUI_MISSING": "Sanaei 3X-UI database not found. Install 3X-UI first or run option 2 on the server hosting x-ui.db.",
    "E_XUI_DB_CORRUPT": "x-ui.db could not be read safely (read-only). Check file permissions and SQLite integrity.",
    "E_PORT_CONFLICT": "Stop or reconfigure the conflicting process, or use a dedicated server for this role.",
    "E_NGINX_CONFLICT": "Use a dedicated SNI server or merge /etc/nginx/sni-domains.map into your existing stream {} block.",
    "E_UNBOUND_CHECK": "Inspect /etc/unbound/unbound.conf.d/gaming-dns.conf and fix the reported syntax error.",
    "E_DNSDIST_CHECK": "Inspect /etc/dnsdist/dnsdist.conf and fix the reported syntax error.",
    "E_NGINX_TEST": "Inspect /etc/nginx/nginx.conf and run 'nginx -t' for full details.",
    "E_SERVICE_START": "Run 'install.sh --logs' or 'journalctl -u <service> -n 30' to inspect the startup failure.",
    "E_DNS_GAME_FAIL": "Verify Unbound local-zone rules redirect ea.com to SNI_PROXY_IP and dnsdist forwards to 127.0.0.1:5353.",
    "E_DNS_SIGNED_FAIL": "DNSSEC validation failed for example.com. Check server clock (timedatectl) and upstream reachability.",
    "E_DNS_NORMAL_FAIL": "Normal upstream DNS failed. Verify outbound UDP/TCP 53 or DoT 853 access.",
    "E_DNS_INTERCEPT": "Upstream port 53 appears intercepted (SafeSearch/middlebox). DNSSEC stays ON globally; other domains still resolve.",
    "E_TLS_PIN_MISMATCH": "Iran TLS certificate changed. Re-pair Foreign/SNI using the current fingerprint from Iran.",
    "E_HMAC_MISMATCH": "API_SECRET mismatch between servers. Re-pair using the token from step [1].",
    "E_PEER_BLOCKED": "Caller IP is blocked by Iran GAMING_DNS_API or ALLOWED_FOREIGN_IPS. Verify the IPs entered during setup.",
    "E_IRAN_UNREACHABLE": "Cannot reach Iran agent on TCP 9853. Check gaming-dns-iran service and firewall rules.",
    "E_LOG_MISSING": "Nginx stream usage log does not exist yet; it is created on the first proxied game connection.",
}

_SETUP_TOKEN_RE = re.compile(r"(--setup-(?:iran|foreign|sni)\s+[\"']?)([A-Za-z0-9_=-]{16,})([\"']?)")
_SECRET_KV_RE = re.compile(
    r"(\b(?:API_SECRET|X-Signature|IRAN_TLS_FINGERPRINT|api_secret|signature|token)\s*[:=]\s*[\"']?)([^\s\"',}]{8,})([\"']?)",
    re.I,
)
_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')
_ADDR_PORT_RE = re.compile(r":(\d+)$")

ROLE_PORT_SPECS: dict[str, list[dict[str, Any]]] = {
    "iran": [
        {"port": 53, "proto": "udp", "allowed_procs": ["dnsdist", "unbound", "systemd-resolve", "systemd-resolved"]},
        {"port": 53, "proto": "tcp", "allowed_procs": ["dnsdist", "unbound", "systemd-resolve", "systemd-resolved"]},
        {"port": 5353, "proto": "udp", "allowed_procs": ["unbound"]},
        {"port": 5353, "proto": "tcp", "allowed_procs": ["unbound"]},
        {"port": 9853, "proto": "tcp", "allowed_procs": ["python3", "python"]},
    ],
    "foreign": [
        {"port": 8787, "proto": "tcp", "allowed_procs": ["python3", "python"]},
    ],
    "sni": [
        {"port": 443, "proto": "tcp", "allowed_procs": ["nginx"]},
    ],
}


def redact_secrets(text: str) -> str:
    masked = _SETUP_TOKEN_RE.sub(r"\1<REDACTED>\3", text)
    return _SECRET_KV_RE.sub(r"\1<REDACTED>\3", masked)


def parse_ss_output(ss_text: str) -> list[dict[str, Any]]:
    """Parse `ss -tulnp` output into normalized socket listener rows."""
    rows: list[dict[str, Any]] = []
    for raw_line in ss_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        local_addr = parts[4]
        pm = _ADDR_PORT_RE.search(local_addr)
        if not pm:
            continue
        port = int(pm.group(1))
        proc_name = ""
        pid = 0
        m_proc = _PROC_RE.search(line)
        if m_proc:
            proc_name = m_proc.group(1)
            pid = int(m_proc.group(2))
        rows.append(
            {
                "proto": proto,
                "port": port,
                "addr": local_addr,
                "process": proc_name,
                "pid": pid,
            }
        )
    return rows


def check_port_conflicts(ss_text: str, port_specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return structured E_PORT_CONFLICT entries for ports held by unexpected processes."""
    listeners = parse_ss_output(ss_text)
    conflicts: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str, int]] = set()
    for spec in port_specs:
        target_port = int(spec["port"])
        target_proto = str(spec["proto"]).lower()
        allowed = {p.lower() for p in spec.get("allowed_procs", [])}
        for row in listeners:
            if row["proto"] != target_proto or row["port"] != target_port:
                continue
            proc = str(row["process"]).lower()
            if proc and proc in allowed:
                continue
            key = (row["proto"], row["port"], proc, row["pid"])
            if key in seen:
                continue
            seen.add(key)
            owner = row["process"] or "unknown process"
            pid_txt = f" (pid={row['pid']})" if row["pid"] else ""
            conflicts.append(
                {
                    "code": "E_PORT_CONFLICT",
                    "proto": target_proto.upper(),
                    "port": target_port,
                    "addr": row["addr"],
                    "process": owner,
                    "pid": row["pid"],
                    "message": f"{target_proto.upper()} port {target_port} ({row['addr']}) is already in use by {owner}{pid_txt}.",
                    "hint": f"Run 'ss -tulnp | grep :{target_port}' to inspect, stop the process, or use a dedicated server.",
                }
            )
    return conflicts


def get_ss_output() -> str:
    if not shutil.which("ss"):
        return ""
    try:
        proc = subprocess.run(["ss", "-tulnp"], capture_output=True, text=True, timeout=5)
        return proc.stdout or ""
    except Exception:
        return ""


def diagnose_xui_readonly(db_path: str = XUI_DB_DEFAULT) -> dict[str, Any]:
    p = Path(db_path)
    if not p.is_file():
        return {
            "ok": False,
            "code": "E_XUI_MISSING",
            "db_path": str(p),
            "message": f"x-ui.db not found at {p}.",
            "hint": ERROR_HINTS["E_XUI_MISSING"],
        }
    try:
        conn = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
        try:
            conn.execute("PRAGMA query_only = ON;")
            tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
            if "inbounds" not in tables:
                return {
                    "ok": False,
                    "code": "E_XUI_DB_CORRUPT",
                    "db_path": str(p),
                    "message": f"{p} is missing the 'inbounds' table (not a valid 3X-UI database).",
                    "hint": ERROR_HINTS["E_XUI_DB_CORRUPT"],
                }
            inbounds = int(conn.execute("SELECT COUNT(*) FROM inbounds;").fetchone()[0])
            settings = (
                dict(conn.execute("SELECT key, value FROM settings;").fetchall())
                if "settings" in tables
                else {}
            )
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {
            "ok": False,
            "code": "E_XUI_DB_CORRUPT",
            "db_path": str(p),
            "message": f"Failed reading {p} read-only: {exc}",
            "hint": ERROR_HINTS["E_XUI_DB_CORRUPT"],
        }
    subset = {
        k: str(settings[k])
        for k in ("subEnable", "subPort", "subPath", "subDomain", "subCertFile", "subKeyFile", "subTheme")
        if k in settings and str(settings[k]).strip()
    }
    return {
        "ok": True,
        "code": "OK",
        "db_path": str(p),
        "inbounds": inbounds,
        "settings": subset,
    }


def classify_iran_error(detail: str, status: int = 0) -> tuple[str, str]:
    low = (detail or "").lower()
    if "fingerprint" in low:
        return "E_TLS_PIN_MISMATCH", ERROR_HINTS["E_TLS_PIN_MISMATCH"]
    if status == 401 or "unauthorized" in low or "hmac" in low:
        return "E_HMAC_MISMATCH", ERROR_HINTS["E_HMAC_MISMATCH"]
    if status == 403 or "peer_not_allowed" in low:
        return "E_PEER_BLOCKED", ERROR_HINTS["E_PEER_BLOCKED"]
    return "E_IRAN_UNREACHABLE", ERROR_HINTS["E_IRAN_UNREACHABLE"]


def _load_iran_agent_module() -> Any:
    for candidate in (
        Path("/opt/gaming-dns-agent"),
        Path(__file__).resolve().parents[1] / "iran-agent",
    ):
        if (candidate / "iran_dns_agent.py").is_file():
            sys.path.insert(0, str(candidate))
            import iran_dns_agent  # type: ignore

            return iran_dns_agent
    return None


def _read_unbound_upstreams(conf_path: str = "/etc/unbound/unbound.conf.d/gaming-dns.conf") -> dict[str, Any]:
    p = Path(conf_path)
    if not p.is_file():
        return {"present": False, "dot": False, "forward_addrs": []}
    txt = p.read_text(encoding="utf-8", errors="ignore")
    dot = bool(re.search(r"^\s*forward-tls-upstream:\s*yes\b", txt, re.M | re.I))
    addrs = re.findall(r"^\s*forward-addr:\s*(\S+)", txt, re.M)
    return {"present": True, "dot": dot, "forward_addrs": addrs}


def diagnose_dns_health(
    host: str = "127.0.0.1",
    port: int = 53,
    sni_ip: str = "",
) -> dict[str, Any]:
    agent = _load_iran_agent_module()
    if agent is None:
        return {"ok": False, "code": "E_DNS_NORMAL_FAIL", "message": "iran_dns_agent.py not found", "checks": {}}

    upstreams = _read_unbound_upstreams()
    checks: dict[str, dict[str, Any]] = {}
    issues: list[dict[str, str]] = []

    def _run(label: str, domain: str, dnssec_ok: bool = False) -> dict[str, Any]:
        try:
            res = agent.udp_dns_query_detail(host, port, domain, dnssec_ok=dnssec_ok, timeout=2.5)
            return res
        except Exception as exc:
            return {"rcode": -1, "rcode_name": "ERROR", "ips": [], "elapsed_ms": 0.0, "error": str(exc)}

    game = _run("game", "ea.com")
    signed = _run("signed", "example.com", dnssec_ok=True)
    unsigned = _run("unsigned", "apple.com")
    google = _run("google", "google.com")

    game_ok = game["rcode"] == 0 and bool(game["ips"]) and (sni_ip in game["ips"] if sni_ip else True)
    signed_ok = signed["rcode"] == 0 and bool(signed["ips"])
    unsigned_ok = unsigned["rcode"] == 0 and bool(unsigned["ips"]) and (sni_ip not in unsigned["ips"] if sni_ip else True)
    google_ok = google["rcode"] == 0 and bool(google["ips"]) and (sni_ip not in google["ips"] if sni_ip else True)

    checks["ea.com"] = {"ok": game_ok, "rcode": game["rcode_name"], "ips": game["ips"], "ms": game["elapsed_ms"]}
    checks["example.com"] = {"ok": signed_ok, "rcode": signed["rcode_name"], "ips": signed["ips"], "ms": signed["elapsed_ms"]}
    checks["apple.com"] = {"ok": unsigned_ok, "rcode": unsigned["rcode_name"], "ips": unsigned["ips"], "ms": unsigned["elapsed_ms"]}
    checks["google.com"] = {"ok": google_ok, "rcode": google["rcode_name"], "ips": google["ips"], "ms": google["elapsed_ms"]}

    if not game_ok:
        issues.append({"code": "E_DNS_GAME_FAIL", "message": f"ea.com returned {game['rcode_name']} {game['ips']} (expected {sni_ip or 'SNI IP'}).", "hint": ERROR_HINTS["E_DNS_GAME_FAIL"]})
    if not signed_ok:
        issues.append({"code": "E_DNS_SIGNED_FAIL", "message": f"example.com (DNSSEC) returned {signed['rcode_name']} {signed['ips']}.", "hint": ERROR_HINTS["E_DNS_SIGNED_FAIL"]})
    if not unsigned_ok:
        issues.append({"code": "E_DNS_NORMAL_FAIL", "message": f"apple.com returned {unsigned['rcode_name']} {unsigned['ips']}.", "hint": ERROR_HINTS["E_DNS_NORMAL_FAIL"]})
    if not google_ok:
        code = "E_DNS_INTERCEPT" if (signed_ok and unsigned_ok and google["rcode_name"] == "SERVFAIL") else "E_DNS_NORMAL_FAIL"
        issues.append({"code": code, "message": f"google.com returned {google['rcode_name']} {google['ips']}.", "hint": ERROR_HINTS[code]})

    return {
        "ok": bool(game_ok and signed_ok and unsigned_ok),
        "fully_clean": bool(game_ok and signed_ok and unsigned_ok and google_ok),
        "upstreams": upstreams,
        "checks": checks,
        "issues": issues,
    }


def _read_env(path: Path) -> dict[str, str]:
    vals: dict[str, str] = {}
    if not path.is_file():
        return vals
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def diagnose_foreign_health(config_file: str = "/etc/gaming-dns-foreign/config.env") -> dict[str, Any]:
    cfg_path = Path(config_file)
    if not cfg_path.is_file():
        return {"present": False, "ok": False, "issues": []}
    env = _read_env(cfg_path)
    xui_res = diagnose_xui_readonly(env.get("XUI_DB_PATH", XUI_DB_DEFAULT))
    issues: list[dict[str, str]] = []
    if not xui_res["ok"]:
        issues.append({"code": xui_res["code"], "message": xui_res["message"], "hint": xui_res["hint"]})

    iran_ok = False
    iran_msg = "not checked"
    try:
        for candidate in (Path("/opt/gaming-dns-foreign"), Path(__file__).resolve().parents[1] / "foreign-api"):
            if (candidate / "foreign_dns_api.py").is_file():
                sys.path.insert(0, str(candidate))
                import foreign_dns_api  # type: ignore

                fcfg = foreign_dns_api.ForeignConfig.load(str(cfg_path))
                client = foreign_dns_api.IranAgentClient(
                    fcfg.iran_agent_url,
                    fcfg.api_secret,
                    timeout=5.0,
                    tls_fingerprint=fcfg.iran_tls_fingerprint,
                )
                client.health()
                iran_ok = True
                iran_msg = "OK"
                break
    except Exception as exc:
        status = int(getattr(exc, "status", 0) or 0)
        detail = str(getattr(exc, "detail", exc))
        code, hint = classify_iran_error(detail, status=status)
        iran_msg = detail
        issues.append({"code": code, "message": f"Iran agent check failed: {detail}", "hint": hint})

    return {"present": True, "ok": bool(xui_res["ok"] and iran_ok), "xui": xui_res, "iran_ok": iran_ok, "iran_detail": iran_msg, "issues": issues}


def _systemctl_active(svc: str) -> str:
    if not shutil.which("systemctl"):
        return "n/a"
    try:
        r = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, timeout=3)
        return (r.stdout or "").strip() or "inactive"
    except Exception:
        return "unknown"


def _tail_setup_log(lines: int = 40, only_errors: bool = False) -> list[str]:
    if not SETUP_LOG_FILE.is_file():
        return []
    raw = SETUP_LOG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
    if only_errors:
        raw = [ln for ln in raw if ("[ERROR]" in ln or "[WARN]" in ln)]
    return [redact_secrets(ln) for ln in raw[-lines:]]


def print_status_report() -> int:
    print("=== GamingDns Status & Diagnostics ===")
    services = ("gaming-dns-iran", "gaming-dns-foreign", "gaming-dns-sni", "unbound", "dnsdist", "nginx", "x-ui")
    print("\n[Services]")
    for svc in services:
        if shutil.which("systemctl"):
            chk = subprocess.run(["systemctl", "list-unit-files", f"{svc}.service"], capture_output=True, text=True, timeout=3)
            if f"{svc}.service" not in (chk.stdout or ""):
                continue
        print(f"  {svc:<22} {_systemctl_active(svc)}")

    ss_txt = get_ss_output()
    if ss_txt:
        print("\n[Key Ports]")
        rows = parse_ss_output(ss_txt)
        for port in (53, 5353, 9853, 8787, 443):
            hits = [r for r in rows if r["port"] == port]
            if not hits:
                print(f"  :{port:<5} free")
            else:
                desc = ", ".join(sorted({f"{r['proto'].upper()}:{r['process'] or '?'}" for r in hits}))
                print(f"  :{port:<5} {desc}")

    if Path("/etc/gaming-dns-agent/config.env").is_file():
        iran_env = _read_env(Path("/etc/gaming-dns-agent/config.env"))
        print("\n[Iran DNS Health]")
        dns_res = diagnose_dns_health("127.0.0.1", 53, sni_ip=iran_env.get("SNI_PROXY_IP", ""))
        up = dns_res.get("upstreams", {})
        mode_str = "DoT :853" if up.get("dot") else "UDP/TCP"
        print(f"  upstream mode: {mode_str} | addrs: {', '.join(up.get('forward_addrs', [])) or 'default'}")
        for name, info in dns_res.get("checks", {}).items():
            mark = "OK" if info["ok"] else "WARN"
            print(f"  [{mark:<4}] {name:<12} rcode={info['rcode']:<8} ips={','.join(info['ips']) or '-'} ({info['ms']}ms)")
        for issue in dns_res.get("issues", []):
            print(f"  -> [{issue['code']}] {issue['message']} Hint: {issue['hint']}")
        if shutil.which("ipset"):
            ipset_r = subprocess.run(["ipset", "list", iran_env.get("IPSET_NAME", "dns_users")], capture_output=True, text=True, timeout=3)
            m = re.search(r"Number of entries:\s*(\d+)", ipset_r.stdout or "")
            if m:
                print(f"  ipset entries: {m.group(1)}")

    if Path("/etc/gaming-dns-foreign/config.env").is_file() or Path(XUI_DB_DEFAULT).is_file():
        print("\n[Foreign 3X-UI (read-only)]")
        xui = diagnose_xui_readonly(XUI_DB_DEFAULT)
        if xui["ok"]:
            print(f"  x-ui.db: OK (inbounds={xui['inbounds']}, read-only)")
            for k, v in xui["settings"].items():
                print(f"    {k}: {v}")
        else:
            print(f"  [{xui['code']}] {xui['message']} Hint: {xui['hint']}")
        print(f"  template: {'PRESENT' if Path(VELORA_HTML).is_file() else 'MISSING'} ({VELORA_HTML})")
        if Path("/etc/gaming-dns-foreign/config.env").is_file():
            f_res = diagnose_foreign_health()
            print(f"  iran_agent: {'OK' if f_res.get('iran_ok') else 'FAIL'}")
            for issue in f_res.get("issues", []):
                if issue["code"] in ("E_XUI_MISSING", "E_XUI_DB_CORRUPT"):
                    continue
                print(f"  -> [{issue['code']}] {issue['message']} Hint: {issue['hint']}")

    if Path("/etc/gaming-dns-sni/config.env").is_file():
        sni_env = _read_env(Path("/etc/gaming-dns-sni/config.env"))
        log_path = Path(sni_env.get("NGINX_USAGE_LOG", "/var/log/nginx/sni-usage.log"))
        print("\n[SNI Proxy]")
        if log_path.is_file():
            st = log_path.stat()
            print(f"  usage log: OK ({log_path}, {st.st_size} bytes)")
        else:
            print(f"  [E_LOG_MISSING] {ERROR_HINTS['E_LOG_MISSING']}")

    errs = _tail_setup_log(lines=5, only_errors=True)
    if errs:
        print("\n[Recent Warnings/Errors]")
        for ln in errs:
            print(f"  {ln}")
    print(f"\nFull log: {SETUP_LOG_FILE}  |  Details: install.sh --logs")
    return 0


def print_logs_report(lines: int = 40) -> int:
    print(f"=== GamingDns Setup Log ({SETUP_LOG_FILE}) ===")
    setup_lines = _tail_setup_log(lines=lines)
    if setup_lines:
        for ln in setup_lines:
            print(ln)
    else:
        print("  (no setup log entries yet)")

    if shutil.which("journalctl"):
        for svc in ("gaming-dns-iran", "gaming-dns-foreign", "gaming-dns-sni", "unbound", "dnsdist", "nginx"):
            chk = subprocess.run(["systemctl", "list-unit-files", f"{svc}.service"], capture_output=True, text=True, timeout=3)
            if f"{svc}.service" not in (chk.stdout or ""):
                continue
            jr = subprocess.run(
                ["journalctl", "-u", f"{svc}.service", "-n", str(min(20, lines)), "--no-pager"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            out = (jr.stdout or "").strip()
            if out and "-- No entries --" not in out:
                print(f"\n=== journal: {svc} ===")
                print(redact_secrets(out))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="GamingDns diagnostics and log inspector")
    parser.add_argument("--mode", choices=("status", "logs", "check-ports", "check-xui", "dns-health"), required=True)
    parser.add_argument("--role", choices=("iran", "foreign", "sni"), default="iran")
    parser.add_argument("--lines", type=int, default=40)
    parser.add_argument("--xui-db", default=XUI_DB_DEFAULT)
    parser.add_argument("--sni-ip", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.mode == "status":
        return print_status_report()
    if args.mode == "logs":
        return print_logs_report(lines=max(5, args.lines))
    if args.mode == "check-ports":
        conflicts = check_port_conflicts(get_ss_output(), ROLE_PORT_SPECS[args.role])
        if args.json:
            print(json.dumps({"ok": not conflicts, "conflicts": conflicts}))
        else:
            for c in conflicts:
                print(f"[{c['code']}] {c['message']} Hint: {c['hint']}", file=sys.stderr)
        return 1 if conflicts else 0
    if args.mode == "check-xui":
        res = diagnose_xui_readonly(args.xui_db)
        if args.json:
            print(json.dumps(res))
        elif not res["ok"]:
            print(f"[{res['code']}] {res['message']} Hint: {res['hint']}", file=sys.stderr)
        return 0 if res["ok"] else 1
    if args.mode == "dns-health":
        res = diagnose_dns_health(sni_ip=args.sni_ip)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
