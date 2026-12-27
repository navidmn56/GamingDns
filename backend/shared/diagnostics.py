#!/usr/bin/env python3
"""Zero-dependency diagnostics, port conflict detection, and log inspection for GamingDns."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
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

_SETUP_TOKEN_RE = re.compile(r"(--setup-(?:iran|foreign-sni|foreign|sni)\s+[\"']?)([A-Za-z0-9_=-]{16,})([\"']?)")
_SECRET_KV_RE = re.compile(
    r"(\b(?:API_SECRET|X-Signature|IRAN_TLS_FINGERPRINT|X-Gaming-Edge-Key|api_secret|signature|edge_key|token)\s*(?:[:=]\s*|\s+)[\"']?)([^\s\"',;}]{8,})([\"']?)",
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


def _find_domains_file(domains_file: str = "") -> Path | None:
    if domains_file:
        p = Path(domains_file)
        return p if p.is_file() else None
    candidates = (
        Path("/opt/gaming-dns-foreign/gaming_domains.txt"),
        Path("/opt/gaming-dns-agent/gaming_domains.txt"),
        Path("/opt/gaming-dns-src/backend/shared/gaming_domains.txt"),
        Path(__file__).resolve().parent / "gaming_domains.txt",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _load_domains_lists(domains_path: Path) -> tuple[set[str], set[str]]:
    redirected: set[str] = set()
    direct: set[str] = set()
    for raw_line in domains_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if line.startswith("@direct"):
            parts = line.split(None, 1)
            if len(parts) == 2:
                dom = parts[1].strip().lstrip(".").rstrip(".")
                if dom:
                    direct.add(dom)
        else:
            dom = line.lstrip(".").rstrip(".")
            if dom:
                redirected.add(dom)
    return redirected, direct


def _matches_domain_suffix(host: str, zone: str) -> bool:
    return host == zone or host.endswith("." + zone)


def check_xui_vpn_sni_conflicts(
    db_path: str = XUI_DB_DEFAULT,
    domains_file: str = "",
) -> dict[str, Any]:
    """Read-only check whether any 3X-UI inbound REALITY/TLS SNI overlaps redirected gaming domains."""
    dom_path = _find_domains_file(domains_file)
    if dom_path is None:
        return {"ok": True, "checked_snis": 0, "conflicts": [], "domains_file": ""}
    redirected, direct = _load_domains_lists(dom_path)
    p = Path(db_path)
    if not p.is_file():
        return {"ok": True, "checked_snis": 0, "conflicts": [], "domains_file": str(dom_path)}

    conflicts: list[dict[str, Any]] = []
    checked_snis: set[str] = set()
    seen_conflict: set[tuple[Any, str, str]] = set()
    try:
        conn = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
        try:
            conn.execute("PRAGMA query_only = ON;")
            tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
            if "inbounds" not in tables:
                return {"ok": True, "checked_snis": 0, "conflicts": [], "domains_file": str(dom_path)}
            rows = conn.execute("SELECT id, stream_settings FROM inbounds;").fetchall()
        finally:
            conn.close()
    except Exception:
        return {"ok": True, "checked_snis": 0, "conflicts": [], "domains_file": str(dom_path)}

    for ib_id, raw_ss in rows:
        if not raw_ss:
            continue
        try:
            ss = json.loads(raw_ss) if isinstance(raw_ss, str) else {}
        except Exception:
            continue
        if not isinstance(ss, dict):
            continue
        cand_hosts: list[str] = []
        reality = ss.get("realitySettings")
        if isinstance(reality, dict):
            s_names = reality.get("serverNames")
            if isinstance(s_names, list):
                cand_hosts.extend(str(s) for s in s_names if s)
            for dk in ("dest", "target"):
                dv = reality.get(dk)
                if isinstance(dv, str) and dv.strip():
                    host_part = dv.strip().split(":", 1)[0].strip()
                    if host_part and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host_part):
                        cand_hosts.append(host_part)
        tls_cfg = ss.get("tlsSettings")
        if isinstance(tls_cfg, dict):
            sn = tls_cfg.get("serverName")
            if isinstance(sn, str) and sn.strip():
                cand_hosts.append(sn.strip())

        for raw_host in cand_hosts:
            host = raw_host.strip().lower().lstrip("*.").rstrip(".")
            if not host or "." not in host:
                continue
            checked_snis.add(host)
            if any(_matches_domain_suffix(host, d) for d in direct):
                continue
            for zone in sorted(redirected):
                if _matches_domain_suffix(host, zone):
                    key = (ib_id, host, zone)
                    if key not in seen_conflict:
                        seen_conflict.add(key)
                        conflicts.append({"inbound_id": ib_id, "sni": host, "matched_domain": zone})
                    break

    return {
        "ok": len(conflicts) == 0,
        "checked_snis": len(checked_snis),
        "conflicts": conflicts,
        "domains_file": str(dom_path),
    }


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

    has_foreign_role = Path("/etc/gaming-dns-foreign/config.env").is_file()
    has_other_role = (
        Path("/etc/gaming-dns-agent/config.env").is_file()
        or Path("/etc/gaming-dns-sni/config.env").is_file()
    )
    if has_foreign_role or (not has_other_role and Path(XUI_DB_DEFAULT).is_file()):
        print("\n[Foreign 3X-UI (read-only)]")
        xui = diagnose_xui_readonly(XUI_DB_DEFAULT)
        if xui["ok"]:
            print(f"  x-ui.db: OK (inbounds={xui['inbounds']}, read-only)")
            for k, v in xui["settings"].items():
                print(f"    {k}: {v}")
        else:
            print(f"  [{xui['code']}] {xui['message']} Hint: {xui['hint']}")
        print(f"  template: {'PRESENT' if Path(VELORA_HTML).is_file() else 'MISSING'} ({VELORA_HTML})")
        vpn_chk = check_xui_vpn_sni_conflicts(XUI_DB_DEFAULT)
        if vpn_chk["ok"]:
            print(f"  vpn_sni_conflicts: NONE (0 overlaps across {vpn_chk['checked_snis']} SNI(s))")
        else:
            print(f"  [WARN] vpn_sni_conflicts: {len(vpn_chk['conflicts'])} overlap(s) with GamingDns domains!")
            for item in vpn_chk["conflicts"]:
                print(f"    - inbound={item['inbound_id']} sni={item['sni']} overlaps '{item['matched_domain']}'")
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


def grade_ping_ms(avg_ms: float | None, loss_pct: float = 0.0) -> tuple[str, str]:
    """Return (grade, summary) for gaming latency quality."""
    if avg_ms is None or avg_ms < 0 or loss_pct >= 100.0:
        return "UNREACHABLE", "No response"
    if loss_pct > 2.0 or avg_ms > 155.0:
        return "POOR", f"High latency/loss (avg={avg_ms:.1f}ms, loss={loss_pct:.0f}%)"
    if avg_ms > 95.0:
        return "FAIR", f"Playable with slight delay (avg={avg_ms:.1f}ms, loss={loss_pct:.0f}%)"
    if avg_ms > 50.0:
        return "GOOD", f"Good for gaming (avg={avg_ms:.1f}ms, loss={loss_pct:.0f}%)"
    return "EXCELLENT", f"Low-ping optimal (avg={avg_ms:.1f}ms, loss={loss_pct:.0f}%)"


def parse_ping_output(text: str) -> dict[str, Any]:
    """Parse Linux/macOS/Windows ping output into min/avg/max/jitter/loss."""
    loss_pct = 100.0
    m_linux_loss = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", text, re.I)
    m_win_loss = re.search(r"\((\d+(?:\.\d+)?)%\s*loss\)", text, re.I)
    if m_linux_loss:
        loss_pct = float(m_linux_loss.group(1))
    elif m_win_loss:
        loss_pct = float(m_win_loss.group(1))

    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None

    # Linux: rtt min/avg/max/mdev = 12.345/13.456/14.567/0.789 ms
    m_linux_rtt = re.search(
        r"=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms",
        text,
        re.I,
    )
    if m_linux_rtt:
        min_ms = float(m_linux_rtt.group(1))
        avg_ms = float(m_linux_rtt.group(2))
        max_ms = float(m_linux_rtt.group(3))
        jitter_ms = float(m_linux_rtt.group(4)) if m_linux_rtt.group(4) else round(max_ms - min_ms, 1)
    else:
        # Windows: Minimum = 12ms, Maximum = 15ms, Average = 13ms
        m_win_rtt = re.search(
            r"Minimum\s*=\s*(\d+)\s*ms,\s*Maximum\s*=\s*(\d+)\s*ms,\s*Average\s*=\s*(\d+)\s*ms",
            text,
            re.I,
        )
        if m_win_rtt:
            min_ms = float(m_win_rtt.group(1))
            max_ms = float(m_win_rtt.group(2))
            avg_ms = float(m_win_rtt.group(3))
            jitter_ms = round(max_ms - min_ms, 1)

    grade, summary = grade_ping_ms(avg_ms, loss_pct)
    return {
        "ok": avg_ms is not None and loss_pct < 100.0,
        "min_ms": round(min_ms, 1) if min_ms is not None else None,
        "avg_ms": round(avg_ms, 1) if avg_ms is not None else None,
        "max_ms": round(max_ms, 1) if max_ms is not None else None,
        "jitter_ms": round(jitter_ms, 1) if jitter_ms is not None else None,
        "loss_pct": round(loss_pct, 1),
        "grade": grade,
        "summary": summary,
    }


def measure_tcp_rtt(host: str, ports: list[int], samples: int = 4, timeout: float = 2.0) -> dict[str, Any]:
    """Measure TCP connect RTT against the first reachable port in `ports`."""
    chosen_port = 0
    rtts: list[float] = []
    for port in ports:
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=timeout):
                rtts.append((time.perf_counter() - t0) * 1000.0)
            chosen_port = port
            break
        except OSError:
            continue
    if not chosen_port:
        return {"ok": False, "port": 0, "avg_ms": None, "min_ms": None, "max_ms": None, "jitter_ms": None}
    for _ in range(max(0, samples - 1)):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, chosen_port), timeout=timeout):
                rtts.append((time.perf_counter() - t0) * 1000.0)
        except OSError:
            pass
    avg_ms = sum(rtts) / len(rtts)
    min_ms = min(rtts)
    max_ms = max(rtts)
    return {
        "ok": True,
        "port": chosen_port,
        "samples": len(rtts),
        "avg_ms": round(avg_ms, 1),
        "min_ms": round(min_ms, 1),
        "max_ms": round(max_ms, 1),
        "jitter_ms": round(max_ms - min_ms, 1),
    }


def measure_host_latency(host: str, tcp_ports: list[int], count: int = 5) -> dict[str, Any]:
    """Combine ICMP ping (if available) and multi-sample TCP connect RTT."""
    icmp: dict[str, Any] = {
        "ok": False,
        "min_ms": None,
        "avg_ms": None,
        "max_ms": None,
        "jitter_ms": None,
        "loss_pct": 100.0,
        "grade": "UNREACHABLE",
        "summary": "ping unavailable",
    }
    if shutil.which("ping"):
        is_win = platform.system().lower().startswith("win")
        cmd = (
            ["ping", "-n", str(count), "-w", "2000", host]
            if is_win
            else ["ping", "-c", str(count), "-W", "2", host]
        )
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(6, count * 3))
            icmp = parse_ping_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
        except Exception as exc:
            icmp["summary"] = str(exc)

    tcp = measure_tcp_rtt(host, tcp_ports, samples=4, timeout=2.0)
    eff_avg = icmp["avg_ms"] if icmp["ok"] else tcp["avg_ms"]
    eff_loss = icmp["loss_pct"] if icmp["ok"] else (0.0 if tcp["ok"] else 100.0)
    eff_grade, eff_summary = grade_ping_ms(eff_avg, eff_loss)
    return {
        "host": host,
        "icmp": icmp,
        "tcp": tcp,
        "effective_avg_ms": eff_avg,
        "effective_jitter_ms": icmp["jitter_ms"] if icmp["ok"] else tcp["jitter_ms"],
        "grade": eff_grade,
        "summary": eff_summary,
    }


def _check_metering_iran(iran_env: dict[str, str], sni_ip: str = "") -> dict[str, Any]:
    db_path = Path(iran_env.get("DB_PATH", "/var/lib/gaming-dns-agent/state.db"))
    allowed_raw = iran_env.get("ALLOWED_FOREIGN_IPS", "")
    allowed_ips = {p.strip() for p in allowed_raw.split(",") if p.strip()}
    sni_allowed = bool(not sni_ip or sni_ip in allowed_ips)
    if not db_path.is_file():
        return {"role": "iran", "status": "MISSING", "ok": False, "detail": f"state.db not found at {db_path}"}
    try:
        conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
        try:
            conn.execute("PRAGMA query_only = ON;")
            tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()}
            ip_count = int(conn.execute("SELECT COUNT(*) FROM sub_ips;").fetchone()[0]) if "sub_ips" in tables else 0
            billed_subs = 0
            total_bytes = 0
            last_update = 0
            if "sub_usage" in tables:
                row = conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(used_bytes), 0), COALESCE(MAX(updated_at), 0) "
                    "FROM sub_usage WHERE used_bytes > 0;"
                ).fetchone()
                billed_subs = int(row[0] or 0)
                total_bytes = int(row[1] or 0)
                last_update = int(row[2] or 0)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"role": "iran", "status": "ERROR", "ok": False, "detail": f"Failed reading state.db: {exc}"}

    if not sni_allowed:
        return {
            "role": "iran",
            "status": "WARN",
            "ok": False,
            "billed_subs": billed_subs,
            "total_bytes": total_bytes,
            "registered_ips": ip_count,
            "last_update": last_update,
            "detail": f"SNI IP {sni_ip} is NOT in ALLOWED_FOREIGN_IPS — usage uploads will be blocked (403).",
        }
    if total_bytes > 0:
        mb = total_bytes / (1024 * 1024)
        return {
            "role": "iran",
            "status": "ACTIVE",
            "ok": True,
            "billed_subs": billed_subs,
            "total_bytes": total_bytes,
            "registered_ips": ip_count,
            "last_update": last_update,
            "detail": f"Metering ACTIVE: {billed_subs} sub(s) billed, {mb:.2f} MB total recorded, {ip_count} active IP(s).",
        }
    return {
        "role": "iran",
        "status": "READY",
        "ok": True,
        "billed_subs": 0,
        "total_bytes": 0,
        "registered_ips": ip_count,
        "last_update": last_update,
        "detail": f"Metering READY (0 bytes recorded so far; {ip_count} registered IP(s)). Play a game on a registered IP and recheck after 20s.",
    }


def _check_metering_sni(sni_env: dict[str, str]) -> dict[str, Any]:
    svc = _systemctl_active("gaming-dns-sni")
    log_path = Path(sni_env.get("NGINX_USAGE_LOG", "/var/log/nginx/sni-usage.log"))
    offset_path = Path(sni_env.get("STATE_OFFSET_FILE", "/var/lib/gaming-dns-sni/offset.json"))
    ipset_name = sni_env.get("SNI_IPSET_NAME", "sni_users")
    sni_entries = -1
    if shutil.which("ipset"):
        r = subprocess.run(["ipset", "list", ipset_name], capture_output=True, text=True, timeout=3)
        m = re.search(r"Number of entries:\s*(\d+)", r.stdout or "")
        if m:
            sni_entries = int(m.group(1))
    log_bytes = log_path.stat().st_size if log_path.is_file() else 0
    pending_bytes = 0
    offset_val = 0
    if offset_path.is_file():
        try:
            st_data = json.loads(offset_path.read_text(encoding="utf-8"))
            offset_val = int(st_data.get("offset", 0))
            pending = st_data.get("pending") or {}
            if isinstance(pending, dict):
                pending_bytes = sum(int(v) for v in pending.values() if isinstance(v, (int, float)))
        except Exception:
            pass
    if svc not in ("active", "n/a"):
        return {
            "role": "sni",
            "status": "ERROR",
            "ok": False,
            "service": svc,
            "log_bytes": log_bytes,
            "pending_bytes": pending_bytes,
            "ipset_entries": sni_entries,
            "detail": f"gaming-dns-sni service is {svc} — usage will not reach Iran.",
        }
    if log_bytes > 0 and pending_bytes == 0 and offset_val > 0:
        return {
            "role": "sni",
            "status": "ACTIVE",
            "ok": True,
            "service": svc,
            "log_bytes": log_bytes,
            "pending_bytes": pending_bytes,
            "ipset_entries": sni_entries,
            "detail": f"Metering ACTIVE: log={log_bytes}B, flushed offset={offset_val}B, pending=0B, sni_users={sni_entries}.",
        }
    if log_bytes > 0 and pending_bytes > 0:
        return {
            "role": "sni",
            "status": "WARN",
            "ok": False,
            "service": svc,
            "log_bytes": log_bytes,
            "pending_bytes": pending_bytes,
            "ipset_entries": sni_entries,
            "detail": f"Usage logged ({log_bytes}B) but {pending_bytes}B pending upload to Iran — check TCP 9853 / TLS pin.",
        }
    return {
        "role": "sni",
        "status": "READY",
        "ok": True,
        "service": svc,
        "log_bytes": log_bytes,
        "pending_bytes": pending_bytes,
        "ipset_entries": sni_entries,
        "detail": f"Metering READY (waiting for first proxied game traffic; sni_users={sni_entries}).",
    }


def check_metering_status(
    iran_config_file: str = "/etc/gaming-dns-agent/config.env",
    sni_config_file: str = "/etc/gaming-dns-sni/config.env",
    foreign_config_file: str = "/etc/gaming-dns-foreign/config.env",
    sni_ip: str = "",
) -> dict[str, Any]:
    """Inspect real billing/metering status based on the role installed on this host."""
    iran_p = Path(iran_config_file)
    sni_p = Path(sni_config_file)
    for_p = Path(foreign_config_file)
    checks: list[dict[str, Any]] = []
    if iran_p.is_file():
        checks.append(_check_metering_iran(_read_env(iran_p), sni_ip=sni_ip))
    if sni_p.is_file():
        checks.append(_check_metering_sni(_read_env(sni_p)))
    if for_p.is_file():
        fh = diagnose_foreign_health(str(for_p))
        checks.append(
            {
                "role": "foreign",
                "status": "READY" if fh.get("ok") else "ERROR",
                "ok": bool(fh.get("ok")),
                "detail": "x-ui.db (read-only) & Iran agent link healthy." if fh.get("ok") else str(fh.get("iran_detail") or "Foreign health check failed"),
            }
        )
    if not checks:
        return {
            "status": "REMOTE",
            "ok": True,
            "checks": [],
            "detail": "No local GamingDns role installed on this host; run --test on Iran or SNI server to inspect live billing DB/logs.",
        }
    statuses = [c["status"] for c in checks]
    if "ERROR" in statuses or "MISSING" in statuses or "WARN" in statuses:
        overall = "WARN" if all(c["status"] != "ERROR" for c in checks) else "ERROR"
    elif "ACTIVE" in statuses:
        overall = "ACTIVE"
    else:
        overall = "READY"
    return {
        "status": overall,
        "ok": overall in ("ACTIVE", "READY"),
        "checks": checks,
        "detail": " | ".join(c["detail"] for c in checks),
    }


def _probe_foreign_health_url(foreign_ip: str, foreign_port: int = 0) -> dict[str, Any]:
    candidates: list[str] = []
    if Path("/etc/gaming-dns-foreign/config.env").is_file():
        f_env = _read_env(Path("/etc/gaming-dns-foreign/config.env"))
        l_port = f_env.get("LISTEN_PORT", "8787")
        sch = "https" if (f_env.get("SSL_CERT_FILE") and f_env.get("LISTEN_HOST") == "0.0.0.0") else "http"
        candidates.append(f"{sch}://127.0.0.1:{l_port}/api/dns/health")
    if foreign_ip:
        ports = [foreign_port] if foreign_port else [8787, 443]
        for p in ports:
            candidates.append(f"https://{foreign_ip}:{p}/api/dns/health")
    ctx = ssl._create_unverified_context()
    last_err = "unreachable"
    for url in candidates:
        t0 = time.perf_counter()
        try:
            use_ctx = ctx if url.startswith("https://") else None
            with urllib.request.urlopen(url, timeout=4.0, context=use_ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                data = json.loads(raw) if raw else {}
                ms = round((time.perf_counter() - t0) * 1000.0, 1)
                return {
                    "ok": bool(data.get("ok")),
                    "url": url,
                    "latency_ms": ms,
                    "xui_db": bool(data.get("xui_db")),
                    "iran_agent": bool(data.get("iran_agent")),
                    "error": "",
                }
        except urllib.error.HTTPError as exc:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                return {
                    "ok": False,
                    "url": url,
                    "latency_ms": ms,
                    "xui_db": bool(data.get("xui_db")),
                    "iran_agent": bool(data.get("iran_agent")),
                    "error": f"HTTP {exc.code}: {data.get('iran_error') or data.get('xui_error') or raw}",
                }
            except Exception:
                last_err = f"{url} -> HTTP {exc.code}"
        except Exception as exc:
            last_err = f"{url} -> {exc}"
    return {"ok": False, "url": candidates[0] if candidates else "", "latency_ms": 0.0, "xui_db": False, "iran_agent": False, "error": last_err}


def _probe_doh_endpoint(doh_domain: str, iran_ip: str = "") -> dict[str, Any]:
    clean_dom = doh_domain.strip().lower().rstrip(".")
    if not clean_dom:
        return {"enabled": False, "ok": False, "detail": "skipped (no DoH domain provided)"}
    url = f"https://{clean_dom}/dns-query"
    ctx = ssl.create_default_context()
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, method="GET", headers={"Accept": "application/dns-message"})
        with urllib.request.urlopen(req, timeout=5.0, context=ctx) as resp:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return {"enabled": True, "ok": resp.status in (200, 400, 403, 405), "status": resp.status, "latency_ms": ms, "detail": f"TLS OK (HTTP {resp.status}, {ms}ms)"}
    except urllib.error.HTTPError as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        # 400/403/405/501 means TLS terminated cleanly and dnsdist rejected unauthenticated/empty GET as designed.
        ok = exc.code in (400, 403, 405, 501)
        return {"enabled": True, "ok": ok, "status": exc.code, "latency_ms": ms, "detail": f"TLS OK, auth active (HTTP {exc.code}, {ms}ms)" if ok else f"HTTP {exc.code}"}
    except Exception as exc:
        return {"enabled": True, "ok": False, "status": 0, "latency_ms": 0.0, "detail": str(exc)}


def _probe_edge_api_endpoint(doh_domain: str) -> dict[str, Any]:
    clean_dom = doh_domain.strip().lower().rstrip(".")
    if not clean_dom:
        return {
            "enabled": False,
            "ok": False,
            "status": 0,
            "latency_ms": 0.0,
            "xui_db": False,
            "iran_agent": False,
            "detail": "skipped (no DoH/Edge domain provided)",
        }
    url = f"https://{clean_dom}/api/dns/health"
    ctx = ssl.create_default_context()
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(url, timeout=5.0, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            ok = bool(data.get("ok"))
            return {
                "enabled": True,
                "ok": ok,
                "status": resp.status,
                "latency_ms": ms,
                "xui_db": bool(data.get("xui_db")),
                "iran_agent": bool(data.get("iran_agent")),
                "detail": f"xui_db={bool(data.get('xui_db'))} iran_agent={bool(data.get('iran_agent'))} ({ms}ms)",
            }
    except urllib.error.HTTPError as exc:
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            err = data.get("iran_error") or data.get("xui_error") or f"HTTP {exc.code}"
            return {
                "enabled": True,
                "ok": False,
                "status": exc.code,
                "latency_ms": ms,
                "xui_db": bool(data.get("xui_db")),
                "iran_agent": bool(data.get("iran_agent")),
                "detail": f"HTTP {exc.code}: {err} ({ms}ms)",
            }
        except Exception:
            return {
                "enabled": True,
                "ok": False,
                "status": exc.code,
                "latency_ms": ms,
                "xui_db": False,
                "iran_agent": False,
                "detail": f"HTTP {exc.code} ({ms}ms)",
            }
    except Exception as exc:
        return {
            "enabled": True,
            "ok": False,
            "status": 0,
            "latency_ms": 0.0,
            "xui_db": False,
            "iran_agent": False,
            "detail": str(exc),
        }


def run_three_server_test(
    iran_ip: str,
    foreign_ip: str,
    sni_ip: str,
    doh_domain: str = "",
    foreign_port: int = 0,
) -> dict[str, Any]:
    """Run definitive 3-server connectivity, port security, ping, games, and metering checks."""
    iran_ip = iran_ip.strip()
    foreign_ip = foreign_ip.strip()
    sni_ip = sni_ip.strip()
    doh_domain = doh_domain.strip().lower().rstrip(".")
    combined_foreign_sni = bool(foreign_ip and sni_ip and foreign_ip == sni_ip)

    # A. Local port occupancy & internal-loopback audit
    ss_txt = get_ss_output()
    port_rows = parse_ss_output(ss_txt) if ss_txt else []
    key_ports: list[dict[str, Any]] = []
    internal_exposed: list[dict[str, Any]] = []
    for port in (53, 5353, 9853, 8787, 80, 443, 8053):
        hits = [r for r in port_rows if r["port"] == port]
        for h in hits:
            key_ports.append(h)
            if port in (5353, 8053) and h["addr"].startswith(("0.0.0.0:", "[::]:", "*:")):
                internal_exposed.append(h)

    # B. Multi-sample ping & TCP RTT benchmark
    if combined_foreign_sni:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_iran_lat = pool.submit(measure_host_latency, iran_ip, [53, 443, 9853])
            f_comb_lat = pool.submit(measure_host_latency, foreign_ip, [443, foreign_port or 8787])
            comb_res = f_comb_lat.result()
            latency = {
                "iran": f_iran_lat.result(),
                "foreign": comb_res,
                "sni": comb_res,
            }
    else:
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_iran_lat = pool.submit(measure_host_latency, iran_ip, [53, 443, 9853])
            f_for_lat = pool.submit(measure_host_latency, foreign_ip, [foreign_port or 8787, 443])
            f_sni_lat = pool.submit(measure_host_latency, sni_ip, [443])
            latency = {
                "iran": f_iran_lat.result(),
                "foreign": f_for_lat.result(),
                "sni": f_sni_lat.result(),
            }

    # C. Iran DNS + DoH + Edge API check
    is_iran_host = Path("/etc/gaming-dns-agent/config.env").is_file()
    dns_host = "127.0.0.1" if is_iran_host else iran_ip
    dns_health = diagnose_dns_health(dns_host, 53, sni_ip=sni_ip)
    if not is_iran_host and not dns_health.get("ok"):
        checks = dns_health.get("checks") or {}
        if all(
            (checks.get(dom) or {}).get("rcode") == "ERROR"
            for dom in ("ea.com", "example.com", "apple.com")
        ):
            dns_health["ok"] = True
            dns_health["remote_protected"] = True
            dns_health["remote_note"] = (
                "Firewall DROP active for unregistered IP "
                "(expected from remote server; run on Iran to test local :53)"
            )
    doh_check = _probe_doh_endpoint(doh_domain, iran_ip=iran_ip)
    edge_api_check = _probe_edge_api_endpoint(doh_domain)

    # D. Foreign 3X-UI API health check
    foreign_health = _probe_foreign_health_url(foreign_ip, foreign_port=foreign_port)

    # E. SNI Proxy :443 game probes + negative anti-open-relay check
    agent = _load_iran_agent_module()
    sni_offline = bool(latency["sni"]["grade"] == "UNREACHABLE" and not latency["sni"]["tcp"]["ok"])
    game_probes: list[dict[str, Any]] = []
    non_whitelist_dropped = False
    if sni_offline:
        games_total = len(agent.GAME_PROBE_TARGETS) if agent is not None else 12
        non_whitelist_detail = f"SKIPPED (SNI server {sni_ip} is offline/unreachable)"
    elif agent is not None:
        targets = list(agent.GAME_PROBE_TARGETS)
        games_total = len(targets)

        def _probe_sni_game(item: tuple[str, str, str]) -> dict[str, Any]:
            gid, name, domain = item
            det = agent.probe_sni_proxy_tls_detail(sni_ip, 443, domain, timeout=3.0)
            ok = bool(det["ok"])
            return {
                "id": gid,
                "name": name,
                "domain": domain,
                "ok": ok,
                "latency_ms": float(det["rtt_ms"]),
                "total_ms": float(det["total_ms"]),
                "error": "" if ok else str(det["error"]),
            }

        with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
            game_probes = list(pool.map(_probe_sni_game, targets))
        bad_ok, _, bad_err = agent.probe_sni_proxy_tls(sni_ip, 443, "example.com", timeout=3.0)
        non_whitelist_dropped = not bad_ok
        non_whitelist_detail = "DROPPED as expected (no open relay)" if not bad_ok else "SECURITY RISK: example.com was ACCEPTED!"
    else:
        games_total = 0
        non_whitelist_detail = "agent module missing"

    games_ok = sum(1 for g in game_probes if g["ok"])

    # F. Metering / billing check
    metering = check_metering_status(sni_ip=sni_ip)

    # Overall verdict
    ping_grades = [v["grade"] for v in latency.values()]
    if "UNREACHABLE" in ping_grades or "POOR" in ping_grades:
        ping_verdict = "POOR"
    elif "FAIR" in ping_grades:
        ping_verdict = "FAIR"
    elif "GOOD" in ping_grades:
        ping_verdict = "GOOD"
    else:
        ping_verdict = "EXCELLENT"

    critical_ok = bool(
        dns_health.get("ok")
        and foreign_health.get("ok")
        and not sni_offline
        and games_ok > 0
        and non_whitelist_dropped
        and not internal_exposed
        and (not doh_check["enabled"] or doh_check["ok"])
        and (not edge_api_check["enabled"] or edge_api_check["ok"])
    )
    partial_ok = bool(
        (sni_offline and (dns_health.get("ok") or foreign_health.get("ok")))
        or ((dns_health.get("ok") or foreign_health.get("ok") or games_ok > 0) and non_whitelist_dropped)
    )
    overall_status = "WORKING" if critical_ok else ("PARTIAL" if partial_ok else "FAILED")

    return {
        "overall_status": overall_status,
        "topology": "2-server" if combined_foreign_sni else "3-server",
        "sni_offline": sni_offline,
        "ips": {"iran": iran_ip, "foreign": foreign_ip, "sni": sni_ip, "doh_domain": doh_domain},
        "local_ports": key_ports,
        "internal_exposed": internal_exposed,
        "latency": latency,
        "ping_verdict": ping_verdict,
        "dns_health": dns_health,
        "doh_check": doh_check,
        "edge_api_check": edge_api_check,
        "foreign_health": foreign_health,
        "game_probes": game_probes,
        "games_ok_count": games_ok,
        "games_total_count": games_total,
        "sni_open_relay_safe": non_whitelist_dropped,
        "sni_open_relay_detail": non_whitelist_detail,
        "metering": metering,
    }


def _ansi(code: str, text: str, use_color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if use_color else text


def print_three_server_report(report: dict[str, Any]) -> int:
    use_color = bool(sys.stdout.isatty() and os.environ.get("NO_COLOR") is None)
    b = lambda s: _ansi("1", s, use_color)
    g = lambda s: _ansi("32", s, use_color)
    y = lambda s: _ansi("33", s, use_color)
    r = lambda s: _ansi("31", s, use_color)
    c = lambda s: _ansi("36", s, use_color)
    d = lambda s: _ansi("2", s, use_color)

    is_2srv = report.get("topology") == "2-server"
    cols = shutil.get_terminal_size((78, 24)).columns
    box_w = min(max(cols - 2, 44), 68)
    inner_w = box_w - 2
    if is_2srv:
        title = "GamingDns — Live 2-Server Test (Foreign+SNI Combined)"
        if len(title) > inner_w:
            title = "GamingDns — 2-Server Test"
    else:
        title = "GamingDns — Live 3-Server Connection & Ping Test"
        if len(title) > inner_w:
            title = "GamingDns — 3-Server Test"
    pad_left = max(0, (inner_w - len(title)) // 2)
    pad_right = max(0, inner_w - len(title) - pad_left)
    line_eq = "═" * box_w

    ips = report["ips"]
    print(c("╔" + "═" * inner_w + "╗"))
    print(c("║") + (" " * pad_left) + b(title) + (" " * pad_right) + c("║"))
    print(c("╚" + "═" * inner_w + "╝"))
    if is_2srv:
        print(f"  Iran DNS: {b(ips['iran'])} | Foreign+SNI: {b(ips['foreign'])}")
    else:
        print(f"  Iran DNS: {b(ips['iran'])} | Foreign: {b(ips['foreign'])} | SNI: {b(ips['sni'])}")
    if ips.get("doh_domain"):
        print(f"  DoH Domain: {b(ips['doh_domain'])}")

    print("\n" + b("[1] Local Ports & Loopback Security"))
    if report["local_ports"]:
        for row in report["local_ports"]:
            proc = row["process"] or "?"
            pid_txt = f"pid={row['pid']}" if row["pid"] else "-"
            warn = r(" [INTERNAL EXPOSED!]") if row in report["internal_exposed"] else ""
            if cols < 68:
                print(f"  :{row['port']} {row['proto'].upper()} {row['addr']} ({proc} {pid_txt}){warn}")
            else:
                print(f"  :{row['port']:<5} {row['proto'].upper():<4} {row['addr']:<22} {proc:<14} {d(pid_txt)}{warn}")
    else:
        print(d("  (ss output unavailable on this host)"))

    print("\n" + b("[2] Multi-Sample Ping & Jitter"))
    lat_rows = (
        (("iran", "Iran DNS   "), ("foreign", "Foreign+SNI"))
        if is_2srv
        else (("iran", "Iran DNS   "), ("foreign", "Foreign UI "), ("sni", "SNI Proxy  "))
    )
    for role_key, label in lat_rows:
        lat = report["latency"][role_key]
        grade = lat["grade"]
        badge = g(grade) if grade in ("EXCELLENT", "GOOD") else (y(grade) if grade == "FAIR" else r(grade))
        icmp = lat["icmp"]
        tcp = lat["tcp"]
        icmp_str = (
            f"ICMP avg={icmp['avg_ms']}ms jit={icmp['jitter_ms']}ms loss={icmp['loss_pct']}%"
            if icmp["ok"]
            else f"ICMP blocked/loss={icmp['loss_pct']}%"
        )
        tcp_str = (
            f"TCP:{tcp['port']} avg={tcp['avg_ms']}ms"
            if tcp["ok"]
            else "TCP unreachable"
        )
        if cols < 68:
            print(f"  {label.strip()} {lat['host']} [{badge}]")
            print(f"    {icmp_str} | {tcp_str}")
        else:
            print(f"  {label} {lat['host']:<16} [{badge}] {icmp_str} | {tcp_str}")

    print("\n" + b("[3] Service Checks (DNS / DoH / Foreign API / Anti-Open-Relay)"))
    dns = report["dns_health"]
    dns_mark = g("PASS") if dns.get("ok") else r("FAIL")
    if dns.get("remote_protected"):
        print(f"  [{dns_mark}] Iran Split-DNS :53 -> {dns.get('remote_note', '')}")
    else:
        print(f"  [{dns_mark}] Iran Split-DNS :53")
        for name, info in (dns.get("checks") or {}).items():
            cm = g("OK") if info["ok"] else y("WARN")
            ip_summary = ",".join(info["ips"][:2]) + (f" (+{len(info['ips']) - 2})" if len(info["ips"]) > 2 else "")
            print(f"        {cm} {name:<12} {info['rcode']:<8} {ip_summary or '-'} ({info['ms']}ms)")

    doh = report["doh_check"]
    if doh["enabled"]:
        dm = g("PASS") if doh["ok"] else r("FAIL")
        print(f"  [{dm}] DoH TLS :443     -> {doh['detail']}")
    else:
        print(f"  [{d('SKIP')}] DoH TLS :443     -> {doh['detail']}")

    edge_api = report.get("edge_api_check") or {"enabled": False, "detail": "skipped"}
    if edge_api.get("enabled"):
        em = g("PASS") if edge_api["ok"] else r("FAIL")
        print(f"  [{em}] Edge API /api/dns -> {edge_api['detail']}")
    else:
        print(f"  [{d('SKIP')}] Edge API /api/dns -> {edge_api['detail']}")

    fh = report["foreign_health"]
    fm = g("PASS") if fh["ok"] else r("FAIL")
    fh_desc = (
        f"xui_db={fh['xui_db']} iran_agent={fh['iran_agent']} ({fh['latency_ms']}ms)"
        if fh["ok"]
        else f"{fh['error']}"
    )
    print(f"  [{fm}] Foreign API      -> {fh_desc}")

    if report.get("sni_offline"):
        print(f"  [{y('SKIP')}] SNI Anti-Relay   -> {report['sni_open_relay_detail']}")
    else:
        relay_m = g("PASS") if report["sni_open_relay_safe"] else r("FAIL")
        print(f"  [{relay_m}] SNI Anti-Relay   -> {report['sni_open_relay_detail']}")

    print("\n" + b(f"[4] Connected Game Servers via SNI :443 ({report['games_ok_count']}/{report['games_total_count']})"))
    if report.get("sni_offline"):
        print(
            f"  [{y('OFFLINE')}] SNI Proxy {ips['sni']} is down/unreachable — "
            f"skipped {report['games_total_count']} game probes (renew or replace SNI server)."
        )
    else:
        sorted_games = sorted(
            report["game_probes"],
            key=lambda x: (not x["ok"], x["latency_ms"] if x["latency_ms"] else 9999),
        )
        for gp in sorted_games:
            gm = g("OK  ") if gp["ok"] else r("FAIL")
            if gp["ok"]:
                tot = gp.get("total_ms")
                if cols < 68 or not tot:
                    ms_txt = f"{gp['latency_ms']:.1f}ms"
                else:
                    ms_txt = f"RTT={gp['latency_ms']:.1f}ms (TLS {tot:.0f}ms)"
            else:
                ms_txt = (gp["error"] or "timeout")[:38]
            if cols < 68:
                print(f"  [{gm}] {gp['name']} — {ms_txt}")
            else:
                print(f"  [{gm}] {gp['name']:<19} {d(gp['domain']):<28} {ms_txt}")

    print("\n" + b("[5] Usage Metering / Billing Check (10 GB Quota)"))
    met = report["metering"]
    mm = g(met["status"]) if met["status"] in ("ACTIVE", "READY") else (y(met["status"]) if met["status"] == "WARN" else r(met["status"]))
    print(f"  [{mm}] {met['detail']}")

    ov = report["overall_status"]
    pv = report["ping_verdict"]
    ov_col = g(ov) if ov == "WORKING" else (y(ov) if ov == "PARTIAL" else r(ov))
    pv_col = g(pv) if pv in ("EXCELLENT", "GOOD") else (y(pv) if pv == "FAIR" else r(pv))
    print("\n" + c(line_eq))
    print(f"  VERDICT: {b(ov_col)} | PING: {b(pv_col)} | GAMES: {report['games_ok_count']}/{report['games_total_count']} | METER: {met['status']}")
    print(c(line_eq))
    return 0 if ov == "WORKING" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="GamingDns diagnostics and log inspector")
    parser.add_argument(
        "--mode",
        choices=("status", "logs", "check-ports", "check-xui", "dns-health", "test-3server"),
        required=True,
    )
    parser.add_argument("--role", choices=("iran", "foreign", "sni"), default="iran")
    parser.add_argument("--lines", type=int, default=40)
    parser.add_argument("--xui-db", default=XUI_DB_DEFAULT)
    parser.add_argument("--sni-ip", default="")
    parser.add_argument("--iran-ip", default="")
    parser.add_argument("--foreign-ip", default="")
    parser.add_argument("--foreign-port", type=int, default=0)
    parser.add_argument("--doh-domain", default="")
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
    if args.mode == "test-3server":
        iran_ip = args.iran_ip
        foreign_ip = args.foreign_ip
        sni_ip = args.sni_ip
        doh_domain = args.doh_domain
        if Path("/etc/gaming-dns-agent/config.env").is_file():
            env = _read_env(Path("/etc/gaming-dns-agent/config.env"))
            sni_ip = sni_ip or env.get("SNI_PROXY_IP", "")
            doh_domain = doh_domain or env.get("DOH_DOMAIN", "")
            allowed = [p.strip() for p in env.get("ALLOWED_FOREIGN_IPS", "").split(",") if p.strip()]
            if not foreign_ip and allowed:
                foreign_ip = allowed[0]
        if Path("/etc/gaming-dns-foreign/config.env").is_file():
            env = _read_env(Path("/etc/gaming-dns-foreign/config.env"))
            iran_ip = iran_ip or env.get("DNS_PRIMARY_IP", "")
            foreign_ip = foreign_ip or env.get("SERVER_PUBLIC_IP", "")
            sni_ip = sni_ip or env.get("KNOWN_VPN_IPS", "").split(",")[0].strip()
        if not (iran_ip and foreign_ip and sni_ip):
            print("ERROR: --iran-ip, --foreign-ip, and --sni-ip are required for test-3server.", file=sys.stderr)
            return 2
        report = run_three_server_test(
            iran_ip=iran_ip,
            foreign_ip=foreign_ip,
            sni_ip=sni_ip,
            doh_domain=doh_domain,
            foreign_port=args.foreign_port,
        )
        if args.json:
            print(json.dumps(report, indent=2))
            return 0 if report["overall_status"] == "WORKING" else 1
        return print_three_server_report(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
