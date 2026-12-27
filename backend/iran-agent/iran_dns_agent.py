#!/usr/bin/env python3
"""Iran Server Gaming DNS ipset Agent.

Zero-dependency Python 3 service managing the `dns_users` ipset on the Iran server
via HMAC-SHA256 authenticated HTTP endpoints and SQLite persistence.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import random
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

LOG = logging.getLogger("iran_dns_agent")

DEFAULT_CONFIG_FILE = "/etc/gaming-dns-agent/config.env"
MAX_BODY_BYTES = 64 * 1024
HMAC_MAX_SKEW_SECONDS = 300
REPLAY_CACHE_MAX_ENTRIES = 20000
IPSET_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,31}$")
SUB_ID_RE = re.compile(r"^[^\s\x00-\x1f\x7f]{1,128}$")
EXPLICIT_NON_PUBLIC_V4_NETS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def parse_env_file(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    p = Path(path)
    if not p.is_file():
        return values
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        values[key] = val
    return values


def normalize_ip_str(raw: str) -> str:
    addr = ipaddress.ip_address(raw.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


PUBLIC_DNS_RESOLVERS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "9.9.9.10"})
IPV4_TOKEN_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def detect_unbound_target_ipv4s(conf_dir: str = "/etc/unbound/unbound.conf.d") -> set[str]:
    """Extract target IPv4 addresses (e.g. SNI proxy backend) from Unbound local-data/redirect rules."""
    found: set[str] = set()
    if not conf_dir:
        return found
    d = Path(conf_dir)
    if not d.is_dir():
        return found
    for conf_file in sorted(d.glob("*.conf")):
        try:
            text = conf_file.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            low = line.lower()
            if "local-data" not in low and "redirect" not in low:
                continue
            for match in IPV4_TOKEN_RE.findall(line):
                try:
                    addr = ipaddress.IPv4Address(match)
                except ValueError:
                    continue
                if (
                    addr.is_global
                    and not addr.is_private
                    and not addr.is_loopback
                    and not addr.is_multicast
                    and not addr.is_reserved
                    and not addr.is_link_local
                    and not addr.is_unspecified
                    and str(addr) not in PUBLIC_DNS_RESOLVERS
                ):
                    found.add(str(addr))
    return found


def detect_local_public_ipv4s() -> set[str]:
    """Return this machine's own global IPv4 addresses (detected live, never hardcoded)."""
    found: set[str] = set()
    candidates: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(info[4][0])
    except Exception:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect(("1.1.1.1", 80))
            candidates.append(s.getsockname()[0])
    except Exception:
        pass
    for cand in candidates:
        try:
            addr = ipaddress.IPv4Address(cand)
        except ValueError:
            continue
        if addr.is_global and not addr.is_private and not addr.is_loopback:
            found.add(str(addr))
    return found


def parse_ip_set(csv_text: str) -> set[str]:
    result: set[str] = set()
    for part in csv_text.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            result.add(normalize_ip_str(item))
        except ValueError:
            LOG.warning("Ignoring invalid IP in configuration: %r", item)
    return result


@dataclass(frozen=True)
class AgentConfig:
    listen_host: str
    listen_port: int
    api_secret: str
    allowed_foreign_ips: frozenset[str]
    ipset_name: str
    db_path: str
    max_ips_per_sub: int
    persist_ipset_file: str
    dry_run_ipset: bool
    blocked_ips: frozenset[str]
    ssl_cert_file: str = ""
    ssl_key_file: str = ""
    dns_quota_bytes: int = 10 * 1024 * 1024 * 1024
    sni_proxy_ip: str = ""
    dns_test_host: str = "127.0.0.1"
    dns_test_port: int = 53
    sni_test_port: int = 443
    test_game_domain: str = "ea.com"
    test_direct_domain: str = "google.com"
    ipset_ttl_seconds: int = 86400
    doh_domain: str = ""
    dnsdist_state_file: str = "/etc/dnsdist/gaming-dns-state.lua"
    canary_log_file: str = "/var/lib/gaming-dns-canary/canary.log"

    @classmethod
    def load(cls, config_file: str | None = None) -> "AgentConfig":
        env_path = config_file or os.environ.get("CONFIG_FILE", DEFAULT_CONFIG_FILE)
        file_cfg = parse_env_file(env_path)

        def get(key: str, default: str = "") -> str:
            if key in os.environ:
                return os.environ[key]
            return file_cfg.get(key, default)

        listen_host = get("LISTEN_HOST", "0.0.0.0").strip() or "0.0.0.0"
        listen_port = int(get("LISTEN_PORT", "9853"))
        api_secret = get("API_SECRET", "").strip()
        if len(api_secret) < 16:
            raise ValueError("API_SECRET must be set and at least 16 characters long")

        ipset_name = get("IPSET_NAME", "dns_users").strip()
        if not IPSET_NAME_RE.fullmatch(ipset_name):
            raise ValueError(f"Invalid IPSET_NAME: {ipset_name!r}")

        max_ips_raw = int(get("MAX_IPS_PER_SUB", "2"))
        max_ips_per_sub = max(1, min(10, max_ips_raw))

        dry_run_raw = get("DRY_RUN_IPSET", "0").strip().lower()
        dry_run_ipset = dry_run_raw in ("1", "true", "yes", "on")

        allowed_foreign_ips = frozenset(parse_ip_set(get("ALLOWED_FOREIGN_IPS", "")))
        unbound_dir = get("UNBOUND_CONF_DIR", "/etc/unbound/unbound.conf.d").strip()
        unbound_targets = detect_unbound_target_ipv4s(unbound_dir)

        sni_proxy_ip = get("SNI_PROXY_IP", "").strip()
        if sni_proxy_ip:
            try:
                sni_proxy_ip = str(ipaddress.IPv4Address(sni_proxy_ip))
            except ValueError:
                sni_proxy_ip = ""
        elif unbound_targets:
            sni_proxy_ip = sorted(unbound_targets)[0]

        # Nothing is hardcoded: the agent's own public IPs are detected at startup,
        # the foreign server (the only allowed caller) and Unbound SNI target are
        # never customer IPs, and extra IPs can be added via BLOCKED_IPS.
        blocked = parse_ip_set(get("BLOCKED_IPS", ""))
        blocked.update(allowed_foreign_ips)
        blocked.update(detect_local_public_ipv4s())
        blocked.update(unbound_targets)
        if sni_proxy_ip:
            blocked.add(sni_proxy_ip)
        blocked_ips = frozenset(blocked)

        raw_quota_bytes = get("DNS_QUOTA_BYTES", "").strip()
        if raw_quota_bytes:
            dns_quota_bytes = max(1, int(raw_quota_bytes))
        else:
            dns_quota_bytes = max(1, int(float(get("DNS_QUOTA_GB", "10")) * (1024 ** 3)))

        ipset_ttl_seconds = max(300, min(604800, int(get("IPSET_TTL_SECONDS", "86400"))))
        doh_domain = get("DOH_DOMAIN", "").strip().lower().rstrip(".")
        if doh_domain and not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", doh_domain):
            raise ValueError(f"Invalid DOH_DOMAIN: {doh_domain!r}")

        return cls(
            listen_host=listen_host,
            listen_port=listen_port,
            api_secret=api_secret,
            allowed_foreign_ips=allowed_foreign_ips,
            ipset_name=ipset_name,
            db_path=get("DB_PATH", "/var/lib/gaming-dns-agent/state.db").strip(),
            max_ips_per_sub=max_ips_per_sub,
            persist_ipset_file=get("PERSIST_IPSET_FILE", "/etc/iptables/ipsets").strip(),
            dry_run_ipset=dry_run_ipset,
            blocked_ips=blocked_ips,
            ssl_cert_file=get("SSL_CERT_FILE", "").strip(),
            ssl_key_file=get("SSL_KEY_FILE", "").strip(),
            dns_quota_bytes=dns_quota_bytes,
            sni_proxy_ip=sni_proxy_ip,
            dns_test_host=get("DNS_TEST_HOST", "127.0.0.1").strip() or "127.0.0.1",
            dns_test_port=int(get("DNS_TEST_PORT", "53")),
            sni_test_port=int(get("SNI_TEST_PORT", "443")),
            test_game_domain=get("TEST_GAME_DOMAIN", "ea.com").strip() or "ea.com",
            test_direct_domain=get("TEST_DIRECT_DOMAIN", "google.com").strip() or "google.com",
            ipset_ttl_seconds=ipset_ttl_seconds,
            doh_domain=doh_domain,
            dnsdist_state_file=get("DNSDIST_STATE_FILE", "/etc/dnsdist/gaming-dns-state.lua").strip(),
            canary_log_file=get("CANARY_LOG_FILE", "/var/lib/gaming-dns-canary/canary.log").strip(),
        )


def validate_sub_id(sub_id: Any) -> str:
    if not isinstance(sub_id, str):
        raise ValueError("sub_id must be a string")
    cleaned = sub_id.strip()
    if not SUB_ID_RE.fullmatch(cleaned):
        raise ValueError("Invalid sub_id format")
    return cleaned


def validate_customer_ipv4(ip_str: Any, blocked_ips: frozenset[str] | set[str]) -> str:
    if not isinstance(ip_str, str):
        raise ValueError("ip must be a string")
    cleaned = ip_str.strip()
    try:
        addr = ipaddress.IPv4Address(cleaned)
    except ValueError as exc:
        raise ValueError("Invalid IPv4 address") from exc

    if (
        not (
            addr.is_global
            and not addr.is_multicast
            and not addr.is_unspecified
            and not addr.is_loopback
            and not addr.is_private
            and not addr.is_link_local
            and not addr.is_reserved
        )
        or any(addr in net for net in EXPLICIT_NON_PUBLIC_V4_NETS)
    ):
        raise ValueError("Only public routable IPv4 addresses are allowed")

    normalized = str(addr)
    if normalized in blocked_ips:
        raise ValueError("Server/VPN IP cannot be registered as customer IP")
    return normalized


class ReplayCache:
    """Bounded in-memory replay protection cache for signed HMAC requests."""

    def __init__(self, ttl_seconds: int = HMAC_MAX_SKEW_SECONDS + 10, max_entries: int = REPLAY_CACHE_MAX_ENTRIES) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}

    def check_and_mark(self, key: str, now_ts: int | None = None) -> bool:
        """Return True if key is fresh and now recorded; False if replayed."""
        now = int(time.time()) if now_ts is None else now_ts
        cutoff = now - self.ttl_seconds
        with self._lock:
            if len(self._seen) >= self.max_entries or (len(self._seen) > 1024 and len(self._seen) % 512 == 0):
                stale = [k for k, ts in self._seen.items() if ts < cutoff]
                for k in stale:
                    del self._seen[k]
                while len(self._seen) >= self.max_entries:
                    oldest_key = next(iter(self._seen))
                    del self._seen[oldest_key]
            prev = self._seen.get(key)
            if prev is not None and prev >= cutoff:
                return False
            self._seen[key] = now
            return True


def compute_hmac_signature(
    secret: str,
    timestamp: int,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    nonce: str = "",
) -> str:
    body_text = body_bytes.decode("utf-8")
    if nonce:
        canonical = f"{timestamp}.{nonce}.{method.upper()}.{path_with_query}.{body_text}"
    else:
        canonical = f"{timestamp}.{method.upper()}.{path_with_query}.{body_text}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac(
    secret: str,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    timestamp_header: str | None,
    signature_header: str | None,
    now_ts: int | None = None,
    nonce_header: str | None = None,
    replay_cache: ReplayCache | None = None,
    check_replay: bool = False,
) -> tuple[bool, str]:
    if not timestamp_header or not signature_header:
        return False, "Missing HMAC authentication headers"
    try:
        ts = int(timestamp_header.strip())
    except ValueError:
        return False, "Invalid X-Timestamp header"

    current = int(time.time()) if now_ts is None else now_ts
    if abs(current - ts) > HMAC_MAX_SKEW_SECONDS:
        return False, "HMAC timestamp expired"

    nonce = (nonce_header or "").strip()
    if nonce and not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", nonce):
        return False, "Invalid X-Nonce header"

    try:
        expected = compute_hmac_signature(secret, ts, method, path_with_query, body_bytes, nonce=nonce)
    except UnicodeDecodeError:
        return False, "Request body must be UTF-8"

    provided = signature_header.strip().lower()
    if not hmac.compare_digest(expected, provided):
        return False, "Invalid HMAC signature"

    if replay_cache is not None and (nonce or check_replay):
        replay_key = hashlib.sha256(f"{ts}.{nonce}.{expected}".encode("utf-8")).hexdigest()
        if not replay_cache.check_and_mark(replay_key, now_ts=current):
            return False, "HMAC replay detected"
    return True, "ok"


class IpsetController:
    """Manages Linux ipset membership safely without shell interpolation."""

    def __init__(
        self,
        set_name: str,
        persist_file: str,
        dry_run: bool = False,
        default_timeout: int = 86400,
    ) -> None:
        self.set_name = set_name
        self.persist_file = persist_file
        self.dry_run = dry_run
        self.default_timeout = max(300, min(604800, int(default_timeout)))
        self._ipset_bin = shutil.which("ipset") or "/usr/sbin/ipset"
        self._lock = threading.Lock()
        self._persist_timer: threading.Timer | None = None
        self._has_timeout = True
        self.dry_run_ips: set[str] = set()

    def _run_ipset(self, args: list[str], ignore_not_in_set: bool = False) -> subprocess.CompletedProcess[str]:
        cmd = [self._ipset_bin, *args]
        proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=5)
        if proc.returncode == 0:
            return proc
        stderr_lower = (proc.stderr or "").lower()
        if ignore_not_in_set and ("not in set" in stderr_lower or "cannot find" in stderr_lower):
            return proc
        raise RuntimeError(f"ipset failed ({' '.join(cmd)}): {proc.stderr.strip() or proc.stdout.strip()}")

    def ensure_set(self) -> None:
        with self._lock:
            if self.dry_run:
                LOG.debug("[DRY_RUN] ipset create %s hash:ip timeout %d -exist", self.set_name, self.default_timeout)
                return
            chk = subprocess.run(
                [self._ipset_bin, "list", "-t", self.set_name],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if chk.returncode == 0:
                self._has_timeout = "timeout" in (chk.stdout or "").lower()
                return
            proc = subprocess.run(
                [self._ipset_bin, "create", self.set_name, "hash:ip", "timeout", str(self.default_timeout), "-exist"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                self._has_timeout = True
                return
            self._run_ipset(["create", self.set_name, "hash:ip", "-exist"])
            self._has_timeout = False

    def add_ip(self, ip: str, timeout: int | None = None) -> None:
        with self._lock:
            if self.dry_run:
                self.dry_run_ips.add(ip)
                LOG.debug("[DRY_RUN] ipset add %s %s -exist", self.set_name, ip)
                return
            eff_ttl = max(60, min(604800, int(timeout if timeout is not None else self.default_timeout)))
            if self._has_timeout:
                self._run_ipset(["add", self.set_name, ip, "timeout", str(eff_ttl), "-exist"])
            else:
                self._run_ipset(["add", self.set_name, ip, "-exist"])

    def del_ip(self, ip: str) -> None:
        with self._lock:
            if self.dry_run:
                self.dry_run_ips.discard(ip)
                LOG.debug("[DRY_RUN] ipset del %s %s", self.set_name, ip)
                return
            self._run_ipset(["del", self.set_name, ip], ignore_not_in_set=True)

    def test_ip(self, ip: str) -> bool:
        with self._lock:
            if self.dry_run:
                return ip in self.dry_run_ips
            proc = subprocess.run(
                [self._ipset_bin, "test", self.set_name, ip],
                shell=False,
                capture_output=True,
                text=True,
                timeout=3,
            )
            return proc.returncode == 0

    def flush_set(self) -> None:
        with self._lock:
            if self.dry_run:
                self.dry_run_ips.clear()
                return
            self.ensure_set()
            self._run_ipset(["flush", self.set_name])

    def rehydrate(self, ips: list[str] | list[tuple[str, int]]) -> None:
        self.ensure_set()
        now_sec = int(time.time())
        for item in ips:
            if isinstance(item, tuple):
                ip, exp = item
                rem = max(60, exp - now_sec) if exp > 0 else self.default_timeout
                self.add_ip(ip, timeout=rem)
            else:
                self.add_ip(item)
        LOG.info("Rehydrated %d IPs into ipset %s", len(ips), self.set_name)

    def schedule_persist(self, delay_seconds: float = 5.0) -> None:
        if self.dry_run or not self.persist_file:
            return
        parent = Path(self.persist_file).parent
        if not parent.is_dir():
            return
        with self._lock:
            if self._persist_timer is not None:
                self._persist_timer.cancel()
            timer = threading.Timer(delay_seconds, self._persist_now)
            timer.daemon = True
            self._persist_timer = timer
            timer.start()

    def _persist_now(self) -> None:
        with self._lock:
            self._persist_timer = None
            if self.dry_run or not self.persist_file:
                return
            target = Path(self.persist_file)
            if not target.parent.is_dir():
                return
            try:
                proc = subprocess.run(
                    [self._ipset_bin, "save"],
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode != 0:
                    LOG.warning("ipset save failed: %s", proc.stderr.strip())
                    return
                tmp_path = target.with_name(f".{target.name}.tmp.{os.getpid()}")
                tmp_path.write_text(proc.stdout, encoding="utf-8")
                os.replace(tmp_path, target)
            except Exception as exc:
                LOG.warning("Failed to persist ipset to %s: %s", self.persist_file, exc)

    def close(self) -> None:
        with self._lock:
            if self._persist_timer is not None:
                self._persist_timer.cancel()
                self._persist_timer = None


class IpsetStateStore:
    """Thread-safe SQLite + ipset state manager."""

    def __init__(self, cfg: AgentConfig, ipset_ctrl: IpsetController) -> None:
        self.cfg = cfg
        self.ipset = ipset_ctrl
        self._lock = threading.RLock()
        db_file = Path(cfg.db_path)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_file), check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._seq_counter = 0
        self._ips_version = 1
        self._uninstalling = False
        self._canary_nonces: dict[str, dict[str, Any]] = {}
        self._init_schema()
        self.purge_expired_ips()
        if self.is_service_enabled():
            self.ipset.rehydrate(self.get_all_distinct_ip_ttls())
        else:
            self.ipset.flush_set()
        self.sync_dnsdist_state()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sub_ips (
                    sub_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT 'auto',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY (sub_id, ip)
                );
                """
            )
            # Track monotonic sequence inside updated_ns so same-second registrations keep deterministic order.
            cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(sub_ips);").fetchall()
            }
            if "updated_ns" not in cols:
                self._conn.execute(
                    "ALTER TABLE sub_ips ADD COLUMN updated_ns INTEGER NOT NULL DEFAULT 0;"
                )
            if "expires_at" not in cols:
                self._conn.execute(
                    "ALTER TABLE sub_ips ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;"
                )
                now_sec = int(time.time())
                self._conn.execute(
                    "UPDATE sub_ips SET expires_at = ? WHERE expires_at = 0;",
                    (now_sec + self.cfg.ipset_ttl_seconds,),
                )
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_sub_ips_ip ON sub_ips(ip);")
            self._conn.execute("CREATE INDEX IF NOT EXISTS idx_sub_ips_exp ON sub_ips(expires_at);")
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sub_ips_updated ON sub_ips(sub_id, updated_at, updated_ns);"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sub_usage (
                    sub_id TEXT PRIMARY KEY,
                    used_bytes INTEGER NOT NULL DEFAULT 0,
                    quota_bytes INTEGER NOT NULL,
                    cycle_anchor INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO agent_meta (key, value) VALUES ('service_enabled', '1');"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sub_doh_tokens (
                    sub_id TEXT PRIMARY KEY,
                    token TEXT NOT NULL UNIQUE,
                    ip_lock INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    rotated_at INTEGER NOT NULL
                );
                """
            )

    def is_service_enabled(self) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM agent_meta WHERE key = 'service_enabled';"
            ).fetchone()
            return (str(row["value"]) == "1") if row else True

    def set_service_enabled(self, enabled: bool) -> bool:
        val = "1" if enabled else "0"
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO agent_meta (key, value) VALUES ('service_enabled', ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value;
                    """,
                    (val,),
                )
            if enabled:
                self.purge_expired_ips()
                self.ipset.rehydrate(self.get_all_distinct_ip_ttls())
            else:
                self.ipset.flush_set()
            self._ips_version += 1
            self.ipset.schedule_persist()
            self.sync_dnsdist_state()
        return enabled

    def _build_doh_payload(self, token: str, ip_lock: bool) -> dict[str, Any]:
        dom = self.cfg.doh_domain
        enabled = bool(dom)
        return {
            "doh_enabled": enabled,
            "doh_domain": dom,
            "doh_token": token if enabled else "",
            "doh_url_primary": f"https://{dom}/dq/{token}" if enabled else "",
            "doh_url_secondary": f"https://{dom}/dns-query" if enabled else "",
            "doh_ip_lock": bool(ip_lock),
        }

    def get_or_create_doh_info(self, sub_id: str) -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        now_sec = int(time.time())
        created = False
        with self._lock:
            with self._conn:
                row = self._conn.execute(
                    "SELECT token, ip_lock FROM sub_doh_tokens WHERE sub_id = ?;",
                    (cleaned_sub,),
                ).fetchone()
                if row is None:
                    token = secrets.token_urlsafe(18).rstrip("=")
                    ip_lock = 1
                    self._conn.execute(
                        """
                        INSERT INTO sub_doh_tokens (sub_id, token, ip_lock, created_at, rotated_at)
                        VALUES (?, ?, ?, ?, ?);
                        """,
                        (cleaned_sub, token, ip_lock, now_sec, now_sec),
                    )
                    created = True
                else:
                    token = str(row["token"])
                    ip_lock = int(row["ip_lock"])
            if created:
                self._ips_version += 1
                self.sync_dnsdist_state()
            return self._build_doh_payload(token, bool(ip_lock))

    def rotate_doh_token(self, sub_id: str) -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        now_sec = int(time.time())
        with self._lock:
            new_token = secrets.token_urlsafe(18).rstrip("=")
            with self._conn:
                row = self._conn.execute(
                    "SELECT ip_lock FROM sub_doh_tokens WHERE sub_id = ?;",
                    (cleaned_sub,),
                ).fetchone()
                ip_lock = int(row["ip_lock"]) if row else 1
                self._conn.execute(
                    """
                    INSERT INTO sub_doh_tokens (sub_id, token, ip_lock, created_at, rotated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(sub_id) DO UPDATE SET
                        token = excluded.token,
                        rotated_at = excluded.rotated_at;
                    """,
                    (cleaned_sub, new_token, ip_lock, now_sec, now_sec),
                )
            self._ips_version += 1
            self.sync_dnsdist_state()
            return self._build_doh_payload(new_token, bool(ip_lock))

    def set_doh_ip_lock(self, sub_id: str, ip_lock: bool) -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        info = self.get_or_create_doh_info(cleaned_sub)
        lock_int = 1 if ip_lock else 0
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE sub_doh_tokens SET ip_lock = ? WHERE sub_id = ?;",
                    (lock_int, cleaned_sub),
                )
                row = self._conn.execute(
                    "SELECT token FROM sub_doh_tokens WHERE sub_id = ?;",
                    (cleaned_sub,),
                ).fetchone()
                token = str(row["token"]) if row else str(info.get("doh_token", ""))
            self._ips_version += 1
            self.sync_dnsdist_state()
            return self._build_doh_payload(token, bool(lock_int))

    def sync_dnsdist_state(self) -> None:
        """Atomically write Lua auth table for dnsdist DoH (strictly validated tokens & IPv4s only)."""
        state_path_str = self.cfg.dnsdist_state_file
        if not state_path_str:
            return
        state_path = Path(state_path_str)
        if not state_path.parent.is_dir():
            return
        with self._lock:
            ver = max(int(time.time_ns()), getattr(self, "_last_state_ver", 0) + 1)
            self._last_state_ver = ver
            enabled = self.is_service_enabled()
            now_sec = int(time.time())
            allowed_ips = self.get_all_distinct_ips() if enabled else []
            token_rows = self._conn.execute(
                """
                SELECT t.sub_id, t.token, t.ip_lock,
                       COALESCE(u.used_bytes, 0) AS used_bytes,
                       COALESCE(u.quota_bytes, ?) AS quota_bytes
                FROM sub_doh_tokens t
                LEFT JOIN sub_usage u ON u.sub_id = t.sub_id;
                """,
                (self.cfg.dns_quota_bytes,),
            ).fetchall()
            sub_ip_map: dict[str, list[str]] = {}
            for r in self._conn.execute(
                "SELECT sub_id, ip FROM sub_ips WHERE expires_at = 0 OR expires_at > ?;",
                (now_sec,),
            ).fetchall():
                try:
                    ip_norm = str(ipaddress.IPv4Address(str(r["ip"])))
                except ValueError:
                    continue
                sub_ip_map.setdefault(str(r["sub_id"]), []).append(ip_norm)

            lines = [
                f"-- ver={ver}",
                "return {",
                f"  service_enabled = {'true' if enabled else 'false'},",
                "  allowed_ips = {",
            ]
            for ip in sorted(set(allowed_ips)):
                try:
                    ip_ok = str(ipaddress.IPv4Address(ip))
                except ValueError:
                    continue
                lines.append(f'    ["{ip_ok}"] = true,')
            lines.append("  },")
            lines.append("  tokens = {")
            for r in token_rows:
                tok = str(r["token"])
                if not re.fullmatch(r"[A-Za-z0-9_-]{12,128}", tok):
                    continue
                quota_ok = int(r["used_bytes"]) < int(r["quota_bytes"])
                ip_lock = bool(int(r["ip_lock"]))
                ips_for_sub = sorted(set(sub_ip_map.get(str(r["sub_id"]), [])))
                ips_lua = ", ".join(f'["{ip}"] = true' for ip in ips_for_sub)
                lines.append(
                    f'    ["{tok}"] = {{ ip_lock = {"true" if ip_lock else "false"}, '
                    f'quota_ok = {"true" if quota_ok else "false"}, ips = {{ {ips_lua} }} }},'
                )
            lines.append("  },")
            lines.append("}")
            lines.append("")
            content = "\n".join(lines)

            tmp = state_path.with_name(f".{state_path.name}.tmp.{os.getpid()}")
            try:
                tmp.write_text(content, encoding="utf-8", newline="\n")
                os.chmod(str(tmp), 0o640)
                if hasattr(os, "chown"):
                    try:
                        import grp

                        for gname in ("_dnsdist", "dnsdist"):
                            try:
                                gid = grp.getgrnam(gname).gr_gid
                                os.chown(str(tmp), -1, gid)
                                break
                            except KeyError:
                                continue
                    except Exception:
                        pass
                os.replace(tmp, state_path)
            except Exception as exc:
                LOG.warning("Failed writing dnsdist state file %s: %s", state_path, exc)
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass

    def _prune_canary_log(self, now_sec: int, max_age_sec: int = 180) -> list[str]:
        """Prune expired canary entries (> max_age_sec) so temporary client IPs never linger on disk."""
        log_path_str = self.cfg.canary_log_file
        if not log_path_str:
            return []
        p = Path(log_path_str)
        if not p.is_file():
            return []
        try:
            raw = p.read_bytes()
            if len(raw) > 512 * 1024:
                tail_chunk = raw[-128 * 1024 :]
                nl_idx = tail_chunk.find(b"\n")
                raw = tail_chunk[nl_idx + 1 :] if nl_idx >= 0 else tail_chunk
            lines = raw.decode("utf-8", errors="ignore").splitlines()
            cutoff = now_sec - max_age_sec
            kept: list[str] = []
            for line in lines:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                try:
                    ts = int(parts[0])
                except ValueError:
                    continue
                if ts >= cutoff:
                    kept.append(line.strip())
            if len(kept) != len(lines) or len(raw) > 256 * 1024:
                payload = ("\n".join(kept) + "\n") if kept else ""
                p.write_text(payload, encoding="utf-8")
            return kept
        except Exception as exc:
            LOG.debug("Failed pruning canary log %s: %s", p, exc)
            return []

    def start_canary(self, sub_id: str, expected_ip: str = "") -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        now_sec = int(time.time())
        nonce = secrets.token_hex(12)
        with self._lock:
            stale = [k for k, v in self._canary_nonces.items() if now_sec - int(v["created_at"]) > 180]
            for k in stale:
                del self._canary_nonces[k]
            while len(self._canary_nonces) >= 5000:
                oldest = next(iter(self._canary_nonces))
                del self._canary_nonces[oldest]
            self._canary_nonces[nonce] = {"sub_id": cleaned_sub, "created_at": now_sec}
            sub_ips = self.get_sub_ips(cleaned_sub)
            is_reg = bool(expected_ip and any(item["ip"] == expected_ip for item in sub_ips))
        self._prune_canary_log(now_sec)
        dom = self.cfg.doh_domain
        return {
            "ok": True,
            "doh_enabled": bool(dom),
            "nonce": nonce,
            "canary_host": f"{nonce}.test.{dom}" if dom else "",
            "is_ip_registered": is_reg,
        }

    def check_canary(self, sub_id: str, nonce: str, expected_ip: str = "") -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        clean_nonce = (nonce or "").strip().lower()
        if not re.fullmatch(r"[a-f0-9]{16,32}", clean_nonce):
            raise ValueError("Invalid canary nonce")
        with self._lock:
            meta = self._canary_nonces.get(clean_nonce)
            if not meta or meta["sub_id"] != cleaned_sub:
                return {"ok": False, "error": "canary_not_found"}
            created_at = int(meta["created_at"])
            sub_ips = self.get_sub_ips(cleaned_sub)
            is_reg = bool(expected_ip and any(item["ip"] == expected_ip for item in sub_ips))

        seen = False
        seen_ip = ""
        proto = ""
        kept_lines = self._prune_canary_log(int(time.time()))
        for line in reversed(kept_lines):
            parts = line.strip().split()
            if len(parts) < 4:
                continue
            if parts[1].lower() != clean_nonce:
                continue
            try:
                ts = int(parts[0])
            except ValueError:
                continue
            if ts < created_at - 10:
                continue
            seen = True
            seen_ip = parts[2]
            proto = parts[3]
            break

        return {
            "ok": True,
            "doh_enabled": bool(self.cfg.doh_domain),
            "seen": seen,
            "proto": proto,
            "seen_ip": seen_ip,
            "matches_current_ip": bool(seen and expected_ip and seen_ip == expected_ip),
            "is_ip_registered": is_reg,
        }

    def sync_cycle_and_get_usage(self, sub_id: str, cycle_anchor: int = 0) -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        anchor = max(0, int(cycle_anchor or 0))
        now_sec = int(time.time())
        with self._lock:
            with self._conn:
                row = self._conn.execute(
                    "SELECT used_bytes, quota_bytes, cycle_anchor FROM sub_usage WHERE sub_id = ?;",
                    (cleaned_sub,),
                ).fetchone()
                if row is None:
                    self._conn.execute(
                        """
                        INSERT INTO sub_usage (sub_id, used_bytes, quota_bytes, cycle_anchor, updated_at)
                        VALUES (?, 0, ?, ?, ?);
                        """,
                        (cleaned_sub, self.cfg.dns_quota_bytes, anchor, now_sec),
                    )
                    used_bytes = 0
                    quota_bytes = self.cfg.dns_quota_bytes
                    cur_anchor = anchor
                else:
                    used_bytes = int(row["used_bytes"])
                    quota_bytes = int(row["quota_bytes"])
                    cur_anchor = int(row["cycle_anchor"])
                    if anchor > 0 and cur_anchor > 0 and anchor > cur_anchor:
                        # Subscription was renewed in 3X-UI: reset DNS 10 GB counter for new cycle.
                        used_bytes = 0
                        cur_anchor = anchor
                        self._conn.execute(
                            """
                            UPDATE sub_usage
                            SET used_bytes = 0, quota_bytes = ?, cycle_anchor = ?, updated_at = ?
                            WHERE sub_id = ?;
                            """,
                            (self.cfg.dns_quota_bytes, cur_anchor, now_sec, cleaned_sub),
                        )
                        quota_bytes = self.cfg.dns_quota_bytes
                    elif anchor > 0 and cur_anchor == 0:
                        cur_anchor = anchor
                        self._conn.execute(
                            "UPDATE sub_usage SET cycle_anchor = ?, updated_at = ? WHERE sub_id = ?;",
                            (cur_anchor, now_sec, cleaned_sub),
                        )
                    if quota_bytes != self.cfg.dns_quota_bytes:
                        quota_bytes = self.cfg.dns_quota_bytes
                        self._conn.execute(
                            "UPDATE sub_usage SET quota_bytes = ?, updated_at = ? WHERE sub_id = ?;",
                            (quota_bytes, now_sec, cleaned_sub),
                        )

            return {
                "used_bytes": used_bytes,
                "quota_bytes": quota_bytes,
                "cycle_anchor": cur_anchor,
                "quota_exceeded": used_bytes >= quota_bytes,
            }

    def record_usage(self, ip_bytes: dict[str, Any]) -> dict[str, Any]:
        cleaned_items: list[tuple[str, int]] = []
        for raw_ip, raw_delta in ip_bytes.items():
            try:
                ip_norm = str(ipaddress.IPv4Address(str(raw_ip).strip()))
                delta = int(raw_delta)
            except (ValueError, TypeError):
                continue
            if delta > 0:
                cleaned_items.append((ip_norm, delta))

        if not cleaned_items:
            return {"ok": True, "evicted_subs": [], "removed_ips": [], "uninstalling": self._uninstalling}

        now_sec = int(time.time())
        with self._lock:
            newly_exceeded: set[str] = set()
            evicted_subs: list[str] = []
            ips_to_del_from_set: list[str] = []
            untracked_bytes = 0

            with self._conn:
                for ip_norm, delta in cleaned_items:
                    owners = [
                        str(r["sub_id"])
                        for r in self._conn.execute(
                            "SELECT sub_id FROM sub_ips WHERE ip = ?;",
                            (ip_norm,),
                        ).fetchall()
                    ]
                    if not owners:
                        untracked_bytes += delta
                        continue
                    per_owner = max(1, delta // len(owners))
                    for owner in owners:
                        self._conn.execute(
                            """
                            INSERT OR IGNORE INTO sub_usage
                                (sub_id, used_bytes, quota_bytes, cycle_anchor, updated_at)
                            VALUES (?, 0, ?, 0, ?);
                            """,
                            (owner, self.cfg.dns_quota_bytes, now_sec),
                        )
                        self._conn.execute(
                            "UPDATE sub_usage SET used_bytes = used_bytes + ?, updated_at = ? WHERE sub_id = ?;",
                            (per_owner, now_sec, owner),
                        )
                        row = self._conn.execute(
                            "SELECT used_bytes, quota_bytes FROM sub_usage WHERE sub_id = ?;",
                            (owner,),
                        ).fetchone()
                        if row and int(row["used_bytes"]) >= int(row["quota_bytes"]):
                            newly_exceeded.add(owner)

                candidate_ips: set[str] = set()
                for sub_id in sorted(newly_exceeded):
                    ip_rows = self._conn.execute(
                        "SELECT ip FROM sub_ips WHERE sub_id = ?;",
                        (sub_id,),
                    ).fetchall()
                    if ip_rows:
                        evicted_subs.append(sub_id)
                        for r in ip_rows:
                            candidate_ips.add(str(r["ip"]))
                        self._conn.execute("DELETE FROM sub_ips WHERE sub_id = ?;", (sub_id,))

                for old_ip in sorted(candidate_ips):
                    if self._ip_ref_count(old_ip) == 0:
                        ips_to_del_from_set.append(old_ip)

            for dead_ip in ips_to_del_from_set:
                self.ipset.del_ip(dead_ip)

            if ips_to_del_from_set:
                self._ips_version += 1
                self.ipset.schedule_persist()
                self.sync_dnsdist_state()
            elif evicted_subs:
                self._ips_version += 1
                self.sync_dnsdist_state()

            return {
                "ok": True,
                "evicted_subs": evicted_subs,
                "removed_ips": ips_to_del_from_set,
                "untracked_bytes": untracked_bytes,
                "allowed_ips_version": self._ips_version,
                "uninstalling": self._uninstalling,
            }

    def close(self) -> None:
        with self._lock:
            self.ipset.close()
            self._conn.close()

    def _next_stamp(self) -> tuple[int, int]:
        now_sec = int(time.time())
        self._seq_counter += 1
        now_ns = time.time_ns() + self._seq_counter
        return now_sec, now_ns

    def get_all_distinct_ips(self) -> list[str]:
        with self._lock:
            if not self.is_service_enabled():
                return []
            now_sec = int(time.time())
            rows = self._conn.execute(
                "SELECT DISTINCT ip FROM sub_ips WHERE expires_at = 0 OR expires_at > ? ORDER BY ip ASC;",
                (now_sec,),
            ).fetchall()
            return [str(r["ip"]) for r in rows]

    def get_all_distinct_ip_ttls(self) -> list[tuple[str, int]]:
        with self._lock:
            if not self.is_service_enabled():
                return []
            now_sec = int(time.time())
            rows = self._conn.execute(
                """
                SELECT ip, MAX(expires_at) AS max_exp
                FROM sub_ips
                WHERE expires_at = 0 OR expires_at > ?
                GROUP BY ip
                ORDER BY ip ASC;
                """,
                (now_sec,),
            ).fetchall()
            return [(str(r["ip"]), int(r["max_exp"])) for r in rows]

    def purge_expired_ips(self) -> list[str]:
        now_sec = int(time.time())
        with self._lock:
            removed_ips: list[str] = []
            with self._conn:
                rows = self._conn.execute(
                    "SELECT DISTINCT ip FROM sub_ips WHERE expires_at > 0 AND expires_at <= ?;",
                    (now_sec,),
                ).fetchall()
                if not rows:
                    return []
                candidates = [str(r["ip"]) for r in rows]
                self._conn.execute("DELETE FROM sub_ips WHERE expires_at > 0 AND expires_at <= ?;", (now_sec,))
                for old_ip in candidates:
                    if self._ip_ref_count(old_ip) == 0:
                        removed_ips.append(old_ip)
            for dead_ip in removed_ips:
                self.ipset.del_ip(dead_ip)
            if removed_ips:
                self._ips_version += 1
                self.ipset.schedule_persist()
                self.sync_dnsdist_state()
                LOG.info("Expired %d ipset entries after TTL", len(removed_ips))
            return removed_ips

    def get_allowed_ips_snapshot(self, since_version: int = -1) -> dict[str, Any]:
        self.purge_expired_ips()
        with self._lock:
            ver = self._ips_version
            changed = (since_version < 0) or (since_version != ver)
            payload: dict[str, Any] = {
                "ok": True,
                "version": ver,
                "changed": changed,
                "service_enabled": self.is_service_enabled(),
                "ttl_seconds": self.cfg.ipset_ttl_seconds,
            }
            if changed:
                payload["ips"] = self.get_all_distinct_ips()
            return payload

    def get_tracked_sub_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(DISTINCT sub_id) AS cnt FROM sub_ips;").fetchone()
            return int(row["cnt"]) if row else 0

    def list_subs(self) -> list[str]:
        with self._lock:
            rows = self._conn.execute("SELECT DISTINCT sub_id FROM sub_ips ORDER BY sub_id ASC;").fetchall()
            return [str(r["sub_id"]) for r in rows]

    def get_sub_ips(self, sub_id: str) -> list[dict[str, Any]]:
        cleaned_sub = validate_sub_id(sub_id)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ip, label, updated_at
                FROM sub_ips
                WHERE sub_id = ?
                ORDER BY updated_at DESC, updated_ns DESC, ip ASC;
                """,
                (cleaned_sub,),
            ).fetchall()
            return [
                {"ip": str(r["ip"]), "label": str(r["label"]), "updated_at": int(r["updated_at"])}
                for r in rows
            ]

    def _ip_ref_count(self, ip: str) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS cnt FROM sub_ips WHERE ip = ?;", (ip,)).fetchone()
        return int(row["cnt"]) if row else 0

    def register_ip(
        self,
        sub_id: str,
        ip: str,
        label: str = "auto",
        max_ips: int | None = None,
        cycle_anchor: int = 0,
    ) -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        cleaned_ip = validate_customer_ipv4(ip, self.cfg.blocked_ips)
        cleaned_label = "manual" if str(label).strip().lower() == "manual" else "auto"
        effective_max = self.cfg.max_ips_per_sub if max_ips is None else max(1, min(10, int(max_ips)))

        with self._lock:
            if not self.is_service_enabled():
                raise PermissionError("service_disabled")
            usage = self.sync_cycle_and_get_usage(cleaned_sub, cycle_anchor=cycle_anchor)
            if usage["quota_exceeded"]:
                raise PermissionError("dns_quota_exceeded")

            now_sec, now_ns = self._next_stamp()
            expires_at = now_sec + self.cfg.ipset_ttl_seconds
            evicted_ips: list[str] = []
            ips_to_del_from_set: list[str] = []

            self.ipset.ensure_set()
            self.ipset.add_ip(cleaned_ip, timeout=self.cfg.ipset_ttl_seconds)

            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO sub_ips (sub_id, ip, label, created_at, updated_at, updated_ns, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(sub_id, ip) DO UPDATE SET
                        label = excluded.label,
                        updated_at = excluded.updated_at,
                        updated_ns = excluded.updated_ns,
                        expires_at = excluded.expires_at;
                    """,
                    (cleaned_sub, cleaned_ip, cleaned_label, now_sec, now_sec, now_ns, expires_at),
                )
                rows = self._conn.execute(
                    """
                    SELECT ip
                    FROM sub_ips
                    WHERE sub_id = ?
                    ORDER BY updated_at DESC, updated_ns DESC, ip ASC;
                    """,
                    (cleaned_sub,),
                ).fetchall()

                if len(rows) > effective_max:
                    excess = [str(r["ip"]) for r in rows[effective_max:]]
                    for old_ip in excess:
                        self._conn.execute(
                            "DELETE FROM sub_ips WHERE sub_id = ? AND ip = ?;",
                            (cleaned_sub, old_ip),
                        )
                        evicted_ips.append(old_ip)
                        if self._ip_ref_count(old_ip) == 0:
                            ips_to_del_from_set.append(old_ip)

            for dead_ip in ips_to_del_from_set:
                self.ipset.del_ip(dead_ip)

            self._ips_version += 1
            self.ipset.schedule_persist()
            self.sync_dnsdist_state()
            doh_info = self.get_or_create_doh_info(cleaned_sub)
            current_ips = self.get_sub_ips(cleaned_sub)
            return {
                "ok": True,
                "registered_ip": cleaned_ip,
                "evicted_ips": evicted_ips,
                "ips": current_ips,
                "max_ips": effective_max,
                "used_bytes": usage["used_bytes"],
                "quota_bytes": usage["quota_bytes"],
                "quota_exceeded": usage["quota_exceeded"],
                "service_enabled": True,
                **doh_info,
            }

    def remove_ip(self, sub_id: str, ip: str = "*") -> dict[str, Any]:
        cleaned_sub = validate_sub_id(sub_id)
        target_ip = (ip or "*").strip()
        if target_ip != "*":
            target_ip = str(ipaddress.IPv4Address(target_ip))

        with self._lock:
            removed_ips: list[str] = []
            ips_to_del_from_set: list[str] = []

            with self._conn:
                if target_ip == "*":
                    rows = self._conn.execute(
                        "SELECT ip FROM sub_ips WHERE sub_id = ?;",
                        (cleaned_sub,),
                    ).fetchall()
                    removed_ips = [str(r["ip"]) for r in rows]
                    self._conn.execute("DELETE FROM sub_ips WHERE sub_id = ?;", (cleaned_sub,))
                else:
                    cur = self._conn.execute(
                        "DELETE FROM sub_ips WHERE sub_id = ? AND ip = ?;",
                        (cleaned_sub, target_ip),
                    )
                    if cur.rowcount > 0:
                        removed_ips = [target_ip]

                for old_ip in removed_ips:
                    if self._ip_ref_count(old_ip) == 0:
                        ips_to_del_from_set.append(old_ip)

            for dead_ip in ips_to_del_from_set:
                self.ipset.del_ip(dead_ip)

            if removed_ips:
                self._ips_version += 1
                self.ipset.schedule_persist()
                self.sync_dnsdist_state()

            return {
                "ok": True,
                "removed_ips": removed_ips,
                "ips": self.get_sub_ips(cleaned_sub),
            }

    def revoke_batch(self, sub_ids: list[str]) -> dict[str, Any]:
        cleaned_subs: list[str] = []
        for item in sub_ids:
            try:
                cleaned_subs.append(validate_sub_id(item))
            except ValueError:
                continue

        if not cleaned_subs:
            return {"ok": True, "revoked_subs": 0, "removed_ips": []}

        with self._lock:
            candidate_ips: set[str] = set()
            revoked_count = 0
            ips_to_del_from_set: list[str] = []

            with self._conn:
                for sub in cleaned_subs:
                    rows = self._conn.execute(
                        "SELECT ip FROM sub_ips WHERE sub_id = ?;",
                        (sub,),
                    ).fetchall()
                    if rows:
                        revoked_count += 1
                        for r in rows:
                            candidate_ips.add(str(r["ip"]))
                        self._conn.execute("DELETE FROM sub_ips WHERE sub_id = ?;", (sub,))
                    self._conn.execute("DELETE FROM sub_doh_tokens WHERE sub_id = ?;", (sub,))

                for ip in sorted(candidate_ips):
                    if self._ip_ref_count(ip) == 0:
                        ips_to_del_from_set.append(ip)

            for dead_ip in ips_to_del_from_set:
                self.ipset.del_ip(dead_ip)

            if ips_to_del_from_set:
                self._ips_version += 1
                self.ipset.schedule_persist()
                self.sync_dnsdist_state()
            elif revoked_count > 0:
                self._ips_version += 1
                self.sync_dnsdist_state()

            return {
                "ok": True,
                "revoked_subs": revoked_count,
                "removed_ips": ips_to_del_from_set,
            }


RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
QTYPE_A = 1
QTYPE_DS = 43
QTYPE_OPT = 41
QTYPE_RRSIG = 46
SAFE_SEARCH_SENTINEL_IPS = {"216.239.38.120"}

DOT_CANDIDATES: list[tuple[str, int, str]] = [
    ("1.1.1.1", 853, "cloudflare-dns.com"),
    ("1.0.0.1", 853, "cloudflare-dns.com"),
    ("8.8.8.8", 853, "dns.google"),
    ("8.8.4.4", 853, "dns.google"),
    ("9.9.9.9", 853, "dns.quad9.net"),
    ("149.112.112.112", 853, "dns.quad9.net"),
    ("94.140.14.14", 853, "dns.adguard-dns.com"),
]
ALT_UDP_CANDIDATES: list[tuple[str, int]] = [
    ("208.67.222.222", 443),
    ("208.67.220.220", 443),
    ("208.67.222.222", 5353),
    ("208.67.220.220", 5353),
    ("9.9.9.9", 9953),
    ("149.112.112.112", 9953),
]
STD_UDP_CANDIDATES: list[tuple[str, int]] = [
    ("1.1.1.1", 53),
    ("1.0.0.1", 53),
    ("8.8.8.8", 53),
    ("8.8.4.4", 53),
    ("9.9.9.9", 53),
    ("149.112.112.112", 53),
    ("94.140.14.14", 53),
    ("208.67.222.222", 53),
]


def _skip_dns_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("Truncated DNS name")


def _build_dns_query(qname: str, qtype: int = QTYPE_A, dnssec_ok: bool = False) -> tuple[int, bytes]:
    txid = random.randint(0, 65535)
    labels = [part.encode("ascii") for part in qname.strip(".").split(".") if part]
    question = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00" + struct.pack("!HH", qtype, 1)
    if dnssec_ok:
        header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1)
        # EDNS0 OPT RR: root name (0), type 41, UDP payload 1232, DO=1 (0x00008000), rdlen=0
        opt_rr = b"\x00" + struct.pack("!HHIH", QTYPE_OPT, 1232, 0x00008000, 0)
        return txid, header + question + opt_rr
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return txid, header + question


def _parse_dns_response(resp: bytes, expected_txid: int) -> dict[str, Any]:
    empty: dict[str, Any] = {
        "txid_ok": False,
        "rcode": -1,
        "rcode_name": "INVALID",
        "ad": False,
        "cd": False,
        "tc": False,
        "qdcount": 0,
        "ancount": 0,
        "nscount": 0,
        "arcount": 0,
        "has_opt": False,
        "has_rrsig": False,
        "ips": [],
    }
    if len(resp) < 12:
        return empty
    r_txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", resp[:12])
    if r_txid != expected_txid:
        return empty
    rcode = flags & 0x000F
    result: dict[str, Any] = {
        "txid_ok": True,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, f"RCODE_{rcode}"),
        "ad": bool(flags & 0x0020),
        "cd": bool(flags & 0x0010),
        "tc": bool(flags & 0x0200),
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
        "has_opt": False,
        "has_rrsig": False,
        "ips": [],
    }

    offset = 12
    try:
        for _ in range(qdcount):
            offset = _skip_dns_name(resp, offset) + 4
        for sec_idx, count in enumerate((ancount, nscount, arcount)):
            for _ in range(count):
                if offset >= len(resp):
                    break
                offset = _skip_dns_name(resp, offset)
                if offset + 10 > len(resp):
                    break
                rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", resp[offset : offset + 10])
                offset += 10
                rdata = resp[offset : offset + rdlength]
                offset += rdlength
                if len(rdata) != rdlength:
                    break
                if rtype == QTYPE_OPT:
                    result["has_opt"] = True
                elif rtype == QTYPE_RRSIG:
                    result["has_rrsig"] = True
                elif sec_idx == 0 and rtype == QTYPE_A and rclass == 1 and rdlength == 4:
                    result["ips"].append(socket.inet_ntoa(rdata))
    except ValueError:
        pass
    return result


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise EOFError("Truncated TCP DNS response")
        chunks.extend(chunk)
    return bytes(chunks)


def tcp_dns_query_detail(
    host: str,
    port: int,
    qname: str,
    qtype: int = QTYPE_A,
    dnssec_ok: bool = False,
    timeout: float = 2.5,
) -> dict[str, Any]:
    txid, packet = _build_dns_query(qname, qtype=qtype, dnssec_ok=dnssec_ok)
    framed = struct.pack("!H", len(packet)) + packet
    t0 = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(framed)
        resp_len = struct.unpack("!H", _recv_exact(sock, 2))[0]
        resp = _recv_exact(sock, resp_len)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    detail = _parse_dns_response(resp, txid)
    detail["elapsed_ms"] = elapsed_ms
    return detail


def udp_dns_query_detail(
    host: str,
    port: int,
    qname: str,
    qtype: int = QTYPE_A,
    dnssec_ok: bool = False,
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Perform an RFC 1035/EDNS0 UDP query (with TCP fallback on TC=1) and return parsed details."""
    txid, packet = _build_dns_query(qname, qtype=qtype, dnssec_ok=dnssec_ok)
    t0 = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (host, port))
        resp, _ = sock.recvfrom(4096)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    detail = _parse_dns_response(resp, txid)
    detail["elapsed_ms"] = elapsed_ms
    if detail.get("tc"):
        try:
            return tcp_dns_query_detail(host, port, qname, qtype=qtype, dnssec_ok=dnssec_ok, timeout=timeout)
        except Exception:
            pass
    return detail


def dot_dns_query_detail(
    host: str,
    port: int,
    server_name: str,
    qname: str,
    qtype: int = QTYPE_A,
    dnssec_ok: bool = False,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Perform a DNS-over-TLS query with verified TLS certificate."""
    txid, packet = _build_dns_query(qname, qtype=qtype, dnssec_ok=dnssec_ok)
    framed = struct.pack("!H", len(packet)) + packet
    ctx = ssl.create_default_context()
    t0 = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        with ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
            tls_sock.settimeout(timeout)
            tls_sock.sendall(framed)
            resp_len = struct.unpack("!H", _recv_exact(tls_sock, 2))[0]
            resp = _recv_exact(tls_sock, resp_len)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    detail = _parse_dns_response(resp, txid)
    detail["elapsed_ms"] = elapsed_ms
    return detail


def is_forged_empty_ds(detail: dict[str, Any]) -> bool:
    """Detect stripped/forged empty DS responses that omit NSEC/NSEC3 proof or OPT."""
    return (
        detail.get("txid_ok", False)
        and detail.get("rcode") == 0
        and detail.get("ancount", 0) == 0
        and (detail.get("nscount", 0) == 0 or not detail.get("has_opt", False))
    )


def _evaluate_upstream(query_fn: Any, label: str, spec: str) -> dict[str, Any]:
    try:
        ex_a = query_fn("example.com", QTYPE_A, True)
        gg_ds = query_fn("google.com", QTYPE_DS, True)
        gg_a = query_fn("google.com", QTYPE_A, False)
    except Exception as exc:
        return {"label": label, "spec": spec, "ok": False, "intercepted": False, "reason": str(exc)}

    forged = is_forged_empty_ds(gg_ds)
    sentinel_hit = any(ip in SAFE_SEARCH_SENTINEL_IPS for ip in gg_a.get("ips", []))
    ex_ok = (
        ex_a.get("rcode") == 0
        and bool(ex_a.get("ips"))
        and ex_a.get("has_opt", False)
        and (ex_a.get("has_rrsig", False) or ex_a.get("ad", False))
    )
    ds_ok = (
        gg_ds.get("rcode") == 0
        and not forged
        and gg_ds.get("nscount", 0) > 0
        and gg_ds.get("has_opt", False)
    )
    a_ok = gg_a.get("rcode") == 0 and bool(gg_a.get("ips")) and not sentinel_hit
    ok = bool(ex_ok and ds_ok and a_ok)
    reason = "ok"
    if forged or sentinel_hit:
        reason = f"intercepted (ds_ns={gg_ds.get('nscount')}, ds_opt={gg_ds.get('has_opt')}, gg_ips={gg_a.get('ips')})"
    elif not ex_ok:
        reason = f"example.com failed ({ex_a.get('rcode_name')}, opt={ex_a.get('has_opt')})"
    elif not ds_ok:
        reason = f"google.com DS invalid ({gg_ds.get('rcode_name')}, ns={gg_ds.get('nscount')}, opt={gg_ds.get('has_opt')})"
    elif not a_ok:
        reason = f"google.com A invalid ({gg_a.get('rcode_name')}, ips={gg_a.get('ips')})"
    return {
        "label": label,
        "spec": spec,
        "ok": ok,
        "intercepted": bool(forged or sentinel_hit),
        "reason": reason,
        "latency_ms": max(
            float(ex_a.get("elapsed_ms", 0.0)),
            float(gg_ds.get("elapsed_ms", 0.0)),
        ),
    }


UPSTREAM_PROVIDER_MAP: dict[str, str] = {
    "1.1.1.1": "cloudflare",
    "1.0.0.1": "cloudflare",
    "9.9.9.9": "quad9",
    "149.112.112.112": "quad9",
    "8.8.8.8": "google",
    "8.8.4.4": "google",
    "208.67.222.222": "opendns",
    "208.67.220.220": "opendns",
    "94.140.14.14": "adguard",
    "94.140.15.15": "adguard",
}
PROVIDER_TIEBREAK_ORDER: dict[str, int] = {
    "cloudflare": 0,
    "quad9": 1,
    "google": 2,
    "opendns": 3,
    "adguard": 4,
}


def upstream_provider_name(spec: str) -> str:
    ip_part = spec.split("@", 1)[0].split("#", 1)[0].strip()
    return UPSTREAM_PROVIDER_MAP.get(ip_part, ip_part)


def select_single_provider_upstreams(results: list[dict[str, Any]], max_addrs: int = 2) -> list[str]:
    """Pick verified upstreams from ONE single fastest provider to minimize scattered DNS-leak countries."""
    ok_rows = [r for r in results if r.get("ok") and r.get("spec")]
    if not ok_rows:
        return []
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in ok_rows:
        prov = upstream_provider_name(str(row["spec"]))
        grouped.setdefault(prov, []).append(row)

    def _prov_rank(item: tuple[str, list[dict[str, Any]]]) -> tuple[float, int, str]:
        prov, rows = item
        best_ms = min(float(r.get("latency_ms") or 9999.0) for r in rows)
        return (best_ms, PROVIDER_TIEBREAK_ORDER.get(prov, 99), prov)

    _, best_rows = min(grouped.items(), key=_prov_rank)
    best_rows.sort(key=lambda r: float(r.get("latency_ms") or 9999.0))
    chosen: list[str] = []
    seen_ips: set[str] = set()
    for row in best_rows:
        spec = str(row["spec"])
        ip_part = spec.split("@", 1)[0].split("#", 1)[0].strip()
        if ip_part in seen_ips:
            continue
        seen_ips.add(ip_part)
        chosen.append(spec)
        if len(chosen) >= max(1, max_addrs):
            break
    return chosen


def probe_best_upstreams(timeout: float = 2.5) -> dict[str, Any]:
    """Probe DoT (:853), non-53 UDP ports, and standard UDP (:53) for a single clean unintercepted provider."""
    all_probes: list[dict[str, Any]] = []
    any_intercepted = False

    def _run_dot(item: tuple[str, int, str]) -> dict[str, Any]:
        host, port, sni = item
        spec = f"{host}@{port}#{sni}"
        return _evaluate_upstream(
            lambda qn, qt, do: dot_dns_query_detail(host, port, sni, qn, qtype=qt, dnssec_ok=do, timeout=timeout),
            "dot",
            spec,
        )

    def _run_udp(label: str, item: tuple[str, int]) -> dict[str, Any]:
        host, port = item
        spec = f"{host}@{port}" if port != 53 else host
        return _evaluate_upstream(
            lambda qn, qt, do: udp_dns_query_detail(host, port, qn, qtype=qt, dnssec_ok=do, timeout=timeout),
            label,
            spec,
        )

    with ThreadPoolExecutor(max_workers=len(DOT_CANDIDATES)) as pool:
        dot_results = list(pool.map(_run_dot, DOT_CANDIDATES))
    all_probes.extend(dot_results)
    dot_ok = select_single_provider_upstreams(dot_results, max_addrs=2)
    if any(r["intercepted"] for r in dot_results):
        any_intercepted = True
    if dot_ok:
        return {
            "mode": "dot",
            "enable_dot": True,
            "provider": upstream_provider_name(dot_ok[0]),
            "forward_addrs": dot_ok,
            "intercepted": False,
            "probes": all_probes,
        }

    with ThreadPoolExecutor(max_workers=len(ALT_UDP_CANDIDATES)) as pool:
        alt_results = list(pool.map(lambda it: _run_udp("udp-alt-port", it), ALT_UDP_CANDIDATES))
    all_probes.extend(alt_results)
    alt_ok = select_single_provider_upstreams(alt_results, max_addrs=2)
    if any(r["intercepted"] for r in alt_results):
        any_intercepted = True
    if alt_ok:
        return {
            "mode": "udp-alt-port",
            "enable_dot": False,
            "provider": upstream_provider_name(alt_ok[0]),
            "forward_addrs": alt_ok,
            "intercepted": False,
            "probes": all_probes,
        }

    with ThreadPoolExecutor(max_workers=len(STD_UDP_CANDIDATES)) as pool:
        std_results = list(pool.map(lambda it: _run_udp("udp-53", it), STD_UDP_CANDIDATES))
    all_probes.extend(std_results)
    std_ok = select_single_provider_upstreams(std_results, max_addrs=2)
    if any(r["intercepted"] for r in std_results):
        any_intercepted = True
    if std_ok:
        return {
            "mode": "udp-53",
            "enable_dot": False,
            "provider": upstream_provider_name(std_ok[0]),
            "forward_addrs": std_ok,
            "intercepted": False,
            "probes": all_probes,
        }

    return {
        "mode": "udp-53-fallback",
        "enable_dot": False,
        "provider": "cloudflare",
        "forward_addrs": ["1.1.1.1", "1.0.0.1"],
        "intercepted": any_intercepted,
        "probes": all_probes,
    }


def udp_dns_query_a(host: str, port: int, qname: str, timeout: float = 2.5) -> tuple[list[str], float]:
    """Perform a raw RFC 1035 UDP A query and return (ipv4_list, elapsed_ms)."""
    detail = udp_dns_query_detail(host, port, qname, qtype=QTYPE_A, dnssec_ok=False, timeout=timeout)
    return list(detail["ips"]), float(detail["elapsed_ms"])


GAME_PROBE_TARGETS: list[tuple[str, str, str]] = [
    ("valorant", "Valorant / Riot", "playvalorant.com"),
    ("cs2", "CS2 / Steam", "store.steampowered.com"),
    ("fortnite", "Fortnite / Epic", "www.epicgames.com"),
    ("cod", "Call of Duty", "www.callofduty.com"),
    ("ea", "EA / FC / Apex", "www.ea.com"),
    ("pubg", "PUBG Mobile", "www.pubgmobile.com"),
    ("arena", "Arena Breakout", "www.arenabreakoutinfinite.com"),
    ("psn", "PlayStation (PSN)", "www.playstation.com"),
    ("xbox", "Xbox / Minecraft", "www.xbox.com"),
    ("ubisoft", "Ubisoft / R6", "www.ubisoft.com"),
    ("supercell", "Supercell", "supercell.com"),
    ("battlenet", "Battle.net", "www.blizzard.com"),
]


def probe_sni_proxy_tls_detail(sni_ip: str, port: int, server_name: str, timeout: float = 3.0) -> dict[str, Any]:
    """Perform a live TCP + TLS ClientHello probe and separate TCP connect RTT from single-RTT TLS handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        with socket.create_connection((sni_ip, port), timeout=timeout) as raw_sock:
            t1 = time.perf_counter()
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=server_name) as tls_sock:
                tls_sock.version()
            t2 = time.perf_counter()
        tcp_ms = round(max(0.1, (t1 - t0) * 1000.0), 1)
        tls_ms = round((t2 - t1) * 1000.0, 1)
        total_ms = round(max(0.1, (t2 - t0) * 1000.0), 1)
        rtt_ms = round(max(0.1, tls_ms if tls_ms > 0 else total_ms), 1)
        return {
            "ok": True,
            "rtt_ms": rtt_ms,
            "tcp_ms": tcp_ms,
            "total_ms": total_ms,
            "error": "ok",
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "ok": False,
            "rtt_ms": elapsed_ms,
            "tcp_ms": 0.0,
            "total_ms": elapsed_ms,
            "error": str(exc),
        }


def probe_sni_proxy_tls(sni_ip: str, port: int, server_name: str, timeout: float = 3.0) -> tuple[bool, float, str]:
    """Perform a live TCP + TLS ClientHello probe to the SNI proxy backend (returns single-RTT ms)."""
    detail = probe_sni_proxy_tls_detail(sni_ip, port, server_name, timeout=timeout)
    return bool(detail["ok"]), float(detail["rtt_ms"]), str(detail["error"])


def probe_game_targets(
    dns_host: str,
    dns_port: int,
    sni_target: str,
    sni_port: int,
    targets: list[tuple[str, str, str]] = GAME_PROBE_TARGETS,
    timeout: float = 2.5,
) -> list[dict[str, Any]]:
    """Probe curated gaming domains in parallel via DNS + SNI TLS handshake and return latency results."""

    def _probe_one(item: tuple[str, str, str]) -> dict[str, Any]:
        gid, name, domain = item
        try:
            res = udp_dns_query_detail(dns_host, dns_port, domain, timeout=timeout)
        except Exception as exc:
            return {
                "id": gid,
                "name": name,
                "domain": domain,
                "ok": False,
                "dns_ok": False,
                "sni_ok": False,
                "latency_ms": 0.0,
                "total_ms": 0.0,
                "error": str(exc),
            }
        ips = list(res.get("ips") or [])
        dns_ok = res.get("rcode") == 0 and bool(ips) and (sni_target in ips if sni_target else True)
        sni_ok = False
        sni_ms = 0.0
        sni_total_ms = 0.0
        sni_err = ""
        if dns_ok and sni_target:
            det = probe_sni_proxy_tls_detail(sni_target, sni_port, domain, timeout=timeout)
            sni_ok = bool(det["ok"])
            sni_ms = float(det["rtt_ms"])
            sni_total_ms = float(det["total_ms"])
            sni_err = str(det["error"])
        elif not sni_target:
            sni_err = "SNI_PROXY_IP not configured"
        ok = bool(dns_ok and sni_ok)
        return {
            "id": gid,
            "name": name,
            "domain": domain,
            "ok": ok,
            "dns_ok": dns_ok,
            "sni_ok": sni_ok,
            "latency_ms": round(sni_ms if sni_ok else float(res.get("elapsed_ms", 0.0)), 1),
            "total_ms": round(sni_total_ms if sni_ok else float(res.get("elapsed_ms", 0.0)), 1),
            "error": "" if ok else (sni_err if dns_ok else str(res.get("rcode_name") or "DNS_FAIL")),
        }

    with ThreadPoolExecutor(max_workers=max(1, len(targets))) as pool:
        return list(pool.map(_probe_one, targets))


class IranAgentHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], store: IpsetStateStore) -> None:
        self.store = store
        self.replay_cache = ReplayCache()
        super().__init__(server_address, handler_cls)


class IranAgentHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: IranAgentHTTPServer

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(10.0)

    def log_message(self, format: str, *args: Any) -> None:
        msg = format % args
        msg = re.sub(r"(/v1/sub/)[^/?\s]+", r"\1<redacted>", msg)
        LOG.info("%s - %s", self.client_address[0], msg)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _is_loopback_peer(self) -> bool:
        try:
            peer = ipaddress.ip_address(normalize_ip_str(self.client_address[0]))
            return peer.is_loopback
        except ValueError:
            return False

    def _check_peer_ip(self) -> bool:
        try:
            peer_ip = normalize_ip_str(self.client_address[0])
        except ValueError:
            return False
        if peer_ip in ("127.0.0.1", "::1"):
            return True
        allowed = self.server.store.cfg.allowed_foreign_ips
        # Fail closed: if ALLOWED_FOREIGN_IPS is empty, only loopback callers are permitted.
        if not allowed:
            return False
        return peer_ip in allowed

    def _read_body_bytes(self) -> bytes:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return b""
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body too large")
        if length == 0:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete request body")
        return data

    def _authorize(self, body_bytes: bytes, allow_loopback_no_hmac: bool = False) -> bool:
        if not self._check_peer_ip():
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "peer_not_allowed"})
            return False

        if allow_loopback_no_hmac and self._is_loopback_peer():
            return True

        ok, msg = verify_hmac(
            secret=self.server.store.cfg.api_secret,
            method=self.command,
            path_with_query=self.path,
            body_bytes=body_bytes,
            timestamp_header=self.headers.get("X-Timestamp"),
            signature_header=self.headers.get("X-Signature"),
            nonce_header=self.headers.get("X-Nonce"),
            replay_cache=self.server.replay_cache,
            check_replay=(self.command.upper() == "POST"),
        )
        if not ok:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized", "detail": msg})
            return False
        return True

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/health":
            if not self._authorize(b"", allow_loopback_no_hmac=True):
                return
            store = self.server.store
            has_valid_hmac, _ = verify_hmac(
                secret=store.cfg.api_secret,
                method=self.command,
                path_with_query=self.path,
                body_bytes=b"",
                timestamp_header=self.headers.get("X-Timestamp"),
                signature_header=self.headers.get("X-Signature"),
                nonce_header=self.headers.get("X-Nonce"),
            )
            health_payload: dict[str, Any] = {
                "ok": True,
                "ipset": store.cfg.ipset_name,
                "tracked_subs": store.get_tracked_sub_count(),
                "dry_run": store.ipset.dry_run,
                "doh_enabled": bool(store.cfg.doh_domain),
            }
            if has_valid_hmac:
                health_payload["blocked_ips"] = sorted(store.cfg.blocked_ips)
                health_payload["doh_domain"] = store.cfg.doh_domain
            self._send_json(HTTPStatus.OK, health_payload)
            return

        if path == "/v1/subs":
            if not self._authorize(b""):
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "sub_ids": self.server.store.list_subs()})
            return

        if path == "/v1/allowed-ips":
            if not self._authorize(b""):
                return
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                since_ver = int((qs.get("since") or ["-1"])[0])
            except ValueError:
                since_ver = -1
            self._send_json(HTTPStatus.OK, self.server.store.get_allowed_ips_snapshot(since_version=since_ver))
            return

        if path.startswith("/v1/sub/"):
            if not self._authorize(b""):
                return
            raw_sub = urllib.parse.unquote(path[len("/v1/sub/"):])
            try:
                sub_id = validate_sub_id(raw_sub)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_sub_id", "detail": str(exc)})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                cycle_anchor = int((qs.get("cycle_anchor") or ["0"])[0])
            except ValueError:
                cycle_anchor = 0
            store = self.server.store
            ips = store.get_sub_ips(sub_id)
            usage = store.sync_cycle_and_get_usage(sub_id, cycle_anchor=cycle_anchor)
            doh_info = store.get_or_create_doh_info(sub_id)
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "sub_id": sub_id,
                    "ips": ips,
                    "max_ips": store.cfg.max_ips_per_sub,
                    "used_bytes": usage["used_bytes"],
                    "quota_bytes": usage["quota_bytes"],
                    "quota_exceeded": usage["quota_exceeded"],
                    "service_enabled": store.is_service_enabled(),
                    **doh_info,
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:
        try:
            body_bytes = self._read_body_bytes()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "bad_body", "detail": str(exc)})
            return

        if not self._authorize(body_bytes):
            return

        try:
            payload = json.loads(body_bytes.decode("utf-8") or "{}")
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json", "detail": str(exc)})
            return

        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        store = self.server.store

        try:
            if path == "/v1/register":
                try:
                    cycle_anchor = int(payload.get("cycle_anchor") or 0)
                except (ValueError, TypeError):
                    cycle_anchor = 0
                result = store.register_ip(
                    sub_id=payload.get("sub_id", ""),
                    ip=payload.get("ip", ""),
                    label=str(payload.get("label", "auto")),
                    max_ips=payload.get("max_ips"),
                    cycle_anchor=cycle_anchor,
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/v1/remove":
                result = store.remove_ip(
                    sub_id=payload.get("sub_id", ""),
                    ip=str(payload.get("ip", "*")),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/v1/revoke-batch":
                subs = payload.get("revoke_sub_ids", [])
                if not isinstance(subs, list):
                    raise ValueError("revoke_sub_ids must be a list")
                result = store.revoke_batch([str(x) for x in subs])
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/v1/usage":
                usage_map = payload.get("usage", {})
                if not isinstance(usage_map, dict):
                    raise ValueError("usage must be an object")
                self._send_json(HTTPStatus.OK, store.record_usage(usage_map))
                return

            if path == "/v1/doh/rotate":
                self._send_json(HTTPStatus.OK, {"ok": True, **store.rotate_doh_token(payload.get("sub_id", ""))})
                return

            if path == "/v1/doh/mode":
                ip_lock = bool(payload.get("ip_lock", True))
                self._send_json(HTTPStatus.OK, {"ok": True, **store.set_doh_ip_lock(payload.get("sub_id", ""), ip_lock)})
                return

            if path == "/v1/canary/start":
                raw_ip = str(payload.get("ip") or "").strip()
                clean_ip = ""
                if raw_ip:
                    try:
                        clean_ip = str(ipaddress.IPv4Address(raw_ip))
                    except ValueError:
                        clean_ip = ""
                self._send_json(HTTPStatus.OK, store.start_canary(payload.get("sub_id", ""), expected_ip=clean_ip))
                return

            if path == "/v1/canary/check":
                raw_ip = str(payload.get("ip") or "").strip()
                clean_ip = ""
                if raw_ip:
                    try:
                        clean_ip = str(ipaddress.IPv4Address(raw_ip))
                    except ValueError:
                        clean_ip = ""
                res = store.check_canary(
                    payload.get("sub_id", ""),
                    str(payload.get("nonce") or ""),
                    expected_ip=clean_ip,
                )
                status_c = HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND
                self._send_json(status_c, res)
                return

            if path == "/v1/test":
                sub_id = validate_sub_id(payload.get("sub_id", ""))
                raw_ip = str(payload.get("ip") or "").strip()
                clean_ip = ""
                if raw_ip:
                    try:
                        clean_ip = str(ipaddress.IPv4Address(raw_ip))
                    except ValueError:
                        clean_ip = ""

                usage = store.sync_cycle_and_get_usage(sub_id)
                sub_ips = store.get_sub_ips(sub_id)
                in_db = bool(clean_ip and any(x["ip"] == clean_ip for x in sub_ips))
                ipset_ok = bool(clean_ip and in_db and store.ipset.test_ip(clean_ip))

                sni_target = store.cfg.sni_proxy_ip
                game_ips: list[str] = []
                direct_ips: list[str] = []
                game_rcode = "UNKNOWN"
                direct_rcode = "UNKNOWN"
                signed_rcode = "UNKNOWN"
                signed_ok = False
                direct_intercepted = False
                dns_ms = 0.0
                dns_errors: list[str] = []
                try:
                    game_res = udp_dns_query_detail(
                        store.cfg.dns_test_host,
                        store.cfg.dns_test_port,
                        store.cfg.test_game_domain,
                    )
                    game_ips = list(game_res["ips"])
                    game_rcode = str(game_res["rcode_name"])
                    ms_game = float(game_res["elapsed_ms"])
                except Exception as exc:
                    ms_game = 0.0
                    game_rcode = "ERROR"
                    dns_errors.append(f"{store.cfg.test_game_domain}: {exc}")

                try:
                    dir_res = udp_dns_query_detail(
                        store.cfg.dns_test_host,
                        store.cfg.dns_test_port,
                        store.cfg.test_direct_domain,
                    )
                    direct_ips = list(dir_res["ips"])
                    direct_rcode = str(dir_res["rcode_name"])
                    ms_dir = float(dir_res["elapsed_ms"])
                except Exception as exc:
                    ms_dir = 0.0
                    direct_rcode = "ERROR"
                    dns_errors.append(f"{store.cfg.test_direct_domain}: {exc}")

                try:
                    sig_res = udp_dns_query_detail(
                        store.cfg.dns_test_host,
                        store.cfg.dns_test_port,
                        "example.com",
                        dnssec_ok=True,
                    )
                    signed_rcode = str(sig_res["rcode_name"])
                    signed_ok = sig_res["rcode"] == 0 and bool(sig_res["ips"])
                except Exception as exc:
                    signed_rcode = "ERROR"
                    dns_errors.append(f"example.com: {exc}")

                dns_ms = round(max(ms_game, ms_dir), 1)
                game_ok = bool(game_ips) and (sni_target in game_ips if sni_target else True)
                direct_ok = bool(direct_ips) and not any(x in store.cfg.blocked_ips for x in direct_ips)
                if not game_ok and game_rcode not in ("NOERROR", "ERROR"):
                    dns_errors.append(f"{store.cfg.test_game_domain}: {game_rcode}")
                elif not game_ok and not game_ips and game_rcode == "NOERROR":
                    dns_errors.append(f"{store.cfg.test_game_domain}: empty A answer")
                if not direct_ok and direct_rcode not in ("NOERROR", "ERROR"):
                    dns_errors.append(f"{store.cfg.test_direct_domain}: {direct_rcode}")
                    if direct_rcode == "SERVFAIL" and signed_ok:
                        direct_intercepted = True
                elif not direct_ok and not direct_ips and direct_rcode == "NOERROR":
                    dns_errors.append(f"{store.cfg.test_direct_domain}: empty A answer")
                dns_error = "; ".join(dns_errors)
                dns_split_ok = bool(game_ok and direct_ok)

                if sni_target:
                    sni_ok, sni_ms, sni_err = probe_sni_proxy_tls(
                        sni_target,
                        store.cfg.sni_test_port,
                        f"www.{store.cfg.test_game_domain}",
                    )
                else:
                    sni_ok, sni_ms, sni_err = False, 0.0, "SNI_PROXY_IP not configured"

                game_probes = probe_game_targets(
                    store.cfg.dns_test_host,
                    store.cfg.dns_test_port,
                    sni_target,
                    store.cfg.sni_test_port,
                )
                games_ok_count = sum(1 for g in game_probes if g["ok"])
                games_total_count = len(game_probes)

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "ipset_ok": ipset_ok,
                        "in_db": in_db,
                        "dns_split_ok": dns_split_ok,
                        "game_ips": game_ips,
                        "game_rcode": game_rcode,
                        "direct_ips": direct_ips,
                        "direct_rcode": direct_rcode,
                        "signed_ok": signed_ok,
                        "signed_rcode": signed_rcode,
                        "direct_intercepted": direct_intercepted,
                        "dns_latency_ms": dns_ms,
                        "dns_error": dns_error,
                        "sni_ok": sni_ok,
                        "sni_latency_ms": sni_ms,
                        "sni_error": sni_err,
                        "game_probes": game_probes,
                        "games_ok_count": games_ok_count,
                        "games_total_count": games_total_count,
                        "used_bytes": usage["used_bytes"],
                        "quota_bytes": usage["quota_bytes"],
                        "quota_exceeded": usage["quota_exceeded"],
                        "service_enabled": store.is_service_enabled(),
                    },
                )
                return

            if path == "/v1/admin/state":
                enabled = bool(payload.get("enabled"))
                new_state = store.set_service_enabled(enabled)
                self._send_json(HTTPStatus.OK, {"ok": True, "service_enabled": new_state})
                return

            if path == "/v1/admin/self-uninstall":
                if payload.get("confirm") != "UNINSTALL_GAMING_DNS":
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "confirmation_required"})
                    return
                script = Path("/opt/gaming-dns-agent/self-uninstall.sh")
                if not script.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "self_uninstall_script_missing"})
                    return
                store._uninstalling = True
                systemd_run = shutil.which("systemd-run")
                scheduled_via_systemd = False
                if systemd_run:
                    unit_name = f"gaming-dns-self-uninstall-{int(time.time())}"
                    proc = subprocess.run(
                        [
                            systemd_run,
                            f"--unit={unit_name}",
                            "--on-active=1s",
                            "/bin/bash",
                            str(script),
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    if proc.returncode == 0:
                        scheduled_via_systemd = True
                    else:
                        LOG.warning("systemd-run failed (%s); falling back to nohup", proc.stderr.strip())
                if not scheduled_via_systemd:
                    subprocess.Popen(
                        ["/usr/bin/nohup", "/bin/bash", str(script)],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                    )
                self._send_json(HTTPStatus.OK, {"ok": True, "scheduled": True, "systemd_transient": scheduled_via_systemd})
                return
        except PermissionError as exc:
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": str(exc)})
            return
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "validation_error", "detail": str(exc)})
            return
        except Exception:
            LOG.exception("Unhandled error on %s", path)
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "internal_error"})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})


def create_server(cfg: AgentConfig) -> IranAgentHTTPServer:
    ctrl = IpsetController(
        cfg.ipset_name,
        cfg.persist_ipset_file,
        dry_run=cfg.dry_run_ipset,
        default_timeout=cfg.ipset_ttl_seconds,
    )
    store = IpsetStateStore(cfg, ctrl)
    server = IranAgentHTTPServer((cfg.listen_host, cfg.listen_port), IranAgentHandler, store)
    if cfg.ssl_cert_file and cfg.ssl_key_file:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cfg.ssl_cert_file, keyfile=cfg.ssl_key_file)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="Iran Gaming DNS ipset API agent")
    parser.add_argument("--config", default=None, help="Path to config.env file")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    parser.add_argument("--probe-upstreams", action="store_true", help="Probe DNS upstreams and output JSON selection")
    args = parser.parse_args()

    if args.probe_upstreams:
        print(json.dumps(probe_best_upstreams()))
        return 0

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        cfg = AgentConfig.load(args.config)
    except Exception as exc:
        LOG.error("Configuration error: %s", exc)
        return 2

    try:
        server = create_server(cfg)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            LOG.error(
                "[E_PORT_CONFLICT] Port %d on %s is already in use. Run: ss -tulnp | grep ':%d'",
                cfg.listen_port,
                cfg.listen_host,
                cfg.listen_port,
            )
            return 98
        LOG.error("[E_SERVICE_START] Failed to bind %s:%d: %s", cfg.listen_host, cfg.listen_port, exc)
        return 2
    except ssl.SSLError as exc:
        LOG.error("[E_TLS_CERT_INVALID] Failed loading TLS cert/key (%s): %s", cfg.ssl_cert_file, exc)
        return 2

    reaper_stop = threading.Event()

    def _ttl_reaper() -> None:
        while not reaper_stop.wait(60):
            try:
                server.store.purge_expired_ips()
            except Exception as exc:
                LOG.warning("TTL expiry sweep error: %s", exc)

    reaper_thread = threading.Thread(target=_ttl_reaper, name="ipset-ttl-reaper", daemon=True)
    reaper_thread.start()

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d, shutting down...", signum)
        reaper_stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown_handler)
        except Exception:
            pass

    LOG.info(
        "Iran Gaming DNS Agent listening on %s:%d (ipset=%s, ttl=%ds, dry_run=%s)",
        cfg.listen_host,
        cfg.listen_port,
        cfg.ipset_name,
        cfg.ipset_ttl_seconds,
        cfg.dry_run_ipset,
    )
    try:
        server.serve_forever()
    finally:
        reaper_stop.set()
        server.server_close()
        server.store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
