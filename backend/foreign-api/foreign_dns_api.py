#!/usr/bin/env python3
"""Foreign Server Gaming DNS Validator API.

Zero-dependency Python 3 service running alongside 3X-UI on the foreign server.
Validates subscription status read-only against `x-ui.db`, enforces IP checks
and rate limits, forwards authorized IP registrations to the Iran Agent via
HMAC-SHA256, and periodically revokes expired/depleted/disabled subscriptions.
"""

from __future__ import annotations

import argparse
import bisect
import contextlib
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

LOG = logging.getLogger("foreign_dns_api")

DEFAULT_CONFIG_FILE = "/etc/gaming-dns-foreign/config.env"
MAX_BODY_BYTES = 8 * 1024
SUB_ID_RE = re.compile(r"^[^\s\x00-\x1f\x7f]{1,128}$")

REASON_MESSAGES = {
    "not_found": (
        "اشتراک یافت نشد",
        "Subscription not found",
    ),
    "expired": (
        "مدت اعتبار اشتراک شما به پایان رسیده است",
        "Your subscription has expired",
    ),
    "depleted": (
        "حجم ترافیک اشتراک شما به پایان رسیده است",
        "Your subscription traffic is depleted",
    ),
    "disabled": (
        "این اشتراک غیرفعال شده است",
        "This subscription is disabled",
    ),
    "quota_exceeded": (
        "سقف ۱۰ گیگابایت ترافیک DNS گیمینگ شما به پایان رسیده است.",
        "Your 10 GB Gaming DNS traffic quota has been reached.",
    ),
    "service_disabled": (
        "سرویس DNS گیمینگ موقتاً توسط مدیر غیرفعال شده است.",
        "Gaming DNS service is temporarily disabled by the administrator.",
    ),
    "ipv6_not_supported": (
        "اتصال شما با IPv6 است. برای ثبت آی‌پی لطفاً موقتاً IPv6 را خاموش کنید یا از اینترنت IPv4 استفاده کنید.",
        "Your connection uses IPv6. Please switch to IPv4 or disable IPv6 temporarily to register your IP.",
    ),
}

EXPLICIT_NON_PUBLIC_V4_NETS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)

# Official Cloudflare edge IP ranges (https://www.cloudflare.com/ips/)
CLOUDFLARE_NETWORKS = (
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
    ipaddress.ip_network("2400:cb00::/32"),
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("2803:f800::/32"),
    ipaddress.ip_network("2405:b500::/32"),
    ipaddress.ip_network("2405:8100::/32"),
    ipaddress.ip_network("2a06:98c0::/29"),
    ipaddress.ip_network("2c0f:f248::/32"),
)


def is_cloudflare_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip_obj in net for net in CLOUDFLARE_NETWORKS)


class IranIPv4Checker:
    """Fast O(log N) offline Iran (IR) IPv4 CIDR lookup backed by RIPE NCC ranges."""

    def __init__(self, cidr_file: str = "") -> None:
        self.path = self._resolve_path(cidr_file)
        self._starts: list[int] = []
        self._ends: list[int] = []
        self._load()

    @staticmethod
    def _resolve_path(explicit: str) -> Path | None:
        candidates: list[Path] = []
        if explicit and explicit.strip():
            candidates.append(Path(explicit.strip()))
        candidates.extend(
            [
                Path("/opt/gaming-dns-foreign/iran_ipv4.txt"),
                Path(__file__).resolve().with_name("iran_ipv4.txt"),
                Path(__file__).resolve().parent.parent / "shared" / "iran_ipv4.txt",
            ]
        )
        for cand in candidates:
            if cand.is_file():
                return cand
        return None

    def _load(self) -> None:
        if self.path is None or not self.path.is_file():
            LOG.warning("Iran IPv4 CIDR database not found; non-Iran IP check inactive.")
            return
        intervals: list[tuple[int, int]] = []
        try:
            for raw_line in self.path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    net = ipaddress.IPv4Network(line, strict=False)
                except ValueError:
                    continue
                intervals.append((int(net.network_address), int(net.broadcast_address)))
        except OSError as exc:
            LOG.warning("Failed reading Iran IPv4 CIDR file %s: %s", self.path, exc)
            return
        if not intervals:
            return
        intervals.sort()
        merged: list[tuple[int, int]] = [intervals[0]]
        for s, e in intervals[1:]:
            prev_s, prev_e = merged[-1]
            if s <= prev_e + 1:
                if e > prev_e:
                    merged[-1] = (prev_s, e)
            else:
                merged.append((s, e))
        self._starts = [s for s, _ in merged]
        self._ends = [e for _, e in merged]
        LOG.info("Loaded %d merged Iran (IR) IPv4 ranges from %s", len(self._starts), self.path)

    @property
    def loaded(self) -> bool:
        return len(self._starts) >= 100

    @property
    def cidr_count(self) -> int:
        return len(self._starts)

    def contains(self, ip_str: str) -> bool:
        if not self._starts or not ip_str:
            return False
        try:
            ip_int = int(ipaddress.IPv4Address(ip_str))
        except ValueError:
            return False
        idx = bisect.bisect_right(self._starts, ip_int) - 1
        return idx >= 0 and ip_int <= self._ends[idx]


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


def is_public_ipv4(ip_obj: ipaddress.IPv4Address) -> bool:
    if not (
        ip_obj.is_global
        and not ip_obj.is_multicast
        and not ip_obj.is_unspecified
        and not ip_obj.is_loopback
        and not ip_obj.is_private
        and not ip_obj.is_link_local
        and not ip_obj.is_reserved
    ):
        return False
    return not any(ip_obj in net for net in EXPLICIT_NON_PUBLIC_V4_NETS)


def detect_local_public_ipv4s() -> set[str]:
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip_s = info[4][0]
            try:
                addr = ipaddress.IPv4Address(ip_s)
                if is_public_ipv4(addr):
                    ips.add(str(addr))
            except ValueError:
                pass
    except Exception:
        pass

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.5)
            s.connect(("1.1.1.1", 80))
            local_ip = s.getsockname()[0]
            addr = ipaddress.IPv4Address(local_ip)
            if is_public_ipv4(addr):
                ips.add(str(addr))
    except Exception:
        pass

    return ips


def resolve_url_host_ipv4(url: str) -> str:
    host = urllib.parse.urlsplit(url).hostname or ""
    if not host:
        return ""
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError:
        return ""


def parse_ip_set(csv_text: str) -> set[str]:
    result: set[str] = set()
    for part in csv_text.split(","):
        item = part.strip()
        if not item:
            continue
        try:
            result.add(normalize_ip_str(item))
        except ValueError:
            LOG.warning("Ignoring invalid IP in config: %r", item)
    return result


@dataclass(frozen=True)
class ForeignConfig:
    listen_host: str
    listen_port: int
    ssl_cert_file: str
    ssl_key_file: str
    xui_db_path: str
    iran_agent_url: str
    api_secret: str
    dns_primary_ip: str
    dns_secondary_ip: str
    max_ips_per_sub: int
    trust_proxy_headers: bool
    known_vpn_ips: frozenset[str]
    cors_allow_origin: str
    sync_interval_seconds: int
    rate_limit_per_min: int
    iran_tls_fingerprint: str = ""
    trusted_proxy_ips: frozenset[str] = frozenset({"127.0.0.1", "::1"})
    trust_cloudflare_headers: bool = False
    allow_insecure_iran_tls: bool = False
    announce_en_file: str = "/etc/gaming-dns-foreign/announce_en.txt"
    brand_en_file: str = "/etc/gaming-dns-foreign/brand_en.txt"
    require_iran_ip: bool = True
    iran_ipv4_file: str = ""

    @classmethod
    def load(cls, config_file: str | None = None) -> "ForeignConfig":
        env_path = config_file or os.environ.get("CONFIG_FILE", DEFAULT_CONFIG_FILE)
        file_cfg = parse_env_file(env_path)

        def get(key: str, default: str = "") -> str:
            if key in os.environ:
                return os.environ[key]
            return file_cfg.get(key, default)

        api_secret = get("API_SECRET", "").strip()
        if len(api_secret) < 16:
            raise ValueError("API_SECRET must be set and at least 16 characters long")

        iran_agent_url = get("IRAN_AGENT_URL", "").strip().rstrip("/")
        if not iran_agent_url:
            raise ValueError("IRAN_AGENT_URL must be set (use install-foreign.sh --pair <CODE>)")
        iran_host_ip = resolve_url_host_ipv4(iran_agent_url)

        tls_fp = get("IRAN_TLS_FINGERPRINT", "").strip().lower().replace(":", "")
        allow_insecure_tls = get("ALLOW_INSECURE_IRAN_TLS", "0").strip().lower() in ("1", "true", "yes", "on")
        if iran_agent_url.lower().startswith("https://") and not tls_fp and not allow_insecure_tls:
            raise ValueError(
                "IRAN_TLS_FINGERPRINT is required for HTTPS IRAN_AGENT_URL "
                "(re-pair with step [1] or set ALLOW_INSECURE_IRAN_TLS=1 only for debugging)"
            )

        # Nothing is hardcoded: the Iran server (DNS) address comes from IRAN_AGENT_URL,
        # and this server's own public IPs are detected live. Both are rejected as
        # customer IPs. KNOWN_VPN_IPS / SERVER_PUBLIC_IP only add extra entries.
        known_vpn = parse_ip_set(get("KNOWN_VPN_IPS", ""))
        known_vpn.update(parse_ip_set(get("SERVER_PUBLIC_IP", "")))
        if iran_host_ip:
            known_vpn.add(iran_host_ip)
        if get("DETECT_LOCAL_VPN_IPS", "1").strip().lower() not in ("0", "false", "no"):
            known_vpn.update(detect_local_public_ipv4s())

        dns_primary_ip = get("DNS_PRIMARY_IP", "").strip() or iran_host_ip
        if not dns_primary_ip:
            raise ValueError("Could not determine DNS primary IP; set DNS_PRIMARY_IP")

        listen_host = get("LISTEN_HOST", "127.0.0.1").strip() or "127.0.0.1"
        try:
            default_trust = "true" if ipaddress.ip_address(listen_host).is_loopback else "false"
        except ValueError:
            default_trust = "false"
        trust_raw = get("TRUST_PROXY_HEADERS", default_trust).strip().lower()
        trust_proxy_headers = trust_raw in ("1", "true", "yes", "on")

        trusted_proxies = parse_ip_set(get("TRUSTED_PROXY_IPS", "127.0.0.1,::1")) or {"127.0.0.1", "::1"}
        trust_cf = get("TRUST_CLOUDFLARE_HEADERS", "false").strip().lower() in ("1", "true", "yes", "on")

        return cls(
            listen_host=listen_host,
            listen_port=int(get("LISTEN_PORT", "8787")),
            ssl_cert_file=get("SSL_CERT_FILE", "").strip(),
            ssl_key_file=get("SSL_KEY_FILE", "").strip(),
            xui_db_path=get("XUI_DB_PATH", "/etc/x-ui/x-ui.db").strip(),
            iran_agent_url=iran_agent_url,
            api_secret=api_secret,
            dns_primary_ip=dns_primary_ip,
            dns_secondary_ip=get("DNS_SECONDARY_IP", "").strip(),
            max_ips_per_sub=max(1, min(10, int(get("MAX_IPS_PER_SUB", "2")))),
            trust_proxy_headers=trust_proxy_headers,
            known_vpn_ips=frozenset(known_vpn),
            cors_allow_origin=get("CORS_ALLOW_ORIGIN", "").strip(),
            sync_interval_seconds=max(0, int(get("SYNC_INTERVAL_SECONDS", "300"))),
            rate_limit_per_min=max(1, int(get("RATE_LIMIT_PER_MIN", "30"))),
            iran_tls_fingerprint=tls_fp,
            trusted_proxy_ips=frozenset(trusted_proxies),
            trust_cloudflare_headers=trust_cf,
            allow_insecure_iran_tls=allow_insecure_tls,
            announce_en_file=get("ANNOUNCE_EN_FILE", "/etc/gaming-dns-foreign/announce_en.txt").strip()
            or "/etc/gaming-dns-foreign/announce_en.txt",
            brand_en_file=get("BRAND_EN_FILE", "/etc/gaming-dns-foreign/brand_en.txt").strip()
            or "/etc/gaming-dns-foreign/brand_en.txt",
            require_iran_ip=get("REQUIRE_IRAN_IP", "1").strip().lower() not in ("0", "false", "no", "off"),
            iran_ipv4_file=get("IRAN_IPV4_FILE", "").strip(),
        )


def read_brand_en_file(path: str, max_len: int = 80) -> str:
    if not path:
        return ""
    p = Path(path)
    if not p.is_file():
        return ""
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    cleaned = " ".join(re.sub(r"[\x00-\x1f\x7f]", "", raw.replace("\r", " ").replace("\n", " ")).split())
    return cleaned[:max_len]


def read_announce_en_file(path: str, max_len: int = 2000) -> str:
    if not path:
        return ""
    p = Path(path)
    if not p.is_file():
        return ""
    try:
        raw = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    cleaned = raw.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", cleaned).strip()
    return cleaned[:max_len]


def validate_sub_id(sub_id: Any) -> str:
    if not isinstance(sub_id, str):
        raise ValueError("sub_id must be a string")
    cleaned = sub_id.strip()
    if not SUB_ID_RE.fullmatch(cleaned):
        raise ValueError("Invalid sub_id format")
    return cleaned


def compute_hmac_signature(
    secret: str,
    timestamp: int,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    nonce: str = "",
) -> str:
    if nonce:
        canonical = f"{timestamp}.{nonce}.{method.upper()}.{path_with_query}.{body_bytes.decode('utf-8')}"
    else:
        canonical = f"{timestamp}.{method.upper()}.{path_with_query}.{body_bytes.decode('utf-8')}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_edge_key(api_secret: str) -> str:
    return hmac.new(api_secret.encode("utf-8"), b"gaming-dns-edge", hashlib.sha256).hexdigest()


class IranAgentError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


class IranAgentClient:
    """HTTP/HTTPS + TLS-Pinned + HMAC-SHA256 client communicating with the Iran server agent."""

    def __init__(
        self,
        base_url: str,
        api_secret: str,
        timeout: float = 8.0,
        tls_fingerprint: str = "",
        allow_insecure_tls: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_secret = api_secret
        self.timeout = timeout
        self.tls_fingerprint = tls_fingerprint.lower().replace(":", "").strip()
        self.allow_insecure_tls = allow_insecure_tls

    def _request(
        self,
        method: str,
        path_with_query: str,
        payload: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        body_bytes = b""
        headers: dict[str, str] = {}
        if payload is not None:
            body_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        ts = int(time.time())
        nonce = secrets.token_hex(12)
        sig = compute_hmac_signature(self.api_secret, ts, method, path_with_query, body_bytes, nonce=nonce)
        headers["X-Timestamp"] = str(ts)
        headers["X-Nonce"] = nonce
        headers["X-Signature"] = sig

        parsed = urllib.parse.urlsplit(self.base_url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        full_path = f"{base_path}{path_with_query}"
        eff_timeout = self.timeout if timeout is None else timeout

        if parsed.scheme == "https":
            if not self.tls_fingerprint and not self.allow_insecure_tls:
                raise IranAgentError(HTTPStatus.BAD_GATEWAY, "Refusing HTTPS Iran agent connection without TLS fingerprint pin")
            ctx = ssl._create_unverified_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=eff_timeout, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=eff_timeout)

        try:
            conn.connect()
            if parsed.scheme == "https" and self.tls_fingerprint and conn.sock is not None:
                der = conn.sock.getpeercert(binary_form=True)
                actual_fp = hashlib.sha256(der).hexdigest().lower()
                if not hmac.compare_digest(actual_fp, self.tls_fingerprint):
                    raise IranAgentError(HTTPStatus.BAD_GATEWAY, "Iran agent TLS fingerprint mismatch")

            conn.request(method.upper(), full_path, body=body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise IranAgentError(resp.status, raw or resp.reason)
            return json.loads(raw) if raw else {}
        except IranAgentError:
            raise
        except Exception as exc:
            raise IranAgentError(HTTPStatus.BAD_GATEWAY, str(exc)) from exc
        finally:
            conn.close()

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def list_subs(self) -> list[str]:
        data = self._request("GET", "/v1/subs")
        subs = data.get("sub_ids", [])
        return [str(s) for s in subs] if isinstance(subs, list) else []

    def get_sub(self, sub_id: str, cycle_anchor: int = 0) -> dict[str, Any]:
        encoded = urllib.parse.quote(sub_id, safe="")
        suffix = f"?cycle_anchor={int(cycle_anchor)}" if cycle_anchor > 0 else ""
        return self._request("GET", f"/v1/sub/{encoded}{suffix}")

    def register(self, sub_id: str, ip: str, label: str, max_ips: int, cycle_anchor: int = 0) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/register",
            {
                "sub_id": sub_id,
                "ip": ip,
                "label": label,
                "max_ips": max_ips,
                "cycle_anchor": int(cycle_anchor),
            },
        )

    def remove(self, sub_id: str, ip: str) -> dict[str, Any]:
        return self._request("POST", "/v1/remove", {"sub_id": sub_id, "ip": ip})

    def test(self, sub_id: str, ip: str) -> dict[str, Any]:
        return self._request("POST", "/v1/test", {"sub_id": sub_id, "ip": ip}, timeout=max(self.timeout, 12.0))

    def revoke_batch(self, sub_ids: list[str]) -> dict[str, Any]:
        return self._request("POST", "/v1/revoke-batch", {"revoke_sub_ids": sub_ids})

    def rotate_doh(self, sub_id: str) -> dict[str, Any]:
        return self._request("POST", "/v1/doh/rotate", {"sub_id": sub_id})

    def set_doh_mode(self, sub_id: str, ip_lock: bool) -> dict[str, Any]:
        return self._request("POST", "/v1/doh/mode", {"sub_id": sub_id, "ip_lock": bool(ip_lock)})

    def canary_start(self, sub_id: str, ip: str = "") -> dict[str, Any]:
        return self._request("POST", "/v1/canary/start", {"sub_id": sub_id, "ip": ip})

    def canary_check(self, sub_id: str, nonce: str, ip: str = "") -> dict[str, Any]:
        return self._request("POST", "/v1/canary/check", {"sub_id": sub_id, "nonce": nonce, "ip": ip})


class XuiSubscriptionChecker:
    """Read-only validator for MHSanaei 3X-UI SQLite databases."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    def _connect_ro(self) -> sqlite3.Connection:
        p = Path(self.db_path)
        if not p.is_file():
            raise FileNotFoundError(f"x-ui.db not found at {self.db_path}")
        uri = p.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        conn.execute("PRAGMA query_only = ON;")
        conn.row_factory = sqlite3.Row
        return conn

    def is_readable(self) -> bool:
        try:
            with contextlib.closing(self._connect_ro()) as conn:
                conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
            return True
        except Exception:
            return False

    @staticmethod
    def _is_expired(expiry_raw: int, now_sec: int, now_ms: int) -> bool:
        if expiry_raw <= 0:
            # 0 = unlimited; negative = start-on-first-use / on-hold
            return False
        if expiry_raw > 10_000_000_000:
            return expiry_raw <= now_ms
        return expiry_raw <= now_sec

    @staticmethod
    def _parse_bool(val: Any, default: bool = True) -> bool:
        if val is None:
            return default
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return val != 0
        if isinstance(val, str):
            return val.strip().lower() not in ("0", "false", "no", "off", "")
        return bool(val)

    @staticmethod
    def _parse_int(val: Any, default: int = 0) -> int:
        if val is None or val == "":
            return default
        try:
            return int(val)
        except (TypeError, ValueError):
            return default

    def _load_traffics(self, conn: sqlite3.Connection, tables: set[str]) -> dict[str, dict[str, int | bool]]:
        traffics: dict[str, dict[str, int | bool]] = {}
        if "client_traffics" not in tables:
            return traffics
        rows = conn.execute(
            "SELECT enable, email, up, down, expiry_time, total FROM client_traffics;"
        ).fetchall()
        for r in rows:
            email = str(r["email"] or "").strip()
            if not email:
                continue
            traffics[email] = {
                "enable": self._parse_bool(r["enable"], True),
                "up": self._parse_int(r["up"], 0),
                "down": self._parse_int(r["down"], 0),
                "expiry_time": self._parse_int(r["expiry_time"], 0),
                "total": self._parse_int(r["total"], 0),
            }
        return traffics

    def check_many(self, sub_ids: list[str]) -> dict[str, dict[str, Any]]:
        targets = {s for s in sub_ids if s}
        if not targets:
            return {}

        with contextlib.closing(self._connect_ro()) as conn:
            tables = {
                str(r["name"])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
            }
            traffics = self._load_traffics(conn, tables)

            # Collect candidate entries per sub_id: (inbound_enable, client_enable, email, expiry_time, total_bytes)
            candidates: dict[str, list[tuple[bool, bool, str, int, int]]] = {s: [] for s in targets}
            seen_inbound_emails: dict[str, set[str]] = {s: set() for s in targets}
            inbound_enable_map: dict[int, bool] = {}

            if "inbounds" in tables:
                for row in conn.execute("SELECT id, enable, settings FROM inbounds;").fetchall():
                    ib_id = self._parse_int(row["id"], 0)
                    ib_enable = self._parse_bool(row["enable"], True)
                    inbound_enable_map[ib_id] = ib_enable
                    raw_settings = row["settings"] or ""
                    if not raw_settings:
                        continue
                    try:
                        parsed = json.loads(raw_settings)
                    except Exception:
                        continue
                    if not isinstance(parsed, dict):
                        continue
                    clients = parsed.get("clients", [])
                    if not isinstance(clients, list):
                        continue
                    for c in clients:
                        if not isinstance(c, dict):
                            continue
                        c_sub = str(c.get("subId") or c.get("sub_id") or "").strip()
                        if c_sub not in targets:
                            continue
                        email = str(c.get("email") or "").strip()
                        c_enable = self._parse_bool(c.get("enable"), True)
                        c_expiry = self._parse_int(c.get("expiryTime") if "expiryTime" in c else c.get("expiry_time"), 0)
                        c_total = self._parse_int(c.get("totalGB") if "totalGB" in c else c.get("total"), 0)
                        candidates[c_sub].append((ib_enable, c_enable, email, c_expiry, c_total))
                        if email:
                            seen_inbound_emails[c_sub].add(email)

            # Support newer/forked relational schemas if `clients` or `client_records` tables exist.
            for rel_table in ("clients", "client_records"):
                if rel_table not in tables:
                    continue
                cols = {
                    str(r["name"])
                    for r in conn.execute(f"PRAGMA table_info({rel_table});").fetchall()
                }
                sub_col = "subId" if "subId" in cols else ("sub_id" if "sub_id" in cols else "")
                if not sub_col or "email" not in cols:
                    continue
                enable_col = "enable" if "enable" in cols else ""
                exp_col = "expiryTime" if "expiryTime" in cols else ("expiry_time" if "expiry_time" in cols else "")
                tot_col = "totalGB" if "totalGB" in cols else ("total" if "total" in cols else "")
                ib_col = "inbound_id" if "inbound_id" in cols else ""

                select_cols = [f'"{sub_col}" AS sub_id', '"email" AS email']
                select_cols.append(f'"{enable_col}" AS c_enable' if enable_col else "1 AS c_enable")
                select_cols.append(f'"{exp_col}" AS c_expiry' if exp_col else "0 AS c_expiry")
                select_cols.append(f'"{tot_col}" AS c_total' if tot_col else "0 AS c_total")
                select_cols.append(f'"{ib_col}" AS ib_id' if ib_col else "0 AS ib_id")

                placeholders = ",".join("?" for _ in targets)
                query = f'SELECT {", ".join(select_cols)} FROM "{rel_table}" WHERE "{sub_col}" IN ({placeholders});'
                for r in conn.execute(query, tuple(targets)).fetchall():
                    c_sub = str(r["sub_id"] or "").strip()
                    email = str(r["email"] or "").strip()
                    if email and email in seen_inbound_emails.get(c_sub, set()):
                        continue
                    ib_id = self._parse_int(r["ib_id"], 0)
                    ib_enable = inbound_enable_map.get(ib_id, True) if ib_id else True
                    c_enable = self._parse_bool(r["c_enable"], True)
                    c_expiry = self._parse_int(r["c_expiry"], 0)
                    c_total = self._parse_int(r["c_total"], 0)
                    candidates[c_sub].append((ib_enable, c_enable, email, c_expiry, c_total))

        now_sec = int(time.time())
        now_ms = int(time.time() * 1000)
        results: dict[str, dict[str, Any]] = {}

        for sub_id, entries in candidates.items():
            if not entries:
                results[sub_id] = {"exists": False, "active": False, "reason": "not_found", "cycle_anchor": 0}
                continue

            failure_reasons: set[str] = set()
            is_any_active = False
            max_cycle_anchor = 0

            for ib_enable, c_enable, email, c_expiry, c_total in entries:
                traffic = traffics.get(email) if email else None
                entry_enabled = ib_enable and c_enable and (bool(traffic["enable"]) if traffic is not None else True)

                expiry_raw = int(traffic["expiry_time"]) if (traffic is not None and int(traffic["expiry_time"]) != 0) else c_expiry
                expired = self._is_expired(expiry_raw, now_sec, now_ms)

                total_raw = int(traffic["total"]) if (traffic is not None and int(traffic["total"]) > 0) else c_total
                used_bytes = int(traffic["up"]) + int(traffic["down"]) if traffic is not None else 0
                depleted = total_raw > 0 and used_bytes >= total_raw

                if entry_enabled and not expired and not depleted:
                    is_any_active = True
                    if expiry_raw > 0:
                        exp_sec = expiry_raw // 1000 if expiry_raw > 10_000_000_000 else expiry_raw
                        if exp_sec > max_cycle_anchor:
                            max_cycle_anchor = exp_sec
                else:
                    if expired:
                        failure_reasons.add("expired")
                    elif depleted:
                        failure_reasons.add("depleted")
                    else:
                        failure_reasons.add("disabled")

            if is_any_active:
                results[sub_id] = {"exists": True, "active": True, "reason": "active", "cycle_anchor": max_cycle_anchor}
            elif "expired" in failure_reasons:
                results[sub_id] = {"exists": True, "active": False, "reason": "expired", "cycle_anchor": 0}
            elif "depleted" in failure_reasons:
                results[sub_id] = {"exists": True, "active": False, "reason": "depleted", "cycle_anchor": 0}
            else:
                results[sub_id] = {"exists": True, "active": False, "reason": "disabled", "cycle_anchor": 0}

        return results

    def check_subscription(self, sub_id: str) -> dict[str, Any]:
        return self.check_many([sub_id]).get(
            sub_id,
            {"exists": False, "active": False, "reason": "not_found"},
        )


class SlidingWindowRateLimiter:
    def __init__(self, limit_per_min: int) -> None:
        self.limit = limit_per_min
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._last_gc = time.monotonic()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            if now - self._last_gc > 300.0:
                stale_keys = [k for k, q in self._buckets.items() if not q or q[-1] < cutoff]
                for k in stale_keys:
                    del self._buckets[k]
                self._last_gc = now

            q = self._buckets.get(key)
            if q is None:
                q = deque()
                self._buckets[key] = q
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class RevocationWorker:
    """Periodically revokes Iran ipset IPs for subscriptions inactive in x-ui.db."""

    def __init__(
        self,
        checker: XuiSubscriptionChecker,
        iran_client: IranAgentClient,
        interval_seconds: int,
        on_blocked_ips: Any = None,
    ) -> None:
        self.checker = checker
        self.iran_client = iran_client
        self.interval_seconds = interval_seconds
        self.on_blocked_ips = on_blocked_ips
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def run_once(self) -> dict[str, Any]:
        if callable(self.on_blocked_ips):
            try:
                health_data = self.iran_client.health()
                blocked = health_data.get("blocked_ips")
                if isinstance(blocked, list):
                    self.on_blocked_ips(blocked)
            except Exception:
                pass

        tracked_subs = self.iran_client.list_subs()
        if not tracked_subs:
            return {"checked": 0, "revoked": 0}

        # Fail closed (abort cycle) if x-ui.db cannot be queried cleanly.
        statuses = self.checker.check_many(tracked_subs)
        to_revoke = [sub for sub in tracked_subs if not statuses.get(sub, {}).get("active", False)]
        if not to_revoke:
            return {"checked": len(tracked_subs), "revoked": 0}

        res = self.iran_client.revoke_batch(to_revoke)
        LOG.info(
            "Revocation sweep checked=%d revoked_subs=%s removed_ips=%s",
            len(tracked_subs),
            res.get("revoked_subs", 0),
            res.get("removed_ips", []),
        )
        return {"checked": len(tracked_subs), "revoked": res.get("revoked_subs", 0)}

    def _loop(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            try:
                self.run_once()
            except Exception as exc:
                LOG.warning("Background revocation sweep skipped due to error: %s", exc)

    def start(self) -> None:
        if self.interval_seconds <= 0:
            return
        self._thread = threading.Thread(target=self._loop, name="dns-revocation-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()


class ForeignHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        cfg: ForeignConfig,
        checker: XuiSubscriptionChecker,
        iran_client: IranAgentClient,
        limiter: SlidingWindowRateLimiter,
    ) -> None:
        self.cfg = cfg
        self.checker = checker
        self.iran_client = iran_client
        self.limiter = limiter
        self.iran_ip_checker = IranIPv4Checker(cfg.iran_ipv4_file)
        self._dynamic_vpn_lock = threading.Lock()
        self._dynamic_vpn_ips: set[str] = set()
        super().__init__(server_address, handler_cls)

    def update_dynamic_vpn_ips(self, ips: list[Any] | set[str]) -> None:
        cleaned: set[str] = set()
        for raw in ips:
            try:
                addr = ipaddress.IPv4Address(normalize_ip_str(str(raw)))
                if is_public_ipv4(addr):
                    cleaned.add(str(addr))
            except ValueError:
                continue
        with self._dynamic_vpn_lock:
            self._dynamic_vpn_ips = cleaned

    def get_dynamic_vpn_ips(self) -> set[str]:
        with self._dynamic_vpn_lock:
            return set(self._dynamic_vpn_ips)

    def is_vpn_ip(self, ip: str) -> bool:
        if not ip:
            return False
        if ip in self.cfg.known_vpn_ips:
            return True
        with self._dynamic_vpn_lock:
            return ip in self._dynamic_vpn_ips

    def is_iran_ip(self, ip: str) -> bool:
        if not ip:
            return False
        if not self.iran_ip_checker.loaded:
            return True
        return self.iran_ip_checker.contains(ip)

    def is_non_iran_ip(self, ip: str) -> bool:
        if not ip or not self.cfg.require_iran_ip or not self.iran_ip_checker.loaded:
            return False
        return not self.iran_ip_checker.contains(ip)

    def get_announce_en(self) -> str:
        return read_announce_en_file(self.cfg.announce_en_file)

    def get_brand_en(self) -> str:
        return read_brand_en_file(self.cfg.brand_en_file)


class ForeignAPIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: ForeignHTTPServer

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(10.0)

    def log_message(self, format: str, *args: Any) -> None:
        msg = format % args
        msg = re.sub(r"(sub_id=)[^&\s]+", r"\1<redacted>", msg)
        LOG.info("%s - %s", self.client_address[0], msg)

    def _send_cors_headers(self) -> None:
        raw_cfg = (self.server.cfg.cors_allow_origin or "").strip()
        allowed_set = {item.strip().rstrip("/") for item in raw_cfg.split(",") if item.strip()}
        if "*" in allowed_set:
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Max-Age", "86400")
            return

        req_origin = (self.headers.get("Origin") or "").strip().rstrip("/")
        if not req_origin:
            return

        allow_origin = ""
        if req_origin in allowed_set:
            allow_origin = req_origin
        else:
            # Allow safe same-hostname cross-port calls (e.g. https://sub.example.com:2096 -> :8787)
            try:
                parsed_orig = urllib.parse.urlsplit(req_origin)
                host_hdr = (self.headers.get("Host") or "").strip()
                parsed_host = urllib.parse.urlsplit(f"//{host_hdr}") if host_hdr else None
                orig_scheme = (parsed_orig.scheme or "").lower()
                orig_host = (parsed_orig.hostname or "").lower()
                req_host = (parsed_host.hostname or "").lower() if parsed_host else ""
                is_tls = bool(self.server.cfg.ssl_cert_file and self.server.cfg.ssl_key_file)
                scheme_ok = (orig_scheme == "https") if is_tls else (orig_scheme in ("http", "https"))
                if scheme_ok and orig_host and req_host and orig_host == req_host:
                    allow_origin = req_origin
            except Exception:
                allow_origin = ""

        if not allow_origin:
            return
        self.send_header("Access-Control-Allow-Origin", allow_origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Vary", "Origin")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._send_cors_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _extract_client_ip_info(self) -> dict[str, Any]:
        peer_raw = self.client_address[0]
        peer_addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        try:
            peer_norm = normalize_ip_str(peer_raw)
            peer_addr = ipaddress.ip_address(peer_norm)
        except ValueError:
            peer_norm = peer_raw

        trusted_proxies = self.server.cfg.trusted_proxy_ips
        peer_is_trusted_proxy = peer_norm in trusted_proxies
        is_loopback_proxy = bool(peer_addr is not None and peer_addr.is_loopback and peer_is_trusted_proxy)
        edge_key_hdr = (self.headers.get("X-Gaming-Edge-Key") or "").strip().lower()
        expected_edge_key = compute_edge_key(self.server.cfg.api_secret)
        is_verified_remote_edge = bool(
            peer_is_trusted_proxy
            and not is_loopback_proxy
            and len(edge_key_hdr) == 64
            and hmac.compare_digest(edge_key_hdr, expected_edge_key)
        )
        peer_is_cloudflare = bool(peer_addr is not None and is_cloudflare_ip(peer_addr))

        candidate_raw = peer_norm
        ip_source = "direct"
        trust_cf_headers = False

        if self.server.cfg.trust_proxy_headers and (is_loopback_proxy or is_verified_remote_edge):
            proxy_label = "iran_edge_verified" if is_verified_remote_edge else "proxy"
            real_ip = (self.headers.get("X-Real-IP") or "").strip()
            # Walk X-Forwarded-For right-to-left and pick the first untrusted hop (never the client-spoofable leftmost value).
            xff_picked = ""
            raw_xff = self.headers.get("X-Forwarded-For") or ""
            if raw_xff:
                for part in reversed(raw_xff.split(",")):
                    hop = part.strip()
                    if not hop:
                        continue
                    try:
                        hop_norm = normalize_ip_str(hop)
                    except ValueError:
                        continue
                    if hop_norm in trusted_proxies:
                        continue
                    xff_picked = hop_norm
                    break

            upstream_peer = real_ip or xff_picked
            upstream_is_cf = False
            if upstream_peer:
                try:
                    upstream_addr = ipaddress.ip_address(normalize_ip_str(upstream_peer))
                    upstream_is_cf = is_cloudflare_ip(upstream_addr)
                except ValueError:
                    upstream_is_cf = False

            # Only trust CF-* headers when the real TCP peer behind Nginx is an official Cloudflare edge IP,
            # or when TRUST_CLOUDFLARE_HEADERS=true is explicitly enabled by the operator.
            if upstream_is_cf or self.server.cfg.trust_cloudflare_headers:
                trust_cf_headers = True
                cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
                if cf_ip:
                    candidate_raw = cf_ip
                    ip_source = "cloudflare_verified"
                elif real_ip:
                    candidate_raw = real_ip
                    ip_source = "iran_edge_verified" if is_verified_remote_edge else "proxy_real_ip"
                elif xff_picked:
                    candidate_raw = xff_picked
                    ip_source = "iran_edge_verified" if is_verified_remote_edge else "proxy_xff"
            elif real_ip:
                candidate_raw = real_ip
                ip_source = proxy_label if is_verified_remote_edge else "proxy_real_ip"
            elif xff_picked:
                candidate_raw = xff_picked
                ip_source = proxy_label if is_verified_remote_edge else "proxy_xff"
        elif peer_is_cloudflare:
            # Direct TLS :8787 behind Cloudflare: peer socket itself belongs to official Cloudflare CIDRs.
            trust_cf_headers = True
            cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                candidate_raw = cf_ip
                ip_source = "cloudflare_verified"

        detected_ip = ""
        ipv6_client = False
        is_cf_edge_ip = False
        rate_key = peer_norm or "unknown"

        try:
            norm = normalize_ip_str(candidate_raw)
            rate_key = norm
            addr = ipaddress.ip_address(norm)
            if is_cloudflare_ip(addr):
                # Never whitelist a Cloudflare edge IP as a customer IP.
                is_cf_edge_ip = True
            elif isinstance(addr, ipaddress.IPv4Address):
                if is_public_ipv4(addr):
                    detected_ip = str(addr)
            else:
                ipv6_client = True
        except ValueError:
            pass

        country_hint = (self.headers.get("CF-IPCountry") or "").strip().upper() if trust_cf_headers else ""
        is_iran_ip = bool(detected_ip and self.server.is_iran_ip(detected_ip))
        is_vpn_warning = False
        vpn_reason = ""
        if is_cf_edge_ip:
            is_vpn_warning = True
            vpn_reason = "cloudflare_edge"
            is_iran_ip = False
        elif detected_ip and self.server.is_vpn_ip(detected_ip):
            is_vpn_warning = True
            vpn_reason = "known_vpn_server"
        elif country_hint and country_hint not in ("IR", "XX", "T1"):
            is_vpn_warning = True
            vpn_reason = "non_iran_ip"
            is_iran_ip = False
        elif detected_ip and self.server.is_non_iran_ip(detected_ip):
            is_vpn_warning = True
            vpn_reason = "non_iran_ip"
            is_iran_ip = False

        return {
            "rate_key": rate_key,
            "detected_ip": detected_ip,
            "ipv6_client": ipv6_client,
            "country_hint": country_hint,
            "is_iran_ip": is_iran_ip,
            "is_vpn_warning": is_vpn_warning,
            "vpn_reason": vpn_reason,
            "ip_source": ip_source,
        }

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Request body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete request body")
        parsed = json.loads(raw.decode("utf-8") or "{}")
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def _send_inactive_sub_error(self, reason: str) -> None:
        msg_fa, msg_en = REASON_MESSAGES.get(reason, REASON_MESSAGES["disabled"])
        if reason == "not_found":
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {
                    "ok": False,
                    "error": "sub_not_found",
                    "reason": reason,
                    "message_fa": msg_fa,
                    "message_en": msg_en,
                },
            )
            return
        self._send_json(
            HTTPStatus.FORBIDDEN,
            {
                "ok": False,
                "error": f"sub_{reason}",
                "reason": reason,
                "message_fa": msg_fa,
                "message_en": msg_en,
            },
        )

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/dns/health":
            db_ok = self.server.checker.is_readable()
            xui_error = "" if db_ok else ("missing_db" if not Path(self.server.cfg.xui_db_path).is_file() else "unreadable_db")
            iran_ok = False
            iran_error = ""
            try:
                iran_resp = self.server.iran_client.health()
                iran_ok = bool(iran_resp.get("ok"))
                if isinstance(iran_resp.get("blocked_ips"), list):
                    self.server.update_dynamic_vpn_ips(iran_resp["blocked_ips"])
            except Exception as exc:
                detail = str(getattr(exc, "detail", exc))
                status = int(getattr(exc, "status", 0) or 0)
                low = detail.lower()
                if "fingerprint" in low:
                    iran_error = "tls_pin_mismatch"
                elif status == 401 or "unauthorized" in low:
                    iran_error = "hmac_unauthorized"
                elif status == 403 or "peer_not_allowed" in low:
                    iran_error = "peer_blocked"
                else:
                    iran_error = "unreachable"
                LOG.warning("[E_IRAN_%s] Iran agent health check failed: %s", iran_error.upper(), detail)
            status_code = HTTPStatus.OK if (db_ok and iran_ok) else HTTPStatus.SERVICE_UNAVAILABLE
            payload: dict[str, Any] = {"ok": db_ok and iran_ok, "xui_db": db_ok, "iran_agent": iran_ok}
            if xui_error:
                payload["xui_error"] = xui_error
            if iran_error:
                payload["iran_error"] = iran_error
            self._send_json(status_code, payload)
            return

        if path == "/api/dns/status":
            ip_info = self._extract_client_ip_info()
            if not self.server.limiter.allow(ip_info["rate_key"]):
                self._send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "ok": False,
                        "error": "rate_limited",
                        "message_fa": "تعداد درخواست‌ها زیاد است؛ کمی صبر کنید.",
                        "message_en": "Too many requests; please wait a moment.",
                    },
                )
                return

            qs = urllib.parse.parse_qs(parsed.query)
            raw_sub = (qs.get("sub_id") or [""])[0]
            try:
                sub_id = validate_sub_id(raw_sub)
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "invalid_sub_id",
                        "message_fa": "شناسه اشتراک نامعتبر است",
                        "message_en": "Invalid subscription ID",
                    },
                )
                return

            try:
                sub_status = self.server.checker.check_subscription(sub_id)
            except Exception as exc:
                LOG.error("Failed reading x-ui.db: %s", exc)
                self._send_json(
                    HTTPStatus.SERVICE_UNAVAILABLE,
                    {
                        "ok": False,
                        "error": "db_unavailable",
                        "message_fa": "خطا در دسترسی به دیتابیس پنل",
                        "message_en": "Panel database unavailable",
                    },
                )
                return

            if not sub_status["exists"]:
                self._send_inactive_sub_error("not_found")
                return

            registered_ips: list[dict[str, Any]] = []
            max_ips = self.server.cfg.max_ips_per_sub
            dns_used_bytes = 0
            dns_quota_bytes = 10 * 1024 * 1024 * 1024
            dns_quota_exceeded = False
            service_enabled = True
            doh_enabled = False
            doh_domain = ""
            doh_url_primary = ""
            doh_url_secondary = ""
            doh_ip_lock = True
            if sub_status["active"]:
                try:
                    iran_data = self.server.iran_client.get_sub(
                        sub_id,
                        cycle_anchor=int(sub_status.get("cycle_anchor", 0)),
                    )
                    registered_ips = iran_data.get("ips", [])
                    max_ips = int(iran_data.get("max_ips", max_ips))
                    dns_used_bytes = int(iran_data.get("used_bytes", 0))
                    dns_quota_bytes = int(iran_data.get("quota_bytes", dns_quota_bytes))
                    dns_quota_exceeded = bool(iran_data.get("quota_exceeded", False))
                    service_enabled = bool(iran_data.get("service_enabled", True))
                    doh_enabled = bool(iran_data.get("doh_enabled", False))
                    doh_domain = str(iran_data.get("doh_domain") or "")
                    doh_url_primary = str(iran_data.get("doh_url_primary") or "")
                    doh_url_secondary = str(iran_data.get("doh_url_secondary") or "")
                    doh_ip_lock = bool(iran_data.get("doh_ip_lock", True))
                except IranAgentError as exc:
                    LOG.warning("Iran agent get_sub failed for %s: %s", sub_id, exc.detail)
                    self._send_json(
                        HTTPStatus.BAD_GATEWAY,
                        {
                            "ok": False,
                            "error": "iran_agent_unreachable",
                            "message_fa": "ارتباط با سرور ایران برقرار نشد؛ لطفاً دقایقی دیگر تلاش کنید.",
                            "message_en": "Could not reach Iran DNS server; please try again shortly.",
                        },
                    )
                    return

            detected_ip = ip_info["detected_ip"]
            is_current_registered = bool(
                detected_ip and any(item.get("ip") == detected_ip for item in registered_ips)
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "sub_active": bool(sub_status["active"]),
                    "sub_reason": sub_status["reason"],
                    "dns_primary": self.server.cfg.dns_primary_ip,
                    "dns_secondary": self.server.cfg.dns_secondary_ip,
                    "detected_ip": detected_ip,
                    "ip_source": ip_info["ip_source"],
                    "ipv6_client": ip_info["ipv6_client"],
                    "is_iran_ip": ip_info["is_iran_ip"],
                    "is_vpn_warning": ip_info["is_vpn_warning"],
                    "vpn_reason": ip_info["vpn_reason"],
                    "country_hint": ip_info["country_hint"],
                    "registered_ips": registered_ips,
                    "max_ips": max_ips,
                    "is_current_ip_registered": is_current_registered,
                    "dns_used_bytes": dns_used_bytes,
                    "dns_quota_bytes": dns_quota_bytes,
                    "dns_quota_exceeded": dns_quota_exceeded,
                    "service_enabled": service_enabled,
                    "doh_enabled": doh_enabled,
                    "doh_domain": doh_domain,
                    "doh_url_primary": doh_url_primary,
                    "doh_url_secondary": doh_url_secondary,
                    "doh_ip_lock": doh_ip_lock,
                    "announce_en": self.server.get_announce_en(),
                    "brand_en": self.server.get_brand_en(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path not in (
            "/api/dns/register",
            "/api/dns/remove",
            "/api/dns/test",
            "/api/dns/doh/rotate",
            "/api/dns/doh/mode",
            "/api/dns/canary/start",
            "/api/dns/canary/check",
        ):
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})
            return

        ip_info = self._extract_client_ip_info()
        if not self.server.limiter.allow(ip_info["rate_key"]):
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "ok": False,
                    "error": "rate_limited",
                    "message_fa": "تعداد درخواست‌ها زیاد است؛ کمی صبر کنید.",
                    "message_en": "Too many requests; please wait a moment.",
                },
            )
            return

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": "invalid_json",
                    "detail": str(exc),
                    "message_fa": "درخواست نامعتبر است",
                    "message_en": "Invalid request payload",
                },
            )
            return

        try:
            sub_id = validate_sub_id(body.get("sub_id", ""))
        except ValueError:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": "invalid_sub_id",
                    "message_fa": "شناسه اشتراک نامعتبر است",
                    "message_en": "Invalid subscription ID",
                },
            )
            return

        try:
            sub_status = self.server.checker.check_subscription(sub_id)
        except Exception as exc:
            LOG.error("Failed reading x-ui.db: %s", exc)
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {
                    "ok": False,
                    "error": "db_unavailable",
                    "message_fa": "خطا در دسترسی به دیتابیس پنل",
                    "message_en": "Panel database unavailable",
                },
            )
            return

        if path == "/api/dns/register":
            if not sub_status["exists"] or not sub_status["active"]:
                self._send_inactive_sub_error(sub_status["reason"])
                return

            if ip_info["is_vpn_warning"]:
                is_foreign = ip_info.get("vpn_reason") == "non_iran_ip"
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "non_iran_ip" if is_foreign else "vpn_ip_rejected",
                        "message_fa": (
                            "آی‌پی فعلی شما خارج از ایران است (فیلترشکن یا پروکسی روشن است). لطفاً VPN را خاموش کرده و فقط با اینترنت ایران (همراه اول، ایرانسل، مخابرات و...) دوباره تلاش کنید."
                            if is_foreign
                            else "فیلترشکن شما روشن است! ابتدا VPN را خاموش کرده و سپس دوباره تلاش کنید."
                        ),
                        "message_en": (
                            "Your current IP is outside Iran (VPN or proxy appears ON). Turn off VPN and register only from an Iranian ISP connection."
                            if is_foreign
                            else "Your VPN is ON! Turn off your VPN first and try again."
                        ),
                    },
                )
                return

            # Never trust a client-supplied IP from the JSON body; only register the verified socket/proxy IPv4.
            target_ip = ip_info["detected_ip"]

            if not target_ip:
                if ip_info["ipv6_client"]:
                    msg_fa, msg_en = REASON_MESSAGES["ipv6_not_supported"]
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "error": "ipv6_not_supported",
                            "message_fa": msg_fa,
                            "message_en": msg_en,
                        },
                    )
                    return
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "ip_required",
                        "message_fa": "آی‌پی اینترنت شما تشخیص داده نشد؛ VPN را خاموش کرده و صفحه را رفرش کنید.",
                        "message_en": "Could not detect your public IPv4; turn off VPN and refresh.",
                    },
                )
                return

            try:
                addr = ipaddress.IPv4Address(target_ip)
                if not is_public_ipv4(addr):
                    raise ValueError("non-public IPv4")
                target_ip = str(addr)
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "invalid_ip",
                        "message_fa": "آی‌پی تشخیص‌داده‌شده معتبر یا عمومی (Public IPv4) نیست.",
                        "message_en": "Detected IP is not a valid public IPv4 address.",
                    },
                )
                return

            if self.server.is_vpn_ip(target_ip):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "vpn_ip_rejected",
                        "message_fa": "این آی‌پی متعلق به سرور فیلترشکن است! ابتدا VPN را خاموش کرده و دوباره امتحان کنید.",
                        "message_en": "This IP belongs to a VPN server! Turn off your VPN first and try again.",
                    },
                )
                return

            if self.server.is_non_iran_ip(target_ip):
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "non_iran_ip",
                        "message_fa": "آی‌پی فعلی شما خارج از ایران است (فیلترشکن یا پروکسی روشن است). لطفاً VPN را خاموش کرده و فقط با اینترنت ایران (همراه اول، ایرانسل، مخابرات و...) دوباره تلاش کنید.",
                        "message_en": "Your current IP is outside Iran (VPN or proxy appears ON). Turn off VPN and register only from an Iranian ISP connection.",
                    },
                )
                return

            try:
                iran_resp = self.server.iran_client.register(
                    sub_id=sub_id,
                    ip=target_ip,
                    label="auto",
                    max_ips=self.server.cfg.max_ips_per_sub,
                    cycle_anchor=int(sub_status.get("cycle_anchor", 0)),
                )
            except IranAgentError as exc:
                if exc.status == HTTPStatus.FORBIDDEN:
                    err_code = "service_disabled"
                    try:
                        err_code = str(json.loads(exc.detail).get("error") or err_code)
                    except Exception:
                        pass
                    reason_key = "quota_exceeded" if err_code == "dns_quota_exceeded" else "service_disabled"
                    msg_fa, msg_en = REASON_MESSAGES[reason_key]
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "ok": False,
                            "error": err_code,
                            "message_fa": msg_fa,
                            "message_en": msg_en,
                        },
                    )
                    return
                LOG.warning("Iran agent register failed: %s", exc.detail)
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "ok": False,
                        "error": "iran_agent_unreachable",
                        "message_fa": "ثبت آی‌پی روی سرور ایران انجام نشد؛ لطفاً دوباره تلاش کنید.",
                        "message_en": "Failed to register IP on Iran DNS server; please try again.",
                    },
                )
                return

            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "registered_ip": iran_resp.get("registered_ip", target_ip),
                    "evicted_ips": iran_resp.get("evicted_ips", []),
                    "registered_ips": iran_resp.get("ips", []),
                    "max_ips": iran_resp.get("max_ips", self.server.cfg.max_ips_per_sub),
                    "dns_primary": self.server.cfg.dns_primary_ip,
                    "dns_secondary": self.server.cfg.dns_secondary_ip,
                    "dns_used_bytes": int(iran_resp.get("used_bytes", 0)),
                    "dns_quota_bytes": int(iran_resp.get("quota_bytes", 10 * 1024 * 1024 * 1024)),
                    "dns_quota_exceeded": bool(iran_resp.get("quota_exceeded", False)),
                    "doh_enabled": bool(iran_resp.get("doh_enabled", False)),
                    "doh_domain": str(iran_resp.get("doh_domain") or ""),
                    "doh_url_primary": str(iran_resp.get("doh_url_primary") or ""),
                    "doh_url_secondary": str(iran_resp.get("doh_url_secondary") or ""),
                    "doh_ip_lock": bool(iran_resp.get("doh_ip_lock", True)),
                },
            )
            return

        if path == "/api/dns/doh/rotate":
            if not sub_status["exists"] or not sub_status["active"]:
                self._send_inactive_sub_error(sub_status["reason"])
                return
            try:
                resp = self.server.iran_client.rotate_doh(sub_id)
            except IranAgentError as exc:
                LOG.warning("Iran agent rotate_doh failed: %s", exc.detail)
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "ok": False,
                        "error": "iran_agent_unreachable",
                        "message_fa": "ساخت لینک جدید DoH انجام نشد؛ دوباره تلاش کنید.",
                        "message_en": "Failed to rotate DoH link; please try again.",
                    },
                )
                return
            self._send_json(HTTPStatus.OK, resp)
            return

        if path == "/api/dns/doh/mode":
            if not sub_status["exists"] or not sub_status["active"]:
                self._send_inactive_sub_error(sub_status["reason"])
                return
            try:
                resp = self.server.iran_client.set_doh_mode(sub_id, bool(body.get("ip_lock", True)))
            except IranAgentError as exc:
                LOG.warning("Iran agent set_doh_mode failed: %s", exc.detail)
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {
                        "ok": False,
                        "error": "iran_agent_unreachable",
                        "message_fa": "تغییر تنظیم قفل IP انجام نشد.",
                        "message_en": "Failed to update DoH IP lock mode.",
                    },
                )
                return
            self._send_json(HTTPStatus.OK, resp)
            return

        if path == "/api/dns/canary/start":
            if not sub_status["exists"]:
                self._send_inactive_sub_error("not_found")
                return
            try:
                resp = self.server.iran_client.canary_start(sub_id, ip=ip_info["detected_ip"])
            except IranAgentError as exc:
                LOG.warning("Iran agent canary_start failed: %s", exc.detail)
                self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": "iran_agent_unreachable"})
                return
            self._send_json(HTTPStatus.OK, resp)
            return

        if path == "/api/dns/canary/check":
            if not sub_status["exists"]:
                self._send_inactive_sub_error("not_found")
                return
            nonce = str(body.get("nonce") or "").strip().lower()
            if not re.fullmatch(r"[a-f0-9]{16,32}", nonce):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_nonce"})
                return
            try:
                resp = self.server.iran_client.canary_check(sub_id, nonce, ip=ip_info["detected_ip"])
            except IranAgentError as exc:
                if exc.status == HTTPStatus.NOT_FOUND:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "canary_not_found"})
                    return
                LOG.warning("Iran agent canary_check failed: %s", exc.detail)
                self._send_json(HTTPStatus.BAD_GATEWAY, {"ok": False, "error": "iran_agent_unreachable"})
                return
            status_c = HTTPStatus.OK if resp.get("ok") else HTTPStatus.NOT_FOUND
            self._send_json(status_c, resp)
            return

        if path == "/api/dns/test":
            # Strictly use verified socket/proxy IPv4 — never trust body["ip"].
            clean_target = ip_info["detected_ip"]

            iran_test: dict[str, Any] = {}
            iran_reachable = True
            if sub_status["exists"]:
                try:
                    iran_test = self.server.iran_client.test(sub_id, clean_target)
                except IranAgentError as exc:
                    LOG.warning("Iran agent /v1/test failed: %s", exc.detail)
                    iran_reachable = False

            used_bytes = int(iran_test.get("used_bytes", 0))
            quota_bytes = int(iran_test.get("quota_bytes", 10 * 1024 * 1024 * 1024))
            quota_exceeded = bool(iran_test.get("quota_exceeded", False))
            service_enabled = bool(iran_test.get("service_enabled", True))
            vpn_flag = bool(
                ip_info["is_vpn_warning"]
                or (clean_target and (self.server.is_vpn_ip(clean_target) or self.server.is_non_iran_ip(clean_target)))
            )

            sub_ok = bool(sub_status["active"]) and service_enabled and (not quota_exceeded) and (not vpn_flag)
            if not sub_status["exists"]:
                sub_fa, sub_en = REASON_MESSAGES["not_found"]
            elif not sub_status["active"]:
                sub_fa, sub_en = REASON_MESSAGES.get(sub_status["reason"], REASON_MESSAGES["disabled"])
            elif not service_enabled:
                sub_fa, sub_en = REASON_MESSAGES["service_disabled"]
            elif quota_exceeded:
                sub_fa, sub_en = REASON_MESSAGES["quota_exceeded"]
            elif vpn_flag:
                if ip_info.get("vpn_reason") == "non_iran_ip" or (clean_target and self.server.is_non_iran_ip(clean_target)):
                    sub_fa = "آی‌پی فعلی شما خارج از ایران است (VPN روشن است)؛ فقط اینترنت ایران مجاز است."
                    sub_en = "Current IP is outside Iran (VPN appears ON); only Iranian ISP IPs are allowed."
                else:
                    sub_fa = "آی‌پی فعلی متعلق به VPN است؛ ابتدا VPN را خاموش کنید."
                    sub_en = "Current IP looks like a VPN; please turn off VPN."
            else:
                sub_fa = "اشتراک فعال و سهمیه ۱۰ گیگ برقرار است."
                sub_en = "Subscription active and 10 GB quota available."

            ipset_ok = bool(iran_reachable and iran_test.get("ipset_ok", False))
            if not iran_reachable:
                ipset_fa = "ارتباط با سرور ایران برقرار نشد."
                ipset_en = "Iran DNS agent unreachable."
            elif not clean_target:
                ipset_fa = "آی‌پی عمومی IPv4 شما شناسایی نشد."
                ipset_en = "Your public IPv4 was not detected."
            elif ipset_ok:
                ipset_fa = f"آی‌پی {clean_target} در فایروال سرور ایران مجاز است."
                ipset_en = f"IP {clean_target} is active in Iran firewall."
            else:
                ipset_fa = "آی‌پی فعلی شما هنوز ثبت نشده؛ دکمه «ثبت آی‌پی فعلی من» را بزنید."
                ipset_en = "Your IP is not registered yet; click Register My Current IP."

            dns_split_ok = bool(iran_reachable and iran_test.get("dns_split_ok", False))
            dns_ms = float(iran_test.get("dns_latency_ms", 0.0))
            game_rcode = str(iran_test.get("game_rcode") or "")
            direct_rcode = str(iran_test.get("direct_rcode") or "")
            signed_ok = bool(iran_test.get("signed_ok", False))
            direct_intercepted = bool(iran_test.get("direct_intercepted", False))
            dns_error = str(iran_test.get("dns_error") or "")
            if dns_split_ok:
                dns_fa = f"بازی‌ها از تانل گیم و سایت‌های عادی مستقیم باز می‌شوند ({dns_ms}ms)."
                dns_en = f"Game domains route via SNI proxy and Google stays direct ({dns_ms}ms)."
            elif not iran_reachable:
                dns_fa = "ارتباط با سرور ایران برای بررسی DNS برقرار نشد."
                dns_en = "Iran DNS agent unreachable for split-routing check."
            elif direct_intercepted:
                dns_fa = f"بررسی دامنه مستقیم ناموفق بود ({direct_rcode})؛ احتمال شنود/دستکاری DNS در شبکه دیتاسنتر ایران وجود دارد (دامنه‌های امضاشده سالم‌اند)."
                dns_en = f"Direct domain check returned {direct_rcode}; transparent DNS interception detected upstream (signed DNSSEC domains still validate)."
            else:
                err_suffix = dns_error or f"game={game_rcode or '?'}, direct={direct_rcode or '?'}"
                dns_fa = f"بررسی سرویس DNS سرور ایران ناموفق بود ({err_suffix})."
                dns_en = f"Iran DNS split-routing probe failed ({err_suffix})."

            sni_ok = bool(iran_reachable and iran_test.get("sni_ok", False))
            sni_ms = float(iran_test.get("sni_latency_ms", 0.0))
            if sni_ok:
                sni_fa = f"ارتباط با سرور ضدتحریم بازی‌ها برقرار است ({sni_ms}ms)."
                sni_en = f"Gaming anti-sanction SNI proxy is reachable ({sni_ms}ms)."
            else:
                sni_fa = "سرور پروکسی بازی‌ها در دسترس نیست."
                sni_en = "Gaming SNI proxy backend unreachable."

            overall_ok = bool(sub_ok and ipset_ok and dns_split_ok and sni_ok)
            if overall_ok:
                verdict_fa = "همه‌چیز آماده است! این DNS با آی‌پی فعلی شما بدون اختلال کار می‌کند."
                verdict_en = "Ready! Gaming DNS works with your current IP without affecting normal browsing."
            elif sub_ok and not ipset_ok and dns_split_ok and sni_ok:
                verdict_fa = "سرور آماده است؛ فقط کافیست دکمه «ثبت آی‌پی فعلی من» را بزنید."
                verdict_en = "Server is healthy; just click 'Register My Current IP' above."
            else:
                verdict_fa = "مشکلی در مراحل بالا دیده شد؛ مورد قرمز را برطرف کنید و دوباره تست بزنید."
                verdict_en = "One or more checks failed above; resolve the highlighted step and re-test."

            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "overall_ok": overall_ok,
                    "detected_ip": clean_target,
                    "verdict_fa": verdict_fa,
                    "verdict_en": verdict_en,
                    "dns_used_bytes": used_bytes,
                    "dns_quota_bytes": quota_bytes,
                    "dns_quota_exceeded": quota_exceeded,
                    "game_probes": list(iran_test.get("game_probes") or []),
                    "games_ok_count": int(iran_test.get("games_ok_count", 0)),
                    "games_total_count": int(iran_test.get("games_total_count", 0)),
                    "checks": {
                        "sub_check": {"ok": sub_ok, "detail_fa": sub_fa, "detail_en": sub_en},
                        "ipset_check": {"ok": ipset_ok, "detail_fa": ipset_fa, "detail_en": ipset_en},
                        "dns_split_check": {
                            "ok": dns_split_ok,
                            "latency_ms": dns_ms,
                            "game_rcode": game_rcode,
                            "direct_rcode": direct_rcode,
                            "signed_ok": signed_ok,
                            "direct_intercepted": direct_intercepted,
                            "dns_error": dns_error,
                            "detail_fa": dns_fa,
                            "detail_en": dns_en,
                        },
                        "sni_proxy_check": {"ok": sni_ok, "latency_ms": sni_ms, "detail_fa": sni_fa, "detail_en": sni_en},
                    },
                },
            )
            return

        # POST /api/dns/remove
        if not sub_status["exists"]:
            self._send_inactive_sub_error("not_found")
            return

        raw_ip = str(body.get("ip") or "").strip()
        if not raw_ip:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": "invalid_ip",
                    "message_fa": "آی‌پی برای حذف مشخص نشده است.",
                    "message_en": "IP address to remove is required.",
                },
            )
            return

        if raw_ip != "*":
            try:
                raw_ip = str(ipaddress.IPv4Address(raw_ip))
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {
                        "ok": False,
                        "error": "invalid_ip",
                        "message_fa": "فرمت آی‌پی نامعتبر است.",
                        "message_en": "Invalid IPv4 format.",
                    },
                )
                return

        try:
            iran_resp = self.server.iran_client.remove(sub_id=sub_id, ip=raw_ip)
        except IranAgentError as exc:
            LOG.warning("Iran agent remove failed: %s", exc.detail)
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {
                    "ok": False,
                    "error": "iran_agent_unreachable",
                    "message_fa": "حذف آی‌پی از سرور ایران انجام نشد؛ دوباره تلاش کنید.",
                    "message_en": "Failed to remove IP from Iran DNS server.",
                },
            )
            return

        self._send_json(
            HTTPStatus.OK,
            {
                "ok": True,
                "removed_ips": iran_resp.get("removed_ips", []),
                "registered_ips": iran_resp.get("ips", []),
                "max_ips": self.server.cfg.max_ips_per_sub,
            },
        )


def create_server(cfg: ForeignConfig) -> tuple[ForeignHTTPServer, RevocationWorker]:
    checker = XuiSubscriptionChecker(cfg.xui_db_path)
    iran_client = IranAgentClient(
        cfg.iran_agent_url,
        cfg.api_secret,
        tls_fingerprint=cfg.iran_tls_fingerprint,
        allow_insecure_tls=cfg.allow_insecure_iran_tls,
    )
    limiter = SlidingWindowRateLimiter(cfg.rate_limit_per_min)
    server = ForeignHTTPServer(
        (cfg.listen_host, cfg.listen_port),
        ForeignAPIHandler,
        cfg=cfg,
        checker=checker,
        iran_client=iran_client,
        limiter=limiter,
    )
    if cfg.ssl_cert_file and cfg.ssl_key_file:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=cfg.ssl_cert_file, keyfile=cfg.ssl_key_file)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    try:
        health_data = iran_client.health()
        if isinstance(health_data.get("blocked_ips"), list):
            server.update_dynamic_vpn_ips(health_data["blocked_ips"])
    except Exception as exc:
        LOG.debug("Initial Iran blocked_ips sync deferred: %s", exc)
    worker = RevocationWorker(
        checker,
        iran_client,
        cfg.sync_interval_seconds,
        on_blocked_ips=server.update_dynamic_vpn_ips,
    )
    return server, worker


def main() -> int:
    parser = argparse.ArgumentParser(description="Foreign 3X-UI Gaming DNS Validator API")
    parser.add_argument("--config", default=None, help="Path to config.env file")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        cfg = ForeignConfig.load(args.config)
    except Exception as exc:
        LOG.error("Configuration error: %s", exc)
        return 2

    if not Path(cfg.xui_db_path).is_file():
        LOG.error(
            "[E_XUI_MISSING] x-ui.db not found at %s. Verify Sanaei 3X-UI is installed on this server.",
            cfg.xui_db_path,
        )

    try:
        server, worker = create_server(cfg)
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
    worker.start()

    def _shutdown_handler(signum: int, _frame: Any) -> None:
        LOG.info("Received signal %d, shutting down...", signum)
        worker.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown_handler)
        except Exception:
            pass

    LOG.info(
        "Foreign Gaming DNS API listening on %s:%d (tls=%s, xui_db=%s, iran=%s)",
        cfg.listen_host,
        cfg.listen_port,
        bool(cfg.ssl_cert_file and cfg.ssl_key_file),
        cfg.xui_db_path,
        cfg.iran_agent_url,
    )
    try:
        server.serve_forever()
    finally:
        worker.stop()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
