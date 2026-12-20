#!/usr/bin/env python3
"""SNI Proxy Usage Meter Agent.

Tails Nginx stream usage logs (`$remote_addr $bytes_sent $bytes_received ...`)
and reports per-IP traffic deltas over TLS + HMAC-SHA256 to the Iran DNS Agent
to enforce the 10 GB per-user Gaming DNS quota.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import signal
import ssl
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOG = logging.getLogger("sni_usage_agent")
DEFAULT_CONFIG_FILE = "/etc/gaming-dns-sni/config.env"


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
        val = val.strip()
        if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
            val = val[1:-1]
        values[key.strip()] = val
    return values


@dataclass(frozen=True)
class SniAgentConfig:
    iran_agent_url: str
    api_secret: str
    iran_tls_fingerprint: str
    nginx_usage_log: str
    state_offset_file: str
    flush_interval_seconds: int

    @classmethod
    def load(cls, config_file: str | None = None) -> "SniAgentConfig":
        env_path = config_file or os.environ.get("CONFIG_FILE", DEFAULT_CONFIG_FILE)
        file_cfg = parse_env_file(env_path)

        def get(key: str, default: str = "") -> str:
            if key in os.environ:
                return os.environ[key]
            return file_cfg.get(key, default)

        iran_url = get("IRAN_AGENT_URL", "").strip().rstrip("/")
        if not iran_url:
            raise ValueError("IRAN_AGENT_URL must be set")
        secret = get("API_SECRET", "").strip()
        if len(secret) < 16:
            raise ValueError("API_SECRET must be set and >= 16 characters")

        return cls(
            iran_agent_url=iran_url,
            api_secret=secret,
            iran_tls_fingerprint=get("IRAN_TLS_FINGERPRINT", "").strip().lower(),
            nginx_usage_log=get("NGINX_USAGE_LOG", "/var/log/nginx/sni-usage.log").strip(),
            state_offset_file=get("STATE_OFFSET_FILE", "/var/lib/gaming-dns-sni/offset.json").strip(),
            flush_interval_seconds=max(5, int(get("FLUSH_INTERVAL_SECONDS", "20"))),
        )


def parse_usage_lines(lines: list[str] | Any) -> dict[str, int]:
    """Aggregate bytes_sent + bytes_received per valid public IPv4 from stream log lines."""
    totals: dict[str, int] = {}
    for raw_line in lines:
        parts = raw_line.strip().split()
        if len(parts) < 3:
            continue
        ip_raw, sent_raw, recv_raw = parts[0], parts[1], parts[2]
        try:
            addr = ipaddress.IPv4Address(ip_raw)
            if not (addr.is_global and not addr.is_private and not addr.is_loopback):
                continue
            delta = int(sent_raw) + int(recv_raw)
        except (ValueError, TypeError):
            continue
        if delta > 0:
            ip_s = str(addr)
            totals[ip_s] = totals.get(ip_s, 0) + delta
    return totals


def compute_hmac_signature(
    secret: str,
    timestamp: int,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
) -> str:
    canonical = f"{timestamp}.{method.upper()}.{path_with_query}.{body_bytes.decode('utf-8')}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class PinnedIranUsageClient:
    def __init__(self, base_url: str, api_secret: str, tls_fingerprint: str = "", timeout: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_secret = api_secret
        self.tls_fingerprint = tls_fingerprint.lower().replace(":", "").strip()
        self.timeout = timeout

    def post_usage(self, usage_map: dict[str, int]) -> dict[str, Any]:
        path = "/v1/usage"
        body_bytes = json.dumps({"usage": usage_map}, separators=(",", ":")).encode("utf-8")
        ts = int(time.time())
        sig = compute_hmac_signature(self.api_secret, ts, "POST", path, body_bytes)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-Timestamp": str(ts),
            "X-Signature": sig,
        }
        parsed = urllib.parse.urlsplit(self.base_url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        if parsed.scheme == "https":
            ctx = ssl._create_unverified_context()
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=self.timeout, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)

        try:
            conn.connect()
            if parsed.scheme == "https" and self.tls_fingerprint and conn.sock is not None:
                der = conn.sock.getpeercert(binary_form=True)
                actual = hashlib.sha256(der).hexdigest().lower()
                if not hmac.compare_digest(actual, self.tls_fingerprint):
                    raise ssl.SSLError(f"Iran Agent TLS fingerprint mismatch: {actual}")
            conn.request("POST", path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise RuntimeError(f"Iran Agent /v1/usage HTTP {resp.status}: {raw}")
            return json.loads(raw) if raw else {"ok": True}
        finally:
            conn.close()


class LogTailer:
    """Tracks file inode + byte offset safely across logrotate rotations."""

    def __init__(self, log_path: str, offset_file: str) -> None:
        self.log_path = Path(log_path)
        self.offset_file = Path(offset_file)
        self.inode = 0
        self.offset = 0
        self._load_state()

    def _load_state(self) -> None:
        if not self.offset_file.is_file():
            return
        try:
            data = json.loads(self.offset_file.read_text(encoding="utf-8"))
            self.inode = int(data.get("inode", 0))
            self.offset = int(data.get("offset", 0))
        except Exception:
            self.inode = 0
            self.offset = 0

    def _save_state(self) -> None:
        self.offset_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.offset_file.with_name(f".{self.offset_file.name}.tmp")
        tmp.write_text(json.dumps({"inode": self.inode, "offset": self.offset}), encoding="utf-8")
        os.replace(tmp, self.offset_file)

    def read_new_usage(self) -> dict[str, int]:
        if not self.log_path.is_file():
            return {}
        st = self.log_path.stat()
        cur_inode = int(getattr(st, "st_ino", 0))
        if cur_inode != self.inode or st.st_size < self.offset:
            self.inode = cur_inode
            self.offset = 0

        if st.st_size == self.offset:
            return {}

        with self.log_path.open("rb") as fh:
            fh.seek(self.offset)
            chunk = fh.read()
        last_nl = chunk.rfind(b"\n")
        if last_nl < 0:
            return {}
        complete = chunk[: last_nl + 1]
        self.offset += len(complete)
        self._save_state()

        lines = complete.decode("utf-8", errors="replace").splitlines()
        return parse_usage_lines(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="SNI Proxy Nginx Usage Meter Agent")
    parser.add_argument("--config", default=None, help="Path to config.env")
    parser.add_argument("--log-level", default="INFO", help="Logging level")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        cfg = SniAgentConfig.load(args.config)
    except Exception as exc:
        LOG.error("Configuration error: %s", exc)
        return 2

    tailer = LogTailer(cfg.nginx_usage_log, cfg.state_offset_file)
    client = PinnedIranUsageClient(cfg.iran_agent_url, cfg.api_secret, cfg.iran_tls_fingerprint)
    stop_event = threading.Event()
    pending: dict[str, int] = {}

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except Exception:
            pass

    LOG.info("SNI usage agent tailing %s -> %s", cfg.nginx_usage_log, cfg.iran_agent_url)
    warned_missing_log = False
    while not stop_event.wait(cfg.flush_interval_seconds):
        if not Path(cfg.nginx_usage_log).is_file() and not warned_missing_log:
            LOG.info(
                "[E_LOG_MISSING] Waiting for %s (created on first proxied game connection).",
                cfg.nginx_usage_log,
            )
            warned_missing_log = True
        try:
            fresh = tailer.read_new_usage()
            if fresh:
                warned_missing_log = False
            for ip_s, val in fresh.items():
                pending[ip_s] = pending.get(ip_s, 0) + val
            if pending:
                client.post_usage(pending)
                pending.clear()
        except Exception as exc:
            low = str(exc).lower()
            if "fingerprint" in low:
                code = "E_TLS_PIN_MISMATCH"
            elif "http 401" in low or "unauthorized" in low:
                code = "E_HMAC_MISMATCH"
            elif "http 403" in low or "peer_not_allowed" in low:
                code = "E_PEER_BLOCKED"
            else:
                code = "E_IRAN_UNREACHABLE"
            LOG.warning("[%s] Usage flush deferred: %s", code, exc)

    return 0


if __name__ == "__main__":
    sys.exit(main())
