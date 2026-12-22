#!/usr/bin/env python3
"""SNI Proxy Usage Meter & ipset Sync Agent.

Tails Nginx stream usage logs (`$remote_addr $bytes_sent $bytes_received ...`),
persists pending byte deltas atomically across crashes/restarts until acknowledged
by the Iran DNS Agent over TLS-pinned HMAC-SHA256, and keeps the kernel `sni_users`
ipset synchronized so unregistered IPs are silently DROPped at TCP 443.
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
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOG = logging.getLogger("sni_usage_agent")
DEFAULT_CONFIG_FILE = "/etc/gaming-dns-sni/config.env"
IPSET_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,31}$")
EXPLICIT_NON_PUBLIC_V4_NETS = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def is_public_ipv4(addr: ipaddress.IPv4Address) -> bool:
    if not (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    ):
        return False
    return not any(addr in net for net in EXPLICIT_NON_PUBLIC_V4_NETS)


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


def _parse_bool(raw: str, default: bool = False) -> bool:
    val = (raw or "").strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class SniAgentConfig:
    iran_agent_url: str
    api_secret: str
    iran_tls_fingerprint: str
    nginx_usage_log: str
    state_offset_file: str
    flush_interval_seconds: int
    enforce_sni_ipset: bool = False
    sni_ipset_name: str = "sni_users"
    sni_ipset_timeout_seconds: int = 86400
    sync_interval_seconds: int = 5
    dry_run_ipset: bool = False
    persist_ipset_file: str = "/etc/iptables/ipsets"
    allow_insecure_iran_tls: bool = False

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

        tls_fp = get("IRAN_TLS_FINGERPRINT", "").strip().lower().replace(":", "")
        allow_insecure = _parse_bool(get("ALLOW_INSECURE_IRAN_TLS", "0"), False)
        if iran_url.lower().startswith("https://") and not tls_fp and not allow_insecure:
            raise ValueError(
                "IRAN_TLS_FINGERPRINT is required for HTTPS IRAN_AGENT_URL "
                "(re-pair with step [1] or set ALLOW_INSECURE_IRAN_TLS=1 only for debugging)"
            )

        ipset_name = get("SNI_IPSET_NAME", "sni_users").strip() or "sni_users"
        if not IPSET_NAME_RE.fullmatch(ipset_name):
            raise ValueError(f"Invalid SNI_IPSET_NAME: {ipset_name!r}")

        ttl_sec = max(300, min(604800, int(get("SNI_IPSET_TIMEOUT_SECONDS", "86400"))))

        return cls(
            iran_agent_url=iran_url,
            api_secret=secret,
            iran_tls_fingerprint=tls_fp,
            nginx_usage_log=get("NGINX_USAGE_LOG", "/var/log/nginx/sni-usage.log").strip(),
            state_offset_file=get("STATE_OFFSET_FILE", "/var/lib/gaming-dns-sni/offset.json").strip(),
            flush_interval_seconds=max(5, int(get("FLUSH_INTERVAL_SECONDS", "20"))),
            enforce_sni_ipset=_parse_bool(get("ENFORCE_SNI_IPSET", "0"), False),
            sni_ipset_name=ipset_name,
            sni_ipset_timeout_seconds=ttl_sec,
            sync_interval_seconds=max(2, min(60, int(get("SYNC_INTERVAL_SECONDS", "5")))),
            dry_run_ipset=_parse_bool(get("DRY_RUN_IPSET", "0"), False),
            persist_ipset_file=get("PERSIST_IPSET_FILE", "/etc/iptables/ipsets").strip(),
            allow_insecure_iran_tls=allow_insecure,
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
            if not is_public_ipv4(addr):
                continue
            sent = int(sent_raw)
            recv = int(recv_raw)
            if sent < 0 or recv < 0:
                continue
            delta = sent + recv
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
    nonce: str = "",
) -> str:
    body_text = body_bytes.decode("utf-8")
    if nonce:
        canonical = f"{timestamp}.{nonce}.{method.upper()}.{path_with_query}.{body_text}"
    else:
        canonical = f"{timestamp}.{method.upper()}.{path_with_query}.{body_text}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class PinnedIranUsageClient:
    def __init__(
        self,
        base_url: str,
        api_secret: str,
        tls_fingerprint: str = "",
        timeout: float = 8.0,
        allow_insecure_tls: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_secret = api_secret
        self.tls_fingerprint = tls_fingerprint.lower().replace(":", "").strip()
        self.timeout = timeout
        self.allow_insecure_tls = allow_insecure_tls

    def _request(self, method: str, path_with_query: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body_bytes = b""
        headers: dict[str, str] = {}
        if payload is not None:
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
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

        if parsed.scheme == "https":
            if not self.tls_fingerprint and not self.allow_insecure_tls:
                raise ssl.SSLError("Refusing HTTPS connection without IRAN_TLS_FINGERPRINT pinning")
            ctx = ssl._create_unverified_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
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
            conn.request(
                method.upper(),
                path_with_query,
                body=body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None,
                headers=headers,
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise RuntimeError(f"Iran Agent {path_with_query} HTTP {resp.status}: {raw}")
            return json.loads(raw) if raw else {"ok": True}
        finally:
            conn.close()

    def post_usage(self, usage_map: dict[str, int]) -> dict[str, Any]:
        return self._request("POST", "/v1/usage", {"usage": usage_map})

    def get_allowed_ips(self, since_version: int = -1) -> dict[str, Any]:
        path = f"/v1/allowed-ips?since={int(since_version)}" if since_version >= 0 else "/v1/allowed-ips"
        return self._request("GET", path)


class SniIpsetController:
    """Atomically synchronizes authorized customer IPv4s into the SNI kernel ipset."""

    def __init__(
        self,
        set_name: str = "sni_users",
        timeout_seconds: int = 86400,
        persist_file: str = "/etc/iptables/ipsets",
        dry_run: bool = False,
    ) -> None:
        if not IPSET_NAME_RE.fullmatch(set_name):
            raise ValueError(f"Invalid ipset name: {set_name!r}")
        self.set_name = set_name
        self.timeout_seconds = max(300, min(604800, int(timeout_seconds)))
        self.persist_file = persist_file
        self.dry_run = dry_run
        self._ipset_bin = shutil.which("ipset") or "/usr/sbin/ipset"
        self._lock = threading.Lock()
        self._has_timeout = True
        self.dry_run_ips: set[str] = set()

    def _run(self, args: list[str], input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self._ipset_bin, *args],
            shell=False,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def ensure_set(self) -> None:
        with self._lock:
            if self.dry_run:
                return
            self._ensure_set_locked()

    def _ensure_set_locked(self) -> None:
        chk = self._run(["list", "-t", self.set_name])
        if chk.returncode == 0:
            self._has_timeout = "timeout" in (chk.stdout or "").lower()
            return
        proc = self._run(["create", self.set_name, "hash:ip", "timeout", str(self.timeout_seconds), "-exist"])
        if proc.returncode != 0:
            # Fallback if kernel/ipset rejects timeout flag.
            proc2 = self._run(["create", self.set_name, "hash:ip", "-exist"])
            if proc2.returncode != 0:
                raise RuntimeError(f"ipset create {self.set_name} failed: {proc2.stderr.strip()}")
            self._has_timeout = False
        else:
            self._has_timeout = True

    def sync_allowed_ips(self, ips: list[str]) -> int:
        valid_ips: set[str] = set()
        for raw in ips:
            try:
                addr = ipaddress.IPv4Address(str(raw).strip())
                if is_public_ipv4(addr):
                    valid_ips.add(str(addr))
            except ValueError:
                continue

        with self._lock:
            if self.dry_run:
                self.dry_run_ips = set(valid_ips)
                return len(valid_ips)

            self._ensure_set_locked()
            # Swap atomically via temp set so sni_users is never momentarily empty.
            tmp_name = f"{self.set_name[:25]}_tmp"
            create_header = (
                f"create {tmp_name} hash:ip timeout {self.timeout_seconds} -exist\n"
                if self._has_timeout
                else f"create {tmp_name} hash:ip -exist\n"
            )
            lines = [
                create_header,
                f"flush {tmp_name}\n",
            ]
            for ip in sorted(valid_ips):
                if self._has_timeout:
                    lines.append(f"add {tmp_name} {ip} timeout {self.timeout_seconds} -exist\n")
                else:
                    lines.append(f"add {tmp_name} {ip} -exist\n")

            restore_proc = self._run(["restore"], input_text="".join(lines))
            if restore_proc.returncode != 0:
                raise RuntimeError(f"ipset restore {tmp_name} failed: {restore_proc.stderr.strip()}")
            swap_proc = self._run(["swap", tmp_name, self.set_name])
            if swap_proc.returncode != 0:
                self._run(["destroy", tmp_name])
                raise RuntimeError(f"ipset swap failed: {swap_proc.stderr.strip()}")
            self._run(["destroy", tmp_name])
            self._persist_locked()
            return len(valid_ips)

    def _persist_locked(self) -> None:
        if self.dry_run or not self.persist_file:
            return
        target = Path(self.persist_file)
        if not target.parent.is_dir():
            return
        try:
            proc = self._run(["save"])
            if proc.returncode != 0:
                return
            tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}")
            tmp.write_text(proc.stdout, encoding="utf-8")
            os.replace(tmp, target)
        except Exception as exc:
            LOG.warning("Failed persisting sni ipset to %s: %s", self.persist_file, exc)


class LogTailer:
    """Tracks inode + byte offset + unacknowledged pending deltas atomically across crashes/rotations."""

    def __init__(self, log_path: str, offset_file: str) -> None:
        self.log_path = Path(log_path)
        self.offset_file = Path(offset_file)
        self.inode = 0
        self.offset = 0
        self.pending: dict[str, int] = {}
        self._load_state()

    def _load_state(self) -> None:
        if not self.offset_file.is_file():
            return
        try:
            data = json.loads(self.offset_file.read_text(encoding="utf-8"))
            self.inode = int(data.get("inode", 0))
            self.offset = int(data.get("offset", 0))
            raw_pending = data.get("pending") or {}
            if isinstance(raw_pending, dict):
                loaded: dict[str, int] = {}
                for k, v in raw_pending.items():
                    try:
                        addr = ipaddress.IPv4Address(str(k).strip())
                        delta = int(v)
                        if is_public_ipv4(addr) and delta > 0:
                            loaded[str(addr)] = delta
                    except (ValueError, TypeError):
                        continue
                self.pending = loaded
        except Exception:
            self.inode = 0
            self.offset = 0
            self.pending = {}

    def _save_state(self) -> None:
        self.offset_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.offset_file.with_name(f".{self.offset_file.name}.tmp")
        payload = {
            "inode": self.inode,
            "offset": self.offset,
            "pending": self.pending,
        }
        tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, self.offset_file)

    def read_new_usage(self) -> dict[str, int]:
        """Read new complete log lines, merge into durable pending map, and persist atomically."""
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
        lines = complete.decode("utf-8", errors="replace").splitlines()
        fresh = parse_usage_lines(lines)

        self.offset += len(complete)
        for ip_s, val in fresh.items():
            self.pending[ip_s] = self.pending.get(ip_s, 0) + val
        # Pending deltas are persisted alongside the advanced offset so crashes never lose usage.
        self._save_state()
        return fresh

    def clear_pending_and_save(self, sent_snapshot: dict[str, int]) -> None:
        """Subtract acknowledged bytes after successful upload and persist atomically."""
        for ip_s, sent_val in sent_snapshot.items():
            rem = self.pending.get(ip_s, 0) - sent_val
            if rem > 0:
                self.pending[ip_s] = rem
            else:
                self.pending.pop(ip_s, None)
        self._save_state()


def _classify_iran_exc(exc: Exception) -> str:
    low = str(exc).lower()
    if "fingerprint" in low:
        return "E_TLS_PIN_MISMATCH"
    if "http 401" in low or "unauthorized" in low:
        return "E_HMAC_MISMATCH"
    if "http 403" in low or "peer_not_allowed" in low:
        return "E_PEER_BLOCKED"
    return "E_IRAN_UNREACHABLE"


def main() -> int:
    parser = argparse.ArgumentParser(description="SNI Proxy Nginx Usage Meter & ipset Sync Agent")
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
    client = PinnedIranUsageClient(
        cfg.iran_agent_url,
        cfg.api_secret,
        cfg.iran_tls_fingerprint,
        allow_insecure_tls=cfg.allow_insecure_iran_tls,
    )
    ipset_ctrl: SniIpsetController | None = None
    if cfg.enforce_sni_ipset:
        ipset_ctrl = SniIpsetController(
            set_name=cfg.sni_ipset_name,
            timeout_seconds=cfg.sni_ipset_timeout_seconds,
            persist_file=cfg.persist_ipset_file,
            dry_run=cfg.dry_run_ipset,
        )
        try:
            ipset_ctrl.ensure_set()
        except Exception as exc:
            LOG.error("Failed ensuring SNI ipset %s: %s", cfg.sni_ipset_name, exc)
            return 2

    stop_event = threading.Event()
    last_ips_version = -1

    def _stop(_sig: int, _frame: Any) -> None:
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except Exception:
            pass

    def _sync_sni_ipset(force: bool = False) -> None:
        nonlocal last_ips_version
        if ipset_ctrl is None:
            return
        since = -1 if force else last_ips_version
        resp = client.get_allowed_ips(since_version=since)
        if not resp.get("ok"):
            return
        ver = int(resp.get("version", -1))
        if force or resp.get("changed", False):
            ips = resp.get("ips", [])
            if isinstance(ips, list):
                cnt = ipset_ctrl.sync_allowed_ips(ips)
                last_ips_version = ver
                LOG.info("Synced SNI ipset %s: %d allowed IPs (version=%d)", cfg.sni_ipset_name, cnt, ver)
        elif ver >= 0:
            last_ips_version = ver

    LOG.info(
        "SNI agent tailing %s -> %s (enforce_ipset=%s, sync=%ds, flush=%ds)",
        cfg.nginx_usage_log,
        cfg.iran_agent_url,
        cfg.enforce_sni_ipset,
        cfg.sync_interval_seconds,
        cfg.flush_interval_seconds,
    )

    # Initial immediate ipset sync on startup so active users connect right away.
    if ipset_ctrl is not None:
        try:
            _sync_sni_ipset(force=True)
        except Exception as exc:
            LOG.warning("[%s] Initial SNI ipset sync deferred: %s", _classify_iran_exc(exc), exc)

    warned_missing_log = False
    last_flush = time.monotonic() - cfg.flush_interval_seconds
    tick = min(cfg.sync_interval_seconds, cfg.flush_interval_seconds) if ipset_ctrl else cfg.flush_interval_seconds

    while not stop_event.wait(tick):
        if ipset_ctrl is not None:
            try:
                _sync_sni_ipset(force=False)
            except Exception as exc:
                LOG.warning("[%s] SNI ipset sync deferred: %s", _classify_iran_exc(exc), exc)

        now_mono = time.monotonic()
        if now_mono - last_flush < cfg.flush_interval_seconds:
            continue
        last_flush = now_mono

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
            if tailer.pending:
                snapshot = dict(tailer.pending)
                res = client.post_usage(snapshot)
                tailer.clear_pending_and_save(snapshot)
                if res.get("untracked_bytes"):
                    LOG.warning(
                        "SNI saw %s untracked bytes from IPs not registered in Iran agent.",
                        res.get("untracked_bytes"),
                    )
                if ipset_ctrl is not None and res.get("evicted_subs"):
                    _sync_sni_ipset(force=True)
        except Exception as exc:
            LOG.warning("[%s] Usage flush deferred: %s", _classify_iran_exc(exc), exc)

    return 0


if __name__ == "__main__":
    sys.exit(main())
