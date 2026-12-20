#!/usr/bin/env python3
"""End-to-end automated tests for GamingDns (Iran Agent, Foreign API, SNI Meter, Config Renderer)."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT_DIR.parent
sys.path.insert(0, str(ROOT_DIR / "iran-agent"))
sys.path.insert(0, str(ROOT_DIR / "foreign-api"))
sys.path.insert(0, str(ROOT_DIR / "sni-agent"))
sys.path.insert(0, str(ROOT_DIR / "shared"))

import diagnostics  # noqa: E402
import foreign_dns_api  # noqa: E402
import iran_dns_agent  # noqa: E402
import render_dns_configs  # noqa: E402
import sni_usage_agent  # noqa: E402


def find_openssl_bin() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    git_bin = shutil.which("git")
    if git_bin:
        candidate = Path(git_bin).resolve().parents[1] / "usr" / "bin" / "openssl.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def http_json(
    method: str,
    url: str,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = None
    req_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return exc.code, (json.loads(raw) if raw else {})


def create_mock_xui_db(db_path: Path) -> int:
    now_ms = int(time.time() * 1000)
    future_ms = now_ms + 30 * 86400 * 1000
    past_ms = now_ms - 86400 * 1000
    gb = 1024 * 1024 * 1024

    settings = {
        "clients": [
            {
                "id": "u1",
                "email": "active1@test",
                "enable": True,
                "expiryTime": future_ms,
                "totalGB": 50 * gb,
                "subId": "sub-active-1",
            },
            {
                "id": "u2",
                "email": "onhold2@test",
                "enable": True,
                "expiryTime": -2592000000,
                "totalGB": 20 * gb,
                "subId": "sub-onhold-2",
            },
            {
                "id": "u3",
                "email": "expired3@test",
                "enable": True,
                "expiryTime": past_ms,
                "totalGB": 30 * gb,
                "subId": "sub-expired-3",
            },
            {
                "id": "u4",
                "email": "depleted4@test",
                "enable": True,
                "expiryTime": future_ms,
                "totalGB": 10 * gb,
                "subId": "sub-depleted-4",
            },
            {
                "id": "u5",
                "email": "disabled5@test",
                "enable": False,
                "expiryTime": future_ms,
                "totalGB": 10 * gb,
                "subId": "sub-disabled-5",
            },
        ]
    }

    with contextlib.closing(sqlite3.connect(str(db_path))) as conn, conn:
        conn.execute(
            """
            CREATE TABLE inbounds (
                id INTEGER PRIMARY KEY,
                enable INTEGER NOT NULL,
                settings TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE TABLE client_traffics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                inbound_id INTEGER NOT NULL,
                enable INTEGER NOT NULL,
                email TEXT NOT NULL UNIQUE,
                up INTEGER NOT NULL,
                down INTEGER NOT NULL,
                expiry_time INTEGER NOT NULL,
                total INTEGER NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO inbounds (id, enable, settings) VALUES (?, ?, ?);",
            (1, 1, json.dumps(settings)),
        )
        conn.executemany(
            """
            INSERT INTO client_traffics (inbound_id, enable, email, up, down, expiry_time, total)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            [
                (1, 1, "active1@test", 2 * gb, 8 * gb, future_ms, 50 * gb),
                (1, 1, "onhold2@test", 0, 0, -2592000000, 20 * gb),
                (1, 1, "expired3@test", 1 * gb, 1 * gb, past_ms, 30 * gb),
                (1, 1, "depleted4@test", 3 * gb, 7 * gb, future_ms, 10 * gb),
                (1, 0, "disabled5@test", 0, 0, future_ms, 10 * gb),
            ],
        )
    return future_ms


def start_mock_dns_server(
    game_ip: str,
    direct_ip: str,
    servfail_domains: set[str] | None = None,
) -> tuple[socket.socket, int, threading.Event]:
    """Minimal RFC 1035 UDP DNS responder returning game_ip for ea.com, SERVFAIL for listed domains, and direct_ip otherwise."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop_ev = threading.Event()
    fail_set = {d.lower() for d in (servfail_domains or set())}

    def _parse_qname(pkt: bytes, offset: int) -> tuple[str, int]:
        labels: list[str] = []
        while offset < len(pkt):
            ln = pkt[offset]
            offset += 1
            if ln == 0:
                break
            labels.append(pkt[offset : offset + ln].decode("ascii", errors="ignore"))
            offset += ln
        return ".".join(labels).lower(), offset

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = data[:2]
            qname, q_end = _parse_qname(data, 12)
            question = data[12 : q_end + 4]
            if qname in fail_set:
                header = txid + struct.pack("!HHHHH", 0x8182, 1, 0, 0, 0)
                sock.sendto(header + question, addr)
                continue
            target_ip = game_ip if qname == "ea.com" else direct_ip
            header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(target_ip)
            sock.sendto(header + question + answer, addr)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return sock, port, stop_ev


def start_mock_tls_server(cert_file: str, key_file: str) -> tuple[socket.socket, int, threading.Event]:
    """Minimal local TLS server for SNI proxy handshake testing."""
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(8)
    srv_sock.settimeout(0.2)
    port = srv_sock.getsockname()[1]
    stop_ev = threading.Event()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls_c:
                    tls_c.settimeout(0.5)
            except Exception:
                try:
                    conn.close()
                except OSError:
                    pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv_sock, port, stop_ev


def test_config_renderer(tmp: Path) -> None:
    domains_file = ROOT_DIR / "shared" / "gaming_domains.txt"
    redirected, direct = render_dns_configs.load_domains(domains_file)
    assert "ea.com" in redirected and "riotgames.com" in redirected and "supercell.com" in redirected
    assert "dl.playstation.net" in direct and "steamcontent.com" in direct

    unbound_txt = render_dns_configs.render_unbound_config(redirected, direct, "93.184.216.34", enable_dot=True)
    assert 'local-zone: "dl.playstation.net." transparent' in unbound_txt
    assert 'local-zone: "ea.com." redirect' in unbound_txt
    assert "forward-tls-upstream: yes" in unbound_txt

    unbound_custom = render_dns_configs.render_unbound_config(
        redirected,
        direct,
        "93.184.216.34",
        enable_dot=False,
        forward_addrs=["208.67.222.222@443", "208.67.220.220@5353"],
    )
    assert "forward-tls-upstream: yes" not in unbound_custom
    assert "forward-addr: 208.67.222.222@443" in unbound_custom
    assert "forward-addr: 208.67.220.220@5353" in unbound_custom

    for bad_addr in ("1.1.1.1\ninclude: /etc/evil", "999.1.1.1", "1.1.1.1@70000", "1.1.1.1@853#bad host"):
        failed = False
        try:
            render_dns_configs.validate_forward_addr(bad_addr)
        except ValueError:
            failed = True
        assert failed, f"Expected validate_forward_addr to reject {bad_addr!r}"

    map_txt = render_dns_configs.render_nginx_map(redirected, direct)
    assert '.ea.com $ssl_preread_server_name;' in map_txt
    assert 'dl.playstation.net "";' in map_txt

    html_src = (REPO_ROOT / "index.html").read_text(encoding="utf-8")
    disabled_html = render_dns_configs.transform_sub_html(html_src, enable=False)
    assert "enabled: false" in disabled_html
    assert 'id="gamingDnsCard" aria-label="Gaming DNS" style="display:none !important;"' in disabled_html
    reenabled_html = render_dns_configs.transform_sub_html(disabled_html, enable=True, api_port="8787")
    assert "enabled: true" in reenabled_html and "apiPort: '8787'" in reenabled_html


def run_tests() -> None:
    secret = "test_shared_hmac_secret_0123456789abcdef"

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        tmp = Path(tmpdir)
        test_config_renderer(tmp)

        xui_db = tmp / "x-ui.db"
        agent_db = tmp / "agent-state.db"
        unbound_dir = tmp / "unbound.conf.d"
        unbound_dir.mkdir()
        (unbound_dir / "gaming-dns.conf").write_text(
            "\n".join(
                [
                    "server:",
                    '  local-data: "ea.com. A 93.184.216.34"',
                    '  local-zone: "riotgames.com." redirect',
                    "forward-zone:",
                    '  name: "."',
                    "  forward-addr: 8.8.8.8",
                    "  forward-addr: 1.1.1.1",
                ]
            ),
            encoding="utf-8",
        )
        future_ms = create_mock_xui_db(xui_db)

        detected_targets = iran_dns_agent.detect_unbound_target_ipv4s(str(unbound_dir))
        assert detected_targets == {"93.184.216.34"}, detected_targets

        # Generate self-signed cert via openssl for TLS + SHA-256 pinning tests
        openssl_bin = find_openssl_bin()
        cert_file = tmp / "agent.crt"
        key_file = tmp / "agent.key"
        tls_fp = ""
        if openssl_bin:
            subprocess.run(
                [
                    openssl_bin,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-keyout",
                    str(key_file),
                    "-out",
                    str(cert_file),
                    "-subj",
                    "/CN=127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            der = ssl.PEM_cert_to_DER_cert(cert_file.read_text(encoding="utf-8"))
            tls_fp = hashlib.sha256(der).hexdigest()

        mock_dns_sock, mock_dns_port, dns_stop = start_mock_dns_server("127.0.0.1", "142.250.180.14")
        mock_tls_sock = None
        mock_tls_port = 443
        tls_stop = None
        if openssl_bin:
            mock_tls_sock, mock_tls_port, tls_stop = start_mock_tls_server(str(cert_file), str(key_file))

        iran_cfg = iran_dns_agent.AgentConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            api_secret=secret,
            allowed_foreign_ips=frozenset(),
            ipset_name="dns_users",
            db_path=str(agent_db),
            max_ips_per_sub=2,
            persist_ipset_file="",
            dry_run_ipset=True,
            blocked_ips=frozenset(detected_targets | {"93.184.216.35"}),
            ssl_cert_file=str(cert_file) if openssl_bin else "",
            ssl_key_file=str(key_file) if openssl_bin else "",
            dns_quota_bytes=1000,
            sni_proxy_ip="127.0.0.1" if openssl_bin else "",
            dns_test_host="127.0.0.1",
            dns_test_port=mock_dns_port,
            sni_test_port=mock_tls_port,
        )
        iran_srv = iran_dns_agent.create_server(iran_cfg)
        iran_port = iran_srv.server_address[1]
        scheme = "https" if openssl_bin else "http"
        iran_url = f"{scheme}://127.0.0.1:{iran_port}"
        iran_thread = threading.Thread(target=iran_srv.serve_forever, daemon=True)
        iran_thread.start()

        foreign_cfg = foreign_dns_api.ForeignConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            ssl_cert_file="",
            ssl_key_file="",
            xui_db_path=str(xui_db),
            iran_agent_url=iran_url,
            api_secret=secret,
            dns_primary_ip="93.184.216.35",
            dns_secondary_ip="",
            max_ips_per_sub=2,
            trust_proxy_headers=True,
            known_vpn_ips=frozenset(),
            cors_allow_origin="*",
            sync_interval_seconds=0,
            rate_limit_per_min=100,
            iran_tls_fingerprint=tls_fp,
        )
        foreign_srv, revoker = foreign_dns_api.create_server(foreign_cfg)
        foreign_port = foreign_srv.server_address[1]
        foreign_url = f"http://127.0.0.1:{foreign_port}"
        foreign_thread = threading.Thread(target=foreign_srv.serve_forever, daemon=True)
        foreign_thread.start()

        try:
            # 1. Health endpoint + TLS pinning verification + strict read-only x-ui.db guard
            code, body = http_json("GET", f"{foreign_url}/api/dns/health")
            assert code == 200 and body["ok"] and body["xui_db"] and body["iran_agent"], (code, body)
            with contextlib.closing(foreign_srv.checker._connect_ro()) as ro_conn:
                ro_blocked = False
                try:
                    ro_conn.execute("CREATE TABLE should_fail (id INTEGER);")
                except sqlite3.OperationalError:
                    ro_blocked = True
                assert ro_blocked, "Expected x-ui.db connection to reject writes"

            if openssl_bin:
                bad_pin_client = foreign_dns_api.IranAgentClient(iran_url, secret, tls_fingerprint="0" * 64)
                pin_failed = False
                try:
                    bad_pin_client.health()
                except foreign_dns_api.IranAgentError:
                    pin_failed = True
                assert pin_failed, "Expected TLS fingerprint mismatch to raise IranAgentError"

            # 2. Unsigned & tampered HMAC requests to Iran Agent must fail (401)
            unauth_client = foreign_dns_api.IranAgentClient(iran_url, "wrong_secret_0123456789", tls_fingerprint=tls_fp)
            got_401 = False
            try:
                unauth_client.list_subs()
            except foreign_dns_api.IranAgentError as exc:
                got_401 = exc.status == 401
            assert got_401, "Expected 401 for bad HMAC signature"

            # 3. Register up to MAX_IPS_PER_SUB=2 via X-Real-IP and verify 3rd evicts oldest
            for ip in ("5.120.10.1", "5.120.10.2"):
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": "sub-active-1"},
                    headers={"X-Real-IP": ip},
                )
                assert code == 200 and body["ok"], (code, body)
            assert iran_srv.store.ipset.dry_run_ips == {"5.120.10.1", "5.120.10.2"}

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and body["evicted_ips"] == ["5.120.10.1"], (code, body)
            assert iran_srv.store.ipset.dry_run_ips == {"5.120.10.2", "5.120.10.3"}

            # 4. On-hold subscription & shared IP ref-counting
            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-onhold-2"},
                headers={"X-Real-IP": "5.120.10.2"},
            )
            assert code == 200 and body["ok"], (code, body)

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/remove",
                {"sub_id": "sub-active-1", "ip": "5.120.10.2"},
            )
            assert code == 200 and "5.120.10.2" in iran_srv.store.ipset.dry_run_ips, (code, body)

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/remove",
                {"sub_id": "sub-onhold-2", "ip": "5.120.10.2"},
            )
            assert code == 200 and "5.120.10.2" not in iran_srv.store.ipset.dry_run_ips, (code, body)

            # 5. Private IPs and dynamically synced server/SNI-proxy IPs rejected with 400
            for bad_ip in ("192.168.1.1", "127.0.0.1", "93.184.216.34", "93.184.216.35"):
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": "sub-active-1", "ip": bad_ip},
                    headers={"X-Real-IP": bad_ip} if bad_ip in ("93.184.216.34", "93.184.216.35") else None,
                )
                assert code == 400, f"Expected 400 for bad_ip={bad_ip}, got {code} {body}"
                if bad_ip in ("93.184.216.34", "93.184.216.35"):
                    assert body.get("error") == "vpn_ip_rejected", body

            # 6. Inactive & unknown subscriptions rejected (403 / 404)
            for inactive_sub, expected_code in (
                ("sub-expired-3", 403),
                ("sub-depleted-4", 403),
                ("sub-disabled-5", 403),
                ("sub-unknown", 404),
            ):
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": inactive_sub},
                    headers={"X-Real-IP": "5.120.10.99"},
                )
                assert code == expected_code, f"Expected {expected_code} for {inactive_sub}, got {code} {body}"

            # 7. Live 4-stage /api/dns/test
            if openssl_bin:
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/test",
                    {"sub_id": "sub-active-1"},
                    headers={"X-Real-IP": "5.120.10.3"},
                )
                assert code == 200 and body["overall_ok"] is True, (code, body)
                for stg in ("sub_check", "ipset_check", "dns_split_check", "sni_proxy_check"):
                    assert body["checks"][stg]["ok"] is True, (stg, body["checks"][stg])
                split_chk = body["checks"]["dns_split_check"]
                assert split_chk["game_rcode"] == "NOERROR", split_chk
                assert split_chk["direct_rcode"] == "NOERROR", split_chk
                assert split_chk["signed_ok"] is True, split_chk

            # 7b. Verify RCODE reporting & forged empty DS detection
            sf_sock, sf_port, sf_stop = start_mock_dns_server("127.0.0.1", "142.250.180.14", servfail_domains={"google.com"})
            try:
                sf_detail = iran_dns_agent.udp_dns_query_detail("127.0.0.1", sf_port, "google.com")
                assert sf_detail["rcode"] == 2 and sf_detail["rcode_name"] == "SERVFAIL" and sf_detail["ips"] == [], sf_detail
                old_dns_port = iran_srv.store.cfg.dns_test_port
                iran_srv.store.cfg = iran_dns_agent.AgentConfig(**{**iran_srv.store.cfg.__dict__, "dns_test_port": sf_port})
                try:
                    code, sf_body = http_json(
                        "POST",
                        f"{foreign_url}/api/dns/test",
                        {"sub_id": "sub-active-1"},
                        headers={"X-Real-IP": "5.120.10.3"},
                    )
                    assert code == 200 and sf_body["overall_ok"] is False, (code, sf_body)
                    sc = sf_body["checks"]["dns_split_check"]
                    assert sc["ok"] is False and sc["direct_rcode"] == "SERVFAIL" and sc["signed_ok"] is True, sc
                    assert sc["direct_intercepted"] is True and "SERVFAIL" in sc["detail_en"], sc
                finally:
                    iran_srv.store.cfg = iran_dns_agent.AgentConfig(**{**iran_srv.store.cfg.__dict__, "dns_test_port": old_dns_port})
            finally:
                sf_stop.set()
                sf_sock.close()

            assert iran_dns_agent.is_forged_empty_ds(
                {"txid_ok": True, "rcode": 0, "ancount": 0, "nscount": 0, "has_opt": False, "ad": True}
            ) is True
            assert iran_dns_agent.is_forged_empty_ds(
                {"txid_ok": True, "rcode": 0, "ancount": 0, "nscount": 2, "has_opt": True, "ad": True}
            ) is False

            # 7c. Advanced diagnostics: port conflicts, missing/corrupt x-ui.db, DNS health matrix, redaction
            sample_ss = "\n".join(
                [
                    "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
                    'tcp   LISTEN 0      4096   *:443              *:*               users:(("xray",pid=412,fd=7))',
                    'udp   UNCONN 0      0      0.0.0.0:53         0.0.0.0:*         users:(("named",pid=88,fd=3))',
                ]
            )
            sni_conflicts = diagnostics.check_port_conflicts(sample_ss, diagnostics.ROLE_PORT_SPECS["sni"])
            assert len(sni_conflicts) == 1 and sni_conflicts[0]["code"] == "E_PORT_CONFLICT", sni_conflicts
            assert sni_conflicts[0]["process"] == "xray" and sni_conflicts[0]["pid"] == 412, sni_conflicts

            iran_conflicts = diagnostics.check_port_conflicts(sample_ss, diagnostics.ROLE_PORT_SPECS["iran"])
            assert len(iran_conflicts) == 1 and iran_conflicts[0]["process"] == "named", iran_conflicts

            ok_ss = "\n".join(
                [
                    'tcp LISTEN 0 4096 *:443 *:* users:(("nginx",pid=123,fd=6))',
                    'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("dnsdist",pid=124,fd=7))',
                ]
            )
            assert diagnostics.check_port_conflicts(ok_ss, diagnostics.ROLE_PORT_SPECS["sni"]) == []
            assert diagnostics.check_port_conflicts(ok_ss, diagnostics.ROLE_PORT_SPECS["iran"]) == []

            missing_xui = diagnostics.diagnose_xui_readonly(str(tmp / "does-not-exist.db"))
            assert missing_xui["ok"] is False and missing_xui["code"] == "E_XUI_MISSING", missing_xui
            corrupt_db = tmp / "corrupt.db"
            corrupt_db.write_text("not sqlite", encoding="utf-8")
            corrupt_xui = diagnostics.diagnose_xui_readonly(str(corrupt_db))
            assert corrupt_xui["ok"] is False and corrupt_xui["code"] == "E_XUI_DB_CORRUPT", corrupt_xui
            ok_xui = diagnostics.diagnose_xui_readonly(str(xui_db))
            assert ok_xui["ok"] is True and ok_xui["code"] == "OK", ok_xui

            d_ok = diagnostics.diagnose_dns_health("127.0.0.1", mock_dns_port, sni_ip="127.0.0.1")
            assert d_ok["ok"] is True and d_ok["fully_clean"] is True and d_ok["issues"] == [], d_ok

            sf2_sock, sf2_port, sf2_stop = start_mock_dns_server("127.0.0.1", "142.250.180.14", servfail_domains={"google.com"})
            try:
                d_int = diagnostics.diagnose_dns_health("127.0.0.1", sf2_port, sni_ip="127.0.0.1")
                assert d_int["ok"] is True and d_int["fully_clean"] is False, d_int
                assert any(i["code"] == "E_DNS_INTERCEPT" for i in d_int["issues"]), d_int
            finally:
                sf2_stop.set()
                sf2_sock.close()

            assert diagnostics.classify_iran_error("TLS fingerprint mismatch")[0] == "E_TLS_PIN_MISMATCH"
            assert diagnostics.classify_iran_error("unauthorized", status=401)[0] == "E_HMAC_MISMATCH"
            assert diagnostics.classify_iran_error("peer_not_allowed", status=403)[0] == "E_PEER_BLOCKED"
            assert diagnostics.classify_iran_error("timed out")[0] == "E_IRAN_UNREACHABLE"

            redacted = diagnostics.redact_secrets('bash install.sh --setup-foreign "eyJ1IjoiYWJjZGVmZ2hpamtsbW5vcCJ9" API_SECRET=0123456789abcdef')
            assert "eyJ1Ijoi" not in redacted and "0123456789abcdef" not in redacted and "<REDACTED>" in redacted, redacted

            # 8. SNI usage log parsing + 10GB quota enforcement + renewal cycle reset
            usage_parsed = sni_usage_agent.parse_usage_lines(
                ["5.120.10.3 300 200 200\n", "127.0.0.1 9999 0 200\n", "bad line\n"]
            )
            assert usage_parsed == {"5.120.10.3": 500}, usage_parsed

            sni_client = sni_usage_agent.PinnedIranUsageClient(iran_url, secret, tls_fingerprint=tls_fp)
            u_res = sni_client.post_usage(usage_parsed)
            assert u_res["ok"] and u_res["evicted_subs"] == [], u_res

            code, body = http_json(
                "GET",
                f"{foreign_url}/api/dns/status?sub_id=sub-active-1",
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert (
                code == 200
                and body["dns_used_bytes"] == 500
                and body["dns_quota_bytes"] == 1000
                and body["dns_quota_exceeded"] is False
            ), (code, body)

            # Cross quota (500 + 500 >= 1000) -> auto-evict from ipset & reject re-register with 403
            u_res = sni_client.post_usage({"5.120.10.3": 500})
            assert "sub-active-1" in u_res["evicted_subs"]
            assert "5.120.10.3" not in iran_srv.store.ipset.dry_run_ips

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 403 and body.get("error") == "dns_quota_exceeded", (code, body)

            # Advance expiry_time in x-ui.db (renewal) -> quota resets to 0
            renewed_ms = future_ms + 30 * 86400 * 1000
            with contextlib.closing(sqlite3.connect(str(xui_db))) as conn, conn:
                conn.execute("UPDATE client_traffics SET expiry_time = ? WHERE email = ?;", (renewed_ms, "active1@test"))

            code, body = http_json(
                "GET",
                f"{foreign_url}/api/dns/status?sub_id=sub-active-1",
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and body["dns_used_bytes"] == 0 and body["dns_quota_exceeded"] is False, (code, body)

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and "5.120.10.3" in iran_srv.store.ipset.dry_run_ips, (code, body)

            # 9. Admin disable/enable state toggle
            admin_client = foreign_dns_api.IranAgentClient(iran_url, secret, tls_fingerprint=tls_fp)
            admin_client._request("POST", "/v1/admin/state", {"enabled": False})
            assert len(iran_srv.store.ipset.dry_run_ips) == 0
            code, _ = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.4"},
            )
            assert code == 403
            admin_client._request("POST", "/v1/admin/state", {"enabled": True})
            assert "5.120.10.3" in iran_srv.store.ipset.dry_run_ips

            # 10. Expire sub-active-1 in x-ui.db and verify revocation sweep removes its IP
            past_ms = int((time.time() - 60) * 1000)
            with contextlib.closing(sqlite3.connect(str(xui_db))) as conn, conn:
                conn.execute("UPDATE client_traffics SET expiry_time = ? WHERE email = ?;", (past_ms, "active1@test"))
            sweep = revoker.run_once()
            assert sweep["revoked"] >= 1, sweep
            assert "5.120.10.3" not in iran_srv.store.ipset.dry_run_ips

            print("ALL E2E TESTS PASSED")
        finally:
            dns_stop.set()
            mock_dns_sock.close()
            if tls_stop is not None:
                tls_stop.set()
            if mock_tls_sock is not None:
                mock_tls_sock.close()
            foreign_srv.shutdown()
            foreign_srv.server_close()
            iran_srv.shutdown()
            iran_srv.server_close()
            iran_srv.store.close()


if __name__ == "__main__":
    run_tests()
