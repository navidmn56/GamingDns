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
    code, body, _ = http_json_full(method, url, payload=payload, headers=headers)
    return code, body


def http_json_full(
    method: str,
    url: str,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    data = None
    req_headers = dict(headers or {})
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (json.loads(raw) if raw else {}), resp_headers
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, (json.loads(raw) if raw else {}), resp_headers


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
            game_domains = {"ea.com"} | {dom.lower() for _, _, dom in iran_dns_agent.GAME_PROBE_TARGETS}
            target_ip = game_ip if qname in game_domains else direct_ip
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
    for must_game in (
        "steampowered.com",
        "csgo.com",
        "pubgmobile.com",
        "arenabreakout.com",
        "arenabreakoutinfinite.com",
        "playdeltaforce.com",
        "levelinfinite.com",
        "proximabeta.com",
        "igamecj.com",
        "marvelrivals.com",
        "standoff2.com",
        "garena.com",
        "minecraftservices.com",
        "easports.com",
        "mihoyo.com",
    ):
        assert must_game in redirected, f"Missing game domain: {must_game}"
    for must_direct in (
        "dl.playstation.net",
        "steamcontent.com",
        "fastly-download.epicgames.com",
        "cloudfront-download.epicgames.com",
        "blzddist1-a.akamaihd.net",
    ):
        assert must_direct in direct, f"Missing @direct CDN bypass: {must_direct}"

    doh_dnsdist = render_dns_configs.render_dnsdist_config(
        unbound_port=5353,
        doh_enabled=True,
        doh_domain="my-dns.example.net",
        doh_cert="/etc/dnsdist/certs/fullchain.pem",
        doh_key="/etc/dnsdist/certs/privkey.pem",
    )
    assert 'addDOHLocal("0.0.0.0:443", "/etc/dnsdist/certs/fullchain.pem", "/etc/dnsdist/certs/privkey.pem"' in doh_dnsdist
    assert 'minTLSVersion="tls1.2"' in doh_dnsdist
    assert "exactPathMatching=false" in doh_dnsdist
    assert "dq.remoteaddr:toString()" in doh_dnsdist
    assert "dq:getRemote()" not in doh_dnsdist
    assert r"\.test\." not in doh_dnsdist
    assert "%.test%.my%-dns%.example%.net%.?$" in doh_dnsdist
    assert "gamingAuthAndCanary" in doh_dnsdist and "recordCanary" in doh_dnsdist

    doh_dnsdist_proxy = render_dns_configs.render_dnsdist_config(
        unbound_port=5353,
        doh_enabled=True,
        doh_domain="dns.example.net",
        doh_listen_port=8053,
    )
    assert 'addDOHLocal("127.0.0.1:8053"' in doh_dnsdist_proxy
    assert "0.0.0.0:8053" not in doh_dnsdist_proxy
    assert "trustForwardedForHeader=true" in doh_dnsdist_proxy

    doh_nginx = render_dns_configs.render_nginx_doh_conf(
        "dns.example.net",
        "/etc/letsencrypt/live/dns.example.net/fullchain.pem",
        "/etc/letsencrypt/live/dns.example.net/privkey.pem",
        doh_listen_port=8053,
    )
    assert "proxy_pass http://127.0.0.1:8053;" in doh_nginx
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in doh_nginx
    assert 'proxy_set_header CF-Connecting-IP "";' in doh_nginx
    assert 'proxy_set_header Forwarded "";' in doh_nginx
    assert 'proxy_set_header True-Client-IP "";' in doh_nginx
    assert 'proxy_set_header X-Client-IP "";' in doh_nginx
    assert 'proxy_set_header Via "";' in doh_nginx
    assert 'proxy_set_header Referer "";' in doh_nginx
    assert "access_log off;" in doh_nginx
    assert "server_tokens off;" in doh_nginx
    assert "limit_req_zone $binary_remote_addr zone=gdns_doh_req:10m rate=40r/s;" in doh_nginx
    assert "limit_req_zone $binary_remote_addr zone=gdns_api_req:10m rate=10r/s;" in doh_nginx
    assert "limit_req zone=gdns_doh_req burst=120 nodelay;" in doh_nginx
    assert "limit_conn gdns_doh_conn 40;" in doh_nginx
    assert "proxy_add_x_forwarded_for" not in doh_nginx
    assert "return 444;" in doh_nginx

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
    assert '*.dl.playstation.net "";' in map_txt

    stream_txt = render_dns_configs.render_nginx_stream_conf()
    assert 'default "";' in stream_txt
    assert "preread_timeout 5s;" in stream_txt
    assert "cloudflare.com" not in stream_txt and "fastly.net" not in stream_txt

    # Broad shared CDN roots must be refused in redirected SNI whitelist
    for bad_cdn in ("cloudflare.com", "fastly.net", "akamaized.net", "cloudfront.net"):
        bad_file = tmp / f"bad-{bad_cdn}.txt"
        bad_file.write_text(f"{bad_cdn}\n", encoding="utf-8")
        rejected = False
        try:
            render_dns_configs.load_domains(bad_file)
        except ValueError:
            rejected = True
        assert rejected, f"Expected load_domains to reject shared CDN root {bad_cdn}"

    html_src = (REPO_ROOT / "index.html").read_text(encoding="utf-8")
    assert "api4.ipify.org" not in html_src, "External ipify fallback must stay removed"
    assert "dnsGameProbesGrid" in html_src and "innerHTML" not in html_src.split("GAMING_DNS_CONFIG", 1)[1], "Game probes grid must exist without innerHTML"
    assert "fetchDnsWithTimeout" in html_src, "Timeout helper must exist in index.html"
    assert html_src.index('id="dnsModalFeedback"') < html_src.index('id="dnsModalPrimaryIp"'), "Feedback banner must appear above DNS box"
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

        dns_state_lua = tmp / "gaming-dns-state.lua"
        canary_log = tmp / "canary.log"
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
            doh_domain="dns.example.net",
            dnsdist_state_file=str(dns_state_lua),
            canary_log_file=str(canary_log),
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
            cors_allow_origin="",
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
            # 1. Health endpoint + TLS pinning verification + strict read-only x-ui.db guard + safe CORS
            code, body, resp_hdrs = http_json_full("GET", f"{foreign_url}/api/dns/health")
            assert code == 200 and body["ok"] and body["xui_db"] and body["iran_agent"], (code, body)
            assert "access-control-allow-origin" not in resp_hdrs, resp_hdrs

            # Cross-port same-hostname Origin is allowed; third-party Origin is blocked
            code, _, cors_ok_hdrs = http_json_full(
                "GET",
                f"{foreign_url}/api/dns/health",
                headers={"Origin": "http://127.0.0.1:2096"},
            )
            assert code == 200 and cors_ok_hdrs.get("access-control-allow-origin") == "http://127.0.0.1:2096", cors_ok_hdrs
            assert cors_ok_hdrs.get("vary") == "Origin", cors_ok_hdrs

            code, _, cors_bad_hdrs = http_json_full(
                "GET",
                f"{foreign_url}/api/dns/health",
                headers={"Origin": "https://evil.example.com"},
            )
            assert code == 200 and "access-control-allow-origin" not in cors_bad_hdrs, cors_bad_hdrs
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

                no_pin_client = foreign_dns_api.IranAgentClient(iran_url, secret, tls_fingerprint="")
                no_pin_failed = False
                try:
                    no_pin_client.health()
                except foreign_dns_api.IranAgentError:
                    no_pin_failed = True
                assert no_pin_failed, "Expected HTTPS IranAgentClient without pin to refuse connection"

                no_pin_sni = sni_usage_agent.PinnedIranUsageClient(iran_url, secret, tls_fingerprint="")
                no_pin_sni_failed = False
                try:
                    no_pin_sni.get_allowed_ips()
                except ssl.SSLError:
                    no_pin_sni_failed = True
                assert no_pin_sni_failed, "Expected HTTPS PinnedIranUsageClient without pin to refuse connection"

            # 1b. HMAC replay cache rejects replayed signed POST request
            rc = iran_dns_agent.ReplayCache(ttl_seconds=60)
            now_t = int(time.time())
            r_body = b'{"usage":{}}'
            r_sig = iran_dns_agent.compute_hmac_signature(secret, now_t, "POST", "/v1/usage", r_body, nonce="nonce12345678")
            ok1, _ = iran_dns_agent.verify_hmac(
                secret, "POST", "/v1/usage", r_body, str(now_t), r_sig, now_ts=now_t, nonce_header="nonce12345678", replay_cache=rc, check_replay=True
            )
            ok2, msg2 = iran_dns_agent.verify_hmac(
                secret, "POST", "/v1/usage", r_body, str(now_t), r_sig, now_ts=now_t, nonce_header="nonce12345678", replay_cache=rc, check_replay=True
            )
            assert ok1 is True and ok2 is False and "replay" in msg2.lower(), (ok1, ok2, msg2)

            # 1c. Iran Agent fails closed when ALLOWED_FOREIGN_IPS is empty for non-loopback peer
            dummy_handler = object.__new__(iran_dns_agent.IranAgentHandler)
            dummy_handler.server = iran_srv
            dummy_handler.client_address = ("5.120.99.99", 12345)
            assert dummy_handler._check_peer_ip() is False
            dummy_handler.client_address = ("127.0.0.1", 12345)
            assert dummy_handler._check_peer_ip() is True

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

            # 5. Private/CGNAT/test-net IPs and dynamically synced server/SNI-proxy IPs rejected with 400
            for bad_ip in ("192.168.1.1", "127.0.0.1", "100.64.0.1", "198.18.0.1", "192.0.2.1", "93.184.216.34", "93.184.216.35"):
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": "sub-active-1", "ip": bad_ip},
                    headers={"X-Real-IP": bad_ip},
                )
                assert code == 400, f"Expected 400 for bad_ip={bad_ip}, got {code} {body}"
                if bad_ip in ("93.184.216.34", "93.184.216.35"):
                    assert body.get("error") == "vpn_ip_rejected", body

            # 5b. Anti-spoofing: spoofed CF-Connecting-IP / CF-IPCountry ignored when trust_cloudflare_headers=False
            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"CF-Connecting-IP": "5.120.10.88", "CF-IPCountry": "US"},
            )
            assert code == 400 and body.get("error") == "ip_required", (code, body)
            assert "5.120.10.88" not in iran_srv.store.ipset.dry_run_ips

            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"CF-Connecting-IP": "5.120.10.88", "CF-IPCountry": "IR", "X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and body["registered_ip"] == "5.120.10.3", (code, body)
            assert "5.120.10.88" not in iran_srv.store.ipset.dry_run_ips

            # 5c. Anti-spoofing: X-Forwarded-For uses rightmost untrusted hop (never leftmost)
            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Forwarded-For": "5.120.10.91, 5.120.10.3, 127.0.0.1"},
            )
            assert code == 200 and body["registered_ip"] == "5.120.10.3", (code, body)
            assert "5.120.10.91" not in iran_srv.store.ipset.dry_run_ips

            # 5d. Anti-spoofing: blind body["ip"] rejected when client presents IPv6
            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1", "ip": "5.120.10.77"},
                headers={"X-Real-IP": "2001:db8::1"},
            )
            assert code == 400 and body.get("error") == "ipv6_not_supported", (code, body)
            assert "5.120.10.77" not in iran_srv.store.ipset.dry_run_ips

            # 5e. Direct trust_proxy_headers=False ignores X-Real-IP & X-Forwarded-For
            old_trust = foreign_srv.cfg
            foreign_srv.cfg = foreign_dns_api.ForeignConfig(**{**old_trust.__dict__, "trust_proxy_headers": False})
            try:
                code, body = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": "sub-active-1", "ip": "5.120.10.66"},
                    headers={"X-Real-IP": "5.120.10.66", "X-Forwarded-For": "5.120.10.66"},
                )
                assert code == 400 and body.get("error") == "ip_required", (code, body)
            finally:
                foreign_srv.cfg = old_trust

            # 5f. Verified Cloudflare edge peer in X-Real-IP unlocks CF-Connecting-IP automatically
            code, st_cf = http_json(
                "GET",
                f"{foreign_url}/api/dns/status?sub_id=sub-active-1",
                headers={
                    "X-Real-IP": "172.64.0.5",
                    "CF-Connecting-IP": "5.120.10.44",
                    "CF-IPCountry": "IR",
                },
            )
            assert code == 200 and st_cf["detected_ip"] == "5.120.10.44" and st_cf["ip_source"] == "cloudflare_verified", (code, st_cf)

            # 5g. Cloudflare edge IP without CF-Connecting-IP is never whitelisted
            code, bad_cf = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "172.64.0.5"},
            )
            assert code == 400 and bad_cf.get("error") == "vpn_ip_rejected", (code, bad_cf)
            assert "172.64.0.5" not in iran_srv.store.ipset.dry_run_ips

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
                assert body["games_total_count"] == len(iran_dns_agent.GAME_PROBE_TARGETS), body
                assert body["games_ok_count"] == body["games_total_count"], body
                assert len(body["game_probes"]) == body["games_total_count"], body
                assert all(g["ok"] is True and g["latency_ms"] >= 0 and "total_ms" in g for g in body["game_probes"]), body["game_probes"]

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
                    'udp UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("unbound",pid=846,fd=5))',
                    'tcp LISTEN 0 256 127.0.0.1:53 0.0.0.0:* users:(("unbound",pid=846,fd=6))',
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

            # 7d. Ping parsing, grading & metering diagnostics
            lp = diagnostics.parse_ping_output(
                "5 packets transmitted, 5 received, 0% packet loss, time 4005ms\n"
                "rtt min/avg/max/mdev = 24.100/28.500/35.200/3.800 ms\n"
            )
            assert lp["ok"] is True and lp["avg_ms"] == 28.5 and lp["jitter_ms"] == 3.8 and lp["grade"] == "EXCELLENT", lp

            wp = diagnostics.parse_ping_output(
                "    Packets: Sent = 5, Received = 4, Lost = 1 (20% loss),\n"
                "    Minimum = 90ms, Maximum = 140ms, Average = 115ms\n"
            )
            assert wp["ok"] is True and wp["loss_pct"] == 20.0 and wp["grade"] == "POOR", wp

            assert diagnostics.grade_ping_ms(60.0, 0.0)[0] == "GOOD"
            assert diagnostics.grade_ping_ms(105.0, 0.0)[0] == "FAIR"
            assert diagnostics.grade_ping_ms(135.0, 0.0)[0] == "FAIR"
            assert diagnostics.grade_ping_ms(135.0, 5.0)[0] == "POOR"
            assert diagnostics.grade_ping_ms(170.0, 0.0)[0] == "POOR"
            assert diagnostics.grade_ping_ms(None, 100.0)[0] == "UNREACHABLE"

            # Metering check on Iran state.db (READY -> ACTIVE) & SNI log/offset (ACTIVE / WARN)
            m_iran_env = tmp / "iran-diag.env"
            m_iran_env.write_text(
                f"DB_PATH={agent_db}\nALLOWED_FOREIGN_IPS=5.120.10.200,5.120.10.201\n",
                encoding="utf-8",
            )
            m_ready = diagnostics.check_metering_status(
                iran_config_file=str(m_iran_env),
                sni_config_file=str(tmp / "no-sni.env"),
                foreign_config_file=str(tmp / "no-for.env"),
                sni_ip="5.120.10.201",
            )
            assert m_ready["status"] == "READY" and m_ready["ok"] is True, m_ready

            m_warn_sni = diagnostics.check_metering_status(
                iran_config_file=str(m_iran_env),
                sni_config_file=str(tmp / "no-sni.env"),
                foreign_config_file=str(tmp / "no-for.env"),
                sni_ip="199.1.1.1",
            )
            assert m_warn_sni["status"] == "WARN" and m_warn_sni["ok"] is False, m_warn_sni

            sni_diag_log = tmp / "diag-sni.log"
            sni_diag_off = tmp / "diag-sni-off.json"
            sni_diag_log.write_text("5.120.10.3 300 200 200\n", encoding="utf-8")
            sni_diag_off.write_text(json.dumps({"offset": 24, "pending": {}}), encoding="utf-8")
            m_sni_env = tmp / "sni-diag.env"
            m_sni_env.write_text(
                f"NGINX_USAGE_LOG={sni_diag_log}\nSTATE_OFFSET_FILE={sni_diag_off}\n",
                encoding="utf-8",
            )
            m_sni_active = diagnostics.check_metering_status(
                iran_config_file=str(tmp / "no-iran.env"),
                sni_config_file=str(m_sni_env),
                foreign_config_file=str(tmp / "no-for.env"),
            )
            assert m_sni_active["status"] == "ACTIVE" and m_sni_active["ok"] is True, m_sni_active

            sni_diag_off.write_text(json.dumps({"offset": 24, "pending": {"5.120.10.3": 500}}), encoding="utf-8")
            m_sni_pend = diagnostics.check_metering_status(
                iran_config_file=str(tmp / "no-iran.env"),
                sni_config_file=str(m_sni_env),
                foreign_config_file=str(tmp / "no-for.env"),
            )
            assert m_sni_pend["status"] == "WARN" and m_sni_pend["ok"] is False, m_sni_pend

            # 8. SNI usage log parsing + crash-safe durable pending + allowed-ips sync + 10GB quota + renewal reset
            usage_parsed = sni_usage_agent.parse_usage_lines(
                ["5.120.10.3 300 200 200\n", "127.0.0.1 9999 0 200\n", "100.64.0.5 500 500 200\n", "5.120.10.3 -5 100 200\n", "bad line\n"]
            )
            assert usage_parsed == {"5.120.10.3": 500}, usage_parsed

            # Crash-safe LogTailer persists pending deltas alongside offset until cleared
            sni_log = tmp / "sni-usage.log"
            sni_state = tmp / "sni-offset.json"
            sni_log.write_text("5.120.10.3 150 50 200\n", encoding="utf-8")
            tailer1 = sni_usage_agent.LogTailer(str(sni_log), str(sni_state))
            assert tailer1.read_new_usage() == {"5.120.10.3": 200}
            # Simulate restart before upload completed
            tailer2 = sni_usage_agent.LogTailer(str(sni_log), str(sni_state))
            assert tailer2.pending == {"5.120.10.3": 200}, tailer2.pending
            tailer2.clear_pending_and_save({"5.120.10.3": 200})
            tailer3 = sni_usage_agent.LogTailer(str(sni_log), str(sni_state))
            assert tailer3.pending == {}, tailer3.pending

            sni_client = sni_usage_agent.PinnedIranUsageClient(iran_url, secret, tls_fingerprint=tls_fp)
            snap1 = sni_client.get_allowed_ips(since_version=-1)
            assert snap1["ok"] and snap1["changed"] is True and "5.120.10.3" in snap1["ips"], snap1
            snap2 = sni_client.get_allowed_ips(since_version=snap1["version"])
            assert snap2["ok"] and snap2["changed"] is False and "ips" not in snap2, snap2

            sni_ipset = sni_usage_agent.SniIpsetController(dry_run=True)
            cnt = sni_ipset.sync_allowed_ips(["5.120.10.3", "127.0.0.1", "100.64.0.1", "bad"])
            assert cnt == 1 and sni_ipset.dry_run_ips == {"5.120.10.3"}, sni_ipset.dry_run_ips

            u_untracked = sni_client.post_usage({"5.120.200.200": 777})
            assert u_untracked["untracked_bytes"] == 777, u_untracked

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

            # 10. ipset TTL expiry reaper removes expired entries automatically
            old_exp = int(time.time()) - 10
            with iran_srv.store._lock, iran_srv.store._conn:
                iran_srv.store._conn.execute(
                    "UPDATE sub_ips SET expires_at = ? WHERE sub_id = ? AND ip = ?;",
                    (old_exp, "sub-active-1", "5.120.10.3"),
                )
            expired_out = iran_srv.store.purge_expired_ips()
            assert "5.120.10.3" in expired_out and "5.120.10.3" not in iran_srv.store.ipset.dry_run_ips, expired_out

            # Re-register and test quota_bytes sync when config changes
            code, body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and "5.120.10.3" in iran_srv.store.ipset.dry_run_ips, (code, body)
            old_iran_cfg = iran_srv.store.cfg
            iran_srv.store.cfg = iran_dns_agent.AgentConfig(**{**old_iran_cfg.__dict__, "dns_quota_bytes": 2000})
            try:
                synced_u = iran_srv.store.sync_cycle_and_get_usage("sub-active-1")
                assert synced_u["quota_bytes"] == 2000, synced_u
            finally:
                iran_srv.store.cfg = old_iran_cfg

            # 10b. DoH token links, rotation, IP-lock toggle, Lua state sync & DNS canary probe
            code, st_body = http_json(
                "GET",
                f"{foreign_url}/api/dns/status?sub_id=sub-active-1",
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and st_body["doh_enabled"] is True, (code, st_body)
            assert st_body["doh_url_primary"].startswith("https://dns.example.net/dq/"), st_body
            assert st_body["doh_url_secondary"] == "https://dns.example.net/dns-query", st_body
            assert st_body["doh_ip_lock"] is True, st_body
            old_tok = st_body["doh_url_primary"].split("/dq/", 1)[1]
            lua_txt = dns_state_lua.read_text(encoding="utf-8")
            assert f'["{old_tok}"]' in lua_txt and "ip_lock = true" in lua_txt and "sub-active-1" not in lua_txt, lua_txt

            code, rot_body = http_json("POST", f"{foreign_url}/api/dns/doh/rotate", {"sub_id": "sub-active-1"})
            assert code == 200 and rot_body["ok"] is True, (code, rot_body)
            new_tok = rot_body["doh_url_primary"].split("/dq/", 1)[1]
            assert new_tok != old_tok
            lua_txt2 = dns_state_lua.read_text(encoding="utf-8")
            assert f'["{new_tok}"]' in lua_txt2 and f'["{old_tok}"]' not in lua_txt2, lua_txt2

            code, mode_body = http_json("POST", f"{foreign_url}/api/dns/doh/mode", {"sub_id": "sub-active-1", "ip_lock": False})
            assert code == 200 and mode_body["doh_ip_lock"] is False, (code, mode_body)
            assert "ip_lock = false" in dns_state_lua.read_text(encoding="utf-8")
            code, mode_body2 = http_json("POST", f"{foreign_url}/api/dns/doh/mode", {"sub_id": "sub-active-1", "ip_lock": True})
            assert code == 200 and mode_body2["doh_ip_lock"] is True, (code, mode_body2)

            code, cs_body = http_json(
                "POST",
                f"{foreign_url}/api/dns/canary/start",
                {"sub_id": "sub-active-1"},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and cs_body["ok"] and cs_body["canary_host"].endswith(".test.dns.example.net"), (code, cs_body)
            c_nonce = cs_body["nonce"]

            code, cc1 = http_json(
                "POST",
                f"{foreign_url}/api/dns/canary/check",
                {"sub_id": "sub-active-1", "nonce": c_nonce},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and cc1["seen"] is False and cc1["is_ip_registered"] is True, (code, cc1)

            # Wrong sub cannot check another sub's canary nonce
            code, _ = http_json(
                "POST",
                f"{foreign_url}/api/dns/canary/check",
                {"sub_id": "sub-onhold-2", "nonce": c_nonce},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 404, code

            canary_log.write_text(f"{int(time.time())} {c_nonce} 5.120.10.3 doh\n", encoding="utf-8")
            code, cc2 = http_json(
                "POST",
                f"{foreign_url}/api/dns/canary/check",
                {"sub_id": "sub-active-1", "nonce": c_nonce},
                headers={"X-Real-IP": "5.120.10.3"},
            )
            assert code == 200 and cc2["seen"] is True and cc2["proto"] == "doh" and cc2["matches_current_ip"] is True, (code, cc2)

            # 11. Expire sub-active-1 in x-ui.db and verify revocation sweep removes its IP AND DoH token
            past_ms = int((time.time() - 60) * 1000)
            with contextlib.closing(sqlite3.connect(str(xui_db))) as conn, conn:
                conn.execute("UPDATE client_traffics SET expiry_time = ? WHERE email = ?;", (past_ms, "active1@test"))
            sweep = revoker.run_once()
            assert sweep["revoked"] >= 1, sweep
            assert "5.120.10.3" not in iran_srv.store.ipset.dry_run_ips
            assert f'["{new_tok}"]' not in dns_state_lua.read_text(encoding="utf-8")

            # 12. Iran Edge Nginx :443 renderer, HTML apiBaseUrl, remote edge key auth, and redaction
            test_edge_key = foreign_dns_api.compute_edge_key(secret)
            edge_conf = render_dns_configs.render_nginx_doh_conf(
                doh_domain="dns.example.net",
                cert_file="/etc/letsencrypt/live/dns.example.net/fullchain.pem",
                key_file="/etc/letsencrypt/live/dns.example.net/privkey.pem",
                doh_listen_port=8053,
                foreign_api_upstream="https://203.0.113.10:8787",
                edge_key=test_edge_key,
            )
            assert "location /api/dns/ {" in edge_conf, edge_conf
            assert "proxy_pass https://203.0.113.10:8787/api/dns/;" in edge_conf, edge_conf
            assert "proxy_set_header X-Real-IP $remote_addr;" in edge_conf, edge_conf
            assert f'proxy_set_header X-Gaming-Edge-Key "{test_edge_key}";' in edge_conf, edge_conf
            assert 'proxy_set_header CF-Connecting-IP "";' in edge_conf, edge_conf
            assert "proxy_ssl_server_name off;" in edge_conf, edge_conf
            assert "client_max_body_size 16k;" in edge_conf, edge_conf
            assert "location /dq/ {" in edge_conf and "location = /dns-query {" in edge_conf, edge_conf
            assert "return 444;" in edge_conf, edge_conf
            assert "\r" not in edge_conf, "CRLF detected in nginx edge config"

            for bad_up, bad_key in (
                ("https://203.0.113.10:8787; evil", test_edge_key),
                ("https://203.0.113.10:8787", ""),
                ("https://203.0.113.10:8787", "not-a-hex-key"),
            ):
                try:
                    render_dns_configs.render_nginx_doh_conf(
                        doh_domain="dns.example.net",
                        cert_file="/c.pem",
                        key_file="/k.pem",
                        foreign_api_upstream=bad_up,
                        edge_key=bad_key,
                    )
                    raise AssertionError(f"Expected ValueError for {(bad_up, bad_key)}")
                except ValueError:
                    pass

            html_src = Path(REPO_ROOT / "index.html").read_text(encoding="utf-8")
            html_edge = render_dns_configs.transform_sub_html(
                html_src,
                enable=True,
                api_port="",
                api_base_url="https://dns.example.net/",
            )
            assert "apiBaseUrl: 'https://dns.example.net'" in html_edge
            assert "apiPort: ''" in html_edge
            assert "enabled: true" in html_edge
            try:
                render_dns_configs.transform_sub_html(
                    html_src,
                    enable=True,
                    api_port="",
                    api_base_url="https://dns.example.net';alert(1)//",
                )
                raise AssertionError("Expected ValueError for malformed api_base_url")
            except ValueError:
                pass

            # Verify remote Iran Edge proxy header trust requires valid X-Gaming-Edge-Key
            import http.client as _hc
            orig_f_cfg = foreign_srv.cfg
            iran_edge_ip = "5.120.99.10"
            foreign_srv.cfg = foreign_dns_api.ForeignConfig(
                **{
                    **orig_f_cfg.__dict__,
                    "trust_proxy_headers": True,
                    "trusted_proxy_ips": frozenset({"127.0.0.1", "::1", iran_edge_ip}),
                    "known_vpn_ips": frozenset(set(orig_f_cfg.known_vpn_ips) | {iran_edge_ip}),
                }
            )
            try:
                def _call_extract(peer_ip: str, hdrs: dict[str, str]) -> dict:
                    h = object.__new__(foreign_dns_api.ForeignAPIHandler)
                    h.server = foreign_srv
                    h.client_address = (peer_ip, 54321)
                    msg = _hc.HTTPMessage()
                    for k, v in hdrs.items():
                        msg[k] = v
                    h.headers = msg
                    return h._extract_client_ip_info()

                ok_edge = _call_extract(
                    iran_edge_ip,
                    {"X-Real-IP": "5.120.44.10", "X-Gaming-Edge-Key": test_edge_key},
                )
                assert ok_edge["detected_ip"] == "5.120.44.10", ok_edge
                assert ok_edge["ip_source"] == "iran_edge_verified", ok_edge
                assert ok_edge["is_vpn_warning"] is False, ok_edge

                no_key = _call_extract(iran_edge_ip, {"X-Real-IP": "5.120.44.10"})
                assert no_key["detected_ip"] == iran_edge_ip, no_key
                assert no_key["ip_source"] == "direct", no_key
                assert no_key["is_vpn_warning"] is True, no_key

                wrong_key = _call_extract(
                    iran_edge_ip,
                    {"X-Real-IP": "5.120.44.10", "X-Gaming-Edge-Key": "0" * 64},
                )
                assert wrong_key["detected_ip"] == iran_edge_ip, wrong_key
                assert wrong_key["ip_source"] == "direct", wrong_key
                assert wrong_key["is_vpn_warning"] is True, wrong_key

                ssrf_edge = _call_extract(
                    iran_edge_ip,
                    {"X-Real-IP": "127.0.0.1", "X-Gaming-Edge-Key": test_edge_key},
                )
                assert ssrf_edge["detected_ip"] == "", ssrf_edge
            finally:
                foreign_srv.cfg = orig_f_cfg

            redacted_nginx = diagnostics.redact_secrets(f'proxy_set_header X-Gaming-Edge-Key "{test_edge_key}";')
            assert test_edge_key not in redacted_nginx and "<REDACTED>" in redacted_nginx, redacted_nginx

            # 13. 2-Server Mode optimizations (ping grading 0.0ms, stream tuning, redaction, 2-server report)
            assert diagnostics.grade_ping_ms(0.0, 0.0)[0] == "EXCELLENT"
            assert diagnostics.grade_ping_ms(0.0, 100.0)[0] == "UNREACHABLE"
            assert diagnostics.grade_ping_ms(-1.0, 0.0)[0] == "UNREACHABLE"

            redacted_fsni = diagnostics.redact_secrets("--setup-foreign-sni eyJ1IjoiaHR0cHM6Ly8xLjIuMy40Ojk4NTMifQ")
            assert "eyJ1IjoiaHR0cHM6Ly8xLjIuMy40Ojk4NTMifQ" not in redacted_fsni and "<REDACTED>" in redacted_fsni

            stream_conf = render_dns_configs.render_nginx_stream_conf()
            assert "tcp_nodelay on;" in stream_conf, stream_conf
            assert "proxy_socket_keepalive on;" in stream_conf, stream_conf
            assert 'default "";' in stream_conf, stream_conf

            import io as _io
            _sample_lat = {
                "host": "5.120.99.10",
                "icmp": {"ok": True, "avg_ms": 0.0, "jitter_ms": 0.0, "loss_pct": 0.0},
                "tcp": {"ok": True, "port": 53, "avg_ms": 0.5},
                "grade": "EXCELLENT",
            }
            _sample_comb = {
                "host": "203.0.113.10",
                "icmp": {"ok": True, "avg_ms": 60.0, "jitter_ms": 1.0, "loss_pct": 0.0},
                "tcp": {"ok": True, "port": 443, "avg_ms": 62.0},
                "grade": "GOOD",
            }
            _rep2 = {
                "overall_status": "WORKING",
                "topology": "2-server",
                "ips": {"iran": "5.120.99.10", "foreign": "203.0.113.10", "sni": "203.0.113.10", "doh_domain": ""},
                "local_ports": [],
                "internal_exposed": [],
                "latency": {"iran": _sample_lat, "foreign": _sample_comb, "sni": _sample_comb},
                "ping_verdict": "GOOD",
                "dns_health": {"ok": True, "checks": {}},
                "doh_check": {"enabled": False, "ok": False, "detail": "skipped"},
                "edge_api_check": {"enabled": False, "ok": False, "detail": "skipped"},
                "foreign_health": {"ok": True, "xui_db": True, "iran_agent": True, "latency_ms": 40.0, "error": ""},
                "game_probes": [],
                "games_ok_count": 0,
                "games_total_count": 0,
                "sni_open_relay_safe": True,
                "sni_open_relay_detail": "DROPPED as expected",
                "metering": {"status": "READY", "detail": "ok"},
            }
            _buf = _io.StringIO()
            with contextlib.redirect_stdout(_buf):
                _rc = diagnostics.print_three_server_report(_rep2)
            _out2 = _buf.getvalue()
            assert _rc == 0 and "2-Server" in _out2 and "Foreign+SNI" in _out2, _out2

            # 14. DoH HTTP 403 rejection, tolerant /dq/<token>/ matching & monotonic Lua state versions
            dd_conf = render_dns_configs.render_dnsdist_config(doh_enabled=True, doh_domain="dns.example.net")
            assert "setHTTPResponse(403, 'Forbidden', 'text/plain')" in dd_conf, dd_conf
            assert "dh:setQR(true)" in dd_conf, dd_conf
            assert "DNSAction.HeaderModify" in dd_conf, dd_conf
            assert "^/dq/([A-Za-z0-9_%-]+)/?$" in dd_conf, dd_conf
            assert "hpath:gsub('%?.*$', '')" in dd_conf, dd_conf
            assert 'dbr:excludeRange({"127.0.0.0/8", "::1/128"})' in dd_conf, dd_conf
            assert 'dbr:setQueryRate(600, 10, "Exceeded query rate", 30)' in dd_conf, dd_conf
            assert 'dbr:setRCodeRate(DNSRCode.NXDOMAIN, 200, 10, "Exceeded NXDOMAIN rate", 30)' in dd_conf, dd_conf

            import re as _re
            iran_srv.store.sync_dnsdist_state()
            m_v1 = _re.match(r"^-- ver=(\d+)", dns_state_lua.read_text(encoding="utf-8"))
            assert m_v1 is not None, dns_state_lua.read_text(encoding="utf-8")
            ver1 = int(m_v1.group(1))
            iran_srv.store.sync_dnsdist_state()
            m_v2 = _re.match(r"^-- ver=(\d+)", dns_state_lua.read_text(encoding="utf-8"))
            assert m_v2 is not None, dns_state_lua.read_text(encoding="utf-8")
            ver2 = int(m_v2.group(1))
            assert ver1 > 10**12 and ver2 > ver1, (ver1, ver2)

            # 15. Versioning, zero-timeout DNS/SNI, expanded conflict-free domains, VPN SNI check & UI polish
            ver_text = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
            assert _re.fullmatch(r"\d+\.\d+\.\d+", ver_text), ver_text
            assert tuple(int(x) for x in ver_text.split(".")) >= (0, 12, 0), ver_text

            dom_file = REPO_ROOT / "backend" / "shared" / "gaming_domains.txt"
            redir_doms, direct_doms = render_dns_configs.load_domains(dom_file)
            ub_conf = render_dns_configs.render_unbound_config(redir_doms, direct_doms, "203.0.113.10")
            assert "serve-expired: yes" in ub_conf, ub_conf
            assert "serve-expired-ttl: 86400" in ub_conf, ub_conf
            assert "serve-expired-reply-ttl: 30" in ub_conf, ub_conf
            assert "infra-cache-min-rtt: 10" in ub_conf, ub_conf
            assert 'module-config: "validator iterator"' in ub_conf, ub_conf
            assert "subnetcache" not in ub_conf, ub_conf
            assert "log-queries: no" in ub_conf, ub_conf
            assert "log-replies: no" in ub_conf, ub_conf
            assert "minimal-responses: yes" in ub_conf, ub_conf
            assert "ratelimit: 1000" in ub_conf, ub_conf
            assert "do-ip6: no" in ub_conf, ub_conf

            assert "useClientSubnet=false" in dd_conf, dd_conf
            assert "setECSOverride(false)" in dd_conf, dd_conf
            assert "addAction(AllRule(), SetDisableECSAction())" in dd_conf, dd_conf
            assert "setVerbose(false)" in dd_conf, dd_conf
            assert "clientIp:find(':')" in dd_conf, dd_conf

            assert len(redir_doms) == len(set(redir_doms)), "Duplicate domains in gaming_domains.txt"
            for valve_dom in ("steamgames.com", "steam-chat.com", "steamusercontent.com", "dota2.com", "steampowered.com", "steamserver.net"):
                assert valve_dom in redir_doms, f"Missing Valve/CS2/Dota2 domain: {valve_dom}"
            assert "steamcontent.com" in direct_doms

            stream_conf2 = render_dns_configs.render_nginx_stream_conf()
            assert "map_hash_max_size 4096;" in stream_conf2, stream_conf2
            assert "map_hash_bucket_size 128;" in stream_conf2, stream_conf2
            assert "limit_conn sni_conn 250;" in stream_conf2, stream_conf2
            assert "proxy_connect_timeout 10s;" in stream_conf2, stream_conf2
            assert "proxy_timeout 900s;" in stream_conf2, stream_conf2
            assert "resolver 1.1.1.1 8.8.8.8 9.9.9.9 valid=60s ipv6=off;" in stream_conf2, stream_conf2
            assert "resolver_timeout 3s;" in stream_conf2, stream_conf2
            assert 'default "";' in stream_conf2, stream_conf2

            redir_set = set(redir_doms)
            direct_set = set(direct_doms)
            assert not (redir_set & render_dns_configs.FORBIDDEN_SHARED_CDN_ROOTS)
            for corp in ("nvidia.com", "amd.com", "intel.com", "oracle.com", "adobe.com"):
                assert corp not in redir_set, f"REALITY-conflicting root still in redirected list: {corp}"
            for forbidden_root in (
                "google.com",
                "accounts.google.com",
                "googleapis.com",
                "storage.googleapis.com",
                "clients6.google.com",
                "cloudflare.com",
                "workers.dev",
                "pages.dev",
                "trycloudflare.com",
                "azureedge.net",
                "azurefd.net",
                "blob.core.windows.net",
                "sentry.io",
                "segment.io",
                "livekit.cloud",
                "github.com",
                "githubusercontent.com",
                "microsoft.com",
                "hf.space",
                "replit.dev",
                "volccdn.com",
                "volces.com",
                "aliyuncs.com",
                "bytegoofy.com",
                "bytescm.com",
                "edgekey.net",
                "cdngslb.com",
                "vercel.app",
                "netlify.app",
                "github.io",
            ):
                assert forbidden_root not in redir_set, f"Broad/shared root must NOT be redirected: {forbidden_root}"
            for new_bad in ("volccdn.com", "volces.com", "aliyuncs.com", "bytegoofy.com", "bytescm.com", "edgekey.net", "cdngslb.com", "vercel.app", "netlify.app", "github.io"):
                bad_f = tmp / f"bad-{new_bad}.txt"
                bad_f.write_text(f"{new_bad}\n", encoding="utf-8")
                rejected = False
                try:
                    render_dns_configs.load_domains(bad_f)
                except ValueError:
                    rejected = True
                assert rejected, f"Expected load_domains to reject shared root {new_bad}"
            for must_ai in (
                "openai.com",
                "chatgpt.com",
                "oaiusercontent.com",
                "oaistatic.com",
                "chatgpt.livekit.cloud",
                "anthropic.com",
                "claude.ai",
                "claude.com",
                "claudeusercontent.com",
                "claudemcpclient.com",
                "gemini.google.com",
                "gemini.gstatic.com",
                "geminiweb-pa.clients6.google.com",
                "waa-pa.clients6.google.com",
                "jnn-pa.googleapis.com",
                "signaler-pa.clients6.google.com",
                "geller-pa.googleapis.com",
                "aistudio.google.com",
                "generativelanguage.googleapis.com",
                "antigravity.google",
                "antigravity-unleash.goog",
                "antigravity-pa.googleapis.com",
                "antigravity.googleapis.com",
                "antigravity.static.usercontent.goog",
                "daily-cloudcode-pa.googleapis.com",
                "autopush-cloudcode-pa.googleapis.com",
                "oauth2.googleapis.com",
                "alkalimakersuite-pa.clients6.google.com",
                "arkoselabs.com",
                "funcaptcha.com",
                "statsig.com",
                "o1158394.ingest.us.sentry.io",
                "o33249.ingest.sentry.io",
                "deepseek.com",
                "deepseek.ai",
                "geetest.com",
                "geetest.cn",
                "apm.volccdn.com",
                "lf3-data.volccdn.com",
                "apmplus.volces.com",
                "intercom.io",
                "qwen.ai",
                "kimi.ai",
                "moonshot.ai",
                "z.ai",
                "venice.ai",
                "trae.ai",
                "klingai.com",
                "fal.ai",
                "stability.ai",
                "ai.cloudflare.com",
                "gateway.ai.cloudflare.com",
                "dash.cloudflare.com",
                "api.cloudflare.com",
                "challenges.cloudflare.com",
                "cursor.sh",
                "cursor.com",
                "windsurf.com",
                "githubcopilot.com",
                "copilot-proxy.githubusercontent.com",
                "perplexity.ai",
                "x.ai",
                "grok.com",
                "huggingface.co",
                "spotify.com",
                "scdn.co",
                "spotifycdn.com",
                "audio-ak-spotify-com.akamaized.net",
                "spotify.map.fastly.net",
                "discord.com",
                "canva.com",
                "slack.com",
                "zoom.us",
                "coursera.org",
                "udemy.com",
                "postman.com",
                "pub.dev",
                "flutter.dev",
                "golang.org",
                "tradingview.com",
                "binance.com",
            ):
                assert must_ai in redir_set, f"Missing expected AI domain: {must_ai}"
            nginx_map_txt = render_dns_configs.render_nginx_map(redir_doms, direct_doms)
            assert ".ai.cloudflare.com $ssl_preread_server_name;" in nginx_map_txt
            assert "\n.cloudflare.com " not in nginx_map_txt
            assert "\n.googleapis.com " not in nginx_map_txt
            assert "\n.akamaized.net " not in nginx_map_txt
            assert "\n.fastly.net " not in nginx_map_txt
            assert "\n.vercel.app " not in nginx_map_txt
            assert "\n.netlify.app " not in nginx_map_txt
            assert 'local-zone: "gemini.google.com." redirect' in ub_conf
            assert 'local-zone: "google.com." redirect' not in ub_conf
            for new_g in ("geforce.com", "gfe.nvidia.com", "kurogames.com", "bethesda.net", "nexon.com", "nintendo.com"):
                assert new_g in redir_set, f"Missing expected gaming domain: {new_g}"
            for dl_cdn in ("download.nvidia.com", "download.epicgames.com", "download.battle.net", "dl.ubisoft.com"):
                assert dl_cdn in direct_set, f"Missing expected @direct CDN bypass: {dl_cdn}"

            # VPN REALITY SNI conflict check (read-only x-ui.db)
            conflict_db = xui_db.parent / "xui_conflict.db"
            with contextlib.closing(sqlite3.connect(str(conflict_db))) as c_conn, c_conn:
                c_conn.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, stream_settings TEXT);")
                c_conn.execute(
                    "INSERT INTO inbounds (id, stream_settings) VALUES (1, ?);",
                    (json.dumps({"realitySettings": {"dest": "www.ea.com:443", "serverNames": ["www.ea.com", "www.yahoo.com", "gfwsl.stagegeforce.geforce.com"]}}),),
                )
            c_res = diagnostics.check_xui_vpn_sni_conflicts(str(conflict_db), str(dom_file))
            assert c_res["ok"] is False and any(x["sni"] == "www.ea.com" and x["matched_domain"] == "ea.com" for x in c_res["conflicts"]), c_res
            assert not any(x["sni"] == "www.yahoo.com" for x in c_res["conflicts"]), c_res
            assert not any(x["sni"] == "gfwsl.stagegeforce.geforce.com" for x in c_res["conflicts"]), c_res

            clean_db = xui_db.parent / "xui_clean.db"
            with contextlib.closing(sqlite3.connect(str(clean_db))) as c_conn, c_conn:
                c_conn.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, stream_settings TEXT);")
                c_conn.execute(
                    "INSERT INTO inbounds (id, stream_settings) VALUES (1, ?);",
                    (json.dumps({"realitySettings": {"dest": "www.yahoo.com:443", "serverNames": ["www.yahoo.com"]}}),),
                )
            c_clean = diagnostics.check_xui_vpn_sni_conflicts(str(clean_db), str(dom_file))
            assert c_clean["ok"] is True and c_clean["conflicts"] == [], c_clean

            # UI polish checks on index.html
            html_final = (REPO_ROOT / "index.html").read_text(encoding="utf-8")
            for removed_tok in (
                "initPhysicsCursor",
                "custom-physics-cursor",
                "has-custom-cursor",
                "physicsCursor",
                "cursor-ball",
                "--ticket-purple",
                "purple-lamp",
                "fonts.googleapis.com/css2?family=Inter",
                "api.qrserver.com",
                "console.",
                "window._subExpiry",
                "window._serverFiltersReady",
                "window._updateGamingDnsI18n",
                'id="subAlertBanner"',
                'id="subAlertRenewBtn"',
            ):
                assert removed_tok not in html_final, f"Legacy/AI-slop/unsafe leftover found: {removed_tok}"
            for bad_emoji in ("\u2600", "\U0001f319", "\u263e", "\U0001f31e"):
                assert bad_emoji not in html_final, f"Theme emoji found in index.html: {bad_emoji!r}"
            for xmas_tok in (
                "data-christmas",
                "snowCanvas",
                "christmasToggle",
                "christmasGarland",
                "startGarlandMotion",
                "xmas-bulb-group",
            ):
                assert xmas_tok in html_final, f"Missing Christmas theme element: {xmas_tok}"
            for craft_tok in (
                "--ease-out:",
                "--ease-drawer:",
                "theme-icon-stage",
                'id="themeIconSun"',
                'id="themeIconMoon"',
                '<line x1="5.28" y1="5.28" x2="6.7" y2="6.7"/>',
                'id="announceEnRawSource"',
                'html[dir="ltr"] .announce-body',
                "text-align: left;",
                'html[dir="ltr"] .dns-live-bottom-bar',
                "left: 16px;",
                "-webkit-user-select: none;",
                "user-select: none;",
                "user-select: text;",
                ".select-text",
                "data:font/woff2;base64,",
                "velora-splash-svg",
                "sp-bot-pos",
                "border-radius: 14px;",
                "sp-err-wifi",
                "splashReloadBtn",
                "dnsMobileTabs",
                "metricOnlineStatus",
                "svgOrigin: '31.5 89.5'",
                "sp-head-group",
                "hdr-head-group",
                "تمدید و حجم اضافه",
                "remG < 5",
                "diffSec < 5 * 86400",
                "syncRenewBarVisibility",
                ".apps-grid:not(.show-linux-pill) .app-windows",
                "grid-column: 1 / -1;",
                "dns_vpn_non_iran_warning",
                "height: 100lvh;",
                'id="serversModal"',
                "sheet-handle-zone",
                "lockBackgroundScroll",
                "bindBottomSheetGestures",
                "overscroll-behavior: none !important;",
                "scrollbar-gutter: stable;",
                "@supports not selector(::-webkit-scrollbar)",
                "var bwAfter = document.body.getBoundingClientRect().width;",
                'id="renewSubSection"',
                'id="renewSubLink"',
                'id="renewBotRawSource"',
                "buildTelegramRenewUrl",
                "toBase64UrlNoPad",
                "renew_b64_",
                "is-opening",
                "is-animating",
                "overflow-y: hidden !important;",
                "servers-icon-box",
                "servers-chevron-box",
                "servers-header-divider",
                "sp-arm-rest",
                "-webkit-search-cancel-button",
                'inputmode="search"',
                "velora-bot",
                "sp-impact-ring",
                "sp-impact-ray",
                "sp-ready-ring",
                "sp-sonar-ring",
                "serversCollapse",
                "setServersExpanded",
                "scrollbar-thumb",
                "--ease-fast-slow:",
                "--ease-spring:",
                "gsap.timeline",
                "gsap.matchMedia",
                'id="brandEnRawSource"',
                'viewBox="0 0 1440 36"',
                "grid-template-columns: minmax(0, 1fr);",
                'id="loadingSplash"',
                "splash-card",
                "backdrop-filter:",
                'id="ticketUsedUnit"',
                "splitVolumeParts",
                "flashCopyFeedback",
                "dnsLiveBarCloseBtn",
                "dnsLiveBarMiniBtn",
                "i18n-pending",
                "@media (max-width: 480px)",
                "@media (max-width: 380px)",
                "env(safe-area-inset-bottom",
            ):
                assert craft_tok in html_final, f"Missing v0.8.1 UI/motion/offline/security token: {craft_tok}"
            for cdn_tok in (
                "https://fonts.googleapis.com",
                "https://fonts.gstatic.com",
                "https://cdnjs.cloudflare.com",
                'class="santa-hat"',
                "data:image/webp;base64,",
                "splash-pip",
                "var(--var(",
            ):
                assert cdn_tok not in html_final, f"Removed external CDN/legacy/broken token still present: {cdn_tok}"
            assert "@media (min-width: 769px)" in html_final and "right: 16px;" in html_final
            transformed_ok = render_dns_configs.transform_sub_html(
                html_final, enable=True, api_port="", api_base_url="https://dns.example.net"
            )
            assert "apiBaseUrl: 'https://dns.example.net'" in transformed_ok

            # 15b. English announcement admin CLI & Go-template-safe escaping + live API field
            ann_file = tmp / "announce_en.txt"
            ann_cli = REPO_ROOT / "backend" / "shared" / "set_announce_en.py"
            subprocess.run(
                [sys.executable, str(ann_cli), "--file", str(ann_file), "--no-redeploy", "--set", "Notice: {{ .sId }} <test> & update"],
                check=True,
                capture_output=True,
                text=True,
            )
            show_out = subprocess.run(
                [sys.executable, str(ann_cli), "--file", str(ann_file), "--show"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            assert show_out == "Notice: {{ .sId }} <test> & update", show_out

            transformed_ann = render_dns_configs.transform_sub_html(
                html_final,
                enable=True,
                api_port="",
                api_base_url="https://dns.example.net",
                announce_en=show_out,
            )
            assert "&#123;&#123; .sId &#125;&#125; &lt;test&gt; &amp; update" in transformed_ann

            # Live GET /api/dns/status exposes announce_en from ANNOUNCE_EN_FILE
            old_cfg_ann = foreign_srv.cfg
            foreign_srv.cfg = foreign_dns_api.ForeignConfig(**{**old_cfg_ann.__dict__, "announce_en_file": str(ann_file)})
            try:
                st_code, st_ann = http_json("GET", f"{foreign_url}/api/dns/status?sub_id=sub-active-1")
                assert st_code == 200 and st_ann.get("announce_en") == show_out, (st_code, st_ann)
            finally:
                foreign_srv.cfg = old_cfg_ann

            subprocess.run(
                [sys.executable, str(ann_cli), "--file", str(ann_file), "--no-redeploy", "--clear"],
                check=True,
                capture_output=True,
                text=True,
            )
            assert ann_file.read_text(encoding="utf-8") == ""

            # 15c. English brand name admin CLI, Go-template-safe escaping & live API field
            brand_file = tmp / "brand_en.txt"
            brand_cli = REPO_ROOT / "backend" / "shared" / "set_brand_en.py"
            subprocess.run(
                [sys.executable, str(brand_cli), "--file", str(brand_file), "--no-redeploy", "--set", "VeloraSub  <EN>\n{{ .sId }}"],
                check=True,
                capture_output=True,
                text=True,
            )
            brand_out = subprocess.run(
                [sys.executable, str(brand_cli), "--file", str(brand_file), "--show"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            assert brand_out == "VeloraSub <EN> {{ .sId }}", brand_out
            transformed_brand = render_dns_configs.transform_sub_html(
                html_final,
                enable=True,
                api_port="",
                api_base_url="https://dns.example.net",
                brand_en=brand_out,
            )
            assert "VeloraSub &lt;EN&gt; &#123;&#123; .sId &#125;&#125;" in transformed_brand
            old_cfg_br = foreign_srv.cfg
            foreign_srv.cfg = foreign_dns_api.ForeignConfig(**{**old_cfg_br.__dict__, "brand_en_file": str(brand_file)})
            try:
                st_bcode, st_br = http_json("GET", f"{foreign_url}/api/dns/status?sub_id=sub-active-1")
                assert st_bcode == 200 and st_br.get("brand_en") == brand_out, (st_bcode, st_br)
            finally:
                foreign_srv.cfg = old_cfg_br
            subprocess.run(
                [sys.executable, str(brand_cli), "--file", str(brand_file), "--no-redeploy", "--clear"],
                check=True,
                capture_output=True,
                text=True,
            )
            assert brand_file.read_text(encoding="utf-8") == ""

            # Privacy log redaction checks
            import inspect as _inspect
            assert "<redacted>" in _inspect.getsource(foreign_dns_api.ForeignAPIHandler.log_message)
            assert "<redacted>" in _inspect.getsource(iran_dns_agent.IranAgentHandler.log_message)

            # 15d. Prevent duplicate logrotate entry with /etc/logrotate.d/nginx & deploy iran_ipv4.txt
            install_txt = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
            assert "configure_sni_logrotate()" in install_txt
            assert "rm -f /etc/logrotate.d/gaming-dns-sni" in install_txt
            assert install_txt.count('configure_sni_logrotate "') >= 2
            assert "/var/log/nginx/sni-usage.log {" not in install_txt
            assert install_txt.count("iran_ipv4.txt") >= 2

            # 15e. Strict offline RIPE NCC Iran-only IP validation (accept IR ISPs, reject foreign VPNs)
            ir_checker = foreign_srv.iran_ip_checker
            assert ir_checker.loaded and ir_checker.cidr_count >= 1000, ir_checker.cidr_count
            for ir_ip in ("2.144.10.1", "5.120.10.1", "5.232.10.1", "85.15.10.1", "37.255.10.1"):
                assert ir_checker.contains(ir_ip), f"Iran ISP IP falsely rejected: {ir_ip}"
            for foreign_vpn_ip in ("138.201.10.1", "188.166.10.1", "45.33.32.156", "13.212.10.1", "31.145.10.1"):
                assert not ir_checker.contains(foreign_vpn_ip), f"Foreign VPN IP falsely allowed: {foreign_vpn_ip}"
                st_code_f, st_body_f = http_json(
                    "GET",
                    f"{foreign_url}/api/dns/status?sub_id=sub-onhold-2",
                    headers={"X-Real-IP": foreign_vpn_ip},
                )
                assert st_code_f == 200 and st_body_f["is_vpn_warning"] is True and st_body_f["is_iran_ip"] is False, (
                    foreign_vpn_ip,
                    st_body_f,
                )
                assert st_body_f.get("vpn_reason") == "non_iran_ip", st_body_f
                reg_code_f, reg_body_f = http_json(
                    "POST",
                    f"{foreign_url}/api/dns/register",
                    {"sub_id": "sub-onhold-2"},
                    headers={"X-Real-IP": foreign_vpn_ip},
                )
                assert reg_code_f == 400 and reg_body_f.get("error") == "non_iran_ip", (
                    foreign_vpn_ip,
                    reg_code_f,
                    reg_body_f,
                )
                assert foreign_vpn_ip not in iran_srv.store.ipset.dry_run_ips
            # Legitimate Iranian ISP IP (Hamrah Aval) is accepted cleanly
            ir_ok_code, ir_ok_body = http_json(
                "POST",
                f"{foreign_url}/api/dns/register",
                {"sub_id": "sub-onhold-2"},
                headers={"X-Real-IP": "2.144.10.1"},
            )
            assert ir_ok_code == 200 and ir_ok_body.get("registered_ip") == "2.144.10.1", (ir_ok_code, ir_ok_body)
            assert "2.144.10.1" in iran_srv.store.ipset.dry_run_ips

            # 16. Offline SNI short-circuit & remote :53 firewall-aware report rendering
            _rep_off = {
                **_rep2,
                "overall_status": "PARTIAL",
                "topology": "3-server",
                "sni_offline": True,
                "dns_health": {
                    "ok": True,
                    "remote_protected": True,
                    "remote_note": "Firewall DROP active for unregistered IP",
                    "checks": {},
                },
                "sni_open_relay_safe": False,
                "sni_open_relay_detail": "SKIPPED (SNI server 203.0.113.10 is offline/unreachable)",
                "games_total_count": 12,
                "games_ok_count": 0,
                "game_probes": [],
            }
            _buf_off = _io.StringIO()
            with contextlib.redirect_stdout(_buf_off):
                _rc_off = diagnostics.print_three_server_report(_rep_off)
            _out_off = _buf_off.getvalue()
            assert _rc_off == 1, _rc_off
            assert "OFFLINE" in _out_off and "SKIP" in _out_off and "Firewall DROP active" in _out_off, _out_off

            # 17. Single-provider upstream selection (minimizes scattered DNS-leak countries)
            mixed_results = [
                {"ok": True, "spec": "208.67.222.222@443", "latency_ms": 95.0},
                {"ok": True, "spec": "208.67.220.220@443", "latency_ms": 110.0},
                {"ok": True, "spec": "208.67.222.222@5353", "latency_ms": 100.0},
                {"ok": True, "spec": "9.9.9.9@9953", "latency_ms": 62.0},
                {"ok": True, "spec": "149.112.112.112@9953", "latency_ms": 74.0},
                {"ok": True, "spec": "9.9.9.9@5353", "latency_ms": 80.0},
            ]
            picked = iran_dns_agent.select_single_provider_upstreams(mixed_results, max_addrs=2)
            assert picked == ["9.9.9.9@9953", "149.112.112.112@9953"], picked
            assert len({iran_dns_agent.upstream_provider_name(s) for s in picked}) == 1, picked
            assert len({s.split("@", 1)[0] for s in picked}) == 2, picked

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
