<div align="center">

# GamingDns

**One-click gaming DNS for Sanaei 3X-UI — read-only panel integration, 10 GB per-user quota, live 4-stage test & dynamic runtime setup.**

![Python](https://img.shields.io/badge/Python-3%20stdlib-3776AB?style=flat-square&logo=python&logoColor=white)
![3X-UI](https://img.shields.io/badge/3X--UI-read--only%20DB-2EA043?style=flat-square)
![Secrets](https://img.shields.io/badge/repo%20secrets-none-8957E5?style=flat-square)
![Quota](https://img.shields.io/badge/quota-10%20GB%20%2F%20active%20sub-0969DA?style=flat-square)

</div>

---

## Architecture

```mermaid
flowchart LR
    U[Customer] -->|1. Open sub & click Register IP| F["Foreign 3X-UI (:8787)<br/>read-only x-ui.db"]
    F -->|HTTPS + TLS Pin + HMAC| I["Iran DNS (:53 / :9853)<br/>dnsdist + Unbound + ipset"]
    U -->|2. DNS query| I
    I -->|Normal sites & heavy CDNs| D[Direct Internet]
    I -->|Game domains only| S["Destination SNI Proxy (:443)<br/>Nginx stream + usage meter"]
    S -->|Byte deltas every 20s| I
```

- **Zero hardcoded IPs or secrets** — every address, certificate, and HMAC key is generated on the server at install time.
- **Strictly read-only 3X-UI** — opens `/etc/x-ui/x-ui.db` with `?mode=ro` and `PRAGMA query_only = ON`. Never modifies panel settings, users, or running `x-ui`/`xray` services.
- **Always latest sub UI** — installs the latest [`index.html`](index.html) directly to `/etc/3x-ui/sub_templates/velora/index.html` and backs up your existing template first.
- **Smart split-routing** — proxies only sanctioned game/403 domains ([`gaming_domains.txt`](backend/shared/gaming_domains.txt)); normal sites and large patch CDNs (`@direct`) stay on the customer's own IP.
- **Hardened DNS** — keeps DNSSEC enabled globally and probes DoT (`:853`) → non-53 UDP ports → UDP `:53`, reporting exact `RCODE` diagnostics if an ISP intercepts port `53`.

---

## Quick Start (3 Raw Servers)

> Run the exact same command on each server in order **1 → 2 → 3**. Starting on **Iran** automatically bakes TLS certificate fingerprint pinning into the pairing token.

### 1. Iran Server (`DNS + Anti-DDoS + Agent`)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh)
```

Select **`1`** and enter:
- **Iran DNS server IP**
- **Foreign 3X-UI server IP**
- **Destination SNI proxy IP**

The installer prints two ready-to-run one-line commands containing your pairing token (`--setup-foreign` and `--setup-sni`).

### 2. Foreign 3X-UI Server (`Read-Only API + Sub Template`)

Run the printed `--setup-foreign` command:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-foreign "<TOKEN>"
```

- Inspects `/etc/x-ui/x-ui.db` read-only and deploys the latest [`index.html`](index.html) to `/etc/3x-ui/sub_templates/velora/index.html`.
- Uses Nginx snippet `/etc/nginx/snippets/gaming-dns-api.conf` when an HTTP sub site is active on Nginx; otherwise serves HTTPS directly on TCP `8787` using 3X-UI's existing TLS cert.

### 3. Destination Server (`SNI Proxy :443 + 10 GB Meter`)

Run the printed `--setup-sni` command:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh) --setup-sni "<TOKEN>"
```

- Configures Nginx `stream` on TCP `443` with whitelist [`gaming_domains.txt`](backend/shared/gaming_domains.txt) (drops all non-whitelisted SNI).
- Refuses to overwrite `/etc/nginx/nginx.conf` if active HTTP/TLS sites or a custom `stream {}` block are already present.

### Verify

On the **Foreign 3X-UI server**:

```bash
curl -sk https://127.0.0.1:8787/api/dns/health
# {"ok": true, "xui_db": true, "iran_agent": true}
```

---

## Ports Used

| Server | Port | Scope | Service |
|---|---|---|---|
| Iran | `53` TCP/UDP | Public (`ipset dns_users` only) | `dnsdist` |
| Iran | `9853` TCP | Restricted (`foreign` + `sni` IPs only) | `gaming-dns-iran` |
| Iran | `5353` TCP/UDP | Localhost only | `unbound` |
| Foreign 3X-UI | `8787` TCP | Public HTTPS or `127.0.0.1` behind Nginx | `gaming-dns-foreign` |
| Destination SNI | `443` TCP | Public (whitelisted SNI only) | `nginx` (`stream`) |

---

## Management

Run the installer with no arguments for the interactive menu, or use flags directly:

| Command | Action |
|---|---|
| `install.sh --status` | Show services, ports, DNS health matrix, read-only `x-ui.db` & recent errors |
| `install.sh --logs` | Show redacted `/var/log/gaming-dns/setup.log` & service journal entries |
| `install.sh --disable` | Pause Gaming DNS and restore the normal subscription page |
| `install.sh --enable` | Re-enable services and re-deploy the latest `index.html` |
| `install.sh --uninstall` | Remove from the current server (`x-ui.db` untouched) |
| `install.sh --uninstall --both` | Remove from Foreign + Iran (`x-ui.db` untouched) |

*(Prefix with `bash <(curl -fsSL https://raw.githubusercontent.com/navidmn56/GamingDns/main/install.sh)`.)*

---

## Project Layout

| Path | Purpose |
|---|---|
| [`install.sh`](install.sh) | Unified interactive + CLI installer & lifecycle manager |
| [`index.html`](index.html) | 3X-UI `velora` template (1-click IP register, 10 GB quota bar, 4-stage live test) |
| [`backend/shared/gaming_domains.txt`](backend/shared/gaming_domains.txt) | Game/403 whitelist + `@direct` CDN bypasses |
| [`backend/shared/render_dns_configs.py`](backend/shared/render_dns_configs.py) | Config generator (Unbound, dnsdist, Nginx stream, HTML toggle) |
| [`backend/shared/diagnostics.py`](backend/shared/diagnostics.py) | Pre-flight port checks, read-only DB check, DNS health matrix & log viewer |
| [`backend/iran-agent/iran_dns_agent.py`](backend/iran-agent/iran_dns_agent.py) | Iran `ipset`, quota, upstream prober & live DNS/SNI test agent |
| [`backend/foreign-api/foreign_dns_api.py`](backend/foreign-api/foreign_dns_api.py) | Read-only `x-ui.db` validator & `/api/dns/*` backend |
| [`backend/sni-agent/sni_usage_agent.py`](backend/sni-agent/sni_usage_agent.py) | Nginx stream usage log shipper for 10 GB quota enforcement |
| [`backend/tests/test_e2e.py`](backend/tests/test_e2e.py) | End-to-end automated test suite |

## Local Tests

```bash
python backend/tests/test_e2e.py
# ALL E2E TESTS PASSED
```
