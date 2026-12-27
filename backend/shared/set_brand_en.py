#!/usr/bin/env python3
"""Admin CLI to manage the English brand name shown on the 3X-UI subscription page.

Local root-only utility (no HTTP write endpoint). Stores single-line text atomically in
/etc/gaming-dns-foreign/brand_en.txt and re-renders the deployed Velora subscription
template while preserving all Go html/template tags, API config, and announce_en.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_BRAND_FILE = Path("/etc/gaming-dns-foreign/brand_en.txt")
DEFAULT_ANNOUNCE_FILE = Path("/etc/gaming-dns-foreign/announce_en.txt")
DEFAULT_CONFIG_ENV = Path("/etc/gaming-dns-foreign/config.env")
DEFAULT_TEMPLATE = Path("/opt/gaming-dns-foreign/index.html.template")
DEFAULT_RENDERER = Path("/opt/gaming-dns-foreign/render_dns_configs.py")
DEFAULT_VELORA_HTML = Path("/etc/3x-ui/sub_templates/velora/index.html")
DEFAULT_NODNS_HTML = Path("/var/backups/gaming-dns/velora_index.nodns.html")
MAX_BRAND_LEN = 80

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_brand_text(raw: str, max_len: int = MAX_BRAND_LEN) -> str:
    text = (raw or "").replace("\r", " ").replace("\n", " ")
    text = _CTRL_RE.sub("", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        raise ValueError(f"Brand name exceeds maximum length of {max_len} characters (got {len(text)})")
    return text


def atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".brand_en_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if len(v) >= 2 and ((v[0] == v[-1] == '"') or (v[0] == v[-1] == "'")):
            v = v[1:-1]
        values[k] = v
    return values


def resolve_api_target(config_env: Path) -> tuple[str, str]:
    cfg = parse_env_file(config_env)
    doh_edge_dom = cfg.get("DOH_EDGE_DOMAIN", "").strip()
    ssl_cert_val = cfg.get("SSL_CERT_FILE", "").strip()
    listen_host = cfg.get("LISTEN_HOST", "").strip()
    listen_port = cfg.get("LISTEN_PORT", "").strip()
    if doh_edge_dom:
        return f"https://{doh_edge_dom}", ""
    if ssl_cert_val and listen_host == "0.0.0.0" and listen_port.isdigit():
        return "", listen_port
    return "", ""


def redeploy_templates(
    brand_file: Path,
    announce_file: Path = DEFAULT_ANNOUNCE_FILE,
    config_env: Path = DEFAULT_CONFIG_ENV,
    template_path: Path = DEFAULT_TEMPLATE,
    renderer_path: Path = DEFAULT_RENDERER,
    velora_html: Path = DEFAULT_VELORA_HTML,
    nodns_html: Path = DEFAULT_NODNS_HTML,
) -> bool:
    if not renderer_path.is_file():
        sibling = Path(__file__).resolve().with_name("render_dns_configs.py")
        if sibling.is_file():
            renderer_path = sibling
        else:
            print(f"[WARN] Renderer not found ({renderer_path}); saved file will still be served live by Foreign API.")
            return False
    if not template_path.is_file():
        print(f"[WARN] Template source not found ({template_path}); saved file will still be served live by Foreign API.")
        return False

    api_base_url, api_port = resolve_api_target(config_env)
    if nodns_html.parent.is_dir():
        subprocess.run(
            [
                sys.executable,
                str(renderer_path),
                "--mode",
                "disable-html",
                "--input",
                str(template_path),
                "--announce-en-file",
                str(announce_file),
                "--brand-en-file",
                str(brand_file),
                "--output",
                str(nodns_html),
            ],
            check=True,
        )
    velora_html.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            sys.executable,
            str(renderer_path),
            "--mode",
            "enable-html",
            "--input",
            str(template_path),
            "--api-port",
            api_port,
            "--api-base-url",
            api_base_url,
            "--announce-en-file",
            str(announce_file),
            "--brand-en-file",
            str(brand_file),
            "--output",
            str(velora_html),
        ],
        check=True,
    )
    try:
        os.chmod(velora_html, 0o644)
    except OSError:
        pass
    print(f"[OK] Re-rendered subscription template: {velora_html}")
    return True


def show_current(brand_file: Path) -> None:
    if not brand_file.is_file():
        print("(no English brand name set — panel title will be used)")
        return
    current = sanitize_brand_text(brand_file.read_text(encoding="utf-8", errors="replace"))
    if not current:
        print("(no English brand name set — panel title will be used)")
    else:
        print(current)


def interactive_prompt(brand_file: Path) -> tuple[bool, str]:
    print("=== GamingDns English Brand Name (EN Title) ===")
    print("Current English brand:")
    show_current(brand_file)
    print("")
    print("Enter the English brand name (single line, max 80 chars).")
    print("Type 'clear' to fall back to the panel title, or press Enter to cancel.")
    try:
        entered = input("> ")
    except EOFError:
        return False, ""
    if not entered.strip():
        print("Cancelled; no changes made.")
        return False, ""
    if entered.strip().lower() == "clear":
        return True, ""
    return True, entered


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manage the English brand name displayed in LTR mode on the 3X-UI subscription page."
    )
    parser.add_argument("--file", default=str(DEFAULT_BRAND_FILE), help="Path to brand_en.txt")
    parser.add_argument("--announce-file", default=str(DEFAULT_ANNOUNCE_FILE), help="Path to announce_en.txt")
    parser.add_argument("--config-env", default=str(DEFAULT_CONFIG_ENV), help="Path to foreign config.env")
    parser.add_argument("--template", default=str(DEFAULT_TEMPLATE), help="Path to index.html.template")
    parser.add_argument("--renderer", default=str(DEFAULT_RENDERER), help="Path to render_dns_configs.py")
    parser.add_argument("--output", default=str(DEFAULT_VELORA_HTML), help="Path to deployed velora index.html")
    parser.add_argument("--nodns-output", default=str(DEFAULT_NODNS_HTML), help="Path to backup nodns index.html")
    parser.add_argument("--show", action="store_true", help="Print the current English brand name")
    parser.add_argument("--set", dest="set_text", default=None, help="Set the English brand name")
    parser.add_argument("--clear", action="store_true", help="Remove the English brand name")
    parser.add_argument("--no-redeploy", action="store_true", help="Update file only without re-rendering template")
    args = parser.parse_args()

    brand_file = Path(args.file)
    if args.show:
        show_current(brand_file)
        return 0

    new_text: str | None = None
    if args.clear:
        new_text = ""
    elif args.set_text is not None:
        new_text = args.set_text
    else:
        should_save, entered = interactive_prompt(brand_file)
        if not should_save:
            return 0
        new_text = entered

    try:
        cleaned = sanitize_brand_text(new_text)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    atomic_write_text(brand_file, cleaned + ("\n" if cleaned else ""), mode=0o644)
    if cleaned:
        print(f"[OK] Saved English brand name '{cleaned}' to {brand_file}")
    else:
        print(f"[OK] Cleared English brand name in {brand_file}")

    if not args.no_redeploy:
        try:
            redeploy_templates(
                brand_file=brand_file,
                announce_file=Path(args.announce_file),
                config_env=Path(args.config_env),
                template_path=Path(args.template),
                renderer_path=Path(args.renderer),
                velora_html=Path(args.output),
                nodns_html=Path(args.nodns_output),
            )
        except subprocess.CalledProcessError as exc:
            print(f"[ERROR] Template re-render failed: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
