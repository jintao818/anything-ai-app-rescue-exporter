#!/usr/bin/env python3
"""
Anything AI App Emergency Rescue — FREE Dry-Run Diagnostic CLI v1.0 (MIT License)

Safely audits an Anything (create.xyz) export ZIP, local folder, or live public URL
to identify .created.app lock-in URLs, redacted .env keys, API endpoints, and
Cloudflare Pages / Vercel readiness before the Jan 4, 2027 hosting shutdown.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from anything_rescue_core import (  # noqa: E402
    SecurityError,
    audit_live_url,
    audit_local_directory,
    render_diagnostic_markdown,
    safe_extract_zip,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Free Dry-Run Migration Diagnostic for Anything AI (create.xyz) apps."
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--zip", dest="zip_path", help="Path to ZIP downloaded from anything.com/migrate")
    src.add_argument("--dir", dest="dir_path", help="Path to local extracted project folder")
    src.add_argument("--url", dest="url", help="Public HTTP(S) URL of your own live hosted app (dry-run max 5 pages)")
    parser.add_argument("--out", default="anything_diagnostic_out", help="Output folder for reports")
    parser.add_argument("--allow-local-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        if args.zip_path:
            zp = Path(args.zip_path).resolve()
            if not zp.is_file():
                print(f"[ERROR] ZIP file not found: {zp}", file=sys.stderr)
                return 2
            with tempfile.TemporaryDirectory(prefix="anything_dryrun_") as tmp:
                safe_extract_zip(zp, Path(tmp))
                audit = audit_local_directory(Path(tmp), source_label=zp.name)
        elif args.dir_path:
            dp = Path(args.dir_path).resolve()
            if not dp.is_dir():
                print(f"[ERROR] Directory not found: {dp}", file=sys.stderr)
                return 2
            audit = audit_local_directory(dp)
        else:
            audit, _, _ = audit_live_url(
                args.url, max_pages=5, allow_local_test=bool(args.allow_local_test)
            )
    except SecurityError as exc:
        print(f"[SECURITY BLOCK] {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"[ERROR] Audit failed: {exc}", file=sys.stderr)
        return 1

    md_path = out_dir / "MIGRATION_DIAGNOSTIC.md"
    json_path = out_dir / "diagnostic.json"
    md_path.write_text(render_diagnostic_markdown(audit), encoding="utf-8")
    json_path.write_text(json.dumps(asdict(audit), indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"[OK] Readiness Score: {audit.readiness_score}/100 | Stack: {audit.framework}")
    print(f"     Anything refs: {len(audit.anything_refs)} | Env keys (redacted): {len(audit.env_keys)} | APIs: {len(audit.api_endpoints)}")
    print(f"     Reports written: {md_path} & {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
