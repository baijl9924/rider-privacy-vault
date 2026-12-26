#!/usr/bin/env python3
"""Export OpenAPI 3.1 schema to docs/openapi.json."""

from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
PKG = ROOT / "packages" / "pii_redactor"
if str(PKG) not in sys.path:
    sys.path.insert(0, str(PKG))

from app.main import create_app


def main() -> int:
    app = create_app()
    schema = app.openapi()
    out = ROOT / "docs" / "openapi.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Exported OpenAPI schema ({len(schema.get('paths', {}))} paths) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
