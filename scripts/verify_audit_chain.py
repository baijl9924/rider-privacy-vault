#!/usr/bin/env python3
"""Standalone CLI verifier for the SHA-256 hash-chained audit ledger (AC #4).

Usage:
    python scripts/verify_audit_chain.py --database-url sqlite+aiosqlite:///./data/privacy_vault.db
    python scripts/verify_audit_chain.py --database-url postgresql+asyncpg://user:pass@localhost:5432/rider_privacy_vault
"""

from __future__ import annotations

import argparse
import asyncio
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.db.database import DatabaseManager
from app.services.audit_service import AuditService


async def _run(database_url: str) -> int:
    db = DatabaseManager(database_url)
    svc = AuditService(Settings(database_url=database_url))
    try:
        async with db.session_factory() as session:
            report = await svc.verify_chain(session)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["valid"] else 2
    finally:
        await svc.tracker.close()
        await db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify hash-chain integrity of audit_logs table.")
    parser.add_argument(
        "--database-url",
        default="sqlite+aiosqlite:///./data/privacy_vault.db",
        help="SQLAlchemy async database URL.",
    )
    args = parser.parse_args()
    return asyncio.run(_run(args.database_url))


if __name__ == "__main__":
    raise SystemExit(main())
