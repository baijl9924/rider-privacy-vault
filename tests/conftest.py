"""Shared pytest fixtures with isolated SQLite DB and LocalFileKMS per test."""

from __future__ import annotations

import pathlib
import sys

import httpx
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
PKG = ROOT / "packages" / "pii_redactor"
if str(PKG) not in sys.path:
    sys.path.insert(0, str(PKG))

from app.config import Settings
from app.main import create_app
from app.security.auth import create_candidate_session_token, create_staff_jwt


@pytest.fixture
async def test_env(tmp_path: pathlib.Path):
    db_file = tmp_path / "test_vault.db"
    kms_file = tmp_path / "test_kms.json"
    cfg = Settings(
        environment="development",
        database_url=f"sqlite+aiosqlite:///{db_file}",
        kms_provider="local",
        kms_keystore_path=str(kms_file),
        jwt_secret="pytest-secret-key-at-least-32-bytes-long-0001",
        blind_index_secret="pytest-blind-index-secret-32-bytes-0001",
        webhook_signing_secret="pytest-webhook-hmac-secret-32-bytes",
        anomaly_window_seconds=300,
        anomaly_view_threshold=4,
        anomaly_export_threshold=2,
        anomaly_denied_threshold=3,
    )
    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            def staff_headers(
                user_id: str = "admin_1",
                role: str = "admin",
                cities: list[str] | None = None,
                stations: list[str] | None = None,
            ) -> dict[str, str]:
                tok = create_staff_jwt(
                    secret=cfg.jwt_secret,
                    user_id=user_id,
                    role=role,
                    cities=cities if cities is not None else ["*"],
                    stations=stations if stations is not None else ["*"],
                )
                return {"Authorization": f"Bearer {tok}"}

            def candidate_headers(candidate_id: str, session_id: str = "sess_test") -> dict[str, str]:
                tok = create_candidate_session_token(
                    secret=cfg.jwt_secret,
                    candidate_id=candidate_id,
                    session_id=session_id,
                )
                return {"X-Session-Token": tok}

            yield {
                "app": app,
                "client": client,
                "settings": cfg,
                "db_file": db_file,
                "kms_file": kms_file,
                "staff_headers": staff_headers,
                "candidate_headers": candidate_headers,
            }
