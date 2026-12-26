"""FastAPI application entrypoint compliant with Shared Interface Contract v1."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from pii_redactor import PIIRedactor

from app.api import (
    approvals,
    audit,
    auth,
    candidates,
    consent_dsar,
    mock_agent,
    redaction,
    retention,
    vault,
    webhooks,
)
from app.config import Settings, get_settings
from app.db.database import DatabaseManager
from app.security.auth import AppError
from app.security.kms import build_kms_adapter
from app.services.audit_service import AuditService
from app.services.consent_dsar_service import ConsentDSARService
from app.services.llm_guard_service import LLMGuardService
from app.services.outbox_service import OutboxService
from app.services.retention_service import RetentionService
from app.services.vault_service import VaultService


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = DatabaseManager(cfg.database_url)
        await db.init_models()
        kms = build_kms_adapter(
            provider=cfg.kms_provider,
            keystore_path=cfg.kms_keystore_path,
            vault_addr=cfg.vault_addr,
            vault_token=cfg.vault_token,
            vault_transit_key=cfg.vault_transit_key,
        )
        redactor = PIIRedactor()
        audit_service = AuditService(cfg)
        vault_service = VaultService(cfg, kms, audit_service)
        retention_service = RetentionService(vault_service, audit_service)
        outbox_service = OutboxService(cfg)
        consent_dsar_service = ConsentDSARService(vault_service, audit_service, retention_service, outbox_service)
        llm_guard_service = LLMGuardService(cfg, redactor)

        app.state.settings = cfg
        app.state.db = db
        app.state.kms = kms
        app.state.redactor = redactor
        app.state.audit_service = audit_service
        app.state.vault_service = vault_service
        app.state.retention_service = retention_service
        app.state.outbox_service = outbox_service
        app.state.consent_dsar_service = consent_dsar_service
        app.state.llm_guard_service = llm_guard_service

        async with db.session_factory() as session:
            await retention_service.seed_default_policies(session)
            await session.commit()

        try:
            yield
        finally:
            await audit_service.tracker.close()
            await db.close()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Rider Recruitment Agent Platform · Task 5/5 Data Security & Compliance Module.\n\n"
            "Compliant with Shared Interface Contract v1 (`/api/v1`, unified `{code, message}` errors, "
            "Staff Bearer JWT + Candidate Session Token, AES-256-GCM/SM4-GCM PII Vault, pluggable KMS, "
            "Chinese PII Redaction SDK, 5-Role RBAC + City/Station Data Scope, Hash-Chain Audit Log, "
            "Retention/Deletion Engine, PIPL Consent & DSAR API, and HMAC-SHA256 Outbox Webhooks)."
        ),
        openapi_url="/openapi.json",
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if cfg.environment != "production" else [],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(AppError)
    async def app_error_handler(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"code": exc.code, "message": exc.message})

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": f"HTTP_{exc.status_code}", "message": str(exc.detail)},
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {"msg": "Validation error"}
        loc = ".".join(str(x) for x in first.get("loc", []))
        msg = f"{loc}: {first.get('msg', 'Invalid input')}" if loc else str(first.get("msg", "Invalid input"))
        return JSONResponse(status_code=422, content={"code": "VALIDATION_ERROR", "message": msg})

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        # Never leak stack traces or internal PII/secrets in HTTP responses
        return JSONResponse(
            status_code=500,
            content={"code": "INTERNAL_SERVER_ERROR", "message": "An unexpected internal error occurred."},
        )

    @app.get("/healthz", tags=["System"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": cfg.app_name, "version": cfg.app_version}

    prefix = "/api/v1"
    app.include_router(auth.router, prefix=prefix)
    app.include_router(vault.router, prefix=prefix)
    app.include_router(redaction.router, prefix=prefix)
    app.include_router(candidates.router, prefix=prefix)
    app.include_router(approvals.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    app.include_router(retention.router, prefix=prefix)
    app.include_router(consent_dsar.router, prefix=prefix)
    app.include_router(webhooks.router, prefix=prefix)
    app.include_router(mock_agent.router, prefix=prefix)

    return app


app = create_app()
