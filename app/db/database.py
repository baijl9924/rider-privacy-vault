"""Async SQLAlchemy 2.0 database engine supporting SQLite and PostgreSQL 16."""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class DatabaseManager:
    """Manages async engine lifecycle and append-only audit safeguards."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        if database_url.startswith("sqlite"):
            db_path = database_url.split("///", 1)[-1]
            if db_path and db_path != ":memory:":
                pathlib.Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.engine: AsyncEngine = create_async_engine(
            database_url,
            echo=False,
            future=True,
            pool_pre_ping=True,
        )
        self.session_factory = async_sessionmaker(
            self.engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )

    async def init_models(self) -> None:
        from app.db import models  # noqa: F401

        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            if self.database_url.startswith("postgresql"):
                # Enforce append-only audit_logs at DB layer in PostgreSQL
                await conn.execute(
                    text(
                        """
                        CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
                        RETURNS trigger AS $$
                        BEGIN
                            RAISE EXCEPTION 'audit_logs table is append-only; % not permitted', TG_OP;
                        END;
                        $$ LANGUAGE plpgsql;
                        """
                    )
                )
                await conn.execute(
                    text(
                        """
                        DO $$
                        BEGIN
                            IF NOT EXISTS (
                                SELECT 1 FROM pg_trigger WHERE tgname = 'trg_audit_logs_no_update'
                            ) THEN
                                CREATE TRIGGER trg_audit_logs_no_update
                                BEFORE UPDATE OR DELETE ON audit_logs
                                FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
                            END IF;
                        END $$;
                        """
                    )
                )

    async def close(self) -> None:
        await self.engine.dispose()

    async def get_session(self) -> AsyncIterator[AsyncSession]:
        async with self.session_factory() as session:
            yield session
