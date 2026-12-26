"""Application configuration backed by environment variables."""

from __future__ import annotations

import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Rider Privacy Vault & Compliance Service"
    app_version: str = "1.0.0"
    environment: str = "development"

    # Database: dual-mode SQLite (local/pytest) or PostgreSQL 16 (Docker Compose)
    database_url: str = "sqlite+aiosqlite:///./data/privacy_vault.db"

    # Redis 7.2 (optional — falls back to in-memory sliding window when unset or unreachable)
    redis_url: str | None = None

    # KMS configuration (keys strictly separated from database)
    kms_provider: str = "local"  # "local" | "vault"
    kms_keystore_path: str = "./data/kms_keystore.json"
    vault_addr: str = "http://vault:8200"
    vault_token: str = ""
    vault_transit_key: str = "rider-pii-kek"

    # Auth & signing secrets (override via env in production)
    jwt_secret: str = "dev-only-change-in-prod-jwt-secret-key-32bytes"
    jwt_algorithm: str = "HS256"
    jwt_exp_minutes: int = 120
    candidate_session_exp_minutes: int = 60
    blind_index_secret: str = "dev-only-change-in-prod-blind-index-key-32b"
    webhook_signing_secret: str = "dev-only-change-in-prod-webhook-hmac-secret"

    # Default encryption algorithm: AES-256-GCM or SM4-GCM
    default_cipher: str = "AES-256-GCM"

    # Anomaly detection thresholds (sliding window)
    anomaly_window_seconds: int = 300
    anomaly_view_threshold: int = 10
    anomaly_export_threshold: int = 3
    anomaly_denied_threshold: int = 5

    # OpenAI-compatible LLM guardrail client (local mock or vLLM/DeepSeek/Qwen)
    llm_provider: str = "local_mock"  # "local_mock" | "openai_compatible"
    llm_base_url: str = "http://localhost:8001/v1"
    llm_model: str = "local-mock-recruiter-v1"
    llm_api_key: str = ""


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
