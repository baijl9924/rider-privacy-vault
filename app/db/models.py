"""SQLAlchemy ORM models aligned with Shared Interface Contract v1."""

from __future__ import annotations

import datetime
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def _uuid_str() -> str:
    return str(uuid.uuid4())


class VaultRecord(Base):
    """Isolated PII vault storing ONLY ciphertext + wrapped DEK (never plaintext)."""

    __tablename__ = "vault_records"

    token: Mapped[str] = mapped_column(String(80), primary_key=True)
    pii_type: Mapped[str] = mapped_column(String(32), index=True)
    algorithm: Mapped[str] = mapped_column(String(32), default="AES-256-GCM")
    key_version: Mapped[int] = mapped_column(Integer, index=True)
    ciphertext_b64: Mapped[str] = mapped_column(Text)
    nonce_b64: Mapped[str] = mapped_column(String(64))
    wrapped_dek_b64: Mapped[str] = mapped_column(Text)
    dek_nonce_b64: Mapped[str] = mapped_column(String(64))
    masked_preview: Mapped[str] = mapped_column(String(128))
    blind_index: Mapped[str] = mapped_column(String(64), index=True)
    owner_candidate_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    city_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    station_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    is_minor: Mapped[bool] = mapped_column(Boolean, default=False)
    retention_until: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    shredded: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    deleted_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)


class Station(Base):
    """Shared Contract v1 Station entity."""

    __tablename__ = "stations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    city_id: Mapped[str] = mapped_column(String(64), index=True)
    lat: Mapped[float] = mapped_column(Float)
    lng: Mapped[float] = mapped_column(Float)
    open_quota: Mapped[int] = mapped_column(Integer, default=10)


class Candidate(Base):
    """Shared Contract v1 Candidate entity — stores ONLY name_token & phone_token, never plaintext."""

    __tablename__ = "candidates"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    name_token: Mapped[str] = mapped_column(String(80), index=True)
    phone_token: Mapped[str] = mapped_column(String(80), index=True)
    birth_ym: Mapped[str | None] = mapped_column(String(7), nullable=True)  # YYYY-MM
    area_text: Mapped[str | None] = mapped_column(String(128), nullable=True)  # Street-level only
    job_type: Mapped[str] = mapped_column(String(24), default="undecided")  # fulltime|parttime|undecided
    has_ebike: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    start_text: Mapped[str | None] = mapped_column(String(128), nullable=True)
    experience_text: Mapped[str | None] = mapped_column(String(256), nullable=True)
    health_cert: Mapped[str] = mapped_column(String(24), default="unknown")  # none|holding|processing|unknown
    source_channel: Mapped[str] = mapped_column(String(64), default="qr_scan")
    city_id: Mapped[str] = mapped_column(String(64), index=True)
    station_id: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(24), default="new", index=True)
    consent_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    consent_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    is_minor: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    retention_until: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    anonymized_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)
    updated_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)


class Booking(Base):
    """Shared Contract v1 Booking entity."""

    __tablename__ = "bookings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    candidate_id: Mapped[str] = mapped_column(String(36), ForeignKey("candidates.id"), index=True)
    station_id: Mapped[str] = mapped_column(String(64), index=True)
    slot_start: Mapped[datetime.datetime] = mapped_column(DateTime)
    status: Mapped[str] = mapped_column(String(24), default="booked")  # booked|cancelled|done|no_show
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class ChatMessage(Base):
    """Conversation transcript subject to 30-day retention policy (or instant purge on withdrawal/minor)."""

    __tablename__ = "chat_messages"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    session_id: Mapped[str] = mapped_column(String(64), index=True)
    candidate_id: Mapped[str | None] = mapped_column(String(36), index=True, nullable=True)
    role: Mapped[str] = mapped_column(String(16))  # user | assistant
    redacted_text: Mapped[str] = mapped_column(Text)
    encrypted_raw_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    retention_until: Mapped[datetime.datetime] = mapped_column(DateTime, index=True)
    deleted_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class ApprovalRequest(Base):
    """Two-step approval workflow for plaintext PII detokenization or bulk export."""

    __tablename__ = "approval_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    requester_id: Mapped[str] = mapped_column(String(64), index=True)
    requester_role: Mapped[str] = mapped_column(String(32))
    action_type: Mapped[str] = mapped_column(String(32))  # detokenize | export
    target_resource: Mapped[str] = mapped_column(String(128))
    reason: Mapped[str] = mapped_column(String(500))
    city_id: Mapped[str] = mapped_column(String(64), index=True)
    station_id: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)  # pending|approved|rejected|consumed|expired
    approver_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    approver_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    decided_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime)
    consumed_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class AuditLog(Base):
    """Append-only SHA-256 hash-chained audit ledger (>= 6 months retention)."""

    __tablename__ = "audit_logs"

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(36), unique=True, default=_uuid_str)
    timestamp: Mapped[str] = mapped_column(String(40), index=True)
    actor_id: Mapped[str] = mapped_column(String(64), index=True)
    actor_role: Mapped[str] = mapped_column(String(32), index=True)
    action: Mapped[str] = mapped_column(String(32), index=True)  # view|modify|export|delete|config_change
    resource_type: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(128), index=True)
    city_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    station_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    outcome: Mapped[str] = mapped_column(String(16))  # allowed | denied
    reason: Mapped[str] = mapped_column(String(500), default="")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)


class SecurityAlert(Base):
    """Anomaly alerts triggered by burst PII viewing, exporting, or repeated unauthorized access."""

    __tablename__ = "security_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    alert_type: Mapped[str] = mapped_column(String(48), index=True)  # burst_view|burst_export|denied_spike
    severity: Mapped[str] = mapped_column(String(16), default="high")
    actor_id: Mapped[str] = mapped_column(String(64), index=True)
    actor_role: Mapped[str] = mapped_column(String(32))
    window_seconds: Mapped[int] = mapped_column(Integer)
    event_count: Mapped[int] = mapped_column(Integer)
    threshold: Mapped[int] = mapped_column(Integer)
    summary: Mapped[str] = mapped_column(String(500))
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    acknowledged_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class RetentionPolicy(Base):
    """Configurable per-data-category retention policies."""

    __tablename__ = "retention_policies"

    category: Mapped[str] = mapped_column(String(48), primary_key=True)
    retention_hours: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(24), default="anonymize")  # delete | anonymize | retain
    description: Mapped[str] = mapped_column(String(256), default="")
    updated_by: Mapped[str] = mapped_column(String(64), default="system")
    updated_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow, onupdate=_utcnow)


class DeletionReceipt(Base):
    """Immutable proof of every automated or user-requested deletion/anonymization."""

    __tablename__ = "deletion_receipts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    target_type: Mapped[str] = mapped_column(String(32))  # candidate|vault_record|chat_message|minor_profile
    target_id: Mapped[str] = mapped_column(String(128), index=True)
    trigger: Mapped[str] = mapped_column(String(32), index=True)  # ttl_expired|minor_24h|consent_withdrawn|dsar_delete
    shredded_tokens_count: Mapped[int] = mapped_column(Integer, default=0)
    deleted_messages_count: Mapped[int] = mapped_column(Integer, default=0)
    executed_by: Mapped[str] = mapped_column(String(64))
    audit_seq: Mapped[int | None] = mapped_column(Integer, nullable=True)
    executed_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class ConsentRecord(Base):
    """Versioned consent ledger recording version, timestamp, channel, and withdrawal."""

    __tablename__ = "consent_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    candidate_id: Mapped[str] = mapped_column(String(36), index=True)
    consent_version: Mapped[str] = mapped_column(String(32))
    channel: Mapped[str] = mapped_column(String(32))  # wechat_h5|miniprogram|web|qr_scan
    purpose: Mapped[str] = mapped_column(String(256), default="rider_recruitment_info_collection")
    status: Mapped[str] = mapped_column(String(24), default="granted")  # granted | withdrawn
    ip_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    consented_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)
    withdrawn_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)


class DSARRequest(Base):
    """Data Subject Access Request tracking (view / rectify / delete / export_copy) with SLA deadlines."""

    __tablename__ = "dsar_requests"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    candidate_id: Mapped[str] = mapped_column(String(36), index=True)
    request_type: Mapped[str] = mapped_column(String(24))  # view|rectify|delete|export_copy
    channel: Mapped[str] = mapped_column(String(32), default="wechat_h5")
    payload_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(24), default="open", index=True)  # open|in_progress|completed|rejected
    due_at: Mapped[datetime.datetime] = mapped_column(DateTime, index=True)
    completed_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
    handled_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)


class WebhookSubscription(Base):
    """Registered webhook consumer for Shared Contract v1 events."""

    __tablename__ = "webhook_subscriptions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    target_url: Mapped[str] = mapped_column(String(512))
    events_csv: Mapped[str] = mapped_column(String(512))
    secret_override: Mapped[str | None] = mapped_column(String(128), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)

    __table_args__ = (UniqueConstraint("target_url", name="uq_webhook_target_url"),)


class OutboxEvent(Base):
    """Transactional outbox for reliable HMAC-SHA256 signed webhook delivery."""

    __tablename__ = "outbox_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid_str)
    event_type: Mapped[str] = mapped_column(String(64), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
    signature_hex: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24), default="pending", index=True)  # pending|delivered|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime.datetime] = mapped_column(DateTime, default=_utcnow)
    delivered_at: Mapped[datetime.datetime | None] = mapped_column(DateTime, nullable=True)
