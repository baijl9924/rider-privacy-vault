"""Shared Interface Contract v1 & Data Security / Compliance API schemas."""

from __future__ import annotations

import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    code: str
    message: str


# --- Auth ---
class StaffTokenIssueRequest(BaseModel):
    user_id: str = Field(..., min_length=1, max_length=64)
    role: Literal["recruiter", "station_manager", "ops", "admin", "auditor"]
    cities: list[str] = Field(default_factory=list)
    stations: list[str] = Field(default_factory=list)


class StaffTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    expires_in: int


class CandidateSessionRequest(BaseModel):
    candidate_id: str = Field(..., min_length=1, max_length=64)


class CandidateSessionResponse(BaseModel):
    session_id: str
    session_token: str
    candidate_id: str
    expires_in: int


# --- Module 1: PII Vault & KMS ---
class VaultTokenizeRequest(BaseModel):
    type: Literal["name", "phone", "id_card", "bank_card", "address", "other"]
    value: str = Field(..., min_length=1, max_length=512)
    owner_candidate_id: str | None = None
    city_id: str | None = None
    station_id: str | None = None
    algorithm: Literal["AES-256-GCM", "SM4-GCM"] | None = None


class VaultTokenizeResponse(BaseModel):
    token: str
    type: str
    masked: str
    key_version: int
    algorithm: str


class VaultDetokenizeRequest(BaseModel):
    token: str = Field(..., min_length=4, max_length=128)
    reason: str = Field(default="")
    approval_id: str | None = None


class VaultDetokenizeResponse(BaseModel):
    token: str
    type: str
    value: str
    masked: str
    key_version: int
    algorithm: str


class VaultMaskResponse(BaseModel):
    token: str
    type: str
    masked: str
    shredded: bool


class KMSStatusResponse(BaseModel):
    provider: str
    active_version: int
    available_versions: list[int]


class KMSRotateResponse(BaseModel):
    provider: str
    previous_version: int
    new_version: int
    available_versions: list[int]


class KMSRewrapResponse(BaseModel):
    rewrapped_count: int
    target_version: int


# --- Module 2: Redaction HTTP Wrapper ---
class RedactRequest(BaseModel):
    text: str = Field(..., max_length=20000)


class RedactResponse(BaseModel):
    redacted_text: str
    entities: list[dict[str, Any]]
    placeholder_map: dict[str, dict[str, str]]
    counts: dict[str, int]


class RestoreRequest(BaseModel):
    redacted_text: str
    placeholder_map: dict[str, dict[str, str]]
    masked_only: bool = True
    reason: str = ""
    approval_id: str | None = None


class RestoreResponse(BaseModel):
    text: str
    masked_only: bool


# --- Shared Contract v1: Candidate / Station / Booking ---
JobType = Literal["fulltime", "parttime", "undecided"]
HealthCertStatus = Literal["none", "holding", "processing", "unknown"]
CandidateStatus = Literal[
    "new", "collecting", "complete", "booked", "interviewed", "hired", "rejected", "handoff"
]


class CandidateCreateRequest(BaseModel):
    name: str | None = None
    phone: str | None = None
    name_token: str | None = None
    phone_token: str | None = None
    birth_ym: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}$")
    area_text: str | None = Field(default=None, max_length=128)
    job_type: JobType = "undecided"
    has_ebike: bool | None = None
    start_text: str | None = Field(default=None, max_length=128)
    experience_text: str | None = Field(default=None, max_length=256)
    health_cert: HealthCertStatus = "unknown"
    source_channel: str = "qr_scan"
    city_id: str = Field(..., min_length=1, max_length=64)
    station_id: str = Field(..., min_length=1, max_length=64)
    status: CandidateStatus = "new"
    consent_version: str | None = "v1.0"


class CandidateResponse(BaseModel):
    id: str
    name_token: str
    phone_token: str
    name_masked: str | None = None
    phone_masked: str | None = None
    birth_ym: str | None
    area_text: str | None
    job_type: str
    has_ebike: bool | None
    start_text: str | None
    experience_text: str | None
    health_cert: str
    source_channel: str
    city_id: str
    station_id: str
    status: str
    is_minor: bool
    consent_version: str | None
    consent_at: datetime.datetime | None
    retention_until: datetime.datetime | None
    anonymized_at: datetime.datetime | None
    created_at: datetime.datetime
    updated_at: datetime.datetime


class CandidateExportRequest(BaseModel):
    city_id: str
    station_id: str | None = None
    include_plaintext: bool = False
    reason: str = Field(default="")
    approval_id: str | None = None


# --- Module 3: Approvals ---
class ApprovalCreateRequest(BaseModel):
    action_type: Literal["detokenize", "export"]
    target_resource: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(..., min_length=4, max_length=500)
    city_id: str = Field(..., min_length=1, max_length=64)
    station_id: str | None = None
    ttl_minutes: int = Field(default=30, ge=5, le=240)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    note: str = Field(default="", max_length=500)


class ApprovalResponse(BaseModel):
    id: str
    requester_id: str
    requester_role: str
    action_type: str
    target_resource: str
    reason: str
    city_id: str
    station_id: str | None
    status: str
    approver_id: str | None
    approver_role: str | None
    decision_note: str | None
    decided_at: datetime.datetime | None
    expires_at: datetime.datetime
    created_at: datetime.datetime


# --- Module 4: Audit & Anomaly Alerts ---
class AuditLogItem(BaseModel):
    seq: int
    event_id: str
    timestamp: str
    actor_id: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    city_id: str | None
    station_id: str | None
    outcome: str
    reason: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditVerifyIssue(BaseModel):
    seq: int
    event_id: str | None
    issue_type: str  # hash_mismatch | prev_hash_broken | sequence_gap
    detail: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_count: int
    last_seq: int
    issues: list[AuditVerifyIssue]


class SecurityAlertItem(BaseModel):
    id: str
    alert_type: str
    severity: str
    actor_id: str
    actor_role: str
    window_seconds: int
    event_count: int
    threshold: int
    summary: str
    acknowledged: bool
    acknowledged_by: str | None
    created_at: datetime.datetime


# --- Module 5: Retention & Deletion ---
class RetentionPolicyItem(BaseModel):
    category: str
    retention_hours: int
    action: Literal["delete", "anonymize", "retain"]
    description: str = ""
    updated_by: str
    updated_at: datetime.datetime


class RetentionPolicyUpdateRequest(BaseModel):
    retention_hours: int = Field(..., ge=1)
    action: Literal["delete", "anonymize", "retain"]
    description: str | None = None


class RetentionRunRequest(BaseModel):
    as_of: datetime.datetime | None = None


class RetentionRunResponse(BaseModel):
    as_of: datetime.datetime
    expired_candidates_anonymized: int
    expired_minors_purged: int
    expired_chat_messages_deleted: int
    shredded_vault_tokens: int
    receipt_ids: list[str]


class DeletionReceiptItem(BaseModel):
    id: str
    target_type: str
    target_id: str
    trigger: str
    shredded_tokens_count: int
    deleted_messages_count: int
    executed_by: str
    audit_seq: int | None
    executed_at: datetime.datetime


# --- Module 6: Consent & DSAR ---
class ConsentRecordRequest(BaseModel):
    candidate_id: str
    consent_version: str = Field(..., min_length=1, max_length=32)
    channel: Literal["wechat_h5", "miniprogram", "web", "qr_scan"] = "wechat_h5"
    purpose: str = "rider_recruitment_info_collection"
    client_ip: str | None = None


class ConsentWithdrawRequest(BaseModel):
    candidate_id: str
    reason: str = Field(default="Candidate withdrew consent", max_length=500)


class ConsentRecordItem(BaseModel):
    id: str
    candidate_id: str
    consent_version: str
    channel: str
    purpose: str
    status: str
    consented_at: datetime.datetime
    withdrawn_at: datetime.datetime | None


class DSARCreateRequest(BaseModel):
    candidate_id: str
    request_type: Literal["view", "rectify", "delete", "export_copy"]
    channel: Literal["wechat_h5", "miniprogram", "web", "qr_scan"] = "wechat_h5"
    payload: dict[str, Any] = Field(default_factory=dict)


class DSARItem(BaseModel):
    id: str
    candidate_id: str
    request_type: str
    channel: str
    status: str
    due_at: datetime.datetime
    sla_status: str  # on_track | due_soon | overdue | completed
    remaining_hours: float
    completed_at: datetime.datetime | None
    handled_by: str | None
    result: dict[str, Any] | None = None
    created_at: datetime.datetime


# --- Module 7: Outbox & Webhooks ---
class WebhookSubscribeRequest(BaseModel):
    target_url: str = Field(..., min_length=8, max_length=512)
    events: list[str] = Field(..., min_length=1)
    secret_override: str | None = None


class OutboxEventItem(BaseModel):
    id: str
    event_type: str
    payload: dict[str, Any]
    signature_hex: str
    status: str
    attempts: int
    last_error: str | None
    created_at: datetime.datetime
    delivered_at: datetime.datetime | None


# --- Shared Contract v1: Mocked Task 1 Agent Session ---
class AgentSessionCreateResponse(BaseModel):
    session_id: str
    candidate_id: str
    session_token: str


class AgentMessageRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)
    birth_ym: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}$")


class AgentProgress(BaseModel):
    done: int
    total: int
    fields: list[str]


class AgentMessageResponse(BaseModel):
    reply: str
    quick_replies: list[str]
    progress: AgentProgress
    actions: list[Literal["show_stations", "booking_confirmed", "handoff", "end_minor"]]
    redacted_input_sent_to_llm: str
