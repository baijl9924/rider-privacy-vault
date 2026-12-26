"""Mocked Task 1 Agent Session endpoints per Shared Contract v1 (demonstrating mandatory PII redaction before LLM)."""

from __future__ import annotations

import datetime
import uuid

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Candidate, ChatMessage
from app.schemas.contracts import (
    AgentMessageRequest,
    AgentMessageResponse,
    AgentProgress,
    AgentSessionCreateResponse,
)
from app.security.auth import CandidatePrincipal, create_candidate_session_token
from app.security.deps import get_db_session, require_candidate
from app.services.retention_service import is_minor_birth_ym

router = APIRouter(prefix="/agent", tags=["Mocked Task 1 Agent (Contract v1)"])


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


@router.post("/sessions", response_model=AgentSessionCreateResponse)
async def create_agent_session(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> AgentSessionCreateResponse:
    """Mock of Task 1 `POST /api/v1/agent/sessions` issuing a candidate session token."""
    settings = request.app.state.settings
    sid = f"agent_sess_{uuid.uuid4().hex[:16]}"
    cand_id = str(uuid.uuid4())
    tok = create_candidate_session_token(
        secret=settings.jwt_secret,
        candidate_id=cand_id,
        session_id=sid,
        exp_minutes=settings.candidate_session_exp_minutes,
        algorithm=settings.jwt_algorithm,
    )
    return AgentSessionCreateResponse(session_id=sid, candidate_id=cand_id, session_token=tok)


@router.post("/sessions/{session_id}/messages", response_model=AgentMessageResponse)
async def send_agent_message(
    session_id: str,
    body: AgentMessageRequest,
    request: Request,
    principal: CandidatePrincipal = Depends(require_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> AgentMessageResponse:
    """Mock of Task 1 `POST /api/v1/agent/sessions/{id}/messages`.

    Demonstrates Task 5 security integration:
    1) Redacts PII via `pii-redactor` BEFORE calling OpenAI-compatible LLM / local mock;
    2) Persists only redacted conversation text with 30-day TTL (or 24h for minors);
    3) Emits `end_minor` action and schedules <=24h purge when minor `birth_ym` is detected.
    """
    now = _utcnow()
    ret_svc = request.app.state.retention_service
    minor = is_minor_birth_ym(body.birth_ym, as_of=now)

    llm_res = await request.app.state.llm_guard_service.chat_completion(body.text)

    chat_ttl_hours = await ret_svc.get_policy_hours(session, "minor_pii" if minor else "raw_chat_message", 24 if minor else 30 * 24)
    msg_user = ChatMessage(
        session_id=session_id,
        candidate_id=principal.candidate_id,
        role="user",
        redacted_text=llm_res.redacted_user_prompt,
        retention_until=now + datetime.timedelta(hours=chat_ttl_hours),
        created_at=now,
    )
    session.add(msg_user)

    actions: list[str] = []
    if minor:
        actions.append("end_minor")
        reply = "非常抱歉，根据相关规定骑手岗位须年满18周岁。本次会话已结束，您的个人信息将在24小时内自动彻底删除。"
        quick_replies: list[str] = []
        # Update candidate record retention if it already exists
        cand = (await session.execute(select(Candidate).where(Candidate.id == principal.candidate_id))).scalar_one_or_none()
        if cand:
            cand.is_minor = True
            cand.retention_until = now + datetime.timedelta(hours=24)
    else:
        reply = llm_res.model_reply
        quick_replies = ["全职骑手", "兼职骑手", "转人工咨询"]
        if "人工" in body.text:
            actions.append("handoff")
            await request.app.state.outbox_service.enqueue(
                session,
                event_type="handoff.requested",
                payload={"session_id": session_id, "candidate_id": principal.candidate_id},
            )
        elif "站点" in body.text or "面试" in body.text:
            actions.append("show_stations")

    msg_bot = ChatMessage(
        session_id=session_id,
        candidate_id=principal.candidate_id,
        role="assistant",
        redacted_text=reply,
        retention_until=now + datetime.timedelta(hours=chat_ttl_hours),
        created_at=now,
    )
    session.add(msg_bot)
    await session.commit()

    return AgentMessageResponse(
        reply=reply,
        quick_replies=quick_replies,
        progress=AgentProgress(done=2, total=7, fields=["name_token", "phone_token"]),
        actions=actions,  # type: ignore[arg-type]
        redacted_input_sent_to_llm=llm_res.redacted_user_prompt,
    )
