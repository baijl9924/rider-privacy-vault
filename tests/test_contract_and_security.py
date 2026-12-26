"""Contract v1 conformance, Outbox HMAC-SHA256 Webhooks, Mocked Task 1 Agent, and Security hardening tests."""

from __future__ import annotations

import base64
import datetime

import httpx
import jwt

from app.security.crypto import verify_webhook_signature


async def test_shared_contract_v1_openapi_and_unified_error_format(test_env):
    client = test_env["client"]
    spec = (await client.get("/openapi.json")).json()
    paths = spec["paths"]
    required_paths = [
        "/api/v1/vault/tokenize",
        "/api/v1/vault/detokenize",
        "/api/v1/kms/rotate",
        "/api/v1/redact",
        "/api/v1/candidates",
        "/api/v1/candidates/export",
        "/api/v1/approvals",
        "/api/v1/audit/verify",
        "/api/v1/audit/alerts",
        "/api/v1/retention/run",
        "/api/v1/consents/withdraw",
        "/api/v1/dsar",
        "/api/v1/webhooks/outbox",
        "/api/v1/agent/sessions",
        "/api/v1/agent/sessions/{session_id}/messages",
    ]
    for p in required_paths:
        assert p in paths, f"Missing contract path: {p}"

    # Verify unified error body {code, message} for 401, 404, 422
    r401 = await client.get("/api/v1/candidates")
    assert r401.status_code == 401 and set(r401.json().keys()) == {"code", "message"}

    admin = test_env["staff_headers"]("admin_1", "admin")
    r404 = await client.get("/api/v1/candidates/nonexistent-id", headers=admin)
    assert r404.status_code == 404 and set(r404.json().keys()) == {"code", "message"}

    r422 = await client.post("/api/v1/vault/tokenize", headers=admin, json={"type": "invalid_type", "value": "x"})
    assert r422.status_code == 422 and set(r422.json().keys()) == {"code", "message"}


async def test_candidate_session_isolation_and_auth_hardening(test_env):
    client = test_env["client"]
    cfg = test_env["settings"]

    # Candidate A cannot access Candidate B's consent or DSAR
    hdr_a = test_env["candidate_headers"]("cand_A")
    r_cross = await client.post(
        "/api/v1/consents/withdraw",
        headers=hdr_a,
        json={"candidate_id": "cand_B"},
    )
    assert r_cross.status_code == 403 and r_cross.json()["code"] == "FORBIDDEN_CANDIDATE_SCOPE"

    # alg=none JWT rejected
    h_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    p_b64 = base64.urlsafe_b64encode(b'{"sub":"eve","token_type":"staff","role":"admin","iat":1,"exp":9999999999}').decode().rstrip("=")
    r_none = await client.get("/api/v1/kms/status", headers={"Authorization": f"Bearer {h_b64}.{p_b64}."})
    assert r_none.status_code == 401 and r_none.json()["code"] == "INVALID_TOKEN_ALG"

    # Expired JWT rejected
    expired_tok = jwt.encode(
        {
            "sub": "old_user",
            "token_type": "staff",
            "role": "admin",
            "iat": 1000,
            "exp": int(datetime.datetime.now(datetime.timezone.utc).timestamp()) - 10,
        },
        cfg.jwt_secret,
        algorithm="HS256",
    )
    r_exp = await client.get("/api/v1/kms/status", headers={"Authorization": f"Bearer {expired_tok}"})
    assert r_exp.status_code == 401 and r_exp.json()["code"] == "TOKEN_EXPIRED"


async def test_outbox_hmac_sha256_webhook_dispatch_and_signature_verification(test_env):
    client = test_env["client"]
    app = test_env["app"]
    cfg = test_env["settings"]
    admin = test_env["staff_headers"]("admin_1", "admin")

    # Register subscription
    sub = await client.post(
        "/api/v1/webhooks/subscriptions",
        headers=admin,
        json={"target_url": "https://downstream.local/hooks/rider", "events": ["candidate.created", "handoff.requested"]},
    )
    assert sub.status_code == 200

    # Trigger candidate.created event
    await client.post(
        "/api/v1/candidates",
        headers=admin,
        json={"name": "黄丽娟", "phone": "13822223333", "city_id": "gz", "station_id": "gz_s1"},
    )

    received: list[dict] = []

    def mock_receiver(request: httpx.Request) -> httpx.Response:
        sig = request.headers["X-Webhook-Signature"]
        ts = request.headers["X-Webhook-Timestamp"]
        ok = verify_webhook_signature(cfg.webhook_signing_secret, ts, request.content, sig)
        received.append({"event": request.headers["X-Webhook-Event"], "sig_ok": ok, "body": request.content})
        return httpx.Response(200, json={"received": True})

    async with app.state.db.session_factory() as session:
        async with httpx.AsyncClient(transport=httpx.MockTransport(mock_receiver)) as mock_http:
            res = await app.state.outbox_service.dispatch_pending(session, http_client=mock_http)
            await session.commit()

    assert res["delivered"] == 1
    assert len(received) == 1
    assert received[0]["event"] == "candidate.created"
    assert received[0]["sig_ok"] is True
    # Tampered body fails HMAC verification
    assert verify_webhook_signature(cfg.webhook_signing_secret, "2026-01-01T00:00:00Z", b"tampered", "sha256=deadbeef") is False


async def test_mock_agent_session_redacts_before_llm_and_handles_minor_end_action(test_env):
    client = test_env["client"]
    sess = (await client.post("/api/v1/agent/sessions")).json()
    sid = sess["session_id"]
    hdr = {"X-Session-Token": sess["session_token"]}

    # Adult message containing raw PII -> redacted BEFORE LLM
    m1 = await client.post(
        f"/api/v1/agent/sessions/{sid}/messages",
        headers=hdr,
        json={"text": "你好我叫王志浩，手机号138-5555-8888，住在北京市朝阳区望京SOHO T1座1205室，想了解站点面试"},
    )
    assert m1.status_code == 200
    d1 = m1.json()
    assert "王志浩" not in d1["redacted_input_sent_to_llm"]
    assert "138-5555-8888" not in d1["redacted_input_sent_to_llm"]
    assert "〔姓名_1〕" in d1["redacted_input_sent_to_llm"]
    assert "〔手机号_1〕" in d1["redacted_input_sent_to_llm"]
    assert "show_stations" in d1["actions"]

    # Minor birth_ym triggers contract action `end_minor`
    m2 = await client.post(
        f"/api/v1/agent/sessions/{sid}/messages",
        headers=hdr,
        json={"text": "我是2011年出生的", "birth_ym": "2011-05"},
    )
    assert m2.status_code == 200
    assert "end_minor" in m2.json()["actions"]
