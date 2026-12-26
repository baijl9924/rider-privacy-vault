"""Tests for Modules 5 & 6: Retention Sweeps (24h minor, 30d chat, 90d non-hired), Consent Withdrawal, and DSAR (AC #5)."""

from __future__ import annotations

import datetime


async def test_time_fast_forward_retention_sweep_minor_chat_and_non_hired(test_env):
    """AC #5: Fast-forwarding clock cleans up minor (<=24h), chat (30d), and non-hired (90d) with deletion receipts."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")
    auditor = test_env["staff_headers"]("aud_1", "auditor")

    # 1. Minor candidate (born 2010-06 -> <18)
    minor = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={"name": "孙浩然", "phone": "13800001010", "birth_ym": "2010-06", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()
    assert minor["is_minor"] is True

    # 2. Adult non-hired candidate (rejected -> 90d TTL)
    non_hired = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={
                "name": "周海涛",
                "phone": "13800002020",
                "birth_ym": "1995-03",
                "city_id": "bj",
                "station_id": "bj_s1",
                "status": "rejected",
            },
        )
    ).json()
    assert non_hired["is_minor"] is False

    # 3. Adult hired candidate (must NOT be purged by non-hired 90d sweep)
    hired = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={
                "name": "吴佳宁",
                "phone": "13800003030",
                "birth_ym": "1992-09",
                "city_id": "bj",
                "station_id": "bj_s1",
                "status": "hired",
            },
        )
    ).json()

    # 4. Create chat messages via Agent Session (30d TTL)
    sess = (await client.post("/api/v1/agent/sessions")).json()
    await client.post(
        f"/api/v1/agent/sessions/{sess['session_id']}/messages",
        headers={"X-Session-Token": sess["session_token"]},
        json={"text": "我想咨询全职骑手"},
    )

    now = datetime.datetime.now(datetime.timezone.utc)

    # Fast-forward +25 hours -> minor purged, adult non-hired & chat untouched
    sweep_25h = (
        await client.post(
            "/api/v1/retention/run",
            headers=admin,
            json={"as_of": (now + datetime.timedelta(hours=25)).isoformat()},
        )
    ).json()
    assert sweep_25h["expired_minors_purged"] == 1
    assert sweep_25h["expired_candidates_anonymized"] == 0
    assert sweep_25h["shredded_vault_tokens"] == 2

    # Minor's vault token is permanently shredded -> HTTP 410
    det_minor = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": minor["phone_token"], "reason": "Verify minor shredded"},
    )
    assert det_minor.status_code == 410 and det_minor.json()["code"] == "TOKEN_SHREDDED"

    # Fast-forward +31 days -> chat messages purged
    sweep_31d = (
        await client.post(
            "/api/v1/retention/run",
            headers=admin,
            json={"as_of": (now + datetime.timedelta(days=31)).isoformat()},
        )
    ).json()
    assert sweep_31d["expired_chat_messages_deleted"] >= 2
    assert sweep_31d["expired_candidates_anonymized"] == 0

    # Fast-forward +91 days -> non-hired candidate anonymized & shredded; hired candidate still intact!
    sweep_91d = (
        await client.post(
            "/api/v1/retention/run",
            headers=admin,
            json={"as_of": (now + datetime.timedelta(days=91)).isoformat()},
        )
    ).json()
    assert sweep_91d["expired_candidates_anonymized"] == 1
    assert sweep_91d["shredded_vault_tokens"] == 2

    non_hired_after = (await client.get(f"/api/v1/candidates/{non_hired['id']}", headers=admin)).json()
    assert non_hired_after["name_token"] == "ANONYMIZED"
    assert non_hired_after["phone_token"] == "ANONYMIZED"
    assert non_hired_after["anonymized_at"] is not None

    # Hired candidate remains decryptable
    det_hired = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": hired["phone_token"], "reason": "Verify hired rider retained"},
    )
    assert det_hired.status_code == 200 and det_hired.json()["value"] == "13800003030"

    # Deletion receipts recorded for every sweep
    receipts = (await client.get("/api/v1/retention/receipts", headers=auditor)).json()
    triggers = {r["trigger"] for r in receipts}
    assert "minor_24h" in triggers
    assert "ttl_expired" in triggers


async def test_consent_withdrawal_triggers_immediate_deletion(test_env):
    """AC #5: Withdrawing consent IMMEDIATELY shreds PII vault tokens & anonymizes candidate with receipt."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")

    cand = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={"name": "马俊杰", "phone": "13966667777", "birth_ym": "1994-11", "city_id": "sh", "station_id": "sh_s1"},
        )
    ).json()
    cand_hdr = test_env["candidate_headers"](cand["id"])

    # Record explicit consent v1.2 on wechat_h5
    c_rec = await client.post(
        "/api/v1/consents",
        headers=cand_hdr,
        json={"candidate_id": cand["id"], "consent_version": "v1.2", "channel": "wechat_h5", "client_ip": "10.0.0.99"},
    )
    assert c_rec.status_code == 200 and c_rec.json()["consent_version"] == "v1.2"

    # Candidate withdraws consent -> IMMEDIATE deletion
    w_res = await client.post(
        "/api/v1/consents/withdraw",
        headers=cand_hdr,
        json={"candidate_id": cand["id"], "reason": "No longer applying"},
    )
    assert w_res.status_code == 200
    w_data = w_res.json()
    assert w_data["shredded_tokens_count"] == 2
    assert w_data["receipt_id"]

    # Vault token immediately returns 410 TOKEN_SHREDDED
    det = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": cand["phone_token"], "reason": "Verify immediate purge"},
    )
    assert det.status_code == 410

    # Consent history records withdrawn_at
    hist = (await client.get(f"/api/v1/consents/{cand['id']}", headers=cand_hdr)).json()
    assert all(c["status"] == "withdrawn" and c["withdrawn_at"] is not None for c in hist)


async def test_dsar_full_lifecycle_view_rectify_export_copy_and_delete(test_env):
    """Module 6: Test all 4 PIPL DSAR types (view, rectify, export_copy, delete) with SLA tracking."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")

    cand = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={"name": "徐晨曦", "phone": "13811119999", "birth_ym": "1996-04", "city_id": "hz", "station_id": "hz_s1"},
        )
    ).json()
    cand_hdr = test_env["candidate_headers"](cand["id"])

    # 1. DSAR view
    d_view = (
        await client.post(
            "/api/v1/dsar",
            headers=cand_hdr,
            json={"candidate_id": cand["id"], "request_type": "view", "channel": "wechat_h5"},
        )
    ).json()
    assert d_view["sla_status"] == "on_track" and d_view["remaining_hours"] > 300
    p_view = (await client.post(f"/api/v1/dsar/{d_view['id']}/process", headers=cand_hdr)).json()
    assert p_view["status"] == "completed"
    assert p_view["result"]["profile"]["phone"] == "13811119999"

    # 2. DSAR rectify (update phone & area_text; old phone token shredded)
    old_phone_tok = cand["phone_token"]
    d_rect = (
        await client.post(
            "/api/v1/dsar",
            headers=cand_hdr,
            json={
                "candidate_id": cand["id"],
                "request_type": "rectify",
                "payload": {"phone": "13988887777", "area_text": "西湖区文三路街道"},
            },
        )
    ).json()
    p_rect = (await client.post(f"/api/v1/dsar/{d_rect['id']}/process", headers=cand_hdr)).json()
    assert "phone" in p_rect["result"]["rectified_fields"]
    # Old phone token shredded
    assert (
        await client.post(
            "/api/v1/vault/detokenize",
            headers=admin,
            json={"token": old_phone_tok, "reason": "Verify old token shredded after rectify"},
        )
    ).status_code == 410

    # 3. DSAR export_copy (portable JSON bundle with SHA-256 checksum & updated phone)
    d_exp = (
        await client.post(
            "/api/v1/dsar",
            headers=cand_hdr,
            json={"candidate_id": cand["id"], "request_type": "export_copy"},
        )
    ).json()
    p_exp = (await client.post(f"/api/v1/dsar/{d_exp['id']}/process", headers=cand_hdr)).json()
    assert p_exp["result"]["format"] == "application/json"
    assert len(p_exp["result"]["sha256_checksum"]) == 64
    assert p_exp["result"]["portable_bundle"]["phone"] == "13988887777"

    # 4. DSAR delete (24h urgent SLA, shreds everything)
    d_del = (
        await client.post(
            "/api/v1/dsar",
            headers=cand_hdr,
            json={"candidate_id": cand["id"], "request_type": "delete"},
        )
    ).json()
    assert d_del["remaining_hours"] <= 24.0
    p_del = (await client.post(f"/api/v1/dsar/{d_del['id']}/process", headers=cand_hdr)).json()
    assert p_del["status"] == "completed"
    assert p_del["result"]["shredded_tokens_count"] == 2
