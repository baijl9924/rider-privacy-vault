"""Tests for Module 3: 5-Role RBAC, City/Station Data-Scope Isolation, and Approval Workflow (AC #6)."""

from __future__ import annotations


async def test_all_five_roles_and_cross_city_station_scope_enforcement(test_env):
    """AC #6: Cross-city / cross-station access rejected; explicit coverage for all 5 roles."""
    client = test_env["client"]

    admin = test_env["staff_headers"]("admin_1", "admin", cities=["*"], stations=["*"])
    rec_bj1 = test_env["staff_headers"]("rec_bj1", "recruiter", cities=["bj"], stations=["bj_s1"])
    sm_bj1 = test_env["staff_headers"]("sm_bj1", "station_manager", cities=["bj"], stations=["bj_s1"])
    sm_bj2 = test_env["staff_headers"]("sm_bj2", "station_manager", cities=["bj"], stations=["bj_s2"])
    ops_bj = test_env["staff_headers"]("ops_bj", "ops", cities=["bj"], stations=["*"])
    ops_sh = test_env["staff_headers"]("ops_sh", "ops", cities=["sh"], stations=["*"])
    auditor = test_env["staff_headers"]("aud_1", "auditor", cities=["*"], stations=["*"])

    # Seed two candidates in different cities/stations
    c_bj1 = (
        await client.post(
            "/api/v1/candidates",
            headers=rec_bj1,
            json={"name": "张明远", "phone": "13800010001", "city_id": "bj", "station_id": "bj_s1", "birth_ym": "1994-05"},
        )
    ).json()
    c_sh1 = (
        await client.post(
            "/api/v1/candidates",
            headers=admin,
            json={"name": "李晓岚", "phone": "13900020002", "city_id": "sh", "station_id": "sh_s1", "birth_ym": "1996-08"},
        )
    ).json()

    # Role 1: recruiter (bj / bj_s1) can view bj_s1 (masked), DENIED sh_s1 and bj_s2
    assert (await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=rec_bj1)).status_code == 200
    r_rec_cross_city = await client.get(f"/api/v1/candidates/{c_sh1['id']}", headers=rec_bj1)
    assert r_rec_cross_city.status_code == 403 and r_rec_cross_city.json()["code"] == "SCOPE_DENIED"
    r_rec_create_other = await client.post(
        "/api/v1/candidates",
        headers=rec_bj1,
        json={"name": "王芳", "phone": "13800030003", "city_id": "bj", "station_id": "bj_s2"},
    )
    assert r_rec_create_other.status_code == 403 and r_rec_create_other.json()["code"] == "SCOPE_DENIED"

    # Role 2: station_manager (bj / bj_s2) DENIED bj_s1 & sh_s1
    r_sm_cross_station = await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=sm_bj2)
    assert r_sm_cross_station.status_code == 403 and r_sm_cross_station.json()["code"] == "SCOPE_DENIED"
    assert (await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=sm_bj1)).status_code == 200

    # Role 3: ops (city-wide bj) can view bj_s1, DENIED sh_s1
    assert (await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=ops_bj)).status_code == 200
    r_ops_cross_city = await client.get(f"/api/v1/candidates/{c_sh1['id']}", headers=ops_bj)
    assert r_ops_cross_city.status_code == 403 and r_ops_cross_city.json()["code"] == "SCOPE_DENIED"
    r_ops_sh_bj = await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=ops_sh)
    assert r_ops_sh_bj.status_code == 403 and r_ops_sh_bj.json()["code"] == "SCOPE_DENIED"

    # Role 4: admin has cross-city scope and KMS rotate privilege
    assert (await client.get(f"/api/v1/candidates/{c_bj1['id']}", headers=admin)).status_code == 200
    assert (await client.get(f"/api/v1/candidates/{c_sh1['id']}", headers=admin)).status_code == 200
    assert (await client.post("/api/v1/kms/rotate", headers=ops_bj)).status_code == 403
    assert (await client.post("/api/v1/kms/rotate", headers=admin)).status_code == 200

    # Role 5: auditor can inspect audit logs & verify chain, DENIED creating candidates / detokenizing / exporting
    assert (await client.get("/api/v1/audit/verify", headers=auditor)).status_code == 200
    assert (await client.get("/api/v1/audit/logs", headers=auditor)).status_code == 200
    assert (
        await client.post(
            "/api/v1/candidates",
            headers=auditor,
            json={"name": "周勇", "phone": "13800040004", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/vault/detokenize",
            headers=auditor,
            json={"token": c_bj1["phone_token"], "reason": "Auditor cannot read plaintext"},
        )
    ).status_code == 403
    assert (
        await client.post(
            "/api/v1/candidates/export",
            headers=auditor,
            json={"city_id": "bj", "reason": "Auditor cannot export"},
        )
    ).status_code == 403


async def test_two_step_approval_workflow_for_detokenize_and_bulk_export(test_env):
    """Verify two-person approval for plaintext PII detokenize & Ops/Admin approval for bulk export."""
    client = test_env["client"]
    rec_bj1 = test_env["staff_headers"]("rec_bj1", "recruiter", cities=["bj"], stations=["bj_s1"])
    sm_bj1 = test_env["staff_headers"]("sm_bj1", "station_manager", cities=["bj"], stations=["bj_s1"])
    sm_bj2 = test_env["staff_headers"]("sm_bj2", "station_manager", cities=["bj"], stations=["bj_s2"])
    ops_bj = test_env["staff_headers"]("ops_bj", "ops", cities=["bj"], stations=["*"])

    cand = (
        await client.post(
            "/api/v1/candidates",
            headers=rec_bj1,
            json={"name": "陈思琪", "phone": "13877778888", "city_id": "bj", "station_id": "bj_s1", "birth_ym": "1997-03"},
        )
    ).json()

    # 1. Recruiter requests detokenize approval
    ap = (
        await client.post(
            "/api/v1/approvals",
            headers=rec_bj1,
            json={
                "action_type": "detokenize",
                "target_resource": cand["phone_token"],
                "reason": "Call rider to confirm arrival",
                "city_id": "bj",
                "station_id": "bj_s1",
            },
        )
    ).json()

    # Out-of-scope station_manager cannot approve
    r_cross = await client.post(
        f"/api/v1/approvals/{ap['id']}/decide",
        headers=sm_bj2,
        json={"decision": "approved"},
    )
    assert r_cross.status_code == 403 and r_cross.json()["code"] == "SCOPE_DENIED"

    # In-scope station_manager approves
    r_ok = await client.post(
        f"/api/v1/approvals/{ap['id']}/decide",
        headers=sm_bj1,
        json={"decision": "approved", "note": "Approved for interview follow-up"},
    )
    assert r_ok.status_code == 200 and r_ok.json()["status"] == "approved"

    # Recruiter can now detokenize with approval_id
    det = await client.post(
        "/api/v1/vault/detokenize",
        headers=rec_bj1,
        json={"token": cand["phone_token"], "reason": "Confirm arrival time", "approval_id": ap["id"]},
    )
    assert det.status_code == 200 and det.json()["value"] == "13877778888"

    # 2. Bulk export requires Ops/Admin approval (station_manager cannot approve export!)
    r_no_ap = await client.post(
        "/api/v1/candidates/export",
        headers=rec_bj1,
        json={"city_id": "bj", "station_id": "bj_s1", "reason": "Weekly station report"},
    )
    assert r_no_ap.status_code == 403 and r_no_ap.json()["code"] == "APPROVAL_REQUIRED"

    exp_ap = (
        await client.post(
            "/api/v1/approvals",
            headers=rec_bj1,
            json={
                "action_type": "export",
                "target_resource": "bj:bj_s1",
                "reason": "Weekly interview roster",
                "city_id": "bj",
                "station_id": "bj_s1",
            },
        )
    ).json()

    # Station manager denied from approving bulk export
    r_sm_exp = await client.post(
        f"/api/v1/approvals/{exp_ap['id']}/decide",
        headers=sm_bj1,
        json={"decision": "approved"},
    )
    assert r_sm_exp.status_code == 403 and r_sm_exp.json()["code"] == "FORBIDDEN_ROLE"

    # Ops approves bulk export
    r_ops_exp = await client.post(
        f"/api/v1/approvals/{exp_ap['id']}/decide",
        headers=ops_bj,
        json={"decision": "approved"},
    )
    assert r_ops_exp.status_code == 200

    # Export now succeeds
    exp_res = await client.post(
        "/api/v1/candidates/export",
        headers=rec_bj1,
        json={"city_id": "bj", "station_id": "bj_s1", "reason": "Weekly interview roster", "approval_id": exp_ap["id"]},
    )
    assert exp_res.status_code == 200
    assert exp_res.json()["count"] == 1
    assert exp_res.json()["records"][0]["phone_masked"] == "138****8888"
