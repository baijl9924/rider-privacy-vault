"""Tests for Module 4: Append-Only Hash-Chain Audit Log, Exact Tamper Detection, and Anomaly Alerts (AC #4)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import pathlib


async def test_audit_hash_chain_tamper_and_deletion_pinpoint_detection(test_env):
    """AC #4: Modifying or deleting ANY audit row is pinpointed with exact seq number by API & CLI script."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")
    auditor = test_env["staff_headers"]("aud_1", "auditor")

    # Generate multiple audit entries (tokenize, rotate, detokenize, candidate create)
    t1 = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13811112222", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()["token"]
    await client.post("/api/v1/kms/rotate", headers=admin)
    await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": t1, "reason": "Audit chain baseline verification"},
    )
    await client.post(
        "/api/v1/candidates",
        headers=admin,
        json={"name": "刘建军", "phone": "13833334444", "city_id": "bj", "station_id": "bj_s1"},
    )

    # Baseline verification passes
    v_ok = await client.get("/api/v1/audit/verify", headers=auditor)
    assert v_ok.status_code == 200
    assert v_ok.json()["valid"] is True
    assert v_ok.json()["checked_count"] >= 4

    # Directly tamper with row seq=2 in SQLite
    conn = sqlite3.connect(test_env["db_file"])
    conn.execute("UPDATE audit_logs SET reason = 'MALICIOUS_EDIT' WHERE seq = 2")
    conn.commit()
    conn.close()

    v_tampered = await client.get("/api/v1/audit/verify", headers=auditor)
    assert v_tampered.status_code == 200
    body = v_tampered.json()
    assert body["valid"] is False
    issue_map = {(i["seq"], i["issue_type"]) for i in body["issues"]}
    assert (2, "hash_mismatch") in issue_map

    # Also verify standalone CLI script pinpoints seq=2 and exits with non-zero code (2)
    script = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_chain.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--database-url", f"sqlite+aiosqlite:///{test_env['db_file']}"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    cli_report = json.loads(proc.stdout)
    assert cli_report["valid"] is False
    assert any(i["seq"] == 2 and i["issue_type"] == "hash_mismatch" for i in cli_report["issues"])

    # Also test deleting a row triggers sequence_gap + prev_hash_broken
    conn = sqlite3.connect(test_env["db_file"])
    conn.execute("DELETE FROM audit_logs WHERE seq = 3")
    conn.commit()
    conn.close()
    v_gap = (await client.get("/api/v1/audit/verify", headers=auditor)).json()
    assert v_gap["valid"] is False
    assert any(i["seq"] == 3 and i["issue_type"] == "sequence_gap" for i in v_gap["issues"])


async def test_anomaly_alerts_for_burst_views_exports_and_denied_spikes(test_env):
    """Verify sliding-window anomaly alerts fire for burst plaintext views, burst exports, and denied spikes."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_burst", "admin")
    rec_rogue = test_env["staff_headers"]("rogue_rec", "recruiter", cities=["bj"], stations=["bj_s1"])
    auditor = test_env["staff_headers"]("aud_1", "auditor")

    tok = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13899990000", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()["token"]

    # Threshold in conftest is 4 views -> perform 4 rapid detokenizations
    for idx in range(4):
        res = await client.post(
            "/api/v1/vault/detokenize",
            headers=admin,
            json={"token": tok, "reason": f"Burst review #{idx + 1}"},
        )
        assert res.status_code == 200

    # Threshold in conftest is 2 exports -> perform 2 rapid exports
    for idx in range(2):
        res = await client.post(
            "/api/v1/candidates/export",
            headers=admin,
            json={"city_id": "bj", "reason": f"Burst export #{idx + 1}"},
        )
        assert res.status_code == 200

    # Threshold for denied spike is 3 -> rogue recruiter attempts 3 unauthorized detokenizations
    for idx in range(3):
        res = await client.post(
            "/api/v1/vault/detokenize",
            headers=rec_rogue,
            json={"token": tok, "reason": f"Unapproved probe #{idx + 1}"},
        )
        assert res.status_code == 403

    alerts = (await client.get("/api/v1/audit/alerts", headers=auditor)).json()
    types = {a["alert_type"] for a in alerts}
    assert "burst_view" in types
    assert "burst_export" in types
    assert "denied_spike" in types

    # Auditor acknowledges an alert
    ack = await client.post(f"/api/v1/audit/alerts/{alerts[0]['id']}/ack", headers=auditor)
    assert ack.status_code == 200 and ack.json()["acknowledged"] is True


async def test_audit_retention_minimum_six_months_enforced(test_env):
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")

    # Attempting to reduce audit retention below 180 days (4320 hours) must fail
    bad = await client.put(
        "/api/v1/retention/policies/audit_log",
        headers=admin,
        json={"retention_hours": 30 * 24, "action": "retain"},
    )
    assert bad.status_code == 400 and bad.json()["code"] == "AUDIT_RETENTION_TOO_SHORT"

    # Attempting to raise minor_pii retention above 24 hours must fail
    bad_minor = await client.put(
        "/api/v1/retention/policies/minor_pii",
        headers=admin,
        json={"retention_hours": 48, "action": "delete"},
    )
    assert bad_minor.status_code == 400 and bad_minor.json()["code"] == "MINOR_RETENTION_TOO_LONG"
