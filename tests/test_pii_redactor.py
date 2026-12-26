"""Tests for Module 2: Chinese/multilingual PII Redaction SDK & 220-sample AC #2 benchmark."""

from __future__ import annotations

import pathlib

import pytest

from pii_redactor import (
    PIIRedactor,
    luhn_check,
    mask_name,
    mask_phone,
    validate_cn_id_card,
)
from packages.pii_redactor.benchmarks.run_benchmark import evaluate_dataset


def test_id_card_and_luhn_validators():
    assert validate_cn_id_card("110105199003071239") is True
    assert validate_cn_id_card("110105 19900307 1239") is True
    assert validate_cn_id_card("110105199003071234") is False  # bad checksum
    assert validate_cn_id_card("110105199002301239") is False  # invalid Feb 30

    assert luhn_check("6222021000259259074") is True
    assert luhn_check("6222021000259259075") is False
    assert luhn_check("8888888888888888") is False


def test_contract_masking_rules():
    assert mask_phone("13812348000") == "138****8000"
    assert mask_phone("+86 138-1234-8000") == "138****8000"
    assert mask_name("王小明") == "王**"
    assert mask_name("王明") == "王*"
    assert mask_name("Alex Chen") == "A*** C***"


def test_redaction_dedup_and_controlled_restoration():
    redactor = PIIRedactor()
    sample = "你好，我叫张明远，手机138-1234-5678，备用还是138 1234 5678，住在北京市朝阳区望京SOHO T1座1205室。"
    res = redactor.redact(sample)

    assert "张明远" not in res.redacted_text
    assert "138-1234-5678" not in res.redacted_text
    assert "1205室" not in res.redacted_text
    assert "〔姓名_1〕" in res.redacted_text
    # Same normalized phone deduplicated to 〔手机号_1〕
    assert res.redacted_text.count("〔手机号_1〕") == 2
    assert "〔详细地址_1〕" in res.redacted_text

    # Unauthenticated plaintext restoration MUST raise PermissionError
    with pytest.raises(PermissionError):
        redactor.restore(res.redacted_text, res.placeholder_map, authorized=False)

    # Masked-only restoration works safely without plaintext exposure
    masked_out = redactor.restore(res.redacted_text, res.placeholder_map, masked_only=True)
    assert "张**" in masked_out
    assert "138****5678" in masked_out
    assert "138-1234-5678" not in masked_out

    # Authorized restoration recovers original text and triggers audit callback
    hook_calls = []
    restored = redactor.restore(
        res.redacted_text,
        res.placeholder_map,
        authorized=True,
        audit_hook=lambda keys, ok: hook_calls.append((keys, ok)),
    )
    assert "张明远" in restored
    assert "138-1234-5678" in restored
    assert len(hook_calls) == 1 and hook_calls[0][1] is True


def test_220_sample_synthetic_benchmark_meets_ac2_thresholds():
    """AC #2: >=200 synthetic samples; Phone & ID recall = 100%; Name & Address recall >= 95%; low FPR."""
    dataset_path = (
        pathlib.Path(__file__).resolve().parents[1]
        / "packages"
        / "pii_redactor"
        / "benchmarks"
        / "dataset_220.json"
    )
    metrics = evaluate_dataset(dataset_path)
    assert metrics["total_samples"] >= 200
    assert metrics["per_type"]["手机号"]["recall"] == 1.0
    assert metrics["per_type"]["身份证号"]["recall"] == 1.0
    assert metrics["per_type"]["银行卡号"]["recall"] >= 0.95
    assert metrics["per_type"]["姓名"]["recall"] >= 0.95
    assert metrics["per_type"]["详细地址"]["recall"] >= 0.95
    assert metrics["negative_sample_fpr"] <= 0.05
    assert metrics["overall"]["false_discovery_rate"] <= 0.05


async def test_redaction_http_api(test_env):
    client = test_env["client"]
    rec = test_env["staff_headers"]("rec_1", "recruiter", cities=["bj"], stations=["bj_s1"])
    r = await client.post(
        "/api/v1/redact",
        headers=rec,
        json={"text": "英文名：Robert O'Connor，电话+86 139 8765 4321"},
    )
    assert r.status_code == 200
    body = r.json()
    assert "〔姓名_1〕" in body["redacted_text"]
    assert "〔手机号_1〕" in body["redacted_text"]

    # Masked restore via API
    rm = await client.post(
        "/api/v1/restore",
        headers=rec,
        json={"redacted_text": body["redacted_text"], "placeholder_map": body["placeholder_map"], "masked_only": True},
    )
    assert rm.status_code == 200
    assert "139****4321" in rm.json()["text"]
