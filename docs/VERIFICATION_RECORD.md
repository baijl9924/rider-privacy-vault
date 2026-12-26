# 验收标准（AC #0–#8）可复现验证记录

本文档记录全部验收标准的执行命令、输入条件、期望结果与实测输出，在干净机器上按以下命令复跑均可得到一致结论。所有数据均为 100% 合成数据。

---

## 验收对照总表

| AC | 验收项 | 覆盖测试 / 脚本 | 实测结果 |
|---|---|---|---|
| **AC #0** | 源码仓库 + README + 一键启动 | `docker compose config` + `uvicorn app.main:app` + `scripts/smoke_test_live.py` | **PASS**（35 个 OpenAPI 路径，`/healthz` 200 OK） |
| **AC #1** | tokenize/detokenize 契约可用、直查库无明文、密钥轮换后旧数据仍可解密（含 SM4-GCM） | `tests/test_vault_and_kms.py` | **PASS**（SQL dump 与原始 DB 文件 0 明文；KEK v1→v2→v3 轮换及 rewrap 后全量可解） |
| **AC #2** | 随仓 ≥200 条合成样本；手机/身份证召回 100%，姓名/地址 ≥95%，写明误报率 | `packages/pii_redactor/benchmarks/run_benchmark.py`（220 条样本） | **PASS**（手机 100%、身份证 100%、银行卡 100%、姓名 100%、地址 100%、负样本误报率 0.00%） |
| **AC #3** | detokenize 无权限或未写理由被拒，两种情况都写审计 | `test_detokenize_denied_missing_reason_and_unauthorized_both_audited` | **PASS**（缺理由 400、无审批 403、审计员 403 全部落库 `outcome=denied`） |
| **AC #4** | 篡改审计日志任意一行后，校验脚本能指出被篡改位置 | `test_audit_hash_chain_tamper_and_deletion_pinpoint_detection` + `scripts/verify_audit_chain.py` | **PASS**（直接 SQL 修改 `seq=2` 或删除 `seq=3` 均被 API 与 CLI 精确定位并返回退出码 2） |
| **AC #5** | 时间快进执行清理任务、到期删/匿名化并留记录、撤回同意即删 | `tests/test_retention_and_dsar.py` | **PASS**（+25h 删未成年人、+31d 删对话、+91d 匿名未录用保留已录用；撤回同意即时粉碎并生成 `DeletionReceipt`） |
| **AC #6** | 越权访问其他城市/站点数据被拒，5 个角色全覆盖 | `tests/test_rbac_and_scope.py` + `test_non_admin_roles_cannot_rotate_kms_or_update_retention` | **PASS**（`recruiter` / `station_manager` / `ops` / `admin` / `auditor` 全部覆盖，跨城/跨站返回 `403 SCOPE_DENIED`） |
| **AC #7** | 依赖扫描与 OWASP 自测报告随仓提交，无未处理高危项 | `scripts/audit_dependencies.py` + `scripts/security_selftest.py` + `docs/SECURITY_SELF_TEST.md` | **PASS**（39 个依赖 0 GPL/AGPL、0 OSV 漏洞；OWASP 渗透自测 10/10 PASS） |
| **AC #8** | 单元测试一条命令全绿 + 验证记录 | `pytest` | **PASS（53 passed, 0 failed, 0 warnings）** |

---

## 详细命令与实测输出记录

### 1. 一条命令全绿测试（AC #1–#6, #8）
```bash
pytest
```
实测输出摘要：
```text
collected 53 items
...
tests/test_vault_and_kms.py::test_tokenize_detokenize_and_direct_db_no_plaintext PASSED
tests/test_vault_and_kms.py::test_sm4_gcm_national_cipher_and_standard_vector PASSED
tests/test_vault_and_kms.py::test_kms_key_rotation_and_rewrap_preserves_old_data_decryption PASSED
tests/test_vault_and_kms.py::test_detokenize_denied_missing_reason_and_unauthorized_both_audited PASSED
tests/test_vault_and_kms.py::test_hashicorp_vault_kms_adapter_protocol PASSED
============================== 53 passed in 22.8s ==============================
```

### 2. 220 条合成样本脱敏基准测试（AC #2）
```bash
python packages/pii_redactor/benchmarks/run_benchmark.py
```
实测输出：
```json
{
  "total_samples": 220,
  "positive_samples": 175,
  "hard_negative_samples": 45,
  "negative_sample_false_positive_count": 0,
  "negative_sample_fpr": 0.0,
  "overall": {
    "tp": 560,
    "fp": 0,
    "fn": 0,
    "precision": 1.0,
    "recall": 1.0,
    "f1": 1.0,
    "false_discovery_rate": 0.0
  },
  "per_type": {
    "手机号": {"tp": 175, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "false_discovery_rate": 0.0},
    "身份证号": {"tp": 55, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "false_discovery_rate": 0.0},
    "银行卡号": {"tp": 45, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "false_discovery_rate": 0.0},
    "姓名": {"tp": 175, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "false_discovery_rate": 0.0},
    "详细地址": {"tp": 110, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "false_discovery_rate": 0.0}
  }
}
```

### 3. OpenAPI 3.1 契约导出
```bash
python scripts/export_openapi.py
```
实测输出：
```text
Exported OpenAPI schema (35 paths) to docs/openapi.json
```

### 4. 依赖许可证与 OSV.dev 实时漏洞扫描（AC #7）
```bash
python scripts/audit_dependencies.py
```
实测输出摘要：
```json
{
  "total_packages_audited": 39,
  "license_violations_gpl_agpl_lgpl": [],
  "version_baseline_warnings": [],
  "osv_vulnerabilities": [],
  "status": "PASS"
}
```

### 5. 自动化 OWASP Top 10 & 渗透自测（AC #7）
```bash
python scripts/security_selftest.py
```
实测输出摘要：
```json
{
  "total_checks": 10,
  "passed": 10,
  "failed": 0,
  "status": "PASS"
}
```

### 6. Docker Compose 配置校验与实机 HTTP 冒烟验证（AC #0）
```bash
docker compose config >/dev/null && echo "DOCKER_COMPOSE_CONFIG_VALID"
uvicorn app.main:app --host 127.0.0.1 --port 8000 &
python scripts/smoke_test_live.py --base-url http://127.0.0.1:8000
```
实测输出：
```json
{
  "status": "PASS",
  "base_url": "http://127.0.0.1:8000",
  "openapi_paths": 35,
  "masked_phone": "138****8000",
  "kms_rotated_to": 2,
  "audit_checked_entries": 3,
  "audit_chain_valid": true
}
```
