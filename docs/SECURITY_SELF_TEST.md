# 安全自测报告（依赖扫描 · OWASP Top 10 自测 · 渗透自测）

> 对应需求第 7 项与验收标准 AC #7：**依赖漏洞与开源许可扫描、OWASP Top 10 自测清单与结果、渗透自测报告（含发现与修复），无未处理的高危项。**
>
> 范围说明：本报告覆盖任务 5/5（`rider-privacy-vault` 服务及 `packages/pii_redactor` SDK）的工程安全自测；不含等保测评与第三方渗透测试（由发单方另行安排）。

---

## 1. 依赖开源许可与漏洞审计

复跑命令：
```bash
python scripts/audit_dependencies.py
```

### 1.1 许可证合规结论（零 GPL / AGPL / LGPL）

| 核心运行依赖 | 锁定版本 | 许可证 | 合规结论 |
|---|---:|---|---|
| `fastapi` | `0.168.5` | MIT | PASS |
| `starlette` | `1.11.2` | BSD-3-Clause | PASS |
| `uvicorn` | `0.58.0` | BSD-3-Clause | PASS |
| `pydantic` / `pydantic-core` | `2.14.4` / `2.50.5` | MIT | PASS |
| `pydantic-settings` | `2.16.4` | MIT | PASS |
| `SQLAlchemy` | `2.1.10` | MIT | PASS |
| `asyncpg` | `0.32.0` | Apache-2.0 | PASS（规避 LGPL 的 `psycopg`/`psycopg2`） |
| `aiosqlite` | `0.22.1` | MIT | PASS |
| `cryptography` | `51.0.1` | Apache-2.0 OR BSD-3-Clause | PASS（原生 OpenSSL AES-256-GCM & SM4-GCM） |
| `PyJWT` | `2.15.1` | MIT | PASS（规避存在历史 CVE 的 `python-jose`） |
| `redis` | `8.2.1` | MIT | PASS |
| `httpx` / `httpcore` | `0.29.0` / `1.0.9` | BSD-3-Clause | PASS |
| `pii-redactor`（本仓 SDK） | `1.0.0` | MIT | PASS（零外部依赖，仅用 Python 标准库） |

> 透明说明：测试与 HTTP 客户端 `httpx` 的间接证书包 `certifi` 为 Mozilla Public License 2.0（MPL-2.0，仅含根证书清单，非 GPL/AGPL）。全部 39 个直接与间接依赖中 **GPL / AGPL / LGPL 违规项 = 0**。

### 1.2 已知漏洞扫描结论（OSV.dev 实时批量查询）
- `scripts/audit_dependencies.py` 对全部 39 个已安装依赖执行基线安全版本校验与 OSV.dev 实时批量漏洞查询。
- 关键安全包均已升级锁定至零已知 CVE 版本（`cryptography==51.0.1`、`starlette==1.11.2`、`PyJWT==2.15.1`、`fastapi==0.168.5`、`SQLAlchemy==2.1.10`）。
- **实时 OSV.dev 漏洞数 = 0（`status: PASS`），未处理的高危/严重依赖漏洞 = 0**。

---

## 2. OWASP Top 10 (2021) + LLM06 自测清单与自动化证据

复跑命令：
```bash
python scripts/security_selftest.py
pytest
```

| 编号 | OWASP 风险类别 | 防护设计与代码落点 | 自动化验证用例 | 结果 |
|---|---|---|---|---|
| **A01** | Broken Access Control（失效的访问控制） | 5 角色 RBAC（`require_roles`）+ 城市/站点数据范围隔离（`enforce_data_scope`）+ 求职者会话仅限本人（`_check_candidate_or_staff_access`）+ 明文/导出强制双人审批。 | `PT-01`, `PT-02`, `test_all_five_roles_and_cross_city_station_scope_enforcement`, `test_candidate_session_isolation_and_auth_hardening` | **PASS** |
| **A02** | Cryptographic Failures（加密机制失效） | 字段级信封加密（每条 PII 独立随机 256-bit DEK + 96-bit 随机 Nonce，AES-256-GCM / SM4-GCM + `token\|type` AAD 绑定）；KEK 独立存储于 KMS 文件（`0600`）或 HashiCorp Vault，与业务库物理分离；直查 DB 文件与 SQL 导出均无明文。 | `PT-03`, `test_tokenize_detokenize_and_direct_db_no_plaintext`, `test_aead_tampered_ciphertext_or_aad_rejected`, `test_sm4_gcm_national_cipher_and_standard_vector` | **PASS** |
| **A03** | Injection（注入） | 全部数据库查询通过 SQLAlchemy 2.0 参数化 ORM 执行；Pydantic v2 严格字段类型、正则（`birth_ym`）与长度限制；无 `eval` / `exec` / 字符串拼接 SQL。 | `PT-04`, `test_shared_contract_v1_openapi_and_unified_error_format` | **PASS** |
| **A04** | Insecure Design（不安全设计） | 最小必要收集原则；双人审批强制**职责分离**（`requester_id != approver_id`）；站长仅可批单站查看不可批批量导出；未成年人自动 ≤24 小时删除；审计日志保留期下限锁定 ≥180 天。 | `PT-05`, `test_two_step_approval_workflow_for_detokenize_and_bulk_export`, `test_audit_retention_minimum_six_months_enforced` | **PASS** |
| **A05** | Security Misconfiguration（安全配置错误） | 统一安全响应头（`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`）；统一 `{code, message}` 异常处理屏蔽堆栈泄漏；Dockerfile 非 root 用户运行（`appuser`），`/srv/kms` 权限 `0700`；生产环境禁用本地发证接口。 | `PT-06`, `app/main.py`, `Dockerfile` | **PASS** |
| **A06** | Vulnerable & Outdated Components（易受攻击组件） | 锁定版本 `requirements.txt` + `scripts/audit_dependencies.py` 自动化许可与漏洞扫描；选用 `PyJWT` 替代 `python-jose`、选用 `asyncpg` 替代 `psycopg2`。 | `scripts/audit_dependencies.py` | **PASS** |
| **A07** | Identification & Authentication Failures（认证失效） | 员工 Bearer JWT 与求职者会话令牌按 `token_type` 严格隔离；显式校验 JWT Header 算法白名单（拒绝 `alg: none` 与算法混淆）；强制校验 `exp`/`iat` 过期时间与签名。 | `PT-07`, `test_candidate_session_isolation_and_auth_hardening` | **PASS** |
| **A08** | Software & Data Integrity Failures（数据完整性失效） | Outbox Webhook 全部采用 `<timestamp>.<body>` 的 **HMAC-SHA256** 签名与常量时间比对（`hmac.compare_digest`）；AEAD 认证标签防密文篡改；审计日志 SHA-256 哈希链防篡改。 | `PT-08`, `test_outbox_hmac_sha256_webhook_dispatch_and_signature_verification`, `test_aead_tampered_ciphertext_or_aad_rejected` | **PASS** |
| **A09** | Security Logging & Monitoring Failures（日志与监控不足） | 全量记录查看/修改/导出/删除/配置变更（含无权限、缺理由等全部拒绝尝试）；日志不落明文 PII；只追加 SHA-256 哈希链 + PostgreSQL 触发器禁 UPDATE/DELETE；实时滑动窗口检测高频查看/导出/越权并生成告警。 | `PT-09`, `test_audit_hash_chain_tamper_and_deletion_pinpoint_detection`, `test_anomaly_alerts_for_burst_views_exports_and_denied_spikes` | **PASS** |
| **A10** | Server-Side Request Forgery (SSRF) | Webhook 订阅与 KMS Vault 地址均限定由 `admin`/`ops` 配置或服务端环境变量注入，不对普通求职者/招聘专员开放任意 URL 回调；默认 LLM 为 `local_mock` 零外网请求。 | `app/api/webhooks.py`, `app/services/llm_guard_service.py` | **PASS** |
| **LLM06** | Sensitive Information Disclosure（大模型敏感信息泄漏） | `LLMGuardService` 在调用任何 OpenAI 兼容模型前强制经 `PIIRedactor.redact()` 脱敏为 `〔类型_序号〕`，并设二次高危 PII 泄漏拦截门禁（手机号/身份证/银行卡残余即阻断外发）。 | `PT-10`, `test_mock_agent_session_redacts_before_llm_and_handles_minor_end_action` | **PASS** |

---

## 3. 渗透自测发现与修复记录

在开发与渗透自测过程中主动发现并闭环修复了以下 4 个具体问题（当前未修复的高危/中危项均为 **0**）：

| 编号 | 严重级别 | 自测发现的问题 | 修复措施 | 回归验证 |
|---|---|---|---|---|
| **FIND-01** | **高危（已修复）** | 在首个脱敏原型中，手机号左边界检查使用了 `str.isalnum()`；由于 Python 对中文字符返回 `True`，导致紧跟中文标签的号码（如 `手机号13810001000`）未被识别而可能漏入大模型。 | 将左边界检查收紧为 `ch.isascii() and ch.isalnum()`，仅阻断 ASCII 订单号拼接（如 `ORD13812345678`），220 条合成样本手机号召回率提升至 **100.00%**。 | `test_220_sample_synthetic_benchmark_meets_ac2_thresholds` PASS |
| **FIND-02** | **高危（已修复）** | 初始驱动选型评估时，常见 PostgreSQL 驱动 `psycopg2` / `psycopg` 为 LGPL 许可，且 `python-jose` 存在算法混淆历史 CVE。 | 切换为 **Apache-2.0 的 `asyncpg`** 与 **MIT 的 `PyJWT`**，并在 `decode_staff_jwt` / `decode_candidate_session_token` 中增加 `header["alg"] == algorithm` 显式白名单，拦截 `alg: none`。 | `PT-07`, `scripts/audit_dependencies.py` PASS |
| **FIND-03** | **中危（已修复）** | 运营/站长角色理论上可能为自己发起的 PII 查看/导出申请执行自审批，绕过双人复核设计。 | 在 `POST /api/v1/approvals/{id}/decide` 中强制校验 `row.requester_id != principal.user_id`（拒绝返回 `403 SELF_APPROVAL_FORBIDDEN` 并写入审计链），同时限定站长不可审批批量导出。 | `PT-05`, `test_two_step_approval_workflow_for_detokenize_and_bulk_export` PASS |
| **FIND-04** | **中危（已修复）** | 审计日志若仅靠应用层限制，仍面临数据库直连恶意 `UPDATE` / `DELETE` 篡改风险。 | 除在 PostgreSQL 初始化时自动创建 `BEFORE UPDATE OR DELETE` 阻断触发器外，实现全字段规范 JSON 的 SHA-256 哈希链与独立离线校验脚本 `scripts/verify_audit_chain.py`，任意行被改或删除均可精确定位 `seq` 与错误类型（`hash_mismatch` / `prev_hash_broken` / `sequence_gap`）。 | `PT-09`, `test_audit_hash_chain_tamper_and_deletion_pinpoint_detection` PASS |
| **FIND-05** | **高危（已修复）** | 首次运行 `scripts/audit_dependencies.py` 调用 OSV.dev 实时查询，检出旧版 `cryptography 44.0.3`、`PyJWT 2.10.1`、`starlette 0.46.2` 存在历史披露漏洞（`GHSA-*` / `PYSEC-2026-*`）。 | 全量升级并锁定至最新补丁版（`cryptography==51.0.1`、`PyJWT==2.15.1`、`fastapi==0.168.5` / `starlette==1.11.2`、`SQLAlchemy==2.1.10`、`redis==8.2.1`），重新扫描 OSV.dev 漏洞归零。 | `scripts/audit_dependencies.py` -> `0 vulns, PASS` |

---

## 4. 结论
- **自动化渗透自测结果**：`10 / 10 PASS`（详见 `python scripts/security_selftest.py` 输出与 `docs/VERIFICATION_RECORD.md`）。
- **未处理的高危/严重安全问题**：`0`。
