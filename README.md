# Rider Privacy Vault — 骑手招聘 Agent 化信息收集平台 · 任务 5/5：数据安全与合规模块

[![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

面向「骑手招聘 Agent 化信息收集平台」的可运行、生产级 **数据安全与合规模块（任务 5/5）**，严格遵循 **「共用接口契约 v1」** 与全部 9 项验收标准（AC #0–#8）。所有依赖均为 MIT / Apache-2.0 / BSD / PSF / PostgreSQL 许可，**零 GPL / AGPL / LGPL 依赖**；全部测试与样本均为 100% 合成数据。

---

## 核心模块一览

| 模块 | 实现位置 | 关键能力 |
|---|---|---|
| **1. 个人信息保险箱 + KMS** | `app/security/crypto.py`, `app/security/kms.py`, `app/services/vault_service.py`, `app/api/vault.py` | 字段级 **AES-256-GCM** 与可选国密 **SM4-GCM**（通过 GB/T 32907-2016 标准测试向量验证）；每条记录独立随机 DEK + AAD 绑定；密钥经可插拔 `KMSAdapter`（`LocalFileKMSAdapter` 独立密钥文件 + `HashiCorpVaultKMSAdapter` Vault Transit HTTP 协议）与业务库物理分离；支持在线密钥轮换（`POST /api/v1/kms/rotate`）与历史数据无缝解密及批量重包裹（`POST /api/v1/kms/rewrap`）；契约掩码（`138****8000` / `王**`）。 |
| **2. 中文/多语种脱敏 Python SDK** | `packages/pii_redactor/` | 零外部依赖独立可安装 Python 包（供任务 1、任务 3 直接 `pip install -e packages/pii_redactor` 调用）；上下文感知识别中文姓名（320+ 单姓 + 40 复姓）、少数民族间隔号姓名、外文姓名（支持连字符/撇号如 `Robert O'Connor`、`Jean-Luc Picard`）、中国大陆手机号（含空格/连字符/点号/`+86`/全角数字）、18 位身份证号（GB 11643-1999 校验码校验）、银行卡号（Luhn + BIN/上下文校验）及详细地址；替换为 `〔类型_序号〕` 占位符并支持受控可逆回填与脱敏回填；随仓提供 **220 条合成测试样本与自动基准脚本**。 |
| **3. RBAC + 城市/站点数据范围 + 审批** | `app/security/auth.py`, `app/security/deps.py`, `app/api/approvals.py`, `app/api/candidates.py` | 员工端 **Bearer JWT** + 求职者端 **会话令牌**；5 种角色（`recruiter` / `station_manager` / `ops` / `admin` / `auditor`）+ 城市/站点数据范围 FastAPI 依赖项；越权访问全部拦截（`403 SCOPE_DENIED` / `FORBIDDEN_ROLE`）并写入审计；查看明文与批量导出强制执行**双人审批**（禁止自批、站长仅批单站查看、批量导出须运营/管理员审批）。 |
| **4. 不可篡改哈希链审计 + 异常告警** | `app/services/audit_service.py`, `app/api/audit.py`, `scripts/verify_audit_chain.py` | 全量记录 `view` / `modify` / `export` / `delete` / `config_change`（含拒绝事件）；只追加 SHA-256 哈希链（PostgreSQL 层内置 `BEFORE UPDATE OR DELETE` 触发器防篡改）；接口 `GET /api/v1/audit/verify` 与独立 CLI 脚本可精确定位被篡改/删除的行号 `seq`；内置滑动窗口异常检测（Redis ZSET + 内存回退），针对单人短时间大量查看、大量导出或高频越权自动触发告警；强制保留期 ≥ 6 个月（180 天）。 |
| **5. 保留期与自动删除/匿名化引擎** | `app/services/retention_service.py`, `app/api/retention.py` | 可配置分类保留期（未录用候选人默认 90 天、对话原文 30 天、**未成年人信息 ≤ 24 小时**、审计日志 ≥ 180 天）；支持 `as_of` 时间快进参数做确定性清理验证；对过期数据执行加密粉碎（Cryptographic Shredding）与候选人匿名化；**撤回同意即刻删除**；每次删除生成不可抵赖的 `DeletionReceipt` 并串联审计链。 |
| **6. 同意记录与 PIPL 权利请求（DSAR）** | `app/services/consent_dsar_service.py`, `app/api/consent_dsar.py` | 记录同意版本号、时间戳、渠道与 IP 哈希；支持 `view`（查看）/ `rectify`（更正并粉碎旧令牌）/ `delete`（立即粉碎）/ `export_copy`（带 SHA-256 校验和的可携带 JSON 副本）四类权利请求与法定 SLA 时限状态跟踪（`on_track` / `due_soon` / `overdue` / `completed`）。 |
| **7. Outbox Webhook + Mock 任务 1 + 安全自测** | `app/services/outbox_service.py`, `app/services/llm_guard_service.py`, `app/api/mock_agent.py`, `scripts/audit_dependencies.py`, `scripts/security_selftest.py` | 遵循契约 v1 的 Transactional Outbox + **HMAC-SHA256** Webhook 签名分发；内置可配置 OpenAI 兼容大模型客户端（默认本地 Mock，可无缝切换 vLLM / DeepSeek / 通义千问，外发前强制脱敏门禁）；完整依赖许可/漏洞审计与 OWASP Top 10 渗透自测报告。 |

---

## 一键启动（Quick Start）

### 方式 A：Docker Compose 一键启动（PostgreSQL 16 + pgvector + Redis 7.2 + Python 3.12 API）

```bash
cp .env.example .env
docker compose up --build -d
# 验证服务健康状态与 OpenAPI 文档
curl http://127.0.0.1:8000/healthz
# 浏览器打开 http://127.0.0.1:8000/docs 查看完整 OpenAPI 3.1 交互文档
```

> 如需启用 HashiCorp Vault Transit KMS 联调模式：
> ```bash
> KMS_PROVIDER=vault docker compose --profile vault up --build -d
> ```

### 方式 B：本地 Python 零外部数据库快速启动（SQLite + LocalFileKMS）

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install --no-deps -e packages/pii_redactor

uvicorn app.main:app --host 127.0.0.1 --port 8000
```

---

## 一条命令全绿验证（Automated Verification）

```bash
# 1. 运行全部自动化单测与契约集成测试
pytest

# 2. 运行 220 条合成样本 PII 脱敏准确率与误报率基准
python packages/pii_redactor/benchmarks/run_benchmark.py

# 3. 运行依赖许可（零 GPL/AGPL）与漏洞审计
python scripts/audit_dependencies.py

# 4. 运行自动化 OWASP Top 10 & 渗透自测
python scripts/security_selftest.py

# 5. 对运行中的服务执行端到端 HTTP 冒烟验证
python scripts/smoke_test_live.py --base-url http://127.0.0.1:8000
```

---

## API 路由清单（前缀 `/api/v1`，统一错误体 `{code, message}`）

- **认证**：`POST /api/v1/auth/staff/token`（员工 Bearer JWT）、`POST /api/v1/auth/candidate/session`（求职者会话令牌）
- **保险箱与 KMS**：`POST /api/v1/vault/tokenize`、`POST /api/v1/vault/detokenize`、`GET /api/v1/vault/mask/{token}`、`GET /api/v1/kms/status`、`POST /api/v1/kms/rotate`、`POST /api/v1/kms/rewrap`
- **脱敏 HTTP 封装**：`POST /api/v1/redact`、`POST /api/v1/restore`
- **候选人与审批（契约 v1）**：`POST /api/v1/candidates`、`GET /api/v1/candidates`、`GET /api/v1/candidates/{candidate_id}`、`POST /api/v1/candidates/export`、`POST /api/v1/approvals`、`POST /api/v1/approvals/{approval_id}/decide`、`GET /api/v1/approvals`
- **审计与告警**：`GET /api/v1/audit/logs`、`GET /api/v1/audit/verify`、`GET /api/v1/audit/alerts`、`POST /api/v1/audit/alerts/{alert_id}/ack`
- **保留期与删除**：`GET /api/v1/retention/policies`、`PUT /api/v1/retention/policies/{category}`、`POST /api/v1/retention/run`、`GET /api/v1/retention/receipts`
- **同意与 DSAR**：`POST /api/v1/consents`、`GET /api/v1/consents/{candidate_id}`、`POST /api/v1/consents/withdraw`、`POST /api/v1/dsar`、`GET /api/v1/dsar`、`GET /api/v1/dsar/{request_id}`、`POST /api/v1/dsar/{request_id}/process`
- **Outbox Webhook 与 Mock Agent**：`POST /api/v1/webhooks/subscriptions`、`GET /api/v1/webhooks/outbox`、`POST /api/v1/webhooks/dispatch`、`POST /api/v1/agent/sessions`、`POST /api/v1/agent/sessions/{session_id}/messages`

---

## 随仓交付文档

- [OpenAPI 3.1 契约文件 (`docs/openapi.json`)](docs/openapi.json)
- [220 条合成样本脱敏基准报告 (`docs/PII_BENCHMARK_REPORT.md`)](docs/PII_BENCHMARK_REPORT.md)
- [安全自测与依赖/OWASP/渗透报告 (`docs/SECURITY_SELF_TEST.md`)](docs/SECURITY_SELF_TEST.md)
- [AC #0–#8 完整可复现验证记录 (`docs/VERIFICATION_RECORD.md`)](docs/VERIFICATION_RECORD.md)
