# VinSOC — AI Security Platform

Nền tảng bảo mật AI Agent và Giám sát An ninh mạng (SOC) tích hợp hai dự án thành phần trong một **Modular Monorepo**, kết nối liên thông qua hợp đồng sự kiện bảo mật chuẩn hóa (`packages/shared-schemas/security_event.py`):

1. **Project 01 — AgentShield (`projects/01-secure-agent/`)**: AI Agent Security Gateway, `PydanticAI` Runtime, Defense-in-Depth Security Engine (T01–T07), Tool Sandbox Boundary, Human-in-the-Loop Approval Workflow và Tamper-Evident Hash-Chained Audit Log (T08).
2. **Project 02 — AIGuard SOC (`projects/02-aiguard-soc/`)**: Hệ thống thu thập log bảo mật (`POST /api/v1/ingest`), Rule & Correlation Engine, và RAG Investigation Copilot (Qdrant + Evidence-based Incident Reports).

---

## Kiến trúc Tổng thể

```text
+----------------------------------------------------------------------------------+
|                       PROJECT 01: AgentShield (Secure Agent)                     |
|                                                                                  |
|  [React TS Hardened UI]  --->  [FastAPI Security Gateway + JWT/RBAC + RateLimit] |
|   - ChatUI (PII/Approval)           |                                            |
|   - ApprovalQueue (HITL)            v                                            |
|   - SecurityLogs (Verify T08)  [Input Guards: T01 Injection + T04 PII Masking]   |
|                                     |                                            |
|                                     v                                            |
|                                [PydanticAI Runtime (RunContext[Deps])]           |
|                                     |                                            |
|                                     v                                            |
|                +----------------------------------------------+                  |
|                |   TOOL SANDBOX BOUNDARY (@require_tool_auth) |                  |
|                |  RBAC + Allowlist (T06) + HITL TOCTOU (T07)  |                  |
|                +----------------------+-----------------------+                  |
|                                       |                                          |
|                       +---------------+---------------+                          |
|                       v                               v                          |
|         [file_reader (Jail + T02)]       [db_query (Read-Only + Allowlist)]      |
|                                                                                  |
|  [AuditLogger: SHA-256 Hash Chain (Append-Only DB Trigger + ORM Guard)]          |
|         |                                                                        |
|         +---> [Transactional Outbox] ---> [SOCEventExporter (httpx + CB)]        |
+-------------------------------------------------------|--------------------------+
                                                        | HTTPS POST /api/v1/ingest
                                                        | (security_event.py v1.0)
                                                        v
+----------------------------------------------------------------------------------+
|                       PROJECT 02: AIGuard SOC (Monitoring & IR)                  |
|  [Ingest API] -> [Parser & Enricher] -> [Rule Engine & Correlator] -> [RAG SOC]  |
+----------------------------------------------------------------------------------+
```

---

## Ma trận Phòng thủ Threat Model (T01 → T08)

| Threat ID | Mối đe dọa | Lớp phòng thủ triển khai tại Project 01 (AgentShield) |
|---|---|---|
| **T01** | Direct Prompt Injection | `security/injection.py`: chuẩn hóa Unicode NFKC, lọc ký tự zero-width, giải mã thử Base64, chấm điểm đa tầng tiếng Anh/Việt và chặn vượt ngưỡng. |
| **T02** | Indirect Prompt Injection | `tools/file_reader.py` + `security/injection.py`: quét nội dung tài liệu ngoài trước khi đưa vào LLM và bọc ranh giới dữ liệu không tin cậy (**Spotlighting Delimiters**). |
| **T03** | Broken Access Control | `core/security.py` + `security/rbac.py`: JWT kiểm tra chặt `iss`/`exp`/`jti`/`typ`, Argon2id, ma trận RBAC Default-Deny cho 4 vai trò (`admin`, `security_analyst`, `standard_user`, `auditor`). |
| **T04** | Sensitive Data Exposure (PII/Secrets) | `security/pii_masking.py` + `audit/logger.py`: Pseudonymization theo phiên (`<EMAIL_1>`, `<PHONE_1>`, CCCD, thẻ tín dụng kiểm chứng **Luhn**, API keys/JWT) ở cả input/output và tự động redaction trong Audit Log. |
| **T05** | Privilege Escalation | `security/rbac.py` + `security/approval_workflow.py`: cưỡng chế **Separation of Duties** (không cho người yêu cầu tự duyệt hành động rủi ro cao của chính mình), lấy quyền từ `RunContext` phía backend thay vì tin dữ liệu LLM sinh ra. |
| **T06** | Unauthorized Tool Execution | `tools/sandbox.py` + `security/tool_authz.py`: Decorator `@require_tool_auth` bọc mọi tool, kiểm tra Default-Deny allowlist ở tầng Python backend trước khi gọi hàm. |
| **T07** | High-Risk Action Bypass (TOCTOU / Replay) | `security/approval_workflow.py` + `models/approval.py`: vé phê duyệt ràng buộc `arguments_hash = SHA-256(requester_id, tool_name, canonical_args)`, giới hạn TTL (`expires_at`), tiêu thụ một lần (`consumed_at`). |
| **T08** | Audit Log Tampering | `audit/logger.py` + `models/audit.py` + `core/database.py`: khóa bất biến 2 tầng (SQLAlchemy hook + DB trigger cấm `UPDATE`/`DELETE`), khóa tuần tự `pg_advisory_xact_lock`, SHA-256 hash chaining, kiểm chứng 5 lớp (kể cả phát hiện **shadow-column tampering**). |

---

## Cấu trúc Thư mục Monorepo

```text
VinSOC/
├── GEMINI.md                        # Quy tắc kiến trúc, bảo mật & chuẩn comment Senior Dev
├── README.md                        # Tài liệu tổng quan dự án
├── packages/
│   └── shared-schemas/
│       ├── pyproject.toml           # Đóng gói editable `vinsoc-shared-schemas`
│       └── security_event.py        # Hợp đồng SecurityEvent v1.0 dùng chung 01 <-> 02
├── projects/
│   ├── 01-secure-agent/
│   │   ├── backend/
│   │   │   ├── app/
│   │   │   │   ├── core/            # config.py, security.py, database.py
│   │   │   │   ├── models/          # user.py, approval.py, audit.py (AuditLog + Outbox)
│   │   │   │   ├── schemas/         # auth.py, chat.py, approval.py, audit.py
│   │   │   │   ├── audit/           # logger.py (T08), exporter.py (Async SOC streaming)
│   │   │   │   ├── security/        # injection.py, pii_masking.py, rbac.py, tool_authz.py, approval_workflow.py
│   │   │   │   ├── tools/           # sandbox.py (@require_tool_auth), file_reader.py, db_query.py
│   │   │   │   ├── agent/           # PydanticAI Runtime & Prompt Templates (Chặng 4)
│   │   │   │   └── api/             # FastAPI Security Gateway Endpoints (Chặng 4)
│   │   │   └── tests/
│   │   │       ├── unit/            # Unit tests theo chặng
│   │   │       └── security/        # Red-team tests giả lập T01 -> T08
│   │   └── frontend/
│   │       ├── index.html           # CSP & Referrer security headers
│   │       └── src/
│   │           ├── types/           # TypeScript contracts khớp chặt Backend Schemas
│   │           ├── utils/           # Input validation & XSS-safe helpers
│   │           ├── services/        # Hardened Axios client (in-memory JWT, correlation ID)
│   │           ├── components/      # Layout, SecurityBadges
│   │           └── pages/           # ChatUI, ApprovalQueue, SecurityLogs
│   └── 02-aiguard-soc/              # Project 02: AIGuard SOC
├── infra/                           # Docker Compose, PostgreSQL init, Qdrant config
└── docs/                            # Architecture & Threat Model documentation
```

---

## Cài đặt & Kiểm thử Nhanh (Project 01 — AgentShield)

### 1. Backend (Python 3.12+)

```powershell
Set-Location projects/01-secure-agent/backend

# Tạo môi trường ảo và cài đặt thư viện + shared-schemas
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -e ../../../packages/shared-schemas

# Tạo file cấu hình từ mẫu (tuyệt đối không commit .env)
Copy-Item .env.example .env

# Chạy toàn bộ Unit Test & Red-Team Security Tests (T01 -> T08)
.\.venv\Scripts\pytest.exe -v

# Kiểm định tĩnh chất lượng code và lỗ hổng bảo mật
.\.venv\Scripts\ruff.exe check app tests ../../../packages/shared-schemas/security_event.py
.\.venv\Scripts\bandit.exe -r app ../../../packages/shared-schemas/security_event.py -q
```

### 2. Frontend (Node.js 22+ — Vite + React 18 + TypeScript + Tailwind v4)

```powershell
Set-Location projects/01-secure-agent/frontend

# Cài đặt dependencies
npm.cmd install

# Chạy môi trường phát triển (mặc định http://localhost:5173)
npm.cmd run dev

# Kiểm tra TypeScript strict và build production
npm.cmd run build
```

---

## Lộ trình & Tiến độ Triển khai (Project 01)

- [x] **Chặng 0**: Thiết lập môi trường Python 3.12 / Node 22, `vinsoc-shared-schemas`, CI security tools (`ruff`, `bandit`, `pip-audit`).
- [x] **Chặng 1**: Shared Schema `security_event.py`, Core Security (Argon2id/PyJWT), Database Async + Trigger bất biến, ORM Models & API Schemas.
- [x] **Chặng 2**: Tamper-Evident `AuditLogger` (SHA-256 hash chaining + kiểm chứng 5 lớp T08) & `SOCEventExporter` bất đồng bộ (Transactional Outbox + Circuit Breaker).
- [x] **Chặng 3**: Security Engine (`injection`, `pii_masking`, `rbac`, `tool_authz`, `approval_workflow`), Tool Sandbox (`@require_tool_auth`, `file_reader`, `db_query`), Red-Team Tests T01–T07 & Hardened Frontend UI (`ChatUI`, `ApprovalQueue`, `SecurityLogs`).
- [x] **Chặng 4**: Hoàn thiện Project 01 (`01-secure-agent`) — `PydanticAI` Agent Runtime (`app/agent/`), FastAPI Security Gateway (`deps.py`, `auth.py`, `chat.py`, `approvals.py`, `admin.py`, `main.py`), Login JWT In-Memory trên Frontend, Dockerfiles đa tầng + `nginx.conf` và bộ test E2E/Concurrency/Fail-Closed.
- [ ] **Chặng 5**: Triển khai Project 02 (AIGuard SOC) và tích hợp End-to-End qua Docker Compose & PostgreSQL Least-Privilege Roles.
