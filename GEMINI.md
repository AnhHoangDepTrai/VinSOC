# AI Security Platform — Architectural & Security Rules

Workspace này bao gồm 2 dự án thành phần kết nối qua schema chuẩn hóa chung:
- **Project 01 (`projects/01-secure-agent/`)**: AgentShield — AI Agent Security Gateway, Runtime (`PydanticAI`), Tool Sandbox & Tamper-Evident Audit.
- **Project 02 (`projects/02-aiguard-soc/`)**: AIGuard SOC — Security Ingestion, Detection/Correlation Engine & RAG Investigation Copilot.
- **Shared Schemas (`packages/shared-schemas/`)**: Định dạng sự kiện bảo mật dùng chung giữa hai dự án.

Khi thiết kế, triển khai hoặc chỉnh sửa mã nguồn trong repository này, luôn bắt buộc tuân thủ các nguyên tắc kỹ thuật sau:

## 1. Nguyên tắc Ranh giới Bảo mật — Tool Sandbox Boundary (Project 01: T06, T07)
- Trong `projects/01-secure-agent/backend/app/tools/sandbox.py`, phải xây dựng Python decorator (ví dụ: `@require_tool_auth(risk_level="high")`) bọc bên ngoài **mọi** function tool trước khi đăng ký vào `PydanticAI` Agent.
- Việc kiểm tra quyền (RBAC tại `security/rbac.py`, allowlist tại `security/tool_authz.py`) và xác thực `approval_id` hợp lệ (Human-in-the-loop tại `security/approval_workflow.py` cho các tác vụ rủi ro cao) phải được cưỡng chế trực tiếp bên trong decorator ở tầng backend.
- Đảm bảo nguyên tắc: ngay cả khi LLM bị thao túng bởi Direct/Indirect Prompt Injection (T01, T02), backend vẫn chặn đứng lệnh thực thi hàm nếu không thỏa mãn RBAC hoặc thiếu `approval_id` hợp lệ.

## 2. Chống Sửa đổi Audit Log — Tamper-Evident Hash Chaining (Project 01: T08)
- Trong `projects/01-secure-agent/backend/app/audit/logger.py` và model tương ứng trong `models/`, bảng lưu trữ Audit Log trên PostgreSQL phải hoạt động theo cơ chế **append-only** (không cho phép UPDATE/DELETE bản ghi cũ) và bắt buộc có hai cột `prev_hash` và `current_hash`.
- `current_hash` được tính bằng thuật toán **SHA-256** trên dữ liệu chuẩn hóa (canonical payload/fields) của bản ghi hiện tại kết hợp với `prev_hash` của bản ghi ngay trước đó (bản ghi đầu tiên dùng genesis `prev_hash` cố định).
- Cung cấp khả năng kiểm chứng chuỗi băm (chain verification) để phát hiện ngay lập tức nếu có bất kỳ hành vi can thiệp, chỉnh sửa hoặc xóa dòng dữ liệu nào trực tiếp trong cơ sở dữ liệu.

## 3. Liên thông Dữ liệu Bất đồng bộ — Cross-Project Event Streaming (Project 01 → Project 02)
- Mọi sự kiện bảo mật trao đổi giữa Project 01 và Project 02 phải tuân thủ chặt chẽ Pydantic schema chuẩn hóa đặt tại `packages/shared-schemas/security_event.py`.
- `projects/01-secure-agent/backend/app/audit/exporter.py` ở Project 01 thực hiện gửi bất đồng bộ qua `httpx.AsyncClient` tới endpoint `POST /api/v1/ingest` của Project 02 (`projects/02-aiguard-soc/backend/app/api/v1/ingest.py`) theo đúng định dạng `security_event.py`.
- Quá trình đẩy log sang SOC phải xử lý lỗi/timeout an toàn để không làm gián đoạn việc ghi nhận Audit Log cục bộ tại Project 01.

## 4. Chuẩn mực Comment Code, Cấu trúc & Bảo mật Mã nguồn (Senior Engineering Standards)
- **Comment code như Senior Dev**: Mọi module, class, hàm và khối logic trọng yếu bắt buộc phải có docstring và comment ngắn gọn, súc tích giải thích rõ **TẠI SAO (WHY)** thiết kế như vậy (ranh giới tin cậy *Trust Boundary*, mối đe dọa T01–T08 đang chặn, điều kiện biên chống bypass/TOCTOU/race condition), tránh comment thừa thãi chỉ mô tả lại cú pháp hiển nhiên.
- **Tuân thủ chặt cấu trúc Monorepo**: Code phải đặt đúng vị trí theo cây thư mục chuẩn (`packages/shared-schemas/`, `projects/01-secure-agent/backend/app/{api,agent,security,tools,audit,models,schemas,core}`, `projects/01-secure-agent/frontend/src/{components,pages,services,types,utils}`, `projects/02-aiguard-soc/...`). Không trộn lẫn tầng nghiệp vụ, tầng bảo mật và tầng truy cập dữ liệu.
- **Bảo mật mã nguồn mức cao (Secure-by-Default)**:
  - **Backend**: Áp dụng *Default-Deny*, validate chặt input bằng Pydantic `extra="forbid"`, parameterized SQL (không ghép chuỗi SQL), so sánh bí mật theo thời gian hằng (`hmac.compare_digest`), và luôn vượt qua `ruff` + `bandit` với 0 cảnh báo.
  - **Frontend UI**: Tuyệt đối **không dùng `dangerouslySetInnerHTML` / `eval` / `innerHTML`**, không lưu JWT Access Token vào `localStorage`/`sessionStorage` (ưu tiên bộ nhớ RAM in-memory kết hợp HttpOnly cookie khi deploy), kiểm duyệt đầu vào nghiêm ngặt bằng TypeScript strict mode, khai báo Content-Security-Policy (CSP), và luôn coi mọi kiểm tra RBAC trên UI chỉ là lớp hỗ trợ UX (cưỡng chế thực sự nằm ở Backend).


