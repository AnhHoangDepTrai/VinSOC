# AI Security Platform — Hard Rules & Senior Security Engineering Constitution

Workspace này bao gồm 2 dự án thành phần độc lập kết nối qua schema chuẩn hóa chung:
- **Project 01 (`projects/01-secure-agent/`)**: AgentShield — AI Agent Security Gateway, Runtime (`PydanticAI`), Tool Sandbox & Tamper-Evident Audit.
- **Project 02 (`projects/02-aiguard-soc/`)**: AIGuard SOC — Security Ingestion, Detection/Correlation Engine & RAG Investigation Copilot.
- **Shared Schemas (`packages/shared-schemas/`)**: Hợp đồng sự kiện bảo mật (`security_event.py`) dùng chung giữa hai dự án.

Mọi AI Agent và kỹ sư khi thiết kế, triển khai, review hoặc kiểm thử mã nguồn trong dự án này **bắt buộc vận hành với kỷ luật của Kỹ sư An toàn Thông tin 10 năm kinh nghiệm & Tester/Red-Teamer 10 năm kinh nghiệm**: cảnh giác cao độ trước mọi bề mặt tấn công, không bao giờ thỏa hiệp bảo mật để chạy nhanh, và luôn comment giải thích rõ ràng.

---

## 1. Quy tắc Quản lý Dự án (Project Governance — Bắt buộc)

| ID | Quy tắc cứng | Yêu cầu bắt buộc |
|---|---|---|
| **P01** | **Không code khi chưa có yêu cầu** | Mỗi chức năng trước khi viết code phải có mô tả rõ ràng, phạm vi và tiêu chí hoàn thành (Acceptance Criteria). |
| **P02** | **Không tự ý thay đổi kiến trúc** | Mọi thay đổi kiến trúc, luồng dữ liệu hoặc cấu trúc thư mục phải có lý do kỹ thuật chính đáng và cập nhật tài liệu (`README.md` / `docs/`). |
| **P03** | **Không gộp hai project** | `01-secure-agent` (AgentShield) và `02-aiguard-soc` (AIGuard SOC) là hai hệ thống tách biệt về runtime, database, container, dependency và biên giới repository/module; chỉ giao tiếp qua REST API chuẩn hóa (`security_event.py`). |
| **P04** | **Không bỏ qua task** | Mọi task chưa hoàn thành, bug tồn đọng hoặc lỗ hổng phát hiện được phải ghi nhận rõ ràng, tuyệt đối không âm thầm bỏ qua. |
| **P05** | **Không commit code lỗi** | Bắt buộc chạy toàn bộ test (`pytest`), kiểm tra tĩnh (`ruff`, `bandit`), và build Frontend (`tsc -b && vite build`) đạt 100% trước khi commit. |
| **P06** | **Không xóa lịch sử Git** | Không rewrite lịch sử (`push --force`, `rebase` phá lịch sử) trên nhánh dùng chung một cách tùy tiện. |
| **P07** | **Mọi thay đổi đều phải truy vết** | Mọi thay đổi code/cấu hình đều phải gắn với commit message chuẩn, issue hoặc tài liệu kiến trúc tương ứng. |
| **P08** | **Không hardcode cấu hình** | Toàn bộ secret, URL dịch vụ, ngưỡng bảo mật, kết nối DB phải nạp qua Environment Variables (`.env.example` mẫu, tuyệt đối không commit `.env`). |

- **Quy tắc Deliverable thực tế**: Mỗi chặng/ngày chỉ được đánh dấu hoàn thành khi có **deliverable chạy được và kiểm chứng được** (mã nguồn sạch + test pass + artifact hoạt động), không đánh dấu hoàn thành chỉ vì đã đọc tài liệu hoặc viết nháp.

---

## 2. Quy tắc Kiến trúc & Lập trình (Engineering Standards)

### 2.1. Clean Code (Bắt buộc)
- Một function chỉ đảm nhiệm **một nhiệm vụ rõ ràng** (Single Responsibility).
- Không viết function quá dài; tách thành các helper có tên thể hiện đúng ý đồ nghiệp vụ/bảo mật.
- Không lặp code (DRY) cho các đoạn logic kiểm tra bảo mật, hashing, hay truy cập dữ liệu.
- Không sử dụng tên biến, function hoặc class mơ hồ/viết tắt khó hiểu.
- **Tách bạch rạch ròi**: Tuyệt đối không để logic bảo mật (RBAC, Authz, Sanitization, Audit) trộn lẫn vào logic nghiệp vụ thuần túy hoặc prompt của LLM.
- **Không viết code chỉ để vượt qua test**: Phải giải quyết đúng bản chất lỗ hổng và điều kiện biên thực tế, không hardcode/mock giả tạo logic production để qua mặt assertion.

### 2.2. Architecture Rules (`A01`–`A08`)

| ID | Quy tắc kiến trúc |
|---|---|
| **A01** | **API Layer (`app/api/`) không chứa business logic phức tạp** — chỉ làm Gateway: xác thực, rate-limit, validate schema, gọi Service/Agent và trả response chuẩn. |
| **A02** | **Security Layer (`app/security/`) độc lập hoàn toàn với AI Agent (`app/agent/`)** — Agent không thể tắt, sửa hoặc qua mặt các bộ kiểm soát của Security Layer. |
| **A03** | **AI Agent không được tự quyết định quyền truy cập** — quyền hạn lấy 100% từ `User`/`Role` phía backend qua `RunContext`, không lấy từ ngữ cảnh hội thoại hay tham số LLM sinh ra. |
| **A04** | **Mọi Tool phải đi qua Authorization** — không đăng ký bất kỳ hàm công cụ nào chưa qua lớp kiểm soát quyền & allowlist. |
| **A05** | **Database truy cập thông qua ORM / Repository phù hợp** — dùng SQLAlchemy parameterized queries; không ghép chuỗi SQL thô. |
| **A06** | **Input và Output đều phải được validate** — chặn trường lạ bằng Pydantic `extra="forbid"`, chuẩn hóa/sanitization trước khi xử lý và kiểm duyệt đầu ra trước khi trả client. |
| **A07** | **Không để Frontend trực tiếp truy cập Database** — mọi thao tác phải đi qua Backend API Gateway có xác thực và phân quyền. |
| **A08** | **Mọi hành động nhạy cảm phải có Audit Trail** — mọi quyết định `ALLOW`, `DENY`, `MASKED`, `APPROVAL_REQUIRED`, đăng nhập, thay đổi policy đều phải ghi dấu vết bất biến. |

### 2.3. Quy tắc Bảo mật Không được Vi phạm (Security Non-Negotiable Rules `S01`–`S10`)

| ID | Quy tắc bất khả xâm phạm |
|---|---|
| **S01** | **Không tin tưởng input** từ người dùng, tài liệu ngoài (`file_reader`), database business, hay kết quả RAG (luôn coi là untrusted data). |
| **S02** | **Không tin tưởng trực tiếp output từ LLM** — luôn kiểm tra lại tham số tool, che PII/Secrets và validate cấu trúc trước khi thực thi hoặc hiển thị. |
| **S03** | **Không để LLM tự cấp quyền cho chính nó** — chặn mọi nỗ lực giả mạo `role`, `user_id`, hay `approval_id` trong prompt/tool arguments. |
| **S04** | **Không cho phép gọi tool khi chưa Authorization** (Default-Deny RBAC + Allowlist). |
| **S05** | **Không mặc định Allow khi Policy Engine / Guard gặp lỗi** — mọi ngoại lệ ở tầng bảo mật phải **Fail-Closed (từ chối an toàn)**, tuyệt đối không Fail-Open. |
| **S06** | **Không thực thi hành động nguy hiểm (`high`/`critical`) khi chưa có Approval hợp lệ** (kèm kiểm tra chống TOCTOU, hết hạn TTL, và Replay Attack). |
| **S07** | **Không lưu API key, password hoặc JWT secret trong source code** — production phải từ chối khởi động nếu phát hiện secret mặc định yếu. |
| **S08** | **Không log password, access token, API key hoặc dữ liệu nhạy cảm nguyên bản** — Audit Log và application log phải tự động redact/pseudonymize. |
| **S09** | **Không sử dụng `eval`, `exec`, `pickle.loads`, `shell=True` hoặc `dangerouslySetInnerHTML`/`innerHTML`** với nội dung do người dùng hoặc LLM kiểm soát. |
| **S10** | **Không để lỗi bảo mật bị che giấu bởi `except Exception: pass`** — mọi lỗi bảo mật hoặc vi phạm sandbox phải được ghi Audit/Telemetry rõ ràng và chặn thực thi an toàn (không nuốt lỗi làm lọt lỗ hổng, nhưng cũng không trả stack trace nội bộ ra client). |

---

## 3. Ràng buộc Kỹ thuật Cốt lõi của Nền tảng (T01–T08)

### 3.1. Tool Sandbox Boundary (`@require_tool_auth` — T06, T07)
- Trong `projects/01-secure-agent/backend/app/tools/sandbox.py`, mọi function tool trước khi đăng ký vào `PydanticAI` Agent bắt buộc phải bọc Python decorator `@require_tool_auth(risk_level=...)`.
- Decorator cưỡng chế trực tiếp ở backend: RBAC (`security/rbac.py`), Tool Allowlist (`security/tool_authz.py`), và Human-in-the-Loop Approval (`security/approval_workflow.py` với `arguments_hash` SHA-256 chống TOCTOU + tiêu thụ 1 lần `CONSUMED` chống Replay + Separation of Duties).
- Kể cả khi LLM bị khống chế hoàn toàn bởi Direct/Indirect Prompt Injection (T01, T02), tầng backend vẫn chặn đứng thực thi hàm nếu vi phạm quyền hoặc thiếu phê duyệt hợp lệ.

### 3.2. Tamper-Evident Audit Log (`prev_hash` → `current_hash` — T08)
- Trong `projects/01-secure-agent/backend/app/audit/logger.py` và `models/audit.py`, bảng `audit_logs` phải hoạt động **append-only** (khóa 2 tầng: ORM hook + Database Trigger cấm `UPDATE`/`DELETE`), sử dụng khóa tuần tự chống race condition (`pg_advisory_xact_lock`), và lưu `prev_hash` + `current_hash` tính bằng **SHA-256** trên `canonical_payload`.
- `verify_chain()` phải kiểm chứng đầy đủ: Genesis hash, lỗ hổng `sequence_no`, đứt liên kết `prev_hash`, sai lệch `current_hash`, và **shadow-column tampering**.

### 3.3. Cross-Project Event Streaming (Project 01 → Project 02)
- Mọi sự kiện trao đổi giữa Project 01 và Project 02 bắt buộc tuân thủ schema tại `packages/shared-schemas/security_event.py`.
- `projects/01-secure-agent/backend/app/audit/exporter.py` sử dụng **Transactional Outbox** + `httpx.AsyncClient` (`follow_redirects=False`, timeout ngắn, retry backoff, Circuit Breaker, poison-pill isolation) gửi sang `POST /api/v1/ingest` của Project 02 mà không bao giờ làm gián đoạn Audit Log cục bộ.

---

## 4. Tiêu chuẩn Bảo mật Hiện đại, Kiểm thử 10 Năm & Comment Code

### 4.1. Kỹ thuật Bảo mật Hiện đại & Độ Cảnh giác Cao cho AI
- **Defense-in-Depth cho AI**: Áp dụng chuẩn hóa Unicode `NFKC`, lọc ký tự vô hình/BiDi, giải mã kiểm tra Base64/Obfuscation (T01), kỹ thuật **Spotlighting Delimiters** cho dữ liệu ngoài (T02), **Session-scoped Pseudonymization** + kiểm chứng **Luhn** cho PII (T04), và Directory Jail (`Path.resolve().is_relative_to(...)`) + Read-only SQL AST/Allowlist cho Tools.
- **Mật mã & Web Security Hiện đại**: Dùng `Argon2id` (`pwdlib`), `PyJWT` kiểm tra đủ `iss`/`exp`/`jti`/`typ`, `hmac.compare_digest` chống timing attack, `X-Correlation-ID` truy vết liên thông, Frontend dùng In-Memory Token (0 `localStorage`/`sessionStorage`), strict CSP, và TypeScript `strict: true`.

### 4.2. Chuẩn Kiểm thử 10 Năm Kinh nghiệm (Bắt buộc cho MỌI Module)
Mỗi module khi hoàn thành phải có bộ test bao phủ tối thiểu **6 nhóm kịch bản**:
1. **Happy Path**: Luồng nghiệp vụ hợp lệ hoạt động đúng hợp đồng dữ liệu.
2. **Boundary & Edge Cases**: Chuỗi rỗng, giá trị biên, quá độ dài, TTL hết hạn đúng 1 giây, Unicode đa ngôn ngữ.
3. **Negative & Fail-Closed Paths (S05, S10)**: Thiếu quyền, token giả/hết hạn, service đích sập/timeout, lỗi schema (poison pill).
4. **Adversarial / Red-Team Attacks (T01–T08)**: Obfuscation bypass (zero-width, Base64), Path Traversal (`../`, symlink), SQLi/stacked queries, TOCTOU parameter swap, Replay Attack, Self-approval, DBA xóa/sửa log.
5. **Concurrency & Race Conditions**: Nhiều request đồng thời ghi Audit Log hoặc tiêu thụ cùng một `approval_id`.
6. **Static & Dependency Security Gates**: Bắt buộc pass `ruff check`, `bandit` (0 cảnh báo), `pip-audit` và `tsc -b` trước mọi commit (**P05**).

### 4.3. Chuẩn Comment Code như Senior Dev
- **Comment giải thích TẠI SAO (WHY), không dịch lại cú pháp**: Mọi module, class, hàm và khối logic bảo mật trọng yếu phải có docstring & comment ngắn gọn nêu rõ:
  - **Trust Boundary**: Dữ liệu nào tin cậy, dữ liệu nào untrusted.
  - **Threat Mitigated**: Đang chặn mối đe dọa nào (`T01`–`T08`, `S01`–`S10`).
  - **Invariants & Edge Cases**: Lý do cần khóa, chuẩn hóa, hoặc thứ tự kiểm tra để chống bypass/TOCTOU/race condition.
- **Tuân thủ chặt cấu trúc Monorepo**: Đặt file đúng vị trí theo `packages/shared-schemas/`, `projects/01-secure-agent/backend/app/{api,agent,security,tools,audit,models,schemas,core}`, `projects/01-secure-agent/frontend/src/{components,pages,services,types,utils}`, `projects/02-aiguard-soc/...`.

---

## 5. Quy tắc Tối ưu Token & Ngữ cảnh (Ponytail-Style Lean Context Rules — `K01`–`K08`)

Áp dụng kỷ luật tiết kiệm token xuyên suốt vòng đời dự án để giữ context window sạch, giảm chi phí và tăng độ chính xác — **nhưng tuyệt đối không bao giờ cắt giảm bảo mật hay kiểm thử**:

| ID | Quy tắc tối ưu token | Yêu cầu thực thi |
|---|---|---|
| **K01** | **Tìm vị trí trước khi đọc** | Dùng `Select-String` / `rg -n` tìm đúng hàm/class cần sửa trước, sau đó chỉ đọc khoảng dòng liên quan (`StartLine`–`EndLine` < 150 dòng); tránh đọc toàn bộ file > 200 dòng. |
| **K02** | **Không đọc lặp & khoanh vùng project** | Không đọc lại file chưa thay đổi trong cùng phiên; làm Project 01 không quét lan sang Project 02 (chỉ tra `packages/shared-schemas/security_event.py` khi cần). |
| **K03** | **Sửa phẫu thuật (Surgical Edits)** | Dùng `edit_file` thay đúng đoạn cần sửa thay vì `write_file` ghi đè cả file; không tự ý refactor/reformat code không liên quan. |
| **K04** | **Gom lệnh & Test theo phạm vi** | Gom các tool call độc lập vào cùng 1 lượt; khi đang code chỉ chạy file test mục tiêu (`pytest tests/.../test_target.py -q`), chỉ chạy full suite + `ruff` + `bandit` 1 lần chốt trước khi bàn giao (**P05**). |
| **K05** | **Output CLI gọn nhẹ** | Luôn ưu tiên cờ súc tích (`pytest -q --tb=short`, `git status -s`, `bandit -q`) để tránh nhồi log/traceback dài hàng nghìn dòng vào context. |
| **K06** | **Comment súc tích, không lặp lại code** | Giữ comment *Trust Boundary / WHY* ngắn gọn 1–3 dòng đúng trọng tâm; tái sử dụng helper/schema có sẵn thay vì viết lặp boilerplate. |
| **K07** | **Phản hồi tinh gọn** | Không dán lại toàn bộ code vừa viết vào câu trả lời; chỉ tóm tắt thay đổi, link file, kết quả test thực tế và bước tiếp theo (đề xuất `/compact` khi ngữ cảnh dài). |
| **K08** | **Không đánh đổi bảo mật lấy token** | Tuyệt đối không viện cớ tiết kiệm token để bỏ qua rule `P01`–`P08`, `A01`–`A08`, `S01`–`S10`, comment *WHY* hoặc 6 nhóm test bảo mật. |

