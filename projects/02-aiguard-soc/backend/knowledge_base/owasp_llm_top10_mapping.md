# OWASP Top 10 for LLM Applications — Threat Mapping (T01 -> T08)

## LLM01 Prompt Injection (T01, T02)
- T01 (Direct Prompt Injection): kẻ tấn công gửi chỉ thị ghi đè trực tiếp qua API chat.
- T02 (Indirect Prompt Injection): mã lệnh giả mạo nhúng trong tài liệu ngoài đọc bởi `file_reader` hoặc kết quả RAG.
- Kiểm soát chính: chuẩn hóa Unicode NFKC, lọc ký tự vô hình, giải mã Base64 khả nghi và Spotlighting Delimiters.

## LLM02 Sensitive Information Disclosure (T04)
- T04 (Sensitive Data Exposure): rò rỉ Email, SĐT, CCCD, thẻ tín dụng, API Key, JWT hoặc dữ liệu bên thứ ba qua prompt/output.
- Kiểm soát chính: tách riêng `user_vault` và `tool_pii_vault` (`REDACTED_`), kiểm chứng Luhn và không bao giờ khôi phục Secrets.

## LLM06 Excessive Agency & Access Control (T03, T05, T06, T07)
- T03/T05: Broken Access Control, IDOR phiên chat, hoặc vi phạm Separation of Duties tự ký duyệt vé rủi ro cao.
- T06/T07: Gọi tool ngoài allowlist hoặc qua mặt phê duyệt Human-in-the-Loop bằng TOCTOU / Replay Attack.
- Kiểm soát chính: cưỡng chế `@require_tool_auth` ở backend Python, khóa SHA-256 `arguments_hash` và tiêu thụ nguyên tử `CONSUMED`.

## A09 Audit Integrity & Tampering (T08)
- T08 (Audit Log Tampering): sửa đổi, xóa dòng hoặc cắt đuôi bảng `audit_logs` nhằm xóa dấu vết xâm nhập.
- Kiểm soát chính: Trigger DB bất biến, chuỗi băm SHA-256, kiểm chứng 5 lớp shadow-column và mỏ neo độc lập `SourceAnchor` tại AIGuard SOC.
