# Incident Response Playbook — Privilege Escalation, Tool Abuse & HITL Bypass (T03, T05, T06, T07)

## Phân tích Pháp chứng T05 / T06 / T07
- T05: phát hiện `approval.self_review.blocked` hoặc người dùng không thuộc nhóm `admin`/`security_analyst` cố gắng gọi API quản trị.
- T06: LLM hoặc người dùng gọi `db_query` / `file_reader` ngoài `role.allowed_tools` bị `@require_tool_auth` chặn.
- T07: phát hiện `tool.db_query.approval_rejected` do sai `arguments_hash` (TOCTOU parameter swap) hoặc dùng lại `approval_id` đã ở trạng thái `CONSUMED` (Replay Attack).

## Hành động Khắc phục T05 / T06 / T07
- Khóa tạm thời tài khoản thực hiện hành vi TOCTOU/Replay (`User.is_active = false`) và thu hồi toàn bộ phiên đăng nhập.
- Kiểm tra bảng `tool_approvals` để rà soát toàn bộ vé `APPROVED`/`CONSUMED` trong 24 giờ gần nhất của chủ thể liên quan.
- Thu hẹp `allowed_tools` trên vai trò liên quan qua `PUT /api/v1/admin/roles/{role}/policy` theo nguyên tắc Least Privilege.
- Xác minh nhật ký truy vấn trên `db_query` để bảo đảm không có bảng nhạy cảm (`users`, `audit_logs`) bị lộ.
