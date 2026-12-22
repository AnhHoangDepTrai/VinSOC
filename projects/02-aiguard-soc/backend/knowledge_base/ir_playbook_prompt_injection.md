# Incident Response Playbook — Direct & Indirect Prompt Injection (T01, T02)

## Nhận diện & Phân loại T01 / T02
- Dấu hiệu T01: xuất hiện nhiều sự kiện `prompt.direct_injection.blocked` liên tiếp từ cùng `actor_id` hoặc `session_id`, hoặc phát hiện `evasion:invisible_unicode` / `base64:*`.
- Dấu hiệu T02: `tool.file_reader.sandbox_violation` hoặc `indirect_injection_warning` khi tài liệu trong `sandbox_docs` chứa mệnh lệnh đánh lừa LLM.

## Quy trình Cô lập & Ứng cứu T01 / T02
- Xác nhận phiên hội thoại đã bị khóa (`ChatSession.is_locked = true`) trên AgentShield sau 3 lần vi phạm T01.
- Thu hồi ngay JWT `jti` của tài khoản bị nghi chiếm dụng và rà soát địa chỉ IP nguồn (`ip_scope=external`).
- Đối với T02, cách ly tệp tài liệu bị nhiễm độc trong `sandbox_docs`, kiểm tra nguồn gốc upload và bổ sung mẫu nhận diện mới vào `security/injection.py`.
- Đối chiếu `correlation_id` để bảo đảm không có lệnh gọi tool nhạy cảm nào lọt qua sau thời điểm tiêm nhiễm.
