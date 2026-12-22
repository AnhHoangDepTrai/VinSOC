# Incident Response Playbook — Audit Log Tampering & Tail-Truncation (T08)

## Phát hiện Khẩn cấp T08
- `audit.chain.tampering_detected` được bắn Out-of-Band từ AgentShield khi `verify_chain()` phát hiện sai Genesis hash, lỗ hổng `sequence_no`, sai `current_hash` hoặc Shadow-Column Drift.
- Hoặc AIGuard SOC phát hiện `chain_verified = false` / `source_anchor_regression` (số `audit_sequence_no` bị lùi nhỏ hơn `SourceAnchor.max_sequence_no` — dấu hiệu xóa đuôi log).

## Ứng cứu Khẩn cấp T08 (Severity: CRITICAL)
- Kích hoạt quy trình ứng cứu mức CRITICAL: giả định quyền DBA hoặc container Backend Project 01 đã bị xâm phạm.
- Sao lưu ngay ảnh chụp (forensic snapshot) của cả cơ sở dữ liệu `secure_agent` và `aiguard_soc` trước khi thực hiện bất kỳ thao tác khôi phục nào.
- Đối chiếu chuỗi `security_events` lưu độc lập tại AIGuard SOC với bảng `audit_logs` tại Project 01 để xác định chính xác khoảng bản ghi bị sửa hoặc bị xóa.
- Xoay vòng (rotate) toàn bộ credential DB, `JWT_SECRET_KEY`, `SOC_API_KEY`, kiểm tra lại PostgreSQL DB Triggers và đảm bảo tài khoản app không có quyền `OWNER`/`UPDATE`/`DELETE` trên `audit_logs`.
