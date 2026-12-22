"""Tiện ích xác thực hằng thời gian & kiểm chứng độc lập chuỗi băm SHA-256 từ Project 01 (T08)."""

from __future__ import annotations

import hmac

from security_event import SecurityEvent, compute_sha256_hex


def verify_constant_time(provided: str, expected: str) -> bool:
    """So sánh khóa API theo thời gian hằng (`hmac.compare_digest`) chống Timing Attack."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def verify_incoming_event_hash(event: SecurityEvent) -> bool | None:
    """Tự tính lại `SHA-256(prev_hash | sequence_no | canonical_payload)` để kiểm chứng sự kiện.

    Why (T08 / S01):
        AIGuard SOC KHÔNG tin mù quáng trường `audit_current_hash` do nguồn gửi cung cấp. Nếu
        nguồn có gắn đầy đủ `(audit_sequence_no, audit_prev_hash, audit_current_hash)`, SOC tự
        băm lại `canonical_audit_payload()` và đối chiếu hằng thời gian để phát hiện giả mạo trên
        đường truyền hoặc nguồn bị xâm nhập.

    Returns:
        `True` nếu khớp hoàn toàn, `False` nếu phát hiện sai lệch (nghi giả mạo), `None` nếu nguồn
        ngoài không gửi kèm metadata hash-chain.
    """
    if (
        event.audit_sequence_no is None
        or event.audit_prev_hash is None
        or event.audit_current_hash is None
    ):
        return None

    canonical = event.canonical_audit_payload()
    expected_hash = compute_sha256_hex(
        f"{event.audit_prev_hash}|{event.audit_sequence_no}|{canonical}"
    )
    return hmac.compare_digest(expected_hash, event.audit_current_hash)
