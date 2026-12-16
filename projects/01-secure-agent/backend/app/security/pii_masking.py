"""Reversible Session-Scoped PII Pseudonymizer & Secret Redactor (T04).

Thiết kế bảo mật (Why):
- Nếu thay mọi PII bằng chuỗi cứng `[REDACTED]`, LLM mất ngữ cảnh suy luận (không phân biệt được
  Email A và Email B trong cùng hội thoại). Ngược lại, gửi nguyên PII thật ra LLM bên ngoài sẽ
  vi phạm nghiêm trọng bảo vệ dữ liệu nhạy cảm (T04 / GDPR / Nghị định 13/2023/NĐ-CP).
- Giải pháp: Dùng **Session-Scoped Pseudonymization** (`PIIVault`) thay thế nhất quán
  (`alice@vinuni.edu.vn` -> `<EMAIL_1>`), giữ bảng ánh xạ trong RAM cục bộ theo phiên.
- Riêng nhóm **Secrets/Credentials** (Private Key, JWT, API Key) được đánh dấu không bao giờ giải
  mã ngược (`unmask_secrets=False`) để phòng ngừa LLM hoặc lỗi output làm lộ khóa bí mật.
- Thẻ tín dụng bắt buộc vượt qua kiểm chứng **thuật toán Luhn** để loại bỏ báo động giả trên mã đơn
  hàng/số tài liệu dài 16 chữ số.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


def _passes_luhn(raw_number: str) -> bool:
    """Kiểm chứng checksum Luhn mod-10 chuẩn ISO/IEC 7812 cho số thẻ thanh toán."""
    digits = [int(ch) for ch in raw_number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False

    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


# Các nhóm mẫu được sắp xếp theo độ đặc hiệu giảm dần (Secrets -> Payment -> Contact -> Citizen ID)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|"
            r"AIza[0-9A-Za-z_-]{30,}|"
            r"gh[pousr]_[A-Za-z0-9]{20,}|"
            r"xox[baprs]-[A-Za-z0-9-]{12,})\b"
        ),
    ),
)

_CREDIT_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# Số điện thoại Việt Nam (03x, 05x, 07x, 08x, 09x hoặc +84/84, chấp nhận dấu cách/gạch ngang)
_VN_PHONE_RE = re.compile(r"(?<!\d)(?:\+?84|0)(?:[ .-]?(?:3|5|7|8|9))(?:[ .-]?\d){8}(?!\d)")
# Căn cước công dân Việt Nam 12 chữ số luôn bắt đầu bằng mã tỉnh '001'..'096' (chữ số đầu = 0)
_VN_CCCD_RE = re.compile(r"(?<!\d)0\d{11}(?!\d)")

_SECRET_ENTITY_TYPES = frozenset({"PRIVATE_KEY", "JWT", "API_KEY"})


@dataclass
class PIIVault:
    """Kho ánh xạ tạm thời trong RAM theo từng phiên làm việc (KHÔNG ghi xuống DB/Audit Log)."""

    prefix: str = ""
    _value_to_token: dict[str, str] = field(default_factory=dict)
    _token_to_value: dict[str, str] = field(default_factory=dict)
    _token_types: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)

    def get_or_create_token(self, entity_type: str, raw_value: str) -> str:
        """Trả về bí danh ổn định (`<EMAIL_1>`) cho cùng một giá trị trong cùng phiên."""
        existing = self._value_to_token.get(raw_value)
        if existing is not None:
            return existing

        next_idx = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = next_idx
        token = f"<{self.prefix}{entity_type}_{next_idx}>"

        self._value_to_token[raw_value] = token
        self._token_to_value[token] = raw_value
        self._token_types[token] = entity_type
        return token

    def restore(self, text: str, *, include_secrets: bool = False) -> str:
        """Khôi phục PII cho người dùng hợp lệ, mặc định KHÔNG bao giờ khôi phục Secrets."""
        restored = text
        for token, original in self._token_to_value.items():
            if not include_secrets and self._token_types.get(token) in _SECRET_ENTITY_TYPES:
                continue
            restored = restored.replace(token, original)
        return restored


@dataclass(frozen=True, slots=True)
class PIIMaskingResult:
    """Báo cáo kết quả che dữ liệu nhạy cảm phục vụ ghi nhận Audit Telemetry (T04)."""

    masked_text: str
    masked_count: int
    entity_counts: dict[str, int]
    has_secrets: bool


class PIIMasker:
    """Engine phát hiện & ẩn danh hóa PII/Secrets cho cả chiều đầu vào và đầu ra Agent."""

    def mask_text(self, text: str, *, vault: PIIVault | None = None) -> PIIMaskingResult:
        """Ẩn danh hóa toàn bộ Secrets, Thẻ tín dụng (Luhn), Email, SĐT và CCCD trong văn bản."""
        if not text:
            return PIIMaskingResult(
                masked_text="",
                masked_count=0,
                entity_counts={},
                has_secrets=False,
            )

        active_vault = vault if vault is not None else PIIVault()
        entity_counts: dict[str, int] = {}
        result = text

        def _replace(entity_type: str, value: str) -> str:
            entity_counts[entity_type] = entity_counts.get(entity_type, 0) + 1
            return active_vault.get_or_create_token(entity_type, value)

        # Bước 1: Luôn che Secrets trước để chuỗi dài (JWT/API key) không bị cắt vụn bởi regex số
        for entity_type, pattern in _SECRET_PATTERNS:
            result = pattern.sub(lambda m, et=entity_type: _replace(et, m.group(0)), result)

        # Bước 2: Che Email trước SĐT/CCCD để giữ nguyên định dạng email chứa số
        result = _EMAIL_RE.sub(lambda m: _replace("EMAIL", m.group(0)), result)

        # Bước 3: Che số thẻ thanh toán (bắt buộc vượt qua kiểm chứng Luhn chống false-positive)
        def _credit_card_sub(match: re.Match[str]) -> str:
            candidate = match.group(0).strip()
            if _passes_luhn(candidate):
                return _replace("CREDIT_CARD", candidate)
            return match.group(0)

        result = _CREDIT_CARD_RE.sub(_credit_card_sub, result)

        # Bước 4: Che CCCD 12 chữ số (chạy trước SĐT để tránh trùng 10 chữ số đầu)
        result = _VN_CCCD_RE.sub(lambda m: _replace("VN_CCCD", m.group(0)), result)

        # Bước 5: Che số điện thoại Việt Nam
        result = _VN_PHONE_RE.sub(lambda m: _replace("PHONE", m.group(0)), result)

        total_masked = sum(entity_counts.values())
        has_secrets = any(k in _SECRET_ENTITY_TYPES for k in entity_counts)
        return PIIMaskingResult(
            masked_text=result,
            masked_count=total_masked,
            entity_counts=entity_counts,
            has_secrets=has_secrets,
        )

    def sanitize_output(self, text: str) -> PIIMaskingResult:
        """Rà soát đầu ra của LLM/Tool trước khi trả về client để ngăn rò rỉ dữ liệu ngoài ý."""
        return self.mask_text(text, vault=PIIVault())
