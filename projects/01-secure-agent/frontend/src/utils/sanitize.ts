/**
 * Tiện ích kiểm duyệt đầu vào và hiển thị an toàn phía Client (XSS & Path-Injection Defense).
 *
 * Nguyên tắc bắt buộc:
 * - TUYỆT ĐỐI không dùng `dangerouslySetInnerHTML`, `innerHTML` hay `eval`.
 * - Mọi UUID dùng để ghép vào URL API phải qua `isValidUuid` để chặn path traversal phía client.
 * - Mọi dữ liệu JSON hiển thị trên UI đều serialize dạng chuỗi thuần (React tự động escape DOM).
 */

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Loại bỏ ký tự điều khiển nguy hiểm (trừ \n và \t) để tránh hiển thị sai lệch/spoofing trên UI
const CONTROL_CHAR_REGEX = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e]/g;

export function sanitizeTextInput(raw: string, maxLength: number): string {
  return raw.replace(CONTROL_CHAR_REGEX, '').trim().slice(0, maxLength);
}

export function isValidUuid(value: string): boolean {
  return UUID_REGEX.test(value.trim());
}

export function truncateHash(hash: string, prefix = 12, suffix = 8): string {
  if (!hash || hash.length <= prefix + suffix + 3) {
    return hash;
  }
  return `${hash.slice(0, prefix)}...${hash.slice(-suffix)}`;
}

export function safeJsonPretty(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return '[Unserializable Payload]';
  }
}

export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return 'Invalid timestamp';
  }
  return date.toLocaleString('vi-VN', {
    hour12: false,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatTimeRemaining(expiresIso: string): { label: string; expired: boolean } {
  const diffMs = new Date(expiresIso).getTime() - Date.now();
  if (Number.isNaN(diffMs) || diffMs <= 0) {
    return { label: 'Đã hết hạn', expired: true };
  }
  const totalSec = Math.floor(diffMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  return { label: `Còn ${mins}p ${secs}s`, expired: false };
}

export function generateCorrelationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  // Fallback an toàn cho môi trường không có crypto.randomUUID
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
