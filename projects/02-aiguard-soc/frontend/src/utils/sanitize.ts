/**
 * Tiện ích làm sạch đầu vào & hiển thị an toàn trên SOC Dashboard (0 innerHTML/eval — S09).
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u202a-\u202e]/g;

export function sanitizeText(raw: string, maxLen: number): string {
  return raw.replace(CONTROL_RE, '').trim().slice(0, maxLen);
}

export function isValidUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}

export function truncateHash(hash?: string | null, pre = 10, suf = 8): string {
  if (!hash) {
    return '—';
  }
  if (hash.length <= pre + suf + 3) {
    return hash;
  }
  return `${hash.slice(0, pre)}...${hash.slice(-suf)}`;
}

export function formatTime(iso: string): string {
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) {
    return '—';
  }
  return dt.toLocaleString('vi-VN', {
    hour12: false,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function newCorrelationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}
