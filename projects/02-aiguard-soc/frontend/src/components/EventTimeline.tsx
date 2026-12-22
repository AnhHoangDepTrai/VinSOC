/**
 * Thành phần Timeline hiển thị luồng sự kiện bảo mật thời gian thực (có chỉ báo SHA-256).
 */

import { CheckCircle2, ShieldAlert } from 'lucide-react';
import type { StoredEventRead } from '../types/soc';
import { formatTime, truncateHash } from '../utils/sanitize';
import { SeverityBadge, ThreatPill } from './SeverityBadges';

export function EventTimeline({ events }: { events: StoredEventRead[] }) {
  if (events.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/40 p-8 text-center text-xs text-slate-500">
        Chưa ghi nhận sự kiện bảo mật nào.
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {events.map((ev) => (
        <div
          key={ev.event_id}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:border-slate-700 transition"
        >
          <div className="space-y-1 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={ev.severity} />
              <ThreatPill threatId={ev.threat_id} />
              <span className="font-mono text-xs font-semibold text-slate-200">{ev.action}</span>
              <span className="text-[11px] text-slate-500">
                risk: <strong className="text-slate-300">{ev.enriched_risk_score}</strong>
              </span>
            </div>
            <p className="text-xs text-slate-300 break-words">{ev.message}</p>
            <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-500">
              <span>actor: {ev.actor_username ?? ev.actor_id ?? 'system'}</span>
              <span>src: {ev.source_service}</span>
              {ev.audit_sequence_no != null && <span>seq: #{ev.audit_sequence_no}</span>}
              {ev.audit_current_hash && <span>hash: {truncateHash(ev.audit_current_hash, 8, 6)}</span>}
            </div>
          </div>

          <div className="flex sm:flex-col items-end justify-between gap-1 shrink-0 text-[11px]">
            <span className="text-slate-400">{formatTime(ev.received_at)}</span>
            {ev.chain_verified === true ? (
              <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                <CheckCircle2 className="w-3.5 h-3.5" /> Hash Verified
              </span>
            ) : ev.chain_verified === false ? (
              <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                <ShieldAlert className="w-3.5 h-3.5" /> T08 Hash Invalid
              </span>
            ) : (
              <span className="text-slate-500">External Source</span>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}
