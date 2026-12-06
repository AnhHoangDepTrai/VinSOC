/**
 * Bộ huy hiệu trạng thái bảo mật dùng chung giữa ChatUI, ApprovalQueue và SecurityLogs.
 */

import type { ApprovalStatus, EventDecision, EventSeverity, ThreatID } from '../types/security';

const SEVERITY_STYLES: Record<EventSeverity, string> = {
  info: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
};

const APPROVAL_STYLES: Record<ApprovalStatus, string> = {
  pending: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  approved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  rejected: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
  consumed: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35',
  expired: 'bg-slate-700/40 text-slate-400 border-slate-600/40',
};

const DECISION_STYLES: Record<EventDecision, string> = {
  allow: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  deny: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  masked: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  approval_required: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  error: 'bg-red-500/20 text-red-300 border-red-500/40',
};

export function SeverityBadge({ severity }: { severity: EventSeverity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-semibold uppercase tracking-wider ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function ThreatBadge({ threatId }: { threatId?: ThreatID | null }) {
  if (!threatId) {
    return <span className="text-xs text-slate-500">—</span>;
  }
  return (
    <span className="inline-flex items-center rounded-md border border-fuchsia-500/40 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-fuchsia-300">
      {threatId}
    </span>
  );
}

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide ${APPROVAL_STYLES[status]}`}
    >
      {status}
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: EventDecision }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium uppercase ${DECISION_STYLES[decision]}`}
    >
      {decision.replace('_', ' ')}
    </span>
  );
}
