import type { EventSeverity, IncidentStatus } from '../types/soc';

const SEV_CSS: Record<EventSeverity, string> = {
  info: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
  critical: 'bg-rose-500/20 text-rose-300 border-rose-500/45',
};

const INC_STATUS_CSS: Record<IncidentStatus, string> = {
  open: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  investigating: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  contained: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  false_positive: 'bg-slate-700/50 text-slate-400 border-slate-600/40',
};

export function SeverityBadge({ severity }: { severity: EventSeverity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-bold uppercase tracking-wider ${SEV_CSS[severity] ?? SEV_CSS.info}`}
    >
      {severity}
    </span>
  );
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase ${INC_STATUS_CSS[status] ?? INC_STATUS_CSS.open}`}
    >
      {status.replace('_', ' ')}
    </span>
  );
}

export function ThreatPill({ threatId }: { threatId?: string | null }) {
  if (!threatId) return <span className="text-xs text-slate-500">—</span>;
  return (
    <span className="inline-flex items-center rounded border border-fuchsia-500/40 bg-fuchsia-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-fuchsia-300">
      {threatId}
    </span>
  );
}
