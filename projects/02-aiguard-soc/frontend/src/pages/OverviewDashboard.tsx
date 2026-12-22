/**
 * Màn hình Tổng quan SOC (`OverviewDashboard`): KPI, Phân bố Threat T01-T08,
 * Mỏ neo độc lập `SourceAnchor` (T08) và dòng thời gian sự kiện.
 */

import { useEffect, useState } from 'react';
import { Anchor, RefreshCw, ShieldAlert } from 'lucide-react';
import { EventTimeline } from '../components/EventTimeline';
import { socApi } from '../services/socApi';
import type { SOCOverviewStats, StoredEventRead } from '../types/soc';
import { formatTime, truncateHash } from '../utils/sanitize';

export function OverviewDashboard({ onModeDetected }: { onModeDetected: (p: boolean) => void }) {
  const [stats, setStats] = useState<SOCOverviewStats | null>(null);
  const [events, setEvents] = useState<StoredEventRead[]>([]);
  const [loading, setLoading] = useState(false);

  const loadData = async () => {
    setLoading(true);
    try {
      const [sRes, eRes] = await Promise.all([socApi.getOverviewStats(), socApi.listEvents()]);
      onModeDetected(sRes.isPreviewMode || eRes.isPreviewMode);
      setStats(sRes.data);
      setEvents(eRes.data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const threatEntries = Object.entries(stats?.events_by_threat ?? {}).sort((a, b) => b[1] - a[1]);
  const maxThreat = Math.max(1, ...threatEntries.map(([, v]) => v));

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">SOC Overview Dashboard</h2>
          <p className="text-sm text-slate-400">
            Giám sát tập trung sự kiện từ Project 01 (AgentShield), kiểm chứng mỏ neo T08 và tương quan sự cố.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-200 transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Làm mới
        </button>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Tổng sự kiện Ingest', value: stats?.total_events ?? 0, tone: 'text-cyan-300' },
          { label: 'Incident đang mở', value: stats?.open_incidents ?? 0, tone: 'text-amber-300' },
          { label: 'Cảnh báo CRITICAL', value: stats?.critical_incidents ?? 0, tone: 'text-rose-400' },
          {
            label: 'Phát hiện sửa log (T08)',
            value: stats?.tampered_events_detected ?? 0,
            tone: (stats?.tampered_events_detected ?? 0) > 0 ? 'text-rose-400' : 'text-emerald-400',
          },
        ].map((card) => (
          <div key={card.label} className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="text-xs text-slate-400">{card.label}</div>
            <div className={`text-2xl font-bold mt-1 font-mono ${card.tone}`}>{card.value}</div>
          </div>
        ))}
      </div>

      {/* Phân bố Threat T01-T08 & External Source Anchors */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <ShieldAlert className="w-4 h-4 text-fuchsia-400" />
            Phân bố Mối đe dọa (T01 → T08)
          </div>
          {threatEntries.length === 0 ? (
            <p className="text-xs text-slate-500">Chưa có dữ liệu mối đe dọa.</p>
          ) : (
            <div className="space-y-2.5">
              {threatEntries.map(([tid, count]) => (
                <div key={tid} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono">
                    <span className="text-fuchsia-300 font-semibold">{tid}</span>
                    <span className="text-slate-300">{count} events</span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-gradient-to-r from-cyan-500 to-fuchsia-500 rounded-full"
                      style={{ width: `${Math.round((count / maxThreat) * 100)}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Anchor className="w-4 h-4 text-emerald-400" />
            External Source Anchors (Chống cắt đuôi T08)
          </div>
          {(stats?.source_anchors ?? []).length === 0 ? (
            <p className="text-xs text-slate-500">Chưa có mỏ neo nguồn phát nào được ghi nhận.</p>
          ) : (
            <div className="space-y-2.5">
              {(stats?.source_anchors ?? []).map((anchor) => (
                <div
                  key={anchor.source_service}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs font-mono space-y-1"
                >
                  <div className="flex justify-between">
                    <span className="text-cyan-300 font-semibold">{anchor.source_service}</span>
                    <span className="text-emerald-400">max_seq: #{anchor.max_sequence_no}</span>
                  </div>
                  <div className="text-slate-400">
                    head_hash: {truncateHash(anchor.last_head_hash, 16, 12)}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Cập nhật: {formatTime(anchor.updated_at)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Timeline sự kiện mới nhất */}
      <div className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">Luồng Sự kiện Bảo mật Mới nhất</h3>
        <EventTimeline events={events} />
      </div>
    </div>
  );
}
