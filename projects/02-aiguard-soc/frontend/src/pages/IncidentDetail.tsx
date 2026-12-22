/**
 * Màn hình Chi tiết Sự cố & Bằng chứng (`IncidentDetail`).
 * Cho phép cập nhật trạng thái điều tra, xem Evidence Events và sinh Evidence-Based IR Report.
 */

import { useEffect, useState } from 'react';
import { FileText, RefreshCw, Save } from 'lucide-react';
import { EventTimeline } from '../components/EventTimeline';
import { IncidentStatusBadge, SeverityBadge, ThreatPill } from '../components/SeverityBadges';
import { socApi } from '../services/socApi';
import type {
  IncidentDetailResponse,
  IncidentRead,
  IncidentReportRead,
  IncidentStatus,
} from '../types/soc';
import { formatTime } from '../utils/sanitize';

const STATUS_OPTIONS: IncidentStatus[] = [
  'open',
  'investigating',
  'contained',
  'resolved',
  'false_positive',
];

export function IncidentDetail({ onModeDetected }: { onModeDetected: (p: boolean) => void }) {
  const [incidents, setIncidents] = useState<IncidentRead[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<IncidentDetailResponse | null>(null);
  const [statusEdit, setStatusEdit] = useState<IncidentStatus>('open');
  const [notesEdit, setNotesEdit] = useState('');
  const [report, setReport] = useState<IncidentReportRead | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadList = async () => {
    const res = await socApi.listIncidents();
    onModeDetected(res.isPreviewMode);
    setIncidents(res.data);
    if (!selectedId && res.data.length > 0) {
      setSelectedId(res.data[0].id);
    }
  };

  useEffect(() => {
    void loadList();
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    setReport(null);
    setFeedback(null);
    void socApi.getIncidentDetail(selectedId).then((res) => {
      onModeDetected(res.isPreviewMode);
      setDetail(res.data);
      setStatusEdit(res.data.incident.status);
      setNotesEdit(res.data.incident.analyst_notes);
    });
  }, [selectedId]);

  const handleSave = async () => {
    if (!selectedId) return;
    const res = await socApi.updateIncident(selectedId, {
      status: statusEdit,
      analyst_notes: notesEdit,
    });
    onModeDetected(res.isPreviewMode);
    setFeedback('Đã lưu cập nhật trạng thái điều tra sự cố.');
    await loadList();
    if (detail) {
      setDetail({ ...detail, incident: res.data });
    }
  };

  const handleGenerateReport = async () => {
    if (!selectedId) return;
    const res = await socApi.generateIncidentReport(selectedId);
    onModeDetected(res.isPreviewMode);
    setReport(res.data);
    setFeedback('Đã sinh Báo cáo Điều tra dựa trên bằng chứng từ Qdrant Playbooks.');
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Incident Triage &amp; Evidence Viewer</h2>
          <p className="text-sm text-slate-400">
            Xem bằng chứng sự kiện đã tương quan, cập nhật vòng đời sự cố và xuất báo cáo IR chuẩn.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadList()}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Làm mới
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Cột danh sách sự cố */}
        <div className="space-y-2.5">
          {incidents.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-6 text-xs text-slate-500 text-center">
              Chưa có Incident nào được kích hoạt.
            </div>
          ) : (
            incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => setSelectedId(inc.id)}
                className={`w-full text-left rounded-xl border p-3.5 space-y-2 transition ${
                  selectedId === inc.id
                    ? 'border-cyan-500/50 bg-cyan-500/10'
                    : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <IncidentStatusBadge status={inc.status} />
                </div>
                <div className="text-xs font-semibold text-white line-clamp-2">{inc.title}</div>
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span>{inc.event_count} events</span>
                  <span>risk: {inc.max_risk_score}</span>
                </div>
              </button>
            ))
          )}
        </div>

        {/* Cột chi tiết bằng chứng + sinh báo cáo */}
        <div className="lg:col-span-2 space-y-5">
          {!detail ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-500">
              Chọn một sự cố ở cột bên trái để xem bằng chứng và điều tra.
            </div>
          ) : (
            <>
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={detail.incident.severity} />
                      <IncidentStatusBadge status={detail.incident.status} />
                      {detail.incident.threat_ids_json.map((tid) => (
                        <ThreatPill key={tid} threatId={tid} />
                      ))}
                    </div>
                    <h3 className="text-base font-bold text-white">{detail.incident.title}</h3>
                    <p className="text-xs text-slate-400">{detail.incident.description}</p>
                  </div>

                  <button
                    type="button"
                    onClick={() => void handleGenerateReport()}
                    className="inline-flex items-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white transition"
                  >
                    <FileText className="w-4 h-4" />
                    Sinh Báo cáo IR (RAG)
                  </button>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                  <div>
                    <label className="block text-slate-400 mb-1" htmlFor="inc-status">
                      Trạng thái xử lý
                    </label>
                    <select
                      id="inc-status"
                      value={statusEdit}
                      onChange={(e) => setStatusEdit(e.target.value as IncidentStatus)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                    >
                      {STATUS_OPTIONS.map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="text-slate-400 space-y-1 font-mono text-[11px] pt-4">
                    <div>Rule: {detail.incident.primary_rule_key}</div>
                    <div>Last seen: {formatTime(detail.incident.last_seen_at)}</div>
                  </div>
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1" htmlFor="inc-notes">
                    Ghi chú pháp chứng (Analyst Notes)
                  </label>
                  <textarea
                    id="inc-notes"
                    rows={2}
                    maxLength={4000}
                    value={notesEdit}
                    onChange={(e) => setNotesEdit(e.target.value)}
                    placeholder="Ghi nhận hành động cô lập, đối chiếu IP/Session..."
                    className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                  />
                </div>

                <div className="flex items-center justify-between gap-3">
                  <span className="text-xs text-emerald-400">{feedback ?? ''}</span>
                  <button
                    type="button"
                    onClick={() => void handleSave()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-white"
                  >
                    <Save className="w-3.5 h-3.5" />
                    Lưu cập nhật
                  </button>
                </div>
              </div>

              {report && (
                <div className="rounded-2xl border border-cyan-500/40 bg-cyan-950/20 p-5 space-y-3">
                  <div className="text-sm font-bold text-cyan-200">
                    Evidence-Based Incident Report (Rendered Text-Safe)
                  </div>
                  <pre className="text-xs font-mono text-slate-200 whitespace-pre-wrap break-words bg-slate-950/80 border border-slate-800 rounded-xl p-4">
                    {report.markdown_report}
                  </pre>
                </div>
              )}

              <div className="space-y-2.5">
                <h4 className="text-sm font-semibold text-slate-200">
                  Bằng chứng Liên kết ({detail.evidence_events.length} events)
                </h4>
                <EventTimeline events={detail.evidence_events} />
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
