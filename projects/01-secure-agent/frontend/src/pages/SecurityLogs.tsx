/**
 * Giao diện Giám sát Audit Log Bất biến & Kiểm chứng Chuỗi Băm SHA-256 (`SecurityLogs` — T08).
 *
 * Bảo mật trọng tâm:
 * - Bảng chỉ đọc (read-only), hiển thị rõ `sequence_no`, `prev_hash` -> `current_hash`, `threat_id`.
 * - Nút "Verify Hash Chain (T08)" kích hoạt kiểm chứng 5 lớp từ Backend (Genesis, Sequence Gap,
 *   Chain Link, SHA-256 Payload và Shadow-Column Drift).
 */

import { useEffect, useState } from 'react';
import { CheckCircle2, Link2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { DecisionBadge, SeverityBadge, ThreatBadge } from '../components/SecurityBadges';
import { agentShieldApi } from '../services/api';
import type { AuditLogRead, ChainVerificationResult, UserRead } from '../types/security';
import { formatUtcTimestamp, truncateHash } from '../utils/sanitize';

interface SecurityLogsProps {
  currentUser: UserRead;
  onModeDetected: (isPreview: boolean) => void;
}

export function SecurityLogs({ currentUser, onModeDetected }: SecurityLogsProps) {
  const [severityFilter, setSeverityFilter] = useState('all');
  const [threatFilter, setThreatFilter] = useState('all');
  const [logs, setLogs] = useState<AuditLogRead[]>([]);
  const [verification, setVerification] = useState<ChainVerificationResult | null>(null);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canReadAudit = currentUser.role.permissions.includes('audit:read');
  const canVerifyAudit = currentUser.role.permissions.includes('audit:verify');

  const fetchLogs = async () => {
    if (!canReadAudit) {
      setLogs([]);
      return;
    }
    setLoadingLogs(true);
    setError(null);
    try {
      const res = await agentShieldApi.listAuditLogs({
        severity: severityFilter,
        threat_id: threatFilter,
      });
      onModeDetected(res.isPreviewMode);
      setLogs(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Không thể tải danh sách Audit Log.');
    } finally {
      setLoadingLogs(false);
    }
  };

  useEffect(() => {
    void fetchLogs();
  }, [severityFilter, threatFilter, canReadAudit]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await agentShieldApi.verifyAuditChain();
      onModeDetected(res.isPreviewMode);
      setVerification(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Kiểm chứng chuỗi băm thất bại.');
    } finally {
      setVerifying(false);
    }
  };

  if (!canReadAudit) {
    return (
      <div className="rounded-2xl border border-rose-500/30 bg-rose-500/5 p-8 text-center space-y-2">
        <ShieldAlert className="w-10 h-10 text-rose-400 mx-auto" />
        <h2 className="text-lg font-bold text-white">Truy cập bị từ chối (RBAC — T03)</h2>
        <p className="text-sm text-slate-400 max-w-md mx-auto">
          Vai trò <span className="font-mono text-slate-200">{currentUser.role.name}</span> không
          có quyền <span className="font-mono">audit:read</span>. Hãy đăng nhập bằng vai trò{' '}
          <span className="font-mono">admin</span>,{' '}
          <span className="font-mono">security_analyst</span> hoặc{' '}
          <span className="font-mono">auditor</span>.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Tamper-Evident Audit Logs (T08)</h2>
          <p className="text-sm text-slate-400">
            Bảng ghi nhận append-only liên kết SHA-256 (`prev_hash` → `current_hash`) và đồng bộ
            bất đồng bộ sang AIGuard SOC.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={() => void fetchLogs()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingLogs ? 'animate-spin' : ''}`} />
            Tải lại
          </button>

          {canVerifyAudit && (
            <button
              type="button"
              disabled={verifying}
              onClick={() => void handleVerifyChain()}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white transition"
            >
              <ShieldCheck className="w-4 h-4" />
              {verifying ? 'Đang kiểm chứng...' : 'Verify Hash Chain (T08)'}
            </button>
          )}
        </div>
      </div>

      {/* Kết quả kiểm chứng chuỗi băm SHA-256 */}
      {verification && (
        <div
          className={`rounded-2xl border p-4 space-y-2 ${
            verification.is_valid
              ? 'border-emerald-500/40 bg-emerald-500/10'
              : 'border-rose-500/50 bg-rose-500/15'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              {verification.is_valid ? (
                <>
                  <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  <span className="text-emerald-200">
                    Chuỗi Audit Log TOÀN VẸN 100% ({verification.checked_records} bản ghi hợp lệ)
                  </span>
                </>
              ) : (
                <>
                  <ShieldAlert className="w-5 h-5 text-rose-400" />
                  <span className="text-rose-200">
                    CẢNH BÁO T08: Phát hiện {verification.violations.length} dấu hiệu chỉnh sửa/xóa
                    log!
                  </span>
                </>
              )}
            </div>
            <span className="text-xs text-slate-400">
              Kiểm lúc: {formatUtcTimestamp(verification.verified_at)}
            </span>
          </div>

          {verification.head_hash && (
            <div className="font-mono text-xs text-slate-300">
              Head Hash (seq #{verification.last_sequence_no}):{' '}
              {truncateHash(verification.head_hash, 22, 16)}
            </div>
          )}

          {verification.violations.length > 0 && (
            <ul className="space-y-1 pt-2 border-t border-rose-500/30 text-xs text-rose-200 font-mono">
              {verification.violations.map((v, idx) => (
                <li key={`${v.sequence_no}-${idx}`}>
                  [seq #{v.sequence_no}] {v.reason}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Bộ lọc Severity & Threat ID */}
      <div className="flex flex-wrap items-center gap-3">
        <select
          aria-label="Lọc theo mức độ nghiêm trọng"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="all">Severity: Tất cả</option>
          <option value="critical">CRITICAL</option>
          <option value="high">HIGH</option>
          <option value="medium">MEDIUM</option>
          <option value="low">LOW</option>
          <option value="info">INFO</option>
        </select>

        <select
          aria-label="Lọc theo Threat ID"
          value={threatFilter}
          onChange={(e) => setThreatFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
        >
          <option value="all">Threat: Tất cả (T01–T08)</option>
          <option value="T01">T01 — Direct Prompt Injection</option>
          <option value="T02">T02 — Indirect Prompt Injection</option>
          <option value="T03">T03 — Broken Access Control</option>
          <option value="T04">T04 — Sensitive Data Exposure</option>
          <option value="T05">T05 — Privilege Escalation</option>
          <option value="T06">T06 — Unauthorized Tool Execution</option>
          <option value="T07">T07 — High-Risk Action Bypass</option>
          <option value="T08">T08 — Audit Log Tampering</option>
        </select>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Bảng danh sách Audit Log */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/50 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider bg-slate-950/60">
              <th className="py-3 px-4">Seq</th>
              <th className="py-3 px-4">Threat</th>
              <th className="py-3 px-4">Severity</th>
              <th className="py-3 px-4">Decision</th>
              <th className="py-3 px-4">Action &amp; Message</th>
              <th className="py-3 px-4">Actor</th>
              <th className="py-3 px-4">SHA-256 Chain</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {logs.map((row) => (
              <tr key={row.id} className="hover:bg-slate-800/30 transition">
                <td className="py-3 px-4 font-mono font-bold text-slate-200">#{row.sequence_no}</td>
                <td className="py-3 px-4">
                  <ThreatBadge threatId={row.threat_id} />
                </td>
                <td className="py-3 px-4">
                  <SeverityBadge severity={row.severity} />
                </td>
                <td className="py-3 px-4">
                  <DecisionBadge decision={row.decision} />
                </td>
                <td className="py-3 px-4 max-w-md">
                  <div className="font-mono text-slate-200">{row.action}</div>
                  <div className="text-slate-400 mt-0.5 break-words">{row.message}</div>
                  <div className="text-[10px] text-slate-500 mt-1">
                    {formatUtcTimestamp(row.created_at)}
                  </div>
                </td>
                <td className="py-3 px-4 font-mono text-slate-300">
                  <div>{row.actor_username ?? 'system'}</div>
                  <div className="text-[10px] text-slate-500">{row.actor_role ?? '—'}</div>
                </td>
                <td className="py-3 px-4 font-mono text-[11px] text-slate-400 space-y-1">
                  <div className="flex items-center gap-1 text-slate-500">
                    <Link2 className="w-3 h-3" />
                    prev: {truncateHash(row.prev_hash, 8, 6)}
                  </div>
                  <div className="text-emerald-400">
                    curr: {truncateHash(row.current_hash, 8, 6)}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
