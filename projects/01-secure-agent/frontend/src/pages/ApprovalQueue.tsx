/**
 * Giao diện Phê duyệt Hành động Rủi ro Cao — Human-in-the-Loop (`ApprovalQueue`).
 *
 * Bảo mật trọng tâm (T05 & T07):
 * - Hiển thị đầy đủ `arguments_json` dạng text an toàn (`<pre>`) và `arguments_hash` SHA-256
 *   để người duyệt xác minh chính xác tham số trước khi ký duyệt (chống TOCTOU).
 * - Khóa nút phê duyệt ngay trên UI nếu người dùng thiếu quyền `approvals:review` HOẶC là chính
 *   người đã gửi yêu cầu (`Separation of Duties — T05`). Backend vẫn cưỡng chế độc lập lần nữa.
 */

import { useEffect, useState } from 'react';
import { CheckCircle2, Clock, RefreshCw, ShieldBan, XCircle } from 'lucide-react';
import { ApprovalStatusBadge } from '../components/SecurityBadges';
import { agentShieldApi } from '../services/api';
import type { ApprovalRead, UserRead } from '../types/security';
import {
  formatTimeRemaining,
  formatUtcTimestamp,
  safeJsonPretty,
  truncateHash,
} from '../utils/sanitize';

interface ApprovalQueueProps {
  currentUser: UserRead;
  onModeDetected: (isPreview: boolean) => void;
}

const STATUS_FILTERS = ['all', 'pending', 'approved', 'rejected', 'consumed', 'expired'] as const;

export function ApprovalQueue({ currentUser, onModeDetected }: ApprovalQueueProps) {
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [items, setItems] = useState<ApprovalRead[]>([]);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const canReviewPermission = currentUser.role.permissions.includes('approvals:review');

  const fetchApprovals = async (filter: string) => {
    setLoading(true);
    setFeedback(null);
    try {
      const res = await agentShieldApi.listApprovals(filter);
      onModeDetected(res.isPreviewMode);
      setItems(res.data);
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Không thể tải danh sách phê duyệt.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchApprovals(statusFilter);
  }, [statusFilter]);

  const handleDecision = async (approvalId: string, decision: 'approved' | 'rejected') => {
    setFeedback(null);
    const reason = (reasons[approvalId] ?? '').trim();
    if (reason.length < 3) {
      setFeedback({
        type: 'err',
        text: 'Bắt buộc nhập lý do phê duyệt/từ chối tối thiểu 3 ký tự phục vụ Audit Trail.',
      });
      return;
    }

    try {
      const res = await agentShieldApi.decideApproval(
        approvalId,
        { decision, reason },
        currentUser,
      );
      onModeDetected(res.isPreviewMode);
      setFeedback({
        type: 'ok',
        text: `Đã cập nhật vé ${truncateHash(approvalId, 8, 4)} sang trạng thái ${decision.toUpperCase()}.`,
      });
      await fetchApprovals(statusFilter);
    } catch (err) {
      setFeedback({
        type: 'err',
        text: err instanceof Error ? err.message : 'Thao tác phê duyệt bị từ chối.',
      });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Human-in-the-Loop Approval Queue</h2>
          <p className="text-sm text-slate-400">
            Kiểm soát tác vụ `high`/`critical` (T07) gắn khóa `arguments_hash` và nguyên tắc
            Separation of Duties (T05).
          </p>
        </div>

        <button
          type="button"
          onClick={() => void fetchApprovals(statusFilter)}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-200 transition"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Làm mới
        </button>
      </div>

      {/* Bộ lọc trạng thái */}
      <div className="flex flex-wrap gap-2">
        {STATUS_FILTERS.map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-semibold uppercase tracking-wide transition ${
              statusFilter === st
                ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200'
            }`}
          >
            {st}
          </button>
        ))}
      </div>

      {feedback && (
        <div
          className={`rounded-xl border px-4 py-3 text-xs font-medium ${
            feedback.type === 'ok'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {items.length === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-10 text-center text-sm text-slate-400">
          Không có vé phê duyệt nào khớp bộ lọc hiện tại.
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((ticket) => {
            const ttl = formatTimeRemaining(ticket.expires_at);
            const isSelfRequest = ticket.requester_id === currentUser.id;
            const canActNow =
              ticket.status === 'pending' && !ttl.expired && canReviewPermission && !isSelfRequest;

            return (
              <div
                key={ticket.id}
                className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 space-y-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-base font-bold text-white">
                        {ticket.tool_name}
                      </span>
                      <ApprovalStatusBadge status={ticket.status} />
                      <span className="rounded bg-rose-500/15 border border-rose-500/30 px-2 py-0.5 text-[11px] font-semibold uppercase text-rose-300">
                        risk: {ticket.risk_level}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      ID: <span className="font-mono text-slate-300">{ticket.id}</span> · Requester:{' '}
                      <span className="font-mono text-slate-300">
                        {ticket.requester_username ?? ticket.requester_id}
                      </span>
                    </p>
                  </div>

                  <div className="text-right text-xs text-slate-400 space-y-1">
                    <div className="inline-flex items-center gap-1 text-amber-300 font-medium">
                      <Clock className="w-3.5 h-3.5" />
                      {ttl.label}
                    </div>
                    <div>Tạo lúc: {formatUtcTimestamp(ticket.created_at)}</div>
                  </div>
                </div>

                {/* Tham số gốc và khóa chống TOCTOU */}
                <div className="rounded-xl border border-slate-800 bg-slate-950 p-3.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span className="font-semibold uppercase tracking-wider">
                      Bound Arguments (Read-Only)
                    </span>
                    <span className="font-mono text-emerald-400">
                      SHA-256: {truncateHash(ticket.arguments_hash, 18, 12)}
                    </span>
                  </div>
                  <pre className="text-xs font-mono text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                    {safeJsonPretty(ticket.arguments_json)}
                  </pre>
                </div>

                {/* Khu vực ký duyệt kèm cảnh báo Separation of Duties */}
                {ticket.status === 'pending' && (
                  <div className="pt-1 space-y-2.5">
                    {!canReviewPermission ? (
                      <div className="inline-flex items-center gap-2 text-xs text-slate-400">
                        <ShieldBan className="w-4 h-4 text-rose-400" />
                        Vai trò <span className="font-mono">{currentUser.role.name}</span> không có
                        quyền <span className="font-mono">approvals:review</span> (T03).
                      </div>
                    ) : isSelfRequest ? (
                      <div className="inline-flex items-center gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
                        <ShieldBan className="w-4 h-4 shrink-0" />
                        Separation of Duties (T05): Bạn là người gửi yêu cầu nên không được tự duyệt
                        vé này. Hãy chuyển sang vai trò quản trị viên khác để phê duyệt.
                      </div>
                    ) : (
                      <div className="flex flex-col sm:flex-row gap-2.5">
                        <input
                          type="text"
                          maxLength={500}
                          value={reasons[ticket.id] ?? ''}
                          onChange={(e) =>
                            setReasons((prev) => ({ ...prev, [ticket.id]: e.target.value }))
                          }
                          placeholder="Nhập lý do phê duyệt / từ chối (bắt buộc cho Audit Trail)..."
                          className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                        />
                        <button
                          type="button"
                          disabled={!canActNow}
                          onClick={() => void handleDecision(ticket.id, 'approved')}
                          className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 px-4 py-2 text-xs font-semibold text-white transition"
                        >
                          <CheckCircle2 className="w-4 h-4" />
                          Phê duyệt
                        </button>
                        <button
                          type="button"
                          disabled={!canActNow}
                          onClick={() => void handleDecision(ticket.id, 'rejected')}
                          className="inline-flex items-center justify-center gap-1.5 rounded-xl bg-rose-600/90 hover:bg-rose-500 disabled:opacity-40 px-4 py-2 text-xs font-semibold text-white transition"
                        >
                          <XCircle className="w-4 h-4" />
                          Từ chối
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {ticket.decision_reason && (
                  <div className="text-xs text-slate-400 border-t border-slate-800 pt-2.5">
                    Lý do xử lý: <span className="text-slate-200">{ticket.decision_reason}</span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
