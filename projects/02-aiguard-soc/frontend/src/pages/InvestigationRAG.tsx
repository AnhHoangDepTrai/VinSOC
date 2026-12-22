/**
 * Màn hình Hỏi đáp Điều tra RAG (`InvestigationRAG`): Truy xuất Qdrant Playbooks
 * đã lọc chống Indirect Injection (S01) kèm trích dẫn nguồn rõ ràng.
 */

import React, { useState } from 'react';
import { BookOpen, Bot, Send, ShieldCheck } from 'lucide-react';
import { socApi } from '../services/socApi';
import type { CopilotAskResponse } from '../types/soc';

const QUICK_QUESTIONS = [
  { label: 'Ứng cứu T01/T02 Prompt Injection', threat: 'T01', q: 'Quy trình cô lập khi phát hiện brute-force Prompt Injection T01?' },
  { label: 'Pháp chứng T07 TOCTOU/Replay', threat: 'T07', q: 'Cách điều tra và xử lý tấn công TOCTOU hoặc Replay vé phê duyệt T07?' },
  { label: 'Khẩn cấp T08 Sửa Audit Log', threat: 'T08', q: 'Quy trình ứng cứu khẩn cấp khi phát hiện T08 sửa đổi hoặc cắt đuôi audit_logs?' },
];

export function InvestigationRAG({ onModeDetected }: { onModeDetected: (p: boolean) => void }) {
  const [question, setQuestion] = useState('');
  const [threatId, setThreatId] = useState('');
  const [result, setResult] = useState<CopilotAskResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (question.trim().length < 3) {
      setError('Vui lòng nhập câu hỏi điều tra tối thiểu 3 ký tự.');
      return;
    }
    setLoading(true);
    try {
      const res = await socApi.askCopilot({
        question,
        threat_id: threatId || null,
      });
      onModeDetected(res.isPreviewMode);
      setResult(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Không thể truy vấn RAG Copilot.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">RAG Investigation Copilot (Qdrant)</h2>
        <p className="text-sm text-slate-400">
          Truy xuất Playbook ứng cứu sự cố &amp; OWASP LLM Top 10 có lớp lọc S01 chống tiêm nhiễm RAG.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        {QUICK_QUESTIONS.map((item) => (
          <button
            key={item.label}
            type="button"
            onClick={() => {
              setQuestion(item.q);
              setThreatId(item.threat);
            }}
            className="rounded-lg border border-slate-700 bg-slate-900 hover:border-cyan-500/50 hover:text-cyan-300 px-3 py-1.5 text-xs font-medium text-slate-300 transition"
          >
            {item.label}
          </button>
        ))}
      </div>

      <form onSubmit={handleAsk} className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 space-y-3">
        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        <textarea
          rows={3}
          maxLength={2000}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Đặt câu hỏi điều tra sự cố hoặc tìm hướng dẫn ứng cứu T01-T08..."
          className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
        />
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
          <select
            aria-label="Lọc theo Threat ID"
            value={threatId}
            onChange={(e) => setThreatId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200"
          >
            <option value="">Tất cả Threat (T01–T08)</option>
            {['T01', 'T02', 'T03', 'T04', 'T05', 'T06', 'T07', 'T08'].map((t) => (
              <option key={t} value={t}>
                Lọc ưu tiên: {t}
              </option>
            ))}
          </select>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 px-5 py-2.5 text-xs font-semibold text-white"
          >
            <Send className="w-4 h-4" />
            {loading ? 'Đang truy xuất Qdrant...' : 'Hỏi RAG Copilot'}
          </button>
        </div>
      </form>

      {result && (
        <div className="space-y-4">
          <div className="rounded-2xl border border-cyan-500/35 bg-slate-900/70 p-5 space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="inline-flex items-center gap-2 font-semibold text-cyan-300">
                <Bot className="w-4 h-4" /> Tổng hợp Điều tra (Evidence-Grounded)
              </span>
              <span className="inline-flex items-center gap-1 text-emerald-400 font-mono">
                <ShieldCheck className="w-3.5 h-3.5" />
                S01 sanitized chunks: {result.sanitized_chunks_count}
              </span>
            </div>
            <p className="text-sm text-slate-200 whitespace-pre-wrap leading-relaxed">{result.answer}</p>

            {result.recommended_actions.length > 0 && (
              <div className="border-t border-slate-800 pt-3 space-y-1.5">
                <div className="text-xs font-semibold text-slate-300">Các bước ứng cứu khuyến nghị:</div>
                <ul className="list-disc pl-5 space-y-1 text-xs text-slate-300">
                  {result.recommended_actions.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
              <BookOpen className="w-4 h-4 text-cyan-400" />
              Trích dẫn Qdrant Knowledge Base ({result.citations.length})
            </div>
            {result.citations.map((c, idx) => (
              <div
                key={`${c.source_file}-${idx}`}
                className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5 space-y-1 text-xs"
              >
                <div className="flex justify-between font-mono">
                  <span className="text-cyan-300 font-semibold">
                    {c.source_file} § {c.section}
                  </span>
                  <span className="text-slate-400">score: {c.score.toFixed(2)}</span>
                </div>
                <p className="text-slate-400 whitespace-pre-wrap">{c.excerpt}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
