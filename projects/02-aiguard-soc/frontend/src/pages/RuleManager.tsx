/**
 * Màn hình Quản lý Luật Phát hiện Bất thường (`RuleManager` — Khai báo an toàn, 0 eval).
 */

import { useEffect, useState } from 'react';
import { Power, RefreshCw } from 'lucide-react';
import { SeverityBadge, ThreatPill } from '../components/SeverityBadges';
import { socApi } from '../services/socApi';
import type { DetectionRuleRead } from '../types/soc';

export function RuleManager({ onModeDetected }: { onModeDetected: (p: boolean) => void }) {
  const [rules, setRules] = useState<DetectionRuleRead[]>([]);
  const [loading, setLoading] = useState(false);

  const loadRules = async () => {
    setLoading(true);
    try {
      const res = await socApi.listRules();
      onModeDetected(res.isPreviewMode);
      setRules(res.data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadRules();
  }, []);

  const handleToggle = async (rule: DetectionRuleRead) => {
    const res = await socApi.toggleRule(rule.rule_key, { enabled: !rule.enabled });
    onModeDetected(res.isPreviewMode);
    setRules((prev) => prev.map((r) => (r.rule_key === rule.rule_key ? res.data : r)));
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Detection Rule Manager (YAML Catalog)</h2>
          <p className="text-sm text-slate-400">
            Bật/tắt và giám sát các luật phát hiện dạng khai báo (tuyệt đối không dùng eval/exec — S09).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadRules()}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Tải lại
        </button>
      </div>

      <div className="space-y-3">
        {rules.map((rule) => (
          <div
            key={rule.rule_key}
            className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
          >
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={rule.severity} />
                <ThreatPill threatId={rule.threat_id} />
                <span className="text-sm font-bold text-white">{rule.name}</span>
              </div>
              <p className="text-xs text-slate-400">{rule.description}</p>
              <div className="flex flex-wrap gap-3 text-[11px] font-mono text-slate-500">
                <span>key: {rule.rule_key}</span>
                <span>threshold: &ge; {rule.threshold_count} events / {rule.window_seconds}s</span>
                <span>group_by: {rule.group_by}</span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void handleToggle(rule)}
              className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold transition shrink-0 ${
                rule.enabled
                  ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
                  : 'border-slate-700 bg-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              <Power className="w-3.5 h-3.5" />
              {rule.enabled ? 'Đang bật' : 'Đã tắt'}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
