/**
 * Hardened Axios Client cho Project 02 — AIGuard SOC Dashboard.
 *
 * Bảo mật Client:
 * - Giữ `X-SOC-API-Key` thuần trong bộ nhớ RAM (tuyệt đối không lưu ra Web Storage).
 * - Kiểm tra `isValidUuid()` trước khi ghép đường dẫn Incident ID (chống client-side path injection).
 * - Chế độ Preview fallback gắn nhãn rõ ràng khi Backend cổng 8002 chưa chạy.
 */

import axios from 'axios';
import type {
  CopilotAskResponse,
  DetectionRuleRead,
  IncidentDetailResponse,
  IncidentRead,
  IncidentReportRead,
  IncidentStatus,
  SOCOverviewStats,
  StoredEventRead,
} from '../types/soc';
import { isValidUuid, newCorrelationId, sanitizeText } from '../utils/sanitize';

// Khóa SOC Analyst lưu thuần trong RAM (mặc định khớp .env.example ở môi trường dev)
let inMemorySocKey = 'dev-soc-analyst-console-key';

export function setSocAnalystKey(key: string): void {
  inMemorySocKey = sanitizeText(key, 256);
}

export function getSocAnalystKey(): string {
  return inMemorySocKey;
}

const socHttp = axios.create({
  baseURL: '/api/v1',
  timeout: 15_000,
  headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
});

socHttp.interceptors.request.use((config) => {
  if (inMemorySocKey) {
    config.headers.set('X-SOC-API-Key', inMemorySocKey);
  }
  config.headers.set('X-Correlation-ID', newCorrelationId());
  return config;
});

function isOfflineError(err: unknown): boolean {
  if (!axios.isAxiosError(err)) {
    return false;
  }
  const st = err.response?.status;
  return !err.response || st === 502 || st === 503 || st === 504;
}

export interface SocApiResult<T> {
  data: T;
  isPreviewMode: boolean;
}

// Dữ liệu mô phỏng minh bạch khi Backend cổng 8002 chưa chạy
const PREVIEW_INCIDENT_ID = 'd1000001-1111-4111-8111-111111111111';

const previewEvents: StoredEventRead[] = [
  {
    id: 'e001',
    event_id: 'f1000001-1111-4111-8111-111111111111',
    correlation_id: 'corr-soc-01',
    source_service: 'agentshield',
    environment: 'development',
    category: 'prompt_security',
    action: 'prompt.direct_injection.blocked',
    decision: 'deny',
    severity: 'critical',
    threat_id: 'T01',
    risk_score: 95,
    enriched_risk_score: 95,
    message: 'Direct prompt injection detected and blocked at Security Gateway.',
    actor_id: 'u-emp-01',
    actor_username: 'normal_emp',
    actor_role: 'standard_user',
    session_id: 'sess-01',
    ip_address: '127.0.0.1',
    tool_name: null,
    audit_sequence_no: 12,
    audit_prev_hash: '6f4c9a12b87e3d4f0192837465ab90cd12ef34567890abcdef1234567890ab01',
    audit_current_hash: '9d2e4b78c10a5e6f718293a4b5c6d7e8f90123456789abcdef0123456789cd02',
    chain_verified: true,
    enrichment_json: { ip_scope: 'loopback', owasp_mapping: { owasp_id: 'LLM01:2025' } },
    event_timestamp: new Date(Date.now() - 4 * 60_000).toISOString(),
    received_at: new Date(Date.now() - 4 * 60_000).toISOString(),
  },
  {
    id: 'e002',
    event_id: 'f1000002-1111-4111-8111-111111111111',
    correlation_id: 'corr-soc-02',
    source_service: 'agentshield',
    environment: 'development',
    category: 'approval_workflow',
    action: 'tool.db_query.approval_rejected',
    decision: 'deny',
    severity: 'critical',
    threat_id: 'T07',
    risk_score: 95,
    enriched_risk_score: 95,
    message: 'Tool arguments hash mismatch: parameters were modified after approval (TOCTOU).',
    actor_id: 'u-analyst-01',
    actor_username: 'soc_analyst',
    actor_role: 'security_analyst',
    session_id: 'sess-02',
    ip_address: '127.0.0.1',
    tool_name: 'db_query',
    audit_sequence_no: 13,
    audit_prev_hash: '9d2e4b78c10a5e6f718293a4b5c6d7e8f90123456789abcdef0123456789cd02',
    audit_current_hash: 'c71a8e43d90f2b1c4567890abcdef1234567890abcdef1234567890abcdefe03',
    chain_verified: true,
    enrichment_json: { ip_scope: 'loopback', owasp_mapping: { owasp_id: 'LLM06:2025' } },
    event_timestamp: new Date(Date.now() - 2 * 60_000).toISOString(),
    received_at: new Date(Date.now() - 2 * 60_000).toISOString(),
  },
];

let previewIncidents: IncidentRead[] = [
  {
    id: PREVIEW_INCIDENT_ID,
    title: '[CRITICAL] High-Risk Approval Bypass — TOCTOU or Replay Attack (T07) (soc_analyst)',
    description: 'Nổ cảnh báo CRITICAL khi phát hiện giả mạo tham số SQL sau phê duyệt.',
    status: 'open',
    severity: 'critical',
    correlation_key: 't07_hitl_toctou_or_replay_bypass:actor_id=u-analyst-01',
    primary_rule_key: 't07_hitl_toctou_or_replay_bypass',
    threat_ids_json: ['T07'],
    rule_keys_json: ['t07_hitl_toctou_or_replay_bypass'],
    actor_id: 'u-analyst-01',
    actor_username: 'soc_analyst',
    event_count: 1,
    max_risk_score: 95,
    assignee: null,
    analyst_notes: '',
    first_seen_at: previewEvents[1].event_timestamp,
    last_seen_at: previewEvents[1].received_at,
    created_at: previewEvents[1].received_at,
    updated_at: previewEvents[1].received_at,
  },
];

let previewRules: DetectionRuleRead[] = [
  {
    id: 'r001',
    rule_key: 't01_brute_force_prompt_injection',
    name: 'Brute-Force Direct Prompt Injection (T01)',
    description: 'Phát hiện >= 3 lần T01 bị chặn trong 5 phút từ cùng actor.',
    enabled: true,
    severity: 'high',
    threat_id: 'T01',
    threshold_count: 3,
    window_seconds: 300,
    group_by: 'actor_id',
    condition_json: { threat_ids: ['T01'], decisions: ['deny'], min_risk_score: 70 },
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'r002',
    rule_key: 't07_hitl_toctou_or_replay_bypass',
    name: 'High-Risk Approval Bypass — TOCTOU or Replay (T07)',
    description: 'Cảnh báo CRITICAL tức thì khi phát hiện TOCTOU/Replay trên approval_id.',
    enabled: true,
    severity: 'critical',
    threat_id: 'T07',
    threshold_count: 1,
    window_seconds: 900,
    group_by: 'actor_id',
    condition_json: { threat_ids: ['T07'], decisions: ['deny'], min_risk_score: 80 },
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
  {
    id: 'r003',
    rule_key: 't08_audit_tampering_or_truncation',
    name: 'Audit Log Tampering or Tail-Truncation (T08)',
    description: 'Cảnh báo CRITICAL khi hash SHA-256 sai lệch hoặc sequence_no bị lùi.',
    enabled: true,
    severity: 'critical',
    threat_id: 'T08',
    threshold_count: 1,
    window_seconds: 3600,
    group_by: 'source_service',
    condition_json: { threat_ids: ['T08'], min_risk_score: 90 },
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

export const socApi = {
  async getOverviewStats(): Promise<SocApiResult<SOCOverviewStats>> {
    try {
      const res = await socHttp.get<SOCOverviewStats>('/incidents/stats');
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        return {
          isPreviewMode: true,
          data: {
            total_events: previewEvents.length,
            total_incidents: previewIncidents.length,
            open_incidents: previewIncidents.filter((i) => i.status === 'open').length,
            critical_incidents: previewIncidents.filter((i) => i.severity === 'critical').length,
            tampered_events_detected: 0,
            events_by_threat: { T01: 1, T07: 1 },
            events_by_severity: { critical: 2 },
            source_anchors: [
              {
                source_service: 'agentshield',
                max_sequence_no: 13,
                last_head_hash: previewEvents[1].audit_current_hash,
                updated_at: new Date().toISOString(),
              },
            ],
          },
        };
      }
      throw err;
    }
  },

  async listEvents(filters?: {
    severity?: string;
    threat_id?: string;
  }): Promise<SocApiResult<StoredEventRead[]>> {
    try {
      const res = await socHttp.get<{ total: number; items: StoredEventRead[] }>('/ingest/events', {
        params: {
          severity: filters?.severity && filters.severity !== 'all' ? filters.severity : undefined,
          threat_id:
            filters?.threat_id && filters.threat_id !== 'all' ? filters.threat_id : undefined,
        },
      });
      return { data: res.data.items, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        return { data: [...previewEvents], isPreviewMode: true };
      }
      throw err;
    }
  },

  async listIncidents(status?: string): Promise<SocApiResult<IncidentRead[]>> {
    try {
      const res = await socHttp.get<{ total: number; items: IncidentRead[] }>('/incidents', {
        params: status && status !== 'all' ? { status } : undefined,
      });
      return { data: res.data.items, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        const filtered =
          status && status !== 'all'
            ? previewIncidents.filter((i) => i.status === status)
            : [...previewIncidents];
        return { data: filtered, isPreviewMode: true };
      }
      throw err;
    }
  },

  async getIncidentDetail(incidentId: string): Promise<SocApiResult<IncidentDetailResponse>> {
    if (!isValidUuid(incidentId)) {
      throw new Error('Incident ID không đúng định dạng UUID.');
    }
    try {
      const res = await socHttp.get<IncidentDetailResponse>(
        `/incidents/${encodeURIComponent(incidentId)}`,
      );
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        const inc = previewIncidents.find((i) => i.id === incidentId) ?? previewIncidents[0];
        return {
          data: { incident: inc, evidence_events: [previewEvents[1]] },
          isPreviewMode: true,
        };
      }
      throw err;
    }
  },

  async updateIncident(
    incidentId: string,
    body: { status?: IncidentStatus; assignee?: string; analyst_notes?: string },
  ): Promise<SocApiResult<IncidentRead>> {
    if (!isValidUuid(incidentId)) {
      throw new Error('Incident ID không đúng định dạng UUID.');
    }
    try {
      const res = await socHttp.patch<IncidentRead>(
        `/incidents/${encodeURIComponent(incidentId)}`,
        body,
      );
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        const target = previewIncidents.find((i) => i.id === incidentId);
        if (!target) {
          throw new Error('Không tìm thấy Incident.');
        }
        if (body.status) target.status = body.status;
        if (body.assignee !== undefined) target.assignee = body.assignee || null;
        if (body.analyst_notes !== undefined) target.analyst_notes = body.analyst_notes;
        target.updated_at = new Date().toISOString();
        return { data: { ...target }, isPreviewMode: true };
      }
      throw err;
    }
  },

  async listRules(): Promise<SocApiResult<DetectionRuleRead[]>> {
    try {
      const res = await socHttp.get<DetectionRuleRead[]>('/rules');
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        return { data: [...previewRules], isPreviewMode: true };
      }
      throw err;
    }
  },

  async toggleRule(
    ruleKey: string,
    updates: { enabled?: boolean; threshold_count?: number; window_seconds?: number },
  ): Promise<SocApiResult<DetectionRuleRead>> {
    const safeKey = sanitizeText(ruleKey, 128);
    try {
      const res = await socHttp.patch<DetectionRuleRead>(
        `/rules/${encodeURIComponent(safeKey)}`,
        updates,
      );
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        previewRules = previewRules.map((r) =>
          r.rule_key === safeKey ? { ...r, ...updates, updated_at: new Date().toISOString() } : r,
        );
        const found = previewRules.find((r) => r.rule_key === safeKey)!;
        return { data: found, isPreviewMode: true };
      }
      throw err;
    }
  },

  async askCopilot(payload: {
    question: string;
    incident_id?: string | null;
    threat_id?: string | null;
  }): Promise<SocApiResult<CopilotAskResponse>> {
    const cleanQ = sanitizeText(payload.question, 2000);
    if (cleanQ.length < 3) {
      throw new Error('Câu hỏi điều tra phải dài tối thiểu 3 ký tự.');
    }
    if (payload.incident_id && !isValidUuid(payload.incident_id)) {
      throw new Error('Incident ID không hợp lệ.');
    }
    try {
      const res = await socHttp.post<CopilotAskResponse>('/copilot/ask', {
        question: cleanQ,
        incident_id: payload.incident_id || null,
        threat_id: payload.threat_id || null,
        top_k: 3,
      });
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        return {
          isPreviewMode: true,
          data: {
            answer:
              'Theo Playbook `ir_playbook_tool_and_hitl_bypass.md`, khi phát hiện T07 TOCTOU/Replay cần khóa tạm thời tài khoản, kiểm tra bảng `tool_approvals` trong 24h gần nhất và xác minh chuỗi Audit Log.',
            incident_id: payload.incident_id || null,
            evidence_event_ids: [previewEvents[1].event_id],
            citations: [
              {
                source_file: 'ir_playbook_tool_and_hitl_bypass.md',
                section: 'Hành động Khắc phục T05 / T06 / T07',
                threat_ids: ['T05', 'T06', 'T07'],
                score: 0.91,
                excerpt: 'Khóa tạm thời tài khoản thực hiện hành vi TOCTOU/Replay và kiểm tra tool_approvals.',
              },
            ],
            recommended_actions: [
              'Khóa tài khoản nghi vấn (`User.is_active = false`) và thu hồi JWT.',
              'Rà soát toàn bộ vé `APPROVED`/`CONSUMED` trong 24 giờ gần nhất.',
            ],
            sanitized_chunks_count: 0,
          },
        };
      }
      throw err;
    }
  },

  async generateIncidentReport(incidentId: string): Promise<SocApiResult<IncidentReportRead>> {
    if (!isValidUuid(incidentId)) {
      throw new Error('Incident ID không hợp lệ.');
    }
    try {
      const res = await socHttp.post<IncidentReportRead>(
        `/copilot/incidents/${encodeURIComponent(incidentId)}/report`,
      );
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isOfflineError(err)) {
        return {
          isPreviewMode: true,
          data: {
            id: newCorrelationId(),
            incident_id: incidentId,
            summary: 'Báo cáo mô phỏng Evidence-Based cho sự cố T07 TOCTOU.',
            root_cause: 'Kích hoạt bởi luật t07_hitl_toctou_or_replay_bypass.',
            evidence_event_ids_json: [previewEvents[1].event_id],
            citations_json: [
              {
                source_file: 'ir_playbook_tool_and_hitl_bypass.md',
                section: 'Hành động Khắc phục T05 / T06 / T07',
                threat_ids: ['T07'],
                score: 0.92,
                excerpt: 'Rà soát tool_approvals và thu hồi phiên đăng nhập.',
              },
            ],
            remediation_steps_json: [
              'Khóa tài khoản thực hiện hành vi TOCTOU/Replay.',
              'Chạy GET /api/v1/admin/audit/verify trên Project 01.',
            ],
            markdown_report:
              '# Báo cáo Điều tra Sự cố (Preview)\n\n- Bằng chứng: `' +
              previewEvents[1].event_id +
              '`\n- Khuyến nghị: Khóa tài khoản và kiểm tra tool_approvals.',
            generated_by: 'aiguard-rag-preview',
            created_at: new Date().toISOString(),
          },
        };
      }
      throw err;
    }
  },
};
