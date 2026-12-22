/**
 * Hợp đồng TypeScript nghiêm ngặt cho Project 02 — AIGuard SOC Dashboard.
 * Đồng bộ trực tiếp với Pydantic schemas (`app/schemas/{event,incident,rule,copilot}.py`).
 */

export type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'false_positive';

export interface StoredEventRead {
  id: string;
  event_id: string;
  correlation_id?: string | null;
  source_service: string;
  environment: string;
  category: string;
  action: string;
  decision: string;
  severity: EventSeverity;
  threat_id?: string | null;
  risk_score: number;
  enriched_risk_score: number;
  message: string;
  actor_id?: string | null;
  actor_username?: string | null;
  actor_role?: string | null;
  session_id?: string | null;
  ip_address?: string | null;
  tool_name?: string | null;
  audit_sequence_no?: number | null;
  audit_prev_hash?: string | null;
  audit_current_hash?: string | null;
  chain_verified?: boolean | null;
  enrichment_json: Record<string, unknown>;
  event_timestamp: string;
  received_at: string;
}

export interface SourceAnchorRead {
  source_service: string;
  max_sequence_no: number;
  last_head_hash?: string | null;
  updated_at: string;
}

export interface SOCOverviewStats {
  total_events: number;
  total_incidents: number;
  open_incidents: number;
  critical_incidents: number;
  tampered_events_detected: number;
  events_by_threat: Record<string, number>;
  events_by_severity: Record<string, number>;
  source_anchors: SourceAnchorRead[];
}

export interface IncidentRead {
  id: string;
  title: string;
  description: string;
  status: IncidentStatus;
  severity: EventSeverity;
  correlation_key: string;
  primary_rule_key: string;
  threat_ids_json: string[];
  rule_keys_json: string[];
  actor_id?: string | null;
  actor_username?: string | null;
  event_count: number;
  max_risk_score: number;
  assignee?: string | null;
  analyst_notes: string;
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetailResponse {
  incident: IncidentRead;
  evidence_events: StoredEventRead[];
}

export interface DetectionRuleRead {
  id: string;
  rule_key: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: EventSeverity;
  threat_id?: string | null;
  threshold_count: number;
  window_seconds: number;
  group_by: string;
  condition_json: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface PlaybookCitation {
  source_file: string;
  section: string;
  threat_ids: string[];
  score: number;
  excerpt: string;
}

export interface CopilotAskResponse {
  answer: string;
  incident_id?: string | null;
  evidence_event_ids: string[];
  citations: PlaybookCitation[];
  recommended_actions: string[];
  sanitized_chunks_count: number;
}

export interface IncidentReportRead {
  id: string;
  incident_id: string;
  summary: string;
  root_cause: string;
  evidence_event_ids_json: string[];
  citations_json: PlaybookCitation[];
  remediation_steps_json: string[];
  markdown_report: string;
  generated_by: string;
  created_at: string;
}
