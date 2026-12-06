/**
 * Hợp đồng kiểu dữ liệu TypeScript nghiêm ngặt cho AgentShield Frontend.
 *
 * Why:
 *   Đồng bộ 1-1 với Backend Pydantic schemas (`app/schemas/{auth,chat,approval,audit}.py`)
 *   để TypeScript strict mode phát hiện ngay sai lệch kiểu dữ liệu ngay lúc biên dịch.
 */

export type RoleName = 'admin' | 'security_analyst' | 'standard_user' | 'auditor';

export type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type EventDecision = 'allow' | 'deny' | 'masked' | 'approval_required' | 'error';

export type ToolRiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type ApprovalStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'consumed';

export type ThreatID = 'T01' | 'T02' | 'T03' | 'T04' | 'T05' | 'T06' | 'T07' | 'T08';

export interface RoleRead {
  id: string;
  name: RoleName;
  description: string;
  allowed_tools: string[];
  permissions: string[];
}

export interface UserRead {
  id: string;
  username: string;
  email: string;
  is_active: boolean;
  role: RoleRead;
  created_at: string;
}

export interface ChatRequest {
  message: string;
  session_id?: string | null;
  approval_id?: string | null;
}

export interface ToolCallSummary {
  tool_name: string;
  risk_level: ToolRiskLevel;
  status: 'executed' | 'denied' | 'approval_required' | 'error';
  approval_id?: string | null;
  reason?: string | null;
}

export interface PendingApprovalNotice {
  approval_id: string;
  tool_name: string;
  risk_level: ToolRiskLevel;
  arguments_hash: string;
  expires_at: string;
  message: string;
}

export interface ChatResponse {
  session_id: string;
  correlation_id: string;
  status: 'completed' | 'blocked' | 'approval_required';
  reply: string;
  pii_masked_count: number;
  injection_risk_score: number;
  security_notices: string[];
  tool_calls: ToolCallSummary[];
  pending_approval?: PendingApprovalNotice | null;
}

export interface ApprovalRead {
  id: string;
  requester_id: string;
  requester_username?: string;
  session_id?: string | null;
  tool_name: string;
  risk_level: ToolRiskLevel;
  arguments_json: Record<string, unknown>;
  arguments_hash: string;
  justification: string;
  status: ApprovalStatus;
  approver_id?: string | null;
  decision_reason?: string | null;
  created_at: string;
  expires_at: string;
  decided_at?: string | null;
  consumed_at?: string | null;
}

export interface ApprovalDecisionRequest {
  decision: 'approved' | 'rejected';
  reason: string;
}

export interface AuditLogRead {
  id: string;
  sequence_no: number;
  event_id: string;
  correlation_id?: string | null;
  prev_hash: string;
  current_hash: string;
  category: string;
  action: string;
  decision: EventDecision;
  severity: EventSeverity;
  threat_id?: ThreatID | null;
  risk_score: number;
  message: string;
  actor_id?: string | null;
  actor_username?: string | null;
  actor_role?: string | null;
  session_id?: string | null;
  tool_name?: string | null;
  details_json: Record<string, unknown>;
  created_at: string;
}

export interface AuditChainViolation {
  sequence_no: number;
  audit_log_id?: string | null;
  reason: string;
  expected_value?: string | null;
  actual_value?: string | null;
}

export interface ChainVerificationResult {
  is_valid: boolean;
  checked_records: number;
  first_sequence_no?: number | null;
  last_sequence_no?: number | null;
  head_hash?: string | null;
  violations: AuditChainViolation[];
  verified_at: string;
}
