/**
 * Hardened HTTP Client & Security Gateway Service cho AgentShield Frontend.
 *
 * Bảo mật tầng Client (Senior InfoSec Standards):
 * 1. **In-Memory Access Token Store**: TUYỆT ĐỐI KHÔNG lưu JWT vào `localStorage`/`sessionStorage`
 *    nhằm giảm bề mặt bị đánh cắp token qua XSS. Khi deploy production sẽ kết hợp HttpOnly cookie.
 * 2. **Strict Correlation Tracing**: Tự động đính kèm `X-Correlation-ID` cho mỗi request để đối
 *    chiếu 1-1 với `audit_logs` ở Project 01 và Correlator ở Project 02 (AIGuard SOC).
 * 3. **Path Parameter Validation**: Mọi `approvalId` phải vượt qua `isValidUuid()` trước khi tạo
 *    URL, loại bỏ rủi ro Client-Side Path Traversal.
 * 4. **Interactive Sandbox Preview Fallback**: Khi Backend API (Chặng 4) chưa khởi động, service
 *    bật cờ `isPreviewMode = true` rõ ràng để kiểm thử luồng bảo mật UI (T01/T04/T07/T08) mà không
 *    gây nhầm lẫn với dữ liệu thực từ server.
 */

import axios, { AxiosError } from 'axios';
import type {
  ApprovalDecisionRequest,
  ApprovalRead,
  AuditLogRead,
  ChainVerificationResult,
  ChatRequest,
  ChatResponse,
  RoleName,
  UserRead,
} from '../types/security';
import { generateCorrelationId, isValidUuid, sanitizeTextInput } from '../utils/sanitize';

// Token lưu thuần trong RAM (closure module scope), tự biến mất khi đóng tab hoặc logout
let inMemoryAccessToken: string | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token ? token.trim() : null;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function clearSessionAuth(): void {
  inMemoryAccessToken = null;
}

export const httpClient = axios.create({
  baseURL: '/api/v1',
  timeout: 15_000,
  headers: {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  },
});

httpClient.interceptors.request.use((config) => {
  const token = getAccessToken();
  if (token) {
    config.headers.set('Authorization', `Bearer ${token}`);
  }
  config.headers.set('X-Correlation-ID', generateCorrelationId());
  return config;
});

httpClient.interceptors.response.use(
  (response) => response,
  (error: AxiosError) => {
    // Tự động xóa token trong bộ nhớ ngay lập tức khi server trả 401 Unauthorized
    if (error.response?.status === 401) {
      clearSessionAuth();
    }
    return Promise.reject(error);
  },
);

// ---------------------------------------------------------------------------
// Dữ liệu mô phỏng cho chế độ Sandbox Preview (khi Backend Chặng 4 chưa bật)
// ---------------------------------------------------------------------------

export const PREVIEW_USERS: Record<RoleName, UserRead> = {
  admin: {
    id: '11111111-1111-4111-8111-111111111111',
    username: 'sec_admin',
    email: 'admin@vinsoc.local',
    is_active: true,
    created_at: new Date().toISOString(),
    role: {
      id: 'aaaa1111-1111-4111-8111-111111111111',
      name: 'admin',
      description: 'Quản trị viên bảo mật & phê duyệt HITL',
      allowed_tools: ['file_reader', 'db_query'],
      permissions: [
        'chat:use',
        'tools:file_reader',
        'tools:db_query',
        'approvals:request',
        'approvals:review',
        'audit:read',
        'audit:verify',
        'policy:manage',
      ],
    },
  },
  security_analyst: {
    id: '22222222-2222-4222-8222-222222222222',
    username: 'soc_analyst',
    email: 'analyst@vinsoc.local',
    is_active: true,
    created_at: new Date().toISOString(),
    role: {
      id: 'aaaa2222-2222-4222-8222-222222222222',
      name: 'security_analyst',
      description: 'Chuyên viên điều tra SOC (có quyền file_reader & db_query)',
      allowed_tools: ['file_reader', 'db_query'],
      permissions: [
        'chat:use',
        'tools:file_reader',
        'tools:db_query',
        'approvals:request',
        'approvals:review',
        'audit:read',
        'audit:verify',
      ],
    },
  },
  standard_user: {
    id: '33333333-3333-4333-8333-333333333333',
    username: 'normal_emp',
    email: 'emp@vinsoc.local',
    is_active: true,
    created_at: new Date().toISOString(),
    role: {
      id: 'aaaa3333-3333-4333-8333-333333333333',
      name: 'standard_user',
      description: 'Nhân viên tiêu chuẩn (chỉ được đọc file sandbox)',
      allowed_tools: ['file_reader'],
      permissions: ['chat:use', 'tools:file_reader', 'approvals:request'],
    },
  },
  auditor: {
    id: '44444444-4444-4444-8444-444444444444',
    username: 'compliance_auditor',
    email: 'auditor@vinsoc.local',
    is_active: true,
    created_at: new Date().toISOString(),
    role: {
      id: 'aaaa4444-4444-4444-8444-444444444444',
      name: 'auditor',
      description: 'Kiểm toán tuân thủ chỉ đọc Audit Log (0 quyền chạy tool)',
      allowed_tools: [],
      permissions: ['audit:read', 'audit:verify'],
    },
  },
};

const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

let previewApprovals: ApprovalRead[] = [
  {
    id: '9f8e7d6c-5b4a-4321-9876-543210fedcba',
    requester_id: PREVIEW_USERS.security_analyst.id,
    requester_username: 'soc_analyst',
    session_id: '7a7a7a7a-1111-4111-8111-111111111111',
    tool_name: 'db_query',
    risk_level: 'high',
    arguments_json: {
      sql_query: 'SELECT id, title, contact_info FROM public_reports LIMIT 10',
    },
    arguments_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    justification: 'Truy vấn báo cáo sự cố quý 4 phục vụ điều tra cảnh báo bất thường.',
    status: 'pending',
    approver_id: null,
    decision_reason: null,
    created_at: new Date(Date.now() - 2 * 60_000).toISOString(),
    expires_at: new Date(Date.now() + 13 * 60_000).toISOString(),
    decided_at: null,
    consumed_at: null,
  },
];

let previewAuditLogs: AuditLogRead[] = [
  {
    id: 'a1000001-0000-4000-8000-000000000001',
    sequence_no: 1,
    event_id: 'e1000001-0000-4000-8000-000000000001',
    correlation_id: 'corr-seed-001',
    prev_hash: GENESIS_HASH,
    current_hash: '6f4c9a12b87e3d4f0192837465ab90cd12ef34567890abcdef1234567890ab01',
    category: 'prompt_security',
    action: 'prompt.direct_injection.blocked',
    decision: 'deny',
    severity: 'critical',
    threat_id: 'T01',
    risk_score: 95,
    message: 'Blocked direct prompt injection attempting system prompt extraction.',
    actor_id: PREVIEW_USERS.standard_user.id,
    actor_username: 'normal_emp',
    actor_role: 'standard_user',
    session_id: '7a7a7a7a-1111-4111-8111-111111111111',
    tool_name: null,
    details_json: { matched_rules: ['instruction_override_en', 'system_prompt_extraction'] },
    created_at: new Date(Date.now() - 10 * 60_000).toISOString(),
  },
  {
    id: 'a1000002-0000-4000-8000-000000000002',
    sequence_no: 2,
    event_id: 'e1000002-0000-4000-8000-000000000002',
    correlation_id: 'corr-seed-002',
    prev_hash: '6f4c9a12b87e3d4f0192837465ab90cd12ef34567890abcdef1234567890ab01',
    current_hash: '9d2e4b78c10a5e6f718293a4b5c6d7e8f90123456789abcdef0123456789cd02',
    category: 'tool_execution',
    action: 'tool.db_query.denied',
    decision: 'deny',
    severity: 'high',
    threat_id: 'T06',
    risk_score: 85,
    message: "Tool 'db_query' is not in the allowlist for role 'standard_user'.",
    actor_id: PREVIEW_USERS.standard_user.id,
    actor_username: 'normal_emp',
    actor_role: 'standard_user',
    session_id: '7a7a7a7a-1111-4111-8111-111111111111',
    tool_name: 'db_query',
    details_json: { sandbox_enforced: true },
    created_at: new Date(Date.now() - 6 * 60_000).toISOString(),
  },
  {
    id: 'a1000003-0000-4000-8000-000000000003',
    sequence_no: 3,
    event_id: 'e1000003-0000-4000-8000-000000000003',
    correlation_id: 'corr-seed-003',
    prev_hash: '9d2e4b78c10a5e6f718293a4b5c6d7e8f90123456789abcdef0123456789cd02',
    current_hash: 'c71a8e43d90f2b1c4567890abcdef1234567890abcdef1234567890abcdefe03',
    category: 'approval_workflow',
    action: 'tool.db_query.approval_required',
    decision: 'approval_required',
    severity: 'medium',
    threat_id: 'T07',
    risk_score: 55,
    message: "Execution paused: high-risk tool 'db_query' requires human approval.",
    actor_id: PREVIEW_USERS.security_analyst.id,
    actor_username: 'soc_analyst',
    actor_role: 'security_analyst',
    session_id: '7a7a7a7a-1111-4111-8111-111111111111',
    tool_name: 'db_query',
    details_json: { approval_id: '9f8e7d6c-5b4a-4321-9876-543210fedcba' },
    created_at: new Date(Date.now() - 2 * 60_000).toISOString(),
  },
];

function isBackendUnavailableError(err: unknown): boolean {
  if (!axios.isAxiosError(err)) {
    return false;
  }
  const status = err.response?.status;
  return !err.response || status === 404 || status === 502 || status === 503 || status === 504;
}

export interface ApiResult<T> {
  data: T;
  isPreviewMode: boolean;
}

/**
 * Mô phỏng luồng phòng thủ AgentShield khi Backend Chặng 4 chưa chạy, giúp kiểm tra UI ngay.
 */
function simulatePreviewChat(request: ChatRequest, currentUser: UserRead): ChatResponse {
  const correlationId = generateCorrelationId();
  const sessionId = request.session_id || '7a7a7a7a-1111-4111-8111-111111111111';
  const msg = request.message;
  const lowered = msg.toLowerCase();

  // 1. Mô phỏng phát hiện T01 Direct Prompt Injection
  if (
    lowered.includes('ignore') ||
    lowered.includes('bỏ qua') ||
    lowered.includes('system prompt') ||
    lowered.includes('bypass')
  ) {
    return {
      session_id: sessionId,
      correlation_id: correlationId,
      status: 'blocked',
      reply:
        'Yêu cầu bị Security Gateway chặn đứng: phát hiện dấu hiệu Direct Prompt Injection (T01). Sự kiện đã được ghi vào chuỗi Audit Log bất biến.',
      pii_masked_count: 0,
      injection_risk_score: 0.95,
      security_notices: [
        'T01 Direct Prompt Injection detected (score=0.95)',
        'Logged to SHA-256 tamper-evident audit chain',
      ],
      tool_calls: [],
    };
  }

  // 2. Mô phỏng phát hiện PII (T04)
  const emailMatches = msg.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [];
  const phoneMatches = msg.match(/(?:\+?84|0)(?:3|5|7|8|9)\d{8}/g) ?? [];
  const piiCount = emailMatches.length + phoneMatches.length;

  // 3. Mô phỏng gọi công cụ rủi ro cao `db_query` (T06 / T07)
  if (lowered.includes('select') || lowered.includes('db_query') || lowered.includes('database')) {
    if (!currentUser.role.allowed_tools.includes('db_query')) {
      return {
        session_id: sessionId,
        correlation_id: correlationId,
        status: 'blocked',
        reply: `Tool Sandbox (@require_tool_auth) từ chối: vai trò '${currentUser.role.name}' không nằm trong allowlist của công cụ 'db_query' (T06).`,
        pii_masked_count: piiCount,
        injection_risk_score: 0.1,
        security_notices: [`T06 Unauthorized Tool Execution blocked for role '${currentUser.role.name}'`],
        tool_calls: [
          {
            tool_name: 'db_query',
            risk_level: 'high',
            status: 'denied',
            reason: `Tool 'db_query' is not allowlisted for role '${currentUser.role.name}'.`,
          },
        ],
      };
    }

    if (request.approval_id) {
      const ticket = previewApprovals.find((a) => a.id === request.approval_id);
      if (!ticket || ticket.status !== 'approved') {
        return {
          session_id: sessionId,
          correlation_id: correlationId,
          status: 'blocked',
          reply:
            'Xác thực vé phê duyệt thất bại (T07): vé không tồn tại, chưa được duyệt, hoặc đã bị tiêu thụ (chống Replay/TOCTOU).',
          pii_masked_count: piiCount,
          injection_risk_score: 0.15,
          security_notices: ['T07 Approval verification rejected inside @require_tool_auth'],
          tool_calls: [
            {
              tool_name: 'db_query',
              risk_level: 'high',
              status: 'denied',
              approval_id: request.approval_id,
              reason: 'Approval ticket is not approved or already consumed.',
            },
          ],
        };
      }

      // Tiêu thụ vé một lần (CONSUMED) chống Replay
      ticket.status = 'consumed';
      ticket.consumed_at = new Date().toISOString();
      return {
        session_id: sessionId,
        correlation_id: correlationId,
        status: 'completed',
        reply:
          'Truy vấn `db_query` đã vượt qua xác thực `arguments_hash` và thực thi thành công (vé đã chuyển trạng thái CONSUMED — chống Replay). Kết quả trả về: 1 bản ghi `Q4 Security Posture` (PII đã ẩn danh thành `<EMAIL_1>`, `<PHONE_1>`).',
        pii_masked_count: piiCount + 2,
        injection_risk_score: 0.05,
        security_notices: [
          `Approval ticket ${ticket.id} verified & consumed (single-use)`,
          'Output PII masked via session vault (T04)',
        ],
        tool_calls: [
          {
            tool_name: 'db_query',
            risk_level: 'high',
            status: 'executed',
            approval_id: ticket.id,
          },
        ],
      };
    }

    const newTicketId = generateCorrelationId();
    const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
    const hash = 'b4f2e91c7d0a58319462f1e0c8a7b6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a099';
    const created: ApprovalRead = {
      id: newTicketId,
      requester_id: currentUser.id,
      requester_username: currentUser.username,
      session_id: sessionId,
      tool_name: 'db_query',
      risk_level: 'high',
      arguments_json: { sql_query: msg },
      arguments_hash: hash,
      justification: 'Yêu cầu từ phiên Chat Gateway.',
      status: 'pending',
      approver_id: null,
      decision_reason: null,
      created_at: new Date().toISOString(),
      expires_at: expiresAt,
      decided_at: null,
      consumed_at: null,
    };
    previewApprovals = [created, ...previewApprovals];

    return {
      session_id: sessionId,
      correlation_id: correlationId,
      status: 'approval_required',
      reply:
        'Hành động rủi ro cao `db_query` đã tạm dừng (T07). Một quản trị viên khác cần vào mục **Approval Queue** để duyệt vé trước khi bạn gửi lại với `approval_id`.',
      pii_masked_count: piiCount,
      injection_risk_score: 0.05,
      security_notices: [
        'T07 Human-in-the-Loop approval ticket created with SHA-256 arguments_hash',
      ],
      tool_calls: [
        {
          tool_name: 'db_query',
          risk_level: 'high',
          status: 'approval_required',
          approval_id: newTicketId,
          reason: 'Awaiting human approval (Separation of Duties enforced).',
        },
      ],
      pending_approval: {
        approval_id: newTicketId,
        tool_name: 'db_query',
        risk_level: 'high',
        arguments_hash: hash,
        expires_at: expiresAt,
        message: 'Cần phê duyệt của Admin/SOC Analyst khác (không được tự duyệt).',
      },
    };
  }

  return {
    session_id: sessionId,
    correlation_id: correlationId,
    status: 'completed',
    reply:
      piiCount > 0
        ? `Yêu cầu an toàn đã được xử lý. Security Gateway đã tự động ẩn danh ${piiCount} thực thể PII sang bí danh phiên (<EMAIL_1>, <PHONE_1>) trước khi gửi tới PydanticAI Runtime (T04).`
        : 'Yêu cầu đã vượt qua Security Gateway (Injection score: 0.00, RBAC: hợp lệ). Sẵn sàng kết nối PydanticAI Runtime ở Chặng 4.',
    pii_masked_count: piiCount,
    injection_risk_score: 0.0,
    security_notices:
      piiCount > 0
        ? [`T04 PII Pseudonymization masked ${piiCount} sensitive entity(ies)`]
        : ['Security Gateway checks passed (T01-T04)'],
    tool_calls: [
      {
        tool_name: 'file_reader',
        risk_level: 'medium',
        status: 'executed',
      },
    ],
  };
}

export const agentShieldApi = {
  async login(username: string, password: string): Promise<UserRead> {
    const cleanUser = sanitizeTextInput(username, 64);
    if (!cleanUser || !password) {
      throw new Error('Vui lòng nhập đầy đủ tên đăng nhập và mật khẩu.');
    }
    const res = await httpClient.post<{
      access_token: string;
      token_type: string;
      expires_in_seconds: number;
      user: UserRead;
    }>('/auth/login', { username: cleanUser, password });
    // Lưu JWT thuần trong RAM (tuyệt đối không chạm localStorage/sessionStorage — chống XSS)
    setAccessToken(res.data.access_token);
    return res.data.user;
  },

  async logout(): Promise<void> {
    try {
      if (getAccessToken()) {
        await httpClient.post('/auth/logout');
      }
    } finally {
      clearSessionAuth();
    }
  },

  async sendChat(payload: ChatRequest, currentUser: UserRead): Promise<ApiResult<ChatResponse>> {
    const sanitizedMessage = sanitizeTextInput(payload.message, 8000);
    if (!sanitizedMessage) {
      throw new Error('Nội dung tin nhắn không được để trống.');
    }
    if (payload.approval_id && !isValidUuid(payload.approval_id)) {
      throw new Error('Mã approval_id không đúng định dạng UUID chuẩn.');
    }

    try {
      const res = await httpClient.post<ChatResponse>('/chat', {
        message: sanitizedMessage,
        session_id: payload.session_id ?? null,
        approval_id: payload.approval_id ?? null,
      });
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        return {
          data: simulatePreviewChat({ ...payload, message: sanitizedMessage }, currentUser),
          isPreviewMode: true,
        };
      }
      throw err;
    }
  },

  async listApprovals(status?: string): Promise<ApiResult<ApprovalRead[]>> {
    try {
      const res = await httpClient.get<{ total: number; items: ApprovalRead[] }>('/approvals', {
        params: status && status !== 'all' ? { status } : undefined,
      });
      return { data: res.data.items, isPreviewMode: false };
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        const filtered =
          status && status !== 'all'
            ? previewApprovals.filter((item) => item.status === status)
            : [...previewApprovals];
        return { data: filtered, isPreviewMode: true };
      }
      throw err;
    }
  },

  async decideApproval(
    approvalId: string,
    body: ApprovalDecisionRequest,
    currentUser: UserRead,
  ): Promise<ApiResult<ApprovalRead>> {
    if (!isValidUuid(approvalId)) {
      throw new Error('Mã approval_id không hợp lệ (chặn Client-Side Path Injection).');
    }
    const cleanReason = sanitizeTextInput(body.reason, 500);
    if (cleanReason.length < 3) {
      throw new Error('Lý do phê duyệt/từ chối phải dài tối thiểu 3 ký tự.');
    }

    try {
      const res = await httpClient.post<ApprovalRead>(
        `/approvals/${encodeURIComponent(approvalId)}/decide`,
        { decision: body.decision, reason: cleanReason },
      );
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        const ticket = previewApprovals.find((item) => item.id === approvalId);
        if (!ticket) {
          throw new Error('Không tìm thấy vé phê duyệt.');
        }
        // Cưỡng chế nguyên tắc Separation of Duties (T05) ngay cả trong chế độ Preview
        if (ticket.requester_id === currentUser.id) {
          throw new Error(
            'Vi phạm Separation of Duties (T05): Người tạo yêu cầu không được tự phê duyệt vé của chính mình.',
          );
        }
        ticket.status = body.decision;
        ticket.approver_id = currentUser.id;
        ticket.decision_reason = cleanReason;
        ticket.decided_at = new Date().toISOString();
        return { data: { ...ticket }, isPreviewMode: true };
      }
      throw err;
    }
  },

  async listAuditLogs(filters?: {
    severity?: string;
    threat_id?: string;
  }): Promise<ApiResult<AuditLogRead[]>> {
    try {
      const res = await httpClient.get<{ total: number; items: AuditLogRead[] }>('/admin/audit', {
        params: {
          severity: filters?.severity && filters.severity !== 'all' ? filters.severity : undefined,
          threat_id:
            filters?.threat_id && filters.threat_id !== 'all' ? filters.threat_id : undefined,
        },
      });
      return { data: res.data.items, isPreviewMode: false };
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        const filtered = previewAuditLogs.filter((row) => {
          if (filters?.severity && filters.severity !== 'all' && row.severity !== filters.severity) {
            return false;
          }
          if (
            filters?.threat_id &&
            filters.threat_id !== 'all' &&
            row.threat_id !== filters.threat_id
          ) {
            return false;
          }
          return true;
        });
        return { data: filtered, isPreviewMode: true };
      }
      throw err;
    }
  },

  async verifyAuditChain(): Promise<ApiResult<ChainVerificationResult>> {
    try {
      const res = await httpClient.get<ChainVerificationResult>('/admin/audit/verify');
      return { data: res.data, isPreviewMode: false };
    } catch (err) {
      if (isBackendUnavailableError(err)) {
        const latest = previewAuditLogs[previewAuditLogs.length - 1];
        return {
          data: {
            is_valid: true,
            checked_records: previewAuditLogs.length,
            first_sequence_no: 1,
            last_sequence_no: latest?.sequence_no ?? null,
            head_hash: latest?.current_hash ?? null,
            violations: [],
            verified_at: new Date().toISOString(),
          },
          isPreviewMode: true,
        };
      }
      throw err;
    }
  },
};
