/**
 * Khung giao diện chính (Security Operations Shell) cho AgentShield.
 *
 * Lưu ý bảo mật RBAC UI:
 * - Việc ẩn/hiện menu theo quyền `currentUser.role.permissions` chỉ nhằm tối ưu trải nghiệm (UX);
 *   mọi quyền truy cập thật sự luôn được cưỡng chế bắt buộc ở tầng Backend (FastAPI + Sandbox).
 */

import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  CheckSquare,
  FileSearch,
  Lock,
  LogIn,
  LogOut,
  MessageSquareCode,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import type { RoleName, UserRead } from '../types/security';

interface LayoutProps {
  currentUser: UserRead;
  isAuthenticatedLive: boolean;
  onSwitchPreviewRole: (role: RoleName) => void;
  onOpenLogin: () => void;
  onLogout: () => void;
  isPreviewMode: boolean;
  children: React.ReactNode;
}

const NAV_ITEMS = [
  {
    to: '/',
    label: 'Chat Gateway',
    description: 'T01–T04 Input & Sandbox',
    icon: MessageSquareCode,
  },
  {
    to: '/approvals',
    label: 'Approval Queue',
    description: 'T05 / T07 HITL & TOCTOU',
    icon: CheckSquare,
  },
  {
    to: '/audit',
    label: 'Security Logs',
    description: 'T08 SHA-256 Hash Chain',
    icon: FileSearch,
  },
];

export function Layout({
  currentUser,
  isAuthenticatedLive,
  onSwitchPreviewRole,
  onOpenLogin,
  onLogout,
  isPreviewMode,
  children,
}: LayoutProps) {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row">
      {/* Sidebar điều hướng */}
      <aside className="w-full lg:w-72 border-b lg:border-b-0 lg:border-r border-slate-800/90 bg-slate-900/70 flex flex-col">
        <div className="p-5 border-b border-slate-800/80">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center">
              <ShieldCheck className="w-6 h-6 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">AgentShield</h1>
              <p className="text-xs text-slate-400">Project 01 · AI Security Gateway</p>
            </div>
          </div>
        </div>

        <nav className="p-3 space-y-1.5 flex-1">
          {NAV_ITEMS.map(({ to, label, description, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-start gap-3 rounded-xl px-3.5 py-2.5 transition border ${
                  isActive
                    ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
                    : 'border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`
              }
            >
              <Icon className="w-5 h-5 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold">{label}</div>
                <div className="text-xs opacity-75">{description}</div>
              </div>
            </NavLink>
          ))}
        </nav>

        {/* Bảng trạng thái bảo mật Client-side */}
        <div className="p-4 border-t border-slate-800/80 space-y-3 bg-slate-950/40">
          <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400 mb-1.5">
              <Lock className="w-3.5 h-3.5" />
              Client Hardening Active
            </div>
            <ul className="text-[11px] text-slate-400 space-y-1">
              <li>• Token: In-Memory RAM (0 localStorage)</li>
              <li>• DOM XSS Guard: Strict CSP + Text Escape</li>
              <li>• Tracing: Per-Request X-Correlation-ID</li>
            </ul>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-900/80 p-3">
            <div className="flex items-center justify-between gap-2 text-xs font-medium text-slate-300 mb-2">
              <span className="flex items-center gap-1.5">
                <UserCheck className="w-3.5 h-3.5 text-sky-400" />
                {isAuthenticatedLive ? 'Phiên JWT đang xác thực' : 'Vai trò mô phỏng RBAC'}
              </span>
            </div>
            {isAuthenticatedLive ? (
              <div className="space-y-2">
                <div className="text-xs font-mono text-emerald-300">
                  {currentUser.username} ({currentUser.role.name})
                </div>
                <button
                  type="button"
                  onClick={onLogout}
                  className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-2.5 py-1.5 text-xs font-semibold text-rose-300 transition"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Đăng xuất &amp; Thu hồi JWT
                </button>
              </div>
            ) : (
              <>
                <select
                  aria-label="Chọn vai trò RBAC"
                  value={currentUser.role.name}
                  onChange={(e) => onSwitchPreviewRole(e.target.value as RoleName)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="admin">admin (Toàn quyền + Duyệt HITL)</option>
                  <option value="security_analyst">security_analyst (file_reader + db_query)</option>
                  <option value="standard_user">standard_user (Chỉ file_reader)</option>
                  <option value="auditor">auditor (Chỉ đọc & Verify Audit)</option>
                </select>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
                  <span>
                    User: <span className="font-mono text-slate-300">{currentUser.username}</span>
                  </span>
                  <button
                    type="button"
                    onClick={onOpenLogin}
                    className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300 font-semibold"
                  >
                    <LogIn className="w-3 h-3" />
                    Đăng nhập thật
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      </aside>

      {/* Vùng nội dung chính */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800/80 bg-slate-900/40 px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <span>Allowed Tools:</span>
            {currentUser.role.allowed_tools.length > 0 ? (
              currentUser.role.allowed_tools.map((tool) => (
                <span
                  key={tool}
                  className="rounded border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-slate-200"
                >
                  {tool}
                </span>
              ))
            ) : (
              <span className="rounded border border-slate-800 bg-slate-900 px-2 py-0.5 text-slate-500">
                none (read-only)
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {isPreviewMode ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300">
                <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
                Sandbox Preview (Backend Offline)
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Live Gateway Connected
              </span>
            )}
          </div>
        </header>

        <main className="flex-1 p-6 max-w-6xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
