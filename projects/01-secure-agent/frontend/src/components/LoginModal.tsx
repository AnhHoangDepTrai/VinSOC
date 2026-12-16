/**
 * Cửa sổ đăng nhập JWT thực kết nối FastAPI `/api/v1/auth/login`.
 *
 * Trust Boundary:
 * - Mật khẩu chỉ giữ trong state tạm thời và bị xóa trắng ngay sau khi gửi.
 * - Access token nhận về chỉ lưu in-memory trong `services/api.ts`, không ghi ra Web Storage.
 */

import React, { useState } from 'react';
import { KeyRound, Lock, X } from 'lucide-react';
import { agentShieldApi } from '../services/api';
import type { UserRead } from '../types/security';

interface LoginModalProps {
  open: boolean;
  onClose: () => void;
  onSuccess: (user: UserRead) => void;
}

export function LoginModal({ open, onClose, onSuccess }: LoginModalProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) {
    return null;
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    const pwSnapshot = password;
    setPassword('');

    try {
      const user = await agentShieldApi.login(username, pwSnapshot);
      setUsername('');
      onSuccess(user);
      onClose();
    } catch {
      setError('Đăng nhập thất bại: sai thông tin hoặc Backend FastAPI (cổng 8001) chưa chạy.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2.5 text-emerald-400">
            <Lock className="w-5 h-5" />
            <h3 className="text-base font-bold text-white">Đăng nhập AgentShield Gateway</h3>
          </div>
          <button
            type="button"
            aria-label="Đóng"
            onClick={onClose}
            className="text-slate-400 hover:text-white transition"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          Xác thực trực tiếp qua <span className="font-mono text-slate-200">POST /api/v1/auth/login</span>{' '}
          (Argon2id + PyJWT). Token chỉ giữ trong RAM và tự hủy khi đăng xuất hoặc đóng tab.
        </p>

        {error && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="login-user">
              Username
            </label>
            <input
              id="login-user"
              type="text"
              autoComplete="username"
              maxLength={64}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="sec_admin / soc_analyst / normal_emp"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="login-pass">
              Password
            </label>
            <input
              id="login-pass"
              type="password"
              autoComplete="current-password"
              maxLength={128}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Nhập mật khẩu tài khoản..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2.5 text-sm font-semibold text-white transition"
          >
            <KeyRound className="w-4 h-4" />
            {submitting ? 'Đang xác thực...' : 'Đăng nhập JWT'}
          </button>
        </form>
      </div>
    </div>
  );
}
