import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface State {
  hasError: boolean;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false };

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-md w-full rounded-xl border border-rose-500/40 bg-slate-900 p-6">
            <div className="flex items-center gap-2 text-rose-400 mb-2">
              <ShieldAlert className="w-6 h-6" />
              <h1 className="font-bold">Lỗi hiển thị SOC Console</h1>
            </div>
            <p className="text-xs text-slate-400 mb-4">
              Chi tiết lỗi nội bộ đã được ẩn theo chuẩn bảo mật S10.
            </p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false })}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-semibold text-white"
            >
              <RotateCcw className="w-4 h-4" />
              Khôi phục
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
