/**
 * React Error Boundary bảo mật: chặn lỗi render đột ngột mà không để lộ stack trace nhạy cảm.
 */

import React from 'react';
import { ShieldAlert, RotateCcw } from 'lucide-react';

interface Props {
  children: React.ReactNode;
}

interface State {
  hasError: boolean;
}

export class ErrorBoundary extends React.Component<Props, State> {
  constructor(props: Props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): State {
    return { hasError: true };
  }

  private handleReset = (): void => {
    this.setState({ hasError: false });
  };

  render(): React.ReactNode {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
          <div className="max-w-md w-full rounded-xl border border-rose-500/40 bg-slate-900 p-6 shadow-2xl">
            <div className="flex items-center gap-3 text-rose-400 mb-3">
              <ShieldAlert className="w-6 h-6" />
              <h1 className="text-lg font-semibold">Lỗi hiển thị giao diện</h1>
            </div>
            <p className="text-sm text-slate-400 mb-5">
              Một lỗi không mong muốn đã xảy ra trên giao diện Client. Để đảm bảo an toàn thông tin,
              chi tiết kỹ thuật nội bộ đã được ẩn đi.
            </p>
            <button
              type="button"
              onClick={this.handleReset}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-sm font-medium text-white transition"
            >
              <RotateCcw className="w-4 h-4" />
              Khôi phục phiên giao diện
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
