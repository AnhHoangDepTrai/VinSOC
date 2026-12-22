/**
 * Khung giao diện điều hướng chính của AIGuard SOC (Project 02).
 */

import React, { useState } from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  Bot,
  KeyRound,
  Radar,
  ShieldAlert,
  SlidersHorizontal,
} from 'lucide-react';
import { getSocAnalystKey, setSocAnalystKey } from '../services/socApi';

interface LayoutProps {
  isPreviewMode: boolean;
  children: React.ReactNode;
}

const NAV = [
  { to: '/', label: 'Overview Dashboard', desc: 'KPI, T01–T08 & Anchors', icon: Activity },
  { to: '/incidents', label: 'Incident Detail', desc: 'Triage, Evidence & IR Report', icon: ShieldAlert },
  { to: '/rules', label: 'Rule Manager', desc: 'YAML Detection Engine', icon: SlidersHorizontal },
  { to: '/copilot', label: 'Investigation RAG', desc: 'Qdrant Playbooks Copilot', icon: Bot },
];

export function Layout({ isPreviewMode, children }: LayoutProps) {
  const [apiKeyInput, setApiKeyInput] = useState(getSocAnalystKey());
  const [savedNotice, setSavedNotice] = useState(false);

  const handleSaveKey = (e: React.FormEvent) => {
    e.preventDefault();
    setSocAnalystKey(apiKeyInput);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2000);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col lg:flex-row">
      <aside className="w-full lg:w-72 border-b lg:border-b-0 lg:border-r border-slate-800 bg-slate-900/70 flex flex-col">
        <div className="p-5 border-b border-slate-800">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center">
              <Radar className="w-6 h-6 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-base font-bold text-white tracking-tight">AIGuard SOC</h1>
              <p className="text-xs text-slate-400">Project 02 · Monitoring &amp; RAG</p>
            </div>
          </div>
        </div>

        <nav className="p-3 space-y-1.5 flex-1">
          {NAV.map(({ to, label, desc, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                `flex items-start gap-3 rounded-xl px-3.5 py-2.5 transition border ${
                  isActive
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                    : 'border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`
              }
            >
              <Icon className="w-5 h-5 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold">{label}</div>
                <div className="text-xs opacity-75">{desc}</div>
              </div>
            </NavLink>
          ))}
        </nav>

        <form onSubmit={handleSaveKey} className="p-4 border-t border-slate-800 space-y-2 bg-slate-950/40">
          <div className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
            <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
            SOC Analyst Key (In-Memory RAM)
          </div>
          <input
            type="password"
            value={apiKeyInput}
            onChange={(e) => setApiKeyInput(e.target.value)}
            placeholder="X-SOC-API-Key..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            className="w-full rounded-lg border border-cyan-500/40 bg-cyan-500/15 hover:bg-cyan-500/25 py-1.5 text-xs font-semibold text-cyan-200 transition"
          >
            {savedNotice ? 'Đã lưu vào RAM!' : 'Áp dụng khóa phiên'}
          </button>
        </form>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-800 bg-slate-900/40 px-6 flex items-center justify-between gap-4">
          <div className="text-xs text-slate-400">
            Ingest Endpoint: <span className="font-mono text-slate-200">POST /api/v1/ingest</span>{' '}
            (Contract: <span className="font-mono text-cyan-300">security_event.py v1.0</span>)
          </div>
          {isPreviewMode ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300">
              <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
              SOC Preview (Backend 8002 Offline)
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-300">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              Live SOC Engine Connected
            </span>
          )}
        </header>

        <main className="flex-1 p-6 max-w-6xl w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
