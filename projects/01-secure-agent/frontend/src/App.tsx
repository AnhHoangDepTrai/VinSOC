/**
 * Root Application Router cho AgentShield Frontend.
 * Kết nối ErrorBoundary, Live JWT LoginModal (In-Memory Token), React Router và 3 trang nghiệp vụ.
 */

import { useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { LoginModal } from './components/LoginModal';
import { ApprovalQueue } from './pages/ApprovalQueue';
import { ChatUI } from './pages/ChatUI';
import { SecurityLogs } from './pages/SecurityLogs';
import { agentShieldApi, PREVIEW_USERS } from './services/api';
import type { RoleName, UserRead } from './types/security';

export default function App() {
  const [activeRole, setActiveRole] = useState<RoleName>('security_analyst');
  const [liveUser, setLiveUser] = useState<UserRead | null>(null);
  const [loginOpen, setLoginOpen] = useState(false);
  const [isPreviewMode, setIsPreviewMode] = useState(true);

  const currentUser = liveUser ?? PREVIEW_USERS[activeRole];

  const handleLogout = () => {
    void agentShieldApi.logout().finally(() => {
      setLiveUser(null);
      setIsPreviewMode(true);
    });
  };

  return (
    <ErrorBoundary>
      <BrowserRouter>
        <Layout
          currentUser={currentUser}
          isAuthenticatedLive={liveUser !== null}
          onSwitchPreviewRole={setActiveRole}
          onOpenLogin={() => setLoginOpen(true)}
          onLogout={handleLogout}
          isPreviewMode={isPreviewMode}
        >
          <Routes>
            <Route
              path="/"
              element={<ChatUI currentUser={currentUser} onModeDetected={setIsPreviewMode} />}
            />
            <Route
              path="/approvals"
              element={
                <ApprovalQueue currentUser={currentUser} onModeDetected={setIsPreviewMode} />
              }
            />
            <Route
              path="/audit"
              element={<SecurityLogs currentUser={currentUser} onModeDetected={setIsPreviewMode} />}
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>

        <LoginModal
          open={loginOpen}
          onClose={() => setLoginOpen(false)}
          onSuccess={(user) => {
            setLiveUser(user);
            setIsPreviewMode(false);
          }}
        />
      </BrowserRouter>
    </ErrorBoundary>
  );
}
