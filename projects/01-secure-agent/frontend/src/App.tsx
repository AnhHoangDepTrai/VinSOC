/**
 * Root Application Router cho AgentShield Frontend.
 * Kết nối ErrorBoundary, React Router và 3 màn hình nghiệp vụ bảo mật chính.
 */

import { useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { ApprovalQueue } from './pages/ApprovalQueue';
import { ChatUI } from './pages/ChatUI';
import { SecurityLogs } from './pages/SecurityLogs';
import { PREVIEW_USERS } from './services/api';
import type { RoleName } from './types/security';

export default function App() {
  const [activeRole, setActiveRole] = useState<RoleName>('security_analyst');
  const [isPreviewMode, setIsPreviewMode] = useState(true);

  const currentUser = PREVIEW_USERS[activeRole];

  return (
    <ErrorBoundary>
      <BrowserRouter>
        <Layout
          currentUser={currentUser}
          onSwitchPreviewRole={setActiveRole}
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
      </BrowserRouter>
    </ErrorBoundary>
  );
}
