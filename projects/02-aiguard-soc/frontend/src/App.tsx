import { useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { IncidentDetail } from './pages/IncidentDetail';
import { InvestigationRAG } from './pages/InvestigationRAG';
import { OverviewDashboard } from './pages/OverviewDashboard';
import { RuleManager } from './pages/RuleManager';

export default function App() {
  const [isPreviewMode, setIsPreviewMode] = useState(true);

  return (
    <ErrorBoundary>
      <BrowserRouter>
        <Layout isPreviewMode={isPreviewMode}>
          <Routes>
            <Route path="/" element={<OverviewDashboard onModeDetected={setIsPreviewMode} />} />
            <Route path="/incidents" element={<IncidentDetail onModeDetected={setIsPreviewMode} />} />
            <Route path="/rules" element={<RuleManager onModeDetected={setIsPreviewMode} />} />
            <Route path="/copilot" element={<InvestigationRAG onModeDetected={setIsPreviewMode} />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Layout>
      </BrowserRouter>
    </ErrorBoundary>
  );
}
