import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ProtectedRoute } from './components/ProtectedRoute';
import { useConnectionStatus } from './lib/socket';
import { LoginPage } from './pages/Login';
import { OverviewPage } from './pages/Overview';
import { LiveLogsPage } from './pages/LiveLogs';
import { AlertsPage } from './pages/Alerts';
import { AlertDetailPage } from './pages/AlertDetail';
import { IncidentsPage } from './pages/Incidents';
import { IncidentDetailPage } from './pages/IncidentDetail';
import { RulesPage } from './pages/Rules';
import { RuleDetailPage } from './pages/RuleDetail';
import { SourcesPage } from './pages/Sources';
import { AuditTrailPage } from './pages/AuditTrail';
import { ReportsPage } from './pages/Reports';
import { AnalystFeedbackPage } from './pages/AnalystFeedback';
import { SettingsPage } from './pages/Settings';
import { ConnectWebsitePage } from './pages/ConnectWebsite';

export default function App() {
  const connected = useConnectionStatus();

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <Layout connected={connected} />
          </ProtectedRoute>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="live-logs" element={<LiveLogsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:id" element={<AlertDetailPage />} />
        <Route path="incidents" element={<IncidentsPage />} />
        <Route path="incidents/:id" element={<IncidentDetailPage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="rules/:id" element={<RuleDetailPage />} />
        <Route path="feedback" element={<AnalystFeedbackPage />} />
        <Route path="sources" element={<SourcesPage />} />
        <Route path="connect-website" element={<ConnectWebsitePage />} />
        <Route path="audit" element={<AuditTrailPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
