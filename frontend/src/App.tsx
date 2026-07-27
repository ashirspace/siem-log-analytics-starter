import { Navigate, Route, Routes } from 'react-router';
import { Layout } from './components/Layout';
import { ProtectedRoute } from './components/ProtectedRoute';
import { useConnectionStatus } from './lib/socket';
import { LoginPage } from './pages/Login';
import { OverviewPage } from './pages/Overview';
import { LiveLogsPage } from './pages/LiveLogs';
import { AlertsPage } from './pages/Alerts';
import { AlertDetailPage } from './pages/AlertDetail';
import { RulesPage } from './pages/Rules';
import { RuleDetailPage } from './pages/RuleDetail';
import { SourcesPage } from './pages/Sources';
import { SystemHealthPage } from './pages/SystemHealth';
import { ConnectorsPage } from './pages/Connectors';
import { ConnectorFormPage } from './pages/ConnectorForm';
import { ConnectorDetailPage } from './pages/ConnectorDetail';

export default function App() {
  const connectionStatus = useConnectionStatus();

  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <Layout connectionStatus={connectionStatus} />
          </ProtectedRoute>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route path="live-logs" element={<LiveLogsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:id" element={<AlertDetailPage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="rules/:id" element={<RuleDetailPage />} />
        <Route path="sources" element={<SourcesPage />} />
        <Route path="connectors" element={<ConnectorsPage />} />
        <Route path="connectors/new" element={<ConnectorFormPage />} />
        <Route path="connectors/:id" element={<ConnectorDetailPage />} />
        <Route path="connectors/:id/edit" element={<ConnectorFormPage />} />
        <Route path="system-health" element={<SystemHealthPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
