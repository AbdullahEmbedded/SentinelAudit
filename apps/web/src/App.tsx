import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/Layout.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { NewAudit } from './pages/NewAudit.tsx';
import { AuditHistory } from './pages/AuditHistory.tsx';
import { AuditDetail } from './pages/AuditDetail.tsx';
import { SecurityTools } from './pages/SecurityTools.tsx';
import { Settings } from './pages/Settings.tsx';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<Dashboard />} />
          <Route path="/new-audit" element={<NewAudit />} />
          <Route path="/audits" element={<AuditHistory />} />
          <Route path="/audits/:id" element={<AuditDetail />} />
          <Route path="/tools" element={<SecurityTools />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
