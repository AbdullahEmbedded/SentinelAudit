import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from './components/Layout.tsx';
import { Landing } from './pages/Landing.tsx';
import { Dashboard } from './pages/Dashboard.tsx';
import { NewAudit } from './pages/NewAudit.tsx';
import { AuditHistory } from './pages/AuditHistory.tsx';
import { AuditDetail } from './pages/AuditDetail.tsx';
import { SecurityTools } from './pages/SecurityTools.tsx';
import { Settings } from './pages/Settings.tsx';

export default function App() {
  return (
    <BrowserRouter>
      {import.meta.env.VITE_UNIVERSITY === '1' && <aside id="demo-note">University demonstration · Synthetic examples only · Completed means example loaded · No live scanning or uploads</aside>}
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route element={<Layout />}>
          <Route path="/login" element={<Navigate to="/dashboard" replace />} />
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/new-audit" element={<NewAudit />} />
          <Route path="/audits" element={<AuditHistory />} />
          <Route path="/audits/:id" element={<AuditDetail />} />
          <Route path="/tools" element={<SecurityTools />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
