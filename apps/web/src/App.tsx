import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { IS_FRONTEND_DEMO } from './config/demo';
import { Layout } from './components/Layout.tsx';
import { Login } from './components/Login.tsx';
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
      <Routes>
        <Route path="/" element={<Landing />} />
        {IS_FRONTEND_DEMO && <Route path="/login" element={<Login demoPreview onAuthenticated={() => {}} />} />}
        <Route element={<Layout />}>
          {!IS_FRONTEND_DEMO && <Route path="/login" element={<Navigate to="/dashboard" replace />} />}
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
