// ============================================================
// SentinelAudit — Settings Page
// ============================================================

import {
  Monitor,
  Database,
  Brain,
  Wrench,
  Info,
} from 'lucide-react';

export function Settings() {
  return (
    <div className="sa-animate-in">
      <div className="sa-page-header">
        <div>
          <h1 className="sa-page-title">Settings</h1>
          <p
            style={{
              color: 'var(--sa-text-muted)',
              marginTop: '0.3rem',
              fontSize: '0.9rem',
            }}
          >
            Application configuration and environment information
          </p>
        </div>
      </div>

      <div className="sa-card sa-animate-in-delay-1">
        <h3 className="sa-card-title" style={{ marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Monitor size={18} style={{ color: 'var(--sa-violet-light)' }} />
          Environment
        </h3>
        <div className="sa-settings-list">
          <div className="sa-settings-item">
            <span className="sa-settings-label">Application</span>
            <span className="sa-settings-value">SentinelAudit</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Version</span>
            <span className="sa-settings-value">1.0.0</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Mode</span>
            <span className="sa-settings-value">Local Development</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Frontend</span>
            <span className="sa-settings-value">http://127.0.0.1:5173</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Backend API</span>
            <span className="sa-settings-value">http://127.0.0.1:4170</span>
          </div>
        </div>
      </div>

      <div className="sa-card sa-animate-in-delay-2" style={{ marginTop: '1rem' }}>
        <h3 className="sa-card-title" style={{ marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Database size={18} style={{ color: 'var(--sa-cyan)' }} />
          Data Storage
        </h3>
        <div className="sa-settings-list">
          <div className="sa-settings-item">
            <span className="sa-settings-label">Database</span>
            <span className="sa-settings-value">SQLite (local)</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Database Location</span>
            <span className="sa-settings-value">data/sentinelaudit.db</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Upload Storage</span>
            <span className="sa-settings-value">data/uploads/</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Quarantine Storage</span>
            <span className="sa-settings-value">data/quarantine/</span>
          </div>
        </div>
      </div>

      <div className="sa-card sa-animate-in-delay-3" style={{ marginTop: '1rem' }}>
        <h3 className="sa-card-title" style={{ marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Brain size={18} style={{ color: 'var(--sa-magenta-soft)' }} />
          AI Integration
        </h3>
        <div className="sa-settings-list">
          <div className="sa-settings-item">
            <span className="sa-settings-label">Status</span>
            <span className="sa-settings-value muted">Not configured</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Provider</span>
            <span className="sa-settings-value muted">Ollama (local) — Phase 2</span>
          </div>
        </div>
      </div>

      <div className="sa-card" style={{ marginTop: '1rem' }}>
        <h3 className="sa-card-title" style={{ marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Wrench size={18} style={{ color: 'var(--sa-text-muted)' }} />
          Scanner Integrations
        </h3>
        <div className="sa-settings-list">
          <div className="sa-settings-item">
            <span className="sa-settings-label">Status</span>
            <span className="sa-settings-value muted">Not configured</span>
          </div>
          <div className="sa-settings-item">
            <span className="sa-settings-label">Available Scanners</span>
            <span className="sa-settings-value muted">Phase 2</span>
          </div>
        </div>
      </div>

      <div
        className="sa-card"
        style={{
          marginTop: '1rem',
          borderColor: 'rgba(8, 207, 254, 0.15)',
          background: 'rgba(8, 207, 254, 0.03)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <Info size={20} style={{ color: 'var(--sa-cyan)', flexShrink: 0 }} />
          <p style={{ fontSize: '0.85rem', color: 'var(--sa-text-muted)', lineHeight: 1.6 }}>
            SentinelAudit is a local-first application. All data is stored on your machine.
            No external API keys are required. AI analysis will use a local Ollama model in future phases.
          </p>
        </div>
      </div>
    </div>
  );
}
