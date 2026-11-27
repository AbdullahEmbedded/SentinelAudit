// ============================================================
// SentinelAudit — Security Tools Page
// ============================================================

import {
  Search,
  Bug,
  Key,
  PackageCheck,
  Radar,
  Network,
  Brain,
} from 'lucide-react';

const tools = [
  {
    name: 'Semgrep',
    category: 'SAST — Static Analysis',
    icon: Search,
    status: 'Planned for Phase 2',
  },
  {
    name: 'Gitleaks',
    category: 'Secrets Detection',
    icon: Key,
    status: 'Planned for Phase 2',
  },
  {
    name: 'Trivy',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Planned for Phase 2',
  },
  {
    name: 'OSV-Scanner',
    category: 'Software Composition Analysis',
    icon: Bug,
    status: 'Planned for Phase 2',
  },
  {
    name: 'npm audit',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Planned for Phase 2',
  },
  {
    name: 'OWASP ZAP',
    category: 'DAST — Dynamic Testing',
    icon: Radar,
    status: 'Planned for Phase 3',
  },
  {
    name: 'Nmap',
    category: 'Network & Service Discovery',
    icon: Network,
    status: 'Planned for Phase 3',
  },
  {
    name: 'Ollama (Local AI)',
    category: 'AI-Assisted Analysis',
    icon: Brain,
    status: 'Planned for Phase 2',
  },
];

export function SecurityTools() {
  return (
    <div className="sa-animate-in">
      <div className="sa-page-header">
        <div>
          <h1 className="sa-page-title">Security Tools</h1>
          <p
            style={{
              color: 'var(--sa-text-muted)',
              marginTop: '0.3rem',
              fontSize: '0.9rem',
            }}
          >
            Planned scanner integrations and security analysis tools
          </p>
        </div>
      </div>

      <div className="sa-tools-grid sa-animate-in-delay-1">
        {tools.map((tool) => (
          <div key={tool.name} className="sa-tool-card">
            <tool.icon size={28} className="sa-tool-icon" />
            <div className="sa-tool-name">{tool.name}</div>
            <div className="sa-tool-category">{tool.category}</div>
            <div className="sa-tool-status">{tool.status}</div>
          </div>
        ))}
      </div>

      <div
        className="sa-card sa-animate-in-delay-2"
        style={{ marginTop: '1.5rem', borderColor: 'rgba(8, 207, 254, 0.15)' }}
      >
        <h3 className="sa-card-title" style={{ marginBottom: '0.5rem' }}>
          Extensible Scanner Architecture
        </h3>
        <p style={{ fontSize: '0.9rem', color: 'var(--sa-text-muted)', lineHeight: 1.7 }}>
          SentinelAudit is designed with a modular scanner adapter pattern. Each security tool is
          integrated through a standardized adapter interface, enabling future expansion to support
          additional scanners and technologies. No scanners are active during Phase 1 — this page
          shows planned integrations for reference.
        </p>
      </div>
    </div>
  );
}
