import {ReviewAvailability} from '../components/OfflineReview';
import { Overview } from '../components/AuditWorkflow';
import { IS_FRONTEND_DEMO } from '../config/demo';
import '../styles/workflow.css';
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
    status: 'Blocked pending qualification',
  },
  {
    name: 'Gitleaks',
    category: 'Secrets Detection',
    icon: Key,
    status: 'Integrated with limitations',
  },
  {
    name: 'Trivy',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Not integrated',
  },
  {
    name: 'OSV-Scanner',
    category: 'Software Composition Analysis',
    icon: Bug,
    status: 'Not integrated',
  },
  {
    name: 'npm audit',
    category: 'Software Composition Analysis',
    icon: PackageCheck,
    status: 'Not started',
  },
  {
    name: 'OWASP ZAP',
    category: 'DAST — Dynamic Testing',
    icon: Radar,
    status: 'Not integrated',
  },
  {
    name: 'Nmap',
    category: 'Network & Service Discovery',
    icon: Network,
    status: 'Not started',
  },
  {
    name: 'Ollama (Local AI)',
    category: 'AI-Assisted Analysis',
    icon: Brain,
    status: 'Not operational',
  },
];

export function SecurityTools() {
  return <div className="sa-brand workflow">
    <section className="flow-section">
      <Overview page eyebrow="Capability directory" title="Security Tools" status="Reference only">
        Integration status describes project support. Actual availability depends on server checks for each audit.
        {IS_FRONTEND_DEMO && ' Live server scanner probes and scan execution are unavailable in this static frontend preview.'}
      </Overview>
      <ReviewAvailability/>
      <div className="flow-grid tools-grid">
        {tools.map(({ name, icon: Icon, category, status }) =>
          <article key={name} className={name === 'Gitleaks' ? '' : 'flow-blocked'}>
            <Icon size={26} />
            <h2>{name}</h2>
            <p>{category}</p>
            <strong>{status}</strong>
          </article>)}
      </div>
      <div className="flow-evidence">
        <h2>Extensible Scanner Architecture</h2>
        <p>Scanner adapters share a common interface. Execution requires server authorization and an eligible isolation environment. A listed tool does not establish scan coverage.</p>
      </div>
    </section>
  </div>;
}
