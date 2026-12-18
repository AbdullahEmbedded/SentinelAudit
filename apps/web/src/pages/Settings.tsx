import {ReviewAvailability} from '../components/OfflineReview';
import { Overview } from '../components/AuditWorkflow';
import '../styles/workflow.css';
import { Monitor, Database, Brain, Wrench } from 'lucide-react';

const groups = [
  [Monitor, 'Environment', [
    ['Application', 'SentinelAudit'], ['Version', '1.0.0'], ['Mode', 'Local Development'],
    ['Frontend', 'http://127.0.0.1:5173'], ['Backend API', 'http://127.0.0.1:4170'],
  ]],
  [Database, 'Data Storage', [
    ['Database', 'SQLite (local)'], ['Database Location', 'data/sentinelaudit.db'],
    ['Upload Storage', 'data/uploads/'], ['Quarantine Storage', 'data/quarantine/'],
  ]],
  [Brain, 'AI Integration', [['Status', 'Not configured'], ['Provider', 'Ollama (local) · Planned']]],
  [Wrench, 'Scanner Integrations', [['Status', 'Server controlled'], ['Available Scanners', 'Gitleaks · Limited integration']]],
] as const;

export function Settings() {
  return <div className="sa-brand workflow">
    <section className="flow-section settings-panel">
      <Overview page eyebrow="Application reference" title="Settings" status="Read only">
        Local development defaults and project capabilities. These values are static and do not verify the running environment.
      </Overview>
      <ReviewAvailability/>
      <div className="settings-grid">
        {groups.map(([Icon, title, values]) => <section className="flow-card" key={title}>
          <h2><Icon size={22} /> {title}</h2>
          <dl>{values.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        </section>)}
      </div>
      <p className="flow-note">SentinelAudit uses local storage in local development. No external API keys are required. Local AI analysis is not operational.</p>
    </section>
  </div>;
}
