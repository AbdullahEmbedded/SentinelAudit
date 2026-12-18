import {ReviewAvailability} from '../components/OfflineReview';
import { Overview } from '../components/AuditWorkflow';
import { IS_FRONTEND_DEMO } from '../config/demo';
import '../styles/workflow.css';
import { Monitor, Database, Brain, Wrench } from 'lucide-react';

const localGroups = [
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

const demoGroups = [
  [Monitor, 'Environment', [
    ['Application', 'SentinelAudit'], ['Version', '1.0.0'], ['Mode', 'Static Frontend Preview'],
    ['Frontend', 'Public HTTPS static host'], ['Backend API', 'Not connected (offline)'],
  ]],
  [Database, 'Data Storage', [
    ['Database', 'Unavailable (requires backend API)'], ['Audit Persistence', 'Disabled in static preview'],
    ['Upload Storage', 'Unavailable'], ['Quarantine Storage', 'Unavailable'],
  ]],
  [Brain, 'AI Integration', [['Status', 'Not configured'], ['Provider', 'Ollama (local) · Planned']]],
  [Wrench, 'Scanner Integrations', [
    ['Status', 'Unavailable without backend API'],
    ['Available Scanners', 'Unavailable (requires protected runtime dependencies)'],
  ]],
] as const;

export function Settings() {
  const groups = IS_FRONTEND_DEMO ? demoGroups : localGroups;
  return <div className="sa-brand workflow">
    <section className="flow-section settings-panel">
      <Overview page eyebrow="Application reference" title="Settings" status="Read only">
        {IS_FRONTEND_DEMO
          ? 'Static frontend preview configuration. Backend API, database persistence, archive uploads, and security scanner execution are unavailable.'
          : 'Local development defaults and project capabilities. These values are static and do not verify the running environment.'}
      </Overview>
      <ReviewAvailability/>
      <div className="settings-grid">
        {groups.map(([Icon, title, values]) => <section className="flow-card" key={title}>
          <h2><Icon size={22} /> {title}</h2>
          <dl>{values.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        </section>)}
      </div>
      <p className="flow-note">
        {IS_FRONTEND_DEMO
          ? 'This public preview serves static frontend assets only. Connect a qualified SentinelAudit backend API to enable authentication, database storage, and scanning.'
          : 'SentinelAudit uses local storage in local development. No external API keys are required. Local AI analysis is not operational.'}
      </p>
    </section>
  </div>;
}
