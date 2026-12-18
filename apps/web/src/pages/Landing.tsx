import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowDown, ArrowUpRight, CodeXml, Globe, Layers, Menu, X } from 'lucide-react';
import '../styles/landing.css';
import { Brand, Sky } from '../components/Brand';

const sections = [
  ['platform', 'Platform'], ['how-it-works', 'How it works'],
  ['technologies', 'Technologies'], ['about', 'About'],
];

const modes = [
  { Icon: Globe, title: 'Website URL', text: 'Submit an authorized website or web application URL. Current functionality includes URL intake and validation. Live HTTP, TLS and dynamic security testing are planned.' },
  { Icon: CodeXml, title: 'Source Code', text: 'Submit a ZIP archive for safe source-code inspection, technology detection and integrated secrets scanning. Additional static analysis and dependency vulnerability scanners are planned.' },
  { Icon: Layers, title: 'Website + Source Code', text: 'Submit both a website URL and its source-code archive. Combined intake and source inspection are available. Correlation between source-code findings and live website vulnerabilities is planned.' },
];

const steps = [
  ['Submit your target', 'Provide a website URL, source-code ZIP archive or both.'],
  ['Confirm authorization', 'Confirm that you have permission to assess the submitted target.'],
  ['Inspect technologies', 'Safely identify languages, frameworks, dependency manifests, lockfiles and configuration files without executing uploaded application code.'],
  ['Analyze security', 'Run available and qualified security scanners. Broader static and dynamic analysis will be introduced through the development roadmap.'],
  ['Understand findings', 'Review vulnerability evidence, severity, affected components and remediation guidance.'],
  ['Review, remediate and retest', 'Planned approval-based remediation will allow authorized users to review proposed source-code changes before application and verification.'],
];

const roadmap = [
  ['Gitleaks', 'Integrated with limitations', 'Detects exposed secrets, credentials, API tokens and other sensitive information in submitted source code. Gitleaks v8.21.2 is currently the only integrated scanner.'],
  ['Semgrep CE', 'Pending qualification', 'Planned static application security testing for insecure source-code patterns. Integration remains blocked pending licensing, runtime and isolation requirements.'],
  ['OSV-Scanner', 'Planned', 'Dependency vulnerability detection using package manifests, lockfiles and vulnerability advisory data.'],
  ['Trivy', 'Planned', 'Dependency vulnerability analysis and infrastructure or configuration security checks.'],
  ['npm audit', 'Planned', 'Node.js dependency vulnerability analysis using lockfile-based auditing without executing uploaded project code.'],
  ['OWASP ZAP', 'Planned', 'Authorized dynamic web application security assessment.'],
  ['Nmap', 'Planned / optional', 'Scoped network and service discovery for explicitly authorized targets.'],
  ['HTTP and TLS Analysis', 'Planned', 'Security checks for HTTP headers, cookies, TLS configuration and CORS policies.'],
  ['Ollama', 'Planned', 'Optional local AI-assisted vulnerability explanations and remediation guidance without requiring external commercial AI API keys.'],
  ['Approval-Based Remediation', 'Planned', 'Human-reviewed source-code patch proposals, explicit approval and verification through retesting.'],
];

const ecosystems = [
  'JavaScript', 'TypeScript', 'React', 'Node.js', 'Express', 'Python', 'Flask', 'Django', 'PHP', 'Laravel', 'Java', 'Spring Boot', 'C#', 'ASP.NET Core', 'Go', 'Rust', 'Docker', 'Docker Compose', 'HTML', 'CSS',
];

const principles = [
  ['Authorized assessments', 'Security audits require explicit permission to assess the submitted target.'],
  ['Safe source inspection', 'Uploaded source code is inspected without executing the submitted application or its dependency installation scripts.'],
  ['Sensitive information protection', 'Detected secret evidence is redacted in normalized findings.'],
  ['Controlled access', 'The auditing workspace is intended for selected authorized users, with existing authentication and ownership controls preserved.'],
  ['Human-controlled remediation', 'Future remediation capabilities will require explicit user approval before applying proposed source-code changes.'],
  ['Transparent security coverage', 'The platform distinguishes completed, unavailable, blocked and planned security capabilities rather than treating missing coverage as a successful clean scan.'],
];

function Navigation({ footer = false }: { footer?: boolean }) {
  const [open, setOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);
  return (
    <nav aria-label={footer ? 'Footer' : 'Main'} onKeyDown={event => {
      if (open && event.key === 'Escape') {
        setOpen(false);
        toggle.current?.focus();
      }
    }} onBlur={event => {
      if (!event.currentTarget.contains(event.relatedTarget)) setOpen(false);
    }}>
      <Brand />
      {!footer && <button type="button" className="lp-toggle" ref={toggle} aria-label="Navigation menu"
        aria-expanded={open} aria-controls="landing-links" onClick={() => setOpen(!open)}>
        {open ? <X /> : <Menu />}
      </button>}
      <div id={footer ? undefined : 'landing-links'} className="lp-links" data-open={open}>
        {sections.map(([id, label]) =>
          <a key={id} href={'#' + id} onClick={() => setOpen(false)}>{label}</a>)}
      </div>
      <Link to="/login" className="lp-pill">Sign in <ArrowUpRight size={17} aria-hidden="true" /></Link>
    </nav>
  );
}

export function Landing() {
  return (
    <div className="landing" id="top">
      <header>
        <Navigation />
        <Sky />
        <div className="lp-copy">
          <p className="lp-label">PRIVATE SECURITY AUDITING PLATFORM</p>
          <h1>Find vulnerabilities.<br />Build with confidence.</h1>
          <p>A unified security auditing platform for websites, web applications and source code. Designed to bring security analysis, vulnerability insights and controlled remediation together.</p>
          <div className="lp-actions">
            <Link to="/login" className="lp-pill">Sign in <ArrowUpRight aria-hidden="true" size={19} /></Link>
            <a href="#platform" className="lp-pill">Explore platform <ArrowDown aria-hidden="true" size={17} /></a>
          </div>
          <small>Access reserved for authorized users.</small>
        </div>
      </header>
      <main>
        <section id="platform">
          <p className="lp-label">Platform</p>
          <h2>One platform. A complete security auditing vision.</h2>
          <p>SentinelAudit is designed to bring source-code inspection and authorized website security assessment into a unified workflow, helping users understand vulnerabilities, review evidence and make informed security decisions.</p>
          <div className="lp-grid">
            {modes.map(({ Icon, title, text }) => (
              <article key={title}><Icon aria-hidden="true" /><h3>{title}</h3><p>{text}</p></article>
            ))}
          </div>
        </section>
        <section id="how-it-works" className="lp-split">
          <div><p className="lp-label">How it works</p><h2>From inspection to informed action.</h2>
            <p>The intended workflow includes planned analysis and remediation features.</p>
          </div>
          <ol>
            {steps.map(([title, text], i) => (
              <li key={title}><span>0{i + 1}</span><div><h3>{title}</h3><p>{text}</p></div></li>
            ))}
          </ol>
        </section>
        <section id="technologies">
          <p className="lp-label">Technologies</p>
          <h2>Built around specialized security technologies.</h2>
          <p>SentinelAudit is being developed around an extensible collection of security analysis tools, with each scanner subject to compatibility, integrity and isolation requirements.</p>
          <div className="lp-roadmap">
            {roadmap.map(([title, status, text]) => (
              <article key={title}><h3>{title}</h3><strong>{status}</strong><p>{text}</p></article>
            ))}
          </div>
        </section>
        <section className="lp-split">
          <div><p className="lp-label">Technology detection</p><h2>Understand the technologies behind your application.</h2></div>
          <div><p>SentinelAudit inspects submitted project files to identify languages, frameworks, dependency manifests, lockfiles and configuration files, providing context for compatible security analysis.</p>
            <ul>{ecosystems.map(name => <li key={name}>{name}</li>)}</ul>
            <p>Identifying a technology does not guarantee vulnerability scanning coverage.</p>
          </div>
        </section>
        <section>
          <p className="lp-label">Our principles</p>
          <h2>Security auditing with responsibility at its core.</h2>
          <div className="lp-grid">
            {principles.map(([title, text]) => <article key={title}><h3>{title}</h3><p>{text}</p></article>)}
          </div>
        </section>
        <section className="lp-split">
          <div><p className="lp-label">Reporting</p><h2>Turn security findings into actionable insights.</h2></div>
          <div>
            <p>Review security findings, affected components, severity information, redacted evidence and remediation guidance through a structured auditing workflow.</p>
            <p>Current reporting capabilities include JSON and Markdown reports, subject to documented limitations.</p>
            <p>PDF and HTML reporting, broader scanner correlation and automated remediation verification are planned enhancements.</p>
          </div>
        </section>
        <section id="about" className="lp-split">
          <div><p className="lp-label">About</p><h2>Built for responsible security assessment.</h2></div>
          <div>
            <p>SentinelAudit is a university cybersecurity project focused on bringing website and source-code security assessment into a unified, security-conscious platform.</p>
            <p>The project prioritizes responsible auditing, safe source-code inspection, transparent vulnerability findings and human control over remediation.</p>
            <p>Developed using open-source technologies and a zero-budget architecture, SentinelAudit is intended for a small group of authorized users.</p>
            <p>The public landing page introduces the project. Access to the auditing workspace is restricted to authorized accounts.</p>
          </div>
        </section>
      </main>
      <footer>
        <Navigation footer />
        <div><span>Automated Website Security Auditor.</span><span>University cybersecurity project.</span>
          <span>Authorized security assessments only.</span></div>
      </footer>
    </div>
  );
}
