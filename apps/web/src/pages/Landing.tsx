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
  { Icon: Globe, title: 'Website Assessment', text: 'Assess authorized cloud-hosted and locally hosted websites. Identify security header weaknesses, cookie security issues and supported HTTP/TLS configuration risks through controlled passive analysis.' },
  { Icon: CodeXml, title: 'Source Code Assessment', text: 'Submit individual files, ZIP archives, complete project folders or public GitHub repositories. Automatically identify technologies, detect potentially sensitive information and run applicable source-code security analyzers without executing the submitted application.' },
  { Icon: Layers, title: 'Complete Security Assessment', text: 'Combine a website URL with its source code in one assessment. Review source-code findings, website security observations and applicable scanner results through a unified security report.' },
];

const steps = [
  ['Submit your target', 'Provide an authorized website URL, source files, ZIP archive, project folder or public GitHub repository.'],
  ['Protect sensitive information', 'Inspect submitted source files locally in the browser. Automatically identify and exclude potentially sensitive files from cloud upload, while retaining redacted security observations.'],
  ['Confirm authorization', 'Review the privacy inspection results and confirm that you have permission to assess the submitted target.'],
  ['Detect technologies', 'Automatically identify programming languages, frameworks, dependency manifests and configuration files to determine applicable security analyzers.'],
  ['Run security assessments', 'Execute compatible native security analyzers, passive website checks and available optional Docker scanners. Clearly identify unavailable, restricted and unsupported capabilities.'],
  ['Review findings and remediation', 'Explore security findings, severity levels, affected components, redacted evidence and practical remediation recommendations. Export a unified report and reassess after applying fixes.'],
];

const roadmap = [
  ['Native Secret Detection', 'Available', 'Identifies potential hardcoded credentials, API tokens, private keys and other recognized sensitive patterns in submitted source files.'],
  ['Privacy-First Source Inspection', 'Available', 'Inspects source files locally before cloud upload, automatically excludes potentially sensitive files and provides sanitized security observations.'],
  ['HTTP and TLS Analysis', 'Available — passive assessment', 'Evaluates supported HTTP security headers, cookie attributes and TLS configuration for authorized cloud-hosted websites.'],
  ['Local Website Assessment', 'Available — local agent required', 'Performs controlled passive security checks on authorized locally hosted websites through the Docker-independent SentinelAudit Local Assessment Agent.'],
  ['Dockerfile Security Analysis', 'Available', 'Identifies supported insecure Dockerfile configurations and container security weaknesses.'],
  ['Dependency Manifest Analysis', 'Available — supported ecosystems', 'Inspects supported npm and Composer dependency manifests for security-related configuration and dependency risks.'],
  ['OpenAPI Security Analysis', 'Available', 'Reviews supported OpenAPI specifications for potential API security configuration weaknesses.'],
  ['Application Configuration Analysis', 'Available — supported frameworks', 'Inspects supported Django and Spring application configuration files for recognized security weaknesses.'],
  ['Gitleaks', 'Available — optional Docker scanner', 'Detects potential exposed secrets, credentials and API tokens within eligible source files using an isolated Docker worker.'],
  ['Trivy', 'Available — optional Docker scanner', 'Identifies supported infrastructure and configuration security weaknesses through isolated container-based scanning.'],
  ['Security Report Imports', 'Available', 'Import and normalize supported external security reports, including SARIF, Trivy, Opengrep, OWASP ZAP, Gitleaks and CycloneDX formats. Imported findings are clearly distinguished from directly executed scanner results.'],
];

const ecosystems = [
  'JavaScript', 'TypeScript', 'React', 'Next.js', 'Vue', 'Angular', 'Node.js', 'Express', 'Python', 'Flask', 'Django', 'FastAPI', 'PHP', 'Laravel', 'Java', 'Spring Boot', 'C#', 'ASP.NET Core', 'Go', 'Ruby', 'Docker', 'Docker Compose', 'Kubernetes', 'OpenAPI', 'HTML', 'CSS',
];

const principles = [
  ['Authorized assessments', 'Every security assessment requires explicit permission to assess the submitted website or source code.'],
  ['Privacy-first source protection', 'Potentially sensitive files are identified locally and excluded from cloud upload. Automated inspection may not detect every sensitive value, so users review the results before submission.'],
  ['Safe source inspection', 'Submitted application code is inspected without executing the application or its dependency installation scripts.'],
  ['Docker-independent core', 'Core security assessment capabilities operate without Docker. Optional isolated scanners provide additional coverage when the local Docker worker is available.'],
  ['Controlled access', 'The auditing workspace is restricted to authorized accounts through secure authentication and session management.'],
  ['Transparent security coverage', 'Completed, failed, unavailable, restricted and unsupported scanner capabilities are clearly distinguished. Missing coverage is never represented as a successful clean scan.'],
  ['Actionable remediation guidance', 'Review affected components, security risks and recommended corrective actions while retaining full control over changes to your application.'],
];

const reportingItems = [
  ['Unified Security Reports', 'Combine privacy inspection, native security analysis, passive website assessment and applicable optional scanner results into a single report.'],
  ['Severity-Based Findings', 'Review Critical, High, Medium, Low and Informational findings with affected locations, redacted evidence, potential impact and remediation recommendations.'],
  ['Privacy and Scanner Coverage', 'Understand which sensitive files were excluded, which scanners completed and which assessment limitations remain.'],
  ['Professional Report Export', 'Export assessment results in PDF, JSON and Markdown formats for documentation, review and presentation.'],
  ['Report History', 'Save assessment snapshots and revisit available reports through the auditing workspace.'],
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
      <div className="lp-announce" role="region" aria-label="Platform highlights">
        SentinelAudit · Automated Security Assessment · Privacy-First Source Inspection · Unified Security Reporting
      </div>
      <header>
        <Navigation />
        <Sky />
        <div className="lp-copy">
          <p className="lp-label">PRIVATE SECURITY AUDITING PLATFORM</p>
          <h1>Find vulnerabilities.<br />Build with confidence.</h1>
          <p>An automated security assessment platform for websites, web applications and source code. Discover security risks, protect sensitive information and generate actionable security reports through one unified workflow.</p>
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
          <h2>One platform. Three powerful assessment modes.</h2>
          <p>SentinelAudit combines automated technology detection, privacy-first source inspection, compatible security scanners and unified reporting to help developers identify and understand security risks.</p>
          <div className="lp-grid">
            {modes.map(({ Icon, title, text }) => (
              <article key={title}><Icon aria-hidden="true" /><h3>{title}</h3><p>{text}</p></article>
            ))}
          </div>
        </section>
        <section id="how-it-works" className="lp-split">
          <div><p className="lp-label">How it works</p><h2>From assessment to actionable security insights.</h2></div>
          <ol>
            {steps.map(([title, text], i) => (
              <li key={title}><span>0{i + 1}</span><div><h3>{title}</h3><p>{text}</p></div></li>
            ))}
          </ol>
        </section>
        <section id="technologies">
          <p className="lp-label">Security Technologies</p>
          <h2>Specialized security analyzers. One unified platform.</h2>
          <p>SentinelAudit combines built-in security analysis capabilities with optional isolated scanners and standardized security report imports.</p>
          <div className="lp-roadmap">
            {roadmap.map(([title, status, text]) => (
              <article key={title}><h3>{title}</h3><strong>{status}</strong><p>{text}</p></article>
            ))}
          </div>
        </section>
        <section className="lp-split">
          <div><p className="lp-label">Technology detection</p><h2>Understand the technologies behind your application.</h2></div>
          <div><p>SentinelAudit identifies supported languages, frameworks, dependency ecosystems and infrastructure configurations to provide context for automatic scanner selection.</p>
            <ul>{ecosystems.map(name => <li key={name}>{name}</li>)}</ul>
            <p>Technology identification does not guarantee complete vulnerability scanning coverage. Scanner selection depends on supported inputs and available capabilities.</p>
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
          <div>
            <p className="lp-label">Reporting</p>
            <h2>Turn security findings into actionable insights.</h2>
            <p>Transform assessment results into structured security reports that help developers understand risks, prioritize remediation and communicate findings.</p>
          </div>
          <div className="lp-report-list">
            {reportingItems.map(([title, text]) => (
              <article key={title}><h3>{title}</h3><p>{text}</p></article>
            ))}
          </div>
        </section>
        <section id="about" className="lp-split">
          <div><p className="lp-label">About</p><h2>Built for responsible security assessment.</h2></div>
          <div>
            <p>SentinelAudit is a university cybersecurity project developed to bring automated website and source-code security assessment into one accessible, security-conscious platform.</p>
            <p>The platform combines automatic technology detection, privacy-first source inspection, native security analyzers, optional isolated Docker scanners and unified vulnerability reporting.</p>
            <p>Built using open-source technologies and a zero-budget architecture, SentinelAudit prioritizes responsible security assessment, transparent scanner coverage and practical remediation guidance.</p>
            <p>The public landing page introduces the platform. Access to the security auditing workspace is restricted to authorized accounts.</p>
          </div>
        </section>
      </main>
      <footer>
        <Navigation footer />
        <div><span>Automated Website and Source Code Security Assessment Platform.</span><span>University cybersecurity project.</span>
          <span>Authorized security assessments only.</span></div>
      </footer>
    </div>
  );
}
