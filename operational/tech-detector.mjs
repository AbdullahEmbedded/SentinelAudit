// tech-detector.mjs — Phase A: Deterministic, rule-based Technology Detection Engine.
// Zero code execution, zero dependency installation, zero network requests, zero Docker.
// Reuses strict input bounds and safe path checks. Never fabricates technologies without evidence.

export const DETECTOR_LIMITS = Object.freeze({
  maxFiles: 100,
  maxFileBytes: 256 * 1024,
  maxTotalBytes: 2 * 1024 * 1024,
  maxHtmlBytes: 64 * 1024,
});

function isSafePath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > 260) return false;
  if (/[\x00-\x1f\x7f\\]/.test(p)) return false;
  if (p.startsWith('/') || /^[a-zA-Z]:/.test(p)) return false;
  const parts = p.split('/');
  if (parts.some((seg) => seg === '' || seg === '.' || seg === '..')) return false;
  return true;
}

function addDetection(map, category, name, confidence, source, evidence) {
  const key = `${category}:${name}`;
  const rank = { high: 3, medium: 2, low: 1 };
  const existing = map.get(key);
  if (!existing) {
    map.set(key, { name, category, confidence, source, evidence: [evidence] });
    return;
  }
  if ((rank[confidence] || 0) > (rank[existing.confidence] || 0)) {
    existing.confidence = confidence;
  }
  if (existing.evidence.length < 5 && !existing.evidence.includes(evidence)) {
    existing.evidence.push(evidence);
  }
}

function safeJsonParse(text) {
  try {
    const v = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
}

function baseName(filePath) {
  const parts = filePath.split('/');
  return (parts[parts.length - 1] || '').toLowerCase();
}

function extName(filePath) {
  const b = baseName(filePath);
  const idx = b.lastIndexOf('.');
  return idx >= 0 ? b.slice(idx) : '';
}

const LANG_BY_EXT = Object.freeze({
  '.js': 'JavaScript', '.mjs': 'JavaScript', '.cjs': 'JavaScript', '.jsx': 'JavaScript',
  '.ts': 'TypeScript', '.mts': 'TypeScript', '.cts': 'TypeScript', '.tsx': 'TypeScript',
  '.py': 'Python',
  '.java': 'Java',
  '.php': 'PHP',
  '.go': 'Go',
  '.rb': 'Ruby',
  '.cs': 'C#',
  '.html': 'HTML', '.htm': 'HTML',
  '.css': 'CSS',
});

export function validateSourceFiles(files) {
  if (!Array.isArray(files)) {
    const err = new Error('files must be an array of { path, content }');
    err.statusCode = 400;
    throw err;
  }
  if (files.length > DETECTOR_LIMITS.maxFiles) {
    const err = new Error(`File count exceeds limit (${files.length} > ${DETECTOR_LIMITS.maxFiles})`);
    err.statusCode = 413;
    throw err;
  }
  let totalBytes = 0;
  const seenPaths = new Set();
  const accepted = [];
  const rejected = [];
  for (const f of files) {
    const p = f?.path;
    const c = f?.content;
    if (!isSafePath(p)) {
      rejected.push({ path: String(p ?? '').slice(0, 80), reason: 'Unsafe or invalid file path' });
      continue;
    }
    if (seenPaths.has(p)) {
      rejected.push({ path: p, reason: 'Duplicate file path rejected' });
      continue;
    }
    seenPaths.add(p);
    if (typeof c !== 'string') {
      rejected.push({ path: p, reason: 'File content must be UTF-8 text' });
      continue;
    }
    if (c.includes('\0')) {
      rejected.push({ path: p, reason: 'File contains prohibited null byte' });
      continue;
    }
    const bytes = Buffer.byteLength(c, 'utf8');
    if (bytes > DETECTOR_LIMITS.maxFileBytes) {
      rejected.push({ path: p, reason: `File exceeds ${DETECTOR_LIMITS.maxFileBytes} bytes` });
      continue;
    }
    if (totalBytes + bytes > DETECTOR_LIMITS.maxTotalBytes) {
      rejected.push({ path: p, reason: `Total project size exceeds ${DETECTOR_LIMITS.maxTotalBytes} bytes` });
      continue;
    }
    totalBytes += bytes;
    accepted.push({ path: p, content: c, bytes });
  }
  return { accepted, rejected, totalBytes };
}

function classifyAppType({ frontends, backends, cms, hasStaticHtml, manifestCount }) {
  if (manifestCount >= 2 && (frontends.length > 0 && backends.length > 0)) return 'monorepo';
  if (cms.length > 0) return 'cms';
  if (frontends.length > 0 && backends.length > 0) return 'full_stack';
  if (backends.length > 0) return 'backend_api';
  if (frontends.length > 0) return 'frontend';
  if (hasStaticHtml) return 'static_website';
  return 'unknown';
}

export function detectSourceTechnologies(files) {
  const { accepted, rejected, totalBytes } = validateSourceFiles(files);
  const det = new Map();
  const availableArtifacts = {
    dockerfiles: [],
    npmManifests: [],
    composerManifests: [],
    openapiSpecs: [],
    djangoConfigs: [],
    springConfigs: [],
    composeFiles: [],
    k8sManifests: [],
    envFiles: [],
    ciFiles: [],
    textFiles: [],
  };
  let hasStaticHtml = false;
  let manifestCount = 0;

  for (const file of accepted) {
    const { path: p, content } = file;
    const lower = p.toLowerCase();
    const base = baseName(p);
    const ext = extName(p);
    availableArtifacts.textFiles.push(p);

    // Language by extension
    if (LANG_BY_EXT[ext]) {
      addDetection(det, 'language', LANG_BY_EXT[ext], 'high', 'extension', `${p} (${ext})`);
    }
    if (ext === '.html' || ext === '.htm') hasStaticHtml = true;

    // Dockerfile
    if (base === 'dockerfile' || base.startsWith('dockerfile.') || base.endsWith('.dockerfile')) {
      availableArtifacts.dockerfiles.push(p);
      addDetection(det, 'infrastructure', 'Dockerfile', 'high', 'file_name', p);
    }

    // Docker Compose
    if (/^(docker-compose|compose)(\.[^.]+)?\.ya?ml$/.test(base)) {
      availableArtifacts.composeFiles.push(p);
      addDetection(det, 'infrastructure', 'Docker Compose', 'high', 'file_name', p);
    }

    // CI/CD
    if (lower.startsWith('.github/workflows/') && /\.ya?ml$/.test(lower)) {
      availableArtifacts.ciFiles.push(p);
      addDetection(det, 'infrastructure', 'GitHub Actions CI/CD', 'high', 'file_name', p);
    } else if (base === '.gitlab-ci.yml' || base === 'jenkinsfile') {
      availableArtifacts.ciFiles.push(p);
      addDetection(det, 'infrastructure', 'CI/CD Configuration', 'high', 'file_name', p);
    }

    // Environment config
    if (base === '.env' || base.startsWith('.env.')) {
      availableArtifacts.envFiles.push(p);
      addDetection(det, 'infrastructure', 'Environment Configuration', 'high', 'file_name', p);
    }

    // Kubernetes YAML
    if (/\.ya?ml$/.test(ext) && /\bapiVersion:\s*[^\n]+/.test(content) && /\bkind:\s*(Deployment|Service|Ingress|Pod|ConfigMap|Secret|StatefulSet|DaemonSet)\b/.test(content)) {
      availableArtifacts.k8sManifests.push(p);
      addDetection(det, 'infrastructure', 'Kubernetes Manifest', 'medium', 'config_marker', p);
    }

    // Database config hints
    if (/schema.*\.sql$/i.test(base) || base === 'prisma.schema' || lower.endsWith('schema.prisma')) {
      addDetection(det, 'infrastructure', 'Database Configuration', 'medium', 'file_name', p);
    }

    // package.json (npm)
    if (base === 'package.json') {
      manifestCount += 1;
      const pkg = safeJsonParse(content);
      if (pkg) {
        availableArtifacts.npmManifests.push(p);
        addDetection(det, 'ecosystem', 'npm', 'high', 'file_name', p);
        addDetection(det, 'language', 'JavaScript', 'high', 'manifest_dependency', p);
        const allDeps = {
          ...(pkg.dependencies && typeof pkg.dependencies === 'object' ? pkg.dependencies : {}),
          ...(pkg.devDependencies && typeof pkg.devDependencies === 'object' ? pkg.devDependencies : {}),
        };
        if (allDeps.typescript) addDetection(det, 'language', 'TypeScript', 'high', 'manifest_dependency', `${p}: typescript`);
        if (allDeps.react) addDetection(det, 'frontend', 'React', 'high', 'manifest_dependency', `${p}: react`);
        if (allDeps.next) addDetection(det, 'frontend', 'Next.js', 'high', 'manifest_dependency', `${p}: next`);
        if (allDeps['@angular/core']) addDetection(det, 'frontend', 'Angular', 'high', 'manifest_dependency', `${p}: @angular/core`);
        if (allDeps.vue) addDetection(det, 'frontend', 'Vue', 'high', 'manifest_dependency', `${p}: vue`);
        if (allDeps.nuxt) addDetection(det, 'frontend', 'Nuxt', 'high', 'manifest_dependency', `${p}: nuxt`);
        if (allDeps.svelte) addDetection(det, 'frontend', 'Svelte', 'high', 'manifest_dependency', `${p}: svelte`);
        if (allDeps.express) addDetection(det, 'backend', 'Express', 'high', 'manifest_dependency', `${p}: express`);
        if (allDeps['@nestjs/core']) addDetection(det, 'backend', 'NestJS', 'high', 'manifest_dependency', `${p}: @nestjs/core`);
      }
    }

    // Python manifests
    if (base === 'requirements.txt' || base.endsWith('-requirements.txt')) {
      manifestCount += 1;
      addDetection(det, 'ecosystem', 'pip', 'high', 'file_name', p);
      addDetection(det, 'language', 'Python', 'high', 'file_name', p);
      if (/^\s*django\b/im.test(content)) addDetection(det, 'backend', 'Django', 'high', 'manifest_dependency', `${p}: django`);
      if (/^\s*flask\b/im.test(content)) addDetection(det, 'backend', 'Flask', 'high', 'manifest_dependency', `${p}: flask`);
      if (/^\s*fastapi\b/im.test(content)) addDetection(det, 'backend', 'FastAPI', 'high', 'manifest_dependency', `${p}: fastapi`);
    }
    if (base === 'pyproject.toml') {
      manifestCount += 1;
      addDetection(det, 'language', 'Python', 'high', 'file_name', p);
      if (/\[tool\.poetry\]/i.test(content)) addDetection(det, 'ecosystem', 'Poetry', 'high', 'config_marker', p);
      else addDetection(det, 'ecosystem', 'pip', 'medium', 'file_name', p);
      if (/\bdjango\b/i.test(content)) addDetection(det, 'backend', 'Django', 'high', 'manifest_dependency', `${p}: django`);
      if (/\bflask\b/i.test(content)) addDetection(det, 'backend', 'Flask', 'high', 'manifest_dependency', `${p}: flask`);
      if (/\bfastapi\b/i.test(content)) addDetection(det, 'backend', 'FastAPI', 'high', 'manifest_dependency', `${p}: fastapi`);
    }

    // Java / Maven / Gradle / Spring Boot
    if (base === 'pom.xml') {
      manifestCount += 1;
      addDetection(det, 'ecosystem', 'Maven', 'high', 'file_name', p);
      addDetection(det, 'language', 'Java', 'high', 'file_name', p);
      if (/spring-boot/i.test(content)) addDetection(det, 'backend', 'Spring Boot', 'high', 'manifest_dependency', `${p}: spring-boot`);
    }
    if (base === 'build.gradle' || base === 'build.gradle.kts') {
      manifestCount += 1;
      addDetection(det, 'ecosystem', 'Gradle', 'high', 'file_name', p);
      addDetection(det, 'language', 'Java', 'medium', 'file_name', p);
      if (/spring-boot/i.test(content)) addDetection(det, 'backend', 'Spring Boot', 'high', 'manifest_dependency', `${p}: spring-boot`);
    }

    // PHP / Composer / Laravel / CMS
    if (base === 'composer.json') {
      manifestCount += 1;
      const comp = safeJsonParse(content);
      if (comp) {
        availableArtifacts.composerManifests.push(p);
        addDetection(det, 'ecosystem', 'Composer', 'high', 'file_name', p);
        addDetection(det, 'language', 'PHP', 'high', 'file_name', p);
        const req = {
          ...(comp.require && typeof comp.require === 'object' ? comp.require : {}),
          ...(comp['require-dev'] && typeof comp['require-dev'] === 'object' ? comp['require-dev'] : {}),
        };
        if (req['laravel/framework']) addDetection(det, 'backend', 'Laravel', 'high', 'manifest_dependency', `${p}: laravel/framework`);
        if (Object.keys(req).some((k) => k.includes('wordpress'))) addDetection(det, 'cms', 'WordPress', 'medium', 'manifest_dependency', p);
        if (Object.keys(req).some((k) => k.includes('drupal'))) addDetection(det, 'cms', 'Drupal', 'medium', 'manifest_dependency', p);
      }
    }
    if (base === 'wp-config.php' || base === 'wp-login.php') {
      addDetection(det, 'cms', 'WordPress', 'high', 'file_name', p);
      addDetection(det, 'language', 'PHP', 'high', 'extension', p);
    }
    if (lower.includes('sites/default/settings.php') || base === 'core.services.yml') {
      addDetection(det, 'cms', 'Drupal', 'high', 'file_name', p);
    }
    if (base === 'configuration.php' && /class\s+JConfig/i.test(content)) {
      addDetection(det, 'cms', 'Joomla', 'high', 'config_marker', p);
    }

    // Go / NuGet / ASP.NET / Ruby
    if (base === 'go.mod') {
      manifestCount += 1;
      addDetection(det, 'ecosystem', 'Go modules', 'high', 'file_name', p);
      addDetection(det, 'language', 'Go', 'high', 'file_name', p);
    }
    if (ext === '.csproj' || base === 'packages.config') {
      manifestCount += 1;
      addDetection(det, 'ecosystem', 'NuGet', 'high', 'file_name', p);
      addDetection(det, 'language', 'C#', 'high', 'file_name', p);
      if (/Microsoft\.AspNetCore/i.test(content)) addDetection(det, 'backend', 'ASP.NET', 'high', 'manifest_dependency', p);
    }
    if (base === 'gemfile') {
      manifestCount += 1;
      addDetection(det, 'language', 'Ruby', 'high', 'file_name', p);
    }

    // OpenAPI / Swagger JSON
    if (ext === '.json') {
      const obj = safeJsonParse(content);
      if (obj) {
        if (typeof obj.openapi === 'string' || typeof obj.swagger === 'string') {
          availableArtifacts.openapiSpecs.push(p);
          addDetection(det, 'api', obj.openapi ? 'OpenAPI' : 'Swagger', 'high', 'config_marker', p);
        }
        if (
          Object.prototype.hasOwnProperty.call(obj, 'DEBUG') ||
          Object.prototype.hasOwnProperty.call(obj, 'SESSION_COOKIE_SECURE') ||
          Object.prototype.hasOwnProperty.call(obj, 'CSRF_COOKIE_HTTPONLY')
        ) {
          availableArtifacts.djangoConfigs.push(p);
          addDetection(det, 'backend', 'Django', 'medium', 'config_marker', `${p} (JSON config projection)`);
        }
        if (
          Object.prototype.hasOwnProperty.call(obj, 'server.servlet.session.cookie.secure') ||
          Object.prototype.hasOwnProperty.call(obj, 'server.servlet.session.cookie.http-only') ||
          (Object.prototype.hasOwnProperty.call(obj, 'debug') && /spring|application/i.test(base))
        ) {
          availableArtifacts.springConfigs.push(p);
          addDetection(det, 'backend', 'Spring Boot', 'medium', 'config_marker', `${p} (JSON config projection)`);
        }
      }
    }

    // Recognized import markers (bounded check)
    if (ext === '.py' && /\bfrom\s+django\b|\bimport\s+django\b/.test(content)) {
      addDetection(det, 'backend', 'Django', 'medium', 'import_pattern', p);
    }
    if (ext === '.py' && /\bfrom\s+flask\b|\bimport\s+flask\b/.test(content)) {
      addDetection(det, 'backend', 'Flask', 'medium', 'import_pattern', p);
    }
    if (ext === '.py' && /\bfrom\s+fastapi\b|\bimport\s+fastapi\b/.test(content)) {
      addDetection(det, 'backend', 'FastAPI', 'medium', 'import_pattern', p);
    }
  }

  const pick = (cat) => Array.from(det.values()).filter((d) => d.category === cat);
  const languages = pick('language');
  const frontends = pick('frontend');
  const backends = pick('backend');
  const cms = pick('cms');
  const ecosystems = pick('ecosystem');
  const infrastructure = pick('infrastructure');
  const api = pick('api');

  // If no known framework/language was detected
  const totalDetected = languages.length + frontends.length + backends.length + cms.length + ecosystems.length + infrastructure.length + api.length;
  const appType = classifyAppType({ frontends, backends, cms, hasStaticHtml, manifestCount });
  if (appType === 'static_website' && frontends.length === 0) {
    addDetection(det, 'frontend', 'Static HTML/CSS/JavaScript', 'medium', 'extension', 'HTML files without framework manifest');
  }

  return {
    source: 'source_code',
    fileCount: accepted.length,
    rejectedFiles: rejected,
    totalBytes,
    appType,
    languages,
    frontendFrameworks: pick('frontend'),
    backendFrameworks: backends,
    cms,
    dependencyEcosystems: ecosystems,
    infrastructureIndicators: infrastructure,
    apiIndicators: api,
    unknownTechnologies: totalDetected === 0 ? ['No recognized language, framework, or manifest markers found in submitted files.'] : [],
    limitations: [
      'Static rule-based detection only; submitted code is never executed and dependencies are never installed.',
      'Absence of a technology marker does not guarantee that the technology is not used.',
    ],
    artifacts: availableArtifacts,
  };
}

/**
 * Passive URL technology fingerprinting using already-retrieved HTTP headers & optional HTML sample.
 * Zero crawling, zero endpoint enumeration, zero active probing.
 */
export function detectUrlTechnologies({ url = '', headers = {}, htmlSample = '', contentType = '' } = {}) {
  const det = new Map();
  const h = Object.create(null);
  for (const [k, v] of Object.entries(headers || {})) {
    h[String(k).toLowerCase()] = String(v ?? '').slice(0, 300);
  }
  const ct = String(contentType || h['content-type'] || '').toLowerCase();
  const html = typeof htmlSample === 'string' ? htmlSample.slice(0, DETECTOR_LIMITS.maxHtmlBytes) : '';

  if (h['x-powered-by']) {
    const xpb = h['x-powered-by'];
    if (/express/i.test(xpb)) addDetection(det, 'backend', 'Express', 'high', 'http_header', `x-powered-by: ${xpb}`);
    if (/next\.js/i.test(xpb)) addDetection(det, 'frontend', 'Next.js', 'high', 'http_header', `x-powered-by: ${xpb}`);
    if (/php/i.test(xpb)) addDetection(det, 'language', 'PHP', 'high', 'http_header', `x-powered-by: ${xpb}`);
    if (/asp\.net/i.test(xpb)) addDetection(det, 'backend', 'ASP.NET', 'high', 'http_header', `x-powered-by: ${xpb}`);
  }
  if (h['server']) {
    addDetection(det, 'infrastructure', `Server: ${h['server'].slice(0, 64)}`, 'medium', 'http_header', `server: ${h['server'].slice(0, 64)}`);
  }
  if (h['x-nextjs-cache'] || /_next\/static/i.test(html)) {
    addDetection(det, 'frontend', 'Next.js', 'high', h['x-nextjs-cache'] ? 'http_header' : 'html_marker', h['x-nextjs-cache'] ? 'x-nextjs-cache header' : '/_next/static asset marker');
  }
  if (/wp-content\/|wp-includes\//i.test(html) || /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i.test(html)) {
    addDetection(det, 'cms', 'WordPress', 'high', 'html_marker', 'wp-content / generator marker');
  }
  if (/drupal-settings-json|<meta[^>]+content=["']Drupal/i.test(html)) {
    addDetection(det, 'cms', 'Drupal', 'high', 'html_marker', 'Drupal marker');
  }
  if (/<meta[^>]+content=["']Joomla/i.test(html)) {
    addDetection(det, 'cms', 'Joomla', 'high', 'html_marker', 'Joomla generator marker');
  }
  if (/data-reactroot|__REACT_DEVTOOLS|id=["']root["']/i.test(html) && /react/i.test(html)) {
    addDetection(det, 'frontend', 'React', 'low', 'html_marker', 'React DOM / bundle marker');
  }
  if (/__NUXT__/.test(html)) addDetection(det, 'frontend', 'Nuxt', 'high', 'html_marker', '__NUXT__ marker');
  if (/__sveltekit/i.test(html)) addDetection(det, 'frontend', 'Svelte', 'medium', 'html_marker', 'SvelteKit marker');
  if (/ng-version=/i.test(html)) addDetection(det, 'frontend', 'Angular', 'high', 'html_marker', 'ng-version attribute');
  if (ct.includes('text/html') && det.size === 0) {
    addDetection(det, 'frontend', 'Static HTML/CSS/JavaScript', 'low', 'content_type', ct);
  }

  const pick = (cat) => Array.from(det.values()).filter((d) => d.category === cat);
  return {
    source: 'passive_url',
    targetUrl: String(url || '').slice(0, 256),
    appType: pick('cms').length ? 'cms' : (pick('frontend').length && pick('backend').length ? 'full_stack' : pick('backend').length ? 'backend_api' : pick('frontend').length ? 'frontend' : 'unknown'),
    languages: pick('language'),
    frontendFrameworks: pick('frontend'),
    backendFrameworks: pick('backend'),
    cms: pick('cms'),
    dependencyEcosystems: [],
    infrastructureIndicators: pick('infrastructure'),
    apiIndicators: [],
    unknownTechnologies: det.size === 0 ? ['No passive technology fingerprint detected in supplied response metadata.'] : [],
    limitations: [
      'Passive observation only; no crawling, endpoint enumeration, or active probing performed.',
      'Absence of a technology header or HTML marker does not prove the technology is absent.',
    ],
  };
}
