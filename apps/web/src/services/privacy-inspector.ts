// privacy-inspector.ts — Generalized browser-side pre-upload privacy inspection & local secret detection.
// Enabled by default with zero bypass. Runs BEFORE any source file leaves the user's browser.
// Covers Python str/bytes literals, Fernet/base64 encryption keys, os.getenv/os.environ.get fallbacks,
// prefixed/suffixed credential variable names, Bash assignments & chpasswd pipes, JSON/YAML/TOML/INI,
// JS/TS declarations, DB URLs, multiline private keys, and sensitive DB/key files excluded during extraction.
// NEVER outputs raw secret values, raw matching lines, or reversible fingerprints.

export type PrivacyFinding = {
  index: number;
  ruleId: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  location: string;
  evidence: string;
  impact: string;
  remediation: string;
  origin: 'local_privacy_inspection';
  cloudUploadStatus: 'excluded';
  sourceChannel: 'source_code';
  context: 'operational' | 'test_or_doc';
};

export type ExcludedFileRecord = {
  path: string;
  reason: string;
  category: 'sensitive_dir' | 'sensitive_file' | 'secret_content' | 'uninspectable' | 'manual';
  findingCount: number;
};

export type PrivacyInspectionReport = {
  totalDiscovered: number;
  filesInspected: number;
  eligibleFiles: Array<{ path: string; content: string; bytes: number }>;
  eligibleBytes: number;
  excludedFiles: ExcludedFileRecord[];
  excludedSensitiveDirs: string[];
  findings: PrivacyFinding[];
  operationalFindingCount: number;
  testOrDocFindingCount: number;
  hasSensitiveExclusions: boolean;
  inspectedAt: string;
};

export const SENSITIVE_DIRS = new Set([
  '.ssh', '.aws', '.azure', '.gnupg', '.kube', '.gcloud',
  'credentials', 'private-keys', 'private_keys', 'keystore',
]);

const SAFE_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
export const SENSITIVE_FILENAME_RE = /^(?:\.env(?:\.(?!example$|sample$|template$|dist$)[a-z0-9._-]+)?|credentials\.json|service[-_]?account[a-z0-9._-]*\.json|id_(?:rsa|ed25519|ecdsa|dsa)|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.htpasswd|secrets?\.(?:json|ya?ml|toml|ini|env|txt)|cookies?\.sqlite|logins\.json)$/i;
export const SENSITIVE_EXT_RE = /\.(?:pem|key|pfx|p12|jks|keystore|ppk|sqlite3?|db|dump|kdbx)$/i;
const PUBLIC_CERT_RE = /\.(?:crt|cer|pub)$/i;

type SecretRule = {
  ruleId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium';
  regex: RegExp;
  captureIndex?: number;
  minEntropy?: number;
  checkPlaceholder?: boolean;
  remediation: string;
};

const SECRET_RULES: SecretRule[] = [
  {
    ruleId: 'SA-PRIV-KEY',
    title: 'Private encryption or SSH key detected',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/,
    remediation: 'Remove private keys from source code, revoke/rotate if exposed, and store securely outside the repository.',
  },
  {
    ruleId: 'SA-PRIV-FERNET',
    title: 'Potential hardcoded Fernet or 32-byte encryption key detected',
    severity: 'critical',
    // Matches Python bytes/string literal or return value containing a 44-char URL-safe base64 key ending in '='
    // (covers assignments, return b"...", and os.getenv(..., b"...") fallbacks)
    regex: /(?:return|=|:|,)\s*b?['"`]([A-Za-z0-9_\-]{43}=)['"`]/,
    captureIndex: 1,
    minEntropy: 3.5,
    remediation: 'Remove hardcoded encryption keys from source code, generate fresh keys in a protected secret manager, and plan re-encryption if exposed.',
  },
  {
    ruleId: 'SA-PRIV-GH',
    title: 'Potential GitHub access token detected',
    severity: 'high',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
    remediation: 'Revoke this token in GitHub Settings, remove it from source code, and use short-lived OAuth/GitHub App credentials.',
  },
  {
    ruleId: 'SA-PRIV-AWS',
    title: 'Potential AWS access key credential detected',
    severity: 'high',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    remediation: 'Deactivate and rotate the AWS access key in IAM and use IAM roles or temporary STS credentials.',
  },
  {
    ruleId: 'SA-PRIV-GCP',
    title: 'Potential Google Cloud API key detected',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/,
    remediation: 'Restrict or rotate the Google Cloud API key and move it to protected runtime configuration.',
  },
  {
    ruleId: 'SA-PRIV-OAI',
    title: 'Potential OpenAI API key detected',
    severity: 'high',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_\-]{24,}\b/,
    remediation: 'Revoke the API key immediately and inject it via protected environment variables.',
  },
  {
    ruleId: 'SA-PRIV-SLACK',
    title: 'Potential Slack authentication token detected',
    severity: 'high',
    regex: /\bxox[baprs]-[A-Za-z0-9\-]{20,}\b/,
    remediation: 'Revoke the Slack token and store replacements in a secret manager.',
  },
  {
    ruleId: 'SA-PRIV-STRIPE',
    title: 'Potential Stripe secret key detected',
    severity: 'high',
    regex: /\bsk_(?:live|test)_[0-9A-Za-z]{20,}\b/,
    remediation: 'Roll the Stripe secret key in your dashboard and use server-side environment secrets.',
  },
  {
    ruleId: 'SA-PRIV-DBURL',
    title: 'Database connection string with embedded credentials detected',
    severity: 'high',
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis):\/\/[^:\s'"`]+:[^@\s'"`]{4,}@[^\s'"`]+/i,
    remediation: 'Remove credentials from connection strings and load them from protected environment configuration.',
  },
  {
    ruleId: 'SA-PRIV-CHPASSWD',
    title: 'Potential hardcoded password piped to system password command',
    severity: 'high',
    regex: /\becho\s+(?:-e\s+)?['"`]([^'"`\s:]+:[^'"`\n]{4,})['"`]\s*\|\s*(?:sudo\s+)?chpasswd\b|\|\s*(?:sudo\s+)?passwd\s+--stdin\b/i,
    remediation: 'Do not hardcode passwords in shell scripts or pipe them to chpasswd. Prompt interactively or use SSH key authentication.',
  },
  {
    ruleId: 'SA-PRIV-ENVFALLBACK',
    title: 'Potential hardcoded credential fallback in environment lookup',
    severity: 'high',
    // Catches os.getenv("...SECRET/KEY/TOKEN/PASS...", "fallback") and os.environ.get(..., b"fallback")
    regex: /\b(?:os\.getenv|os\.environ\.get)\s*\(\s*['"`][A-Za-z0-9_]*(?:SECRET|KEY|TOKEN|PASS(?:WORD|WD)?|CREDENTIAL|FERNET|TOTP)[A-Za-z0-9_]*['"`]\s*,\s*b?['"`]([^'"`]{8,})['"`]/i,
    captureIndex: 1,
    minEntropy: 2.0,
    checkPlaceholder: true,
    remediation: 'Fail closed when required secrets are missing instead of embedding hardcoded fallback values.',
  },
  {
    ruleId: 'SA-PRIV-ASSIGN',
    title: 'Potential hardcoded credential or secret assignment detected',
    severity: 'high',
    // Matches prefixed/suffixed variable names (LAB_PASSWORD, TOTP_ENCRYPTION_KEY, FLASK_SECRET_KEY, etc.)
    // and Python byte-string literals b"..." / Bash exports.
    regex: /(?:^|[\s,{])(?:export\s+)?['"`]?[A-Za-z0-9_]*(?:api[-_]?key|client[-_]?secret|jwt[-_]?secret|webhook[-_]?secret|encryption[-_]?key|signing[-_]?key|master[-_]?key|secret[-_]?key|fernet[-_]?key|totp[-_]?key|access[-_]?token|auth[-_]?token|password|passwd|db[-_]?pass(?:word)?)[A-Za-z0-9_]*['"`]?\s*[:=]\s*b?['"`]([^'"`\n]{8,})['"`]/i,
    captureIndex: 1,
    minEntropy: 2.0,
    checkPlaceholder: true,
    remediation: 'Remove the hardcoded value, rotate if exposed, and read credentials from environment variables or a secret manager.',
  },
];

function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) counts.set(ch, (counts.get(ch) || 0) + 1);
  let ent = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function isPlaceholderValue(val: string): boolean {
  const v = val.trim();
  if (/^(?:<.*>|\$\{.*\}|\$[A-Z_]+|\*+|x+|change[-_]?me|example|sample|placeholder|replace[-_]?me|your[-_]|none|null|true|false)/i.test(v)) {
    return true;
  }
  return false;
}

function classifyContext(relPath: string): 'operational' | 'test_or_doc' {
  const low = relPath.replace(/\\/g, '/').toLowerCase();
  if (/(?:^|\/)(?:tests?|__tests__|spec|docs?|examples?|fixtures?|mocks?)(?:\/|$)/.test(low) || /\.(?:md|rst|txt)$/i.test(low)) {
    return 'test_or_doc';
  }
  return 'operational';
}

export function isSensitivePath(rawPath: string): { sensitive: true; category: 'sensitive_dir' | 'sensitive_file'; reason: string; dir?: string } | { sensitive: false } {
  const norm = String(rawPath || '').replace(/\\/g, '/');
  const parts = norm.split('/').filter(Boolean);
  const base = parts[parts.length - 1] || norm;

  const hitDir = parts.slice(0, -1).find((seg) => SENSITIVE_DIRS.has(seg.toLowerCase()));
  if (hitDir) {
    return { sensitive: true, category: 'sensitive_dir', reason: `Located inside sensitive directory (${hitDir})`, dir: hitDir };
  }
  if (!SAFE_TEMPLATE_RE.test(base) && !PUBLIC_CERT_RE.test(base)) {
    if (SENSITIVE_FILENAME_RE.test(base) || SENSITIVE_EXT_RE.test(base)) {
      return { sensitive: true, category: 'sensitive_file', reason: 'Sensitive configuration, key, or database file — excluded from cloud upload' };
    }
  }
  return { sensitive: false };
}

export function inspectSourcePrivacy(
  files: Array<{ path: string; content: string; bytes: number }>,
  opts: {
    manualExcludePaths?: Set<string>;
    fromGitHub?: boolean;
    preExcludedSensitive?: Array<{ path: string; reason: string; category: 'sensitive_dir' | 'sensitive_file' }>;
  } = {}
): PrivacyInspectionReport {
  const manual = opts.manualExcludePaths ?? new Set<string>();
  const eligibleFiles: Array<{ path: string; content: string; bytes: number }> = [];
  const excludedFiles: ExcludedFileRecord[] = [];
  const excludedSensitiveDirs = new Set<string>();
  const seenExcluded = new Set<string>();
  const findings: PrivacyFinding[] = [];
  let filesInspected = 0;
  let eligibleBytes = 0;

  const githubNote = opts.fromGitHub
    ? ' Note: excluding this file from SentinelAudit does NOT remove it from GitHub history — rotate or revoke if already committed.'
    : '';

  // Include sensitive files/databases caught earlier during archive/folder extraction (never drop silently!)
  for (const pre of opts.preExcludedSensitive || []) {
    const normPath = String(pre.path || '').replace(/\\/g, '/');
    if (seenExcluded.has(normPath.toLowerCase())) continue;
    seenExcluded.add(normPath.toLowerCase());
    const chk = isSensitivePath(normPath);
    if (chk.sensitive && chk.dir) excludedSensitiveDirs.add(chk.dir);
    excludedFiles.push({
      path: normPath,
      reason: pre.reason,
      category: pre.category,
      findingCount: 0,
    });
  }

  for (const file of files) {
    const normPath = String(file.path || '').replace(/\\/g, '/');

    if (manual.has(file.path)) {
      if (!seenExcluded.has(normPath.toLowerCase())) {
        seenExcluded.add(normPath.toLowerCase());
        excludedFiles.push({
          path: normPath,
          reason: 'Excluded manually by user before upload',
          category: 'manual',
          findingCount: 0,
        });
      }
      continue;
    }

    const sens = isSensitivePath(normPath);
    if (sens.sensitive) {
      if (sens.dir) excludedSensitiveDirs.add(sens.dir);
      let count = 0;
      if (sens.category === 'sensitive_file' && typeof file.content === 'string' && !file.content.includes('\0') && file.content.length <= 512 * 1024) {
        filesInspected += 1;
        const localHits = scanLinesForSecrets(normPath, file.content, githubNote, findings.length);
        count = localHits.length;
        findings.push(...localHits);
      }
      if (!seenExcluded.has(normPath.toLowerCase())) {
        seenExcluded.add(normPath.toLowerCase());
        excludedFiles.push({
          path: normPath,
          reason: count > 0
            ? 'Sensitive file containing potential credential(s) — excluded from cloud upload'
            : sens.reason,
          category: sens.category,
          findingCount: count,
        });
      }
      continue;
    }

    // Uninspectable check (binary/null byte or > 5 MiB)
    if (typeof file.content !== 'string' || file.content.includes('\0') || file.bytes > 5 * 1024 * 1024) {
      if (!seenExcluded.has(normPath.toLowerCase())) {
        seenExcluded.add(normPath.toLowerCase());
        excludedFiles.push({
          path: normPath,
          reason: 'Could not be safely inspected locally (encoding or size limit)',
          category: 'uninspectable',
          findingCount: 0,
        });
      }
      continue;
    }

    filesInspected += 1;
    const localHits = scanLinesForSecrets(normPath, file.content, githubNote, findings.length);
    if (localHits.length > 0) {
      findings.push(...localHits);
      if (!seenExcluded.has(normPath.toLowerCase())) {
        seenExcluded.add(normPath.toLowerCase());
        excludedFiles.push({
          path: normPath,
          reason: `Potential credential content detected (${localHits.length} finding(s)) — original file withheld from cloud upload`,
          category: 'secret_content',
          findingCount: localHits.length,
        });
      }
      continue;
    }

    eligibleFiles.push(file);
    eligibleBytes += file.bytes;
  }

  const operationalFindingCount = findings.filter((f) => f.context === 'operational').length;
  const testOrDocFindingCount = findings.length - operationalFindingCount;

  return {
    totalDiscovered: files.length + (opts.preExcludedSensitive?.length || 0),
    filesInspected,
    eligibleFiles,
    eligibleBytes,
    excludedFiles,
    excludedSensitiveDirs: Array.from(excludedSensitiveDirs).sort(),
    findings,
    operationalFindingCount,
    testOrDocFindingCount,
    hasSensitiveExclusions: excludedFiles.length > 0 || findings.length > 0,
    inspectedAt: new Date().toISOString(),
  };
}

function isSelfNamedEnumValue(line: string, val: string): boolean {
  const assignMatch = line.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*b?['"`]/);
  if (!assignMatch) return false;
  const varName = assignMatch[1].toLowerCase();
  const lit = val.trim().toLowerCase();
  return varName === lit && /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(lit);
}

function scanLinesForSecrets(relPath: string, content: string, githubNote: string, startIndex: number): PrivacyFinding[] {
  const hits: PrivacyFinding[] = [];
  const lines = content.split(/\r?\n/);
  const maxLines = Math.min(lines.length, 20_000);
  const context = classifyContext(relPath);

  for (let i = 0; i < maxLines; i++) {
    const line = lines[i];
    if (line.length === 0 || line.length > 4096) continue;
    let specificMatchedOnLine = false;

    for (const rule of SECRET_RULES) {
      // Deduplicate: if a specific rule (Fernet/KEY/GH/AWS/etc.) already matched this line, skip generic SA-PRIV-ASSIGN
      if (rule.ruleId === 'SA-PRIV-ASSIGN' && specificMatchedOnLine) continue;
      const m = line.match(rule.regex);
      if (!m) continue;
      if (rule.captureIndex && m[rule.captureIndex] !== undefined) {
        const val = m[rule.captureIndex];
        if (rule.checkPlaceholder && isPlaceholderValue(val)) continue;
        if (rule.ruleId === 'SA-PRIV-ASSIGN' && isSelfNamedEnumValue(line, val)) continue;
        if (rule.minEntropy && shannonEntropy(val) < rule.minEntropy) continue;
      }
      if (rule.ruleId !== 'SA-PRIV-ASSIGN') specificMatchedOnLine = true;

      const effectiveSeverity: PrivacyFinding['severity'] =
        context === 'test_or_doc' ? 'low' : rule.severity;

      hits.push({
        index: startIndex + hits.length + 1,
        ruleId: rule.ruleId,
        severity: effectiveSeverity,
        title: context === 'test_or_doc' ? `${rule.title} (test/doc context)` : rule.title,
        location: `${relPath}:${i + 1}`,
        evidence: 'Credential value withheld (detected locally; original file excluded from cloud upload).',
        impact: context === 'operational'
          ? 'Operational hardcoded credentials can grant unauthorized access if exposed.'
          : 'Potential synthetic/test/documentation credential detected; verify it is not reused in production.',
        remediation: rule.remediation + githubNote,
        origin: 'local_privacy_inspection',
        cloudUploadStatus: 'excluded',
        sourceChannel: 'source_code',
        context,
      });
    }
  }
  return hits;
}
