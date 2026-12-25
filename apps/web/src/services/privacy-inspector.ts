// privacy-inspector.ts — Browser-side, pre-upload privacy inspection & local secret detection.
// Enabled by default with zero bypass. Runs BEFORE any source file leaves the user's browser.
// Guarantees excluded sensitive files & raw secret values NEVER enter cloud requests, batches,
// worker relays, logs, localStorage, reports, or PDFs.
// Note: automated secret detection cannot guarantee finding every credential.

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
  hasSensitiveExclusions: boolean;
  inspectedAt: string;
};

const SENSITIVE_DIRS = new Set([
  '.ssh', '.aws', '.azure', '.gnupg', '.kube', '.gcloud',
  'credentials', 'private-keys', 'private_keys', 'keystore',
]);

const SAFE_TEMPLATE_RE = /\.(?:example|sample|template|dist)$/i;
const SENSITIVE_FILENAME_RE = /^(?:\.env(?:\.(?!example$|sample$|template$|dist$)[a-z0-9._-]+)?|credentials\.json|service[-_]?account[a-z0-9._-]*\.json|id_(?:rsa|ed25519|ecdsa|dsa)|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.htpasswd|secrets?\.(?:json|ya?ml|toml|ini|env|txt)|cookies?\.sqlite|logins\.json)$/i;
const SENSITIVE_EXT_RE = /\.(?:pem|key|pfx|p12|jks|keystore|ppk|sqlite3?|db|dump|kdbx)$/i;
const PUBLIC_CERT_RE = /\.(?:crt|cer|pub)$/i;

type SecretRule = {
  ruleId: string;
  title: string;
  severity: 'critical' | 'high' | 'medium';
  regex: RegExp;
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
    ruleId: 'SA-PRIV-ASSIGN',
    title: 'Potential hardcoded credential or secret assignment detected',
    severity: 'high',
    regex: /\b(?:api[-_]?key|client[-_]?secret|jwt[-_]?secret|webhook[-_]?secret|access[-_]?token|auth[-_]?token|password|passwd|db[-_]?pass(?:word)?)\b\s*[:=]\s*['"`](?!<|your_|example|placeholder|changeme|dummy|test_|xxx|\*\*\*|\$)([^'"`\s]{8,})['"`]/i,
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

function isPlaceholderLike(line: string): boolean {
  return /\b(?:example|sample|placeholder|changeme|replace[-_]?me|your[-_]?|dummy|fake[-_]?token|process\.env|os\.environ|os\.getenv)\b/i.test(line);
}

export function inspectSourcePrivacy(
  files: Array<{ path: string; content: string; bytes: number }>,
  opts: { manualExcludePaths?: Set<string>; fromGitHub?: boolean } = {}
): PrivacyInspectionReport {
  const manual = opts.manualExcludePaths ?? new Set<string>();
  const eligibleFiles: Array<{ path: string; content: string; bytes: number }> = [];
  const excludedFiles: ExcludedFileRecord[] = [];
  const excludedSensitiveDirs = new Set<string>();
  const findings: PrivacyFinding[] = [];
  let filesInspected = 0;
  let eligibleBytes = 0;

  const githubNote = opts.fromGitHub
    ? ' Note: excluding this file from SentinelAudit does NOT remove it from GitHub history — rotate or revoke if already committed.'
    : '';

  for (const file of files) {
    const normPath = String(file.path || '').replace(/\\/g, '/');
    const parts = normPath.split('/');
    const base = parts[parts.length - 1] || normPath;

    // Manual exclusion by user
    if (manual.has(file.path)) {
      excludedFiles.push({
        path: normPath,
        reason: 'Excluded manually by user before upload',
        category: 'manual',
        findingCount: 0,
      });
      continue;
    }

    // Sensitive directory check
    const hitDir = parts.slice(0, -1).find((seg) => SENSITIVE_DIRS.has(seg.toLowerCase()));
    if (hitDir) {
      excludedSensitiveDirs.add(hitDir);
      excludedFiles.push({
        path: normPath,
        reason: `Located inside sensitive directory (${hitDir})`,
        category: 'sensitive_dir',
        findingCount: 0,
      });
      continue;
    }

    // Public certificates (.crt, .cer, .pub) are inspected normally unless they contain a private key
    const isSafeTemplate = SAFE_TEMPLATE_RE.test(base);
    if (!isSafeTemplate && !PUBLIC_CERT_RE.test(base)) {
      if (SENSITIVE_FILENAME_RE.test(base) || SENSITIVE_EXT_RE.test(base)) {
        // Still inspect text content locally for secret findings (never uploaded!)
        let count = 0;
        if (typeof file.content === 'string' && !file.content.includes('\0') && file.content.length <= 512 * 1024) {
          filesInspected += 1;
          const localHits = scanLinesForSecrets(normPath, file.content, githubNote, findings.length);
          count = localHits.length;
          findings.push(...localHits);
        }
        excludedFiles.push({
          path: normPath,
          reason: count > 0
            ? 'Sensitive file containing potential credential(s) — excluded from cloud upload'
            : 'Sensitive configuration/key/database filename — excluded from cloud upload',
          category: 'sensitive_file',
          findingCount: count,
        });
        continue;
      }
    }

    // Uninspectable check (binary/null byte or > 5 MiB)
    if (typeof file.content !== 'string' || file.content.includes('\0') || file.bytes > 5 * 1024 * 1024) {
      excludedFiles.push({
        path: normPath,
        reason: 'Could not be safely inspected locally (encoding or size limit)',
        category: 'uninspectable',
        findingCount: 0,
      });
      continue;
    }

    filesInspected += 1;
    const localHits = scanLinesForSecrets(normPath, file.content, githubNote, findings.length);
    if (localHits.length > 0) {
      findings.push(...localHits);
      excludedFiles.push({
        path: normPath,
        reason: `Potential credential content detected (${localHits.length} finding(s)) — original file withheld from cloud upload`,
        category: 'secret_content',
        findingCount: localHits.length,
      });
      continue;
    }

    eligibleFiles.push(file);
    eligibleBytes += file.bytes;
  }

  return {
    totalDiscovered: files.length,
    filesInspected,
    eligibleFiles,
    eligibleBytes,
    excludedFiles,
    excludedSensitiveDirs: Array.from(excludedSensitiveDirs).sort(),
    findings,
    hasSensitiveExclusions: excludedFiles.length > 0 || findings.length > 0,
    inspectedAt: new Date().toISOString(),
  };
}

function scanLinesForSecrets(relPath: string, content: string, githubNote: string, startIndex: number): PrivacyFinding[] {
  const hits: PrivacyFinding[] = [];
  const lines = content.split(/\r?\n/);
  const maxLines = Math.min(lines.length, 20_000);
  const seenRuleLine = new Set<string>();

  for (let i = 0; i < maxLines; i++) {
    const line = lines[i];
    if (line.length === 0 || line.length > 4096) continue;

    for (const rule of SECRET_RULES) {
      if (!rule.regex.test(line)) continue;
      // For generic assignment rule, skip obvious placeholders & low-entropy words
      if (rule.ruleId === 'SA-PRIV-ASSIGN') {
        if (isPlaceholderLike(line)) continue;
        const m = line.match(rule.regex);
        if (m && m[1] && shannonEntropy(m[1]) < 2.2) continue;
      }
      const key = `${rule.ruleId}:${i + 1}`;
      if (seenRuleLine.has(key)) continue;
      seenRuleLine.add(key);

      hits.push({
        index: startIndex + hits.length + 1,
        ruleId: rule.ruleId,
        severity: rule.severity,
        title: rule.title,
        location: `${relPath}:${i + 1}`,
        evidence: 'Credential value withheld (detected locally; original file excluded from cloud upload).',
        impact: 'Hardcoded or committed credentials can grant unauthorized access if exposed.',
        remediation: rule.remediation + githubNote,
        origin: 'local_privacy_inspection',
        cloudUploadStatus: 'excluded',
        sourceChannel: 'source_code',
      });
    }
  }
  return hits;
}
