// native-secret-scanner.mjs — Phase C: Pure-JS, Docker-independent static secret detector.
// Uses strictly bounded, linear regex rules (zero ReDoS, zero external credential validation,
// zero raw secret persistence or logging). Always emits redacted evidence only.
// Explicitly NOT claimed equivalent to Gitleaks.

const SECRET_RULES = Object.freeze([
  {
    id: 'SA-SEC-01',
    title: 'Private key material marker detected',
    severity: 'high',
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/,
    redactedStub: '-----BEGIN [TYPE] PRIVATE KEY-----[REDACTED]',
    remediation: 'Remove private keys from source control, rotate immediately, and load keys from a secrets manager at runtime.',
  },
  {
    id: 'SA-SEC-02',
    title: 'AWS access key ID pattern detected',
    severity: 'high',
    pattern: /\bAKIA[0-9A-Z]{16}\b/,
    redactedStub: 'AKIA[REDACTED]',
    remediation: 'Revoke and rotate the AWS access key in IAM and switch to short-lived federated credentials.',
  },
  {
    id: 'SA-SEC-03',
    title: 'GitHub personal access token pattern detected',
    severity: 'high',
    pattern: /\b(?:ghp_[A-Za-z0-9]{20,64}|github_pat_[A-Za-z0-9_]{20,100})\b/,
    redactedStub: 'ghp_/github_pat_[REDACTED]',
    remediation: 'Revoke the token in GitHub Settings immediately and use environment secrets with least privilege.',
  },
  {
    id: 'SA-SEC-04',
    title: 'Hardcoded credential or API key assignment suspected',
    severity: 'medium',
    pattern: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|client[_-]?secret)\b\s*[:=]\s*["'][A-Za-z0-9_+/=-]{12,128}["']/i,
    redactedStub: '[CREDENTIAL_ASSIGNMENT]=[REDACTED]',
    remediation: 'Replace hardcoded literals with runtime environment variables or a managed secret store. Note: heuristic check may match placeholder values.',
  },
  {
    id: 'SA-SEC-05',
    title: 'Connection string with embedded credentials suspected',
    severity: 'high',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:@\s/"']{1,64}:[^@\s/"']{1,64}@/i,
    redactedStub: '[DB_SCHEME]://[REDACTED]:[REDACTED]@[HOST]',
    remediation: 'Remove embedded credentials from connection strings and inject them securely via environment configuration.',
  },
]);

const MAX_FINDINGS_PER_SCAN = 100;
const MAX_LINE_LEN = 2000;

export function scanNativeSecrets(files = []) {
  const findings = [];
  for (const file of files) {
    if (findings.length >= MAX_FINDINGS_PER_SCAN) break;
    const p = String(file?.path || 'unknown');
    const content = typeof file?.content === 'string' ? file.content : '';
    const lines = content.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      if (findings.length >= MAX_FINDINGS_PER_SCAN) break;
      const line = lines[i].slice(0, MAX_LINE_LEN);
      for (const rule of SECRET_RULES) {
        if (findings.length >= MAX_FINDINGS_PER_SCAN) break;
        if (rule.pattern.test(line)) {
          // NEVER echo raw line text (prevents single-line private key & co-located secret leaks)
          findings.push({
            ruleId: rule.id,
            severity: rule.severity,
            title: rule.title,
            state: 'suspected',
            location: `${p}:${i + 1}`,
            evidence: `Line ${i + 1} in ${p} matched heuristic rule ${rule.id} (${rule.redactedStub})`,
            impact: 'Exposed credentials can lead to unauthorized access, data theft, or account takeover.',
            remediation: rule.remediation,
            origin: 'native_static_analysis',
          });
        }
      }
    }
  }
  return {
    capability: 'native_secrets',
    origin: 'native_static_analysis',
    syntheticDemo: false,
    flaggedCount: findings.length,
    findings,
    limitations: [
      'Deterministic heuristic pattern check only; NOT equivalent to Gitleaks.',
      'May produce false positives on realistic placeholder strings or miss obfuscated/encoded secrets.',
      'No credential validation against external services is performed.',
    ],
  };
}
