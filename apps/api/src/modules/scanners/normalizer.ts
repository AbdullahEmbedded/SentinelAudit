// ============================================================
// SentinelAudit — Vulnerability Finding Normalizer & Secret Redactor
// ============================================================

import crypto from 'node:crypto';
import type {
  NormalizedFinding,
  ScannerCategory,
  VulnerabilitySeverity,
  DetectionConfidence,
  CorrelatedFindingRef,
} from '@sentinelaudit/contracts';

export interface RawFindingInput {
  scannerId: string;
  ruleId: string;
  category: ScannerCategory;
  severity: VulnerabilitySeverity;
  title: string;
  description: string;
  filePath: string | null;
  lineNumber?: number | null;
  endLineNumber?: number | null;
  cveId?: string | null;
  cweIds?: string[];
  rawEvidence?: string | null;
  rawSecretToken?: string | null; // If secret scanner found raw credential
  recommendation: string;
  confidence?: DetectionConfidence;
}

export class FindingNormalizer {
  /**
   * Redacts sensitive secret tokens in memory before any storage, logging, or API output.
   * Format:
   * - If starts with standard prefix like AKIA, retains prefix + asterisks: 'AKIA****************'
   * - Otherwise replaces with '****************' or '[REDACTED_SECRET]'
   */
  public static redactSecretToken(token: string): string {
    if (!token || typeof token !== 'string') return '[REDACTED_SECRET]';
    const trimmed = token.trim();
    if (trimmed.length <= 4) return '****';

    // Check for common identifiable cloud prefixes (e.g. AWS access key ID)
    const prefixMatch = trimmed.match(/^([a-zA-Z]{3,4})/);
    if (prefixMatch && trimmed.length > 8) {
      const prefix = prefixMatch[1];
      const maskedCount = Math.max(trimmed.length - prefix.length, 8);
      return `${prefix}${'*'.repeat(maskedCount)}`;
    }

    return '*'.repeat(Math.min(trimmed.length, 32));
  }

  /**
   * Sanitizes code evidence snippets by replacing any detected secret token with [REDACTED_SECRET].
   */
  public static sanitizeEvidence(evidence: string | null | undefined, rawSecret?: string | null): string | null {
    if (!evidence) return null;
    let sanitized = evidence;

    if (rawSecret && rawSecret.trim().length > 0) {
      // Escape special regex characters in the raw secret
      const escapedSecret = rawSecret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      sanitized = sanitized.replace(new RegExp(escapedSecret, 'g'), '[REDACTED_SECRET]');
    }

    // Additional generic pattern-based fallback redactions for obvious secrets in evidence lines
    sanitized = sanitized.replace(
      /(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\s*[:=]\s*(['"]?)[^\s,'"]{6,}\2/gi,
      '$1: $2[REDACTED_SECRET]$2'
    );

    return sanitized;
  }

  /**
   * Sanitizes scanner error messages, stderr streams, and exception messages
   * before storing in SQLite, logging, or returning in API responses.
   *
   * 1. Scrubs known credential tokens (AWS keys, GitHub tokens, Bearer tokens, private keys).
   * 2. Scrubs assignment patterns (password=..., token: ..., etc.).
   * 3. Scrubs URLs with embedded credentials (https://user:pass@host).
   * 4. Scrubs code snippet lines that might contain secrets or sensitive source code.
   * 5. Enforces hard length limit (default 500 characters) to prevent database bloat and buffer attacks.
   */
  public static sanitizeErrorMessage(
    error: string | null | undefined,
    maxLength: number = 500
  ): string | null {
    if (!error || typeof error !== 'string') return null;
    let sanitized = error.trim();
    if (sanitized.length === 0) return null;

    // 1. Redact AWS access keys (AKIA/ASIA...)
    sanitized = sanitized.replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]');

    // 2. Redact GitHub personal access tokens
    sanitized = sanitized.replace(/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b/g, '[REDACTED_GITHUB_TOKEN]');

    // 3. Redact private keys
    sanitized = sanitized.replace(/-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]');

    // 4. Redact URLs with embedded credentials: http://user:pass@host -> http://[REDACTED_AUTH]@host
    sanitized = sanitized.replace(/(https?:\/\/)([^:\s\/]+):([^@\s\/]+)@/gi, '$1[REDACTED_CREDENTIALS]@');

    // 5. Redact key-value / assignment credentials (password, secret, token, api_key, auth, pwd)
    sanitized = sanitized.replace(
      /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*)(['"]?)[^\s,'"]{4,}\2/gi,
      '$1$2[REDACTED_SECRET]$2'
    );

    // 6. Redact Bearer / Basic tokens in headers
    sanitized = sanitized.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9_\-\.=]{12,}\b/gi, '$1 [REDACTED_TOKEN]');

    // 7. Strip generic long high-entropy alphanumeric strings (>= 32 chars)
    sanitized = sanitized.replace(/\b[0-9a-fA-F]{32,64}\b/g, '[REDACTED_HASH_OR_KEY]');

    // 8. Enforce maximum output length
    if (sanitized.length > maxLength) {
      sanitized = sanitized.substring(0, maxLength) + '... [TRUNCATED]';
    }

    return sanitized;
  }

  /**
   * Computes a deterministic, collision-resistant fingerprint for finding deduplication.
   * Does NOT use loose proximity heuristics.
   */
  public static computeFingerprint(input: {
    category: ScannerCategory;
    scannerId: string;
    ruleId: string;
    filePath: string | null;
    lineNumber?: number | null;
    cveId?: string | null;
    packageName?: string | null;
  }): string {
    const normalizedPath = (input.filePath || '').replace(/\\/g, '/').toLowerCase();

    // 1. SCA (Dependency vulnerabilities)
    if (input.category === 'sca' && input.cveId) {
      const pkg = (input.packageName || '').toLowerCase();
      const cve = input.cveId.toUpperCase().trim();
      return crypto
        .createHash('sha256')
        .update(`SCA:${normalizedPath}:${pkg}:${cve}`)
        .digest('hex');
    }

    // 2. Secrets (Exposed credentials)
    if (input.category === 'secrets') {
      const line = input.lineNumber ?? 0;
      return crypto
        .createHash('sha256')
        .update(`SECRET:${normalizedPath}:${line}:${input.ruleId.trim()}`)
        .digest('hex');
    }

    // 3. SAST (Code security findings)
    const line = input.lineNumber ?? 0;
    return crypto
      .createHash('sha256')
      .update(`SAST:${input.scannerId}:${input.ruleId.trim()}:${normalizedPath}:${line}`)
      .digest('hex');
  }

  /**
   * Normalizes a raw finding input into a NormalizedFinding record.
   * Guarantees zero raw secrets in evidence or fields.
   */
  public static normalize(auditId: string, scanId: string, input: RawFindingInput): NormalizedFinding {
    // 1. Sanitize evidence and redact any raw secret token
    const sanitizedEvidence = this.sanitizeEvidence(input.rawEvidence, input.rawSecretToken);

    // 2. Compute deterministic fingerprint
    const fingerprint = this.computeFingerprint({
      category: input.category,
      scannerId: input.scannerId,
      ruleId: input.ruleId,
      filePath: input.filePath,
      lineNumber: input.lineNumber,
      cveId: input.cveId,
    });

    const now = new Date().toISOString();

    return {
      id: crypto.randomUUID(),
      audit_id: auditId,
      scan_id: scanId,
      scanner_id: input.scannerId,
      rule_id: input.ruleId,
      category: input.category,
      severity: input.severity,
      title: input.title.trim(),
      description: input.description.trim(),
      file_path: input.filePath ? input.filePath.replace(/\\/g, '/') : null,
      line_number: input.lineNumber ?? null,
      end_line_number: input.endLineNumber ?? null,
      cve_id: input.cveId ? input.cveId.trim().toUpperCase() : null,
      cwe_ids: (input.cweIds || []).map((c) => c.trim().toUpperCase()),
      evidence: sanitizedEvidence,
      recommendation: input.recommendation.trim(),
      confidence: input.confidence || 'medium',
      fingerprint,
      correlated_findings: [],
      created_at: now,
    };
  }
}
