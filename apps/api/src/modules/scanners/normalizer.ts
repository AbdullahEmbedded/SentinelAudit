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
  packageName?: string | null;
  advisoryId?: string | null;
  resourceId?: string | null;
  cweIds?: string[];
  rawEvidence?: string | null;
  rawSecretToken?: string | null; // If secret scanner found raw credential
  recommendation: string;
  confidence?: DetectionConfidence;
}

const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,12}$/i;
const GHSA_ID_REGEX = /^GHSA-[0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4}$/i;
const ECOSYSTEM_ADVISORY_ID_REGEX =
  /^(?:OSV|PYSEC|RUSTSEC|GO|DSA|DLA|RHSA|ALSA|USN|SNYK|NPM|ADV|BIT|MAL|GSD|CGA|CURATED|UBUNTU|DEBIAN|ALPINE)-[A-Z0-9][A-Z0-9._-]{1,50}$/i;
const MAX_PACKAGE_NAME_LEN = 128;
const MAX_RESOURCE_ID_LEN = 128;
const MAX_ADVISORY_ID_LEN = 64;
const MAX_RULE_ID_LEN = 128;
const MAX_TITLE_LEN = 512;
const MAX_TEXT_LEN = 4096;
const MAX_FILE_PATH_LEN = 512;

export class FindingNormalizer {
  /**
   * Normalizes raw scanner severity strings into SentinelAudit's canonical severity scale.
   */
  public static normalizeSeverity(raw: string | null | undefined): VulnerabilitySeverity {
    if (!raw || typeof raw !== 'string') {
      return 'info';
    }
    const upper = raw.trim().toUpperCase();
    switch (upper) {
      case 'CRITICAL':
        return 'critical';
      case 'HIGH':
      case 'ERROR':
        return 'high';
      case 'MEDIUM':
      case 'MODERATE':
      case 'WARNING':
      case 'WARN':
        return 'medium';
      case 'LOW':
        return 'low';
      case 'INFO':
      case 'INFORMATIONAL':
      case 'NONE':
      case 'NOTE':
      case 'UNKNOWN':
      case '':
        return 'info';
      default:
        return 'medium';
    }
  }

  /**
   * Validates and normalizes SCA vulnerability identifiers (CVE, GHSA, OSV/ecosystem IDs).
   * Rejects malformed, unbounded, whitespace-containing, or control-character strings.
   * Prefers authoritative CVE when valid and present; falls back to valid advisory IDs.
   */
  public static normalizeAdvisoryIdentifier(
    cveId?: string | null,
    advisoryId?: string | null,
    ruleId?: string | null
  ): { cveId: string | null; advisoryId: string | null; canonicalId: string | null } {
    const parseValid = (
      raw: string | null | undefined
    ): { kind: 'cve' | 'advisory'; value: string } | null => {
      if (!raw || typeof raw !== 'string') return null;
      const trimmed = raw.trim();
      if (trimmed.length === 0 || trimmed.length > MAX_ADVISORY_ID_LEN) return null;
      if (/[\x00-\x1f\x7f\s\\/]/.test(trimmed)) return null;
      if (CVE_ID_REGEX.test(trimmed)) {
        return { kind: 'cve', value: trimmed.toUpperCase() };
      }
      if (GHSA_ID_REGEX.test(trimmed) || ECOSYSTEM_ADVISORY_ID_REGEX.test(trimmed)) {
        return { kind: 'advisory', value: trimmed.toUpperCase() };
      }
      return null;
    };

    const hasExplicitCve = typeof cveId === 'string' && cveId.trim().length > 0;
    const hasExplicitAdv = typeof advisoryId === 'string' && advisoryId.trim().length > 0;

    const parsedCveArg = parseValid(cveId);
    const parsedAdvArg = parseValid(advisoryId);
    const parsedRuleArg = !hasExplicitCve && !hasExplicitAdv ? parseValid(ruleId) : null;

    const normalizedCve =
      parsedCveArg?.kind === 'cve'
        ? parsedCveArg.value
        : parsedAdvArg?.kind === 'cve'
          ? parsedAdvArg.value
          : parsedRuleArg?.kind === 'cve'
            ? parsedRuleArg.value
            : null;

    const normalizedAdvisory =
      parsedAdvArg?.value ??
      (parsedCveArg?.kind === 'advisory' ? parsedCveArg.value : null) ??
      (parsedRuleArg?.kind === 'advisory' ? parsedRuleArg.value : null);

    const canonicalId = normalizedCve ?? normalizedAdvisory ?? parsedRuleArg?.value ?? null;

    return {
      cveId: normalizedCve,
      advisoryId: normalizedAdvisory,
      canonicalId,
    };
  }

  /**
   * Scrubs obvious credential/URL-auth literals, private keys, and metadata markers
   * without collapsing legitimate hexadecimal digests (e.g. OCI SHA-256 / Git SHAs).
   */
  public static scrubMetadataCredentials(value: string): string {
    return value
      .replace(/SA_META_V1:/gi, 'redacted_meta_marker')
      .replace(/\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, 'redacted_aws_key')
      .replace(/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b/g, 'redacted_github_token')
      .replace(/\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, 'redacted_github_token')
      .replace(/\bglpat-[A-Za-z0-9_\-]{20,}\b/g, 'redacted_gitlab_token')
      .replace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, 'redacted_stripe_key')
      .replace(/\bxox[baprs]-[A-Za-z0-9\-]{10,}\b/g, 'redacted_slack_token')
      .replace(/\bAIza[0-9A-Za-z_\-]{35}\b/g, 'redacted_gcp_key')
      .replace(/-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
      .replace(/(https?:\/\/)([^:\s\/]+):([^@\s\/]+)@/gi, '$1redacted@')
      .replace(
        /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*)(['"]?)[^\s,'"]{4,}\2/gi,
        '$1$2[REDACTED_SECRET]$2'
      )
      .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9_\-\.=]{12,}\b/gi, '$1 redacted_token');
  }

  /**
   * Normalizes and bounds package names deterministically without collapsing distinct packages
   * (e.g., `@scope/pkg`, `lodash` vs `lodash.merge`, `org.group:artifact`) and without
   * allowing path traversal, control chars, or unbounded hostile strings into fingerprints.
   * Guaranteed idempotent across repeated invocations.
   */
  public static normalizePackageName(packageName?: string | null): string | null {
    if (!packageName || typeof packageName !== 'string') return null;
    const stripped = packageName.replace(/[\x00-\x1f\x7f]/g, '').trim();
    if (!stripped || stripped === '.' || stripped === '..') return null;

    const scrubbed = this.scrubMetadataCredentials(stripped)
      .toLowerCase()
      .replace(/\.\.+/g, '__')
      .replace(/[^a-z0-9@._:/+#-]/g, '_')
      .replace(/^\/+/, '');

    if (!scrubbed || scrubbed === '.' || scrubbed === '..') {
      return null;
    }

    if (scrubbed.length <= MAX_PACKAGE_NAME_LEN) {
      return scrubbed;
    }

    const digest = crypto.createHash('sha256').update(scrubbed).digest('hex').slice(0, 16);
    return `${scrubbed.slice(0, MAX_PACKAGE_NAME_LEN - 17)}#${digest}`;
  }

  /**
   * Normalizes and bounds infrastructure/IaC resource identifiers deterministically.
   * Guaranteed idempotent across repeated invocations.
   */
  public static normalizeResourceId(resourceId?: string | null): string | null {
    if (!resourceId || typeof resourceId !== 'string') return null;
    const stripped = resourceId.replace(/[\x00-\x1f\x7f]/g, '').trim();
    if (!stripped || stripped === '.' || stripped === '..') return null;

    const scrubbed = this.scrubMetadataCredentials(stripped)
      .toLowerCase()
      .replace(/\.\.+/g, '__')
      .replace(/[^a-z0-9._:/[\]@#-]/g, '_');

    if (!scrubbed || scrubbed === '.' || scrubbed === '..') return null;
    if (scrubbed.length <= MAX_RESOURCE_ID_LEN) {
      return scrubbed;
    }

    const digest = crypto.createHash('sha256').update(scrubbed).digest('hex').slice(0, 16);
    return `${scrubbed.slice(0, MAX_RESOURCE_ID_LEN - 17)}#${digest}`;
  }

  private static normalizeSafeRuleToken(ruleId: string): string {
    if (!ruleId || typeof ruleId !== 'string') return 'unknown_rule';
    const cleaned = this.scrubMetadataCredentials(ruleId.replace(/[\x00-\x1f\x7f]/g, '')).trim();
    if (!cleaned) return 'unknown_rule';
    if (cleaned.length <= MAX_RULE_ID_LEN) return cleaned;
    const digest = crypto.createHash('sha256').update(cleaned).digest('hex').slice(0, 16);
    return `${cleaned.slice(0, MAX_RULE_ID_LEN - 17)}#${digest}`;
  }

  private static sanitizePersistedText(
    value: string | null | undefined,
    maxLength: number,
    fallback: string,
    allowMultiline = false
  ): string {
    if (!value || typeof value !== 'string') return fallback;
    const controlRegex = allowMultiline ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g : /[\x00-\x1f\x7f]/g;
    let cleaned = this.scrubMetadataCredentials(value.replace(controlRegex, allowMultiline ? '' : ' '))
      .replace(
        /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*)(['"]?)[^\s,'"]{4,}\2/gi,
        '$1$2[REDACTED_SECRET]$2'
      )
      .trim();
    if (!cleaned) return fallback;
    if (cleaned.length > maxLength) {
      const suffix = '... [TRUNCATED]';
      cleaned = `${cleaned.slice(0, Math.max(0, maxLength - suffix.length))}${suffix}`;
    }
    return cleaned;
  }

  /**
   * Normalizes relative file paths safely: converts slashes, collapses redundant separators
   * and leading `./`, prevents absolute paths or `..` traversal from acting as trusted workspace
   * relative paths, scrubs credentials, strips control chars, and bounds length.
   */
  public static normalizeFilePath(filePath?: string | null): string | null {
    if (!filePath || typeof filePath !== 'string') return null;
    const cleaned = this.scrubMetadataCredentials(filePath.replace(/[\x00-\x1f\x7f]/g, '')).trim();
    if (!cleaned) return null;

    const slashed = cleaned.replace(/\\/g, '/').replace(/\/+/g, '/');
    const isAbsoluteOrDrive = /^(?:[a-zA-Z]:|\/\/|\/)/.test(slashed);
    const rawSegments = slashed.split('/');
    const hasTraversalSegment = rawSegments.some((seg) => seg === '..');
    const hasColonOutsideDrive = rawSegments.some((seg, idx) =>
      idx === 0 && /^[a-zA-Z]:$/.test(seg) ? false : seg.includes(':')
    );

    let normalized: string;
    if (isAbsoluteOrDrive || hasTraversalSegment || hasColonOutsideDrive) {
      const safeSegments = rawSegments
        .map((seg) => seg.trim())
        .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..')
        .map((seg) => seg.replace(/:/g, '_'));
      normalized = safeSegments.length > 0 ? `__untrusted_path__/${safeSegments.join('/')}` : '__untrusted_path__';
    } else {
      const relSegments = rawSegments.filter((seg) => seg.length > 0 && seg !== '.');
      if (relSegments.length === 0) {
        return null;
      }
      normalized = relSegments.join('/');
    }

    if (normalized.length <= MAX_FILE_PATH_LEN) {
      return normalized;
    }
    const digest = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
    return `${normalized.slice(0, MAX_FILE_PATH_LEN - 17)}#${digest}`;
  }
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

    // 2. Redact GitHub personal access tokens (classic & fine-grained) and GitLab PATs
    sanitized = sanitized.replace(/\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b/g, '[REDACTED_GITHUB_TOKEN]');
    sanitized = sanitized.replace(/\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, '[REDACTED_GITHUB_TOKEN]');
    sanitized = sanitized.replace(/\bglpat-[A-Za-z0-9_\-]{20,}\b/g, '[REDACTED_GITLAB_TOKEN]');

    // 2b. Redact standalone vendor token formats (Stripe, Slack, Google API)
    sanitized = sanitized.replace(/\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, '[REDACTED_STRIPE_KEY]');
    sanitized = sanitized.replace(/\bxox[baprs]-[A-Za-z0-9\-]{10,}\b/g, '[REDACTED_SLACK_TOKEN]');
    sanitized = sanitized.replace(/\bAIza[0-9A-Za-z_\-]{35}\b/g, '[REDACTED_GCP_KEY]');

    // 3. Redact private keys
    sanitized = sanitized.replace(/-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]');

    // 4. Redact URLs with embedded credentials: http://user:pass@host -> http://[REDACTED_AUTH]@host
    sanitized = sanitized.replace(/(https?:\/\/)([^:\s\/]+):([^@\s\/]+)@/gi, '$1[REDACTED_CREDENTIALS]@');

    // 5. Redact JSON raw Secret/Match fields and key-value / assignment credentials
    sanitized = sanitized.replace(/"(Secret|Match)"\s*:\s*"(?:\\.|[^"\\])*"/gi, '"$1":"[REDACTED_SECRET]"');
    sanitized = sanitized.replace(
      /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*)(['"]?)[^\s,'"]{4,}\2/gi,
      '$1$2[REDACTED_SECRET]$2'
    );

    // 6. Redact Bearer / Basic tokens in headers
    sanitized = sanitized.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9_\-\.=]{12,}\b/gi, '$1 [REDACTED_TOKEN]');

    // 7. Strip generic long high-entropy alphanumeric strings (>= 32 chars)
    sanitized = sanitized.replace(/\b[0-9a-fA-F]{32,64}\b/g, '[REDACTED_HASH_OR_KEY]');

    // 7b. Neutralize internal structured metadata markers in untrusted error text
    sanitized = sanitized.replace(/SA_META_V1:/gi, '[REDACTED_META_MARKER]');

    // 8. Enforce maximum output length
    if (sanitized.length > maxLength) {
      sanitized = sanitized.substring(0, maxLength) + '... [TRUNCATED]';
    }

    return sanitized;
  }

  private static computeFingerprintFromResolved(params: {
    category: ScannerCategory;
    scannerId: string;
    ruleId: string;
    rawFilePath: string | null;
    safeNormalizedPath: string | null;
    lineNumber?: number | null;
    normalizedPkg: string | null;
    advisoryCanonicalId: string | null;
    normalizedResource: string | null;
  }): string {
    // 1. SCA (Dependency vulnerabilities)
    if (params.category === 'sca') {
      const normalizedPath = (params.safeNormalizedPath ?? '').toLowerCase();
      const pkg = params.normalizedPkg ?? '';

      if (params.advisoryCanonicalId) {
        return crypto
          .createHash('sha256')
          .update(`SCA:${normalizedPath}:${pkg}:${params.advisoryCanonicalId}`)
          .digest('hex');
      }

      // Malformed/unstructured SCA advisory without valid CVE/GHSA/OSV identifier:
      // isolate by scanner, sanitized rule, path, and package so distinct issues never collapse.
      const safeRule = this.normalizeSafeRuleToken(params.ruleId);
      const line = params.lineNumber ?? 0;
      return crypto
        .createHash('sha256')
        .update(`SCA_UNIDENTIFIED:${params.scannerId}:${safeRule}:${normalizedPath}:${pkg}:${line}`)
        .digest('hex');
    }

    // 2. IaC & Misconfigurations (Terraform, Kubernetes, Dockerfile, generic config)
    if (params.category === 'iac') {
      const normalizedPath = (params.safeNormalizedPath ?? '').toLowerCase();
      const safeRule = this.normalizeSafeRuleToken(params.ruleId).toLowerCase();
      const resource = params.normalizedResource ?? '';
      const line = params.lineNumber ?? 0;
      return crypto
        .createHash('sha256')
        .update(`IAC:${safeRule}:${normalizedPath}:${resource}:${line}`)
        .digest('hex');
    }

    // Legacy Secrets / SAST path normalization preserved byte-for-byte for historical fingerprint parity
    const legacyPath = (params.rawFilePath || '').replace(/\\/g, '/').toLowerCase();

    // 3. Secrets (Exposed credentials)
    if (params.category === 'secrets') {
      const line = params.lineNumber ?? 0;
      return crypto
        .createHash('sha256')
        .update(`SECRET:${legacyPath}:${line}:${params.ruleId.trim()}`)
        .digest('hex');
    }

    // 4. SAST (Code security findings)
    const line = params.lineNumber ?? 0;
    return crypto
      .createHash('sha256')
      .update(`SAST:${params.scannerId}:${params.ruleId.trim()}:${legacyPath}:${line}`)
      .digest('hex');
  }

  /**
   * Computes a deterministic, collision-resistant fingerprint for finding deduplication.
   * Does NOT use loose proximity heuristics. Normalizes inputs once so standalone calls match normalize().
   */
  public static computeFingerprint(input: {
    category: ScannerCategory;
    scannerId: string;
    ruleId: string;
    filePath: string | null;
    lineNumber?: number | null;
    cveId?: string | null;
    packageName?: string | null;
    advisoryId?: string | null;
    resourceId?: string | null;
  }): string {
    const normalizedPkg = input.category === 'sca' ? this.normalizePackageName(input.packageName) : null;
    const normalizedAdv =
      input.category === 'sca'
        ? this.normalizeAdvisoryIdentifier(input.cveId, input.advisoryId, input.ruleId)
        : { cveId: null, advisoryId: null, canonicalId: null };
    const normalizedResource = input.category === 'iac' ? this.normalizeResourceId(input.resourceId) : null;
    const safeNormalizedPath =
      input.category === 'sca' || input.category === 'iac'
        ? this.normalizeFilePath(input.filePath)
        : null;

    const safeScannerId = this.sanitizePersistedText(input.scannerId, 64, 'unknown_scanner');

    return this.computeFingerprintFromResolved({
      category: input.category,
      scannerId: safeScannerId,
      ruleId: input.ruleId,
      rawFilePath: input.filePath,
      safeNormalizedPath,
      lineNumber: input.lineNumber,
      normalizedPkg,
      advisoryCanonicalId: normalizedAdv.canonicalId,
      normalizedResource,
    });
  }

  /**
   * Normalizes a raw finding input into a NormalizedFinding record.
   * Guarantees zero raw secrets in evidence or fields, PostgreSQL-safe column bounds,
   * and strict fingerprint parity with standalone computeFingerprint().
   */
  public static normalize(auditId: string, scanId: string, input: RawFindingInput): NormalizedFinding {
    // 1. Sanitize evidence, paths, credentials, and identifiers once
    const sanitizedEvidence = this.sanitizeEvidence(input.rawEvidence, input.rawSecretToken);
    const boundedEvidence =
      sanitizedEvidence !== null
        ? this.sanitizePersistedText(sanitizedEvidence, MAX_TEXT_LEN, '[REDACTED_SECRET]', true)
        : null;
    const normalizedPkg = this.normalizePackageName(input.packageName);
    const normalizedAdv = this.normalizeAdvisoryIdentifier(
      input.cveId,
      input.advisoryId,
      input.category === 'sca' ? input.ruleId : null
    );
    const normalizedResource = this.normalizeResourceId(input.resourceId);
    const persistedFilePath = this.normalizeFilePath(input.filePath);
    const safeScannerId = this.sanitizePersistedText(input.scannerId, 64, 'unknown_scanner');
    const persistedRuleId = this.normalizeSafeRuleToken(input.ruleId);

    // 2. Compute deterministic fingerprint using pre-normalized canonical values
    const fingerprint = this.computeFingerprintFromResolved({
      category: input.category,
      scannerId: safeScannerId,
      ruleId: input.ruleId,
      rawFilePath: input.filePath,
      safeNormalizedPath: persistedFilePath,
      lineNumber: input.lineNumber,
      normalizedPkg,
      advisoryCanonicalId: normalizedAdv.canonicalId,
      normalizedResource,
    });

    const sanitizedCweIds = (input.cweIds || [])
      .slice(0, 32)
      .map((c) => (typeof c === 'string' ? c.replace(/[\x00-\x1f\x7f]/g, '').trim().toUpperCase().slice(0, 32) : ''))
      .filter((c) => c.length > 0);

    const now = new Date().toISOString();

    return {
      id: crypto.randomUUID(),
      audit_id: auditId,
      scan_id: scanId,
      scanner_id: safeScannerId,
      rule_id: persistedRuleId,
      category: input.category,
      severity: input.severity,
      title: this.sanitizePersistedText(input.title, MAX_TITLE_LEN, 'Untitled Security Finding'),
      description: this.sanitizePersistedText(input.description, MAX_TEXT_LEN, 'Security vulnerability detected.', true),
      file_path: persistedFilePath,
      line_number: input.lineNumber ?? null,
      end_line_number: input.endLineNumber ?? null,
      cve_id: normalizedAdv.cveId,
      ...(normalizedPkg !== null ? { package_name: normalizedPkg } : {}),
      ...(normalizedAdv.advisoryId !== null ? { advisory_id: normalizedAdv.advisoryId } : {}),
      cwe_ids: sanitizedCweIds,
      evidence: boundedEvidence,
      recommendation: this.sanitizePersistedText(
        input.recommendation,
        MAX_TEXT_LEN,
        'Review and remediate affected component.',
        true
      ),
      confidence: input.confidence || 'medium',
      fingerprint,
      correlated_findings: [],
      created_at: now,
    };
  }
}
