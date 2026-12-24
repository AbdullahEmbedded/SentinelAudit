// input-validation.mjs — Phase C3 secure text, JSON, and file input validation + secret redaction.
// Explicitly rejects archives (.zip/.tar/.gz/.7z), binary/null bytes, oversized payloads,
// and unsafe control characters. Zero disk writes, zero archive extraction.

export const SUPPORTED_FILE_PROFILES = Object.freeze({
  static_dockerfile: Object.freeze({ maxBytes: 256 * 1024, extensions: ['.dockerfile', '.txt', ''], requireJson: false }),
  static_deps:       Object.freeze({ maxBytes: 64 * 1024,  extensions: ['.json'], requireJson: true }),
  static_openapi:    Object.freeze({ maxBytes: 128 * 1024, extensions: ['.json'], requireJson: true }),
  static_config:     Object.freeze({ maxBytes: 64 * 1024,  extensions: ['.json'], requireJson: true }),
  import_reports:    Object.freeze({ maxBytes: 128 * 1024, extensions: ['.json', '.sarif'], requireJson: true }),
});

const BLOCKED_ARCHIVE_EXT = /\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|bin|pdf|docx?|xlsx?)$/i;

const SECRET_PATTERNS = [
  { name: 'private_key', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----|[^\r\n]{0,4096})/g, rep: '[REDACTED:PRIVATE_KEY]' },
  { name: 'github_pat',  re: /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/g, rep: '[REDACTED:GITHUB_TOKEN]' },
  { name: 'aws_key',     re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, rep: '[REDACTED:AWS_ACCESS_KEY]' },
  { name: 'google_key',  re: /\bAIza[0-9A-Za-z_-]{30,45}\b/g, rep: '[REDACTED:GOOGLE_API_KEY]' },
  { name: 'slack_token', re: /\bxox[baprs]-[0-9A-Za-z-]{16,120}\b/g, rep: '[REDACTED:SLACK_TOKEN]' },
  { name: 'stripe_key',  re: /\b(?:sk|pk|rk)_(?:live|test)_[0-9A-Za-z]{16,99}\b/g, rep: '[REDACTED:STRIPE_KEY]' },
  { name: 'jwt',         re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, rep: '[REDACTED:JWT]' },
  { name: 'bearer',      re: /(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}/gi, rep: '$1[REDACTED:BEARER_TOKEN]' },
  { name: 'conn_url',    re: /((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s/]*:)[^@\s/]+(@)/gi, rep: '$1[REDACTED:PASSWORD]$2' },
  { name: 'kv_secret',   re: /\b(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*([=:])\s*(['"]?)([^\s'",;}]{8,})\3/gi, rep: '$1$2$3[REDACTED:SECRET]$3' },
];

export function redactSecrets(input) {
  if (typeof input !== 'string' || input.length === 0) return { text: '', redactedCount: 0 };
  let text = input;
  let redactedCount = 0;
  for (const { re, rep } of SECRET_PATTERNS) {
    text = text.replace(re, (...args) => {
      redactedCount += 1;
      return rep.replace(/\$(\d+)/g, (_, idx) => args[Number(idx)] ?? '');
    });
  }
  return { text, redactedCount };
}

export function sanitizeFilename(rawName) {
  if (typeof rawName !== 'string') return 'input.txt';
  const base = rawName.replace(/\\/g, '/').split('/').pop() || 'input.txt';
  return base.replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_').slice(0, 128) || 'input.txt';
}

export function validateOperationalInput({ profileId, text, filename }) {
  const profile = SUPPORTED_FILE_PROFILES[profileId];
  if (!profile) {
    const e = new Error(`Unsupported input profile: ${String(profileId)}`);
    e.statusCode = 400;
    throw e;
  }
  if (filename !== undefined && filename !== null && filename !== '') {
    const safeName = sanitizeFilename(String(filename));
    if (BLOCKED_ARCHIVE_EXT.test(safeName)) {
      const e = new Error('Archives, binaries, and executable file types are prohibited');
      e.statusCode = 415;
      throw e;
    }
    const lower = safeName.toLowerCase();
    const dotIdx = lower.lastIndexOf('.');
    const ext = dotIdx >= 0 ? lower.slice(dotIdx) : '';
    const isDockerfileName = profileId === 'static_dockerfile' && (lower === 'dockerfile' || lower.startsWith('dockerfile.'));
    if (!isDockerfileName && !profile.extensions.includes(ext)) {
      const e = new Error(`File extension "${ext || '(none)'}" is not supported for ${profileId}`);
      e.statusCode = 415;
      throw e;
    }
  }
  if (typeof text !== 'string' || text.length === 0) {
    const e = new Error('Input text must be a non-empty string');
    e.statusCode = 400;
    throw e;
  }
  if (text.includes('\0')) {
    const e = new Error('Input contains prohibited null byte');
    e.statusCode = 400;
    throw e;
  }
  // Reject non-whitespace C0 control chars except \t (0x09), \n (0x0a), \r (0x0d)
  if (/[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text)) {
    const e = new Error('Input contains prohibited control characters');
    e.statusCode = 400;
    throw e;
  }
  const bytes = Buffer.byteLength(text, 'utf8');
  if (bytes > profile.maxBytes) {
    const e = new Error(`Input exceeds limit (${bytes} > ${profile.maxBytes} bytes)`);
    e.statusCode = 413;
    throw e;
  }
  if (profile.requireJson) {
    try {
      JSON.parse(text);
    } catch {
      const e = new Error('Input must be valid JSON');
      e.statusCode = 400;
      throw e;
    }
  }
  return {
    profileId,
    filename: filename ? sanitizeFilename(String(filename)) : null,
    bytes,
    maxBytes: profile.maxBytes,
  };
}
