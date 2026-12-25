import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectSourcePrivacy } from './privacy-inspector.ts';
import { parseGitHubRepoUrl } from './github-source.ts';

test('inspectSourcePrivacy excludes sensitive dirs, .env, private keys, and secret-bearing source while keeping .env.example', () => {
  const synthGh = 'ghp_' + '7xK9mQ2vP4zR8nL1wB6tY3jH5dC0fG9sE2uA';
  const synthAws = 'AKIA' + '1234567890ABCDEF';
  const files = [
    { path: '.ssh/id_rsa', content: '-----BEGIN OPENSSH PRIVATE KEY-----\nfake', bytes: 40 },
    { path: '.env', content: `TOKEN=${synthGh}\n`, bytes: 47 },
    { path: '.env.example', content: 'TOKEN=your_token_here\nPORT=5000\n', bytes: 32 },
    { path: 'config.py', content: `AWS_KEY = "${synthAws}"\nDEBUG = False\n`, bytes: 48 },
    { path: 'app.js', content: 'const msg = "hello world";\nexport default msg;\n', bytes: 47 },
  ];
  const report = inspectSourcePrivacy(files);
  assert.equal(report.totalDiscovered, 5);
  assert.deepEqual(report.eligibleFiles.map((f) => f.path), ['.env.example', 'app.js']);
  assert.ok(report.excludedSensitiveDirs.includes('.ssh'));
  assert.equal(report.excludedFiles.length, 3);
  assert.ok(report.findings.length >= 2);
  // Ensure ZERO raw secret values leak into any finding field
  const serialized = JSON.stringify(report.findings);
  assert.ok(!serialized.includes(synthGh));
  assert.ok(!serialized.includes(synthAws));
  assert.ok(serialized.includes('Credential value withheld'));
});

test('inspectSourcePrivacy respects manual exclusion paths', () => {
  const report = inspectSourcePrivacy(
    [{ path: 'notes.txt', content: 'harmless text', bytes: 13 }],
    { manualExcludePaths: new Set(['notes.txt']) }
  );
  assert.equal(report.eligibleFiles.length, 0);
  assert.equal(report.excludedFiles[0].category, 'manual');
});

test('parseGitHubRepoUrl accepts valid github.com URLs and rejects malicious/arbitrary URLs', () => {
  const ok = parseGitHubRepoUrl('https://github.com/AbdullahEmbedded/SentinelAudit');
  assert.equal(ok.owner, 'AbdullahEmbedded');
  assert.equal(ok.repo, 'SentinelAudit');
  assert.equal(ok.canonicalUrl, 'https://github.com/AbdullahEmbedded/SentinelAudit');

  for (const bad of [
    'http://github.com/owner/repo',
    'https://evil.example.com/owner/repo',
    'https://user:pass@github.com/owner/repo',
    'https://github.com/onlyowner',
    'file:///etc/passwd',
  ]) {
    assert.throws(() => parseGitHubRepoUrl(bad), /GitHub|permitted|prohibited|owner/i);
  }
});

test('inspectSourcePrivacy catches synthetic Fernet bytes keys, return b"...", os.getenv fallback, LAB_PASSWORD, chpasswd, and pre-excluded DBs', () => {
  // Purely synthetic high-entropy fake Fernet key (44 chars URL-safe base64 ending in '=')
  const fakeFernet = 'Qk1mOXpYNnZLMnRSM3dQNWNZOGhKNm5MMnFSN3RWOW0=';
  const fakeLabPw = 'SynthLab!942';
  const fakeChpass = 'labuser:SynthChpass!73';
  const fakeFallback = 'SynthFallbackSecret99';

  const files = [
    { path: 'config.py', content: `class Config:\n    TOTP_ENCRYPTION_KEY = b"${fakeFernet}"\n`, bytes: 80 },
    { path: 'security/encryption.py', content: `def fallback_key():\n    return b"${fakeFernet}"\n`, bytes: 80 },
    { path: 'submission/pam_ssh_mfa_setup.sh', content: `LAB_PASSWORD="${fakeLabPw}"\necho "${fakeChpass}" | sudo chpasswd\n`, bytes: 90 },
    { path: 'app_fallback.py', content: `SECRET = os.getenv("APP_SECRET_KEY", "${fakeFallback}")\n`, bytes: 65 },
    { path: 'safe_app.py', content: 'x = 1 + 2\nprint(x)\n', bytes: 20 },
  ];
  const preExcluded = [
    { path: 'instance/mfa.db', reason: 'Sensitive database file', category: 'sensitive_file' },
    { path: 'instance/mfa_backup_20261124_005217.db', reason: 'Sensitive database file', category: 'sensitive_file' },
  ];
  const rep = inspectSourcePrivacy(files, { preExcludedSensitive: preExcluded });
  assert.deepEqual(rep.eligibleFiles.map((f) => f.path), ['safe_app.py']);
  const exclPaths = new Set(rep.excludedFiles.map((e) => e.path));
  assert.ok(exclPaths.has('config.py'));
  assert.ok(exclPaths.has('security/encryption.py'));
  assert.ok(exclPaths.has('submission/pam_ssh_mfa_setup.sh'));
  assert.ok(exclPaths.has('app_fallback.py'));
  assert.ok(exclPaths.has('instance/mfa.db'));
  assert.ok(exclPaths.has('instance/mfa_backup_20261124_005217.db'));
  assert.ok(rep.operationalFindingCount >= 5);
  const json = JSON.stringify(rep.findings);
  assert.ok(!json.includes(fakeFernet));
  assert.ok(!json.includes(fakeLabPw));
  assert.ok(!json.includes(fakeChpass));
  assert.ok(!json.includes(fakeFallback));
});

test('inspectSourcePrivacy deduplicates overlapping line rules, skips self-named enums, and downgrades test/doc severity to low', () => {
  const fakeFernet = 'Qk1mOXpYNnZLMnRSM3dQNWNZOGhKNm5MMnFSN3RWOW0=';
  const fakeTestPw = 'SynthTestPass!88';
  const rep = inspectSourcePrivacy([
    { path: 'config.py', content: `TOTP_ENCRYPTION_KEY = b"${fakeFernet}"\n`, bytes: 70 },
    { path: 'security/audit_logger.py', content: '    LOGIN_SUCCESS_PASSWORD = "LOGIN_SUCCESS_PASSWORD"\n', bytes: 55 },
    { path: 'tests/test_auth.py', content: `PASSWORD = "${fakeTestPw}"\n`, bytes: 35 },
  ]);
  // config.py line 1 should produce exactly 1 finding (SA-PRIV-FERNET, not duplicate SA-PRIV-ASSIGN)
  const cfgHits = rep.findings.filter((f) => f.location.startsWith('config.py:'));
  assert.equal(cfgHits.length, 1);
  assert.equal(cfgHits[0].ruleId, 'SA-PRIV-FERNET');
  assert.equal(cfgHits[0].severity, 'critical');
  // self-named enum constant must NOT trigger a finding
  assert.ok(rep.eligibleFiles.some((f) => f.path === 'security/audit_logger.py'));
  // test/doc credential must still exclude the file, but severity is downgraded to 'low'
  const testHits = rep.findings.filter((f) => f.location.startsWith('tests/test_auth.py:'));
  assert.equal(testHits.length, 1);
  assert.equal(testHits[0].severity, 'low');
  assert.equal(testHits[0].context, 'test_or_doc');
  assert.ok(!rep.eligibleFiles.some((f) => f.path === 'tests/test_auth.py'));
});
