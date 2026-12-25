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
