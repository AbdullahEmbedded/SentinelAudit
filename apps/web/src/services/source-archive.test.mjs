import test from 'node:test';
import assert from 'node:assert/strict';
import { normalizeAndValidatePath, SOURCE_LIMITS } from './source-archive.ts';

test('normalizeAndValidatePath accepts safe relative & hidden config paths and blocks traversal/reserved/excluded', () => {
  assert.deepEqual(normalizeAndValidatePath('src/app.py'), { ok: true, path: 'src/app.py' });
  assert.deepEqual(normalizeAndValidatePath('.env'), { ok: true, path: '.env' });
  assert.deepEqual(normalizeAndValidatePath('.github/workflows/ci.yml'), { ok: true, path: '.github/workflows/ci.yml' });
  assert.equal(normalizeAndValidatePath('../evil.py').ok, false);
  assert.equal(normalizeAndValidatePath('C:\\Windows\\system32\\cmd.exe').ok, false);
  assert.equal(normalizeAndValidatePath('/etc/passwd').ok, false);
  assert.equal(normalizeAndValidatePath('src/CON.txt').ok, false);
  assert.equal(normalizeAndValidatePath('src/bad\x00.js').ok, false);
  const nm = normalizeAndValidatePath('node_modules/pkg/index.js');
  assert.equal(nm.ok, false);
  assert.equal(nm.excludedDir, 'node_modules');
  assert.equal(SOURCE_LIMITS.maxZipBytes, 100 * 1024 * 1024);
  assert.equal(SOURCE_LIMITS.maxExtractedBytes, 250 * 1024 * 1024);
  assert.equal(SOURCE_LIMITS.maxSingleFileBytes, 5 * 1024 * 1024);
  assert.equal(SOURCE_LIMITS.maxFiles, 10_000);
});
