// ============================================================
// SentinelAudit — Cloud-Readiness & Multi-Tenant Architecture Test Suite
// Verifies Database abstraction, Storage abstraction, Auth & Multi-Tenancy,
// Job Queue lifecycle, Linux Sandbox Executor, and Quota controls.
// ============================================================

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { normalizeSql } from './db/adapter.js';
import { SqliteDatabaseAdapter } from './db/sqlite-adapter.js';
import { LocalStorageAdapter } from './storage/local-adapter.js';
import { VercelBlobStorageAdapter } from './storage/blob-adapter.js';
import { hashPassword, verifyPassword, generateSessionToken, hashSessionToken } from './auth/crypto.js';
import { AuthService } from './auth/service.js';
import { ScanJobQueue } from './jobs/queue.js';
import { LinuxSandboxExecutor } from './modules/scanners/isolation/linux-sandbox-executor.js';
import { QuotaService } from './services/quota.js';
import { ReportService } from './services/report.js';
import { getDatabaseAdapter } from './db/index.js';
import { config } from './config/index.js';

async function createTestAuditAndScan(auditId: string, scanId: string, userId = 'user-123') {
  const db = getDatabaseAdapter();
  const now = new Date().toISOString();
  if (userId) {
    await db.run(
      `INSERT OR IGNORE INTO users (id, email, password_hash, role, created_at, updated_at)
       VALUES (?, ?, 'disabled', 'auditor', ?, ?)`,
      [userId, `${userId}@test.local`, now, now]
    );
  }
  await db.run(
    `INSERT OR IGNORE INTO audits (id, project_name, input_mode, authorization_confirmed, scope_description, status, user_id, created_at, updated_at)
     VALUES (?, 'Job Queue Test', 'source_code', 1, 'Test', 'created', ?, ?, ?)`,
    [auditId, userId ?? null, now, now]
  );
  await db.run(
    `INSERT OR IGNORE INTO audit_scans (id, audit_id, scan_status, total_findings, isolation_type, created_at)
     VALUES (?, ?, 'queued', 0, 'local_windows', ?)`,
    [scanId, auditId, now]
  );
}

describe('SentinelAudit — Cloud-Readiness & Architecture Tests', () => {
  const tempTestDir = path.resolve(config.uploads.workspacesDir, 'cloud-arch-tests');

  beforeEach(() => {
    if (!fs.existsSync(tempTestDir)) {
      fs.mkdirSync(tempTestDir, { recursive: true });
    }
  });

  afterEach(() => {
    try {
      if (fs.existsSync(tempTestDir)) {
        fs.rmSync(tempTestDir, { recursive: true, force: true });
      }
    } catch {
      // Cleanup best effort
    }
  });

  // ------------------------------------------------------------
  // 1. Database Abstraction & Dialect Normalization
  // ------------------------------------------------------------
  describe('1. Database Abstraction Layer', () => {
    it('normalizes parameterized SQL from ? to $1, $2, ... for PostgreSQL and keeps ? for SQLite', () => {
      const inputSql = 'SELECT * FROM audits WHERE id = ? AND status = ? AND user_id = ?';

      const sqliteSql = normalizeSql(inputSql, 'sqlite');
      expect(sqliteSql).toBe('SELECT * FROM audits WHERE id = ? AND status = ? AND user_id = ?');

      const postgresSql = normalizeSql(inputSql, 'postgres');
      expect(postgresSql).toBe('SELECT * FROM audits WHERE id = $1 AND status = $2 AND user_id = $3');
    });

    it('SqliteDatabaseAdapter executes queries and rolls back transactions on error', async () => {
      const testDbPath = path.resolve(tempTestDir, 'test-sqlite.db');
      const adapter = new SqliteDatabaseAdapter(testDbPath);

      await adapter.exec(`
        CREATE TABLE test_items (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL
        );
      `);

      // Run insert
      const insertRes = await adapter.run('INSERT INTO test_items (id, name) VALUES (?, ?)', ['1', 'Alpha']);
      expect(insertRes.changes).toBe(1);

      // Query get
      const item = await adapter.get<{ id: string; name: string }>('SELECT * FROM test_items WHERE id = ?', ['1']);
      expect(item).not.toBeNull();
      expect(item?.name).toBe('Alpha');

      // Test transaction rollback
      await expect(
        adapter.transaction(async (tx) => {
          await tx.run('INSERT INTO test_items (id, name) VALUES (?, ?)', ['2', 'Beta']);
          throw new Error('Simulated transaction failure');
        })
      ).rejects.toThrow('Simulated transaction failure');

      // Verify item 2 was rolled back and does not exist
      const item2 = await adapter.get('SELECT * FROM test_items WHERE id = ?', ['2']);
      expect(item2).toBeNull();

      await adapter.close();
    });
  });

  // ------------------------------------------------------------
  // 2. Storage Abstraction Layer
  // ------------------------------------------------------------
  describe('2. Storage Abstraction Layer', () => {
    it('LocalStorageAdapter safely stores, retrieves, and checks existence of files', async () => {
      const storageDir = path.resolve(tempTestDir, 'storage-test');
      const storage = new LocalStorageAdapter(storageDir);

      const testData = Buffer.from('SentinelAudit secure private report content', 'utf8');
      const key = 'reports/audit-123.md';

      // Put
      const meta = await storage.put(key, testData, { contentType: 'text/markdown' });
      expect(meta.key).toBe(key);
      expect(meta.size).toBe(testData.byteLength);
      expect(meta.storageType).toBe('local');

      // Exists
      const exists = await storage.exists(key);
      expect(exists).toBe(true);

      // Get
      const retrieved = await storage.get(key);
      expect(retrieved.toString('utf8')).toBe('SentinelAudit secure private report content');

      // Delete
      await storage.delete(key);
      const existsAfter = await storage.exists(key);
      expect(existsAfter).toBe(false);
    });

    it('LocalStorageAdapter rejects directory traversal sequences in keys (fail-closed)', async () => {
      const storageDir = path.resolve(tempTestDir, 'storage-traversal-test');
      const storage = new LocalStorageAdapter(storageDir);

      const testData = Buffer.from('traversal payload', 'utf8');
      const maliciousKey = '../../../../etc/passwd';

      await expect(storage.put(maliciousKey, testData)).rejects.toThrow(/traversal|escapes/i);

      // Neither escaped nor sanitized path should exist
      const expectedContainedPath = path.resolve(storageDir, 'etc/passwd');
      expect(fs.existsSync(expectedContainedPath)).toBe(false);
    });

    it('VercelBlobStorageAdapter fails closed if BLOB_READ_WRITE_TOKEN is missing', () => {
      expect(() => new VercelBlobStorageAdapter('')).toThrow('BLOB_READ_WRITE_TOKEN is required');
    });
  });

  // ------------------------------------------------------------
  // 3. Authentication & Password Cryptography
  // ------------------------------------------------------------
  describe('3. Multi-Tenant Authentication & Cryptography', () => {
    it('hashes passwords with scrypt and unique cryptographic salt', async () => {
      const password = 'SuperSecretAuditorPassword123!';
      const hash1 = await hashPassword(password);
      const hash2 = await hashPassword(password);

      expect(hash1.startsWith('scrypt$')).toBe(true);
      expect(hash2.startsWith('scrypt$')).toBe(true);
      // Different salts produce different hashes
      expect(hash1).not.toBe(hash2);

      // Verifies correct password
      const isValid = await verifyPassword(password, hash1);
      expect(isValid).toBe(true);

      // Rejects incorrect password
      const isInvalid = await verifyPassword('WrongPassword123!', hash1);
      expect(isInvalid).toBe(false);
    });

    it('generates high-entropy session tokens and deterministic SHA-256 digests', () => {
      const token1 = generateSessionToken();
      const token2 = generateSessionToken();

      expect(token1.length).toBe(64); // 32 bytes hex = 64 characters
      expect(token1).not.toBe(token2);

      const digest1 = hashSessionToken(token1);
      const digest2 = hashSessionToken(token1);
      expect(digest1).toBe(digest2);
      expect(digest1.length).toBe(64);
    });
  });

  // ------------------------------------------------------------
  // 4. Database-Backed Job Queue Lifecycle
  // ------------------------------------------------------------
  describe('4. Database-Backed Job Queue Lifecycle', () => {
    it('enqueues, claims atomically, updates heartbeat, and transitions states', async () => {
      const queue = new ScanJobQueue();
      const auditId = crypto.randomUUID();
      const scanId = crypto.randomUUID();
      const workerId = 'test-worker-alpha';

      await createTestAuditAndScan(auditId, scanId);

      // 1. Enqueue
      const job = await queue.enqueue(auditId, scanId, 'user-123', 'local_windows');
      expect(job.status).toBe('queued');
      expect(job.audit_id).toBe(auditId);
      expect(job.scan_id).toBe(scanId);

      // 2. Claim
      const claimed = await queue.claimNext(workerId);
      expect(claimed).not.toBeNull();
      expect(claimed?.id).toBe(job.id);
      expect(claimed?.status).toBe('claimed');
      expect(claimed?.worker_id).toBe(workerId);

      // Second claim should return null (queue empty)
      const secondClaim = await queue.claimNext('worker-beta');
      expect(secondClaim).toBeNull();

      // 3. Start
      await queue.startJob(job.id, workerId);
      const runningJob = await queue.getJobById(job.id);
      expect(runningJob?.status).toBe('running');

      // 4. Heartbeat
      await queue.heartbeat(job.id, workerId);
      const hbJob = await queue.getJobById(job.id);
      expect(hbJob?.heartbeat_at).not.toBeNull();

      // 5. Complete (requires active claimed lease workerId)
      await queue.markCompleted(job.id, workerId);
      const completedJob = await queue.getJobById(job.id);
      expect(completedJob?.status).toBe('completed');
      expect(completedJob?.completed_at).not.toBeNull();
    });

    it('retries failed jobs up to max_retries before marking permanently failed', async () => {
      const queue = new ScanJobQueue();
      const auditId = crypto.randomUUID();
      const scanId = crypto.randomUUID();

      await createTestAuditAndScan(auditId, scanId);

      const job = await queue.enqueue(auditId, scanId, 'user-123');

      // First claim & failure -> re-queues
      const c1 = await queue.claimNext('retry-worker-1');
      expect(c1?.id).toBe(job.id);
      await queue.markFailed(job.id, 'retry-worker-1', 'Connection timeout to scanner', true);
      const retry1 = await queue.getJobById(job.id);
      expect(retry1?.status).toBe('queued');
      expect(retry1?.retry_count).toBe(1);

      // Second claim & failure -> re-queues
      const c2 = await queue.claimNext('retry-worker-2');
      expect(c2?.id).toBe(job.id);
      await queue.markFailed(job.id, 'retry-worker-2', 'Memory spike', true);
      const retry2 = await queue.getJobById(job.id);
      expect(retry2?.status).toBe('queued');
      expect(retry2?.retry_count).toBe(2);

      // Third claim & failure (exceeds max_retries = 2) -> permanently failed
      const c3 = await queue.claimNext('retry-worker-3');
      expect(c3?.id).toBe(job.id);
      await queue.markFailed(job.id, 'retry-worker-3', 'Fatal error', true);
      const finalJob = await queue.getJobById(job.id);
      expect(finalJob?.status).toBe('failed');
      expect(finalJob?.error_message).toContain('Fatal error');
    });
  });

  // ------------------------------------------------------------
  // 5. Linux Sandbox Executor Controls
  // ------------------------------------------------------------
  describe('5. Linux & Vercel Sandbox Executor', () => {
    it('reports health and platform capabilities cleanly', async () => {
      const executor = new LinuxSandboxExecutor();
      const health = await executor.checkIsolationHealth();

      expect(health.environment).toBe('cloud_linux');
      expect(health.isolationType).toBe('linux_sandbox_process_restricted');
      expect(typeof health.details).toBe('string');
    });
  });

  // ------------------------------------------------------------
  // 6. Free-Tier Quota & Rate Limiting
  // ------------------------------------------------------------
  describe('6. Free-Tier Quota & Rate Limiting', () => {
    it('correctly calculates quota limits and allows within-limit requests', async () => {
      const quotaService = new QuotaService();
      const testUserId = crypto.randomUUID();

      const check = await quotaService.checkQuota(testUserId, 1024 * 1024);
      expect(check.allowed).toBe(true);
      expect(check.quota.dailyScansLimit).toBe(config.quotas.dailyScansLimit);
      expect(check.quota.maxStorageBytes).toBe(config.quotas.maxStorageBytes);
    });

    it('rejects requests exceeding storage quota limit', async () => {
      const quotaService = new QuotaService();
      const testUserId = crypto.randomUUID();

      // Request exceeding maximum storage limit
      const oversizedBytes = config.quotas.maxStorageBytes + 1024 * 1024;
      const check = await quotaService.checkQuota(testUserId, oversizedBytes);

      expect(check.allowed).toBe(false);
      expect(check.reason).toContain('Storage quota exceeded');
    });
  });

  // ------------------------------------------------------------
  // 7. Private Report Generation
  // ------------------------------------------------------------
  describe('7. Private Report Generation', () => {
    it('generates structured Markdown reports with redacted findings', () => {
      const reportService = new ReportService();

      const markdown = reportService.generateMarkdownReport({
        audit: {
          id: 'test-audit-report-1',
          project_name: 'Acme Portal',
          input_mode: 'source_code',
          target_url: null,
          original_filename: 'archive.zip',
          stored_filename: 'hash.zip',
          uploaded_file_size: 1048576,
          authorization_confirmed: true,
          scope_description: 'Full audit',
          status: 'completed',
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
        inspection: {
          id: 'insp-1',
          audit_id: 'test-audit-report-1',
          inspection_status: 'completed',
          project_root_count: 1,
          total_files: 42,
          total_directories: 5,
          total_uncompressed_bytes: 2048000,
          total_extracted_bytes: 2048000,
          detected_languages: ['TypeScript', 'JavaScript'],
          detected_frameworks: ['Express', 'React'],
          detected_components: [],
          detected_technologies: [],
          dependency_manifests: ['package.json'],
          lockfiles: ['package-lock.json'],
          configuration_files: ['tsconfig.json'],
          api_specifications: [],
          skipped_entries: [],
          created_at: new Date().toISOString(),
        },
        scan: {
          id: 'scan-1',
          audit_id: 'test-audit-report-1',
          scan_status: 'completed',
          total_findings: 1,
          critical_count: 1,
          high_count: 0,
          medium_count: 0,
          low_count: 0,
          info_count: 0,
          scanners_run: ['gitleaks'],
          scanners_failed: [],
          scanners_skipped: [],
          isolation_type: 'windows_job_object',
          created_at: new Date().toISOString(),
        },
        findings: [
          {
            id: 'find-1',
            audit_id: 'test-audit-report-1',
            scan_id: 'scan-1',
            scanner_id: 'gitleaks',
            rule_id: 'aws-access-token',
            category: 'secrets',
            severity: 'critical',
            title: 'Hardcoded AWS Access Key',
            description: 'Identified AWS Access Key pattern.',
            file_path: 'src/config.ts',
            line_number: 12,
            end_line_number: 12,
            cve_id: null,
            cwe_ids: ['CWE-798'],
            evidence: 'const key = "REDACTED"',
            recommendation: 'Store credentials in environment variables.',
            confidence: 'high',
            fingerprint: 'abc123fingerprint',
            correlated_findings: [],
            created_at: new Date().toISOString(),
          },
        ],
        generatedAt: new Date().toISOString(),
      });

      expect(markdown).toContain('# SentinelAudit Security Assessment Report');
      expect(markdown).toContain('Acme Portal');
      expect(markdown).toContain('🔴 Critical | 1');
      expect(markdown).toContain('Hardcoded AWS Access Key');
      expect(markdown).toContain('[REDACTED_SECRET]');
      expect(markdown).not.toContain('const key = "REDACTED"');
      expect(markdown).toContain('CWE-798');
    });
  });
});
