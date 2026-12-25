// worker-store.mjs — Durable job queue, heartbeat, and persistent replay-nonce store.
// Provides BOTH:
//   1. createPostgresWorkerStore(db) — Neon PG18 durable store (FOR UPDATE SKIP LOCKED, atomic claim,
//      persistent nonce dedup across Vercel cold starts, expiration & bounded retry sweep).
//   2. createMemoryWorkerStore()     — Exact same async contract for offline unit tests (0 DB opens).

export const JOB_TTL_MS = 5 * 60_000;      // 5 minutes before uncompleted queued job expires
export const CLAIM_TIMEOUT_MS = 2 * 60_000; // 2 minutes before stale running job is retried or expired

export function createPostgresWorkerStore(db) {
  return {
    async consumeNonce(nonce, ttlMs, nowMs = Date.now()) {
      const expiresIso = new Date(nowMs + ttlMs).toISOString();
      return db.transaction(async (tx) => {
        await tx.run('DELETE FROM sa_worker_nonces WHERE expires <= clock_timestamp()');
        const row = await tx.get(
          'INSERT INTO sa_worker_nonces(nonce, expires) VALUES(?, ?::timestamptz) ON CONFLICT (nonce) DO NOTHING RETURNING nonce',
          [nonce, expiresIso]
        );
        return Boolean(row);
      });
    },

    async recordHeartbeat(hb) {
      await db.run(
        `INSERT INTO sa_worker_heartbeats(worker_id, docker_ready, scanners, last_seen)
         VALUES(?, ?, ?::jsonb, clock_timestamp())
         ON CONFLICT (worker_id) DO UPDATE
           SET docker_ready = EXCLUDED.docker_ready,
               scanners = EXCLUDED.scanners,
               last_seen = clock_timestamp()`,
        [hb.workerId, hb.dockerReady === true, JSON.stringify(hb.scanners)]
      );
    },

    async getLatestStatus(onlineTtlMs = 120_000) {
      const hb = await db.get(
        `SELECT worker_id, docker_ready, scanners, last_seen,
                (clock_timestamp() - last_seen) <= (? * interval '1 millisecond') AS online
         FROM sa_worker_heartbeats
         ORDER BY last_seen DESC LIMIT 1`,
        [onlineTtlMs]
      );
      const counts = await db.get(
        `SELECT
           COUNT(*) FILTER (WHERE status = 'queued')::int AS queued,
           COUNT(*) FILTER (WHERE status = 'running')::int AS running
         FROM sa_worker_jobs`
      );
      return {
        online: hb?.online === true,
        dockerReady: hb?.online === true && hb?.docker_ready === true,
        scanners: hb?.online === true && Array.isArray(hb?.scanners) ? hb.scanners : [],
        lastSeenAt: hb?.last_seen ? new Date(hb.last_seen).toISOString() : null,
        queuedJobs: Number(counts?.queued ?? 0),
        runningJobs: Number(counts?.running ?? 0),
      };
    },

    async enqueueJob({
      jobId,
      ownerId,
      scannerId,
      fixtureId,
      assessmentId = null,
      idempotencyKey = null,
      inputRef = null,
      inputSha256 = null,
      inputExpiresAt = null,
      maxAttempts = 2,
    }) {
      const expiresIso = new Date(Date.now() + JOB_TTL_MS).toISOString();
      const row = await db.get(
        `INSERT INTO sa_worker_jobs(
           job_id, owner_id, scanner_id, fixture_id, status, attempts, max_attempts, expires_at,
           assessment_id, idempotency_key, input_ref, input_sha256, input_expires_at
         )
         VALUES(?, ?, ?, ?, 'queued', 0, ?, ?::timestamptz, ?, ?, ?, ?, ?::timestamptz)
         ON CONFLICT (owner_id, idempotency_key) WHERE idempotency_key IS NOT NULL
         DO UPDATE SET updated_at = sa_worker_jobs.updated_at
         RETURNING job_id, owner_id, scanner_id, fixture_id, status, attempts, max_attempts, expires_at,
                   assessment_id, idempotency_key, input_ref, input_sha256, input_expires_at,
                   created_at, updated_at`,
        [
          jobId, ownerId, scannerId, fixtureId ?? null, maxAttempts, expiresIso,
          assessmentId, idempotencyKey, inputRef, inputSha256, inputExpiresAt,
        ]
      );
      return mapPgJob(row);
    },

    async claimNextJob() {
      return db.transaction(async (tx) => {
        // Expire overdue queued/running jobs and requeue stale running jobs within bounded max_attempts
        await tx.run(
          `UPDATE sa_worker_jobs
           SET status = 'expired', updated_at = clock_timestamp()
           WHERE status IN ('queued','running') AND expires_at <= clock_timestamp()`
        );
        await tx.run(
          `UPDATE sa_worker_jobs
           SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
               summary = CASE WHEN attempts >= max_attempts THEN 'Exceeded bounded retry attempts' ELSE summary END,
               claimed_at = NULL,
               updated_at = clock_timestamp()
           WHERE status = 'running' AND claimed_at <= clock_timestamp() - (? * interval '1 millisecond')`,
          [CLAIM_TIMEOUT_MS]
        );
        const row = await tx.get(
          `WITH next_job AS (
             SELECT job_id FROM sa_worker_jobs
             WHERE status = 'queued' AND expires_at > clock_timestamp()
             ORDER BY created_at ASC
             FOR UPDATE SKIP LOCKED
             LIMIT 1
           )
           UPDATE sa_worker_jobs j
           SET status = 'running', attempts = j.attempts + 1, claimed_at = clock_timestamp(), updated_at = clock_timestamp()
           FROM next_job
           WHERE j.job_id = next_job.job_id
           RETURNING j.*`
        );
        return row ? mapPgJob(row) : null;
      });
    },

    async completeJob({ jobId, expectedAttempt, status, summary, report }) {
      const hasFence = Number.isInteger(expectedAttempt) && expectedAttempt > 0;
      const row = hasFence
        ? await db.get(
            `UPDATE sa_worker_jobs
             SET status = ?, summary = ?, report_json = ?::jsonb, updated_at = clock_timestamp()
             WHERE job_id = ? AND status = 'running' AND attempts = ?
             RETURNING job_id, status`,
            [status, summary, report ? JSON.stringify(report) : null, jobId, expectedAttempt]
          )
        : await db.get(
            `UPDATE sa_worker_jobs
             SET status = ?, summary = ?, report_json = ?::jsonb, updated_at = clock_timestamp()
             WHERE job_id = ? AND status = 'running'
             RETURNING job_id, status`,
            [status, summary, report ? JSON.stringify(report) : null, jobId]
          );
      return row ? { ok: true, status: row.status } : null;
    },

    async getJobForOwner(jobId, ownerId) {
      const row = await db.get(
        'SELECT * FROM sa_worker_jobs WHERE job_id = ? AND owner_id = ?',
        [jobId, ownerId]
      );
      return row ? mapPgJob(row) : null;
    },

    async listJobsForOwner(ownerId, limit = 20) {
      const rows = await db.all(
        'SELECT * FROM sa_worker_jobs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?',
        [ownerId, Math.min(Math.max(Number(limit) || 20, 1), 50)]
      );
      return rows.map(mapPgJob);
    },
  };
}

function mapPgJob(row) {
  return {
    jobId: row.job_id,
    ownerId: row.owner_id,
    scannerId: row.scanner_id,
    fixtureId: row.fixture_id ?? null,
    status: row.status,
    attempts: Number(row.attempts ?? 0),
    maxAttempts: Number(row.max_attempts ?? 2),
    expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
    assessmentId: row.assessment_id ?? null,
    idempotencyKey: row.idempotency_key ?? null,
    inputRef: row.input_ref ?? null,
    inputSha256: row.input_sha256 ?? null,
    inputExpiresAt: row.input_expires_at ? new Date(row.input_expires_at).toISOString() : null,
    createdAt: row.created_at ? new Date(row.created_at).toISOString() : null,
    updatedAt: row.updated_at ? new Date(row.updated_at).toISOString() : null,
    result: row.summary !== null || row.report_json !== null
      ? { jobId: row.job_id, scannerId: row.scanner_id, status: row.status, summary: row.summary ?? '', report: row.report_json ?? null }
      : null,
  };
}

export function createMemoryWorkerStore({ maxJobs = 100 } = {}) {
  const nonces = new Map();
  const jobs = new Map();
  let lastHeartbeat = null;
  let lastHeartbeatAtMs = 0;

  return {
    async consumeNonce(nonce, ttlMs, nowMs = Date.now()) {
      for (const [k, exp] of nonces) if (exp <= nowMs) nonces.delete(k);
      if (nonces.has(nonce)) return false;
      nonces.set(nonce, nowMs + ttlMs);
      return true;
    },

    async recordHeartbeat(hb, nowMs = Date.now()) {
      lastHeartbeat = hb;
      lastHeartbeatAtMs = nowMs;
    },

    async getLatestStatus(onlineTtlMs = 120_000, nowMs = Date.now()) {
      const online = lastHeartbeat !== null && (nowMs - lastHeartbeatAtMs) <= onlineTtlMs;
      return {
        online,
        dockerReady: online ? lastHeartbeat.dockerReady : false,
        scanners: online ? [...lastHeartbeat.scanners] : [],
        lastSeenAt: lastHeartbeat ? lastHeartbeat.timestamp : null,
        queuedJobs: [...jobs.values()].filter((j) => j.status === 'queued').length,
        runningJobs: [...jobs.values()].filter((j) => j.status === 'running').length,
      };
    },

    async enqueueJob({
      jobId,
      ownerId,
      scannerId,
      fixtureId,
      assessmentId = null,
      idempotencyKey = null,
      inputRef = null,
      inputSha256 = null,
      inputExpiresAt = null,
      maxAttempts = 2,
      nowMs = Date.now(),
    }) {
      if (idempotencyKey) {
        for (const existing of jobs.values()) {
          if (existing.ownerId === ownerId && existing.idempotencyKey === idempotencyKey) {
            return { ...existing };
          }
        }
      }
      if (jobs.size >= maxJobs) jobs.delete(jobs.keys().next().value);
      const record = {
        jobId,
        ownerId,
        scannerId,
        fixtureId: fixtureId ?? null,
        assessmentId,
        idempotencyKey,
        inputRef,
        inputSha256,
        inputExpiresAt,
        status: 'queued',
        attempts: 0,
        maxAttempts,
        expiresAt: new Date(nowMs + JOB_TTL_MS).toISOString(),
        claimedAtMs: null,
        createdAt: new Date(nowMs).toISOString(),
        updatedAt: new Date(nowMs).toISOString(),
        result: null,
      };
      jobs.set(jobId, record);
      return { ...record };
    },

    async claimNextJob(nowMs = Date.now()) {
      for (const job of jobs.values()) {
        if ((job.status === 'queued' || job.status === 'running') && Date.parse(job.expiresAt) <= nowMs) {
          job.status = 'expired';
          job.updatedAt = new Date(nowMs).toISOString();
          continue;
        }
        if (job.status === 'running' && job.claimedAtMs !== null && (nowMs - job.claimedAtMs) >= CLAIM_TIMEOUT_MS) {
          if (job.attempts >= job.maxAttempts) {
            job.status = 'failed';
            job.result = { jobId: job.jobId, scannerId: job.scannerId, status: 'failed', summary: 'Exceeded bounded retry attempts', report: null };
          } else {
            job.status = 'queued';
            job.claimedAtMs = null;
          }
          job.updatedAt = new Date(nowMs).toISOString();
        }
      }
      for (const job of jobs.values()) {
        if (job.status === 'queued' && Date.parse(job.expiresAt) > nowMs) {
          job.status = 'running';
          job.attempts += 1;
          job.claimedAtMs = nowMs;
          job.updatedAt = new Date(nowMs).toISOString();
          return { ...job };
        }
      }
      return null;
    },

    async completeJob({ jobId, expectedAttempt, status, summary, report, nowMs = Date.now() }) {
      const job = jobs.get(jobId);
      if (!job || job.status !== 'running') return null;
      if (Number.isInteger(expectedAttempt) && expectedAttempt > 0 && job.attempts !== expectedAttempt) return null;
      job.status = status;
      job.updatedAt = new Date(nowMs).toISOString();
      job.result = { jobId, scannerId: job.scannerId, status, summary, report };
      return { ok: true, status: job.status };
    },

    async getJobForOwner(jobId, ownerId) {
      const job = jobs.get(jobId);
      if (!job || job.ownerId !== ownerId) return null;
      return { ...job };
    },

    async listJobsForOwner(ownerId, limit = 20) {
      return [...jobs.values()]
        .filter((j) => j.ownerId === ownerId)
        .reverse()
        .slice(0, Math.min(Math.max(Number(limit) || 20, 1), 50))
        .map((j) => ({ ...j }));
    },
  };
}
