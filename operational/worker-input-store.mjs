// worker-input-store.mjs — Durable Neon PG18 & Memory stores for AES-256-GCM encrypted custom inputs.
// Enforces per-owner pending count (<= 5), aggregate encrypted storage cap (<= 20 MiB),
// opportunistic expiry cleanup (works even when local Docker worker is offline),
// strict owner + job binding, and immediate deletion after worker lifecycle completion.
export const INPUT_STORE_LIMITS = Object.freeze({
  maxPendingPerOwner: 5,
  maxAggregateBytes: 20 * 1024 * 1024, // 20 MiB well within Neon Free Tier (500 MB)
});

export function createMemoryInputStore({ nowFn = () => Date.now() } = {}) {
  const rows = new Map(); // inputRef -> record

  const purgeExpired = () => {
    const now = nowFn();
    let purged = 0;
    for (const [ref, r] of rows) {
      if (new Date(r.expiresAt).getTime() <= now) {
        rows.delete(ref);
        purged += 1;
      }
    }
    return purged;
  };

  return {
    async purgeExpiredInputs() {
      return purgeExpired();
    },
    async storeEncryptedInput(rec) {
      purgeExpired();
      let ownerCount = 0;
      let totalBytes = 0;
      for (const r of rows.values()) {
        if (r.ownerId === rec.ownerId) ownerCount += 1;
        totalBytes += r.ciphertext.length;
      }
      if (ownerCount >= INPUT_STORE_LIMITS.maxPendingPerOwner) {
        const e = new Error('Per-owner pending encrypted input limit reached');
        e.statusCode = 429;
        throw e;
      }
      if (totalBytes + rec.ciphertext.length > INPUT_STORE_LIMITS.maxAggregateBytes) {
        const e = new Error('Aggregate encrypted input storage quota reached');
        e.statusCode = 507;
        throw e;
      }
      rows.set(rec.inputRef, { ...rec, retrievedAt: null });
      return { inputRef: rec.inputRef, expiresAt: rec.expiresAt };
    },
    async getEncryptedInputForJob({ inputRef, jobId, ownerId }) {
      purgeExpired();
      const rec = rows.get(inputRef);
      if (!rec || rec.jobId !== jobId || rec.ownerId !== ownerId) return null;
      rec.retrievedAt = new Date(nowFn()).toISOString();
      return { ...rec };
    },
    async deleteEncryptedInput({ inputRef, jobId }) {
      const rec = rows.get(inputRef);
      if (!rec || rec.jobId !== jobId) return false;
      rows.delete(inputRef);
      return true;
    },
  };
}

export function createPostgresInputStore(db) {
  return {
    async purgeExpiredInputs() {
      const res = await db.query('DELETE FROM public.sa_worker_inputs WHERE expires_at <= clock_timestamp()');
      return res.rowCount || 0;
    },
    async storeEncryptedInput(rec) {
      // Transactional advisory lock prevents concurrent uploads from racing past per-owner/aggregate caps.
      await db.query('BEGIN');
      try {
        await db.query('SELECT pg_advisory_xact_lock(7249103)');
        await db.query('DELETE FROM public.sa_worker_inputs WHERE expires_at <= clock_timestamp()');
        const { rows: stats } = await db.query(
          `SELECT COUNT(*) FILTER (WHERE owner_id = $1)::int AS owner_count,
                  COALESCE(SUM(octet_length(ciphertext)), 0)::bigint AS total_bytes
           FROM public.sa_worker_inputs`,
          [rec.ownerId]
        );
        if ((stats[0]?.owner_count || 0) >= INPUT_STORE_LIMITS.maxPendingPerOwner) {
          const e = new Error('Per-owner pending encrypted input limit reached');
          e.statusCode = 429;
          throw e;
        }
        if (Number(stats[0]?.total_bytes || 0) + rec.ciphertext.length > INPUT_STORE_LIMITS.maxAggregateBytes) {
          const e = new Error('Aggregate encrypted input storage quota reached');
          e.statusCode = 507;
          throw e;
        }
        await db.query(
          `INSERT INTO public.sa_worker_inputs
             (input_ref, owner_id, job_id, input_sha256, ciphertext, iv, auth_tag, byte_len, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
          [rec.inputRef, rec.ownerId, rec.jobId, rec.inputSha256, rec.ciphertext, rec.iv, rec.authTag, rec.byteLen, rec.expiresAt]
        );
        await db.query('COMMIT');
        return { inputRef: rec.inputRef, expiresAt: rec.expiresAt };
      } catch (err) {
        try { await db.query('ROLLBACK'); } catch { /* ignore */ }
        throw err;
      }
    },
    async getEncryptedInputForJob({ inputRef, jobId, ownerId }) {
      await db.query('DELETE FROM public.sa_worker_inputs WHERE expires_at <= clock_timestamp()');
      const { rows } = await db.query(
        `UPDATE public.sa_worker_inputs
         SET retrieved_at = clock_timestamp()
         WHERE input_ref = $1 AND job_id = $2 AND owner_id = $3 AND expires_at > clock_timestamp()
         RETURNING input_ref, owner_id, job_id, input_sha256, ciphertext, iv, auth_tag, byte_len, expires_at, retrieved_at`,
        [inputRef, jobId, ownerId]
      );
      if (!rows.length) return null;
      const r = rows[0];
      return {
        inputRef: r.input_ref,
        ownerId: r.owner_id,
        jobId: r.job_id,
        inputSha256: r.input_sha256,
        ciphertext: r.ciphertext,
        iv: r.iv,
        authTag: r.auth_tag,
        byteLen: r.byte_len,
        expiresAt: new Date(r.expires_at).toISOString(),
        retrievedAt: r.retrieved_at ? new Date(r.retrieved_at).toISOString() : null,
      };
    },
    async deleteEncryptedInput({ inputRef, jobId }) {
      const res = await db.query(
        'DELETE FROM public.sa_worker_inputs WHERE input_ref = $1 AND job_id = $2',
        [inputRef, jobId]
      );
      return (res.rowCount || 0) > 0;
    },
  };
}
