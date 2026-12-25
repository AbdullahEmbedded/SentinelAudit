// local-worker-daemon.mjs — Outbound-only local polling worker for SentinelAudit Docker scanners.
// Features: separated heartbeat vs job-poll intervals, Retry-After + exponential backoff + jitter,
// bounded retries on result submission (never drops completed scan results on transient drops).
import { signWorkerMessage } from './worker-protocol.mjs';
import { runDockerScanner } from './docker-scanner-runner.mjs';
import { resolveRelayKey, decryptInputBundle } from './encrypted-input-relay.mjs';
import { stageCustomInputFiles } from './custom-input-staging.mjs';

export function parseRetryAfterMs(headerValue, defaultMs = 0) {
  if (!headerValue) return defaultMs;
  const secs = Number(headerValue);
  if (Number.isFinite(secs) && secs >= 0) return Math.min(Math.round(secs * 1000), 120_000);
  const dateMs = Date.parse(String(headerValue));
  if (!Number.isNaN(dateMs)) return Math.min(Math.max(dateMs - Date.now(), 0), 120_000);
  return defaultMs;
}

export async function runWorkerTick({
  apiBaseUrl,
  workerKey,
  workerId = 'local-docker-01',
  imageDigests = {},
  fixtureDirs = {},
  dockerBin = 'docker',
  env = process.env,
  fetchFn = fetch,
  execFn,
  sendHeartbeat = true,
  resultRetryDelaysMs = [2000, 5000, 10000],
}) {
  const readyScanners = Object.keys(imageDigests).filter((id) => Boolean(imageDigests[id]));
  const postSigned = async (route, payload) => {
    const bodyString = JSON.stringify(payload);
    const headers = {
      'content-type': 'application/json',
      origin: new URL(apiBaseUrl).origin,
      ...signWorkerMessage({ workerKey, method: 'POST', path: route, bodyString }),
    };
    const res = await fetchFn(`${apiBaseUrl}${route}`, { method: 'POST', headers, body: bodyString });
    if (!res.ok) {
      const err = new Error(`Worker POST ${route} failed: ${res.status}`);
      err.status = res.status;
      err.retryAfterMs = parseRetryAfterMs(res.headers?.get?.('retry-after'), 0);
      throw err;
    }
    return res.json();
  };

  const postResultWithRetry = async (route, payload) => {
    let lastErr = null;
    for (let attempt = 0; attempt <= resultRetryDelaysMs.length; attempt++) {
      try {
        return await postSigned(route, payload);
      } catch (err) {
        lastErr = err;
        if (err?.status === 409 || err?.status === 400 || err?.status === 404) throw err;
        if (attempt < resultRetryDelaysMs.length) {
          const waitMs = Math.max(err?.retryAfterMs || 0, resultRetryDelaysMs[attempt]);
          await new Promise((r) => setTimeout(r, waitMs));
        }
      }
    }
    throw lastErr;
  };

  // 1. Heartbeat (scheduled independently from job polling to stay well under rate limits)
  if (sendHeartbeat) {
    await postSigned('/api/worker/heartbeat', {
      workerId,
      dockerReady: readyScanners.length > 0,
      scanners: readyScanners,
    });
  }

  // 2. Claim next queued job
  const { job } = await postSigned('/api/worker/jobs/next', {});
  if (!job) return { processed: false };

  // 3. Execute strictly inside digest-pinned isolated Docker container
  // Supports both approved fixture jobs AND encrypted custom-input relay jobs (job.inputRef).
  let staged = null;
  const inputRoute = `/api/worker/jobs/${job.jobId}/input`;
  const deleteEncryptedInputBestEffort = async () => {
    if (!job.inputRef) return;
    try {
      const delHeaders = {
        origin: new URL(apiBaseUrl).origin,
        ...signWorkerMessage({ workerKey, method: 'DELETE', path: inputRoute, bodyString: '' }),
      };
      await fetchFn(`${apiBaseUrl}${inputRoute}?inputRef=${encodeURIComponent(job.inputRef)}`, { method: 'DELETE', headers: delHeaders });
    } catch { /* expiry sweep in DB removes any stragglers */ }
  };

  try {
    const imageRef = Object.hasOwn(imageDigests, job.scannerId) ? imageDigests[job.scannerId] : null;
    if (!imageRef) throw new Error('Missing approved scanner image digest');

    let sourceDir = null;
    if (job.inputRef) {
      const relayKey = resolveRelayKey(env);
      const getHeaders = {
        origin: new URL(apiBaseUrl).origin,
        ...signWorkerMessage({ workerKey, method: 'GET', path: inputRoute, bodyString: '' }),
      };
      const qs = `?inputRef=${encodeURIComponent(job.inputRef)}&ownerId=${encodeURIComponent(job.ownerId || '')}`;
      const res = await fetchFn(`${apiBaseUrl}${inputRoute}${qs}`, { method: 'GET', headers: getHeaders });
      if (!res.ok) throw new Error(`Encrypted input retrieval failed: ${res.status}`);
      const envPayload = await res.json();
      const files = decryptInputBundle({
        record: {
          inputRef: envPayload.inputRef,
          ownerId: envPayload.ownerId,
          inputSha256: envPayload.inputSha256,
          ciphertext: Buffer.from(envPayload.ciphertextB64, 'base64'),
          iv: Buffer.from(envPayload.ivB64, 'base64'),
          authTag: Buffer.from(envPayload.authTagB64, 'base64'),
          expiresAt: envPayload.expiresAt,
        },
        ownerId: job.ownerId,
        inputRef: job.inputRef,
        expectedSha256: job.inputSha256,
        key: relayKey,
      });
      staged = await stageCustomInputFiles(files);
      sourceDir = staged.stagingDir;
    } else {
      const baseFixtureKey = job.fixtureId || 'default';
      const scannerFixtureKey = `${job.scannerId}:${baseFixtureKey}`;
      sourceDir = Object.hasOwn(fixtureDirs, scannerFixtureKey)
        ? fixtureDirs[scannerFixtureKey]
        : Object.hasOwn(fixtureDirs, baseFixtureKey)
        ? fixtureDirs[baseFixtureKey]
        : null;
      if (!sourceDir) throw new Error('Missing approved fixture directory');
    }

    const report = await runDockerScanner({
      scannerId: job.scannerId,
      imageRef,
      sourceDir,
      env,
      isOwner: true,
      dockerBin,
      ...(execFn ? { execFn } : {}),
    });
    await postResultWithRetry(`/api/worker/jobs/${job.jobId}/result`, {
      status: 'completed',
      attempt: job.attempts,
      scannerId: job.scannerId,
      summary: `${job.scannerId} completed (${report.summary.total} finding(s))`,
      report,
    });
    return { processed: true, jobId: job.jobId, status: 'completed' };
  } catch (err) {
    await postResultWithRetry(`/api/worker/jobs/${job.jobId}/result`, {
      status: 'failed',
      attempt: job.attempts,
      scannerId: job.scannerId,
      summary: String(err?.message || 'Scanner execution failed').slice(0, 300),
      report: null,
    });
    return { processed: true, jobId: job.jobId, status: 'failed' };
  } finally {
    if (staged) {
      try { await staged.cleanup(); } catch { /* startup sweep handles any leftover */ }
    }
    await deleteEncryptedInputBestEffort();
  }
}
