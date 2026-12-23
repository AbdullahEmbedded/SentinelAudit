// local-worker-daemon.mjs — Outbound-only local polling worker for SentinelAudit Docker scanners.
// Zero inbound ports opened on the owner's computer. Authenticates all outbound POSTs with
// HMAC-SHA256 + timestamp + random nonce via worker-protocol.mjs.
import { signWorkerMessage } from './worker-protocol.mjs';
import { runDockerScanner } from './docker-scanner-runner.mjs';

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
    if (!res.ok) throw new Error(`Worker POST ${route} failed: ${res.status}`);
    return res.json();
  };

  // 1. Heartbeat
  await postSigned('/api/worker/heartbeat', {
    workerId,
    dockerReady: readyScanners.length > 0,
    scanners: readyScanners,
  });

  // 2. Claim next queued job
  const { job } = await postSigned('/api/worker/jobs/next', {});
  if (!job) return { processed: false };

  // 3. Execute strictly inside digest-pinned isolated Docker container
  try {
    const fixtureKey = job.fixtureId || 'default';
    const imageRef = Object.hasOwn(imageDigests, job.scannerId) ? imageDigests[job.scannerId] : null;
    const sourceDir = Object.hasOwn(fixtureDirs, fixtureKey) ? fixtureDirs[fixtureKey] : null;
    if (!imageRef || !sourceDir) throw new Error('Missing approved digest or fixture directory');
    const report = await runDockerScanner({
      scannerId: job.scannerId,
      imageRef,
      sourceDir,
      env,
      isOwner: true,
      dockerBin,
      ...(execFn ? { execFn } : {}),
    });
    await postSigned(`/api/worker/jobs/${job.jobId}/result`, {
      status: 'completed',
      attempt: job.attempts,
      scannerId: job.scannerId,
      summary: `${job.scannerId} completed (${report.summary.total} finding(s))`,
      report,
    });
    return { processed: true, jobId: job.jobId, status: 'completed' };
  } catch (err) {
    await postSigned(`/api/worker/jobs/${job.jobId}/result`, {
      status: 'failed',
      attempt: job.attempts,
      scannerId: job.scannerId,
      summary: String(err?.message || 'Scanner execution failed').slice(0, 300),
      report: null,
    });
    return { processed: true, jobId: job.jobId, status: 'failed' };
  }
}
