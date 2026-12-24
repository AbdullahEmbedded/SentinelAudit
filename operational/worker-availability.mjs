// worker-availability.mjs — Server-derived Docker worker availability evaluator.
// Replaces hardcoded `dockerWorkerOnline: false` with trustworthy heartbeat/capacity checks.
// Never trusts browser input. Never falsely marks fixture-only scanners as custom-input qualified.

export const DEFAULT_HEARTBEAT_TTL_MS = 120_000;
export const DEFAULT_MAX_CONCURRENT_JOBS = 1;

/**
 * Evaluates trustworthy server-derived worker readiness for a specific optional Docker scanner.
 * States: online_ready | offline | stale_heartbeat | docker_unavailable | scanner_unavailable | busy | unqualified | restricted
 */
export function evaluateScannerWorkerState({
  status = null,
  scannerId,
  isOwner = false,
  customInputQualified = false,
  nowMs = Date.now(),
  heartbeatTtlMs = DEFAULT_HEARTBEAT_TTL_MS,
  maxConcurrentJobs = DEFAULT_MAX_CONCURRENT_JOBS,
} = {}) {
  if (isOwner !== true) {
    return { state: 'restricted', ready: false, reason: 'Owner authorization is required for optional scanner execution.' };
  }
  if (!status || typeof status !== 'object' || !status.lastSeenAt) {
    return { state: 'offline', ready: false, reason: 'Optional scanner worker is offline. The assessment will continue using applicable native scanners.' };
  }
  const seenMs = new Date(status.lastSeenAt).getTime();
  if (Number.isNaN(seenMs) || (nowMs - seenMs) > heartbeatTtlMs) {
    return { state: 'stale_heartbeat', ready: false, reason: 'Optional scanner worker heartbeat has expired. Continuing with native scanners.' };
  }
  if (status.online !== true) {
    return { state: 'offline', ready: false, reason: 'Optional scanner worker is offline. The assessment will continue using applicable native scanners.' };
  }
  if (status.dockerReady !== true) {
    return { state: 'docker_unavailable', ready: false, reason: 'Docker Engine is unavailable on the worker host. Continuing with native scanners.' };
  }
  const scanners = Array.isArray(status.scanners) ? status.scanners : [];
  if (!scanners.includes(scannerId)) {
    return { state: 'scanner_unavailable', ready: false, reason: `Optional scanner "${scannerId}" is not currently reported ready by the worker.` };
  }
  const running = Number(status.runningJobs || 0);
  if (running >= maxConcurrentJobs) {
    return { state: 'busy', ready: false, reason: 'Optional scanner worker is currently busy with another scan. Continuing with native scanners.' };
  }
  if (customInputQualified !== true) {
    return {
      state: 'unqualified',
      ready: false,
      reason: 'Optional scanner is online for approved fixtures only; custom-input scanning is awaiting separate qualification and authorization.',
    };
  }
  return { state: 'online_ready', ready: true, reason: 'Optional scanner worker is online, ready, and qualified.' };
}

export async function resolveServerWorkerStatus(getWorkerStatus) {
  if (typeof getWorkerStatus !== 'function') return null;
  try {
    const st = await getWorkerStatus();
    return st && typeof st === 'object' ? st : null;
  } catch {
    return null;
  }
}
