// ============================================================
// SentinelAudit — Windows Job Object Scanner Executor
// ============================================================

import process from 'node:process';
import type {
  IScannerExecutor,
  IsolatedProcessOptions,
  IsolatedProcessResult,
  IsolationHealth,
} from './executor-interface.js';
import { executeIsolatedProcess, ensureIsolationLauncher } from './isolation-runner.js';

export class WindowsJobObjectExecutor implements IScannerExecutor {
  public readonly environment = 'local_windows' as const;

  public async execute(options: IsolatedProcessOptions): Promise<IsolatedProcessResult> {
    if (process.platform !== 'win32') {
      throw new Error(
        'SCANNER_ISOLATION_UNAVAILABLE: WindowsJobObjectExecutor requires a Windows host (win32).'
      );
    }
    return executeIsolatedProcess(options);
  }

  public async checkIsolationHealth(): Promise<IsolationHealth> {
    if (process.platform !== 'win32') {
      return {
        supported: false,
        environment: 'local_windows',
        isolationType: 'windows_job_object',
        details: `Host platform is ${process.platform}, but Windows Job Objects require win32.`,
      };
    }

    try {
      const launcherPath = ensureIsolationLauncher();
      return {
        supported: true,
        environment: 'local_windows',
        isolationType: 'windows_job_object_process_restricted',
        details: `Verified native launcher active at ${launcherPath}`,
      };
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        supported: false,
        environment: 'local_windows',
        isolationType: 'windows_job_object',
        details: `Isolation launcher failed verification: ${msg}`,
      };
    }
  }
}
