// ============================================================
// SentinelAudit — Scanner Executor Factory
// ============================================================

import process from 'node:process';
import { config } from '../../../config/index.js';
import type { IScannerExecutor } from './executor-interface.js';
import { WindowsJobObjectExecutor } from './windows-executor.js';
import { LinuxSandboxExecutor } from './linux-sandbox-executor.js';

let executorInstance: IScannerExecutor | null = null;

export function getScannerExecutor(): IScannerExecutor {
  if (executorInstance) {
    return executorInstance;
  }

  const requested = config.scanners.executorType;

  if (requested === 'windows') {
    executorInstance = new WindowsJobObjectExecutor();
  } else if (requested === 'linux_sandbox') {
    executorInstance = new LinuxSandboxExecutor();
  } else {
    // Auto-detect based on runtime platform
    if (process.platform === 'win32') {
      executorInstance = new WindowsJobObjectExecutor();
    } else {
      executorInstance = new LinuxSandboxExecutor();
    }
  }

  return executorInstance;
}

export function setScannerExecutorForTesting(executor: IScannerExecutor | null): void {
  executorInstance = executor;
}

export * from './executor-interface.js';
export * from './windows-executor.js';
export * from './linux-sandbox-executor.js';
