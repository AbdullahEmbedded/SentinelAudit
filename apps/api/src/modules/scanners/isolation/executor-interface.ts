// ============================================================
// SentinelAudit — Scanner Executor Interface
// Common abstraction across local Windows and cloud Linux sandbox environments
// ============================================================

export interface IsolatedProcessOptions {
  command: string;
  args: string[];
  cwd: string;
  scratchDir: string;
  timeoutMs?: number;
  memoryLimitMb?: number;
  cpuPercentLimit?: number;
  networkAllowed?: boolean;
}

export interface IsolatedProcessResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  isolationApplied: string;
}

export interface IsolationHealth {
  supported: boolean;
  environment: 'local_windows' | 'cloud_linux' | 'simulated';
  isolationType: string;
  details: string;
}

export interface IScannerExecutor {
  readonly environment: 'local_windows' | 'cloud_linux' | 'simulated';

  /** Execute a scanner binary inside the isolated environment */
  execute(options: IsolatedProcessOptions): Promise<IsolatedProcessResult>;

  /** Check if the isolation mechanism is verified and operational on the current host */
  checkIsolationHealth(): Promise<IsolationHealth>;
}
