// ============================================================
// SentinelAudit — Abstract Base Scanner Adapter
// ============================================================

import path from 'node:path';
import type {
  ScannerAdapter,
  ScannerCategory,
  ScannerAvailability,
  ScannerExecutionContext,
  ScannerExecutionResult,
  ProjectInspection,
  NormalizedFinding,
} from '@sentinelaudit/contracts';
import { executeIsolatedProcess, type IsolatedProcessResult } from './isolation/isolation-runner.js';
import { FindingNormalizer } from './normalizer.js';

export abstract class BaseScannerAdapter implements ScannerAdapter {
  public abstract readonly id: string;
  public abstract readonly name: string;
  public abstract readonly category: ScannerCategory;
  public abstract readonly version: string;

  public abstract checkAvailability(): Promise<ScannerAvailability>;
  public abstract isApplicable(inspection: ProjectInspection): boolean;

  /**
   * Executes the scanner under Windows Job Object isolation.
   * Never falls back to unconstrained host execution.
   */
  public async scan(context: ScannerExecutionContext): Promise<ScannerExecutionResult> {
    const startTime = Date.now();

    try {
      // 1. Check availability
      const avail = await this.checkAvailability();
      if (!avail.available) {
        return {
          scannerId: this.id,
          status: 'skipped',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: avail.missingReason || `Scanner ${this.name} is not available on host.`,
        };
      }

      // 2. Prepare command and arguments
      const commandSpec = await this.buildCommand(context);
      if (!commandSpec) {
        return {
          scannerId: this.id,
          status: 'skipped',
          executionTimeMs: 0,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: false,
          errorMessage: 'Scanner decided to skip execution for this project.',
        };
      }

      // 3. Execute isolated process
      const res: IsolatedProcessResult = await executeIsolatedProcess({
        command: commandSpec.command,
        args: commandSpec.args,
        cwd: context.workspacePath,
        scratchDir: context.scratchPath,
        timeoutMs: context.timeoutMs,
        networkAllowed: context.networkAllowed,
      });

      const elapsed = Date.now() - startTime;

      if (res.timedOut) {
        return {
          scannerId: this.id,
          status: 'timed_out',
          executionTimeMs: elapsed,
          rawFindingsCount: 0,
          findings: [],
          networkUsed: context.networkAllowed,
          errorMessage: FindingNormalizer.sanitizeErrorMessage(
            `Scanner execution timed out after ${context.timeoutMs}ms. ${res.stderr ? 'Details: ' + res.stderr : ''}`
          ) || `Scanner execution timed out after ${context.timeoutMs}ms.`,
        };
      }

      // 4. Parse raw output
      const parsedFindings = await this.parseOutput(context, res.stdout, res.stderr, res.exitCode);

      return {
        scannerId: this.id,
        status: 'completed',
        executionTimeMs: elapsed,
        rawFindingsCount: parsedFindings.length,
        findings: parsedFindings,
        networkUsed: context.networkAllowed,
      };
    } catch (err: unknown) {
      const elapsed = Date.now() - startTime;
      const rawMsg = err instanceof Error ? err.message : String(err);
      const sanitizedMsg = FindingNormalizer.sanitizeErrorMessage(rawMsg) || 'Scanner execution failed';

      return {
        scannerId: this.id,
        status: 'failed',
        executionTimeMs: elapsed,
        rawFindingsCount: 0,
        findings: [],
        networkUsed: false,
        errorMessage: sanitizedMsg,
      };
    }
  }

  /**
   * Constructs the executable command and arguments for this scanner.
   * Returning null skips the scan safely.
   */
  protected abstract buildCommand(
    context: ScannerExecutionContext
  ): Promise<{ command: string; args: string[] } | null>;

  /**
   * Parses the raw stdout/stderr from the scanner into NormalizedFinding records.
   */
  protected abstract parseOutput(
    context: ScannerExecutionContext,
    stdout: string,
    stderr: string,
    exitCode: number
  ): Promise<NormalizedFinding[]>;
}
