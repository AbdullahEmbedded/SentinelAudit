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
import * as isolationRunner from './isolation/isolation-runner.js';
import type {
  AppContainerExecutionRequest,
  AppContainerExecutionResult,
  IsolatedProcessOptions,
  IsolatedProcessResult,
} from './isolation/isolation-runner.js';
import { FindingNormalizer } from './normalizer.js';

export abstract class BaseScannerAdapter implements ScannerAdapter {
  public abstract readonly id: string;
  public abstract readonly name: string;
  public abstract readonly category: ScannerCategory;
  public abstract readonly version: string;

  /**
   * All scanner adapters require Windows regular AppContainer isolation by default.
   * Only explicitly annotated test mocks may opt out (`requireAppContainer = false`).
   */
  protected readonly requireAppContainer: boolean = true;

  public abstract checkAvailability(): Promise<ScannerAvailability>;
  public abstract isApplicable(inspection: ProjectInspection): boolean;

  /**
   * Executes a trusted scanner binary inside a zero-capability Windows regular AppContainer.
   * Never falls back to Job-Object-only or unconstrained host execution.
   */
  protected async executeInAppContainer(
    request: AppContainerExecutionRequest
  ): Promise<AppContainerExecutionResult> {
    return isolationRunner.executeAppContainerScanner({
      ...request,
      requireAppContainer: true,
      networkAllowed: false,
    });
  }

  /**
   * Executes a process under Windows Job Object isolation ONLY when AppContainer is not required.
   * Refuses execution fail-closed when requireAppContainer is true.
   */
  protected async executeCommand(options: IsolatedProcessOptions): Promise<IsolatedProcessResult> {
    if (this.requireAppContainer) {
      throw new Error(
        `SCANNER_ISOLATION_UNAVAILABLE: Scanner '${this.id}' requires Windows AppContainer isolation; Job-Object-only execution is prohibited.`
      );
    }
    return isolationRunner.executeIsolatedProcess(options);
  }

  /**
   * Optional hook for AppContainer-required subclasses using BaseScannerAdapter.scan().
   */
  protected async buildAppContainerRequest?(
    context: ScannerExecutionContext
  ): Promise<AppContainerExecutionRequest | null>;

  /**
   * Executes the scanner under isolated Windows AppContainer or Job Object boundaries.
   * Never falls back to unconstrained host execution, and never falls back to Job Object
   * when requireAppContainer is true.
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

      if (this.requireAppContainer) {
        if (typeof this.buildAppContainerRequest !== 'function') {
          throw new Error(
            `SCANNER_ISOLATION_UNAVAILABLE: Scanner '${this.id}' requires Windows AppContainer isolation and cannot fall back to Job-Object-only execution.`
          );
        }

        const acReq = await this.buildAppContainerRequest(context);
        if (!acReq) {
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

        const acRes = await this.executeInAppContainer(acReq);
        const elapsed = Date.now() - startTime;

        if (acRes.status === 'timed_out') {
          if (
            acRes.activeProcsAtCollect !== 0 ||
            acRes.cleanupScratchOk !== true ||
            acRes.cleanupRunRootOk !== true ||
            acRes.cleanupProfileOk !== true
          ) {
            return {
              scannerId: this.id,
              status: 'failed',
              executionTimeMs: elapsed,
              rawFindingsCount: 0,
              findings: [],
              networkUsed: false,
              errorMessage: 'AppContainer cleanup invariant not satisfied after timeout.',
            };
          }
          return {
            scannerId: this.id,
            status: 'timed_out',
            executionTimeMs: elapsed,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
            errorMessage:
              FindingNormalizer.sanitizeErrorMessage(
                `Scanner execution timed out after ${context.timeoutMs}ms. ${acRes.stderr ? 'Details: ' + acRes.stderr : ''}`
              ) || `Scanner execution timed out after ${context.timeoutMs}ms.`,
          };
        }

        if (acRes.status === 'cleanup_failed') {
          const cleanErr =
            FindingNormalizer.sanitizeErrorMessage(acRes.errorDetail || acRes.stderr || acRes.stdout) ||
            'AppContainer cleanup failed.';
          return {
            scannerId: this.id,
            status: 'failed',
            executionTimeMs: elapsed,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
            errorMessage: cleanErr,
          };
        }

        if (acRes.status !== 'completed') {
          const errText =
            FindingNormalizer.sanitizeErrorMessage(
              acRes.errorDetail || acRes.stderr || acRes.stdout
            ) || `AppContainer scanner execution failed (status=${acRes.status}).`;
          return {
            scannerId: this.id,
            status: 'failed',
            executionTimeMs: elapsed,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
            errorMessage: errText,
          };
        }

        const expectReport = Boolean(acReq.reportFileName);
        if (
          acRes.scannerId !== this.id ||
          acRes.scannerId !== acReq.scannerId ||
          acRes.isolationMode !== 'regular_appcontainer' ||
          acRes.exitCode !== 0 ||
          acRes.tokenVerified !== true ||
          acRes.zeroCapabilities !== true ||
          acRes.stageDaclVerified !== true ||
          acRes.stagedToolsVerified !== true ||
          acRes.outputTruncated !== false ||
          acRes.activeProcsAtCollect !== 0 ||
          acRes.reportHandleValidated !== expectReport ||
          acRes.cleanupScratchOk !== true ||
          acRes.cleanupRunRootOk !== true ||
          acRes.cleanupProfileOk !== true
        ) {
          return {
            scannerId: this.id,
            status: 'failed',
            executionTimeMs: elapsed,
            rawFindingsCount: 0,
            findings: [],
            networkUsed: false,
            errorMessage:
              'AppContainer security, output-bound, or cleanup invariant not satisfied.',
          };
        }

        const payload = acReq.reportFileName ? acRes.reportText : acRes.stdout;
        const parsedFindings = await this.parseOutput(
          context,
          payload,
          acRes.stderr,
          acRes.exitCode
        );

        return {
          scannerId: this.id,
          status: 'completed',
          executionTimeMs: elapsed,
          rawFindingsCount: parsedFindings.length,
          findings: parsedFindings,
          networkUsed: false,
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

      // 3. Execute isolated process (only permitted when requireAppContainer === false)
      const res: IsolatedProcessResult = await this.executeCommand({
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
