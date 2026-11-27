// ============================================================
// SentinelAudit — Modular Scanner Registry
// ============================================================

import type { ScannerAdapter, ScannerAvailability, ProjectInspection } from '@sentinelaudit/contracts';
import { GitleaksAdapter } from './adapters/gitleaks-adapter.js';

export class ScannerRegistry {
  private adapters = new Map<string, ScannerAdapter>();

  public register(adapter: ScannerAdapter): void {
    this.adapters.set(adapter.id, adapter);
  }

  public get(id: string): ScannerAdapter | undefined {
    return this.adapters.get(id);
  }

  public getAll(): ScannerAdapter[] {
    return Array.from(this.adapters.values());
  }

  /**
   * Returns all scanner adapters applicable to the given project inspection.
   */
  public getApplicable(inspection: ProjectInspection): ScannerAdapter[] {
    return this.getAll().filter((adapter) => adapter.isApplicable(inspection));
  }

  /**
   * Probes host availability across all registered scanners.
   */
  public async probeAll(): Promise<Record<string, ScannerAvailability>> {
    const results: Record<string, ScannerAvailability> = {};
    for (const adapter of this.adapters.values()) {
      try {
        results[adapter.id] = await adapter.checkAvailability();
      } catch (err: unknown) {
        results[adapter.id] = {
          available: false,
          networkRequired: false,
          offlineSupported: true,
          missingReason: err instanceof Error ? err.message : String(err),
        };
      }
    }
    return results;
  }
}

// Global registry singleton
export const scannerRegistry = new ScannerRegistry();
scannerRegistry.register(new GitleaksAdapter());
