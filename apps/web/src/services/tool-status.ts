// tool-status.ts — Pure helper mapping Security Tools cards to server-verified capability state.
import type { CapabilityMap } from '../services/operational-api';

export type OperationalTabId =
  | 'static_dockerfile'
  | 'static_deps'
  | 'static_openapi'
  | 'static_config'
  | 'import_reports'
  | 'live_http_tls';

export type ToolStatusKind =
  | 'available'
  | 'disabled_by_policy'
  | 'qualification_pending'
  | 'import_only'
  | 'suspended';

export type ResolvedToolStatus = {
  kind: ToolStatusKind;
  label: string;
  selectable: boolean;
};

export function resolveToolStatus(opts: {
  name: string;
  capId?: OperationalTabId;
  importFormat?: boolean;
  suspended?: boolean;
  caps: CapabilityMap | null;
  capsLoaded: boolean;
  hosted: boolean;
}): ResolvedToolStatus {
  const { capId, importFormat, suspended, caps, capsLoaded, hosted } = opts;

  if (suspended) {
    return { kind: 'suspended', label: 'Suspended · Not operational', selectable: false };
  }

  // Direct operational capability backed by server registry
  if (capId) {
    const entry = caps?.[capId];
    if (entry?.enabled === true) {
      return {
        kind: 'available',
        label: capId === 'import_reports' ? 'Available · Import only' : 'Available',
        selectable: true,
      };
    }
    if (capsLoaded && entry) {
      return { kind: 'disabled_by_policy', label: 'Disabled by policy', selectable: false };
    }
    return {
      kind: 'qualification_pending',
      label: hosted ? 'Disabled by policy' : 'Qualification pending',
      selectable: false,
    };
  }

  // External scanners that only have report-import format support (no local execution)
  if (importFormat) {
    const importEnabled = caps?.import_reports?.enabled === true;
    return {
      kind: 'import_only',
      label: importEnabled ? 'Import only · Unverified' : 'Import only · Disabled by policy',
      selectable: importEnabled,
    };
  }

  return { kind: 'qualification_pending', label: 'Qualification pending', selectable: false };
}

export function validateFileForTab(tab: OperationalTabId, fileName: string, content: string): string | null {
  const lower = fileName.toLowerCase();
  if (/\.(?:zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war|exe|dll|so|dylib|bin|pdf|docx?|xlsx?)$/i.test(lower)) {
    return 'Archive, binary, and executable uploads are prohibited.';
  }
  if (content.includes('\0')) {
    return 'File contains prohibited null bytes.';
  }
  if (tab === 'static_dockerfile') {
    const isDf = lower === 'dockerfile' || lower.startsWith('dockerfile.') || lower.endsWith('.dockerfile') || lower.endsWith('.txt');
    if (lower.endsWith('.json') || lower.endsWith('.sarif')) {
      return 'JSON/SARIF files cannot be submitted to Dockerfile Security. Select Dependency Manifests, OpenAPI JSON, Application Config, or Import Report.';
    }
    if (!isDf) {
      return 'Select a Dockerfile or .txt text file for Dockerfile Security.';
    }
    if (content.trimStart().startsWith('{')) {
      return 'Input looks like JSON, not a Dockerfile. Switch to the matching JSON analyzer tab.';
    }
  } else if (tab === 'static_deps' || tab === 'static_openapi' || tab === 'static_config') {
    if (!lower.endsWith('.json')) {
      return 'Select a .json file for this analyzer.';
    }
  } else if (tab === 'import_reports') {
    if (!lower.endsWith('.json') && !lower.endsWith('.sarif')) {
      return 'Select a .json or .sarif report file.';
    }
  }
  return null;
}
