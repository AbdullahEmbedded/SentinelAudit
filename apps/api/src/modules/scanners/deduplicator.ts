// ============================================================
// SentinelAudit — Deterministic Finding Deduplicator & Correlator
// ============================================================

import type { NormalizedFinding, VulnerabilitySeverity } from '@sentinelaudit/contracts';

const severityRank: Record<VulnerabilitySeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export class FindingDeduplicator {
  /**
   * Deduplicates findings using deterministic fingerprints.
   * Does NOT merge findings solely because they share a CWE near the same line.
   * Merges identical rule/file/line findings or identical package/CVE findings,
   * preserving secondary scanner attribution in `correlated_findings`.
   */
  public static deduplicate(findings: NormalizedFinding[]): NormalizedFinding[] {
    const groups = new Map<string, NormalizedFinding[]>();

    for (const f of findings) {
      const existing = groups.get(f.fingerprint);
      if (existing) {
        existing.push(f);
      } else {
        groups.set(f.fingerprint, [f]);
      }
    }

    const deduplicated: NormalizedFinding[] = [];

    for (const group of groups.values()) {
      if (group.length === 1) {
        deduplicated.push(group[0]);
        continue;
      }

      // Sort by severity rank descending, then by description length descending
      group.sort((a, b) => {
        const rankDiff = (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0);
        if (rankDiff !== 0) return rankDiff;
        return (b.description?.length || 0) - (a.description?.length || 0);
      });

      const primary = { ...group[0] };
      const secondaryRefs = [];

      for (let i = 1; i < group.length; i++) {
        const sec = group[i];
        secondaryRefs.push({
          scanner_id: sec.scanner_id,
          detected_at: sec.created_at,
        });

        // Merge any additional unique CWE IDs
        for (const cwe of sec.cwe_ids) {
          if (!primary.cwe_ids.includes(cwe)) {
            primary.cwe_ids.push(cwe);
          }
        }
      }

      primary.correlated_findings = [
        ...(primary.correlated_findings || []),
        ...secondaryRefs,
      ];

      deduplicated.push(primary);
    }

    return deduplicated;
  }
}
