import type { Audit } from './src/services/api';
import { timestamp } from './src/services/scanPresentation';

// Validate only the fields consumed by the two list views. Authorization stays server-side.
export function validatedAudits(rows: Audit[]): Audit[] {
  const ids = new Set<string>();
  const fail = (): never => { throw new Error('Audit data unavailable.'); };
  if (!Array.isArray(rows)) return fail();
  for (const row of rows) {
    if (!row || typeof row !== 'object' || Array.isArray(row) ||
        typeof row.id !== 'string' || !/^[A-Za-z0-9_-]+$/.test(row.id) || ids.has(row.id) ||
        typeof row.project_name !== 'string' || !row.project_name.trim() ||
        typeof row.status !== 'string' || !row.status.trim() ||
        !['source_code','source_and_url','url_only'].includes(row.input_mode) ||
        !timestamp(row.created_at) ||
        typeof row.authorization_confirmed !== 'boolean' ||
        (row.target_url !== null && typeof row.target_url !== 'string')) return fail();
    ids.add(row.id);
  }
  return rows;
}