import { createContext, useContext } from 'react';
import type { UserRole } from '@sentinelaudit/contracts';

// UI capability only. The server authorizes each operation independently.
export const AuditRole = createContext<string | undefined>(undefined);
const writers: readonly UserRole[] = ['admin', 'auditor'];
export function canWriteAudits(role: unknown) {
  return writers.some(writer => writer === role);
}
export function useCanAudit() {
  return canWriteAudits(useContext(AuditRole));
}
