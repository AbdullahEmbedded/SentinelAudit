// ============================================================
// SentinelAudit — Zod Validation Schemas
// ============================================================

import { z } from 'zod';

/** Valid audit input modes */
const auditInputModes = ['source_code', 'url_only', 'source_and_url'] as const;

/** Valid audit lifecycle statuses */
const auditStatuses = [
  'created',
  'scanning',
  'scan_complete',
  'reviewing',
  'fixing',
  'completed',
  'failed',
] as const;

/**
 * Validate URL: HTTP/HTTPS only, no credentials, no dangerous protocols.
 */
function isValidTargetUrl(url: string): boolean {
  try {
    const parsed = new URL(url);

    // Only HTTP and HTTPS
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return false;
    }

    // No embedded credentials
    if (parsed.username || parsed.password) {
      return false;
    }

    // Must have a hostname
    if (!parsed.hostname) {
      return false;
    }

    return true;
  } catch {
    return false;
  }
}

/** Schema for creating an audit via JSON (URL-only mode) */
export const createAuditSchema = z.object({
  project_name: z
    .string()
    .trim()
    .min(1, 'Project name is required')
    .max(200, 'Project name must be 200 characters or fewer'),
  input_mode: z.enum(auditInputModes, {
    errorMap: () => ({ message: `Input mode must be one of: ${auditInputModes.join(', ')}` }),
  }),
  target_url: z
    .string()
    .optional()
    .refine(
      (val) => {
        if (!val) return true;
        return isValidTargetUrl(val);
      },
      { message: 'Invalid URL. Only HTTP/HTTPS URLs without credentials are allowed.' }
    ),
  authorization_confirmed: z
    .boolean()
    .refine((val) => val === true, {
      message: 'Authorization confirmation is required. You must confirm you have permission to assess this target.',
    }),
  scope_description: z
    .string()
    .max(2000, 'Scope description must be 2000 characters or fewer')
    .default(''),
});

/** Schema for creating an audit with file upload (multipart) */
export const createAuditUploadSchema = z.object({
  project_name: z
    .string()
    .trim()
    .min(1, 'Project name is required')
    .max(200, 'Project name must be 200 characters or fewer'),
  input_mode: z.enum(auditInputModes, {
    errorMap: () => ({ message: `Input mode must be one of: ${auditInputModes.join(', ')}` }),
  }),
  target_url: z
    .string()
    .optional()
    .refine(
      (val) => {
        if (!val || val === '') return true;
        return isValidTargetUrl(val);
      },
      { message: 'Invalid URL. Only HTTP/HTTPS URLs without credentials are allowed.' }
    ),
  authorization_confirmed: z
    .preprocess((val) => {
      if (val === 'true' || val === true) return true;
      if (val === 'false' || val === false) return false;
      return val;
    }, z.boolean())
    .refine((val) => val === true, {
      message: 'Authorization confirmation is required.',
    }),
  scope_description: z
    .string()
    .max(2000, 'Scope description must be 2000 characters or fewer')
    .default(''),
});

/** Validate that input mode and provided fields are consistent */
export function validateModeConsistency(
  inputMode: string,
  hasFile: boolean,
  targetUrl?: string
): string | null {
  switch (inputMode) {
    case 'source_code':
      if (!hasFile) return 'A ZIP file is required for source code mode.';
      break;
    case 'url_only':
      if (!targetUrl) return 'A target URL is required for URL-only mode.';
      if (hasFile) return 'File upload is not expected for URL-only mode.';
      break;
    case 'source_and_url':
      if (!hasFile) return 'A ZIP file is required for source code + URL mode.';
      if (!targetUrl) return 'A target URL is required for source code + URL mode.';
      break;
    default:
      return 'Invalid input mode.';
  }
  return null;
}

const emptyToUndefined = (val: unknown) => (val === '' ? undefined : val);

const boundedQueryInt = (name: string, min: number, max: number) =>
  z.preprocess(
    emptyToUndefined,
    z
      .string()
      .regex(/^\d+$/, `${name} must be an integer between ${min} and ${max}.`)
      .transform((v) => Number(v))
      .refine((n) => Number.isSafeInteger(n) && n >= min && n <= max, {
        message: `${name} must be an integer between ${min} and ${max}.`,
      })
      .optional()
  );

/** Strict query schema for GET /api/audits */
export const listAuditsQuerySchema = z
  .object({
    status: z.preprocess(
      emptyToUndefined,
      z
        .enum(auditStatuses, {
          errorMap: () => ({ message: `Status must be one of: ${auditStatuses.join(', ')}` }),
        })
        .optional()
    ),
    search: z.preprocess(
      emptyToUndefined,
      z
        .string()
        .trim()
        .max(200, 'Search query must be 200 characters or fewer.')
        .refine((v) => !v.includes('\0'), 'Search query contains invalid characters.')
        .optional()
    ),
    limit: boundedQueryInt('limit', 1, 200),
    offset: boundedQueryInt('offset', 0, 100000),
  })
  .strict();

/** Strict request body schema for POST /api/audits/:id/reports */
export const saveReportSchema = z
  .object({
    format: z.enum(['json', 'markdown']),
  })
  .strict();

export { isValidTargetUrl };
