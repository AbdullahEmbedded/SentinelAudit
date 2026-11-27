// ============================================================
// SentinelAudit — Safe File Reader & Parsers (XXE & Code Execution Guard)
// ============================================================

import fs from 'node:fs';
import path from 'node:path';
import { XMLParser } from 'fast-xml-parser';
import YAML from 'yaml';
import { config } from '../../config/index.js';

/**
 * Safely reads a metadata file up to the configured max size (1 MB).
 * Rejects oversized files and catches read errors.
 */
export function safeReadTextFile(filePath: string, maxBytes = config.extraction.maxMetadataFileBytes): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;

    const stat = fs.statSync(filePath);
    if (stat.size > maxBytes) {
      console.warn(`[SafeFileReader] Skipped oversized metadata file (${stat.size} bytes): ${filePath}`);
      return null;
    }

    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

/**
 * Safely parses JSON without evaluation.
 */
export function safeParseJson<T = Record<string, unknown>>(content: string): T | null {
  try {
    return JSON.parse(content) as T;
  } catch {
    return null;
  }
}

/**
 * Safely parses XML with external DTD and entity expansion strictly disabled (XXE Guard).
 */
export function safeParseXml<T = Record<string, unknown>>(content: string): T | null {
  try {
    // Prohibit DOCTYPE entity injection
    if (/<!ENTITY/i.test(content) || /<!DOCTYPE.*SYSTEM/i.test(content)) {
      console.warn('[SafeFileReader] Rejected XML containing prohibited DOCTYPE/ENTITY definitions.');
      return null;
    }

    const parser = new XMLParser({
      ignoreAttributes: false,
      processEntities: false,
      allowBooleanAttributes: true,
    });

    return parser.parse(content) as T;
  } catch {
    return null;
  }
}

/**
 * Safely parses YAML using safe schema without custom code execution tags.
 */
export function safeParseYaml<T = Record<string, unknown>>(content: string): T | null {
  try {
    // Prohibit unsafe JS/Python code execution tags often used in YAML deserialization exploits
    if (/!(?:!js|!python|!ruby|!ruby\/object|!java)/i.test(content)) {
      console.warn('[SafeFileReader] Rejected YAML containing prohibited custom executable tags.');
      return null;
    }

    const parsed = YAML.parse(content, {
      maxAliasCount: 100, // Prevent YAML bomb (Billion Laughs)
      customTags: [],     // No custom executable tags
    });

    return parsed as T;
  } catch {
    return null;
  }
}

/**
 * Normalizes relative path for consistency across OS platforms.
 */
export function toPosixPath(relPath: string): string {
  return relPath.split(path.sep).join('/');
}
