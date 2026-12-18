// ============================================================
// SentinelAudit — Secure Password & Token Cryptography
// Uses zero external dependencies: Node.js native crypto scrypt & SHA-256
// ============================================================

import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scryptAsync = promisify(crypto.scrypt);

/**
 * Hashes a plaintext password using crypto.scrypt with a unique 16-byte cryptographically secure salt.
 * Output format: scrypt$<salt_hex>$<derived_key_hex>
 */
export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = (await scryptAsync(password, salt, 64)) as Buffer;
  return `scrypt$${salt}$${derivedKey.toString('hex')}`;
}

/**
 * Verifies a password against a stored scrypt hash using timing-safe comparison.
 */
export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') {
    return false;
  }

  const [, salt, expectedKeyHex] = parts;
  const expectedKey = Buffer.from(expectedKeyHex, 'hex');

  const derivedKey = (await scryptAsync(password, salt, expectedKey.length)) as Buffer;

  if (derivedKey.length !== expectedKey.length) {
    return false;
  }

  return crypto.timingSafeEqual(derivedKey, expectedKey);
}

/**
 * Generates an opaque, cryptographically secure 256-bit session token.
 */
export function generateSessionToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

/**
 * Computes deterministic SHA-256 hash of a session token for safe persistence.
 * Raw session tokens are never stored in the database.
 */
export function hashSessionToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}
