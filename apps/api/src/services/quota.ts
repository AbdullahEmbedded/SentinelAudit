// ============================================================
// SentinelAudit — Free-Tier Quota & Rate Limit Enforcement
// Prevents accidental cloud spending, infrastructure saturation, and abuse
// ============================================================

import type { TenantQuota } from '@sentinelaudit/contracts';
import { getDatabaseAdapter, type IDatabaseClient } from '../db/index.js';
import { config } from '../config/index.js';
import { isAuthEnforced } from '../auth/middleware.js';

export interface QuotaCheckResult {
  allowed: boolean;
  reason?: string;
  quota: TenantQuota;
}

export class QuotaService {
  /**
   * Retrieves current usage metrics and limits for a user.
   */
  public async getTenantQuota(userId: string, client?: IDatabaseClient): Promise<TenantQuota> {
    const db = client ?? getDatabaseAdapter();

    // 1. Calculate scans completed or running in the past 24 hours
    const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const isAnonymous = !userId || userId === 'anonymous';
    if (isAnonymous && isAuthEnforced()) {
      throw new Error('AUTHENTICATION_REQUIRED: Valid user identity is required for quota checks.');
    }
    const userClause = isAnonymous ? 'user_id IS NULL' : 'user_id = ?';
    const params = isAnonymous ? [yesterday] : [userId, yesterday];

    const dailyScansRow = await db.get<{ count: number | string }>(
      `SELECT COUNT(*) as count FROM audits
       WHERE ${userClause} AND created_at > ?`,
      params
    );
    const dailyScansUsed = Number(dailyScansRow?.count || 0);

    // 2. Calculate currently active (scanning/created) scans
    const activeParams = isAnonymous ? [] : [userId];
    const activeScansRow = await db.get<{ count: number | string }>(
      `SELECT COUNT(*) as count FROM audits
       WHERE ${userClause} AND status IN ('scanning', 'created')`,
      activeParams
    );
    const activeScansCount = Number(activeScansRow?.count || 0);

    // 3. Calculate total storage consumed by uploaded archives and saved report snapshots
    const storageRow = await db.get<{ total_bytes: number | string }>(
      `SELECT COALESCE(SUM(uploaded_file_size), 0) as total_bytes FROM audits
       WHERE ${userClause}`,
      activeParams
    );
    const reportStorageRow = await db.get<{ total_bytes: number | string }>(
      `SELECT COALESCE(SUM(size_bytes), 0) as total_bytes FROM reports
       WHERE ${userClause}`,
      activeParams
    );
    const storageBytesUsed =
      Number(storageRow?.total_bytes || 0) + Number(reportStorageRow?.total_bytes || 0);

    return {
      dailyScansLimit: config.quotas.dailyScansLimit,
      maxStorageBytes: config.quotas.maxStorageBytes,
      concurrentScansLimit: config.quotas.concurrentScansLimit,
      activeScansCount,
      dailyScansUsed,
      storageBytesUsed,
    };
  }

  /**
   * Verifies if a user is within permitted free-tier limits before initiating a new audit or scan.
   */
  public async checkQuota(
    userId: string,
    incomingSizeBytes = 0,
    client?: IDatabaseClient
  ): Promise<QuotaCheckResult> {
    const quota = await this.getTenantQuota(userId, client);

    // 1. Check concurrent scan limit
    if (quota.activeScansCount >= quota.concurrentScansLimit) {
      return {
        allowed: false,
        reason: `Concurrent scan quota reached (${quota.activeScansCount}/${quota.concurrentScansLimit} active). Please wait for ongoing scans to complete.`,
        quota,
      };
    }

    // 2. Check 24-hour daily scan limit
    if (quota.dailyScansUsed >= quota.dailyScansLimit) {
      return {
        allowed: false,
        reason: `Daily free-tier scan limit reached (${quota.dailyScansUsed}/${quota.dailyScansLimit} scans per 24 hours). Please try again tomorrow.`,
        quota,
      };
    }

    // 3. Check cumulative storage limit
    if (quota.storageBytesUsed + incomingSizeBytes > quota.maxStorageBytes) {
      const currentMB = Math.round(quota.storageBytesUsed / (1024 * 1024));
      const limitMB = Math.round(quota.maxStorageBytes / (1024 * 1024));
      return {
        allowed: false,
        reason: `Storage quota exceeded (Current: ${currentMB} MB, Limit: ${limitMB} MB). Please delete old audits to free space.`,
        quota,
      };
    }

    return {
      allowed: true,
      quota,
    };
  }

  /**
   * Verifies cumulative storage quota only (used for saved report snapshots that do not
   * consume concurrent/daily scan execution slots).
   */
  public async checkStorageQuota(
    userId: string,
    incomingSizeBytes: number,
    client?: IDatabaseClient
  ): Promise<QuotaCheckResult> {
    const quota = await this.getTenantQuota(userId, client);
    if (quota.storageBytesUsed + incomingSizeBytes > quota.maxStorageBytes) {
      const currentMB = Math.round(quota.storageBytesUsed / (1024 * 1024));
      const limitMB = Math.round(quota.maxStorageBytes / (1024 * 1024));
      return {
        allowed: false,
        reason: `Storage quota exceeded (Current: ${currentMB} MB, Limit: ${limitMB} MB). Please delete old audits to free space.`,
        quota,
      };
    }
    return { allowed: true, quota };
  }
}

export const quotaService = new QuotaService();
