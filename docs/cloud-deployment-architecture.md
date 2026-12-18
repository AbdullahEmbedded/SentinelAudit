# SentinelAudit deployment architecture

## 1. Independent deployment choices · ROADMAP-V2 · 15 December 2026

The university provides no infrastructure, software licenses or technical support. Plan independently at $0 additional expenditure. The initial product is invitation-only. Public unrestricted registration, unrestricted target assessment and commercial operation remain unauthorized.

| Configuration | Design | Decision |
|---|---|---|
| A · Local-first baseline | Existing Windows computer, React and Express on loopback, SQLite, local storage and the existing controlled execution environment | No additional hosting fees. Retain the accepted local profiles and their limits. |
| B · Conditional hybrid | Preferred web control-plane candidate Vercel, Neon PostgreSQL and private Vercel Blob candidates, separate qualified assessment worker | The existing computer is an initial worker candidate only. Remote operation needs separate qualification. |
| C · Conditional independent server | [Oracle Always Free](https://www.oracle.com/cloud/free/) or another eligible provider | Confirm provider permission, available capacity, platform compatibility, private storage, isolation and sustained $0 cost. Check the [provider FAQ](https://www.oracle.com/cloud/free/faq/) before relying on availability. |

### Provider eligibility

[Vercel Hobby](https://vercel.com/docs/plans/hobby) is restricted to personal, noncommercial use. Review the [terms](https://vercel.com/legal/terms) and [fair-use guidelines](https://vercel.com/docs/limits/fair-use-guidelines) for the entire service. [Testing guidance](https://vercel.com/kb/guide/penetration-testing-on-vercel) covers Pro and Enterprise customers testing their own hosted applications and excludes Hobby. It grants no general assessment-service permission.

Clarify eligibility before operational control-plane hosting, even with a separate worker. Moving execution elsewhere does not settle provider restrictions. GitHub Actions is excluded as a general customer assessment backend. Live deployment, provider permission and a continuously available $0 cloud worker remain unestablished. Linux execution isolation remains **unqualified**.

### Durable work and cost qualification

The proposed control plane records authorized jobs in PostgreSQL and keeps artifacts private. A separately qualified worker claims durable jobs, maintains leases and returns evidence through tenant-authorized paths. The web request never runs assessments. Preserve queue recovery and private storage if the worker is offline.

Check [Neon plan conditions](https://neon.com/docs/introduction/plans) against expected activity. Frequent worker polling and maintenance queries may interrupt idle suspension and consume free-tier compute even without assessments. Future qualification must measure idle and active usage, recovery latency, storage and transfer against the $0 budget. This is an unbenchmarked risk, not an established defect. Application quotas alone cannot guarantee provider costs.

## Architecture reference

The following adapter, queue and service notes retain historical implementation details, including the B5 snapshot. Consult the [ledger](IMPLEMENTATION_STATUS.md) for later changes. Configuration examples do not establish live service readiness.

## 2. Database Abstraction (SQLite & Neon PostgreSQL)

The database layer is abstracted behind the `IDatabaseAdapter` contract (`apps/api/src/db/adapter.ts`).

### Adapters
- **`SqliteDatabaseAdapter` (`apps/api/src/db/sqlite-adapter.ts`):** Wraps Node.js built-in `node:sqlite` (`DatabaseSync`), enforcing WAL mode, foreign keys, and busy timeout for local offline execution.
- **`PostgresDatabaseAdapter` (`apps/api/src/db/postgres-adapter.ts`):** Connects to Neon PostgreSQL serverless instances using connection pooling, automated parameter conversion (`?` to `$1, $2, ...`), and transactional isolation.

### Automatic Dialect Selection
Set `DB_TYPE=sqlite` (default) or `DB_TYPE=postgres`. If `DATABASE_URL` is set, `DB_TYPE` defaults to `postgres`.

### Schema & Migrations
- SQLite versioned migrations are in `apps/api/src/db/migrations.ts` (Migrations 1–4).
- Neon PostgreSQL full DDL schema is in `apps/api/src/db/schema-postgres.sql`.

---

## 3. Storage Abstraction (Local & Private Vercel Blob)

The storage layer is abstracted behind `IStorageAdapter` (`apps/api/src/storage/adapter.ts`) and initialized fail-closed via `getStorage()` (`apps/api/src/storage/index.ts`).

### Security Invariants & B5 Implementation
1. Source ZIP files, extracted workspaces, and vulnerability reports must **never** be served via predictable or public Blob URLs.
2. `VercelBlobStorageAdapter` (`apps/api/src/storage/blob-adapter.ts`, using `@vercel/blob@2.9.0`) enforces `access: 'private'` on every `put()`, rejects explicit `isPrivate: false` calls (`STORAGE_POLICY_VIOLATION`), validates keys via `sanitizeKey()` (blocking empty keys, null bytes, Windows drive letters, backslashes, and `.`/`..` traversal segments), and returns `url: undefined` on `put()` and `getMetadata()` so raw Blob URLs are never leaked.
3. Server-side retrieval uses `getStream()` (converted to Node `Readable` via `Readable.fromWeb`) and `get()` calling `@vercel/blob` `get(safeKey, { access: 'private', token, useCache: false })`.
4. `getStorage()` fails closed with `STORAGE_MISCONFIGURED` when `STORAGE_TYPE=vercel_blob` is configured without `BLOB_READ_WRITE_TOKEN` (no silent fallback to `LocalStorageAdapter`).
5. Authenticated, tenant-authorized streaming downloads are exposed in `apps/api/src/routes/audit.ts` at `GET /api/audits/:id/reports/:reportId/download` and `GET /api/audits/:id/source/download` (alongside hardened headers on `GET /api/audits/:id/report`), enforcing `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-cache, no-store`, strict server-mapped `Content-Type`, and server-generated `Content-Disposition` filenames.
6. **Current Upload & Delegation Token Status (Limitation):** `generateUploadToken()` (calling `@vercel/blob`'s `issueSignedToken`) is implemented on `IStorageAdapter` / `VercelBlobStorageAdapter` for planned direct browser-to-private-Blob uploads, **but is not yet wired into any production route**. Current `POST /api/audits/upload` ingestion still writes ZIP archives to local disk (`data/uploads/`) via Multer.

### Adapters
- **`LocalStorageAdapter` (`apps/api/src/storage/local-adapter.ts`):** Saves and streams (`getStream()`) from `data/uploads/` with `resolvePath()` directory-traversal prevention (`url: undefined`).
- **`VercelBlobStorageAdapter` (`apps/api/src/storage/blob-adapter.ts`):** Manages private cloud blob uploads and server-side streaming downloads using `BLOB_READ_WRITE_TOKEN` (`@vercel/blob` currently verified via controlled mocks only; live private store provisioning pending).

---

## 4. Asynchronous Scan Execution & Database-Backed Job Queue

### Why Scanners Do Not Run in Vercel Functions
Keep durable work outside request handlers. A serverless function is not a qualified execution boundary.

### Scan Job Lifecycle
`ScanJobQueue` (`apps/api/src/jobs/queue.ts`) manages persistent records in the `scan_jobs` table:
```
queued ──► claimed ──► running ──► completed
   │           │           │
   │           ▼           ▼
   └───► timed_out / failed (retry_count < max_retries ──► queued)
```

- **Atomic Job Claiming:** Uses `SELECT ... FOR UPDATE SKIP LOCKED` on PostgreSQL and transactional serialization on SQLite.
- **Heartbeat & Reaping:** Workers periodically refresh `heartbeat_at`. The queue reaps stale, disconnected jobs.

### Dual Scanner Isolation Architecture
- **`WindowsJobObjectExecutor` (`apps/api/src/modules/scanners/isolation/windows-executor.ts`):** Enforces 512MB RAM cap, 50% CPU limit, and process tree termination via verified native launcher `win-job-launcher.exe`.
- **`LinuxSandboxExecutor` (`apps/api/src/modules/scanners/isolation/linux-sandbox-executor.ts`):** Unqualified. Environment filtering and process cleanup do not establish Linux isolation.

## 5. Multi-Tenant Authentication & Security

- **Password Hashing:** Native `node:crypto.scrypt` with random 16-byte cryptographic salts (`scrypt$<salt>$<hash>`) and timing-safe equality verification (`apps/api/src/auth/crypto.ts`).
- **Session Tokens:** 256-bit opaque random tokens stored as SHA-256 digests in `sessions` table.
- **HttpOnly Cookies:** Delivered via secure, `SameSite=Lax`, HttpOnly cookies (`apps/api/src/routes/auth.ts`).
- **Tenant Isolation:** Enforced via `requireAuditOwnership` middleware. Users can only access audits belonging to their `user_id`.
- **Local Dev Mode:** When `AUTH_ENABLED=false` (default for local dev), requests transparently use `DEFAULT_LOCAL_USER` (`00000000-0000-0000-0000-000000000001`), ensuring offline workflows remain frictionless.
- **Administrator Bootstrap:** One-time initial admin setup via `POST /api/auth/bootstrap` is permitted only when 0 users exist or with a valid `AUTH_BOOTSTRAP_SECRET`.

---

## 6. Free-Tier Quota & Spending Guardrails

The `QuotaService` (`apps/api/src/services/quota.ts`) protects free-tier infrastructure:
- **Daily Scans Limit:** Default 25 scans per 24 hours.
- **Concurrent Scans Limit:** Default 2 concurrent scans.
- **Storage Limit:** Default 250 MB total archive storage.
- When quotas are reached, the API returns `429 Too Many Requests` with a clear explanation under the application quota policy.
