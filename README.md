# SentinelAudit

> **Automated Website & Source-Code Security Auditing Platform** — Local-first security assessment architecture with multi-tenant PostgreSQL/SQLite persistence and isolated scanner support.

---

## Overview

SentinelAudit unifies source-code archive intake, technology detection, syntax-only URL validation, isolated security scanning, normalized finding presentation, and JSON/Markdown audit reporting into a single web application.

### Included Application Components

- **React + Vite + TypeScript Frontend (`apps/web`)**:
  - Public landing page (`Landing`), login component (`Login`), and workspace shell (`Layout`).
  - Core pages: `Dashboard`, `NewAudit`, `AuditHistory`, `AuditDetail`, `SecurityTools`, and `Settings`.
  - Supporting panels & UI primitives: `AuditWorkflow`, `AuthorityPanel`, `DockerPanel`, `FixturePanel`, `OfflineReview` (closed/unavailable), and `components/ui/*`.
  - Frontend services (`api.ts`, `findings.ts`, `scanPresentation.ts`, `session.ts`, `AuditAccess.ts`), styles (`apps/web/src/styles/*`), and bundled media assets (`apps/web/src/assets/dashboard/*`, `apps/web/src/assets/landing/*`).
- **Express 5 + TypeScript Backend & Serverless Entry (`apps/api`, `api/index.ts`, `vercel.json`)**:
  - Multi-tenant authentication, RBAC, session management, and rate limiting (`apps/api/src/auth/*`, `routes/auth.ts`, `auth-local.ts`, `auth-local-policy.ts`).
  - Safe archive intake, ZIP validation/extraction without execution, technology detection, and project inventory (`modules/archive-inspection/*`, `modules/project-inventory/*`, `modules/technology-detection/*`).
  - Database abstraction supporting SQLite and PostgreSQL (`db/adapter.ts`, `db/sqlite-adapter.ts`, `db/postgres-adapter.ts`, `db/migrations.ts`, `db/postgres-migrations.ts`, `db/authority-migration.ts`, `db/init.ts`, `db/schema-postgres.sql`, `db/data-migration/*`).
  - Storage abstraction supporting local storage and private Vercel Blob (`storage/adapter.ts`, `storage/local-adapter.ts`, `storage/blob-adapter.ts`), upload intent handling (`services/upload-intent.ts`, `routes/upload.ts`), and workspace retention.
  - Background job queues and worker (`jobs/queue.ts`, `jobs/inspection-queue.ts`, `worker.ts`).
  - Scanner orchestration, finding normalization/deduplication, and Gitleaks adapter architecture (`modules/scanners/*`, `services/scan.ts`, `services/report.ts`).
  - Docker `USER` & expansion modules (`routes/docker-user.ts`, `services/docker-user.ts`, `services/docker-workspace.ts`, `services/docker-expansion/*`).
  - Closed offline-review / report-import services (`services/offline/*` supporting SARIF, Trivy, Opengrep, ZAP, Gitleaks, and CycloneDX JSON selectors) and the unwired in-memory summary companion (`apps/api/offline-summary.mjs`).
- **Shared Contracts (`packages/contracts`)**: TypeScript interfaces and shared types (`packages/contracts/src/index.ts`).
- **Configuration, Fixtures & Documentation**:
  - Workspace manifests (`package.json`, `package-lock.json`, per-package `package.json`), TypeScript configs (including additive `tsconfig.linux.json` and `tsconfig.offline.json`), `.env.example`, `.gitignore`, `AGENTS.md`, and `vercel.json`.
  - Approved regression test sources (`apps/api/src/*.test.ts`, `apps/api/offline-summary.test.mjs`, `apps/web/src/**/*.test.*`) and synthetic fixtures (`phase2-test-projects/`).
  - Architecture documentation (`docs/cloud-deployment-architecture.md`, `docs/FRONTEND_DESIGN_SYSTEM.md`, `docs/scanner-isolation-architecture.md`, `docs/SECURITY_PLATFORM_RESEARCH.md`).

---

## Project Structure

```text
SentinelAudit/
├── api/
│   └── index.ts                   # Vercel serverless Express entrypoint
├── apps/
│   ├── api/                       # Express 5 + SQLite/PostgreSQL backend
│   │   ├── offline-summary.mjs    # Unwired in-memory offline summary companion
│   │   └── src/                   # API routes, services, auth, db, storage, scanners, tests
│   └── web/                       # React 19 + Vite + TypeScript frontend
│       └── src/                   # Pages, components, services, styles, bundled media, tests
├── packages/
│   └── contracts/                 # Shared TypeScript contracts
├── data/
│   └── .gitkeep                   # Local runtime data directory placeholder (databases excluded)
├── docs/                          # Architecture & design documentation
├── phase2-test-projects/          # Synthetic test fixtures
├── .env.example                   # Environment configuration template
├── .gitignore                     # Secret, database, binary, and cache exclusions
├── AGENTS.md                      # Architecture & security invariants guide
├── package.json                   # npm workspace root manifest
├── package-lock.json              # Dependency lockfile
└── vercel.json                    # Vercel build and routing configuration
```

---

## Getting Started

### Prerequisites

- **Node.js**: v20+
- **npm**: v10+

### Environment Configuration

Copy `.env.example` to `.env` for local configuration and keep actual secrets out of version control:

```bash
cp .env.example .env
```

Key security defaults in `.env.example`:
- Localhost isolation (`API_HOST=127.0.0.1`, `API_PORT=4170`).
- `NODE_ENV=production` fails closed if `AUTH_ENABLED=false`.
- `STORAGE_TYPE=vercel_blob` requires `BLOB_STORE_ACCESS=private` (fail-closed).
- Static scanners default to `SCANNER_NETWORK_EGRESS=false`.

### Workspace Scripts

```bash
# Install workspace dependencies
npm install

# Typecheck workspaces
npm run typecheck

# Build contracts, API, and frontend
npm run build

# Start API (127.0.0.1:4170) and web dev server (127.0.0.1:5173)
npm run dev

# Start background scan worker
npm run worker

# Initialize configured database schema
npm run db:init

# Run API test suite (requires protected dependencies below for full suite)
npm test
```

---

## API Overview

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service health status, version, and timestamp (Public) |
| `GET` | `/api/config` | Public runtime feature & environment configuration |
| `POST` | `/api/auth/bootstrap` | One-time initial administrator bootstrap |
| `POST` | `/api/auth/login` | Authenticate credentials & establish HttpOnly session |
| `POST` | `/api/auth/logout` | Revoke session & clear cookies |
| `GET` | `/api/auth/me` | Current user profile & role |
| `GET` | `/api/user/quota` | Free-tier usage and limits |
| `POST` | `/api/uploads/intents` | Issue direct upload intent (authenticated) |
| `GET` | `/api/audits` | Retrieve all audit records for authenticated user |
| `GET` | `/api/audits/:id` | Retrieve single audit details |
| `POST` | `/api/audits` | Create audit (JSON mode: URL-only) |
| `POST` | `/api/audits/upload` | Create audit with ZIP upload (`source_code` or `source_and_url`) |
| `GET` | `/api/audits/:id/inspection` | Retrieve project structure & technology detection |
| `GET` | `/api/audits/:id/technologies` | Retrieve detected technologies for an audit |
| `POST` | `/api/audits/:id/scan` | Trigger or enqueue security scan |
| `GET` | `/api/audits/:id/scan` | Retrieve latest scan status & findings summary |
| `GET` | `/api/audits/:id/findings` | Retrieve normalized vulnerability findings |
| `GET` | `/api/audits/:id/scan/executions` | Retrieve scan execution history |
| `GET` | `/api/audits/:id/report` | Download private audit report (JSON or Markdown) |
| `GET` | `/api/audits/:id/source/download` | Download stored source archive (authorized owner) |
| `ALL` | `/api/audits/:id/docker-user` | Docker `USER` inspection and disposable route handler |
| `POST` | `/api/audits/:id/offline-review` | Offline review gateway (currently closed / returns unavailable) |

---

## Verification Status & Known Limitations

1. **Test Checkpoint (`67 / 89` Accepted)**:
   - **67 of 89** tracked tests have been independently accepted (`SF-1..40`, `AJ-AD-B1..G1`, `AJ-5..13`, `AK6..7`, `AL4..6`, `AL7..9`, `AM2`).
   - **22 tests remain unaccepted**: 10 Node cases awaiting compiled output, 11 Vitest cases awaiting Vitest build, and 1 case requiring a Linux authentication fixture.
   - Presence of source files in this repository does not represent executable verification or deployment sign-off.
2. **Excluded Protected Dependencies (7 Artifacts)**:
   - The following 7 protected artifacts are **intentionally excluded** and require separately authorized immutable delivery (no stubs or placeholders are included):
     - Required for full API compilation and runtime (`app.ts` -> `routes/audit.ts` -> `services/scan.ts` -> `orchestrator.ts` -> `registry.ts` -> `gitleaks-adapter.ts` / `isolation-runner.ts`):
       - `apps/api/src/modules/scanners/base-adapter.ts`
       - `apps/api/src/modules/scanners/isolation/trusted-hashes.ts`
     - Required for Windows Gitleaks execution and isolation:
       - `apps/api/src/modules/scanners/isolation/win-job-launcher.cs`
       - `tools/config/gitleaks.toml`
       - `tools/config/.gitleaksignore`
       - `tools/bin/gitleaks.exe`
       - `tools/bin/win-job-launcher.exe`
3. **Closed & Unwired Surfaces**:
   - `POST /api/audits/:id/offline-review` and `apps/web/src/components/OfflineReview.tsx` remain fail-closed/unavailable pending an independently admitted supervisor and staged broker.
   - `apps/api/offline-summary.mjs` is an unwired in-memory summary companion.
   - Five HTTP header checks remain marked unavailable under v1.0.0 marker-only fixture evidence.
4. **Unactivated Staging Overlays**:
   - Inactive staging correction overlays and unaccepted work-in-progress test files are intentionally omitted and not applied.
5. **Build & Deployment Readiness**:
   - `npm run build` and full-stack/serverless backend deployment (`api/index.ts`) **cannot compile or run** until `base-adapter.ts` and `trusted-hashes.ts` are delivered through an approved channel and `.mjs`/`.mts` module emission (`apps/api/tsconfig.linux.json`) is reconciled with the primary API build pipeline.
   - The React/Vite frontend (`apps/web`) does not import the excluded backend protected modules.
