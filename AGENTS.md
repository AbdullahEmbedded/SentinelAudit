# AGENTS.md — SentinelAudit Architecture & Agent Guide

## 1. System Overview

**SentinelAudit** is a local-first website and web application security auditing platform.

Phase 1 establishes the rock-solid foundation:
- Monorepo structure using npm workspaces (`@sentinelaudit/contracts`, `@sentinelaudit/api`, `@sentinelaudit/web`).
- SQLite persistence with WAL mode.
- Localhost isolation: bound to `127.0.0.1:4170` (API) and `127.0.0.1:5173` (Frontend).
- Secure ZIP intake (signature validation, random hashing, private quarantine/upload directory, zero execution, zero decompression).
- Strict URL validation (HTTP/HTTPS only, no embedded credentials, zero outbound network scanning in Phase 1).
- Mandatory authorization acknowledgement to enforce ethical security testing.

## 2. Directory Structure

```
sentinelaudit/
├── apps/
│   ├── api/                     # Express 5 + SQLite + Zod REST API
│   │   ├── src/
│   │   │   ├── config/          # Environment and path configurations
│   │   │   ├── db/              # better-sqlite3 connection and migrations
│   │   │   ├── middleware/      # Multer, ZIP signature verification, error handlers
│   │   │   ├── routes/          # Express route definitions (/api/health, /api/audits)
│   │   │   ├── services/        # Business logic for audit persistence
│   │   │   ├── validators/      # Zod validation schemas
│   │   │   ├── app.ts           # App setup, security middleware, rate-limit
│   │   │   ├── server.ts        # Server entrypoint
│   │   │   └── audit.test.ts    # Automated test suite (16+ tests)
│   │   ├── package.json
│   │   ├── tsconfig.json
│   │   └── vitest.config.ts
│   └── web/                     # React + Vite + TypeScript Frontend
│       ├── src/
│       │   ├── components/      # Reusable UI components (Layout, Sidebar, Ribbon)
│       │   ├── pages/           # Dashboard, NewAudit, AuditHistory, AuditDetail, SecurityTools, Settings
│       │   ├── services/        # Fetch API client
│       │   ├── styles/          # Dark futuristic cybersecurity aesthetic
│       │   ├── App.tsx          # Client routing
│       │   └── main.tsx         # Entrypoint
│       ├── index.html
│       ├── package.json
│       ├── tsconfig.json
│       └── vite.config.ts
├── packages/
│   └── contracts/               # Shared TypeScript types and interfaces
│       ├── src/index.ts
│       ├── package.json
│       └── tsconfig.json
├── data/                        # Local database and private quarantine storage
├── docs/                        # Architecture & scanner integration documentation
├── prompts/                     # Future local AI prompts
├── .env.example
├── .gitignore
├── package.json
└── README.md
```

## 3. Security Invariants (Do Not Violate)

1. **Local-First Boundary**: Backend and frontend must bind strictly to `127.0.0.1`. Never expose to public interfaces.
2. **No External Network in Phase 1**: Validating a URL verifies syntax and protocol only. Never execute DNS lookups, curl, fetch, or HTTP probing on target URLs in Phase 1.
3. **Quarantine Isolation**: Uploaded ZIP files must never be extracted or executed during ingestion. Filenames must always be randomized on disk (`crypto.randomBytes(32).toString('hex') + '.zip'`). Original filenames are stored only as database metadata.
4. **Mandatory Authorization**: No audit record can be created without explicit user confirmation of authorization (`authorization_confirmed === true`).
5. **No External AI API Keys**: SentinelAudit uses rule-based security logic and local Ollama integrations. Do not store or request third-party cloud API keys.

## 4. Future Architecture (Phase 2 & Beyond)

- **Scanner Adapter Pattern**: Extensible scanner adapters implementing `ScannerAdapter` contract in `@sentinelaudit/contracts`.
- **Integrations**:
  - SAST: Semgrep
  - Secrets: Gitleaks
  - SCA: Trivy, OSV-Scanner, npm audit
  - DAST: OWASP ZAP
  - Network: Nmap
  - Local AI: Ollama (`llama3` or `qwen2.5-coder`) for remediation explanations
- **Human-in-the-Loop Remediation**: Fix generation -> Review -> Diff patch application -> Verification retest.

## 5. Cloud-Readiness & Multi-Tenant Architecture (Phase 4)

- **Vercel Compatibility**: React/Vite SPA static output (`apps/web/dist`) with serverless Express handler (`api/index.ts`) configured via `vercel.json`.
- **Database Abstraction**: `IDatabaseAdapter` supporting SQLite (`SqliteDatabaseAdapter`) for offline dev and Neon Serverless PostgreSQL (`PostgresDatabaseAdapter`) for cloud.
- **Storage Abstraction**: `IStorageAdapter` supporting local filesystem (`LocalStorageAdapter`) and private cloud object storage (`VercelBlobStorageAdapter`).
- **Asynchronous Scan Job Queue**: Persistent database-backed queue (`ScanJobQueue`) with atomic job claiming (`FOR UPDATE SKIP LOCKED`) and timeout reaping.
- **Scanner Isolation**: Dual executor architecture — `WindowsJobObjectExecutor` for Windows and `LinuxSandboxExecutor` for Linux / Vercel microVM sandboxes.
- **Multi-Tenant Security**: Native `scrypt` password hashing, session tokens, HttpOnly cookies, tenant ownership enforcement, and free-tier quota controls.

