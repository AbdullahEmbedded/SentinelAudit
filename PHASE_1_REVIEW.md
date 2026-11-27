# SentinelAudit — Phase 1 Architecture Review & Handover Report

**Date**: November 21, 2026  
**Version**: 1.0.0 (Phase 1 Foundation)  
**Author**: Full-Stack Architecture, Security & Review Team  
**Target Environment**: Windows 11 | Node.js v26.13.1 | npm 11.20.0 | Localhost Isolation  

---

## 1. Executive Summary

Phase 1 of **SentinelAudit** has been successfully designed, implemented, and verified. The application provides a local-first security auditing foundation adhering strictly to all security invariants, zero-trust upload principles, and local-only persistence rules.

All 16 specified automated tests pass without failure, TypeScript compilation succeeds with zero diagnostics across all workspaces, and production builds for both backend and frontend generate clean, optimized outputs.

---

## 2. Completed Features

### 2.1 Monorepo & Workspaces
- Configured npm workspaces monorepo:
  - `packages/contracts`: Shared TypeScript domain types and future scanner interfaces.
  - `apps/api`: Express 5 REST API, Zod validation, SQLite storage via native Node 26 `node:sqlite`.
  - `apps/web`: React 19 + Vite 6 + TypeScript dashboard with dark futuristic glassmorphic UI.
- Root scripts for development, building, testing, and typechecking (`npm run dev`, `npm run build`, `npm run test`, `npm run typecheck`, `npm run db:init`).

### 2.2 Security Invariants & Isolation
- **Strict Localhost Binding**: The API server is bound explicitly to `127.0.0.1:4170` and the Vite frontend to `127.0.0.1:5173`. Neither is exposed to public network interfaces.
- **Zero Outbound Scanning**: Target URLs are validated syntactically only (HTTP/HTTPS, no credentials, valid hostname). Zero DNS queries, pings, curls, or HTTP requests are made.
- **Safe ZIP Intake**:
  - Files are stored with cryptographically secure random names (`crypto.randomBytes(32).toString('hex') + '.zip'`).
  - Stored strictly outside web-accessible roots (`data/uploads/`).
  - Signature verification checks archive magic bytes (`PK\x03\x04`), rejecting renamed executables or spoofed MIME types.
  - **Zero extraction and zero execution**: No decompression occurs in Phase 1; no user scripts (`package.json`, Python, PHP, shell) are executed.
- **Mandatory Authorization Gate**: No audit can be created without explicit user confirmation of assessment authorization. Rejections are enforced at the backend Zod layer (HTTP 400).

### 2.3 Visual Design & Dashboard
- Custom dark cybersecurity design system (near-black `#060607`, charcoal glassmorphism cards, glowing violet `#8B5CF6`, magenta `#D946EF`, and electric cyan `#08CFFE` accents).
- Pure CSS atmospheric background and light ribbons with zero paid image or external API dependencies.
- Respects `prefers-reduced-motion`.
- Responsive navigation across mobile, tablet, laptop, and desktop.
- 5 comprehensive pages:
  - **Dashboard**: Live audit metrics, recent audits list, empty state with quick action.
  - **New Security Audit**: Dynamic 3-mode selector (Source Only, URL Only, Source + URL), drag-and-drop file upload, mandatory authorization checkbox.
  - **Audit History**: Chronological view of all persisted audits with mode badges and status tags (`Created — Not Scanned`).
  - **Audit Details**: Complete audit metadata inspection (project name, file size, original filename, target URL, timestamp, scope description, authorization confirmation).
  - **Security Tools**: Planned Phase 2/3 integrations catalog (Semgrep, Gitleaks, Trivy, OSV-Scanner, npm audit, OWASP ZAP, Nmap, Ollama).
  - **Settings**: System environment details, storage paths, local AI status, and security notices.

---

## 3. Actual Implementation Details

### 3.1 Backend Architecture (`apps/api`)
- **Framework**: Express 5.1.0 with Helmet security headers, CORS restricted to `http://127.0.0.1:5173`, request body limits (1MB), and two-tier rate limiting (100 general req/15m, 20 upload req/15m).
- **Database Engine**: Migrated to Node.js 26 native built-in `node:sqlite` (`DatabaseSync`). This resolved the Node 26 compatibility failure caused by `better-sqlite3`'s missing prebuilt binaries and lack of a local C++ compilation toolchain.
- **Persistence**: SQLite database stored at `data/sentinelaudit.db` with Write-Ahead Logging (`WAL`) mode enabled and foreign keys enforced.
- **Storage**: Sanitized local storage in `data/uploads/` and `data/quarantine/`.

### 3.2 Shared Contracts (`packages/contracts`)
- Single source of truth for:
  - `Audit`, `AuditInputMode`, `AuditStatus`, `CreateAuditRequest`, `ApiResponse`, `ApiError`, `HealthResponse`.
  - Extensible future scanner definitions: `ScannerAdapter`, `ScannerCategory`, `VulnerabilityFinding`, `VulnerabilitySeverity`, `DetectedTechnology`.

### 3.3 Frontend Architecture (`apps/web`)
- React 19 + React Router 7 + Vite 6 + TypeScript.
- Native fetch API abstraction (`apps/web/src/services/api.ts`) with typed JSON and multipart FormData methods.
- Reverse proxy configuration in `vite.config.ts` mapping `/api` requests to backend at `127.0.0.1:4170`.

---

## 4. Test Results

Automated testing was conducted using Vitest and Supertest against the live Express application:

```
 RUN  v3.2.7 D:/SentinelAudit/apps/api

 ✓ src/audit.test.ts (16 tests) 161ms
   ✓ 1. GET /api/health returns status ok with version and timestamp
   ✓ 2. POST /api/audits/upload creates an audit with ZIP only
   ✓ 3. POST /api/audits creates an audit with URL only
   ✓ 4. POST /api/audits/upload creates an audit with both ZIP and URL
   ✓ 5. Rejects creation when authorization confirmation is false or missing
   ✓ 6. Rejects invalid URLs (malformed string)
   ✓ 7. Rejects unsupported protocols (file://, javascript:, data:, ftp://)
   ✓ 8. Rejects audit creation when project name is empty or missing
   ✓ 9. Rejects uploads exceeding 50 MB limit
   ✓ 10. Rejects files that are not genuine ZIP archives (e.g. renamed text/exe)
   ✓ 11. Confirms ZIP uploads are stored privately outside public web directories with randomized names
   ✓ 12. Confirms archive contents are NOT extracted into quarantine or uploads directory
   ✓ 13. Confirms uploaded scripts are never executed during Phase 1 intake
   ✓ 14. Confirms audit records persist across database reconnection
   ✓ 15. GET /api/audits/:id retrieves audit details correctly
   ✓ 16. GET /api/audits/:id returns 404 for nonexistent audit ID

 Test Files  1 passed (1)
      Tests  16 passed (16)
   Duration  849ms
```

---

## 5. Security Observations

1. **Zero Cloud Secret Footprint**: Verified via recursive scanning that no external cloud API keys, secrets, or bearer tokens exist in the repository or code.
2. **Safe Input Validation**: Zod trims input before length checks and rejects malicious protocols (`file://`, `javascript:`, `data:`, `ftp:`) and credentials in URLs.
3. **Defense-in-Depth File Intake**:
   - Level 1: Multer checks `.zip` extension.
   - Level 2: Random 64-hex-character filename assignment.
   - Level 3: Buffer inspection of magic bytes (`0x50, 0x4B, 0x03, 0x04`).
   - Level 4: Immediate file deletion and cleanup if validation fails at any stage.
4. **Local Network Invariant**: `127.0.0.1` binding ensures local access only. The database is stored outside the web root and is excluded from git tracking.

---

## 6. Known Limitations & Intentionally Postponed Features

1. **Scanning Engine**: All security scanning (SAST, SCA, DAST, Secrets, Network) is intentionally deferred to Phase 2. Status is explicitly displayed as `"Created — Not Scanned"`.
2. **AI Remediation**: Local Ollama integration is deferred to Phase 2. Settings page explicitly indicates `"AI Integration: Not configured"`.
3. **ZIP Archive Decompression**: Safe sandboxed extraction and zip-slip mitigation will be implemented when scanner adapters require file tree access in Phase 2.
4. **Outbound SSRF Protection**: In Phase 1, target URLs are not contacted. Before initiating active HTTP scans in Phase 2/3, SSRF protection must be introduced to block private RFC 1918 subnets and cloud metadata endpoints.

---

## 7. Recommended Corrections & Enhancements Before Phase 2

1. **SSRF Guard Utility**: Implement an IP resolution filter utility in `apps/api/src/services/` prior to Phase 2 DAST scanner execution to reject private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.1`, `169.254.169.254`).
2. **Zip Slip Prevention**: When implementing archive extraction in Phase 2, use canonical path validation (`path.resolve` checking against base extraction dir) to guard against path traversal in ZIP headers.
3. **Multer Upgrade**: Multer 1.4.5 was installed; upgrade to Multer 2.x once a stable non-vulnerable release is published by the maintainers.

---

## 8. Handover Verification Checklist

- [x] Monorepo structure with npm workspaces (`packages/contracts`, `apps/api`, `apps/web`)
- [x] Express 5 REST API running on `127.0.0.1:4170`
- [x] Vite React frontend running on `127.0.0.1:5173`
- [x] SQLite database with WAL mode using Node 26 native `node:sqlite`
- [x] Three audit input modes functional (Source Only, URL Only, Source + URL)
- [x] Mandatory authorization confirmation enforced on backend and frontend
- [x] Safe ZIP intake with magic byte signature verification and randomized filenames
- [x] Zero extraction or execution of uploaded archives
- [x] Zero outbound network calls for target URLs
- [x] Transparent audit status `"Created — Not Scanned"` (no fake results)
- [x] All 16 automated tests passing
- [x] TypeScript typechecks passing with 0 errors across all workspaces
- [x] Production builds succeeding for backend, frontend, and shared contracts
- [x] Zero hardcoded secrets or API keys in source code
