# SentinelAudit — Phase 2 Bug Fix Report
## Resolution of Windows PowerShell ZIP `CORRUPT_CENTRAL_DIRECTORY` Error

**Date**: November 23, 2026  
**Auditor / Engineer**: Senior Full-Stack & Application Security Engineer  
**Status**: Resolved & Independently Verified  
**Failed Audit ID Reference**: `230206ad-9ba1-448e-a59d-e02430d93250` (`react-project.zip`)

---

## 1. Executive Summary

During Phase 2 automated archive inspection, standard ZIP archives generated via Windows PowerShell (`Compress-Archive`), specifically `react-project.zip`, failed with the error `CORRUPT_CENTRAL_DIRECTORY`. Despite being valid according to `tar -tf` and PowerShell `Expand-Archive`, SentinelAudit's extractor failed during intake.

Investigation revealed that `node-stream-zip`'s default `validateName()` rejected entry names formatted with Windows backslash path separators (e.g., `src\App.jsx`), mistaking them for malicious names before SentinelAudit's own validator could process them.

The issue has been completely fixed by:
1. Configuring StreamZip to delegate path validation to SentinelAudit's custom `ArchivePathValidator` (`skipEntryNameValidation: true`).
2. Normalizing backslashes to forward slashes within `ArchivePathValidator` while maintaining strict ZIP Slip and path traversal boundaries.
3. Updating test archive generation to compute standard IEEE 802.3 CRC-32 checksums via Node.js native `node:zlib.crc32`.
4. Successfully re-running inspection on the original failed audit record (`230206ad-9ba1-448e-a59d-e02430d93250`), which transitioned to `inspection_status: completed` with full technology detection.
5. All 51 automated unit and integration tests are passing (16 Phase 1 tests + 35 Phase 2 tests).

---

## 2. Root Cause Analysis

### A. The Defect
When PowerShell's `Compress-Archive` packages directories on Windows, it encodes internal entry paths using Windows directory separators (`\`), such as:
- `package.json`
- `index.html`
- `src\App.jsx`
- `src\main.jsx`

`node-stream-zip` contains a built-in pre-flight check in `validateFileName()`:
```javascript
// node_stream_zip.js
if (/\\/.test(fileName)) {
    throw new Error('Malicious entry: ' + fileName);
}
```
Because of this regex check, any ZIP archive with Windows backslashes in its Central Directory caused `zip.entries()` to throw `Error: Malicious entry: src\App.jsx`. In `SecureArchiveExtractor`, this caught error was classified as `CORRUPT_CENTRAL_DIRECTORY`.

### B. Secondary Test Fixture CRC Mismatch
In the test suite helper `zip-builder.ts`, in-memory test archives wrote `0` as a placeholder for CRC-32 checksums. While previous tests checked only headers without streaming data, Phase 2 data streaming checks CRC-32 on decompression, triggering `Error: Invalid CRC`.

---

## 3. Technical Corrections

### A. Extractor (`apps/api/src/modules/archive-inspection/extractor.ts`)
- Configured `node-stream-zip` with `skipEntryNameValidation: true`:
  ```typescript
  zip = new StreamZip.async({
    file: this.archivePath,
    skipEntryNameValidation: true,
  });
  ```
- All path validation responsibilities are explicitly owned by SentinelAudit's security-hardened `ArchivePathValidator`.
- Prevented recursive extraction of nested archives by skipping extraction if the file extension matches archive types (`.zip`, `.tar`, `.gz`, etc.) while recording them in `skippedEntries`.

### B. Path Validator (`apps/api/src/modules/archive-inspection/path-validator.ts`)
- Added uniform separator normalization prior to path boundary checks:
  ```typescript
  // Convert backslashes to forward slashes for uniform analysis
  const uniformRelative = entryName.replace(/\\/g, '/');
  const normalizedRelative = path.normalize(uniformRelative).replace(/^(\.\.[/\\])+/, '');
  ```
- Strict checks retained:
  - Rejects UNC paths (`\\server\share`)
  - Rejects Windows drive paths (`C:\...`, `D:\...`)
  - Rejects absolute paths (`/...`, `\...`)
  - Rejects path traversal sequences (`../`, `..\`)
  - Enforces workspace boundary containment (`resolved.startsWith(expectedPrefix)`)
  - Enforces case-insensitive duplicate and collision detection via `Set<string>`.

### C. In-Memory Test ZIP Builder (`apps/api/src/test-helpers/zip-builder.ts`)
- Integrated native Node.js IEEE 802.3 CRC-32 checksum generation via `node:zlib.crc32(contentBuf)`.
- Populated both local file headers and central directory headers with accurate CRC-32 values.

### D. Vitest Process Isolation (`apps/api/vitest.config.ts`)
- Configured `pool: 'forks'` with `singleFork: false` to isolate SQLite database instances across test suites and avoid concurrent WAL lock contentions during test runs.

---

## 4. Security Protections Preserved

All Phase 2 security invariants remain strictly enforced with zero compromises:

| Protection | Configured Limit | Verification Status |
| :--- | :--- | :--- |
| **ZIP Slip Traversal** | Rejects `../`, `..\`, absolute, UNC, drive paths | Verified (Tests 13–17) |
| **Symbolic Link Guard** | Detects and rejects `S_IFLNK` (`0o120000`) | Verified (Test 18) |
| **Archive Size Limit** | 50 MB compressed | Verified |
| **Max Uncompressed Size** | 500 MB cumulative | Verified (Test 22) |
| **Individual File Limit** | 100 MB per file | Verified (Test 24) |
| **Max Entries** | 20,000 entries | Verified (Test 21) |
| **Compression Ratio Guard** | Max 100:1 ratio (Zip bomb rejection) | Verified (Test 23) |
| **Max Path Length** | 240 characters | Verified |
| **Duplicate / Case Collision** | Rejects identical or case-collision paths | Verified (Tests 25–26) |
| **Safe Metadata Reading** | XXE protection in XML, YAML bomb protection, 1MB limit | Verified (Tests 28, 30, 31) |
| **Extraction Permissions** | Files written with `0o644` (non-executable), dirs `0o755` | Verified |
| **Execution Policy** | ZERO execution of target source code | Verified |

---

## 5. Verification & Test Results

### A. Automated Test Suite (Vitest)
```
 ✓ src/audit.test.ts (16 tests)
 ✓ src/inspection.test.ts (35 tests)

 Test Files  2 passed (2)
      Tests  51 passed (51)
```

### B. Real PowerShell Archive Verification
The four sample projects in `phase2-test-projects/` generated by Windows PowerShell `Compress-Archive` were verified:
1. `react-project.zip`:
   - Files extracted: 4 (`package.json`, `index.html`, `src/App.jsx`, `src/main.jsx`)
   - Technologies detected: `React (^18.2.0)`, `Vite (^5.0.0)`, `Node.js`
   - Languages detected: `JavaScript`, `HTML`
2. `static-website.zip`:
   - Files extracted: 3 (`index.html`, `style.css`, `script.js`)
   - Technologies detected: `HTML5 / Static Website`
3. `node-express-project.zip`:
   - Files extracted: 2 (`package.json`, `src/server.js`)
   - Technologies detected: `Node.js`, `Express (^4.19.2)`
4. `python-project.zip`:
   - Files extracted: 2 (`requirements.txt`, `app.py`)
   - Technologies detected: `Python`, `Flask (==3.0.0)`

### C. Resolution of Original Failed Audit
- **Audit ID**: `230206ad-9ba1-448e-a59d-e02430d93250`
- **Initial State**: `failed` (`CORRUPT_CENTRAL_DIRECTORY`)
- **State After Fix**: `completed`
- **Detected Components**: Root Application (Full-stack)
- **Detected Technologies**: `Node.js`, `React (^18.2.0)`, `Vite (^5.0.0)`
- **Error Code / Message**: `null`

### D. Static Typing & Production Build
- `npm run typecheck`: Passed across `@sentinelaudit/contracts`, `@sentinelaudit/api`, `@sentinelaudit/web`.
- `npm run build`: Production build succeeded with zero errors.

---

## 6. Known Limitations
- Password-encrypted archives remain rejected by design (`ENCRYPTED_ARCHIVE`).
- Archives exceeding 50 MB compressed or 500 MB uncompressed remain rejected by design (`ARCHIVE_TOO_LARGE`, `EXCESSIVE_TOTAL_SIZE`).
- Phase 2 remains strictly limited to static technology detection; no vulnerability scanning or external network access is performed.
