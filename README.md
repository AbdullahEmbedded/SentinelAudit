# SentinelAudit

> **Automated Website Security Auditor and Fixer** — Local-first security auditing platform for web applications.

---

## Visual & Architecture Highlights

- **Aesthetic**: Premium futuristic cybersecurity dashboard with near-black `#060607` background, glowing violet/magenta light ribbons, and electric-cyan (`#08CFFE`) accents.
- **Local-First**: Binds strictly to `127.0.0.1`. All audit history persists locally in SQLite.
- **Safe Ingestion**: Uploaded ZIP archives are signature-verified (magic bytes `PK\x03\x04`), randomized on disk, isolated outside public web directories, and never extracted or executed in Phase 1.
- **Strict Scope**: Zero outbound requests in Phase 1. URLs are validated syntactically only. Authorization confirmation is mandatory.

---

## Project Structure

```
sentinelaudit/
├── apps/
│   ├── api/          # Express 5 + SQLite backend (Port 4170)
│   └── web/          # React + Vite + TypeScript frontend (Port 5173)
├── packages/
│   └── contracts/    # Shared TypeScript contracts and interfaces
├── data/             # Local database and private upload storage
├── docs/             # Technical specifications & architecture guides
```

---

## Getting Started

### Prerequisites

- **Node.js**: v20+ (Verified on Node.js v26.13.1)
- **npm**: v10+ (Verified on npm 11.20.0)

### Installation

Clone the repository and install dependencies:

```bash
npm install
```

### Build & Typecheck

```bash
# Typecheck all workspaces
npm run typecheck

# Build contracts, api, and web
npm run build
```

### Running the Application

To start both the API server (`http://127.0.0.1:4170`) and the Vite web dashboard (`http://127.0.0.1:5173`):

```bash
npm run dev
```

Or run them individually:

```bash
# Start backend API (127.0.0.1:4170)
npm run dev:api

# Start frontend dashboard (127.0.0.1:5173)
npm run dev:web
```

### Running Automated Tests

Run the backend and security test suite:

```bash
npm run test
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Service health status, version, and timestamp |
| `GET` | `/api/audits` | Retrieve all audit records (ordered newest first) |
| `GET` | `/api/audits/:id` | Retrieve single audit details |
| `POST` | `/api/audits` | Create audit (JSON mode: URL-only) |
| `POST` | `/api/audits/upload` | Create audit with file upload (multipart: Source Code or Source + URL) |

---

## Phase 1 Security Guarantee

1. **Zero Outbound Requests**: Target URLs are validated for format and scheme only. No network packets are sent to user-supplied targets.
2. **Archive Isolation**: Uploaded ZIPs are validated by header signature, stored in a private directory with random UUID hashes, and are never unzipped or executed.
3. **Ethical Gate**: Authorization confirmation is strictly required for every audit creation.
4. **Clean Local Persistence**: All data remains on the user's workstation in `data/sentinelaudit.db`.
