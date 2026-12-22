# SentinelAudit

[University website](https://sentinelaudit.pages.dev) · [Source](https://github.com/AbdullahEmbedded/SentinelAudit)

Security findings are difficult to act on when evidence, remediation and report history live in different tools. SentinelAudit organizes an audit from creation through findings, recommended fixes and downloadable reports. The university edition lets a reviewer explore that workflow without uploading a project or targeting an external system.

**Release status** — This source describes a candidate. The website may still serve the earlier frontend. University audits use predefined synthetic examples. They cannot establish whether a real system is secure.

## Architecture

```mermaid
flowchart LR
  U[Browser] --> P[Cloudflare Pages · React and Vite]
  P -->|same origin /api| F[Pages Function]
  F -->|HTTPS with edge authentication| A[Render · Express]
  A -->|TLS| D[(Neon PostgreSQL)]
  U -->|Sign in| G[Google Identity Services]
  A -->|Public signing keys| G
```

The TypeScript workspaces contain the interface in apps/web, API and local worker in apps/api, and shared contracts in packages/contracts. The hosted entry point server.mjs narrows the API. access.mjs handles [Google identity challenges](docs/Google.md), database sessions and owner decisions. The core development application also supports SQLite and local audit processing. No scanner worker belongs in the university service.

## Local development

Use an isolated checkout, a private empty data directory and a supported Node.js runtime with node:sqlite and npm workspaces. The historical verification environment used Node 26.15.0. The package engine minimum alone does not guarantee compatibility. Review the lockfile and native dependencies before installation. Supply local variables from .env.example through the process environment. Never use hosted credentials locally.

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build --workspace=packages/contracts
npm run typecheck
npm run typecheck:test --workspace=apps/web
npm run db:init
npm run dev
```

Use only disposable SQLite for these commands. Unset DATABASE_URL and VITE_UNIVERSITY. Open http://127.0.0.1:5173 with the API on loopback port 4170. Stop both processes with Ctrl+C and check both ports are closed. This starts the core development services. Hosted Google sign-in requires the separate deployment configuration. Do not start workers or scanners. If a platform requires install scripts, stop and review those dependencies first.

## Verification and limits

See [testing](docs/Testing.md) for commands and scope. The candidate inputs previously passed four type checks, 940 application checks, 20 additional backend checks, four routing scenarios and three builds with 242 package records. See [verification scope](docs/Verification-scope.md). That evidence predates this repository assembly. It does not certify a deployment, PostgreSQL recovery, Google authentication, browser behavior or scanner accuracy.

Next steps include real managed database verification, identity and access testing, clean Linux packaging and staged browser acceptance. Hosting has no scheduled end date. Free services can sleep. The owner controls registration independently of hosting. Real scanning requires separate qualification.

[API](docs/API.md) · [Data model](docs/Database.md) · [Workflow](docs/Workflow.md) · [Security](docs/Security.md) · [Tools](docs/Scanners.md) · [Deployment and rollback](docs/Deployment.md)