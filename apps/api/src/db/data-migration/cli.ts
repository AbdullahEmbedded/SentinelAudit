// ============================================================
// SentinelAudit — SQLite-to-PostgreSQL Data Migration CLI
// Subcommands: inspect | export | validate | dry-run | import | verify
// ============================================================

import process from 'node:process';
import type { IDatabaseAdapter } from '../adapter.js';
import { PostgresDatabaseAdapter } from '../postgres-adapter.js';
import { sanitizeMigrationErrorMessage } from '../postgres-migrations.js';
import { exportSqliteDatabase, inspectSqliteDatabase } from './exporter.js';
import { loadAndValidateExportFile } from './validator.js';
import { dryRunImport, importExportBundle } from './importer.js';
import { formatVerificationReport, verifyMigration } from './verifier.js';

interface CliArgs {
  command: string;
  flags: Record<string, string | boolean>;
}

function parseCliArgs(argv: string[]): CliArgs {
  const [command = 'help', ...rest] = argv;
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg.startsWith('--')) continue;
    const eqIdx = arg.indexOf('=');
    if (eqIdx > 2) {
      flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      continue;
    }
    const key = arg.slice(2);
    const next = rest[i + 1];
    if (next !== undefined && !next.startsWith('--')) {
      flags[key] = next;
      i++;
    } else {
      flags[key] = true;
    }
  }
  return { command, flags };
}

function requireFlag(flags: Record<string, string | boolean>, name: string): string {
  const val = flags[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing required argument --${name}`);
  }
  return val.trim();
}

function createTargetPostgresAdapter(flags: Record<string, string | boolean>): IDatabaseAdapter {
  const url = typeof flags['target-url'] === 'string' && flags['target-url'].trim()
    ? flags['target-url'].trim()
    : (process.env.DATABASE_URL || '').trim();
  if (!url) {
    throw new Error('Target PostgreSQL connection string is required via --target-url or DATABASE_URL.');
  }
  const sslDisabled = flags['no-ssl'] === true || process.env.DB_SSL === 'false';
  return new PostgresDatabaseAdapter({
    connectionString: url,
    ssl: !sslDisabled,
  });
}

function printHelp(): void {
  console.log(`SentinelAudit SQLite-to-PostgreSQL Data Migration Utility

Usage:
  npm run db:migrate-data -- <command> [options]

Commands:
  inspect   --source <sqlite.db> [--json]
  export    --source <sqlite.db> --out <export.json> [--json]
  validate  --input <export.json> [--json]
  dry-run   --input <export.json> [--target-url <postgres-url>] [--json]
  import    --input <export.json> [--target-url <postgres-url>] [--batch-size <n>] [--resume] [--json]
  verify    --input <export.json> [--target-url <postgres-url>] [--json]
`);
}

async function main(): Promise<void> {
  const { command, flags } = parseCliArgs(process.argv.slice(2));
  const asJson = flags.json === true;

  if (command === 'help' || flags.help === true) {
    printHelp();
    return;
  }

  if (command === 'inspect') {
    const source = requireFlag(flags, 'source');
    const report = inspectSqliteDatabase(source);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'export') {
    const source = requireFlag(flags, 'source');
    const out = requireFlag(flags, 'out');
    const bundle = exportSqliteDatabase(source, { outputPath: out });
    const summary = {
      batchId: bundle.batchId,
      exportedAt: bundle.exportedAt,
      schemaVersion: bundle.source.schemaVersion,
      counts: bundle.counts,
      quarantinedCount: bundle.quarantined.length,
      excludedCounts: bundle.excludedCounts,
      payloadSha256: bundle.integrity.payloadSha256,
      warnings: bundle.warnings,
      outputPath: out,
    };
    console.log(
      asJson
        ? JSON.stringify(summary, null, 2)
        : `Exported batch ${summary.batchId} to ${out} (checksum=${summary.payloadSha256}, quarantined=${summary.quarantinedCount}).`
    );
    return;
  }

  if (command === 'validate') {
    const input = requireFlag(flags, 'input');
    const { validation } = loadAndValidateExportFile(input);
    console.log(JSON.stringify(validation, null, 2));
    if (!validation.valid) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'dry-run' || command === 'import' || command === 'verify') {
    const input = requireFlag(flags, 'input');
    const { bundle, validation } = loadAndValidateExportFile(input);
    if (!bundle) {
      console.error(JSON.stringify(validation, null, 2));
      process.exitCode = 1;
      return;
    }

    const adapter = createTargetPostgresAdapter(flags);
    try {
      if (command === 'dry-run') {
        const report = await dryRunImport(bundle, adapter);
        console.log(JSON.stringify(report, null, 2));
        if (!report.canImport) process.exitCode = 1;
        return;
      }

      if (command === 'import') {
        const batchSize =
          typeof flags['batch-size'] === 'string' ? Number(flags['batch-size']) : 100;
        const allowResume = flags.resume === true;
        const res = await importExportBundle(bundle, adapter, { batchSize, allowResume });
        console.log(
          asJson ? JSON.stringify(res, null, 2) : formatVerificationReport(res.verification)
        );
        return;
      }

      const verification = await verifyMigration(bundle, adapter);
      console.log(asJson ? JSON.stringify(verification, null, 2) : formatVerificationReport(verification));
      if (!verification.passed) process.exitCode = 1;
      return;
    } finally {
      await adapter.close();
    }
  }

  printHelp();
  process.exitCode = 1;
}

if (process.argv[1] && (process.argv[1].endsWith('cli.ts') || process.argv[1].endsWith('cli.js'))) {
  main().catch((err) => {
    console.error(`[SentinelAudit Data Migration] Error: ${sanitizeMigrationErrorMessage(err)}`);
    process.exit(1);
  });
}
