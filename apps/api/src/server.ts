// ============================================================
// SentinelAudit — Server Entry Point
// ============================================================

import type { Server } from 'node:http';

let server: Server | null = null;

async function startServer(): Promise<void> {
  // app.ts starts initialization on import. Validate before loading it, even with cloud flags.
  const { config, resolveLocalListener } = await import('./config/index.js');
  const { host, port } = resolveLocalListener(process.env);
  if (config.host !== host || config.port !== port) throw new Error('Invalid local listener configuration.');
  const { ensureDatabaseReady, closeDb } = await import('./db/index.js');
  const { default: app } = await import('./app.js');
  await ensureDatabaseReady();

  server = app.listen(port, host, () => {
    console.log('');
    console.log('  ╔══════════════════════════════════════════════╗');
    console.log('  ║                                              ║');
    console.log('  ║   🛡️  SentinelAudit API Server                ║');
    console.log('  ║                                              ║');
    console.log(`  ║   Local:  http://${config.host}:${config.port}        ║`);
    console.log(`  ║   Health: http://${config.host}:${config.port}/api/health  ║`);
    console.log('  ║                                              ║');
    console.log(`  ║   Version: ${config.version}                          ║`);
    console.log('  ║                                              ║');
    console.log('  ╚══════════════════════════════════════════════╝');
    console.log('');
  });
  server.on('error', () => {
    console.error('[SentinelAudit] Local listener failed.');
    closeDb();
    process.exit(1);
  });
}

startServer().catch(() => {
  console.error('[SentinelAudit] Startup failed. Check local configuration and database readiness.');
  process.exit(1);
});

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('[SentinelAudit] SIGTERM received. Shutting down...');
  server?.close();
});

process.on('SIGINT', () => {
  console.log('[SentinelAudit] SIGINT received. Shutting down...');
  server?.close();
});
