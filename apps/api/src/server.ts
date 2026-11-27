// ============================================================
// SentinelAudit — Server Entry Point
// ============================================================

import app from './app.js';
import { config } from './config/index.js';

const server = app.listen(config.port, config.host, () => {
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

// Graceful shutdown
process.on('SIGTERM', () => {
  console.log('[SentinelAudit] SIGTERM received. Shutting down...');
  server.close();
});

process.on('SIGINT', () => {
  console.log('[SentinelAudit] SIGINT received. Shutting down...');
  server.close();
});
