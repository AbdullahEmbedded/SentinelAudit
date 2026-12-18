// Windows-only qualification entry point. No application imports before path and adapter checks.
import fs from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import { allowedWrite, data, database, host, origin, port, profileEnvironment, roles, root } from './auth-local-policy.js';

function check(ok: unknown): asserts ok {
  if (!ok) throw new Error('Qualification invariant failed');
}

function powershell(script: string, input = '') {
  return execFileSync('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    ['-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference='Stop';" + script],
    { encoding: 'utf8', input, stdio: ['pipe', 'pipe', 'ignore'] }).trim();
}

function privateTree(dir: string) {
  const stat = fs.lstatSync(dir);
  check(!stat.isSymbolicLink() && fs.realpathSync.native(dir) === dir);
  if (stat.isDirectory()) {
    for (const name of fs.readdirSync(dir)) privateTree(join(dir, name));
  } else check(stat.isFile() && stat.nlink === 1);
}

const email = (role: string) => 'qualification.' + role + '@example.invalid';

async function main() {
  const mode = process.argv[2];
  check(process.platform === 'win32' && (mode === 'provision' || mode === 'serve'));
  const settings = profileEnvironment(process.env);
  for (const key of Object.keys(process.env)) {
    if (/^(AUTH_|VITE_)/i.test(key)) delete process.env[key];
  }
  Object.assign(process.env, settings);
  privateTree(root);
  powershell([
    "$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User",
    "$dir=Get-Item -LiteralPath 'D:\\SentinelAudit-qualification'",
    "foreach($item in @($dir)+@(Get-ChildItem -LiteralPath $dir.FullName -Recurse -Force)){",
    "$acl=Get-Acl -LiteralPath $item.FullName",
    "$rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])",
    "if($rules.Count -ne 1 -or $rules[0].IdentityReference -ne $sid -or $rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl'){exit 1}",
    "if($item.FullName -eq $dir.FullName -and (!$acl.AreAccessRulesProtected -or $rules[0].InheritanceFlags -ne 'ContainerInherit, ObjectInherit')){exit 1}",
    "}"
  ].join('\n'));

  const { config } = await import('./config/index.js');
  check(config.auth.enabled && !config.auth.bootstrapSecret && !config.isProduction &&
    config.host === host && config.port === port && config.db.path === database &&
    config.db.type === 'sqlite' && !config.db.url && config.storage.type === 'local' &&
    !config.storage.blobToken && config.uploads.dir === settings.UPLOAD_DIR &&
    config.uploads.quarantineDir === settings.QUARANTINE_DIR &&
    config.uploads.workspacesDir === settings.WORKSPACES_DIR);
  Object.assign(config.auth, { cookieName: 'sentinel_qualification' });

  if (mode === 'provision') {
    check(fs.readdirSync(root).every(name => name === 'temp' && !fs.readdirSync(settings.TEMP).length));
    fs.mkdirSync(settings.TEMP, { recursive: true });
    for (const dir of [data, settings.UPLOAD_DIR, settings.QUARANTINE_DIR,
      settings.WORKSPACES_DIR]) fs.mkdirSync(dir);
    check(fs.realpathSync.native(data) === data);
    fs.closeSync(fs.openSync(database, 'wx'));
    const db = await import('./db/index.js');
    await db.ensureDatabaseReady();
    const { authService } = await import('./auth/service.js');
    for (const role of roles) {
      const password = randomBytes(24).toString('base64url');
      const encrypted = powershell(
        'ConvertFrom-SecureString (ConvertTo-SecureString ([Console]::In.ReadToEnd()) -AsPlainText -Force)', password);
      check(/^[0-9a-f]{100,}$/i.test(encrypted));
      fs.writeFileSync(join(root, role + '.dpapi'), encrypted, { flag: 'wx' });
      if (role === 'admin') await authService.bootstrapAdmin(email(role), password);
      else await authService.createUser(email(role), password, role);
    }
    db.closeDb();
  }

  // Refuse an empty, incomplete, or substituted database before importing app.ts.
  check(fs.realpathSync.native(database) === database);
  const reader = new DatabaseSync(database, { readOnly: true });
  let register: boolean;
  try {
    const rows = reader.prepare('SELECT email, role FROM users WHERE id <> ? ORDER BY role')
      .all('00000000-0000-0000-0000-000000000001');
    check(rows.length === roles.length && roles.every((role, i) =>
      rows[i].role === role && rows[i].email === email(role)));
    check(reader.prepare("SELECT 1 FROM auth_bootstrap_state b JOIN users u ON u.id=b.admin_user_id WHERE b.id=1 AND u.role='admin'").get());
    const { profileRevision } = await import('./db/authority-migration.js');
    register = profileRevision(reader) === 'register';
  } finally { reader.close(); }
  if (mode === 'provision') {
    console.log('Verified three qualification roles, administrator latch and nine migrations.');
    return;
  }

  // Build the existing UI without reading .env files or using the development proxy.
  const outDir = fs.mkdtempSync(join(settings.TEMP, 'web-'));
  const { build } = await import('vite');
  const react = (await import('@vitejs/plugin-react')).default;
  await build({
    root: 'apps/web', configFile: false, envFile: false, plugins: [react()],
    define: { 'import.meta.env.VITE_API_BASE_URL': JSON.stringify('/api'),
      'import.meta.env.VITE_AUTHORITY_REGISTER': JSON.stringify(register) },
    build: { outDir, copyPublicDir: false, emptyOutDir: false }, logLevel: 'error',
  });
  const { default: api } = await import('./app.js');
  const db = await import('./db/index.js');
  await db.ensureDatabaseReady();
  if (register) api.use('/api', (await import('./routes/authority.js')).authorityRoutes);
  const profile = express();
  profile.disable('x-powered-by');
  profile.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    res.set('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'");
    if (req.headers.host !== host + ':' + port ||
        (req.headers.origin && req.headers.origin !== origin) ||
        (!['GET', 'HEAD'].includes(req.method) && !allowedWrite(req.method, req.path, req.headers.origin))) {
      res.sendStatus(403);
      return;
    }
    if (req.path.startsWith('/api/')) api(req, res);
    else next();
  });
  profile.use(express.static(outDir, { cacheControl: false }));
  profile.get('/{*path}', (_req, res) => res.sendFile(join(outDir, 'index.html')));
  const server = profile.listen(port, host, () => console.log('Authenticated local profile ' + origin));
  server.on('error', () => { console.error('Cannot bind qualification listener.'); process.exit(1); });
  const stop = () => server.close(() => { db.closeDb(); process.exit(0); });
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
}

main().catch(() => {
  console.error('Qualification stopped. Check private storage, account state, configuration and local dependencies.');
  process.exitCode = 1;
});
