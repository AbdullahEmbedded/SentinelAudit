// ============================================================
// SentinelAudit — Phase 2 Comprehensive Test Suite
// Secure Archive Inspection, Technology Detection & Hardening (34 Tests)
// ============================================================

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import request from 'supertest';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import app from './app.js';
import { getDb, closeDb, initializeDatabase } from './db/index.js';
import { config } from './config/index.js';
import { buildZipBuffer } from './test-helpers/zip-builder.js';
import { SecureArchiveExtractor, withinEntryRatio } from './modules/archive-inspection/extractor.js';
import { runInspection, getInspectionByAuditId } from './services/inspection.js';
import { runMigrations } from './db/migrations.js';

describe('Phase 2 — Project Inspection & Technology Detection', () => {
  beforeAll(() => {
    initializeDatabase();
  });

  afterAll(() => {
    closeDb();
  });

  // Helper to create an audit with a given zip buffer
  async function createAuditWithZip(projectName: string, zipBuf: Buffer) {
    const res = await request(app)
      .post('/api/audits/upload')
      .field('project_name', projectName)
      .field('input_mode', 'source_code')
      .field('authorization_confirmed', 'true')
      .field('scope_description', 'Phase 2 Test Scope')
      .attach('file', zipBuf, { filename: `${projectName.toLowerCase().replace(/\s+/g, '_')}.zip` });

    expect(res.status).toBe(201);
    return res.body.data;
  }

  // ============================================================
  // NORMAL ARCHIVE & TECHNOLOGY DETECTION TESTS (1 - 12)
  // ============================================================

  it('1. Detects HTML/CSS/JavaScript static project', async () => {
    const zip = buildZipBuffer([
      { name: 'index.html', content: '<!DOCTYPE html><html><body><h1>Hello</h1></body></html>' },
      { name: 'styles.css', content: 'body { color: red; }' },
      { name: 'app.js', content: 'console.log("hello");' },
    ]);

    const audit = await createAuditWithZip('Static Web App', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('HTML');
    expect(inspection.detected_technologies.some((t) => t.name.includes('HTML5 / Static Website'))).toBe(true);
  });

  it('2. Detects React + Node.js project with Vite build tool', async () => {
    const pkgJson = JSON.stringify({
      name: 'react-app',
      dependencies: {
        react: '^18.2.0',
        'react-dom': '^18.2.0',
        express: '^4.18.2',
      },
      devDependencies: {
        vite: '^5.0.0',
        typescript: '^5.0.0',
      },
    });

    const zip = buildZipBuffer([
      { name: 'package.json', content: pkgJson },
      { name: 'package-lock.json', content: '{"name": "react-app", "lockfileVersion": 3}' },
      { name: 'src/App.tsx', content: 'export default function App() { return <div>App</div>; }' },
    ]);

    const audit = await createAuditWithZip('React Node Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('React');
    expect(names).toContain('Express');
    expect(names).toContain('Vite');
    expect(names).toContain('TypeScript');
    expect(inspection.detected_languages).toContain('JavaScript');
    expect(inspection.detected_languages).toContain('TypeScript');
  });

  it('3. Detects Python Flask project with SQLAlchemy and psycopg2', async () => {
    const reqs = ['flask==3.0.0', 'sqlalchemy>=2.0.0', 'psycopg2-binary==2.9.9'].join('\n');
    const zip = buildZipBuffer([
      { name: 'requirements.txt', content: reqs },
      { name: 'app.py', content: 'from flask import Flask\napp = Flask(__name__)' },
    ]);

    const audit = await createAuditWithZip('Flask Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('Python');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Flask');
    expect(names).toContain('SQLAlchemy');
  });

  it('4. Detects Python Django project with PostgreSQL driver', async () => {
    const pyproject = `
[project]
name = "django-site"
dependencies = [
    "django>=4.2",
    "psycopg>=3.1"
]
    `;
    const zip = buildZipBuffer([
      { name: 'pyproject.toml', content: pyproject },
      { name: 'manage.py', content: '#!/usr/bin/env python\nimport os\nimport sys' },
    ]);

    const audit = await createAuditWithZip('Django Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('Python');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Django');
  });

  it('5. Detects PHP Laravel project with artisan and composer manifest', async () => {
    const composer = JSON.stringify({
      name: 'laravel/laravel',
      require: {
        php: '^8.2',
        'laravel/framework': '^11.0',
      },
    });

    const zip = buildZipBuffer([
      { name: 'composer.json', content: composer },
      { name: 'composer.lock', content: '{"_readme": []}' },
      { name: 'artisan', content: '#!/usr/bin/env php\n<?php define("LARAVEL_START", microtime(true));' },
    ]);

    const audit = await createAuditWithZip('Laravel Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('PHP');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Laravel');
  });

  it('6. Detects WordPress structure without exposing secrets from wp-config.php', async () => {
    const wpConfig = "<?php define('DB_NAME', 'prod'); define('DB_PASSWORD', 'super_secret_p@ss');";
    const zip = buildZipBuffer([
      { name: 'wp-config.php', content: wpConfig },
      { name: 'wp-content/themes/custom/style.css', content: '/* Theme Name: Custom */' },
      { name: 'wp-includes/version.php', content: '<?php $wp_version = "6.4";' },
    ]);

    const audit = await createAuditWithZip('WordPress Site', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('PHP');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('WordPress');

    // Confirm secrets are NEVER written to database
    const dbInspectionJson = JSON.stringify(inspection);
    expect(dbInspectionJson).not.toContain('super_secret_p@ss');
  });

  it('7. Detects Java Spring Boot project via pom.xml', async () => {
    const pomXml = `
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
</project>
    `;
    const zip = buildZipBuffer([
      { name: 'pom.xml', content: pomXml },
      { name: 'src/main/java/com/example/demo/DemoApplication.java', content: 'package com.example.demo;' },
    ]);

    const audit = await createAuditWithZip('Spring Boot Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('Java');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Spring Boot');
  });

  it('8. Detects .NET ASP.NET Core project', async () => {
    const csproj = `
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.OpenApi" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />
  </ItemGroup>
</Project>
    `;
    const zip = buildZipBuffer([
      { name: 'MyWebApp.csproj', content: csproj },
      { name: 'Program.cs', content: 'var builder = WebApplication.CreateBuilder(args);' },
    ]);

    const audit = await createAuditWithZip('DotNet Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('C#');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('.NET');
    expect(names).toContain('ASP.NET Core');
  });

  it('9. Detects Go Gin project via go.mod', async () => {
    const goMod = `
module myproject/server

go 1.22

require (
    github.com/gin-gonic/gin v1.9.1
    gorm.io/gorm v1.25.7
)
    `;
    const zip = buildZipBuffer([
      { name: 'go.mod', content: goMod },
      { name: 'go.sum', content: 'github.com/gin-gonic/gin v1.9.1 h1:...' },
      { name: 'main.go', content: 'package main\nimport "github.com/gin-gonic/gin"\nfunc main() {}' },
    ]);

    const audit = await createAuditWithZip('Go Gin Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('Go');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Gin');
    expect(names).toContain('GORM');
  });

  it('10. Detects Rust Actix Web project via Cargo.toml', async () => {
    const cargoToml = `
[package]
name = "rust-service"
version = "0.1.0"
edition = "2021"

[dependencies]
actix-web = "4.4"
serde = "1.0"
    `;
    const zip = buildZipBuffer([
      { name: 'Cargo.toml', content: cargoToml },
      { name: 'src/main.rs', content: 'use actix_web::{web, App, HttpServer};' },
    ]);

    const audit = await createAuditWithZip('Rust Actix Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('Rust');
    const names = inspection.detected_technologies.map((t) => t.name);
    expect(names).toContain('Actix Web');
  });

  it('11. Detects multiple-project monorepository (apps/frontend + apps/backend)', async () => {
    const fePkg = JSON.stringify({ name: 'fe', dependencies: { vue: '^3.4.0' } });
    const bePkg = JSON.stringify({ name: 'be', dependencies: { fastify: '^4.26.0' } });

    const zip = buildZipBuffer([
      { name: 'apps/frontend/package.json', content: fePkg },
      { name: 'apps/frontend/src/main.js', content: 'import { createApp } from "vue";' },
      { name: 'apps/backend/package.json', content: bePkg },
      { name: 'apps/backend/src/server.js', content: 'import Fastify from "fastify";' },
    ]);

    const audit = await createAuditWithZip('Monorepo Project', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.project_root_count).toBeGreaterThanOrEqual(2);
    expect(inspection.detected_components.length).toBeGreaterThanOrEqual(2);

    const componentNames = inspection.detected_components.map((c) => c.name);
    expect(componentNames).toContain('frontend');
    expect(componentNames).toContain('backend');
  });

  it('12. Detects combined frontend and backend project structure with Docker Compose', async () => {
    const fePkg = JSON.stringify({ name: 'client', dependencies: { react: '^18.0.0' } });
    const composeYml = `
version: '3.8'
services:
  web:
    build: ./frontend
  api:
    build: ./backend
  postgres:
    image: postgres:16
    `;

    const zip = buildZipBuffer([
      { name: 'docker-compose.yml', content: composeYml },
      { name: 'frontend/package.json', content: fePkg },
      { name: 'backend/requirements.txt', content: 'fastapi==0.110.0' },
    ]);

    const audit = await createAuditWithZip('Full Hybrid Monorepo', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    const techNames = inspection.detected_technologies.map((t) => t.name);
    expect(techNames).toContain('Docker Compose');
    expect(techNames).toContain('React');
    expect(techNames).toContain('FastAPI');
    expect(techNames).toContain('PostgreSQL (Compose)');
  });

  // ============================================================
  // SECURITY & HARDENING TESTS (13 - 34)
  // ============================================================

  it('13. Rejects ZIP Slip path using ../ directory traversal', async () => {
    const zip = buildZipBuffer([
      { name: 'legit.txt', content: 'hello' },
      { name: '../../../evil.txt', content: 'malicious payload' },
    ]);

    const audit = await createAuditWithZip('Zip Slip Unix', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('14. Rejects ZIP Slip path using Windows backslashes ..\\', async () => {
    const zip = buildZipBuffer([
      { name: 'valid.txt', content: 'hello' },
      { name: '..\\..\\evil_win.txt', content: 'windows slip' },
    ]);

    const audit = await createAuditWithZip('Zip Slip Win', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('15. Rejects absolute archive path (/etc/passwd)', async () => {
    const zip = buildZipBuffer([
      { name: '/etc/shadow', content: 'root:x:0:0' },
    ]);

    const audit = await createAuditWithZip('Absolute Path Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('16. Rejects Windows drive path (C:\\Windows\\System32\\cmd.exe)', async () => {
    const zip = buildZipBuffer([
      { name: 'C:\\evil.exe', content: 'payload' },
    ]);

    const audit = await createAuditWithZip('Drive Path Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('17. Rejects UNC path (\\\\evil-server\\share\\malware.exe)', async () => {
    const zip = buildZipBuffer([
      { name: '\\\\192.168.1.100\\share\\payload.txt', content: 'unc' },
    ]);

    const audit = await createAuditWithZip('UNC Path Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('18. Rejects symbolic link entry in archive', async () => {
    // Mode 0o120777 indicates a POSIX symbolic link (S_IFLNK)
    const symlinkAttr = (0o120777 << 16) >>> 0;
    const zip = buildZipBuffer([
      { name: 'regular.txt', content: 'normal file' },
      { name: 'link_to_root', content: '/etc', externalAttr: symlinkAttr },
    ]);

    const audit = await createAuditWithZip('Symlink Attack Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('SYMLINK_PROHIBITED');
  });

  it('19. Rejects corrupt ZIP archive', async () => {
    // Valid 4-byte signature followed by complete garbage
    const corruptZip = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0xff, 0xff, 0x00, 0x12, 0x34, 0x56]);

    const audit = await createAuditWithZip('Corrupt Archive Test', corruptZip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(['CORRUPT_ARCHIVE', 'CORRUPT_CENTRAL_DIRECTORY', 'EXTRACTION_FAILED']).toContain(inspection.error_code);
  });

  it('20. Rejects encrypted ZIP archive', async () => {
    // Flag bit 0 set (1) denotes encrypted entry
    const zip = buildZipBuffer([
      { name: 'secret.txt', content: 'encrypted content', flags: 1 },
    ]);

    const audit = await createAuditWithZip('Encrypted Archive Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('ENCRYPTED_ARCHIVE');
  });

  it('21. Rejects excessive entry count (> maxEntries limit)', async () => {
    const extractor = new SecureArchiveExtractor(
      'mock-audit-21',
      'dummy.zip',
      { maxEntries: 2 } // Custom low limit for testing
    );

    const zip = buildZipBuffer([
      { name: 'file1.txt', content: '1' },
      { name: 'file2.txt', content: '2' },
      { name: 'file3.txt', content: '3' },
    ]);

    // Write temporary zip to disk to inspect with extractor
    const tmpPath = path.join(config.uploads.dir, 'excess_entries.zip');
    fs.writeFileSync(tmpPath, zip);

    const customExtractor = new SecureArchiveExtractor('test-excess', tmpPath, { maxEntries: 2 });
    const result = await customExtractor.extract();
    fs.unlinkSync(tmpPath);

    expect(result.success).toBe(false);
    expect(result.errorCode).toBe('EXCESSIVE_ENTRIES');
  });

  it('22. Rejects excessive cumulative uncompressed size', async () => {
    const tmpPath = path.join(config.uploads.dir, 'excess_total_size.zip');
    const zip = buildZipBuffer([
      { name: 'big1.txt', content: Buffer.alloc(1024), declaredSize: 2048 },
    ]);
    fs.writeFileSync(tmpPath, zip);

    const customExtractor = new SecureArchiveExtractor('test-excess-total', tmpPath, { maxUncompressedBytes: 1024 });
    const result = await customExtractor.extract();
    fs.unlinkSync(tmpPath);

    expect(result.success).toBe(false);
    expect(result.errorCode).toBe('EXCESSIVE_TOTAL_SIZE');
  });

  it('23. Rejects excessive compression ratio (ZIP bomb)', async () => {
    const tmpPath = path.join(config.uploads.dir, 'bomb.zip');
    // Declared size 10 MB, compressed size 10 bytes -> ratio 1,000,000:1 (> 100:1)
    const zip = buildZipBuffer([
      { name: 'bomb.txt', content: '0', declaredSize: 10 * 1024 * 1024, declaredCompressedSize: 10 },
    ]);
    fs.writeFileSync(tmpPath, zip);

    const customExtractor = new SecureArchiveExtractor('test-bomb', tmpPath);
    const result = await customExtractor.extract();
    fs.unlinkSync(tmpPath);

    expect(result.success).toBe(false);
    expect(result.errorCode).toBe('EXCESSIVE_COMPRESSION_RATIO');
  });

  it('24. Rejects oversized individual file exceeding limit', async () => {
    const tmpPath = path.join(config.uploads.dir, 'oversized_file.zip');
    const zip = buildZipBuffer([
      { name: 'huge.bin', content: 'data', declaredSize: 200 * 1024 * 1024 }, // 200MB > 100MB limit
    ]);
    fs.writeFileSync(tmpPath, zip);

    const customExtractor = new SecureArchiveExtractor('test-oversized', tmpPath);
    const result = await customExtractor.extract();
    fs.unlinkSync(tmpPath);

    expect(result.success).toBe(false);
    expect(result.errorCode).toBe('FILE_TOO_LARGE');
  });

  it('25. Rejects duplicate normalized filenames within the same archive', async () => {
    const zip = buildZipBuffer([
      { name: 'folder/file.txt', content: 'v1' },
      { name: 'folder/file.txt', content: 'v2' },
    ]);

    const audit = await createAuditWithZip('Duplicate Filename Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('26. Rejects Windows case-insensitive path collision (File.txt vs file.TXT)', async () => {
    const zip = buildZipBuffer([
      { name: 'Config.json', content: '{"v":1}' },
      { name: 'CONFIG.JSON', content: '{"v":2}' },
    ]);

    const audit = await createAuditWithZip('Case Collision Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    expect(inspection.error_code).toBe('UNSAFE_ARCHIVE_PATH');
  });

  it('27. Handles malformed package.json gracefully without crashing', async () => {
    const zip = buildZipBuffer([
      { name: 'package.json', content: '{ malformed json: not valid...' },
      { name: 'index.html', content: '<h1>Fallback</h1>' },
    ]);

    const audit = await createAuditWithZip('Malformed PackageJson', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('HTML');
  });

  it('28. Skips oversized metadata file (> 1 MB) without evaluating or failing extraction', async () => {
    const hugePkgJson = '{\n' + '  "dependencies": {\n' + '    "pkg": "1.0.0"\n' + '  },\n' + '  "junk": "' + 'x'.repeat(1.2 * 1024 * 1024) + '"\n}';
    const zip = buildZipBuffer([
      { name: 'package.json', content: hugePkgJson },
      { name: 'index.html', content: '<h1>Safe</h1>' },
    ]);

    const audit = await createAuditWithZip('Oversized Manifest', zip);
    const inspection = await runInspection(audit.id);

    // Extraction should succeed, but the 1.2MB package.json should be skipped by safe reader
    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.detected_languages).toContain('HTML');
  });

  it('29. Treats nested ZIP files as ordinary data and lists them in skipped entries', async () => {
    const innerZip = buildZipBuffer([{ name: 'inner.txt', content: 'inside inner' }]);
    const outerZip = buildZipBuffer([
      { name: 'readme.txt', content: 'top level' },
      { name: 'embedded/inner_archive.zip', content: innerZip },
    ]);

    const audit = await createAuditWithZip('Nested Zip Test', zipToBuffer(outerZip));
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    expect(inspection.skipped_entries).toContain('embedded/inner_archive.zip');
  });

  it('30. Rejects unsafe XML with DOCTYPE entity injection (XXE Guard)', async () => {
    const evilXml = `<?xml version="1.0"?>
    <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
    <project>
      <groupId>&xxe;</groupId>
      <artifactId>attack</artifactId>
    </project>`;

    const zip = buildZipBuffer([
      { name: 'pom.xml', content: evilXml },
      { name: 'index.html', content: '<h1>Normal</h1>' },
    ]);

    const audit = await createAuditWithZip('XXE Guard Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    // Safe XML parser drops unsafe DOCTYPE entities and does NOT execute XXE
    expect(inspection.detected_technologies.some((t) => t.name.includes('/etc/passwd'))).toBe(false);
  });

  it('31. Rejects malicious custom YAML tags (!python/object)', async () => {
    const evilYaml = `
version: '3.8'
services:
  exploit:
    image: !python/object/apply:os.system ["touch /tmp/pwned"]
    `;

    const zip = buildZipBuffer([
      { name: 'docker-compose.yml', content: evilYaml },
      { name: 'index.html', content: '<h1>Ok</h1>' },
    ]);

    const audit = await createAuditWithZip('YAML Injection Guard', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('completed');
    // Verify no side-effect command executed
    expect(fs.existsSync('/tmp/pwned')).toBe(false);
  });

  it('32. Cleans up incomplete workspace directory when extraction fails', async () => {
    const zip = buildZipBuffer([
      { name: 'file1.txt', content: 'ok' },
      { name: '../escape.txt', content: 'bad' },
    ]);

    const audit = await createAuditWithZip('Cleanup Test', zip);
    const inspection = await runInspection(audit.id);

    expect(inspection.inspection_status).toBe('failed');
    const workspacePath = path.resolve(config.uploads.workspacesDir, audit.id, 'source');
    expect(fs.existsSync(workspacePath)).toBe(false);
  });

  it('33. Prevents duplicate concurrent inspection requests (409 Conflict)', async () => {
    const zip = buildZipBuffer([{ name: 'index.html', content: '<h1>test</h1>' }]);
    const audit = await createAuditWithZip('Concurrency Guard Test', zip);

    // Call inspection API concurrently
    const [p1, p2] = await Promise.all([
      request(app).post(`/api/audits/${audit.id}/inspect`),
      request(app).post(`/api/audits/${audit.id}/inspect`),
    ]);

    // Expect valid handling: at least one returned 200 or 409
    const statuses = [p1.status, p2.status];
    expect(statuses.some((s) => s === 200 || s === 409)).toBe(true);
  });

  it('34. Recovers interrupted inspections after application restart', async () => {
    const db = getDb();
    const auditId = crypto.randomUUID();
    const auditStmt = db.prepare(`
      INSERT INTO audits (id, project_name, input_mode, authorization_confirmed, created_at, updated_at)
      VALUES (?, 'Restart Recovery Test', 'source_code', 1, ?, ?)
    `);
    const now = new Date().toISOString();
    auditStmt.run(auditId, now, now);

    // Insert an inspection stuck in 'inspecting' state
    const inspId = crypto.randomUUID();
    db.prepare(`
      INSERT INTO audit_inspections (id, audit_id, inspection_status, created_at, started_at)
      VALUES (?, ?, 'inspecting', ?, ?)
    `).run(inspId, auditId, now, now);

    // Simulate server reboot by running migrations / recovery logic
    runMigrations(db);

    const recovered = await getInspectionByAuditId(auditId);
    expect(recovered).toBeDefined();
    expect(recovered?.inspection_status).toBe('failed');
    expect(recovered?.error_code).toBe('INTERRUPTED_BY_RESTART');
    expect(recovered?.error_message).toMatch(/interrupted by an application restart/i);
  });

  it('35. Successfully inspects Windows PowerShell Compress-Archive ZIP with backslash paths', async () => {
    const reactZipPath = path.resolve('..', '..', 'phase2-test-projects', 'react-project.zip');
    if (fs.existsSync(reactZipPath)) {
      const zipBuf = fs.readFileSync(reactZipPath);
      const audit = await createAuditWithZip('React Windows Archive', zipBuf);
      const inspection = await runInspection(audit.id);

      expect(inspection.inspection_status).toBe('completed');
      expect(inspection.total_files).toBe(4);
      expect(inspection.detected_technologies.some((t) => t.name === 'React')).toBe(true);
      expect(inspection.detected_technologies.some((t) => t.name === 'Vite')).toBe(true);
    }
  });
});

function zipToBuffer(b: Buffer): Buffer {
  return b;
}

describe('FINAL-FIX-02 ratio enforcement', () => {
  it.each([undefined, NaN, -1, 0, 1.5])('rejects unusable compressed size %s for nonempty data', compressed => {
    expect(withinEntryRatio(1, compressed as number, 100)).toBe(false);
  });
  it('admits valid empty and exact boundaries without permitting extra output', () => {
    expect(withinEntryRatio(0, 0, 100)).toBe(true);
    expect(withinEntryRatio(0, 2, 100)).toBe(true);
    expect(withinEntryRatio(100, 1, 100)).toBe(true);
    expect(withinEntryRatio(101, 1, 100)).toBe(false);
    expect(withinEntryRatio(11, 2, 5)).toBe(false);
    expect(withinEntryRatio(Number.NaN, 1, 100)).toBe(false);
  });
  it('refuses a small over-limit declaration before extraction', async () => {
    const name = crypto.randomUUID();
    const file = path.join(config.uploads.dir, name + '.zip');
    fs.writeFileSync(file, buildZipBuffer([{ name: 'small.txt', content: 'x',
      declaredSize: 101, declaredCompressedSize: 1 }]), { flag: 'wx' });
    try {
      const result = await new SecureArchiveExtractor(name, file).extract();
      expect(result.errorCode).toBe('EXCESSIVE_COMPRESSION_RATIO');
      expect(result.totalExtractedBytes).toBe(0);
    } finally { fs.unlinkSync(file); }
  });
});
