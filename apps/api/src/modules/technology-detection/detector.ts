// ============================================================
// SentinelAudit — Technology Detection Engine
// ============================================================

import fs from 'node:fs';
import path from 'node:path';
import type {
  DetectedTechnology,
  TechnologyCategory,
  DetectionConfidence,
} from '@sentinelaudit/contracts';
import { safeReadTextFile, safeParseJson, safeParseXml, safeParseYaml, toPosixPath } from './safe-reader.js';

export interface DetectionContext {
  workspaceDir: string;
  relDir: string; // Directory relative to workspace (e.g. '', 'frontend', 'apps/api')
}

export interface DirectoryDetectionResult {
  languages: Set<string>;
  technologies: DetectedTechnology[];
  manifests: string[];
  lockfiles: string[];
  configFiles: string[];
  apiSpecs: string[];
}

export class TechnologyDetector {
  /**
   * Scans a specific directory within the workspace for all known technologies.
   */
  public detectInDirectory(ctx: DetectionContext): DirectoryDetectionResult {
    const fullDir = path.resolve(ctx.workspaceDir, ctx.relDir);
    const result: DirectoryDetectionResult = {
      languages: new Set<string>(),
      technologies: [],
      manifests: [],
      lockfiles: [],
      configFiles: [],
      apiSpecs: [],
    };

    if (!fs.existsSync(fullDir)) return result;

    const files = fs.readdirSync(fullDir, { withFileTypes: true });
    const fileNames = new Set(files.map((f) => f.name.toLowerCase()));

    // 1. Detect JavaScript / TypeScript / Node.js
    this.detectNode(fullDir, ctx.relDir, fileNames, result);

    // 2. Detect Python
    this.detectPython(fullDir, ctx.relDir, fileNames, result);

    // 3. Detect PHP & WordPress
    this.detectPhp(fullDir, ctx.relDir, fileNames, files, result);

    // 4. Detect Java
    this.detectJava(fullDir, ctx.relDir, fileNames, result);

    // 5. Detect .NET / C#
    this.detectDotNet(fullDir, ctx.relDir, files, result);

    // 6. Detect Go
    this.detectGo(fullDir, ctx.relDir, fileNames, result);

    // 7. Detect Rust
    this.detectRust(fullDir, ctx.relDir, fileNames, result);

    // 8. Detect Ruby
    this.detectRuby(fullDir, ctx.relDir, fileNames, result);

    // 9. Detect Infrastructure & Deployment
    this.detectInfrastructure(fullDir, ctx.relDir, files, result);

    // 10. Detect API Specifications
    this.detectApiSpecs(fullDir, ctx.relDir, files, result);

    // 11. Fallback HTML/CSS/JS static indicators
    this.detectStaticWeb(fullDir, ctx.relDir, fileNames, result);

    return result;
  }

  // --- 1. Node.js / JavaScript / TypeScript ---
  private detectNode(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    const pkgPath = path.join(dir, 'package.json');
    if (fileNames.has('package.json') && fs.existsSync(pkgPath)) {
      const relManifest = toPosixPath(path.join(relDir, 'package.json'));
      res.manifests.push(relManifest);
      res.languages.add('JavaScript');
      this.addTech(res, 'Node.js', 'backend_framework', 'high', `Detected manifest: ${relManifest}`);

      const content = safeReadTextFile(pkgPath);
      if (content) {
        const pkg = safeParseJson<Record<string, unknown>>(content);
        if (pkg) {
          const deps: Record<string, string> = {
            ...((pkg.dependencies as Record<string, string>) || {}),
            ...((pkg.devDependencies as Record<string, string>) || {}),
            ...((pkg.peerDependencies as Record<string, string>) || {}),
          };

          // TypeScript check
          if (deps['typescript'] || fileNames.has('tsconfig.json')) {
            res.languages.add('TypeScript');
            this.addTech(res, 'TypeScript', 'language', 'high', 'TypeScript dependency or tsconfig.json detected.');
          }

          // Framework mapping
          const frameworkRules: Array<{
            name: string;
            category: TechnologyCategory;
            packages: string[];
          }> = [
            { name: 'React', category: 'frontend_framework', packages: ['react', 'react-dom'] },
            { name: 'Next.js', category: 'frontend_framework', packages: ['next'] },
            { name: 'Vue.js', category: 'frontend_framework', packages: ['vue'] },
            { name: 'Nuxt', category: 'frontend_framework', packages: ['nuxt', 'nuxt3'] },
            { name: 'Angular', category: 'frontend_framework', packages: ['@angular/core'] },
            { name: 'Svelte', category: 'frontend_framework', packages: ['svelte', '@sveltejs/kit'] },
            { name: 'Astro', category: 'frontend_framework', packages: ['astro'] },
            { name: 'Express', category: 'backend_framework', packages: ['express'] },
            { name: 'NestJS', category: 'backend_framework', packages: ['@nestjs/core'] },
            { name: 'Fastify', category: 'backend_framework', packages: ['fastify'] },
            { name: 'Koa', category: 'backend_framework', packages: ['koa'] },
            { name: 'Vite', category: 'build_tool', packages: ['vite'] },
            { name: 'Remix', category: 'frontend_framework', packages: ['@remix-run/react', '@remix-run/node'] },
            // Databases
            { name: 'Prisma (ORM)', category: 'database', packages: ['prisma', '@prisma/client'] },
            { name: 'TypeORM', category: 'database', packages: ['typeorm'] },
            { name: 'Sequelize', category: 'database', packages: ['sequelize'] },
            { name: 'Mongoose (MongoDB)', category: 'database', packages: ['mongoose'] },
            { name: 'PostgreSQL Driver', category: 'database', packages: ['pg'] },
            { name: 'MySQL Driver', category: 'database', packages: ['mysql', 'mysql2'] },
            { name: 'SQLite Driver', category: 'database', packages: ['sqlite3', 'better-sqlite3'] },
            { name: 'Redis Client', category: 'database', packages: ['redis', 'ioredis'] },
          ];

          for (const rule of frameworkRules) {
            for (const pkgName of rule.packages) {
              if (deps[pkgName]) {
                const version = deps[pkgName];
                this.addTech(
                  res,
                  rule.name,
                  rule.category,
                  'high',
                  `${rule.name} package dependency "${pkgName}" (${version}) found in ${relManifest}`,
                  version
                );
                break;
              }
            }
          }
        }
      }
    }

    // Check lockfiles
    const lockfileCandidates = [
      { file: 'package-lock.json', name: 'npm' },
      { file: 'yarn.lock', name: 'Yarn' },
      { file: 'pnpm-lock.yaml', name: 'pnpm' },
      { file: 'bun.lockb', name: 'Bun' },
    ];
    for (const cand of lockfileCandidates) {
      if (fileNames.has(cand.file)) {
        const relLock = toPosixPath(path.join(relDir, cand.file));
        res.lockfiles.push(relLock);
        this.addTech(res, `${cand.name} Lockfile`, 'build_tool', 'high', `Lockfile found: ${relLock}`);
      }
    }
  }

  // --- 2. Python ---
  private detectPython(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    const pythonManifests = ['requirements.txt', 'pyproject.toml', 'pipfile', 'setup.py', 'setup.cfg'];
    let foundPython = false;

    for (const manifest of pythonManifests) {
      if (fileNames.has(manifest)) {
        foundPython = true;
        const relManifest = toPosixPath(path.join(relDir, manifest));
        res.manifests.push(relManifest);

        const content = safeReadTextFile(path.join(dir, manifest));
        if (content) {
          this.inspectPythonContent(content, relManifest, res);
        }
      }
    }

    // Lockfiles
    if (fileNames.has('poetry.lock') || fileNames.has('pipfile.lock')) {
      foundPython = true;
      const lock = fileNames.has('poetry.lock') ? 'poetry.lock' : 'pipfile.lock';
      const relLock = toPosixPath(path.join(relDir, lock));
      res.lockfiles.push(relLock);
    }

    if (foundPython) {
      res.languages.add('Python');
    }
  }

  private inspectPythonContent(content: string, manifest: string, res: DirectoryDetectionResult): void {
    const lower = content.toLowerCase();

    const rules: Array<{ name: string; category: TechnologyCategory; keyword: RegExp }> = [
      { name: 'Django', category: 'backend_framework', keyword: /\b(django)\b/ },
      { name: 'Flask', category: 'backend_framework', keyword: /\b(flask)\b/ },
      { name: 'FastAPI', category: 'backend_framework', keyword: /\b(fastapi)\b/ },
      { name: 'Starlette', category: 'backend_framework', keyword: /\b(starlette)\b/ },
      { name: 'Streamlit', category: 'frontend_framework', keyword: /\b(streamlit)\b/ },
      { name: 'SQLAlchemy', category: 'database', keyword: /\b(sqlalchemy)\b/ },
      { name: 'PostgreSQL (psycopg)', category: 'database', keyword: /\b(psycopg2|psycopg)\b/ },
      { name: 'MySQL (pymysql)', category: 'database', keyword: /\b(pymysql|mysqlclient)\b/ },
      { name: 'MongoDB (pymongo)', category: 'database', keyword: /\b(pymongo)\b/ },
      { name: 'Redis (Python)', category: 'database', keyword: /\b(redis)\b/ },
    ];

    for (const rule of rules) {
      if (rule.keyword.test(lower)) {
        this.addTech(res, rule.name, rule.category, 'high', `Dependency reference found in ${manifest}`);
      }
    }
  }

  // --- 3. PHP & WordPress ---
  private detectPhp(dir: string, relDir: string, fileNames: Set<string>, files: fs.Dirent[], res: DirectoryDetectionResult): void {
    let foundPhp = false;

    // Composer
    if (fileNames.has('composer.json')) {
      foundPhp = true;
      const relManifest = toPosixPath(path.join(relDir, 'composer.json'));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, 'composer.json'));
      if (content) {
        const pkg = safeParseJson<Record<string, unknown>>(content);
        if (pkg) {
          const reqs = {
            ...((pkg.require as Record<string, string>) || {}),
            ...((pkg['require-dev'] as Record<string, string>) || {}),
          };

          if (reqs['laravel/framework'] || fileNames.has('artisan')) {
            this.addTech(res, 'Laravel', 'backend_framework', 'high', 'Laravel framework package or artisan file detected.');
          }
          if (reqs['symfony/framework-bundle'] || reqs['symfony/symfony']) {
            this.addTech(res, 'Symfony', 'backend_framework', 'high', 'Symfony framework package detected.');
          }
          if (reqs['codeigniter4/framework']) {
            this.addTech(res, 'CodeIgniter', 'backend_framework', 'high', 'CodeIgniter framework detected.');
          }
          if (reqs['doctrine/orm']) {
            this.addTech(res, 'Doctrine (ORM)', 'database', 'high', 'Doctrine ORM detected in composer.json');
          }
        }
      }
    }

    if (fileNames.has('composer.lock')) {
      foundPhp = true;
      res.lockfiles.push(toPosixPath(path.join(relDir, 'composer.lock')));
    }

    // WordPress Structure Detection
    // Note: NEVER inspect or output credentials from wp-config.php!
    const isWpConfig = fileNames.has('wp-config.php') || fileNames.has('wp-config-sample.php');
    const hasWpDirs = files.some(
      (f) => f.isDirectory() && ['wp-content', 'wp-includes', 'wp-admin'].includes(f.name.toLowerCase())
    );

    if (isWpConfig || hasWpDirs) {
      foundPhp = true;
      this.addTech(
        res,
        'WordPress',
        'cms',
        'high',
        'WordPress structural markers detected (wp-content/wp-includes/wp-config).'
      );
      if (fileNames.has('wp-config.php')) {
        res.configFiles.push(toPosixPath(path.join(relDir, 'wp-config.php')));
      }
    }

    if (foundPhp || files.some((f) => f.name.toLowerCase().endsWith('.php'))) {
      res.languages.add('PHP');
    }
  }

  // --- 4. Java ---
  private detectJava(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    let foundJava = false;

    // Maven
    if (fileNames.has('pom.xml')) {
      foundJava = true;
      const relManifest = toPosixPath(path.join(relDir, 'pom.xml'));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, 'pom.xml'));
      if (content) {
        // Safe XML parsing (XXE protected)
        const xml = safeParseXml<Record<string, unknown>>(content);
        const lowerXml = content.toLowerCase();

        if (lowerXml.includes('spring-boot') || lowerXml.includes('org.springframework.boot')) {
          this.addTech(res, 'Spring Boot', 'backend_framework', 'high', `Spring Boot dependency found in ${relManifest}`);
        } else if (lowerXml.includes('org.springframework')) {
          this.addTech(res, 'Spring Framework', 'backend_framework', 'high', `Spring Framework detected in ${relManifest}`);
        }

        if (lowerXml.includes('io.quarkus')) {
          this.addTech(res, 'Quarkus', 'backend_framework', 'high', `Quarkus framework detected in ${relManifest}`);
        }
        if (lowerXml.includes('io.micronaut')) {
          this.addTech(res, 'Micronaut', 'backend_framework', 'high', `Micronaut framework detected in ${relManifest}`);
        }
        if (lowerXml.includes('hibernate')) {
          this.addTech(res, 'Hibernate (JPA)', 'database', 'high', `Hibernate ORM detected in ${relManifest}`);
        }
      }
    }

    // Gradle
    if (fileNames.has('build.gradle') || fileNames.has('build.gradle.kts')) {
      foundJava = true;
      const gradleFile = fileNames.has('build.gradle') ? 'build.gradle' : 'build.gradle.kts';
      const relManifest = toPosixPath(path.join(relDir, gradleFile));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, gradleFile));
      if (content) {
        const lower = content.toLowerCase();
        if (lower.includes('org.springframework.boot') || lower.includes('spring-boot')) {
          this.addTech(res, 'Spring Boot', 'backend_framework', 'high', `Spring Boot plugin/dependency in ${relManifest}`);
        }
      }
    }

    if (foundJava) {
      res.languages.add('Java');
    }
  }

  // --- 5. .NET / C# ---
  private detectDotNet(dir: string, relDir: string, files: fs.Dirent[], res: DirectoryDetectionResult): void {
    const csprojFiles = files.filter((f) => f.isFile() && f.name.toLowerCase().endsWith('.csproj'));
    const slnFiles = files.filter((f) => f.isFile() && f.name.toLowerCase().endsWith('.sln'));

    if (csprojFiles.length > 0 || slnFiles.length > 0) {
      res.languages.add('C#');
      this.addTech(res, '.NET', 'backend_framework', 'high', '.NET project or solution file detected.');

      for (const proj of csprojFiles) {
        const relManifest = toPosixPath(path.join(relDir, proj.name));
        res.manifests.push(relManifest);

        const content = safeReadTextFile(path.join(dir, proj.name));
        if (content) {
          const lower = content.toLowerCase();
          if (lower.includes('microsoft.aspnetcore')) {
            this.addTech(res, 'ASP.NET Core', 'backend_framework', 'high', `ASP.NET Core detected in ${relManifest}`);
          }
          if (lower.includes('entityframeworkcore')) {
            this.addTech(res, 'Entity Framework Core', 'database', 'high', `Entity Framework Core detected in ${relManifest}`);
          }
        }
      }
    }
  }

  // --- 6. Go ---
  private detectGo(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    if (fileNames.has('go.mod')) {
      res.languages.add('Go');
      const relManifest = toPosixPath(path.join(relDir, 'go.mod'));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, 'go.mod'));
      if (content) {
        if (content.includes('github.com/gin-gonic/gin')) {
          this.addTech(res, 'Gin', 'backend_framework', 'high', `Gin Web Framework detected in ${relManifest}`);
        }
        if (content.includes('github.com/labstack/echo')) {
          this.addTech(res, 'Echo', 'backend_framework', 'high', `Echo Web Framework detected in ${relManifest}`);
        }
        if (content.includes('github.com/gofiber/fiber')) {
          this.addTech(res, 'Fiber', 'backend_framework', 'high', `Fiber Web Framework detected in ${relManifest}`);
        }
        if (content.includes('gorm.io/gorm')) {
          this.addTech(res, 'GORM', 'database', 'high', `GORM ORM detected in ${relManifest}`);
        }
      }
    }

    if (fileNames.has('go.sum')) {
      res.lockfiles.push(toPosixPath(path.join(relDir, 'go.sum')));
    }
  }

  // --- 7. Rust ---
  private detectRust(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    if (fileNames.has('cargo.toml')) {
      res.languages.add('Rust');
      const relManifest = toPosixPath(path.join(relDir, 'Cargo.toml'));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, 'Cargo.toml'));
      if (content) {
        if (/actix-web/i.test(content)) {
          this.addTech(res, 'Actix Web', 'backend_framework', 'high', `Actix Web framework detected in ${relManifest}`);
        }
        if (/axum/i.test(content)) {
          this.addTech(res, 'Axum', 'backend_framework', 'high', `Axum Web framework detected in ${relManifest}`);
        }
        if (/rocket/i.test(content)) {
          this.addTech(res, 'Rocket', 'backend_framework', 'high', `Rocket framework detected in ${relManifest}`);
        }
        if (/diesel/i.test(content) || /sqlx/i.test(content)) {
          this.addTech(res, 'Diesel / SQLx', 'database', 'high', `Rust SQL ORM/driver detected in ${relManifest}`);
        }
      }
    }

    if (fileNames.has('cargo.lock')) {
      res.lockfiles.push(toPosixPath(path.join(relDir, 'Cargo.lock')));
    }
  }

  // --- 8. Ruby ---
  private detectRuby(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    if (fileNames.has('gemfile')) {
      res.languages.add('Ruby');
      const relManifest = toPosixPath(path.join(relDir, 'Gemfile'));
      res.manifests.push(relManifest);

      const content = safeReadTextFile(path.join(dir, 'Gemfile'));
      if (content) {
        if (/gem\s+['"]rails['"]/i.test(content)) {
          this.addTech(res, 'Ruby on Rails', 'backend_framework', 'high', `Rails detected in ${relManifest}`);
        }
        if (/gem\s+['"]sinatra['"]/i.test(content)) {
          this.addTech(res, 'Sinatra', 'backend_framework', 'high', `Sinatra detected in ${relManifest}`);
        }
      }
    }

    if (fileNames.has('gemfile.lock')) {
      res.lockfiles.push(toPosixPath(path.join(relDir, 'Gemfile.lock')));
    }
  }

  // --- 9. Infrastructure & Deployment ---
  private detectInfrastructure(dir: string, relDir: string, files: fs.Dirent[], res: DirectoryDetectionResult): void {
    for (const f of files) {
      const lower = f.name.toLowerCase();

      // Dockerfile
      if (lower === 'dockerfile' || lower.startsWith('dockerfile.')) {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.configFiles.push(rel);
        this.addTech(res, 'Docker', 'deployment', 'high', `Containerization Dockerfile detected: ${rel}`);
      }

      // Docker Compose
      if (lower === 'docker-compose.yml' || lower === 'docker-compose.yaml' || lower === 'compose.yaml' || lower === 'compose.yml') {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.configFiles.push(rel);
        this.addTech(res, 'Docker Compose', 'deployment', 'high', `Multi-container Compose configuration: ${rel}`);

        // Safely inspect compose file for database services without executing
        const content = safeReadTextFile(path.join(dir, f.name));
        if (content) {
          const yaml = safeParseYaml<Record<string, unknown>>(content);
          if (yaml && yaml.services && typeof yaml.services === 'object') {
            const services = Object.keys(yaml.services as Record<string, unknown>);
            for (const s of services) {
              const sLower = s.toLowerCase();
              if (sLower.includes('postgres') || sLower.includes('psql')) {
                this.addTech(res, 'PostgreSQL (Compose)', 'database', 'high', `Database service "${s}" in ${rel}`);
              } else if (sLower.includes('mysql')) {
                this.addTech(res, 'MySQL (Compose)', 'database', 'high', `Database service "${s}" in ${rel}`);
              } else if (sLower.includes('mongo')) {
                this.addTech(res, 'MongoDB (Compose)', 'database', 'high', `Database service "${s}" in ${rel}`);
              } else if (sLower.includes('redis')) {
                this.addTech(res, 'Redis (Compose)', 'database', 'high', `Cache/DB service "${s}" in ${rel}`);
              }
            }
          }
        }
      }

      // Kubernetes
      if (lower.endsWith('.k8s.yaml') || lower.endsWith('.k8s.yml') || lower === 'deployment.yaml' || lower === 'ingress.yaml') {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.configFiles.push(rel);
        this.addTech(res, 'Kubernetes', 'deployment', 'medium', `Kubernetes manifest detected: ${rel}`);
      }

      // Nginx / Apache
      if (lower === 'nginx.conf' || lower.endsWith('.nginx.conf')) {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.configFiles.push(rel);
        this.addTech(res, 'Nginx', 'deployment', 'high', `Web server configuration: ${rel}`);
      }
      if (lower === '.htaccess' || lower === 'httpd.conf') {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.configFiles.push(rel);
        this.addTech(res, 'Apache HTTP Server', 'deployment', 'high', `Apache web server configuration: ${rel}`);
      }

      // CI/CD
      if (lower === '.gitlab-ci.yml') {
        res.configFiles.push(toPosixPath(path.join(relDir, f.name)));
        this.addTech(res, 'GitLab CI/CD', 'deployment', 'high', 'GitLab CI pipeline configuration detected.');
      }
      if (lower === 'jenkinsfile') {
        res.configFiles.push(toPosixPath(path.join(relDir, f.name)));
        this.addTech(res, 'Jenkins', 'deployment', 'high', 'Jenkins CI pipeline file detected.');
      }

      // Environment template indicator (Safe: only records presence, never reads real secrets)
      if (['.env.example', '.env.sample', '.env.template'].includes(lower)) {
        res.configFiles.push(toPosixPath(path.join(relDir, f.name)));
      }
    }
  }

  // --- 10. API Specifications ---
  private detectApiSpecs(dir: string, relDir: string, files: fs.Dirent[], res: DirectoryDetectionResult): void {
    for (const f of files) {
      const lower = f.name.toLowerCase();

      // OpenAPI / Swagger
      if (
        lower === 'openapi.json' ||
        lower === 'openapi.yaml' ||
        lower === 'openapi.yml' ||
        lower === 'swagger.json' ||
        lower === 'swagger.yaml' ||
        lower === 'swagger.yml'
      ) {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.apiSpecs.push(rel);

        // Safe inspection for title / version without executing
        const content = safeReadTextFile(path.join(dir, f.name));
        let title = 'OpenAPI Specification';
        if (content) {
          const spec = lower.endsWith('.json') ? safeParseJson(content) : safeParseYaml(content);
          if (spec && typeof spec === 'object' && 'info' in spec) {
            const info = (spec as { info?: { title?: string; version?: string } }).info;
            if (info?.title) {
              title = `OpenAPI: ${info.title}${info.version ? ` (v${info.version})` : ''}`;
            }
          }
        }

        this.addTech(res, title, 'api_spec', 'high', `API specification file: ${rel}`);
      }

      // GraphQL Schema
      if (lower.endsWith('.graphql') || lower.endsWith('.gql') || lower === 'schema.graphqls') {
        const rel = toPosixPath(path.join(relDir, f.name));
        res.apiSpecs.push(rel);
        this.addTech(res, 'GraphQL Schema', 'api_spec', 'high', `GraphQL schema definition: ${rel}`);
      }
    }
  }

  // --- 11. Static Web Fallback ---
  private detectStaticWeb(dir: string, relDir: string, fileNames: Set<string>, res: DirectoryDetectionResult): void {
    if (fileNames.has('index.html') || fileNames.has('index.htm')) {
      res.languages.add('HTML');
      if (!res.technologies.some((t) => t.category === 'frontend_framework')) {
        this.addTech(
          res,
          'HTML5 / Static Website',
          'frontend_framework',
          'medium',
          `index.html found at ${toPosixPath(path.join(relDir, 'index.html'))}`
        );
      }
    }
  }

  private addTech(
    res: DirectoryDetectionResult,
    name: string,
    category: TechnologyCategory,
    confidence: DetectionConfidence,
    evidence: string,
    version?: string | null
  ): void {
    if (!res.technologies.some((t) => t.name.toLowerCase() === name.toLowerCase())) {
      res.technologies.push({
        name,
        category,
        confidence,
        evidence,
        version: version || null,
      });
    }
  }
}
