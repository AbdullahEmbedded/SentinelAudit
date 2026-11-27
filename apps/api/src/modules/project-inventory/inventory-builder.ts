// ============================================================
// SentinelAudit — Project Structure & Inventory Builder
// ============================================================

import fs from 'node:fs';
import path from 'node:path';
import type {
  ArchitectureClassification,
  DetectedComponent,
  DetectedTechnology,
  ProjectInspection,
} from '@sentinelaudit/contracts';
import { TechnologyDetector } from '../technology-detection/detector.js';
import { toPosixPath } from '../technology-detection/safe-reader.js';

export interface BuildInventoryParams {
  auditId: string;
  inspectionId: string;
  workspaceDir: string;
  totalFiles: number;
  totalDirectories: number;
  totalUncompressedBytes: number;
  totalExtractedBytes: number;
  skippedEntries: string[];
}

export class ProjectInventoryBuilder {
  private detector = new TechnologyDetector();
  private maxDepth = 4;

  /**
   * Scans the extracted workspace and builds the full project inventory.
   */
  public build(params: BuildInventoryParams): ProjectInspection {
    const allLanguages = new Set<string>();
    const allTechnologies: DetectedTechnology[] = [];
    const allManifests = new Set<string>();
    const allLockfiles = new Set<string>();
    const allConfigFiles = new Set<string>();
    const allApiSpecs = new Set<string>();
    const detectedComponents: DetectedComponent[] = [];

    // 1. Discover all candidate project roots (root + subdirectories with manifests)
    const projectRoots = this.discoverProjectRoots(params.workspaceDir);

    // 2. Run technology detection in each discovered project root
    for (const relRoot of projectRoots) {
      const dirResult = this.detector.detectInDirectory({
        workspaceDir: params.workspaceDir,
        relDir: relRoot,
      });

      // Accumulate languages
      for (const lang of dirResult.languages) {
        allLanguages.add(lang);
      }

      // Accumulate manifests & files
      dirResult.manifests.forEach((m) => allManifests.add(m));
      dirResult.lockfiles.forEach((l) => allLockfiles.add(l));
      dirResult.configFiles.forEach((c) => allConfigFiles.add(c));
      dirResult.apiSpecs.forEach((a) => allApiSpecs.add(a));

      // Accumulate unique technologies
      for (const tech of dirResult.technologies) {
        if (!allTechnologies.some((t) => t.name.toLowerCase() === tech.name.toLowerCase())) {
          allTechnologies.push(tech);
        }
      }

      // If technologies were detected in this directory or it is a distinct sub-project,
      // classify it as a component
      if (dirResult.technologies.length > 0 || relRoot !== '') {
        const componentName = relRoot === '' ? 'Root Application' : path.basename(relRoot);
        const classification = this.classifyArchitecture(dirResult.technologies, relRoot, projectRoots.length > 1);

        detectedComponents.push({
          name: componentName,
          path: relRoot === '' ? '/' : `/${relRoot}`,
          architecture: classification.architecture,
          technologies: dirResult.technologies.map((t) => t.name),
          confidence: classification.confidence,
          evidence: classification.evidence,
        });
      }
    }

    // 3. Fallback: if no component was created (e.g. static site with no frameworks)
    if (detectedComponents.length === 0) {
      const rootResult = this.detector.detectInDirectory({
        workspaceDir: params.workspaceDir,
        relDir: '',
      });
      const classification = this.classifyArchitecture(rootResult.technologies, '', false);

      detectedComponents.push({
        name: 'Root Application',
        path: '/',
        architecture: classification.architecture,
        technologies: rootResult.technologies.map((t) => t.name),
        confidence: classification.confidence,
        evidence: classification.evidence,
      });
    }

    // Monorepo meta-classification check
    const isMonorepo = projectRoots.length > 2 || (projectRoots.length > 1 && projectRoots.includes(''));
    if (isMonorepo && !allTechnologies.some((t) => t.name === 'Monorepo Architecture')) {
      allTechnologies.push({
        name: 'Monorepo Architecture',
        category: 'build_tool',
        confidence: 'high',
        evidence: `Detected ${projectRoots.length} distinct project components within the archive.`,
        version: null,
      });
    }

    const detectedFrameworks = allTechnologies
      .filter((t) => t.category === 'frontend_framework' || t.category === 'backend_framework')
      .map((t) => t.name);

    return {
      id: params.inspectionId,
      audit_id: params.auditId,
      inspection_status: 'completed',
      project_root_count: projectRoots.length,
      total_files: params.totalFiles,
      total_directories: params.totalDirectories,
      total_uncompressed_bytes: params.totalUncompressedBytes,
      total_extracted_bytes: params.totalExtractedBytes,
      detected_languages: Array.from(allLanguages),
      detected_frameworks: detectedFrameworks,
      detected_components: detectedComponents,
      detected_technologies: allTechnologies,
      dependency_manifests: Array.from(allManifests),
      lockfiles: Array.from(allLockfiles),
      configuration_files: Array.from(allConfigFiles),
      api_specifications: Array.from(allApiSpecs),
      skipped_entries: params.skippedEntries,
      error_code: null,
      error_message: null,
      started_at: new Date().toISOString(),
      completed_at: new Date().toISOString(),
      created_at: new Date().toISOString(),
    };
  }

  /**
   * Discovers candidate application roots by finding manifests up to maxDepth.
   */
  private discoverProjectRoots(workspaceDir: string): string[] {
    const candidateRoots = new Set<string>();
    candidateRoots.add(''); // Always include workspace root

    const manifestFiles = new Set([
      'package.json',
      'composer.json',
      'requirements.txt',
      'pyproject.toml',
      'pom.xml',
      'build.gradle',
      'build.gradle.kts',
      'go.mod',
      'cargo.toml',
      'gemfile',
      'dockerfile',
      'docker-compose.yml',
      'wp-config.php',
    ]);

    const traverse = (currentDir: string, currentRel: string, depth: number) => {
      if (depth > this.maxDepth) return;
      if (!fs.existsSync(currentDir)) return;

      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(currentDir, { withFileTypes: true });
      } catch {
        return;
      }

      // Check if current directory has a project manifest
      const hasManifest = entries.some((e) => {
        const lower = e.name.toLowerCase();
        return manifestFiles.has(lower) || lower.endsWith('.csproj') || lower.endsWith('.sln');
      });

      if (hasManifest && currentRel !== '') {
        candidateRoots.add(toPosixPath(currentRel));
      }

      // Traverse subdirectories (skip node_modules, .git, venv, vendor)
      const ignoredDirs = new Set(['node_modules', '.git', 'vendor', 'venv', '.venv', '__pycache__', 'dist', 'build', '.idea', '.vscode']);

      for (const e of entries) {
        if (e.isDirectory() && !ignoredDirs.has(e.name.toLowerCase())) {
          const nextRel = currentRel ? path.join(currentRel, e.name) : e.name;
          traverse(path.join(currentDir, e.name), nextRel, depth + 1);
        }
      }
    };

    traverse(workspaceDir, '', 0);
    return Array.from(candidateRoots);
  }

  /**
   * Classifies architecture with evidence and confidence.
   */
  private classifyArchitecture(
    technologies: DetectedTechnology[],
    relPath: string,
    isMultiProject: boolean
  ): {
    architecture: ArchitectureClassification;
    confidence: 'high' | 'medium' | 'low';
    evidence: string;
  } {
    const hasFrontend = technologies.some((t) => t.category === 'frontend_framework');
    const hasBackend = technologies.some((t) => t.category === 'backend_framework');
    const hasCms = technologies.some((t) => t.category === 'cms');
    const hasDocker = technologies.some((t) => t.name === 'Docker' || t.name === 'Docker Compose');
    const hasApiSpec = technologies.some((t) => t.category === 'api_spec');

    // CMS check
    if (hasCms) {
      return {
        architecture: 'CMS',
        confidence: 'high',
        evidence: 'CMS markers (e.g. WordPress) detected in structure.',
      };
    }

    // Full-stack check
    if (hasFrontend && hasBackend) {
      return {
        architecture: 'Full-stack',
        confidence: 'high',
        evidence: 'Both frontend framework and backend service technologies detected.',
      };
    }

    // API check
    if (hasApiSpec || (hasBackend && relPath.toLowerCase().includes('api'))) {
      return {
        architecture: 'API',
        confidence: 'high',
        evidence: 'API specification or dedicated API backend framework detected.',
      };
    }

    // Backend check
    if (hasBackend) {
      return {
        architecture: 'Backend',
        confidence: 'high',
        evidence: 'Server-side backend framework detected.',
      };
    }

    // Frontend check
    if (hasFrontend) {
      return {
        architecture: 'Frontend',
        confidence: 'high',
        evidence: 'Client-side frontend framework detected.',
      };
    }

    // Containerized application
    if (hasDocker) {
      return {
        architecture: 'Containerized application',
        confidence: 'medium',
        evidence: 'Dockerfile or Docker Compose configuration detected without framework.',
      };
    }

    // Static website fallback
    return {
      architecture: 'Static website',
      confidence: 'medium',
      evidence: 'Static HTML/CSS files without dynamic application frameworks.',
    };
  }
}
