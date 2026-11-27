// ============================================================
// SentinelAudit — Secure Archive Extractor
// ============================================================

import StreamZip from 'node-stream-zip';
import fs from 'node:fs';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { Transform } from 'node:stream';
import { config } from '../../config/index.js';
import { ArchivePathValidator } from './path-validator.js';

export interface ExtractionResult {
  success: boolean;
  workspacePath: string;
  totalFiles: number;
  totalDirectories: number;
  totalUncompressedBytes: number;
  totalExtractedBytes: number;
  skippedEntries: string[];
  errorCode?: string;
  errorMessage?: string;
}

export class SecureArchiveExtractor {
  private auditId: string;
  private archivePath: string;
  private workspaceDir: string;
  private limits: typeof config.extraction;

  constructor(auditId: string, archivePath: string, customLimits?: Partial<typeof config.extraction>) {
    this.auditId = auditId;
    this.archivePath = path.resolve(archivePath);
    this.workspaceDir = path.resolve(config.uploads.workspacesDir, auditId, 'source');
    this.limits = {
      ...config.extraction,
      ...(customLimits || {}),
    };
  }

  /**
   * Performs end-to-end safe archive inspection and extraction.
   */
  public async extract(): Promise<ExtractionResult> {
    const skippedEntries: string[] = [];
    let zip: StreamZip.StreamZipAsync | null = null;
    let totalFiles = 0;
    let totalDirectories = 0;
    let totalUncompressedBytes = 0;
    let totalExtractedBytes = 0;

    try {
      // 1. Verify archive exists on disk
      if (!fs.existsSync(this.archivePath)) {
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'ARCHIVE_NOT_FOUND',
          errorMessage: 'Uploaded archive file was not found.',
        };
      }

      // 2. Archive size check
      const stat = fs.statSync(this.archivePath);
      if (stat.size > this.limits.maxArchiveBytes) {
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'ARCHIVE_TOO_LARGE',
          errorMessage: `Archive size (${stat.size} bytes) exceeds maximum limit (${this.limits.maxArchiveBytes} bytes).`,
        };
      }

      // 3. Open archive via StreamZip
      // We pass skipEntryNameValidation: true so that StreamZip does not reject standard Windows backslashes
      // like `src\App.jsx` during central directory intake. Our own ArchivePathValidator enforces strict security.
      try {
        zip = new StreamZip.async({
          file: this.archivePath,
          skipEntryNameValidation: true,
        });
      } catch (err) {
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'CORRUPT_ARCHIVE',
          errorMessage: 'Archive is corrupted or invalid ZIP structure.',
        };
      }

      // 4. Inspect central directory entries
      let entries: Record<string, StreamZip.ZipEntry>;
      try {
        entries = await zip.entries();
      } catch (err: unknown) {
        await zip.close().catch(() => {});
        const errMsg = err instanceof Error ? err.message : String(err);
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'CORRUPT_CENTRAL_DIRECTORY',
          errorMessage: `Archive has an invalid central directory structure: ${errMsg}`,
        };
      }

      const entryList = Object.values(entries);

      // Check for duplicate identical entries in central directory (e.g. dictionary overwrite)
      const declaredCount = await zip.entriesCount;
      if (entryList.length !== declaredCount) {
        await zip.close().catch(() => {});
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'UNSAFE_ARCHIVE_PATH',
          errorMessage: 'Duplicate entry detected in archive central directory.',
        };
      }

      // 5. Check maximum entry count
      if (entryList.length > this.limits.maxEntries) {
        await zip.close().catch(() => {});
        return {
          success: false,
          workspacePath: this.workspaceDir,
          totalFiles: 0,
          totalDirectories: 0,
          totalUncompressedBytes: 0,
          totalExtractedBytes: 0,
          skippedEntries: [],
          errorCode: 'EXCESSIVE_ENTRIES',
          errorMessage: `Archive contains ${entryList.length} entries, exceeding limit of ${this.limits.maxEntries}.`,
        };
      }

      // 6. Pre-flight security validation of all entries
      const validator = new ArchivePathValidator(this.workspaceDir, this.limits.maxPathLength);
      let cumulativeDeclaredBytes = 0;

      for (const entry of entryList) {
        // A. Encryption check
        const isEncrypted = Boolean(entry.encrypted || (entry.flags && (entry.flags & 1) !== 0));
        if (isEncrypted) {
          await zip.close().catch(() => {});
          return {
            success: false,
            workspacePath: this.workspaceDir,
            totalFiles: 0,
            totalDirectories: 0,
            totalUncompressedBytes: 0,
            totalExtractedBytes: 0,
            skippedEntries: [],
            errorCode: 'ENCRYPTED_ARCHIVE',
            errorMessage: 'Encrypted archives are not supported for security inspection.',
          };
        }

        // B. Symbolic link check
        // Unix symlink mode is 0o120000 (S_IFLNK) stored in upper 16 bits of external attributes (attr)
        const unixMode = (entry.attr >>> 16) & 0xffff;
        const isSymlink = Boolean((unixMode & 0o170000) === 0o120000);
        if (isSymlink) {
          await zip.close().catch(() => {});
          return {
            success: false,
            workspacePath: this.workspaceDir,
            totalFiles: 0,
            totalDirectories: 0,
            totalUncompressedBytes: 0,
            totalExtractedBytes: 0,
            skippedEntries: [],
            errorCode: 'SYMLINK_PROHIBITED',
            errorMessage: `Archive contains symbolic link (${entry.name}), which is prohibited for security.`,
          };
        }

        // C. Path validation (Zip Slip, UNC, null bytes, collisions)
        const pathValidation = validator.validate(entry.name);
        if (!pathValidation.valid) {
          await zip.close().catch(() => {});
          return {
            success: false,
            workspacePath: this.workspaceDir,
            totalFiles: 0,
            totalDirectories: 0,
            totalUncompressedBytes: 0,
            totalExtractedBytes: 0,
            skippedEntries: [],
            errorCode: 'UNSAFE_ARCHIVE_PATH',
            errorMessage: pathValidation.error || 'Archive contains unsafe file paths.',
          };
        }

        // D. Individual file size limit
        if (entry.size > this.limits.maxFileBytes) {
          await zip.close().catch(() => {});
          return {
            success: false,
            workspacePath: this.workspaceDir,
            totalFiles: 0,
            totalDirectories: 0,
            totalUncompressedBytes: 0,
            totalExtractedBytes: 0,
            skippedEntries: [],
            errorCode: 'FILE_TOO_LARGE',
            errorMessage: `Entry ${entry.name} exceeds individual file size limit of ${this.limits.maxFileBytes / 1024 / 1024} MB.`,
          };
        }

        // E. Compression ratio check (Zip Bomb protection)
        if (entry.size > 100 * 1024 && entry.compressedSize > 0) {
          const ratio = entry.size / entry.compressedSize;
          if (ratio > this.limits.maxRatio) {
            await zip.close().catch(() => {});
            return {
              success: false,
              workspacePath: this.workspaceDir,
              totalFiles: 0,
              totalDirectories: 0,
              totalUncompressedBytes: 0,
              totalExtractedBytes: 0,
              skippedEntries: [],
              errorCode: 'EXCESSIVE_COMPRESSION_RATIO',
              errorMessage: `Compression ratio for ${entry.name} (${ratio.toFixed(0)}:1) exceeds maximum ratio (${this.limits.maxRatio}:1).`,
            };
          }
        }

        cumulativeDeclaredBytes += entry.size;
        if (cumulativeDeclaredBytes > this.limits.maxUncompressedBytes) {
          await zip.close().catch(() => {});
          return {
            success: false,
            workspacePath: this.workspaceDir,
            totalFiles: 0,
            totalDirectories: 0,
            totalUncompressedBytes: 0,
            totalExtractedBytes: 0,
            skippedEntries: [],
            errorCode: 'EXCESSIVE_TOTAL_SIZE',
            errorMessage: `Total declared uncompressed size exceeds limit of ${this.limits.maxUncompressedBytes / 1024 / 1024} MB.`,
          };
        }
      }

      // 7. Ensure clean destination workspace exists
      if (fs.existsSync(this.workspaceDir)) {
        fs.rmSync(this.workspaceDir, { recursive: true, force: true });
      }
      fs.mkdirSync(this.workspaceDir, { recursive: true });

      // 8. Stream entries to disk safely using Transform stream pipeline
      const self = this;

      for (const entry of entryList) {
        const uniformRel = entry.name.replace(/\\/g, '/');
        const normalizedRel = path.normalize(uniformRel).replace(/^(\.\.[/\\])+/, '');
        const targetPath = path.resolve(this.workspaceDir, normalizedRel);
        const isDirectory = entry.isDirectory || uniformRel.endsWith('/');

        // Check if nested archive: do NOT extract recursively — skip entirely
        const ext = path.extname(entry.name).toLowerCase();
        if (['.zip', '.tar', '.gz', '.tgz', '.bz2', '.7z', '.rar'].includes(ext)) {
          skippedEntries.push(uniformRel);
          continue; // Do not write nested archives to disk
        }

        if (isDirectory) {
          fs.mkdirSync(targetPath, { recursive: true, mode: 0o755 });
          totalDirectories++;
        } else {
          // Regular file
          const parentDir = path.dirname(targetPath);
          fs.mkdirSync(parentDir, { recursive: true, mode: 0o755 });

          // Stream with Transform byte counter and limits enforcement
          let fileBytesWritten = 0;
          const readStream = await zip.stream(entry);

          const counter = new Transform({
            transform(chunk: Buffer, _encoding, callback) {
              fileBytesWritten += chunk.length;
              totalExtractedBytes += chunk.length;

              if (fileBytesWritten > self.limits.maxFileBytes) {
                callback(new Error('LIMIT_EXCEEDED_FILE'));
                return;
              }
              if (totalExtractedBytes > self.limits.maxUncompressedBytes) {
                callback(new Error('LIMIT_EXCEEDED_TOTAL'));
                return;
              }

              callback(null, chunk);
            },
          });

          // Write with non-executable permission (0o644)
          const fileOut = fs.createWriteStream(targetPath, { mode: 0o644 });

          await pipeline(readStream, counter, fileOut);

          totalFiles++;
          totalUncompressedBytes += entry.size;
        }
      }

      await zip.close();
      zip = null;

      return {
        success: true,
        workspacePath: this.workspaceDir,
        totalFiles,
        totalDirectories,
        totalUncompressedBytes,
        totalExtractedBytes,
        skippedEntries,
      };
    } catch (err: unknown) {
      if (zip) {
        await zip.close().catch(() => {});
      }

      // Cleanup incomplete workspace on failure
      this.cleanupWorkspace();

      const errMsg = err instanceof Error ? err.message : String(err);
      let errorCode = 'EXTRACTION_FAILED';

      if (errMsg.includes('LIMIT_EXCEEDED_FILE')) {
        errorCode = 'FILE_TOO_LARGE';
      } else if (errMsg.includes('LIMIT_EXCEEDED_TOTAL')) {
        errorCode = 'EXCESSIVE_TOTAL_SIZE';
      }

      return {
        success: false,
        workspacePath: this.workspaceDir,
        totalFiles: 0,
        totalDirectories: 0,
        totalUncompressedBytes: 0,
        totalExtractedBytes: 0,
        skippedEntries: [],
        errorCode,
        errorMessage: errMsg.includes('LIMIT_EXCEEDED')
          ? 'Extraction exceeded configured size limits.'
          : 'Archive extraction failed due to an error.',
      };
    }
  }

  /**
   * Safely removes the extracted workspace directory.
   */
  public cleanupWorkspace(): void {
    try {
      if (fs.existsSync(this.workspaceDir)) {
        fs.rmSync(this.workspaceDir, { recursive: true, force: true });
      }
    } catch {
      // Best-effort cleanup
    }
  }
}
