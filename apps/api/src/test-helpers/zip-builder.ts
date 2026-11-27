// ============================================================
// SentinelAudit — Test Helper: In-Memory Safe & Malicious ZIP Generator
// ============================================================

import zlib from 'node:zlib';

export interface ZipEntryDef {
  name: string;
  content: string | Buffer;
  isDirectory?: boolean;
  flags?: number; // e.g. bit 0 = encrypted
  externalAttr?: number; // e.g. symlink mode (0o120777 << 16)
  declaredSize?: number;
  declaredCompressedSize?: number;
  crc?: number;
}

export function buildZipBuffer(entries: ZipEntryDef[]): Buffer {
  const localHeaders: Buffer[] = [];
  const centralHeaders: Buffer[] = [];
  let currentOffset = 0;

  for (const entry of entries) {
    const isDir = entry.isDirectory || entry.name.endsWith('/');
    const contentBuf = isDir
      ? Buffer.alloc(0)
      : typeof entry.content === 'string'
      ? Buffer.from(entry.content, 'utf8')
      : entry.content;
    const nameBuf = Buffer.from(entry.name, 'utf8');

    const flags = entry.flags ?? 0;
    const uncompressedSize = entry.declaredSize ?? contentBuf.length;
    const compressedSize = entry.declaredCompressedSize ?? contentBuf.length;
    const crc = entry.crc ?? (isDir ? 0 : zlib.crc32(contentBuf));

    // Local file header: 30 bytes + name length + content length
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); // Signature
    local.writeUInt16LE(20, 4);        // Version needed
    local.writeUInt16LE(flags, 6);     // Flags (bit 0 = encrypted)
    local.writeUInt16LE(0, 8);         // Compression method (0 = stored)
    local.writeUInt16LE(0, 10);        // Mod time
    local.writeUInt16LE(0, 12);        // Mod date
    local.writeUInt32LE(crc, 14);        // CRC-32
    local.writeUInt32LE(compressedSize, 18);
    local.writeUInt32LE(uncompressedSize, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);        // Extra field length

    localHeaders.push(local, nameBuf, contentBuf);

    // Central directory header: 46 bytes + name length
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0); // Signature
    central.writeUInt16LE(20, 4);         // Version made by
    central.writeUInt16LE(20, 6);         // Version needed
    central.writeUInt16LE(flags, 8);      // Flags
    central.writeUInt16LE(0, 10);         // Compression method
    central.writeUInt16LE(0, 12);         // Mod time
    central.writeUInt16LE(0, 14);         // Mod date
    central.writeUInt32LE(crc, 16);         // CRC-32
    central.writeUInt32LE(compressedSize, 20);
    central.writeUInt32LE(uncompressedSize, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);         // Extra field length
    central.writeUInt16LE(0, 32);         // Comment length
    central.writeUInt16LE(0, 34);         // Disk start
    central.writeUInt16LE(0, 36);         // Internal attributes

    // External attributes (default 0o644 for file, 0o755 for dir, or custom)
    const defaultAttr = isDir ? ((0o040755 << 16) >>> 0) : ((0o100644 << 16) >>> 0);
    const externalAttr = ((entry.externalAttr ?? defaultAttr) >>> 0);
    central.writeUInt32LE(externalAttr, 38);

    central.writeUInt32LE(currentOffset, 42); // Relative offset of local header

    centralHeaders.push(central, nameBuf);

    currentOffset += local.length + nameBuf.length + contentBuf.length;
  }

  const allLocals = Buffer.concat(localHeaders);
  const allCentrals = Buffer.concat(centralHeaders);

  // End of central directory record (22 bytes)
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);                  // Disk number
  eocd.writeUInt16LE(0, 6);                  // Start disk
  eocd.writeUInt16LE(entries.length, 8);     // Entries on this disk
  eocd.writeUInt16LE(entries.length, 10);    // Total entries
  eocd.writeUInt32LE(allCentrals.length, 12); // Central dir size
  eocd.writeUInt32LE(allLocals.length, 16);   // Central dir offset
  eocd.writeUInt16LE(0, 20);                 // Comment length

  return Buffer.concat([allLocals, allCentrals, eocd]);
}
