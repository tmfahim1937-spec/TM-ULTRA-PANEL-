// Pure ZIP integrity validator, entry inspector, and safe archive utilities (zero external deps)
import zlib from 'node:zlib';

export interface ZipEntryInfo {
  name: string;
  compressedSize: number;
  uncompressedSize: number;
  compressionMethod: number;
  isDirectory: boolean;
  localHeaderOffset: number;
  crc32: number;
}

const MAX_ZIP_ENTRIES = 20_000;
const MAX_TOTAL_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024; // 2 GB safety cap
const MAX_COMPRESSION_RATIO = 200; // zip-bomb guard

export function isZipMagicBytes(buf: Uint8Array): boolean {
  return buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05) && (buf[3] === 0x04 || buf[3] === 0x06);
}

export function isUnsafeArchiveEntryPath(entryName: string): boolean {
  const raw = String(entryName || '').replace(/\\/g, '/');
  if (!raw || raw.includes('\0')) return true;
  if (raw.startsWith('/') || /^[a-zA-Z]:/.test(raw)) return true;
  const segments = raw.split('/');
  return segments.some((s) => s === '..');
}

/**
 * Inspects a ZIP archive's End-of-Central-Directory (EOCD) and central directory entries
 * without extracting anything to disk. Rejects path traversal, symlinks, zip bombs, and corruption.
 */
export function inspectZipArchive(buf: Buffer): {
  valid: boolean;
  error?: string;
  entries: ZipEntryInfo[];
  totalUncompressedBytes: number;
} {
  if (!buf || buf.length < 22) {
    return { valid: false, error: 'File is too small to be a valid ZIP archive.', entries: [], totalUncompressedBytes: 0 };
  }
  if (!isZipMagicBytes(buf)) {
    return { valid: false, error: 'Invalid ZIP signature (expected PK header).', entries: [], totalUncompressedBytes: 0 };
  }

  // Locate EOCD (0x06054b50) within last 65,557 bytes
  const searchStart = Math.max(0, buf.length - 65_557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= searchStart; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    return { valid: false, error: 'Corrupt ZIP archive: End of Central Directory record missing.', entries: [], totalUncompressedBytes: 0 };
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    return { valid: false, error: `ZIP archive contains too many entries (max ${MAX_ZIP_ENTRIES}).`, entries: [], totalUncompressedBytes: 0 };
  }
  if (cdOffset + cdSize > buf.length) {
    return { valid: false, error: 'Corrupt ZIP archive: central directory extends past end of file.', entries: [], totalUncompressedBytes: 0 };
  }

  const entries: ZipEntryInfo[] = [];
  let totalUncompressed = 0;
  let pos = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > buf.length || buf.readUInt32LE(pos) !== 0x02014b50) {
      return { valid: false, error: `Corrupt ZIP central directory at entry ${i}.`, entries: [], totalUncompressedBytes: 0 };
    }
    const compressionMethod = buf.readUInt16LE(pos + 10);
    const crc32 = buf.readUInt32LE(pos + 16);
    const compressedSize = buf.readUInt32LE(pos + 20);
    const uncompressedSize = buf.readUInt32LE(pos + 24);
    const fileNameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const externalAttr = buf.readUInt32LE(pos + 38);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);

    if (pos + 46 + fileNameLen > buf.length) {
      return { valid: false, error: 'Truncated ZIP entry filename.', entries: [], totalUncompressedBytes: 0 };
    }
    const name = buf.subarray(pos + 46, pos + 46 + fileNameLen).toString('utf8');
    if (isUnsafeArchiveEntryPath(name)) {
      return { valid: false, error: `Rejected unsafe ZIP entry path: "${name}".`, entries: [], totalUncompressedBytes: 0 };
    }
    // Reject Unix symlink entries ((externalAttr >> 16) & 0o170000 === 0o120000)
    const unixMode = (externalAttr >>> 16) & 0o170000;
    if (unixMode === 0o120000) {
      return { valid: false, error: `Rejected symbolic link inside ZIP archive: "${name}".`, entries: [], totalUncompressedBytes: 0 };
    }
    if (compressedSize > 0 && uncompressedSize / compressedSize > MAX_COMPRESSION_RATIO && uncompressedSize > 1024 * 1024) {
      return { valid: false, error: `Rejected suspicious compression ratio on "${name}" (zip-bomb guard).`, entries: [], totalUncompressedBytes: 0 };
    }
    totalUncompressed += uncompressedSize;
    if (totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES) {
      return { valid: false, error: 'ZIP uncompressed content exceeds safe size limit (2 GB).', entries: [], totalUncompressedBytes: 0 };
    }

    entries.push({
      name,
      compressedSize,
      uncompressedSize,
      compressionMethod,
      isDirectory: name.endsWith('/'),
      localHeaderOffset,
      crc32,
    });
    pos += 46 + fileNameLen + extraLen + commentLen;
  }

  return { valid: true, entries, totalUncompressedBytes: totalUncompressed };
}

// Standard IEEE 802.3 CRC-32 lookup table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let j = 0; j < 8; j++) {
    c = (c & 1) ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32Buffer(buf: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Creates a valid ZIP Buffer from in-memory files using DEFLATE (pure Node.js, zero shell exec) */
export function buildZipBuffer(files: Array<{ name: string; data: Buffer }>): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const file of files) {
    const safeName = file.name.replace(/\\/g, '/').replace(/^\/+/, '');
    if (isUnsafeArchiveEntryPath(safeName)) {
      throw new Error(`Unsafe file path in ZIP archive: ${safeName}`);
    }
    const nameBuf = Buffer.from(safeName, 'utf8');
    const crc = crc32Buffer(file.data);
    const compressed = zlib.deflateRawSync(file.data);
    const useDeflate = compressed.length < file.data.length;
    const body = useDeflate ? compressed : file.data;
    const method = useDeflate ? 8 : 0;

    const localHdr = Buffer.alloc(30);
    localHdr.writeUInt32LE(0x04034b50, 0);
    localHdr.writeUInt16LE(20, 4);
    localHdr.writeUInt16LE(0, 6);
    localHdr.writeUInt16LE(method, 8);
    localHdr.writeUInt16LE(0, 10);
    localHdr.writeUInt16LE(0, 12);
    localHdr.writeUInt32LE(crc, 14);
    localHdr.writeUInt32LE(body.length, 18);
    localHdr.writeUInt32LE(file.data.length, 22);
    localHdr.writeUInt16LE(nameBuf.length, 26);
    localHdr.writeUInt16LE(0, 28);

    localParts.push(localHdr, nameBuf, body);

    const cdHdr = Buffer.alloc(46);
    cdHdr.writeUInt32LE(0x02014b50, 0);
    cdHdr.writeUInt16LE(20, 4);
    cdHdr.writeUInt16LE(20, 6);
    cdHdr.writeUInt16LE(0, 8);
    cdHdr.writeUInt16LE(method, 10);
    cdHdr.writeUInt16LE(0, 12);
    cdHdr.writeUInt16LE(0, 14);
    cdHdr.writeUInt32LE(crc, 16);
    cdHdr.writeUInt32LE(body.length, 20);
    cdHdr.writeUInt32LE(file.data.length, 24);
    cdHdr.writeUInt16LE(nameBuf.length, 28);
    cdHdr.writeUInt16LE(0, 30);
    cdHdr.writeUInt16LE(0, 32);
    cdHdr.writeUInt16LE(0, 34);
    cdHdr.writeUInt16LE(0, 36);
    cdHdr.writeUInt32LE(0, 38);
    cdHdr.writeUInt32LE(offset, 42);

    cdParts.push(cdHdr, nameBuf);
    offset += localHdr.length + nameBuf.length + body.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}
