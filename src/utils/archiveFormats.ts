// Pure archive format definitions, magic-byte detection, and safety validators.
// Shared cleanly between frontend UI and backend archive engine (zero Node-only imports).

export type ArchiveFormatId =
  | 'zip'
  | 'tar'
  | 'tar.gz'
  | 'gz'
  | 'bz2'
  | 'tar.bz2'
  | 'xz'
  | 'tar.xz'
  | 'zst'
  | 'tar.zst'
  | '7z'
  | 'rar';

export type ExportFormatId = 'zip' | 'tar.gz' | 'tar.zst' | 'tar.bz2' | 'tar.xz' | 'tar' | '7z';

export interface ArchiveFormatSpec {
  id: ArchiveFormatId;
  label: string;
  extensions: string[];
  primaryExt: string;
  mimeType: string;
  isMultiFile: boolean;
  canExport: boolean;
  description: string;
}

export const SUPPORTED_IMPORT_FORMATS: ArchiveFormatSpec[] = [
  { id: 'zip', label: 'ZIP', extensions: ['.zip'], primaryExt: '.zip', mimeType: 'application/zip', isMultiFile: true, canExport: true, description: 'Universal Minecraft backup & plugin archive' },
  { id: 'tar', label: 'TAR', extensions: ['.tar'], primaryExt: '.tar', mimeType: 'application/x-tar', isMultiFile: true, canExport: true, description: 'Uncompressed POSIX tar archive' },
  { id: 'tar.gz', label: 'TAR.GZ / TGZ', extensions: ['.tar.gz', '.tgz'], primaryExt: '.tar.gz', mimeType: 'application/gzip', isMultiFile: true, canExport: true, description: 'Standard Linux gzip-compressed backup' },
  { id: 'gz', label: 'GZ / GZIP', extensions: ['.gz', '.gzip'], primaryExt: '.gz', mimeType: 'application/gzip', isMultiFile: false, canExport: false, description: 'Single-file gzip compressed backup or SQL/world dump' },
  { id: 'tar.bz2', label: 'TAR.BZ2', extensions: ['.tar.bz2', '.tbz2', '.tbz'], primaryExt: '.tar.bz2', mimeType: 'application/x-bzip2', isMultiFile: true, canExport: true, description: 'Bzip2-compressed tar archive' },
  { id: 'bz2', label: 'BZ2', extensions: ['.bz2'], primaryExt: '.bz2', mimeType: 'application/x-bzip2', isMultiFile: false, canExport: false, description: 'Single-file bzip2 compressed stream' },
  { id: 'tar.xz', label: 'TAR.XZ', extensions: ['.tar.xz', '.txz'], primaryExt: '.tar.xz', mimeType: 'application/x-xz', isMultiFile: true, canExport: true, description: 'High-ratio XZ/LZMA2 tar archive' },
  { id: 'xz', label: 'XZ', extensions: ['.xz'], primaryExt: '.xz', mimeType: 'application/x-xz', isMultiFile: false, canExport: false, description: 'Single-file XZ compressed stream' },
  { id: 'tar.zst', label: 'TAR.ZST', extensions: ['.tar.zst', '.tzst'], primaryExt: '.tar.zst', mimeType: 'application/zstd', isMultiFile: true, canExport: true, description: 'Fast Zstandard-compressed tar archive' },
  { id: 'zst', label: 'ZST', extensions: ['.zst'], primaryExt: '.zst', mimeType: 'application/zstd', isMultiFile: false, canExport: false, description: 'Single-file Zstandard compressed stream' },
  { id: '7z', label: '7Z', extensions: ['.7z'], primaryExt: '.7z', mimeType: 'application/x-7z-compressed', isMultiFile: true, canExport: true, description: '7-Zip compressed archive (LZMA/LZMA2)' },
  { id: 'rar', label: 'RAR', extensions: ['.rar'], primaryExt: '.rar', mimeType: 'application/vnd.rar', isMultiFile: true, canExport: false, description: 'RAR4 / RAR5 archive (import & inspect supported)' },
];

export const EXPORT_FORMAT_SPECS: ArchiveFormatSpec[] = SUPPORTED_IMPORT_FORMATS.filter((f) => f.canExport);

export const IMPORT_FILE_ACCEPT_ATTR = [
  '.zip',
  '.tar',
  '.tar.gz',
  '.tgz',
  '.gz',
  '.gzip',
  '.7z',
  '.rar',
  '.bz2',
  '.tar.bz2',
  '.xz',
  '.tar.xz',
  '.zst',
  '.tar.zst',
].join(',');

export const DEFAULT_MAX_BACKUP_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024; // 2 GiB
export const DEFAULT_BACKUP_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB (resilient for mobile/cellular uploads)
export const DEFAULT_MAX_ARCHIVE_ENTRIES = 50_000;
export const DEFAULT_MAX_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024; // 4 GiB
export const DEFAULT_MAX_COMPRESSION_RATIO = 200;

export const FORMAT_BY_ID: Record<ArchiveFormatId, ArchiveFormatSpec> = Object.fromEntries(
  SUPPORTED_IMPORT_FORMATS.map((f) => [f.id, f])
) as Record<ArchiveFormatId, ArchiveFormatSpec>;

export function getFormatSpec(id: string | undefined | null): ArchiveFormatSpec | null {
  if (!id) return null;
  const norm = String(id).toLowerCase().replace(/^\./, '');
  if (norm === 'tgz') return FORMAT_BY_ID['tar.gz'];
  if (norm === 'gzip') return FORMAT_BY_ID['gz'];
  if (norm === 'tbz2' || norm === 'tbz') return FORMAT_BY_ID['tar.bz2'];
  if (norm === 'txz') return FORMAT_BY_ID['tar.xz'];
  if (norm === 'tzst') return FORMAT_BY_ID['tar.zst'];
  return (FORMAT_BY_ID as Record<string, ArchiveFormatSpec>)[norm] ?? null;
}

/** Strips any known archive extension from a filename for display label generation */
export function stripArchiveExtension(filename: string): string {
  const clean = String(filename || '').trim();
  const compound = /\.(tar\.gz|tar\.bz2|tar\.xz|tar\.zst)$/i;
  if (compound.test(clean)) return clean.replace(compound, '');
  const single = /\.(zip|tar|tgz|tbz2|tbz|txz|tzst|gzip|gz|bz2|xz|zst|7z|rar)$/i;
  return clean.replace(single, '');
}

/** Returns extension hint only as secondary context (never used as sole format authority) */
export function inferExtensionFormatHint(filename: string): ArchiveFormatId | null {
  const lower = String(filename || '').trim().toLowerCase();
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return 'tar.gz';
  if (lower.endsWith('.tar.bz2') || lower.endsWith('.tbz2') || lower.endsWith('.tbz')) return 'tar.bz2';
  if (lower.endsWith('.tar.xz') || lower.endsWith('.txz')) return 'tar.xz';
  if (lower.endsWith('.tar.zst') || lower.endsWith('.tzst')) return 'tar.zst';
  if (lower.endsWith('.zip')) return 'zip';
  if (lower.endsWith('.tar')) return 'tar';
  if (lower.endsWith('.gz') || lower.endsWith('.gzip')) return 'gz';
  if (lower.endsWith('.bz2')) return 'bz2';
  if (lower.endsWith('.xz')) return 'xz';
  if (lower.endsWith('.zst')) return 'zst';
  if (lower.endsWith('.7z')) return '7z';
  if (lower.endsWith('.rar')) return 'rar';
  return null;
}

/**
 * Verifies whether a 512-byte buffer looks like a valid POSIX/USTAR/GNU TAR header
 * by checking both magic signature and header checksum.
 */
export function isValidTarHeaderBlock(block: Uint8Array): boolean {
  if (block.length < 512) return false;
  // All-zero block is EOF padding, not a header
  let nonZero = false;
  for (let i = 0; i < 512; i++) {
    if (block[i] !== 0) {
      nonZero = true;
      break;
    }
  }
  if (!nonZero) return false;

  const magic = String.fromCharCode(block[257], block[258], block[259], block[260], block[261]);
  if (magic !== 'ustar') return false;

  // Read stored octal checksum (bytes 148..155)
  let chksumStr = '';
  for (let i = 148; i < 156; i++) {
    const c = block[i];
    if (c === 0) break;
    chksumStr += String.fromCharCode(c);
  }
  chksumStr = chksumStr.trim();
  if (!/^[0-7]+$/.test(chksumStr)) return false;
  const stored = parseInt(chksumStr, 8);

  let unsignedSum = 0;
  let signedSum = 0;
  for (let i = 0; i < 512; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : block[i];
    unsignedSum += b;
    signedSum += b > 127 ? b - 256 : b;
  }
  return unsignedSum === stored || signedSum === stored;
}

/**
 * Detects base container/compression format strictly from magic bytes (never extension alone).
 * For outer compression streams (gz, bz2, xz, zst), returns the outer format so the backend
 * can decompress the first block and distinguish tar.<ext> from single-file <ext>.
 */
export function detectMagicFormat(header: Uint8Array): ArchiveFormatId | 'unknown' {
  if (!header || header.length < 4) return 'unknown';

  // ZIP: PK\x03\x04 (local), PK\x05\x06 (empty EOCD), PK\x07\x08 (spanned)
  if (
    header[0] === 0x50 &&
    header[1] === 0x4b &&
    ((header[2] === 0x03 && header[3] === 0x04) ||
      (header[2] === 0x05 && header[3] === 0x06) ||
      (header[2] === 0x07 && header[3] === 0x08))
  ) {
    return 'zip';
  }

  // 7z: 37 7A BC AF 27 1C
  if (
    header.length >= 6 &&
    header[0] === 0x37 &&
    header[1] === 0x7a &&
    header[2] === 0xbc &&
    header[3] === 0xaf &&
    header[4] === 0x27 &&
    header[5] === 0x1c
  ) {
    return '7z';
  }

  // RAR4: 52 61 72 21 1A 07 00 | RAR5: 52 61 72 21 1A 07 01 00
  if (
    header.length >= 7 &&
    header[0] === 0x52 &&
    header[1] === 0x61 &&
    header[2] === 0x72 &&
    header[3] === 0x21 &&
    header[4] === 0x1a &&
    header[5] === 0x07 &&
    (header[6] === 0x00 || (header.length >= 8 && header[6] === 0x01 && header[7] === 0x00))
  ) {
    return 'rar';
  }

  // GZIP: 1F 8B
  if (header[0] === 0x1f && header[1] === 0x8b) {
    return 'gz';
  }

  // BZIP2: 'B' 'Z' 'h' ('1'..'9')
  if (
    header.length >= 4 &&
    header[0] === 0x42 &&
    header[1] === 0x5a &&
    header[2] === 0x68 &&
    header[3] >= 0x31 &&
    header[3] <= 0x39
  ) {
    return 'bz2';
  }

  // XZ: FD 37 7A 58 5A 00
  if (
    header.length >= 6 &&
    header[0] === 0xfd &&
    header[1] === 0x37 &&
    header[2] === 0x7a &&
    header[3] === 0x58 &&
    header[4] === 0x5a &&
    header[5] === 0x00
  ) {
    return 'xz';
  }

  // Zstandard: 28 B5 2F FD
  if (
    header[0] === 0x28 &&
    header[1] === 0xb5 &&
    header[2] === 0x2f &&
    header[3] === 0xfd
  ) {
    return 'zst';
  }

  // TAR: check ustar magic + checksum at offset 257
  if (header.length >= 512 && isValidTarHeaderBlock(header)) {
    return 'tar';
  }

  return 'unknown';
}

/**
 * Validates archive entry paths strictly to block path traversal, absolute paths,
 * drive letters, null bytes, and control characters.
 */
export function isUnsafeArchiveEntryPath(entryName: string): boolean {
  const raw = String(entryName || '');
  if (!raw || /[\0-\x1f\x7f]/.test(raw)) return true;
  const normalized = raw.replace(/\\/g, '/');
  if (normalized.startsWith('/') || /^[a-zA-Z]:/.test(normalized)) return true;
  const parts = normalized.split('/');
  if (parts.some((p) => p === '..')) return true;
  return false;
}

/** Normalizes a safe archive entry path (collapses leading ./ and duplicate slashes) */
export function normalizeArchiveEntryPath(entryName: string): string {
  let clean = String(entryName || '').replace(/\\/g, '/');
  clean = clean.replace(/^(?:\.\/)+/, '').replace(/\/+/g, '/');
  if (clean === '.' || clean === './') return '';
  return clean;
}

/** Checks decompression ratio against zip-bomb threshold (ignores tiny compressible files < 1 MiB) */
export function isSuspiciousCompressionRatio(
  compressedSize: number,
  uncompressedSize: number,
  maxRatio = DEFAULT_MAX_COMPRESSION_RATIO
): boolean {
  if (uncompressedSize <= 1024 * 1024) return false;
  if (compressedSize <= 0) return uncompressedSize > 10 * 1024 * 1024;
  return uncompressedSize / compressedSize > maxRatio;
}

/** Sanitizes a filename stem for safe download/storage headers */
export function sanitizeBackupDownloadName(name: string, fallback = 'backup'): string {
  const cleaned = String(name || '')
    .trim()
    .replace(/[^a-zA-Z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 100);
  return cleaned || fallback;
}

/** Classifies notable Minecraft server contents found in validated archive entry lists */
export function summarizeMinecraftArchiveContents(entryNames: string[]): {
  worlds: string[];
  hasPlugins: boolean;
  hasMods: boolean;
  hasConfigs: boolean;
  hasDatabases: boolean;
  hasServerJar: boolean;
} {
  const worlds = new Set<string>();
  let hasPlugins = false;
  let hasMods = false;
  let hasConfigs = false;
  let hasDatabases = false;
  let hasServerJar = false;

  for (const raw of entryNames) {
    const clean = normalizeArchiveEntryPath(raw).toLowerCase();
    if (!clean) continue;
    if (clean.endsWith('/level.dat') || clean === 'level.dat') {
      const parts = clean.split('/');
      worlds.add(parts.length > 1 ? parts[parts.length - 2] : 'world');
    }
    if (clean.startsWith('plugins/') || clean.includes('/plugins/')) hasPlugins = true;
    if (clean.startsWith('mods/') || clean.includes('/mods/')) hasMods = true;
    if (
      /(^|\/)(server\.properties|bukkit\.yml|spigot\.yml|paper-global\.yml|paper-world-defaults\.yml|ops\.json|whitelist\.json|config\/)/i.test(
        clean
      )
    ) {
      hasConfigs = true;
    }
    if (/\.(sql|db|sqlite|sqlite3|mv\.db)$/i.test(clean)) hasDatabases = true;
    if (/(^|\/)server\.jar$/i.test(clean)) hasServerJar = true;
  }

  return {
    worlds: Array.from(worlds).slice(0, 12),
    hasPlugins,
    hasMods,
    hasConfigs,
    hasDatabases,
    hasServerJar,
  };
}
