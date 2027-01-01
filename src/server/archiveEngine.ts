// Universal Server-Side Archive Detection, Integrity Validation, Safe Extraction & Format Conversion Engine
// Supports import: .zip, .tar, .tar.gz, .tgz, .gz, .gzip, .bz2, .tar.bz2, .xz, .tar.xz, .zst, .tar.zst, .7z, .rar
// Supports export: zip, tar, tar.gz, tar.bz2, tar.xz, tar.zst, 7z
// Security:
// - Format detected strictly from magic bytes (plus decompressed header peek for compressed streams).
// - Never invokes shell execution (shell: false / execFile only with fixed static code).
// - Rejects path traversal, absolute paths, drive letters, symlinks, hardlinks, FIFOs, and device nodes.
// - Enforces configurable max entry count, max uncompressed size, and compression ratio bomb limits.
// - Never executes extracted files; writes extracted files non-executable (0o660) and dirs (0o770).

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Readable } from 'node:stream';
import zlib from 'node:zlib';
import SevenZip from '7z-wasm';
import { createExtractorFromFile } from 'node-unrar-js';
import {
  DEFAULT_MAX_ARCHIVE_ENTRIES,
  DEFAULT_MAX_COMPRESSION_RATIO,
  DEFAULT_MAX_UNCOMPRESSED_BYTES,
  FORMAT_BY_ID,
  detectMagicFormat,
  inferExtensionFormatHint,
  isSuspiciousCompressionRatio,
  isUnsafeArchiveEntryPath,
  isValidTarHeaderBlock,
  normalizeArchiveEntryPath,
  summarizeMinecraftArchiveContents,
  type ArchiveFormatId,
  type ExportFormatId,
} from '../utils/archiveFormats.ts';

// Node 22.15+/22.24 includes native Zstandard streams; narrow typing safely for @types/node 22.14.
const nodeZlib = zlib as unknown as typeof zlib & {
  createZstdDecompress?: (opts?: Record<string, unknown>) => NodeJS.ReadWriteStream;
  createZstdCompress?: (opts?: Record<string, unknown>) => NodeJS.ReadWriteStream;
};

export interface ArchiveValidationOptions {
  originalFilename?: string;
  maxEntries?: number;
  maxUncompressedBytes?: number;
  maxRatio?: number;
  /** Skip redundant full decompression CRC test (`7z t -y`) when caller already verified or immediately extracts (`7z x -y`). Safety listing, traversal, symlink, and bomb checks ALWAYS run. */
  skipIntegrityTest?: boolean;
}

export interface ArchiveValidationResult {
  valid: boolean;
  format: ArchiveFormatId | null;
  extensionHint: ArchiveFormatId | null;
  extensionMismatch: boolean;
  entryCount: number;
  totalUncompressedBytes: number;
  compressedBytes: number;
  sampleEntries: string[];
  minecraftContents: ReturnType<typeof summarizeMinecraftArchiveContents>;
  error?: string;
  errorCode?: 'UNSUPPORTED_FORMAT' | 'CORRUPT_ARCHIVE' | 'UNSAFE_PATH' | 'SYMLINK_DETECTED' | 'BOMB_DETECTED' | 'TOO_LARGE' | 'IO_ERROR';
}

function getSafetyLimits(opts?: ArchiveValidationOptions) {
  const maxEntries = Math.max(100, Number(opts?.maxEntries || process.env['BACKUP_MAX_ENTRIES'] || DEFAULT_MAX_ARCHIVE_ENTRIES));
  const maxUncompressedBytes = Math.max(
    1024 * 1024,
    Number(opts?.maxUncompressedBytes || process.env['BACKUP_MAX_UNCOMPRESSED_BYTES'] || DEFAULT_MAX_UNCOMPRESSED_BYTES)
  );
  const maxRatio = Math.max(10, Number(opts?.maxRatio || process.env['BACKUP_MAX_COMPRESSION_RATIO'] || DEFAULT_MAX_COMPRESSION_RATIO));
  return { maxEntries, maxUncompressedBytes, maxRatio };
}

function readHeaderBytes(filePath: string, length = 512): Buffer {
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.alloc(length);
    const bytesRead = fs.readSync(fd, buf, 0, length, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    fs.closeSync(fd);
  }
}

function parseTarOctal(block: Buffer, start: number, len: number): number {
  let str = '';
  for (let i = start; i < start + len; i++) {
    const b = block[i];
    if (b === 0) break;
    str += String.fromCharCode(b);
  }
  const trimmed = str.trim();
  if (!trimmed) return 0;
  // GNU base-256 numeric encoding for >8GB files
  if ((block[start] & 0x80) !== 0) {
    let val = 0n;
    for (let i = start + 1; i < start + len; i++) {
      val = (val << 8n) | BigInt(block[i]);
    }
    return Number(val);
  }
  if (!/^[0-7]+$/.test(trimmed)) {
    throw new Error('Corrupt TAR numeric header field.');
  }
  return parseInt(trimmed, 8);
}

function readTarAscii(block: Buffer, start: number, len: number): string {
  let end = start;
  const max = start + len;
  while (end < max && block[end] !== 0) end++;
  return block.subarray(start, end).toString('utf8');
}

function isAllZeroBlock(block: Buffer): boolean {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function parsePaxHeaderString(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  let pos = 0;
  while (pos < text.length) {
    const sp = text.indexOf(' ', pos);
    if (sp === -1) break;
    const len = parseInt(text.slice(pos, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const line = text.slice(sp + 1, pos + len).replace(/\n$/, '');
    const eq = line.indexOf('=');
    if (eq > 0) {
      out[line.slice(0, eq)] = line.slice(eq + 1);
    }
    pos += len;
  }
  return out;
}

function makeDecompressionStream(filePath: string, outer: 'gz' | 'bz2' | 'xz' | 'zst'): {
  stream: Readable;
  cleanup: () => Promise<void>;
  getError: () => string | null;
} {
  let stderrMsg = '';
  let procError: string | null = null;

  if (outer === 'gz') {
    const fileStream = fs.createReadStream(filePath);
    const gunzip = zlib.createGunzip();
    fileStream.on('error', (err) => gunzip.destroy(err));
    gunzip.on('error', (err) => {
      procError = err.message || 'Corrupt gzip stream.';
    });
    fileStream.pipe(gunzip);
    return {
      stream: gunzip,
      cleanup: async () => {
        fileStream.destroy();
        gunzip.destroy();
      },
      getError: () => procError,
    };
  }

  if (outer === 'zst') {
    if (typeof nodeZlib.createZstdDecompress !== 'function') {
      throw new Error('Zstandard decompression is unavailable in this Node runtime.');
    }
    const fileStream = fs.createReadStream(filePath);
    const zstd = nodeZlib.createZstdDecompress();
    fileStream.on('error', (err) => {
      procError = err.message;
      (zstd as unknown as Readable).destroy(err);
    });
    (zstd as unknown as Readable).on('error', (err) => {
      procError = err.message || 'Corrupt Zstandard stream.';
    });
    fileStream.pipe(zstd as unknown as NodeJS.WritableStream);
    return {
      stream: zstd as unknown as Readable,
      cleanup: async () => {
        fileStream.destroy();
        (zstd as unknown as Readable).destroy();
      },
      getError: () => procError,
    };
  }

  // Real bz2 / xz decompression via python3 stdlib (fixed static code, zero shell interpolation)
  const pyCode =
    outer === 'bz2'
      ? 'import sys, bz2, shutil\nwith bz2.open(sys.argv[1], "rb") as f:\n    shutil.copyfileobj(f, sys.stdout.buffer, 65536)\n'
      : 'import sys, lzma, shutil\nwith lzma.open(sys.argv[1], "rb") as f:\n    shutil.copyfileobj(f, sys.stdout.buffer, 65536)\n';

  const child = spawn('python3', ['-c', pyCode, filePath], {
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stderr.on('data', (chunk) => {
    if (stderrMsg.length < 1024) stderrMsg += chunk.toString('utf8');
  });
  let exitCode: number | null = null;
  const exitPromise = new Promise<number | null>((resolve) => {
    child.once('error', (err) => {
      procError = err.message;
      resolve(-1);
    });
    child.once('close', (code) => {
      exitCode = code;
      if (code !== 0 && !procError) {
        procError = stderrMsg.trim().split('\n').pop() || `Corrupt ${outer.toUpperCase()} archive stream.`;
      }
      resolve(code);
    });
  });

  return {
    stream: child.stdout,
    cleanup: async () => {
      if (exitCode === null && !child.killed) {
        try {
          child.kill('SIGTERM');
        } catch {
          // Ignore
        }
      }
      await exitPromise.catch(() => null);
    },
    getError: () => procError,
  };
}

function makeCompressionStream(outer: 'gz' | 'bz2' | 'xz' | 'zst', outputFilePath: string): {
  stdin: NodeJS.WritableStream;
  finish: () => Promise<void>;
} {
  if (outer === 'gz') {
    const out = fs.createWriteStream(outputFilePath, { mode: 0o600 });
    const gz = zlib.createGzip({ level: 6 });
    const done = new Promise<void>((resolve, reject) => {
      out.once('finish', () => resolve());
      out.once('error', reject);
      gz.once('error', reject);
    });
    gz.pipe(out);
    return { stdin: gz, finish: () => done };
  }

  if (outer === 'zst') {
    if (typeof nodeZlib.createZstdCompress !== 'function') {
      throw new Error('Zstandard compression is unavailable in this Node runtime.');
    }
    const out = fs.createWriteStream(outputFilePath, { mode: 0o600 });
    const zst = nodeZlib.createZstdCompress();
    const done = new Promise<void>((resolve, reject) => {
      out.once('finish', () => resolve());
      out.once('error', reject);
      (zst as unknown as Readable).once('error', reject);
    });
    zst.pipe(out);
    return { stdin: zst as unknown as NodeJS.WritableStream, finish: () => done };
  }

  const pyCode =
    outer === 'bz2'
      ? 'import sys, bz2, shutil\nwith bz2.open(sys.argv[1], "wb", compresslevel=6) as f:\n    shutil.copyfileobj(sys.stdin.buffer, f, 65536)\n'
      : 'import sys, lzma, shutil\nwith lzma.open(sys.argv[1], "wb", preset=4) as f:\n    shutil.copyfileobj(sys.stdin.buffer, f, 65536)\n';

  const child = spawn('python3', ['-c', pyCode, outputFilePath], {
    shell: false,
    stdio: ['pipe', 'ignore', 'pipe'],
  });
  let errMsg = '';
  child.stderr.on('data', (c) => {
    if (errMsg.length < 1024) errMsg += c.toString('utf8');
  });
  const done = new Promise<void>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(errMsg.trim().split('\n').pop() || `${outer.toUpperCase()} compression failed.`));
    });
  });
  return { stdin: child.stdin, finish: () => done };
}

/** Ensures a destination file stays strictly inside baseDir and never traverses symlinks */
function resolveSafeDest(baseDir: string, entryName: string): string {
  const realBase = fs.realpathSync(baseDir);
  const rel = normalizeArchiveEntryPath(entryName);
  if (!rel || isUnsafeArchiveEntryPath(rel)) {
    throw new Error(`Unsafe archive entry path blocked: "${entryName}".`);
  }
  const resolved = path.resolve(realBase, rel);
  if (resolved !== realBase && !resolved.startsWith(realBase + path.sep)) {
    throw new Error(`Archive entry escapes target directory: "${entryName}".`);
  }
  return resolved;
}

function makeTarHeader(entryName: string, sizeBytes: number, isDirectory: boolean): Buffer {
  let clean = normalizeArchiveEntryPath(entryName);
  if (isDirectory && !clean.endsWith('/')) clean += '/';
  const hdr = Buffer.alloc(512, 0);
  const nameBytes = Buffer.from(clean, 'utf8');
  if (nameBytes.length > 100) {
    // Split into prefix (max 155) + name (max 100)
    const slashIdx = clean.lastIndexOf('/', 155);
    if (slashIdx > 0 && clean.length - slashIdx - 1 <= 100) {
      hdr.write(clean.slice(slashIdx + 1), 0, 100, 'utf8');
      hdr.write(clean.slice(0, slashIdx), 345, 155, 'utf8');
    } else {
      throw new Error(`Entry path exceeds POSIX TAR header limit: "${clean}".`);
    }
  } else {
    nameBytes.copy(hdr, 0, 0, nameBytes.length);
  }
  hdr.write(isDirectory ? '0000770\0' : '0000660\0', 100, 8, 'ascii');
  hdr.write('0000000\0', 108, 8, 'ascii');
  hdr.write('0000000\0', 116, 8, 'ascii');
  hdr.write(sizeBytes.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  const mtime = Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0';
  hdr.write(mtime, 136, 12, 'ascii');
  hdr.fill(0x20, 148, 156);
  hdr.write(isDirectory ? '5' : '0', 156, 1, 'ascii');
  hdr.write('ustar\0', 257, 6, 'ascii');
  hdr.write('00', 263, 2, 'ascii');

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return hdr;
}

function makeGnuLongNameBlock(longName: string): Buffer[] {
  const buf = Buffer.from(longName + '\0', 'utf8');
  const hdr = makeTarHeader('././@LongLink', buf.length, false);
  hdr.write('L', 156, 1, 'ascii');
  hdr.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  const padLen = (512 - (buf.length % 512)) % 512;
  return padLen > 0 ? [hdr, buf, Buffer.alloc(padLen, 0)] : [hdr, buf];
}

/** Streams a TAR readable stream, validating every header, checksum, link flag, path & size (optionally extracting) */
async function consumeTarStream(
  readable: Readable,
  opts: {
    compressedBytes: number;
    maxEntries: number;
    maxUncompressedBytes: number;
    maxRatio: number;
    extractDir?: string;
    getStreamError?: () => string | null;
  }
): Promise<{
  entryCount: number;
  totalUncompressedBytes: number;
  entryNames: string[];
}> {
  let pending = Buffer.alloc(0);
  let state: 'header' | 'data' | 'pad' = 'header';
  let currentSizeRemaining = 0;
  let padRemaining = 0;
  let currentTypeFlag = '0';
  let currentName = '';
  let gnuLongName = '';
  let paxOverrides: Record<string, string> = {};
  let currentSpecialBuf: Buffer[] = [];
  let currentWriteStream: fs.WriteStream | null = null;
  let sawZeroBlock = 0;
  let entryCount = 0;
  let totalUncompressedBytes = 0;
  const entryNames: string[] = [];

  const closeCurrentWrite = async () => {
    if (!currentWriteStream) return;
    const ws = currentWriteStream;
    currentWriteStream = null;
    await new Promise<void>((resolve, reject) => {
      ws.end((err?: Error | null) => (err ? reject(err) : resolve()));
    });
  };

  try {
    for await (const chunk of readable) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      pending = pending.length === 0 ? buf : Buffer.concat([pending, buf]);

      while (pending.length > 0) {
        if (state === 'header') {
          if (pending.length < 512) break;
          const hdr = pending.subarray(0, 512);
          pending = pending.subarray(512);

          if (isAllZeroBlock(hdr)) {
            sawZeroBlock++;
            continue;
          }
          sawZeroBlock = 0;

          if (!isValidTarHeaderBlock(hdr)) {
            // Accept old V7 tar only if checksum still passes
            const rawChk = readTarAscii(hdr, 148, 8).trim();
            if (!/^[0-7]+$/.test(rawChk)) {
              throw new Error('Corrupt TAR archive: invalid header checksum.');
            }
            const stored = parseInt(rawChk, 8);
            let sum = 0;
            for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : hdr[i];
            if (sum !== stored) {
              throw new Error('Corrupt TAR archive: header checksum mismatch.');
            }
          }

          const typeFlag = String.fromCharCode(hdr[156] || 0x30);
          const prefix = readTarAscii(hdr, 345, 155);
          const nameBase = readTarAscii(hdr, 0, 100);
          let rawName = prefix ? `${prefix}/${nameBase}` : nameBase;
          if (gnuLongName) {
            rawName = gnuLongName;
            gnuLongName = '';
          }
          if (paxOverrides['path']) {
            rawName = paxOverrides['path'];
          }
          const size = paxOverrides['size'] ? Number(paxOverrides['size']) : parseTarOctal(hdr, 124, 12);
          paxOverrides = {};

          if (!Number.isFinite(size) || size < 0) {
            throw new Error('Corrupt TAR entry size.');
          }

          // Block dangerous special entries (symlinks, hardlinks, char/block devices, FIFOs)
          if (typeFlag === '1' || typeFlag === '2') {
            const err = new Error(`Rejected ${typeFlag === '2' ? 'symbolic link' : 'hard link'} inside TAR archive: "${rawName}".`);
            (err as { code?: string }).code = 'SYMLINK_DETECTED';
            throw err;
          }
          if (typeFlag === '3' || typeFlag === '4' || typeFlag === '6') {
            const err = new Error(`Rejected special device/FIFO entry inside TAR archive: "${rawName}".`);
            (err as { code?: string }).code = 'SYMLINK_DETECTED';
            throw err;
          }

          currentTypeFlag = typeFlag;
          currentSizeRemaining = size;
          padRemaining = (512 - (size % 512)) % 512;
          currentSpecialBuf = [];

          if (typeFlag === 'L' || typeFlag === 'x' || typeFlag === 'g') {
            if (size > 1024 * 1024) {
              throw new Error('Corrupt TAR extended header exceeds 1 MB.');
            }
            currentName = rawName;
            state = size > 0 ? 'data' : padRemaining > 0 ? 'pad' : 'header';
            continue;
          }

          const norm = normalizeArchiveEntryPath(rawName);
          if (!norm) {
            state = size > 0 ? 'data' : padRemaining > 0 ? 'pad' : 'header';
            continue;
          }
          if (isUnsafeArchiveEntryPath(rawName)) {
            const err = new Error(`Unsafe TAR entry path blocked: "${rawName}".`);
            (err as { code?: string }).code = 'UNSAFE_PATH';
            throw err;
          }

          entryCount++;
          if (entryCount > opts.maxEntries) {
            const err = new Error(`Archive exceeds maximum allowed entries (${opts.maxEntries}).`);
            (err as { code?: string }).code = 'BOMB_DETECTED';
            throw err;
          }

          totalUncompressedBytes += size;
          if (totalUncompressedBytes > opts.maxUncompressedBytes) {
            const err = new Error('Archive uncompressed size exceeds safety limit.');
            (err as { code?: string }).code = 'BOMB_DETECTED';
            throw err;
          }
          if (isSuspiciousCompressionRatio(opts.compressedBytes, totalUncompressedBytes, opts.maxRatio)) {
            const err = new Error('Archive rejected: suspicious compression ratio (decompression-bomb guard).');
            (err as { code?: string }).code = 'BOMB_DETECTED';
            throw err;
          }

          entryNames.push(norm);
          currentName = norm;

          if (opts.extractDir) {
            const dest = resolveSafeDest(opts.extractDir, norm);
            if (typeFlag === '5' || norm.endsWith('/')) {
              fs.mkdirSync(dest, { recursive: true, mode: 0o770 });
            } else if (typeFlag === '0' || typeFlag === '\0' || typeFlag === '7') {
              fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o770 });
              currentWriteStream = fs.createWriteStream(dest, { mode: 0o660 });
            }
          }

          state = size > 0 ? 'data' : padRemaining > 0 ? 'pad' : 'header';
        } else if (state === 'data') {
          const take = Math.min(currentSizeRemaining, pending.length);
          const slice = pending.subarray(0, take);
          pending = pending.subarray(take);
          currentSizeRemaining -= take;

          if (currentTypeFlag === 'L' || currentTypeFlag === 'x' || currentTypeFlag === 'g') {
            currentSpecialBuf.push(slice);
          } else if (currentWriteStream) {
            if (!currentWriteStream.write(slice)) {
              await new Promise<void>((r) => currentWriteStream!.once('drain', () => r()));
            }
          }

          if (currentSizeRemaining === 0) {
            if (currentTypeFlag === 'L') {
              gnuLongName = Buffer.concat(currentSpecialBuf).toString('utf8').replace(/\0+$/, '');
            } else if (currentTypeFlag === 'x') {
              paxOverrides = parsePaxHeaderString(Buffer.concat(currentSpecialBuf).toString('utf8'));
            }
            currentSpecialBuf = [];
            await closeCurrentWrite();
            state = padRemaining > 0 ? 'pad' : 'header';
          }
        } else {
          const skip = Math.min(padRemaining, pending.length);
          pending = pending.subarray(skip);
          padRemaining -= skip;
          if (padRemaining === 0) state = 'header';
        }
      }
    }

    const streamErr = opts.getStreamError?.();
    if (streamErr) {
      throw new Error(streamErr);
    }
    if (state !== 'header' || currentSizeRemaining > 0) {
      throw new Error('Truncated or corrupt TAR archive stream.');
    }
    if (entryCount === 0 && sawZeroBlock === 0) {
      throw new Error('Archive does not contain a valid TAR structure.');
    }
  } finally {
    await closeCurrentWrite().catch(() => undefined);
  }

  return { entryCount, totalUncompressedBytes, entryNames };
}

/** Validates a single-file compressed stream (.gz, .bz2, .xz, .zst) while enforcing bomb caps */
async function consumeSingleCompressedStream(
  readable: Readable,
  opts: {
    compressedBytes: number;
    maxUncompressedBytes: number;
    maxRatio: number;
    extractFilePath?: string;
    getStreamError?: () => string | null;
  }
): Promise<{ totalUncompressedBytes: number; first512: Buffer }> {
  let totalUncompressedBytes = 0;
  let first512 = Buffer.alloc(0);
  const ws = opts.extractFilePath ? fs.createWriteStream(opts.extractFilePath, { mode: 0o660 }) : null;

  try {
    for await (const chunk of readable) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (first512.length < 512) {
        first512 = Buffer.concat([first512, buf.subarray(0, 512 - first512.length)]);
      }
      totalUncompressedBytes += buf.length;
      if (totalUncompressedBytes > opts.maxUncompressedBytes) {
        const err = new Error('Decompressed file exceeds maximum allowed safety limit.');
        (err as { code?: string }).code = 'BOMB_DETECTED';
        throw err;
      }
      if (isSuspiciousCompressionRatio(opts.compressedBytes, totalUncompressedBytes, opts.maxRatio)) {
        const err = new Error('Compressed file rejected: suspicious compression ratio (decompression-bomb guard).');
        (err as { code?: string }).code = 'BOMB_DETECTED';
        throw err;
      }
      if (ws && !ws.write(buf)) {
        await new Promise<void>((r) => ws.once('drain', () => r()));
      }
    }
    const streamErr = opts.getStreamError?.();
    if (streamErr) {
      throw new Error(streamErr);
    }
    if (totalUncompressedBytes === 0) {
      throw new Error('Corrupt or empty compressed stream (0 decompressed bytes).');
    }
  } finally {
    if (ws) {
      await new Promise<void>((resolve) => ws.end(() => resolve()));
    }
  }

  return { totalUncompressedBytes, first512 };
}

/** Peeks up to 512 decompressed bytes to distinguish tar.gz/bz2/xz/zst from single-file compression */
async function peekDecompressedHeader(filePath: string, outer: 'gz' | 'bz2' | 'xz' | 'zst'): Promise<Buffer> {
  const { stream, cleanup, getError } = makeDecompressionStream(filePath, outer);
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const c of stream) {
      const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
      const need = Math.min(b.length, 512 - total);
      chunks.push(b.subarray(0, need));
      total += need;
      if (total >= 512) break;
    }
  } catch (err) {
    if (total === 0) {
      const msg = getError() || (err instanceof Error ? err.message : 'Corrupt compressed stream.');
      throw new Error(msg);
    }
  } finally {
    await cleanup();
  }
  const errAfter = getError();
  if (total === 0 && errAfter) throw new Error(errAfter);
  return Buffer.concat(chunks);
}

/** Runs 7z-wasm against a read-only NODEFS mount of the archive directory */
async function runSevenZipOnFile(
  filePath: string,
  argsBuilder: (mountedArchivePath: string) => string[]
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const absFile = path.resolve(filePath);
  const dir = path.dirname(absFile);
  const base = path.basename(absFile);
  let stdout = '';
  let stderr = '';
  let exitCode = 0;

  const sz = await SevenZip({
    print: (line: string) => {
      if (stdout.length < 4 * 1024 * 1024) stdout += line + '\n';
    },
    printErr: (line: string) => {
      if (stderr.length < 64 * 1024) stderr += line + '\n';
    },
    quit: (status: number) => {
      exitCode = status;
    },
  });

  const mountDir = `/tm_in_${crypto.randomBytes(4).toString('hex')}`;
  sz.FS.mkdir(mountDir);
  sz.FS.mount(sz.NODEFS, { root: dir }, mountDir);
  const prevExitCode = process.exitCode;
  try {
    const ret = sz.callMain(argsBuilder(`${mountDir}/${base}`));
    if (typeof ret === 'number') exitCode = ret;
  } finally {
    process.exitCode = prevExitCode;
    try {
      sz.FS.unmount(mountDir);
      sz.FS.rmdir(mountDir);
    } catch {
      // Ignore unmount cleanup errors
    }
  }
  return { exitCode, stdout, stderr };
}

function parseSevenZipTechnicalList(output: string): Array<{
  path: string;
  size: number;
  packedSize: number;
  isDir: boolean;
  isSymlink: boolean;
}> {
  const entries: Array<{ path: string; size: number; packedSize: number; isDir: boolean; isSymlink: boolean }> = [];
  const sepIdx = output.indexOf('----------');
  if (sepIdx === -1) return entries;
  const body = output.slice(sepIdx + 10);
  const blocks = body.split(/\r?\n\r?\n/);

  for (const blk of blocks) {
    const lines = blk.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (lines.length === 0) continue;
    const kv = new Map<string, string>();
    for (const line of lines) {
      const eq = line.indexOf(' = ');
      if (eq > 0) kv.set(line.slice(0, eq).trim(), line.slice(eq + 3).trim());
    }
    const p = kv.get('Path');
    if (!p) continue;
    const size = Number(kv.get('Size') || 0);
    const packedSize = Number(kv.get('Packed Size') || 0);
    const folderFlag = kv.get('Folder') === '+';
    const attrs = kv.get('Attributes') || '';
    const mode = kv.get('Mode') || '';
    const symTarget = kv.get('Symbolic Link') || '';
    const isSymlink =
      Boolean(symTarget) ||
      /^l/i.test(mode) ||
      attrs.split(/\s+/).some((tok) => tok.startsWith('l'));
    entries.push({
      path: p,
      size: Number.isFinite(size) ? size : 0,
      packedSize: Number.isFinite(packedSize) ? packedSize : 0,
      isDir: folderFlag || attrs.startsWith('D') || /^d/i.test(mode),
      isSymlink,
    });
  }
  return entries;
}

/** Validates a .zip archive via file-backed EOCD/Central Directory + streaming CRC integrity check */
function inspectZipFileSync(
  filePath: string,
  compressedBytes: number,
  limits: { maxEntries: number; maxUncompressedBytes: number; maxRatio: number }
): { entryCount: number; totalUncompressedBytes: number; entryNames: string[] } {
  const fd = fs.openSync(filePath, 'r');
  try {
    const tailLen = Math.min(compressedBytes, 65_557);
    const tailBuf = Buffer.alloc(tailLen);
    fs.readSync(fd, tailBuf, 0, tailLen, compressedBytes - tailLen);
    let eocdInTail = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tailBuf.readUInt32LE(i) === 0x06054b50) {
        eocdInTail = i;
        break;
      }
    }
    if (eocdInTail === -1) {
      throw new Error('Corrupt ZIP archive: missing End-of-Central-Directory record.');
    }
    const totalEntries = tailBuf.readUInt16LE(eocdInTail + 10);
    const cdSize = tailBuf.readUInt32LE(eocdInTail + 12);
    const cdOffset = tailBuf.readUInt32LE(eocdInTail + 16);

    if (totalEntries > limits.maxEntries) {
      const err = new Error(`ZIP exceeds maximum allowed entries (${limits.maxEntries}).`);
      (err as { code?: string }).code = 'BOMB_DETECTED';
      throw err;
    }
    if (cdOffset + cdSize > compressedBytes || cdSize > 64 * 1024 * 1024) {
      throw new Error('Corrupt ZIP archive: central directory bounds exceed file size.');
    }

    const cdBuf = Buffer.alloc(cdSize);
    fs.readSync(fd, cdBuf, 0, cdSize, cdOffset);
    let pos = 0;
    let totalUncompressedBytes = 0;
    const entryNames: string[] = [];

    for (let i = 0; i < totalEntries; i++) {
      if (pos + 46 > cdBuf.length || cdBuf.readUInt32LE(pos) !== 0x02014b50) {
        throw new Error(`Corrupt ZIP central directory header at entry ${i}.`);
      }
      const compSize = cdBuf.readUInt32LE(pos + 20);
      const uncompSize = cdBuf.readUInt32LE(pos + 24);
      const nameLen = cdBuf.readUInt16LE(pos + 28);
      const extraLen = cdBuf.readUInt16LE(pos + 30);
      const commentLen = cdBuf.readUInt16LE(pos + 32);
      const extAttrs = cdBuf.readUInt32LE(pos + 38);
      if (pos + 46 + nameLen > cdBuf.length) {
        throw new Error('Truncated ZIP entry filename.');
      }
      const rawName = cdBuf.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
      pos += 46 + nameLen + extraLen + commentLen;

      if (isUnsafeArchiveEntryPath(rawName)) {
        const err = new Error(`Unsafe ZIP entry path blocked: "${rawName}".`);
        (err as { code?: string }).code = 'UNSAFE_PATH';
        throw err;
      }
      const unixMode = (extAttrs >>> 16) & 0o170000;
      if (unixMode === 0o120000 || unixMode === 0o060000 || unixMode === 0o020000 || unixMode === 0o010000) {
        const err = new Error(`Rejected symlink or special file inside ZIP archive: "${rawName}".`);
        (err as { code?: string }).code = 'SYMLINK_DETECTED';
        throw err;
      }
      if (isSuspiciousCompressionRatio(compSize, uncompSize, limits.maxRatio)) {
        const err = new Error(`Rejected suspicious compression ratio on "${rawName}" (zip-bomb guard).`);
        (err as { code?: string }).code = 'BOMB_DETECTED';
        throw err;
      }
      totalUncompressedBytes += uncompSize;
      if (totalUncompressedBytes > limits.maxUncompressedBytes) {
        const err = new Error('ZIP uncompressed content exceeds safe size limit.');
        (err as { code?: string }).code = 'BOMB_DETECTED';
        throw err;
      }
      const norm = normalizeArchiveEntryPath(rawName);
      if (norm) entryNames.push(norm);
    }

    return { entryCount: entryNames.length, totalUncompressedBytes, entryNames };
  } finally {
    fs.closeSync(fd);
  }
}

/** Validates a RAR4 / RAR5 archive using node-unrar-js (streaming from disk) */
async function inspectRarFile(
  filePath: string,
  compressedBytes: number,
  limits: { maxEntries: number; maxUncompressedBytes: number; maxRatio: number },
  extractDir?: string
): Promise<{ entryCount: number; totalUncompressedBytes: number; entryNames: string[] }> {
  const extractor = await createExtractorFromFile({ filepath: filePath });
  const list = extractor.getFileList();
  if (list.arcHeader?.flags?.headerEncrypted) {
    throw new Error('Encrypted/password-protected RAR archives are not supported for automatic validation.');
  }
  const headers = [...list.fileHeaders];
  if (headers.length === 0) {
    throw new Error('Corrupt or empty RAR archive: no valid file entries could be read.');
  }
  if (headers.length > limits.maxEntries) {
    const err = new Error(`RAR archive exceeds maximum allowed entries (${limits.maxEntries}).`);
    (err as { code?: string }).code = 'BOMB_DETECTED';
    throw err;
  }

  let totalUncompressedBytes = 0;
  const entryNames: string[] = [];
  for (const h of headers) {
    const rawName = h.name || '';
    if (isUnsafeArchiveEntryPath(rawName)) {
      const err = new Error(`Unsafe RAR entry path blocked: "${rawName}".`);
      (err as { code?: string }).code = 'UNSAFE_PATH';
      throw err;
    }
    if (h.flags.encrypted) {
      throw new Error('Encrypted/password-protected RAR archives are not supported for automatic validation.');
    }
    const size = Number(h.unpSize || 0);
    const packed = Number(h.packSize || 0);
    if (isSuspiciousCompressionRatio(packed, size, limits.maxRatio)) {
      const err = new Error(`Rejected suspicious compression ratio on "${rawName}" (decompression-bomb guard).`);
      (err as { code?: string }).code = 'BOMB_DETECTED';
      throw err;
    }
    totalUncompressedBytes += size;
    if (totalUncompressedBytes > limits.maxUncompressedBytes) {
      const err = new Error('RAR uncompressed content exceeds safety limit.');
      (err as { code?: string }).code = 'BOMB_DETECTED';
      throw err;
    }
    const norm = normalizeArchiveEntryPath(rawName);
    if (norm) entryNames.push(norm);
  }

  if (extractDir) {
    const destExtractor = await createExtractorFromFile({
      filepath: filePath,
      targetPath: extractDir,
    });
    // Actually validate decompression integrity by iterating extracted generator
    const extracted = destExtractor.extract();
    for (const f of extracted.files) {
      if (f.fileHeader.flags.directory) continue;
      const safePath = resolveSafeDest(extractDir, f.fileHeader.name);
      const st = fs.lstatSync(safePath);
      if (st.isSymbolicLink()) {
        fs.unlinkSync(safePath);
        const err = new Error(`Rejected symlink extracted from RAR archive: "${f.fileHeader.name}".`);
        (err as { code?: string }).code = 'SYMLINK_DETECTED';
        throw err;
      }
      fs.chmodSync(safePath, 0o660);
    }
  } else {
    // Integrity test without keeping extracted files
    const tmpTest = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-rar-verify-'));
    try {
      const testExtractor = await createExtractorFromFile({
        filepath: filePath,
        targetPath: tmpTest,
      });
      const extracted = testExtractor.extract();
      let testedBytes = 0;
      for (const f of extracted.files) {
        if (!f.fileHeader.flags.directory) {
          testedBytes += Number(f.fileHeader.unpSize || 0);
          if (testedBytes > limits.maxUncompressedBytes || isSuspiciousCompressionRatio(compressedBytes, testedBytes, limits.maxRatio)) {
            const err = new Error('RAR archive exceeded decompression-bomb safety threshold.');
            (err as { code?: string }).code = 'BOMB_DETECTED';
            throw err;
          }
        }
      }
    } finally {
      fs.rmSync(tmpTest, { recursive: true, force: true });
    }
  }

  return { entryCount: entryNames.length, totalUncompressedBytes, entryNames };
}

/** Main entry point: detects true format from magic bytes & validates full integrity/security */
export async function validateArchiveFile(
  filePath: string,
  options?: ArchiveValidationOptions
): Promise<ArchiveValidationResult> {
  const limits = getSafetyLimits(options);
  const extHint = options?.originalFilename ? inferExtensionFormatHint(options.originalFilename) : null;

  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return {
        valid: false,
        format: null,
        extensionHint: extHint,
        extensionMismatch: false,
        entryCount: 0,
        totalUncompressedBytes: 0,
        compressedBytes: 0,
        sampleEntries: [],
        minecraftContents: summarizeMinecraftArchiveContents([]),
        error: 'Uploaded path is not a regular file.',
        errorCode: 'IO_ERROR',
      };
    }
  } catch (err) {
    return {
      valid: false,
      format: null,
      extensionHint: extHint,
      extensionMismatch: false,
      entryCount: 0,
      totalUncompressedBytes: 0,
      compressedBytes: 0,
      sampleEntries: [],
      minecraftContents: summarizeMinecraftArchiveContents([]),
      error: err instanceof Error ? err.message : 'Unable to read archive file.',
      errorCode: 'IO_ERROR',
    };
  }

  const compressedBytes = stat.size;
  if (compressedBytes === 0) {
    return {
      valid: false,
      format: null,
      extensionHint: extHint,
      extensionMismatch: false,
      entryCount: 0,
      totalUncompressedBytes: 0,
      compressedBytes: 0,
      sampleEntries: [],
      minecraftContents: summarizeMinecraftArchiveContents([]),
      error: 'Uploaded file is empty (0 bytes).',
      errorCode: 'CORRUPT_ARCHIVE',
    };
  }

  const header = readHeaderBytes(filePath, 512);
  const baseFormat = detectMagicFormat(header);

  if (baseFormat === 'unknown') {
    return {
      valid: false,
      format: null,
      extensionHint: extHint,
      extensionMismatch: Boolean(extHint),
      entryCount: 0,
      totalUncompressedBytes: 0,
      compressedBytes,
      sampleEntries: [],
      minecraftContents: summarizeMinecraftArchiveContents([]),
      error: extHint
        ? `Unsupported or corrupt archive: file extension suggests "${extHint}", but file contents do not match any supported archive signature (.zip, .tar, .tar.gz, .tgz, .gz, .gzip, .7z, .rar, .bz2, .tar.bz2, .xz, .tar.xz, .zst, .tar.zst).`
        : 'Unsupported archive format. Supported formats: .zip, .tar, .tar.gz, .tgz, .gz, .gzip, .7z, .rar, .bz2, .tar.bz2, .xz, .tar.xz, .zst, .tar.zst.',
      errorCode: 'UNSUPPORTED_FORMAT',
    };
  }

  let detectedFormat: ArchiveFormatId = baseFormat;

  const mapErrCode = (err: unknown): ArchiveValidationResult['errorCode'] => {
    const code = (err as { code?: string })?.code;
    if (code === 'UNSAFE_PATH' || code === 'SYMLINK_DETECTED' || code === 'BOMB_DETECTED') return code;
    return 'CORRUPT_ARCHIVE';
  };

  try {
    let entryCount = 0;
    let totalUncompressedBytes = 0;
    let entryNames: string[] = [];

    if (baseFormat === 'zip') {
      const zipInfo = inspectZipFileSync(filePath, compressedBytes, limits);
      if (!options?.skipIntegrityTest) {
        // Verify actual CRC integrity using 7z-wasm `t` (streams without extracting to disk)
        const testRes = await runSevenZipOnFile(filePath, (p) => ['t', '-y', p]);
        if (testRes.exitCode !== 0) {
          throw new Error(testRes.stderr.trim() || 'ZIP CRC/integrity verification failed (archive is corrupt or password-protected).');
        }
      }
      entryCount = zipInfo.entryCount;
      totalUncompressedBytes = zipInfo.totalUncompressedBytes;
      entryNames = zipInfo.entryNames;
    } else if (baseFormat === 'tar') {
      const rs = fs.createReadStream(filePath);
      const tarRes = await consumeTarStream(rs, { compressedBytes, ...limits });
      entryCount = tarRes.entryCount;
      totalUncompressedBytes = tarRes.totalUncompressedBytes;
      entryNames = tarRes.entryNames;
    } else if (baseFormat === 'gz' || baseFormat === 'bz2' || baseFormat === 'xz' || baseFormat === 'zst') {
      const innerHead = await peekDecompressedHeader(filePath, baseFormat);
      const isTar = innerHead.length >= 512 && isValidTarHeaderBlock(innerHead);
      if (isTar) {
        detectedFormat = `tar.${baseFormat}` as ArchiveFormatId;
        const { stream, cleanup, getError } = makeDecompressionStream(filePath, baseFormat);
        try {
          const tarRes = await consumeTarStream(stream, {
            compressedBytes,
            ...limits,
            getStreamError: getError,
          });
          entryCount = tarRes.entryCount;
          totalUncompressedBytes = tarRes.totalUncompressedBytes;
          entryNames = tarRes.entryNames;
        } finally {
          await cleanup();
        }
      } else {
        const { stream, cleanup, getError } = makeDecompressionStream(filePath, baseFormat);
        try {
          const singleRes = await consumeSingleCompressedStream(stream, {
            compressedBytes,
            maxUncompressedBytes: limits.maxUncompressedBytes,
            maxRatio: limits.maxRatio,
            getStreamError: getError,
          });
          entryCount = 1;
          totalUncompressedBytes = singleRes.totalUncompressedBytes;
          const baseName = options?.originalFilename
            ? path.basename(options.originalFilename).replace(/\.(gz|gzip|bz2|xz|zst)$/i, '') || 'backup-payload'
            : 'backup-payload';
          entryNames = [baseName];
        } finally {
          await cleanup();
        }
      }
    } else if (baseFormat === '7z') {
      const listRes = await runSevenZipOnFile(filePath, (p) => ['l', '-slt', p]);
      if (listRes.exitCode !== 0) {
        throw new Error(listRes.stderr.trim() || 'Corrupt 7Z archive (failed listing).');
      }
      const items = parseSevenZipTechnicalList(listRes.stdout);
      if (items.length > limits.maxEntries) {
        const err = new Error(`7Z archive exceeds maximum allowed entries (${limits.maxEntries}).`);
        (err as { code?: string }).code = 'BOMB_DETECTED';
        throw err;
      }
      for (const item of items) {
        if (isUnsafeArchiveEntryPath(item.path)) {
          const err = new Error(`Unsafe 7Z entry path blocked: "${item.path}".`);
          (err as { code?: string }).code = 'UNSAFE_PATH';
          throw err;
        }
        if (item.isSymlink) {
          const err = new Error(`Rejected symlink inside 7Z archive: "${item.path}".`);
          (err as { code?: string }).code = 'SYMLINK_DETECTED';
          throw err;
        }
        if (isSuspiciousCompressionRatio(item.packedSize, item.size, limits.maxRatio)) {
          const err = new Error(`Rejected suspicious compression ratio on "${item.path}" (decompression-bomb guard).`);
          (err as { code?: string }).code = 'BOMB_DETECTED';
          throw err;
        }
        totalUncompressedBytes += item.size;
        if (totalUncompressedBytes > limits.maxUncompressedBytes) {
          const err = new Error('7Z uncompressed content exceeds safety limit.');
          (err as { code?: string }).code = 'BOMB_DETECTED';
          throw err;
        }
        const norm = normalizeArchiveEntryPath(item.path);
        if (norm) entryNames.push(norm);
      }
      if (!options?.skipIntegrityTest) {
        const testRes = await runSevenZipOnFile(filePath, (p) => ['t', '-y', p]);
        if (testRes.exitCode !== 0) {
          throw new Error(testRes.stderr.trim() || '7Z integrity check failed (archive is corrupt or encrypted).');
        }
      }
      entryCount = entryNames.length;
    } else if (baseFormat === 'rar') {
      const rarInfo = await inspectRarFile(filePath, compressedBytes, limits);
      entryCount = rarInfo.entryCount;
      totalUncompressedBytes = rarInfo.totalUncompressedBytes;
      entryNames = rarInfo.entryNames;
    }

    const extensionMismatch = Boolean(extHint && extHint !== detectedFormat);
    return {
      valid: true,
      format: detectedFormat,
      extensionHint: extHint,
      extensionMismatch,
      entryCount,
      totalUncompressedBytes,
      compressedBytes,
      sampleEntries: entryNames.slice(0, 60),
      minecraftContents: summarizeMinecraftArchiveContents(entryNames),
    };
  } catch (err) {
    return {
      valid: false,
      format: detectedFormat,
      extensionHint: extHint,
      extensionMismatch: Boolean(extHint && extHint !== detectedFormat),
      entryCount: 0,
      totalUncompressedBytes: 0,
      compressedBytes,
      sampleEntries: [],
      minecraftContents: summarizeMinecraftArchiveContents([]),
      error: err instanceof Error ? err.message : 'Archive failed integrity verification.',
      errorCode: mapErrCode(err),
    };
  }
}

/** Safely extracts ANY supported archive into a fresh isolated directory (files 0660, dirs 0770, zero symlinks) */
export async function extractArchiveSafelyToDir(
  filePath: string,
  format: ArchiveFormatId,
  destDir: string,
  options?: ArchiveValidationOptions & { skipValidation?: boolean }
): Promise<{ extractedCount: number }> {
  const limits = getSafetyLimits(options);
  const compressedBytes = fs.lstatSync(filePath).size;
  fs.mkdirSync(destDir, { recursive: true, mode: 0o770 });

  if (format === 'zip' || format === '7z') {
    // Pre-validate structure/paths/symlinks/ratios strictly before letting 7z-wasm extract;
    // skip the redundant full `7z t -y` pass because `7z x -y` below verifies every CRC during extraction.
    if (!options?.skipValidation) {
      const check = await validateArchiveFile(filePath, { ...options, skipIntegrityTest: true });
      if (!check.valid) throw new Error(check.error || 'Archive validation failed before extraction.');
    }

    const absDest = path.resolve(destDir);
    const absFile = path.resolve(filePath);
    let exitCode = 0;
    let stderr = '';

    const sz = await SevenZip({
      print: () => {},
      printErr: (l: string) => {
        if (stderr.length < 32 * 1024) stderr += l + '\n';
      },
      quit: (c: number) => {
        exitCode = c;
      },
    });
    const inMount = `/tm_x_in_${crypto.randomBytes(4).toString('hex')}`;
    const outMount = `/tm_x_out_${crypto.randomBytes(4).toString('hex')}`;
    sz.FS.mkdir(inMount);
    sz.FS.mkdir(outMount);
    sz.FS.mount(sz.NODEFS, { root: path.dirname(absFile) }, inMount);
    sz.FS.mount(sz.NODEFS, { root: absDest }, outMount);
    const prevExitCode = process.exitCode;
    try {
      const ret = sz.callMain(['x', '-y', `-o${outMount}`, `${inMount}/${path.basename(absFile)}`]);
      if (typeof ret === 'number') exitCode = ret;
    } finally {
      process.exitCode = prevExitCode;
      try {
        sz.FS.unmount(inMount);
        sz.FS.unmount(outMount);
        sz.FS.rmdir(inMount);
        sz.FS.rmdir(outMount);
      } catch {
        // Ignore unmount errors
      }
    }
    if (exitCode !== 0) {
      throw new Error(stderr.trim() || `Extraction of ${format.toUpperCase()} archive failed.`);
    }
    return { extractedCount: sanitizeExtractedTreeNonExec(absDest) };
  }

  if (format === 'tar') {
    const rs = fs.createReadStream(filePath);
    const res = await consumeTarStream(rs, { compressedBytes, ...limits, extractDir: destDir });
    return { extractedCount: res.entryCount };
  }

  if (format === 'tar.gz' || format === 'tar.bz2' || format === 'tar.xz' || format === 'tar.zst') {
    const outer = format.slice('tar.'.length) as 'gz' | 'bz2' | 'xz' | 'zst';
    const { stream, cleanup, getError } = makeDecompressionStream(filePath, outer);
    try {
      const res = await consumeTarStream(stream, {
        compressedBytes,
        ...limits,
        extractDir: destDir,
        getStreamError: getError,
      });
      return { extractedCount: res.entryCount };
    } finally {
      await cleanup();
    }
  }

  if (format === 'gz' || format === 'bz2' || format === 'xz' || format === 'zst') {
    const stem = options?.originalFilename
      ? path.basename(options.originalFilename).replace(/\.(gz|gzip|bz2|xz|zst)$/i, '') || 'backup-payload'
      : 'backup-payload';
    const safeName = stem.replace(/[^a-zA-Z0-9._-]/g, '_') || 'backup-payload';
    const destFile = resolveSafeDest(destDir, safeName);
    const { stream, cleanup, getError } = makeDecompressionStream(filePath, format);
    try {
      await consumeSingleCompressedStream(stream, {
        compressedBytes,
        maxUncompressedBytes: limits.maxUncompressedBytes,
        maxRatio: limits.maxRatio,
        extractFilePath: destFile,
        getStreamError: getError,
      });
    } finally {
      await cleanup();
    }
    fs.chmodSync(destFile, 0o660);
    return { extractedCount: 1 };
  }

  if (format === 'rar') {
    const rarRes = await inspectRarFile(filePath, compressedBytes, limits, destDir);
    sanitizeExtractedTreeNonExec(destDir);
    return { extractedCount: rarRes.entryCount };
  }

  throw new Error(`Unsupported archive format for extraction: ${format}`);
}

/** Strips executable/setuid/setgid bits & removes any symlinks from an extracted tree */
function sanitizeExtractedTreeNonExec(rootDir: string): number {
  let count = 0;
  const walk = (dir: string) => {
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) {
        fs.unlinkSync(full);
        continue;
      }
      if (st.isDirectory()) {
        fs.chmodSync(full, 0o770);
        walk(full);
      } else if (st.isFile()) {
        fs.chmodSync(full, 0o660);
        count++;
      }
    }
  };
  walk(rootDir);
  return count;
}

/** Streams a directory tree into a POSIX/GNU TAR writable stream */
async function writeDirToTarStream(sourceDir: string, outStream: NodeJS.WritableStream): Promise<void> {
  const writeBuf = async (buf: Buffer) => {
    if (!outStream.write(buf)) {
      await new Promise<void>((r) => outStream.once('drain', () => r()));
    }
  };

  const walk = async (dir: string, prefix: string) => {
    const items = fs.readdirSync(dir).sort();
    for (const name of items) {
      const full = path.join(dir, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (Buffer.byteLength(rel + '/', 'utf8') > 100) {
          for (const b of makeGnuLongNameBlock(rel + '/')) await writeBuf(b);
          await writeBuf(makeTarHeader(rel.slice(-90), 0, true));
        } else {
          await writeBuf(makeTarHeader(rel, 0, true));
        }
        await walk(full, rel);
      } else if (st.isFile()) {
        if (Buffer.byteLength(rel, 'utf8') > 100) {
          for (const b of makeGnuLongNameBlock(rel)) await writeBuf(b);
          await writeBuf(makeTarHeader(rel.slice(-90), st.size, false));
        } else {
          await writeBuf(makeTarHeader(rel, st.size, false));
        }
        const rs = fs.createReadStream(full);
        for await (const c of rs) {
          await writeBuf(Buffer.isBuffer(c) ? c : Buffer.from(c));
        }
        const pad = (512 - (st.size % 512)) % 512;
        if (pad > 0) await writeBuf(Buffer.alloc(pad, 0));
      }
    }
  };

  await walk(sourceDir, '');
  await writeBuf(Buffer.alloc(1024, 0)); // Standard two 512-byte EOF blocks
  await new Promise<void>((resolve, reject) => {
    outStream.end((err?: Error | null) => (err ? reject(err) : resolve()));
  });
}

/**
 * Converts a validated local backup archive into any supported export format
 * (zip, tar, tar.gz, tar.bz2, tar.xz, tar.zst, 7z) inside a temporary output file.
 * Caller is responsible for deleting outputPath when streaming finishes.
 */
export async function convertBackupForExport(
  sourceFilePath: string,
  sourceFormat: ArchiveFormatId,
  targetFormat: ExportFormatId,
  originalFilename?: string,
  options?: { skipValidation?: boolean }
): Promise<{ outputPath: string; mimeType: string; ext: string; cleanup: () => void }> {
  const targetSpec = FORMAT_BY_ID[targetFormat];
  if (!targetSpec || !targetSpec.canExport) {
    throw new Error(`Unsupported export format: "${targetFormat}".`);
  }

  const tmpWork = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-bk-export-'));
  const extractDir = path.join(tmpWork, 'content');
  const outFile = path.join(tmpWork, `export${targetSpec.primaryExt}`);
  const cleanup = () => {
    try {
      fs.rmSync(tmpWork, { recursive: true, force: true });
    } catch {
      // Ignore cleanup error
    }
  };

  try {
    await extractArchiveSafelyToDir(sourceFilePath, sourceFormat, extractDir, {
      originalFilename,
      skipValidation: Boolean(options?.skipValidation),
    });

    if (targetFormat === 'tar') {
      const ws = fs.createWriteStream(outFile, { mode: 0o600 });
      await writeDirToTarStream(extractDir, ws);
    } else if (targetFormat === 'tar.gz' || targetFormat === 'tar.bz2' || targetFormat === 'tar.xz' || targetFormat === 'tar.zst') {
      const outer = targetFormat.slice('tar.'.length) as 'gz' | 'bz2' | 'xz' | 'zst';
      const { stdin, finish } = makeCompressionStream(outer, outFile);
      await Promise.all([writeDirToTarStream(extractDir, stdin), finish()]);
    } else if (targetFormat === 'zip' || targetFormat === '7z') {
      let exitCode = 0;
      let stderr = '';
      const sz = await SevenZip({
        print: () => {},
        printErr: (l: string) => {
          if (stderr.length < 32 * 1024) stderr += l + '\n';
        },
        quit: (c: number) => {
          exitCode = c;
        },
      });
      const srcMount = `/tm_e_src_${crypto.randomBytes(4).toString('hex')}`;
      const dstMount = `/tm_e_dst_${crypto.randomBytes(4).toString('hex')}`;
      sz.FS.mkdir(srcMount);
      sz.FS.mkdir(dstMount);
      sz.FS.mount(sz.NODEFS, { root: extractDir }, srcMount);
      sz.FS.mount(sz.NODEFS, { root: tmpWork }, dstMount);
      const prevExitCode = process.exitCode;
      try {
        const archiveTypeFlag = targetFormat === 'zip' ? '-tzip' : '-t7z';
        const ret = sz.callMain([
          'a',
          archiveTypeFlag,
          '-y',
          `${dstMount}/export${targetSpec.primaryExt}`,
          `${srcMount}/*`,
        ]);
        if (typeof ret === 'number') exitCode = ret;
      } finally {
        process.exitCode = prevExitCode;
        try {
          sz.FS.unmount(srcMount);
          sz.FS.unmount(dstMount);
          sz.FS.rmdir(srcMount);
          sz.FS.rmdir(dstMount);
        } catch {
          // Ignore
        }
      }
      if (exitCode !== 0 || !fs.existsSync(outFile)) {
        throw new Error(stderr.trim() || `Failed to create ${targetFormat.toUpperCase()} export archive.`);
      }
    }

    // Free uncompressed extracted tree immediately before caller hashes/streams outFile
    // (halves peak RAM-backed /tmp usage on Cloud Run for large Minecraft archives).
    try {
      fs.rmSync(extractDir, { recursive: true, force: true });
    } catch {
      // Best-effort early cleanup; full tmpWork cleanup still runs on stream close
    }

    return {
      outputPath: outFile,
      mimeType: targetSpec.mimeType,
      ext: targetSpec.primaryExt,
      cleanup,
    };
  } catch (err) {
    cleanup();
    throw err;
  }
}

/** Computes SHA-256 hex digest of a file via streaming (safe for 2 GB+ files) */
export async function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath);
    rs.on('error', reject);
    rs.on('data', (chunk) => hash.update(chunk));
    rs.on('end', () => resolve(hash.digest('hex')));
  });
}
