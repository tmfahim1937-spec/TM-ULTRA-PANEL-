import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import zlib from 'node:zlib';
import SevenZip from '7z-wasm';
import {
  detectMagicFormat,
  inferExtensionFormatHint,
  isSuspiciousCompressionRatio,
  isUnsafeArchiveEntryPath,
  isValidTarHeaderBlock,
  sanitizeBackupDownloadName,
  stripArchiveExtension,
  summarizeMinecraftArchiveContents,
  type ExportFormatId,
} from './archiveFormats.ts';
import {
  convertBackupForExport,
  extractArchiveSafelyToDir,
  sha256File,
  validateArchiveFile,
} from '../server/archiveEngine.ts';

const nodeZlib = zlib as unknown as typeof zlib & {
  zstdCompressSync: (buf: Buffer) => Buffer;
};

function makeTarHeader(name: string, size: number, typeFlag = '0', linkName = ''): Buffer {
  const hdr = Buffer.alloc(512, 0);
  hdr.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
  hdr.write('0000660\0', 100, 8, 'ascii');
  hdr.write('0001750\0', 108, 8, 'ascii');
  hdr.write('0001750\0', 116, 8, 'ascii');
  hdr.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
  hdr.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
  hdr.fill(0x20, 148, 156);
  hdr.write(typeFlag, 156, 1, 'ascii');
  if (linkName) hdr.write(linkName, 157, Math.min(100, Buffer.byteLength(linkName)), 'utf8');
  hdr.write('ustar\0', 257, 6, 'ascii');
  hdr.write('00', 263, 2, 'ascii');
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return hdr;
}

function buildTarBuffer(entries: Array<{ name: string; content?: Buffer; typeFlag?: string; linkName?: string }>): Buffer {
  const parts: Buffer[] = [];
  for (const e of entries) {
    const content = e.content || Buffer.alloc(0);
    parts.push(makeTarHeader(e.name, content.length, e.typeFlag || '0', e.linkName || ''));
    if (content.length > 0) {
      parts.push(content);
      const pad = (512 - (content.length % 512)) % 512;
      if (pad > 0) parts.push(Buffer.alloc(pad, 0));
    }
  }
  parts.push(Buffer.alloc(1024, 0));
  return Buffer.concat(parts);
}

function buildZipBuffer(entries: Array<{ name: string; data: Buffer; externalAttrs?: number }>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const crc = crc32(e.data);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(0, 8); // store
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(e.data.length, 18);
    lfh.writeUInt32LE(e.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    locals.push(lfh, nameBuf, e.data);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // Unix creator version
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(0, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(e.data.length, 20);
    cdh.writeUInt32LE(e.data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(e.externalAttrs ?? ((0o100644 << 16) >>> 0), 38);
    cdh.writeUInt32LE(offset, 42);
    centrals.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + e.data.length;
  }
  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, cdBuf, eocd]);
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let j = 0; j < 8; j++) c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pythonCompress(data: Buffer, algo: 'bz2' | 'xz'): Buffer {
  const code =
    algo === 'bz2'
      ? 'import sys, bz2; sys.stdout.buffer.write(bz2.compress(sys.stdin.buffer.read()))'
      : 'import sys, lzma; sys.stdout.buffer.write(lzma.compress(sys.stdin.buffer.read()))';
  const res = spawnSync('python3', ['-c', code], { input: data, maxBuffer: 20 * 1024 * 1024 });
  assert.equal(res.status, 0, res.stderr?.toString() || `python3 ${algo} compress failed`);
  return res.stdout;
}

async function create7zFromDir(srcDir: string, outFile: string): Promise<void> {
  let exitCode = 0;
  const sz = await SevenZip({
    print: () => {},
    printErr: () => {},
    quit: (c: number) => {
      exitCode = c;
    },
  });
  const sM = '/t_src';
  const dM = '/t_dst';
  sz.FS.mkdir(sM);
  sz.FS.mkdir(dM);
  sz.FS.mount(sz.NODEFS, { root: srcDir }, sM);
  sz.FS.mount(sz.NODEFS, { root: path.dirname(outFile) }, dM);
  try {
    const r = sz.callMain(['a', '-t7z', '-y', `${dM}/${path.basename(outFile)}`, `${sM}/*`]);
    if (typeof r === 'number') exitCode = r;
  } finally {
    sz.FS.unmount(sM);
    sz.FS.unmount(dM);
    sz.FS.rmdir(sM);
    sz.FS.rmdir(dM);
  }
  assert.equal(exitCode, 0, '7z creation must succeed');
}

const MC_FIXTURE_FILES: Array<{ name: string; content: Buffer }> = [
  { name: 'world/level.dat', content: Buffer.from('NBT-LEVEL-DATA-MOCK-OVERWORLD') },
  { name: 'plugins/Essentials.jar', content: Buffer.from('PK\x03\x04plugin-jar-bytes') },
  { name: 'server.properties', content: Buffer.from('motd=TM HOSTING Test Server\nserver-port=25565\n') },
  { name: 'plugins/LuckPerms/luckperms.sqlite', content: Buffer.from('SQLite format 3\0mockdb') },
  { name: 'start.sh', content: Buffer.from('#!/bin/sh\necho should-never-run\n') },
];

test('magic-byte detection identifies all archive signatures including RAR4 & RAR5 and rejects unknown bytes', () => {
  assert.equal(detectMagicFormat(Buffer.from([0x50, 0x4b, 0x03, 0x04])), 'zip');
  assert.equal(detectMagicFormat(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])), '7z');
  assert.equal(detectMagicFormat(Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00])), 'rar');
  assert.equal(detectMagicFormat(Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00])), 'rar');
  assert.equal(detectMagicFormat(Buffer.from([0x1f, 0x8b, 0x08, 0x00])), 'gz');
  assert.equal(detectMagicFormat(Buffer.from([0x42, 0x5a, 0x68, 0x39])), 'bz2');
  assert.equal(detectMagicFormat(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])), 'xz');
  assert.equal(detectMagicFormat(Buffer.from([0x28, 0xb5, 0x2f, 0xfd])), 'zst');
  const tarBuf = buildTarBuffer([{ name: 'server.properties', content: Buffer.from('a=b') }]);
  assert.equal(isValidTarHeaderBlock(tarBuf.subarray(0, 512)), true);
  assert.equal(detectMagicFormat(tarBuf.subarray(0, 512)), 'tar');
  assert.equal(detectMagicFormat(Buffer.from('NOT AN ARCHIVE AT ALL 12345')), 'unknown');
  assert.equal(detectMagicFormat(Buffer.from([0x00, 0x01])), 'unknown');
});

test('path safety, ratio bomb guard, extension helpers, and Minecraft content summarizer', () => {
  assert.equal(isUnsafeArchiveEntryPath('../etc/passwd'), true);
  assert.equal(isUnsafeArchiveEntryPath('world/../../evil.jar'), true);
  assert.equal(isUnsafeArchiveEntryPath('/absolute/path'), true);
  assert.equal(isUnsafeArchiveEntryPath('C:\\Windows\\System32\\cmd.exe'), true);
  assert.equal(isUnsafeArchiveEntryPath('bad\0name.txt'), true);
  assert.equal(isUnsafeArchiveEntryPath('world/region/r.0.0.mca'), false);
  assert.equal(isUnsafeArchiveEntryPath('./plugins/Vault.jar'), false);

  assert.equal(isSuspiciousCompressionRatio(1024, 500 * 1024 * 1024), true);
  assert.equal(isSuspiciousCompressionRatio(1024, 500 * 1024), false); // under 1 MiB threshold

  assert.equal(stripArchiveExtension('my-backup.tar.gz'), 'my-backup');
  assert.equal(stripArchiveExtension('world.tar.zst'), 'world');
  assert.equal(stripArchiveExtension('snap.tar.bz2'), 'snap');
  assert.equal(stripArchiveExtension('snap.tar.xz'), 'snap');
  assert.equal(stripArchiveExtension('snap.tgz'), 'snap');
  assert.equal(stripArchiveExtension('dump.sql.gzip'), 'dump.sql');
  assert.equal(inferExtensionFormatHint('x.tgz'), 'tar.gz');
  assert.equal(inferExtensionFormatHint('x.gzip'), 'gz');
  assert.equal(sanitizeBackupDownloadName('../../My Backup!!.zip'), 'My_Backup__.zip');

  const mc = summarizeMinecraftArchiveContents(MC_FIXTURE_FILES.map((f) => f.name));
  assert.deepEqual(mc.worlds, ['world']);
  assert.equal(mc.hasPlugins, true);
  assert.equal(mc.hasConfigs, true);
  assert.equal(mc.hasDatabases, true);
});

test('end-to-end validation, safe extraction & non-exec enforcement for 13 encodable formats + spoofed extensions', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-archive-all-'));
  const sampleDir = path.join(tmpDir, 'sample');
  try {
    // Prepare real Minecraft directory fixture
    for (const f of MC_FIXTURE_FILES) {
      const target = path.join(sampleDir, f.name);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, f.content);
    }

    const tarBuf = buildTarBuffer(MC_FIXTURE_FILES);
    const singlePayload = Buffer.from('-- Minecraft MySQL dump\nCREATE TABLE players (id INT);\n');
    const zipBuf = buildZipBuffer(MC_FIXTURE_FILES.map((f) => ({ name: f.name, data: f.content })));
    const file7z = path.join(tmpDir, 'fixture.7z');
    await create7zFromDir(sampleDir, file7z);

    const cases: Array<{ file: string; buffer?: Buffer; expectedFormat: string; expectMulti: boolean }> = [
      { file: 'bk.zip', buffer: zipBuf, expectedFormat: 'zip', expectMulti: true },
      { file: 'bk.tar', buffer: tarBuf, expectedFormat: 'tar', expectMulti: true },
      { file: 'bk.tar.gz', buffer: zlib.gzipSync(tarBuf), expectedFormat: 'tar.gz', expectMulti: true },
      { file: 'bk.tgz', buffer: zlib.gzipSync(tarBuf), expectedFormat: 'tar.gz', expectMulti: true },
      { file: 'dump.sql.gz', buffer: zlib.gzipSync(singlePayload), expectedFormat: 'gz', expectMulti: false },
      { file: 'dump.sql.gzip', buffer: zlib.gzipSync(singlePayload), expectedFormat: 'gz', expectMulti: false },
      { file: 'bk.tar.bz2', buffer: pythonCompress(tarBuf, 'bz2'), expectedFormat: 'tar.bz2', expectMulti: true },
      { file: 'dump.sql.bz2', buffer: pythonCompress(singlePayload, 'bz2'), expectedFormat: 'bz2', expectMulti: false },
      { file: 'bk.tar.xz', buffer: pythonCompress(tarBuf, 'xz'), expectedFormat: 'tar.xz', expectMulti: true },
      { file: 'dump.sql.xz', buffer: pythonCompress(singlePayload, 'xz'), expectedFormat: 'xz', expectMulti: false },
      { file: 'bk.tar.zst', buffer: nodeZlib.zstdCompressSync(tarBuf), expectedFormat: 'tar.zst', expectMulti: true },
      { file: 'dump.sql.zst', buffer: nodeZlib.zstdCompressSync(singlePayload), expectedFormat: 'zst', expectMulti: false },
      { file: 'fixture.7z', expectedFormat: '7z', expectMulti: true },
    ];

    for (const c of cases) {
      const fullPath = path.join(tmpDir, c.file);
      if (c.buffer) fs.writeFileSync(fullPath, c.buffer);
      const val = await validateArchiveFile(fullPath, { originalFilename: c.file });
      assert.equal(val.valid, true, `${c.file} should be valid, got error: ${val.error}`);
      assert.equal(val.format, c.expectedFormat, `${c.file} detected format`);
      assert.equal(val.extensionMismatch, false, `${c.file} mismatch flag`);

      const outDir = path.join(tmpDir, `extract-${c.file.replace(/[^a-z0-9]/gi, '_')}`);
      const extracted = await extractArchiveSafelyToDir(fullPath, val.format!, outDir, { originalFilename: c.file });
      assert.ok(extracted.extractedCount >= 1, `${c.file} extracted at least 1 file`);

      if (c.expectMulti) {
        assert.equal(val.minecraftContents.worlds.includes('world'), true, `${c.file} detects world`);
        assert.equal(val.minecraftContents.hasPlugins, true, `${c.file} detects plugins`);
        assert.equal(val.minecraftContents.hasConfigs, true, `${c.file} detects configs`);
        assert.equal(val.minecraftContents.hasDatabases, true, `${c.file} detects databases`);
        const shStat = fs.lstatSync(path.join(outDir, 'start.sh'));
        assert.equal(shStat.mode & 0o111, 0, `${c.file} must strip execute bits from scripts`);
      } else {
        const files = fs.readdirSync(outDir);
        assert.equal(files.length, 1, `${c.file} extracts single file`);
        assert.equal(fs.readFileSync(path.join(outDir, files[0]), 'utf8'), singlePayload.toString('utf8'));
      }
    }

    // Extension spoofing: real tar.gz named "fake.zip" must auto-detect as tar.gz
    const spoofed = path.join(tmpDir, 'fake.zip');
    fs.writeFileSync(spoofed, zlib.gzipSync(tarBuf));
    const spoofRes = await validateArchiveFile(spoofed, { originalFilename: 'fake.zip' });
    assert.equal(spoofRes.valid, true);
    assert.equal(spoofRes.format, 'tar.gz');
    assert.equal(spoofRes.extensionMismatch, true);

    // SHA-256 helper check
    const digest = await sha256File(spoofed);
    assert.match(digest, /^[a-f0-9]{64}$/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function buildStoredRar4Buffer(entries: Array<{ name: string; data: Buffer }>): Buffer {
  const crc16 = (buf: Buffer) => crc32(buf) & 0xffff;
  const parts: Buffer[] = [Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00])]; // RAR4 marker

  const arcBody = Buffer.alloc(11, 0);
  arcBody[0] = 0x73; // MAIN_HEAD
  arcBody.writeUInt16LE(0x0000, 1);
  arcBody.writeUInt16LE(13, 3);
  const arcCrc = Buffer.alloc(2);
  arcCrc.writeUInt16LE(crc16(arcBody), 0);
  parts.push(arcCrc, arcBody);

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, 'utf8');
    const hdrSize = 7 + 25 + nameBuf.length;
    const fBody = Buffer.alloc(hdrSize - 2, 0);
    fBody[0] = 0x74; // FILE_HEAD
    fBody.writeUInt16LE(0x8000, 1); // LHD_ADD_SIZE
    fBody.writeUInt16LE(hdrSize, 3);
    fBody.writeUInt32LE(e.data.length, 5);
    fBody.writeUInt32LE(e.data.length, 9);
    fBody[13] = 2;
    fBody.writeUInt32LE(crc32(e.data), 14);
    fBody.writeUInt32LE(0x58000000, 18);
    fBody[22] = 29;
    fBody[23] = 0x30; // method: store
    fBody.writeUInt16LE(nameBuf.length, 24);
    fBody.writeUInt32LE(0x20, 26);
    nameBuf.copy(fBody, 30);
    const fCrc = Buffer.alloc(2);
    fCrc.writeUInt16LE(crc16(fBody), 0);
    parts.push(fCrc, fBody, e.data);
  }

  const endBody = Buffer.from([0x7b, 0x00, 0x40, 0x07, 0x00]);
  const endCrc = Buffer.alloc(2);
  endCrc.writeUInt16LE(crc16(endBody), 0);
  parts.push(endCrc, endBody);
  return Buffer.concat(parts);
}

test('end-to-end validation, extraction, export conversion, and traversal rejection for .rar (RAR4)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-archive-rar-'));
  try {
    const rarFile = path.join(tmpDir, 'valid-mc.rar');
    fs.writeFileSync(rarFile, buildStoredRar4Buffer(MC_FIXTURE_FILES.map((f) => ({ name: f.name, data: f.content }))));

    const val = await validateArchiveFile(rarFile, { originalFilename: 'valid-mc.rar' });
    assert.equal(val.valid, true, val.error);
    assert.equal(val.format, 'rar');
    assert.equal(val.entryCount, MC_FIXTURE_FILES.length);
    assert.equal(val.minecraftContents.worlds.includes('world'), true);
    assert.equal(val.minecraftContents.hasPlugins, true);
    assert.equal(val.minecraftContents.hasConfigs, true);
    assert.equal(val.minecraftContents.hasDatabases, true);

    const outDir = path.join(tmpDir, 'out');
    const ext = await extractArchiveSafelyToDir(rarFile, 'rar', outDir);
    assert.equal(ext.extractedCount, MC_FIXTURE_FILES.length);
    assert.equal(fs.lstatSync(path.join(outDir, 'start.sh')).mode & 0o111, 0, 'RAR scripts must be non-executable');

    // Convert RAR -> ZIP and verify
    const converted = await convertBackupForExport(rarFile, 'rar', 'zip', 'valid-mc.rar');
    try {
      const zVal = await validateArchiveFile(converted.outputPath, { originalFilename: 'export.zip' });
      assert.equal(zVal.valid, true, zVal.error);
      assert.equal(zVal.format, 'zip');
      assert.equal(zVal.minecraftContents.hasDatabases, true);
    } finally {
      converted.cleanup();
    }

    // RAR path traversal blocked
    const evilRar = path.join(tmpDir, 'evil.rar');
    fs.writeFileSync(evilRar, buildStoredRar4Buffer([{ name: '../escape.sh', data: Buffer.from('bad') }]));
    const evilVal = await validateArchiveFile(evilRar, { originalFilename: 'evil.rar' });
    assert.equal(evilVal.valid, false);
    assert.equal(evilVal.errorCode, 'UNSAFE_PATH');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('corrupted archives, RAR corrupt/magic handling, and unsupported formats fail with clear errors', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-archive-bad-'));
  try {
    // 0-byte file
    const empty = path.join(tmpDir, 'empty.zip');
    fs.writeFileSync(empty, Buffer.alloc(0));
    const rEmpty = await validateArchiveFile(empty, { originalFilename: 'empty.zip' });
    assert.equal(rEmpty.valid, false);
    assert.equal(rEmpty.errorCode, 'CORRUPT_ARCHIVE');

    // Unsupported random file disguised as .zip
    const txt = path.join(tmpDir, 'notes.zip');
    fs.writeFileSync(txt, 'hello plain text not an archive');
    const rTxt = await validateArchiveFile(txt, { originalFilename: 'notes.zip' });
    assert.equal(rTxt.valid, false);
    assert.equal(rTxt.errorCode, 'UNSUPPORTED_FORMAT');

    // Corrupt payloads for every compressed / container magic signature
    const corruptCases: Array<[string, Buffer]> = [
      ['bad.zip', Buffer.from([0x50, 0x4b, 0x03, 0x04, 0xff, 0xff, 0xff, 0xff])],
      ['bad.gz', Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef])],
      ['bad.bz2', Buffer.from([0x42, 0x5a, 0x68, 0x39, 0x00, 0x11, 0x22, 0x33])],
      ['bad.xz', Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0xff, 0xfe])],
      ['bad.zst', Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0xde, 0xad, 0xbe, 0xef])],
      ['bad.7z', Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04, 0x11, 0x22])],
      ['bad.rar', Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, 0xff, 0xee, 0xdd])],
    ];
    for (const [name, buf] of corruptCases) {
      const p = path.join(tmpDir, name);
      fs.writeFileSync(p, buf);
      const res = await validateArchiveFile(p, { originalFilename: name });
      assert.equal(res.valid, false, `${name} must be rejected`);
      assert.ok(res.error && res.error.length > 5, `${name} must return a clear error message`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('security guards block path traversal, symlinks, and hardlinks in ZIP and TAR archives', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-archive-sec-'));
  try {
    // 1. TAR path traversal
    const evilTar = path.join(tmpDir, 'traversal.tar');
    fs.writeFileSync(evilTar, buildTarBuffer([{ name: '../escape.sh', content: Buffer.from('bad') }]));
    const rTrav = await validateArchiveFile(evilTar, { originalFilename: 'traversal.tar' });
    assert.equal(rTrav.valid, false);
    assert.equal(rTrav.errorCode, 'UNSAFE_PATH');

    // 2. TAR symlink
    const symTar = path.join(tmpDir, 'symlink.tar');
    fs.writeFileSync(symTar, buildTarBuffer([{ name: 'world/link', typeFlag: '2', linkName: '/etc/shadow' }]));
    const rSym = await validateArchiveFile(symTar, { originalFilename: 'symlink.tar' });
    assert.equal(rSym.valid, false);
    assert.equal(rSym.errorCode, 'SYMLINK_DETECTED');

    // 3. TAR hardlink
    const hardTar = path.join(tmpDir, 'hardlink.tar');
    fs.writeFileSync(hardTar, buildTarBuffer([{ name: 'world/hl', typeFlag: '1', linkName: 'world/level.dat' }]));
    const rHard = await validateArchiveFile(hardTar, { originalFilename: 'hardlink.tar' });
    assert.equal(rHard.valid, false);
    assert.equal(rHard.errorCode, 'SYMLINK_DETECTED');

    // 4. ZIP path traversal
    const evilZip = path.join(tmpDir, 'traversal.zip');
    fs.writeFileSync(evilZip, buildZipBuffer([{ name: '../../pwn.txt', data: Buffer.from('nope') }]));
    const rZipTrav = await validateArchiveFile(evilZip, { originalFilename: 'traversal.zip' });
    assert.equal(rZipTrav.valid, false);
    assert.equal(rZipTrav.errorCode, 'UNSAFE_PATH');

    // 5. ZIP symlink (Unix mode S_IFLNK = 0o120000)
    const symZip = path.join(tmpDir, 'sym.zip');
    fs.writeFileSync(
      symZip,
      buildZipBuffer([
        {
          name: 'badlink',
          data: Buffer.from('/etc/passwd'),
          externalAttrs: (0o120777 << 16) >>> 0,
        },
      ])
    );
    const rZipSym = await validateArchiveFile(symZip, { originalFilename: 'sym.zip' });
    assert.equal(rZipSym.valid, false);
    assert.equal(rZipSym.errorCode, 'SYMLINK_DETECTED');

    // 6. Compressed tar.gz traversal bomb limit check
    const hugeTar = path.join(tmpDir, 'huge.tar.gz');
    const bigZero = Buffer.alloc(2 * 1024 * 1024, 0x41);
    fs.writeFileSync(hugeTar, zlib.gzipSync(buildTarBuffer([{ name: 'world/big.bin', content: bigZero }])));
    const rBomb = await validateArchiveFile(hugeTar, {
      originalFilename: 'huge.tar.gz',
      maxUncompressedBytes: 1024 * 1024,
    });
    assert.equal(rBomb.valid, false);
    assert.equal(rBomb.errorCode, 'BOMB_DETECTED');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('export conversion converts a ZIP backup cleanly into all 7 export formats and re-validates each output', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-archive-export-'));
  try {
    const srcZip = path.join(tmpDir, 'source.zip');
    fs.writeFileSync(srcZip, buildZipBuffer(MC_FIXTURE_FILES.map((f) => ({ name: f.name, data: f.content }))));

    const targets: ExportFormatId[] = ['zip', 'tar', 'tar.gz', 'tar.bz2', 'tar.xz', 'tar.zst', '7z'];
    for (const target of targets) {
      const converted = await convertBackupForExport(srcZip, 'zip', target, 'source.zip');
      try {
        assert.equal(fs.existsSync(converted.outputPath), true, `${target} output file created`);
        const val = await validateArchiveFile(converted.outputPath, { originalFilename: `export${converted.ext}` });
        assert.equal(val.valid, true, `exported ${target} must pass full validation: ${val.error}`);
        assert.equal(val.format, target, `exported ${target} format matches`);
        assert.equal(val.minecraftContents.worlds.includes('world'), true, `exported ${target} preserves world`);
        assert.equal(val.minecraftContents.hasPlugins, true, `exported ${target} preserves plugins`);
        assert.equal(val.minecraftContents.hasConfigs, true, `exported ${target} preserves configs`);
        assert.equal(val.minecraftContents.hasDatabases, true, `exported ${target} preserves databases`);
      } finally {
        converted.cleanup();
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
