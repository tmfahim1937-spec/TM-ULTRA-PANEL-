import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildZipBuffer,
  crc32Buffer,
  inspectZipArchive,
  isUnsafeArchiveEntryPath,
  isZipMagicBytes,
} from './zipUtils';

test('isZipMagicBytes accepts PK local/empty headers and rejects non-ZIP data', () => {
  assert.equal(isZipMagicBytes(Buffer.from([0x50, 0x4b, 0x03, 0x04])), true);
  assert.equal(isZipMagicBytes(Buffer.from([0x50, 0x4b, 0x05, 0x06])), true);
  assert.equal(isZipMagicBytes(Buffer.from('not a zip')), false);
  assert.equal(isZipMagicBytes(Buffer.from([0x50, 0x4b])), false);
});

test('isUnsafeArchiveEntryPath blocks zip-slip traversal, absolute paths, and null bytes', () => {
  assert.equal(isUnsafeArchiveEntryPath('world/level.dat'), false);
  assert.equal(isUnsafeArchiveEntryPath('server.properties'), false);
  assert.equal(isUnsafeArchiveEntryPath('../evil.sh'), true);
  assert.equal(isUnsafeArchiveEntryPath('world/../../etc/passwd'), true);
  assert.equal(isUnsafeArchiveEntryPath('/etc/passwd'), true);
  assert.equal(isUnsafeArchiveEntryPath('C:\\Windows\\system32'), true);
  assert.equal(isUnsafeArchiveEntryPath('foo\0bar.txt'), true);
  assert.equal(isUnsafeArchiveEntryPath(''), true);
});

test('buildZipBuffer + inspectZipArchive roundtrips valid files and verifies CRC32', () => {
  const payload = Buffer.from('motd=Hello TM HOSTING\n'.repeat(20), 'utf8');
  const zip = buildZipBuffer([
    { name: 'server.properties', data: payload },
    { name: 'plugins/config.yml', data: Buffer.from('enabled: true\n', 'utf8') },
  ]);
  assert.equal(isZipMagicBytes(zip), true);
  const res = inspectZipArchive(zip);
  assert.equal(res.valid, true);
  assert.equal(res.entries.length, 2);
  assert.equal(res.entries[0]?.name, 'server.properties');
  assert.equal(res.entries[0]?.crc32, crc32Buffer(payload));
  assert.equal(res.totalUncompressedBytes, payload.length + 14);
});

test('inspectZipArchive rejects truncated buffers and corrupt EOCD', () => {
  assert.equal(inspectZipArchive(Buffer.from('tiny')).valid, false);
  const fake = Buffer.alloc(64, 0);
  fake[0] = 0x50;
  fake[1] = 0x4b;
  fake[2] = 0x03;
  fake[3] = 0x04;
  const res = inspectZipArchive(fake);
  assert.equal(res.valid, false);
  assert.match(res.error || '', /End of Central Directory/i);
});

test('inspectZipArchive rejects Unix symlink entries inside central directory', () => {
  const zip = buildZipBuffer([{ name: 'link.txt', data: Buffer.from('/etc/passwd') }]);
  // Mutate central directory entry external attributes (offset 38 inside CDH) to S_IFLNK (0o120777)
  const cdSig = Buffer.from([0x50, 0x4b, 0x01, 0x02]);
  const cdIdx = zip.indexOf(cdSig);
  assert.ok(cdIdx > 0);
  zip.writeUInt32LE((0o120777 << 16) >>> 0, cdIdx + 38);
  const res = inspectZipArchive(zip);
  assert.equal(res.valid, false);
  assert.match(res.error || '', /symbolic link/i);
});

test('inspectZipArchive rejects suspicious zip-bomb compression ratios', () => {
  const zip = buildZipBuffer([{ name: 'bomb.bin', data: Buffer.from('a') }]);
  const cdSig = Buffer.from([0x50, 0x4b, 0x01, 0x02]);
  const cdIdx = zip.indexOf(cdSig);
  assert.ok(cdIdx > 0);
  // Set compressedSize = 10, uncompressedSize = 50 MB
  zip.writeUInt32LE(10, cdIdx + 20);
  zip.writeUInt32LE(50 * 1024 * 1024, cdIdx + 24);
  const res = inspectZipArchive(zip);
  assert.equal(res.valid, false);
  assert.match(res.error || '', /compression ratio|zip-bomb/i);
});

test('buildZipBuffer refuses unsafe entry names', () => {
  assert.throws(() => buildZipBuffer([{ name: '../escape.txt', data: Buffer.from('x') }]), /Unsafe file path/i);
});
