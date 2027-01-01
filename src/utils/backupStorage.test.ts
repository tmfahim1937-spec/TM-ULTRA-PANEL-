import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  appendVerifiedUploadChunk,
  checkBackupStorageHealth,
  classifyBackupStoragePath,
  compareSemverVersions,
  evaluateBackupRestoreEligibility,
  findMatchingResumableSession,
  getBackupStorageRoot,
  inspectControlPlaneBackupOnDisk,
  inspectControlPlaneBackupOnDiskAsync,
  isValidRestoreDownloadPath,
  listResumableUploadSessions,
  persistBackupFileAtomically,
  reconcileUploadSessionOnDisk,
  resolveSafeControlPlaneBackupFile,
  scanServerBackupDirectory,
  sha256FileSync,
  writeUploadMetaAtomic,
  type UploadSessionMeta,
} from './backupStorage.ts';

function withTempDir(fn: (dir: string) => void) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-bk-test-'));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('backupStorage helpers', () => {
  it('honors BACKUP_STORAGE_DIR when configured and falls back to cwd/data/backups', () => {
    assert.equal(getBackupStorageRoot('/mnt/persistent/backups', '/srv/app'), path.resolve('/mnt/persistent/backups'));
    assert.equal(getBackupStorageRoot('', '/srv/app'), path.resolve('/srv/app', 'data', 'backups'));
  });

  it('classifies control-plane, vps_volume, and vps_agent_store paths safely and blocks traversal', () => {
    assert.equal(classifyBackupStoragePath(6, 'local:backup-12-abcdef012345.7z').location, 'control_plane');
    assert.equal(
      classifyBackupStoragePath(6, '.tm-backups/backup-13-1798777217724.tar.gz').location,
      'vps_volume'
    );
    assert.equal(
      classifyBackupStoragePath(6, 'agent-store:tm-srv-6/backup-13-1798777217724.tar.gz').location,
      'vps_agent_store'
    );
    // Cross-server agent-store rejected
    assert.equal(
      classifyBackupStoragePath(6, 'agent-store:tm-srv-7/backup-13-1798777217724.tar.gz').location,
      'invalid'
    );
    // Traversal / backslash / null rejected
    assert.equal(classifyBackupStoragePath(6, '.tm-backups/../server.properties').location, 'invalid');
    assert.equal(classifyBackupStoragePath(6, 'local:../backup-1-abcdef.zip').location, 'invalid');
    assert.equal(classifyBackupStoragePath(6, '').location, 'empty');
    assert.equal(
      resolveSafeControlPlaneBackupFile(6, '.tm-backups/backup-13-1798777217724.tar.gz', '/tmp/bk'),
      null
    );
  });

  it('reports missing local archives honestly without deleting records and flags local 7Z as untransferred', () => {
    withTempDir((root) => {
      const missingInfo = inspectControlPlaneBackupOnDisk(
        {
          id: 99,
          serverId: 6,
          name: 'Imported 7Z',
          sizeBytes: 384534000,
          checksum: 'a'.repeat(64),
          storagePath: 'local:backup-99-aaaaaaaaaaaa.7z',
          archiveFormat: '7z',
          sourceType: 'import',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(missingInfo.location, 'control_plane');
      assert.equal(missingInfo.state, 'missing');
      assert.equal(missingInfo.fileExists, false);
      assert.equal(missingInfo.restorable, false);
      assert.match(missingInfo.recoveryHint || '', /BACKUP_STORAGE_DIR/);

      const srvDir = path.join(root, 'srv-6');
      fs.mkdirSync(srvDir, { recursive: true, mode: 0o700 });
      const payload = Buffer.from('37z\xbc\xaf\x27\x1cMOCK7ZDATA');
      const sha = crypto.createHash('sha256').update(payload).digest('hex');
      const fname = `backup-99-${sha.slice(0, 12)}.7z`;
      fs.writeFileSync(path.join(srvDir, fname), payload, { mode: 0o600 });

      const avail7z = inspectControlPlaneBackupOnDisk(
        {
          id: 99,
          serverId: 6,
          name: 'Imported 7Z',
          sizeBytes: payload.length,
          checksum: sha,
          storagePath: `local:${fname}`,
          archiveFormat: '7z',
          sourceType: 'import',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(avail7z.state, 'available');
      assert.equal(avail7z.sizeMatches, true);
      assert.equal(avail7z.checksumMatches, true);
      assert.equal(avail7z.restorable, true);
      assert.equal(avail7z.deliveryMode, 'control_plane_convert_stream');
      assert.equal(avail7z.requiresConversion, true);
      assert.equal(avail7z.conversionTargetFormat, 'tar.gz');
      assert.equal(avail7z.minAgentVersion, '1.1.6');
      assert.match(avail7z.recoveryHint || '', /TAR\.GZ/);
    });
  });

  it('detects size mismatch, checksum mismatch, and symlink attacks in control-plane storage', () => {
    withTempDir((root) => {
      const srvDir = path.join(root, 'srv-6');
      fs.mkdirSync(srvDir, { recursive: true, mode: 0o700 });
      const payload = Buffer.from('hello-backup');
      const sha = crypto.createHash('sha256').update(payload).digest('hex');
      const fname = `backup-10-${sha.slice(0, 12)}.zip`;
      fs.writeFileSync(path.join(srvDir, fname), payload, { mode: 0o600 });

      const badSize = inspectControlPlaneBackupOnDisk(
        {
          id: 10,
          serverId: 6,
          name: 'Bad Size',
          sizeBytes: payload.length + 100,
          checksum: sha,
          storagePath: `local:${fname}`,
          archiveFormat: 'zip',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(badSize.state, 'size_mismatch');
      assert.equal(badSize.restorable, false);

      const badSha = inspectControlPlaneBackupOnDisk(
        {
          id: 10,
          serverId: 6,
          name: 'Bad SHA',
          sizeBytes: payload.length,
          checksum: 'f'.repeat(64),
          storagePath: `local:${fname}`,
          archiveFormat: 'zip',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(badSha.state, 'checksum_mismatch');
      assert.equal(badSha.restorable, false);

      const symName = `backup-11-${sha.slice(0, 12)}.zip`;
      const secretFile = path.join(root, 'outside.txt');
      fs.writeFileSync(secretFile, 'secret');
      fs.symlinkSync(secretFile, path.join(srvDir, symName));
      const symRes = inspectControlPlaneBackupOnDisk(
        {
          id: 11,
          serverId: 6,
          name: 'Symlink',
          sizeBytes: 6,
          checksum: '',
          storagePath: `local:${symName}`,
          archiveFormat: 'zip',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(symRes.state, 'symlink_blocked');
      assert.equal(symRes.restorable, false);
    });
  });

  it('marks VPS backup-13 tar.gz as restorable remote_unverified and blocks remote 7z', () => {
    const info13 = inspectControlPlaneBackupOnDisk({
      id: 13,
      serverId: 6,
      name: 'VPS Backup 13',
      sizeBytes: 216683935,
      checksum: 'b'.repeat(64),
      storagePath: '.tm-backups/backup-13-1798777217724.tar.gz',
      archiveFormat: 'tar.gz',
      sourceType: 'agent',
    });
    assert.equal(info13.location, 'vps_volume');
    assert.equal(info13.state, 'remote_unverified');
    assert.equal(info13.fileExists, null);
    assert.equal(info13.restorable, true);

    const info7z = inspectControlPlaneBackupOnDisk({
      id: 14,
      serverId: 6,
      name: 'VPS 7z',
      sizeBytes: 1000,
      storagePath: '.tm-backups/backup-14-1798777217724.7z',
      archiveFormat: '7z',
      sourceType: 'agent',
    });
    assert.equal(info7z.restorable, false);
  });

  it('persists backup files atomically with fsync, mode 0600, and exact checksum check', () => {
    withTempDir((root) => {
      const src = path.join(root, 'stage.bin');
      const data = Buffer.from('verified-archive-bytes');
      const sha = crypto.createHash('sha256').update(data).digest('hex');
      fs.writeFileSync(src, data);
      const dest = path.join(root, 'srv-6', `backup-1-${sha.slice(0, 12)}.zip`);

      const out = persistBackupFileAtomically(src, dest, data.length, sha);
      assert.equal(out.sizeBytes, data.length);
      assert.equal(out.checksum, sha);
      assert.equal(fs.lstatSync(dest).mode & 0o777, 0o600);
      assert.equal(fs.existsSync(src), false);

      // Mismatch checksum must fail without creating destination file
      const srcBad = path.join(root, 'stage-bad.bin');
      fs.writeFileSync(srcBad, data);
      const destBad = path.join(root, 'srv-6', `backup-2-${sha.slice(0, 12)}.zip`);
      assert.throws(() => persistBackupFileAtomically(srcBad, destBad, data.length, '0'.repeat(64)));
      assert.equal(fs.existsSync(destBad), false);
    });
  });

  it('scans server backup directory non-destructively and reports unlinked orphan archives', () => {
    withTempDir((root) => {
      const srvDir = path.join(root, 'srv-6');
      fs.mkdirSync(srvDir, { recursive: true, mode: 0o700 });
      const data1 = Buffer.from('linked');
      const sha1 = crypto.createHash('sha256').update(data1).digest('hex');
      const name1 = `backup-1-${sha1.slice(0, 12)}.zip`;
      fs.writeFileSync(path.join(srvDir, name1), data1);

      const data2 = Buffer.from('orphan-data');
      const sha2 = crypto.createHash('sha256').update(data2).digest('hex');
      const name2 = `backup-2-${sha2.slice(0, 12)}.7z`;
      fs.writeFileSync(path.join(srvDir, name2), data2);

      const scan = scanServerBackupDirectory(6, root, new Set([`local:${name1}`]));
      assert.equal(scan.exists, true);
      assert.equal(scan.files.length, 2);
      assert.equal(scan.unlinkedFiles.length, 1);
      assert.equal(scan.unlinkedFiles[0]?.filename, name2);
      assert.equal(scan.unlinkedFiles[0]?.checksum, sha2);
      // Confirm non-destructive: both files still exist
      assert.equal(fs.existsSync(path.join(srvDir, name1)), true);
      assert.equal(fs.existsSync(path.join(srvDir, name2)), true);
    });
  });

  it('checks BACKUP_STORAGE_DIR health and rejects symlinked storage roots', () => {
    withTempDir((root) => {
      const validDir = path.join(root, 'persistent');
      const okHealth = checkBackupStorageHealth(validDir, true);
      assert.equal(okHealth.persistentStorageConfigured, true);
      assert.equal(okHealth.writable, true);
      assert.ok(fs.existsSync(validDir));

      const symDir = path.join(root, 'sym-backups');
      fs.symlinkSync(validDir, symDir);
      const badHealth = checkBackupStorageHealth(symDir, true);
      assert.equal(badHealth.writable, false);
      assert.match(badHealth.error || '', /symlink/i);
    });
  });

  it('resumes interrupted chunked uploads, truncates partial trailing bytes, rejects bad chunk SHA-256, and verifies exact 384,529,956-byte transfer', () => {
    withTempDir((root) => {
      const stagingRoot = path.join(root, '.uploads');
      const uploadId = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
      const stageDir = path.join(stagingRoot, uploadId);
      fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });

      const totalSize = 384_529_956; // Exact byte size of New Folder.7z
      const chunkSizeBytes = 4 * 1024 * 1024; // 4 MiB mobile-friendly chunks
      const totalChunks = Math.ceil(totalSize / chunkSizeBytes);
      const metaPath = path.join(stageDir, 'session.json');
      const partPath = path.join(stageDir, 'part.bin');

      // Reusable deterministic 4 MiB pattern chunk (with final remainder slice) to verify exact byte fidelity fast
      const fullChunk = Buffer.alloc(chunkSizeBytes, 0x5a);
      fullChunk.write('7z\xbc\xaf\x27\x1c', 0, 'binary');
      const fullChunkSha = crypto.createHash('sha256').update(fullChunk).digest('hex');

      const hash = crypto.createHash('sha256');
      for (let i = 0; i < totalChunks; i++) {
        const len = Math.min(chunkSizeBytes, totalSize - i * chunkSizeBytes);
        hash.update(len === chunkSizeBytes ? fullChunk : fullChunk.subarray(0, len));
      }
      const expectedTotalSha = hash.digest('hex');

      const initMeta: UploadSessionMeta = {
        uploadId,
        userId: 7,
        serverId: 6,
        fileName: 'New Folder.7z',
        backupName: 'New Folder',
        description: '',
        scope: 'full',
        totalSize,
        chunkSizeBytes,
        totalChunks,
        bytesReceived: 0,
        nextChunkIndex: 0,
        expectedSha256: expectedTotalSha,
        fileLastModified: 1735689000000,
        createdAtMs: Date.now(),
        updatedAtMs: Date.now(),
      };
      writeUploadMetaAtomic(metaPath, initMeta);
      fs.writeFileSync(partPath, Buffer.alloc(0), { mode: 0o600 });

      // Upload first 35 chunks, then simulate a network drop with corrupt trailing partial bytes
      let meta = initMeta;
      for (let i = 0; i < 35; i++) {
        const res = appendVerifiedUploadChunk(partPath, metaPath, meta, i, fullChunk, fullChunkSha);
        assert.equal(res.ok, true);
        if (res.ok) meta = res.meta;
      }
      assert.equal(meta.bytesReceived, 35 * chunkSizeBytes);

      // Simulate crash leaving 12,345 uncommitted garbage bytes at the end of part.bin
      fs.appendFileSync(partPath, Buffer.alloc(12_345, 0xff));
      const matched = findMatchingResumableSession(stagingRoot, 7, 6, {
        fileName: 'New Folder.7z',
        totalSize,
        expectedSha256: expectedTotalSha,
        fileLastModified: 1735689000000,
      });
      assert.ok(matched);
      assert.equal(matched!.uploadId, uploadId);
      assert.equal(matched!.nextChunkIndex, 35);
      assert.equal(matched!.bytesReceived, 35 * chunkSizeBytes);
      assert.equal(fs.lstatSync(partPath).size, 35 * chunkSizeBytes, 'partial trailing bytes must be truncated');

      // Wrong user must NOT see the session
      assert.equal(listResumableUploadSessions(stagingRoot, 999, 6).length, 0);

      // Out-of-order chunk returns 409 with exact expectedIndex & expectedBytes
      const ooo = appendVerifiedUploadChunk(partPath, metaPath, matched!, 40, fullChunk, fullChunkSha);
      assert.equal(ooo.ok, false);
      if (!ooo.ok) {
        assert.equal(ooo.status, 409);
        assert.equal(ooo.expectedIndex, 35);
        assert.equal(ooo.expectedBytes, 35 * chunkSizeBytes);
      }

      // Corrupt chunk SHA-256 rejected with 422 without advancing offset
      const badChunk = appendVerifiedUploadChunk(partPath, metaPath, matched!, 35, fullChunk, '0'.repeat(64));
      assert.equal(badChunk.ok, false);
      if (!badChunk.ok) {
        assert.equal(badChunk.status, 422);
        assert.equal(badChunk.expectedIndex, 35);
      }
      assert.equal(fs.lstatSync(partPath).size, 35 * chunkSizeBytes);

      // Resume from chunk 35 through the final remainder chunk (92 total chunks for 384,529,956 bytes)
      meta = matched!;
      for (let i = 35; i < totalChunks; i++) {
        const len = Math.min(chunkSizeBytes, totalSize - i * chunkSizeBytes);
        const slice = len === chunkSizeBytes ? fullChunk : fullChunk.subarray(0, len);
        const sha = crypto.createHash('sha256').update(slice).digest('hex');
        const res = appendVerifiedUploadChunk(partPath, metaPath, meta, i, slice, sha);
        assert.equal(res.ok, true);
        if (res.ok) meta = res.meta;
      }

      const finalReconciled = reconcileUploadSessionOnDisk(meta, partPath, metaPath);
      assert.equal(finalReconciled.bytesReceived, totalSize);
      assert.equal(fs.lstatSync(partPath).size, totalSize);
      assert.equal(sha256FileSync(partPath), expectedTotalSha);

      // Persist atomically into persistent storage dir and verify mode 0600 + exact SHA-256
      const destPath = path.join(root, 'srv-6', `backup-15-${expectedTotalSha.slice(0, 12)}.7z`);
      const persisted = persistBackupFileAtomically(partPath, destPath, totalSize, expectedTotalSha);
      assert.equal(persisted.sizeBytes, totalSize);
      assert.equal(persisted.checksum, expectedTotalSha);
      assert.equal(fs.lstatSync(destPath).mode & 0o777, 0o600);
    });
  });

  it('validates semver comparisons, strict restore download paths, and full restore eligibility rules', () => {
    assert.equal(compareSemverVersions('1.1.6', '1.1.6'), 0);
    assert.equal(compareSemverVersions('1.1.5', '1.1.6'), -1);
    assert.equal(compareSemverVersions('v1.2.0', '1.1.6'), 1);
    assert.equal(compareSemverVersions('', '1.1.6'), -1);

    assert.equal(isValidRestoreDownloadPath('/api/agent/operations/42/restore-archive'), true);
    assert.equal(isValidRestoreDownloadPath('https://evil.example/api/agent/operations/42/restore-archive'), false);
    assert.equal(isValidRestoreDownloadPath('/api/agent/operations/../42/restore-archive'), false);
    assert.equal(isValidRestoreDownloadPath('/api/servers/6/backups/1/download'), false);

    withTempDir((root) => {
      const srvDir = path.join(root, 'srv-6');
      fs.mkdirSync(srvDir, { recursive: true, mode: 0o700 });
      const payload = Buffer.from('7z\xbc\xaf\x27\x1cMOCK7Z');
      const sha = crypto.createHash('sha256').update(payload).digest('hex');
      const fname = `backup-21-${sha.slice(0, 12)}.7z`;
      fs.writeFileSync(path.join(srvDir, fname), payload, { mode: 0o600 });

      const bk = {
        id: 21,
        serverId: 6,
        name: 'New Folder',
        sizeBytes: payload.length,
        checksum: sha,
        storagePath: `local:${fname}`,
        archiveFormat: '7z',
        sourceType: 'import',
        status: 'verified',
      };
      const storageInfo = inspectControlPlaneBackupOnDisk(bk, root, { computeChecksum: true });

      // Blocked when agent is older than 1.1.6
      const oldAgent = evaluateBackupRestoreEligibility({
        backup: bk,
        storageInfo,
        nodeAssigned: true,
        nodeStatus: 'online',
        agentVersion: '1.1.5',
        serverStatus: 'offline',
      });
      assert.equal(oldAgent.eligible, false);
      assert.match(oldAgent.primaryReason || '', /1\.1\.6/);

      // Eligible when node is online on 1.1.6+ (and warns if server is running)
      const okRunning = evaluateBackupRestoreEligibility({
        backup: bk,
        storageInfo,
        nodeAssigned: true,
        nodeStatus: 'online',
        agentVersion: '1.1.6',
        serverStatus: 'running',
        archiveValidationError: null,
      });
      assert.equal(okRunning.eligible, true);
      assert.equal(okRunning.requiresConversion, true);
      assert.equal(okRunning.conversionTargetFormat, 'tar.gz');
      assert.ok(okRunning.warnings.some((w) => /running/i.test(w)));

      // Blocked when another restore is already in progress
      const dupOp = evaluateBackupRestoreEligibility({
        backup: bk,
        storageInfo,
        nodeAssigned: true,
        nodeStatus: 'online',
        agentVersion: '1.1.6',
        serverStatus: 'offline',
        activeRestoreOpId: 88,
      });
      assert.equal(dupOp.eligible, false);
      assert.match(dupOp.primaryReason || '', /#88/);

      // Single-file .gz stored locally is honestly blocked
      const gzData = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00]);
      const gzSha = crypto.createHash('sha256').update(gzData).digest('hex');
      const gzName = `backup-22-${gzSha.slice(0, 12)}.gz`;
      fs.writeFileSync(path.join(srvDir, gzName), gzData, { mode: 0o600 });
      const gzBk = { ...bk, id: 22, archiveFormat: 'gz', storagePath: `local:${gzName}`, sizeBytes: gzData.length, checksum: gzSha };
      const gzInfo = inspectControlPlaneBackupOnDisk(gzBk, root, { computeChecksum: true });
      assert.equal(gzInfo.restorable, false);
      assert.match(gzInfo.restoreBlockReason || '', /Single-file/i);
    });
  });

  it('detects ephemeral Cloud Run runtime when BACKUP_STORAGE_DIR is unset', () => {
    withTempDir((root) => {
      const eph = checkBackupStorageHealth(root, false, { K_SERVICE: 'tm-prod-service' });
      assert.equal(eph.writable, true);
      assert.equal(eph.ephemeralRuntime, true);
      assert.match(eph.error || '', /BACKUP_STORAGE_DIR/);

      const persistent = checkBackupStorageHealth(root, true, { K_SERVICE: 'tm-prod-service' });
      assert.equal(persistent.writable, true);
      assert.equal(persistent.ephemeralRuntime, false);
      assert.equal(persistent.error, undefined);
    });
  });

  it('verifies backup SHA-256 asynchronously without blocking', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-bk-async-'));
    try {
      const srvDir = path.join(root, 'srv-6');
      fs.mkdirSync(srvDir, { recursive: true, mode: 0o700 });
      const data = crypto.randomBytes(128 * 1024);
      const sha = crypto.createHash('sha256').update(data).digest('hex');
      const fname = `backup-18-${sha.slice(0, 12)}.7z`;
      fs.writeFileSync(path.join(srvDir, fname), data, { mode: 0o600 });

      const okInfo = await inspectControlPlaneBackupOnDiskAsync(
        {
          id: 18,
          serverId: 6,
          name: 'Async Test',
          sizeBytes: data.length,
          checksum: sha,
          storagePath: `local:${fname}`,
          archiveFormat: '7z',
          sourceType: 'import',
          status: 'verified',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(okInfo.state, 'available');
      assert.equal(okInfo.checksumMatches, true);
      assert.equal(okInfo.actualChecksum, sha);
      assert.equal(okInfo.restorable, true);

      const badInfo = await inspectControlPlaneBackupOnDiskAsync(
        {
          id: 18,
          serverId: 6,
          name: 'Async Test',
          sizeBytes: data.length,
          checksum: 'f'.repeat(64),
          storagePath: `local:${fname}`,
          archiveFormat: '7z',
          sourceType: 'import',
          status: 'verified',
        },
        root,
        { computeChecksum: true }
      );
      assert.equal(badInfo.state, 'checksum_mismatch');
      assert.equal(badInfo.checksumMatches, false);
      assert.equal(badInfo.restorable, false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
