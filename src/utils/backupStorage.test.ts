import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  classifyBackupStoragePath,
  getBackupStorageRoot,
  inspectControlPlaneBackupOnDisk,
  persistBackupFileAtomically,
  resolveSafeControlPlaneBackupFile,
  scanServerBackupDirectory,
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
      assert.equal(avail7z.restorable, false);
      assert.match(avail7z.restoreBlockReason || '', /Convert to ZIP or TAR\.GZ/);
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
});
