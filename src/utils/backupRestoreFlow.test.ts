import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import SevenZip from '7z-wasm';
import { convertBackupForExport, sha256File, validateArchiveFile } from '../server/archiveEngine.ts';
import {
  evaluateBackupRestoreEligibility,
  inspectControlPlaneBackupOnDisk,
  persistBackupFileAtomically,
} from './backupStorage.ts';
import { executeOperation } from '../../tm-node-agent/agent.mjs';

async function createSample7zArchive(outFile: string, files: Record<string, string>): Promise<void> {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-7z-src-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(workDir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    let exitCode = 0;
    const sz = await SevenZip({
      print: () => {},
      printErr: () => {},
      quit: (c: number) => {
        exitCode = c;
      },
    });
    const srcMount = `/tm_mk_src_${crypto.randomBytes(3).toString('hex')}`;
    const dstMount = `/tm_mk_dst_${crypto.randomBytes(3).toString('hex')}`;
    sz.FS.mkdir(srcMount);
    sz.FS.mkdir(dstMount);
    sz.FS.mount(sz.NODEFS, { root: workDir }, srcMount);
    sz.FS.mount(sz.NODEFS, { root: path.dirname(outFile) }, dstMount);
    try {
      const ret = sz.callMain(['a', '-t7z', '-y', `${dstMount}/${path.basename(outFile)}`, `${srcMount}/*`]);
      if (typeof ret === 'number') exitCode = ret;
    } finally {
      try {
        sz.FS.unmount(srcMount);
        sz.FS.unmount(dstMount);
        sz.FS.rmdir(srcMount);
        sz.FS.rmdir(dstMount);
      } catch {
        // Ignore
      }
    }
    assert.equal(exitCode, 0, '7z-wasm failed to build test archive');
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

describe('End-to-end 7Z Backup Restore Workflow', () => {
  it('completes Import -> Verify -> Inspect -> Eligibility -> Convert 7Z->TAR.GZ -> Agent Restore (with Pre-Restore Snapshot) -> Final Verification', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-e2e-7z-restore-'));
    try {
      const storageRoot = path.join(tmpRoot, 'cp-backups');
      const vpsServersRoot = path.join(tmpRoot, 'vps-servers');
      const srvVol = path.join(vpsServersRoot, 'tm-srv-6');
      fs.mkdirSync(path.join(srvVol, 'world'), { recursive: true });
      fs.writeFileSync(path.join(srvVol, 'server.properties'), 'motd=BeforeRestore\n');

      // 1. Build real .7z archive with Minecraft world, plugin, config, and server.jar
      const staging7z = path.join(tmpRoot, 'New Folder.7z');
      await createSample7zArchive(staging7z, {
        'server.properties': 'motd=RestoredFrom7ZArchive\nserver-port=25565\n',
        'world/level.dat': 'LEVEL_DAT_7Z_OK',
        'plugins/Essentials.jar': 'PK\x03\x04MOCKPLUGIN',
        'config/paper-global.yml': 'proxies:\n  velocity:\n    enabled: false\n',
      });

      const rawSize = fs.lstatSync(staging7z).size;
      const rawSha = await sha256File(staging7z);

      // 2. Validate & Inspect real .7z archive (verifies entries, bomb guard, symlinks, CRC)
      const val = await validateArchiveFile(staging7z, { originalFilename: 'New Folder.7z' });
      assert.equal(val.valid, true, val.error);
      assert.equal(val.format, '7z');
      assert.ok(val.entryCount >= 4);
      assert.deepEqual(val.minecraftContents.worlds, ['world']);
      assert.equal(val.minecraftContents.hasPlugins, true);
      assert.equal(val.minecraftContents.hasConfigs, true);

      // 3. Persist atomically into BACKUP_STORAGE_DIR (mode 0600 + fsync + SHA-256)
      const storedFilename = `backup-30-${rawSha.slice(0, 12)}.7z`;
      const storedPath = path.join(storageRoot, 'srv-6', storedFilename);
      const persisted = persistBackupFileAtomically(staging7z, storedPath, rawSize, rawSha);
      assert.equal(persisted.sizeBytes, rawSize);
      assert.equal(persisted.checksum, rawSha);

      // 4. Check Restore Eligibility (blocked on v1.1.5, eligible on v1.1.6+)
      const bk = {
        id: 30,
        serverId: 6,
        name: 'New Folder',
        sizeBytes: rawSize,
        checksum: rawSha,
        storagePath: `local:${storedFilename}`,
        archiveFormat: '7z',
        sourceType: 'import',
        status: 'verified',
      };
      const storageInfo = inspectControlPlaneBackupOnDisk(bk, storageRoot, { computeChecksum: true });
      assert.equal(storageInfo.state, 'available');
      assert.equal(storageInfo.restorable, true);
      assert.equal(storageInfo.requiresConversion, true);

      const blockedOldAgent = evaluateBackupRestoreEligibility({
        backup: bk,
        storageInfo,
        nodeAssigned: true,
        nodeStatus: 'online',
        agentVersion: '1.1.5',
        serverStatus: 'offline',
        archiveValidationError: null,
      });
      assert.equal(blockedOldAgent.eligible, false);

      const eligible = evaluateBackupRestoreEligibility({
        backup: bk,
        storageInfo,
        nodeAssigned: true,
        nodeStatus: 'online',
        agentVersion: '1.1.6',
        serverStatus: 'offline',
        archiveValidationError: null,
      });
      assert.equal(eligible.eligible, true);

      // 5. Fast single-pass safety check + convert 7Z -> TAR.GZ (matching /api/agent/operations/:id/restore-archive)
      const fastVal = await validateArchiveFile(storedPath, {
        originalFilename: 'New Folder.7z',
        skipIntegrityTest: true,
      });
      assert.equal(fastVal.valid, true, fastVal.error);
      assert.equal(fastVal.format, '7z');

      const converted = await convertBackupForExport(storedPath, '7z', 'tar.gz', 'New Folder.7z', {
        skipValidation: true,
      });
      // Early cleanup must already have removed uncompressed content/ before streaming export.tar.gz
      assert.equal(fs.existsSync(path.join(path.dirname(converted.outputPath), 'content')), false);
      try {
        const tarGzBuf = fs.readFileSync(converted.outputPath);
        const tarGzSha = await sha256File(converted.outputPath);

        const restoreRes = await executeOperation(
          {
            operationType: 'backup.restore',
            serverId: 6,
            payload: {
              serverId: 6,
              backupId: 30,
              archiveSource: 'control_plane',
              downloadPath: '/api/agent/operations/101/restore-archive',
              archiveFormat: 'tar.gz',
              sourceArchiveFormat: '7z',
              expectedSizeBytes: rawSize,
              expectedChecksum: rawSha,
              createPreRestoreBackup: true,
              preRestoreBackupId: 999,
            },
          },
          {
            serversRoot: vpsServersRoot,
            skipOwnership: true,
            panelUrl: 'https://panel.tmhosting.test',
            authHeaders: { Authorization: 'Bearer tm_node_e2e_token' },
            fetchImpl: async () =>
              new Response(tarGzBuf, {
                status: 200,
                headers: {
                  'content-type': 'application/gzip',
                  'x-tm-archive-format': 'tar.gz',
                  'x-tm-archive-size': String(tarGzBuf.length),
                  'x-tm-archive-sha256': tarGzSha,
                  'x-tm-converted-from': '7z',
                },
              }),
          }
        );

        // 6. Final verification: pre-restore snapshot saved, files restored, temp download deleted
        assert.equal(restoreRes.status, 'completed', restoreRes.resultMessage);
        assert.equal(restoreRes.meta?.preRestoreBackupId, 999);
        assert.ok((restoreRes.meta?.restoredFiles ?? 0) >= 4);
        assert.equal(
          fs.readFileSync(path.join(srvVol, 'server.properties'), 'utf8'),
          'motd=RestoredFrom7ZArchive\nserver-port=25565\n'
        );
        assert.equal(fs.readFileSync(path.join(srvVol, 'world', 'level.dat'), 'utf8'), 'LEVEL_DAT_7Z_OK');
        assert.equal(fs.existsSync(path.join(srvVol, 'plugins', 'Essentials.jar')), true);
        const bkEntries = fs.readdirSync(path.join(srvVol, '.tm-backups'));
        assert.equal(bkEntries.some((f) => f.includes('999')), true);
        assert.equal(bkEntries.some((f) => f.startsWith('.restore-dl-')), false);
      } finally {
        converted.cleanup();
      }
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('rejects corrupted 7Z archives safely before restore', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-bad-7z-'));
    try {
      const bad7z = path.join(tmpRoot, 'corrupt.7z');
      fs.writeFileSync(bad7z, Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04, 0xff, 0xff]));
      const val = await validateArchiveFile(bad7z, { originalFilename: 'corrupt.7z' });
      assert.equal(val.valid, false);
      assert.equal(val.errorCode, 'CORRUPT_ARCHIVE');
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
