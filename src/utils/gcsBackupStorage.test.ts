import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildGcsStoragePath,
  classifyBackupStoragePath,
  evaluateBackupRestoreEligibility,
  inspectGcsBackupObject,
} from './backupStorage.ts';
import {
  buildGcsObjectKey,
  getGcsStorageConfig,
  normalizeGcsPrefix,
} from '../server/gcsStorage.ts';

describe('Google Cloud Storage backup path & integrity rules', () => {
  it('classifies gcs: paths strictly per server and blocks traversal or cross-server references', () => {
    const validPath = buildGcsStoragePath(6, 'backup-18-69aff8e860fe.7z');
    assert.equal(validPath, 'gcs:srv-6/backup-18-69aff8e860fe.7z');

    const cls = classifyBackupStoragePath(6, validPath);
    assert.equal(cls.location, 'gcs');
    assert.equal(cls.filename, 'backup-18-69aff8e860fe.7z');
    assert.equal(cls.relativeKey, 'srv-6/backup-18-69aff8e860fe.7z');

    // Cross-server access rejected
    assert.equal(classifyBackupStoragePath(7, validPath).location, 'invalid');
    // Traversal / backslash / arbitrary path rejected
    assert.equal(classifyBackupStoragePath(6, 'gcs:srv-6/../srv-7/backup-18-69aff8e860fe.7z').location, 'invalid');
    assert.equal(classifyBackupStoragePath(6, 'gcs:srv-6\\backup-18-69aff8e860fe.7z').location, 'invalid');
    assert.equal(classifyBackupStoragePath(6, 'gcs:arbitrary/file.7z').location, 'invalid');
  });

  it('validates GCS config env vars cleanly without leaking secrets', () => {
    const unconfigured = getGcsStorageConfig({});
    assert.equal(unconfigured.configured, false);
    assert.equal(unconfigured.mode, 'auto');

    const forcedNoBucket = getGcsStorageConfig({ BACKUP_STORAGE_BACKEND: 'gcs' });
    assert.equal(forcedNoBucket.configured, false);
    assert.match(forcedNoBucket.configError || '', /GCS_BACKUP_BUCKET/);

    const badBucket = getGcsStorageConfig({ GCS_BACKUP_BUCKET: 'BAD..BUCKET!' });
    assert.equal(badBucket.configured, true);
    assert.match(badBucket.configError || '', /invalid/i);

    const ok = getGcsStorageConfig({
      GCS_BACKUP_BUCKET: 'tm-hosting-backups-prod',
      GCS_BACKUP_PREFIX: '/prod/backups/',
    });
    assert.equal(ok.configured, true);
    assert.equal(ok.configError, undefined);
    assert.equal(ok.prefix, 'prod/backups');
    assert.equal(buildGcsObjectKey('srv-6/backup-18-69aff8e860fe.7z', ok), 'prod/backups/srv-6/backup-18-69aff8e860fe.7z');
    assert.equal(normalizeGcsPrefix('../evil'), 'tm-hosting/backups');

    const forcedLocal = getGcsStorageConfig({
      BACKUP_STORAGE_BACKEND: 'local',
      GCS_BACKUP_BUCKET: 'tm-hosting-backups-prod',
    });
    assert.equal(forcedLocal.configured, false);
    assert.equal(forcedLocal.mode, 'local');
  });

  it('evaluates GCS object availability, exact size, SHA-256, and restore eligibility', () => {
    const sha = '69aff8e860fe2e7a01f090bad6e702b90180f8b527b62df820daf0ffc01c479b';
    const bk7z = {
      id: 18,
      serverId: 6,
      name: 'New Folder',
      sizeBytes: 384529956,
      checksum: sha,
      storagePath: 'gcs:srv-6/backup-18-69aff8e860fe.7z',
      archiveFormat: '7z',
      sourceType: 'import',
      status: 'verified',
    };

    const ok7z = inspectGcsBackupObject(
      bk7z,
      { exists: true, sizeBytes: 384529956, sha256: sha },
      { gcsConfigured: true, verifiedStreamSha256: sha }
    );
    assert.equal(ok7z.location, 'gcs');
    assert.equal(ok7z.state, 'available');
    assert.equal(ok7z.restorable, true);
    assert.equal(ok7z.requiresConversion, true);
    assert.equal(ok7z.deliveryMode, 'control_plane_convert_stream');
    assert.equal(ok7z.checksumMatches, true);

    const elig = evaluateBackupRestoreEligibility({
      backup: bk7z,
      storageInfo: ok7z,
      nodeAssigned: true,
      nodeStatus: 'online',
      agentVersion: '1.1.6',
      serverStatus: 'offline',
      archiveValidationError: null,
    });
    assert.equal(elig.eligible, true);
    assert.equal(elig.checks.find((c) => c.key === 'archive_storage')?.detail.includes('Google Cloud Storage'), true);

    // Native tar.gz streams directly without conversion
    const bkGz = {
      ...bk7z,
      id: 19,
      storagePath: 'gcs:srv-6/backup-19-69aff8e860fe.tar.gz',
      archiveFormat: 'tar.gz',
    };
    const okGz = inspectGcsBackupObject(bkGz, { exists: true, sizeBytes: 384529956, sha256: sha });
    assert.equal(okGz.requiresConversion, false);
    assert.equal(okGz.deliveryMode, 'control_plane_stream');

    // Size mismatch blocked
    const badSize = inspectGcsBackupObject(bk7z, { exists: true, sizeBytes: 100, sha256: sha });
    assert.equal(badSize.state, 'size_mismatch');
    assert.equal(badSize.restorable, false);

    // Checksum mismatch blocked
    const badSha = inspectGcsBackupObject(bk7z, { exists: true, sizeBytes: 384529956, sha256: '0'.repeat(64) });
    assert.equal(badSha.state, 'checksum_mismatch');
    assert.equal(badSha.restorable, false);

    // Missing object blocked
    const missing = inspectGcsBackupObject(bk7z, { exists: false });
    assert.equal(missing.state, 'missing');
    assert.equal(missing.restorable, false);

    // GCS error reported honestly
    const errStat = inspectGcsBackupObject(bk7z, { exists: false, error: 'HTTP 403 Access denied' }, { gcsConfigured: false });
    assert.equal(errStat.state, 'missing');
    assert.equal(errStat.restorable, false);
    assert.match(errStat.restoreBlockReason || '', /403/);
  });
});
