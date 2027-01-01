// Pure backup storage path classification, verification, restore readiness, and reconciliation helpers.
// Decoupled from Express/Drizzle so every security & integrity rule can be unit-tested via node:test.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type BackupStorageLocation =
  | 'gcs'
  | 'control_plane'
  | 'vps_volume'
  | 'vps_agent_store'
  | 'empty'
  | 'invalid';

export type BackupStorageState =
  | 'available'
  | 'remote_unverified'
  | 'missing'
  | 'symlink_blocked'
  | 'size_mismatch'
  | 'checksum_mismatch'
  | 'invalid_path';

export type BackupDeliveryMode =
  | 'vps_local'
  | 'control_plane_stream'
  | 'control_plane_convert_stream'
  | 'none';

export interface BackupStorageInfo {
  location: BackupStorageLocation;
  state: BackupStorageState;
  fileExists: boolean | null; // null = stored on remote VPS, cannot stat directly from control plane
  isSymlink?: boolean;
  actualSizeBytes?: number | null;
  actualChecksum?: string | null;
  sizeMatches?: boolean | null;
  checksumMatches?: boolean | null;
  restorable: boolean;
  formatRestorable?: boolean;
  deliveryMode?: BackupDeliveryMode;
  requiresConversion?: boolean;
  conversionTargetFormat?: 'tar.gz' | null;
  minAgentVersion?: string | null;
  restoreBlockReason?: string;
  recoveryHint?: string;
}

const LOCAL_BACKUP_FILE_RE =
  /^backup-\d+-[a-f0-9]+\.(zip|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst|7z|rar)$/;
const GCS_RELATIVE_BACKUP_RE =
  /^srv-(\d+)\/(backup-\d+-[a-f0-9]+\.(zip|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst|7z|rar))$/;
const AGENT_STORE_FILE_RE =
  /^backup-[a-zA-Z0-9._-]+\.(zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst)$/;
const VPS_VOLUME_BACKUP_RE =
  /^\.tm-backups\/backup-[a-zA-Z0-9._-]+\.(zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst)$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const RESTORE_DOWNLOAD_PATH_RE = /^\/api\/agent\/operations\/\d+\/restore-archive$/;

export const AGENT_RESTORABLE_FORMATS = new Set(['zip', 'tar', 'tar.gz', 'tgz', 'tar.zst']);
export const CONTROL_PLANE_CONVERTIBLE_FORMATS = new Set(['7z', 'rar', 'tar.bz2', 'tbz2', 'tbz', 'tar.xz', 'txz']);
export const MIN_AGENT_VERSION_FOR_CP_RESTORE = '1.1.6';

export function getBackupStorageRoot(
  envDir: string | undefined = process.env['BACKUP_STORAGE_DIR'],
  cwd: string = process.cwd()
): string {
  const configured = String(envDir || '').trim();
  if (configured) {
    return path.resolve(configured);
  }
  return path.resolve(cwd, 'data', 'backups');
}

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_RE.test(value.trim());
}

export function buildGcsStoragePath(serverId: number, filename: string): string | null {
  if (!Number.isInteger(serverId) || serverId <= 0) return null;
  if (!LOCAL_BACKUP_FILE_RE.test(filename)) return null;
  return `gcs:srv-${serverId}/${filename}`;
}

export function classifyBackupStoragePath(
  serverId: number,
  storagePath: string | null | undefined
): { location: BackupStorageLocation; filename?: string; relativeKey?: string; normalizedPath?: string } {
  const raw = String(storagePath || '').trim();
  if (!raw) return { location: 'empty' };
  if (!Number.isInteger(serverId) || serverId <= 0) return { location: 'invalid' };
  if (raw.includes('\0') || raw.includes('\\') || raw.includes('..')) return { location: 'invalid' };

  if (raw.startsWith('gcs:')) {
    const rel = raw.slice('gcs:'.length);
    const match = rel.match(GCS_RELATIVE_BACKUP_RE);
    if (!match || Number(match[1]) !== serverId) return { location: 'invalid' };
    return { location: 'gcs', filename: match[2], relativeKey: rel, normalizedPath: raw };
  }

  if (raw.startsWith('local:')) {
    const filename = raw.slice('local:'.length);
    if (!LOCAL_BACKUP_FILE_RE.test(filename)) return { location: 'invalid' };
    return { location: 'control_plane', filename, normalizedPath: raw };
  }

  const agentStorePrefix = `agent-store:tm-srv-${serverId}/`;
  if (raw.startsWith(agentStorePrefix)) {
    const filename = raw.slice(agentStorePrefix.length);
    if (!AGENT_STORE_FILE_RE.test(filename)) return { location: 'invalid' };
    return { location: 'vps_agent_store', filename, normalizedPath: raw };
  }

  if (VPS_VOLUME_BACKUP_RE.test(raw)) {
    const filename = raw.slice('.tm-backups/'.length);
    return { location: 'vps_volume', filename, normalizedPath: raw };
  }

  return { location: 'invalid' };
}

export function resolveSafeControlPlaneBackupFile(
  serverId: number,
  storagePath: string | null | undefined,
  storageRoot: string = getBackupStorageRoot()
): string | null {
  if (!Number.isInteger(serverId) || serverId <= 0) return null;
  const cls = classifyBackupStoragePath(serverId, storagePath);
  if (cls.location !== 'control_plane' || !cls.filename) return null;
  const root = path.resolve(storageRoot);
  const serverDir = path.resolve(root, `srv-${serverId}`);
  if (!serverDir.startsWith(root + path.sep)) return null;
  const full = path.resolve(serverDir, cls.filename);
  if (!full.startsWith(serverDir + path.sep)) return null;
  return full;
}

export function isFormatRestorableOnAgent(
  archiveFormat: string | null | undefined,
  storagePath?: string | null
): boolean {
  const fmt = String(archiveFormat || '').trim().toLowerCase();
  if (AGENT_RESTORABLE_FORMATS.has(fmt)) return true;
  const lowerPath = String(storagePath || '').trim().toLowerCase();
  return (
    lowerPath.endsWith('.zip') ||
    lowerPath.endsWith('.tar') ||
    lowerPath.endsWith('.tar.gz') ||
    lowerPath.endsWith('.tgz') ||
    lowerPath.endsWith('.tar.zst')
  );
}

export function isFormatConvertibleForRestore(
  archiveFormat: string | null | undefined,
  storagePath?: string | null
): boolean {
  const fmt = String(archiveFormat || '').trim().toLowerCase();
  if (CONTROL_PLANE_CONVERTIBLE_FORMATS.has(fmt)) return true;
  const lowerPath = String(storagePath || '').trim().toLowerCase();
  return (
    lowerPath.endsWith('.7z') ||
    lowerPath.endsWith('.rar') ||
    lowerPath.endsWith('.tar.bz2') ||
    lowerPath.endsWith('.tbz2') ||
    lowerPath.endsWith('.tbz') ||
    lowerPath.endsWith('.tar.xz') ||
    lowerPath.endsWith('.txz')
  );
}

export function isValidRestoreDownloadPath(downloadPath: unknown): downloadPath is string {
  return typeof downloadPath === 'string' && RESTORE_DOWNLOAD_PATH_RE.test(downloadPath.trim());
}

export function compareSemverVersions(a: string | null | undefined, b: string | null | undefined): number {
  const parse = (raw: string | null | undefined) => {
    const clean = String(raw || '').trim().replace(/^v/i, '');
    const m = clean.match(/^(\d+)\.(\d+)\.(\d+)/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3])] as const;
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa && !pb) return 0;
  if (!pa) return -1;
  if (!pb) return 1;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

export interface BackupRecordLike {
  id: number;
  serverId: number;
  name: string;
  sizeBytes: number;
  checksum?: string | null;
  storagePath?: string | null;
  archiveFormat?: string | null;
  sourceType?: string | null;
  status?: string | null;
}

export function inspectControlPlaneBackupOnDisk(
  bk: BackupRecordLike,
  storageRoot: string = getBackupStorageRoot(),
  opts?: { computeChecksum?: boolean }
): BackupStorageInfo {
  const cls = classifyBackupStoragePath(bk.serverId, bk.storagePath);

  if (cls.location === 'gcs') {
    return {
      location: 'gcs',
      state: 'remote_unverified',
      fileExists: null,
      restorable: false,
      restoreBlockReason: 'GCS backup status has not been checked against object storage yet.',
      recoveryHint: 'Refresh backup storage status or ensure GCS_BACKUP_BUCKET is configured and accessible.',
    };
  }

  if (cls.location === 'vps_volume' || cls.location === 'vps_agent_store') {
    const canRestoreFormat = isFormatRestorableOnAgent(bk.archiveFormat, bk.storagePath);
    if (!canRestoreFormat) {
      return {
        location: cls.location,
        state: 'remote_unverified',
        fileExists: null,
        restorable: false,
        formatRestorable: false,
        deliveryMode: 'none',
        requiresConversion: false,
        conversionTargetFormat: null,
        restoreBlockReason: `Archive format "${bk.archiveFormat || 'unknown'}" cannot be restored directly on the VPS node. Convert or recreate it as ZIP, TAR, TAR.GZ, or TAR.ZST first.`,
      };
    }
    return {
      location: cls.location,
      state: 'remote_unverified',
      fileExists: null,
      restorable: true,
      formatRestorable: true,
      deliveryMode: 'vps_local',
      requiresConversion: false,
      conversionTargetFormat: null,
      recoveryHint:
        'Stored on the remote VPS node. The TM Node Agent verifies existence, exact size, and SHA-256 before modifying server files.',
    };
  }

  if (cls.location === 'empty') {
    return {
      location: 'empty',
      state: 'missing',
      fileExists: false,
      restorable: false,
      restoreBlockReason:
        bk.status === 'pending' || bk.status === 'in_progress' || bk.status === 'queued'
          ? 'Backup creation has not completed yet.'
          : 'No archive storage path is recorded for this backup.',
      recoveryHint:
        bk.sourceType === 'agent'
          ? 'If the archive already exists on the VPS (for example under /var/lib/tm-hosting/servers/tm-srv-<id>/.tm-backups/), verify it and run storage reconciliation before restoring.'
          : 'Re-import the backup archive or run storage reconciliation if the file exists in BACKUP_STORAGE_DIR.',
    };
  }

  if (cls.location === 'invalid') {
    return {
      location: 'invalid',
      state: 'invalid_path',
      fileExists: false,
      restorable: false,
      restoreBlockReason: `Backup storage path "${String(bk.storagePath || '')}" is invalid or disallowed.`,
      recoveryHint: 'Run backup storage reconciliation or re-import this backup archive.',
    };
  }

  const filePath = resolveSafeControlPlaneBackupFile(bk.serverId, bk.storagePath, storageRoot);
  if (!filePath) {
    return {
      location: 'control_plane',
      state: 'invalid_path',
      fileExists: false,
      restorable: false,
      restoreBlockReason: 'Backup path failed directory confinement check.',
    };
  }

  let st: fs.Stats;
  try {
    st = fs.lstatSync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      return {
        location: 'control_plane',
        state: 'missing',
        fileExists: false,
        restorable: false,
        restoreBlockReason: `Imported archive file "${cls.filename}" is missing from control-plane storage.`,
        recoveryHint:
          'Configure a persistent BACKUP_STORAGE_DIR volume (or S3 off-node storage) so imported backups survive container restarts, then re-import or restore the missing file. Existing database records are preserved.',
      };
    }
    return {
      location: 'control_plane',
      state: 'missing',
      fileExists: false,
      restorable: false,
      restoreBlockReason: `Unable to access archive "${cls.filename}" in control-plane storage (${code || 'IO error'}).`,
    };
  }

  if (st.isSymbolicLink() || !st.isFile()) {
    return {
      location: 'control_plane',
      state: 'symlink_blocked',
      fileExists: false,
      isSymlink: st.isSymbolicLink(),
      restorable: false,
      restoreBlockReason: 'Refusing to read symlink or non-regular file in backup storage.',
    };
  }

  const expectedSize = Number(bk.sizeBytes || 0);
  const sizeMatches = expectedSize > 0 ? st.size === expectedSize : true;
  if (!sizeMatches) {
    return {
      location: 'control_plane',
      state: 'size_mismatch',
      fileExists: true,
      actualSizeBytes: st.size,
      sizeMatches: false,
      restorable: false,
      restoreBlockReason: `Archive size mismatch on disk: expected ${expectedSize} bytes, found ${st.size} bytes.`,
      recoveryHint: 'The stored archive appears truncated or replaced. Re-import a verified copy before restoring.',
    };
  }

  let actualChecksum: string | null = null;
  let checksumMatches: boolean | null = null;
  if (opts?.computeChecksum) {
    actualChecksum = sha256FileSync(filePath);
    if (isValidSha256Hex(bk.checksum)) {
      checksumMatches = actualChecksum.toLowerCase() === bk.checksum!.trim().toLowerCase();
      if (!checksumMatches) {
        return {
          location: 'control_plane',
          state: 'checksum_mismatch',
          fileExists: true,
          actualSizeBytes: st.size,
          actualChecksum,
          sizeMatches: true,
          checksumMatches: false,
          restorable: false,
          restoreBlockReason: `Archive SHA-256 mismatch: expected ${bk.checksum!.slice(0, 12)}..., found ${actualChecksum.slice(0, 12)}....`,
          recoveryHint: 'Integrity verification failed. Do not restore this file; re-import a verified copy.',
        };
      }
    }
  }

  const fmtLabel = String(bk.archiveFormat || '').toUpperCase() || 'ARCHIVE';
  const nativeOnAgent = isFormatRestorableOnAgent(bk.archiveFormat, bk.storagePath);
  const convertibleOnControlPlane = isFormatConvertibleForRestore(bk.archiveFormat, bk.storagePath);

  if (!nativeOnAgent && !convertibleOnControlPlane) {
    return {
      location: 'control_plane',
      state: 'available',
      fileExists: true,
      actualSizeBytes: st.size,
      actualChecksum,
      sizeMatches,
      checksumMatches,
      restorable: false,
      formatRestorable: false,
      deliveryMode: 'none',
      requiresConversion: false,
      conversionTargetFormat: null,
      restoreBlockReason: `Single-file ${fmtLabel} streams cannot be auto-restored into the server root without a destination filename. Download it or upload inside a ZIP/TAR.GZ/7Z archive.`,
      recoveryHint: 'Inspect and original download remain available from control-plane storage.',
    };
  }

  return {
    location: 'control_plane',
    state: 'available',
    fileExists: true,
    actualSizeBytes: st.size,
    actualChecksum,
    sizeMatches,
    checksumMatches,
    restorable: true,
    formatRestorable: true,
    deliveryMode: nativeOnAgent ? 'control_plane_stream' : 'control_plane_convert_stream',
    requiresConversion: !nativeOnAgent,
    conversionTargetFormat: nativeOnAgent ? null : 'tar.gz',
    minAgentVersion: MIN_AGENT_VERSION_FOR_CP_RESTORE,
    recoveryHint: nativeOnAgent
      ? `Stored securely on the control plane (${cls.filename}). TM Node Agent v${MIN_AGENT_VERSION_FOR_CP_RESTORE}+ downloads and verifies SHA-256 before restoring.`
      : `Stored securely on the control plane (${cls.filename}). TM HOSTING automatically converts ${fmtLabel} → TAR.GZ safely on the server before delivering it to TM Node Agent v${MIN_AGENT_VERSION_FOR_CP_RESTORE}+.`,
  };
}

/**
 * Non-blocking async variant of inspectControlPlaneBackupOnDisk.
 * Streams SHA-256 hashing so large archives (366 MB+) never freeze the Express event loop
 * or block TM Node Agent heartbeats / health checks.
 */
export async function inspectControlPlaneBackupOnDiskAsync(
  bk: BackupRecordLike,
  storageRoot: string = getBackupStorageRoot(),
  opts?: { computeChecksum?: boolean }
): Promise<BackupStorageInfo> {
  const baseInfo = inspectControlPlaneBackupOnDisk(bk, storageRoot, { computeChecksum: false });
  if (!opts?.computeChecksum || baseInfo.location !== 'control_plane' || baseInfo.state !== 'available' || !baseInfo.fileExists) {
    return baseInfo;
  }
  const filePath = resolveSafeControlPlaneBackupFile(bk.serverId, bk.storagePath, storageRoot);
  if (!filePath) return baseInfo;

  let actualChecksum: string;
  try {
    actualChecksum = await sha256FileAsync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return {
      location: 'control_plane',
      state: 'missing',
      fileExists: false,
      restorable: false,
      restoreBlockReason: `Failed to read archive "${bk.storagePath}" for integrity verification (${code || 'IO error'}).`,
    };
  }

  let checksumMatches: boolean | null = null;
  if (isValidSha256Hex(bk.checksum)) {
    checksumMatches = actualChecksum.toLowerCase() === bk.checksum!.trim().toLowerCase();
    if (!checksumMatches) {
      return {
        location: 'control_plane',
        state: 'checksum_mismatch',
        fileExists: true,
        actualSizeBytes: baseInfo.actualSizeBytes ?? bk.sizeBytes,
        actualChecksum,
        sizeMatches: true,
        checksumMatches: false,
        restorable: false,
        restoreBlockReason: `Archive SHA-256 mismatch: expected ${bk.checksum!.slice(0, 12)}..., found ${actualChecksum.slice(0, 12)}....`,
        recoveryHint: 'Integrity verification failed. Do not restore this file; re-import a verified copy.',
      };
    }
  }

  return {
    ...baseInfo,
    actualChecksum,
    checksumMatches,
  };
}

export interface GcsObjectStatLike {
  exists: boolean;
  sizeBytes?: number | null;
  sha256?: string | null;
  error?: string | null;
}

/** Evaluates a backup stored in Google Cloud Storage (gcs:srv-<id>/backup-...) from live object metadata and optional streamed SHA-256. */
export function inspectGcsBackupObject(
  bk: BackupRecordLike,
  stat: GcsObjectStatLike,
  opts?: { gcsConfigured?: boolean; verifiedStreamSha256?: string | null }
): BackupStorageInfo {
  const cls = classifyBackupStoragePath(bk.serverId, bk.storagePath);
  if (cls.location !== 'gcs' || !cls.filename) {
    return {
      location: 'invalid',
      state: 'invalid_path',
      fileExists: false,
      restorable: false,
      restoreBlockReason: 'GCS backup storage path is invalid or does not belong to this server.',
    };
  }

  if (stat.error) {
    return {
      location: 'gcs',
      state: 'missing',
      fileExists: null,
      restorable: false,
      restoreBlockReason: `Google Cloud Storage could not verify "${cls.filename}": ${stat.error}`,
      recoveryHint:
        opts?.gcsConfigured === false
          ? 'Configure GCS_BACKUP_BUCKET and IAM access (roles/storage.objectAdmin) on Cloud Run so stored GCS backups can be accessed.'
          : 'Check GCS bucket IAM permissions and network connectivity, then click Verify.',
    };
  }

  if (!stat.exists) {
    return {
      location: 'gcs',
      state: 'missing',
      fileExists: false,
      restorable: false,
      restoreBlockReason: `Object "${cls.filename}" was not found in Google Cloud Storage.`,
      recoveryHint:
        'Verify GCS_BACKUP_BUCKET and GCS_BACKUP_PREFIX match the bucket where this archive was uploaded. Existing database records are preserved.',
    };
  }

  const actualSize = typeof stat.sizeBytes === 'number' && Number.isFinite(stat.sizeBytes) ? stat.sizeBytes : null;
  const expectedSize = Number(bk.sizeBytes || 0);
  const sizeMatches = expectedSize > 0 && actualSize !== null ? actualSize === expectedSize : true;
  if (!sizeMatches) {
    return {
      location: 'gcs',
      state: 'size_mismatch',
      fileExists: true,
      actualSizeBytes: actualSize,
      sizeMatches: false,
      restorable: false,
      restoreBlockReason: `GCS object size mismatch: expected ${expectedSize} bytes, found ${actualSize} bytes.`,
      recoveryHint: 'The stored object appears truncated or modified. Do not restore it; re-import a verified copy.',
    };
  }

  const candidateSha = (opts?.verifiedStreamSha256 || stat.sha256 || '').trim().toLowerCase() || null;
  let checksumMatches: boolean | null = null;
  if (candidateSha && isValidSha256Hex(bk.checksum)) {
    checksumMatches = candidateSha === bk.checksum!.trim().toLowerCase();
    if (!checksumMatches) {
      return {
        location: 'gcs',
        state: 'checksum_mismatch',
        fileExists: true,
        actualSizeBytes: actualSize,
        actualChecksum: candidateSha,
        sizeMatches: true,
        checksumMatches: false,
        restorable: false,
        restoreBlockReason: `GCS object SHA-256 mismatch: expected ${bk.checksum!.slice(0, 12)}..., found ${candidateSha.slice(0, 12)}....`,
        recoveryHint: 'Integrity verification failed. Do not restore this object; re-import a verified copy.',
      };
    }
  }

  const fmtLabel = String(bk.archiveFormat || '').toUpperCase() || 'ARCHIVE';
  const nativeOnAgent = isFormatRestorableOnAgent(bk.archiveFormat, bk.storagePath);
  const convertibleOnControlPlane = isFormatConvertibleForRestore(bk.archiveFormat, bk.storagePath);

  if (!nativeOnAgent && !convertibleOnControlPlane) {
    return {
      location: 'gcs',
      state: 'available',
      fileExists: true,
      actualSizeBytes: actualSize,
      actualChecksum: candidateSha,
      sizeMatches,
      checksumMatches,
      restorable: false,
      formatRestorable: false,
      deliveryMode: 'none',
      requiresConversion: false,
      conversionTargetFormat: null,
      restoreBlockReason: `Single-file ${fmtLabel} streams cannot be auto-restored into the server root without a destination filename. Download it or upload inside a ZIP/TAR.GZ/7Z archive.`,
      recoveryHint: 'Stored durably in Google Cloud Storage; Inspect and Download remain available.',
    };
  }

  return {
    location: 'gcs',
    state: 'available',
    fileExists: true,
    actualSizeBytes: actualSize,
    actualChecksum: candidateSha,
    sizeMatches,
    checksumMatches,
    restorable: true,
    formatRestorable: true,
    deliveryMode: nativeOnAgent ? 'control_plane_stream' : 'control_plane_convert_stream',
    requiresConversion: !nativeOnAgent,
    conversionTargetFormat: nativeOnAgent ? null : 'tar.gz',
    minAgentVersion: MIN_AGENT_VERSION_FOR_CP_RESTORE,
    recoveryHint: nativeOnAgent
      ? `Stored durably in Google Cloud Storage (${cls.filename}). Streamed directly to TM Node Agent v${MIN_AGENT_VERSION_FOR_CP_RESTORE}+ with SHA-256 verification.`
      : `Stored durably in Google Cloud Storage (${cls.filename}). Safely converted from ${fmtLabel} → TAR.GZ before delivery to TM Node Agent v${MIN_AGENT_VERSION_FOR_CP_RESTORE}+.`,
  };
}

export interface RestoreEligibilityCheck {
  key: string;
  label: string;
  passed: boolean;
  warning?: boolean;
  detail: string;
}

export interface RestoreEligibilityResult {
  eligible: boolean;
  deliveryMode: BackupDeliveryMode;
  requiresConversion: boolean;
  conversionTargetFormat: 'tar.gz' | null;
  minAgentVersion: string | null;
  checks: RestoreEligibilityCheck[];
  blockers: string[];
  warnings: string[];
  primaryReason: string | null;
}

export function evaluateBackupRestoreEligibility(input: {
  backup: BackupRecordLike;
  storageInfo: BackupStorageInfo;
  nodeAssigned: boolean;
  nodeStatus?: string | null;
  nodeStatusLabel?: string | null;
  agentVersion?: string | null;
  serverStatus?: string | null;
  activeRestoreOpId?: number | null;
  archiveValidationError?: string | null;
}): RestoreEligibilityResult {
  const {
    backup,
    storageInfo,
    nodeAssigned,
    nodeStatus,
    nodeStatusLabel,
    agentVersion,
    serverStatus,
    activeRestoreOpId,
    archiveValidationError,
  } = input;

  const checks: RestoreEligibilityCheck[] = [];
  const blockers: string[] = [];
  const warnings: string[] = [];

  const addCheck = (key: string, label: string, passed: boolean, detail: string, warning = false) => {
    checks.push({ key, label, passed, detail, ...(warning ? { warning: true } : {}) });
    if (!passed && !warning) blockers.push(detail);
    if (warning) warnings.push(detail);
  };

  // 1. Backup record status
  const statusNorm = String(backup.status || '').toLowerCase();
  const statusOk = statusNorm === 'verified' || statusNorm === 'completed';
  addCheck(
    'record_status',
    'Backup Status',
    statusOk,
    statusOk
      ? `Backup status is ${statusNorm.toUpperCase()}.`
      : `Backup status is "${statusNorm || 'unknown'}". Only verified or completed backups can be restored.`
  );

  // 2. Archive existence & storage safety
  const storageOk = storageInfo.state === 'available' || storageInfo.state === 'remote_unverified';
  addCheck(
    'archive_storage',
    'Archive Storage',
    storageOk,
    storageInfo.state === 'available'
      ? storageInfo.location === 'gcs'
        ? `Verified archive exists in Google Cloud Storage (${storageInfo.actualSizeBytes ?? backup.sizeBytes} bytes).`
        : `Verified archive exists in control-plane storage (${storageInfo.actualSizeBytes ?? backup.sizeBytes} bytes).`
      : storageInfo.state === 'remote_unverified'
        ? 'Archive is tracked on the remote VPS node (agent verifies existence on disk before restore).'
        : storageInfo.restoreBlockReason || 'Backup archive is missing or failed storage safety checks.'
  );

  // 3. Size integrity
  const sizeOk =
    storageInfo.state === 'remote_unverified'
      ? Number(backup.sizeBytes || 0) > 0
      : storageInfo.sizeMatches !== false && Number(storageInfo.actualSizeBytes ?? backup.sizeBytes ?? 0) > 0;
  addCheck(
    'size_integrity',
    'Size Integrity',
    sizeOk,
    sizeOk
      ? storageInfo.state === 'remote_unverified'
        ? `Expected size recorded (${backup.sizeBytes} bytes); agent verifies exact byte count before restore.`
        : `Exact archive size confirmed (${storageInfo.actualSizeBytes ?? backup.sizeBytes} bytes).`
      : storageInfo.restoreBlockReason || 'Archive size is missing or does not match the database record.'
  );

  // 4. SHA-256 integrity
  const hasChecksum = isValidSha256Hex(backup.checksum);
  const checksumOk =
    storageInfo.checksumMatches !== false && (storageInfo.state === 'remote_unverified' ? true : hasChecksum || storageInfo.checksumMatches === null);
  addCheck(
    'checksum_integrity',
    'SHA-256 Checksum',
    checksumOk,
    storageInfo.checksumMatches === true
      ? `SHA-256 verified (${String(backup.checksum).slice(0, 12)}...).`
      : storageInfo.checksumMatches === false
        ? storageInfo.restoreBlockReason || 'SHA-256 checksum mismatch detected.'
        : hasChecksum
          ? `Expected SHA-256 recorded (${String(backup.checksum).slice(0, 12)}...); verified during preflight/restore.`
          : 'No SHA-256 digest recorded yet; click Verify to record one before restoring.',
    !checksumOk ? false : !hasChecksum
  );

  // 5. Archive safety validation (when preflight inspected contents)
  if (archiveValidationError !== undefined) {
    const safeOk = !archiveValidationError;
    addCheck(
      'archive_safety',
      'Archive Entry Safety',
      safeOk,
      safeOk
        ? 'No path traversal, symlinks, or decompression bombs detected.'
        : archiveValidationError || 'Archive failed entry safety verification.'
    );
  }

  // 6. Format compatibility & delivery mode
  const deliveryMode: BackupDeliveryMode = storageInfo.deliveryMode || 'none';
  const requiresConversion = Boolean(storageInfo.requiresConversion);
  const conversionTargetFormat = storageInfo.conversionTargetFormat ?? null;
  const formatOk = storageInfo.restorable && storageInfo.formatRestorable !== false;
  const fmtUpper = String(backup.archiveFormat || 'unknown').toUpperCase();
  addCheck(
    'format_support',
    'Format Compatibility',
    formatOk,
    formatOk
      ? requiresConversion
        ? `${fmtUpper} will be safely converted to ${(conversionTargetFormat || 'tar.gz').toUpperCase()} by the control plane before transfer to TM Node Agent.`
        : deliveryMode === 'control_plane_stream'
          ? `${fmtUpper} is natively supported and will be streamed securely from the control plane to TM Node Agent.`
          : `${fmtUpper} is natively restorable from the VPS node volume.`
      : storageInfo.restoreBlockReason || `Format "${fmtUpper}" cannot be restored automatically.`
  );

  // 7. Node assigned & online
  addCheck(
    'node_assigned',
    'VPS Node Assigned',
    nodeAssigned,
    nodeAssigned
      ? 'Server is assigned to a TM Node Agent VPS.'
      : 'Assign this server to a registered TM Node Agent VPS before restoring.'
  );

  const nodeOnline = nodeAssigned && nodeStatus === 'online';
  if (nodeAssigned) {
    addCheck(
      'node_online',
      'VPS Node Online',
      nodeOnline,
      nodeOnline
        ? `Assigned VPS node is online (Agent v${agentVersion || 'unknown'}).`
        : `Assigned VPS node is currently ${nodeStatusLabel || nodeStatus || 'offline'}. Start TM Node Agent to restore.`
    );
  }

  // 8. Agent version compatibility for control-plane archive streaming
  const minAgentVersion =
    deliveryMode === 'control_plane_stream' || deliveryMode === 'control_plane_convert_stream'
      ? storageInfo.minAgentVersion || MIN_AGENT_VERSION_FOR_CP_RESTORE
      : null;
  if (minAgentVersion && nodeAssigned) {
    const versionOk = compareSemverVersions(agentVersion, minAgentVersion) >= 0;
    addCheck(
      'agent_version',
      'Agent Restore Support',
      versionOk,
      versionOk
        ? `TM Node Agent v${agentVersion} supports direct control-plane archive restore.`
        : `Direct restore of control-plane archives requires TM Node Agent v${minAgentVersion}+ (this VPS reports v${agentVersion || 'unknown'}). Upgrade TM Node Agent using the installer, or Export → Convert to TAR.GZ and place it in the server's .tm-backups/ folder.`
    );
  }

  // 9. Server running warning (non-blocking — user explicitly warned and asked to confirm)
  const isRunning = String(serverStatus || '').toLowerCase() === 'running';
  if (isRunning) {
    addCheck(
      'server_state',
      'Server Power State',
      true,
      'Server is currently running. Stop the Minecraft server before restoring to prevent world corruption.',
      true
    );
  } else {
    addCheck(
      'server_state',
      'Server Power State',
      true,
      `Server status is "${serverStatus || 'offline'}". Safe to restore.`
    );
  }

  // 10. Duplicate active restore guard
  const noActiveRestore = !activeRestoreOpId;
  addCheck(
    'active_restore',
    'No Active Restore',
    noActiveRestore,
    noActiveRestore
      ? 'No conflicting restore operation is currently queued or running.'
      : `Restore operation #${activeRestoreOpId} is already in progress for this server. Wait for it to finish.`
  );

  return {
    eligible: blockers.length === 0,
    deliveryMode,
    requiresConversion,
    conversionTargetFormat,
    minAgentVersion,
    checks,
    blockers,
    warnings,
    primaryReason: blockers[0] || null,
  };
}

export function sha256FileSync(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let bytesRead = 0;
    while ((bytesRead = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      hash.update(bytesRead === buf.length ? buf : buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

export async function sha256FileAsync(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const rs = fs.createReadStream(filePath);
    rs.on('data', (chunk) => hash.update(chunk));
    rs.on('error', reject);
    rs.on('end', () => resolve(hash.digest('hex')));
  });
}

/**
 * Atomically moves or copies srcPath -> destPath (handling EXDEV across filesystems),
 * enforces mode 0600, fsyncs the file and parent dir, and verifies exact size + SHA-256 on disk.
 * Never removes an existing destPath unless the new temp file has been fully written & fsynced.
 */
export function persistBackupFileAtomically(
  srcPath: string,
  destPath: string,
  expectedSizeBytes: number,
  expectedChecksum: string
): { sizeBytes: number; checksum: string } {
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(dir, `.${path.basename(destPath)}.tmp.${process.pid}.${Date.now()}`);

  try {
    try {
      fs.renameSync(srcPath, tmpPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EXDEV') throw err;
      fs.copyFileSync(srcPath, tmpPath);
    }

    fs.chmodSync(tmpPath, 0o600);
    const fd = fs.openSync(tmpPath, 'r+');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }

    const st = fs.lstatSync(tmpPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size !== expectedSizeBytes) {
      throw new Error(
        `Stored backup verification failed: expected ${expectedSizeBytes} bytes, found ${st.size} bytes.`
      );
    }

    const actualChecksum = sha256FileSync(tmpPath);
    if (actualChecksum.toLowerCase() !== expectedChecksum.toLowerCase()) {
      throw new Error('Stored backup SHA-256 checksum verification failed after write.');
    }

    fs.renameSync(tmpPath, destPath);
    try {
      const dirFd = fs.openSync(dir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // Directory fsync may return EINVAL on some virtual filesystems; file itself was already fsynced.
    }

    return { sizeBytes: st.size, checksum: actualChecksum };
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp file only
    }
    throw err;
  }
}

export interface OrphanBackupFile {
  filename: string;
  sizeBytes: number;
  checksum: string;
  storagePath: string;
}

export function scanServerBackupDirectory(
  serverId: number,
  storageRoot: string = getBackupStorageRoot(),
  referencedStoragePaths: Set<string> = new Set()
): { exists: boolean; serverDir: string; files: OrphanBackupFile[]; unlinkedFiles: OrphanBackupFile[] } {
  const root = path.resolve(storageRoot);
  const serverDir = path.resolve(root, `srv-${serverId}`);
  if (!serverDir.startsWith(root + path.sep) || !fs.existsSync(serverDir)) {
    return { exists: false, serverDir, files: [], unlinkedFiles: [] };
  }

  const files: OrphanBackupFile[] = [];
  for (const name of fs.readdirSync(serverDir)) {
    if (!LOCAL_BACKUP_FILE_RE.test(name)) continue;
    const full = path.resolve(serverDir, name);
    if (!full.startsWith(serverDir + path.sep)) continue;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile()) continue;
    const checksum = sha256FileSync(full);
    files.push({
      filename: name,
      sizeBytes: st.size,
      checksum,
      storagePath: `local:${name}`,
    });
  }
  const unlinkedFiles = files.filter((f) => !referencedStoragePaths.has(f.storagePath));
  return { exists: true, serverDir, files, unlinkedFiles };
}

export interface BackupStorageHealth {
  backend?: 'gcs' | 'local';
  persistentStorageConfigured: boolean;
  gcsConfigured?: boolean;
  gcsConnected?: boolean;
  gcsBucket?: string;
  gcsPrefix?: string;
  gcsError?: string;
  gcsCheckedAt?: string;
  ephemeralRuntime?: boolean;
  writable: boolean;
  freeBytes: number | null;
  error?: string;
}

export function isEphemeralCloudRuntime(env: Record<string, string | undefined> = process.env): boolean {
  return Boolean((env['K_SERVICE'] || '').trim() || (env['CLOUD_RUN_JOB'] || '').trim());
}

export function checkBackupStorageHealth(
  storageRoot: string = getBackupStorageRoot(),
  isCustomConfigured: boolean = Boolean((process.env['BACKUP_STORAGE_DIR'] || '').trim()),
  env: Record<string, string | undefined> = process.env
): BackupStorageHealth {
  const root = path.resolve(storageRoot);
  const ephemeralRuntime = isEphemeralCloudRuntime(env) && !isCustomConfigured;
  try {
    if (fs.existsSync(root)) {
      const st = fs.lstatSync(root);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return {
          persistentStorageConfigured: isCustomConfigured,
          ephemeralRuntime,
          writable: false,
          freeBytes: null,
          error: 'BACKUP_STORAGE_DIR must be a regular directory, not a symlink or file.',
        };
      }
    } else {
      fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    }
    fs.accessSync(root, fs.constants.R_OK | fs.constants.W_OK | fs.constants.X_OK);
    let freeBytes: number | null = null;
    try {
      if (typeof fs.statfsSync === 'function') {
        const statfs = fs.statfsSync(root);
        freeBytes = Number(statfs.bavail) * Number(statfs.bsize);
      }
    } catch {
      freeBytes = null;
    }
    return {
      persistentStorageConfigured: isCustomConfigured,
      ephemeralRuntime,
      writable: true,
      freeBytes: freeBytes !== null && Number.isFinite(freeBytes) ? freeBytes : null,
      ...(ephemeralRuntime
        ? {
            error:
              'Running on an ephemeral Cloud Run container without BACKUP_STORAGE_DIR. Uploaded backups can disappear after container restarts, redeploys, OOM events, or multi-instance routing.',
          }
        : {}),
    };
  } catch (err) {
    return {
      persistentStorageConfigured: isCustomConfigured,
      ephemeralRuntime,
      writable: false,
      freeBytes: null,
      error: err instanceof Error ? err.message : 'Backup storage directory is not writable.',
    };
  }
}

export interface UploadSessionMeta {
  uploadId: string;
  userId: number;
  serverId: number;
  fileName: string;
  backupName: string;
  description: string;
  scope: 'full' | 'world' | 'plugins' | 'config';
  totalSize: number;
  chunkSizeBytes: number;
  totalChunks: number;
  bytesReceived: number;
  nextChunkIndex: number;
  expectedSha256?: string;
  fileLastModified?: number;
  createdAtMs: number;
  updatedAtMs?: number;
}

const UPLOAD_ID_HEX_RE = /^[a-f0-9]{32}$/;

export function writeUploadMetaAtomic(metaPath: string, meta: UploadSessionMeta): void {
  const dir = path.dirname(metaPath);
  const tmpPath = path.join(dir, `.session.json.tmp.${process.pid}.${Date.now()}`);
  const payload = JSON.stringify({ ...meta, updatedAtMs: Date.now() });
  try {
    fs.writeFileSync(tmpPath, payload, { mode: 0o600 });
    const fd = fs.openSync(tmpPath, 'r+');
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmpPath, metaPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort temp cleanup
    }
    throw err;
  }
}

/**
 * Reconciles session.json against the real part.bin file on disk.
 * Rejects symlinks and safely truncates any partial trailing bytes from interrupted writes.
 */
export function reconcileUploadSessionOnDisk(
  meta: UploadSessionMeta,
  partPath: string,
  metaPath?: string
): UploadSessionMeta {
  const st = fs.lstatSync(partPath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error('Upload staging file is a symlink or non-regular file.');
  }
  const chunkSize = Math.max(1, Number(meta.chunkSizeBytes));
  const totalSize = Math.max(0, Number(meta.totalSize));
  const rawCommitted = Math.min(Math.max(0, Number(meta.bytesReceived || 0)), st.size, totalSize);

  let safeBytes: number;
  let safeChunkIndex: number;
  if (rawCommitted === totalSize && totalSize > 0) {
    safeBytes = totalSize;
    safeChunkIndex = Math.ceil(totalSize / chunkSize);
  } else {
    safeChunkIndex = Math.floor(rawCommitted / chunkSize);
    safeBytes = safeChunkIndex * chunkSize;
  }

  if (st.size !== safeBytes) {
    const fd = fs.openSync(partPath, 'r+');
    try {
      fs.ftruncateSync(fd, safeBytes);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  const changed = safeBytes !== meta.bytesReceived || safeChunkIndex !== meta.nextChunkIndex;
  const reconciled: UploadSessionMeta = {
    ...meta,
    bytesReceived: safeBytes,
    nextChunkIndex: safeChunkIndex,
    totalChunks: Math.ceil(totalSize / chunkSize),
  };
  if (changed && metaPath) {
    writeUploadMetaAtomic(metaPath, reconciled);
  }
  return reconciled;
}

export type AppendChunkResult =
  | {
      ok: true;
      meta: UploadSessionMeta;
      progressPercent: number;
      chunkSha256: string;
    }
  | {
      ok: false;
      status: 400 | 409 | 413 | 422;
      code: string;
      error: string;
      expectedIndex?: number;
      expectedBytes?: number;
    };

/**
 * Appends one chunk atomically at the exact committed offset with optional per-chunk SHA-256 verification,
 * full write loop, fsync, size check, rollback on error, and atomic session.json update.
 */
export function appendVerifiedUploadChunk(
  partPath: string,
  metaPath: string,
  rawMeta: UploadSessionMeta,
  chunkIndex: number,
  chunkBuf: Buffer,
  expectedChunkSha256?: string
): AppendChunkResult {
  const meta = reconcileUploadSessionOnDisk(rawMeta, partPath, metaPath);

  if (!Number.isInteger(chunkIndex) || chunkIndex !== meta.nextChunkIndex) {
    return {
      ok: false,
      status: 409,
      code: 'CHUNK_INDEX_MISMATCH',
      error: `Unexpected chunk index ${chunkIndex} (expected ${meta.nextChunkIndex}).`,
      expectedIndex: meta.nextChunkIndex,
      expectedBytes: meta.bytesReceived,
    };
  }
  if (!Buffer.isBuffer(chunkBuf) || chunkBuf.length === 0) {
    return {
      ok: false,
      status: 400,
      code: 'EMPTY_CHUNK',
      error: 'Chunk body must be non-empty binary data (application/octet-stream).',
    };
  }
  if (chunkBuf.length > meta.chunkSizeBytes) {
    return {
      ok: false,
      status: 413,
      code: 'CHUNK_TOO_LARGE',
      error: `Chunk exceeds session chunk size (${meta.chunkSizeBytes} bytes).`,
    };
  }
  if (meta.bytesReceived + chunkBuf.length > meta.totalSize) {
    return {
      ok: false,
      status: 400,
      code: 'CHUNK_EXCEEDS_TOTAL',
      error: 'Uploaded chunk exceeds declared total file size.',
    };
  }

  const chunkSha256 = crypto.createHash('sha256').update(chunkBuf).digest('hex');
  const normExpected = typeof expectedChunkSha256 === 'string' ? expectedChunkSha256.trim().toLowerCase() : '';
  if (normExpected) {
    if (!isValidSha256Hex(normExpected)) {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_CHUNK_CHECKSUM',
        error: 'X-Chunk-SHA256 must be a valid 64-character hexadecimal SHA-256 digest.',
      };
    }
    if (chunkSha256 !== normExpected) {
      return {
        ok: false,
        status: 422,
        code: 'CHUNK_CHECKSUM_MISMATCH',
        error: `Chunk ${chunkIndex} failed SHA-256 integrity check during transfer (expected ${normExpected.slice(0, 12)}..., got ${chunkSha256.slice(0, 12)}...). Retry this chunk.`,
        expectedIndex: meta.nextChunkIndex,
        expectedBytes: meta.bytesReceived,
      };
    }
  }

  const previousOffset = meta.bytesReceived;
  const fd = fs.openSync(partPath, 'r+');
  try {
    let written = 0;
    while (written < chunkBuf.length) {
      const n = fs.writeSync(fd, chunkBuf, written, chunkBuf.length - written, previousOffset + written);
      if (n <= 0) {
        throw new Error('Zero bytes written while persisting upload chunk.');
      }
      written += n;
    }
    fs.fsyncSync(fd);
    const afterStat = fs.fstatSync(fd);
    if (afterStat.size !== previousOffset + chunkBuf.length) {
      throw new Error(
        `Staging file size mismatch after chunk write (${afterStat.size} vs ${previousOffset + chunkBuf.length}).`
      );
    }
  } catch (err) {
    try {
      fs.ftruncateSync(fd, previousOffset);
      fs.fsyncSync(fd);
    } catch {
      // Best-effort rollback
    }
    throw err;
  } finally {
    fs.closeSync(fd);
  }

  const updatedMeta: UploadSessionMeta = {
    ...meta,
    bytesReceived: previousOffset + chunkBuf.length,
    nextChunkIndex: meta.nextChunkIndex + 1,
    updatedAtMs: Date.now(),
  };
  writeUploadMetaAtomic(metaPath, updatedMeta);

  return {
    ok: true,
    meta: updatedMeta,
    progressPercent: Math.round((updatedMeta.bytesReceived / updatedMeta.totalSize) * 100),
    chunkSha256,
  };
}

export function listResumableUploadSessions(
  stagingRoot: string,
  userId: number,
  serverId: number,
  ttlMs: number = 24 * 60 * 60 * 1000
): UploadSessionMeta[] {
  if (!fs.existsSync(stagingRoot)) return [];
  const now = Date.now();
  const out: UploadSessionMeta[] = [];
  for (const name of fs.readdirSync(stagingRoot)) {
    if (!UPLOAD_ID_HEX_RE.test(name)) continue;
    const dir = path.resolve(stagingRoot, name);
    if (!dir.startsWith(path.resolve(stagingRoot) + path.sep)) continue;
    const metaPath = path.join(dir, 'session.json');
    const partPath = path.join(dir, 'part.bin');
    try {
      const dirStat = fs.lstatSync(dir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) continue;
      if (!fs.existsSync(metaPath) || !fs.existsSync(partPath)) continue;
      const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
      if (meta.userId !== userId || meta.serverId !== serverId) continue;
      const refTime = meta.updatedAtMs || meta.createdAtMs || dirStat.mtimeMs;
      if (now - refTime > ttlMs) continue;
      const reconciled = reconcileUploadSessionOnDisk(meta, partPath, metaPath);
      out.push(reconciled);
    } catch {
      // Skip malformed staging directory without touching other sessions
    }
  }
  out.sort((a, b) => (b.updatedAtMs || b.createdAtMs) - (a.updatedAtMs || a.createdAtMs));
  return out;
}

export function findMatchingResumableSession(
  stagingRoot: string,
  userId: number,
  serverId: number,
  criteria: {
    fileName: string;
    totalSize: number;
    expectedSha256?: string;
    fileLastModified?: number;
  },
  ttlMs: number = 24 * 60 * 60 * 1000
): UploadSessionMeta | null {
  const safeBase = path.basename(criteria.fileName).slice(0, 240);
  const normSha = criteria.expectedSha256 ? criteria.expectedSha256.trim().toLowerCase() : '';
  const sessions = listResumableUploadSessions(stagingRoot, userId, serverId, ttlMs);
  for (const s of sessions) {
    if (s.fileName !== safeBase || s.totalSize !== criteria.totalSize) continue;
    if (normSha && s.expectedSha256 && s.expectedSha256.toLowerCase() !== normSha) continue;
    if (
      typeof criteria.fileLastModified === 'number' &&
      criteria.fileLastModified > 0 &&
      typeof s.fileLastModified === 'number' &&
      s.fileLastModified > 0 &&
      s.fileLastModified !== criteria.fileLastModified
    ) {
      continue;
    }
    return s;
  }
  return null;
}

