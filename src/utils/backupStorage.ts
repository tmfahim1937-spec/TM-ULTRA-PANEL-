// Pure backup storage path classification, verification, restore readiness, and reconciliation helpers.
// Decoupled from Express/Drizzle so every security & integrity rule can be unit-tested via node:test.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type BackupStorageLocation =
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
  restoreBlockReason?: string;
  recoveryHint?: string;
}

const LOCAL_BACKUP_FILE_RE =
  /^backup-\d+-[a-f0-9]+\.(zip|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst|7z|rar)$/;
const AGENT_STORE_FILE_RE =
  /^backup-[a-zA-Z0-9._-]+\.(zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst)$/;
const VPS_VOLUME_BACKUP_RE =
  /^\.tm-backups\/backup-[a-zA-Z0-9._-]+\.(zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst)$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;

export const AGENT_RESTORABLE_FORMATS = new Set(['zip', 'tar', 'tar.gz', 'tgz', 'tar.zst']);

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

export function classifyBackupStoragePath(
  serverId: number,
  storagePath: string | null | undefined
): { location: BackupStorageLocation; filename?: string; normalizedPath?: string } {
  const raw = String(storagePath || '').trim();
  if (!raw) return { location: 'empty' };
  if (!Number.isInteger(serverId) || serverId <= 0) return { location: 'invalid' };
  if (raw.includes('\0') || raw.includes('\\') || raw.includes('..')) return { location: 'invalid' };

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

  if (cls.location === 'vps_volume' || cls.location === 'vps_agent_store') {
    const canRestoreFormat = isFormatRestorableOnAgent(bk.archiveFormat, bk.storagePath);
    if (!canRestoreFormat) {
      return {
        location: cls.location,
        state: 'remote_unverified',
        fileExists: null,
        restorable: false,
        restoreBlockReason: `Archive format "${bk.archiveFormat || 'unknown'}" cannot be restored directly on the VPS node. Convert or recreate it as ZIP, TAR, TAR.GZ, or TAR.ZST first.`,
      };
    }
    return {
      location: cls.location,
      state: 'remote_unverified',
      fileExists: null,
      restorable: true,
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
  return {
    location: 'control_plane',
    state: 'available',
    fileExists: true,
    actualSizeBytes: st.size,
    actualChecksum,
    sizeMatches,
    checksumMatches,
    restorable: false,
    restoreBlockReason: isFormatRestorableOnAgent(bk.archiveFormat, bk.storagePath)
      ? `This ${fmtLabel} archive is stored on the control plane (${cls.filename}), not on the VPS node. Export/upload it into the VPS server's .tm-backups/ folder (or configure shared object storage) before restoring via TM Node Agent.`
      : `This ${fmtLabel} archive is stored on the control plane and cannot be extracted directly by TM Node Agent. Use Export -> Convert to ZIP or TAR.GZ first, then transfer to the VPS node.`,
    recoveryHint: 'Inspect and multi-format Export are available from control-plane storage.',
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
