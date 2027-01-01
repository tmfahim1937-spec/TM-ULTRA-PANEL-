// Universal Backup Import & Export API Routes
// Supports chunked streaming uploads up to configurable 2 GB limit (BACKUP_MAX_UPLOAD_BYTES),
// magic-byte format detection for 14 archive formats, integrity/security validation,
// destination server selection, inspection, and multi-format export (ZIP, TAR, TAR.GZ, TAR.BZ2, TAR.XZ, TAR.ZST, 7Z).

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { backupStorageConfigs, backups, nodeOperations, nodes, servers, subusers } from '../../db/schema.ts';
import { recordAuditLog } from '../../db/users.ts';
import { requireAuth, type AuthRequest } from '../../middleware/auth.ts';
import {
  DEFAULT_BACKUP_CHUNK_BYTES,
  DEFAULT_MAX_BACKUP_UPLOAD_BYTES,
  EXPORT_FORMAT_SPECS,
  FORMAT_BY_ID,
  SUPPORTED_IMPORT_FORMATS,
  getFormatSpec,
  sanitizeBackupDownloadName,
  stripArchiveExtension,
  type ArchiveFormatId,
  type ExportFormatId,
} from '../../utils/archiveFormats.ts';
import {
  appendVerifiedUploadChunk,
  buildGcsStoragePath,
  checkBackupStorageHealth,
  classifyBackupStoragePath,
  evaluateBackupRestoreEligibility,
  findMatchingResumableSession,
  getBackupStorageRoot,
  inspectControlPlaneBackupOnDisk,
  inspectControlPlaneBackupOnDiskAsync,
  inspectGcsBackupObject,
  isValidSha256Hex,
  listResumableUploadSessions,
  persistBackupFileAtomically,
  reconcileUploadSessionOnDisk,
  resolveSafeControlPlaneBackupFile,
  scanServerBackupDirectory,
  writeUploadMetaAtomic,
  type BackupStorageHealth,
  type BackupStorageInfo,
  type UploadSessionMeta,
} from '../../utils/backupStorage.ts';
import { computeEffectiveNodeStatus, formatNodeStatusLabel } from '../../utils/controlPlane.ts';
import { convertBackupForExport, sha256File, validateArchiveFile } from '../archiveEngine.ts';
import {
  checkGcsStorageHealth,
  createGcsReadStream,
  deleteGcsObjectSafe,
  downloadGcsObjectToTempFile,
  getGcsStorageConfig,
  shouldUseGcsForNewImports,
  statGcsObject,
  uploadFileToGcsStream,
  verifyGcsObjectStreamIntegrity,
} from '../gcsStorage.ts';

export const backupsRouter = express.Router();

function getStoragePaths() {
  const root = getBackupStorageRoot();
  return {
    root,
    stagingRoot: path.resolve(root, '.uploads'),
    isCustomConfigured: Boolean((process.env['BACKUP_STORAGE_DIR'] || '').trim()),
  };
}

async function getCombinedBackupStorageHealth(opts?: { forceRefresh?: boolean }): Promise<BackupStorageHealth> {
  const { root, isCustomConfigured } = getStoragePaths();
  const local = checkBackupStorageHealth(root, isCustomConfigured);
  const gcs = await checkGcsStorageHealth({ forceRefresh: opts?.forceRefresh });

  if (gcs.configured) {
    return {
      backend: 'gcs',
      persistentStorageConfigured: gcs.connected,
      gcsConfigured: true,
      gcsConnected: gcs.connected,
      gcsBucket: gcs.bucket,
      gcsPrefix: gcs.prefix,
      ...(gcs.error ? { gcsError: gcs.error } : {}),
      gcsCheckedAt: gcs.checkedAt,
      ephemeralRuntime: !gcs.connected && Boolean(local.ephemeralRuntime),
      writable: gcs.connected,
      freeBytes: local.freeBytes,
      ...(gcs.error ? { error: gcs.error } : {}),
    };
  }

  return {
    ...local,
    backend: 'local',
    gcsConfigured: false,
    gcsConnected: false,
    ...(gcs.error ? { gcsError: gcs.error } : {}),
    gcsCheckedAt: gcs.checkedAt,
  };
}

async function resolveBackupStorageInfoAsync(
  bk: typeof backups.$inferSelect,
  storageRoot: string,
  opts?: { computeChecksum?: boolean }
): Promise<BackupStorageInfo> {
  const cls = classifyBackupStoragePath(bk.serverId, bk.storagePath);
  if (cls.location === 'gcs' && cls.relativeKey) {
    const gcsCfg = getGcsStorageConfig();
    if (!gcsCfg.configured || gcsCfg.configError) {
      return inspectGcsBackupObject(
        bk,
        { exists: false, error: gcsCfg.configError || 'GCS_BACKUP_BUCKET is not configured.' },
        { gcsConfigured: false }
      );
    }
    const stat = await statGcsObject(cls.relativeKey);
    if (opts?.computeChecksum && stat.exists && !stat.error) {
      const expectedSize = Number(bk.sizeBytes || 0);
      if (expectedSize <= 0 || stat.sizeBytes === expectedSize) {
        try {
          const verified = await verifyGcsObjectStreamIntegrity(cls.relativeKey, expectedSize, bk.checksum);
          return inspectGcsBackupObject(
            bk,
            { exists: true, sizeBytes: verified.sizeBytes, sha256: verified.sha256 },
            { gcsConfigured: true, verifiedStreamSha256: verified.sha256 }
          );
        } catch (err) {
          return inspectGcsBackupObject(
            bk,
            { exists: false, error: err instanceof Error ? err.message : 'Failed to stream GCS object for verification.' },
            { gcsConfigured: true }
          );
        }
      }
    }
    return inspectGcsBackupObject(bk, stat, { gcsConfigured: true });
  }
  return inspectControlPlaneBackupOnDiskAsync(bk, storageRoot, opts);
}

const MAX_DIRECT_IMPORT_BYTES = 100 * 1024 * 1024; // 100 MB for legacy single-request import
const UPLOAD_ID_RE = /^[a-f0-9]{32}$/;
const STAGING_TTL_MS = 24 * 60 * 60 * 1000;

export function getBackupUploadLimits() {
  const envMax = Number(process.env['BACKUP_MAX_UPLOAD_BYTES'] || DEFAULT_MAX_BACKUP_UPLOAD_BYTES);
  const maxUploadBytes = Number.isFinite(envMax) && envMax >= 1024 * 1024 ? Math.floor(envMax) : DEFAULT_MAX_BACKUP_UPLOAD_BYTES;
  const envChunk = Number(process.env['BACKUP_UPLOAD_CHUNK_BYTES'] || DEFAULT_BACKUP_CHUNK_BYTES);
  const chunkSizeBytes =
    Number.isFinite(envChunk) && envChunk >= 256 * 1024 && envChunk <= 16 * 1024 * 1024
      ? Math.floor(envChunk)
      : DEFAULT_BACKUP_CHUNK_BYTES;
  return { maxUploadBytes, chunkSizeBytes };
}

function getSafeServerBackupDir(serverId: number): string {
  if (!Number.isInteger(serverId) || serverId <= 0) {
    throw new Error('Invalid server ID for backup storage path.');
  }
  const { root } = getStoragePaths();
  const dir = path.resolve(root, `srv-${serverId}`);
  if (!dir.startsWith(root + path.sep)) {
    throw new Error('Backup storage path escaped root.');
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function resolveSafeBackupFile(serverId: number, storagePath: string): string | null {
  return resolveSafeControlPlaneBackupFile(serverId, storagePath, getStoragePaths().root);
}

function getSafeUploadDir(uploadId: string): string | null {
  if (!UPLOAD_ID_RE.test(uploadId)) return null;
  const { stagingRoot } = getStoragePaths();
  fs.mkdirSync(stagingRoot, { recursive: true, mode: 0o700 });
  const dir = path.resolve(stagingRoot, uploadId);
  if (!dir.startsWith(stagingRoot + path.sep)) return null;
  return dir;
}

function cleanupExpiredUploadSessions() {
  try {
    const { stagingRoot } = getStoragePaths();
    if (!fs.existsSync(stagingRoot)) return;
    const now = Date.now();
    for (const name of fs.readdirSync(stagingRoot)) {
      if (!UPLOAD_ID_RE.test(name)) continue;
      const dir = path.resolve(stagingRoot, name);
      if (!dir.startsWith(stagingRoot + path.sep)) continue;
      try {
        const st = fs.lstatSync(dir);
        if (st.isDirectory() && now - st.mtimeMs > STAGING_TTL_MS) {
          fs.rmSync(dir, { recursive: true, force: true });
        }
      } catch {
        // Ignore individual cleanup failure
      }
    }
  } catch {
    // Best-effort cleanup
  }
}

async function requireBackupServerAccess(
  req: AuthRequest,
  res: express.Response,
  serverId: number
): Promise<typeof servers.$inferSelect | null> {
  if (!Number.isInteger(serverId) || serverId <= 0) {
    res.status(400).json({ error: 'Invalid server ID.' });
    return null;
  }
  const [srv] = await db.select().from(servers).where(eq(servers.id, serverId)).limit(1);
  if (!srv) {
    res.status(404).json({ error: 'Server not found.' });
    return null;
  }
  if (req.dbUser!.isAdmin || srv.ownerId === req.dbUser!.id) return srv;
  const [sub] = await db
    .select()
    .from(subusers)
    .where(
      and(
        eq(subusers.serverId, serverId),
        eq(subusers.userEmail, (req.dbUser!.email || '').toLowerCase()),
        eq(subusers.status, 'active')
      )
    )
    .limit(1);
  if (sub && Array.isArray(sub.permissions) && sub.permissions.includes('backups.manage')) {
    return srv;
  }
  res.status(403).json({ error: 'You do not have backups.manage permission for this server.' });
  return null;
}

// 1. Capabilities endpoint (dynamic limits + format specs + live storage health)
backupsRouter.get('/backups/capabilities', requireAuth, async (req, res) => {
  const { maxUploadBytes, chunkSizeBytes } = getBackupUploadLimits();
  const forceRefresh = req.query['refresh'] === '1';
  const storageHealth = await getCombinedBackupStorageHealth({ forceRefresh });
  res.json({
    maxUploadBytes,
    chunkSizeBytes,
    maxDirectImportBytes: MAX_DIRECT_IMPORT_BYTES,
    supportedImportFormats: SUPPORTED_IMPORT_FORMATS,
    supportedExportFormats: EXPORT_FORMAT_SPECS,
    storageHealth,
  });
});

// 1b. Storage health & GCS connectivity diagnostics endpoint (never leaks secrets)
backupsRouter.get('/backups/storage-health', requireAuth, async (req, res) => {
  const forceRefresh = req.query['refresh'] === '1';
  const storageHealth = await getCombinedBackupStorageHealth({ forceRefresh });
  res.json({
    ok: storageHealth.writable && (!storageHealth.gcsConfigured || Boolean(storageHealth.gcsConnected)),
    storageHealth,
  });
});

async function getServerRestoreContext(srv: typeof servers.$inferSelect) {
  let node: typeof nodes.$inferSelect | null = null;
  let effectiveStatus: ReturnType<typeof computeEffectiveNodeStatus> = 'not_configured';
  if (srv.nodeId) {
    const [n] = await db.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
    if (n) {
      node = n;
      effectiveStatus = computeEffectiveNodeStatus({
        agentStatus: n.agentStatus,
        maintenanceMode: n.maintenanceMode,
        lastHeartbeatAt: n.lastHeartbeatAt,
      });
    }
  }
  const recentOps = await db
    .select({
      id: nodeOperations.id,
      status: nodeOperations.status,
      exitCode: nodeOperations.exitCode,
      resultMessage: nodeOperations.resultMessage,
      payload: nodeOperations.payload,
      createdAt: nodeOperations.createdAt,
      startedAt: nodeOperations.startedAt,
      completedAt: nodeOperations.completedAt,
    })
    .from(nodeOperations)
    .where(and(eq(nodeOperations.serverId, srv.id), eq(nodeOperations.operationType, 'backup.restore')))
    .orderBy(desc(nodeOperations.createdAt), desc(nodeOperations.id))
    .limit(5);

  const activeRestoreOp =
    recentOps.find((o) => o.status === 'queued' || o.status === 'dispatched') ?? null;
  const latestRestoreOp = recentOps[0] ?? null;

  return {
    node,
    nodeInfo: node
      ? {
          id: node.id,
          name: node.name,
          effectiveStatus,
          effectiveStatusLabel: formatNodeStatusLabel(effectiveStatus),
          agentVersion: node.agentVersion || '',
        }
      : null,
    activeRestoreOp: activeRestoreOp
      ? {
          id: activeRestoreOp.id,
          status: activeRestoreOp.status,
          backupId:
            typeof (activeRestoreOp.payload as Record<string, unknown> | null)?.['backupId'] === 'number'
              ? ((activeRestoreOp.payload as Record<string, unknown>)['backupId'] as number)
              : null,
          createdAt: activeRestoreOp.createdAt,
          startedAt: activeRestoreOp.startedAt,
        }
      : null,
    latestRestoreOp: latestRestoreOp
      ? {
          id: latestRestoreOp.id,
          status: latestRestoreOp.status,
          exitCode: latestRestoreOp.exitCode,
          resultMessage: latestRestoreOp.resultMessage,
          backupId:
            typeof (latestRestoreOp.payload as Record<string, unknown> | null)?.['backupId'] === 'number'
              ? ((latestRestoreOp.payload as Record<string, unknown>)['backupId'] as number)
              : null,
          createdAt: latestRestoreOp.createdAt,
          completedAt: latestRestoreOp.completedAt,
        }
      : null,
  };
}

// 2. List backups for a server
backupsRouter.get('/servers/:id/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const forceRefresh = req.query['refresh'] === '1';
  const [rows, restoreCtx, storageCfgRows, storageHealth] = await Promise.all([
    db.select().from(backups).where(eq(backups.serverId, srv.id)).orderBy(desc(backups.createdAt)),
    getServerRestoreContext(srv),
    db.select().from(backupStorageConfigs).limit(1),
    getCombinedBackupStorageHealth({ forceRefresh }),
  ]);
  const { root: storageRoot, stagingRoot } = getStoragePaths();
  const activeUploads = listResumableUploadSessions(stagingRoot, req.dbUser!.id, srv.id, STAGING_TTL_MS).map((u) => ({
    uploadId: u.uploadId,
    fileName: u.fileName,
    backupName: u.backupName,
    scope: u.scope,
    totalSize: u.totalSize,
    bytesReceived: u.bytesReceived,
    chunkSizeBytes: u.chunkSizeBytes,
    totalChunks: u.totalChunks,
    nextChunkIndex: u.nextChunkIndex,
    expectedSha256: u.expectedSha256 || '',
    fileLastModified: u.fileLastModified ?? null,
    progressPercent: u.totalSize > 0 ? Math.round((u.bytesReceived / u.totalSize) * 100) : 0,
    updatedAtMs: u.updatedAtMs || u.createdAtMs,
  }));
  const enrichedBackups = await Promise.all(
    rows.map(async (b) => {
      const cls = classifyBackupStoragePath(b.serverId, b.storagePath);
      const storageInfo =
        cls.location === 'gcs'
          ? await resolveBackupStorageInfoAsync(b, storageRoot, { computeChecksum: false })
          : inspectControlPlaneBackupOnDisk(b, storageRoot, { computeChecksum: false });
      const restoreEligibility = evaluateBackupRestoreEligibility({
        backup: b,
        storageInfo,
        nodeAssigned: Boolean(restoreCtx.nodeInfo),
        nodeStatus: restoreCtx.nodeInfo?.effectiveStatus ?? null,
        nodeStatusLabel: restoreCtx.nodeInfo?.effectiveStatusLabel ?? null,
        agentVersion: restoreCtx.nodeInfo?.agentVersion ?? null,
        serverStatus: srv.status,
        activeRestoreOpId: restoreCtx.activeRestoreOp?.id ?? null,
      });
      return {
        ...b,
        storageInfo,
        restoreEligibility,
      };
    })
  );
  const storageUsageBytes = rows.reduce((sum, b) => sum + (b.sizeBytes || 0), 0);
  const storageCfg = storageCfgRows[0];
  const { maxUploadBytes, chunkSizeBytes } = getBackupUploadLimits();

  res.json({
    backups: enrichedBackups,
    storageUsageBytes,
    s3Configured: Boolean((process.env['S3_BUCKET'] || '').trim() && (process.env['S3_ACCESS_KEY_ID'] || '').trim()),
    persistentStorageConfigured: storageHealth.persistentStorageConfigured,
    storageHealth,
    serverStatus: srv.status,
    nodeInfo: restoreCtx.nodeInfo,
    activeRestoreOp: restoreCtx.activeRestoreOp,
    latestRestoreOp: restoreCtx.latestRestoreOp,
    activeUploads,
    retentionDays: storageCfg?.retentionDays ?? 14,
    maxUploadBytes,
    chunkSizeBytes,
  });
});

// 3. Create remote backup via TM Node Agent
backupsRouter.post('/servers/:id/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const schema = z.object({
    name: z.string().min(1).max(120),
    description: z.string().max(240).optional(),
    scope: z.enum(['full', 'world', 'plugins', 'config']).default('full'),
    format: z.enum(['zip', 'tar', 'tar.gz', 'tar.zst']).default('zip'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid backup request.' });
    return;
  }

  if (!srv.nodeId) {
    res.status(503).json({
      error: 'Cannot create a live server backup: this server is not assigned to an online TM Node Agent VPS. You can still import any supported backup archive from your device.',
    });
    return;
  }
  const [node] = await db.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
  const eff = node
    ? computeEffectiveNodeStatus({
        agentStatus: node.agentStatus,
        maintenanceMode: node.maintenanceMode,
        lastHeartbeatAt: node.lastHeartbeatAt,
      })
    : 'not_configured';
  if (!node || eff !== 'online') {
    res.status(503).json({
      error: `Assigned node is currently ${formatNodeStatusLabel(eff)}. Start TM Node Agent before creating a remote archive backup.`,
    });
    return;
  }

  const [row] = await db
    .insert(backups)
    .values({
      serverId: srv.id,
      name: parsed.data.name.trim(),
      description: parsed.data.description ?? '',
      scope: parsed.data.scope,
      archiveFormat: parsed.data.format,
      sourceType: 'agent',
      progressPercent: 5,
      status: 'pending',
    })
    .returning();

  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: srv.id,
      operationType: 'backup.create',
      status: 'queued',
      payload: {
        serverId: srv.id,
        backupId: row.id,
        name: row.name,
        scope: row.scope,
        format: parsed.data.format,
      },
      requestedByUserId: req.dbUser!.id,
    })
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'backup.create',
    resourceType: 'backup',
    resourceId: String(row.id),
    details: { serverId: srv.id, scope: parsed.data.scope, format: parsed.data.format, operationId: op.id },
  });
  res.status(201).json({ backup: row, operationId: op.id });
});

// 4a. List caller's resumable chunked upload sessions for a server
backupsRouter.get('/servers/:id/backups/uploads', requireAuth, async (req: AuthRequest, res) => {
  cleanupExpiredUploadSessions();
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const { stagingRoot } = getStoragePaths();
  const sessions = listResumableUploadSessions(stagingRoot, req.dbUser!.id, srv.id, STAGING_TTL_MS).map((u) => ({
    uploadId: u.uploadId,
    fileName: u.fileName,
    backupName: u.backupName,
    scope: u.scope,
    totalSize: u.totalSize,
    bytesReceived: u.bytesReceived,
    chunkSizeBytes: u.chunkSizeBytes,
    totalChunks: u.totalChunks,
    nextChunkIndex: u.nextChunkIndex,
    expectedSha256: u.expectedSha256 || '',
    fileLastModified: u.fileLastModified ?? null,
    progressPercent: u.totalSize > 0 ? Math.round((u.bytesReceived / u.totalSize) * 100) : 0,
    updatedAtMs: u.updatedAtMs || u.createdAtMs,
  }));
  res.json({ uploads: sessions });
});

// 4b. Check exact reconciled status of one resumable upload session
backupsRouter.get('/servers/:id/backups/uploads/:uploadId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const uploadId = String(req.params['uploadId'] || '');
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const stageDir = getSafeUploadDir(uploadId);
  if (!stageDir) {
    res.status(400).json({ error: 'Invalid upload session ID.' });
    return;
  }
  const metaPath = path.join(stageDir, 'session.json');
  const partPath = path.join(stageDir, 'part.bin');
  if (!fs.existsSync(metaPath) || !fs.existsSync(partPath)) {
    res.status(404).json({ error: 'Upload session not found or expired.' });
    return;
  }
  const rawMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
  if (rawMeta.userId !== req.dbUser!.id || rawMeta.serverId !== srv.id) {
    res.status(403).json({ error: 'Upload session belongs to another user or server.' });
    return;
  }
  const meta = reconcileUploadSessionOnDisk(rawMeta, partPath, metaPath);
  res.json({
    uploadId: meta.uploadId,
    serverId: meta.serverId,
    fileName: meta.fileName,
    backupName: meta.backupName,
    scope: meta.scope,
    totalSize: meta.totalSize,
    bytesReceived: meta.bytesReceived,
    chunkSizeBytes: meta.chunkSizeBytes,
    totalChunks: meta.totalChunks,
    nextChunkIndex: meta.nextChunkIndex,
    expectedSha256: meta.expectedSha256 || '',
    fileLastModified: meta.fileLastModified ?? null,
    progressPercent: meta.totalSize > 0 ? Math.round((meta.bytesReceived / meta.totalSize) * 100) : 0,
    updatedAtMs: meta.updatedAtMs || meta.createdAtMs,
  });
});

// 4c. Initialize (or safely resume) a chunked streaming upload (up to configurable 2 GB limit)
backupsRouter.post('/servers/:id/backups/uploads/init', requireAuth, async (req: AuthRequest, res) => {
  cleanupExpiredUploadSessions();
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const { maxUploadBytes, chunkSizeBytes } = getBackupUploadLimits();
  const schema = z.object({
    fileName: z.string().trim().min(1).max(240),
    totalSize: z.number().int().positive(),
    scope: z.enum(['full', 'world', 'plugins', 'config']).default('full'),
    name: z.string().trim().min(1).max(120).optional(),
    description: z.string().max(240).optional(),
    expectedSha256: z.string().trim().optional(),
    fileLastModified: z.number().int().nonnegative().optional(),
    resumeIfMatch: z.boolean().default(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid upload initialization payload.' });
    return;
  }
  const expectedSha256 = (parsed.data.expectedSha256 || '').trim().toLowerCase();
  if (expectedSha256 && !isValidSha256Hex(expectedSha256)) {
    res.status(400).json({ error: 'Expected SHA-256 must be a valid 64-character hexadecimal digest.' });
    return;
  }
  if (parsed.data.totalSize > maxUploadBytes) {
    res.status(413).json({
      error: `Archive exceeds the configured upload limit of ${(maxUploadBytes / (1024 * 1024 * 1024)).toFixed(2)} GB.`,
    });
    return;
  }

  const { stagingRoot } = getStoragePaths();
  const health = await getCombinedBackupStorageHealth();
  if (!health.writable) {
    res.status(503).json({
      error: health.error || 'Backup storage is not writable. Check GCS_BACKUP_BUCKET / BACKUP_STORAGE_DIR configuration.',
      code: health.gcsConfigured && !health.gcsConnected ? 'GCS_UNAVAILABLE' : 'STORAGE_NOT_WRITABLE',
      storageHealth: health,
    });
    return;
  }

  // Safely resume an existing interrupted session matching this user, server, file name & exact byte size
  if (parsed.data.resumeIfMatch) {
    const existing = findMatchingResumableSession(
      stagingRoot,
      req.dbUser!.id,
      srv.id,
      {
        fileName: parsed.data.fileName,
        totalSize: parsed.data.totalSize,
        ...(expectedSha256 ? { expectedSha256 } : {}),
        ...(typeof parsed.data.fileLastModified === 'number' ? { fileLastModified: parsed.data.fileLastModified } : {}),
      },
      STAGING_TTL_MS
    );
    if (existing) {
      let sessionToReturn = existing;
      if (expectedSha256 && !existing.expectedSha256) {
        const metaPath = path.join(stagingRoot, existing.uploadId, 'session.json');
        sessionToReturn = { ...existing, expectedSha256 };
        writeUploadMetaAtomic(metaPath, sessionToReturn);
      }
      res.status(200).json({
        resumed: true,
        uploadId: sessionToReturn.uploadId,
        serverId: srv.id,
        chunkSizeBytes: sessionToReturn.chunkSizeBytes,
        totalChunks: sessionToReturn.totalChunks,
        bytesReceived: sessionToReturn.bytesReceived,
        nextChunkIndex: sessionToReturn.nextChunkIndex,
        progressPercent:
          sessionToReturn.totalSize > 0
            ? Math.round((sessionToReturn.bytesReceived / sessionToReturn.totalSize) * 100)
            : 0,
        expectedSha256: sessionToReturn.expectedSha256 || '',
        maxUploadBytes,
      });
      return;
    }
  }

  const safetyMarginBytes = 64 * 1024 * 1024;
  if (health.freeBytes !== null && health.freeBytes < parsed.data.totalSize + safetyMarginBytes) {
    res.status(507).json({
      error: `Insufficient disk space in backup storage (need ${Math.ceil((parsed.data.totalSize + safetyMarginBytes) / (1024 * 1024))} MB free).`,
      code: 'INSUFFICIENT_STORAGE',
    });
    return;
  }

  const uploadId = crypto.randomBytes(16).toString('hex');
  const stageDir = getSafeUploadDir(uploadId);
  if (!stageDir) {
    res.status(500).json({ error: 'Failed to create upload staging directory.' });
    return;
  }
  fs.mkdirSync(stageDir, { recursive: true, mode: 0o700 });
  const totalChunks = Math.ceil(parsed.data.totalSize / chunkSizeBytes);
  const baseLabel = (parsed.data.name || stripArchiveExtension(parsed.data.fileName) || 'Imported Backup').slice(0, 120);

  const meta: UploadSessionMeta = {
    uploadId,
    userId: req.dbUser!.id,
    serverId: srv.id,
    fileName: path.basename(parsed.data.fileName).slice(0, 240),
    backupName: baseLabel,
    description: parsed.data.description ?? '',
    scope: parsed.data.scope,
    totalSize: parsed.data.totalSize,
    chunkSizeBytes,
    totalChunks,
    bytesReceived: 0,
    nextChunkIndex: 0,
    ...(expectedSha256 ? { expectedSha256 } : {}),
    ...(typeof parsed.data.fileLastModified === 'number' ? { fileLastModified: parsed.data.fileLastModified } : {}),
    createdAtMs: Date.now(),
    updatedAtMs: Date.now(),
  };

  writeUploadMetaAtomic(path.join(stageDir, 'session.json'), meta);
  fs.writeFileSync(path.join(stageDir, 'part.bin'), Buffer.alloc(0), { mode: 0o600 });

  res.status(201).json({
    resumed: false,
    uploadId,
    serverId: srv.id,
    chunkSizeBytes,
    totalChunks,
    bytesReceived: 0,
    nextChunkIndex: 0,
    progressPercent: 0,
    expectedSha256: expectedSha256 || '',
    maxUploadBytes,
  });
});

// 5. Append one binary chunk atomically with optional X-Chunk-SHA256 integrity verification
backupsRouter.put(
  '/servers/:id/backups/uploads/:uploadId/chunk',
  requireAuth,
  express.raw({ type: ['application/octet-stream'], limit: '16mb' }),
  async (req: AuthRequest, res) => {
    const serverId = parseInt(String(req.params['id']), 10);
    const uploadId = String(req.params['uploadId'] || '');
    const srv = await requireBackupServerAccess(req, res, serverId);
    if (!srv) return;

    const stageDir = getSafeUploadDir(uploadId);
    if (!stageDir) {
      res.status(400).json({ error: 'Invalid upload session ID.' });
      return;
    }
    const metaPath = path.join(stageDir, 'session.json');
    const partPath = path.join(stageDir, 'part.bin');
    if (!fs.existsSync(metaPath) || !fs.existsSync(partPath)) {
      res.status(404).json({ error: 'Upload session not found or expired.' });
      return;
    }

    const rawMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
    if (rawMeta.userId !== req.dbUser!.id || rawMeta.serverId !== srv.id) {
      res.status(403).json({ error: 'Upload session belongs to another user or server.' });
      return;
    }

    const index = parseInt(String(req.query['index'] ?? ''), 10);
    const chunkShaHeader = typeof req.headers['x-chunk-sha256'] === 'string' ? req.headers['x-chunk-sha256'] : undefined;
    try {
      const result = appendVerifiedUploadChunk(partPath, metaPath, rawMeta, index, req.body, chunkShaHeader);
      if (!result.ok) {
        res.status(result.status).json({
          error: result.error,
          code: result.code,
          ...(result.expectedIndex !== undefined ? { expectedIndex: result.expectedIndex } : {}),
          ...(result.expectedBytes !== undefined ? { expectedBytes: result.expectedBytes } : {}),
        });
        return;
      }

      res.json({
        ok: true,
        uploadId,
        chunkIndex: index,
        chunkSha256: result.chunkSha256,
        bytesReceived: result.meta.bytesReceived,
        totalSize: result.meta.totalSize,
        progressPercent: result.progressPercent,
        nextChunkIndex: result.meta.nextChunkIndex,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to write upload chunk safely.',
      });
    }
  }
);

// 6. Complete chunked upload: reconcile -> verify exact size & SHA-256 -> magic-byte & integrity check -> durable atomic store
backupsRouter.post('/servers/:id/backups/uploads/:uploadId/complete', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const uploadId = String(req.params['uploadId'] || '');
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const stageDir = getSafeUploadDir(uploadId);
  if (!stageDir) {
    res.status(400).json({ error: 'Invalid upload session ID.' });
    return;
  }
  const metaPath = path.join(stageDir, 'session.json');
  const partPath = path.join(stageDir, 'part.bin');
  if (!fs.existsSync(metaPath) || !fs.existsSync(partPath)) {
    res.status(404).json({ error: 'Upload session not found or expired.' });
    return;
  }

  let cleanupStage = true;
  try {
    const rawMeta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
    if (rawMeta.userId !== req.dbUser!.id || rawMeta.serverId !== srv.id) {
      cleanupStage = false;
      res.status(403).json({ error: 'Upload session belongs to another user or server.' });
      return;
    }

    const meta = reconcileUploadSessionOnDisk(rawMeta, partPath, metaPath);
    const st = fs.lstatSync(partPath);
    if (st.size !== meta.totalSize || meta.bytesReceived !== meta.totalSize) {
      cleanupStage = false;
      res.status(400).json({
        error: `Upload is incomplete: received ${st.size} of ${meta.totalSize} bytes.`,
        code: 'UPLOAD_INCOMPLETE',
        bytesReceived: meta.bytesReceived,
        nextChunkIndex: meta.nextChunkIndex,
      });
      return;
    }

    const checksum = await sha256File(partPath);
    const optionalBodySha =
      typeof (req.body as { expectedSha256?: unknown } | undefined)?.expectedSha256 === 'string'
        ? ((req.body as { expectedSha256: string }).expectedSha256 || '').trim().toLowerCase()
        : '';
    const expectedSha256 = (optionalBodySha || meta.expectedSha256 || '').trim().toLowerCase();
    if (expectedSha256 && !isValidSha256Hex(expectedSha256)) {
      cleanupStage = false;
      res.status(400).json({ error: 'Expected SHA-256 must be a valid 64-character hexadecimal digest.' });
      return;
    }
    if (expectedSha256 && checksum.toLowerCase() !== expectedSha256) {
      res.status(409).json({
        error: `SHA-256 checksum mismatch after upload: expected ${expectedSha256}, received ${checksum}. Archive was NOT marked verified; please re-import the original file.`,
        errorCode: 'CHECKSUM_MISMATCH',
        expectedSha256,
        actualSha256: checksum,
      });
      return;
    }

    const validation = await validateArchiveFile(partPath, { originalFilename: meta.fileName });
    if (!validation.valid || !validation.format) {
      res.status(400).json({
        error: validation.error || 'Archive failed format or integrity verification.',
        errorCode: validation.errorCode || 'CORRUPT_ARCHIVE',
        validation,
      });
      return;
    }

    const formatSpec = FORMAT_BY_ID[validation.format];
    const mc = validation.minecraftContents;
    const contentHints = [
      mc.worlds.length > 0 ? `worlds: ${mc.worlds.join(', ')}` : '',
      mc.hasPlugins ? 'plugins' : '',
      mc.hasMods ? 'mods' : '',
      mc.hasConfigs ? 'configs' : '',
      mc.hasDatabases ? 'databases' : '',
    ].filter(Boolean);

    const autoDesc =
      meta.description ||
      `Imported ${formatSpec.label} (${validation.entryCount} entries${contentHints.length ? ' · ' + contentHints.join(', ') : ''})${
        validation.extensionMismatch ? ' · format auto-detected from file header' : ''
      }`;

    // Insert as pending first — NEVER mark verified until archive is fsynced & re-verified on final disk path
    const [row] = await db
      .insert(backups)
      .values({
        serverId: srv.id,
        name: meta.backupName,
        description: autoDesc.slice(0, 240),
        scope: meta.scope,
        sizeBytes: st.size,
        checksum,
        archiveFormat: validation.format,
        sourceType: 'import',
        progressPercent: 95,
        status: 'pending',
      })
      .returning();

    const filename = `backup-${row.id}-${checksum.slice(0, 12)}${formatSpec.primaryExt}`;
    let finalStoragePath = `local:${filename}`;
    let persisted: { sizeBytes: number; checksum: string };

    if (shouldUseGcsForNewImports()) {
      const gcsPath = buildGcsStoragePath(srv.id, filename);
      if (!gcsPath) {
        await db
          .update(backups)
          .set({ status: 'failed', progressPercent: 0, errorMessage: 'Invalid GCS backup storage destination.' })
          .where(eq(backups.id, row.id));
        res.status(400).json({ error: 'Invalid GCS backup storage destination.' });
        return;
      }
      const relativeKey = gcsPath.slice('gcs:'.length);
      try {
        const gcsRes = await uploadFileToGcsStream(partPath, relativeKey, {
          expectedSizeBytes: st.size,
          expectedSha256: checksum,
          contentType: formatSpec.mimeType,
          serverId: srv.id,
          backupId: row.id,
          archiveFormat: validation.format,
        });
        persisted = { sizeBytes: gcsRes.sizeBytes, checksum: gcsRes.sha256 };
        finalStoragePath = gcsPath;
      } catch (gcsErr) {
        const msg = gcsErr instanceof Error ? gcsErr.message : 'Failed to upload archive to Google Cloud Storage.';
        await db
          .update(backups)
          .set({ status: 'failed', progressPercent: 0, errorMessage: msg })
          .where(eq(backups.id, row.id));
        cleanupStage = false;
        res.status(503).json({
          error: `Persistent GCS upload failed (your uploaded chunks were kept so you can retry): ${msg}`,
          code: 'GCS_UPLOAD_FAILED',
        });
        return;
      }
    } else {
      const serverDir = getSafeServerBackupDir(srv.id);
      const targetPath = path.resolve(serverDir, filename);
      if (!targetPath.startsWith(serverDir + path.sep)) {
        await db
          .update(backups)
          .set({ status: 'failed', progressPercent: 0, errorMessage: 'Invalid backup storage destination.' })
          .where(eq(backups.id, row.id));
        res.status(400).json({ error: 'Invalid backup storage destination.' });
        return;
      }
      try {
        persisted = persistBackupFileAtomically(partPath, targetPath, st.size, checksum);
      } catch (persistErr) {
        const msg = persistErr instanceof Error ? persistErr.message : 'Failed to store archive durably on disk.';
        await db
          .update(backups)
          .set({ status: 'failed', progressPercent: 0, errorMessage: msg })
          .where(eq(backups.id, row.id));
        throw persistErr;
      }
    }

    const [updated] = await db
      .update(backups)
      .set({
        storagePath: finalStoragePath,
        sizeBytes: persisted.sizeBytes,
        checksum: persisted.checksum,
        progressPercent: 100,
        status: 'verified',
        errorMessage: '',
      })
      .where(eq(backups.id, row.id))
      .returning();

    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'backup.import',
      resourceType: 'backup',
      resourceId: String(updated.id),
      details: {
        serverId: srv.id,
        storageBackend: finalStoragePath.startsWith('gcs:') ? 'gcs' : 'local',
        format: validation.format,
        sizeBytes: st.size,
        checksum,
        entryCount: validation.entryCount,
        extensionMismatch: validation.extensionMismatch,
        minecraftContents: mc,
      },
    });

    res.status(201).json({
      ok: true,
      backup: updated,
      validation: {
        format: validation.format,
        formatLabel: formatSpec.label,
        extensionMismatch: validation.extensionMismatch,
        entryCount: validation.entryCount,
        totalUncompressedBytes: validation.totalUncompressedBytes,
        compressedBytes: validation.compressedBytes,
        checksum,
        minecraftContents: mc,
        sampleEntries: validation.sampleEntries,
      },
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to validate and finalize uploaded backup.',
    });
  } finally {
    if (cleanupStage) {
      fs.rmSync(stageDir, { recursive: true, force: true });
    }
  }
});

// 7. Cancel an in-progress chunked upload
backupsRouter.delete('/servers/:id/backups/uploads/:uploadId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const uploadId = String(req.params['uploadId'] || '');
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;
  const stageDir = getSafeUploadDir(uploadId);
  if (!stageDir || !fs.existsSync(stageDir)) {
    res.json({ cancelled: true });
    return;
  }
  const metaPath = path.join(stageDir, 'session.json');
  if (fs.existsSync(metaPath)) {
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
    if (meta.userId !== req.dbUser!.id && !req.dbUser!.isAdmin) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
  }
  fs.rmSync(stageDir, { recursive: true, force: true });
  res.json({ cancelled: true });
});

// 8. Legacy direct import endpoint (upgraded to support ALL 14 formats via magic-byte detection)
backupsRouter.post(
  '/servers/:id/backups/import',
  requireAuth,
  express.raw({
    type: [
      'application/zip',
      'application/gzip',
      'application/x-tar',
      'application/x-bzip2',
      'application/x-xz',
      'application/zstd',
      'application/x-7z-compressed',
      'application/vnd.rar',
      'application/octet-stream',
    ],
    limit: '100mb',
  }),
  async (req: AuthRequest, res) => {
    const serverId = parseInt(String(req.params['id']), 10);
    const srv = await requireBackupServerAccess(req, res, serverId);
    if (!srv) return;

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-bk-import-'));
    const tmpFile = path.join(tmpDir, 'upload.bin');

    try {
      let archiveBuffer: Buffer;
      let backupName = '';
      let description = '';
      let fileName = '';
      let scope: 'full' | 'world' | 'plugins' | 'config' = 'full';

      if (Buffer.isBuffer(req.body)) {
        archiveBuffer = req.body;
        fileName = String(req.query['filename'] || req.query['name'] || 'imported-backup').slice(0, 240);
        backupName = String(req.query['name'] || stripArchiveExtension(fileName) || 'Imported Backup').slice(0, 120);
        description = String(req.query['description'] || '').slice(0, 240);
        const qScope = String(req.query['scope'] || 'full');
        scope = (['full', 'world', 'plugins', 'config'].includes(qScope) ? qScope : 'full') as typeof scope;
      } else {
        const schema = z.object({
          name: z.string().min(1).max(120),
          fileName: z.string().max(240).optional(),
          description: z.string().max(240).optional(),
          scope: z.enum(['full', 'world', 'plugins', 'config']).default('full'),
          archiveBase64: z.string().min(4),
        });
        const parsed = schema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: 'Provide a valid backup archive upload or base64 payload.' });
          return;
        }
        backupName = parsed.data.name;
        fileName = parsed.data.fileName || parsed.data.name;
        description = parsed.data.description ?? '';
        scope = parsed.data.scope;
        archiveBuffer = Buffer.from(parsed.data.archiveBase64, 'base64');
      }

      if (archiveBuffer.length === 0 || archiveBuffer.length > MAX_DIRECT_IMPORT_BYTES) {
        res.status(400).json({ error: 'Direct import size must be between 1 byte and 100 MB. Use chunked upload for files up to 2 GB.' });
        return;
      }

      fs.writeFileSync(tmpFile, archiveBuffer, { mode: 0o600 });
      const validation = await validateArchiveFile(tmpFile, { originalFilename: fileName });
      if (!validation.valid || !validation.format) {
        res.status(400).json({
          error: validation.error || 'Archive failed format or integrity verification.',
          errorCode: validation.errorCode || 'CORRUPT_ARCHIVE',
        });
        return;
      }

      const formatSpec = FORMAT_BY_ID[validation.format];
      const checksum = await sha256File(tmpFile);
      const [row] = await db
        .insert(backups)
        .values({
          serverId: srv.id,
          name: backupName.trim() || 'Imported Backup',
          description: description || `Imported ${formatSpec.label} (${validation.entryCount} entries validated)`,
          scope,
          sizeBytes: archiveBuffer.length,
          checksum,
          archiveFormat: validation.format,
          sourceType: 'import',
          progressPercent: 95,
          status: 'pending',
        })
        .returning();

      const filename = `backup-${row.id}-${checksum.slice(0, 12)}${formatSpec.primaryExt}`;
      let finalStoragePath = `local:${filename}`;
      let persisted: { sizeBytes: number; checksum: string };

      if (shouldUseGcsForNewImports()) {
        const gcsPath = buildGcsStoragePath(srv.id, filename);
        if (!gcsPath) {
          await db
            .update(backups)
            .set({ status: 'failed', progressPercent: 0, errorMessage: 'Invalid GCS backup storage destination.' })
            .where(eq(backups.id, row.id));
          res.status(400).json({ error: 'Invalid GCS backup storage destination.' });
          return;
        }
        try {
          const gcsRes = await uploadFileToGcsStream(tmpFile, gcsPath.slice('gcs:'.length), {
            expectedSizeBytes: archiveBuffer.length,
            expectedSha256: checksum,
            contentType: formatSpec.mimeType,
            serverId: srv.id,
            backupId: row.id,
            archiveFormat: validation.format,
          });
          persisted = { sizeBytes: gcsRes.sizeBytes, checksum: gcsRes.sha256 };
          finalStoragePath = gcsPath;
        } catch (gcsErr) {
          const msg = gcsErr instanceof Error ? gcsErr.message : 'Failed to upload archive to Google Cloud Storage.';
          await db
            .update(backups)
            .set({ status: 'failed', progressPercent: 0, errorMessage: msg })
            .where(eq(backups.id, row.id));
          res.status(503).json({ error: `Persistent GCS upload failed: ${msg}`, code: 'GCS_UPLOAD_FAILED' });
          return;
        }
      } else {
        const serverDir = getSafeServerBackupDir(srv.id);
        const targetPath = path.resolve(serverDir, filename);
        if (!targetPath.startsWith(serverDir + path.sep)) {
          await db
            .update(backups)
            .set({ status: 'failed', progressPercent: 0, errorMessage: 'Invalid backup storage destination.' })
            .where(eq(backups.id, row.id));
          res.status(400).json({ error: 'Invalid backup storage destination.' });
          return;
        }
        try {
          persisted = persistBackupFileAtomically(tmpFile, targetPath, archiveBuffer.length, checksum);
        } catch (persistErr) {
          const msg = persistErr instanceof Error ? persistErr.message : 'Failed to store archive durably on disk.';
          await db
            .update(backups)
            .set({ status: 'failed', progressPercent: 0, errorMessage: msg })
            .where(eq(backups.id, row.id));
          throw persistErr;
        }
      }

      const [updated] = await db
        .update(backups)
        .set({
          storagePath: finalStoragePath,
          sizeBytes: persisted.sizeBytes,
          checksum: persisted.checksum,
          progressPercent: 100,
          status: 'verified',
          errorMessage: '',
        })
        .where(eq(backups.id, row.id))
        .returning();

      await recordAuditLog({
        userId: req.dbUser!.id,
        actorEmail: req.dbUser!.email,
        action: 'backup.import',
        resourceType: 'backup',
        resourceId: String(updated.id),
        details: {
          serverId: srv.id,
          storageBackend: finalStoragePath.startsWith('gcs:') ? 'gcs' : 'local',
          format: validation.format,
          sizeBytes: archiveBuffer.length,
          checksum,
          entryCount: validation.entryCount,
        },
      });

      res.status(201).json({
        ok: true,
        backup: updated,
        validation: {
          format: validation.format,
          formatLabel: formatSpec.label,
          entryCount: validation.entryCount,
          totalUncompressedBytes: validation.totalUncompressedBytes,
          checksum,
          minecraftContents: validation.minecraftContents,
        },
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to validate and store imported backup.' });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
);

// 9. Inspect backup contents (worlds, plugins, mods, configs, databases, sample entries)
backupsRouter.get('/servers/:id/backups/:backupId/inspect', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const storageRoot = getStoragePaths().root;
  const cls = classifyBackupStoragePath(srv.id, bk.storagePath);
  if (cls.location === 'vps_volume' || cls.location === 'vps_agent_store') {
    const info = inspectControlPlaneBackupOnDisk(bk, storageRoot, { computeChecksum: false });
    res.status(409).json({
      error: `Backup #${bk.id} is stored on the remote VPS node (${bk.storagePath}). Remote content inspection is not available from the control plane, but TM Node Agent verifies existence, exact size, and SHA-256 before restoring.`,
      code: 'REMOTE_VPS_ARCHIVE',
      storageInfo: info,
    });
    return;
  }

  if (cls.location === 'gcs' && cls.relativeKey) {
    const ext = FORMAT_BY_ID[bk.archiveFormat as ArchiveFormatId]?.primaryExt || '.bin';
    let dl: { filePath: string; sizeBytes: number; sha256: string; cleanup: () => void } | null = null;
    try {
      dl = await downloadGcsObjectToTempFile(cls.relativeKey, ext);
      const info = inspectGcsBackupObject(
        bk,
        { exists: true, sizeBytes: dl.sizeBytes, sha256: dl.sha256 },
        { gcsConfigured: true, verifiedStreamSha256: dl.sha256 }
      );
      if (info.state !== 'available') {
        res.status(409).json({
          error: info.restoreBlockReason || 'GCS archive failed integrity verification.',
          code: info.state.toUpperCase(),
          recoveryHint: info.recoveryHint,
          storageInfo: info,
        });
        return;
      }
      const validation = await validateArchiveFile(dl.filePath, {
        originalFilename: `${bk.name}.${bk.archiveFormat}`,
        skipIntegrityTest: bk.status === 'verified',
      });
      res.json({ backupId: bk.id, name: bk.name, storageInfo: info, validation });
    } catch (err) {
      res.status(503).json({
        error: err instanceof Error ? err.message : 'Failed to inspect archive from Google Cloud Storage.',
        code: 'GCS_INSPECT_FAILED',
      });
    } finally {
      dl?.cleanup();
    }
    return;
  }

  const info = await inspectControlPlaneBackupOnDiskAsync(bk, storageRoot, { computeChecksum: true });
  const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
  if (!filePath || !info.fileExists || info.state !== 'available') {
    res.status(info.state === 'size_mismatch' || info.state === 'checksum_mismatch' ? 409 : 404).json({
      error: info.restoreBlockReason || 'Backup file could not be located in storage.',
      code: info.state === 'missing' ? 'ARCHIVE_MISSING_IN_STORAGE' : info.state.toUpperCase(),
      recoveryHint: info.recoveryHint,
      storageInfo: info,
    });
    return;
  }
  const validation = await validateArchiveFile(filePath, {
    originalFilename: `${bk.name}.${bk.archiveFormat}`,
    skipIntegrityTest: bk.status === 'verified',
  });
  res.json({ backupId: bk.id, name: bk.name, storageInfo: info, validation });
});

// 9b. Verify a backup record against disk (non-destructive; never deletes records or archives)
backupsRouter.post('/servers/:id/backups/:backupId/verify', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }

  const info = await resolveBackupStorageInfoAsync(bk, getStoragePaths().root, { computeChecksum: true });
  if (info.location === 'control_plane' || info.location === 'gcs') {
    if (info.state === 'available') {
      const [updated] = await db
        .update(backups)
        .set({
          status: 'verified',
          errorMessage: '',
          ...(info.actualSizeBytes ? { sizeBytes: info.actualSizeBytes } : {}),
          ...(info.actualChecksum && !isValidSha256Hex(bk.checksum) ? { checksum: info.actualChecksum } : {}),
        })
        .where(and(eq(backups.id, bk.id), eq(backups.serverId, srv.id)))
        .returning();
      res.json({ ok: true, backup: { ...updated, storageInfo: info }, storageInfo: info });
      return;
    }
    const [updated] = await db
      .update(backups)
      .set({
        status: 'failed',
        errorMessage: info.restoreBlockReason || 'Archive verification failed.',
      })
      .where(and(eq(backups.id, bk.id), eq(backups.serverId, srv.id)))
      .returning();
    res.status(409).json({ ok: false, error: info.restoreBlockReason, backup: { ...updated, storageInfo: info }, storageInfo: info });
    return;
  }

  res.json({
    ok: info.location === 'vps_volume' || info.location === 'vps_agent_store',
    backup: { ...bk, storageInfo: info },
    storageInfo: info,
    message:
      info.location === 'vps_volume' || info.location === 'vps_agent_store'
        ? 'Path format is valid for the VPS node. Live existence, size, and SHA-256 checks run automatically on the TM Node Agent before restore.'
        : info.restoreBlockReason,
  });
});

// 9c. Non-destructive backup storage reconciliation (scans disk, reports missing/mismatched/orphan files, never deletes!)
backupsRouter.post('/servers/:id/backups/reconcile', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const schema = z.object({ relinkMatching: z.boolean().default(false) });
  const parsed = schema.safeParse(req.body || {});
  const relinkMatching = parsed.success ? parsed.data.relinkMatching : false;

  const storageRoot = getStoragePaths().root;
  const rows = await db
    .select()
    .from(backups)
    .where(eq(backups.serverId, srv.id))
    .orderBy(desc(backups.createdAt));
  const referencedPaths = new Set(rows.map((r) => String(r.storagePath || '').trim()).filter(Boolean));
  const scan = scanServerBackupDirectory(srv.id, storageRoot, referencedPaths);

  const report: Array<{
    backupId: number;
    name: string;
    storagePath: string;
    location: string;
    state: string;
    relinked?: boolean;
    message?: string;
  }> = [];
  let relinkedCount = 0;

  for (const bk of rows) {
    const info = inspectControlPlaneBackupOnDisk(bk, storageRoot, { computeChecksum: true });
    let relinked = false;
    let message = info.restoreBlockReason || info.recoveryHint;

    if (
      relinkMatching &&
      (info.state === 'missing' || info.state === 'invalid_path') &&
      isValidSha256Hex(bk.checksum) &&
      bk.sizeBytes > 0
    ) {
      const match = scan.unlinkedFiles.find(
        (f) => f.sizeBytes === bk.sizeBytes && f.checksum.toLowerCase() === bk.checksum!.trim().toLowerCase()
      );
      if (match) {
        await db
          .update(backups)
          .set({ storagePath: match.storagePath, status: 'verified', errorMessage: '' })
          .where(and(eq(backups.id, bk.id), eq(backups.serverId, srv.id)));
        relinked = true;
        relinkedCount += 1;
        message = `Relinked safely to ${match.storagePath} after exact size & SHA-256 match.`;
      }
    }

    report.push({
      backupId: bk.id,
      name: bk.name,
      storagePath: bk.storagePath || '',
      location: info.location,
      state: relinked ? 'available' : info.state,
      ...(relinked ? { relinked: true } : {}),
      ...(message ? { message } : {}),
    });
  }

  res.json({
    ok: true,
    storageDirExists: scan.exists,
    totalRecords: rows.length,
    relinkedCount,
    orphanedFiles: scan.unlinkedFiles.map((f) => ({
      filename: f.filename,
      storagePath: f.storagePath,
      sizeBytes: f.sizeBytes,
      checksum: f.checksum,
    })),
    results: report,
  });
});

// 10. Download / Export backup in original format OR converted to ZIP, TAR.GZ, TAR.ZST, TAR.BZ2, TAR.XZ, TAR, 7Z
backupsRouter.get('/servers/:id/backups/:backupId/download', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const cls = classifyBackupStoragePath(srv.id, bk.storagePath);
  const storedFormatSpec = getFormatSpec(bk.archiveFormat);
  const storedFormat = (storedFormatSpec?.id || 'zip') as ArchiveFormatId;
  const reqFormatRaw = String(req.query['format'] || 'original').toLowerCase().trim();
  const safeStem = sanitizeBackupDownloadName(bk.name, `backup-${bk.id}`);

  if (cls.location === 'vps_volume' || cls.location === 'vps_agent_store') {
    const info = inspectControlPlaneBackupOnDisk(bk, getStoragePaths().root, { computeChecksum: false });
    res.status(409).json({
      error: `This archive is stored on the remote VPS node (${bk.storagePath}). Download it directly from the VPS (SFTP/SSH) or configure off-node GCS/S3 storage.`,
      code: 'REMOTE_VPS_ARCHIVE',
      storageInfo: info,
    });
    return;
  }

  // GCS-backed download/export: stream directly for original format (ZERO RAM /tmp copy!)
  if (cls.location === 'gcs' && cls.relativeKey) {
    const info = await resolveBackupStorageInfoAsync(bk, getStoragePaths().root, { computeChecksum: false });
    if (info.state !== 'available' || !info.fileExists) {
      res.status(info.state === 'size_mismatch' ? 409 : 404).json({
        error: info.restoreBlockReason || 'Backup object could not be located in Google Cloud Storage.',
        code: info.state === 'missing' ? 'ARCHIVE_MISSING_IN_STORAGE' : info.state.toUpperCase(),
        recoveryHint: info.recoveryHint,
        storageInfo: info,
      });
      return;
    }

    if (!reqFormatRaw || reqFormatRaw === 'original' || reqFormatRaw === storedFormat) {
      const spec = FORMAT_BY_ID[storedFormat] || FORMAT_BY_ID.zip;
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', spec.mimeType);
      res.setHeader('Content-Disposition', `attachment; filename="${safeStem}${spec.primaryExt}"`);
      if (info.actualSizeBytes) res.setHeader('Content-Length', String(info.actualSizeBytes));
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-TM-Archive-Format', spec.id);
      const rs = createGcsReadStream(cls.relativeKey);
      rs.on('error', () => {
        if (!res.headersSent) res.status(503).json({ error: 'Failed to stream backup from Google Cloud Storage.' });
        else res.end();
      });
      rs.pipe(res);
      return;
    }

    const targetSpec = getFormatSpec(reqFormatRaw);
    if (!targetSpec || !targetSpec.canExport) {
      res.status(400).json({
        error: `Unsupported export format "${reqFormatRaw}". Supported export formats: ${EXPORT_FORMAT_SPECS.map((f) => f.id).join(', ')}.`,
      });
      return;
    }

    const dl = await downloadGcsObjectToTempFile(cls.relativeKey, FORMAT_BY_ID[storedFormat]?.primaryExt || '.bin');
    try {
      const converted = await convertBackupForExport(
        dl.filePath,
        storedFormat,
        targetSpec.id as ExportFormatId,
        `${safeStem}${FORMAT_BY_ID[storedFormat]?.primaryExt || ''}`
      );
      dl.cleanup();
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Type', converted.mimeType);
      res.setHeader('Content-Disposition', `attachment; filename="${safeStem}${converted.ext}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-TM-Archive-Format', targetSpec.id);
      let cleaned = false;
      const cleanupOnce = () => {
        if (cleaned) return;
        cleaned = true;
        converted.cleanup();
      };
      const rs = fs.createReadStream(converted.outputPath);
      rs.on('close', cleanupOnce);
      rs.on('error', () => {
        cleanupOnce();
        if (!res.headersSent) res.status(500).end();
      });
      res.on('close', cleanupOnce);
      rs.pipe(res);
    } catch (err) {
      dl.cleanup();
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to convert GCS backup to requested export format.',
      });
    }
    return;
  }

  const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
  const info = inspectControlPlaneBackupOnDisk(bk, getStoragePaths().root, { computeChecksum: false });
  if (!filePath || !info.fileExists || info.state !== 'available') {
    res.status(info.state === 'size_mismatch' ? 409 : 404).json({
      error: info.restoreBlockReason || 'Backup file could not be located in control-plane storage.',
      code: info.state === 'missing' ? 'ARCHIVE_MISSING_IN_STORAGE' : info.state.toUpperCase(),
      recoveryHint: info.recoveryHint,
      storageInfo: info,
    });
    return;
  }

  // Fast direct stream when downloading original format
  if (!reqFormatRaw || reqFormatRaw === 'original' || reqFormatRaw === storedFormat) {
    const spec = FORMAT_BY_ID[storedFormat] || FORMAT_BY_ID.zip;
    res.setHeader('Content-Type', spec.mimeType);
    res.setHeader('Content-Disposition', `attachment; filename="${safeStem}${spec.primaryExt}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-TM-Archive-Format', spec.id);
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  const targetSpec = getFormatSpec(reqFormatRaw);
  if (!targetSpec || !targetSpec.canExport) {
    res.status(400).json({
      error: `Unsupported export format "${reqFormatRaw}". Supported export formats: ${EXPORT_FORMAT_SPECS.map((f) => f.id).join(', ')}.`,
    });
    return;
  }

  try {
    const converted = await convertBackupForExport(
      filePath,
      storedFormat,
      targetSpec.id as ExportFormatId,
      `${safeStem}${FORMAT_BY_ID[storedFormat]?.primaryExt || ''}`
    );
    res.setHeader('Content-Type', converted.mimeType);
    res.setHeader('Content-Disposition', `attachment; filename="${safeStem}${converted.ext}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-TM-Archive-Format', targetSpec.id);
    let cleaned = false;
    const cleanupOnce = () => {
      if (cleaned) return;
      cleaned = true;
      converted.cleanup();
    };
    const rs = fs.createReadStream(converted.outputPath);
    rs.on('close', cleanupOnce);
    rs.on('error', () => {
      cleanupOnce();
      if (!res.headersSent) res.status(500).end();
    });
    res.on('close', cleanupOnce);
    rs.pipe(res);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Failed to convert backup to requested export format.',
    });
  }
});

// 11. Rename / update backup metadata
backupsRouter.patch('/servers/:id/backups/:backupId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const schema = z.object({
    name: z.string().min(1).max(120).optional(),
    description: z.string().max(240).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid backup update payload.' });
    return;
  }
  const [updated] = await db
    .update(backups)
    .set({
      ...(parsed.data.name !== undefined ? { name: parsed.data.name.trim() } : {}),
      ...(parsed.data.description !== undefined ? { description: parsed.data.description } : {}),
    })
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  res.json({ backup: updated });
});

// 12. Delete backup record & local archive file
backupsRouter.delete('/servers/:id/backups/:backupId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [deleted] = await db
    .delete(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const deletedCls = classifyBackupStoragePath(srv.id, deleted.storagePath);
  if (deletedCls.location === 'gcs' && deletedCls.relativeKey) {
    try {
      await deleteGcsObjectSafe(deletedCls.relativeKey);
    } catch {
      // Best-effort GCS cleanup on explicit delete
    }
  } else {
    const localPath = resolveSafeBackupFile(srv.id, deleted.storagePath);
    if (localPath && fs.existsSync(localPath)) {
      try {
        fs.unlinkSync(localPath);
      } catch {
        // Best-effort cleanup
      }
    }
  }
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'backup.delete',
    resourceType: 'backup',
    resourceId: String(backupId),
    details: { serverId: srv.id, name: deleted.name },
  });
  res.json({ deleted: true });
});

// 12b. Restore preflight (verifies archive existence, exact size, SHA-256, entries/symlinks, node/agent compatibility, and previews contents to be replaced)
backupsRouter.get('/servers/:id/backups/:backupId/restore-preflight', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }

  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }

  const storageRoot = getStoragePaths().root;
  const [storageInfo, restoreCtx] = await Promise.all([
    resolveBackupStorageInfoAsync(bk, storageRoot, { computeChecksum: true }),
    getServerRestoreContext(srv),
  ]);

  let validation: {
    format: string | null;
    formatLabel: string;
    entryCount: number;
    totalUncompressedBytes: number;
    compressedBytes: number;
    minecraftContents: {
      worlds: string[];
      hasPlugins: boolean;
      hasMods: boolean;
      hasConfigs: boolean;
      hasDatabases: boolean;
      hasServerJar: boolean;
    };
    sampleEntries: string[];
  } | null = null;
  let archiveValidationError: string | null | undefined = undefined;

  if (storageInfo.location === 'control_plane' && storageInfo.state === 'available') {
    const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
    if (filePath) {
      const val = await validateArchiveFile(filePath, {
        originalFilename: `${bk.name}.${bk.archiveFormat}`,
        skipIntegrityTest: true,
      });
      if (!val.valid || !val.format) {
        archiveValidationError = val.error || 'Archive failed entry safety or integrity verification.';
      } else {
        archiveValidationError = null;
        const spec = FORMAT_BY_ID[val.format];
        validation = {
          format: val.format,
          formatLabel: spec?.label || val.format.toUpperCase(),
          entryCount: val.entryCount,
          totalUncompressedBytes: val.totalUncompressedBytes,
          compressedBytes: val.compressedBytes,
          minecraftContents: val.minecraftContents,
          sampleEntries: val.sampleEntries,
        };
      }
    }
  } else if (storageInfo.location === 'gcs' && storageInfo.state === 'available') {
    // GCS object exact size + streaming SHA-256 already passed above without writing to /tmp.
    // Full entry safety validation also executes in restore-archive before delivery/conversion.
    archiveValidationError = null;
  }

  const eligibility = evaluateBackupRestoreEligibility({
    backup: bk,
    storageInfo,
    nodeAssigned: Boolean(restoreCtx.nodeInfo),
    nodeStatus: restoreCtx.nodeInfo?.effectiveStatus ?? null,
    nodeStatusLabel: restoreCtx.nodeInfo?.effectiveStatusLabel ?? null,
    agentVersion: restoreCtx.nodeInfo?.agentVersion ?? null,
    serverStatus: srv.status,
    activeRestoreOpId: restoreCtx.activeRestoreOp?.id ?? null,
    archiveValidationError,
  });

  res.json({
    ok: true,
    backup: bk,
    storageInfo,
    serverStatus: srv.status,
    nodeInfo: restoreCtx.nodeInfo,
    activeRestoreOp: restoreCtx.activeRestoreOp,
    validation,
    ...eligibility,
  });
});

// 13. Queue backup restore on TM Node Agent (with preflight checks, duplicate-restore guard, control-plane delivery/conversion, and optional pre-restore safety snapshot)
backupsRouter.post('/servers/:id/backups/:backupId/restore', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const schema = z.object({
    confirmOverwrite: z.literal(true),
    createPreRestoreBackup: z.boolean().default(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Explicit confirmation ({ confirmOverwrite: true }) is required to restore.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }

  const storageRoot = getStoragePaths().root;
  const [storageInfo, restoreCtx] = await Promise.all([
    resolveBackupStorageInfoAsync(bk, storageRoot, { computeChecksum: true }),
    getServerRestoreContext(srv),
  ]);

  let archiveValidationError: string | null | undefined = undefined;
  if (storageInfo.location === 'control_plane' && storageInfo.state === 'available') {
    const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
    if (!filePath) {
      archiveValidationError = 'Backup path failed directory confinement check.';
    } else {
      const val = await validateArchiveFile(filePath, {
        originalFilename: `${bk.name}.${bk.archiveFormat}`,
        skipIntegrityTest: true,
      });
      archiveValidationError = val.valid && val.format
        ? null
        : val.error || 'Archive failed entry safety or integrity verification.';
    }
  } else if (storageInfo.location === 'gcs' && storageInfo.state === 'available') {
    archiveValidationError = null;
  }

  const eligibility = evaluateBackupRestoreEligibility({
    backup: bk,
    storageInfo,
    nodeAssigned: Boolean(restoreCtx.nodeInfo),
    nodeStatus: restoreCtx.nodeInfo?.effectiveStatus ?? null,
    nodeStatusLabel: restoreCtx.nodeInfo?.effectiveStatusLabel ?? null,
    agentVersion: restoreCtx.nodeInfo?.agentVersion ?? null,
    serverStatus: srv.status,
    activeRestoreOpId: restoreCtx.activeRestoreOp?.id ?? null,
    archiveValidationError,
  });

  if (!eligibility.eligible || !restoreCtx.node) {
    const statusCode =
      storageInfo.state === 'missing'
        ? 404
        : storageInfo.state === 'invalid_path' || storageInfo.state === 'symlink_blocked'
          ? 400
          : !restoreCtx.node || restoreCtx.nodeInfo?.effectiveStatus !== 'online'
            ? 503
            : 409;
    res.status(statusCode).json({
      error: eligibility.primaryReason || 'Backup archive is not eligible for restore.',
      code:
        storageInfo.state === 'missing'
          ? 'ARCHIVE_MISSING_IN_STORAGE'
          : archiveValidationError
            ? 'ARCHIVE_SAFETY_CHECK_FAILED'
            : restoreCtx.activeRestoreOp
              ? 'RESTORE_ALREADY_IN_PROGRESS'
              : eligibility.minAgentVersion
                ? 'RESTORE_PREFLIGHT_FAILED'
                : storageInfo.state.toUpperCase(),
      blockers: eligibility.blockers,
      warnings: eligibility.warnings,
      recoveryHint: storageInfo.recoveryHint,
      storageInfo,
      eligibility,
    });
    return;
  }

  const isControlPlaneDelivery =
    eligibility.deliveryMode === 'control_plane_stream' ||
    eligibility.deliveryMode === 'control_plane_convert_stream';
  const deliveryFormat = eligibility.requiresConversion
    ? eligibility.conversionTargetFormat || 'tar.gz'
    : bk.archiveFormat;

  const outcome = await db.transaction(async (tx) => {
    const existingActive = await tx
      .select({ id: nodeOperations.id })
      .from(nodeOperations)
      .where(
        and(
          eq(nodeOperations.serverId, srv.id),
          eq(nodeOperations.operationType, 'backup.restore'),
          inArray(nodeOperations.status, ['queued', 'dispatched'])
        )
      )
      .limit(1);
    if (existingActive.length > 0) {
      return { conflict: true as const, activeOpId: existingActive[0].id };
    }

    let preRestoreBackup: typeof backups.$inferSelect | null = null;
    if (parsed.data.createPreRestoreBackup) {
      const [inserted] = await tx
        .insert(backups)
        .values({
          serverId: srv.id,
          name: `Pre-Restore (${bk.name})`.slice(0, 120),
          description: `Automatic safety snapshot created before restoring backup #${bk.id} ("${bk.name}").`.slice(0, 240),
          scope: 'full',
          archiveFormat: 'zip',
          sourceType: 'agent',
          isAutomatic: true,
          progressPercent: 5,
          status: 'pending',
        })
        .returning();
      preRestoreBackup = inserted;
    }

    const basePayload: Record<string, unknown> = {
      serverId: srv.id,
      backupId: bk.id,
      archivePath: bk.storagePath,
      archiveFormat: deliveryFormat,
      sourceArchiveFormat: bk.archiveFormat,
      archiveSource: isControlPlaneDelivery ? 'control_plane' : 'vps_local',
      scope: bk.scope,
      ...(bk.sizeBytes > 0 ? { expectedSizeBytes: bk.sizeBytes } : {}),
      ...(isValidSha256Hex(bk.checksum) ? { expectedChecksum: bk.checksum.trim().toLowerCase() } : {}),
      createPreRestoreBackup: Boolean(preRestoreBackup),
      ...(preRestoreBackup ? { preRestoreBackupId: preRestoreBackup.id } : {}),
    };

    const [op] = await tx
      .insert(nodeOperations)
      .values({
        nodeId: restoreCtx.node!.id,
        serverId: srv.id,
        operationType: 'backup.restore',
        status: 'queued',
        payload: basePayload,
        requestedByUserId: req.dbUser!.id,
      })
      .returning();

    if (isControlPlaneDelivery) {
      const downloadPath = `/api/agent/operations/${op.id}/restore-archive`;
      await tx
        .update(nodeOperations)
        .set({
          payload: {
            ...basePayload,
            downloadPath,
            requiresConversion: eligibility.requiresConversion,
          },
        })
        .where(eq(nodeOperations.id, op.id));
    }

    return { conflict: false as const, op, preRestoreBackup };
  });

  if (outcome.conflict) {
    res.status(409).json({
      error: `Restore operation #${outcome.activeOpId} is already in progress for this server.`,
      code: 'RESTORE_ALREADY_IN_PROGRESS',
    });
    return;
  }

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'backup.restore.queue',
    resourceType: 'backup',
    resourceId: String(bk.id),
    details: {
      serverId: srv.id,
      operationId: outcome.op.id,
      deliveryMode: eligibility.deliveryMode,
      requiresConversion: eligibility.requiresConversion,
      deliveryFormat,
      preRestoreBackupId: outcome.preRestoreBackup?.id ?? null,
    },
  });

  const convNote = eligibility.requiresConversion
    ? ` (${String(bk.archiveFormat).toUpperCase()} will be converted safely to ${String(deliveryFormat).toUpperCase()} for delivery)`
    : '';
  res.status(201).json({
    ok: true,
    operationId: outcome.op.id,
    deliveryMode: eligibility.deliveryMode,
    preRestoreBackup: outcome.preRestoreBackup,
    warnings: eligibility.warnings,
    message: outcome.preRestoreBackup
      ? `Restore queued (#${outcome.op.id}) for "${bk.name}"${convNote} with automatic pre-restore safety backup #${outcome.preRestoreBackup.id}.`
      : `Restore queued (#${outcome.op.id}) for backup "${bk.name}"${convNote}.`,
  });
});
