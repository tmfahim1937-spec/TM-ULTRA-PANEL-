// Universal Backup Import & Export API Routes
// Supports chunked streaming uploads up to configurable 2 GB limit (BACKUP_MAX_UPLOAD_BYTES),
// magic-byte format detection for 14 archive formats, integrity/security validation,
// destination server selection, inspection, and multi-format export (ZIP, TAR, TAR.GZ, TAR.BZ2, TAR.XZ, TAR.ZST, 7Z).

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { and, desc, eq } from 'drizzle-orm';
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
import { computeEffectiveNodeStatus, formatNodeStatusLabel } from '../../utils/controlPlane.ts';
import { convertBackupForExport, sha256File, validateArchiveFile } from '../archiveEngine.ts';

export const backupsRouter = express.Router();

const BACKUP_STORAGE_ROOT = path.resolve(process.cwd(), 'data', 'backups');
const UPLOAD_STAGING_ROOT = path.resolve(BACKUP_STORAGE_ROOT, '.uploads');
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
  const dir = path.resolve(BACKUP_STORAGE_ROOT, `srv-${serverId}`);
  if (!dir.startsWith(BACKUP_STORAGE_ROOT + path.sep)) {
    throw new Error('Backup storage path escaped root.');
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function resolveSafeBackupFile(serverId: number, storagePath: string): string | null {
  if (!storagePath || !storagePath.startsWith('local:')) return null;
  const filename = storagePath.slice('local:'.length);
  if (!/^backup-\d+-[a-f0-9]+\.(zip|tar\.gz|tar\.bz2|tar\.xz|tar\.zst|tar|gz|bz2|xz|zst|7z|rar)$/.test(filename)) {
    return null;
  }
  const dir = path.resolve(BACKUP_STORAGE_ROOT, `srv-${serverId}`);
  const full = path.resolve(dir, filename);
  if (!full.startsWith(dir + path.sep)) return null;
  return full;
}

function getSafeUploadDir(uploadId: string): string | null {
  if (!UPLOAD_ID_RE.test(uploadId)) return null;
  fs.mkdirSync(UPLOAD_STAGING_ROOT, { recursive: true, mode: 0o700 });
  const dir = path.resolve(UPLOAD_STAGING_ROOT, uploadId);
  if (!dir.startsWith(UPLOAD_STAGING_ROOT + path.sep)) return null;
  return dir;
}

interface UploadSessionMeta {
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
  createdAtMs: number;
}

function cleanupExpiredUploadSessions() {
  try {
    if (!fs.existsSync(UPLOAD_STAGING_ROOT)) return;
    const now = Date.now();
    for (const name of fs.readdirSync(UPLOAD_STAGING_ROOT)) {
      if (!UPLOAD_ID_RE.test(name)) continue;
      const dir = path.resolve(UPLOAD_STAGING_ROOT, name);
      if (!dir.startsWith(UPLOAD_STAGING_ROOT + path.sep)) continue;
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

// 1. Capabilities endpoint (dynamic limits + format specs)
backupsRouter.get('/backups/capabilities', requireAuth, (_req, res) => {
  const { maxUploadBytes, chunkSizeBytes } = getBackupUploadLimits();
  res.json({
    maxUploadBytes,
    chunkSizeBytes,
    maxDirectImportBytes: MAX_DIRECT_IMPORT_BYTES,
    supportedImportFormats: SUPPORTED_IMPORT_FORMATS,
    supportedExportFormats: EXPORT_FORMAT_SPECS,
  });
});

// 2. List backups for a server
backupsRouter.get('/servers/:id/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireBackupServerAccess(req, res, serverId);
  if (!srv) return;

  const rows = await db
    .select()
    .from(backups)
    .where(eq(backups.serverId, srv.id))
    .orderBy(desc(backups.createdAt));
  const storageUsageBytes = rows.reduce((sum, b) => sum + (b.sizeBytes || 0), 0);
  const [storageCfg] = await db.select().from(backupStorageConfigs).limit(1);
  const { maxUploadBytes, chunkSizeBytes } = getBackupUploadLimits();

  res.json({
    backups: rows,
    storageUsageBytes,
    s3Configured: Boolean((process.env['S3_BUCKET'] || '').trim() && (process.env['S3_ACCESS_KEY_ID'] || '').trim()),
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

// 4. Initialize chunked streaming upload (up to configurable 2 GB limit)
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
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid upload initialization payload.' });
    return;
  }
  if (parsed.data.totalSize > maxUploadBytes) {
    res.status(413).json({
      error: `Archive exceeds the configured upload limit of ${(maxUploadBytes / (1024 * 1024 * 1024)).toFixed(2)} GB.`,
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
    createdAtMs: Date.now(),
  };

  fs.writeFileSync(path.join(stageDir, 'session.json'), JSON.stringify(meta), { mode: 0o600 });
  fs.writeFileSync(path.join(stageDir, 'part.bin'), Buffer.alloc(0), { mode: 0o600 });

  res.status(201).json({
    uploadId,
    serverId: srv.id,
    chunkSizeBytes,
    totalChunks,
    maxUploadBytes,
  });
});

// 5. Append one binary chunk to staging file (streaming to disk, bounded memory)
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

    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
    if (meta.userId !== req.dbUser!.id || meta.serverId !== srv.id) {
      res.status(403).json({ error: 'Upload session belongs to another user or server.' });
      return;
    }

    const index = parseInt(String(req.query['index'] ?? ''), 10);
    if (!Number.isInteger(index) || index !== meta.nextChunkIndex) {
      res.status(409).json({
        error: `Unexpected chunk index ${String(req.query['index'])} (expected ${meta.nextChunkIndex}).`,
        expectedIndex: meta.nextChunkIndex,
      });
      return;
    }

    if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
      res.status(400).json({ error: 'Chunk body must be non-empty binary data (application/octet-stream).' });
      return;
    }
    if (req.body.length > meta.chunkSizeBytes) {
      res.status(413).json({ error: `Chunk exceeds session chunk size (${meta.chunkSizeBytes} bytes).` });
      return;
    }
    if (meta.bytesReceived + req.body.length > meta.totalSize) {
      res.status(400).json({ error: 'Uploaded chunk exceeds declared total file size.' });
      return;
    }

    // Append atomically at the exact file offset
    const fd = fs.openSync(partPath, 'r+');
    try {
      fs.writeSync(fd, req.body, 0, req.body.length, meta.bytesReceived);
    } finally {
      fs.closeSync(fd);
    }

    meta.bytesReceived += req.body.length;
    meta.nextChunkIndex += 1;
    fs.writeFileSync(metaPath, JSON.stringify(meta), { mode: 0o600 });

    res.json({
      ok: true,
      uploadId,
      chunkIndex: index,
      bytesReceived: meta.bytesReceived,
      totalSize: meta.totalSize,
      progressPercent: Math.round((meta.bytesReceived / meta.totalSize) * 100),
      nextChunkIndex: meta.nextChunkIndex,
    });
  }
);

// 6. Complete chunked upload: magic-byte detect -> integrity/security validate -> store + record in PostgreSQL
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
    const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as UploadSessionMeta;
    if (meta.userId !== req.dbUser!.id || meta.serverId !== srv.id) {
      cleanupStage = false;
      res.status(403).json({ error: 'Upload session belongs to another user or server.' });
      return;
    }

    const st = fs.lstatSync(partPath);
    if (st.size !== meta.totalSize || meta.bytesReceived !== meta.totalSize) {
      cleanupStage = false;
      res.status(400).json({
        error: `Upload is incomplete: received ${st.size} of ${meta.totalSize} bytes.`,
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
    const checksum = await sha256File(partPath);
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
        progressPercent: 100,
        status: 'verified',
      })
      .returning();

    const serverDir = getSafeServerBackupDir(srv.id);
    const filename = `backup-${row.id}-${checksum.slice(0, 12)}${formatSpec.primaryExt}`;
    const targetPath = path.resolve(serverDir, filename);
    if (!targetPath.startsWith(serverDir + path.sep)) {
      await db.delete(backups).where(eq(backups.id, row.id));
      res.status(400).json({ error: 'Invalid backup storage destination.' });
      return;
    }

    fs.chmodSync(partPath, 0o600);
    fs.renameSync(partPath, targetPath);

    const [updated] = await db
      .update(backups)
      .set({ storagePath: `local:${filename}` })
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
          progressPercent: 100,
          status: 'verified',
        })
        .returning();

      const serverDir = getSafeServerBackupDir(srv.id);
      const filename = `backup-${row.id}-${checksum.slice(0, 12)}${formatSpec.primaryExt}`;
      const targetPath = path.resolve(serverDir, filename);
      if (!targetPath.startsWith(serverDir + path.sep)) {
        await db.delete(backups).where(eq(backups.id, row.id));
        res.status(400).json({ error: 'Invalid backup storage destination.' });
        return;
      }
      fs.copyFileSync(tmpFile, targetPath);
      fs.chmodSync(targetPath, 0o600);

      const [updated] = await db
        .update(backups)
        .set({ storagePath: `local:${filename}` })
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
  const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
  if (!filePath || !fs.existsSync(filePath)) {
    res.status(404).json({
      error:
        bk.sourceType === 'agent'
          ? `Backup is stored on remote VPS node (${bk.storagePath || 'agent volume'}). Inspection is available for control-plane archives.`
          : 'Backup file could not be located in storage.',
    });
    return;
  }
  const validation = await validateArchiveFile(filePath, { originalFilename: `${bk.name}.${bk.archiveFormat}` });
  res.json({ backupId: bk.id, name: bk.name, validation });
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
  const filePath = resolveSafeBackupFile(srv.id, bk.storagePath);
  if (!filePath || !fs.existsSync(filePath)) {
    res.status(404).json({
      error:
        bk.sourceType === 'agent'
          ? `This archive is stored on the remote VPS node (${bk.storagePath || 'agent volume'}). Download directly via SFTP or configure off-node S3 storage.`
          : 'Backup file could not be located in control-plane storage.',
    });
    return;
  }

  const storedFormatSpec = getFormatSpec(bk.archiveFormat);
  const storedFormat = (storedFormatSpec?.id || 'zip') as ArchiveFormatId;
  const reqFormatRaw = String(req.query['format'] || 'original').toLowerCase().trim();
  const safeStem = sanitizeBackupDownloadName(bk.name, `backup-${bk.id}`);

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
    const rs = fs.createReadStream(converted.outputPath);
    rs.on('close', () => converted.cleanup());
    rs.on('error', () => converted.cleanup());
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
  const localPath = resolveSafeBackupFile(srv.id, deleted.storagePath);
  if (localPath && fs.existsSync(localPath)) {
    try {
      fs.unlinkSync(localPath);
    } catch {
      // Best-effort cleanup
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

// 13. Queue backup restore on TM Node Agent (with optional automatic pre-restore safety backup, ON by default)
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
  if (!srv.nodeId) {
    res.status(503).json({ error: 'Server must be assigned to an online TM Node Agent VPS before restoring backups.' });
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
    res.status(503).json({ error: `Assigned node is currently ${formatNodeStatusLabel(eff)}.` });
    return;
  }

  let preRestoreBackup: typeof backups.$inferSelect | null = null;
  if (parsed.data.createPreRestoreBackup) {
    const [inserted] = await db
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

  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: srv.id,
      operationType: 'backup.restore',
      status: 'queued',
      payload: {
        serverId: srv.id,
        backupId: bk.id,
        archivePath: bk.storagePath,
        archiveFormat: bk.archiveFormat,
        scope: bk.scope,
        createPreRestoreBackup: Boolean(preRestoreBackup),
        ...(preRestoreBackup ? { preRestoreBackupId: preRestoreBackup.id } : {}),
      },
      requestedByUserId: req.dbUser!.id,
    })
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'backup.restore.queue',
    resourceType: 'backup',
    resourceId: String(bk.id),
    details: {
      serverId: srv.id,
      operationId: op.id,
      preRestoreBackupId: preRestoreBackup?.id ?? null,
    },
  });

  res.status(201).json({
    ok: true,
    operationId: op.id,
    preRestoreBackup,
    message: preRestoreBackup
      ? `Restore queued (#${op.id}) for "${bk.name}" with automatic pre-restore safety backup #${preRestoreBackup.id}.`
      : `Restore queued (#${op.id}) for backup "${bk.name}".`,
  });
});
