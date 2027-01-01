// Real MySQL/MariaDB Database Provisioning, Credentials, Health Check, Backup (.sql.gz) & Restore API
// Mounted BEFORE apiRouter in server.ts so it handles all /servers/:id/databases* endpoints.

import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { and, desc, eq, sql } from 'drizzle-orm';
import { z } from 'zod';
import { db } from '../../db/index.ts';
import { serverDatabaseBackups, serverDatabases, servers, subusers } from '../../db/schema.ts';
import { recordAuditLog } from '../../db/users.ts';
import { requireAuth, type AuthRequest } from '../../middleware/auth.ts';
import { decryptSecret, encryptSecret } from '../crypto.ts';
import {
  DOCKER_MARIADB_SETUP_SNIPPET,
  checkDatabaseEngineHealth,
  dropRealDatabase,
  exportDatabaseSqlDump,
  generateDatabasePassword,
  generatePluginSnippets,
  getProvisionDbConfig,
  hashPasswordScrypt,
  measureDatabaseSizeMb,
  normalizePrivilegeProfile,
  provisionRealDatabase,
  restoreDatabaseSqlDump,
  testCustomerDatabaseConnection,
  updateRealDatabaseUser,
  validateRemoteHostPattern,
  validateSqlIdentifier,
} from '../databaseEngine.ts';

export const databasesRouter = express.Router();

const DB_BACKUP_ROOT = path.resolve(process.cwd(), 'data', 'db-backups');

function getSafeDbBackupDir(serverId: number): string {
  const dir = path.resolve(DB_BACKUP_ROOT, `srv-${serverId}`);
  if (!dir.startsWith(DB_BACKUP_ROOT + path.sep)) {
    throw new Error('Invalid database backup storage path.');
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function resolveSafeDbBackupFile(serverId: number, storagePath: string): string | null {
  if (!storagePath || !storagePath.startsWith('local-db:')) return null;
  const filename = storagePath.slice('local-db:'.length);
  if (!/^db-\d+-\d+\.sql\.gz$/.test(filename)) return null;
  const dir = path.resolve(DB_BACKUP_ROOT, `srv-${serverId}`);
  const full = path.resolve(dir, filename);
  if (!full.startsWith(dir + path.sep)) return null;
  return full;
}

function sanitizeDbRow(row: typeof serverDatabases.$inferSelect, backupCount = 0) {
  return {
    id: row.id,
    serverId: row.serverId,
    name: row.name,
    hostname: row.hostname,
    port: row.port,
    username: row.username,
    remoteAccess: row.remoteAccess,
    privileges: row.privileges,
    engineType: row.engineType,
    status: row.status,
    errorMessage: row.errorMessage,
    sizeMb: row.sizeMb,
    hasStoredCredential: Boolean(row.encryptedPassword),
    backupCount,
    lastHealthCheckAt: row.lastHealthCheckAt,
    lastBackupAt: row.lastBackupAt,
    createdAt: row.createdAt,
  };
}

async function requireDbAccess(
  req: AuthRequest,
  res: express.Response,
  serverId: number,
  perm: 'databases.read' | 'databases.manage' = 'databases.manage'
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
  if (
    sub &&
    Array.isArray(sub.permissions) &&
    (sub.permissions.includes(perm) || sub.permissions.includes('databases.manage'))
  ) {
    return srv;
  }
  res.status(403).json({ error: `You do not have ${perm} permission for this server.` });
  return null;
}

// 1. Check live MySQL/MariaDB provisioning engine health
databasesRouter.get('/servers/:id/databases/health', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.read');
  if (!srv) return;
  const health = await checkDatabaseEngineHealth();
  res.json({ health });
});

// 2. List databases for a server
databasesRouter.get('/servers/:id/databases', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.read');
  if (!srv) return;

  const cfg = getProvisionDbConfig();
  const rows = await db
    .select()
    .from(serverDatabases)
    .where(eq(serverDatabases.serverId, srv.id))
    .orderBy(desc(serverDatabases.createdAt));

  const countsRaw = await db
    .select({
      databaseId: serverDatabaseBackups.databaseId,
      cnt: sql<number>`count(*)::int`,
    })
    .from(serverDatabaseBackups)
    .where(eq(serverDatabaseBackups.serverId, srv.id))
    .groupBy(serverDatabaseBackups.databaseId);

  const countMap = new Map<number, number>();
  for (const c of countsRaw) countMap.set(c.databaseId, Number(c.cnt || 0));

  res.json({
    databases: rows.map((r) => sanitizeDbRow(r, countMap.get(r.id) || 0)),
    engineConfigured: cfg.configured,
    engineType: cfg.engineType,
    engineHost: cfg.publicHost || '',
    enginePort: cfg.port,
    dockerSetupSnippet: DOCKER_MARIADB_SETUP_SNIPPET,
  });
});

// 3. Provision a real MySQL/MariaDB database (with AES-256-GCM encrypted password & honest fallback)
databasesRouter.post('/servers/:id/databases', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv) return;

  const schema = z.object({
    name: z.string().trim().min(2).max(40),
    remoteAccess: z.string().trim().max(64).default('%'),
    privileges: z.enum(['ALL PRIVILEGES', 'READ/WRITE', 'READ ONLY']).default('ALL PRIVILEGES'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid database request. Use 2–40 alphanumeric/underscore characters.' });
    return;
  }

  const rawSlug = parsed.data.name.toLowerCase().replace(/[^a-z0-9_]/g, '_').slice(0, 28);
  const dbName = `s${srv.id}_${rawSlug}`;
  const dbCheck = validateSqlIdentifier(dbName);
  const hostCheck = validateRemoteHostPattern(parsed.data.remoteAccess);
  if (!dbCheck.valid || !hostCheck.valid) {
    res.status(400).json({ error: dbCheck.error || hostCheck.error });
    return;
  }

  const username = `u${srv.id}_${rawSlug}`.slice(0, 32);
  const existing = await db
    .select({ id: serverDatabases.id })
    .from(serverDatabases)
    .where(and(eq(serverDatabases.serverId, srv.id), eq(serverDatabases.name, dbCheck.sanitized)))
    .limit(1);
  if (existing.length > 0) {
    res.status(409).json({ error: `Database "${dbCheck.sanitized}" already exists for this server.` });
    return;
  }

  const cfg = getProvisionDbConfig();
  const plainPassword = generateDatabasePassword();
  const passwordHash = hashPasswordScrypt(plainPassword);
  const encryptedPassword = encryptSecret(plainPassword);
  const privProfile = normalizePrivilegeProfile(parsed.data.privileges);

  let status: 'active' | 'requires_engine' | 'error' = 'requires_engine';
  let errorMessage = '';
  let engineType = cfg.engineType;

  if (cfg.configured) {
    const prov = await provisionRealDatabase({
      dbName: dbCheck.sanitized,
      username,
      password: plainPassword,
      remoteAccess: hostCheck.sanitized,
      privileges: privProfile,
    });
    if (prov.ok) {
      status = 'active';
      engineType = prov.engineType || cfg.engineType;
    } else {
      status = 'error';
      errorMessage = prov.error || 'Database engine provisioning failed.';
    }
  } else {
    errorMessage =
      'MySQL/MariaDB provisioning engine is not configured. Set PROVISION_DB_HOST, PROVISION_DB_ADMIN_USER, and PROVISION_DB_ADMIN_PASSWORD in server environment variables.';
  }

  const [created] = await db
    .insert(serverDatabases)
    .values({
      serverId: srv.id,
      name: dbCheck.sanitized,
      hostname: cfg.publicHost || 'unconfigured',
      port: cfg.port,
      username,
      remoteAccess: hostCheck.sanitized,
      privileges: privProfile,
      engineType,
      status,
      passwordHash,
      encryptedPassword,
      errorMessage,
      sizeMb: 0,
      lastHealthCheckAt: cfg.configured ? new Date() : null,
    })
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.create',
    resourceType: 'database',
    resourceId: String(created.id),
    details: { serverId: srv.id, name: created.name, status: created.status, engineType },
  });

  res.status(status === 'error' ? 502 : 201).json({
    database: sanitizeDbRow(created, 0),
    generatedPassword: plainPassword,
    engineConfigured: cfg.configured,
    snippets: generatePluginSnippets({
      hostname: created.hostname,
      port: created.port,
      database: created.name,
      username: created.username,
      password: plainPassword,
    }),
    ...(status === 'error' ? { error: errorMessage } : {}),
  });
});

// 4. Update privileges or reset password (executes live SQL when engine is configured)
databasesRouter.patch('/servers/:id/databases/:dbId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }

  const schema = z.object({
    privileges: z.enum(['ALL PRIVILEGES', 'READ/WRITE', 'READ ONLY']).optional(),
    resetPassword: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid database update payload.' });
    return;
  }

  const [existing] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  if (!existing) {
    res.status(404).json({ error: 'Database not found.' });
    return;
  }

  const cfg = getProvisionDbConfig();
  const nextPriv = parsed.data.privileges ? normalizePrivilegeProfile(parsed.data.privileges) : undefined;
  const newPlainPassword = parsed.data.resetPassword ? generateDatabasePassword() : undefined;

  let nextStatus = existing.status;
  let nextErr = existing.errorMessage;
  if (cfg.configured && existing.status !== 'requires_engine') {
    const sync = await updateRealDatabaseUser({
      dbName: existing.name,
      username: existing.username,
      remoteAccess: existing.remoteAccess,
      privileges: nextPriv,
      newPassword: newPlainPassword,
    });
    if (!sync.ok) {
      res.status(502).json({ error: sync.error || 'Failed to sync changes to MySQL/MariaDB.' });
      return;
    }
    nextStatus = 'active';
    nextErr = '';
  }

  const [updated] = await db
    .update(serverDatabases)
    .set({
      ...(nextPriv ? { privileges: nextPriv } : {}),
      ...(newPlainPassword
        ? {
            passwordHash: hashPasswordScrypt(newPlainPassword),
            encryptedPassword: encryptSecret(newPlainPassword),
          }
        : {}),
      status: nextStatus,
      errorMessage: nextErr,
    })
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: newPlainPassword ? 'database.password_reset' : 'database.privileges_update',
    resourceType: 'database',
    resourceId: String(dbId),
    details: { serverId: srv.id, name: existing.name, privileges: nextPriv ?? existing.privileges },
  });

  res.json({
    database: sanitizeDbRow(updated),
    ...(newPlainPassword ? { generatedPassword: newPlainPassword } : {}),
  });
});

// 5. Test live customer database connection & update real disk size
databasesRouter.post('/servers/:id/databases/:dbId/test', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.read');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }

  const [row] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  if (!row) {
    res.status(404).json({ error: 'Database not found.' });
    return;
  }

  const cfg = getProvisionDbConfig();
  if (!cfg.configured) {
    res.json({
      ok: false,
      engineConfigured: false,
      error: 'MySQL/MariaDB provisioning engine is not configured on this control plane.',
    });
    return;
  }

  const decryptedPw = row.encryptedPassword ? decryptSecret(row.encryptedPassword) : null;
  if (!decryptedPw) {
    const sizeMb = await measureDatabaseSizeMb(row.name);
    res.json({
      ok: false,
      engineConfigured: true,
      sizeMb,
      error: 'Stored credential could not be decrypted. Use Reset PW to rotate and re-encrypt the password.',
    });
    return;
  }

  const testRes = await testCustomerDatabaseConnection({
    dbName: row.name,
    username: row.username,
    password: decryptedPw,
  });

  await db
    .update(serverDatabases)
    .set({
      status: testRes.ok ? 'active' : 'error',
      errorMessage: testRes.ok ? '' : testRes.error || 'Connection test failed.',
      ...(typeof testRes.sizeMb === 'number' ? { sizeMb: testRes.sizeMb } : {}),
      lastHealthCheckAt: new Date(),
    })
    .where(eq(serverDatabases.id, row.id));

  res.json({
    ...testRes,
    engineConfigured: true,
  });
});

// 6. Get plugin connection snippets (optional audited ?reveal=true for stored credential)
databasesRouter.get('/servers/:id/databases/:dbId/connection-info', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }

  const [row] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  if (!row) {
    res.status(404).json({ error: 'Database not found.' });
    return;
  }

  const reveal = String(req.query['reveal'] || '') === 'true';
  let revealedPassword: string | undefined;
  let revealNote = '';
  if (reveal) {
    if (!row.encryptedPassword) {
      revealNote = 'No encrypted credential stored yet. Use Reset PW to generate and store one securely.';
    } else {
      const dec = decryptSecret(row.encryptedPassword);
      if (dec) {
        revealedPassword = dec;
        await recordAuditLog({
          userId: req.dbUser!.id,
          actorEmail: req.dbUser!.email,
          action: 'database.credential_reveal',
          resourceType: 'database',
          resourceId: String(row.id),
          details: { serverId: srv.id, name: row.name },
        });
      } else {
        revealNote = 'Encrypted credential cannot be decrypted with current key (rotate via Reset PW).';
      }
    }
  }

  res.json({
    database: sanitizeDbRow(row),
    revealedPassword: revealedPassword || null,
    revealNote,
    snippets: generatePluginSnippets({
      hostname: row.hostname,
      port: row.port,
      database: row.name,
      username: row.username,
      password: revealedPassword,
    }),
  });
});

// 7. List backups for a database
databasesRouter.get('/servers/:id/databases/:dbId/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.read');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }
  const rows = await db
    .select({
      id: serverDatabaseBackups.id,
      databaseId: serverDatabaseBackups.databaseId,
      serverId: serverDatabaseBackups.serverId,
      filename: serverDatabaseBackups.filename,
      sizeBytes: serverDatabaseBackups.sizeBytes,
      checksum: serverDatabaseBackups.checksum,
      status: serverDatabaseBackups.status,
      errorMessage: serverDatabaseBackups.errorMessage,
      createdAt: serverDatabaseBackups.createdAt,
    })
    .from(serverDatabaseBackups)
    .where(and(eq(serverDatabaseBackups.serverId, srv.id), eq(serverDatabaseBackups.databaseId, dbId)))
    .orderBy(desc(serverDatabaseBackups.createdAt));

  res.json({ backups: rows });
});

// 8. Create a real gzipped SQL backup (.sql.gz)
databasesRouter.post('/servers/:id/databases/:dbId/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }

  const [row] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  if (!row) {
    res.status(404).json({ error: 'Database not found.' });
    return;
  }

  const cfg = getProvisionDbConfig();
  if (!cfg.configured) {
    res.status(503).json({
      error: 'Cannot export SQL backup: MySQL/MariaDB provisioning engine is not configured on this control plane.',
    });
    return;
  }

  const ts = Date.now();
  const filename = `db-${row.id}-${ts}.sql.gz`;
  const dir = getSafeDbBackupDir(srv.id);
  const targetPath = path.resolve(dir, filename);

  const dump = await exportDatabaseSqlDump({ dbName: row.name, outputFilePath: targetPath });
  if (!dump.ok) {
    const [failed] = await db
      .insert(serverDatabaseBackups)
      .values({
        databaseId: row.id,
        serverId: srv.id,
        filename,
        status: 'failed',
        errorMessage: dump.error || 'SQL dump failed.',
      })
      .returning();
    res.status(502).json({ error: dump.error || 'SQL dump failed.', backup: failed });
    return;
  }

  const [bk] = await db
    .insert(serverDatabaseBackups)
    .values({
      databaseId: row.id,
      serverId: srv.id,
      filename,
      sizeBytes: dump.sizeBytes,
      checksum: dump.checksum,
      storagePath: `local-db:${filename}`,
      status: 'completed',
    })
    .returning();

  await db
    .update(serverDatabases)
    .set({ lastBackupAt: new Date() })
    .where(eq(serverDatabases.id, row.id));

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.backup.create',
    resourceType: 'database',
    resourceId: String(row.id),
    details: { serverId: srv.id, backupId: bk.id, sizeBytes: dump.sizeBytes, tableCount: dump.tableCount },
  });

  res.status(201).json({ backup: bk, tableCount: dump.tableCount });
});

// 9. Download a .sql.gz database backup
databasesRouter.get('/servers/:id/databases/:dbId/backups/:backupId/download', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId) || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid ID.' });
    return;
  }

  const [bk] = await db
    .select()
    .from(serverDatabaseBackups)
    .where(
      and(
        eq(serverDatabaseBackups.id, backupId),
        eq(serverDatabaseBackups.databaseId, dbId),
        eq(serverDatabaseBackups.serverId, srv.id)
      )
    )
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Database backup not found.' });
    return;
  }
  const filePath = resolveSafeDbBackupFile(srv.id, bk.storagePath);
  if (!filePath || !fs.existsSync(filePath)) {
    res.status(404).json({ error: 'Backup file is no longer available on disk.' });
    return;
  }

  res.setHeader('Content-Type', 'application/gzip');
  res.setHeader('Content-Disposition', `attachment; filename="${bk.filename}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  fs.createReadStream(filePath).pipe(res);
});

// 10. Restore a .sql.gz database backup
databasesRouter.post('/servers/:id/databases/:dbId/backups/:backupId/restore', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId) || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid ID.' });
    return;
  }
  if (!z.object({ confirmOverwrite: z.literal(true) }).safeParse(req.body).success) {
    res.status(400).json({ error: 'Explicit confirmation ({ confirmOverwrite: true }) is required.' });
    return;
  }

  const [row] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  const [bk] = await db
    .select()
    .from(serverDatabaseBackups)
    .where(
      and(
        eq(serverDatabaseBackups.id, backupId),
        eq(serverDatabaseBackups.databaseId, dbId),
        eq(serverDatabaseBackups.serverId, srv.id)
      )
    )
    .limit(1);
  if (!row || !bk) {
    res.status(404).json({ error: 'Database or backup not found.' });
    return;
  }

  const filePath = resolveSafeDbBackupFile(srv.id, bk.storagePath);
  if (!filePath || !fs.existsSync(filePath)) {
    res.status(404).json({ error: 'Backup archive not found on disk.' });
    return;
  }

  const restored = await restoreDatabaseSqlDump({ dbName: row.name, inputFilePath: filePath });
  if (!restored.ok) {
    res.status(502).json({ error: restored.error || 'Database restore failed.' });
    return;
  }

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.backup.restore',
    resourceType: 'database',
    resourceId: String(row.id),
    details: { serverId: srv.id, backupId: bk.id, executedStatements: restored.executedStatements },
  });

  res.json({ ok: true, executedStatements: restored.executedStatements });
});

// 11. Delete a single database backup
databasesRouter.delete('/servers/:id/databases/:dbId/backups/:backupId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId) || !Number.isInteger(backupId)) {
    if (srv) res.status(400).json({ error: 'Invalid ID.' });
    return;
  }

  const [deleted] = await db
    .delete(serverDatabaseBackups)
    .where(
      and(
        eq(serverDatabaseBackups.id, backupId),
        eq(serverDatabaseBackups.databaseId, dbId),
        eq(serverDatabaseBackups.serverId, srv.id)
      )
    )
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Database backup not found.' });
    return;
  }
  const filePath = resolveSafeDbBackupFile(srv.id, deleted.storagePath);
  if (filePath && fs.existsSync(filePath)) {
    try {
      fs.unlinkSync(filePath);
    } catch {
      // ignore cleanup error
    }
  }
  res.json({ deleted: true });
});

// 12. Delete database (drops live MySQL/MariaDB DB/user + removes backup files)
databasesRouter.delete('/servers/:id/databases/:dbId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const srv = await requireDbAccess(req, res, serverId, 'databases.manage');
  if (!srv || !Number.isInteger(dbId)) {
    if (srv) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }

  const [existing] = await db
    .select()
    .from(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)))
    .limit(1);
  if (!existing) {
    res.status(404).json({ error: 'Database not found.' });
    return;
  }

  const cfg = getProvisionDbConfig();
  if (cfg.configured && existing.status !== 'requires_engine') {
    const dropped = await dropRealDatabase({
      dbName: existing.name,
      username: existing.username,
      remoteAccess: existing.remoteAccess,
    });
    if (!dropped.ok) {
      res.status(502).json({ error: dropped.error || 'Failed to drop database on MySQL/MariaDB engine.' });
      return;
    }
  }

  const dbBackups = await db
    .select({ storagePath: serverDatabaseBackups.storagePath })
    .from(serverDatabaseBackups)
    .where(eq(serverDatabaseBackups.databaseId, existing.id));
  for (const b of dbBackups) {
    const p = resolveSafeDbBackupFile(srv.id, b.storagePath);
    if (p && fs.existsSync(p)) {
      try {
        fs.unlinkSync(p);
      } catch {
        // ignore cleanup error
      }
    }
  }

  await db.delete(serverDatabases).where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, srv.id)));

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.delete',
    resourceType: 'database',
    resourceId: String(dbId),
    details: { serverId: srv.id, name: existing.name },
  });

  res.json({ deleted: true });
});
