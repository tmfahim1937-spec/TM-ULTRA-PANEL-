import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { and, desc, eq, gt, inArray, isNull, lt, sql } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  allocations,
  auditLogs,
  backups,
  installationLogs,
  nodeCredentials,
  nodeHealthSnapshots,
  nodeOperations,
  nodes,
  resourceLimits,
  servers,
} from '../../db/schema.ts';
import { recordAuditLog } from '../../db/users.ts';
import { requireAdmin, type AuthRequest } from '../../middleware/auth.ts';
import { hashApiToken } from '../crypto.ts';
import { broadcastConsoleEvent } from '../consoleHub.ts';
import {
  buildDockerContainerSpec,
  computeEffectiveNodeStatus,
  computeObservedTls,
  DEFAULT_SERVERS_ROOT,
  formatNodeStatusLabel,
  HEARTBEAT_RETENTION_DAYS,
  isAllowedOperationType,
  isRegistrationTokenValid,
  isValidAgentTokenFormat,
  isValidDockerVersion,
  isValidRegistrationTokenFormat,
  REGISTRATION_TOKEN_TTL_MS,
  SlidingWindowRateLimiter,
  validateDockerContainerSpec,
  validateOperationResultData,
  validateOperationResultMeta,
  validatePortAllocation,
} from '../../utils/controlPlane.ts';
import { getRequiredJavaVersion } from '../../utils/minecraft.ts';
import { FORMAT_BY_ID, getFormatSpec, type ArchiveFormatId } from '../../utils/archiveFormats.ts';
import {
  classifyBackupStoragePath,
  getBackupStorageRoot,
  inspectControlPlaneBackupOnDiskAsync,
  inspectGcsBackupObject,
  isValidSha256Hex,
  resolveSafeControlPlaneBackupFile,
} from '../../utils/backupStorage.ts';
import { convertBackupForExport, sha256File, validateArchiveFile } from '../archiveEngine.ts';
import {
  createGcsReadStream,
  downloadGcsObjectToTempFile,
  getGcsStorageConfig,
  statGcsObject,
  verifyGcsObjectStreamIntegrity,
} from '../gcsStorage.ts';

export const infraRouter = express.Router();

const registerRateLimiter = new SlidingWindowRateLimiter({ maxRequests: 10, windowMs: 15 * 60 * 1000 });
const heartbeatRateLimiter = new SlidingWindowRateLimiter({ maxRequests: 12, windowMs: 60 * 1000 });
const consoleRateLimiter = new SlidingWindowRateLimiter({ maxRequests: 60, windowMs: 1000 });
const lastSnapshotPruneAtByNode = new Map<number, number>();
const SNAPSHOT_PRUNE_INTERVAL_MS = 10 * 60 * 1000;
const activeRestoreConversions = new Set<string>();

function getClientIp(req: express.Request): string {
  return String(req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
}

interface AgentRequest extends express.Request {
  agentNode?: typeof nodes.$inferSelect;
  agentCredentialId?: number;
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!a || !b || a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
  } catch {
    return false;
  }
}

async function requireAgentAuth(
  req: AgentRequest,
  res: express.Response,
  next: express.NextFunction
): Promise<void> {
  const auth = req.header('authorization') || '';
  if (!auth.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing TM Node Agent Bearer token.' });
    return;
  }
  const rawToken = auth.slice(7).trim();
  if (!isValidAgentTokenFormat(rawToken)) {
    res.status(401).json({ error: 'Malformed TM Node Agent token.' });
    return;
  }
  const tokenHash = hashApiToken(rawToken);
  const [cred] = await db
    .select()
    .from(nodeCredentials)
    .where(
      and(
        eq(nodeCredentials.tokenHash, tokenHash),
        eq(nodeCredentials.tokenType, 'agent_bearer'),
        eq(nodeCredentials.revoked, false)
      )
    )
    .limit(1);

  if (!cred || !timingSafeHexEqual(cred.tokenHash, tokenHash)) {
    res.status(401).json({ error: 'Invalid or revoked TM Node Agent credential.' });
    return;
  }
  if (cred.expiresAt && cred.expiresAt.getTime() <= Date.now()) {
    res.status(401).json({ error: 'Agent credential expired. Re-register this node.' });
    return;
  }

  const [node] = await db.select().from(nodes).where(eq(nodes.id, cred.nodeId)).limit(1);
  if (!node || cred.nodeId !== node.id) {
    res.status(404).json({ error: 'Associated node no longer exists.' });
    return;
  }

  req.agentNode = node;
  req.agentCredentialId = cred.id;
  next();
}

function getAgentReleaseInfo() {
  const agentPath = path.resolve(process.cwd(), 'tm-node-agent', 'agent.mjs');
  const pkgPath = path.resolve(process.cwd(), 'tm-node-agent', 'package.json');
  if (!fs.existsSync(agentPath)) return null;
  const content = fs.readFileSync(agentPath);
  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  let version = '1.1.1';
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      if (typeof pkg.version === 'string' && pkg.version.trim()) version = pkg.version.trim();
    } catch {
      // Fallback to default version
    }
  }
  return { agentPath, content, sha256, version, sizeBytes: content.byteLength };
}

function enrichNode(node: typeof nodes.$inferSelect) {
  const effectiveStatus = computeEffectiveNodeStatus({
    agentStatus: node.agentStatus,
    maintenanceMode: node.maintenanceMode,
    lastHeartbeatAt: node.lastHeartbeatAt,
  });
  return {
    ...node,
    effectiveStatus,
    effectiveStatusLabel: formatNodeStatusLabel(effectiveStatus),
  };
}

// --- Public Safe Static Installer Delivery with Integrity Metadata ---
infraRouter.get('/infra/agent-manifest.json', (_req, res) => {
  const info = getAgentReleaseInfo();
  if (!info) {
    res.status(404).json({ error: 'Agent release unavailable.' });
    return;
  }
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    name: 'tm-node-agent',
    version: info.version,
    sha256: info.sha256,
    sizeBytes: info.sizeBytes,
    filename: 'agent.mjs',
    downloadPath: '/api/infra/agent.mjs',
  });
});

infraRouter.get('/infra/agent.sha256', (_req, res) => {
  const info = getAgentReleaseInfo();
  if (!info) {
    res.status(404).type('text/plain').send('Agent release unavailable.');
    return;
  }
  res.setHeader('Cache-Control', 'no-store');
  res.type('text/plain').send(`${info.sha256}  agent.mjs\n`);
});

infraRouter.get(['/infra/install.sh', '/infra/installer.sh'], (_req, res) => {
  const scriptPath = path.resolve(process.cwd(), 'tm-node-agent', 'install.sh');
  if (!fs.existsSync(scriptPath)) {
    res.status(404).type('text/plain').send('Installer script unavailable.');
    return;
  }
  const content = fs.readFileSync(scriptPath);
  const sha256 = crypto.createHash('sha256').update(content).digest('hex');
  const agentInfo = getAgentReleaseInfo();
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-SHA256', sha256);
  if (agentInfo) res.setHeader('X-TM-Agent-Version', agentInfo.version);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Type', 'application/x-sh');
  res.send(content);
});

infraRouter.get('/infra/agent.mjs', (_req, res) => {
  const info = getAgentReleaseInfo();
  if (!info) {
    res.status(404).type('text/plain').send('Agent script unavailable.');
    return;
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-SHA256', info.sha256);
  res.setHeader('X-TM-Agent-Version', info.version);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.type('application/javascript').send(info.content);
});

// --- Independent Control Plane Admin Endpoints ---
infraRouter.get('/infra/status', requireAdmin, async (_req, res) => {
  const allNodes = await db.select().from(nodes).orderBy(nodes.name);
  const enriched = allNodes.map(enrichNode);
  const serverRows = await db.select().from(servers);
  const opRows = await db.select().from(nodeOperations).orderBy(desc(nodeOperations.createdAt)).limit(50);

  const onlineNodes = enriched.filter((n) => n.effectiveStatus === 'online').length;
  const dockerHealthyNodes = enriched.filter((n) => n.effectiveStatus === 'online' && n.dockerStatus === 'healthy').length;
  const awaitingNodes = enriched.filter(
    (n) =>
      n.effectiveStatus === 'not_configured' ||
      n.effectiveStatus === 'pending_installation' ||
      n.effectiveStatus === 'awaiting_registration'
  ).length;
  const offlineNodes = enriched.filter((n) => n.effectiveStatus === 'offline' || n.effectiveStatus === 'error').length;

  res.json({
    controlPlaneMode: 'independent',
    totalNodes: enriched.length,
    onlineNodes,
    dockerHealthyNodes,
    awaitingNodes,
    offlineNodes,
    totalServers: serverRows.length,
    queuedOperations: opRows.filter((o) => o.status === 'queued' || o.status === 'dispatched').length,
    recentOperations: opRows.slice(0, 12),
    nodes: enriched,
  });
});

infraRouter.get('/infra/nodes', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(nodes).orderBy(desc(nodes.createdAt));
  res.json({ nodes: rows.map(enrichNode) });
});

infraRouter.post('/infra/nodes', requireAdmin, async (req: AuthRequest, res) => {
  const schema = z.object({
    name: z.string().min(2).max(80),
    fqdn: z.string().min(3).max(160),
    location: z.string().min(2).max(80),
    ipAddress: z.string().max(64).default(''),
    osName: z.string().max(80).default('Ubuntu 24.04 LTS'),
    memoryMb: z.number().int().min(1024).max(4_194_304),
    diskMb: z.number().int().min(1024).max(100_000_000),
    cpuPercentLimit: z.number().int().min(100).max(64_000).default(400),
    labels: z.array(z.string().max(40)).default([]),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid VPS node parameters', details: parsed.error.flatten() });
    return;
  }

  const nodeUuid = crypto.randomUUID();
  const [created] = await db
    .insert(nodes)
    .values({
      ...parsed.data,
      nodeUuid,
      agentStatus: 'pending_installation',
      status: 'pending_installation',
      wingsStatus: 'deprecated',
      dockerStatus: 'unknown',
      setupStep: 2,
    })
    .returning();

  await db.insert(installationLogs).values({
    nodeId: created.id,
    stepNumber: 1,
    stepTitle: 'VPS Information',
    source: 'control_plane',
    severity: 'info',
    message: `Created independent node "${created.name}" (${created.fqdn}). Awaiting OS, Docker, and TM Node Agent setup on VPS.`,
  });

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.node.create',
    resourceType: 'node',
    resourceId: String(created.id),
    details: { name: created.name, fqdn: created.fqdn, nodeUuid },
  });

  res.status(201).json({ node: enrichNode(created) });
});

infraRouter.patch('/infra/nodes/:id', requireAdmin, async (req: AuthRequest, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  const schema = z.object({
    name: z.string().min(2).max(80).optional(),
    fqdn: z.string().min(3).max(160).optional(),
    location: z.string().min(2).max(80).optional(),
    ipAddress: z.string().max(64).optional(),
    osName: z.string().max(80).optional(),
    memoryMb: z.number().int().min(1024).optional(),
    diskMb: z.number().int().min(1024).optional(),
    cpuPercentLimit: z.number().int().min(100).optional(),
    maintenanceMode: z.boolean().optional(),
    setupStep: z.number().int().min(1).max(8).optional(),
    labels: z.array(z.string().max(40)).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(nodeId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid node update payload' });
    return;
  }

  const [updated] = await db
    .update(nodes)
    .set(parsed.data)
    .where(eq(nodes.id, nodeId))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Node not found' });
    return;
  }

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.node.update',
    resourceType: 'node',
    resourceId: String(nodeId),
    details: parsed.data,
  });

  res.json({ node: enrichNode(updated) });
});

infraRouter.delete('/infra/nodes/:id', requireAdmin, async (req: AuthRequest, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId)) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }
  const linkedServers = await db.select({ id: servers.id }).from(servers).where(eq(servers.nodeId, nodeId)).limit(1);
  if (linkedServers.length > 0) {
    res.status(409).json({
      error: 'Cannot remove node while servers are assigned to it. Reassign or remove linked servers first.',
    });
    return;
  }
  const [deleted] = await db.delete(nodes).where(eq(nodes.id, nodeId)).returning();
  if (!deleted) {
    res.status(404).json({ error: 'Node not found' });
    return;
  }
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.node.delete',
    resourceType: 'node',
    resourceId: String(nodeId),
    details: { name: deleted.name },
  });
  res.json({ deleted: true });
});

infraRouter.get('/infra/nodes/:id/credentials', requireAdmin, async (req, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId)) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }
  const rows = await db
    .select({
      id: nodeCredentials.id,
      nodeId: nodeCredentials.nodeId,
      tokenType: nodeCredentials.tokenType,
      tokenPrefix: nodeCredentials.tokenPrefix,
      expiresAt: nodeCredentials.expiresAt,
      usedAt: nodeCredentials.usedAt,
      revoked: nodeCredentials.revoked,
      createdAt: nodeCredentials.createdAt,
    })
    .from(nodeCredentials)
    .where(eq(nodeCredentials.nodeId, nodeId))
    .orderBy(desc(nodeCredentials.createdAt))
    .limit(20);
  res.json({ credentials: rows });
});

infraRouter.post('/infra/nodes/:id/registration-token', requireAdmin, async (req: AuthRequest, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId)) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }
  const [node] = await db.select().from(nodes).where(eq(nodes.id, nodeId)).limit(1);
  if (!node) {
    res.status(404).json({ error: 'Node not found' });
    return;
  }

  // Revoke any previous unused registration tokens for clean single-active posture
  await db
    .update(nodeCredentials)
    .set({ revoked: true })
    .where(
      and(
        eq(nodeCredentials.nodeId, nodeId),
        eq(nodeCredentials.tokenType, 'registration'),
        isNull(nodeCredentials.usedAt)
      )
    );

  const rawToken = `tmreg_${crypto.randomBytes(24).toString('hex')}`;
  const prefix = rawToken.slice(0, 14);
  const expiresAt = new Date(Date.now() + REGISTRATION_TOKEN_TTL_MS); // 15 minutes

  const [cred] = await db
    .insert(nodeCredentials)
    .values({
      nodeId,
      tokenType: 'registration',
      tokenPrefix: prefix,
      tokenHash: hashApiToken(rawToken),
      expiresAt,
      createdByUserId: req.dbUser!.id,
    })
    .returning({
      id: nodeCredentials.id,
      tokenPrefix: nodeCredentials.tokenPrefix,
      expiresAt: nodeCredentials.expiresAt,
    });

  await db
    .update(nodes)
    .set({
      agentStatus: 'awaiting_registration',
      status: 'awaiting_registration',
      setupStep: Math.max(node.setupStep, 5),
    })
    .where(eq(nodes.id, nodeId));

  await db.insert(installationLogs).values({
    nodeId,
    stepNumber: 5,
    stepTitle: 'Secure Node Registration',
    source: 'control_plane',
    severity: 'info',
    message: `Issued 15-minute one-time registration token (${prefix}…). Run the registration command on the VPS to complete enrollment.`,
  });

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.node.registration_token_issued',
    resourceType: 'node',
    resourceId: String(nodeId),
    details: { prefix, expiresAt: expiresAt.toISOString() },
  });

  res.status(201).json({
    credential: cred,
    registrationTokenOnce: rawToken,
    expiresAt: expiresAt.toISOString(),
  });
});

infraRouter.post('/infra/nodes/:id/revoke-tokens', requireAdmin, async (req: AuthRequest, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId) || nodeId <= 0) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }

  const found = await db.transaction(async (tx) => {
    const [existing] = await tx.select({ id: nodes.id }).from(nodes).where(eq(nodes.id, nodeId)).limit(1);
    if (!existing) return false;

    await tx
      .update(nodeCredentials)
      .set({ revoked: true })
      .where(eq(nodeCredentials.nodeId, nodeId));
    await tx
      .update(nodes)
      .set({
        agentStatus: 'awaiting_registration',
        status: 'awaiting_registration',
        dockerStatus: 'unknown',
        tlsVerified: false,
      })
      .where(eq(nodes.id, nodeId));
    await tx.insert(installationLogs).values({
      nodeId,
      stepNumber: 5,
      stepTitle: 'Credential Revocation',
      source: 'control_plane',
      severity: 'warning',
      message: 'All registration and bearer tokens for this node were revoked.',
    });
    await tx.insert(auditLogs).values({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'infra.node.tokens_revoked',
      resourceType: 'node',
      resourceId: String(nodeId),
      details: {},
      ipAddress: getClientIp(req),
    });
    return true;
  });

  if (!found) {
    res.status(404).json({ error: 'Node not found' });
    return;
  }
  res.json({ revoked: true });
});

infraRouter.get('/infra/nodes/:id/health', requireAdmin, async (req, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId)) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }
  const snapshots = await db
    .select()
    .from(nodeHealthSnapshots)
    .where(eq(nodeHealthSnapshots.nodeId, nodeId))
    .orderBy(desc(nodeHealthSnapshots.recordedAt))
    .limit(40);
  res.json({ snapshots: snapshots.reverse() });
});

infraRouter.get('/infra/nodes/:id/logs', requireAdmin, async (req, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(nodeId)) {
    res.status(400).json({ error: 'Invalid node ID' });
    return;
  }
  const rows = await db
    .select()
    .from(installationLogs)
    .where(eq(installationLogs.nodeId, nodeId))
    .orderBy(desc(installationLogs.createdAt))
    .limit(100);
  res.json({ logs: rows });
});

infraRouter.post('/infra/nodes/:id/logs', requireAdmin, async (req, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  const schema = z.object({
    stepNumber: z.number().int().min(1).max(8),
    stepTitle: z.string().max(120),
    message: z.string().min(1).max(1000),
    severity: z.enum(['info', 'success', 'warning', 'error']).default('info'),
  });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(nodeId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid log entry' });
    return;
  }
  const [log] = await db
    .insert(installationLogs)
    .values({
      nodeId,
      stepNumber: parsed.data.stepNumber,
      stepTitle: parsed.data.stepTitle,
      source: 'instruction',
      severity: parsed.data.severity,
      message: parsed.data.message,
    })
    .returning();
  res.status(201).json({ log });
});

// --- Allocations Manager ---
infraRouter.get('/infra/allocations', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(allocations).orderBy(allocations.nodeId, allocations.port);
  res.json({ allocations: rows });
});

infraRouter.post('/infra/nodes/:id/allocations', requireAdmin, async (req: AuthRequest, res) => {
  const nodeId = parseInt(String(req.params['id']), 10);
  const schema = z.object({
    ip: z.string().min(7).max(64),
    port: z.number().int().min(1024).max(65535),
    alias: z.string().max(80).default(''),
    notes: z.string().max(200).default(''),
  });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(nodeId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid allocation parameters' });
    return;
  }
  const existing = await db.select().from(allocations).where(eq(allocations.nodeId, nodeId));
  const check = validatePortAllocation({
    ip: parsed.data.ip,
    port: parsed.data.port,
    existing: existing.map((e) => ({ ip: e.ip, port: e.port })),
  });
  if (!check.valid) {
    res.status(409).json({ error: check.error });
    return;
  }
  const [row] = await db
    .insert(allocations)
    .values({
      nodeId,
      ip: parsed.data.ip.trim(),
      port: parsed.data.port,
      alias: parsed.data.alias,
      notes: parsed.data.notes,
      isPrimary: existing.length === 0,
    })
    .returning();
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.allocation.create',
    resourceType: 'allocation',
    resourceId: String(row.id),
    details: { nodeId, ip: row.ip, port: row.port },
  });
  res.status(201).json({ allocation: row });
});

infraRouter.delete('/infra/allocations/:id', requireAdmin, async (req: AuthRequest, res) => {
  const id = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid allocation ID' });
    return;
  }
  await db.delete(allocations).where(eq(allocations.id, id));
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.allocation.delete',
    resourceType: 'allocation',
    resourceId: String(id),
  });
  res.json({ deleted: true });
});

// --- Node Operations Queue (Allowlisted) ---
infraRouter.get('/infra/operations', requireAdmin, async (req, res) => {
  const nodeIdParam = req.query['nodeId'] ? parseInt(String(req.query['nodeId']), 10) : null;
  const rows =
    nodeIdParam && Number.isInteger(nodeIdParam)
      ? await db
          .select()
          .from(nodeOperations)
          .where(eq(nodeOperations.nodeId, nodeIdParam))
          .orderBy(desc(nodeOperations.createdAt))
          .limit(60)
      : await db.select().from(nodeOperations).orderBy(desc(nodeOperations.createdAt)).limit(60);
  res.json({ operations: rows });
});

infraRouter.post('/infra/operations', requireAdmin, async (req: AuthRequest, res) => {
  const schema = z.object({
    nodeId: z.number().int().positive(),
    serverId: z.number().int().positive().nullable().optional(),
    operationType: z.string(),
    payload: z.record(z.string(), z.unknown()).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success || !isAllowedOperationType(parsed.data.operationType)) {
    res.status(400).json({ error: 'Operation rejected: not on TM Node Agent strict allowlist.' });
    return;
  }
  const [node] = await db.select().from(nodes).where(eq(nodes.id, parsed.data.nodeId)).limit(1);
  if (!node) {
    res.status(404).json({ error: 'Target node not found' });
    return;
  }

  const opType = parsed.data.operationType;
  let payload: Record<string, unknown> = {};

  if (opType === 'server.create' || opType === 'server.repair') {
    if (!parsed.data.serverId) {
      res.status(400).json({ error: `serverId is required for ${opType} operations.` });
      return;
    }
    const [srv] = await db.select().from(servers).where(eq(servers.id, parsed.data.serverId)).limit(1);
    if (!srv) {
      res.status(404).json({ error: 'Target server not found.' });
      return;
    }
    if (srv.nodeId !== node.id) {
      res.status(403).json({ error: 'Target server is not assigned to the specified node.' });
      return;
    }
    const javaRec = getRequiredJavaVersion(srv.minecraftVersion);
    const spec = buildDockerContainerSpec({
      serverId: srv.id,
      edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
      software: srv.software,
      minecraftVersion: srv.minecraftVersion,
      memoryMb: srv.memoryMb,
      cpuQuotaPercent: srv.cpuLimit,
      port: srv.primaryPort,
      javaMajor: javaRec.javaMajor,
    });
    const check = validateDockerContainerSpec(spec, {
      serverId: srv.id,
      serversRoot: DEFAULT_SERVERS_ROOT,
      allowedPorts: [srv.primaryPort],
    });
    if (!check.valid || !check.sanitized) {
      res.status(400).json({ error: 'Generated container spec failed security validation.', details: check.errors });
      return;
    }
    // Always construct payload server-side; ignore any client-supplied containerSpec
    payload = {
      serverId: srv.id,
      edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
      software: srv.software,
      minecraftVersion: srv.minecraftVersion,
      eulaAccepted: Boolean(srv.eulaAccepted),
      containerSpec: check.sanitized,
    };
  } else if (
    opType === 'server.start' ||
    opType === 'server.stop' ||
    opType === 'server.restart' ||
    opType === 'server.kill' ||
    opType === 'server.delete'
  ) {
    if (!parsed.data.serverId) {
      res.status(400).json({ error: `serverId is required for ${opType} operations.` });
      return;
    }
    const [srv] = await db.select().from(servers).where(eq(servers.id, parsed.data.serverId)).limit(1);
    if (!srv) {
      res.status(404).json({ error: 'Target server not found.' });
      return;
    }
    if (srv.nodeId !== node.id) {
      res.status(403).json({ error: 'Target server is not assigned to the specified node.' });
      return;
    }
    if ((opType === 'server.start' || opType === 'server.restart') && srv.edition !== 'bedrock' && !srv.eulaAccepted) {
      res.status(409).json({
        error: 'Minecraft EULA has not been accepted for this server. Explicitly accept the EULA before starting.',
        requiresEula: true,
      });
      return;
    }
    payload = {
      serverId: srv.id,
      edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
      software: srv.software,
      minecraftVersion: srv.minecraftVersion,
      eulaAccepted: Boolean(srv.eulaAccepted),
      containerName: `tm-srv-${srv.id}`,
      ...(srv.containerId && /^[a-f0-9]{12,64}$/i.test(srv.containerId) ? { containerId: srv.containerId.toLowerCase() } : {}),
    };
  } else {
    // docker.check / agent.update / backup.* accept no raw containerSpec overrides
    payload = {};
  }

  let op: typeof nodeOperations.$inferSelect;
  try {
    op = await db.transaction(async (tx) => {
      if ((opType === 'server.create' || opType === 'server.repair') && parsed.data.serverId) {
        await tx.execute(sql`SELECT id FROM servers WHERE id = ${parsed.data.serverId} FOR UPDATE`);
        const [activeOp] = await tx
          .select({ id: nodeOperations.id, status: nodeOperations.status, operationType: nodeOperations.operationType })
          .from(nodeOperations)
          .where(
            and(
              eq(nodeOperations.serverId, parsed.data.serverId),
              inArray(nodeOperations.operationType, ['server.create', 'server.repair']),
              inArray(nodeOperations.status, ['queued', 'dispatched'])
            )
          )
          .limit(1);
        if (activeOp) {
          const dupErr = new Error(
            `A ${activeOp.operationType} operation (#${activeOp.id}, ${activeOp.status}) is already active for server #${parsed.data.serverId}.`
          ) as Error & { statusCode?: number };
          dupErr.statusCode = 409;
          throw dupErr;
        }
      }
      const [inserted] = await tx
        .insert(nodeOperations)
        .values({
          nodeId: node.id,
          serverId: parsed.data.serverId ?? null,
          operationType: opType,
          status: 'queued',
          payload,
          requestedByUserId: req.dbUser!.id,
        })
        .returning();
      return inserted;
    });
  } catch (err) {
    const statusCode = (err as { statusCode?: number }).statusCode;
    if (statusCode === 409) {
      res.status(409).json({ error: (err as Error).message });
      return;
    }
    throw err;
  }

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: `infra.operation.${parsed.data.operationType}`,
    resourceType: 'node_operation',
    resourceId: String(op.id),
    details: { nodeId: node.id, serverId: parsed.data.serverId ?? null },
  });

  res.status(201).json({
    operation: op,
    nodeEffectiveStatus: computeEffectiveNodeStatus({
      agentStatus: node.agentStatus,
      maintenanceMode: node.maintenanceMode,
      lastHeartbeatAt: node.lastHeartbeatAt,
    }),
  });
});

infraRouter.post('/infra/operations/:id/cancel', requireAdmin, async (req: AuthRequest, res) => {
  const id = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(id)) {
    res.status(400).json({ error: 'Invalid operation ID' });
    return;
  }
  const [updated] = await db
    .update(nodeOperations)
    .set({
      status: 'cancelled',
      resultMessage: 'Cancelled by administrator before agent completion.',
      completedAt: new Date(),
    })
    .where(and(eq(nodeOperations.id, id), inArray(nodeOperations.status, ['queued', 'dispatched'])))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Queued operation not found or already finished.' });
    return;
  }
  res.json({ operation: updated });
});

// --- Per-Server Docker Resource Limits ---
infraRouter.get('/infra/resource-limits', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(resourceLimits);
  res.json({ limits: rows });
});

infraRouter.put('/infra/resource-limits/:serverId', requireAdmin, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['serverId']), 10);
  const schema = z.object({
    memoryMb: z.number().int().min(512).max(262_144),
    memorySwapMb: z.number().int().min(0).max(262_144).default(0),
    cpuQuotaPercent: z.number().int().min(50).max(3200),
    diskQuotaMb: z.number().int().min(1024).max(2_097_152),
    ioWeight: z.number().int().min(10).max(1000).default(500),
    pidsLimit: z.number().int().min(64).max(8192).default(512),
    backupLimit: z.number().int().min(0).max(100).default(5),
    databaseLimit: z.number().int().min(0).max(50).default(2),
    allocationLimit: z.number().int().min(1).max(50).default(3),
    oomKillDisable: z.boolean().default(false),
  });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(serverId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid resource limits' });
    return;
  }
  const [saved] = await db
    .insert(resourceLimits)
    .values({ serverId, ...parsed.data, updatedAt: new Date() })
    .onConflictDoUpdate({
      target: resourceLimits.serverId,
      set: { ...parsed.data, updatedAt: new Date() },
    })
    .returning();

  await db
    .update(servers)
    .set({
      memoryMb: parsed.data.memoryMb,
      cpuLimit: parsed.data.cpuQuotaPercent,
      diskMb: parsed.data.diskQuotaMb,
      updatedAt: new Date(),
    })
    .where(eq(servers.id, serverId));

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'infra.resource_limits.update',
    resourceType: 'server',
    resourceId: String(serverId),
    details: parsed.data,
  });

  res.json({ limits: saved });
});

// --- All Installation Logs (Global Admin View) ---
infraRouter.get('/infra/installation-logs', requireAdmin, async (_req, res) => {
  const rows = await db
    .select()
    .from(installationLogs)
    .orderBy(desc(installationLogs.createdAt))
    .limit(120);
  res.json({ logs: rows });
});

// --- Diagnostics & Docker Spec Preview ---
infraRouter.get('/infra/diagnostics', requireAdmin, async (_req, res) => {
  const allNodes = await db.select().from(nodes);
  const enriched = allNodes.map(enrichNode);
  const online = enriched.filter((n) => n.effectiveStatus === 'online');
  const dockerOk = online.filter((n) => n.dockerStatus === 'healthy');
  const allOps = await db.select().from(nodeOperations).orderBy(desc(nodeOperations.createdAt)).limit(50);

  const checks = [
    {
      id: 'control-plane-db',
      label: 'PostgreSQL Control Plane Schema',
      status: 'ok',
      detail: 'Independent node, credential, health, operation, and installation log tables active.',
    },
    {
      id: 'pterodactyl-decoupled',
      label: 'Pterodactyl / Wings Dependency',
      status: 'ok',
      detail: 'Zero runtime dependency. TM HOSTING operates through its own Control Plane and TM Node Agent.',
    },
    {
      id: 'node-connectivity',
      label: 'TM Node Agent Heartbeats',
      status: online.length > 0 ? 'ok' : 'pending',
      detail:
        online.length > 0
          ? `${online.length} of ${enriched.length} node(s) reporting live heartbeats within 90s.`
          : 'No TM Node Agent is currently online. Use the 8-step VPS Setup Wizard to register an Ubuntu VPS.',
    },
    {
      id: 'docker-engines',
      label: 'Docker Engine Unix Socket Health',
      status: dockerOk.length > 0 ? 'ok' : 'pending',
      detail:
        dockerOk.length > 0
          ? `${dockerOk.length} node(s) verified Docker Engine connectivity over local Unix socket.`
          : 'Waiting for an online TM Node Agent to verify /var/run/docker.sock.',
    },
    {
      id: 'operations-queue',
      label: 'Allowlisted Operations Queue',
      status: allOps.some((o) => o.status === 'failed') ? 'warning' : 'ok',
      detail: `${allOps.filter((o) => o.status === 'queued').length} queued · ${allOps.filter((o) => o.status === 'failed').length} recent failure(s).`,
    },
    {
      id: 'backup-storage',
      label: 'Off-node S3 Backup Storage',
      status: (process.env['S3_BUCKET'] || '').trim() ? 'ok' : 'pending',
      detail: (process.env['S3_BUCKET'] || '').trim()
        ? 'S3 bucket configured in server environment.'
        : 'Optional: set S3_BUCKET and credentials in server secrets for automated off-node backups.',
    },
  ];

  res.json({
    checks,
    sampleContainerSpec: buildDockerContainerSpec({
      serverId: 101,
      edition: 'java',
      software: 'paper',
      minecraftVersion: '1.21.4',
      memoryMb: 4096,
      cpuQuotaPercent: 200,
      port: 25565,
      javaMajor: 21,
    }),
  });
});

// --- Authenticated TM Node Agent Machine Endpoints ---
infraRouter.post('/agent/register', async (req, res) => {
  const rl = registerRateLimiter.check(getClientIp(req));
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    res.status(429).json({ error: 'Too many registration attempts. Please try again later.' });
    return;
  }

  const schema = z.object({
    registrationToken: z.string().min(12).max(200),
    nodeName: z.string().max(80).optional(),
    osName: z.string().max(120).optional(),
    agentVersion: z.string().max(40).optional(),
    dockerVersion: z.string().max(60).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid registration payload.' });
    return;
  }

  const rawRegToken = parsed.data.registrationToken.trim();
  if (!isValidRegistrationTokenFormat(rawRegToken)) {
    res.status(401).json({ error: 'Malformed registration token.' });
    return;
  }

  const incomingHash = hashApiToken(rawRegToken);
  const rawAgentToken = `tmnode_${crypto.randomBytes(32).toString('hex')}`;
  const observedTls = computeObservedTls({
    secure: req.secure,
    forwardedProto: req.header('x-forwarded-proto'),
  });
  const safeAgentVer =
    parsed.data.agentVersion && /^\d+\.\d+\.\d+$/.test(parsed.data.agentVersion.trim())
      ? parsed.data.agentVersion.trim()
      : '1.1.1';
  const safeDockerVer = isValidDockerVersion(parsed.data.dockerVersion)
    ? parsed.data.dockerVersion!.trim()
    : '';

  const txResult = await db.transaction(async (tx) => {
    const [cred] = await tx
      .select()
      .from(nodeCredentials)
      .where(and(eq(nodeCredentials.tokenHash, incomingHash), eq(nodeCredentials.tokenType, 'registration')))
      .limit(1);

    if (!cred || !timingSafeHexEqual(cred.tokenHash, incomingHash)) {
      return { errorStatus: 401 as const, error: 'Registration token not recognized.' };
    }

    const validity = isRegistrationTokenValid({
      revoked: cred.revoked,
      usedAt: cred.usedAt,
      expiresAt: cred.expiresAt,
    });
    if (!validity.valid) {
      return { errorStatus: 401 as const, error: validity.reason || 'Registration token invalid.' };
    }

    const [node] = await tx.select().from(nodes).where(eq(nodes.id, cred.nodeId)).limit(1);
    if (!node) {
      return { errorStatus: 404 as const, error: 'Node record missing.' };
    }

    // Atomically consume the one-time token inside the transaction
    const now = new Date();
    const [consumed] = await tx
      .update(nodeCredentials)
      .set({ usedAt: now, revoked: true })
      .where(
        and(
          eq(nodeCredentials.id, cred.id),
          eq(nodeCredentials.tokenType, 'registration'),
          isNull(nodeCredentials.usedAt),
          eq(nodeCredentials.revoked, false),
          gt(nodeCredentials.expiresAt, now)
        )
      )
      .returning({ id: nodeCredentials.id });

    if (!consumed) {
      return { errorStatus: 401 as const, error: 'Registration token was already used, revoked, or expired.' };
    }

    // Revoke any previous active bearer tokens for this node atomically
    await tx
      .update(nodeCredentials)
      .set({ revoked: true })
      .where(
        and(
          eq(nodeCredentials.nodeId, node.id),
          eq(nodeCredentials.tokenType, 'agent_bearer'),
          eq(nodeCredentials.revoked, false)
        )
      );

    // Mint new node-scoped bearer token
    await tx.insert(nodeCredentials).values({
      nodeId: node.id,
      tokenType: 'agent_bearer',
      tokenPrefix: rawAgentToken.slice(0, 14),
      tokenHash: hashApiToken(rawAgentToken),
      expiresAt: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000), // 90 days
    });

    // Do NOT trust client-supplied dockerVersion as "healthy"; require a verified docker.check operation
    await tx
      .update(nodes)
      .set({
        agentStatus: 'connecting',
        status: 'connecting',
        osName: parsed.data.osName || node.osName,
        agentVersion: safeAgentVer,
        dockerVersion: safeDockerVer || node.dockerVersion,
        dockerStatus: 'unknown',
        tlsVerified: observedTls,
        setupStep: Math.max(node.setupStep, 6),
      })
      .where(eq(nodes.id, node.id));

    await tx.insert(installationLogs).values({
      nodeId: node.id,
      stepNumber: 5,
      stepTitle: 'Secure Node Registration',
      source: 'agent_reported',
      severity: 'success',
      message: `Node agent v${safeAgentVer} registered from ${parsed.data.osName || 'Linux'} (TLS observed: ${observedTls ? 'yes' : 'no'}). Waiting for first live heartbeat and server-queued Docker check.`,
    });

    await tx.insert(auditLogs).values({
      actorEmail: `agent:node-${node.id}`,
      action: 'agent.registered',
      resourceType: 'node',
      resourceId: String(node.id),
      details: {
        osName: parsed.data.osName,
        reportedDockerVersion: safeDockerVer || null,
        observedTls,
      },
      ipAddress: getClientIp(req),
    });

    return { ok: true as const, nodeId: node.id, nodeUuid: node.nodeUuid || String(node.id) };
  });

  if (!txResult.ok) {
    res.status(txResult.errorStatus).json({ error: txResult.error });
    return;
  }

  res.status(201).json({
    nodeId: txResult.nodeId,
    nodeUuid: txResult.nodeUuid,
    agentToken: rawAgentToken,
  });
});

infraRouter.post('/agent/heartbeat', requireAgentAuth, async (req: AgentRequest, res) => {
  const node = req.agentNode!;
  const rl = heartbeatRateLimiter.check(`node:${node.id}`);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    res.status(429).json({ error: 'Heartbeat rate limit exceeded.' });
    return;
  }

  const schema = z
    .object({
      osName: z.string().max(120).optional(),
      agentVersion: z.string().max(40).optional(),
      dockerVersion: z.string().max(60).optional(),
      dockerHealthy: z.boolean().default(false),
      cpuPercent: z.number().min(0).max(100).default(0),
      memoryUsedMb: z.number().min(0).max(16_777_216).default(0),
      memoryTotalMb: z.number().min(0).max(16_777_216).default(0),
      diskUsedMb: z.number().min(0).max(200_000_000).default(0),
      diskTotalMb: z.number().min(0).max(200_000_000).default(0),
      netRxBytes: z.number().min(0).max(2_147_483_647).default(0),
      netTxBytes: z.number().min(0).max(2_147_483_647).default(0),
      containerCount: z.number().int().min(0).max(10_000).default(0),
      runningContainers: z.number().int().min(0).max(10_000).default(0),
      loadAverage: z.string().max(80).default(''),
    })
    .refine((d) => d.runningContainers <= d.containerCount, {
      message: 'runningContainers cannot exceed containerCount.',
    });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid heartbeat payload.' });
    return;
  }

  // Always derive TLS status from server-observed connection/proxy headers — never client payload
  const observedTls = computeObservedTls({
    secure: req.secure,
    forwardedProto: req.header('x-forwarded-proto'),
  });
  const safeAgentVer =
    parsed.data.agentVersion && /^\d+\.\d+\.\d+$/.test(parsed.data.agentVersion.trim())
      ? parsed.data.agentVersion.trim()
      : node.agentVersion;

  // Docker status is promoted to "healthy" ONLY by a completed server-queued docker.check operation.
  // Heartbeats may downgrade to "error" if unhealthy, or preserve an already-verified "healthy" state.
  const nextDockerStatus = !parsed.data.dockerHealthy
    ? 'error'
    : node.dockerStatus === 'healthy'
      ? 'healthy'
      : 'unknown';

  const now = new Date();
  await db
    .update(nodes)
    .set({
      agentStatus: 'online',
      status: node.maintenanceMode ? 'maintenance' : 'online',
      osName: parsed.data.osName || node.osName,
      agentVersion: safeAgentVer,
      dockerStatus: nextDockerStatus,
      tlsVerified: observedTls,
      setupStep: nextDockerStatus === 'healthy' ? 8 : Math.max(node.setupStep, 7),
      lastHeartbeatAt: now,
      lastSyncedAt: now,
    })
    .where(eq(nodes.id, node.id));

  await db.insert(nodeHealthSnapshots).values({
    nodeId: node.id,
    cpuPercent: Math.round(parsed.data.cpuPercent),
    memoryUsedMb: Math.round(parsed.data.memoryUsedMb),
    memoryTotalMb: Math.round(parsed.data.memoryTotalMb),
    diskUsedMb: Math.round(parsed.data.diskUsedMb),
    diskTotalMb: Math.round(parsed.data.diskTotalMb),
    netRxBytes: Math.min(2_147_483_647, Math.round(parsed.data.netRxBytes)),
    netTxBytes: Math.min(2_147_483_647, Math.round(parsed.data.netTxBytes)),
    containerCount: parsed.data.containerCount,
    runningContainers: parsed.data.runningContainers,
    dockerHealthy: nextDockerStatus === 'healthy',
    loadAverage: parsed.data.loadAverage,
  });

  // Periodic snapshot retention pruning (7-day window, max once per 10 min per node)
  const lastPrune = lastSnapshotPruneAtByNode.get(node.id) ?? 0;
  if (now.getTime() - lastPrune >= SNAPSHOT_PRUNE_INTERVAL_MS) {
    lastSnapshotPruneAtByNode.set(node.id, now.getTime());
    const cutoff = new Date(now.getTime() - HEARTBEAT_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    await db
      .delete(nodeHealthSnapshots)
      .where(and(eq(nodeHealthSnapshots.nodeId, node.id), lt(nodeHealthSnapshots.recordedAt, cutoff)));
  }

  if (!node.lastHeartbeatAt) {
    await db.insert(installationLogs).values({
      nodeId: node.id,
      stepNumber: 8,
      stepTitle: 'Final Node Health Check',
      source: 'agent_reported',
      severity: 'success',
      message: `First heartbeat received (TLS observed: ${observedTls ? 'yes' : 'no'}). Queue a Docker Health Check to verify Docker status independently.`,
    });
  }

  res.json({ ok: true, serverTime: now.toISOString(), tlsVerified: observedTls });
});

infraRouter.get('/agent/operations', requireAgentAuth, async (req: AgentRequest, res) => {
  const node = req.agentNode!;
  // Single atomic CTE claim using FOR UPDATE SKIP LOCKED — prevents concurrent double-dispatch
  const claimed = await db.execute(sql`
    WITH claimed AS (
      SELECT id
      FROM node_operations
      WHERE node_id = ${node.id} AND status = 'queued'
      ORDER BY created_at ASC, id ASC
      LIMIT 10
      FOR UPDATE SKIP LOCKED
    )
    UPDATE node_operations o
    SET status = 'dispatched', started_at = NOW()
    FROM claimed
    WHERE o.id = claimed.id
    RETURNING
      o.id,
      o.node_id AS "nodeId",
      o.server_id AS "serverId",
      o.operation_type AS "operationType",
      o.status,
      o.payload,
      o.created_at AS "createdAt",
      o.started_at AS "startedAt"
  `);

  const rows = Array.isArray(claimed) ? claimed : ((claimed as { rows?: unknown[] }).rows ?? []);
  res.json({ operations: rows });
});

infraRouter.post('/agent/operations/:id/result', requireAgentAuth, async (req: AgentRequest, res) => {
  const opId = parseInt(String(req.params['id']), 10);
  const schema = z.object({
    status: z.enum(['completed', 'failed']),
    exitCode: z.number().int().min(0).max(1000).optional(),
    resultMessage: z.string().max(1500).default(''),
    meta: z.unknown().optional(),
    resultData: z.unknown().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(opId) || opId <= 0 || !parsed.success) {
    res.status(400).json({ error: 'Invalid operation result payload.' });
    return;
  }

  const node = req.agentNode!;
  const [op] = await db
    .select()
    .from(nodeOperations)
    .where(and(eq(nodeOperations.id, opId), eq(nodeOperations.nodeId, node.id)))
    .limit(1);
  if (!op) {
    res.status(404).json({ error: 'Operation not found for this node.' });
    return;
  }

  const metaCheck = validateOperationResultMeta(op.operationType, op.serverId ?? null, parsed.data.meta);
  if (!metaCheck.valid) {
    console.warn(`[agent result rejected] node #${node.id} op #${op.id} (${op.operationType}) invalid meta: ${metaCheck.error}`);
    res.status(400).json({ error: metaCheck.error || 'Invalid operation result metadata.' });
    return;
  }
  const meta = metaCheck.sanitized;

  const dataCheck = validateOperationResultData(op.operationType, parsed.data.resultData);
  if (!dataCheck.valid) {
    console.warn(`[agent result rejected] node #${node.id} op #${op.id} (${op.operationType}) invalid resultData: ${dataCheck.error}`);
    res.status(400).json({ error: dataCheck.error || 'Invalid operation resultData.' });
    return;
  }
  const resultData = dataCheck.sanitized;

  if (
    op.serverId &&
    (op.operationType === 'server.create' || op.operationType === 'server.repair') &&
    parsed.data.status === 'completed'
  ) {
    const hasConfirmedContainer =
      typeof meta['containerId'] === 'string' &&
      /^[a-f0-9]{12,64}$/i.test(meta['containerId']) &&
      typeof meta['containerName'] === 'string' &&
      meta['containerName'] === `tm-srv-${op.serverId}`;
    if (!hasConfirmedContainer) {
      res.status(400).json({
        error: `Completed ${op.operationType} result must include confirmed containerId and containerName.`,
      });
      return;
    }
  }

  // Atomic state-transition guard: reject overwriting already completed, failed, or cancelled operations
  const outcome = await db.transaction(async (tx) => {
    const [updatedOp] = await tx
      .update(nodeOperations)
      .set({
        status: parsed.data.status,
        exitCode: parsed.data.exitCode ?? null,
        resultMessage: parsed.data.resultMessage,
        ...(resultData !== null ? { resultData } : {}),
        completedAt: new Date(),
      })
      .where(
        and(
          eq(nodeOperations.id, op.id),
          eq(nodeOperations.nodeId, node.id),
          inArray(nodeOperations.status, ['queued', 'dispatched'])
        )
      )
      .returning({ id: nodeOperations.id });

    if (!updatedOp) {
      return { conflict: true as const };
    }

    if (op.operationType === 'docker.check') {
      const verifiedHealthy = parsed.data.status === 'completed' && meta['healthy'] === true;
      const verifiedVersion =
        typeof meta['version'] === 'string' && isValidDockerVersion(meta['version'])
          ? meta['version']
          : undefined;
      await tx
        .update(nodes)
        .set({
          dockerStatus: verifiedHealthy ? 'healthy' : 'error',
          ...(verifiedVersion ? { dockerVersion: verifiedVersion } : {}),
          ...(verifiedHealthy ? { setupStep: 8 } : {}),
          lastSyncedAt: new Date(),
        })
        .where(eq(nodes.id, node.id));

      await tx.insert(installationLogs).values({
        nodeId: node.id,
        stepNumber: 7,
        stepTitle: 'Docker Connectivity Verification',
        source: 'agent_reported',
        severity: verifiedHealthy ? 'success' : 'error',
        message: parsed.data.resultMessage || 'Docker check reported.',
      });
    }

    if (op.serverId && parsed.data.status === 'completed') {
      const serverPatch: Record<string, unknown> = { agentSyncedAt: new Date(), updatedAt: new Date() };
      if (op.operationType === 'server.create' || op.operationType === 'server.repair') {
        serverPatch['containerId'] = meta['containerId'];
        serverPatch['containerName'] = meta['containerName'];
        if (typeof meta['volumePath'] === 'string') serverPatch['volumePath'] = meta['volumePath'];
        serverPatch['status'] = meta['serverStatus'] === 'running' ? 'running' : 'offline';
      } else if (typeof meta['serverStatus'] === 'string') {
        serverPatch['status'] = meta['serverStatus'];
      }
      await tx
        .update(servers)
        .set(serverPatch)
        .where(and(eq(servers.id, op.serverId), eq(servers.nodeId, node.id)));
    } else if (
      op.serverId &&
      parsed.data.status === 'failed' &&
      (op.operationType === 'server.start' || op.operationType === 'server.restart') &&
      meta['serverStatus'] === 'offline'
    ) {
      // Honest runtime state: container did not stay running after start/restart
      await tx
        .update(servers)
        .set({ status: 'offline', agentSyncedAt: new Date(), updatedAt: new Date() })
        .where(and(eq(servers.id, op.serverId), eq(servers.nodeId, node.id)));
    }

    // Sync backup record state honestly when backup.create completes or fails
    if (op.operationType === 'backup.create' && op.serverId) {
      const backupId =
        typeof meta['backupId'] === 'number'
          ? meta['backupId']
          : typeof (op.payload as Record<string, unknown>)?.['backupId'] === 'number'
            ? ((op.payload as Record<string, unknown>)['backupId'] as number)
            : null;
      if (backupId) {
        if (parsed.data.status === 'completed' && typeof meta['sizeBytes'] === 'number' && meta['sizeBytes'] > 0) {
          await tx
            .update(backups)
            .set({
              status: 'verified',
              sizeBytes: meta['sizeBytes'] as number,
              checksum: typeof meta['checksum'] === 'string' ? meta['checksum'] : '',
              storagePath: typeof meta['archivePath'] === 'string' ? meta['archivePath'] : '',
              ...(typeof meta['archiveFormat'] === 'string' ? { archiveFormat: meta['archiveFormat'] } : {}),
              progressPercent: 100,
              errorMessage: '',
            })
            .where(and(eq(backups.id, backupId), eq(backups.serverId, op.serverId)));
        } else {
          await tx
            .update(backups)
            .set({
              status: 'failed',
              progressPercent: 0,
              errorMessage: parsed.data.resultMessage || 'Agent backup creation failed or produced an empty archive.',
            })
            .where(and(eq(backups.id, backupId), eq(backups.serverId, op.serverId)));
        }
      }
    }

    // Sync automatic pre-restore safety backup when backup.restore finishes
    if (op.operationType === 'backup.restore' && op.serverId) {
      const preRestoreBackupId =
        typeof meta['preRestoreBackupId'] === 'number'
          ? meta['preRestoreBackupId']
          : typeof (op.payload as Record<string, unknown>)?.['preRestoreBackupId'] === 'number'
            ? ((op.payload as Record<string, unknown>)['preRestoreBackupId'] as number)
            : null;
      if (preRestoreBackupId) {
        if (
          typeof meta['preRestoreSizeBytes'] === 'number' &&
          meta['preRestoreSizeBytes'] > 0 &&
          typeof meta['preRestoreArchivePath'] === 'string'
        ) {
          await tx
            .update(backups)
            .set({
              status: 'verified',
              sizeBytes: meta['preRestoreSizeBytes'] as number,
              checksum: typeof meta['preRestoreChecksum'] === 'string' ? meta['preRestoreChecksum'] : '',
              storagePath: meta['preRestoreArchivePath'] as string,
              archiveFormat: 'zip',
              progressPercent: 100,
              errorMessage: '',
            })
            .where(and(eq(backups.id, preRestoreBackupId), eq(backups.serverId, op.serverId)));
        } else if (parsed.data.status === 'failed') {
          await tx
            .update(backups)
            .set({
              status: 'failed',
              progressPercent: 0,
              errorMessage: parsed.data.resultMessage || 'Automatic pre-restore safety backup failed; restore was aborted safely.',
            })
            .where(and(eq(backups.id, preRestoreBackupId), eq(backups.serverId, op.serverId)));
        }
      }
    }

    return { conflict: false as const };
  });

  if (outcome.conflict) {
    res.status(409).json({ error: 'Operation was already completed, failed, or cancelled.' });
    return;
  }

  res.json({ ok: true });
});

infraRouter.get('/agent/operations/:id/restore-archive', requireAgentAuth, async (req: AgentRequest, res) => {
  const opId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(opId) || opId <= 0) {
    res.status(400).json({ error: 'Invalid operation ID.' });
    return;
  }

  const node = req.agentNode!;
  const [op] = await db
    .select()
    .from(nodeOperations)
    .where(and(eq(nodeOperations.id, opId), eq(nodeOperations.nodeId, node.id)))
    .limit(1);
  if (!op) {
    res.status(404).json({ error: 'Operation not found for this node.' });
    return;
  }
  if (op.operationType !== 'backup.restore' || !op.serverId) {
    res.status(400).json({ error: 'Operation is not a valid server backup.restore operation.' });
    return;
  }
  if (op.status !== 'dispatched') {
    res.status(409).json({ error: `Restore archive is only downloadable while operation is dispatched (current status: ${op.status}).` });
    return;
  }

  const payload = (op.payload || {}) as Record<string, unknown>;
  if (payload['archiveSource'] !== 'control_plane') {
    res.status(400).json({ error: 'This restore operation does not use control-plane archive delivery.' });
    return;
  }
  const backupId = Number(payload['backupId'] || 0);
  if (!Number.isInteger(backupId) || backupId <= 0) {
    res.status(400).json({ error: 'Restore operation is missing a valid backupId.' });
    return;
  }

  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, op.serverId)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup record not found for this server.' });
    return;
  }

  const expectedChecksum = typeof payload['expectedChecksum'] === 'string' ? payload['expectedChecksum'].trim().toLowerCase() : '';
  const expectedSize = Number(payload['expectedSizeBytes'] || 0);
  const requestedDeliveryFormat = String(payload['archiveFormat'] || bk.archiveFormat || '').toLowerCase();
  const likelyNeedsConversion =
    Boolean(payload['requiresConversion']) ||
    (Boolean(bk.archiveFormat) && requestedDeliveryFormat !== String(bk.archiveFormat).toLowerCase());

  const cls = classifyBackupStoragePath(op.serverId, bk.storagePath);

  // Google Cloud Storage persistent archive delivery (streams native formats directly with ZERO /tmp usage!)
  if (cls.location === 'gcs' && cls.relativeKey) {
    const gcsCfg = getGcsStorageConfig();
    if (!gcsCfg.configured || gcsCfg.configError) {
      res.status(503).json({ error: gcsCfg.configError || 'Google Cloud Storage is not configured (set GCS_BACKUP_BUCKET).' });
      return;
    }

    const stat = await statGcsObject(cls.relativeKey);
    if (!stat.exists || stat.error) {
      const info = inspectGcsBackupObject(bk, stat, { gcsConfigured: true });
      console.warn(
        `[restore-archive] op=${opId} backup=${bk.id} server=${op.serverId} gcs unavailable: error=${stat.error || 'missing'}`
      );
      res.status(stat.error ? 503 : 404).json({
        error: info.restoreBlockReason || 'Backup object could not be located in Google Cloud Storage.',
      });
      return;
    }

    const lockKey = `${opId}:${bk.id}`;
    if (activeRestoreConversions.has(lockKey)) {
      res.setHeader('Retry-After', '10');
      res.status(503).json({
        error: `Restore archive for operation #${opId} is already being prepared. Retry in a few seconds.`,
      });
      return;
    }
    activeRestoreConversions.add(lockKey);
    let lockReleased = false;
    const releaseLock = () => {
      if (lockReleased) return;
      lockReleased = true;
      activeRestoreConversions.delete(lockKey);
    };

    try {
      // Native formats (zip, tar, tar.gz, tar.zst): verify via stream (ZERO /tmp!) then pipe directly to agent
      if (!likelyNeedsConversion) {
        const verified = await verifyGcsObjectStreamIntegrity(
          cls.relativeKey,
          expectedSize > 0 ? expectedSize : Number(bk.sizeBytes || 0),
          expectedChecksum || bk.checksum
        );
        if (!verified.sizeMatches) {
          releaseLock();
          res.status(409).json({ error: 'GCS archive size no longer matches the queued restore size.' });
          return;
        }
        if (verified.checksumMatches === false) {
          releaseLock();
          res.status(409).json({ error: 'GCS archive SHA-256 no longer matches the queued restore checksum.' });
          return;
        }
        const spec = getFormatSpec(bk.archiveFormat) || FORMAT_BY_ID.zip;
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Content-Type', spec.mimeType);
        res.setHeader('Content-Length', String(verified.sizeBytes));
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-TM-Archive-Format', spec.id);
        res.setHeader('X-TM-Archive-Size', String(verified.sizeBytes));
        res.setHeader('X-TM-Archive-SHA256', verified.sha256);
        const rs = createGcsReadStream(cls.relativeKey);
        rs.on('close', releaseLock);
        rs.on('error', () => {
          releaseLock();
          if (!res.headersSent) res.status(503).json({ error: 'Failed to stream backup from Google Cloud Storage.' });
          else res.end();
        });
        res.on('close', releaseLock);
        rs.pipe(res);
        return;
      }

      // Convertible formats (e.g. 7z -> tar.gz): download to private temp file, validate once, convert, drop source & extractDir ASAP
      const ext = FORMAT_BY_ID[bk.archiveFormat as ArchiveFormatId]?.primaryExt || '.bin';
      const dl = await downloadGcsObjectToTempFile(cls.relativeKey, ext);
      try {
        if (expectedSize > 0 && dl.sizeBytes !== expectedSize) {
          res.status(409).json({ error: 'GCS archive size no longer matches the queued restore size.' });
          dl.cleanup();
          releaseLock();
          return;
        }
        if (expectedChecksum && isValidSha256Hex(expectedChecksum) && dl.sha256 !== expectedChecksum) {
          res.status(409).json({ error: 'GCS archive SHA-256 no longer matches the queued restore checksum.' });
          dl.cleanup();
          releaseLock();
          return;
        }
        const validation = await validateArchiveFile(dl.filePath, {
          originalFilename: `${bk.name}.${bk.archiveFormat}`,
          skipIntegrityTest: true,
        });
        if (!validation.valid || !validation.format) {
          res.status(409).json({ error: validation.error || 'Archive failed safety validation before delivery.' });
          dl.cleanup();
          releaseLock();
          return;
        }
        const sourceFormat = validation.format as ArchiveFormatId;
        const converted = await convertBackupForExport(
          dl.filePath,
          sourceFormat,
          'tar.gz',
          `${bk.name}${FORMAT_BY_ID[sourceFormat]?.primaryExt || ''}`,
          { skipValidation: true }
        );
        // Delete downloaded source archive immediately after conversion completes to minimize /tmp usage
        dl.cleanup();

        let cleaned = false;
        const cleanupOnce = () => {
          if (cleaned) return;
          cleaned = true;
          converted.cleanup();
          releaseLock();
        };
        try {
          const outStat = fs.lstatSync(converted.outputPath);
          const deliverySha = await sha256File(converted.outputPath);
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('Content-Type', converted.mimeType);
          res.setHeader('Content-Length', String(outStat.size));
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.setHeader('X-TM-Archive-Format', 'tar.gz');
          res.setHeader('X-TM-Archive-Size', String(outStat.size));
          res.setHeader('X-TM-Archive-SHA256', deliverySha);
          res.setHeader('X-TM-Converted-From', sourceFormat);
          const rs = fs.createReadStream(converted.outputPath);
          rs.on('close', cleanupOnce);
          rs.on('error', () => {
            cleanupOnce();
            if (!res.headersSent) res.status(500).end();
          });
          res.on('close', cleanupOnce);
          rs.pipe(res);
        } catch (err) {
          cleanupOnce();
          throw err;
        }
      } catch (err) {
        dl.cleanup();
        throw err;
      }
      return;
    } catch (err) {
      releaseLock();
      const errno = (err as NodeJS.ErrnoException)?.code;
      console.error(
        `[restore-archive] op=${opId} backup=${bk.id} server=${op.serverId} gcs failed: code=${errno || 'ERR'} msg=${err instanceof Error ? err.message : String(err)}`
      );
      if (!res.headersSent) {
        res.status(errno === 'ENOSPC' ? 507 : errno === 'ENOMEM' ? 503 : 503).json({
          error: err instanceof Error ? err.message : 'Failed to prepare GCS backup archive for delivery.',
        });
      }
      return;
    }
  }

  const storageRoot = getBackupStorageRoot();
  const storageInfo = await inspectControlPlaneBackupOnDiskAsync(bk, storageRoot, { computeChecksum: true });
  const sourcePath = resolveSafeControlPlaneBackupFile(op.serverId, bk.storagePath, storageRoot);
  if (!sourcePath || storageInfo.state !== 'available' || !storageInfo.fileExists) {
    console.warn(
      `[restore-archive] op=${opId} backup=${bk.id} server=${op.serverId} unavailable: state=${storageInfo.state} storageRoot=${storageRoot} path=${bk.storagePath}`
    );
    res.status(storageInfo.state === 'missing' ? 404 : 409).json({
      error: storageInfo.restoreBlockReason || 'Backup archive is unavailable or failed integrity verification.',
    });
    return;
  }

  if (expectedChecksum && isValidSha256Hex(expectedChecksum)) {
    const actualSourceSha = (storageInfo.actualChecksum || '').trim().toLowerCase();
    if (!actualSourceSha || actualSourceSha !== expectedChecksum) {
      res.status(409).json({ error: 'Backup archive SHA-256 no longer matches the queued restore checksum.' });
      return;
    }
  }
  if (Number.isInteger(expectedSize) && expectedSize > 0 && storageInfo.actualSizeBytes !== expectedSize) {
    res.status(409).json({ error: 'Backup archive size no longer matches the queued restore size.' });
    return;
  }

  const lockKey = `${opId}:${bk.id}`;
  if (activeRestoreConversions.has(lockKey)) {
    res.setHeader('Retry-After', '10');
    res.status(503).json({
      error: `Restore archive for operation #${opId} is already being prepared. Retry in a few seconds.`,
    });
    return;
  }
  activeRestoreConversions.add(lockKey);
  let lockReleased = false;
  const releaseLock = () => {
    if (lockReleased) return;
    lockReleased = true;
    activeRestoreConversions.delete(lockKey);
  };

  try {
    // Run ONE safety check (paths, symlinks, compression ratios, max entries/uncompressed size).
    // When conversion immediately extracts the archive (e.g. 7Z -> TAR.GZ), skip the redundant
    // `7z t -y` full decompression pass because `7z x -y` verifies every CRC during extraction.
    const validation = await validateArchiveFile(sourcePath, {
      originalFilename: `${bk.name}.${bk.archiveFormat}`,
      skipIntegrityTest: likelyNeedsConversion,
    });
    if (!validation.valid || !validation.format) {
      res.status(409).json({ error: validation.error || 'Archive failed safety validation before delivery.' });
      releaseLock();
      return;
    }

    const sourceFormat = validation.format as ArchiveFormatId;
    const needsConversion = requestedDeliveryFormat !== sourceFormat || Boolean(payload['requiresConversion']);

    if (needsConversion) {
      const converted = await convertBackupForExport(
        sourcePath,
        sourceFormat,
        'tar.gz',
        `${bk.name}${FORMAT_BY_ID[sourceFormat]?.primaryExt || ''}`,
        { skipValidation: true }
      );
      let cleaned = false;
      const cleanupOnce = () => {
        if (cleaned) return;
        cleaned = true;
        converted.cleanup();
        releaseLock();
      };
      try {
        const outStat = fs.lstatSync(converted.outputPath);
        const deliverySha = await sha256File(converted.outputPath);
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Content-Type', converted.mimeType);
        res.setHeader('Content-Length', String(outStat.size));
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-TM-Archive-Format', 'tar.gz');
        res.setHeader('X-TM-Archive-Size', String(outStat.size));
        res.setHeader('X-TM-Archive-SHA256', deliverySha);
        res.setHeader('X-TM-Converted-From', sourceFormat);
        const rs = fs.createReadStream(converted.outputPath);
        rs.on('close', cleanupOnce);
        rs.on('error', () => {
          cleanupOnce();
          if (!res.headersSent) res.status(500).end();
        });
        res.on('close', cleanupOnce);
        rs.pipe(res);
      } catch (err) {
        cleanupOnce();
        throw err;
      }
      return;
    }

    const spec = getFormatSpec(sourceFormat) || FORMAT_BY_ID.zip;
    const outStat = fs.lstatSync(sourcePath);
    const deliverySha = storageInfo.actualChecksum || (await sha256File(sourcePath));
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', spec.mimeType);
    res.setHeader('Content-Length', String(outStat.size));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-TM-Archive-Format', spec.id);
    res.setHeader('X-TM-Archive-Size', String(outStat.size));
    res.setHeader('X-TM-Archive-SHA256', deliverySha);
    const rs = fs.createReadStream(sourcePath);
    rs.on('close', releaseLock);
    rs.on('error', () => {
      releaseLock();
      if (!res.headersSent) res.status(500).end();
    });
    res.on('close', releaseLock);
    rs.pipe(res);
  } catch (err) {
    releaseLock();
    const errno = (err as NodeJS.ErrnoException)?.code;
    console.error(
      `[restore-archive] op=${opId} backup=${bk.id} server=${op.serverId} failed: code=${errno || 'ERR'} msg=${err instanceof Error ? err.message : String(err)}`
    );
    if (!res.headersSent) {
      if (errno === 'ENOENT') {
        res.status(404).json({ error: 'Backup archive vanished from control-plane storage during restore preparation.' });
      } else if (errno === 'ENOSPC') {
        res.status(507).json({
          error: 'Insufficient temporary disk space on the control plane to convert this archive. Use Export TAR.GZ or increase container memory/disk.',
        });
      } else if (errno === 'ENOMEM') {
        res.status(503).json({
          error: 'Control plane ran out of memory while converting this archive for restore. Increase container RAM or restore a TAR.GZ/ZIP backup.',
        });
      } else {
        res.status(500).json({
          error: err instanceof Error ? err.message : 'Failed to prepare backup archive for delivery.',
        });
      }
    }
  }
});

infraRouter.post('/agent/console-stream', requireAgentAuth, async (req: AgentRequest, res) => {
  const rl = consoleRateLimiter.check(`console:${req.agentNode!.id}`);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    res.status(429).json({ error: 'Console stream rate limit exceeded.' });
    return;
  }
  const schema = z.object({
    serverId: z.number().int().positive(),
    line: z.string().min(1).max(2000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid console payload.' });
    return;
  }
  const [srv] = await db
    .select({ id: servers.id, nodeId: servers.nodeId })
    .from(servers)
    .where(eq(servers.id, parsed.data.serverId))
    .limit(1);
  if (!srv || srv.nodeId !== req.agentNode!.id) {
    res.status(403).json({ error: 'Server is not assigned to this authenticated node.' });
    return;
  }
  broadcastConsoleEvent(parsed.data.serverId, {
    type: 'console',
    nodeId: req.agentNode!.id,
    line: parsed.data.line,
  });
  res.json({ ok: true });
});
