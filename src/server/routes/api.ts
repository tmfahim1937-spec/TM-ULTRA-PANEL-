import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { desc, eq, and, inArray, sql } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  allocations,
  apiTokens,
  auditLogs,
  backupStorageConfigs,
  backups,
  cloudflareConnections,
  dashboardWidgets,
  eggs,
  extensions,
  invoices,
  marketplaceItems,
  motdTemplates,
  nodeOperations,
  nodes,
  notifications,
  payments,
  plans,
  propertySnapshots,
  scheduleRuns,
  schedules,
  serverDatabases,
  serverIcons,
  servers,
  sessions,
  settings,
  subusers,
  supportTickets,
  ticketMessages,
  users,
} from '../../db/schema.ts';
import { recordAuditLog } from '../../db/users.ts';
import { requireAdmin, requireAuth, type AuthRequest } from '../../middleware/auth.ts';
import { hashApiToken } from '../crypto.ts';
import { validateExternalUrl } from '../pterodactyl.ts';
import {
  buildDockerContainerSpec,
  canSendPowerSignal,
  computeEffectiveNodeStatus,
  DEFAULT_SERVERS_ROOT,
  evaluateProvisionRetryEligibility,
  evaluateServerRepairEligibility,
  formatNodeStatusLabel,
  getSoftwareSupportInfo,
  validateDockerContainerSpec,
  validateSafeJvmFlags,
} from '../../utils/controlPlane.ts';
import { getRequiredJavaVersion, sanitizeRelativePath } from '../../utils/minecraft.ts';
import { buildZipBuffer, inspectZipArchive, isZipMagicBytes } from '../../utils/zipUtils.ts';

export const apiRouter = express.Router();

const BACKUP_STORAGE_ROOT = path.resolve(process.cwd(), 'data', 'backups');
const MAX_IMPORT_BACKUP_BYTES = 100 * 1024 * 1024; // 100 MB ZIP import limit
const MAX_FILE_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB direct editor/file upload limit

function hashSecretScrypt(secret: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(secret, salt, 32).toString('hex');
  return `scrypt:${salt}:${derived}`;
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
  if (!/^backup-\d+-[a-f0-9]+\.zip$/.test(filename)) return null;
  const dir = path.resolve(BACKUP_STORAGE_ROOT, `srv-${serverId}`);
  const full = path.resolve(dir, filename);
  if (!full.startsWith(dir + path.sep)) return null;
  return full;
}

function isDatabaseEngineConfigured(): boolean {
  return Boolean(
    (process.env['PROVISION_DB_HOST'] || '').trim() &&
      (process.env['PROVISION_DB_ADMIN_USER'] || '').trim() &&
      (process.env['PROVISION_DB_ADMIN_PASSWORD'] || '').trim()
  );
}

/** Checks admin, owner, OR active subuser permission for a server */
async function requireServerAccess(
  req: AuthRequest,
  res: express.Response,
  serverId: number,
  requiredPermission?: string
): Promise<{ srv: typeof servers.$inferSelect; isOwnerOrAdmin: boolean; permissions: string[] } | null> {
  if (!Number.isInteger(serverId) || serverId <= 0) {
    res.status(400).json({ error: 'Invalid server ID.' });
    return null;
  }
  const [srv] = await db.select().from(servers).where(eq(servers.id, serverId)).limit(1);
  if (!srv) {
    res.status(404).json({ error: 'Server not found.' });
    return null;
  }
  if (req.dbUser!.isAdmin || srv.ownerId === req.dbUser!.id) {
    return { srv, isOwnerOrAdmin: true, permissions: ['*'] };
  }
  const emailLower = (req.dbUser!.email || '').toLowerCase();
  const [sub] = await db
    .select()
    .from(subusers)
    .where(and(eq(subusers.serverId, srv.id), sql`LOWER(${subusers.userEmail}) = ${emailLower}`))
    .limit(1);
  if (!sub || sub.status === 'revoked') {
    res.status(403).json({ error: 'Forbidden: you do not have access to this server.' });
    return null;
  }
  const perms = Array.isArray(sub.permissions) ? sub.permissions : [];
  if (requiredPermission && !perms.includes('*') && !perms.includes(requiredPermission)) {
    res.status(403).json({ error: `Forbidden: missing "${requiredPermission}" permission for this server.` });
    return null;
  }
  return { srv, isOwnerOrAdmin: false, permissions: perms };
}

/** Dispatches an operation to an online TM Node Agent and briefly polls PostgreSQL for its real result */
async function dispatchAndAwaitAgentOp(params: {
  srv: typeof servers.$inferSelect;
  operationType: string;
  payload: Record<string, unknown>;
  userId: number;
  timeoutMs?: number;
}): Promise<
  | { state: 'completed'; operation: typeof nodeOperations.$inferSelect }
  | { state: 'failed'; operation: typeof nodeOperations.$inferSelect; error: string }
  | { state: 'pending'; operation: typeof nodeOperations.$inferSelect; message: string }
  | { state: 'offline'; httpStatus: number; error: string }
> {
  if (!params.srv.nodeId) {
    return {
      state: 'offline',
      httpStatus: 503,
      error: 'This server is not assigned to a TM Node Agent VPS yet. Assign an Ubuntu VPS in Admin > VPS Setup Wizard.',
    };
  }
  const [node] = await db.select().from(nodes).where(eq(nodes.id, params.srv.nodeId)).limit(1);
  const eff = node
    ? computeEffectiveNodeStatus({
        agentStatus: node.agentStatus,
        maintenanceMode: node.maintenanceMode,
        lastHeartbeatAt: node.lastHeartbeatAt,
      })
    : 'not_configured';
  if (!node || eff !== 'online') {
    return {
      state: 'offline',
      httpStatus: 503,
      error: `Assigned node is currently ${formatNodeStatusLabel(eff)}. Ensure TM Node Agent is running on your VPS.`,
    };
  }
  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: params.srv.id,
      operationType: params.operationType,
      status: 'queued',
      payload: {
        serverId: params.srv.id,
        ...params.payload,
      },
      requestedByUserId: params.userId,
    })
    .returning();

  const deadline = Date.now() + (params.timeoutMs ?? 11_000);
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, 600));
    const [fresh] = await db.select().from(nodeOperations).where(eq(nodeOperations.id, op.id)).limit(1);
    if (!fresh) break;
    if (fresh.status === 'completed') {
      return { state: 'completed', operation: fresh };
    }
    if (fresh.status === 'failed' || fresh.status === 'cancelled') {
      return {
        state: 'failed',
        operation: fresh,
        error: fresh.resultMessage || `Node Agent reported ${params.operationType} failed.`,
      };
    }
  }
  return {
    state: 'pending',
    operation: op,
    message: `Operation #${op.id} (${params.operationType}) is queued for TM Node Agent. Upgrade the VPS agent to v1.1.1+ if file/backup operations remain pending.`,
  };
}

const DEFAULT_BRANDING = {
  companyName: 'TM HOSTING',
  websiteTitle: 'TM HOSTING — Minecraft Hosting Control Panel',
  accentColor: '#10B981',
  logoUrl: '/src/assets/images/tm_hosting_emblem_1798512763991.jpg',
  faviconUrl: '/src/assets/images/tm_hosting_emblem_1798512763991.jpg',
  customDomain: '',
  supportEmail: 'support@tmhosting.example',
  footerText: 'TM HOSTING Infrastructure',
  emailBrandName: 'TM HOSTING Operations',
  billingEnabled: true,
  maintenanceMode: false,
};

const DEFAULT_WIDGETS = [
  'server-stats',
  'resource-allocation',
  'infrastructure-health',
  'recent-activity',
  'recent-backups',
  'quick-actions',
];

// --- Public Health & Branding ---
apiRouter.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'tm-hosting-panel', timestamp: new Date().toISOString() });
});

apiRouter.get('/branding', async (_req, res) => {
  try {
    const rows = await db.select().from(settings).where(eq(settings.key, 'branding')).limit(1);
    const saved = rows[0]?.value && typeof rows[0].value === 'object' ? rows[0].value : {};
    res.json({ branding: { ...DEFAULT_BRANDING, ...(saved as Record<string, unknown>) } });
  } catch (err) {
    console.error('Branding load fallback:', err);
    res.json({ branding: DEFAULT_BRANDING });
  }
});

// --- Public Real Marketplace Proxies (Official Modrinth & Hangar APIs) ---
apiRouter.get('/marketplace/modrinth', async (req, res) => {
  try {
    const query = String(req.query['q'] || '').slice(0, 120);
    const projectType = String(req.query['type'] || 'plugin'); // plugin | mod | modpack
    const loader = String(req.query['loader'] || '').trim().toLowerCase();
    const mcVersion = String(req.query['version'] || '').trim();
    const limit = Math.min(24, Math.max(1, parseInt(String(req.query['limit'] || '12'), 10) || 12));

    const facets: string[][] = [];
    if (projectType === 'modpack') {
      facets.push(['project_type:modpack']);
    } else if (projectType === 'mod') {
      facets.push(['project_type:mod']);
    } else {
      facets.push(['project_type:plugin', 'project_type:mod']);
    }
    if (loader && /^[a-z0-9_-]+$/.test(loader)) {
      facets.push([`categories:${loader}`]);
    }
    if (mcVersion && /^[0-9.]+$/.test(mcVersion)) {
      facets.push([`versions:${mcVersion}`]);
    }

    const url = new URL('https://api.modrinth.com/v2/search');
    if (query) url.searchParams.set('query', query);
    url.searchParams.set('facets', JSON.stringify(facets));
    url.searchParams.set('limit', String(limit));
    url.searchParams.set('index', String(req.query['sort'] || 'downloads'));

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10000);
    const upstream = await fetch(url.toString(), {
      signal: controller.signal,
      headers: { 'User-Agent': 'TM-HOSTING-Control-Panel/1.0 (enterprise-panel)' },
    });
    clearTimeout(timer);

    if (!upstream.ok) {
      res.status(upstream.status).json({ error: `Modrinth API returned HTTP ${upstream.status}` });
      return;
    }
    const data = await upstream.json();
    res.json({ source: 'modrinth', connected: true, data });
  } catch (err) {
    console.error('Modrinth proxy error:', err);
    res.status(502).json({
      source: 'modrinth',
      connected: false,
      error: err instanceof Error ? err.message : 'Unable to reach Modrinth API',
    });
  }
});

apiRouter.get('/marketplace/modrinth/:id/versions', async (req, res) => {
  try {
    const id = String(req.params['id'] || '').trim();
    if (!/^[a-zA-Z0-9_-]{2,64}$/.test(id)) {
      res.status(400).json({ error: 'Invalid project identifier' });
      return;
    }
    const upstream = await fetch(`https://api.modrinth.com/v2/project/${encodeURIComponent(id)}/version`, {
      headers: { 'User-Agent': 'TM-HOSTING-Control-Panel/1.0' },
    });
    if (!upstream.ok) {
      res.status(upstream.status).json({ error: `Modrinth API returned HTTP ${upstream.status}` });
      return;
    }
    const versions = (await upstream.json()) as Array<{
      id: string;
      name: string;
      version_number: string;
      game_versions: string[];
      loaders: string[];
      date_published: string;
      downloads: number;
      files?: Array<{ url: string; filename: string; primary: boolean; size: number }>;
      dependencies?: Array<{ project_id?: string; dependency_type: string }>;
    }>;
    res.json({
      versions: versions.slice(0, 15).map((v) => {
        const primaryFile = v.files?.find((f) => f.primary) ?? v.files?.[0];
        return {
          id: v.id,
          name: v.name,
          versionNumber: v.version_number,
          gameVersions: v.game_versions,
          loaders: v.loaders,
          datePublished: v.date_published,
          downloads: v.downloads,
          downloadUrl: primaryFile?.url ?? null,
          filename: primaryFile?.filename ?? null,
          fileSize: primaryFile?.size ?? 0,
          requiredDeps: (v.dependencies || []).filter((d) => d.dependency_type === 'required').length,
        };
      }),
    });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Failed to fetch versions' });
  }
});

apiRouter.get('/marketplace/hangar', async (req, res) => {
  try {
    const query = String(req.query['q'] || '').slice(0, 120);
    const limit = Math.min(20, Math.max(1, parseInt(String(req.query['limit'] || '10'), 10) || 10));
    const url = new URL('https://hangar.papermc.io/api/v1/projects');
    if (query) url.searchParams.set('q', query);
    url.searchParams.set('limit', String(limit));
    url.searchParams.set('sort', '-downloads');

    const upstream = await fetch(url.toString(), {
      headers: { 'User-Agent': 'TM-HOSTING-Control-Panel/1.0' },
    });
    if (!upstream.ok) {
      res.status(upstream.status).json({ error: `Hangar API returned HTTP ${upstream.status}` });
      return;
    }
    const data = await upstream.json();
    res.json({ source: 'hangar', connected: true, data });
  } catch (err) {
    res.status(502).json({
      source: 'hangar',
      connected: false,
      error: err instanceof Error ? err.message : 'Unable to reach Hangar API',
    });
  }
});

apiRouter.get('/marketplace/curseforge/status', async (_req, res) => {
  const configured = Boolean((process.env['CURSEFORGE_API_KEY'] || '').trim());
  res.json({
    source: 'curseforge',
    configured,
    message: configured
      ? 'CurseForge API key detected on server.'
      : 'CurseForge requires an authorized CURSEFORGE_API_KEY configured in server secrets.',
  });
});

// --- Public Official Version/JAR Metadata Proxy (PaperMC Fill v3, Purpur, Fabric, Quilt, Mojang Vanilla) ---
apiRouter.get('/tools/versions/:software', async (req, res) => {
  const software = String(req.params['software'] || '').toLowerCase().trim();
  const support = getSoftwareSupportInfo(software);
  const fetchedAt = new Date().toISOString();
  const headers = { 'User-Agent': 'TM-HOSTING-Control-Panel/1.1.0 (+https://tm-hosting.local)' };

  const splitReleases = (ids: string[]) => {
    const clean = ids.filter((v) => typeof v === 'string' && v.length > 0);
    const recent = clean.slice(0, 12).map((id) => ({ id, type: 'release' as const }));
    const older = clean.slice(12, 60).map((id) => ({ id, type: 'release' as const }));
    return { recent, older, all: clean.slice(0, 60) };
  };

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      if (software === 'paper' || software === 'velocity' || software === 'waterfall' || software === 'folia') {
        const upstream = await fetch(`https://fill.papermc.io/v3/projects/${software}`, {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`PaperMC Fill v3 API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as {
          versions?: Record<string, string[]>;
        };
        const rawGroups = json.versions && typeof json.versions === 'object' ? Object.values(json.versions) : [];
        const flat = rawGroups.flat().filter((v): v is string => typeof v === 'string');
        const stableOnly = flat.filter((v) => !/(?:-pre|-rc|snapshot|alpha|beta)/i.test(v));
        const snapshotOnly = flat.filter((v) => /(?:-pre|-rc|snapshot|alpha|beta)/i.test(v));
        // Fill v3 returns groups newest-first; deduplicate preserving order
        const dedup = Array.from(new Set(stableOnly));
        const snapDedup = Array.from(new Set(snapshotOnly));
        const { recent, older, all } = splitReleases(dedup);
        const latest = all[0] || null;
        const javaRec = getRequiredJavaVersion(latest || '1.21.4');
        res.json({
          software,
          source: 'fill.papermc.io/v3',
          latest,
          latestSnapshot: snapDedup[0] || null,
          versions: all,
          releases: recent,
          olderReleases: older,
          snapshots: snapDedup.slice(0, 20).map((id) => ({ id, type: 'snapshot' as const })),
          autoInstallSupported: support.autoInstallSupported,
          note: support.note,
          recommendedJava: javaRec.javaMajor,
          fetchedAt,
        });
        return;
      }

      if (software === 'purpur') {
        const upstream = await fetch('https://api.purpurmc.org/v2/purpur', {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`Purpur API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as { versions?: string[] };
        const reversed = [...(json.versions || [])].reverse();
        const { recent, older, all } = splitReleases(reversed);
        const latest = all[0] || null;
        res.json({
          software,
          source: 'api.purpurmc.org/v2',
          latest,
          latestSnapshot: null,
          versions: all,
          releases: recent,
          olderReleases: older,
          snapshots: [],
          autoInstallSupported: support.autoInstallSupported,
          note: support.note,
          recommendedJava: getRequiredJavaVersion(latest || '1.21.4').javaMajor,
          fetchedAt,
        });
        return;
      }

      if (software === 'fabric') {
        const upstream = await fetch('https://meta.fabricmc.net/v2/versions/game', {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`Fabric Meta API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as Array<{ version: string; stable: boolean }>;
        const stable = json.filter((v) => v.stable).map((v) => v.version);
        const snaps = json.filter((v) => !v.stable).slice(0, 25).map((v) => ({ id: v.version, type: 'snapshot' as const }));
        const { recent, older, all } = splitReleases(stable);
        const latest = all[0] || null;
        res.json({
          software,
          source: 'meta.fabricmc.net/v2',
          latest,
          latestSnapshot: snaps[0]?.id || null,
          versions: all,
          releases: recent,
          olderReleases: older,
          snapshots: snaps,
          autoInstallSupported: support.autoInstallSupported,
          note: support.note,
          recommendedJava: getRequiredJavaVersion(latest || '1.21.4').javaMajor,
          fetchedAt,
        });
        return;
      }

      if (software === 'quilt') {
        const upstream = await fetch('https://meta.quiltmc.org/v3/versions/game', {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`Quilt Meta API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as Array<{ version: string; stable: boolean }>;
        const stable = json.filter((v) => v.stable).map((v) => v.version);
        const snaps = json.filter((v) => !v.stable).slice(0, 20).map((v) => ({ id: v.version, type: 'snapshot' as const }));
        const { recent, older, all } = splitReleases(stable);
        const latest = all[0] || null;
        res.json({
          software,
          source: 'meta.quiltmc.org/v3',
          latest,
          latestSnapshot: snaps[0]?.id || null,
          versions: all,
          releases: recent,
          olderReleases: older,
          snapshots: snaps,
          autoInstallSupported: support.autoInstallSupported,
          note: support.note,
          recommendedJava: getRequiredJavaVersion(latest || '1.21.4').javaMajor,
          fetchedAt,
        });
        return;
      }

      if (software === 'vanilla' || software === 'spigot' || software === 'forge' || software === 'neoforge') {
        const upstream = await fetch('https://launchermeta.mojang.com/mc/game/version_manifest_v2.json', {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`Mojang Manifest API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as {
          latest?: { release?: string; snapshot?: string };
          versions?: Array<{ id: string; type: string; releaseTime?: string }>;
        };
        const releaseList = (json.versions || []).filter((v) => v.type === 'release');
        const snapList = (json.versions || []).filter((v) => v.type === 'snapshot').slice(0, 30);
        const recent = releaseList.slice(0, 12).map((v) => ({
          id: v.id,
          type: 'release' as const,
          releaseDate: v.releaseTime,
        }));
        const older = releaseList.slice(12, 60).map((v) => ({
          id: v.id,
          type: 'release' as const,
          releaseDate: v.releaseTime,
        }));
        const latest = json.latest?.release || releaseList[0]?.id || null;
        res.json({
          software,
          source: 'launchermeta.mojang.com',
          latest,
          latestSnapshot: json.latest?.snapshot || snapList[0]?.id || null,
          versions: releaseList.slice(0, 60).map((v) => v.id),
          releases: recent,
          olderReleases: older,
          snapshots: snapList.map((v) => ({
            id: v.id,
            type: 'snapshot' as const,
            releaseDate: v.releaseTime,
          })),
          autoInstallSupported: support.autoInstallSupported,
          note: support.note,
          recommendedJava: getRequiredJavaVersion(latest || '1.21.4').javaMajor,
          fetchedAt,
        });
        return;
      }

      if (software === 'bedrock') {
        res.json({
          software: 'bedrock',
          source: 'itzg/minecraft-bedrock-server',
          latest: 'LATEST',
          latestSnapshot: null,
          versions: ['LATEST', 'PREVIEW'],
          releases: [{ id: 'LATEST', type: 'release' }],
          olderReleases: [],
          snapshots: [{ id: 'PREVIEW', type: 'snapshot' }],
          autoInstallSupported: true,
          note: 'Bedrock Dedicated Server pulls the latest release or preview binary automatically inside Docker.',
          recommendedJava: 0,
          fetchedAt,
        });
        return;
      }

      res.status(400).json({ error: `Unsupported server software "${software}".` });
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    res.status(502).json({
      error: err instanceof Error ? err.message : 'Official version API unavailable',
      software,
      source: support.source,
      autoInstallSupported: support.autoInstallSupported,
      note: support.note,
    });
  }
});

// Live build list & official JAR download metadata (PaperMC Fill v3, Purpur v2, Fabric Meta v2)
apiRouter.get('/tools/versions/:software/:version/builds', async (req, res) => {
  const software = String(req.params['software'] || '').toLowerCase().trim();
  const version = String(req.params['version'] || '').trim();
  if (!/^[a-zA-Z0-9._-]+$/.test(version) || version.length > 40) {
    res.status(400).json({ error: 'Invalid Minecraft version format' });
    return;
  }
  const headers = { 'User-Agent': 'TM-HOSTING-Control-Panel/1.1.0 (+https://tm-hosting.local)' };
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      if (software === 'paper' || software === 'folia' || software === 'velocity' || software === 'waterfall') {
        const upstream = await fetch(
          `https://fill.papermc.io/v3/projects/${software}/versions/${encodeURIComponent(version)}/builds`,
          { headers, signal: controller.signal }
        );
        if (!upstream.ok) throw new Error(`PaperMC Fill v3 builds API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as Array<{
          id: number;
          channel?: string;
          time?: string;
          downloads?: Record<string, { url?: string; name?: string; size?: number; checksums?: { sha256?: string } }>;
        }>;
        const list = Array.isArray(json) ? [...json].reverse().slice(0, 15) : [];
        res.json({
          software,
          version,
          builds: list.map((b) => {
            const dl = b.downloads?.['server:default'] || (b.downloads ? Object.values(b.downloads)[0] : undefined);
            return {
              id: String(b.id),
              channel: b.channel || 'STABLE',
              time: b.time || null,
              downloadUrl: dl?.url || null,
              sha256: dl?.checksums?.sha256 || null,
              sizeBytes: dl?.size || 0,
            };
          }),
          latestBuild: list[0] ? String(list[0].id) : null,
        });
        return;
      }
      if (software === 'purpur') {
        const upstream = await fetch(`https://api.purpurmc.org/v2/purpur/${encodeURIComponent(version)}`, {
          headers,
          signal: controller.signal,
        });
        if (!upstream.ok) throw new Error(`Purpur API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as { builds?: { latest?: string; all?: string[] } };
        const builds = (json.builds?.all || []).slice(-15).reverse();
        res.json({
          software,
          version,
          builds: builds.map((b) => ({
            id: b,
            channel: 'STABLE',
            downloadUrl: `https://api.purpurmc.org/v2/purpur/${encodeURIComponent(version)}/${b}/download`,
          })),
          latestBuild: json.builds?.latest || builds[0] || null,
        });
        return;
      }
      if (software === 'fabric') {
        const upstream = await fetch(
          `https://meta.fabricmc.net/v2/versions/loader/${encodeURIComponent(version)}`,
          { headers, signal: controller.signal }
        );
        if (!upstream.ok) throw new Error(`Fabric loader API returned HTTP ${upstream.status}`);
        const json = (await upstream.json()) as Array<{ loader?: { version?: string; stable?: boolean } }>;
        const builds = (json || [])
          .filter((item) => item.loader?.version)
          .slice(0, 15)
          .map((item) => ({
            id: item.loader!.version!,
            channel: item.loader!.stable ? 'STABLE' : 'BETA',
            downloadUrl: `https://meta.fabricmc.net/v2/versions/loader/${encodeURIComponent(version)}/${encodeURIComponent(item.loader!.version!)}/1.0.1/server/jar`,
          }));
        res.json({
          software,
          version,
          builds,
          latestBuild: builds.find((b) => b.channel === 'STABLE')?.id || builds[0]?.id || null,
        });
        return;
      }
      res.json({ software, version, builds: [], latestBuild: null });
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Could not fetch builds' });
  }
});

// --- Public Real Minecraft Server Status & Player UUID Lookup ---
apiRouter.get('/tools/mc-status', async (req, res) => {
  const address = String(req.query['address'] || '').trim();
  const edition = String(req.query['edition'] || 'java').toLowerCase();
  if (!/^[a-zA-Z0-9.-]+(:[0-9]{1,5})?$/.test(address) || address.length > 120) {
    res.status(400).json({ error: 'Enter a valid hostname or IP address (e.g. play.example.com).' });
    return;
  }
  const lower = address.toLowerCase();
  if (lower.startsWith('localhost') || lower.startsWith('127.') || lower.startsWith('169.254.') || lower.startsWith('10.') || lower.startsWith('192.168.')) {
    res.status(400).json({ error: 'Private or loopback addresses cannot be queried externally.' });
    return;
  }
  try {
    const endpoint =
      edition === 'bedrock'
        ? `https://api.mcsrvstat.us/bedrock/3/${encodeURIComponent(address)}`
        : `https://api.mcsrvstat.us/3/${encodeURIComponent(address)}`;
    const upstream = await fetch(endpoint, { headers: { 'User-Agent': 'TM-HOSTING-Control-Panel/1.0' } });
    if (!upstream.ok) throw new Error(`Status lookup returned HTTP ${upstream.status}`);
    const data = await upstream.json();
    res.json({ address, edition, data });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Status lookup failed' });
  }
});

apiRouter.get('/tools/player-uuid', async (req, res) => {
  const username = String(req.query['username'] || '').trim();
  if (!/^[a-zA-Z0-9_]{3,16}$/.test(username)) {
    res.status(400).json({ error: 'Minecraft usernames must be 3–16 alphanumeric/underscore characters.' });
    return;
  }
  try {
    const upstream = await fetch(`https://api.mojang.com/users/profiles/minecraft/${encodeURIComponent(username)}`);
    if (upstream.status === 404 || upstream.status === 204) {
      res.status(404).json({ error: `No Mojang account found for "${username}".` });
      return;
    }
    if (!upstream.ok) throw new Error(`Mojang API returned HTTP ${upstream.status}`);
    const profile = (await upstream.json()) as { id: string; name: string };
    const formattedUuid = profile.id.replace(
      /^(.{8})(.{4})(.{4})(.{4})(.{12})$/,
      '$1-$2-$3-$4-$5'
    );
    res.json({ username: profile.name, rawUuid: profile.id, uuid: formattedUuid });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'UUID lookup failed' });
  }
});

apiRouter.get('/integration-status', async (_req, res) => {
  try {
    const nodeRows = await db.select().from(nodes);
    const enriched = nodeRows.map((n) => ({
      ...n,
      effectiveStatus: computeEffectiveNodeStatus({
        agentStatus: n.agentStatus,
        maintenanceMode: n.maintenanceMode,
        lastHeartbeatAt: n.lastHeartbeatAt,
      }),
    }));
    const onlineNodes = enriched.filter((n) => n.effectiveStatus === 'online').length;
    const dockerHealthyNodes = enriched.filter(
      (n) => n.effectiveStatus === 'online' && n.dockerStatus === 'healthy'
    ).length;
    const [activeCf] = await db
      .select({ id: cloudflareConnections.id })
      .from(cloudflareConnections)
      .where(eq(cloudflareConnections.status, 'connected'))
      .limit(1);
    res.json({
      controlPlaneMode: 'independent',
      totalNodes: enriched.length,
      onlineNodes,
      dockerHealthyNodes,
      agentConnected: onlineNodes > 0,
      curseforgeConfigured: Boolean((process.env['CURSEFORGE_API_KEY'] || '').trim()),
      s3Configured: Boolean((process.env['S3_BUCKET'] || '').trim() && (process.env['S3_ACCESS_KEY_ID'] || '').trim()),
      cloudflareConfigured: Boolean((process.env['CLOUDFLARE_API_TOKEN'] || '').trim() || activeCf),
    });
  } catch {
    res.json({
      controlPlaneMode: 'independent',
      totalNodes: 0,
      onlineNodes: 0,
      dockerHealthyNodes: 0,
      agentConnected: false,
      curseforgeConfigured: Boolean((process.env['CURSEFORGE_API_KEY'] || '').trim()),
      s3Configured: Boolean((process.env['S3_BUCKET'] || '').trim() && (process.env['S3_ACCESS_KEY_ID'] || '').trim()),
      cloudflareConfigured: Boolean((process.env['CLOUDFLARE_API_TOKEN'] || '').trim()),
    });
  }
});

apiRouter.get('/motd/templates', async (_req, res) => {
  try {
    const rows = await db.select().from(motdTemplates).orderBy(desc(motdTemplates.createdAt)).limit(50);
    res.json({ templates: rows });
  } catch {
    res.json({ templates: [] });
  }
});

apiRouter.get('/plans', async (_req, res) => {
  try {
    const rows = await db.select().from(plans).where(eq(plans.enabled, true)).orderBy(plans.priceCents);
    res.json({ plans: rows });
  } catch {
    res.json({ plans: [] });
  }
});

// --- Discord Webhook Tester (strictly restricted to Discord webhook hostnames to avoid SSRF) ---
apiRouter.post('/tools/discord-webhook', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    webhookUrl: z.string().url(),
    title: z.string().min(1).max(120),
    message: z.string().min(1).max(1500),
    color: z.number().int().min(0).max(0xffffff).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid webhook payload' });
    return;
  }
  const urlCheck = validateExternalUrl(parsed.data.webhookUrl, false);
  if (!urlCheck.ok || !urlCheck.url) {
    res.status(400).json({ error: urlCheck.error || 'Invalid webhook URL' });
    return;
  }
  const allowedHosts = ['discord.com', 'discordapp.com', 'canary.discord.com', 'ptb.discord.com'];
  if (!allowedHosts.includes(urlCheck.url.hostname.toLowerCase()) || !urlCheck.url.pathname.startsWith('/api/webhooks/')) {
    res.status(400).json({ error: 'Webhook URL must point to an official Discord webhook endpoint.' });
    return;
  }
  try {
    const upstream = await fetch(urlCheck.url.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        embeds: [
          {
            title: parsed.data.title,
            description: parsed.data.message,
            color: parsed.data.color ?? 0x10b981,
            timestamp: new Date().toISOString(),
            footer: { text: 'TM HOSTING Control Panel' },
          },
        ],
      }),
    });
    if (!upstream.ok) {
      res.status(upstream.status).json({ error: `Discord returned HTTP ${upstream.status}` });
      return;
    }
    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'webhook.discord_test',
      resourceType: 'webhook',
      details: { status: upstream.status },
    });
    res.json({ ok: true, status: upstream.status });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Failed to deliver webhook' });
  }
});

// --- Authenticated User Endpoints ---
apiRouter.get('/me', requireAuth, async (req: AuthRequest, res) => {
  const user = req.dbUser!;
  const activeSessions = await db
    .select()
    .from(sessions)
    .where(and(eq(sessions.userId, user.id), eq(sessions.revoked, false)))
    .orderBy(desc(sessions.lastActiveAt))
    .limit(10);
  res.json({ user, sessions: activeSessions });
});

apiRouter.patch('/me/preferences', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    preferredTheme: z.enum(['dark', 'light']).optional(),
    displayName: z.string().min(1).max(80).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid preferences' });
    return;
  }
  const updates: Record<string, unknown> = { updatedAt: new Date() };
  if (parsed.data.preferredTheme) updates['preferredTheme'] = parsed.data.preferredTheme;
  if (parsed.data.displayName) updates['displayName'] = parsed.data.displayName;
  const [updated] = await db.update(users).set(updates).where(eq(users.id, req.dbUser!.id)).returning();
  res.json({ user: updated });
});

apiRouter.get('/dashboard/overview', requireAuth, async (req: AuthRequest, res) => {
  try {
    const isAdmin = req.dbUser!.isAdmin;
    const serverRows = isAdmin
      ? await db.select().from(servers)
      : await db.select().from(servers).where(eq(servers.ownerId, req.dbUser!.id));
    const nodeRows = await db.select().from(nodes);
    const [{ totalCustomers }] = await db
      .select({ totalCustomers: sql<number>`count(*)::int` })
      .from(users);
    const recentBackups = await db.select().from(backups).orderBy(desc(backups.createdAt)).limit(6);
    const recentActivity = await db
      .select()
      .from(auditLogs)
      .orderBy(desc(auditLogs.createdAt))
      .limit(8);
    const userNotifs = await db
      .select()
      .from(notifications)
      .where(eq(notifications.userId, req.dbUser!.id))
      .orderBy(desc(notifications.createdAt))
      .limit(8);
    const enrichedNodes = nodeRows.map((n) => {
      const effectiveStatus = computeEffectiveNodeStatus({
        agentStatus: n.agentStatus,
        maintenanceMode: n.maintenanceMode,
        lastHeartbeatAt: n.lastHeartbeatAt,
      });
      return {
        ...n,
        effectiveStatus,
        effectiveStatusLabel: formatNodeStatusLabel(effectiveStatus),
      };
    });

    const onlineServers = serverRows.filter((s) => s.status === 'running').length;
    const offlineServers = serverRows.filter((s) => s.status === 'offline').length;
    const suspendedServers = serverRows.filter((s) => s.isSuspended).length;
    const totalAllocatedRamMb = serverRows.reduce((sum, s) => sum + s.memoryMb, 0);
    const totalAllocatedCpu = serverRows.reduce((sum, s) => sum + s.cpuLimit, 0);
    const totalAllocatedDiskMb = serverRows.reduce((sum, s) => sum + s.diskMb, 0);
    const onlineNodes = enrichedNodes.filter((n) => n.effectiveStatus === 'online').length;

    res.json({
      stats: {
        totalServers: serverRows.length,
        onlineServers,
        offlineServers,
        suspendedServers,
        totalCustomers: isAdmin ? totalCustomers : null,
        activeNodes: onlineNodes,
        totalNodes: enrichedNodes.length,
        totalAllocatedRamMb,
        totalAllocatedCpu,
        totalAllocatedDiskMb,
        liveTelemetryAvailable: onlineNodes > 0,
      },
      servers: serverRows,
      nodes: enrichedNodes,
      recentBackups,
      recentActivity,
      notifications: userNotifs,
      controlPlaneMode: 'independent',
      agentConnected: onlineNodes > 0,
    });
  } catch (err) {
    console.error('Dashboard overview failed:', err);
    res.status(500).json({ error: 'Database query failed. Please try again later.' });
  }
});

apiRouter.get('/dashboard/widgets', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(dashboardWidgets)
    .where(eq(dashboardWidgets.userId, req.dbUser!.id))
    .limit(1);
  res.json({ layout: rows[0]?.layout ?? DEFAULT_WIDGETS });
});

apiRouter.put('/dashboard/widgets', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({ layout: z.array(z.string().min(1).max(60)).min(1).max(20) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid widget layout' });
    return;
  }
  const existing = await db
    .select()
    .from(dashboardWidgets)
    .where(eq(dashboardWidgets.userId, req.dbUser!.id))
    .limit(1);
  if (existing.length > 0) {
    await db
      .update(dashboardWidgets)
      .set({ layout: parsed.data.layout, updatedAt: new Date() })
      .where(eq(dashboardWidgets.id, existing[0].id));
  } else {
    await db.insert(dashboardWidgets).values({ userId: req.dbUser!.id, layout: parsed.data.layout });
  }
  res.json({ layout: parsed.data.layout });
});

// --- Servers CRUD + Pterodactyl Proxy ---
apiRouter.get('/servers', requireAuth, async (req: AuthRequest, res) => {
  try {
    const rows = req.dbUser!.isAdmin
      ? await db.select().from(servers).orderBy(desc(servers.createdAt))
      : await db.select().from(servers).where(eq(servers.ownerId, req.dbUser!.id)).orderBy(desc(servers.createdAt));
    res.json({ servers: rows });
  } catch {
    res.status(500).json({ error: 'Database query failed. Please try again later.' });
  }
});

apiRouter.post('/servers', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    name: z.string().min(2).max(80),
    description: z.string().max(240).optional(),
    edition: z.enum(['java', 'bedrock']),
    software: z.string().min(2).max(40),
    minecraftVersion: z.string().min(1).max(40),
    softwareBuild: z.string().max(40).optional(),
    javaVersion: z.number().int().refine((v) => [8, 11, 17, 21, 25].includes(v)).optional(),
    jvmFlags: z.string().max(500).optional(),
    nodeId: z.number().int().positive().nullable().optional(),
    memoryMb: z.number().int().min(512).max(131072),
    cpuLimit: z.number().int().min(50).max(3200),
    diskMb: z.number().int().min(1024).max(2097152),
    primaryPort: z.number().int().min(1024).max(65535).optional(),
    startupCommand: z.string().max(500).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid server configuration', details: parsed.error.flatten() });
    return;
  }
  const flagCheck = validateSafeJvmFlags(parsed.data.jvmFlags || '');
  if (!flagCheck.valid) {
    res.status(400).json({ error: flagCheck.error || 'Unsafe JVM flags rejected.' });
    return;
  }
  try {
    let nodeOnline = false;
    let targetNode: typeof nodes.$inferSelect | null = null;
    if (parsed.data.nodeId) {
      const [found] = await db.select().from(nodes).where(eq(nodes.id, parsed.data.nodeId)).limit(1);
      if (found) {
        targetNode = found;
        nodeOnline =
          computeEffectiveNodeStatus({
            agentStatus: found.agentStatus,
            maintenanceMode: found.maintenanceMode,
            lastHeartbeatAt: found.lastHeartbeatAt,
          }) === 'online';
      }
    }

    const javaRec = getRequiredJavaVersion(parsed.data.minecraftVersion);
    const chosenJava =
      parsed.data.edition === 'bedrock' ? 21 : (parsed.data.javaVersion ?? javaRec.javaMajor);
    const dockerImage =
      parsed.data.edition === 'bedrock'
        ? 'itzg/minecraft-bedrock-server:latest'
        : `eclipse-temurin:${chosenJava}-jre`;
    const status = nodeOnline ? 'pending_provision' : 'unconnected';

    const [created] = await db
      .insert(servers)
      .values({
        ownerId: req.dbUser!.id,
        nodeId: parsed.data.nodeId ?? null,
        name: parsed.data.name,
        description: parsed.data.description ?? '',
        edition: parsed.data.edition,
        software: parsed.data.software.toLowerCase(),
        minecraftVersion: parsed.data.minecraftVersion.trim(),
        softwareBuild: (parsed.data.softwareBuild || '').trim(),
        javaVersion: chosenJava,
        jvmFlags: flagCheck.sanitized,
        status,
        memoryMb: parsed.data.memoryMb,
        cpuLimit: parsed.data.cpuLimit,
        diskMb: parsed.data.diskMb,
        primaryPort: parsed.data.primaryPort ?? 25565,
        startupCommand: parsed.data.startupCommand ?? '',
        dockerImage,
      })
      .returning();

    let operationQueued = false;
    if (targetNode && nodeOnline) {
      const containerSpec = buildDockerContainerSpec({
        serverId: created.id,
        edition: parsed.data.edition,
        software: created.software,
        minecraftVersion: created.minecraftVersion,
        memoryMb: parsed.data.memoryMb,
        cpuQuotaPercent: parsed.data.cpuLimit,
        port: created.primaryPort,
        javaMajor: chosenJava,
      });
      await db.insert(nodeOperations).values({
        nodeId: targetNode.id,
        serverId: created.id,
        operationType: 'server.create',
        status: 'queued',
        payload: {
          serverId: created.id,
          edition: parsed.data.edition,
          software: created.software,
          minecraftVersion: created.minecraftVersion,
          softwareBuild: created.softwareBuild,
          jvmFlags: created.jvmFlags,
          eulaAccepted: false,
          containerSpec,
        },
        requestedByUserId: req.dbUser!.id,
      });
      operationQueued = true;
    }

    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'server.create',
      resourceType: 'server',
      resourceId: String(created.id),
      details: {
        name: created.name,
        software: created.software,
        version: created.minecraftVersion,
        build: created.softwareBuild,
        javaVersion: created.javaVersion,
        status,
        operationQueued,
      },
    });

    res.status(201).json({
      server: created,
      agentOperationQueued: operationQueued,
      note: operationQueued
        ? 'Queued Docker container creation on the linked online TM Node Agent.'
        : 'Saved in PostgreSQL. Register an Ubuntu VPS in Admin > VPS Setup Wizard and link this server to provision its Docker container.',
    });
  } catch (err) {
    console.error('Server create failed:', err);
    res.status(500).json({ error: 'Failed to create server record.' });
  }
});

apiRouter.delete('/servers/:id', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(serverId)) {
    res.status(400).json({ error: 'Invalid server ID' });
    return;
  }
  const existing = await db.select().from(servers).where(eq(servers.id, serverId)).limit(1);
  if (existing.length === 0) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!req.dbUser!.isAdmin && existing[0].ownerId !== req.dbUser!.id) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  await db.delete(servers).where(eq(servers.id, serverId));
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'server.delete',
    resourceType: 'server',
    resourceId: String(serverId),
    details: { name: existing[0].name },
  });
  res.json({ deleted: true });
});

apiRouter.get('/servers/:id/operations', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'console.read');
  if (!access) return;
  const srv = access.srv;
  const rows = await db
    .select({
      id: nodeOperations.id,
      nodeId: nodeOperations.nodeId,
      serverId: nodeOperations.serverId,
      operationType: nodeOperations.operationType,
      status: nodeOperations.status,
      resultMessage: nodeOperations.resultMessage,
      exitCode: nodeOperations.exitCode,
      createdAt: nodeOperations.createdAt,
      startedAt: nodeOperations.startedAt,
      completedAt: nodeOperations.completedAt,
    })
    .from(nodeOperations)
    .where(eq(nodeOperations.serverId, srv.id))
    .orderBy(desc(nodeOperations.createdAt), desc(nodeOperations.id))
    .limit(15);
  res.json({ operations: rows });
});

apiRouter.post('/servers/:id/retry-provision', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(serverId) || serverId <= 0) {
    res.status(400).json({ error: 'Invalid server ID' });
    return;
  }

  try {
    const result = await db.transaction(async (tx) => {
      // Lock target server row so concurrent clicks cannot enqueue duplicate server.create ops
      await tx.execute(sql`SELECT id FROM servers WHERE id = ${serverId} FOR UPDATE`);
      const [srv] = await tx.select().from(servers).where(eq(servers.id, serverId)).limit(1);
      if (!srv) {
        return { ok: false as const, status: 404, error: 'Server not found' };
      }
      if (!req.dbUser!.isAdmin && srv.ownerId !== req.dbUser!.id) {
        return { ok: false as const, status: 403, error: 'Forbidden' };
      }

      let effStatus: ReturnType<typeof computeEffectiveNodeStatus> = 'not_configured';
      let targetNode: typeof nodes.$inferSelect | null = null;
      if (srv.nodeId) {
        const [found] = await tx.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
        if (found) {
          targetNode = found;
          effStatus = computeEffectiveNodeStatus({
            agentStatus: found.agentStatus,
            maintenanceMode: found.maintenanceMode,
            lastHeartbeatAt: found.lastHeartbeatAt,
          });
        }
      }

      const [activeCreate] = await tx
        .select({ id: nodeOperations.id, status: nodeOperations.status })
        .from(nodeOperations)
        .where(
          and(
            eq(nodeOperations.serverId, srv.id),
            eq(nodeOperations.operationType, 'server.create'),
            inArray(nodeOperations.status, ['queued', 'dispatched'])
          )
        )
        .limit(1);

      const eligibility = evaluateProvisionRetryEligibility({
        serverStatus: srv.status,
        containerId: srv.containerId,
        nodeId: srv.nodeId,
        nodeEffectiveStatus: effStatus,
        hasActiveCreateOperation: Boolean(activeCreate),
      });
      if (!eligibility.allowed) {
        return {
          ok: false as const,
          status: eligibility.httpStatus,
          error: eligibility.error || 'Server is not eligible for provisioning retry.',
          existingOperation: activeCreate ?? undefined,
        };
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
        return {
          ok: false as const,
          status: 400,
          error: `Generated container spec failed security validation: ${check.errors.join('; ')}`,
        };
      }

      const [op] = await tx
        .insert(nodeOperations)
        .values({
          nodeId: targetNode!.id,
          serverId: srv.id,
          operationType: 'server.create',
          status: 'queued',
          payload: {
            serverId: srv.id,
            edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
            software: srv.software,
            minecraftVersion: srv.minecraftVersion,
            eulaAccepted: Boolean(srv.eulaAccepted),
            containerSpec: check.sanitized,
          },
          requestedByUserId: req.dbUser!.id,
        })
        .returning();

      return { ok: true as const, server: srv, node: targetNode!, operation: op, dockerImage: spec.Image };
    });

    if (!result.ok) {
      res.status(result.status).json({
        error: result.error,
        ...(result.existingOperation ? { existingOperation: result.existingOperation } : {}),
      });
      return;
    }

    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'server.provision.retry',
      resourceType: 'server',
      resourceId: String(result.server.id),
      details: {
        operationId: result.operation.id,
        nodeId: result.node.id,
        dockerImage: result.dockerImage,
      },
    });

    res.status(201).json({
      ok: true,
      server: result.server,
      operation: result.operation,
      note: `Queued server.create (#${result.operation.id}) for existing server #${result.server.id} (${result.server.name}). Status stays pending_provision until TM Node Agent confirms container creation.`,
    });
  } catch (err) {
    console.error('Retry provisioning failed:', err);
    res.status(500).json({ error: 'Failed to queue provisioning retry.' });
  }
});

apiRouter.post('/servers/:id/eula', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schema = z.object({ accepted: z.literal(true) });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(serverId) || serverId <= 0 || !parsed.success) {
    res.status(400).json({ error: 'Explicit Minecraft EULA acceptance ({ accepted: true }) is required.' });
    return;
  }
  const [srv] = await db.select().from(servers).where(eq(servers.id, serverId)).limit(1);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!req.dbUser!.isAdmin && srv.ownerId !== req.dbUser!.id) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const now = new Date();
  const [updated] = await db
    .update(servers)
    .set({
      eulaAccepted: true,
      eulaAcceptedAt: now,
      updatedAt: now,
    })
    .where(eq(servers.id, srv.id))
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'server.eula.accept',
    resourceType: 'server',
    resourceId: String(srv.id),
    details: { name: srv.name, acceptedAt: now.toISOString() },
  });

  res.json({ ok: true, server: updated });
});

apiRouter.post('/servers/:id/repair', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  if (!Number.isInteger(serverId) || serverId <= 0) {
    res.status(400).json({ error: 'Invalid server ID' });
    return;
  }

  try {
    const result = await db.transaction(async (tx) => {
      await tx.execute(sql`SELECT id FROM servers WHERE id = ${serverId} FOR UPDATE`);
      const [srv] = await tx.select().from(servers).where(eq(servers.id, serverId)).limit(1);
      if (!srv) {
        return { ok: false as const, status: 404, error: 'Server not found' };
      }
      if (!req.dbUser!.isAdmin && srv.ownerId !== req.dbUser!.id) {
        return { ok: false as const, status: 403, error: 'Forbidden' };
      }

      let effStatus: ReturnType<typeof computeEffectiveNodeStatus> = 'not_configured';
      let targetNode: typeof nodes.$inferSelect | null = null;
      if (srv.nodeId) {
        const [found] = await tx.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
        if (found) {
          targetNode = found;
          effStatus = computeEffectiveNodeStatus({
            agentStatus: found.agentStatus,
            maintenanceMode: found.maintenanceMode,
            lastHeartbeatAt: found.lastHeartbeatAt,
          });
        }
      }

      const [activeOp] = await tx
        .select({ id: nodeOperations.id, status: nodeOperations.status, operationType: nodeOperations.operationType })
        .from(nodeOperations)
        .where(
          and(
            eq(nodeOperations.serverId, srv.id),
            inArray(nodeOperations.operationType, ['server.create', 'server.repair']),
            inArray(nodeOperations.status, ['queued', 'dispatched'])
          )
        )
        .limit(1);

      const eligibility = evaluateServerRepairEligibility({
        nodeId: srv.nodeId,
        nodeEffectiveStatus: effStatus,
        hasActiveProvisionOperation: Boolean(activeOp),
      });
      if (!eligibility.allowed) {
        return {
          ok: false as const,
          status: eligibility.httpStatus,
          error: eligibility.error || 'Server is not eligible for container repair.',
          existingOperation: activeOp ?? undefined,
        };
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
        return {
          ok: false as const,
          status: 400,
          error: `Generated container spec failed security validation: ${check.errors.join('; ')}`,
        };
      }

      const [op] = await tx
        .insert(nodeOperations)
        .values({
          nodeId: targetNode!.id,
          serverId: srv.id,
          operationType: 'server.repair',
          status: 'queued',
          payload: {
            serverId: srv.id,
            edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
            software: srv.software,
            minecraftVersion: srv.minecraftVersion,
            eulaAccepted: Boolean(srv.eulaAccepted),
            containerSpec: check.sanitized,
          },
          requestedByUserId: req.dbUser!.id,
        })
        .returning();

      return { ok: true as const, server: srv, node: targetNode!, operation: op, dockerImage: spec.Image };
    });

    if (!result.ok) {
      res.status(result.status).json({
        error: result.error,
        ...(result.existingOperation ? { existingOperation: result.existingOperation } : {}),
      });
      return;
    }

    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'server.repair.queue',
      resourceType: 'server',
      resourceId: String(result.server.id),
      details: {
        operationId: result.operation.id,
        nodeId: result.node.id,
        dockerImage: result.dockerImage,
        software: result.server.software,
        minecraftVersion: result.server.minecraftVersion,
      },
    });

    res.status(201).json({
      ok: true,
      server: result.server,
      operation: result.operation,
      note: `Queued non-destructive server.repair (#${result.operation.id}) for server #${result.server.id} (${result.server.name}). Preserves DB record and /var/lib/tm-hosting/servers/tm-srv-${result.server.id} volume data while installing/validating server.jar and recreating the container with a safe startup command.`,
    });
  } catch (err) {
    console.error('Server repair failed:', err);
    res.status(500).json({ error: 'Failed to queue server repair.' });
  }
});

apiRouter.post('/servers/:id/power', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schema = z.object({ signal: z.enum(['start', 'stop', 'restart', 'kill']) });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(serverId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid power request' });
    return;
  }
  const access = await requireServerAccess(req, res, serverId, 'power.manage');
  if (!access) return;
  const srv = access.srv;
  if (!srv.nodeId) {
    res.status(503).json({
      error: 'This server is not assigned to a TM Node Agent VPS yet. Register a VPS in Admin > VPS Setup Wizard.',
    });
    return;
  }
  const powerGuard = canSendPowerSignal({ serverStatus: srv.status, containerId: srv.containerId });
  if (!powerGuard.allowed) {
    res.status(powerGuard.httpStatus).json({ error: powerGuard.error });
    return;
  }
  if (
    (parsed.data.signal === 'start' || parsed.data.signal === 'restart') &&
    srv.edition !== 'bedrock' &&
    !srv.eulaAccepted
  ) {
    res.status(409).json({
      error: 'Minecraft EULA has not been accepted for this server. Explicitly accept the EULA (https://aka.ms/MinecraftEULA) before starting.',
      requiresEula: true,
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
      error: `Assigned node is currently ${formatNodeStatusLabel(eff)}. Start TM Node Agent on your VPS before sending power actions.`,
    });
    return;
  }
  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: srv.id,
      operationType: `server.${parsed.data.signal}`,
      status: 'queued',
      payload: {
        serverId: srv.id,
        edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
        software: srv.software,
        minecraftVersion: srv.minecraftVersion,
        eulaAccepted: Boolean(srv.eulaAccepted),
        containerId: srv.containerId || undefined,
        containerName: srv.containerName || `tm-srv-${srv.id}`,
      },
      requestedByUserId: req.dbUser!.id,
    })
    .returning();
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: `server.power.${parsed.data.signal}`,
    resourceType: 'server',
    resourceId: String(serverId),
    details: { operationId: op.id, nodeId: node.id },
  });
  res.json({ ok: true, queued: true, signal: parsed.data.signal, operationId: op.id });
});

apiRouter.post('/servers/:id/command', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schema = z.object({ command: z.string().min(1).max(512) });
  const parsed = schema.safeParse(req.body);
  if (!Number.isInteger(serverId) || !parsed.success) {
    res.status(400).json({ error: 'Invalid command' });
    return;
  }
  const access = await requireServerAccess(req, res, serverId, 'console.send');
  if (!access) return;
  res.status(503).json({
    error: 'Direct container stdin command relay requires an active TM Node Agent attached console session. Connect an Ubuntu VPS via the VPS Setup Wizard.',
  });
});

// --- Server Settings Update & Safe Reinstall ---
apiRouter.patch('/servers/:id', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'settings.manage');
  if (!access) return;

  const schema = z.object({
    name: z.string().min(2).max(80).optional(),
    description: z.string().max(240).optional(),
    javaVersion: z.number().int().refine((v) => [8, 11, 17, 21, 25].includes(v)).optional(),
    jvmFlags: z.string().max(500).optional(),
    memoryMb: z.number().int().min(512).max(131072).optional(),
    cpuLimit: z.number().int().min(50).max(3200).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid server settings', details: parsed.error.flatten() });
    return;
  }

  let sanitizedFlags = access.srv.jvmFlags;
  if (parsed.data.jvmFlags !== undefined) {
    const flagCheck = validateSafeJvmFlags(parsed.data.jvmFlags);
    if (!flagCheck.valid) {
      res.status(400).json({ error: flagCheck.error || 'Unsafe JVM flags rejected.' });
      return;
    }
    sanitizedFlags = flagCheck.sanitized;
  }

  // Enforce node capacity check when resizing RAM/CPU on a linked VPS node
  if (access.srv.nodeId && (parsed.data.memoryMb !== undefined || parsed.data.cpuLimit !== undefined)) {
    const [node] = await db.select().from(nodes).where(eq(nodes.id, access.srv.nodeId)).limit(1);
    if (node) {
      const nextMem = parsed.data.memoryMb ?? access.srv.memoryMb;
      const nextCpu = parsed.data.cpuLimit ?? access.srv.cpuLimit;
      if (node.memoryMb > 0 && nextMem > node.memoryMb) {
        res.status(400).json({ error: `Requested RAM (${nextMem} MB) exceeds node capacity (${node.memoryMb} MB).` });
        return;
      }
      if (node.cpuPercentLimit > 0 && nextCpu > node.cpuPercentLimit) {
        res.status(400).json({ error: `Requested CPU (${nextCpu}%) exceeds node capacity (${node.cpuPercentLimit}%).` });
        return;
      }
    }
  }

  const nextJava = parsed.data.javaVersion ?? access.srv.javaVersion;
  const nextImage =
    access.srv.edition === 'bedrock'
      ? 'itzg/minecraft-bedrock-server:latest'
      : `eclipse-temurin:${nextJava}-jre`;

  const [updated] = await db
    .update(servers)
    .set({
      name: parsed.data.name ?? access.srv.name,
      description: parsed.data.description ?? access.srv.description,
      javaVersion: nextJava,
      jvmFlags: sanitizedFlags,
      dockerImage: nextImage,
      memoryMb: parsed.data.memoryMb ?? access.srv.memoryMb,
      cpuLimit: parsed.data.cpuLimit ?? access.srv.cpuLimit,
      updatedAt: new Date(),
    })
    .where(eq(servers.id, access.srv.id))
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'server.settings.update',
    resourceType: 'server',
    resourceId: String(access.srv.id),
    details: { name: updated.name, javaVersion: updated.javaVersion, memoryMb: updated.memoryMb, cpuLimit: updated.cpuLimit },
  });

  res.json({ ok: true, server: updated });
});

apiRouter.post('/servers/:id/reinstall', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'settings.manage');
  if (!access) return;

  const schema = z.object({ confirmDataLoss: z.literal(true) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Explicit confirmation ({ confirmDataLoss: true }) is required to reinstall server files.' });
    return;
  }

  const srv = access.srv;
  if (!srv.nodeId) {
    res.status(503).json({ error: 'Server is not assigned to a TM Node Agent VPS.' });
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

  const chosenJava = srv.javaVersion || getRequiredJavaVersion(srv.minecraftVersion).javaMajor;
  const spec = buildDockerContainerSpec({
    serverId: srv.id,
    edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
    software: srv.software,
    minecraftVersion: srv.minecraftVersion,
    memoryMb: srv.memoryMb,
    cpuQuotaPercent: srv.cpuLimit,
    port: srv.primaryPort,
    javaMajor: chosenJava,
  });
  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: srv.id,
      operationType: 'server.repair',
      status: 'queued',
      payload: {
        serverId: srv.id,
        edition: srv.edition === 'bedrock' ? 'bedrock' : 'java',
        software: srv.software,
        minecraftVersion: srv.minecraftVersion,
        softwareBuild: srv.softwareBuild || '',
        jvmFlags: srv.jvmFlags || '',
        forceRedownloadJar: true,
        eulaAccepted: Boolean(srv.eulaAccepted),
        containerSpec: spec,
      },
      requestedByUserId: req.dbUser!.id,
    })
    .returning();

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'server.reinstall.queue',
    resourceType: 'server',
    resourceId: String(srv.id),
    details: { operationId: op.id, nodeId: node.id },
  });

  res.status(201).json({ ok: true, operation: op });
});

// --- File Manager & Code Editor API (Strictly confined via Node Agent RPC) ---
function sendAgentRpcResult(
  res: express.Response,
  outcome: Awaited<ReturnType<typeof dispatchAndAwaitAgentOp>>,
  extra?: Record<string, unknown>
) {
  if (outcome.state === 'offline') {
    res.status(outcome.httpStatus).json({ error: outcome.error, agentState: 'offline', ...extra });
    return;
  }
  if (outcome.state === 'failed') {
    res.status(409).json({ error: outcome.error, operationId: outcome.operation.id, agentState: 'failed', ...extra });
    return;
  }
  if (outcome.state === 'pending') {
    res.status(202).json({
      pending: true,
      message: outcome.message,
      operationId: outcome.operation.id,
      agentState: 'pending',
      ...extra,
    });
    return;
  }
  res.json({
    ok: true,
    operationId: outcome.operation.id,
    resultMessage: outcome.operation.resultMessage,
    data: outcome.operation.resultData ?? null,
    ...extra,
  });
}

apiRouter.get('/servers/:id/files', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.read');
  if (!access) return;

  const safeDir = sanitizeRelativePath(String(req.query['directory'] || '/'));
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.list',
    payload: { directory: safeDir },
    userId: req.dbUser!.id,
  });
  if (outcome.state === 'completed' && outcome.operation.resultData && typeof outcome.operation.resultData === 'object') {
    const rd = outcome.operation.resultData as Record<string, unknown>;
    if (Array.isArray(rd['entries'])) {
      rd['entries'] = rd['entries'].map((raw) => {
        const e = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
        const isDir = e['type'] === 'directory' || e['isDirectory'] === true;
        const name = String(e['name'] || '');
        const dotIdx = name.lastIndexOf('.');
        const extension =
          typeof e['extension'] === 'string'
            ? e['extension']
            : !isDir && dotIdx > 0
              ? name.slice(dotIdx + 1).toLowerCase()
              : '';
        return {
          ...e,
          name,
          path: typeof e['path'] === 'string' ? sanitizeRelativePath(e['path']) : safeDir,
          type: isDir ? 'directory' : 'file',
          isDirectory: isDir,
          sizeBytes: isDir ? 0 : Math.max(0, Number(e['sizeBytes'] || 0)),
          modifiedAt: typeof e['modifiedAt'] === 'string' ? e['modifiedAt'] : '',
          extension,
          editable: !isDir && Boolean(e['editable']),
        };
      });
    }
  }
  sendAgentRpcResult(res, outcome, { directory: safeDir });
});

apiRouter.get('/servers/:id/files/content', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.read');
  if (!access) return;

  const safePath = sanitizeRelativePath(String(req.query['path'] || ''));
  if (!safePath || safePath === '/') {
    res.status(400).json({ error: 'Specify a valid file path.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.read',
    payload: { path: safePath, encoding: 'utf8' },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { path: safePath });
});

apiRouter.put('/servers/:id/files/content', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;

  const schema = z.object({
    path: z.string().min(1).max(400),
    content: z.string().max(1_500_000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid file save payload (max 1.5 MB text).' });
    return;
  }
  const safePath = sanitizeRelativePath(parsed.data.path);
  if (!safePath || safePath === '/') {
    res.status(400).json({ error: 'Invalid target file path.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.write',
    payload: { path: safePath, content: parsed.data.content, encoding: 'utf8' },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { path: safePath });
});

apiRouter.post('/servers/:id/files/mkdir', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;

  const schema = z.object({ path: z.string().min(1).max(400) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid folder path.' });
    return;
  }
  const safePath = sanitizeRelativePath(parsed.data.path);
  if (!safePath || safePath === '/') {
    res.status(400).json({ error: 'Invalid folder name.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.mkdir',
    payload: { path: safePath },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { path: safePath });
});

apiRouter.post('/servers/:id/files/upload', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;

  const schema = z.object({
    directory: z.string().max(400).default('/'),
    filename: z.string().min(1).max(160),
    contentBase64: z.string().min(1).max(14_000_000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid upload payload (max 10 MB).' });
    return;
  }
  const cleanName = path.basename(parsed.data.filename).replace(/[^a-zA-Z0-9._-]/g, '_');
  const buf = Buffer.from(parsed.data.contentBase64, 'base64');
  if (buf.length > MAX_FILE_UPLOAD_BYTES) {
    res.status(413).json({ error: 'File exceeds 10 MB direct upload limit.' });
    return;
  }
  const safeDir = sanitizeRelativePath(parsed.data.directory);
  const safePath = sanitizeRelativePath(`${safeDir}/${cleanName}`);
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.write',
    payload: { path: safePath, contentBase64: parsed.data.contentBase64, encoding: 'base64' },
    userId: req.dbUser!.id,
    timeoutMs: 18_000,
  });
  sendAgentRpcResult(res, outcome, { path: safePath, sizeBytes: buf.length });
});

apiRouter.get('/servers/:id/files/download', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.read');
  if (!access) return;

  const safePath = sanitizeRelativePath(String(req.query['path'] || ''));
  if (!safePath || safePath === '/') {
    res.status(400).json({ error: 'Specify a valid file path.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.read',
    payload: { path: safePath, encoding: 'base64' },
    userId: req.dbUser!.id,
  });
  if (outcome.state !== 'completed') {
    sendAgentRpcResult(res, outcome, { path: safePath });
    return;
  }
  const data = outcome.operation.resultData as { contentBase64?: string; content?: string } | null;
  const filename = path.basename(safePath).replace(/[^a-zA-Z0-9._-]/g, '_') || 'download';
  const buf =
    typeof data?.contentBase64 === 'string'
      ? Buffer.from(data.contentBase64, 'base64')
      : Buffer.from(typeof data?.content === 'string' ? data.content : '', 'utf8');
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(buf);
});

apiRouter.post('/servers/:id/files/bulk-download', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.read');
  if (!access) return;

  const schema = z.object({ paths: z.array(z.string().min(1).max(400)).min(1).max(20) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Select 1 to 20 files to download.' });
    return;
  }
  const entries: Array<{ name: string; data: Buffer }> = [];
  for (const rawPath of parsed.data.paths) {
    const safePath = sanitizeRelativePath(rawPath);
    if (!safePath || safePath === '/') continue;
    const outcome = await dispatchAndAwaitAgentOp({
      srv: access.srv,
      operationType: 'files.read',
      payload: { path: safePath, encoding: 'base64' },
      userId: req.dbUser!.id,
      timeoutMs: 9_000,
    });
    if (outcome.state === 'offline') {
      res.status(outcome.httpStatus).json({ error: outcome.error });
      return;
    }
    if (outcome.state !== 'completed') continue;
    const data = outcome.operation.resultData as { contentBase64?: string; content?: string } | null;
    const buf =
      typeof data?.contentBase64 === 'string'
        ? Buffer.from(data.contentBase64, 'base64')
        : Buffer.from(typeof data?.content === 'string' ? data.content : '', 'utf8');
    entries.push({ name: safePath.replace(/^\/+/, ''), data: buf });
  }
  if (entries.length === 0) {
    res.status(409).json({ error: 'Unable to retrieve the selected files from the Node Agent.' });
    return;
  }
  const zipBuf = buildZipBuffer(entries);
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="tm-srv-${access.srv.id}-files.zip"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(zipBuf);
});

apiRouter.post('/servers/:id/files/rename', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({ from: z.string().min(1).max(400), to: z.string().min(1).max(400) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid rename payload.' });
    return;
  }
  const from = sanitizeRelativePath(parsed.data.from);
  const to = sanitizeRelativePath(parsed.data.to);
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.rename',
    payload: { from, to },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { from, to });
});

apiRouter.post('/servers/:id/files/copy', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({ from: z.string().min(1).max(400), to: z.string().min(1).max(400) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid copy payload.' });
    return;
  }
  const from = sanitizeRelativePath(parsed.data.from);
  const to = sanitizeRelativePath(parsed.data.to);
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.copy',
    payload: { from, to },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { from, to });
});

apiRouter.post('/servers/:id/files/move', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({ from: z.string().min(1).max(400), to: z.string().min(1).max(400) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid move payload.' });
    return;
  }
  const from = sanitizeRelativePath(parsed.data.from);
  const to = sanitizeRelativePath(parsed.data.to);
  if (!from || from === '/') {
    res.status(400).json({ error: 'Cannot move the server root directory.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.move',
    payload: { from, to },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { from, to });
});

apiRouter.post('/servers/:id/files/duplicate', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({ path: z.string().min(1).max(400) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid duplicate payload.' });
    return;
  }
  const target = sanitizeRelativePath(parsed.data.path);
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.duplicate',
    payload: { path: target },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { path: target });
});

apiRouter.post('/servers/:id/files/compress', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({
    paths: z.array(z.string().min(1).max(400)).min(1).max(50),
    archiveName: z.string().min(1).max(120).default('archive.zip'),
    directory: z.string().max(400).default('/'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid compress payload.' });
    return;
  }
  const safeName = path.basename(parsed.data.archiveName).replace(/[^a-zA-Z0-9._-]/g, '_');
  const finalName = safeName.endsWith('.zip') ? safeName : `${safeName}.zip`;
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.compress',
    payload: {
      directory: sanitizeRelativePath(parsed.data.directory),
      archiveName: finalName,
      paths: parsed.data.paths.map((p) => sanitizeRelativePath(p)),
    },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { archiveName: finalName });
});

apiRouter.post('/servers/:id/files/extract', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({
    path: z.string().min(1).max(400),
    destination: z.string().max(400).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid extract payload.' });
    return;
  }
  const safePath = sanitizeRelativePath(parsed.data.path);
  const safeDest = sanitizeRelativePath(parsed.data.destination || path.posix.dirname(safePath));
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.extract',
    payload: { path: safePath, destination: safeDest },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { path: safePath, destination: safeDest });
});

apiRouter.post('/servers/:id/files/delete', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'files.write');
  if (!access) return;
  const schema = z.object({
    paths: z.array(z.string().min(1).max(400)).min(1).max(100),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid delete payload.' });
    return;
  }
  const safePaths = parsed.data.paths.map((p) => sanitizeRelativePath(p)).filter((p) => p !== '/');
  if (safePaths.length === 0) {
    res.status(400).json({ error: 'Cannot delete the server root directory.' });
    return;
  }
  const outcome = await dispatchAndAwaitAgentOp({
    srv: access.srv,
    operationType: 'files.delete',
    payload: { paths: safePaths },
    userId: req.dbUser!.id,
  });
  sendAgentRpcResult(res, outcome, { paths: safePaths });
});

// --- Backup Center (Real Archive Verification, Import, Download, Restore, Retention) ---
apiRouter.get('/servers/:id/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access) return;

  const rows = await db
    .select()
    .from(backups)
    .where(eq(backups.serverId, access.srv.id))
    .orderBy(desc(backups.createdAt));
  const storageUsageBytes = rows.reduce((sum, b) => sum + (b.sizeBytes || 0), 0);
  const [storageCfg] = await db.select().from(backupStorageConfigs).limit(1);

  res.json({
    backups: rows,
    storageUsageBytes,
    s3Configured: Boolean((process.env['S3_BUCKET'] || '').trim() && (process.env['S3_ACCESS_KEY_ID'] || '').trim()),
    retentionDays: storageCfg?.retentionDays ?? 14,
  });
});

apiRouter.post('/servers/:id/backups', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access) return;

  const schema = z.object({
    name: z.string().min(1).max(120),
    description: z.string().max(240).optional(),
    scope: z.enum(['full', 'world', 'plugins', 'config']).default('full'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid backup request' });
    return;
  }

  const srv = access.srv;
  if (!srv.nodeId) {
    res.status(503).json({
      error: 'Cannot create a live server backup: this server is not assigned to an online TM Node Agent VPS. You can still import an existing ZIP backup from your device.',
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
      name: parsed.data.name,
      description: parsed.data.description ?? '',
      scope: parsed.data.scope,
      archiveFormat: 'zip',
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
    details: { serverId: srv.id, scope: parsed.data.scope, operationId: op.id },
  });
  res.status(201).json({ backup: row, operationId: op.id });
});

apiRouter.post(
  '/servers/:id/backups/import',
  requireAuth,
  express.raw({ type: ['application/zip', 'application/octet-stream'], limit: '100mb' }),
  async (req: AuthRequest, res) => {
    const serverId = parseInt(String(req.params['id']), 10);
    const access = await requireServerAccess(req, res, serverId, 'backups.manage');
    if (!access) return;

    try {
      let archiveBuffer: Buffer;
      let backupName = '';
      let description = '';
      let scope: 'full' | 'world' | 'plugins' | 'config' = 'full';

      if (Buffer.isBuffer(req.body)) {
        archiveBuffer = req.body;
        backupName = String(req.query['name'] || 'Imported Backup').slice(0, 120);
        description = String(req.query['description'] || '').slice(0, 240);
        const qScope = String(req.query['scope'] || 'full');
        scope = (['full', 'world', 'plugins', 'config'].includes(qScope) ? qScope : 'full') as typeof scope;
      } else {
        const schema = z.object({
          name: z.string().min(1).max(120),
          description: z.string().max(240).optional(),
          scope: z.enum(['full', 'world', 'plugins', 'config']).default('full'),
          archiveBase64: z.string().min(10),
        });
        const parsed = schema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({ error: 'Provide a valid ZIP file upload or base64 archive payload.' });
          return;
        }
        backupName = parsed.data.name;
        description = parsed.data.description ?? '';
        scope = parsed.data.scope;
        archiveBuffer = Buffer.from(parsed.data.archiveBase64, 'base64');
      }

      if (archiveBuffer.length === 0 || archiveBuffer.length > MAX_IMPORT_BACKUP_BYTES) {
        res.status(400).json({ error: 'Archive size must be between 1 byte and 100 MB.' });
        return;
      }
      if (!isZipMagicBytes(archiveBuffer)) {
        res.status(400).json({ error: 'Invalid archive format: only standard ZIP archives are accepted.' });
        return;
      }

      const inspection = inspectZipArchive(archiveBuffer);
      if (!inspection.valid) {
        res.status(400).json({ error: `Archive failed integrity/security validation: ${inspection.error}` });
        return;
      }

      const checksum = crypto.createHash('sha256').update(archiveBuffer).digest('hex');
      const [row] = await db
        .insert(backups)
        .values({
          serverId: access.srv.id,
          name: backupName.trim() || 'Imported Backup',
          description: description || `Imported ZIP (${inspection.entries.length} entries validated)`,
          scope,
          sizeBytes: archiveBuffer.length,
          checksum,
          archiveFormat: 'zip',
          sourceType: 'import',
          progressPercent: 100,
          status: 'verified',
        })
        .returning();

      const serverDir = getSafeServerBackupDir(access.srv.id);
      const filename = `backup-${row.id}-${checksum.slice(0, 12)}.zip`;
      const targetPath = path.resolve(serverDir, filename);
      if (!targetPath.startsWith(serverDir + path.sep)) {
        await db.delete(backups).where(eq(backups.id, row.id));
        res.status(400).json({ error: 'Invalid backup storage destination.' });
        return;
      }
      const tmpPath = `${targetPath}.tmp`;
      fs.writeFileSync(tmpPath, archiveBuffer, { mode: 0o600 });
      fs.renameSync(tmpPath, targetPath);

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
          serverId: access.srv.id,
          sizeBytes: archiveBuffer.length,
          checksum,
          entryCount: inspection.entries.length,
        },
      });

      res.status(201).json({
        ok: true,
        backup: updated,
        validation: {
          entryCount: inspection.entries.length,
          totalUncompressedBytes: inspection.totalUncompressedBytes,
          checksum,
        },
      });
    } catch (err) {
      console.error('Backup import error:', err);
      res.status(500).json({ error: 'Failed to validate and store imported backup.' });
    }
  }
);

apiRouter.get('/servers/:id/backups/:backupId/download', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access || !Number.isInteger(backupId)) {
    if (access) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, access.srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const filePath = resolveSafeBackupFile(access.srv.id, bk.storagePath);
  if (!filePath || !fs.existsSync(filePath)) {
    res.status(404).json({
      error: bk.sourceType === 'agent'
        ? `This archive is stored on the remote VPS node (${bk.storagePath || 'agent volume'}). Download directly via SFTP or upgrade off-node S3 storage.`
        : 'Backup file could not be located in control-plane storage.',
    });
    return;
  }
  const safeFile = bk.name.replace(/[^a-zA-Z0-9._-]/g, '_') || `backup-${bk.id}`;
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename="${safeFile}.zip"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  fs.createReadStream(filePath).pipe(res);
});

apiRouter.patch('/servers/:id/backups/:backupId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access || !Number.isInteger(backupId)) {
    if (access) res.status(400).json({ error: 'Invalid backup ID.' });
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
    .where(and(eq(backups.id, backupId), eq(backups.serverId, access.srv.id)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  res.json({ backup: updated });
});

apiRouter.delete('/servers/:id/backups/:backupId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access || !Number.isInteger(backupId)) {
    if (access) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const [deleted] = await db
    .delete(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, access.srv.id)))
    .returning();
  if (!deleted) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  const localPath = resolveSafeBackupFile(access.srv.id, deleted.storagePath);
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
    details: { serverId: access.srv.id, name: deleted.name },
  });
  res.json({ deleted: true });
});

apiRouter.post('/servers/:id/backups/:backupId/restore', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const backupId = parseInt(String(req.params['backupId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'backups.manage');
  if (!access || !Number.isInteger(backupId)) {
    if (access) res.status(400).json({ error: 'Invalid backup ID.' });
    return;
  }
  const schema = z.object({ confirmOverwrite: z.literal(true) });
  if (!schema.safeParse(req.body).success) {
    res.status(400).json({ error: 'Explicit confirmation ({ confirmOverwrite: true }) is required to restore.' });
    return;
  }
  const [bk] = await db
    .select()
    .from(backups)
    .where(and(eq(backups.id, backupId), eq(backups.serverId, access.srv.id)))
    .limit(1);
  if (!bk) {
    res.status(404).json({ error: 'Backup not found.' });
    return;
  }
  if (!access.srv.nodeId) {
    res.status(503).json({ error: 'Server must be assigned to an online TM Node Agent VPS before restoring backups.' });
    return;
  }
  const [node] = await db.select().from(nodes).where(eq(nodes.id, access.srv.nodeId)).limit(1);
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
  const [op] = await db
    .insert(nodeOperations)
    .values({
      nodeId: node.id,
      serverId: access.srv.id,
      operationType: 'backup.restore',
      status: 'queued',
      payload: {
        serverId: access.srv.id,
        backupId: bk.id,
        archivePath: bk.storagePath,
        scope: bk.scope,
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
    details: { serverId: access.srv.id, operationId: op.id },
  });
  res.status(201).json({ ok: true, operationId: op.id, message: `Restore queued (#${op.id}) for backup "${bk.name}".` });
});

// --- Database Management (Honest requires_engine reporting when no MariaDB/MySQL host is configured) ---
apiRouter.get('/servers/:id/databases', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'databases.manage');
  if (!access) return;

  const rows = await db
    .select({
      id: serverDatabases.id,
      serverId: serverDatabases.serverId,
      name: serverDatabases.name,
      hostname: serverDatabases.hostname,
      port: serverDatabases.port,
      username: serverDatabases.username,
      remoteAccess: serverDatabases.remoteAccess,
      privileges: serverDatabases.privileges,
      status: serverDatabases.status,
      errorMessage: serverDatabases.errorMessage,
      sizeMb: serverDatabases.sizeMb,
      createdAt: serverDatabases.createdAt,
    })
    .from(serverDatabases)
    .where(eq(serverDatabases.serverId, access.srv.id))
    .orderBy(desc(serverDatabases.createdAt));

  res.json({
    databases: rows,
    engineConfigured: isDatabaseEngineConfigured(),
    engineType: (process.env['PROVISION_DB_ENGINE'] || 'mariadb').toLowerCase(),
    engineHost: isDatabaseEngineConfigured() ? (process.env['PROVISION_DB_HOST'] || '') : '',
  });
});

apiRouter.post('/servers/:id/databases', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'databases.manage');
  if (!access) return;

  const schema = z.object({
    name: z.string().min(2).max(40).regex(/^[a-zA-Z0-9_]+$/, 'Database name may only use letters, numbers, and underscores.'),
    remoteAccess: z.string().min(1).max(64).default('%'),
    privileges: z.enum(['ALL PRIVILEGES', 'READ ONLY', 'READ/WRITE']).default('ALL PRIVILEGES'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid database configuration.' });
    return;
  }

  const engineConfigured = isDatabaseEngineConfigured();
  const dbName = `s${access.srv.id}_${parsed.data.name.toLowerCase()}`;
  const dbUser = `u${access.srv.id}_${crypto.randomBytes(4).toString('hex')}`;
  const generatedPassword = crypto.randomBytes(18).toString('base64url');
  const passwordHash = hashSecretScrypt(generatedPassword);
  const dbPort = parseInt(process.env['PROVISION_DB_PORT'] || '3306', 10) || 3306;
  const host = engineConfigured ? (process.env['PROVISION_DB_HOST'] || '').trim() : '';

  const [created] = await db
    .insert(serverDatabases)
    .values({
      serverId: access.srv.id,
      name: dbName,
      hostname: host || 'unconfigured',
      port: dbPort,
      username: dbUser,
      remoteAccess: parsed.data.remoteAccess,
      privileges: parsed.data.privileges,
      status: engineConfigured ? 'pending_provision' : 'requires_engine',
      passwordHash,
      errorMessage: engineConfigured
        ? 'Engine credentials detected. Provisioning worker integration required to execute CREATE DATABASE.'
        : 'No external MySQL/MariaDB provisioning engine configured (set PROVISION_DB_HOST, PROVISION_DB_ADMIN_USER, PROVISION_DB_ADMIN_PASSWORD). Credentials generated and stored as hash only.',
      sizeMb: 0,
    })
    .returning({
      id: serverDatabases.id,
      serverId: serverDatabases.serverId,
      name: serverDatabases.name,
      hostname: serverDatabases.hostname,
      port: serverDatabases.port,
      username: serverDatabases.username,
      remoteAccess: serverDatabases.remoteAccess,
      privileges: serverDatabases.privileges,
      status: serverDatabases.status,
      errorMessage: serverDatabases.errorMessage,
      sizeMb: serverDatabases.sizeMb,
      createdAt: serverDatabases.createdAt,
    });

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.create',
    resourceType: 'database',
    resourceId: String(created.id),
    details: { serverId: access.srv.id, name: dbName, status: created.status },
  });

  res.status(201).json({
    database: created,
    generatedPassword,
    engineConfigured,
  });
});

apiRouter.patch('/servers/:id/databases/:dbId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'databases.manage');
  if (!access || !Number.isInteger(dbId)) {
    if (access) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }
  const schema = z.object({
    resetPassword: z.boolean().optional(),
    remoteAccess: z.string().min(1).max(64).optional(),
    privileges: z.enum(['ALL PRIVILEGES', 'READ ONLY', 'READ/WRITE']).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid update payload.' });
    return;
  }

  let newPassword: string | undefined;
  const patch: Record<string, unknown> = {};
  if (parsed.data.remoteAccess !== undefined) patch['remoteAccess'] = parsed.data.remoteAccess;
  if (parsed.data.privileges !== undefined) patch['privileges'] = parsed.data.privileges;
  if (parsed.data.resetPassword) {
    newPassword = crypto.randomBytes(18).toString('base64url');
    patch['passwordHash'] = hashSecretScrypt(newPassword);
  }
  const [updated] = await db
    .update(serverDatabases)
    .set(patch)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, access.srv.id)))
    .returning({
      id: serverDatabases.id,
      serverId: serverDatabases.serverId,
      name: serverDatabases.name,
      hostname: serverDatabases.hostname,
      port: serverDatabases.port,
      username: serverDatabases.username,
      remoteAccess: serverDatabases.remoteAccess,
      privileges: serverDatabases.privileges,
      status: serverDatabases.status,
      errorMessage: serverDatabases.errorMessage,
      sizeMb: serverDatabases.sizeMb,
      createdAt: serverDatabases.createdAt,
    });
  if (!updated) {
    res.status(404).json({ error: 'Database record not found.' });
    return;
  }
  res.json({ database: updated, ...(newPassword ? { generatedPassword: newPassword } : {}) });
});

apiRouter.delete('/servers/:id/databases/:dbId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const dbId = parseInt(String(req.params['dbId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'databases.manage');
  if (!access || !Number.isInteger(dbId)) {
    if (access) res.status(400).json({ error: 'Invalid database ID.' });
    return;
  }
  const [deleted] = await db
    .delete(serverDatabases)
    .where(and(eq(serverDatabases.id, dbId), eq(serverDatabases.serverId, access.srv.id)))
    .returning({ id: serverDatabases.id, name: serverDatabases.name });
  if (!deleted) {
    res.status(404).json({ error: 'Database record not found.' });
    return;
  }
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'database.delete',
    resourceType: 'database',
    resourceId: String(dbId),
    details: { serverId: access.srv.id, name: deleted.name },
  });
  res.json({ deleted: true });
});

// --- Schedules & Execution History ---
apiRouter.get('/servers/:id/schedules', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access) return;
  const rows = await db
    .select()
    .from(schedules)
    .where(eq(schedules.serverId, access.srv.id))
    .orderBy(desc(schedules.createdAt));
  res.json({ schedules: rows });
});

apiRouter.post('/servers/:id/schedules', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access) return;
  const schema = z.object({
    name: z.string().min(2).max(100),
    cronExpression: z.string().min(5).max(80),
    timezone: z.string().max(60).default('UTC'),
    actionType: z.enum(['restart', 'backup', 'command', 'announcement', 'maintenance']),
    payload: z.string().max(500).default(''),
    isActive: z.boolean().default(true),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid schedule data' });
    return;
  }
  const [row] = await db.insert(schedules).values({ serverId: access.srv.id, ...parsed.data }).returning();
  res.status(201).json({ schedule: row });
});

apiRouter.patch('/servers/:id/schedules/:schedId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schedId = parseInt(String(req.params['schedId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access || !Number.isInteger(schedId)) {
    if (access) res.status(400).json({ error: 'Invalid schedule ID.' });
    return;
  }
  const schema = z.object({
    name: z.string().min(2).max(100).optional(),
    cronExpression: z.string().min(5).max(80).optional(),
    timezone: z.string().max(60).optional(),
    actionType: z.enum(['restart', 'backup', 'command', 'announcement', 'maintenance']).optional(),
    payload: z.string().max(500).optional(),
    isActive: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid schedule update.' });
    return;
  }
  const [updated] = await db
    .update(schedules)
    .set(parsed.data)
    .where(and(eq(schedules.id, schedId), eq(schedules.serverId, access.srv.id)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Schedule not found.' });
    return;
  }
  res.json({ schedule: updated });
});

apiRouter.delete('/servers/:id/schedules/:schedId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schedId = parseInt(String(req.params['schedId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access || !Number.isInteger(schedId)) {
    if (access) res.status(400).json({ error: 'Invalid schedule ID.' });
    return;
  }
  await db.delete(schedules).where(and(eq(schedules.id, schedId), eq(schedules.serverId, access.srv.id)));
  res.json({ deleted: true });
});

apiRouter.get('/servers/:id/schedules/:schedId/runs', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schedId = parseInt(String(req.params['schedId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access || !Number.isInteger(schedId)) {
    if (access) res.status(400).json({ error: 'Invalid schedule ID.' });
    return;
  }
  const runs = await db
    .select()
    .from(scheduleRuns)
    .where(and(eq(scheduleRuns.scheduleId, schedId), eq(scheduleRuns.serverId, access.srv.id)))
    .orderBy(desc(scheduleRuns.executedAt))
    .limit(20);
  res.json({ runs });
});

apiRouter.post('/servers/:id/schedules/:schedId/run', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const schedId = parseInt(String(req.params['schedId']), 10);
  const access = await requireServerAccess(req, res, serverId, 'schedules.manage');
  if (!access || !Number.isInteger(schedId)) {
    if (access) res.status(400).json({ error: 'Invalid schedule ID.' });
    return;
  }
  const [sched] = await db
    .select()
    .from(schedules)
    .where(and(eq(schedules.id, schedId), eq(schedules.serverId, access.srv.id)))
    .limit(1);
  if (!sched) {
    res.status(404).json({ error: 'Schedule not found.' });
    return;
  }
  const srv = access.srv;
  const now = new Date();
  let runStatus = 'skipped';
  let runMessage = 'No live node connected to execute this schedule action.';
  let operationId: number | null = null;

  if (srv.nodeId && (sched.actionType === 'restart' || sched.actionType === 'backup')) {
    const [node] = await db.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
    const eff = node
      ? computeEffectiveNodeStatus({
          agentStatus: node.agentStatus,
          maintenanceMode: node.maintenanceMode,
          lastHeartbeatAt: node.lastHeartbeatAt,
        })
      : 'not_configured';
    if (node && eff === 'online') {
      const opType = sched.actionType === 'restart' ? 'server.restart' : 'backup.create';
      const [op] = await db
        .insert(nodeOperations)
        .values({
          nodeId: node.id,
          serverId: srv.id,
          operationType: opType,
          status: 'queued',
          payload: {
            serverId: srv.id,
            scheduleId: sched.id,
            ...(sched.actionType === 'restart'
              ? { containerName: `tm-srv-${srv.id}`, containerId: srv.containerId || undefined }
              : { name: `Scheduled: ${sched.name}`, scope: 'full' }),
          },
          requestedByUserId: req.dbUser!.id,
        })
        .returning();
      operationId = op.id;
      runStatus = 'queued';
      runMessage = `Queued ${opType} (#${op.id}) on online node ${node.name}.`;
    } else {
      runStatus = 'failed';
      runMessage = `Assigned node is currently ${formatNodeStatusLabel(eff)}.`;
    }
  } else if (sched.actionType === 'command' || sched.actionType === 'announcement') {
    runStatus = 'skipped';
    runMessage = 'Command/announcement execution requires an attached interactive console session in TM Node Agent.';
  } else if (sched.actionType === 'maintenance') {
    runStatus = 'completed';
    runMessage = 'Maintenance run recorded in schedule history.';
  }

  const [run] = await db
    .insert(scheduleRuns)
    .values({
      scheduleId: sched.id,
      serverId: srv.id,
      status: runStatus,
      message: runMessage,
      operationId,
      executedAt: now,
    })
    .returning();
  await db
    .update(schedules)
    .set({ lastRunAt: now, lastStatus: runStatus })
    .where(eq(schedules.id, sched.id));

  res.json({ ok: true, run });
});

// --- Subusers Management (Owner/Admin only) ---
apiRouter.get('/servers/:id/subusers', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId);
  if (!access) return;
  const rows = await db.select().from(subusers).where(eq(subusers.serverId, access.srv.id)).orderBy(desc(subusers.createdAt));
  res.json({ subusers: rows });
});

apiRouter.post('/servers/:id/subusers', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const access = await requireServerAccess(req, res, serverId);
  if (!access) return;
  if (!access.isOwnerOrAdmin) {
    res.status(403).json({ error: 'Only the server owner or administrator can invite subusers.' });
    return;
  }
  const schema = z.object({
    userEmail: z.string().email(),
    permissions: z.array(z.string()).min(1).default(['console.read']),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid subuser payload' });
    return;
  }
  const emailLower = parsed.data.userEmail.toLowerCase();
  const [matchedUser] = await db.select({ id: users.id }).from(users).where(sql`LOWER(${users.email}) = ${emailLower}`).limit(1);
  const [row] = await db
    .insert(subusers)
    .values({
      serverId: access.srv.id,
      userEmail: emailLower,
      userId: matchedUser?.id ?? null,
      permissions: parsed.data.permissions,
      status: matchedUser ? 'active' : 'invited',
    })
    .onConflictDoUpdate({
      target: [subusers.serverId, subusers.userEmail],
      set: {
        permissions: parsed.data.permissions,
        status: matchedUser ? 'active' : 'invited',
      },
    })
    .returning();
  res.status(201).json({ subuser: row });
});

apiRouter.patch('/servers/:id/subusers/:subId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const subId = parseInt(String(req.params['subId']), 10);
  const access = await requireServerAccess(req, res, serverId);
  if (!access || !Number.isInteger(subId)) {
    if (access) res.status(400).json({ error: 'Invalid subuser ID.' });
    return;
  }
  if (!access.isOwnerOrAdmin) {
    res.status(403).json({ error: 'Only the server owner or administrator can edit subuser permissions.' });
    return;
  }
  const schema = z.object({
    permissions: z.array(z.string()).min(1),
    status: z.enum(['active', 'invited', 'revoked']).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid permissions payload.' });
    return;
  }
  const [updated] = await db
    .update(subusers)
    .set(parsed.data)
    .where(and(eq(subusers.id, subId), eq(subusers.serverId, access.srv.id)))
    .returning();
  if (!updated) {
    res.status(404).json({ error: 'Subuser not found.' });
    return;
  }
  res.json({ subuser: updated });
});

apiRouter.delete('/servers/:id/subusers/:subId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = parseInt(String(req.params['id']), 10);
  const subId = parseInt(String(req.params['subId']), 10);
  const access = await requireServerAccess(req, res, serverId);
  if (!access || !Number.isInteger(subId)) {
    if (access) res.status(400).json({ error: 'Invalid subuser ID.' });
    return;
  }
  if (!access.isOwnerOrAdmin) {
    res.status(403).json({ error: 'Only the server owner or administrator can remove subusers.' });
    return;
  }
  await db.delete(subusers).where(and(eq(subusers.id, subId), eq(subusers.serverId, access.srv.id)));
  res.json({ deleted: true });
});

// --- Minecraft Studio Persistence ---
apiRouter.post('/motd/templates', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    title: z.string().min(2).max(80),
    line1: z.string().max(300),
    line2: z.string().max(300).default(''),
    targetVersion: z.string().max(20).default('1.21.4'),
    category: z.string().max(40).default('custom'),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid MOTD template' });
    return;
  }
  const [row] = await db
    .insert(motdTemplates)
    .values({ ownerId: req.dbUser!.id, ...parsed.data })
    .returning();
  res.status(201).json({ template: row });
});

apiRouter.delete('/motd/templates/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = parseInt(String(req.params['id']), 10);
  await db.delete(motdTemplates).where(and(eq(motdTemplates.id, id), eq(motdTemplates.ownerId, req.dbUser!.id)));
  res.json({ deleted: true });
});

apiRouter.get('/studio/icons', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(serverIcons)
    .where(eq(serverIcons.ownerId, req.dbUser!.id))
    .orderBy(desc(serverIcons.createdAt))
    .limit(20);
  res.json({ icons: rows });
});

apiRouter.post('/studio/icons', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    filename: z.string().max(80).default('server-icon.png'),
    dataUrl: z.string().startsWith('data:image/png;base64,').max(120000),
    sizeBytes: z.number().int().min(1).max(200000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Only validated PNG data URLs are allowed.' });
    return;
  }
  const [row] = await db
    .insert(serverIcons)
    .values({
      ownerId: req.dbUser!.id,
      filename: parsed.data.filename,
      dataUrl: parsed.data.dataUrl,
      width: 64,
      height: 64,
      sizeBytes: parsed.data.sizeBytes,
      isActive: true,
    })
    .returning();
  res.status(201).json({ icon: row });
});

apiRouter.get('/studio/properties', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(propertySnapshots)
    .where(eq(propertySnapshots.ownerId, req.dbUser!.id))
    .orderBy(desc(propertySnapshots.createdAt))
    .limit(15);
  res.json({ snapshots: rows });
});

apiRouter.post('/studio/properties', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    label: z.string().min(1).max(100),
    properties: z.record(z.string(), z.string()),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid properties snapshot' });
    return;
  }
  const [row] = await db
    .insert(propertySnapshots)
    .values({ ownerId: req.dbUser!.id, label: parsed.data.label, properties: parsed.data.properties })
    .returning();
  res.status(201).json({ snapshot: row });
});

// --- Saved Marketplace Items (Favorites / Tracked Installs) ---
apiRouter.get('/marketplace/items', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select()
    .from(marketplaceItems)
    .where(eq(marketplaceItems.ownerId, req.dbUser!.id))
    .orderBy(desc(marketplaceItems.createdAt));
  res.json({ items: rows });
});

apiRouter.post('/marketplace/items', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    source: z.enum(['modrinth', 'hangar', 'curseforge', 'private']),
    externalId: z.string().min(1).max(120),
    slug: z.string().min(1).max(120),
    name: z.string().min(1).max(120),
    kind: z.enum(['plugin', 'mod', 'modpack']).default('plugin'),
    loader: z.string().max(40).default('paper'),
    minecraftVersion: z.string().max(30).default('1.21.4'),
    isFavorite: z.boolean().default(true),
    iconUrl: z.string().max(500).default(''),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid item payload' });
    return;
  }
  const [row] = await db
    .insert(marketplaceItems)
    .values({ ownerId: req.dbUser!.id, ...parsed.data })
    .returning();
  res.status(201).json({ item: row });
});

// --- Support Tickets ---
apiRouter.get('/tickets', requireAuth, async (req: AuthRequest, res) => {
  const rows = req.dbUser!.isAdmin
    ? await db.select().from(supportTickets).orderBy(desc(supportTickets.updatedAt))
    : await db.select().from(supportTickets).where(eq(supportTickets.userId, req.dbUser!.id)).orderBy(desc(supportTickets.updatedAt));
  res.json({ tickets: rows });
});

apiRouter.post('/tickets', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    subject: z.string().min(3).max(160),
    category: z.string().max(40).default('technical'),
    priority: z.enum(['low', 'normal', 'high', 'urgent']).default('normal'),
    body: z.string().min(5).max(4000),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid support ticket' });
    return;
  }
  const [ticket] = await db
    .insert(supportTickets)
    .values({
      userId: req.dbUser!.id,
      subject: parsed.data.subject,
      category: parsed.data.category,
      priority: parsed.data.priority,
    })
    .returning();
  await db.insert(ticketMessages).values({
    ticketId: ticket.id,
    authorId: req.dbUser!.id,
    body: parsed.data.body,
  });
  res.status(201).json({ ticket });
});

apiRouter.get('/tickets/:id/messages', requireAuth, async (req: AuthRequest, res) => {
  const ticketId = parseInt(String(req.params['id']), 10);
  const [ticket] = await db.select().from(supportTickets).where(eq(supportTickets.id, ticketId)).limit(1);
  if (!ticket || (!req.dbUser!.isAdmin && ticket.userId !== req.dbUser!.id)) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const msgs = await db.select().from(ticketMessages).where(eq(ticketMessages.ticketId, ticketId)).orderBy(ticketMessages.createdAt);
  res.json({
    messages: req.dbUser!.isAdmin ? msgs : msgs.filter((m) => !m.isInternalNote),
  });
});

apiRouter.post('/tickets/:id/messages', requireAuth, async (req: AuthRequest, res) => {
  const ticketId = parseInt(String(req.params['id']), 10);
  const schema = z.object({ body: z.string().min(1).max(4000), isInternalNote: z.boolean().optional() });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid message' });
    return;
  }
  const [ticket] = await db.select().from(supportTickets).where(eq(supportTickets.id, ticketId)).limit(1);
  if (!ticket || (!req.dbUser!.isAdmin && ticket.userId !== req.dbUser!.id)) {
    res.status(403).json({ error: 'Forbidden' });
    return;
  }
  const [msg] = await db
    .insert(ticketMessages)
    .values({
      ticketId,
      authorId: req.dbUser!.id,
      body: parsed.data.body,
      isInternalNote: Boolean(req.dbUser!.isAdmin && parsed.data.isInternalNote),
    })
    .returning();
  await db.update(supportTickets).set({ updatedAt: new Date() }).where(eq(supportTickets.id, ticketId));
  res.status(201).json({ message: msg });
});

// --- API Tokens ---
apiRouter.get('/api-tokens', requireAuth, async (req: AuthRequest, res) => {
  const rows = await db
    .select({
      id: apiTokens.id,
      name: apiTokens.name,
      tokenPrefix: apiTokens.tokenPrefix,
      scopes: apiTokens.scopes,
      revoked: apiTokens.revoked,
      lastUsedAt: apiTokens.lastUsedAt,
      createdAt: apiTokens.createdAt,
    })
    .from(apiTokens)
    .where(eq(apiTokens.userId, req.dbUser!.id))
    .orderBy(desc(apiTokens.createdAt));
  res.json({ tokens: rows });
});

apiRouter.post('/api-tokens', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({ name: z.string().min(2).max(80), scopes: z.array(z.string()).default(['servers:read']) });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid token payload' });
    return;
  }
  const rawToken = `tmh_${crypto.randomBytes(24).toString('hex')}`;
  const prefix = rawToken.slice(0, 12);
  const [row] = await db
    .insert(apiTokens)
    .values({
      userId: req.dbUser!.id,
      name: parsed.data.name,
      tokenPrefix: prefix,
      tokenHash: hashApiToken(rawToken),
      scopes: parsed.data.scopes,
    })
    .returning({
      id: apiTokens.id,
      name: apiTokens.name,
      tokenPrefix: apiTokens.tokenPrefix,
      scopes: apiTokens.scopes,
      createdAt: apiTokens.createdAt,
    });
  res.status(201).json({ token: row, plaintextOnce: rawToken });
});

apiRouter.delete('/api-tokens/:id', requireAuth, async (req: AuthRequest, res) => {
  const id = parseInt(String(req.params['id']), 10);
  await db.update(apiTokens).set({ revoked: true }).where(and(eq(apiTokens.id, id), eq(apiTokens.userId, req.dbUser!.id)));
  res.json({ revoked: true });
});

// --- Administrator Endpoints ---
apiRouter.get('/admin/users', requireAdmin, async (_req, res) => {
  const rows = await db
    .select({
      id: users.id,
      email: users.email,
      displayName: users.displayName,
      isAdmin: users.isAdmin,
      status: users.status,
      twoFactorEnabled: users.twoFactorEnabled,
      lastLoginAt: users.lastLoginAt,
      createdAt: users.createdAt,
    })
    .from(users)
    .orderBy(desc(users.createdAt));
  res.json({ users: rows });
});

apiRouter.get('/admin/nodes', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(nodes).orderBy(nodes.name);
  res.json({ nodes: rows });
});

apiRouter.post('/admin/nodes', requireAdmin, async (req: AuthRequest, res) => {
  const schema = z.object({
    name: z.string().min(2).max(80),
    fqdn: z.string().min(3).max(160),
    location: z.string().min(2).max(80),
    ipAddress: z.string().max(64).default(''),
    memoryMb: z.number().int().min(1024),
    diskMb: z.number().int().min(1024),
    labels: z.array(z.string()).default([]),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid node data' });
    return;
  }
  const [node] = await db
    .insert(nodes)
    .values({
      ...parsed.data,
      nodeUuid: crypto.randomUUID(),
      agentStatus: 'pending_installation',
      status: 'pending_installation',
      wingsStatus: 'deprecated',
    })
    .returning();
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'node.create',
    resourceType: 'node',
    resourceId: String(node.id),
    details: { name: node.name, fqdn: node.fqdn },
  });
  res.status(201).json({ node });
});

apiRouter.get('/admin/allocations', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(allocations).orderBy(allocations.port);
  res.json({ allocations: rows });
});

apiRouter.get('/admin/eggs', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(eggs).orderBy(eggs.name);
  res.json({ eggs: rows });
});

apiRouter.get('/admin/plans', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(plans).orderBy(plans.priceCents);
  res.json({ plans: rows });
});

apiRouter.post('/admin/plans', requireAdmin, async (req: AuthRequest, res) => {
  const schema = z.object({
    name: z.string().min(2).max(80),
    description: z.string().max(240).default(''),
    priceCents: z.number().int().min(0),
    billingCycle: z.enum(['monthly', 'quarterly', 'annual']).default('monthly'),
    memoryMb: z.number().int().min(512),
    cpuLimit: z.number().int().min(50),
    diskMb: z.number().int().min(1024),
    backupLimit: z.number().int().min(0).default(3),
    databaseLimit: z.number().int().min(0).default(2),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid plan' });
    return;
  }
  const [plan] = await db.insert(plans).values(parsed.data).returning();
  res.status(201).json({ plan });
});

apiRouter.get('/admin/extensions', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(extensions).orderBy(extensions.name);
  res.json({ extensions: rows });
});

apiRouter.get('/admin/storage', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(backupStorageConfigs);
  res.json({ configs: rows });
});

apiRouter.get('/admin/billing', requireAdmin, async (_req, res) => {
  const inv = await db.select().from(invoices).orderBy(desc(invoices.createdAt)).limit(30);
  const pay = await db.select().from(payments).orderBy(desc(payments.createdAt)).limit(30);
  res.json({ invoices: inv, payments: pay });
});

apiRouter.put('/admin/branding', requireAdmin, async (req: AuthRequest, res) => {
  const schema = z.object({
    companyName: z.string().min(2).max(60),
    websiteTitle: z.string().min(2).max(120),
    accentColor: z.string().regex(/^#[0-9a-fA-F]{6}$/),
    logoUrl: z.string().max(400).optional(),
    faviconUrl: z.string().max(400).optional(),
    customDomain: z.string().max(120).optional(),
    supportEmail: z.string().max(120).optional(),
    footerText: z.string().max(200).optional(),
    emailBrandName: z.string().max(80).optional(),
    billingEnabled: z.boolean().optional(),
    maintenanceMode: z.boolean().optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid branding settings' });
    return;
  }
  await db
    .insert(settings)
    .values({ key: 'branding', value: parsed.data, category: 'branding', updatedAt: new Date() })
    .onConflictDoUpdate({
      target: settings.key,
      set: { value: parsed.data, updatedAt: new Date() },
    });
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'branding.update',
    resourceType: 'settings',
    resourceId: 'branding',
  });
  res.json({ branding: { ...DEFAULT_BRANDING, ...parsed.data } });
});

apiRouter.get('/admin/integrations', requireAdmin, async (_req, res) => {
  const allNodes = await db.select().from(nodes);
  const onlineNodes = allNodes.filter(
    (n) =>
      computeEffectiveNodeStatus({
        agentStatus: n.agentStatus,
        maintenanceMode: n.maintenanceMode,
        lastHeartbeatAt: n.lastHeartbeatAt,
      }) === 'online'
  ).length;

  res.json({
    controlPlane: {
      mode: 'independent',
      totalNodes: allNodes.length,
      onlineNodes,
    },
    curseforge: {
      configured: Boolean((process.env['CURSEFORGE_API_KEY'] || '').trim()),
    },
    s3: {
      configured: Boolean((process.env['S3_BUCKET'] || '').trim()),
      bucket: (process.env['S3_BUCKET'] || '').trim(),
      region: (process.env['S3_REGION'] || '').trim(),
    },
    cloudflare: {
      configured: Boolean(
        (process.env['CLOUDFLARE_API_TOKEN'] || '').trim() ||
          (await db
            .select({ id: cloudflareConnections.id })
            .from(cloudflareConnections)
            .where(eq(cloudflareConnections.status, 'connected'))
            .limit(1)).length > 0
      ),
    },
  });
});

apiRouter.get('/admin/audit-logs', requireAdmin, async (_req, res) => {
  const rows = await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(100);
  res.json({ logs: rows });
});
