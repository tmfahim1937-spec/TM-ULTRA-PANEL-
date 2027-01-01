import express from 'express';
import { z } from 'zod';
import { and, desc, eq, inArray } from 'drizzle-orm';
import { db } from '../../db/index.ts';
import {
  allocations,
  cloudflareConnections,
  customDomains,
  nodeOperations,
  nodes,
  servers,
  subusers,
} from '../../db/schema.ts';
import { recordAuditLog } from '../../db/users.ts';
import { requireAuth, type AuthRequest } from '../../middleware/auth.ts';
import { decryptSecret, encryptSecret, maskSecret } from '../crypto.ts';
import {
  CloudflareApiError,
  createDnsRecord,
  deleteDnsRecord,
  getZoneDnsRecord,
  listCloudflareZones,
  listZoneDnsRecords,
  probeMinecraftEndpoint,
  resolveNodeFqdnIpv4,
  updateDnsRecord,
  verifyCloudflareToken,
  verifyDnsResolution,
  type CloudflareZone,
  type FetchLike,
} from '../cloudflare.ts';
import { computeEffectiveNodeStatus } from '../../utils/controlPlane.ts';
import {
  buildManagedDnsPlan,
  computeDomainOverallStatus,
  detectDnsConflicts,
  formatJavaConnectionAddress,
  isPublicRoutableIpv4,
  isSafeManagedRecordToDelete,
  isValidIpv4,
  isValidPort,
  validateSubdomain,
} from '../../utils/domains.ts';

export const domainsRouter = express.Router();

/** Checks admin, owner, or active subuser settings.manage permission */
async function checkServerPermission(
  userId: number,
  userEmail: string,
  isAdmin: boolean,
  serverId: number
): Promise<typeof servers.$inferSelect | null> {
  if (!Number.isInteger(serverId) || serverId <= 0) return null;
  const [srv] = await db.select().from(servers).where(eq(servers.id, serverId)).limit(1);
  if (!srv) return null;
  if (isAdmin || srv.ownerId === userId) return srv;
  const [sub] = await db
    .select()
    .from(subusers)
    .where(
      and(
        eq(subusers.serverId, serverId),
        eq(subusers.userEmail, (userEmail || '').toLowerCase()),
        eq(subusers.status, 'active')
      )
    )
    .limit(1);
  if (sub && Array.isArray(sub.permissions) && sub.permissions.includes('settings.manage')) {
    return srv;
  }
  return null;
}

/** Returns decrypted Cloudflare token for a user (falling back to env CLOUDFLARE_API_TOKEN for admins only) */
async function resolveCloudflareCredentials(
  userId: number,
  isAdmin: boolean
): Promise<{
  connection: typeof cloudflareConnections.$inferSelect | null;
  token: string;
  zones: CloudflareZone[];
  selectedZoneIds: string[];
  source: 'db' | 'env' | 'none';
}> {
  const [conn] = await db
    .select()
    .from(cloudflareConnections)
    .where(eq(cloudflareConnections.userId, userId))
    .limit(1);

  if (conn && conn.status === 'connected' && conn.encryptedToken) {
    const decrypted = decryptSecret(conn.encryptedToken);
    if (decrypted) {
      return {
        connection: conn,
        token: decrypted,
        zones: Array.isArray(conn.zonesCache) ? conn.zonesCache : [],
        selectedZoneIds: Array.isArray(conn.selectedZoneIds) ? conn.selectedZoneIds : [],
        source: 'db',
      };
    }
    // Mark connection invalid if SETTINGS_ENCRYPTION_KEY rotated or decryption failed
    await db
      .update(cloudflareConnections)
      .set({
        status: 'invalid',
        lastError: 'Stored API token could not be decrypted. Please reconnect your Cloudflare API token.',
        updatedAt: new Date(),
      })
      .where(eq(cloudflareConnections.id, conn.id));
  }

  const envToken = isAdmin ? (process.env['CLOUDFLARE_API_TOKEN'] || '').trim() : '';
  if (envToken) {
    return {
      connection: conn ?? null,
      token: envToken,
      zones: conn && Array.isArray(conn.zonesCache) ? conn.zonesCache : [],
      selectedZoneIds: conn && Array.isArray(conn.selectedZoneIds) ? conn.selectedZoneIds : [],
      source: 'env',
    };
  }

  return {
    connection: conn ?? null,
    token: '',
    zones: [],
    selectedZoneIds: [],
    source: 'none',
  };
}

/**
 * Automatically detects the real public IPv4, allocation, Minecraft port,
 * container/host port mapping, and TCP reachability for a specific server.
 * Never guesses an IP or uses example addresses like 203.0.113.10.
 */
async function detectServerEndpoint(srv: typeof servers.$inferSelect) {
  const blockers: string[] = [];
  let nodeRow: typeof nodes.$inferSelect | null = null;
  let nodeOnline = false;

  if (srv.nodeId) {
    const [n] = await db.select().from(nodes).where(eq(nodes.id, srv.nodeId)).limit(1);
    if (n) {
      nodeRow = n;
      nodeOnline =
        computeEffectiveNodeStatus({
          agentStatus: n.agentStatus,
          maintenanceMode: n.maintenanceMode,
          lastHeartbeatAt: n.lastHeartbeatAt,
        }) === 'online';
    }
  } else {
    blockers.push('This server is not assigned to a VPS node yet.');
  }

  // Inspect assigned allocations in PostgreSQL
  const assignedAllocs = await db
    .select()
    .from(allocations)
    .where(eq(allocations.assignedServerId, srv.id))
    .orderBy(desc(allocations.isPrimary), allocations.port);
  const primaryAlloc = assignedAllocs[0] ?? null;

  // Inspect latest completed server.create / server.repair payload for container/host port mapping
  let containerPort: number | null = null;
  let hostPort: number | null = null;
  let portSource: 'allocation' | 'server_primary' | 'container_inspect' | 'unverified' = 'unverified';

  const latestProvOps = await db
    .select({ payload: nodeOperations.payload, status: nodeOperations.status })
    .from(nodeOperations)
    .where(
      and(
        eq(nodeOperations.serverId, srv.id),
        inArray(nodeOperations.operationType, ['server.create', 'server.repair']),
        eq(nodeOperations.status, 'completed')
      )
    )
    .orderBy(desc(nodeOperations.completedAt))
    .limit(1);

  const opPayload = latestProvOps[0]?.payload as Record<string, unknown> | undefined;
  const spec = (opPayload?.['containerSpec'] as Record<string, unknown> | undefined) || undefined;
  const hc = (spec?.['HostConfig'] as Record<string, unknown> | undefined) || undefined;
  const portBindings = (hc?.['PortBindings'] as Record<string, Array<{ HostIp?: string; HostPort?: string }>> | undefined) || undefined;
  if (portBindings && typeof portBindings === 'object') {
    for (const [key, list] of Object.entries(portBindings)) {
      const m = /^(\d{1,5})\/tcp$/i.exec(key);
      if (!m) continue;
      const cPort = Number(m[1]);
      const hPort = Number(list?.[0]?.HostPort);
      if (isValidPort(cPort)) containerPort = cPort;
      if (isValidPort(hPort)) hostPort = hPort;
      if (hostPort) {
        portSource = 'container_inspect';
        break;
      }
    }
  }

  // Determine Minecraft port accurately
  let resolvedPort: number | null = null;
  if (primaryAlloc && isValidPort(primaryAlloc.port)) {
    resolvedPort = primaryAlloc.port;
    portSource = 'allocation';
    if (!hostPort) hostPort = primaryAlloc.port;
    if (!containerPort) containerPort = primaryAlloc.port;
  } else if (hostPort && isValidPort(hostPort)) {
    resolvedPort = hostPort;
    portSource = 'container_inspect';
  } else if (isValidPort(srv.primaryPort)) {
    resolvedPort = srv.primaryPort;
    portSource = 'server_primary';
    if (!containerPort) containerPort = srv.primaryPort;
    if (!hostPort) hostPort = srv.primaryPort;
  } else {
    blockers.push('No valid Minecraft port allocation is configured for this server.');
  }

  // Determine actual public IPv4 strictly from allocation -> node.ipAddress -> server.primaryAddress -> node.fqdn DNS
  let publicIp = '';
  let ipSource: 'allocation' | 'node_ip' | 'node_fqdn_dns' | 'unresolved' = 'unresolved';
  const candidates: Array<{ ip: string; source: 'allocation' | 'node_ip' | 'node_fqdn_dns' }> = [];

  if (primaryAlloc?.ip && isValidIpv4(primaryAlloc.ip)) {
    candidates.push({ ip: primaryAlloc.ip.trim(), source: 'allocation' });
  }
  if (nodeRow?.ipAddress && isValidIpv4(nodeRow.ipAddress)) {
    candidates.push({ ip: nodeRow.ipAddress.trim(), source: 'node_ip' });
  }
  if (srv.primaryAddress && isValidIpv4(srv.primaryAddress)) {
    candidates.push({ ip: srv.primaryAddress.trim(), source: 'allocation' });
  }
  if (candidates.length === 0 && nodeRow?.fqdn) {
    const resolved = await resolveNodeFqdnIpv4(nodeRow.fqdn);
    if (resolved) candidates.push({ ip: resolved, source: 'node_fqdn_dns' });
  }

  let ipRoutable = false;
  let ipReason = 'No public IPv4 address could be detected from this server allocation or VPS node.';
  for (const cand of candidates) {
    const check = isPublicRoutableIpv4(cand.ip);
    if (check.routable) {
      publicIp = cand.ip;
      ipSource = cand.source;
      ipRoutable = true;
      ipReason =
        cand.source === 'allocation'
          ? 'Detected from assigned external allocation.'
          : cand.source === 'node_ip'
          ? 'Detected from registered VPS node public IPv4.'
          : 'Resolved from VPS node FQDN.';
      break;
    } else if (!publicIp) {
      publicIp = cand.ip;
      ipSource = cand.source;
      ipReason = check.reason || 'Detected IPv4 is not publicly routable.';
    }
  }

  if (!ipRoutable) {
    blockers.push(
      ipReason +
        ' Assign a public IPv4 allocation in Infrastructure → Allocations or set the VPS node public IPv4 before connecting a domain.'
    );
  }

  // Real TCP / Minecraft Status Ping check when IP is publicly routable and port is known
  let tcpReachable = false;
  let minecraftPingOk = false;
  let latencyMs: number | null = null;
  let reachabilityNote = 'Reachability check skipped until a public IPv4 and port allocation are configured.';

  if (ipRoutable && resolvedPort) {
    const probe = await probeMinecraftEndpoint(publicIp, resolvedPort, 3_000);
    tcpReachable = probe.tcpReachable;
    minecraftPingOk = probe.minecraftPingOk;
    latencyMs = probe.latencyMs;
    if (probe.minecraftPingOk) {
      reachabilityNote = `Minecraft Java server responded on ${publicIp}:${resolvedPort} (${probe.latencyMs ?? 0}ms${probe.versionName ? `, ${probe.versionName}` : ''}).`;
    } else if (probe.tcpReachable) {
      reachabilityNote = `TCP port ${publicIp}:${resolvedPort} is reachable (${probe.latencyMs ?? 0}ms), waiting for Minecraft status response.`;
    } else {
      reachabilityNote =
        probe.error ||
        `TCP ${publicIp}:${resolvedPort} is not currently reachable. Check that the server is running and firewall/NAT allows TCP ${resolvedPort}.`;
    }
  }

  const requiresSrv = Boolean(resolvedPort && resolvedPort !== 25565);

  return {
    serverId: srv.id,
    serverName: srv.name,
    serverStatus: srv.status,
    nodeId: nodeRow?.id ?? null,
    nodeName: nodeRow?.name || 'Unassigned',
    nodeOnline,
    containerName: srv.containerName || `tm-srv-${srv.id}`,
    publicIp,
    ipSource,
    ipRoutable,
    ipReason,
    port: resolvedPort,
    containerPort,
    hostPort,
    portSource,
    allocationId: primaryAlloc?.id ?? null,
    requiresSrv,
    externallyReachable: tcpReachable,
    tcpReachable,
    minecraftPingOk,
    latencyMs,
    reachabilityNote,
    readyForDns: ipRoutable && Boolean(resolvedPort),
    blockers,
  };
}

function serializeDomain(
  row: typeof customDomains.$inferSelect,
  serverName: string
) {
  const javaAddress = formatJavaConnectionAddress({
    fqdn: row.fqdn,
    publicIp: row.publicIp,
    port: row.port,
    requiresSrv: row.requiresSrv,
    aVerified: row.aVerified,
    srvVerified: row.srvVerified,
  });
  return {
    id: row.id,
    serverId: row.serverId,
    serverName,
    zoneId: row.zoneId,
    zoneName: row.zoneName,
    subdomain: row.subdomain,
    fqdn: row.fqdn,
    publicIp: row.publicIp,
    port: row.port,
    containerPort: row.containerPort,
    hostPort: row.hostPort,
    ipSource: row.ipSource,
    portSource: row.portSource,
    requiresSrv: row.requiresSrv,
    aRecordId: row.aRecordId,
    srvRecordId: row.srvRecordId,
    proxied: row.proxied,
    dnsStatus: row.dnsStatus,
    connectionStatus: row.connectionStatus,
    overallStatus: row.overallStatus,
    aVerified: row.aVerified,
    srvVerified: row.srvVerified,
    tcpReachable: row.tcpReachable,
    lastLatencyMs: row.lastLatencyMs,
    lastError: row.lastError,
    verificationDetails: row.verificationDetails || {},
    lastVerifiedAt: row.lastVerifiedAt ? row.lastVerifiedAt.toISOString() : null,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
    javaAddress,
  };
}

/** Orchestrates DNS record creation/update with conflict detection (exported for unit tests) */
export async function executeCloudflareDnsSync(params: {
  token: string;
  zoneId: string;
  zoneName: string;
  subdomain: string;
  publicIp: string;
  port: number;
  serverId: number;
  managedARecordId?: string;
  managedSrvRecordId?: string;
  fetchFn?: FetchLike;
}) {
  const plan = buildManagedDnsPlan({
    subdomain: params.subdomain,
    zoneName: params.zoneName,
    publicIp: params.publicIp,
    port: params.port,
    serverId: params.serverId,
  });

  const existing = await listZoneDnsRecords(params.token, params.zoneId, params.fetchFn);
  const { conflicts, reusableARecord, reusableSrvRecord } = detectDnsConflicts({
    existing,
    plan,
    managedARecordId: params.managedARecordId,
    managedSrvRecordId: params.managedSrvRecordId,
  });

  if (conflicts.length > 0) {
    return {
      ok: false as const,
      status: 409 as const,
      plan,
      conflicts,
      error: conflicts.map((c) => c.reason).join(' '),
    };
  }

  let aRec;
  if (reusableARecord) {
    aRec = await updateDnsRecord(
      params.token,
      params.zoneId,
      reusableARecord.id,
      plan.aRecord,
      params.fetchFn
    );
  } else {
    aRec = await createDnsRecord(params.token, params.zoneId, plan.aRecord, params.fetchFn);
  }

  let srvRecId = '';
  if (plan.srvRecord) {
    let srvRec;
    if (reusableSrvRecord) {
      srvRec = await updateDnsRecord(
        params.token,
        params.zoneId,
        reusableSrvRecord.id,
        plan.srvRecord,
        params.fetchFn
      );
    } else {
      srvRec = await createDnsRecord(params.token, params.zoneId, plan.srvRecord, params.fetchFn);
    }
    srvRecId = srvRec?.id || '';
  } else if (params.managedSrvRecordId) {
    // Port changed back to 25565: safely delete our own old SRV record after verifying ownership
    const existingSrv = await getZoneDnsRecord(
      params.token,
      params.zoneId,
      params.managedSrvRecordId,
      params.fetchFn
    );
    if (
      existingSrv &&
      isSafeManagedRecordToDelete({
        record: existingSrv,
        expectedType: 'SRV',
        expectedName: `_minecraft._tcp.${plan.fqdn}`,
      })
    ) {
      await deleteDnsRecord(params.token, params.zoneId, existingSrv.id, params.fetchFn);
    }
  }

  return {
    ok: true as const,
    plan,
    aRecordId: aRec?.id || '',
    srvRecordId: srvRecId,
  };
}

// 1. GET Cloudflare connection status (never exposes token)
domainsRouter.get('/domains/cloudflare', requireAuth, async (req: AuthRequest, res) => {
  const creds = await resolveCloudflareCredentials(req.dbUser!.id, req.dbUser!.isAdmin);
  const envFallbackConfigured = Boolean(req.dbUser!.isAdmin && (process.env['CLOUDFLARE_API_TOKEN'] || '').trim());

  if (!creds.connection && !envFallbackConfigured) {
    res.json({
      connected: false,
      status: 'disconnected',
      label: 'Not Connected',
      tokenMask: '',
      selectedZoneIds: [],
      zones: [],
      envFallbackConfigured: false,
      lastValidatedAt: null,
      lastError: '',
    });
    return;
  }

  res.json({
    connected: creds.source === 'db' || creds.source === 'env',
    status: creds.connection?.status === 'connected' ? 'connected' : creds.source === 'env' ? 'connected' : (creds.connection?.status || 'disconnected'),
    label: creds.connection?.label || (creds.source === 'env' ? 'Server Environment Token' : 'Cloudflare Account'),
    tokenMask: creds.connection?.tokenMask || (creds.source === 'env' ? 'ENV••••TOKEN' : ''),
    selectedZoneIds: creds.selectedZoneIds,
    zones: creds.zones,
    envFallbackConfigured,
    lastValidatedAt: creds.connection?.lastValidatedAt ? creds.connection.lastValidatedAt.toISOString() : null,
    lastError: creds.connection?.lastError || '',
  });
});

// 2. POST connect & validate Cloudflare API Token
domainsRouter.post('/domains/cloudflare/connect', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    apiToken: z.string().trim().min(20).max(200),
    label: z.string().trim().min(1).max(60).optional(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Enter a valid scoped Cloudflare API Token (never use your Global API Key).' });
    return;
  }

  try {
    const verify = await verifyCloudflareToken(parsed.data.apiToken);
    const zones = await listCloudflareZones(parsed.data.apiToken);
    if (zones.length === 0) {
      res.status(400).json({
        error:
          'Token is valid, but no active zones are accessible. Ensure your token has Zone:Read and DNS:Edit permissions for at least one domain.',
      });
      return;
    }

    const encryptedToken = encryptSecret(parsed.data.apiToken);
    const tokenMask = maskSecret(parsed.data.apiToken);
    const now = new Date();
    const defaultZoneIds = zones.map((z) => z.id);

    const [saved] = await db
      .insert(cloudflareConnections)
      .values({
        userId: req.dbUser!.id,
        label: parsed.data.label || 'Cloudflare Account',
        encryptedToken,
        tokenMask,
        tokenId: verify.tokenId,
        status: 'connected',
        selectedZoneIds: defaultZoneIds,
        zonesCache: zones,
        lastValidatedAt: now,
        lastError: '',
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: cloudflareConnections.userId,
        set: {
          label: parsed.data.label || 'Cloudflare Account',
          encryptedToken,
          tokenMask,
          tokenId: verify.tokenId,
          status: 'connected',
          selectedZoneIds: defaultZoneIds,
          zonesCache: zones,
          lastValidatedAt: now,
          lastError: '',
          updatedAt: now,
        },
      })
      .returning();

    await recordAuditLog({
      userId: req.dbUser!.id,
      actorEmail: req.dbUser!.email,
      action: 'cloudflare.connected',
      resourceType: 'cloudflare_connection',
      resourceId: String(saved.id),
      details: { zoneCount: zones.length, tokenMask },
    });

    res.json({
      connected: true,
      status: 'connected',
      label: saved.label,
      tokenMask: saved.tokenMask,
      selectedZoneIds: saved.selectedZoneIds,
      zones,
      lastValidatedAt: saved.lastValidatedAt?.toISOString() ?? null,
      lastError: '',
    });
  } catch (err) {
    const status = err instanceof CloudflareApiError ? Math.min(err.status, 502) : 502;
    const message = err instanceof Error ? err.message : 'Failed to validate Cloudflare API token.';
    res.status(status).json({ error: message });
  }
});

// 3. GET refresh zones from Cloudflare API
domainsRouter.get('/domains/cloudflare/zones', requireAuth, async (req: AuthRequest, res) => {
  const creds = await resolveCloudflareCredentials(req.dbUser!.id, req.dbUser!.isAdmin);
  if (!creds.token) {
    res.status(400).json({ error: 'Cloudflare is not connected yet.' });
    return;
  }
  try {
    const zones = await listCloudflareZones(creds.token);
    if (creds.connection) {
      const validIds = new Set(zones.map((z) => z.id));
      const keptSelection = creds.selectedZoneIds.filter((id) => validIds.has(id));
      const nextSelection = keptSelection.length > 0 ? keptSelection : zones.map((z) => z.id);
      await db
        .update(cloudflareConnections)
        .set({
          zonesCache: zones,
          selectedZoneIds: nextSelection,
          lastValidatedAt: new Date(),
          lastError: '',
          status: 'connected',
          updatedAt: new Date(),
        })
        .where(eq(cloudflareConnections.id, creds.connection.id));
      res.json({ zones, selectedZoneIds: nextSelection });
      return;
    }
    res.json({ zones, selectedZoneIds: zones.map((z) => z.id) });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Could not fetch Cloudflare zones.';
    if (creds.connection) {
      await db
        .update(cloudflareConnections)
        .set({ lastError: msg, updatedAt: new Date() })
        .where(eq(cloudflareConnections.id, creds.connection.id));
    }
    res.status(err instanceof CloudflareApiError ? Math.min(err.status, 502) : 502).json({ error: msg });
  }
});

// 4. PATCH restrict selected Cloudflare zones
domainsRouter.patch('/domains/cloudflare/zones', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    selectedZoneIds: z.array(z.string().regex(/^[a-f0-9]{16,64}$/i)).min(1).max(200),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Select at least one valid Cloudflare zone.' });
    return;
  }

  const creds = await resolveCloudflareCredentials(req.dbUser!.id, req.dbUser!.isAdmin);
  if (!creds.connection) {
    res.status(400).json({ error: 'Connect a Cloudflare API token first.' });
    return;
  }
  const availableIds = new Set(creds.zones.map((z) => z.id));
  const filtered = parsed.data.selectedZoneIds.filter((id) => availableIds.has(id));
  if (filtered.length === 0) {
    res.status(400).json({ error: 'None of the selected zones belong to your connected Cloudflare token.' });
    return;
  }

  const [updated] = await db
    .update(cloudflareConnections)
    .set({ selectedZoneIds: filtered, updatedAt: new Date() })
    .where(eq(cloudflareConnections.id, creds.connection.id))
    .returning();

  res.json({ selectedZoneIds: updated.selectedZoneIds });
});

// 5. DELETE disconnect Cloudflare account (never deletes managed DNS records silently)
domainsRouter.delete('/domains/cloudflare', requireAuth, async (req: AuthRequest, res) => {
  await db
    .delete(cloudflareConnections)
    .where(eq(cloudflareConnections.userId, req.dbUser!.id));
  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'cloudflare.disconnected',
    resourceType: 'cloudflare_connection',
    resourceId: String(req.dbUser!.id),
  });
  res.json({ disconnected: true });
});

// 6. GET auto-detect endpoint for a specific Minecraft server
domainsRouter.get('/domains/detect-endpoint/:serverId', requireAuth, async (req: AuthRequest, res) => {
  const serverId = Number(req.params['serverId']);
  const srv = await checkServerPermission(
    req.dbUser!.id,
    req.dbUser!.email,
    req.dbUser!.isAdmin,
    serverId
  );
  if (!srv) {
    res.status(404).json({ error: 'Server not found or access denied.' });
    return;
  }
  const endpoint = await detectServerEndpoint(srv);
  res.json({ endpoint });
});

// 7. GET list custom domain mappings for user (or all for admin)
domainsRouter.get('/domains', requireAuth, async (req: AuthRequest, res) => {
  const rows = req.dbUser!.isAdmin
    ? await db.select().from(customDomains).orderBy(desc(customDomains.createdAt))
    : await db
        .select()
        .from(customDomains)
        .where(eq(customDomains.userId, req.dbUser!.id))
        .orderBy(desc(customDomains.createdAt));

  const serverRows = await db.select({ id: servers.id, name: servers.name }).from(servers);
  const nameById = new Map(serverRows.map((s) => [s.id, s.name]));

  res.json({
    domains: rows.map((r) => serializeDomain(r, nameById.get(r.serverId) || `Server #${r.serverId}`)),
  });
});

// 8. POST one-click add custom domain
domainsRouter.post('/domains', requireAuth, async (req: AuthRequest, res) => {
  const schema = z.object({
    zoneId: z.string().regex(/^[a-f0-9]{16,64}$/i),
    subdomain: z.string().trim().min(1).max(180),
    serverId: z.number().int().positive(),
  });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Provide a valid Cloudflare domain, subdomain, and Minecraft server.' });
    return;
  }

  const subCheck = validateSubdomain(parsed.data.subdomain);
  if (!subCheck.valid) {
    res.status(400).json({ error: subCheck.error });
    return;
  }

  const srv = await checkServerPermission(
    req.dbUser!.id,
    req.dbUser!.email,
    req.dbUser!.isAdmin,
    parsed.data.serverId
  );
  if (!srv) {
    res.status(404).json({ error: 'Selected Minecraft server not found or access denied.' });
    return;
  }

  const creds = await resolveCloudflareCredentials(req.dbUser!.id, req.dbUser!.isAdmin);
  if (!creds.token) {
    res.status(400).json({
      error: 'Cloudflare is not connected. Click Connect Cloudflare and add a scoped API Token first.',
    });
    return;
  }

  // Verify user actually controls the selected zone via Cloudflare API
  let zones: CloudflareZone[];
  try {
    zones = await listCloudflareZones(creds.token);
  } catch (err) {
    res.status(err instanceof CloudflareApiError ? Math.min(err.status, 502) : 502).json({
      error: err instanceof Error ? err.message : 'Unable to verify Cloudflare zones.',
    });
    return;
  }

  const zone = zones.find((z) => z.id === parsed.data.zoneId);
  if (!zone) {
    res.status(403).json({ error: 'Your connected Cloudflare token does not control that domain zone.' });
    return;
  }
  if (
    creds.selectedZoneIds.length > 0 &&
    !creds.selectedZoneIds.includes(zone.id)
  ) {
    res.status(403).json({
      error: `Zone "${zone.name}" is not enabled in your selected zones. Enable it under Manage Zones first.`,
    });
    return;
  }

  const fqdn = `${subCheck.value}.${zone.name}`.toLowerCase();
  const [dup] = await db
    .select()
    .from(customDomains)
    .where(eq(customDomains.fqdn, fqdn))
    .limit(1);
  if (dup) {
    res.status(409).json({
      error: `"${fqdn}" is already connected to another mapping in TM HOSTING. Remove it first or choose a different subdomain.`,
    });
    return;
  }

  // Auto-detect real public IPv4 and Minecraft allocation port (never guesses or uses example IPs)
  const endpoint = await detectServerEndpoint(srv);
  if (!endpoint.readyForDns || !endpoint.port) {
    res.status(400).json({
      error:
        endpoint.blockers[0] ||
        'Server has no externally reachable IPv4/port allocation configured yet.',
      endpoint,
    });
    return;
  }

  // Create Cloudflare DNS records safely with conflict checking
  let syncRes;
  try {
    syncRes = await executeCloudflareDnsSync({
      token: creds.token,
      zoneId: zone.id,
      zoneName: zone.name,
      subdomain: subCheck.value,
      publicIp: endpoint.publicIp,
      port: endpoint.port,
      serverId: srv.id,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Cloudflare DNS record creation failed.';
    res.status(err instanceof CloudflareApiError ? Math.min(err.status, 502) : 502).json({
      error: msg,
    });
    return;
  }

  if (!syncRes.ok) {
    res.status(syncRes.status).json({
      error: syncRes.error,
      conflicts: syncRes.conflicts,
    });
    return;
  }

  // Verify actual DNS propagation and TCP/Minecraft reachability honestly
  const dnsCheck = await verifyDnsResolution({
    fqdn: syncRes.plan.fqdn,
    expectedIp: endpoint.publicIp,
    expectedPort: endpoint.port,
    requiresSrv: syncRes.plan.requiresSrv,
  });
  const statusTuple = computeDomainOverallStatus({
    recordsCreated: true,
    requiresSrv: syncRes.plan.requiresSrv,
    aVerified: dnsCheck.aVerified,
    srvVerified: dnsCheck.srvVerified,
    tcpReachable: endpoint.tcpReachable,
  });

  const now = new Date();
  const [inserted] = await db
    .insert(customDomains)
    .values({
      userId: req.dbUser!.id,
      serverId: srv.id,
      connectionId: creds.connection?.id ?? null,
      zoneId: zone.id,
      zoneName: zone.name,
      subdomain: subCheck.value,
      fqdn: syncRes.plan.fqdn,
      publicIp: endpoint.publicIp,
      port: endpoint.port,
      containerPort: endpoint.containerPort,
      hostPort: endpoint.hostPort,
      ipSource: endpoint.ipSource,
      portSource: endpoint.portSource,
      requiresSrv: syncRes.plan.requiresSrv,
      aRecordId: syncRes.aRecordId,
      srvRecordId: syncRes.srvRecordId,
      proxied: false,
      dnsStatus: statusTuple.dnsStatus,
      connectionStatus: statusTuple.connectionStatus,
      overallStatus: statusTuple.overallStatus,
      aVerified: dnsCheck.aVerified,
      srvVerified: dnsCheck.srvVerified,
      tcpReachable: endpoint.tcpReachable,
      lastLatencyMs: endpoint.latencyMs,
      lastError: '',
      verificationDetails: {
        dns: dnsCheck,
        reachabilityNote: endpoint.reachabilityNote,
        minecraftPingOk: endpoint.minecraftPingOk,
      },
      lastVerifiedAt: now,
      createdAt: now,
      updatedAt: now,
    })
    .returning();

  await db
    .update(servers)
    .set({
      subdomain: subCheck.value,
      customDomain: syncRes.plan.fqdn,
      updatedAt: now,
    })
    .where(eq(servers.id, srv.id));

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'domain.created',
    resourceType: 'custom_domain',
    resourceId: String(inserted.id),
    details: {
      fqdn: inserted.fqdn,
      serverId: srv.id,
      publicIp: endpoint.publicIp,
      port: endpoint.port,
      requiresSrv: syncRes.plan.requiresSrv,
      overallStatus: inserted.overallStatus,
    },
  });

  res.status(201).json({
    domain: serializeDomain(inserted, srv.name),
    endpoint,
  });
});

// 9. POST refresh DNS verification & reachability probe
domainsRouter.post('/domains/:id/refresh', requireAuth, async (req: AuthRequest, res) => {
  const domainId = Number(req.params['id']);
  if (!Number.isInteger(domainId) || domainId <= 0) {
    res.status(400).json({ error: 'Invalid domain ID.' });
    return;
  }
  const [row] = await db.select().from(customDomains).where(eq(customDomains.id, domainId)).limit(1);
  if (!row) {
    res.status(404).json({ error: 'Custom domain not found.' });
    return;
  }
  if (!req.dbUser!.isAdmin && row.userId !== req.dbUser!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  const [srv] = await db.select().from(servers).where(eq(servers.id, row.serverId)).limit(1);
  const endpoint = srv ? await detectServerEndpoint(srv) : null;
  const targetIp = endpoint?.ipRoutable ? endpoint.publicIp : row.publicIp;
  const targetPort = endpoint?.port ?? row.port;

  // Check Cloudflare managed records still exist if connected
  let cfCheckNote = 'Skipped Cloudflare API check (no active connection).';
  let recordsPresent = Boolean(row.aRecordId);
  const creds = await resolveCloudflareCredentials(row.userId, req.dbUser!.isAdmin);
  if (creds.token && row.aRecordId) {
    try {
      const aRec = await getZoneDnsRecord(creds.token, row.zoneId, row.aRecordId);
      const srvRec = row.srvRecordId
        ? await getZoneDnsRecord(creds.token, row.zoneId, row.srvRecordId)
        : null;
      recordsPresent = Boolean(aRec && (!row.requiresSrv || srvRec));
      if (!recordsPresent) {
        cfCheckNote = !aRec
          ? 'Managed A record is missing in Cloudflare.'
          : 'Managed SRV record is missing in Cloudflare.';
      } else {
        cfCheckNote = row.requiresSrv
          ? 'Managed A and SRV records verified in Cloudflare.'
          : 'Managed A record verified in Cloudflare.';
      }
    } catch (err) {
      cfCheckNote = err instanceof Error ? err.message : 'Cloudflare API check failed.';
    }
  }

  const dnsCheck = await verifyDnsResolution({
    fqdn: row.fqdn,
    expectedIp: targetIp,
    expectedPort: targetPort,
    requiresSrv: row.requiresSrv,
  });

  const tcpProbe = await probeMinecraftEndpoint(targetIp, targetPort, 3_000);
  const statusTuple = computeDomainOverallStatus({
    recordsCreated: recordsPresent,
    requiresSrv: row.requiresSrv,
    aVerified: dnsCheck.aVerified,
    srvVerified: dnsCheck.srvVerified,
    tcpReachable: tcpProbe.tcpReachable,
    failed: !recordsPresent,
  });

  const now = new Date();
  const [updated] = await db
    .update(customDomains)
    .set({
      dnsStatus: statusTuple.dnsStatus,
      connectionStatus: statusTuple.connectionStatus,
      overallStatus: statusTuple.overallStatus,
      aVerified: dnsCheck.aVerified,
      srvVerified: dnsCheck.srvVerified,
      tcpReachable: tcpProbe.tcpReachable,
      lastLatencyMs: tcpProbe.latencyMs,
      lastError: !recordsPresent ? cfCheckNote : '',
      verificationDetails: {
        dns: dnsCheck,
        cloudflareCheck: cfCheckNote,
        reachabilityNote: tcpProbe.minecraftPingOk
          ? `Minecraft server responded (${tcpProbe.latencyMs ?? 0}ms${tcpProbe.versionName ? `, ${tcpProbe.versionName}` : ''}).`
          : tcpProbe.tcpReachable
          ? `TCP reachable (${tcpProbe.latencyMs ?? 0}ms), waiting for Minecraft ping.`
          : tcpProbe.error || `TCP ${targetIp}:${targetPort} unreachable.`,
        minecraftPingOk: tcpProbe.minecraftPingOk,
      },
      lastVerifiedAt: now,
      updatedAt: now,
    })
    .where(eq(customDomains.id, row.id))
    .returning();

  res.json({ domain: serializeDomain(updated, srv?.name || `Server #${row.serverId}`) });
});

// 10. DELETE safely remove domain mapping & ONLY Cloudflare records managed by this integration
domainsRouter.delete('/domains/:id', requireAuth, async (req: AuthRequest, res) => {
  const domainId = Number(req.params['id']);
  if (!Number.isInteger(domainId) || domainId <= 0) {
    res.status(400).json({ error: 'Invalid domain ID.' });
    return;
  }
  const [row] = await db.select().from(customDomains).where(eq(customDomains.id, domainId)).limit(1);
  if (!row) {
    res.status(404).json({ error: 'Custom domain not found.' });
    return;
  }
  if (!req.dbUser!.isAdmin && row.userId !== req.dbUser!.id) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }

  const creds = await resolveCloudflareCredentials(row.userId, req.dbUser!.isAdmin);
  const removedRecords: string[] = [];
  const skippedRecords: string[] = [];

  if (creds.token) {
    if (row.srvRecordId) {
      const rec = await getZoneDnsRecord(creds.token, row.zoneId, row.srvRecordId);
      if (
        rec &&
        isSafeManagedRecordToDelete({
          record: rec,
          expectedType: 'SRV',
          expectedName: `_minecraft._tcp.${row.fqdn}`,
        })
      ) {
        await deleteDnsRecord(creds.token, row.zoneId, row.srvRecordId);
        removedRecords.push(`SRV _minecraft._tcp.${row.fqdn}`);
      } else if (rec) {
        skippedRecords.push(`SRV record ${row.srvRecordId} (no longer matches expected ownership tuple)`);
      }
    }
    if (row.aRecordId) {
      const rec = await getZoneDnsRecord(creds.token, row.zoneId, row.aRecordId);
      if (
        rec &&
        isSafeManagedRecordToDelete({
          record: rec,
          expectedType: 'A',
          expectedName: row.fqdn,
        })
      ) {
        await deleteDnsRecord(creds.token, row.zoneId, row.aRecordId);
        removedRecords.push(`A ${row.fqdn}`);
      } else if (rec) {
        skippedRecords.push(`A record ${row.aRecordId} (no longer matches expected ownership tuple)`);
      }
    }
  } else {
    skippedRecords.push('Cloudflare token not connected — remove records manually in Cloudflare if still present.');
  }

  await db.delete(customDomains).where(eq(customDomains.id, row.id));

  // Clear server customDomain field only if it matched this deleted mapping
  const [srv] = await db.select().from(servers).where(eq(servers.id, row.serverId)).limit(1);
  if (srv && srv.customDomain === row.fqdn) {
    await db
      .update(servers)
      .set({ customDomain: '', subdomain: '', updatedAt: new Date() })
      .where(eq(servers.id, srv.id));
  }

  await recordAuditLog({
    userId: req.dbUser!.id,
    actorEmail: req.dbUser!.email,
    action: 'domain.deleted',
    resourceType: 'custom_domain',
    resourceId: String(row.id),
    details: { fqdn: row.fqdn, removedRecords, skippedRecords },
  });

  res.json({
    deleted: true,
    fqdn: row.fqdn,
    removedRecords,
    skippedRecords,
  });
});
