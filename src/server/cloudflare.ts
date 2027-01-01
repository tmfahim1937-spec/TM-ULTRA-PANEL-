// Server-side Cloudflare API v4 client, DNS propagation verification, and TCP/Minecraft probe
// Security: Only communicates with https://api.cloudflare.com/client/v4 and https://cloudflare-dns.com/dns-query.
// Never logs, returns, or exposes plaintext API tokens.

import dns from 'node:dns/promises';
import net from 'node:net';
import type {
  CloudflareDnsRecordLite,
  DesiredARecord,
  DesiredSrvRecord,
} from '../utils/domains.ts';

const CLOUDFLARE_API_BASE = 'https://api.cloudflare.com/client/v4';
const CLOUDFLARE_DOH_URL = 'https://cloudflare-dns.com/dns-query';
const DEFAULT_TIMEOUT_MS = 15_000;

export type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

export interface CloudflareZone {
  id: string;
  name: string;
  status: string;
}

export interface CloudflareApiEnvelope<T> {
  success: boolean;
  result: T;
  errors?: Array<{ code?: number; message?: string }>;
  messages?: Array<{ code?: number; message?: string }>;
  result_info?: { page?: number; total_pages?: number; count?: number; total_count?: number };
}

export class CloudflareApiError extends Error {
  status: number;
  codes: number[];
  constructor(message: string, status = 502, codes: number[] = []) {
    super(message);
    this.name = 'CloudflareApiError';
    this.status = status;
    this.codes = codes;
  }
}

async function cfRequest<T>(
  token: string,
  method: string,
  apiPath: string,
  body?: unknown,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareApiEnvelope<T>> {
  const cleanToken = String(token || '').trim();
  if (!cleanToken) {
    throw new CloudflareApiError('Cloudflare API token is missing.', 401);
  }
  if (!apiPath.startsWith('/')) {
    throw new Error('Invalid Cloudflare API path.');
  }
  const url = `${CLOUDFLARE_API_BASE}${apiPath}`;
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || parsed.hostname !== 'api.cloudflare.com') {
    throw new Error('Refusing non-Cloudflare API endpoint.');
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), DEFAULT_TIMEOUT_MS);
  try {
    const res = await fetchFn(url, {
      method,
      redirect: 'error',
      signal: ctrl.signal,
      headers: {
        Authorization: `Bearer ${cleanToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let json: CloudflareApiEnvelope<T> | null = null;
    try {
      json = (await res.json()) as CloudflareApiEnvelope<T>;
    } catch {
      json = null;
    }
    if (!res.ok || !json || json.success === false) {
      const errs = Array.isArray(json?.errors) ? json!.errors! : [];
      const firstMsg =
        errs.map((e) => e.message).filter(Boolean).join('; ') ||
        `Cloudflare API returned HTTP ${res.status}.`;
      const codes = errs.map((e) => Number(e.code)).filter((n) => Number.isFinite(n));
      throw new CloudflareApiError(firstMsg, res.status >= 400 ? res.status : 502, codes);
    }
    return json;
  } catch (err) {
    if (err instanceof CloudflareApiError) throw err;
    if (err instanceof Error && err.name === 'AbortError') {
      throw new CloudflareApiError('Cloudflare API request timed out.', 504);
    }
    throw new CloudflareApiError(
      err instanceof Error ? err.message : 'Unable to reach Cloudflare API.',
      502
    );
  } finally {
    clearTimeout(timer);
  }
}

/** Validates a Cloudflare scoped API Token using GET /user/tokens/verify */
export async function verifyCloudflareToken(
  token: string,
  fetchFn: FetchLike = globalThis.fetch
): Promise<{ valid: boolean; tokenId: string; status: string }> {
  const clean = String(token || '').trim();
  if (clean.length < 20 || /\s/.test(clean)) {
    throw new CloudflareApiError(
      'Invalid Cloudflare API Token format. Use a scoped API Token (not a Global API Key).',
      400
    );
  }
  const env = await cfRequest<{ id?: string; status?: string }>(
    clean,
    'GET',
    '/user/tokens/verify',
    undefined,
    fetchFn
  );
  const status = String(env.result?.status || '').toLowerCase();
  if (status && status !== 'active') {
    throw new CloudflareApiError(`Cloudflare API token status is "${status}" (expected active).`, 401);
  }
  return {
    valid: true,
    tokenId: String(env.result?.id || ''),
    status: status || 'active',
  };
}

/** Lists accessible active Cloudflare zones for the connected token */
export async function listCloudflareZones(
  token: string,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareZone[]> {
  const zones: CloudflareZone[] = [];
  for (let page = 1; page <= 4; page++) {
    const env = await cfRequest<Array<{ id?: string; name?: string; status?: string }>>(
      token,
      'GET',
      `/zones?per_page=50&page=${page}&status=active`,
      undefined,
      fetchFn
    );
    const items = Array.isArray(env.result) ? env.result : [];
    for (const z of items) {
      if (z?.id && z?.name) {
        zones.push({
          id: String(z.id),
          name: String(z.name).toLowerCase(),
          status: String(z.status || 'active'),
        });
      }
    }
    const totalPages = Number(env.result_info?.total_pages || 1);
    if (page >= totalPages) break;
  }
  return zones;
}

/** Lists DNS records in a zone (optionally filtered by name) */
export async function listZoneDnsRecords(
  token: string,
  zoneId: string,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareDnsRecordLite[]> {
  const safeZone = validateZoneId(zoneId);
  const records: CloudflareDnsRecordLite[] = [];
  for (let page = 1; page <= 4; page++) {
    const env = await cfRequest<CloudflareDnsRecordLite[]>(
      token,
      'GET',
      `/zones/${encodeURIComponent(safeZone)}/dns_records?per_page=100&page=${page}`,
      undefined,
      fetchFn
    );
    const list = Array.isArray(env.result) ? env.result : [];
    records.push(...list);
    const totalPages = Number(env.result_info?.total_pages || 1);
    if (page >= totalPages) break;
  }
  return records;
}

/** Fetches a single DNS record to verify ownership before deletion/update */
export async function getZoneDnsRecord(
  token: string,
  zoneId: string,
  recordId: string,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareDnsRecordLite | null> {
  const safeZone = validateZoneId(zoneId);
  const safeRec = validateRecordId(recordId);
  try {
    const env = await cfRequest<CloudflareDnsRecordLite>(
      token,
      'GET',
      `/zones/${encodeURIComponent(safeZone)}/dns_records/${encodeURIComponent(safeRec)}`,
      undefined,
      fetchFn
    );
    return env.result || null;
  } catch (err) {
    if (err instanceof CloudflareApiError && err.status === 404) return null;
    throw err;
  }
}

export async function createDnsRecord(
  token: string,
  zoneId: string,
  record: DesiredARecord | DesiredSrvRecord,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareDnsRecordLite> {
  const safeZone = validateZoneId(zoneId);
  const payload =
    record.type === 'A'
      ? {
          type: 'A',
          name: record.name,
          content: record.content,
          ttl: record.ttl,
          proxied: false,
          comment: record.comment,
        }
      : {
          type: 'SRV',
          name: record.name,
          ttl: record.ttl,
          comment: record.comment,
          data: record.data,
        };
  const env = await cfRequest<CloudflareDnsRecordLite>(
    token,
    'POST',
    `/zones/${encodeURIComponent(safeZone)}/dns_records`,
    payload,
    fetchFn
  );
  return env.result;
}

export async function updateDnsRecord(
  token: string,
  zoneId: string,
  recordId: string,
  record: DesiredARecord | DesiredSrvRecord,
  fetchFn: FetchLike = globalThis.fetch
): Promise<CloudflareDnsRecordLite> {
  const safeZone = validateZoneId(zoneId);
  const safeRec = validateRecordId(recordId);
  const payload =
    record.type === 'A'
      ? {
          type: 'A',
          name: record.name,
          content: record.content,
          ttl: record.ttl,
          proxied: false,
          comment: record.comment,
        }
      : {
          type: 'SRV',
          name: record.name,
          ttl: record.ttl,
          comment: record.comment,
          data: record.data,
        };
  const env = await cfRequest<CloudflareDnsRecordLite>(
    token,
    'PUT',
    `/zones/${encodeURIComponent(safeZone)}/dns_records/${encodeURIComponent(safeRec)}`,
    payload,
    fetchFn
  );
  return env.result;
}

export async function deleteDnsRecord(
  token: string,
  zoneId: string,
  recordId: string,
  fetchFn: FetchLike = globalThis.fetch
): Promise<boolean> {
  const safeZone = validateZoneId(zoneId);
  const safeRec = validateRecordId(recordId);
  try {
    await cfRequest<{ id?: string }>(
      token,
      'DELETE',
      `/zones/${encodeURIComponent(safeZone)}/dns_records/${encodeURIComponent(safeRec)}`,
      undefined,
      fetchFn
    );
    return true;
  } catch (err) {
    if (err instanceof CloudflareApiError && err.status === 404) return false;
    throw err;
  }
}

function validateZoneId(zoneId: string): string {
  const clean = String(zoneId || '').trim();
  if (!/^[a-f0-9]{16,64}$/i.test(clean)) {
    throw new CloudflareApiError('Invalid Cloudflare zone ID format.', 400);
  }
  return clean;
}

function validateRecordId(recordId: string): string {
  const clean = String(recordId || '').trim();
  if (!/^[a-f0-9]{16,64}$/i.test(clean)) {
    throw new CloudflareApiError('Invalid Cloudflare DNS record ID format.', 400);
  }
  return clean;
}

export interface DnsVerificationResult {
  aVerified: boolean;
  srvVerified: boolean;
  resolvedIpv4: string[];
  resolvedSrv: Array<{ priority: number; weight: number; port: number; target: string }>;
  dohPropagatedA: boolean;
  dohPropagatedSrv: boolean;
  checkedAt: string;
  notes: string[];
}

async function queryCloudflareDoh(
  name: string,
  type: 'A' | 'SRV',
  fetchFn: FetchLike = globalThis.fetch
): Promise<Array<{ data?: string }>> {
  const url = `${CLOUDFLARE_DOH_URL}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5_000);
  try {
    const res = await fetchFn(url, {
      method: 'GET',
      redirect: 'error',
      signal: ctrl.signal,
      headers: { Accept: 'application/dns-json' },
    });
    if (!res.ok) return [];
    const json = (await res.json()) as { Answer?: Array<{ data?: string }> };
    return Array.isArray(json.Answer) ? json.Answer : [];
  } catch {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Verifies live DNS A and (when required) _minecraft._tcp SRV resolution
 * using both system DNS and Cloudflare DNS-over-HTTPS propagation checks.
 */
export async function verifyDnsResolution(params: {
  fqdn: string;
  expectedIp: string;
  expectedPort: number;
  requiresSrv: boolean;
  fetchFn?: FetchLike;
  resolve4Fn?: (hostname: string) => Promise<string[]>;
  resolveSrvFn?: (hostname: string) => Promise<Array<{ priority: number; weight: number; port: number; name: string }>>;
}): Promise<DnsVerificationResult> {
  const resolve4 = params.resolve4Fn || ((h: string) => dns.resolve4(h));
  const resolveSrv = params.resolveSrvFn || ((h: string) => dns.resolveSrv(h));
  const fetchFn = params.fetchFn || globalThis.fetch;
  const cleanFqdn = params.fqdn.toLowerCase().replace(/\.$/, '');
  const srvHost = `_minecraft._tcp.${cleanFqdn}`;
  const notes: string[] = [];

  let resolvedIpv4: string[] = [];
  let dohPropagatedA = false;
  try {
    resolvedIpv4 = await resolve4(cleanFqdn);
  } catch {
    resolvedIpv4 = [];
  }

  const dohA = await queryCloudflareDoh(cleanFqdn, 'A', fetchFn);
  const dohIps = dohA.map((a) => String(a.data || '').trim()).filter(Boolean);
  dohPropagatedA = dohIps.includes(params.expectedIp);
  if (resolvedIpv4.length === 0 && dohIps.length > 0) {
    resolvedIpv4 = dohIps;
  }

  const aVerified = resolvedIpv4.includes(params.expectedIp) || dohPropagatedA;
  if (aVerified) {
    notes.push(`A record ${cleanFqdn} resolved to ${params.expectedIp}.`);
  } else {
    notes.push(
      resolvedIpv4.length > 0
        ? `A record ${cleanFqdn} currently resolves to ${resolvedIpv4.join(', ')} (expected ${params.expectedIp}). Waiting for propagation.`
        : `A record ${cleanFqdn} has not propagated yet (expected ${params.expectedIp}).`
    );
  }

  let resolvedSrv: Array<{ priority: number; weight: number; port: number; target: string }> = [];
  let dohPropagatedSrv = false;
  let srvVerified = !params.requiresSrv;

  if (params.requiresSrv) {
    try {
      const raw = await resolveSrv(srvHost);
      resolvedSrv = raw.map((r) => ({
        priority: r.priority,
        weight: r.weight,
        port: r.port,
        target: String(r.name || '').toLowerCase().replace(/\.$/, ''),
      }));
    } catch {
      resolvedSrv = [];
    }

    const dohSrvAnswers = await queryCloudflareDoh(srvHost, 'SRV', fetchFn);
    const parsedDohSrv: Array<{ priority: number; weight: number; port: number; target: string }> = [];
    for (const ans of dohSrvAnswers) {
      const parts = String(ans.data || '').trim().split(/\s+/);
      if (parts.length === 4) {
        const prio = Number(parts[0]);
        const weight = Number(parts[1]);
        const port = Number(parts[2]);
        const target = parts[3].toLowerCase().replace(/\.$/, '');
        if (Number.isInteger(port)) {
          parsedDohSrv.push({ priority: prio, weight, port, target });
        }
      }
    }
    dohPropagatedSrv = parsedDohSrv.some(
      (r) => r.port === params.expectedPort && r.target === cleanFqdn
    );
    if (resolvedSrv.length === 0 && parsedDohSrv.length > 0) {
      resolvedSrv = parsedDohSrv;
    }

    srvVerified =
      resolvedSrv.some((r) => r.port === params.expectedPort && r.target === cleanFqdn) ||
      dohPropagatedSrv;
    if (srvVerified) {
      notes.push(`SRV record ${srvHost} resolved to ${cleanFqdn}:${params.expectedPort}.`);
    } else {
      notes.push(
        resolvedSrv.length > 0
          ? `SRV record ${srvHost} resolved to ${resolvedSrv.map((r) => `${r.target}:${r.port}`).join(', ')} (expected ${cleanFqdn}:${params.expectedPort}).`
          : `SRV record ${srvHost} has not propagated yet (expected ${cleanFqdn}:${params.expectedPort}).`
      );
    }
  }

  return {
    aVerified,
    srvVerified,
    resolvedIpv4,
    resolvedSrv,
    dohPropagatedA,
    dohPropagatedSrv,
    checkedAt: new Date().toISOString(),
    notes,
  };
}

/** Encodes a Minecraft VarInt (used for honest Server List Ping probing) */
function encodeVarInt(value: number): Buffer {
  const out: number[] = [];
  let v = value >>> 0;
  do {
    let temp = v & 0x7f;
    v >>>= 7;
    if (v !== 0) temp |= 0x80;
    out.push(temp);
  } while (v !== 0);
  return Buffer.from(out);
}

/**
 * Performs a real TCP reachability probe + best-effort Minecraft Java Server List Ping
 * against the detected public IPv4 and port.
 * Never claims a server is reachable unless the socket actually connects.
 */
export async function probeMinecraftEndpoint(
  ip: string,
  port: number,
  timeoutMs = 3_500
): Promise<{
  tcpReachable: boolean;
  minecraftPingOk: boolean;
  latencyMs: number | null;
  versionName?: string;
  playersOnline?: number;
  playersMax?: number;
  error?: string;
}> {
  const startedAt = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let tcpConnected = false;
    let latencyMs: number | null = null;
    const chunks: Buffer[] = [];

    const finish = (result: {
      tcpReachable: boolean;
      minecraftPingOk: boolean;
      latencyMs: number | null;
      versionName?: string;
      playersOnline?: number;
      playersMax?: number;
      error?: string;
    }) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        // Ignore socket teardown error
      }
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.once('connect', () => {
      tcpConnected = true;
      latencyMs = Date.now() - startedAt;
      // Send standard Minecraft 1.20+/1.21 handshake + status request (protocol 767)
      try {
        const hostBuf = Buffer.from(ip, 'utf8');
        const portBuf = Buffer.alloc(2);
        portBuf.writeUInt16BE(port, 0);
        const hsPayload = Buffer.concat([
          encodeVarInt(0x00),
          encodeVarInt(767),
          encodeVarInt(hostBuf.length),
          hostBuf,
          portBuf,
          encodeVarInt(0x01), // Next state: status
        ]);
        const hsPacket = Buffer.concat([encodeVarInt(hsPayload.length), hsPayload]);
        const statusReq = Buffer.from([0x01, 0x00]);
        socket.write(Buffer.concat([hsPacket, statusReq]));
      } catch {
        finish({ tcpReachable: true, minecraftPingOk: false, latencyMs });
      }
    });

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const buf = Buffer.concat(chunks);
      const start = buf.indexOf(Buffer.from('{'));
      if (start !== -1) {
        const text = buf.subarray(start).toString('utf8');
        try {
          const parsed = JSON.parse(text) as {
            version?: { name?: string };
            players?: { online?: number; max?: number };
          };
          finish({
            tcpReachable: true,
            minecraftPingOk: true,
            latencyMs,
            versionName: parsed.version?.name,
            playersOnline: parsed.players?.online,
            playersMax: parsed.players?.max,
          });
        } catch {
          // Wait for more bytes until timeout
          if (buf.length > 64 * 1024) {
            finish({ tcpReachable: true, minecraftPingOk: false, latencyMs });
          }
        }
      }
    });

    socket.once('timeout', () => {
      finish(
        tcpConnected
          ? { tcpReachable: true, minecraftPingOk: false, latencyMs }
          : {
              tcpReachable: false,
              minecraftPingOk: false,
              latencyMs: null,
              error: `Connection timed out after ${timeoutMs}ms (verify firewall/port forwarding for TCP ${port}).`,
            }
      );
    });

    socket.once('error', (err) => {
      finish(
        tcpConnected
          ? { tcpReachable: true, minecraftPingOk: false, latencyMs }
          : {
              tcpReachable: false,
              minecraftPingOk: false,
              latencyMs: null,
              error: err.message || `TCP ${ip}:${port} unreachable.`,
            }
      );
    });

    socket.once('end', () => {
      if (tcpConnected) {
        finish({ tcpReachable: true, minecraftPingOk: false, latencyMs });
      } else {
        finish({
          tcpReachable: false,
          minecraftPingOk: false,
          latencyMs: null,
          error: `Remote endpoint ${ip}:${port} closed connection.`,
        });
      }
    });

    try {
      socket.connect(port, ip);
    } catch (err) {
      finish({
        tcpReachable: false,
        minecraftPingOk: false,
        latencyMs: null,
        error: err instanceof Error ? err.message : 'Unable to initiate TCP check.',
      });
    }
  });
}

/** Resolves a node FQDN to a public IPv4 address if node.ipAddress is blank */
export async function resolveNodeFqdnIpv4(fqdn: string): Promise<string | null> {
  const clean = String(fqdn || '').trim().toLowerCase().replace(/\.$/, '');
  if (!clean || !clean.includes('.')) return null;
  try {
    const ips = await dns.resolve4(clean);
    return ips[0] || null;
  } catch {
    return null;
  }
}
