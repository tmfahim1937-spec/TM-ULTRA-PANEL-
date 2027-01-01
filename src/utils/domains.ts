// Pure Custom Domain, Cloudflare DNS Record Planning, Conflict Detection & Validation helpers

export type DomainOverallStatus =
  | 'configuring'
  | 'dns_pending'
  | 'dns_verified'
  | 'connection_verified'
  | 'failed';

export interface CloudflareDnsRecordLite {
  id: string;
  type: string;
  name: string;
  content?: string;
  proxied?: boolean;
  ttl?: number;
  data?: {
    service?: string;
    proto?: string;
    name?: string;
    priority?: number;
    weight?: number;
    port?: number;
    target?: string;
  };
}

export interface DesiredARecord {
  type: 'A';
  name: string;
  content: string;
  proxied: false;
  ttl: number;
  comment: string;
}

export interface DesiredSrvRecord {
  type: 'SRV';
  name: string;
  ttl: number;
  proxied: false;
  comment: string;
  data: {
    service: '_minecraft';
    proto: '_tcp';
    name: string;
    priority: 0;
    weight: 5;
    port: number;
    target: string;
  };
}

export interface ManagedDnsPlan {
  fqdn: string;
  subdomain: string;
  zoneName: string;
  publicIp: string;
  port: number;
  requiresSrv: boolean;
  aRecord: DesiredARecord;
  srvRecord: DesiredSrvRecord | null;
}

export interface DnsConflictItem {
  recordId: string;
  type: string;
  name: string;
  content: string;
  reason: string;
}

/** Normalizes and validates a DNS domain/zone name (e.g., "example.com") */
export function validateDomainName(raw: string): { valid: boolean; value: string; error?: string } {
  const value = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
  if (!value || value.length > 253) {
    return { valid: false, value, error: 'Domain name is required and must be 253 characters or fewer.' };
  }
  if (/^https?:\/\//i.test(value) || value.includes('/') || value.includes(':')) {
    return { valid: false, value, error: 'Enter only the domain name (no http://, path, or port).' };
  }
  const labels = value.split('.');
  if (labels.length < 2) {
    return { valid: false, value, error: 'Domain must include at least one dot (for example, example.com).' };
  }
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) {
      return { valid: false, value, error: `Invalid domain label "${label}".` };
    }
  }
  return { valid: true, value };
}

/** Normalizes and validates a subdomain prefix (e.g., "play" or "mc.eu") */
export function validateSubdomain(raw: string): { valid: boolean; value: string; error?: string } {
  const value = String(raw || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!value) {
    return { valid: false, value, error: 'Subdomain is required (for example, play).' };
  }
  if (value === '@' || value === '*') {
    return { valid: false, value, error: 'Use a named subdomain such as "play" or "mc" instead of apex "@" or wildcard "*".' };
  }
  if (value.length > 180) {
    return { valid: false, value, error: 'Subdomain is too long.' };
  }
  if (/^https?:\/\//i.test(value) || /[\s/_:?,@]/.test(value)) {
    return { valid: false, value, error: 'Subdomain may only contain letters, numbers, hyphens, and dots.' };
  }
  const labels = value.split('.');
  for (const label of labels) {
    if (!label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)) {
      return {
        valid: false,
        value,
        error: `Subdomain label "${label}" must start and end with a letter or number and contain only a-z, 0-9, or hyphens.`,
      };
    }
  }
  return { valid: true, value };
}

/** Validates basic IPv4 dotted-quad format */
export function isValidIpv4(raw: string): boolean {
  const ip = String(raw || '').trim();
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    if (num < 0 || num > 255) return false;
  }
  return true;
}

/**
 * Checks whether an IPv4 address is publicly routable on the Internet.
 * Rejects loopback, RFC1918 private, link-local, CGNAT, multicast, unspecified,
 * and RFC 5737 documentation/example ranges (192.0.2.x, 198.51.100.x, 203.0.113.x).
 */
export function isPublicRoutableIpv4(raw: string): { routable: boolean; reason?: string } {
  const ip = String(raw || '').trim();
  if (!isValidIpv4(ip)) {
    return { routable: false, reason: `"${ip || '(empty)'}" is not a valid IPv4 address.` };
  }
  const [a, b, c] = ip.split('.').map(Number);
  if (a === 0) return { routable: false, reason: 'Unspecified IPv4 (0.0.0.0/8) cannot be used for public Minecraft DNS.' };
  if (a === 10) return { routable: false, reason: 'Private IPv4 (10.0.0.0/8) is not externally reachable.' };
  if (a === 100 && b >= 64 && b <= 127) {
    return { routable: false, reason: 'Carrier-grade NAT IPv4 (100.64.0.0/10) is not directly reachable from the public Internet.' };
  }
  if (a === 127) return { routable: false, reason: 'Loopback IPv4 (127.0.0.0/8) is not externally reachable.' };
  if (a === 169 && b === 254) return { routable: false, reason: 'Link-local IPv4 (169.254.0.0/16) is not externally reachable.' };
  if (a === 172 && b >= 16 && b <= 31) {
    return { routable: false, reason: 'Private IPv4 (172.16.0.0/12) is not externally reachable.' };
  }
  if (a === 192 && b === 0 && c === 0) {
    return { routable: false, reason: 'Reserved IETF IPv4 (192.0.0.0/24) is not externally reachable.' };
  }
  if (a === 192 && b === 0 && c === 2) {
    return { routable: false, reason: 'Example documentation IPv4 (192.0.2.0/24) cannot be used in DNS.' };
  }
  if (a === 192 && b === 168) {
    return { routable: false, reason: 'Private LAN IPv4 (192.168.0.0/16) is not externally reachable.' };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { routable: false, reason: 'Benchmark network IPv4 (198.18.0.0/15) is not externally reachable.' };
  }
  if (a === 198 && b === 51 && c === 100) {
    return { routable: false, reason: 'Example documentation IPv4 (198.51.100.0/24) cannot be used in DNS.' };
  }
  if (a === 203 && b === 0 && c === 113) {
    return { routable: false, reason: 'Example documentation IPv4 (203.0.113.0/24) cannot be used in DNS.' };
  }
  if (a >= 224) {
    return { routable: false, reason: 'Multicast or reserved IPv4 (224.0.0.0+) cannot be used for Minecraft DNS.' };
  }
  return { routable: true };
}

export function isValidPort(port: unknown): port is number {
  const n = Number(port);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

/** Builds the exact Cloudflare A (and SRV for non-25565) record plan, always DNS Only (proxied: false) */
export function buildManagedDnsPlan(params: {
  subdomain: string;
  zoneName: string;
  publicIp: string;
  port: number;
  serverId: number;
}): ManagedDnsPlan {
  const subCheck = validateSubdomain(params.subdomain);
  if (!subCheck.valid) throw new Error(subCheck.error || 'Invalid subdomain.');
  const domCheck = validateDomainName(params.zoneName);
  if (!domCheck.valid) throw new Error(domCheck.error || 'Invalid domain name.');
  const ipCheck = isPublicRoutableIpv4(params.publicIp);
  if (!ipCheck.routable) throw new Error(ipCheck.reason || 'Invalid public IPv4 address.');
  if (!isValidPort(params.port)) throw new Error('Minecraft server port must be between 1 and 65535.');

  const fqdn = `${subCheck.value}.${domCheck.value}`;
  const requiresSrv = params.port !== 25565;
  const comment = `TM-HOSTING managed server:#${params.serverId}`;

  const aRecord: DesiredARecord = {
    type: 'A',
    name: fqdn,
    content: params.publicIp.trim(),
    proxied: false,
    ttl: 120,
    comment,
  };

  const srvRecord: DesiredSrvRecord | null = requiresSrv
    ? {
        type: 'SRV',
        name: `_minecraft._tcp.${fqdn}`,
        ttl: 120,
        proxied: false,
        comment,
        data: {
          service: '_minecraft',
          proto: '_tcp',
          name: fqdn,
          priority: 0,
          weight: 5,
          port: params.port,
          target: fqdn,
        },
      }
    : null;

  return {
    fqdn,
    subdomain: subCheck.value,
    zoneName: domCheck.value,
    publicIp: params.publicIp.trim(),
    port: params.port,
    requiresSrv,
    aRecord,
    srvRecord,
  };
}

/**
 * Detects conflicting Cloudflare DNS records BEFORE any create/update occurs.
 * Unrelated records on other hostnames or record types (TXT, MX, etc.) are ignored.
 * Records owned by this integration (matching managedARecordId / managedSrvRecordId)
 * are allowed to be updated safely without triggering a conflict.
 */
export function detectDnsConflicts(params: {
  existing: CloudflareDnsRecordLite[];
  plan: ManagedDnsPlan;
  managedARecordId?: string;
  managedSrvRecordId?: string;
}): {
  conflicts: DnsConflictItem[];
  reusableARecord: CloudflareDnsRecordLite | null;
  reusableSrvRecord: CloudflareDnsRecordLite | null;
} {
  const conflicts: DnsConflictItem[] = [];
  let reusableARecord: CloudflareDnsRecordLite | null = null;
  let reusableSrvRecord: CloudflareDnsRecordLite | null = null;

  const targetFqdn = params.plan.fqdn.toLowerCase();
  const srvFqdn = `_minecraft._tcp.${targetFqdn}`;

  for (const rec of params.existing) {
    const recName = String(rec.name || '').toLowerCase().replace(/\.$/, '');
    const recType = String(rec.type || '').toUpperCase();

    if (recName === targetFqdn) {
      if (params.managedARecordId && rec.id === params.managedARecordId && recType === 'A') {
        reusableARecord = rec;
        continue;
      }
      if (recType === 'A') {
        if (String(rec.content || '').trim() === params.plan.publicIp && rec.proxied === false) {
          // Exact match already exists; avoid creating duplicate A record
          conflicts.push({
            recordId: rec.id,
            type: recType,
            name: rec.name,
            content: String(rec.content || ''),
            reason: `An existing DNS-only A record for "${rec.name}" already points to ${rec.content}. Remove or confirm it before linking to TM HOSTING.`,
          });
        } else {
          conflicts.push({
            recordId: rec.id,
            type: recType,
            name: rec.name,
            content: String(rec.content || ''),
            reason: `An existing A record for "${rec.name}" already points to ${rec.content || '(unknown)'}${rec.proxied ? ' (proxied)' : ''}. TM HOSTING will not overwrite it automatically.`,
          });
        }
      } else if (recType === 'CNAME' || recType === 'AAAA') {
        conflicts.push({
          recordId: rec.id,
          type: recType,
          name: rec.name,
          content: String(rec.content || ''),
          reason: `An existing ${recType} record for "${rec.name}" conflicts with creating a DNS-only Minecraft A record.`,
        });
      }
    }

    if (recName === srvFqdn && recType === 'SRV') {
      if (params.managedSrvRecordId && rec.id === params.managedSrvRecordId) {
        reusableSrvRecord = rec;
        continue;
      }
      const targetStr = rec.data?.target ? `${rec.data.target}:${rec.data.port ?? ''}` : String(rec.content || '');
      conflicts.push({
        recordId: rec.id,
        type: recType,
        name: rec.name,
        content: targetStr,
        reason: `An existing _minecraft._tcp SRV record for "${targetFqdn}" (${targetStr}) is already configured externally. Remove it first or update it in Cloudflare.`,
      });
    }
  }

  return { conflicts, reusableARecord, reusableSrvRecord };
}

/** Verifies whether a fetched Cloudflare record matches the ownership tuple before deletion */
export function isSafeManagedRecordToDelete(params: {
  record: CloudflareDnsRecordLite;
  expectedType: 'A' | 'SRV';
  expectedName: string;
}): boolean {
  const recType = String(params.record.type || '').toUpperCase();
  const recName = String(params.record.name || '').toLowerCase().replace(/\.$/, '');
  return recType === params.expectedType && recName === params.expectedName.toLowerCase().replace(/\.$/, '');
}

/**
 * Computes honest overall status:
 * - Never reports 'connection_verified' just because DNS records were created.
 * - Reports 'dns_verified' only after actual A (and SRV when required) resolution matches target.
 * - Reports 'connection_verified' only when DNS is verified AND TCP/Minecraft endpoint responds.
 */
export function computeDomainOverallStatus(params: {
  recordsCreated: boolean;
  requiresSrv: boolean;
  aVerified: boolean;
  srvVerified: boolean;
  tcpReachable: boolean;
  failed?: boolean;
}): {
  dnsStatus: 'configuring' | 'dns_pending' | 'dns_verified' | 'failed';
  connectionStatus: 'unverified' | 'connection_verified' | 'unreachable' | 'failed';
  overallStatus: DomainOverallStatus;
} {
  if (params.failed) {
    return {
      dnsStatus: 'failed',
      connectionStatus: 'failed',
      overallStatus: 'failed',
    };
  }
  if (!params.recordsCreated) {
    return {
      dnsStatus: 'configuring',
      connectionStatus: 'unverified',
      overallStatus: 'configuring',
    };
  }
  const dnsOk = params.aVerified && (!params.requiresSrv || params.srvVerified);
  if (!dnsOk) {
    return {
      dnsStatus: 'dns_pending',
      connectionStatus: params.tcpReachable ? 'unverified' : 'unreachable',
      overallStatus: 'dns_pending',
    };
  }
  if (params.tcpReachable) {
    return {
      dnsStatus: 'dns_verified',
      connectionStatus: 'connection_verified',
      overallStatus: 'connection_verified',
    };
  }
  return {
    dnsStatus: 'dns_verified',
    connectionStatus: 'unreachable',
    overallStatus: 'dns_verified',
  };
}

/**
 * Formats the player-facing Minecraft Java Edition address.
 * Uses clean domain when port is 25565 or when SRV is verified;
 * otherwise provides an explicit IP:PORT fallback so players can still connect.
 */
export function formatJavaConnectionAddress(params: {
  fqdn: string;
  publicIp: string;
  port: number;
  requiresSrv: boolean;
  aVerified: boolean;
  srvVerified: boolean;
}): {
  primaryAddress: string;
  fallbackAddress: string;
  usesSrv: boolean;
  usingFallback: boolean;
} {
  const cleanPort = params.port || 25565;
  const fallbackAddress = cleanPort === 25565 ? params.publicIp : `${params.publicIp}:${cleanPort}`;
  if (!params.requiresSrv) {
    return {
      primaryAddress: params.aVerified ? params.fqdn : fallbackAddress,
      fallbackAddress,
      usesSrv: false,
      usingFallback: !params.aVerified,
    };
  }
  const srvReady = params.aVerified && params.srvVerified;
  return {
    primaryAddress: srvReady ? params.fqdn : fallbackAddress,
    fallbackAddress,
    usesSrv: srvReady,
    usingFallback: !srvReady,
  };
}
