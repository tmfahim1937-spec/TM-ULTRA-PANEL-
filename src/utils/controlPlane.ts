// Pure Control Plane, TM Node Agent, Docker Spec & VPS Setup logic (decoupled for node:test)

export type HonestNodeState =
  | 'not_configured'
  | 'pending_installation'
  | 'awaiting_registration'
  | 'connecting'
  | 'online'
  | 'offline'
  | 'error'
  | 'maintenance';

export const ALLOWED_NODE_OPERATIONS = [
  'docker.check',
  'server.create',
  'server.repair',
  'server.start',
  'server.stop',
  'server.restart',
  'server.kill',
  'server.delete',
  'backup.create',
  'backup.restore',
  'files.list',
  'files.read',
  'files.write',
  'files.mkdir',
  'files.delete',
  'files.rename',
  'files.copy',
  'files.move',
  'files.duplicate',
  'files.compress',
  'files.extract',
  'agent.update',
] as const;

export type NodeOperationType = (typeof ALLOWED_NODE_OPERATIONS)[number];

export const NODE_HEARTBEAT_TIMEOUT_MS = 90_000; // 90s offline threshold
export const REGISTRATION_TOKEN_TTL_MS = 15 * 60 * 1000; // 15 minutes short-lived
export const DEFAULT_SERVERS_ROOT = '/var/lib/tm-hosting/servers';
export const ISOLATED_DOCKER_NETWORK = 'tm-isolated-net';
export const MIN_CONTAINER_MEMORY_MB = 512;
export const MAX_CONTAINER_MEMORY_MB = 262_144;
export const MIN_CONTAINER_CPU_PERCENT = 50;
export const MAX_CONTAINER_CPU_PERCENT = 3200;
export const MIN_PIDS_LIMIT = 64;
export const MAX_PIDS_LIMIT = 8192;
export const MAX_PORT_BINDINGS = 5;

export const APPROVED_DOCKER_IMAGES = [
  'eclipse-temurin:8-jre',
  'eclipse-temurin:11-jre',
  'eclipse-temurin:17-jre',
  'eclipse-temurin:21-jre',
  'eclipse-temurin:25-jre',
  'itzg/minecraft-bedrock-server:latest',
] as const;

export const FORBIDDEN_DOCKER_HOST_PORTS = new Set([22, 2375, 2376]);

export const ALLOWED_CONTAINER_ENV_KEYS = new Set([
  'TM_SERVER_ID',
  'TM_EDITION',
  'TM_SOFTWARE',
  'TM_MC_VERSION',
  'SERVER_PORT',
  'SERVER_MEMORY',
  'EULA',
  'TYPE',
  'VERSION',
]);

const REGISTRATION_TOKEN_RE = /^tmreg_[a-f0-9]{48}$/;
const AGENT_TOKEN_RE = /^tmnode_[a-f0-9]{64}$/;
const CONTAINER_HEX_ID_RE = /^[a-f0-9]{12,64}$/;
const PORT_KEY_RE = /^(\d{1,5})\/(tcp|udp)$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const FORBIDDEN_HOST_CONFIG_KEYS = [
  'Mounts',
  'VolumesFrom',
  'Devices',
  'DeviceCgroupRules',
  'DeviceRequests',
  'Sysctls',
  'ExtraHosts',
  'GroupAdd',
  'Links',
  'PidMode',
  'IpcMode',
  'UsernsMode',
  'CgroupnsMode',
  'UTSMode',
  'Runtime',
  'ReadonlyPaths',
  'MaskedPaths',
  'Tmpfs',
  'Ulimits',
] as const;

export function isValidRegistrationTokenFormat(token: string): boolean {
  return REGISTRATION_TOKEN_RE.test(token.trim());
}

export function isValidAgentTokenFormat(token: string): boolean {
  return AGENT_TOKEN_RE.test(token.trim());
}

/** Validates that a control plane URL uses HTTPS (optional loopback override for local tests only) */
export function validateControlPlaneUrl(
  rawUrl: string,
  options?: { allowInsecureLocal?: boolean }
): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) return { valid: false, error: 'Control plane URL is required.' };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, error: 'Invalid control plane URL.' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, error: 'Control plane URL must not contain embedded credentials.' };
  }
  if (parsed.search || parsed.hash) {
    return { valid: false, error: 'Control plane URL must not contain query strings or fragments.' };
  }
  const isLoopback =
    parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]';
  if (parsed.protocol === 'https:') {
    return { valid: true, normalized: parsed.origin + parsed.pathname.replace(/\/+$/, '') };
  }
  if (parsed.protocol === 'http:' && options?.allowInsecureLocal && isLoopback) {
    return { valid: true, normalized: parsed.origin + parsed.pathname.replace(/\/+$/, '') };
  }
  return { valid: false, error: 'Control plane URL must use HTTPS.' };
}

export const MAX_OPERATION_RESULT_META_BYTES = 4096;
export const MAX_OPERATION_RESULT_META_KEYS = 12;
export const HEARTBEAT_RETENTION_DAYS = 7;

const DOCKER_VERSION_RE = /^[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?(?:[a-zA-Z0-9._+-]{0,20})?$/;
const ALLOWED_SERVER_RESULT_STATUSES = new Set(['offline', 'running', 'starting', 'stopping', 'error']);

export const MAX_OPERATION_RESULT_DATA_BYTES = 2 * 1024 * 1024; // 2 MB bounded RPC payload for files/backups

const ALLOWED_META_KEYS_BY_OP: Record<string, Set<string>> = {
  'docker.check': new Set(['healthy', 'version', 'containerCount', 'runningContainers']),
  'server.create': new Set(['containerId', 'containerName', 'volumePath', 'serverStatus']),
  'server.repair': new Set(['containerId', 'containerName', 'volumePath', 'serverStatus']),
  'server.start': new Set(['serverStatus']),
  'server.stop': new Set(['serverStatus']),
  'server.restart': new Set(['serverStatus']),
  'server.kill': new Set(['serverStatus']),
  'server.delete': new Set([]),
  'backup.create': new Set(['backupId', 'sizeBytes', 'checksum', 'archiveFormat', 'archivePath', 'fileCount']),
  'backup.restore': new Set([
    'backupId',
    'restoredFiles',
    'preRestoreBackupId',
    'preRestoreSizeBytes',
    'preRestoreChecksum',
    'preRestoreArchivePath',
  ]),
  'files.list': new Set(['directory', 'count']),
  'files.read': new Set(['path', 'sizeBytes', 'encoding']),
  'files.write': new Set(['path', 'sizeBytes']),
  'files.mkdir': new Set(['path']),
  'files.delete': new Set(['deletedCount']),
  'files.rename': new Set(['path']),
  'files.copy': new Set(['path']),
  'files.move': new Set(['path']),
  'files.duplicate': new Set(['path']),
  'files.compress': new Set(['path', 'sizeBytes', 'fileCount']),
  'files.extract': new Set(['path', 'extractedCount']),
  'agent.update': new Set([]),
};

export const ALLOWED_RESULT_DATA_KEYS_BY_OP: Record<string, readonly string[]> = {
  'files.list': ['directory', 'entries'],
  'files.read': ['path', 'encoding', 'sizeBytes', 'content', 'contentBase64'],
  'files.write': ['path', 'sizeBytes'],
  'files.mkdir': ['path'],
  'files.rename': ['from', 'to'],
  'files.move': ['from', 'to'],
  'files.copy': ['from', 'to'],
  'files.duplicate': ['path'],
  'files.compress': ['archivePath', 'sizeBytes', 'fileCount', 'checksum'],
  'files.extract': ['destination', 'extractedCount'],
  'files.delete': ['deleted'],
  'backup.create': ['backupId', 'sizeBytes', 'checksum', 'archiveFormat', 'archivePath', 'fileCount'],
  'backup.restore': [
    'backupId',
    'restoredFiles',
    'preRestoreBackupId',
    'preRestoreSizeBytes',
    'preRestoreChecksum',
    'preRestoreArchivePath',
  ],
};

const RESULT_DATA_ALLOWED_KEY_SETS: Record<string, Set<string>> = Object.fromEntries(
  Object.entries(ALLOWED_RESULT_DATA_KEYS_BY_OP).map(([op, keys]) => [op, new Set(keys)])
);

function getUtf8ByteLength(text: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text).byteLength;
  }
  if (typeof Buffer !== 'undefined') {
    return Buffer.byteLength(text, 'utf8');
  }
  return text.length;
}

const RESULT_DATA_NUMBER_KEYS = new Set([
  'sizeBytes',
  'fileCount',
  'extractedCount',
  'deleted',
  'backupId',
  'restoredFiles',
  'preRestoreBackupId',
  'preRestoreSizeBytes',
]);

/** Validates optional bounded JSON resultData returned by file and backup agent ops */
export function validateOperationResultData(
  operationType: string,
  rawData: unknown
): { valid: boolean; error?: string; sanitized: Record<string, unknown> | null } {
  if (rawData === undefined || rawData === null) {
    return { valid: true, sanitized: null };
  }
  const allowedKeys = RESULT_DATA_ALLOWED_KEY_SETS[operationType];
  if (!allowedKeys) {
    return { valid: false, error: `resultData is not allowed for operation "${operationType}".`, sanitized: null };
  }
  if (typeof rawData !== 'object' || Array.isArray(rawData)) {
    return { valid: false, error: 'resultData must be a JSON object.', sanitized: null };
  }
  let serialized: string;
  try {
    serialized = JSON.stringify(rawData);
  } catch {
    return { valid: false, error: 'resultData must be JSON serializable.', sanitized: null };
  }
  if (getUtf8ByteLength(serialized) > MAX_OPERATION_RESULT_DATA_BYTES) {
    return {
      valid: false,
      error: `resultData exceeds ${MAX_OPERATION_RESULT_DATA_BYTES} byte limit.`,
      sanitized: null,
    };
  }

  const sanitized: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rawData as Record<string, unknown>)) {
    if (!allowedKeys.has(k)) {
      return {
        valid: false,
        error: `resultData key "${k}" is not allowed for operation "${operationType}".`,
        sanitized: null,
      };
    }
    if (RESULT_DATA_NUMBER_KEYS.has(k)) {
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        return {
          valid: false,
          error: `resultData.${k} must be a non-negative number.`,
          sanitized: null,
        };
      }
      sanitized[k] = Math.floor(v);
    } else if (k === 'entries') {
      if (!Array.isArray(v)) {
        return { valid: false, error: 'resultData.entries must be an array.', sanitized: null };
      }
      sanitized[k] = v;
    } else if (v !== undefined) {
      if (typeof v !== 'string') {
        return { valid: false, error: `resultData.${k} must be a string.`, sanitized: null };
      }
      sanitized[k] = v;
    }
  }
  return { valid: true, sanitized };
}

const UNSAFE_JVM_FLAG_PATTERNS = [
  /[\0\r\n;|&$`<>\\]/,
  /^-javaagent\b/i,
  /^-agentlib\b/i,
  /^-agentpath\b/i,
  /^-Xbootclasspath/i,
  /^-XX:OnError/i,
  /^-XX:OnOutOfMemoryError/i,
  /^-XX:ErrorFile/i,
  /^-Djava\.security\.manager/i,
  /^-Djavax\.net\.ssl/i,
  /^-jar\b/i,
  /^-Xm[sx]\b/i,
];

/** Strictly validates optional user-supplied extra JVM flags (allowlist safe -XX: / -D flags only) */
export function validateSafeJvmFlags(raw: string): { valid: boolean; error?: string; sanitized: string } {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return { valid: true, sanitized: '' };
  if (trimmed.length > 500) {
    return { valid: false, error: 'JVM flags must be 500 characters or fewer.', sanitized: '' };
  }
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (tokens.length > 24) {
    return { valid: false, error: 'Maximum of 24 extra JVM flags allowed.', sanitized: '' };
  }
  for (const tok of tokens) {
    if (UNSAFE_JVM_FLAG_PATTERNS.some((re) => re.test(tok))) {
      return { valid: false, error: `JVM flag "${tok}" is blocked for security reasons.`, sanitized: '' };
    }
    if (!/^-(?:XX:[+-]?[A-Za-z0-9_]+(?:=[A-Za-z0-9_.-]+)?|D[A-Za-z0-9_.-]+=[A-Za-z0-9_.,-]+)$/.test(tok)) {
      return {
        valid: false,
        error: `JVM flag "${tok}" is not in the safe -XX: or -Dkey=value format.`,
        sanitized: '',
      };
    }
  }
  return { valid: true, sanitized: tokens.join(' ') };
}

/** Single source of truth for which Minecraft server software supports automatic JAR download in TM Node Agent */
export function getSoftwareSupportInfo(software: string): {
  software: string;
  label: string;
  autoInstallSupported: boolean;
  source: string;
  note: string;
} {
  const key = String(software || '').toLowerCase().trim();
  switch (key) {
    case 'paper':
      return {
        software: 'paper',
        label: 'Paper',
        autoInstallSupported: true,
        source: 'fill.papermc.io',
        note: 'Automatic official PaperMC v3 download with SHA-256 and JAR header verification.',
      };
    case 'folia':
      return {
        software: 'folia',
        label: 'Folia',
        autoInstallSupported: true,
        source: 'fill.papermc.io',
        note: 'Automatic official Folia (PaperMC v3) download with SHA-256 verification.',
      };
    case 'purpur':
      return {
        software: 'purpur',
        label: 'Purpur',
        autoInstallSupported: true,
        source: 'api.purpurmc.org',
        note: 'Automatic official Purpur build download with JAR integrity verification.',
      };
    case 'vanilla':
      return {
        software: 'vanilla',
        label: 'Vanilla',
        autoInstallSupported: true,
        source: 'launchermeta.mojang.com',
        note: 'Automatic official Mojang server.jar download with SHA-1 verification.',
      };
    case 'fabric':
      return {
        software: 'fabric',
        label: 'Fabric',
        autoInstallSupported: true,
        source: 'meta.fabricmc.net',
        note: 'Automatic official Fabric server launcher JAR download with JAR integrity verification.',
      };
    case 'quilt':
      return {
        software: 'quilt',
        label: 'Quilt',
        autoInstallSupported: false,
        source: 'meta.quiltmc.org',
        note: 'Versions listed from Quilt Meta. Automatic installer is not yet enabled; upload the generated server JAR via File Manager.',
      };
    case 'forge':
      return {
        software: 'forge',
        label: 'Forge',
        autoInstallSupported: false,
        source: 'launchermeta.mojang.com',
        note: 'Requires Forge installer execution or a pre-built server.jar uploaded to the server volume.',
      };
    case 'neoforge':
      return {
        software: 'neoforge',
        label: 'NeoForge',
        autoInstallSupported: false,
        source: 'launchermeta.mojang.com',
        note: 'Requires NeoForge installer execution or a pre-built server.jar uploaded to the server volume.',
      };
    case 'spigot':
      return {
        software: 'spigot',
        label: 'Spigot',
        autoInstallSupported: false,
        source: 'launchermeta.mojang.com',
        note: 'Spigot requires compiling via BuildTools. Upload your compiled server.jar or choose Paper/Purpur for automatic install.',
      };
    case 'velocity':
      return {
        software: 'velocity',
        label: 'Velocity Proxy',
        autoInstallSupported: true,
        source: 'fill.papermc.io',
        note: 'Automatic official Velocity (PaperMC v3) proxy JAR download with SHA-256 verification.',
      };
    case 'waterfall':
      return {
        software: 'waterfall',
        label: 'Waterfall Proxy',
        autoInstallSupported: true,
        source: 'fill.papermc.io',
        note: 'Automatic official Waterfall (PaperMC v3) proxy JAR download with SHA-256 verification.',
      };
    default:
      return {
        software: key || 'custom',
        label: software || 'Custom',
        autoInstallSupported: false,
        source: 'custom',
        note: 'Manual server.jar upload required via File Manager.',
      };
  }
}

export function isValidDockerVersion(raw: string | undefined | null): boolean {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  return trimmed.length > 0 && trimmed.length <= 40 && DOCKER_VERSION_RE.test(trimmed);
}

/** Computes TLS verification strictly from server-observed transport/proxy headers (never client body) */
export function computeObservedTls(params: {
  secure?: boolean;
  forwardedProto?: string | string[] | null;
}): boolean {
  if (params.secure === true) return true;
  const raw = Array.isArray(params.forwardedProto) ? params.forwardedProto[0] : params.forwardedProto;
  if (typeof raw !== 'string') return false;
  const first = raw.split(',')[0]?.trim().toLowerCase();
  return first === 'https';
}

/** Strictly validates operation result metadata size, keys, and values per operation type */
export function validateOperationResultMeta(
  operationType: string,
  serverId: number | null,
  rawMeta: unknown
): {
  valid: boolean;
  error?: string;
  sanitized: Record<string, unknown>;
} {
  const fail = (error: string) => ({ valid: false, error, sanitized: {} });
  if (rawMeta === undefined || rawMeta === null) {
    return { valid: true, sanitized: {} };
  }
  if (typeof rawMeta !== 'object' || Array.isArray(rawMeta)) {
    return fail('Operation result meta must be a JSON object.');
  }
  const serialized = JSON.stringify(rawMeta);
  if (Buffer.byteLength(serialized, 'utf8') > MAX_OPERATION_RESULT_META_BYTES) {
    return fail(`Operation result meta exceeds ${MAX_OPERATION_RESULT_META_BYTES} byte limit.`);
  }
  const entries = Object.entries(rawMeta as Record<string, unknown>);
  if (entries.length > MAX_OPERATION_RESULT_META_KEYS) {
    return fail(`Operation result meta exceeds ${MAX_OPERATION_RESULT_META_KEYS} key limit.`);
  }
  const allowedKeys = ALLOWED_META_KEYS_BY_OP[operationType] ?? new Set<string>();
  const sanitized: Record<string, unknown> = {};

  for (const [k, v] of entries) {
    if (!allowedKeys.has(k)) {
      return fail(`Metadata key "${k}" is not allowed for operation "${operationType}".`);
    }
    if (k === 'healthy') {
      if (typeof v !== 'boolean') return fail('meta.healthy must be a boolean.');
      sanitized[k] = v;
    } else if (k === 'version') {
      if (typeof v === 'string' && v.trim() === '') {
        sanitized[k] = '';
      } else if (!isValidDockerVersion(String(v))) {
        return fail('meta.version is not a valid Docker version string.');
      } else {
        sanitized[k] = String(v).trim();
      }
    } else if (k === 'containerCount' || k === 'runningContainers') {
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 10_000) {
        return fail(`meta.${k} must be an integer between 0 and 10000.`);
      }
      sanitized[k] = v;
    } else if (k === 'containerId') {
      if (typeof v !== 'string' || !CONTAINER_HEX_ID_RE.test(v.toLowerCase())) {
        return fail('meta.containerId must be a 12-64 char hex string.');
      }
      sanitized[k] = v.toLowerCase();
    } else if (k === 'containerName') {
      const expected = serverId ? `tm-srv-${serverId}` : '';
      if (!expected || v !== expected) {
        return fail(`meta.containerName must equal "${expected}".`);
      }
      sanitized[k] = expected;
    } else if (k === 'volumePath') {
      const expected = serverId ? `${DEFAULT_SERVERS_ROOT}/tm-srv-${serverId}` : '';
      if (!expected || v !== expected) {
        return fail(`meta.volumePath must equal "${expected}".`);
      }
      sanitized[k] = expected;
    } else if (k === 'serverStatus') {
      if (typeof v !== 'string' || !ALLOWED_SERVER_RESULT_STATUSES.has(v)) {
        return fail('meta.serverStatus is not an allowed state.');
      }
      sanitized[k] = v;
    } else if (
      k === 'sizeBytes' ||
      k === 'preRestoreSizeBytes' ||
      k === 'backupId' ||
      k === 'preRestoreBackupId' ||
      k === 'fileCount' ||
      k === 'restoredFiles' ||
      k === 'deletedCount' ||
      k === 'extractedCount' ||
      k === 'count'
    ) {
      const maxInt = k === 'sizeBytes' || k === 'preRestoreSizeBytes' ? 10 * 1024 * 1024 * 1024 : 2_147_483_647;
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > maxInt) {
        return fail(`meta.${k} must be a non-negative integer.`);
      }
      sanitized[k] = v;
    } else if (k === 'checksum' || k === 'preRestoreChecksum') {
      if (typeof v !== 'string' || !/^[a-f0-9]{32,128}$/i.test(v)) {
        return fail(`meta.${k} must be a valid hex digest.`);
      }
      sanitized[k] = v.toLowerCase();
    } else if (k === 'archiveFormat' || k === 'encoding') {
      if (typeof v !== 'string' || v.length > 20 || !/^[a-z0-9._-]+$/i.test(v)) {
        return fail(`meta.${k} is invalid.`);
      }
      sanitized[k] = v.toLowerCase();
    } else if (k === 'directory' || k === 'path' || k === 'archivePath' || k === 'preRestoreArchivePath') {
      if (typeof v !== 'string' || v.length > 512 || v.includes('\0') || v.includes('..')) {
        return fail(`meta.${k} contains invalid path characters.`);
      }
      sanitized[k] = v;
    }
  }

  if (
    typeof sanitized['runningContainers'] === 'number' &&
    typeof sanitized['containerCount'] === 'number' &&
    sanitized['runningContainers'] > sanitized['containerCount']
  ) {
    return fail('meta.runningContainers cannot exceed meta.containerCount.');
  }

  return { valid: true, sanitized };
}

/** Bounded in-memory sliding-window rate limiter (safe against unbounded key growth) */
export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, number[]>();
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;

  constructor(opts: { maxRequests: number; windowMs: number; maxKeys?: number }) {
    this.maxRequests = Math.max(1, opts.maxRequests);
    this.windowMs = Math.max(1000, opts.windowMs);
    this.maxKeys = Math.max(1, opts.maxKeys ?? 5000);
  }

  get size(): number {
    return this.buckets.size;
  }

  check(key: string, nowMs = Date.now()): { allowed: boolean; retryAfterSec: number; remaining: number } {
    const cutoff = nowMs - this.windowMs;
    let hits = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);

    if (hits.length >= this.maxRequests) {
      this.buckets.set(key, hits);
      const oldest = hits[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      return { allowed: false, retryAfterSec, remaining: 0 };
    }

    if (!this.buckets.has(key) && this.buckets.size >= this.maxKeys) {
      // Evict expired keys first, then oldest entry
      for (const [k, ts] of this.buckets) {
        if (ts.every((t) => t <= cutoff)) this.buckets.delete(k);
      }
      if (this.buckets.size >= this.maxKeys) {
        const firstKey = this.buckets.keys().next().value;
        if (firstKey !== undefined) this.buckets.delete(firstKey);
      }
    }

    hits = [...hits, nowMs];
    this.buckets.set(key, hits);
    return { allowed: true, retryAfterSec: 0, remaining: Math.max(0, this.maxRequests - hits.length) };
  }
}

/** Validates a container identifier belongs strictly to the specified server ID */
export function validateContainerRef(
  ref: string,
  serverId: number
): { valid: boolean; error?: string } {
  if (!Number.isInteger(serverId) || serverId <= 0) {
    return { valid: false, error: 'Invalid server ID.' };
  }
  const trimmed = String(ref || '').trim();
  const expectedName = `tm-srv-${serverId}`;
  if (trimmed === expectedName) return { valid: true };
  if (CONTAINER_HEX_ID_RE.test(trimmed)) return { valid: true };
  return { valid: false, error: `Container identifier must match "${expectedName}" or a lowercase hex container ID.` };
}

/** Evaluates whether an existing server is eligible for a safe Retry Provisioning action */
export function evaluateProvisionRetryEligibility(params: {
  serverStatus: string;
  containerId?: string | null;
  nodeId?: number | null;
  nodeEffectiveStatus: HonestNodeState;
  hasActiveCreateOperation: boolean;
}): { allowed: boolean; httpStatus: number; error?: string } {
  if (params.serverStatus !== 'pending_provision') {
    if (params.containerId) {
      return {
        allowed: false,
        httpStatus: 409,
        error: `Server is already provisioned (status: ${params.serverStatus}). Use Start or Restart instead.`,
      };
    }
    return {
      allowed: false,
      httpStatus: 409,
      error: `Retry Provisioning is only available for servers in pending_provision state (current: ${params.serverStatus}).`,
    };
  }
  if (!params.nodeId) {
    return {
      allowed: false,
      httpStatus: 409,
      error: 'This server is not assigned to a TM Node Agent VPS yet.',
    };
  }
  if (params.nodeEffectiveStatus !== 'online') {
    return {
      allowed: false,
      httpStatus: 503,
      error: `Assigned node is currently ${formatNodeStatusLabel(params.nodeEffectiveStatus)}. Bring TM Node Agent online before retrying provisioning.`,
    };
  }
  if (params.hasActiveCreateOperation) {
    return {
      allowed: false,
      httpStatus: 409,
      error: 'A server.create provisioning operation is already queued or running for this server.',
    };
  }
  return { allowed: true, httpStatus: 200 };
}

/** Prevents sending start/stop/restart/kill before a container is confirmed provisioned */
export function canSendPowerSignal(params: {
  serverStatus: string;
  containerId?: string | null;
}): { allowed: boolean; httpStatus: number; error?: string } {
  if (params.serverStatus === 'pending_provision' || !params.containerId || !CONTAINER_HEX_ID_RE.test(params.containerId.toLowerCase())) {
    return {
      allowed: false,
      httpStatus: 409,
      error: 'Server container has not been created yet. Use Retry Provisioning first so the TM Node Agent creates the container before starting it.',
    };
  }
  return { allowed: true, httpStatus: 200 };
}

/** Evaluates whether an existing server can safely queue a non-destructive container repair (server.repair) */
export function evaluateServerRepairEligibility(params: {
  nodeId?: number | null;
  nodeEffectiveStatus: HonestNodeState;
  hasActiveProvisionOperation: boolean;
}): { allowed: boolean; httpStatus: number; error?: string } {
  if (!params.nodeId) {
    return {
      allowed: false,
      httpStatus: 409,
      error: 'This server is not assigned to a TM Node Agent VPS yet.',
    };
  }
  if (params.nodeEffectiveStatus !== 'online') {
    return {
      allowed: false,
      httpStatus: 503,
      error: `Assigned node is currently ${formatNodeStatusLabel(params.nodeEffectiveStatus)}. Bring TM Node Agent online before repairing this container.`,
    };
  }
  if (params.hasActiveProvisionOperation) {
    return {
      allowed: false,
      httpStatus: 409,
      error: 'A server.create or server.repair operation is already queued or running for this server.',
    };
  }
  return { allowed: true, httpStatus: 200 };
}

const JVM_HEAP_TOKEN_RE = /^-Xm([sx])([1-9][0-9]{1,5})M$/;
export const MIN_JVM_HEAP_MB = 256;
export const DEFAULT_JAVA_SERVER_JAR = 'server.jar';

/** Computes a safe JVM heap cap with container cgroup overhead headroom to avoid OOM kills */
export function computeSafeJvmHeapMb(memoryMb: number): { xmsMb: number; xmxMb: number } {
  const clamped = Math.min(MAX_CONTAINER_MEMORY_MB, Math.max(MIN_CONTAINER_MEMORY_MB, Math.round(memoryMb)));
  const overhead = Math.min(1024, Math.max(128, Math.round(clamped * 0.18)));
  const xmxMb = Math.max(MIN_JVM_HEAP_MB, Math.min(clamped - 128, clamped - overhead));
  const xmsMb = Math.min(256, xmxMb);
  return { xmsMb, xmxMb };
}

/** Builds a strictly parameterized Java startup Cmd array (never uses shell interpolation) */
export function buildJavaStartupCmd(params: { memoryMb: number }): string[] {
  const { xmsMb, xmxMb } = computeSafeJvmHeapMb(params.memoryMb);
  return ['java', `-Xms${xmsMb}M`, `-Xmx${xmxMb}M`, '-jar', DEFAULT_JAVA_SERVER_JAR, '--nogui'];
}

/** Validates a Docker Cmd array for Java Minecraft containers with zero shell risk */
export function validateJavaStartupCmd(
  cmd: unknown,
  memoryBytes?: number
): { valid: boolean; errors: string[]; sanitized?: string[] } {
  if (!Array.isArray(cmd)) {
    return { valid: false, errors: ['Java container Cmd must be an explicit array of startup tokens (cannot be null).'] };
  }
  if (cmd.length < 5 || cmd.length > 6) {
    return { valid: false, errors: ['Java container Cmd must match ["java", "-Xms<N>M", "-Xmx<N>M", "-jar", "server.jar", "--nogui"].'] };
  }
  if (cmd.some((t) => typeof t !== 'string' || t.length === 0 || /[\0\r\n;|&$`<>\\]/.test(t))) {
    return { valid: false, errors: ['Java container Cmd contains invalid or unsafe shell characters.'] };
  }
  const tokens = cmd as string[];
  if (tokens[0] !== 'java') {
    return { valid: false, errors: ['Java container Cmd[0] must be "java".'] };
  }
  const xmsMatch = JVM_HEAP_TOKEN_RE.exec(tokens[1]);
  const xmxMatch = JVM_HEAP_TOKEN_RE.exec(tokens[2]);
  if (!xmsMatch || xmsMatch[1] !== 's') {
    return { valid: false, errors: ['Java container Cmd[1] must be a valid -Xms<N>M token.'] };
  }
  if (!xmxMatch || xmxMatch[1] !== 'x') {
    return { valid: false, errors: ['Java container Cmd[2] must be a valid -Xmx<N>M token.'] };
  }
  const xmsMb = Number(xmsMatch[2]);
  const xmxMb = Number(xmxMatch[2]);
  if (xmsMb < 128 || xmxMb < MIN_JVM_HEAP_MB || xmsMb > xmxMb) {
    return { valid: false, errors: ['JVM heap bounds invalid (require 128M <= Xms <= Xmx and Xmx >= 256M).'] };
  }
  if (typeof memoryBytes === 'number' && Number.isFinite(memoryBytes) && memoryBytes > 0) {
    const containerMb = Math.floor(memoryBytes / (1024 * 1024));
    if (xmxMb > containerMb - 64) {
      return { valid: false, errors: [`JVM -Xmx${xmxMb}M exceeds safe container memory headroom (${containerMb}MB).`] };
    }
  }
  if (tokens[3] !== '-jar') {
    return { valid: false, errors: ['Java container Cmd[3] must be "-jar".'] };
  }
  if (tokens[4] !== DEFAULT_JAVA_SERVER_JAR) {
    return { valid: false, errors: [`Java container Cmd[4] must be "${DEFAULT_JAVA_SERVER_JAR}".`] };
  }
  if (tokens.length === 6 && tokens[5] !== '--nogui' && tokens[5] !== 'nogui') {
    return { valid: false, errors: ['Optional Java container Cmd[5] must be "--nogui" or "nogui".'] };
  }
  return { valid: true, errors: [], sanitized: [...tokens] };
}

/** Checks ZIP local file header magic bytes (PK\x03\x04) for downloaded JAR archives */
export function isValidJarMagicBytes(bytes: Uint8Array): boolean {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

/** Computes truthful effective state based on explicit status, maintenance flag, and heartbeat age */
export function computeEffectiveNodeStatus(params: {
  agentStatus: string;
  maintenanceMode?: boolean;
  lastHeartbeatAt?: Date | string | null;
  nowMs?: number;
}): HonestNodeState {
  if (params.maintenanceMode) return 'maintenance';
  const raw = params.agentStatus || 'not_configured';
  if (
    raw === 'not_configured' ||
    raw === 'pending_installation' ||
    raw === 'awaiting_registration' ||
    raw === 'connecting' ||
    raw === 'error'
  ) {
    return raw;
  }
  const now = params.nowMs ?? Date.now();
  if (!params.lastHeartbeatAt) {
    return raw === 'online' ? 'offline' : 'awaiting_registration';
  }
  const hbMs =
    params.lastHeartbeatAt instanceof Date
      ? params.lastHeartbeatAt.getTime()
      : new Date(params.lastHeartbeatAt).getTime();
  if (Number.isNaN(hbMs)) return 'offline';
  return now - hbMs <= NODE_HEARTBEAT_TIMEOUT_MS ? 'online' : 'offline';
}

export function formatNodeStatusLabel(state: HonestNodeState): string {
  switch (state) {
    case 'not_configured':
      return 'Not Configured';
    case 'pending_installation':
      return 'Pending Installation';
    case 'awaiting_registration':
      return 'Awaiting Registration';
    case 'connecting':
      return 'Connecting';
    case 'online':
      return 'Online';
    case 'offline':
      return 'Offline';
    case 'error':
      return 'Error';
    case 'maintenance':
      return 'Maintenance';
  }
}

/** Validates whether a registration credential record is still usable */
export function isRegistrationTokenValid(params: {
  revoked: boolean;
  usedAt: Date | string | null;
  expiresAt: Date | string | null;
  nowMs?: number;
}): { valid: boolean; reason?: string } {
  if (params.revoked) return { valid: false, reason: 'Token has been revoked.' };
  if (params.usedAt) return { valid: false, reason: 'Registration token was already used.' };
  if (params.expiresAt) {
    const exp =
      params.expiresAt instanceof Date
        ? params.expiresAt.getTime()
        : new Date(params.expiresAt).getTime();
    if (Number.isNaN(exp) || exp <= (params.nowMs ?? Date.now())) {
      return { valid: false, reason: 'Registration token has expired.' };
    }
  }
  return { valid: true };
}

/** Validates a Docker port allocation range and detects collisions */
export function validatePortAllocation(params: {
  ip: string;
  port: number;
  existing: { ip: string; port: number }[];
}): { valid: boolean; error?: string } {
  const ip = params.ip.trim();
  if (!IPV4_RE.test(ip)) {
    return { valid: false, error: 'Enter a valid IPv4 bind address (e.g. 0.0.0.0 or node public IP).' };
  }
  if (!Number.isInteger(params.port) || params.port < 1024 || params.port > 65535) {
    return { valid: false, error: 'Port must be between 1024 and 65535 (privileged ports blocked).' };
  }
  if (FORBIDDEN_DOCKER_HOST_PORTS.has(params.port)) {
    return { valid: false, error: `Port ${params.port} is reserved and cannot be allocated.` };
  }
  const conflict = params.existing.some(
    (e) => e.port === params.port && (e.ip === ip || e.ip === '0.0.0.0' || ip === '0.0.0.0')
  );
  if (conflict) {
    return { valid: false, error: `Port ${params.port} conflicts with an existing allocation on ${ip}.` };
  }
  return { valid: true };
}

function sanitizeEnvValue(raw: unknown): string {
  return String(raw ?? '').replace(/[\0\r\n]/g, '').slice(0, 128);
}

export interface ValidatedDockerContainerSpec {
  containerName: string;
  Image: string;
  User: '1000:1000';
  WorkingDir: '/data';
  Cmd?: string[];
  Env: string[];
  ExposedPorts: Record<string, Record<string, never>>;
  HostConfig: {
    Privileged: false;
    Memory: number;
    MemorySwap: number;
    NanoCpus: number;
    PidsLimit: number;
    SecurityOpt: ['no-new-privileges:true'];
    CapDrop: ['ALL'];
    CapAdd: [];
    OomKillDisable: false;
    ReadonlyRootfs: false;
    NetworkMode: 'tm-isolated-net';
    Binds: [string];
    Mounts: [];
    Devices: [];
    PortBindings: Record<string, Array<{ HostIp: string; HostPort: string }>>;
    RestartPolicy: { Name: 'on-failure'; MaximumRetryCount: number };
  };
  Labels: Record<string, string>;
}

/** Strict field-by-field validator & allowlist rebuilder for Docker container specs */
export function validateDockerContainerSpec(
  rawSpec: unknown,
  opts: {
    serverId: number;
    serversRoot?: string;
    allowedPorts?: number[];
  }
): { valid: boolean; errors: string[]; sanitized?: ValidatedDockerContainerSpec } {
  const errors: string[] = [];
  if (!Number.isInteger(opts.serverId) || opts.serverId <= 0) {
    return { valid: false, errors: ['Invalid serverId for container validation.'] };
  }
  if (!rawSpec || typeof rawSpec !== 'object' || Array.isArray(rawSpec)) {
    return { valid: false, errors: ['containerSpec must be an object.'] };
  }

  const spec = rawSpec as Record<string, unknown>;
  const expectedName = `tm-srv-${opts.serverId}`;
  const root = (opts.serversRoot || DEFAULT_SERVERS_ROOT).replace(/\/+$/, '');
  const expectedBind = `${root}/${expectedName}:/data:rw`;

  // Top-level fields
  if (spec['containerName'] !== expectedName) {
    errors.push(`containerName must equal "${expectedName}".`);
  }
  if (typeof spec['Image'] !== 'string' || !(APPROVED_DOCKER_IMAGES as readonly string[]).includes(spec['Image'])) {
    errors.push(`Image "${String(spec['Image'])}" is not on the approved image allowlist.`);
  }
  if (spec['User'] !== '1000:1000') {
    errors.push('User must be non-root "1000:1000".');
  }
  if (spec['WorkingDir'] !== '/data') {
    errors.push('WorkingDir must be "/data".');
  }
  if (spec['Privileged'] === true) {
    errors.push('Top-level Privileged mode is forbidden.');
  }

  // Env validation
  const sanitizedEnv: string[] = [];
  if (!Array.isArray(spec['Env'])) {
    errors.push('Env must be an array of KEY=VALUE strings.');
  } else {
    for (const entry of spec['Env']) {
      if (typeof entry !== 'string' || /[\0\r\n]/.test(entry)) {
        errors.push('Env entry contains invalid control characters.');
        continue;
      }
      const eq = entry.indexOf('=');
      if (eq <= 0) {
        errors.push(`Malformed Env entry "${entry}".`);
        continue;
      }
      const key = entry.slice(0, eq);
      const val = entry.slice(eq + 1);
      if (!ALLOWED_CONTAINER_ENV_KEYS.has(key)) {
        errors.push(`Env variable "${key}" is not allowed.`);
        continue;
      }
      if (val.length > 128) {
        errors.push(`Env variable "${key}" exceeds max length.`);
        continue;
      }
      sanitizedEnv.push(`${key}=${val}`);
    }
  }

  // HostConfig validation
  const hcRaw = spec['HostConfig'];
  if (!hcRaw || typeof hcRaw !== 'object' || Array.isArray(hcRaw)) {
    errors.push('HostConfig must be an object.');
    return { valid: false, errors };
  }
  const hc = hcRaw as Record<string, unknown>;

  if (hc['Privileged'] === true) {
    errors.push('Privileged container mode is forbidden.');
  }
  if (hc['OomKillDisable'] === true) {
    errors.push('OomKillDisable must be false.');
  }
  if (hc['ReadonlyRootfs'] !== undefined && typeof hc['ReadonlyRootfs'] !== 'boolean') {
    errors.push('ReadonlyRootfs must be a boolean.');
  }

  for (const key of FORBIDDEN_HOST_CONFIG_KEYS) {
    const val = hc[key];
    if (val === undefined || val === null || val === '') continue;
    if (Array.isArray(val) && val.length === 0) continue;
    errors.push(`HostConfig.${key} is forbidden.`);
  }

  if (hc['ShmSize'] !== undefined && (typeof hc['ShmSize'] !== 'number' || hc['ShmSize'] < 0 || hc['ShmSize'] > 64 * 1024 * 1024)) {
    errors.push('HostConfig.ShmSize exceeds safe limit (64MB).');
  }

  if (hc['NetworkMode'] !== ISOLATED_DOCKER_NETWORK) {
    errors.push(`HostConfig.NetworkMode must be "${ISOLATED_DOCKER_NETWORK}".`);
  }

  if (!Array.isArray(hc['SecurityOpt']) || hc['SecurityOpt'].length !== 1 || hc['SecurityOpt'][0] !== 'no-new-privileges:true') {
    errors.push('HostConfig.SecurityOpt must be ["no-new-privileges:true"].');
  }

  if (!Array.isArray(hc['CapDrop']) || hc['CapDrop'].length !== 1 || hc['CapDrop'][0] !== 'ALL') {
    errors.push('HostConfig.CapDrop must be ["ALL"].');
  }

  if (hc['CapAdd'] !== undefined && (!Array.isArray(hc['CapAdd']) || hc['CapAdd'].length > 0)) {
    errors.push('HostConfig.CapAdd is forbidden (must be empty).');
  }

  // Strict single server-volume bind mount check
  if (!Array.isArray(hc['Binds']) || hc['Binds'].length !== 1 || hc['Binds'][0] !== expectedBind) {
    errors.push(`HostConfig.Binds must contain only "${expectedBind}".`);
  }

  // Numeric resource limits
  const minMemBytes = MIN_CONTAINER_MEMORY_MB * 1024 * 1024;
  const maxMemBytes = MAX_CONTAINER_MEMORY_MB * 1024 * 1024;
  const memory = hc['Memory'];
  const memorySwap = hc['MemorySwap'];
  if (typeof memory !== 'number' || !Number.isInteger(memory) || memory < minMemBytes || memory > maxMemBytes) {
    errors.push(`HostConfig.Memory must be between ${MIN_CONTAINER_MEMORY_MB}MB and ${MAX_CONTAINER_MEMORY_MB}MB.`);
  }
  if (typeof memorySwap !== 'number' || memorySwap !== memory) {
    errors.push('HostConfig.MemorySwap must equal HostConfig.Memory.');
  }

  const nanoCpus = hc['NanoCpus'];
  const minNanoCpus = MIN_CONTAINER_CPU_PERCENT * 10_000_000;
  const maxNanoCpus = MAX_CONTAINER_CPU_PERCENT * 10_000_000;
  if (typeof nanoCpus !== 'number' || !Number.isInteger(nanoCpus) || nanoCpus < minNanoCpus || nanoCpus > maxNanoCpus) {
    errors.push(`HostConfig.NanoCpus must represent ${MIN_CONTAINER_CPU_PERCENT}%-${MAX_CONTAINER_CPU_PERCENT}% CPU.`);
  }

  const pidsLimit = hc['PidsLimit'];
  if (typeof pidsLimit !== 'number' || !Number.isInteger(pidsLimit) || pidsLimit < MIN_PIDS_LIMIT || pidsLimit > MAX_PIDS_LIMIT) {
    errors.push(`HostConfig.PidsLimit must be between ${MIN_PIDS_LIMIT} and ${MAX_PIDS_LIMIT}.`);
  }

  // Port bindings & ExposedPorts validation
  const sanitizedPortBindings: Record<string, Array<{ HostIp: string; HostPort: string }>> = {};
  const sanitizedExposedPorts: Record<string, Record<string, never>> = {};
  const pbRaw = hc['PortBindings'];
  const epRaw = spec['ExposedPorts'];
  if (!pbRaw || typeof pbRaw !== 'object' || Array.isArray(pbRaw)) {
    errors.push('HostConfig.PortBindings must be an object.');
  } else if (!epRaw || typeof epRaw !== 'object' || Array.isArray(epRaw)) {
    errors.push('ExposedPorts must be an object.');
  } else {
    const pbEntries = Object.entries(pbRaw as Record<string, unknown>);
    const epKeys = Object.keys(epRaw as Record<string, unknown>);
    if (pbEntries.length < 1 || pbEntries.length > MAX_PORT_BINDINGS) {
      errors.push(`PortBindings must contain between 1 and ${MAX_PORT_BINDINGS} port(s).`);
    }
    const allowedPortSet = opts.allowedPorts ? new Set(opts.allowedPorts) : null;
    for (const [portKey, bindingList] of pbEntries) {
      const m = PORT_KEY_RE.exec(portKey);
      if (!m) {
        errors.push(`Invalid port key "${portKey}".`);
        continue;
      }
      const portNum = Number(m[1]);
      if (portNum < 1024 || portNum > 65535 || FORBIDDEN_DOCKER_HOST_PORTS.has(portNum)) {
        errors.push(`Port ${portNum} is outside allowed range or reserved.`);
        continue;
      }
      if (allowedPortSet && !allowedPortSet.has(portNum)) {
        errors.push(`Port ${portNum} is not in this server's approved allocations.`);
        continue;
      }
      if (!epKeys.includes(portKey)) {
        errors.push(`Port ${portKey} missing from ExposedPorts.`);
        continue;
      }
      if (!Array.isArray(bindingList) || bindingList.length !== 1) {
        errors.push(`PortBindings["${portKey}"] must contain exactly 1 binding.`);
        continue;
      }
      const b = bindingList[0] as Record<string, unknown>;
      const hostIp = typeof b?.['HostIp'] === 'string' ? b['HostIp'] : '';
      const hostPort = typeof b?.['HostPort'] === 'string' ? b['HostPort'] : '';
      if (!IPV4_RE.test(hostIp)) {
        errors.push(`Invalid HostIp "${hostIp}" for ${portKey}.`);
        continue;
      }
      if (hostPort !== String(portNum)) {
        errors.push(`HostPort "${hostPort}" must match container port ${portNum}.`);
        continue;
      }
      sanitizedPortBindings[portKey] = [{ HostIp: hostIp, HostPort: hostPort }];
      sanitizedExposedPorts[portKey] = {};
    }
    for (const epKey of epKeys) {
      if (!(epKey in sanitizedPortBindings)) {
        errors.push(`ExposedPorts contains unbound or invalid port "${epKey}".`);
      }
    }
  }

  // RestartPolicy validation
  const rp = hc['RestartPolicy'] as Record<string, unknown> | undefined;
  const maxRetries =
    rp && rp['Name'] === 'on-failure' && typeof rp['MaximumRetryCount'] === 'number' && Number.isInteger(rp['MaximumRetryCount']) && rp['MaximumRetryCount'] >= 0 && rp['MaximumRetryCount'] <= 5
      ? rp['MaximumRetryCount']
      : -1;
  if (maxRetries === -1) {
    errors.push('HostConfig.RestartPolicy must be { Name: "on-failure", MaximumRetryCount: 0..5 }.');
  }

  // Labels validation
  const labels = spec['Labels'] as Record<string, unknown> | undefined;
  if (
    !labels ||
    typeof labels !== 'object' ||
    labels['tm.hosting.managed'] !== 'true' ||
    labels['tm.hosting.server_id'] !== String(opts.serverId)
  ) {
    errors.push(`Labels must include tm.hosting.managed="true" and tm.hosting.server_id="${opts.serverId}".`);
  }

  // Validate Cmd: required for Java images so containers never exit 0 with Cmd=null
  const isJavaImage = typeof spec['Image'] === 'string' && spec['Image'].startsWith('eclipse-temurin:');
  let sanitizedCmd: string[] | undefined;
  if (isJavaImage) {
    const cmdCheck = validateJavaStartupCmd(spec['Cmd'], typeof memory === 'number' ? memory : undefined);
    if (!cmdCheck.valid) {
      errors.push(...cmdCheck.errors);
    } else {
      sanitizedCmd = cmdCheck.sanitized;
    }
  } else if (spec['Cmd'] !== undefined && spec['Cmd'] !== null) {
    errors.push('Custom Cmd is not permitted for Bedrock containers.');
  }

  if (errors.length > 0) {
    return { valid: false, errors };
  }

  return {
    valid: true,
    errors: [],
    sanitized: {
      containerName: expectedName,
      Image: spec['Image'] as string,
      User: '1000:1000',
      WorkingDir: '/data',
      ...(sanitizedCmd ? { Cmd: sanitizedCmd } : {}),
      Env: sanitizedEnv,
      ExposedPorts: sanitizedExposedPorts,
      HostConfig: {
        Privileged: false,
        Memory: memory as number,
        MemorySwap: memory as number,
        NanoCpus: nanoCpus as number,
        PidsLimit: pidsLimit as number,
        SecurityOpt: ['no-new-privileges:true'],
        CapDrop: ['ALL'],
        CapAdd: [],
        OomKillDisable: false,
        ReadonlyRootfs: false,
        NetworkMode: 'tm-isolated-net',
        Binds: [expectedBind],
        Mounts: [],
        Devices: [],
        PortBindings: sanitizedPortBindings,
        RestartPolicy: { Name: 'on-failure', MaximumRetryCount: maxRetries },
      },
      Labels: {
        'tm.hosting.managed': 'true',
        'tm.hosting.server_id': String(opts.serverId),
      },
    },
  };
}

/** Builds a hardened, isolated Docker container specification for Minecraft servers */
export function buildDockerContainerSpec(params: {
  serverId: number;
  edition: 'java' | 'bedrock';
  software: string;
  minecraftVersion: string;
  memoryMb: number;
  cpuQuotaPercent: number;
  pidsLimit?: number;
  port: number;
  javaMajor?: number;
}): ValidatedDockerContainerSpec {
  if (!Number.isInteger(params.serverId) || params.serverId <= 0) {
    throw new Error('Invalid serverId for Docker container spec.');
  }
  if (!Number.isInteger(params.port) || params.port < 1024 || params.port > 65535 || FORBIDDEN_DOCKER_HOST_PORTS.has(params.port)) {
    throw new Error(`Invalid server port ${params.port}. Must be 1024-65535 and not reserved.`);
  }

  const containerName = `tm-srv-${params.serverId}`;
  const isBedrock = params.edition === 'bedrock';
  const safeJavaMajor = [8, 11, 17, 21, 25].includes(params.javaMajor ?? 21) ? (params.javaMajor ?? 21) : 21;
  const image = isBedrock
    ? 'itzg/minecraft-bedrock-server:latest'
    : `eclipse-temurin:${safeJavaMajor}-jre`;

  const clampedMemMb = Math.min(MAX_CONTAINER_MEMORY_MB, Math.max(MIN_CONTAINER_MEMORY_MB, Math.round(params.memoryMb)));
  const clampedCpuPct = Math.min(MAX_CONTAINER_CPU_PERCENT, Math.max(MIN_CONTAINER_CPU_PERCENT, Math.round(params.cpuQuotaPercent)));
  const clampedPids = Math.min(MAX_PIDS_LIMIT, Math.max(MIN_PIDS_LIMIT, Math.round(params.pidsLimit ?? 512)));

  const memoryBytes = clampedMemMb * 1024 * 1024;
  const nanoCpus = clampedCpuPct * 10_000_000; // 100% = 1e9 nanoCpus (1 vCPU)
  const proto = isBedrock ? 'udp' : 'tcp';
  const portKey = `${params.port}/${proto}`;

  return {
    containerName,
    Image: image,
    User: '1000:1000', // Non-root isolated container user
    WorkingDir: '/data',
    ...(isBedrock ? {} : { Cmd: buildJavaStartupCmd({ memoryMb: clampedMemMb }) }),
    Env: [
      `TM_SERVER_ID=${params.serverId}`,
      `TM_EDITION=${params.edition}`,
      `TM_SOFTWARE=${sanitizeEnvValue(params.software)}`,
      `TM_MC_VERSION=${sanitizeEnvValue(params.minecraftVersion)}`,
      `SERVER_PORT=${params.port}`,
      `SERVER_MEMORY=${clampedMemMb}`,
    ],
    ExposedPorts: { [portKey]: {} },
    HostConfig: {
      Privileged: false,
      Memory: memoryBytes,
      MemorySwap: memoryBytes, // Prevent runaway swap thrashing
      NanoCpus: nanoCpus,
      PidsLimit: clampedPids,
      SecurityOpt: ['no-new-privileges:true'],
      CapDrop: ['ALL'],
      CapAdd: [],
      OomKillDisable: false,
      ReadonlyRootfs: false,
      NetworkMode: 'tm-isolated-net',
      Binds: [`${DEFAULT_SERVERS_ROOT}/${containerName}:/data:rw`], // Strictly scoped server volume only
      Mounts: [],
      Devices: [],
      PortBindings: {
        [portKey]: [{ HostIp: '0.0.0.0', HostPort: String(params.port) }],
      },
      RestartPolicy: { Name: 'on-failure', MaximumRetryCount: 3 },
    },
    Labels: {
      'tm.hosting.managed': 'true',
      'tm.hosting.server_id': String(params.serverId),
    },
  };
}

/** Validates that a control plane command is on the strict allowlist */
export function isAllowedOperationType(value: string): value is NodeOperationType {
  return (ALLOWED_NODE_OPERATIONS as readonly string[]).includes(value);
}

/** Generates safe, copyable Ubuntu 22.04 / 24.04 commands for the 8-step VPS Setup Wizard */
export interface VpsWizardStepDef {
  step: number;
  title: string;
  summary: string;
  androidTip: string;
  commands: string[];
  verificationHint: string;
  isInstructionOnly: boolean;
}

export function generateVpsSetupSteps(params: {
  controlPlaneUrl: string;
  nodeName: string;
  fqdn: string;
  registrationToken?: string;
}): VpsWizardStepDef[] {
  const urlCheck = validateControlPlaneUrl(params.controlPlaneUrl);
  const safeUrl = (urlCheck.valid && urlCheck.normalized)
    ? urlCheck.normalized
    : 'https://your-tm-hosting-domain';
  const tokenPlaceholder = params.registrationToken || '<PASTE_ONE_TIME_TOKEN_FROM_CONTROL_PLANE>';
  const safeName = params.nodeName.replace(/[^a-zA-Z0-9._-]/g, '') || 'node-01';
  const safeFqdn = params.fqdn.replace(/[^a-zA-Z0-9.-]/g, '') || 'node1.example.com';

  return [
    {
      step: 1,
      title: 'VPS Information',
      summary: `Confirm your VPS IPv4/hostname (${safeFqdn}), location, and resource capacity before connecting.`,
      androidTip: 'Keep your VPS provider SSH details handy (Termius or JuiceSSH work well on Android).',
      commands: [`hostname -f && curl -4s https://api.ipify.org && echo ""`],
      verificationHint: 'Instruction only — save node metadata in the form above first.',
      isInstructionOnly: true,
    },
    {
      step: 2,
      title: 'Operating System Verification',
      summary: 'Confirm the VPS runs Ubuntu 22.04 LTS or Ubuntu 24.04 LTS with sufficient RAM and disk.',
      androidTip: 'Tap Copy and paste into your Android SSH terminal.',
      commands: [`cat /etc/os-release && uname -m && free -h && df -h /`],
      verificationHint: 'Instruction only — verify VERSION_ID is "22.04" or "24.04" and arch is x86_64/arm64.',
      isInstructionOnly: true,
    },
    {
      step: 3,
      title: 'Docker Installation & Verification',
      summary: 'Install Docker Engine non-destructively (never removes existing containers or volumes).',
      androidTip: 'If Docker is already installed, run only the verification line.',
      commands: [
        `command -v docker || curl -fsSL https://get.docker.com | sudo sh`,
        `sudo systemctl enable --now docker && sudo docker version`,
      ],
      verificationHint: 'Confirm both Docker Client and Server versions print cleanly.',
      isInstructionOnly: true,
    },
    {
      step: 4,
      title: 'TM Node Agent Installation',
      summary: 'Download TM Node Agent over HTTPS, verify its SHA-256 checksum against the release manifest, and install the sandboxed systemd service.',
      androidTip: 'Creates /var/lib/tm-hosting/servers and fails safely if download or checksum verification fails.',
      commands: [
        `curl -fsSL --proto '=https' --tlsv1.2 "${safeUrl}/api/infra/installer.sh" -o /tmp/tm-agent-install.sh`,
        `sudo TM_CONTROL_PLANE_URL="${safeUrl}" bash /tmp/tm-agent-install.sh`,
      ],
      verificationHint: 'Confirms Node.js >=20, verifies SHA-256 of agent.mjs, creates isolated network tm-isolated-net, and installs tm-node-agent.service.',
      isInstructionOnly: true,
    },
    {
      step: 5,
      title: 'Secure Node Registration',
      summary: 'Exchange a short-lived one-time token (15 min) for a node-scoped Bearer credential stored with 0600 permissions.',
      androidTip: 'Using TM_REGISTRATION_TOKEN avoids putting the one-time token in process lists.',
      commands: [
        `read -rsp "One-time token: " TM_REGISTRATION_TOKEN && echo && sudo TM_REGISTRATION_TOKEN="$TM_REGISTRATION_TOKEN" node /opt/tm-node-agent/agent.mjs --register --panel="${safeUrl}" --name="${safeName}" && unset TM_REGISTRATION_TOKEN`,
        `# Direct fallback: sudo node /opt/tm-node-agent/agent.mjs --register --panel="${safeUrl}" --token="${tokenPlaceholder}" --name="${safeName}"`,
      ],
      verificationHint: 'Verified automatically when the backend atomically consumes the registration token and node state moves to Connecting.',
      isInstructionOnly: false,
    },
    {
      step: 6,
      title: 'Network & TLS Verification',
      summary: 'Verify outbound HTTPS TLS connectivity from the VPS to the TM HOSTING Control Plane. No inbound agent ports are required.',
      androidTip: 'Never open port 2375/2376 (Docker API) to the public internet.',
      commands: [
        `curl -fsSI --proto '=https' --tlsv1.2 "${safeUrl}/api/health" | head -n 5`,
        `sudo ufw status || true`,
      ],
      verificationHint: 'Ensure outbound 443 HTTPS works and only SSH (22) + assigned game ports (e.g. 25565) are exposed.',
      isInstructionOnly: true,
    },
    {
      step: 7,
      title: 'Docker Connectivity Verification',
      summary: 'Start TM Node Agent and queue a real Docker check from the Control Plane.',
      androidTip: 'Tap "Queue Docker Health Check" below after starting the service.',
      commands: [
        `sudo systemctl restart tm-node-agent && sudo systemctl status tm-node-agent --no-pager`,
      ],
      verificationHint: 'Verified automatically once the agent reports dockerVersion and dockerHealthy: true.',
      isInstructionOnly: false,
    },
    {
      step: 8,
      title: 'Final Node Health Check',
      summary: 'Confirm live CPU, RAM, disk, network, and container counts are streaming into Infrastructure Monitoring.',
      androidTip: 'Once status reads "Online", you can create Minecraft servers on this node.',
      commands: [`sudo journalctl -u tm-node-agent -n 30 --no-pager`],
      verificationHint: 'Verified automatically when the latest heartbeat timestamp is within 90 seconds.',
      isInstructionOnly: false,
    },
  ];
}
