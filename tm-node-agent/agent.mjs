#!/usr/bin/env node
/**
 * TM Node Agent v1.1.6 (Hardened)
 * Lightweight independent Linux agent for Ubuntu 22.04 / 24.04.
 *
 * Security invariants:
 * - Zero external dependencies (Node >=20 built-ins only).
 * - Communicates with Docker strictly via a validated local Unix socket path.
 *   Never exposes the Docker TCP API or mounts docker.sock inside game containers.
 * - Requires authenticated outbound HTTPS polling & heartbeats (no inbound agent ports).
 * - Strictly validates every Docker container configuration field on server.create/repair
 *   (including explicit non-shell Java Cmd arrays) and allows ONLY
 *   /var/lib/tm-hosting/servers/tm-srv-{serverId}:/data:rw bind mounts.
 * - Downloads server JARs strictly from official HTTPS APIs (PaperMC Fill v3, Purpur v2,
 *   Mojang Launcher Meta, Fabric Meta v2) with checksum + ZIP magic byte verification.
 *   Never silently accepts Minecraft EULA.
 * - Confines all files.* and backup.* operations strictly to /var/lib/tm-hosting/servers/tm-srv-{serverId}
 *   with lstat/realpath symlink rejection, zip-slip protection, and compression-bomb limits.
 * - Rejects privileged mode, host namespaces, dangerous devices, capabilities, and symlinks.
 * - Verifies container ownership labels before lifecycle actions (start/stop/restart/kill/delete/repair).
 * - Enforces request timeouts, exponential retry/backoff, and overlap guards.
 * - Stores node credential token with mode 0600 in /etc/tm-node-agent/config.json.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

export const AGENT_VERSION = '1.1.6';
export const AUTH_EXIT_CODE = 78; // EX_CONFIG — matches systemd RestartPreventExitStatus=78
export const SERVER_UID = 1000;
export const SERVER_GID = 1000;
export const VOLUME_OWNER_UID = 0;
export const VOLUME_DIR_MODE = 0o770;
export const MUTABLE_FILE_MODE = 0o660;
export const JAR_FILE_MODE = 0o640;
export const BACKUP_DIR_MODE = 0o700;
export const BACKUP_FILE_MODE = 0o600;
const CONFIG_PATH = process.env.TM_AGENT_CONFIG || '/etc/tm-node-agent/config.json';
const DOCKER_SOCKET = process.env.TM_DOCKER_SOCKET || '/var/run/docker.sock';
const SERVERS_ROOT = process.env.TM_SERVERS_ROOT || '/var/lib/tm-hosting/servers';
const ALLOW_INSECURE_LOCAL = process.env.TM_ALLOW_INSECURE_LOCAL === '1';
const HEARTBEAT_INTERVAL_MS = 15_000;
const POLL_INTERVAL_MS = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
const MAX_BACKOFF_MS = 60_000;
const MAX_JAR_DOWNLOAD_BYTES = 256 * 1024 * 1024;
const MAX_FILE_READ_TEXT_BYTES = 1_500_000;
const MAX_FILE_READ_BINARY_BYTES = 1_400_000;
const MAX_FILE_WRITE_BYTES = 10 * 1024 * 1024;
function parseBoundedByteLimit(raw, fallback, minBytes, maxBytes) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(maxBytes, Math.max(minBytes, Math.floor(n)));
}
const MAX_BACKUP_BYTES = parseBoundedByteLimit(
  process.env.TM_MAX_BACKUP_BYTES,
  512 * 1024 * 1024,
  16 * 1024 * 1024,
  2 * 1024 * 1024 * 1024
);
const MAX_ZIP_ENTRIES = 10_000;
const MAX_ZIP_UNCOMPRESSED_BYTES = parseBoundedByteLimit(
  process.env.TM_MAX_UNCOMPRESSED_BYTES,
  2 * 1024 * 1024 * 1024,
  32 * 1024 * 1024,
  4 * 1024 * 1024 * 1024
);
const MAX_ZIP_RATIO = 100;
const PAPER_API_HOST = 'fill.papermc.io';
const PAPER_ALLOWED_DOWNLOAD_HOSTS = new Set(['fill-data.papermc.io', 'fill.papermc.io']);
const PURPUR_API_HOST = 'api.purpurmc.org';
const MOJANG_MANIFEST_URL = 'https://launchermeta.mojang.com/mc/game/version_manifest_v2.json';
const MOJANG_ALLOWED_DOWNLOAD_HOSTS = new Set([
  'launchermeta.mojang.com',
  'piston-meta.mojang.com',
  'piston-data.mojang.com',
  'launcher.mojang.com',
]);
const FABRIC_API_HOST = 'meta.fabricmc.net';
const USER_AGENT = `tm-node-agent/${AGENT_VERSION} (+https://tmhosting.local)`;
const PAPER_USER_AGENT = USER_AGENT;

const EDITABLE_EXT_RE = /\.(txt|properties|yml|yaml|json|toml|cfg|conf|ini|mcmeta|log|sh|bat|md|csv|xml|lang)$/i;
const SAFE_BUILD_RE = /^[a-zA-Z0-9._-]{1,40}$/;
const BACKUP_DIR_NAME = '.tm-backups';

export const ALLOWED_OPERATIONS = new Set([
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
]);

export const ALLOWED_RESULT_DATA_KEYS_BY_OP = {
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

export function sanitizeResultDataForOp(operationType, rawData) {
  if (rawData === undefined || rawData === null) return undefined;
  const allowed = ALLOWED_RESULT_DATA_KEYS_BY_OP[operationType];
  if (!allowed || typeof rawData !== 'object' || Array.isArray(rawData)) return undefined;
  const allowedSet = new Set(allowed);
  const out = {};
  for (const [k, v] of Object.entries(rawData)) {
    if (allowedSet.has(k) && v !== undefined) {
      out[k] = v;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

export const APPROVED_DOCKER_IMAGES = new Set([
  'eclipse-temurin:8-jre',
  'eclipse-temurin:11-jre',
  'eclipse-temurin:17-jre',
  'eclipse-temurin:21-jre',
  'eclipse-temurin:25-jre',
  'itzg/minecraft-bedrock-server:latest',
]);

export const ISOLATED_DOCKER_NETWORK = 'tm-isolated-net';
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
];

const REGISTRATION_TOKEN_RE = /^tmreg_[a-f0-9]{48}$/;
const AGENT_TOKEN_RE = /^tmnode_[a-f0-9]{64}$/;
const CONTAINER_HEX_ID_RE = /^[a-f0-9]{12,64}$/;
const PORT_KEY_RE = /^(\d{1,5})\/(tcp|udp)$/;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

const MIN_MEMORY_BYTES = 512 * 1024 * 1024;
const MAX_MEMORY_BYTES = 262_144 * 1024 * 1024;
const MIN_NANO_CPUS = 50 * 10_000_000;
const MAX_NANO_CPUS = 3200 * 10_000_000;
const MIN_PIDS_LIMIT = 64;
const MAX_PIDS_LIMIT = 8192;
const MAX_PORT_BINDINGS = 5;

function parseArgs(argv) {
  const args = {};
  for (const part of argv) {
    if (part.startsWith('--')) {
      const idx = part.indexOf('=');
      if (idx === -1) {
        args[part.slice(2)] = true;
      } else {
        args[part.slice(2, idx)] = part.slice(idx + 1);
      }
    }
  }
  return args;
}

/** Rejects non-HTTPS control plane URLs (loopback http allowed only with explicit opt-in) */
export function validateControlPlaneUrl(rawUrl, options = {}) {
  const allowLocal = options.allowInsecureLocal ?? ALLOW_INSECURE_LOCAL;
  const trimmed = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) throw new Error('Control plane URL is required.');
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid control plane URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Control plane URL must not contain embedded credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Control plane URL must not contain query strings or fragments.');
  }
  const isLoopback =
    parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost' || parsed.hostname === '[::1]';
  if (parsed.protocol === 'https:') {
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  if (parsed.protocol === 'http:' && allowLocal && isLoopback) {
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  }
  throw new Error('Control plane URL must use HTTPS (plain HTTP is rejected).');
}

/** Rejects TCP/HTTP Docker endpoints; only local Unix socket paths are permitted */
export function validateDockerSocketPath(socketPath = DOCKER_SOCKET) {
  const s = String(socketPath || '').trim();
  if (!s || !s.startsWith('/')) {
    throw new Error('Docker endpoint must be an absolute local Unix socket path.');
  }
  if (/^(tcp|http|https|unix):/i.test(s)) {
    throw new Error('Docker TCP/HTTP endpoints are forbidden; use local Unix socket /var/run/docker.sock.');
  }
  if (s.includes('\0') || s.split('/').includes('..')) {
    throw new Error('Invalid characters or traversal in Docker socket path.');
  }
  return s;
}

function readOsPrettyName() {
  try {
    const raw = fs.readFileSync('/etc/os-release', 'utf8');
    const match = raw.match(/^PRETTY_NAME="?([^"\n]+)"?/m);
    if (match) return match[1];
  } catch {
    // Non-Linux fallback
  }
  return `${os.platform()} ${os.release()}`;
}

function readMemoryMb() {
  try {
    const raw = fs.readFileSync('/proc/meminfo', 'utf8');
    const totalKb = Number((raw.match(/^MemTotal:\s+(\d+)/m) || [])[1] || 0);
    const availKb = Number((raw.match(/^MemAvailable:\s+(\d+)/m) || [])[1] || 0);
    if (totalKb > 0) {
      return {
        totalMb: Math.round(totalKb / 1024),
        usedMb: Math.round(Math.max(0, totalKb - availKb) / 1024),
      };
    }
  } catch {
    // Fallback to Node os module
  }
  const totalMb = Math.round(os.totalmem() / (1024 * 1024));
  const usedMb = Math.round((os.totalmem() - os.freemem()) / (1024 * 1024));
  return { totalMb, usedMb };
}

function readDiskMb(targetPath) {
  try {
    const st = fs.statfsSync(fs.existsSync(targetPath) ? targetPath : '/');
    const totalBytes = Number(st.blocks) * Number(st.bsize);
    const freeBytes = Number(st.bfree) * Number(st.bsize);
    return {
      totalMb: Math.round(totalBytes / (1024 * 1024)),
      usedMb: Math.round(Math.max(0, totalBytes - freeBytes) / (1024 * 1024)),
    };
  } catch {
    return { totalMb: 0, usedMb: 0 };
  }
}

function readNetworkBytes() {
  try {
    const raw = fs.readFileSync('/proc/net/dev', 'utf8');
    let rx = 0;
    let tx = 0;
    for (const line of raw.split('\n').slice(2)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('lo:')) continue;
      const parts = trimmed.split(/[:\s]+/).filter(Boolean);
      if (parts.length >= 10) {
        rx += Number(parts[1]) || 0;
        tx += Number(parts[9]) || 0;
      }
    }
    return { rx, tx };
  } catch {
    return { rx: 0, tx: 0 };
  }
}

function readCpuPercentApprox() {
  const cpus = Math.max(1, os.cpus().length);
  const load1m = os.loadavg()[0] || 0;
  return Math.min(100, Math.max(0, Math.round((load1m / cpus) * 100)));
}

/** Strict Unix-socket Docker Engine API request helper (never uses TCP) */
function dockerRequest(method, apiPath, body, opts = {}) {
  const socketPath = validateDockerSocketPath(DOCKER_SOCKET);
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = http.request(
      {
        socketPath,
        method,
        path: apiPath,
        timeout: opts.timeoutMs || 12_000,
        headers: payload
          ? {
              'Content-Type': 'application/json',
              'Content-Length': Buffer.byteLength(payload),
            }
          : undefined,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        const maxBytes = 4 * 1024 * 1024;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            req.destroy(new Error('Docker API response exceeded safety limit'));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          if (!opts.rawBuffer) {
            try {
              json = text ? JSON.parse(text) : null;
            } catch {
              // Non-JSON response is fine for start/stop/delete/logs
            }
          }
          resolve({ status: res.statusCode || 0, text, json, ...(opts.rawBuffer ? { buffer: buf } : {}) });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('Docker Unix socket request timed out'));
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

/** Strict path-confinement helper preventing traversal and symlink escapes (including rootDir itself) */
export function resolveSafeServerPath(serverId, relativePath = '', options = {}) {
  const rawRoot = String(options.serversRoot || SERVERS_ROOT);
  if (rawRoot.includes('\0')) {
    throw new Error('Null byte rejected in servers root path');
  }
  const rootDir = path.resolve(rawRoot);
  const safeId = Number(serverId);
  if (!Number.isInteger(safeId) || safeId <= 0) {
    throw new Error('Invalid server ID');
  }
  const baseDir = path.resolve(rootDir, `tm-srv-${safeId}`);
  if (baseDir !== path.join(rootDir, `tm-srv-${safeId}`)) {
    throw new Error('Unexpected server directory resolution');
  }
  const cleaned = String(relativePath || '').replace(/^\/+/, '');
  if (cleaned.includes('\0')) {
    throw new Error('Null byte rejected in file path');
  }
  const target = path.resolve(baseDir, cleaned);
  if (target !== baseDir && !target.startsWith(baseDir + path.sep)) {
    throw new Error('Path traversal outside server data volume is forbidden');
  }

  // Validate rootDir itself is NOT a symlink (and is a real directory if it exists)
  const rootExists = fs.existsSync(rootDir) || (() => {
    try {
      fs.lstatSync(rootDir);
      return true;
    } catch {
      return false;
    }
  })();
  if (rootExists) {
    const rootLstat = fs.lstatSync(rootDir);
    if (rootLstat.isSymbolicLink()) {
      throw new Error(`Symbolic link rejected at servers root "${rootDir}"`);
    }
    if (!rootLstat.isDirectory()) {
      throw new Error(`Servers root "${rootDir}" is not a directory`);
    }
  }

  // Reject symlinks anywhere along the server directory or target subpath (including dangling symlinks)
  const relFromRoot = path.relative(rootDir, target);
  if (relFromRoot.startsWith('..') || path.isAbsolute(relFromRoot)) {
    throw new Error('Path escapes servers root directory');
  }
  const parts = relFromRoot ? relFromRoot.split(path.sep) : [];
  let cursor = rootDir;
  for (const part of parts) {
    cursor = path.join(cursor, part);
    let lstat = null;
    try {
      lstat = fs.lstatSync(cursor);
    } catch (err) {
      if (err?.code === 'ENOENT') continue;
      throw err;
    }
    if (lstat.isSymbolicLink()) {
      throw new Error(`Symbolic link rejected at "${part}"`);
    }
  }

  if (rootExists) {
    const realRoot = fs.realpathSync(rootDir);
    if (realRoot !== rootDir) {
      // Catches parent-directory symlinks inside the configured root path
      throw new Error(`Servers root "${rootDir}" resolves unexpectedly through a link to "${realRoot}"`);
    }
    let baseExists = false;
    try {
      fs.lstatSync(baseDir);
      baseExists = true;
    } catch {
      baseExists = false;
    }
    if (baseExists) {
      const realBase = fs.realpathSync(baseDir);
      if (realBase !== path.join(realRoot, `tm-srv-${safeId}`)) {
        throw new Error('Server base directory escapes root via link');
      }
      let targetExists = false;
      try {
        fs.lstatSync(target);
        targetExists = true;
      } catch {
        targetExists = false;
      }
      if (targetExists) {
        const realTarget = fs.realpathSync(target);
        if (realTarget !== realBase && !realTarget.startsWith(realBase + path.sep)) {
          throw new Error('Target file escapes server volume via link');
        }
      }
    }
  }

  return { baseDir, target };
}

/**
 * Prepares a server volume directory using the least-privilege shared-group model
 * (root:1000 / 0:1000 mode 0770) WITHOUT requiring CAP_FOWNER or CAP_DAC_OVERRIDE.
 *
 * Linux capability rules respected:
 * - Agent runs as euid=0 with ONLY CAP_CHOWN (0x1) and SupplementaryGroups=1000.
 * - Container runs as 1000:1000, matching group 1000 on 0:1000 0770 -> full rwx.
 * - 'other' permission bits remain --- (zero world access, no chmod 777, no setgid).
 * - Never calls chmodSync or chownSync when existing directory is already 0:1000 0770.
 * - On pre-existing dirs, rejects insecure modes (setuid/setgid, world-writable,
 *   missing owner rwx, or any 'other' bits) BEFORE changing ownership.
 * - On root-owned dirs (e.g., new dirs from UMask=0077), runs chmodSync(0o770) BEFORE
 *   chownSync(0, 1000) so no CAP_FOWNER is required.
 * - On non-root dirs (e.g., boxd:boxd 0750), runs chownSync(0, 1000) FIRST (uses
 *   CAP_CHOWN only), THEN chmodSync(0o770) (now euid === st.uid, zero CAP_FOWNER).
 * - Never recursively chowns/chmods existing data. Cleans up ONLY newly created dirs.
 */
export function prepareServerVolume(baseDir, options = {}) {
  const fsOps = options.fsOps || fs;
  const uid = options.uid ?? VOLUME_OWNER_UID;
  const gid = options.gid ?? SERVER_GID;
  const skipOwnership = Boolean(options.skipOwnership);
  const processUid =
    options.processUid !== undefined
      ? options.processUid
      : typeof process.geteuid === 'function'
      ? process.geteuid()
      : 0;
  const rootDir = path.resolve(options.serversRoot || SERVERS_ROOT);

  // Guard cleanup path stays strictly inside rootDir
  if (!baseDir.startsWith(rootDir + path.sep)) {
    throw new Error('Refusing to prepare directory outside servers root.');
  }

  let existed = false;
  let currentStat = null;
  try {
    const st = fsOps.lstatSync(baseDir);
    existed = true;
    currentStat = st;
    if (st.isSymbolicLink()) {
      throw new Error('Refusing to use symlink as server volume directory.');
    }
    if (!st.isDirectory()) {
      throw new Error('Existing server volume path is not a directory.');
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }

  const cleanupIfCreated = () => {
    if (!existed) {
      try {
        fsOps.rmSync(baseDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup after original error; preserve original error
      }
    }
  };

  try {
    if (!existed) {
      fsOps.mkdirSync(baseDir, { recursive: true, mode: VOLUME_DIR_MODE });
      currentStat = fsOps.lstatSync(baseDir);
      if (currentStat.isSymbolicLink() || !currentStat.isDirectory()) {
        throw new Error('Newly created server volume path failed directory verification.');
      }
    }

    const permBits = currentStat.mode & 0o777;
    const hasSetuid = (currentStat.mode & 0o4000) !== 0;
    const hasSetgid = (currentStat.mode & 0o2000) !== 0;
    const hasWorldWrite = (permBits & 0o002) !== 0;
    const hasOtherBits = (permBits & 0o007) !== 0;
    const hasOwnerRwx = (permBits & 0o700) === 0o700;
    const needsChmod = permBits !== VOLUME_DIR_MODE || hasSetuid || hasSetgid;
    const needsChown = !skipOwnership && (currentStat.uid !== uid || currentStat.gid !== gid);

    // Reject unsafe pre-existing modes BEFORE taking ownership so existing data is never mutated unsafely
    if (existed && (hasSetuid || hasSetgid || hasWorldWrite || hasOtherBits || !hasOwnerRwx)) {
      const octal = (currentStat.mode & 0o7777).toString(8).padStart(4, '0');
      throw new Error(
        `Existing server volume "${baseDir}" has unsafe or incompatible mode ${octal} (expected no setuid/setgid, owner rwx, and no other bits). Fix non-recursively: sudo chown ${uid}:${gid} "${baseDir}" && sudo chmod 0770 "${baseDir}"`
      );
    }

    const runChmodSafe = () => {
      try {
        fsOps.chmodSync(baseDir, VOLUME_DIR_MODE);
      } catch (err) {
        if (err?.code === 'EPERM' || err?.code === 'EROFS') {
          const octal = (currentStat.mode & 0o7777).toString(8).padStart(4, '0');
          throw new Error(
            `Cannot change mode of "${baseDir}" from ${octal} to 0770 without CAP_FOWNER (${err.code}). Run: sudo chown ${uid}:${gid} "${baseDir}" && sudo chmod 0770 "${baseDir}"`
          );
        }
        throw err;
      }
    };

    if (!skipOwnership) {
      if (currentStat.uid === uid) {
        // Already owned by target uid (e.g., new 0:0 dir from UMask=0077):
        // chmod BEFORE chown so no CAP_FOWNER is required.
        if (needsChmod) {
          runChmodSafe();
        }
        if (needsChown) {
          fsOps.chownSync(baseDir, uid, gid);
        }
      } else {
        // Pre-existing non-target owner (e.g., boxd:boxd 0750):
        // chown(0, 1000) FIRST (uses CAP_CHOWN only), THEN chmod(0770) as owner 0 (zero CAP_FOWNER).
        fsOps.chownSync(baseDir, uid, gid);
        currentStat = fsOps.lstatSync(baseDir);
        if (needsChmod) {
          runChmodSafe();
        }
      }

      const verified = fsOps.lstatSync(baseDir);
      if (verified.isSymbolicLink() || !verified.isDirectory()) {
        throw new Error('Server volume failed directory verification after preparation.');
      }
      if (verified.uid !== uid || verified.gid !== gid) {
        throw new Error(
          `Server volume ownership mismatch: expected ${uid}:${gid}, got ${verified.uid}:${verified.gid}.`
        );
      }
      const vPerm = verified.mode & 0o777;
      if ((verified.mode & 0o4000) !== 0 || (verified.mode & 0o2000) !== 0) {
        throw new Error(
          `Server volume has unsafe special mode bits: 0${(verified.mode & 0o7777).toString(8)}.`
        );
      }
      if ((vPerm & 0o002) !== 0) {
        throw new Error(`Server volume must not be world-writable: got 0${vPerm.toString(8)}.`);
      }
      if ((vPerm & 0o700) !== 0o700) {
        throw new Error(`Server volume owner lacks rwx permissions: got 0${vPerm.toString(8)}.`);
      }
      if (vPerm !== VOLUME_DIR_MODE) {
        throw new Error(`Server volume mode mismatch: expected 0770, got 0${vPerm.toString(8)}.`);
      }
    } else if (needsChmod && processUid === currentStat.uid) {
      runChmodSafe();
    }

    return {
      created: !existed,
      modeWarning: null,
      cleanup: cleanupIfCreated,
    };
  } catch (err) {
    cleanupIfCreated();
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to prepare server volume (${baseDir}): ${detail}`);
  }
}

/**
 * Formats EACCES/EPERM errors from volume filesystem operations with exact
 * single-directory non-recursive remediation guidance for CAP_CHOWN-only agents.
 */
export function formatVolumeAccessError(err, absPath, baseDir, fsOps = fs) {
  if (!err || (err.code !== 'EACCES' && err.code !== 'EPERM')) {
    return err instanceof Error ? err : new Error(String(err));
  }
  const inspectTarget = absPath || baseDir;
  let statHint = '';
  let fixDir = baseDir || inspectTarget;
  try {
    if (inspectTarget) {
      const st = fsOps.lstatSync(inspectTarget);
      const mode = (st.mode & 0o7777).toString(8).padStart(4, '0');
      statHint = ` (observed ${st.uid}:${st.gid} mode ${mode})`;
      if (st.isDirectory()) {
        fixDir = inspectTarget;
      } else {
        fixDir = path.dirname(inspectTarget);
      }
    }
  } catch {
    if (baseDir && baseDir !== inspectTarget) {
      try {
        const bst = fsOps.lstatSync(baseDir);
        const mode = (bst.mode & 0o7777).toString(8).padStart(4, '0');
        statHint = ` (volume ${bst.uid}:${bst.gid} mode ${mode})`;
      } catch {
        // Ignore secondary stat error
      }
    }
  }
  const wrapped = new Error(
    `${err.message}${statHint} — Agent runs CAP_CHOWN-only (no CAP_DAC_OVERRIDE/CAP_FOWNER). Fix single directory non-recursively (preserves data): sudo chown ${VOLUME_OWNER_UID}:${SERVER_GID} "${fixDir}" && sudo chmod 0770 "${fixDir}"`
  );
  wrapped.code = err.code;
  return wrapped;
}

/** Validates container reference belongs to the requested server ID */
export function validateContainerRefForServer(ref, serverId) {
  const safeId = Number(serverId);
  if (!Number.isInteger(safeId) || safeId <= 0) {
    throw new Error('Invalid server ID for container operation.');
  }
  const expectedName = `tm-srv-${safeId}`;
  const raw = String(ref || expectedName).trim();
  if (raw === expectedName) return raw;
  if (CONTAINER_HEX_ID_RE.test(raw)) return raw;
  throw new Error(`Container reference "${raw}" rejected; expected "${expectedName}" or lowercase hex ID.`);
}

const JVM_HEAP_TOKEN_RE = /^-Xm([sx])([1-9][0-9]{1,5})M$/;
const MC_VERSION_RE = /^[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?(?:-[a-zA-Z0-9._-]{1,20})?$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

/** Strictly validates a Java Minecraft Cmd token array (no shell interpolation or unsafe flags) */
export function validateJavaStartupCmd(cmd, memoryBytes) {
  if (!Array.isArray(cmd)) {
    throw new Error('Java container Cmd must be an explicit array of startup tokens (cannot be null).');
  }
  if (cmd.length < 5 || cmd.length > 6) {
    throw new Error('Java container Cmd must match ["java", "-Xms<N>M", "-Xmx<N>M", "-jar", "server.jar", "--nogui"].');
  }
  for (const tok of cmd) {
    if (typeof tok !== 'string' || tok.length === 0 || /[\0\r\n;|&$`<>\\]/.test(tok)) {
      throw new Error('Java container Cmd contains invalid or unsafe shell characters.');
    }
  }
  if (cmd[0] !== 'java') throw new Error('Java container Cmd[0] must be "java".');
  const xmsM = JVM_HEAP_TOKEN_RE.exec(cmd[1]);
  const xmxM = JVM_HEAP_TOKEN_RE.exec(cmd[2]);
  if (!xmsM || xmsM[1] !== 's') throw new Error('Java container Cmd[1] must be a valid -Xms<N>M token.');
  if (!xmxM || xmxM[1] !== 'x') throw new Error('Java container Cmd[2] must be a valid -Xmx<N>M token.');
  const xmsMb = Number(xmsM[2]);
  const xmxMb = Number(xmxM[2]);
  if (xmsMb < 128 || xmxMb < 256 || xmsMb > xmxMb) {
    throw new Error('JVM heap bounds invalid (require 128M <= Xms <= Xmx and Xmx >= 256M).');
  }
  if (typeof memoryBytes === 'number' && Number.isFinite(memoryBytes) && memoryBytes > 0) {
    const containerMb = Math.floor(memoryBytes / (1024 * 1024));
    if (xmxMb > containerMb - 64) {
      throw new Error(`JVM -Xmx${xmxMb}M exceeds safe container memory headroom (${containerMb}MB).`);
    }
  }
  if (cmd[3] !== '-jar') throw new Error('Java container Cmd[3] must be "-jar".');
  if (cmd[4] !== 'server.jar') throw new Error('Java container Cmd[4] must be "server.jar".');
  if (cmd.length === 6 && cmd[5] !== '--nogui' && cmd[5] !== 'nogui') {
    throw new Error('Optional Java container Cmd[5] must be "--nogui" or "nogui".');
  }
  return [...cmd];
}

/** Validates ZIP local file header magic bytes (PK\x03\x04) */
export function isValidJarMagicBytes(bytes) {
  if (!bytes || bytes.length < 4) return false;
  return bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

/** Safely checks whether an existing server.jar file in baseDir is a non-empty regular ZIP/JAR file */
export function isValidExistingJar(baseDir, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const minBytes = opts.minBytes ?? 65_536;
  const jarPath = path.join(baseDir, 'server.jar');
  try {
    const st = fsOps.lstatSync(jarPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size < minBytes) return false;
    const fd = fsOps.openSync(jarPath, 'r');
    try {
      const header = Buffer.alloc(4);
      const bytesRead = fsOps.readSync(fd, header, 0, 4, 0);
      return bytesRead === 4 && isValidJarMagicBytes(header);
    } finally {
      fsOps.closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** Writes a file inside baseDir atomically with chmod BEFORE chown (CAP_CHOWN-only, no CAP_FOWNER) */
export function writeOwnedFileAtomic(targetPath, data, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const skipOwnership = Boolean(opts.skipOwnership);
  const mode = opts.mode ?? JAR_FILE_MODE;
  const ownerUid = opts.uid ?? VOLUME_OWNER_UID;
  const ownerGid = opts.gid ?? SERVER_GID;
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}`);
  try {
    fsOps.writeFileSync(tmpPath, data);
    // chmod BEFORE chown so no CAP_FOWNER is required on hardened VPS hosts
    fsOps.chmodSync(tmpPath, mode);
    if (!skipOwnership) {
      fsOps.chownSync(tmpPath, ownerUid, ownerGid);
    }
    fsOps.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fsOps.existsSync(tmpPath)) fsOps.unlinkSync(tmpPath);
    } catch {
      // Best-effort temp cleanup
    }
    throw formatVolumeAccessError(err, dir, opts.baseDir || dir, fsOps);
  }
}

/** Checks whether eula.txt inside baseDir already contains an explicit eula=true line */
export function hasAcceptedEulaFile(baseDir, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const eulaPath = path.join(baseDir, 'eula.txt');
  try {
    const st = fsOps.lstatSync(eulaPath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > 8192) return false;
    const content = fsOps.readFileSync(eulaPath, 'utf8');
    return /^eula\s*=\s*true\s*$/im.test(content);
  } catch {
    return false;
  }
}

/**
 * Syncs eula.txt ONLY when explicit user acceptance (eulaAccepted === true) is passed.
 * Never silently accepts the Minecraft EULA.
 */
export function syncEulaFile(baseDir, eulaAccepted, opts = {}) {
  if (eulaAccepted !== true) {
    return { written: false, accepted: hasAcceptedEulaFile(baseDir, opts) };
  }
  if (hasAcceptedEulaFile(baseDir, opts)) {
    return { written: false, accepted: true };
  }
  const eulaPath = path.join(baseDir, 'eula.txt');
  const content =
    '# By changing the setting below to TRUE you are indicating your agreement to the Minecraft EULA (https://aka.ms/MinecraftEULA).\n' +
    '# Explicitly accepted via TM HOSTING control panel.\n' +
    'eula=true\n';
  writeOwnedFileAtomic(eulaPath, Buffer.from(content, 'utf8'), {
    fsOps: opts.fsOps,
    skipOwnership: opts.skipOwnership,
    baseDir,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: MUTABLE_FILE_MODE,
  });
  return { written: true, accepted: true };
}

/**
 * Downloads and verifies an official PaperMC Fill v3 project JAR (paper, folia, velocity, waterfall).
 * Supports optional build pinning via opts.softwareBuild.
 */
async function downloadPaperFamilyJar(baseDir, project, mcVersion, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const minBytes = opts.minBytes ?? 65_536;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const jarPath = path.join(baseDir, 'server.jar');

  const version = String(mcVersion || '').trim();
  if (!MC_VERSION_RE.test(version)) {
    throw new Error(`Invalid Minecraft version "${version}" for ${project} download.`);
  }
  const requestedBuild =
    opts.softwareBuild && opts.softwareBuild !== 'latest' && SAFE_BUILD_RE.test(String(opts.softwareBuild))
      ? String(opts.softwareBuild)
      : '';

  const buildsUrl = `https://${PAPER_API_HOST}/v3/projects/${encodeURIComponent(project)}/versions/${encodeURIComponent(version)}/builds`;
  const metaCtrl = new AbortController();
  const metaTimer = setTimeout(() => metaCtrl.abort(), Math.min(timeoutMs, 20_000));
  let buildsData;
  try {
    const metaRes = await fetchFn(buildsUrl, {
      method: 'GET',
      redirect: 'error',
      signal: metaCtrl.signal,
      headers: {
        'User-Agent': PAPER_USER_AGENT,
        Accept: 'application/json',
      },
    });
    if (!metaRes.ok) {
      throw new Error(`PaperMC Fill v3 API returned HTTP ${metaRes.status} for ${project} ${version}.`);
    }
    buildsData = await metaRes.json();
  } finally {
    clearTimeout(metaTimer);
  }

  if (!Array.isArray(buildsData) || buildsData.length === 0) {
    throw new Error(`No ${project} builds found for Minecraft version ${version}.`);
  }

  const withJar = buildsData.filter(
    (b) =>
      b &&
      b.downloads &&
      b.downloads['server:default'] &&
      typeof b.downloads['server:default'].url === 'string' &&
      typeof b.downloads['server:default'].checksums?.sha256 === 'string'
  );
  if (withJar.length === 0) {
    throw new Error(`PaperMC Fill v3 returned no downloadable server JAR for ${project} ${version}.`);
  }

  let chosen = null;
  if (requestedBuild) {
    chosen = withJar.find((b) => String(b.id ?? b.build ?? '') === requestedBuild) || null;
  }
  if (!chosen) {
    const stableBuilds = withJar.filter((b) => String(b.channel || '').toUpperCase() === 'STABLE');
    chosen = (stableBuilds.length > 0 ? stableBuilds : withJar).slice(-1)[0];
  }
  const dlInfo = chosen.downloads['server:default'];
  const expectedSha = String(dlInfo.checksums.sha256).trim().toLowerCase();
  if (!SHA256_HEX_RE.test(expectedSha)) {
    throw new Error('PaperMC Fill v3 API returned an invalid SHA-256 checksum.');
  }

  const jarBytes = await fetchVerifiedJarBytes(dlInfo.url, PAPER_ALLOWED_DOWNLOAD_HOSTS, {
    fetchFn,
    timeoutMs,
    minBytes,
    expectedSha256: expectedSha,
    label: project === 'paper' ? 'PaperMC' : `PaperMC (${project})`,
  });

  writeOwnedFileAtomic(jarPath, jarBytes, {
    fsOps,
    skipOwnership: opts.skipOwnership,
    baseDir,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: JAR_FILE_MODE,
  });

  return {
    downloaded: true,
    path: jarPath,
    software: project,
    build: chosen.id ?? chosen.build ?? null,
    channel: chosen.channel || 'UNKNOWN',
    sha256: expectedSha,
    bytes: jarBytes.length,
  };
}

/** Shared hardened HTTPS JAR download helper with host allowlist, size limit, checksum, and PK\x03\x04 check */
async function fetchVerifiedJarBytes(rawUrl, allowedHosts, opts = {}) {
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const minBytes = opts.minBytes ?? 65_536;
  const label = opts.label || 'server JAR';

  let parsedDlUrl;
  try {
    parsedDlUrl = new URL(rawUrl);
  } catch {
    throw new Error(`${label} API returned an invalid download URL.`);
  }
  if (parsedDlUrl.protocol !== 'https:' || !allowedHosts.has(parsedDlUrl.hostname)) {
    throw new Error(`Rejected untrusted ${label} download host "${parsedDlUrl.hostname}".`);
  }

  const dlCtrl = new AbortController();
  const dlTimer = setTimeout(() => dlCtrl.abort(), timeoutMs);
  let jarBytes;
  try {
    const dlRes = await fetchFn(parsedDlUrl.toString(), {
      method: 'GET',
      redirect: 'error',
      signal: dlCtrl.signal,
      headers: {
        'User-Agent': USER_AGENT,
      },
    });
    if (!dlRes.ok) {
      throw new Error(`${label} JAR download failed (HTTP ${dlRes.status}).`);
    }
    const contentLen = Number(dlRes.headers?.get?.('content-length') || 0);
    if (contentLen > MAX_JAR_DOWNLOAD_BYTES) {
      throw new Error(`${label} JAR exceeds maximum allowed size (${MAX_JAR_DOWNLOAD_BYTES} bytes).`);
    }
    const arrBuf = await dlRes.arrayBuffer();
    if (arrBuf.byteLength > MAX_JAR_DOWNLOAD_BYTES) {
      throw new Error(`Downloaded ${label} JAR exceeded maximum allowed size.`);
    }
    jarBytes = Buffer.from(arrBuf);
  } finally {
    clearTimeout(dlTimer);
  }

  if (jarBytes.length < minBytes) {
    throw new Error(`Downloaded ${label} JAR is unexpectedly small (${jarBytes.length} bytes).`);
  }
  if (!isValidJarMagicBytes(jarBytes)) {
    throw new Error(`Downloaded ${label} artifact is not a valid JAR/ZIP archive (bad magic bytes).`);
  }
  if (opts.expectedSha256) {
    const actualSha = crypto.createHash('sha256').update(jarBytes).digest('hex');
    if (actualSha !== opts.expectedSha256) {
      throw new Error(`${label} JAR SHA-256 mismatch (expected ${opts.expectedSha256.slice(0, 12)}..., got ${actualSha.slice(0, 12)}...).`);
    }
  }
  if (opts.expectedSha1) {
    const actualSha1 = crypto.createHash('sha1').update(jarBytes).digest('hex');
    if (actualSha1 !== opts.expectedSha1) {
      throw new Error(`${label} JAR SHA-1 mismatch (expected ${opts.expectedSha1.slice(0, 12)}..., got ${actualSha1.slice(0, 12)}...).`);
    }
  }
  return jarBytes;
}

/** Downloads and cryptographically verifies the official PaperMC v3 server JAR if missing/invalid. */
export async function ensurePaperServerJar(baseDir, mcVersion, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const minBytes = opts.minBytes ?? 65_536;
  const jarPath = path.join(baseDir, 'server.jar');
  if (isValidExistingJar(baseDir, { fsOps, minBytes })) {
    return { downloaded: false, path: jarPath, reason: 'existing_valid' };
  }
  return downloadPaperFamilyJar(baseDir, 'paper', mcVersion, opts);
}

/** Downloads and verifies a Purpur server JAR from api.purpurmc.org/v2 */
async function downloadPurpurServerJar(baseDir, mcVersion, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const minBytes = opts.minBytes ?? 65_536;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const version = String(mcVersion || '').trim();
  if (!MC_VERSION_RE.test(version)) {
    throw new Error(`Invalid Minecraft version "${version}" for Purpur download.`);
  }
  const buildId =
    opts.softwareBuild && opts.softwareBuild !== 'latest' && SAFE_BUILD_RE.test(String(opts.softwareBuild))
      ? String(opts.softwareBuild)
      : 'latest';
  const url = `https://${PURPUR_API_HOST}/v2/purpur/${encodeURIComponent(version)}/${encodeURIComponent(buildId)}/download`;
  const jarBytes = await fetchVerifiedJarBytes(url, new Set([PURPUR_API_HOST]), {
    fetchFn,
    timeoutMs,
    minBytes,
    label: 'purpur',
  });
  const jarPath = path.join(baseDir, 'server.jar');
  writeOwnedFileAtomic(jarPath, jarBytes, {
    fsOps,
    skipOwnership: opts.skipOwnership,
    baseDir,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: JAR_FILE_MODE,
  });
  return {
    downloaded: true,
    path: jarPath,
    software: 'purpur',
    build: buildId,
    sha256: crypto.createHash('sha256').update(jarBytes).digest('hex'),
    bytes: jarBytes.length,
  };
}

/** Downloads and SHA-1 verifies an official Vanilla Minecraft server JAR from Mojang */
async function downloadVanillaServerJar(baseDir, mcVersion, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const minBytes = opts.minBytes ?? 65_536;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const version = String(mcVersion || '').trim();
  if (!MC_VERSION_RE.test(version)) {
    throw new Error(`Invalid Minecraft version "${version}" for Vanilla download.`);
  }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), Math.min(timeoutMs, 20_000));
  let manifest;
  try {
    const res = await fetchFn(MOJANG_MANIFEST_URL, {
      method: 'GET',
      redirect: 'error',
      signal: ctrl.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    });
    if (!res.ok) throw new Error(`Mojang version manifest returned HTTP ${res.status}.`);
    manifest = await res.json();
  } finally {
    clearTimeout(timer);
  }
  const entry = Array.isArray(manifest?.versions)
    ? manifest.versions.find((v) => v && v.id === version && typeof v.url === 'string')
    : null;
  if (!entry) {
    throw new Error(`Minecraft Vanilla version "${version}" was not found in Mojang's official manifest.`);
  }
  const entryUrl = new URL(entry.url);
  if (entryUrl.protocol !== 'https:' || !MOJANG_ALLOWED_DOWNLOAD_HOSTS.has(entryUrl.hostname)) {
    throw new Error(`Rejected untrusted Mojang version metadata host "${entryUrl.hostname}".`);
  }

  const ctrl2 = new AbortController();
  const timer2 = setTimeout(() => ctrl2.abort(), Math.min(timeoutMs, 20_000));
  let meta;
  try {
    const res2 = await fetchFn(entryUrl.toString(), {
      method: 'GET',
      redirect: 'error',
      signal: ctrl2.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
    });
    if (!res2.ok) throw new Error(`Mojang version metadata returned HTTP ${res2.status}.`);
    meta = await res2.json();
  } finally {
    clearTimeout(timer2);
  }

  const serverDl = meta?.downloads?.server;
  if (!serverDl?.url || typeof serverDl.url !== 'string') {
    throw new Error(`Mojang provides no dedicated server JAR for version "${version}".`);
  }
  const expectedSha1 =
    typeof serverDl.sha1 === 'string' && /^[a-f0-9]{40}$/i.test(serverDl.sha1)
      ? serverDl.sha1.toLowerCase()
      : undefined;

  const jarBytes = await fetchVerifiedJarBytes(serverDl.url, MOJANG_ALLOWED_DOWNLOAD_HOSTS, {
    fetchFn,
    timeoutMs,
    minBytes,
    expectedSha1,
    label: 'vanilla',
  });
  const jarPath = path.join(baseDir, 'server.jar');
  writeOwnedFileAtomic(jarPath, jarBytes, {
    fsOps,
    skipOwnership: opts.skipOwnership,
    baseDir,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: JAR_FILE_MODE,
  });
  return {
    downloaded: true,
    path: jarPath,
    software: 'vanilla',
    build: version,
    sha256: crypto.createHash('sha256').update(jarBytes).digest('hex'),
    bytes: jarBytes.length,
  };
}

/** Downloads a Fabric executable server launcher JAR from meta.fabricmc.net/v2 */
async function downloadFabricServerJar(baseDir, mcVersion, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const minBytes = opts.minBytes ?? 65_536;
  const timeoutMs = opts.timeoutMs ?? 60_000;
  const version = String(mcVersion || '').trim();
  if (!MC_VERSION_RE.test(version)) {
    throw new Error(`Invalid Minecraft version "${version}" for Fabric download.`);
  }

  let loaderVersion =
    opts.softwareBuild && opts.softwareBuild !== 'latest' && SAFE_BUILD_RE.test(String(opts.softwareBuild))
      ? String(opts.softwareBuild)
      : '';
  if (!loaderVersion) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), Math.min(timeoutMs, 15_000));
    try {
      const res = await fetchFn(
        `https://${FABRIC_API_HOST}/v2/versions/loader/${encodeURIComponent(version)}`,
        { method: 'GET', redirect: 'error', signal: ctrl.signal, headers: { 'User-Agent': USER_AGENT } }
      );
      if (!res.ok) throw new Error(`Fabric Meta API returned HTTP ${res.status}.`);
      const list = await res.json();
      const stable = Array.isArray(list) ? list.find((l) => l?.loader?.stable) || list[0] : null;
      loaderVersion = String(stable?.loader?.version || '');
    } finally {
      clearTimeout(timer);
    }
  }
  if (!loaderVersion || !SAFE_BUILD_RE.test(loaderVersion)) {
    throw new Error(`No Fabric loader build found for Minecraft ${version}.`);
  }

  const jarUrl = `https://${FABRIC_API_HOST}/v2/versions/loader/${encodeURIComponent(version)}/${encodeURIComponent(loaderVersion)}/1.0.1/server/jar`;
  const jarBytes = await fetchVerifiedJarBytes(jarUrl, new Set([FABRIC_API_HOST]), {
    fetchFn,
    timeoutMs,
    minBytes,
    label: 'fabric',
  });
  const jarPath = path.join(baseDir, 'server.jar');
  writeOwnedFileAtomic(jarPath, jarBytes, {
    fsOps,
    skipOwnership: opts.skipOwnership,
    baseDir,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: JAR_FILE_MODE,
  });
  return {
    downloaded: true,
    path: jarPath,
    software: 'fabric',
    build: loaderVersion,
    sha256: crypto.createHash('sha256').update(jarBytes).digest('hex'),
    bytes: jarBytes.length,
  };
}

/** Ensures a Java server has a valid server.jar ready (auto-installs Paper, Folia, Velocity, Waterfall, Purpur, Vanilla, Fabric) */
export async function ensureJavaServerJar(baseDir, software, mcVersion, opts = {}) {
  if (isValidExistingJar(baseDir, opts)) {
    return { downloaded: false, path: path.join(baseDir, 'server.jar'), reason: 'existing_valid' };
  }
  const sw = String(software || '').trim().toLowerCase();
  if (sw === 'paper' || sw === 'papermc') {
    return downloadPaperFamilyJar(baseDir, 'paper', mcVersion, opts);
  }
  if (sw === 'folia' || sw === 'velocity' || sw === 'waterfall') {
    return downloadPaperFamilyJar(baseDir, sw, mcVersion, opts);
  }
  if (sw === 'purpur') {
    return downloadPurpurServerJar(baseDir, mcVersion, opts);
  }
  if (sw === 'vanilla') {
    return downloadVanillaServerJar(baseDir, mcVersion, opts);
  }
  if (sw === 'fabric') {
    return downloadFabricServerJar(baseDir, mcVersion, opts);
  }
  throw new Error(
    `Missing server.jar in ${baseDir}. Automatic installation supports Paper, Folia, Velocity, Waterfall, Purpur, Vanilla, and Fabric (selected: "${sw || 'unknown'}"). Upload a valid server.jar manually via the File Manager before starting.`
  );
}

// --- Pure-Node zero-dependency ZIP archive helpers (no external binaries or deps) ---
const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32Buffer(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function isUnsafeArchivePath(entryName) {
  if (!entryName || typeof entryName !== 'string') return true;
  if (entryName.includes('\0') || entryName.includes('\\')) return true;
  if (entryName.startsWith('/') || /^[a-zA-Z]:/.test(entryName)) return true;
  const parts = entryName.split('/');
  return parts.some((p) => p === '..');
}

export function buildZipArchiveBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const cleanName = String(entry.name || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!cleanName || isUnsafeArchivePath(cleanName)) {
      throw new Error(`Unsafe archive entry path rejected: "${entry.name}".`);
    }
    const nameBuf = Buffer.from(cleanName, 'utf8');
    const raw = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content || '');
    const crc = crc32Buffer(raw);
    const deflated = zlib.deflateRawSync(raw);
    const useDeflate = deflated.length < raw.length;
    const method = useDeflate ? 8 : 0;
    const dataBuf = useDeflate ? deflated : raw;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(dataBuf.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, dataBuf);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(dataBuf.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + dataBuf.length;
  }

  const centralSize = centralParts.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

export function extractZipArchiveSafely(zipBuffer, serverId, destRelDir, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const serversRoot = opts.serversRoot || SERVERS_ROOT;
  const skipOwnership = Boolean(opts.skipOwnership);
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error('Archive is too small to be a valid ZIP file.');
  }

  let eocdOffset = -1;
  const searchStart = Math.max(0, zipBuffer.length - 65557);
  for (let i = zipBuffer.length - 22; i >= searchStart; i--) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Corrupt ZIP archive: missing end-of-central-directory record.');
  }
  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);
  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`ZIP exceeds maximum allowed entry count (${MAX_ZIP_ENTRIES}).`);
  }
  if (cdOffset + cdSize > zipBuffer.length) {
    throw new Error('Corrupt ZIP central directory bounds.');
  }

  let pos = cdOffset;
  let totalUncompressed = 0;
  let extractedCount = 0;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > zipBuffer.length || zipBuffer.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error('Corrupt ZIP central directory header.');
    }
    const method = zipBuffer.readUInt16LE(pos + 10);
    const compSize = zipBuffer.readUInt32LE(pos + 20);
    const uncompSize = zipBuffer.readUInt32LE(pos + 24);
    const nameLen = zipBuffer.readUInt16LE(pos + 28);
    const extraLen = zipBuffer.readUInt16LE(pos + 30);
    const commentLen = zipBuffer.readUInt16LE(pos + 32);
    const extAttrs = zipBuffer.readUInt32LE(pos + 38);
    const localOffset = zipBuffer.readUInt32LE(pos + 42);
    const entryName = zipBuffer.subarray(pos + 46, pos + 46 + nameLen).toString('utf8');
    pos += 46 + nameLen + extraLen + commentLen;

    if (isUnsafeArchivePath(entryName)) {
      throw new Error(`ZIP extraction blocked unsafe entry path "${entryName}".`);
    }
    const unixMode = (extAttrs >>> 16) & 0xf000;
    if (unixMode === 0xa000) {
      throw new Error(`ZIP extraction blocked symlink entry "${entryName}".`);
    }
    totalUncompressed += uncompSize;
    if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error('ZIP extraction blocked: uncompressed size exceeds safety limit.');
    }
    if (compSize > 0 && uncompSize / compSize > MAX_ZIP_RATIO) {
      throw new Error(`ZIP extraction blocked: suspicious compression ratio on "${entryName}".`);
    }
    if (uncompSize > 10 * 1024 * 1024 && compSize === 0) {
      throw new Error('ZIP extraction blocked: malformed entry sizes.');
    }

    const relTarget = path.posix.join(String(destRelDir || '').replace(/^\/+/, ''), entryName);
    const { target } = resolveSafeServerPath(serverId, relTarget, { serversRoot });
    if (entryName.endsWith('/')) {
      ensureSafeDirChain(target, serverId, { fsOps, serversRoot, skipOwnership });
      continue;
    }

    if (localOffset + 30 > zipBuffer.length || zipBuffer.readUInt32LE(localOffset) !== 0x04034b50) {
      throw new Error(`Corrupt local file header for "${entryName}".`);
    }
    const lNameLen = zipBuffer.readUInt16LE(localOffset + 26);
    const lExtraLen = zipBuffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > zipBuffer.length) {
      throw new Error(`Truncated file payload for "${entryName}".`);
    }
    const compData = zipBuffer.subarray(dataStart, dataStart + compSize);
    let rawData;
    if (method === 0) {
      rawData = compData;
    } else if (method === 8) {
      rawData = zlib.inflateRawSync(compData, { maxOutputLength: Math.max(uncompSize + 64, 64 * 1024) });
    } else {
      throw new Error(`Unsupported ZIP compression method (${method}) for "${entryName}".`);
    }
    if (rawData.length > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error('Extracted entry exceeds safety limit.');
    }
    ensureSafeDirChain(path.dirname(target), serverId, { fsOps, serversRoot, skipOwnership });
    writeOwnedFileAtomic(target, rawData, {
      fsOps,
      skipOwnership,
      uid: VOLUME_OWNER_UID,
      gid: SERVER_GID,
      mode: MUTABLE_FILE_MODE,
    });
    extractedCount++;
  }
  return { extractedCount, totalUncompressed };
}

function ensureSafeDirChain(targetDir, serverId, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const serversRoot = opts.serversRoot || SERVERS_ROOT;
  const skipOwnership = Boolean(opts.skipOwnership);
  const agentOnly = Boolean(opts.agentOnly);
  const dirMode = agentOnly ? BACKUP_DIR_MODE : VOLUME_DIR_MODE;
  const dirUid = VOLUME_OWNER_UID;
  const dirGid = agentOnly ? VOLUME_OWNER_UID : SERVER_GID;
  const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
  if (targetDir !== baseDir && !targetDir.startsWith(baseDir + path.sep)) {
    throw new Error('Refusing to create directory outside server volume.');
  }
  const rel = path.relative(baseDir, targetDir);
  if (!rel) return;
  let cur = baseDir;
  for (const seg of rel.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, seg);
    let exists = false;
    let existingStat = null;
    try {
      const st = fsOps.lstatSync(cur);
      exists = true;
      existingStat = st;
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Cannot traverse non-directory or symlink "${seg}".`);
      }
    } catch (err) {
      if (err?.code !== 'ENOENT') throw formatVolumeAccessError(err, cur, baseDir, fsOps);
    }
    if (!exists) {
      try {
        fsOps.mkdirSync(cur, { mode: dirMode });
        // chmod BEFORE chown so no CAP_FOWNER is required under UMask=0077
        fsOps.chmodSync(cur, dirMode);
        if (!skipOwnership) {
          fsOps.chownSync(cur, dirUid, dirGid);
        }
      } catch (err) {
        throw formatVolumeAccessError(err, path.dirname(cur), baseDir, fsOps);
      }
    } else if (!skipOwnership && existingStat) {
      // Non-recursively normalize pre-existing directory using CAP_CHOWN-only without touching child files:
      // - agentOnly (.tm-backups): 0:0 mode 0700
      // - shared server dirs (e.g. plugins/, world/, config/): 0:1000 mode 0770 (container keeps full rwx via gid 1000)
      const permBits = existingStat.mode & 0o777;
      const hasUnsafeSpecial = (existingStat.mode & 0o6000) !== 0 || (permBits & 0o007) !== 0;
      const needsFix =
        existingStat.uid !== dirUid ||
        existingStat.gid !== dirGid ||
        (permBits & 0o700) !== 0o700 ||
        permBits !== dirMode;
      if (!hasUnsafeSpecial && needsFix) {
        try {
          if (existingStat.uid === dirUid) {
            if (permBits !== dirMode) fsOps.chmodSync(cur, dirMode);
            if (existingStat.gid !== dirGid) fsOps.chownSync(cur, dirUid, dirGid);
          } else {
            fsOps.chownSync(cur, dirUid, dirGid);
            if (permBits !== dirMode) fsOps.chmodSync(cur, dirMode);
          }
        } catch (err) {
          throw formatVolumeAccessError(err, cur, baseDir, fsOps);
        }
      }
    }
  }
}

/**
 * Non-recursively normalizes ONE existing shared server directory (0:1000 mode 0770)
 * using CAP_CHOWN-only so agent (uid 0) and container (gid 1000) both have full rwx.
 * Refuses symlinks, non-directories, setuid/setgid, or world-accessible modes.
 */
function normalizeSharedDirSingle(dirAbs, baseDir, fsOps, skipOwnership) {
  if (skipOwnership) return false;
  if (dirAbs !== baseDir && !dirAbs.startsWith(baseDir + path.sep)) return false;
  let st;
  try {
    st = fsOps.lstatSync(dirAbs);
  } catch {
    return false;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) return false;
  const permBits = st.mode & 0o777;
  const hasUnsafeSpecial = (st.mode & 0o6000) !== 0 || (permBits & 0o007) !== 0 || (permBits & 0o700) !== 0o700;
  if (hasUnsafeSpecial) return false;
  if (st.uid === VOLUME_OWNER_UID && st.gid === SERVER_GID && permBits === VOLUME_DIR_MODE) return false;
  try {
    if (st.uid === VOLUME_OWNER_UID) {
      if (permBits !== VOLUME_DIR_MODE) fsOps.chmodSync(dirAbs, VOLUME_DIR_MODE);
      if (st.gid !== SERVER_GID) fsOps.chownSync(dirAbs, VOLUME_OWNER_UID, SERVER_GID);
    } else {
      fsOps.chownSync(dirAbs, VOLUME_OWNER_UID, SERVER_GID);
      if (permBits !== VOLUME_DIR_MODE) fsOps.chmodSync(dirAbs, VOLUME_DIR_MODE);
    }
    return true;
  } catch {
    return false;
  }
}

function collectFilesRecursive(baseDir, absPath, relPrefix, out, state, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const skipBackups = opts.skipBackups !== false;
  const maxTotalBytes = opts.maxTotalBytes ?? MAX_BACKUP_BYTES;
  const skippedPaths = opts.skippedPaths || null;
  let st;
  try {
    st = fsOps.lstatSync(absPath);
  } catch (err) {
    if (skippedPaths && err && (err.code === 'EACCES' || err.code === 'EPERM' || err.code === 'ENOENT')) {
      skippedPaths.push({ path: relPrefix || '.', absPath, err });
      return;
    }
    throw err;
  }
  if (st.isSymbolicLink()) return;
  if (st.isDirectory()) {
    let entries;
    try {
      entries = fsOps.readdirSync(absPath);
    } catch (err) {
      if (err && (err.code === 'EACCES' || err.code === 'EPERM') && !opts.skipOwnership) {
        // Retry once after non-recursive single-dir CAP_CHOWN-only normalization (e.g. plugins/ or world/ 0700)
        const fixed = normalizeSharedDirSingle(absPath, baseDir, fsOps, false);
        if (fixed) {
          try {
            entries = fsOps.readdirSync(absPath);
          } catch (retryErr) {
            if (skippedPaths) {
              skippedPaths.push({ path: relPrefix || '.', absPath, err: retryErr });
              return;
            }
            throw retryErr;
          }
        }
      }
      if (!entries) {
        if (skippedPaths && err && (err.code === 'EACCES' || err.code === 'EPERM' || err.code === 'ENOENT')) {
          skippedPaths.push({ path: relPrefix || '.', absPath, err });
          return;
        }
        throw err;
      }
    }
    for (const name of entries) {
      if (skipBackups && absPath === baseDir && name === BACKUP_DIR_NAME) continue;
      // Skip live Minecraft world lockfile so online backups succeed cleanly
      if (name === 'session.lock') continue;
      const childAbs = path.join(absPath, name);
      const childRel = relPrefix ? `${relPrefix}/${name}` : name;
      collectFilesRecursive(baseDir, childAbs, childRel, out, state, opts);
    }
    return;
  }
  if (!st.isFile()) return;
  let content;
  try {
    content = fsOps.readFileSync(absPath);
  } catch (err) {
    if (skippedPaths && err && (err.code === 'EACCES' || err.code === 'EPERM' || err.code === 'ENOENT')) {
      skippedPaths.push({ path: relPrefix || path.basename(absPath), absPath, err });
      return;
    }
    throw err;
  }
  state.totalBytes += st.size;
  if (state.totalBytes > maxTotalBytes || out.length >= MAX_ZIP_ENTRIES) {
    throw new Error(`Archive exceeds safety limit (${Math.round(maxTotalBytes / (1024 * 1024))} MB or ${MAX_ZIP_ENTRIES} files).`);
  }
  out.push({ name: relPrefix, content });
}

function buildTarArchiveBuffer(entries) {
  const parts = [];
  for (const entry of entries) {
    const clean = String(entry.name || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!clean || isUnsafeArchivePath(clean)) {
      throw new Error(`Unsafe archive path rejected: "${entry.name}".`);
    }
    const raw = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content || '');
    const hdr = Buffer.alloc(512, 0);
    const nameBytes = Buffer.from(clean, 'utf8');
    if (nameBytes.length > 100) {
      const longBuf = Buffer.from(clean + '\0', 'utf8');
      const lHdr = Buffer.alloc(512, 0);
      lHdr.write('././@LongLink', 0, 100, 'utf8');
      lHdr.write('0000644\0', 100, 8, 'ascii');
      lHdr.write('0000000\0', 108, 8, 'ascii');
      lHdr.write('0000000\0', 116, 8, 'ascii');
      lHdr.write(longBuf.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
      lHdr.write('00000000000\0', 136, 12, 'ascii');
      lHdr.fill(0x20, 148, 156);
      lHdr.write('L', 156, 1, 'ascii');
      lHdr.write('ustar\0', 257, 6, 'ascii');
      lHdr.write('00', 263, 2, 'ascii');
      let lSum = 0;
      for (let i = 0; i < 512; i++) lSum += lHdr[i];
      lHdr.write(lSum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
      parts.push(lHdr, longBuf);
      const lPad = (512 - (longBuf.length % 512)) % 512;
      if (lPad > 0) parts.push(Buffer.alloc(lPad, 0));
      hdr.write(clean.slice(-90), 0, 100, 'utf8');
    } else {
      nameBytes.copy(hdr, 0, 0, nameBytes.length);
    }
    hdr.write('0000660\0', 100, 8, 'ascii');
    hdr.write('0000000\0', 108, 8, 'ascii');
    hdr.write('0000000\0', 116, 8, 'ascii');
    hdr.write(raw.length.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
    hdr.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
    hdr.fill(0x20, 148, 156);
    hdr.write('0', 156, 1, 'ascii');
    hdr.write('ustar\0', 257, 6, 'ascii');
    hdr.write('00', 263, 2, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    hdr.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    parts.push(hdr, raw);
    const pad = (512 - (raw.length % 512)) % 512;
    if (pad > 0) parts.push(Buffer.alloc(pad, 0));
  }
  parts.push(Buffer.alloc(1024, 0));
  return Buffer.concat(parts);
}

export function extractTarBufferSafely(tarBuf, serverId, destRelDir, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const serversRoot = opts.serversRoot || SERVERS_ROOT;
  const skipOwnership = Boolean(opts.skipOwnership);
  let pos = 0;
  let totalUncompressed = 0;
  let extractedCount = 0;
  let gnuLongName = '';

  while (pos + 512 <= tarBuf.length) {
    const hdr = tarBuf.subarray(pos, pos + 512);
    pos += 512;
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (hdr[i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    const rawChk = hdr.subarray(148, 156).toString('ascii').replace(/\0.*$/, '').trim();
    if (!/^[0-7]+$/.test(rawChk)) throw new Error('Corrupt TAR archive header checksum.');
    const stored = parseInt(rawChk, 8);
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? 0x20 : hdr[i];
    if (sum !== stored) throw new Error('Corrupt TAR header checksum mismatch.');

    const sizeStr = hdr.subarray(124, 136).toString('ascii').replace(/\0.*$/, '').trim();
    const size = sizeStr ? parseInt(sizeStr, 8) : 0;
    if (!Number.isFinite(size) || size < 0 || pos + size > tarBuf.length) {
      throw new Error('Truncated or corrupt TAR entry payload.');
    }
    const typeFlag = String.fromCharCode(hdr[156] || 0x30);
    const prefix = hdr.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const nameBase = hdr.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    let entryName = gnuLongName || (prefix ? `${prefix}/${nameBase}` : nameBase);
    gnuLongName = '';
    const payload = tarBuf.subarray(pos, pos + size);
    const pad = (512 - (size % 512)) % 512;
    pos += size + pad;

    if (typeFlag === 'L') {
      gnuLongName = payload.toString('utf8').replace(/\0+$/, '');
      continue;
    }
    if (typeFlag === 'x' || typeFlag === 'g') continue;
    if (typeFlag === '1' || typeFlag === '2' || typeFlag === '3' || typeFlag === '4' || typeFlag === '6') {
      throw new Error(`TAR extraction blocked link/device entry "${entryName}".`);
    }
    entryName = entryName.replace(/^(?:\.\/)+/, '');
    if (!entryName || entryName === '.') continue;
    if (isUnsafeArchivePath(entryName)) {
      throw new Error(`TAR extraction blocked unsafe entry path "${entryName}".`);
    }
    totalUncompressed += size;
    if (totalUncompressed > MAX_ZIP_UNCOMPRESSED_BYTES || extractedCount >= MAX_ZIP_ENTRIES) {
      throw new Error('TAR extraction blocked: archive exceeds safety limit.');
    }

    const relTarget = path.posix.join(String(destRelDir || '').replace(/^\/+/, ''), entryName);
    const { target } = resolveSafeServerPath(serverId, relTarget, { serversRoot });
    if (typeFlag === '5' || entryName.endsWith('/')) {
      ensureSafeDirChain(target, serverId, { fsOps, serversRoot, skipOwnership });
      continue;
    }
    ensureSafeDirChain(path.dirname(target), serverId, { fsOps, serversRoot, skipOwnership });
    writeOwnedFileAtomic(target, payload, {
      fsOps,
      skipOwnership,
      uid: VOLUME_OWNER_UID,
      gid: SERVER_GID,
      mode: MUTABLE_FILE_MODE,
    });
    extractedCount++;
  }
  return { extractedCount, totalUncompressed };
}

function getAgentFallbackBackupDir(serverId, serversRoot) {
  const safeId = Number(serverId);
  if (!Number.isInteger(safeId) || safeId <= 0) throw new Error('Invalid server ID.');
  const rootDir = path.resolve(serversRoot || SERVERS_ROOT);
  const storeRoot = path.join(rootDir, BACKUP_DIR_NAME);
  const dir = path.join(storeRoot, `tm-srv-${safeId}`);
  if (!dir.startsWith(storeRoot + path.sep)) {
    throw new Error('Fallback backup path escaped servers root.');
  }
  const altStoreRoot = path.join(path.dirname(rootDir), 'backups');
  const altDir = path.join(altStoreRoot, `tm-srv-${safeId}`);
  if (!altDir.startsWith(altStoreRoot + path.sep)) {
    throw new Error('Secondary backup path escaped hosting root.');
  }
  return { storeRoot, dir, altStoreRoot, altDir };
}

function ensureAgentOnlyDir(dirPath, fsOps, skipOwnership) {
  let exists = false;
  try {
    const st = fsOps.lstatSync(dirPath);
    exists = true;
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Agent backup path "${dirPath}" is not a regular directory.`);
    }
    const perm = st.mode & 0o777;
    if (!skipOwnership && ((st.mode & 0o6000) === 0 && (perm & 0o007) === 0)) {
      if (st.uid !== VOLUME_OWNER_UID) {
        fsOps.chownSync(dirPath, VOLUME_OWNER_UID, VOLUME_OWNER_UID);
        if (perm !== BACKUP_DIR_MODE) fsOps.chmodSync(dirPath, BACKUP_DIR_MODE);
      } else {
        if (perm !== BACKUP_DIR_MODE) fsOps.chmodSync(dirPath, BACKUP_DIR_MODE);
        if (st.gid !== VOLUME_OWNER_UID) fsOps.chownSync(dirPath, VOLUME_OWNER_UID, VOLUME_OWNER_UID);
      }
    }
  } catch (err) {
    if (err?.code !== 'ENOENT') throw err;
  }
  if (!exists) {
    fsOps.mkdirSync(dirPath, { mode: BACKUP_DIR_MODE });
    fsOps.chmodSync(dirPath, BACKUP_DIR_MODE);
    if (!skipOwnership) {
      fsOps.chownSync(dirPath, VOLUME_OWNER_UID, VOLUME_OWNER_UID);
    }
  }
}

function copyPathRecursiveSafe(srcAbs, destAbs, opts = {}) {
  const fsOps = opts.fsOps || fs;
  const skipOwnership = Boolean(opts.skipOwnership);
  const st = fsOps.lstatSync(srcAbs);
  if (st.isSymbolicLink()) {
    throw new Error('Refusing to copy symbolic links.');
  }
  if (st.isDirectory()) {
    fsOps.mkdirSync(destAbs, { recursive: true, mode: VOLUME_DIR_MODE });
    // chmod BEFORE chown on newly created directory so no CAP_FOWNER is required
    fsOps.chmodSync(destAbs, VOLUME_DIR_MODE);
    if (!skipOwnership) fsOps.chownSync(destAbs, VOLUME_OWNER_UID, SERVER_GID);
    for (const name of fsOps.readdirSync(srcAbs)) {
      copyPathRecursiveSafe(path.join(srcAbs, name), path.join(destAbs, name), opts);
    }
    return;
  }
  if (!st.isFile()) return;
  if (st.size > MAX_BACKUP_BYTES) {
    throw new Error('File exceeds safe copy limit.');
  }
  writeOwnedFileAtomic(destAbs, fsOps.readFileSync(srcAbs), {
    fsOps,
    skipOwnership,
    uid: VOLUME_OWNER_UID,
    gid: SERVER_GID,
    mode: MUTABLE_FILE_MODE,
  });
}

/** Demuxes Docker Engine 8-byte multiplexed log stream frames (or falls back to raw UTF-8 text) */
export function parseDockerLogsBuffer(rawBuffer) {
  const buf = Buffer.isBuffer(rawBuffer) ? rawBuffer : Buffer.from(rawBuffer || '');
  if (buf.length === 0) return [];
  const chunks = [];
  let offset = 0;
  let looksMultiplexed = buf.length >= 8 && (buf[0] === 1 || buf[0] === 2) && buf[1] === 0 && buf[2] === 0 && buf[3] === 0;
  if (looksMultiplexed) {
    while (offset + 8 <= buf.length) {
      const streamType = buf[offset];
      const frameLen = buf.readUInt32BE(offset + 4);
      if ((streamType !== 0 && streamType !== 1 && streamType !== 2) || offset + 8 + frameLen > buf.length) {
        looksMultiplexed = false;
        break;
      }
      chunks.push(buf.subarray(offset + 8, offset + 8 + frameLen).toString('utf8'));
      offset += 8 + frameLen;
    }
  }
  const combined = looksMultiplexed && chunks.length > 0 ? chunks.join('') : buf.toString('utf8');
  return combined
    .split(/\r?\n/)
    .map((line) => line.replace(/[\0-\x08\x0b\x0c\x0e-\x1f]/g, '').trimEnd())
    .filter((line) => line.length > 0)
    .slice(-120);
}

/** Extracts the most helpful startup error or completion summary from container logs */
export function summarizeStartupLogs(lines) {
  if (!Array.isArray(lines) || lines.length === 0) return '';
  const patterns = [
    /You need to agree to the EULA/i,
    /Error:\s*Unable to access jarfile/i,
    /Invalid or corrupt jarfile/i,
    /UnsupportedClassVersionError/i,
    /OutOfMemoryError|Cannot allocate memory/i,
    /FAILED TO BIND TO PORT/i,
    /Done \([^)]+\)!/i,
    /\b(ERROR|FATAL|SEVERE)\b/i,
  ];
  for (const re of patterns) {
    const match = [...lines].reverse().find((l) => re.test(l));
    if (match) return match.slice(0, 320);
  }
  return lines[lines.length - 1].slice(0, 320);
}

/**
 * Strict allowlist validator and Docker request builder for server.create / server.repair.
 * Rebuilds a clean request object from scratch (never spreads untrusted spec).
 */
export function validateAndBuildSafeContainerBody(rawSpec, serverId, options = {}) {
  const safeId = Number(serverId);
  if (!Number.isInteger(safeId) || safeId <= 0) {
    throw new Error('Invalid serverId for server.create.');
  }
  if (!rawSpec || typeof rawSpec !== 'object' || Array.isArray(rawSpec)) {
    throw new Error('Missing or invalid containerSpec object.');
  }

  const rootDir = path.resolve(options.serversRoot || SERVERS_ROOT);
  const expectedName = `tm-srv-${safeId}`;
  const expectedBaseDir = path.join(rootDir, expectedName);
  const expectedBind = `${expectedBaseDir}:/data:rw`;

  if (rawSpec.containerName !== expectedName) {
    throw new Error(`Rejected containerName "${String(rawSpec.containerName)}"; must equal "${expectedName}".`);
  }
  if (typeof rawSpec.Image !== 'string' || !APPROVED_DOCKER_IMAGES.has(rawSpec.Image)) {
    throw new Error(`Rejected unapproved Docker image "${String(rawSpec.Image)}".`);
  }
  if (rawSpec.User !== '1000:1000') {
    throw new Error('Rejected unsafe container User; must be non-root "1000:1000".');
  }
  if (rawSpec.WorkingDir !== '/data') {
    throw new Error('Rejected unsafe WorkingDir; must be "/data".');
  }
  if (rawSpec.Privileged === true) {
    throw new Error('Privileged container mode is forbidden.');
  }

  // Env allowlist
  if (!Array.isArray(rawSpec.Env)) {
    throw new Error('Container Env must be an array.');
  }
  const safeEnv = [];
  for (const entry of rawSpec.Env) {
    if (typeof entry !== 'string' || /[\0\r\n]/.test(entry)) {
      throw new Error('Rejected Env entry containing control characters.');
    }
    const eq = entry.indexOf('=');
    if (eq <= 0) throw new Error(`Malformed Env entry "${entry}".`);
    const key = entry.slice(0, eq);
    const val = entry.slice(eq + 1);
    if (!ALLOWED_CONTAINER_ENV_KEYS.has(key)) {
      throw new Error(`Rejected disallowed Env variable "${key}".`);
    }
    if (val.length > 128) {
      throw new Error(`Env variable "${key}" exceeds maximum length.`);
    }
    safeEnv.push(`${key}=${val}`);
  }

  // HostConfig validation
  const hc = rawSpec.HostConfig;
  if (!hc || typeof hc !== 'object' || Array.isArray(hc)) {
    throw new Error('Missing or invalid HostConfig object.');
  }
  if (hc.Privileged === true) {
    throw new Error('Privileged container mode is forbidden.');
  }
  if (hc.OomKillDisable === true) {
    throw new Error('OomKillDisable must be false.');
  }
  for (const key of FORBIDDEN_HOST_CONFIG_KEYS) {
    const val = hc[key];
    if (val === undefined || val === null || val === '') continue;
    if (Array.isArray(val) && val.length === 0) continue;
    throw new Error(`Rejected forbidden HostConfig.${key} field.`);
  }
  if (hc.ShmSize !== undefined && (typeof hc.ShmSize !== 'number' || hc.ShmSize < 0 || hc.ShmSize > 64 * 1024 * 1024)) {
    throw new Error('HostConfig.ShmSize exceeds safe 64MB limit.');
  }
  if (hc.NetworkMode !== ISOLATED_DOCKER_NETWORK) {
    throw new Error(`Rejected NetworkMode "${String(hc.NetworkMode)}"; must be "${ISOLATED_DOCKER_NETWORK}".`);
  }
  if (!Array.isArray(hc.SecurityOpt) || hc.SecurityOpt.length !== 1 || hc.SecurityOpt[0] !== 'no-new-privileges:true') {
    throw new Error('SecurityOpt must strictly equal ["no-new-privileges:true"].');
  }
  if (!Array.isArray(hc.CapDrop) || hc.CapDrop.length !== 1 || hc.CapDrop[0] !== 'ALL') {
    throw new Error('CapDrop must strictly equal ["ALL"].');
  }
  if (hc.CapAdd !== undefined && (!Array.isArray(hc.CapAdd) || hc.CapAdd.length > 0)) {
    throw new Error('CapAdd is forbidden; no Linux capabilities may be added.');
  }

  // Strict single approved bind mount check (blocks docker.sock, /, /etc, cross-server volumes, traversal)
  if (!Array.isArray(hc.Binds) || hc.Binds.length !== 1 || hc.Binds[0] !== expectedBind) {
    throw new Error(`Rejected HostConfig.Binds; only "${expectedBind}" is permitted.`);
  }

  // Resource limits
  const memory = hc.Memory;
  const memorySwap = hc.MemorySwap;
  if (typeof memory !== 'number' || !Number.isInteger(memory) || memory < MIN_MEMORY_BYTES || memory > MAX_MEMORY_BYTES) {
    throw new Error('HostConfig.Memory outside safe bounds (512MB - 262144MB).');
  }
  if (memorySwap !== memory) {
    throw new Error('HostConfig.MemorySwap must equal HostConfig.Memory.');
  }
  const nanoCpus = hc.NanoCpus;
  if (typeof nanoCpus !== 'number' || !Number.isInteger(nanoCpus) || nanoCpus < MIN_NANO_CPUS || nanoCpus > MAX_NANO_CPUS) {
    throw new Error('HostConfig.NanoCpus outside safe bounds (0.5 - 32 vCPU).');
  }
  const pidsLimit = hc.PidsLimit;
  if (typeof pidsLimit !== 'number' || !Number.isInteger(pidsLimit) || pidsLimit < MIN_PIDS_LIMIT || pidsLimit > MAX_PIDS_LIMIT) {
    throw new Error('HostConfig.PidsLimit outside safe bounds (64 - 8192).');
  }

  // Port bindings & ExposedPorts
  const pbRaw = hc.PortBindings;
  const epRaw = rawSpec.ExposedPorts;
  if (!pbRaw || typeof pbRaw !== 'object' || Array.isArray(pbRaw)) {
    throw new Error('HostConfig.PortBindings must be an object.');
  }
  if (!epRaw || typeof epRaw !== 'object' || Array.isArray(epRaw)) {
    throw new Error('ExposedPorts must be an object.');
  }
  const pbEntries = Object.entries(pbRaw);
  const epKeys = Object.keys(epRaw);
  if (pbEntries.length < 1 || pbEntries.length > MAX_PORT_BINDINGS) {
    throw new Error(`PortBindings must declare 1 to ${MAX_PORT_BINDINGS} port(s).`);
  }
  const safePortBindings = {};
  const safeExposedPorts = {};
  for (const [portKey, bindings] of pbEntries) {
    const m = PORT_KEY_RE.exec(portKey);
    if (!m) throw new Error(`Invalid port key "${portKey}".`);
    const portNum = Number(m[1]);
    if (portNum < 1024 || portNum > 65535 || FORBIDDEN_DOCKER_HOST_PORTS.has(portNum)) {
      throw new Error(`Rejected host port ${portNum} (privileged or reserved).`);
    }
    if (!epKeys.includes(portKey)) {
      throw new Error(`Port ${portKey} missing from ExposedPorts.`);
    }
    if (!Array.isArray(bindings) || bindings.length !== 1) {
      throw new Error(`PortBindings["${portKey}"] must contain exactly one binding.`);
    }
    const b = bindings[0];
    if (!b || !IPV4_RE.test(String(b.HostIp || '')) || String(b.HostPort || '') !== String(portNum)) {
      throw new Error(`Invalid HostIp/HostPort binding for ${portKey}.`);
    }
    safePortBindings[portKey] = [{ HostIp: String(b.HostIp), HostPort: String(portNum) }];
    safeExposedPorts[portKey] = {};
  }
  for (const epKey of epKeys) {
    if (!(epKey in safePortBindings)) {
      throw new Error(`ExposedPorts includes unbound port "${epKey}".`);
    }
  }

  // Restart policy
  const rp = hc.RestartPolicy;
  if (
    !rp ||
    rp.Name !== 'on-failure' ||
    !Number.isInteger(rp.MaximumRetryCount) ||
    rp.MaximumRetryCount < 0 ||
    rp.MaximumRetryCount > 5
  ) {
    throw new Error('RestartPolicy must be { Name: "on-failure", MaximumRetryCount: 0..5 }.');
  }

  // Labels
  const labels = rawSpec.Labels;
  if (
    !labels ||
    labels['tm.hosting.managed'] !== 'true' ||
    labels['tm.hosting.server_id'] !== String(safeId)
  ) {
    throw new Error(`Container labels must enforce tm.hosting.managed=true and tm.hosting.server_id=${safeId}.`);
  }

  // Explicit Cmd validation (mandatory for Java images so containers never exit 0 with Cmd=null)
  const isJavaImage = rawSpec.Image.startsWith('eclipse-temurin:');
  let safeCmd;
  if (isJavaImage) {
    safeCmd = validateJavaStartupCmd(rawSpec.Cmd, memory);
  } else if (rawSpec.Cmd !== undefined && rawSpec.Cmd !== null) {
    throw new Error('Custom Cmd is not permitted for Bedrock containers.');
  }

  return {
    containerName: expectedName,
    body: {
      Image: rawSpec.Image,
      User: '1000:1000',
      WorkingDir: '/data',
      ...(safeCmd ? { Cmd: safeCmd } : {}),
      Env: safeEnv,
      ExposedPorts: safeExposedPorts,
      HostConfig: {
        Privileged: false,
        Memory: memory,
        MemorySwap: memory,
        NanoCpus: nanoCpus,
        PidsLimit: pidsLimit,
        SecurityOpt: ['no-new-privileges:true'],
        CapDrop: ['ALL'],
        CapAdd: [],
        OomKillDisable: false,
        ReadonlyRootfs: Boolean(hc.ReadonlyRootfs),
        NetworkMode: ISOLATED_DOCKER_NETWORK,
        Binds: [expectedBind],
        Mounts: [],
        Devices: [],
        PortBindings: safePortBindings,
        RestartPolicy: { Name: 'on-failure', MaximumRetryCount: rp.MaximumRetryCount },
      },
      Labels: {
        'tm.hosting.managed': 'true',
        'tm.hosting.server_id': String(safeId),
      },
    },
  };
}

/** Verifies an existing container is managed by TM HOSTING and belongs to the exact server ID */
async function verifyManagedContainer(containerRef, serverId, doDocker) {
  const res = await doDocker('GET', `/containers/${encodeURIComponent(containerRef)}/json`);
  if (res.status === 404) return { found: false };
  if (res.status !== 200 || !res.json) {
    throw new Error(`Unable to inspect container "${containerRef}" (HTTP ${res.status}).`);
  }
  const labels = res.json.Config?.Labels || {};
  if (labels['tm.hosting.managed'] !== 'true' || labels['tm.hosting.server_id'] !== String(serverId)) {
    throw new Error(`Refusing to modify unmanaged or cross-server container "${containerRef}".`);
  }
  return { found: true, container: res.json };
}

export function loadConfig(configPath = CONFIG_PATH, options = {}) {
  if (!fs.existsSync(configPath)) {
    throw new Error(
      `Missing config at ${configPath}. Run --register --panel=<HTTPS_URL> --name=<NODE_NAME> first.`
    );
  }
  if (options.enforceMode !== false && process.platform !== 'win32') {
    const st = fs.statSync(configPath);
    if ((st.mode & 0o077) !== 0) {
      throw new Error(`Insecure permissions on ${configPath}; expected mode 0600 (owner read/write only).`);
    }
  }
  const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  if (!raw.panelUrl || !raw.agentToken || !raw.nodeId) {
    throw new Error('Invalid TM Node Agent configuration file.');
  }
  const normalizedUrl = validateControlPlaneUrl(raw.panelUrl, options);
  if (!AGENT_TOKEN_RE.test(String(raw.agentToken))) {
    throw new Error('Invalid agentToken format in configuration file.');
  }
  return { ...raw, panelUrl: normalizedUrl };
}

function saveConfigSecurely(config, configPath = CONFIG_PATH) {
  const dir = path.dirname(configPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${configPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, JSON.stringify(config, null, 2), { mode: 0o600 });
  fs.chmodSync(tmpPath, 0o600);
  fs.renameSync(tmpPath, configPath);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRetryableStatus(status) {
  return status === 429 || status >= 500;
}

function isRedirectError(err) {
  const msg = `${err?.message || ''} ${err?.cause?.message || ''}`;
  return /redirect/i.test(msg);
}

function formatFetchError(err) {
  const base = err instanceof Error ? err.message : String(err);
  const cause = err && typeof err === 'object' ? err.cause : null;
  if (!cause) return base;
  const code = cause.code ? String(cause.code) : '';
  const detail = cause.message ? String(cause.message) : '';
  if (code || detail) {
    const extra = [code, detail].filter(Boolean).join(': ');
    return base.includes(extra) ? base : `${base} [${extra}]`;
  }
  return base;
}

/**
 * Outbound HTTPS JSON request helper with redirect:'error', AbortController timeout,
 * Connection:close (avoids stale proxy keep-alive socket resets), and bounded exponential retry/backoff.
 */
export async function apiJson(panelUrl, apiPath, options = {}, retryOptions = {}) {
  const base = validateControlPlaneUrl(panelUrl, { allowInsecureLocal: retryOptions.allowInsecureLocal });
  const timeoutMs = retryOptions.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const maxRetries = retryOptions.maxRetries ?? 2;
  const baseDelayMs = retryOptions.baseDelayMs ?? 400;
  const fetchImpl = retryOptions.fetchImpl || fetch;
  const url = `${base}${apiPath}`;

  let lastError = null;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error(`Request timed out after ${timeoutMs}ms`)), timeoutMs);
    try {
      const res = await fetchImpl(url, {
        ...options,
        redirect: 'error',
        signal: controller.signal,
        headers: {
          'Content-Type': 'application/json',
          Connection: 'close',
          ...(options.headers || {}),
        },
      });
      if (res.status >= 300 && res.status < 400) {
        const redirectErr = new Error(`Unexpected HTTP redirect (${res.status}) rejected for security.`);
        redirectErr.status = res.status;
        redirectErr.noRetry = true;
        throw redirectErr;
      }
      const text = await res.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = { message: text };
      }
      if (!res.ok) {
        const err = new Error(json?.error || json?.message || `HTTP ${res.status}`);
        err.status = res.status;
        if (isRetryableStatus(res.status) && attempt < maxRetries) {
          lastError = err;
          const jitter = Math.floor(Math.random() * 200);
          await sleep(Math.min(MAX_BACKOFF_MS, baseDelayMs * 2 ** attempt + jitter));
          continue;
        }
        throw err;
      }
      return json;
    } catch (err) {
      if (err?.noRetry || isRedirectError(err)) {
        const wrapped = isRedirectError(err) && !/redirect/i.test(String(err?.message || ''))
          ? new Error('Unexpected HTTP redirect rejected for security.')
          : (err instanceof Error ? err : new Error(String(err)));
        wrapped.noRetry = true;
        throw wrapped;
      }
      if (err?.status && !isRetryableStatus(err.status)) {
        throw err;
      }
      const detailedMsg = formatFetchError(err);
      lastError = err instanceof Error ? new Error(detailedMsg, { cause: err }) : new Error(detailedMsg);
      if (attempt < maxRetries) {
        const jitter = Math.floor(Math.random() * 200);
        await sleep(Math.min(MAX_BACKOFF_MS, baseDelayMs * 2 ** attempt + jitter));
        continue;
      }
      throw lastError;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError || new Error('Request failed');
}

async function readTokenFromStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8').trim();
}

async function registerNode(args) {
  const rawPanel = String(args.panel || '').trim();
  const panelUrl = validateControlPlaneUrl(rawPanel);
  let token = String(process.env.TM_REGISTRATION_TOKEN || '').trim();
  if (!token && args['token-stdin']) {
    token = await readTokenFromStdin();
  }
  if (!token && typeof args.token === 'string') {
    token = args.token.trim();
  }
  const nodeName = String(args.name || os.hostname()).trim().slice(0, 80);

  if (!token || !REGISTRATION_TOKEN_RE.test(token)) {
    throw new Error('Provide a valid one-time registration token (TM_REGISTRATION_TOKEN, --token-stdin, or --token=tmreg_...).');
  }

  let dockerVersion = '';
  try {
    const dv = await dockerRequest('GET', '/version');
    if (dv.status === 200 && dv.json?.Version) {
      dockerVersion = String(dv.json.Version);
    }
  } catch {
    dockerVersion = '';
  }

  const osName = readOsPrettyName();
  console.log(`Registering node "${nodeName}" with ${panelUrl}...`);
  const result = await apiJson(
    panelUrl,
    '/api/agent/register',
    {
      method: 'POST',
      body: JSON.stringify({
        registrationToken: token,
        nodeName,
        osName,
        agentVersion: AGENT_VERSION,
        dockerVersion,
      }),
    },
    { maxRetries: 0, timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS } // Never blindly retry non-idempotent token consumption
  );

  if (!AGENT_TOKEN_RE.test(String(result?.agentToken || ''))) {
    throw new Error('Control plane returned an unexpected credential format.');
  }

  saveConfigSecurely({
    panelUrl,
    nodeId: result.nodeId,
    nodeUuid: result.nodeUuid,
    agentToken: result.agentToken,
    registeredAt: new Date().toISOString(),
  });

  console.log(`Registered successfully as Node #${result.nodeId} (${result.nodeUuid}). Config saved with mode 0600.`);
}

async function checkDocker(doDocker = dockerRequest) {
  try {
    const [verRes, listRes] = await Promise.all([
      doDocker('GET', '/version'),
      doDocker('GET', '/containers/json?all=1'),
    ]);
    if (verRes.status !== 200) {
      return { healthy: false, version: '', containerCount: 0, runningContainers: 0 };
    }
    const containers = Array.isArray(listRes.json) ? listRes.json : [];
    const running = containers.filter((c) => c.State === 'running').length;
    return {
      healthy: true,
      version: String(verRes.json?.Version || ''),
      containerCount: containers.length,
      runningContainers: running,
    };
  } catch {
    return { healthy: false, version: '', containerCount: 0, runningContainers: 0 };
  }
}

export async function executeOperation(op, deps = {}) {
  const doDocker = deps.dockerRequest || dockerRequest;
  const serversRoot = deps.serversRoot || SERVERS_ROOT;
  const skipMkdir = Boolean(deps.skipMkdir);

  if (!ALLOWED_OPERATIONS.has(op?.operationType)) {
    return {
      status: 'failed',
      exitCode: 403,
      resultMessage: `Operation "${String(op?.operationType)}" rejected by agent allowlist.`,
    };
  }

  const p = op.payload || {};
  try {
    switch (op.operationType) {
      case 'docker.check': {
        const docker = await checkDocker(doDocker);
        return {
          status: docker.healthy ? 'completed' : 'failed',
          exitCode: docker.healthy ? 0 : 1,
          resultMessage: docker.healthy
            ? `Docker ${docker.version} healthy (${docker.runningContainers}/${docker.containerCount} running).`
            : 'Cannot reach local Docker Unix socket (/var/run/docker.sock).',
          meta: docker,
        };
      }

      case 'server.create':
      case 'server.repair': {
        const isRepair = op.operationType === 'server.repair';
        const serverId = Number(p.serverId ?? op.serverId);
        if (!Number.isInteger(serverId) || serverId <= 0) {
          throw new Error(`Missing valid serverId for ${op.operationType}.`);
        }

        // Validate EVERY container configuration field (including Java Cmd) BEFORE touching disk or Docker
        const validated = validateAndBuildSafeContainerBody(p.containerSpec, serverId, { serversRoot });
        const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
        const imageName = validated.body.Image;
        const isJavaImage = imageName.startsWith('eclipse-temurin:');
        const envMap = Object.fromEntries(
          validated.body.Env.map((e) => {
            const idx = e.indexOf('=');
            return [e.slice(0, idx), e.slice(idx + 1)];
          })
        );
        const software = String(p.software || envMap.TM_SOFTWARE || '').trim();
        const mcVersion = String(p.minecraftVersion || envMap.TM_MC_VERSION || '').trim();

        const existingCheck = await verifyManagedContainer(validated.containerName, serverId, doDocker);
        if (existingCheck.found && !isRepair) {
          const existingCmd = existingCheck.container?.Config?.Cmd;
          if (isJavaImage && (!Array.isArray(existingCmd) || existingCmd.length === 0)) {
            throw new Error(
              `Existing container ${validated.containerName} has no startup command (Cmd=null) and would exit immediately. Use Repair Container (server.repair) to safely recreate it without losing data in ${baseDir}.`
            );
          }
          const existingId = String(existingCheck.container?.Id || '').toLowerCase();
          const existingRunning = Boolean(existingCheck.container?.State?.Running);
          return {
            status: 'completed',
            exitCode: 0,
            resultMessage: `Container ${validated.containerName} (${existingId.slice(0, 12)}) already exists and is verified for server #${serverId} (${existingRunning ? 'running' : 'offline'}).`,
            meta: {
              containerId: existingId,
              containerName: validated.containerName,
              volumePath: baseDir,
              serverStatus: existingRunning ? 'running' : 'offline',
            },
          };
        }

        // Verify Docker image exists locally BEFORE touching disk or removing any existing container
        const imgRes = await doDocker('GET', `/images/${encodeURIComponent(imageName)}/json`);
        if (imgRes.status === 404) {
          throw new Error(
            `Docker image "${imageName}" is missing on this VPS. Pull it first (docker pull ${imageName}) and retry.`
          );
        }
        if (imgRes.status !== 200) {
          throw new Error(
            imgRes.json?.message || `Unable to verify Docker image "${imageName}" (HTTP ${imgRes.status}).`
          );
        }

        let volume = null;
        if (!skipMkdir) {
          volume = prepareServerVolume(baseDir, {
            serversRoot,
            fsOps: deps.fsOps,
            skipOwnership: Boolean(deps.skipOwnership),
          });
        }

        // Prepare Java server.jar & optional explicitly-accepted eula.txt inside persistent /data volume
        let jarSummary = '';
        if (isJavaImage && !deps.skipJarInstall) {
          try {
            const jarRes = await ensureJavaServerJar(baseDir, software, mcVersion, {
              fsOps: deps.fsOps,
              fetchFn: deps.fetchFn,
              skipOwnership: Boolean(deps.skipOwnership),
              minBytes: deps.minJarBytes,
              softwareBuild: p.softwareBuild,
            });
            jarSummary = jarRes.downloaded
              ? ` Installed ${software} ${mcVersion} build ${jarRes.build ?? 'latest'} (SHA-256 verified).`
              : ' Verified existing server.jar.';
            if (p.eulaAccepted === true) {
              syncEulaFile(baseDir, true, {
                fsOps: deps.fsOps,
                skipOwnership: Boolean(deps.skipOwnership),
              });
            }
          } catch (err) {
            if (volume && !isRepair) volume.cleanup();
            throw err;
          }
        }

        // For server.repair: remove ONLY the broken container (NEVER pass v=1 or touch host volume!)
        let replacedOldId = '';
        if (isRepair && existingCheck.found) {
          replacedOldId = String(existingCheck.container?.Id || '').toLowerCase();
          if (existingCheck.container?.State?.Running) {
            await doDocker('POST', `/containers/${encodeURIComponent(validated.containerName)}/stop?t=15`);
          }
          const rmRes = await doDocker('DELETE', `/containers/${encodeURIComponent(validated.containerName)}?force=true`);
          if (rmRes.status >= 400 && rmRes.status !== 404) {
            throw new Error(rmRes.json?.message || `Failed to remove old container ${validated.containerName} (HTTP ${rmRes.status}).`);
          }
        }

        let createRes;
        try {
          createRes = await doDocker(
            'POST',
            `/containers/create?name=${encodeURIComponent(validated.containerName)}`,
            validated.body
          );
          if (createRes.status === 409 && !isRepair) {
            const raceCheck = await verifyManagedContainer(validated.containerName, serverId, doDocker);
            if (!raceCheck.found) {
              throw new Error(
                createRes.json?.message || `Container name "${validated.containerName}" conflicted and could not be verified.`
              );
            }
            const raceId = String(raceCheck.container?.Id || '').toLowerCase();
            const raceRunning = Boolean(raceCheck.container?.State?.Running);
            return {
              status: 'completed',
              exitCode: 0,
              resultMessage: `Container ${validated.containerName} (${raceId.slice(0, 12)}) already exists and is verified for server #${serverId} (${raceRunning ? 'running' : 'offline'}).`,
              meta: {
                containerId: raceId,
                containerName: validated.containerName,
                volumePath: baseDir,
                serverStatus: raceRunning ? 'running' : 'offline',
              },
            };
          }
          if (createRes.status !== 201 && createRes.status !== 200) {
            throw new Error(createRes.json?.message || `Docker create failed (HTTP ${createRes.status}).`);
          }
        } catch (err) {
          if (volume && !isRepair) volume.cleanup();
          throw err;
        }

        const createdId = String(createRes.json?.Id || '').toLowerCase();
        if (!/^[a-f0-9]{12,64}$/.test(createdId)) {
          if (volume && !isRepair) volume.cleanup();
          throw new Error('Docker did not return a valid container ID after creation.');
        }

        const warnSuffix = volume?.modeWarning ? ` (${volume.modeWarning})` : '';
        const actionMsg = isRepair
          ? `Repaired container ${validated.containerName} (${replacedOldId ? `${replacedOldId.slice(0, 12)} -> ` : ''}${createdId.slice(0, 12)}) using ${imageName} with validated startup command; volume data preserved.`
          : `Created isolated container ${validated.containerName} (${createdId.slice(0, 12)}) using ${imageName}.`;
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `${actionMsg}${jarSummary}${warnSuffix}`,
          meta: {
            containerId: createdId,
            containerName: validated.containerName,
            volumePath: baseDir,
            serverStatus: 'offline',
          },
        };
      }

      case 'server.start':
      case 'server.stop':
      case 'server.restart':
      case 'server.kill': {
        const serverId = Number(op.serverId ?? p.serverId);
        const containerRef = validateContainerRefForServer(p.containerId || p.containerName, serverId);
        const check = await verifyManagedContainer(containerRef, serverId, doDocker);
        if (!check.found) {
          throw new Error(`Managed container "${containerRef}" not found for server #${serverId}. Retry provisioning to create it first.`);
        }

        const action = op.operationType.split('.')[1];
        const containerImg = String(check.container?.Config?.Image || '');
        const containerCmd = check.container?.Config?.Cmd;
        const isJavaContainer = containerImg.startsWith('eclipse-temurin:');
        const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });

        // Pre-flight checks before starting/restarting Java containers
        if ((action === 'start' || action === 'restart') && isJavaContainer) {
          if (!Array.isArray(containerCmd) || containerCmd.length === 0) {
            return {
              status: 'failed',
              exitCode: 78,
              resultMessage: `Container ${containerRef} has no startup command (Cmd=null) and would exit immediately with code 0. Click Repair Container to recreate it safely with a valid Java startup command while keeping /data files intact.`,
              meta: { serverStatus: 'offline' },
            };
          }
          if (!deps.skipJarCheck) {
            if (!isValidExistingJar(baseDir, { fsOps: deps.fsOps, minBytes: deps.minJarBytes })) {
              return {
                status: 'failed',
                exitCode: 1,
                resultMessage: `Missing or corrupt server.jar in ${baseDir}. Click Repair Container to download and verify the server JAR before starting.`,
                meta: { serverStatus: 'offline' },
              };
            }
          }
          if (!deps.skipEulaCheck) {
            const eulaState = syncEulaFile(baseDir, p.eulaAccepted === true, {
              fsOps: deps.fsOps,
              skipOwnership: Boolean(deps.skipOwnership),
            });
            if (!eulaState.accepted) {
              return {
                status: 'failed',
                exitCode: 1,
                resultMessage: 'Minecraft EULA has not been accepted yet. Accept the EULA (https://aka.ms/MinecraftEULA) in the control panel before starting this server.',
                meta: { serverStatus: 'offline' },
              };
            }
          }
        }

        const query = action === 'stop' ? '?t=15' : '';
        const res = await doDocker('POST', `/containers/${encodeURIComponent(containerRef)}/${action}${query}`);
        if (res.status >= 400 && res.status !== 304) {
          throw new Error(res.json?.message || `Docker ${action} failed (HTTP ${res.status}).`);
        }

        // For start/restart, run bounded startup health checks so early exits (code 0 or non-zero) are caught honestly
        let afterCheck = await verifyManagedContainer(containerRef, serverId, doDocker);
        let isRunning = Boolean(afterCheck.found && afterCheck.container?.State?.Running);
        let exitCode = Number(afterCheck.container?.State?.ExitCode ?? 0);

        if (action === 'start' || action === 'restart') {
          const delays = Array.isArray(deps.startupCheckDelaysMs)
            ? deps.startupCheckDelaysMs
            : [1000, 1500, 2000];
          const sleepFn = deps.sleepFn || ((ms) => new Promise((r) => setTimeout(r, ms)));
          for (const ms of delays) {
            if (!isRunning) break;
            if (ms > 0) await sleepFn(ms);
            afterCheck = await verifyManagedContainer(containerRef, serverId, doDocker);
            isRunning = Boolean(afterCheck.found && afterCheck.container?.State?.Running);
            exitCode = Number(afterCheck.container?.State?.ExitCode ?? 0);
          }

          // Tail and stream container logs so startup errors and "Done (" reach the console
          let logLines = [];
          try {
            const logRes = await doDocker(
              'GET',
              `/containers/${encodeURIComponent(containerRef)}/logs?stdout=true&stderr=true&tail=80`,
              undefined,
              { rawBuffer: true }
            );
            if (logRes.status === 200) {
              logLines = parseDockerLogsBuffer(logRes.buffer ?? logRes.text ?? '');
              if (typeof deps.onConsoleLine === 'function') {
                for (const line of logLines.slice(-25)) {
                  try {
                    await deps.onConsoleLine(serverId, line);
                  } catch {
                    // Console streaming must never fail lifecycle reporting
                  }
                }
              }
            }
          } catch {
            // Log tail failure should not mask container state check
          }

          const logSummary = summarizeStartupLogs(logLines);
          if (!isRunning) {
            const detail = logSummary ? ` Log tail: ${logSummary}` : '';
            return {
              status: 'failed',
              exitCode: exitCode || 1,
              resultMessage: `Container ${containerRef} exited after ${action} (exit code ${exitCode}).${detail}`,
              meta: { serverStatus: 'offline' },
            };
          }
          const readyHint = /Done \([^)]+\)!/i.test(logLines.join('\n')) ? ` (${logSummary})` : '';
          return {
            status: 'completed',
            exitCode: 0,
            resultMessage: `Docker container ${containerRef} ${action} confirmed running after startup health check.${readyHint}`,
            meta: { serverStatus: 'running' },
          };
        }

        const actualStatus = isRunning ? 'running' : 'offline';
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Docker container ${containerRef} ${action} completed (state: ${actualStatus}).`,
          meta: { serverStatus: actualStatus },
        };
      }

      case 'server.delete': {
        const serverId = Number(op.serverId ?? p.serverId);
        const containerRef = validateContainerRefForServer(p.containerId || p.containerName, serverId);
        const check = await verifyManagedContainer(containerRef, serverId, doDocker);
        if (check.found) {
          const res = await doDocker('DELETE', `/containers/${encodeURIComponent(containerRef)}?force=true`);
          if (res.status >= 400 && res.status !== 404) {
            throw new Error(res.json?.message || `Docker remove failed (HTTP ${res.status}).`);
          }
        }
        // Preserve server volume data unless explicitly purged out-of-band
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Removed container ${containerRef}. Server volume data preserved for safety.`,
        };
      }

      case 'files.list': {
        const fsOps = deps.fsOps || fs;
        const skipOwnership = Boolean(deps.skipOwnership);
        const serverId = Number(op.serverId ?? p.serverId);
        const relDir = String(p.directory || '/');
        const { baseDir, target } = resolveSafeServerPath(serverId, relDir, { serversRoot });
        try {
          const targetStat = fsOps.lstatSync(target);
          if (targetStat.isSymbolicLink() || !targetStat.isDirectory()) {
            throw new Error(`Path "${relDir}" is not a regular directory.`);
          }
        } catch (err) {
          if (err?.code === 'ENOENT') {
            return {
              status: 'completed',
              exitCode: 0,
              resultMessage: `Directory "${relDir}" is empty or not created yet.`,
              resultData: sanitizeResultDataForOp('files.list', { directory: relDir, entries: [] }),
            };
          }
          if (err && (err.code === 'EACCES' || err.code === 'EPERM') && !skipOwnership) {
            normalizeSharedDirSingle(baseDir, baseDir, fsOps, false);
            normalizeSharedDirSingle(path.dirname(target), baseDir, fsOps, false);
            normalizeSharedDirSingle(target, baseDir, fsOps, false);
            try {
              const retryStat = fsOps.lstatSync(target);
              if (retryStat.isSymbolicLink() || !retryStat.isDirectory()) {
                throw new Error(`Path "${relDir}" is not a regular directory.`);
              }
            } catch (retryErr) {
              if (retryErr?.code === 'ENOENT') {
                return {
                  status: 'completed',
                  exitCode: 0,
                  resultMessage: `Directory "${relDir}" is empty or not created yet.`,
                  resultData: sanitizeResultDataForOp('files.list', { directory: relDir, entries: [] }),
                };
              }
              throw formatVolumeAccessError(retryErr, target, baseDir, fsOps);
            }
          } else {
            throw formatVolumeAccessError(err, target, baseDir, fsOps);
          }
        }
        let names;
        try {
          names = fsOps.readdirSync(target);
        } catch (err) {
          if (err && (err.code === 'EACCES' || err.code === 'EPERM') && !skipOwnership) {
            // Non-recursively normalize baseDir (if needed) and target subdir (e.g. plugins/) using CAP_CHOWN-only
            normalizeSharedDirSingle(baseDir, baseDir, fsOps, false);
            normalizeSharedDirSingle(target, baseDir, fsOps, false);
            try {
              names = fsOps.readdirSync(target);
            } catch (retryErr) {
              throw formatVolumeAccessError(retryErr, target, baseDir, fsOps);
            }
          } else {
            throw formatVolumeAccessError(err, target, baseDir, fsOps);
          }
        }
        const entries = [];
        for (const name of names.slice(0, 500)) {
          if (target === baseDir && name === BACKUP_DIR_NAME) continue;
          const childAbs = path.join(target, name);
          let st;
          try {
            st = fsOps.lstatSync(childAbs);
          } catch {
            continue;
          }
          if (st.isSymbolicLink()) continue;
          const relPath = '/' + path.relative(baseDir, childAbs).split(path.sep).join('/');
          const isDir = st.isDirectory();
          const dotIdx = name.lastIndexOf('.');
          const extension = !isDir && dotIdx > 0 ? name.slice(dotIdx + 1).toLowerCase() : '';
          entries.push({
            name,
            path: relPath,
            type: isDir ? 'directory' : 'file',
            isDirectory: isDir,
            sizeBytes: st.isFile() ? st.size : 0,
            modifiedAt: st.mtime.toISOString(),
            extension,
            editable: st.isFile() && st.size <= MAX_FILE_READ_TEXT_BYTES && EDITABLE_EXT_RE.test(name),
          });
        }
        entries.sort((a, b) => (a.isDirectory === b.isDirectory ? a.name.localeCompare(b.name) : a.isDirectory ? -1 : 1));
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Listed ${entries.length} item(s) in ${relDir}.`,
          resultData: { directory: relDir, entries },
        };
      }

      case 'files.read': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const relPath = String(p.path || '');
        const encoding = p.encoding === 'base64' ? 'base64' : 'utf8';
        const { target } = resolveSafeServerPath(serverId, relPath, { serversRoot });
        const st = fsOps.lstatSync(target);
        if (st.isSymbolicLink() || !st.isFile()) {
          throw new Error('Target is not a regular file.');
        }
        const limit = encoding === 'base64' ? MAX_FILE_READ_BINARY_BYTES : MAX_FILE_READ_TEXT_BYTES;
        if (st.size > limit) {
          throw new Error(`File exceeds inline ${encoding === 'base64' ? 'download' : 'editor'} size limit (${Math.round(limit / 1024)} KB).`);
        }
        const buf = fsOps.readFileSync(target);
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Read ${relPath} (${buf.length} bytes).`,
          resultData:
            encoding === 'base64'
              ? { path: relPath, encoding, sizeBytes: buf.length, contentBase64: buf.toString('base64') }
              : { path: relPath, encoding, sizeBytes: buf.length, content: buf.toString('utf8') },
        };
      }

      case 'files.write': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const relPath = String(p.path || '');
        const { baseDir, target } = resolveSafeServerPath(serverId, relPath, { serversRoot });
        if (target === baseDir) throw new Error('Cannot overwrite server root directory.');
        const buf =
          p.encoding === 'base64'
            ? Buffer.from(String(p.contentBase64 || ''), 'base64')
            : Buffer.from(String(p.content ?? ''), 'utf8');
        if (buf.length > MAX_FILE_WRITE_BYTES) {
          throw new Error(`File exceeds maximum write limit (${MAX_FILE_WRITE_BYTES / (1024 * 1024)} MB).`);
        }
        ensureSafeDirChain(path.dirname(target), serverId, {
          fsOps,
          serversRoot,
          skipOwnership: Boolean(deps.skipOwnership),
        });
        writeOwnedFileAtomic(target, buf, {
          fsOps,
          skipOwnership: Boolean(deps.skipOwnership),
          baseDir,
          uid: VOLUME_OWNER_UID,
          gid: SERVER_GID,
          mode: MUTABLE_FILE_MODE,
        });
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Saved ${relPath} (${buf.length} bytes).`,
          resultData: { path: relPath, sizeBytes: buf.length },
        };
      }

      case 'files.mkdir': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const relPath = String(p.path || '');
        const { target } = resolveSafeServerPath(serverId, relPath, { serversRoot });
        ensureSafeDirChain(target, serverId, {
          fsOps,
          serversRoot,
          skipOwnership: Boolean(deps.skipOwnership),
        });
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Created folder ${relPath}.`,
          resultData: { path: relPath },
        };
      }

      case 'files.rename':
      case 'files.move': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const from = String(p.from || '');
        let to = String(p.to || '');
        const src = resolveSafeServerPath(serverId, from, { serversRoot });
        let dst = resolveSafeServerPath(serverId, to, { serversRoot });
        if (src.target === src.baseDir) {
          throw new Error('Cannot rename or move the server root directory.');
        }
        // For files.move, allow moving into an existing directory (e.g. /foo.jar -> /plugins becomes /plugins/foo.jar)
        if (op.operationType === 'files.move') {
          let dstIsDir = dst.target === dst.baseDir;
          if (!dstIsDir && fsOps.existsSync(dst.target)) {
            try {
              const dstStat = fsOps.lstatSync(dst.target);
              dstIsDir = !dstStat.isSymbolicLink() && dstStat.isDirectory();
            } catch {
              dstIsDir = false;
            }
          }
          if (dstIsDir) {
            const joinedRel = path.posix.join(to === '' ? '/' : to, path.basename(src.target));
            to = joinedRel.startsWith('/') ? joinedRel : `/${joinedRel}`;
            dst = resolveSafeServerPath(serverId, to, { serversRoot });
          }
        }
        if (dst.target === dst.baseDir) {
          throw new Error('Cannot rename or move over the server root directory.');
        }
        ensureSafeDirChain(path.dirname(dst.target), serverId, {
          fsOps,
          serversRoot,
          skipOwnership: Boolean(deps.skipOwnership),
        });
        try {
          fsOps.renameSync(src.target, dst.target);
        } catch (err) {
          throw formatVolumeAccessError(err, path.dirname(dst.target), dst.baseDir, fsOps);
        }
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Moved ${from} -> ${to}.`,
          resultData: sanitizeResultDataForOp(op.operationType, { from, to }),
        };
      }

      case 'files.copy': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const from = String(p.from || '');
        const to = String(p.to || '');
        const src = resolveSafeServerPath(serverId, from, { serversRoot });
        const dst = resolveSafeServerPath(serverId, to, { serversRoot });
        if (src.target === src.baseDir || dst.target === dst.baseDir) {
          throw new Error('Cannot copy the server root directory.');
        }
        ensureSafeDirChain(path.dirname(dst.target), serverId, {
          fsOps,
          serversRoot,
          skipOwnership: Boolean(deps.skipOwnership),
        });
        copyPathRecursiveSafe(src.target, dst.target, { fsOps, skipOwnership: Boolean(deps.skipOwnership) });
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Copied ${from} -> ${to}.`,
          resultData: { from, to },
        };
      }

      case 'files.duplicate': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const relPath = String(p.path || '');
        const src = resolveSafeServerPath(serverId, relPath, { serversRoot });
        if (src.target === src.baseDir) throw new Error('Cannot duplicate server root directory.');
        const ext = path.extname(src.target);
        const stem = path.basename(src.target, ext);
        const copyName = `${stem}-copy-${Date.now().toString(36)}${ext}`;
        const dstAbs = path.join(path.dirname(src.target), copyName);
        copyPathRecursiveSafe(src.target, dstAbs, { fsOps, skipOwnership: Boolean(deps.skipOwnership) });
        const relOut = '/' + path.relative(src.baseDir, dstAbs).split(path.sep).join('/');
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Duplicated ${relPath} -> ${relOut}.`,
          resultData: { path: relOut },
        };
      }

      case 'files.compress': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const dir = String(p.directory || '/');
        const rawName = path.basename(String(p.archiveName || 'archive.zip')).replace(/[^a-zA-Z0-9._-]/g, '_');
        const finalName = rawName.endsWith('.zip') ? rawName : `${rawName}.zip`;
        const relTargets = Array.isArray(p.paths) ? p.paths : [];
        if (relTargets.length === 0) throw new Error('Select at least one file or folder to compress.');
        const { baseDir, target: archiveDir } = resolveSafeServerPath(serverId, dir, { serversRoot });
        const entries = [];
        const state = { totalBytes: 0 };
        for (const r of relTargets) {
          const { target } = resolveSafeServerPath(serverId, String(r), { serversRoot });
          if (target === baseDir) continue;
          const relPrefix = path.relative(baseDir, target).split(path.sep).join('/');
          collectFilesRecursive(baseDir, target, relPrefix, entries, state, { fsOps });
        }
        if (entries.length === 0) throw new Error('No readable regular files matched for compression.');
        const zipBuf = buildZipArchiveBuffer(entries);
        ensureSafeDirChain(archiveDir, serverId, { fsOps, serversRoot, skipOwnership: Boolean(deps.skipOwnership) });
        const archiveAbs = path.join(archiveDir, finalName);
        writeOwnedFileAtomic(archiveAbs, zipBuf, {
          fsOps,
          skipOwnership: Boolean(deps.skipOwnership),
          baseDir,
          uid: VOLUME_OWNER_UID,
          gid: SERVER_GID,
          mode: MUTABLE_FILE_MODE,
        });
        const relOut = '/' + path.relative(baseDir, archiveAbs).split(path.sep).join('/');
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Compressed ${entries.length} file(s) into ${relOut} (${zipBuf.length} bytes).`,
          resultData: {
            archivePath: relOut,
            sizeBytes: zipBuf.length,
            fileCount: entries.length,
            checksum: crypto.createHash('sha256').update(zipBuf).digest('hex'),
          },
        };
      }

      case 'files.extract': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const relPath = String(p.path || '');
        const dest = String(p.destination || '/');
        const { target } = resolveSafeServerPath(serverId, relPath, { serversRoot });
        const st = fsOps.lstatSync(target);
        if (st.isSymbolicLink() || !st.isFile() || !relPath.toLowerCase().endsWith('.zip')) {
          throw new Error('Only regular .zip archives inside the server volume can be extracted.');
        }
        if (st.size > MAX_BACKUP_BYTES) {
          throw new Error('Archive exceeds maximum extraction size.');
        }
        const zipBuf = fsOps.readFileSync(target);
        const res = extractZipArchiveSafely(zipBuf, serverId, dest, {
          fsOps,
          serversRoot,
          skipOwnership: Boolean(deps.skipOwnership),
        });
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Extracted ${res.extractedCount} file(s) safely into ${dest}.`,
          resultData: { destination: dest, extractedCount: res.extractedCount },
        };
      }

      case 'files.delete': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const rawPaths = Array.isArray(p.paths) ? p.paths : [];
        if (rawPaths.length === 0) throw new Error('Specify at least one path to delete.');
        let deleted = 0;
        for (const r of rawPaths) {
          const { baseDir, target } = resolveSafeServerPath(serverId, String(r), { serversRoot });
          if (target === baseDir) throw new Error('Refusing to delete server root directory.');
          if (fsOps.existsSync(target)) {
            fsOps.rmSync(target, { recursive: true, force: false });
            deleted++;
          }
        }
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Deleted ${deleted} item(s).`,
          resultData: { deleted },
        };
      }

      case 'backup.create': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const backupId = Number(p.backupId || 0);
        const scope = String(p.scope || 'full').toLowerCase();
        const reqFormat = String(p.format || 'zip').toLowerCase();
        const archiveFormat = ['zip', 'tar', 'tar.gz', 'tar.zst'].includes(reqFormat) ? reqFormat : 'zip';
        if (archiveFormat === 'tar.zst' && typeof zlib.zstdCompressSync !== 'function') {
          throw new Error('TAR.ZST backup creation requires Node 22.15+ Zstandard support. Choose ZIP or TAR.GZ.');
        }

        const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
        if (!fsOps.existsSync(baseDir)) {
          throw new Error(`Server volume ${baseDir} does not exist yet.`);
        }

        // Non-recursively normalize pre-existing server root (e.g. boxd:boxd 0750 -> 0:1000 0770)
        // using CAP_CHOWN-only BEFORE reading files or creating .tm-backups. Never touches existing data.
        const skipOwnership = Boolean(deps.skipOwnership);
        if (!skipOwnership) {
          const baseStat = fsOps.lstatSync(baseDir);
          if (baseStat.isSymbolicLink() || !baseStat.isDirectory()) {
            throw new Error(`Server volume ${baseDir} is not a regular directory.`);
          }
          const basePerm = baseStat.mode & 0o777;
          if (baseStat.uid !== VOLUME_OWNER_UID || baseStat.gid !== SERVER_GID || basePerm !== VOLUME_DIR_MODE) {
            prepareServerVolume(baseDir, {
              fsOps,
              serversRoot,
              uid: VOLUME_OWNER_UID,
              gid: SERVER_GID,
              skipOwnership: false,
            });
          }
        }

        const scopeTargets =
          scope === 'world'
            ? ['world', 'world_nether', 'world_the_end']
            : scope === 'plugins'
            ? ['plugins', 'mods']
            : scope === 'config'
            ? ['server.properties', 'bukkit.yml', 'spigot.yml', 'paper-global.yml', 'paper-world-defaults.yml', 'config', 'ops.json', 'whitelist.json']
            : ['.'];

        const entries = [];
        const skippedPaths = [];
        const state = { totalBytes: 0 };
        for (const rel of scopeTargets) {
          const { target } = resolveSafeServerPath(serverId, rel, { serversRoot });
          if (!fsOps.existsSync(target)) continue;
          const relPrefix = target === baseDir ? '' : path.relative(baseDir, target).split(path.sep).join('/');
          collectFilesRecursive(baseDir, target, relPrefix, entries, state, {
            fsOps,
            skipBackups: true,
            skipOwnership,
            maxTotalBytes: MAX_BACKUP_BYTES,
            skippedPaths,
          });
        }
        if (entries.length === 0) {
          if (skippedPaths.length > 0) {
            const first = skippedPaths[0];
            throw formatVolumeAccessError(first.err, first.absPath, baseDir, fsOps);
          }
          throw new Error(`No files found matching backup scope "${scope}".`);
        }

        let archiveBuf;
        let ext = '.zip';
        if (archiveFormat === 'zip') {
          archiveBuf = buildZipArchiveBuffer(entries);
          ext = '.zip';
        } else if (archiveFormat === 'tar') {
          archiveBuf = buildTarArchiveBuffer(entries);
          ext = '.tar';
        } else if (archiveFormat === 'tar.gz') {
          archiveBuf = zlib.gzipSync(buildTarArchiveBuffer(entries), { level: 6 });
          ext = '.tar.gz';
        } else {
          archiveBuf = zlib.zstdCompressSync(buildTarArchiveBuffer(entries));
          ext = '.tar.zst';
        }

        const checksum = crypto.createHash('sha256').update(archiveBuf).digest('hex');
        const fileName = `backup-${backupId || 'snap'}-${Date.now()}${ext}`;
        const backupsDir = path.join(baseDir, BACKUP_DIR_NAME);
        let relArchivePath = `${BACKUP_DIR_NAME}/${fileName}`;
        let usedFallbackStore = false;

        try {
          ensureSafeDirChain(backupsDir, serverId, {
            fsOps,
            serversRoot,
            skipOwnership,
            agentOnly: true,
          });
          const archiveAbs = path.join(backupsDir, fileName);
          writeOwnedFileAtomic(archiveAbs, archiveBuf, {
            fsOps,
            skipOwnership,
            baseDir,
            uid: VOLUME_OWNER_UID,
            gid: VOLUME_OWNER_UID,
            mode: BACKUP_FILE_MODE,
          });
        } catch (primaryErr) {
          if (primaryErr && (primaryErr.code === 'EACCES' || primaryErr.code === 'EPERM')) {
            // Fall back safely to agent-private store outside container bind mount (0:0 0700 / 0600)
            const fb = getAgentFallbackBackupDir(serverId, serversRoot);
            let storedInAlt = false;
            try {
              ensureAgentOnlyDir(fb.storeRoot, fsOps, skipOwnership);
              ensureAgentOnlyDir(fb.dir, fsOps, skipOwnership);
              const fbAbs = path.join(fb.dir, fileName);
              writeOwnedFileAtomic(fbAbs, archiveBuf, {
                fsOps,
                skipOwnership,
                baseDir: fb.dir,
                uid: VOLUME_OWNER_UID,
                gid: VOLUME_OWNER_UID,
                mode: BACKUP_FILE_MODE,
              });
            } catch (fbErr) {
              if (fbErr && (fbErr.code === 'EACCES' || fbErr.code === 'EPERM')) {
                try {
                  ensureAgentOnlyDir(fb.altStoreRoot, fsOps, skipOwnership);
                  ensureAgentOnlyDir(fb.altDir, fsOps, skipOwnership);
                  const altAbs = path.join(fb.altDir, fileName);
                  writeOwnedFileAtomic(altAbs, archiveBuf, {
                    fsOps,
                    skipOwnership,
                    baseDir: fb.altDir,
                    uid: VOLUME_OWNER_UID,
                    gid: VOLUME_OWNER_UID,
                    mode: BACKUP_FILE_MODE,
                  });
                  storedInAlt = true;
                } catch (altErr) {
                  throw formatVolumeAccessError(altErr, fb.altStoreRoot, baseDir, fsOps);
                }
              } else {
                throw fbErr;
              }
            }
            relArchivePath = `agent-store:tm-srv-${serverId}/${fileName}`;
            usedFallbackStore = true;
            void storedInAlt;
          } else {
            throw primaryErr;
          }
        }

        const warnNotes = [];
        if (skippedPaths.length > 0) {
          warnNotes.push(`skipped ${skippedPaths.length} unreadable item(s): ${skippedPaths.slice(0, 3).map((s) => s.path).join(', ')}`);
        }
        if (usedFallbackStore) {
          warnNotes.push('stored in agent-private backup store due to volume .tm-backups permissions');
        }
        const warnSuffix = warnNotes.length > 0 ? ` [note: ${warnNotes.join('; ')}]` : '';

        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `Created verified ${scope} ${archiveFormat.toUpperCase()} backup (${entries.length} files, ${archiveBuf.length} bytes, SHA-256 ${checksum.slice(0, 12)}...)${warnSuffix}.`,
          meta: {
            ...(backupId ? { backupId } : {}),
            sizeBytes: archiveBuf.length,
            checksum,
            archiveFormat,
            archivePath: relArchivePath,
            fileCount: entries.length,
          },
        };
      }

      case 'backup.restore': {
        const fsOps = deps.fsOps || fs;
        const serverId = Number(op.serverId ?? p.serverId);
        const restoreBackupId = Number(p.backupId || 0);
        const archiveSource = String(p.archiveSource || 'vps_local').trim();
        const archiveRel = String(p.archivePath || '').trim();
        const isControlPlaneDelivery = archiveSource === 'control_plane';
        const restoreMaxBytes = Number.isFinite(Number(deps.maxBackupBytes)) && Number(deps.maxBackupBytes) > 0
          ? Number(deps.maxBackupBytes)
          : MAX_BACKUP_BYTES;

        let target = null;
        let downloadedTempPath = null;
        let cleanupTemp = () => {};
        let deliveryFormatHint = String(p.archiveFormat || archiveRel || '').toLowerCase();
        let effectiveExpectedChecksum = typeof p.expectedChecksum === 'string' ? p.expectedChecksum.trim().toLowerCase() : '';
        let effectiveExpectedSizeBytes = Number(p.expectedSizeBytes || 0);

        if (isControlPlaneDelivery) {
          const downloadPath = String(p.downloadPath || '').trim();
          if (!/^\/api\/agent\/operations\/\d+\/restore-archive$/.test(downloadPath)) {
            return {
              status: 'failed',
              exitCode: 400,
              resultMessage: 'Invalid control-plane restore archive download path.',
            };
          }
          const panelUrl = String(deps.panelUrl || '').trim();
          const authHeaders = deps.authHeaders || {};
          const fetchFn = deps.fetchImpl || fetch;
          if (!panelUrl) {
            return {
              status: 'failed',
              exitCode: 500,
              resultMessage: 'Control-plane URL is unavailable for downloading backup archive.',
            };
          }

          let stageDir;
          try {
            const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
            const volBackupDir = path.join(baseDir, BACKUP_DIR_NAME);
            ensureAgentOnlyDir(volBackupDir, fsOps, Boolean(deps.skipOwnership));
            stageDir = volBackupDir;
          } catch (err) {
            if (err?.code === 'EACCES' || err?.code === 'EPERM') {
              const fb = getAgentFallbackBackupDir(serverId, serversRoot);
              ensureAgentOnlyDir(fb.storeRoot, fsOps, Boolean(deps.skipOwnership));
              ensureAgentOnlyDir(fb.dir, fsOps, Boolean(deps.skipOwnership));
              stageDir = fb.dir;
            } else {
              throw err;
            }
          }

          const tmpName = `.restore-dl-${Date.now()}-${crypto.randomBytes(6).toString('hex')}.bin`;
          downloadedTempPath = path.join(stageDir, tmpName);
          cleanupTemp = () => {
            if (!downloadedTempPath) return;
            try {
              if (fsOps.existsSync(downloadedTempPath)) fsOps.unlinkSync(downloadedTempPath);
            } catch {
              // Best-effort cleanup of temp download
            }
          };

          const url = `${panelUrl.replace(/\/+$/, '')}${downloadPath}`;
          const controller = new AbortController();
          const timeoutTimer = setTimeout(() => controller.abort(), Number(deps.restoreDownloadTimeoutMs || 180_000));
          try {
            const resp = await fetchFn(url, {
              method: 'GET',
              headers: {
                ...authHeaders,
                Connection: 'close',
              },
              redirect: 'error',
              signal: controller.signal,
            });
            if (!resp.ok) {
              let errText = `HTTP ${resp.status}`;
              try {
                const body = await resp.json();
                if (body && typeof body.error === 'string') errText = body.error;
              } catch {
                // Keep HTTP status fallback
              }
              return {
                status: 'failed',
                exitCode: resp.status >= 400 && resp.status < 600 ? resp.status : 500,
                resultMessage: `Failed to download backup archive from control plane: ${errText}`,
              };
            }

            const hdrFmt = resp.headers?.get?.('x-tm-archive-format') || '';
            const hdrSha = (resp.headers?.get?.('x-tm-archive-sha256') || '').trim().toLowerCase();
            const hdrSizeRaw = resp.headers?.get?.('x-tm-archive-size') || resp.headers?.get?.('content-length') || '';
            const hdrSize = hdrSizeRaw ? Number(hdrSizeRaw) : 0;
            const convertedFrom = (resp.headers?.get?.('x-tm-converted-from') || '').trim().toLowerCase();

            if (hdrFmt) deliveryFormatHint = hdrFmt.toLowerCase();
            if (Number.isInteger(hdrSize) && hdrSize > restoreMaxBytes) {
              return {
                status: 'failed',
                exitCode: 413,
                resultMessage: `Downloaded backup archive (${hdrSize} bytes) exceeds safe restore limit (${restoreMaxBytes} bytes). Configure TM_MAX_BACKUP_BYTES if the host has sufficient RAM.`,
              };
            }

            // Stream chunks directly to private 0600 temp file while computing SHA-256
            const hash = crypto.createHash('sha256');
            let totalWritten = 0;
            const fd = fsOps.openSync(downloadedTempPath, 'w', 0o600);
            try {
              if (resp.body && typeof resp.body.getReader === 'function') {
                const reader = resp.body.getReader();
                while (true) {
                  const { done, value } = await reader.read();
                  if (done) break;
                  const buf = Buffer.from(value);
                  totalWritten += buf.length;
                  if (totalWritten > restoreMaxBytes) {
                    return {
                      status: 'failed',
                      exitCode: 413,
                      resultMessage: `Downloaded backup archive exceeded safe restore limit (${restoreMaxBytes} bytes).`,
                    };
                  }
                  hash.update(buf);
                  let off = 0;
                  while (off < buf.length) {
                    off += fsOps.writeSync(fd, buf, off, buf.length - off);
                  }
                }
              } else {
                const ab = await resp.arrayBuffer();
                const buf = Buffer.from(ab);
                if (buf.length > restoreMaxBytes) {
                  return {
                    status: 'failed',
                    exitCode: 413,
                    resultMessage: `Downloaded backup archive exceeded safe restore limit (${restoreMaxBytes} bytes).`,
                  };
                }
                totalWritten = buf.length;
                hash.update(buf);
                let off = 0;
                while (off < buf.length) {
                  off += fsOps.writeSync(fd, buf, off, buf.length - off);
                }
              }
              if (typeof fsOps.fsyncSync === 'function') fsOps.fsyncSync(fd);
            } finally {
              fsOps.closeSync(fd);
            }

            const downloadedSha = hash.digest('hex');
            if (totalWritten <= 0) {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Control plane returned an empty backup archive (0 bytes).',
              };
            }
            if (Number.isInteger(hdrSize) && hdrSize > 0 && totalWritten !== hdrSize) {
              return {
                status: 'failed',
                exitCode: 409,
                resultMessage: `Restore download truncated: expected ${hdrSize} bytes, received ${totalWritten} bytes. Restore aborted safely.`,
              };
            }
            if (hdrSha && /^[a-f0-9]{64}$/.test(hdrSha) && downloadedSha !== hdrSha) {
              return {
                status: 'failed',
                exitCode: 409,
                resultMessage: `Restore download SHA-256 mismatch: expected ${hdrSha.slice(0, 12)}..., got ${downloadedSha.slice(0, 12)}.... Restore aborted safely.`,
              };
            }
            // When archive was NOT converted (streamed verbatim), enforce original expectedChecksum & expectedSizeBytes too
            if (!convertedFrom && effectiveExpectedChecksum && /^[a-f0-9]{64}$/.test(effectiveExpectedChecksum) && downloadedSha !== effectiveExpectedChecksum) {
              return {
                status: 'failed',
                exitCode: 409,
                resultMessage: `Downloaded archive SHA-256 does not match backup record (${effectiveExpectedChecksum.slice(0, 12)}... vs ${downloadedSha.slice(0, 12)}...). Restore aborted safely.`,
              };
            }
            if (convertedFrom || hdrSha) {
              effectiveExpectedChecksum = hdrSha || downloadedSha;
              effectiveExpectedSizeBytes = totalWritten;
            }
            target = downloadedTempPath;
          } catch (dlErr) {
            cleanupTemp();
            return {
              status: 'failed',
              exitCode: 502,
              resultMessage: `Control-plane archive download failed: ${dlErr instanceof Error ? dlErr.message : String(dlErr)}`,
            };
          } finally {
            clearTimeout(timeoutTimer);
            if (target !== downloadedTempPath) {
              cleanupTemp();
            }
          }
        } else {
          if (!archiveRel) {
            return {
              status: 'failed',
              exitCode: 400,
              resultMessage: 'Backup archive path is missing. Re-create or upload a valid backup first.',
            };
          }
          if (archiveRel.startsWith('local:')) {
            return {
              status: 'failed',
              exitCode: 409,
              resultMessage: `Archive "${archiveRel}" is stored on the control plane without a download path. Re-queue Restore from the TM HOSTING panel to stream it securely.`,
            };
          }

          if (archiveRel.startsWith(`agent-store:tm-srv-${serverId}/`)) {
            const fname = archiveRel.slice(`agent-store:tm-srv-${serverId}/`.length);
            if (!/^backup-[a-zA-Z0-9._-]+$/.test(fname) || fname.includes('..')) {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Invalid agent backup store filename.',
              };
            }
            const fb = getAgentFallbackBackupDir(serverId, serversRoot);
            const candidate1 = path.resolve(fb.dir, fname);
            const candidate2 = path.resolve(fb.altDir, fname);
            if (!candidate1.startsWith(fb.dir + path.sep) || !candidate2.startsWith(fb.altDir + path.sep)) {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Backup path escaped agent backup store.',
              };
            }
            let useCandidate1 = false;
            try {
              fsOps.lstatSync(candidate1);
              useCandidate1 = true;
            } catch (err) {
              if (err?.code !== 'ENOENT') throw err;
            }
            target = useCandidate1 ? candidate1 : candidate2;
          } else {
            target = resolveSafeServerPath(serverId, archiveRel, { serversRoot }).target;
          }
        }

        try {
          // Pre-flight verification BEFORE running pre-restore snapshot or touching /data
          let archiveStat;
          try {
            archiveStat = fsOps.lstatSync(target);
          } catch (err) {
            if (err?.code === 'ENOENT') {
              return {
                status: 'failed',
                exitCode: 404,
                resultMessage: `Backup archive "${archiveRel || target}" was not found at ${target}.`,
              };
            }
            if (err?.code === 'EACCES' || err?.code === 'EPERM') {
              const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
              throw formatVolumeAccessError(err, target, baseDir, fsOps);
            }
            throw err;
          }

          if (archiveStat.isSymbolicLink() || !archiveStat.isFile()) {
            return {
              status: 'failed',
              exitCode: 400,
              resultMessage: `Backup archive "${archiveRel || target}" is a symlink or non-regular file and was rejected.`,
            };
          }
          if (archiveStat.size <= 0) {
            return {
              status: 'failed',
              exitCode: 400,
              resultMessage: `Backup archive "${archiveRel || target}" is empty (0 bytes).`,
            };
          }
          if (archiveStat.size > restoreMaxBytes) {
            return {
              status: 'failed',
              exitCode: 413,
              resultMessage: `Backup archive "${archiveRel || target}" (${archiveStat.size} bytes) exceeds the safe restore memory limit (${restoreMaxBytes} bytes). Configure TM_MAX_BACKUP_BYTES if the host has sufficient RAM.`,
            };
          }
          if (Number.isInteger(effectiveExpectedSizeBytes) && effectiveExpectedSizeBytes > 0 && archiveStat.size !== effectiveExpectedSizeBytes) {
            return {
              status: 'failed',
              exitCode: 409,
              resultMessage: `Backup archive size mismatch before restore: expected ${effectiveExpectedSizeBytes} bytes, found ${archiveStat.size} bytes at ${archiveRel || target}. Restore aborted safely.`,
            };
          }

          const archiveBuf = fsOps.readFileSync(target);
          if (archiveBuf.length !== archiveStat.size) {
            return {
              status: 'failed',
              exitCode: 409,
              resultMessage: `Backup archive changed while reading (${archiveBuf.length} vs ${archiveStat.size} bytes). Restore aborted safely.`,
            };
          }

          const actualChecksum = crypto.createHash('sha256').update(archiveBuf).digest('hex');
          if (effectiveExpectedChecksum && /^[a-f0-9]{64}$/.test(effectiveExpectedChecksum) && actualChecksum !== effectiveExpectedChecksum) {
            return {
              status: 'failed',
              exitCode: 409,
              resultMessage: `Backup archive SHA-256 mismatch before restore: expected ${effectiveExpectedChecksum.slice(0, 12)}..., found ${actualChecksum.slice(0, 12)}.... Restore aborted safely.`,
            };
          }

          const isZip = archiveBuf.length >= 4 && archiveBuf[0] === 0x50 && archiveBuf[1] === 0x4b;
          const isGzip = archiveBuf.length >= 2 && archiveBuf[0] === 0x1f && archiveBuf[1] === 0x8b;
          const isZstd =
            archiveBuf.length >= 4 &&
            archiveBuf[0] === 0x28 &&
            archiveBuf[1] === 0xb5 &&
            archiveBuf[2] === 0x2f &&
            archiveBuf[3] === 0xfd;
          const isTar = archiveBuf.length >= 512 && archiveBuf.subarray(257, 262).toString('ascii') === 'ustar';
          let preDecodedTar = null;
          if (isGzip) {
            preDecodedTar = zlib.gunzipSync(archiveBuf, { maxOutputLength: MAX_ZIP_UNCOMPRESSED_BYTES });
            if (preDecodedTar.length < 512 || preDecodedTar.subarray(257, 262).toString('ascii') !== 'ustar') {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Single-file .gz payload cannot be auto-restored into /data root without a target filename.',
              };
            }
          } else if (isZstd) {
            if (typeof zlib.zstdDecompressSync !== 'function') {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Zstandard restore requires Node 22.15+ on the VPS node. Export this backup as ZIP or TAR.GZ first.',
              };
            }
            preDecodedTar = zlib.zstdDecompressSync(archiveBuf, { maxOutputLength: MAX_ZIP_UNCOMPRESSED_BYTES });
            if (preDecodedTar.length < 512 || preDecodedTar.subarray(257, 262).toString('ascii') !== 'ustar') {
              return {
                status: 'failed',
                exitCode: 400,
                resultMessage: 'Single-file .zst payload cannot be auto-restored into /data root without a target filename.',
              };
            }
          } else if (!isZip && !isTar) {
            return {
              status: 'failed',
              exitCode: 400,
              resultMessage: `Unsupported VPS restore format for "${path.basename(deliveryFormatHint || archiveRel)}". Export/convert it to ZIP, TAR, TAR.GZ, or TAR.ZST first.`,
            };
          }

          // Optional atomic pre-restore snapshot created AFTER archive integrity check and BEFORE overwriting any file
          let preRestoreNote = '';
          let preRestoreMeta = null;
          if (p.createPreRestoreBackup && Number.isInteger(Number(p.preRestoreBackupId)) && Number(p.preRestoreBackupId) > 0) {
            const preBackupId = Number(p.preRestoreBackupId);
            const preRes = await executeOperation(
              {
                operationType: 'backup.create',
                serverId,
                payload: {
                  serverId,
                  backupId: preBackupId,
                  scope: 'full',
                  format: 'zip',
                },
              },
              deps
            );
            if (preRes.status !== 'completed') {
              return {
                status: 'failed',
                exitCode: 1,
                resultMessage: `Restore aborted safely because automatic pre-restore backup failed: ${preRes.resultMessage}`,
              };
            }
            preRestoreMeta = preRes.meta || null;
            preRestoreNote = ` Pre-restore safety snapshot #${preBackupId} saved first.`;
          }

          let extracted;
          if (isZip) {
            extracted = extractZipArchiveSafely(archiveBuf, serverId, '/', {
              fsOps,
              serversRoot,
              skipOwnership: Boolean(deps.skipOwnership),
            });
          } else if (preDecodedTar) {
            extracted = extractTarBufferSafely(preDecodedTar, serverId, '/', {
              fsOps,
              serversRoot,
              skipOwnership: Boolean(deps.skipOwnership),
            });
          } else {
            extracted = extractTarBufferSafely(archiveBuf, serverId, '/', {
              fsOps,
              serversRoot,
              skipOwnership: Boolean(deps.skipOwnership),
            });
          }

          const meta = {
            ...(restoreBackupId > 0 ? { backupId: restoreBackupId } : {}),
            restoredFiles: extracted.extractedCount,
            ...(preRestoreMeta
              ? {
                  preRestoreBackupId: Number(p.preRestoreBackupId),
                  preRestoreSizeBytes: preRestoreMeta.sizeBytes,
                  preRestoreChecksum: preRestoreMeta.checksum,
                  preRestoreArchivePath: preRestoreMeta.archivePath,
                }
              : {}),
          };

          const sourceDesc = isControlPlaneDelivery
            ? `control-plane delivery (${String(p.sourceArchiveFormat || deliveryFormatHint).toUpperCase()})`
            : archiveRel;
          return {
            status: 'completed',
            exitCode: 0,
            resultMessage: `Verified SHA-256 (${actualChecksum.slice(0, 12)}..., ${archiveStat.size} bytes) and restored ${extracted.extractedCount} file(s) from ${sourceDesc} safely into /data.${preRestoreNote}`,
            meta,
          };
        } finally {
          cleanupTemp();
        }
      }

      case 'agent.update':
        return {
          status: 'completed',
          exitCode: 0,
          resultMessage: `TM Node Agent v${AGENT_VERSION} verified. Re-run install.sh over HTTPS to upgrade with checksum verification.`,
        };

      default:
        return {
          status: 'failed',
          exitCode: 400,
          resultMessage: `Unsupported operation: ${op.operationType}`,
        };
    }
  } catch (err) {
    let finalErr = err;
    if (err && (err.code === 'EACCES' || err.code === 'EPERM')) {
      const serverId = Number(op.serverId ?? op.payload?.serverId);
      if (Number.isInteger(serverId) && serverId > 0) {
        try {
          const { baseDir } = resolveSafeServerPath(serverId, '', { serversRoot });
          finalErr = formatVolumeAccessError(err, baseDir, baseDir, deps.fsOps || fs);
        } catch {
          // Preserve original error
        }
      }
    }
    return {
      status: 'failed',
      exitCode: 1,
      resultMessage: finalErr instanceof Error ? finalErr.message : String(finalErr),
    };
  }
}

/**
 * Processes a batch of claimed operations independently so one failed /result POST
 * does not prevent remaining operations from executing and reporting back.
 */
export async function processOperationBatch(ops, deps = {}) {
  const execOp = deps.executeOperation || executeOperation;
  const reportResult = deps.reportResult;
  const logger = deps.logger || console;
  let reported = 0;
  let failedReports = 0;
  let transientReportFailures = 0;
  let authFailed = false;

  for (const op of ops) {
    let result;
    try {
      result = await execOp(op);
      if (result && typeof result === 'object' && result.resultData !== undefined) {
        const sanitizedData = sanitizeResultDataForOp(op?.operationType, result.resultData);
        result = { ...result };
        if (sanitizedData !== undefined) {
          result.resultData = sanitizedData;
        } else {
          delete result.resultData;
        }
      }
    } catch (err) {
      result = {
        status: 'failed',
        exitCode: 1,
        resultMessage: err instanceof Error ? err.message : String(err),
      };
    }

    try {
      await reportResult(op, result);
      reported++;
    } catch (err) {
      if (err?.status === 401 || err?.status === 403) {
        authFailed = true;
        break;
      }
      failedReports++;
      const status = Number(err?.status || 0);
      if (!status || status >= 500 || status === 429) {
        transientReportFailures++;
      }
      logger.error(
        `[operation result error] op #${op?.id} (${op?.operationType || 'unknown'})${status ? ` [HTTP ${status}]` : ''}: ${err instanceof Error ? err.message : err}`
      );
    }
  }

  return { reported, failedReports, transientReportFailures, authFailed };
}

export async function runDaemon(deps = {}) {
  validateDockerSocketPath(DOCKER_SOCKET);
  const cfg = deps.config || loadConfig();
  const authHeaders = { Authorization: `Bearer ${cfg.agentToken}` };
  const osName = deps.osName || readOsPrettyName();
  const callApi = deps.apiJson || apiJson;
  const getDocker = deps.checkDocker || checkDocker;
  const setTimer = deps.setInterval || setInterval;
  const clearTimer = deps.clearInterval || clearInterval;
  const exitFn = deps.exitFn || ((code) => process.exit(code));
  const hbIntervalMs = deps.heartbeatIntervalMs ?? HEARTBEAT_INTERVAL_MS;
  const pollIntervalMs = deps.pollIntervalMs ?? POLL_INTERVAL_MS;
  const logger = deps.logger || console;

  logger.log(`TM Node Agent v${AGENT_VERSION} starting for Node #${cfg.nodeId} (${cfg.panelUrl})`);

  let credentialRevoked = false;
  let hbInFlight = false;
  let pollInFlight = false;
  let hbFailures = 0;
  let pollFailures = 0;
  let nextHbAt = 0;
  let nextPollAt = 0;
  let hbTimer = null;
  let pollTimer = null;

  const stopForAuthFailure = () => {
    if (credentialRevoked) return;
    credentialRevoked = true;
    if (hbTimer) {
      clearTimer(hbTimer);
      hbTimer = null;
    }
    if (pollTimer) {
      clearTimer(pollTimer);
      pollTimer = null;
    }
    logger.error(
      `[FATAL] Agent credential was revoked or rejected (401/403). Stopping all polling and exiting with code ${AUTH_EXIT_CODE}. Re-register this node to resume.`
    );
    exitFn(AUTH_EXIT_CODE);
  };

  const sendHeartbeat = async () => {
    if (hbInFlight || credentialRevoked || Date.now() < nextHbAt) return;
    hbInFlight = true;
    try {
      const docker = await getDocker();
      const mem = readMemoryMb();
      const disk = readDiskMb(SERVERS_ROOT);
      const net = readNetworkBytes();
      const cpuPercent = readCpuPercentApprox();

      await callApi(
        cfg.panelUrl,
        '/api/agent/heartbeat',
        {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({
            osName,
            agentVersion: AGENT_VERSION,
            dockerVersion: docker.version,
            dockerHealthy: docker.healthy,
            cpuPercent,
            memoryUsedMb: mem.usedMb,
            memoryTotalMb: mem.totalMb,
            diskUsedMb: disk.usedMb,
            diskTotalMb: disk.totalMb,
            netRxBytes: Math.min(2_147_483_647, Math.floor(net.rx / 1024)),
            netTxBytes: Math.min(2_147_483_647, Math.floor(net.tx / 1024)),
            containerCount: docker.containerCount,
            runningContainers: docker.runningContainers,
            loadAverage: os.loadavg().map((n) => n.toFixed(2)).join(' '),
          }),
        },
        { maxRetries: 2, baseDelayMs: 400, timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS }
      );
      hbFailures = 0;
      nextHbAt = 0;
    } catch (err) {
      if (err?.status === 401 || err?.status === 403) {
        stopForAuthFailure();
        return;
      }
      hbFailures = Math.min(6, hbFailures + 1);
      const backoff = Math.min(MAX_BACKOFF_MS, 2_000 * 2 ** (hbFailures - 1));
      nextHbAt = Date.now() + backoff;
      logger.error(`[heartbeat error] ${err instanceof Error ? err.message : err} (retrying in ${Math.round(backoff / 1000)}s)`);
    } finally {
      hbInFlight = false;
    }
  };

  const pollOperations = async () => {
    if (pollInFlight || credentialRevoked || Date.now() < nextPollAt) return;
    pollInFlight = true;
    try {
      const data = await callApi(
        cfg.panelUrl,
        '/api/agent/operations',
        {
          method: 'GET',
          headers: authHeaders,
        },
        { maxRetries: 2, baseDelayMs: 400, timeoutMs: DEFAULT_REQUEST_TIMEOUT_MS }
      );

      const streamConsoleLine = async (serverId, line) => {
        try {
          await callApi(
            cfg.panelUrl,
            '/api/agent/console-stream',
            {
              method: 'POST',
              headers: authHeaders,
              body: JSON.stringify({
                serverId,
                line: String(line || '').slice(0, 1900),
              }),
            },
            { maxRetries: 0, timeoutMs: 5_000 }
          );
        } catch {
          // Non-fatal: never block lifecycle polling on console relay errors
        }
      };

      const ops = Array.isArray(data?.operations) ? data.operations : [];
      const batch = await processOperationBatch(ops, {
        logger,
        executeOperation:
          deps.executeOperation ||
          ((op) =>
            executeOperation(op, {
              onConsoleLine: streamConsoleLine,
              panelUrl: cfg.panelUrl,
              authHeaders,
            })),
        reportResult: async (op, result) => {
          await callApi(
            cfg.panelUrl,
            `/api/agent/operations/${op.id}/result`,
            {
              method: 'POST',
              headers: authHeaders,
              body: JSON.stringify(result),
            },
            { maxRetries: 2, baseDelayMs: 500, timeoutMs: 25_000 }
          );
        },
      });

      if (batch.authFailed) {
        stopForAuthFailure();
        return;
      }
      // Only apply global poll backoff for transient/network/5xx errors, never a single 400 result mismatch
      if ((batch.transientReportFailures ?? 0) > 0) {
        pollFailures = Math.min(6, pollFailures + 1);
        const backoff = Math.min(MAX_BACKOFF_MS, 2_000 * 2 ** (pollFailures - 1));
        nextPollAt = Date.now() + backoff;
      } else {
        pollFailures = 0;
        nextPollAt = 0;
      }
    } catch (err) {
      if (err?.status === 401 || err?.status === 403) {
        stopForAuthFailure();
        return;
      }
      pollFailures = Math.min(6, pollFailures + 1);
      const backoff = Math.min(MAX_BACKOFF_MS, 2_000 * 2 ** (pollFailures - 1));
      nextPollAt = Date.now() + backoff;
      logger.error(`[operations poll error] ${err instanceof Error ? err.message : err} (retrying in ${Math.round(backoff / 1000)}s)`);
    } finally {
      pollInFlight = false;
    }
  };

  await sendHeartbeat();
  if (!credentialRevoked) {
    hbTimer = setTimer(sendHeartbeat, hbIntervalMs);
    pollTimer = setTimer(pollOperations, pollIntervalMs);
  }
  return { sendHeartbeat, pollOperations, stop: stopForAuthFailure };
}

const isDirectRun =
  Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const args = parseArgs(process.argv.slice(2));
  if (args.register) {
    registerNode(args).catch((err) => {
      console.error('Registration failed:', err instanceof Error ? err.message : err);
      process.exit(1);
    });
  } else {
    runDaemon().catch((err) => {
      console.error('Agent startup failed:', err instanceof Error ? err.message : err);
      process.exit(1);
    });
  }
}
