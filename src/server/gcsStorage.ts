// Production Google Cloud Storage (GCS) persistent backup storage driver.
// Supports Cloud Run Application Default Credentials (ADC) automatically,
// or an optional server-side GCS_SERVICE_ACCOUNT_JSON credential secret.
// Never logs, leaks, or returns credential contents to clients.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Readable } from 'node:stream';
import { Storage, type Bucket, type StorageOptions } from '@google-cloud/storage';
import { isValidSha256Hex } from '../utils/backupStorage.ts';

const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/;
const DEFAULT_PREFIX = 'tm-hosting/backups';
const HEALTH_CACHE_TTL_MS = 30_000;

export interface GcsStorageConfig {
  configured: boolean;
  mode: 'auto' | 'gcs' | 'local';
  bucket: string;
  prefix: string;
  projectId?: string;
  hasExplicitCredentials: boolean;
  configError?: string;
}

export interface GcsHealthStatus {
  configured: boolean;
  connected: boolean;
  bucket?: string;
  prefix?: string;
  location?: string;
  storageClass?: string;
  uniformBucketLevelAccess?: boolean;
  authMode: 'adc' | 'service_account_json' | 'none';
  checkedAt: string;
  error?: string;
  httpStatus?: number;
}

export interface GcsObjectStat {
  exists: boolean;
  sizeBytes?: number | null;
  sha256?: string | null;
  crc32c?: string | null;
  contentType?: string | null;
  updatedAt?: string | null;
  error?: string | null;
}

let cachedStorageClientKey = '';
let cachedStorageClient: Storage | null = null;
let cachedHealth: { key: string; expiresAt: number; status: GcsHealthStatus } | null = null;

export function normalizeGcsPrefix(raw: string | undefined): string {
  const cleaned = String(raw || '')
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '');
  if (!cleaned) return DEFAULT_PREFIX;
  if (cleaned.includes('..') || cleaned.includes('\0')) return DEFAULT_PREFIX;
  return cleaned;
}

export function getGcsStorageConfig(
  env: Record<string, string | undefined> = process.env
): GcsStorageConfig {
  const modeRaw = String(env['BACKUP_STORAGE_BACKEND'] || 'auto').trim().toLowerCase();
  const mode: 'auto' | 'gcs' | 'local' =
    modeRaw === 'gcs' || modeRaw === 'local' ? modeRaw : 'auto';
  const bucket = String(env['GCS_BACKUP_BUCKET'] || '').trim();
  const prefix = normalizeGcsPrefix(env['GCS_BACKUP_PREFIX']);
  const projectId = String(env['GCS_PROJECT_ID'] || '').trim() || undefined;
  const saRaw = String(env['GCS_SERVICE_ACCOUNT_JSON'] || '').trim();

  if (mode === 'local') {
    return { configured: false, mode, bucket: '', prefix, projectId, hasExplicitCredentials: false };
  }

  if (!bucket) {
    return {
      configured: false,
      mode,
      bucket: '',
      prefix,
      projectId,
      hasExplicitCredentials: Boolean(saRaw),
      ...(mode === 'gcs'
        ? { configError: 'BACKUP_STORAGE_BACKEND=gcs requires GCS_BACKUP_BUCKET to be set.' }
        : {}),
    };
  }

  if (!BUCKET_NAME_RE.test(bucket) || bucket.includes('..')) {
    return {
      configured: true,
      mode,
      bucket,
      prefix,
      projectId,
      hasExplicitCredentials: Boolean(saRaw),
      configError: 'GCS_BACKUP_BUCKET contains invalid characters.',
    };
  }

  return {
    configured: true,
    mode,
    bucket,
    prefix,
    projectId,
    hasExplicitCredentials: Boolean(saRaw),
  };
}

function getStorageClient(config: GcsStorageConfig): Storage {
  const saRaw = String(process.env['GCS_SERVICE_ACCOUNT_JSON'] || '').trim();
  const key = crypto
    .createHash('sha256')
    .update(`${config.projectId || ''}|${saRaw.length}|${saRaw ? saRaw.slice(0, 32) : 'adc'}`)
    .digest('hex');

  if (cachedStorageClient && cachedStorageClientKey === key) {
    return cachedStorageClient;
  }

  const opts: StorageOptions = {};
  if (config.projectId) opts.projectId = config.projectId;

  if (saRaw) {
    let parsed: { client_email?: string; private_key?: string; project_id?: string };
    try {
      parsed = JSON.parse(saRaw) as { client_email?: string; private_key?: string; project_id?: string };
    } catch {
      throw new Error('GCS_SERVICE_ACCOUNT_JSON is not valid JSON.');
    }
    if (!parsed.client_email || !parsed.private_key) {
      throw new Error('GCS_SERVICE_ACCOUNT_JSON must contain client_email and private_key.');
    }
    opts.credentials = {
      client_email: parsed.client_email,
      private_key: parsed.private_key,
    };
    if (!opts.projectId && parsed.project_id) {
      opts.projectId = parsed.project_id;
    }
  }

  const client = new Storage(opts);
  cachedStorageClient = client;
  cachedStorageClientKey = key;
  return client;
}

export function getGcsBucket(config: GcsStorageConfig = getGcsStorageConfig()): Bucket {
  if (!config.configured || config.configError) {
    throw new Error(config.configError || 'Google Cloud Storage is not configured (set GCS_BACKUP_BUCKET).');
  }
  return getStorageClient(config).bucket(config.bucket);
}

export function buildGcsObjectKey(relativeKey: string, config: GcsStorageConfig = getGcsStorageConfig()): string {
  const rel = String(relativeKey || '').trim().replace(/^\/+/, '');
  if (!rel || rel.includes('..') || rel.includes('\\') || rel.includes('\0')) {
    throw new Error('Invalid GCS backup object key.');
  }
  return config.prefix ? `${config.prefix}/${rel}` : rel;
}

function formatGcsError(err: unknown): { message: string; httpStatus?: number } {
  const raw = err as { code?: number | string; message?: string };
  const numCode = typeof raw?.code === 'number' ? raw.code : undefined;
  const msg = String(raw?.message || err || 'Unknown GCS error').slice(0, 320);
  if (numCode === 404) {
    return {
      httpStatus: 404,
      message: 'GCS bucket does not exist (HTTP 404). Create the bucket in Google Cloud Storage and verify GCS_BACKUP_BUCKET.',
    };
  }
  if (numCode === 403) {
    return {
      httpStatus: 403,
      message:
        'Access denied to GCS bucket (HTTP 403). Grant Storage Object Admin (roles/storage.objectAdmin) to the Cloud Run runtime service account or configured service account.',
    };
  }
  if (numCode === 401) {
    return {
      httpStatus: 401,
      message: 'GCS authentication failed (HTTP 401). Check Cloud Run Application Default Credentials or GCS_SERVICE_ACCOUNT_JSON.',
    };
  }
  return { httpStatus: numCode, message: msg };
}

export async function checkGcsStorageHealth(opts?: { forceRefresh?: boolean }): Promise<GcsHealthStatus> {
  const config = getGcsStorageConfig();
  const checkedAt = new Date().toISOString();

  if (!config.configured) {
    return {
      configured: false,
      connected: false,
      authMode: 'none',
      checkedAt,
      ...(config.configError ? { error: config.configError } : {}),
    };
  }

  if (config.configError) {
    return {
      configured: true,
      connected: false,
      bucket: config.bucket,
      prefix: config.prefix,
      authMode: config.hasExplicitCredentials ? 'service_account_json' : 'adc',
      checkedAt,
      error: config.configError,
    };
  }

  const cacheKey = `${config.bucket}|${config.prefix}|${config.hasExplicitCredentials ? 'sa' : 'adc'}`;
  if (!opts?.forceRefresh && cachedHealth && cachedHealth.key === cacheKey && cachedHealth.expiresAt > Date.now()) {
    return cachedHealth.status;
  }

  let status: GcsHealthStatus;
  try {
    const bucket = getGcsBucket(config);
    const [meta] = await bucket.getMetadata();
    status = {
      configured: true,
      connected: true,
      bucket: config.bucket,
      prefix: config.prefix,
      location: typeof meta.location === 'string' ? meta.location : undefined,
      storageClass: typeof meta.storageClass === 'string' ? meta.storageClass : undefined,
      uniformBucketLevelAccess: Boolean(meta.iamConfiguration?.uniformBucketLevelAccess?.enabled),
      authMode: config.hasExplicitCredentials ? 'service_account_json' : 'adc',
      checkedAt,
    };
  } catch (err) {
    const formatted = formatGcsError(err);
    status = {
      configured: true,
      connected: false,
      bucket: config.bucket,
      prefix: config.prefix,
      authMode: config.hasExplicitCredentials ? 'service_account_json' : 'adc',
      checkedAt,
      error: formatted.message,
      httpStatus: formatted.httpStatus,
    };
  }

  cachedHealth = { key: cacheKey, expiresAt: Date.now() + HEALTH_CACHE_TTL_MS, status };
  return status;
}

export function shouldUseGcsForNewImports(): boolean {
  const cfg = getGcsStorageConfig();
  return cfg.configured;
}

export async function statGcsObject(relativeKey: string): Promise<GcsObjectStat> {
  const cfg = getGcsStorageConfig();
  if (!cfg.configured || cfg.configError) {
    return { exists: false, error: cfg.configError || 'GCS_BACKUP_BUCKET is not configured.' };
  }
  try {
    const objectKey = buildGcsObjectKey(relativeKey, cfg);
    const file = getGcsBucket(cfg).file(objectKey);
    const [exists] = await file.exists();
    if (!exists) return { exists: false };
    const [meta] = await file.getMetadata();
    const sizeNum = meta.size !== undefined ? Number(meta.size) : null;
    const custom = (meta.metadata || {}) as Record<string, unknown>;
    const sha = typeof custom['sha256'] === 'string' && isValidSha256Hex(custom['sha256'])
      ? custom['sha256'].trim().toLowerCase()
      : null;
    return {
      exists: true,
      sizeBytes: sizeNum !== null && Number.isFinite(sizeNum) ? sizeNum : null,
      sha256: sha,
      crc32c: typeof meta.crc32c === 'string' ? meta.crc32c : null,
      contentType: typeof meta.contentType === 'string' ? meta.contentType : null,
      updatedAt: typeof meta.updated === 'string' ? meta.updated : null,
    };
  } catch (err) {
    const formatted = formatGcsError(err);
    return { exists: false, error: formatted.message };
  }
}

export async function uploadFileToGcsStream(
  localFilePath: string,
  relativeKey: string,
  opts: {
    expectedSizeBytes: number;
    expectedSha256: string;
    contentType: string;
    serverId: number;
    backupId: number;
    archiveFormat: string;
  }
): Promise<{ objectKey: string; sizeBytes: number; sha256: string }> {
  const cfg = getGcsStorageConfig();
  const objectKey = buildGcsObjectKey(relativeKey, cfg);
  const bucket = getGcsBucket(cfg);
  const file = bucket.file(objectKey);

  await new Promise<void>((resolve, reject) => {
    const rs = fs.createReadStream(localFilePath);
    const ws = file.createWriteStream({
      resumable: opts.expectedSizeBytes >= 5 * 1024 * 1024,
      validation: 'crc32c',
      metadata: {
        contentType: opts.contentType || 'application/octet-stream',
        cacheControl: 'private, no-store',
        metadata: {
          tmServerId: String(opts.serverId),
          tmBackupId: String(opts.backupId),
          sha256: opts.expectedSha256.toLowerCase(),
          archiveFormat: opts.archiveFormat,
        },
      },
    });
    rs.on('error', reject);
    ws.on('error', reject);
    ws.on('finish', resolve);
    rs.pipe(ws);
  });

  // Verify exact remote byte size and custom SHA-256 metadata immediately after upload
  const [meta] = await file.getMetadata();
  const remoteSize = Number(meta.size || 0);
  if (remoteSize !== opts.expectedSizeBytes) {
    try {
      await file.delete({ ignoreNotFound: true });
    } catch {
      // Best-effort cleanup of mismatched upload
    }
    throw new Error(
      `GCS upload verification failed: expected ${opts.expectedSizeBytes} bytes, remote object has ${remoteSize} bytes.`
    );
  }
  const custom = (meta.metadata || {}) as Record<string, unknown>;
  const remoteSha = typeof custom['sha256'] === 'string' ? custom['sha256'].trim().toLowerCase() : '';
  if (remoteSha !== opts.expectedSha256.toLowerCase()) {
    throw new Error('GCS upload verification failed: remote SHA-256 metadata mismatch.');
  }

  return { objectKey, sizeBytes: remoteSize, sha256: remoteSha };
}

/** Streams object directly from GCS through SHA-256 with ZERO container RAM buffering and ZERO /tmp disk usage. */
export async function verifyGcsObjectStreamIntegrity(
  relativeKey: string,
  expectedSizeBytes: number,
  expectedSha256?: string | null
): Promise<{ sizeBytes: number; sha256: string; sizeMatches: boolean; checksumMatches: boolean | null }> {
  const cfg = getGcsStorageConfig();
  const objectKey = buildGcsObjectKey(relativeKey, cfg);
  const file = getGcsBucket(cfg).file(objectKey);

  const hash = crypto.createHash('sha256');
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    const rs = file.createReadStream({ validation: 'crc32c' });
    rs.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      hash.update(chunk);
    });
    rs.on('error', reject);
    rs.on('end', resolve);
  });

  const sha256 = hash.digest('hex');
  const sizeMatches = expectedSizeBytes > 0 ? totalBytes === expectedSizeBytes : true;
  const checksumMatches =
    expectedSha256 && isValidSha256Hex(expectedSha256)
      ? sha256.toLowerCase() === expectedSha256.trim().toLowerCase()
      : null;

  return { sizeBytes: totalBytes, sha256, sizeMatches, checksumMatches };
}

export function createGcsReadStream(relativeKey: string): Readable {
  const cfg = getGcsStorageConfig();
  const objectKey = buildGcsObjectKey(relativeKey, cfg);
  return getGcsBucket(cfg).file(objectKey).createReadStream({ validation: 'crc32c' });
}

/** Downloads a GCS object to a private 0600 temp file ONLY when seekable local access is required (e.g. 7Z inspection or conversion). */
export async function downloadGcsObjectToTempFile(
  relativeKey: string,
  ext = '.bin'
): Promise<{ filePath: string; sizeBytes: number; sha256: string; cleanup: () => void }> {
  const cfg = getGcsStorageConfig();
  const objectKey = buildGcsObjectKey(relativeKey, cfg);
  const file = getGcsBucket(cfg).file(objectKey);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-gcs-dl-'));
  const safeExt = /^\.[a-z0-9.]{1,12}$/i.test(ext) ? ext : '.bin';
  const filePath = path.join(tmpDir, `archive${safeExt}`);
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup error
    }
  };

  try {
    const hash = crypto.createHash('sha256');
    let totalBytes = 0;
    await new Promise<void>((resolve, reject) => {
      const rs = file.createReadStream({ validation: 'crc32c' });
      const ws = fs.createWriteStream(filePath, { mode: 0o600 });
      rs.on('data', (chunk: Buffer) => {
        totalBytes += chunk.length;
        hash.update(chunk);
      });
      rs.on('error', reject);
      ws.on('error', reject);
      ws.on('finish', resolve);
      rs.pipe(ws);
    });
    return { filePath, sizeBytes: totalBytes, sha256: hash.digest('hex'), cleanup };
  } catch (err) {
    cleanup();
    throw err;
  }
}

/** Deletes a GCS object strictly during explicit user backup deletion. Never throws on missing objects. */
export async function deleteGcsObjectSafe(relativeKey: string): Promise<void> {
  const cfg = getGcsStorageConfig();
  if (!cfg.configured || cfg.configError) return;
  const objectKey = buildGcsObjectKey(relativeKey, cfg);
  await getGcsBucket(cfg).file(objectKey).delete({ ignoreNotFound: true });
}
