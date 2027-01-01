import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  Database,
  Download,
  Edit3,
  Eye,
  FileArchive,
  FolderArchive,
  HardDrive,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import type { BackupRecord, BackupRestoreEligibility } from '../types';
import { apiFetch, getAuthHeaders } from '../lib/api';
import {
  DEFAULT_BACKUP_CHUNK_BYTES,
  DEFAULT_MAX_BACKUP_UPLOAD_BYTES,
  EXPORT_FORMAT_SPECS,
  IMPORT_FILE_ACCEPT_ATTR,
  SUPPORTED_IMPORT_FORMATS,
  getFormatSpec,
  inferExtensionFormatHint,
  sanitizeBackupDownloadName,
  stripArchiveExtension,
  type ArchiveFormatSpec,
  type ExportFormatId,
} from '../utils/archiveFormats';

interface ServerBackupCenterProps {
  serverId: number;
  serverName?: string;
  servers?: Array<{ id: number; name: string }>;
  notify: (title: string, message?: string, type?: 'info' | 'success' | 'warning' | 'error') => void;
}

interface BackupValidationSummary {
  valid?: boolean;
  format?: string | null;
  formatLabel?: string;
  extensionMismatch?: boolean;
  entryCount?: number;
  totalUncompressedBytes?: number;
  compressedBytes?: number;
  checksum?: string;
  minecraftContents?: {
    worlds: string[];
    hasPlugins: boolean;
    hasMods: boolean;
    hasConfigs: boolean;
    hasDatabases: boolean;
    hasServerJar: boolean;
  };
  sampleEntries?: string[];
  error?: string;
  errorCode?: string;
}

interface InspectState {
  backup: BackupRecord;
  loading: boolean;
  error?: string;
  validation?: BackupValidationSummary;
}

interface UploadErrorState {
  fileName: string;
  code?: string;
  message: string;
}

interface ResumableUploadInfo {
  uploadId: string;
  fileName: string;
  backupName: string;
  scope: 'full' | 'world' | 'plugins' | 'config';
  totalSize: number;
  bytesReceived: number;
  chunkSizeBytes: number;
  totalChunks: number;
  nextChunkIndex: number;
  expectedSha256?: string;
  fileLastModified?: number | null;
  progressPercent: number;
  updatedAtMs: number;
}

interface StorageHealthInfo {
  backend?: 'gcs' | 'local';
  persistentStorageConfigured: boolean;
  gcsConfigured?: boolean;
  gcsConnected?: boolean;
  gcsBucket?: string;
  gcsPrefix?: string;
  gcsError?: string;
  gcsCheckedAt?: string;
  ephemeralRuntime?: boolean;
  writable: boolean;
  freeBytes: number | null;
  error?: string;
}

interface RestoreOpInfo {
  id: number;
  status: string;
  exitCode?: number | null;
  resultMessage?: string;
  backupId?: number | null;
  createdAt?: string;
  startedAt?: string | null;
  completedAt?: string | null;
}

interface RestorePreflightResponse extends BackupRestoreEligibility {
  ok: boolean;
  backup: BackupRecord;
  storageInfo: NonNullable<BackupRecord['storageInfo']>;
  serverStatus: string;
  nodeInfo: {
    id: number;
    name: string;
    effectiveStatus: string;
    effectiveStatusLabel: string;
    agentVersion: string;
  } | null;
  activeRestoreOp: RestoreOpInfo | null;
  validation: BackupValidationSummary | null;
}

interface RestoreModalState {
  backup: BackupRecord;
  loading: boolean;
  preflight: RestorePreflightResponse | null;
  error?: string;
  submitError?: string;
}

async function computeBlobSha256Hex(blob: Blob): Promise<string | null> {
  try {
    if (typeof crypto === 'undefined' || !crypto.subtle) return null;
    const ab = await blob.arrayBuffer();
    const digest = await crypto.subtle.digest('SHA-256', ab);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  } catch {
    return null;
  }
}

async function waitForBrowserOnline(signal: AbortSignal): Promise<void> {
  if (typeof navigator === 'undefined' || navigator.onLine !== false) return;
  await new Promise<void>((resolve, reject) => {
    const onOnline = () => {
      cleanup();
      resolve();
    };
    const onAbort = () => {
      cleanup();
      reject(new DOMException('Upload paused.', 'AbortError'));
    };
    const cleanup = () => {
      window.removeEventListener('online', onOnline);
      signal.removeEventListener('abort', onAbort);
    };
    window.addEventListener('online', onOnline, { once: true });
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

const IMPORT_EXT_LABELS = [
  '.zip',
  '.tar',
  '.tar.gz',
  '.tgz',
  '.gz',
  '.gzip',
  '.7z',
  '.rar',
  '.bz2',
  '.tar.bz2',
  '.xz',
  '.tar.xz',
  '.zst',
  '.tar.zst',
];

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function getFormatBadgeLabel(format?: string | null): string {
  const spec = getFormatSpec(format);
  if (spec) return spec.label;
  return (format || 'zip').toUpperCase();
}

export function ServerBackupCenter({ serverId, serverName, servers, notify }: ServerBackupCenterProps) {
  const [backups, setBackups] = useState<BackupRecord[]>([]);
  const [storageUsageBytes, setStorageUsageBytes] = useState(0);
  const [s3Configured, setS3Configured] = useState(false);
  const [persistentStorageConfigured, setPersistentStorageConfigured] = useState(false);
  const [storageHealth, setStorageHealth] = useState<StorageHealthInfo | null>(null);
  const [activeUploads, setActiveUploads] = useState<ResumableUploadInfo[]>([]);
  const [activeRestoreOp, setActiveRestoreOp] = useState<RestoreOpInfo | null>(null);
  const [latestRestoreOp, setLatestRestoreOp] = useState<RestoreOpInfo | null>(null);
  const [dismissedRestoreOpId, setDismissedRestoreOpId] = useState<number | null>(null);
  const [retentionDays, setRetentionDays] = useState(14);
  const [loading, setLoading] = useState(true);
  const [verifyingId, setVerifyingId] = useState<number | null>(null);
  const [reconciling, setReconciling] = useState(false);
  const [reconcileSummary, setReconcileSummary] = useState<{
    storageDirExists: boolean;
    totalRecords: number;
    relinkedCount: number;
    missingCount: number;
    orphanCount: number;
  } | null>(null);

  const [maxUploadBytes, setMaxUploadBytes] = useState(DEFAULT_MAX_BACKUP_UPLOAD_BYTES);
  const [chunkSizeBytes, setChunkSizeBytes] = useState(DEFAULT_BACKUP_CHUNK_BYTES);
  const [exportFormats, setExportFormats] = useState<ArchiveFormatSpec[]>(EXPORT_FORMAT_SPECS);

  const [newName, setNewName] = useState('');
  const [newScope, setNewScope] = useState<'full' | 'world' | 'plugins' | 'config'>('full');
  const [newFormat, setNewFormat] = useState<'zip' | 'tar.gz' | 'tar.zst' | 'tar'>('zip');
  const [creating, setCreating] = useState(false);

  const [destServerId, setDestServerId] = useState<number>(serverId);
  const [importScope, setImportScope] = useState<'full' | 'world' | 'plugins' | 'config'>('full');
  const [importLabel, setImportLabel] = useState('');
  const [expectedSha256, setExpectedSha256] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [uploadPhase, setUploadPhase] = useState<'idle' | 'initializing' | 'uploading' | 'validating'>('idle');
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadedBytes, setUploadedBytes] = useState(0);
  const [uploadTotalBytes, setUploadTotalBytes] = useState(0);
  const [uploadSpeedBps, setUploadSpeedBps] = useState(0);
  const [uploadFileName, setUploadFileName] = useState('');
  const [uploadStatusNote, setUploadStatusNote] = useState('');
  const [uploadError, setUploadError] = useState<UploadErrorState | null>(null);
  const [lastImportSummary, setLastImportSummary] = useState<{
    fileName: string;
    destLabel: string;
    validation: BackupValidationSummary;
  } | null>(null);

  const activeUploadRef = useRef<{
    abort: AbortController;
    uploadId: string | null;
    serverId: number;
    paused: boolean;
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [editingId, setEditingId] = useState<number | null>(null);
  const [editName, setEditName] = useState('');

  const [openExportId, setOpenExportId] = useState<number | null>(null);
  const [exportingKey, setExportingKey] = useState<string | null>(null);

  const [inspectState, setInspectState] = useState<InspectState | null>(null);
  const [restoreModal, setRestoreModal] = useState<RestoreModalState | null>(null);
  const [confirmOverwriteChecked, setConfirmOverwriteChecked] = useState(false);
  const [createPreRestoreBackup, setCreatePreRestoreBackup] = useState(true);
  const [restoring, setRestoring] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<BackupRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    setDestServerId(serverId);
  }, [serverId]);

  useEffect(() => {
    if (!openExportId) return;
    const close = () => setOpenExportId(null);
    window.addEventListener('click', close);
    return () => window.removeEventListener('click', close);
  }, [openExportId]);

  const loadCapabilities = useCallback(async () => {
    try {
      const data = await apiFetch<{
        maxUploadBytes: number;
        chunkSizeBytes: number;
        supportedExportFormats: ArchiveFormatSpec[];
      }>('/api/backups/capabilities');
      if (data.maxUploadBytes > 0) setMaxUploadBytes(data.maxUploadBytes);
      if (data.chunkSizeBytes > 0) setChunkSizeBytes(data.chunkSizeBytes);
      if (Array.isArray(data.supportedExportFormats) && data.supportedExportFormats.length > 0) {
        setExportFormats(data.supportedExportFormats);
      }
    } catch {
      // Safe defaults already populated from shared registry
    }
  }, []);

  const loadBackups = useCallback(async (forceRefresh = false) => {
    setLoading(true);
    try {
      const qs = forceRefresh ? '?refresh=1' : '';
      const data = await apiFetch<{
        backups: BackupRecord[];
        storageUsageBytes: number;
        s3Configured: boolean;
        persistentStorageConfigured?: boolean;
        storageHealth?: StorageHealthInfo;
        activeRestoreOp?: RestoreOpInfo | null;
        latestRestoreOp?: RestoreOpInfo | null;
        activeUploads?: ResumableUploadInfo[];
        retentionDays: number;
        maxUploadBytes?: number;
        chunkSizeBytes?: number;
      }>(`/api/servers/${serverId}/backups${qs}`);
      setBackups(data.backups || []);
      setStorageUsageBytes(data.storageUsageBytes || 0);
      setS3Configured(Boolean(data.s3Configured));
      setPersistentStorageConfigured(Boolean(data.persistentStorageConfigured));
      if (data.storageHealth) setStorageHealth(data.storageHealth);
      setActiveRestoreOp(data.activeRestoreOp ?? null);
      setLatestRestoreOp(data.latestRestoreOp ?? null);
      setActiveUploads(Array.isArray(data.activeUploads) ? data.activeUploads : []);
      setRetentionDays(data.retentionDays || 14);
      if (data.maxUploadBytes && data.maxUploadBytes > 0) setMaxUploadBytes(data.maxUploadBytes);
      if (data.chunkSizeBytes && data.chunkSizeBytes > 0) setChunkSizeBytes(data.chunkSizeBytes);
    } catch (err) {
      notify('Backup load failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setLoading(false);
    }
  }, [serverId, notify]);

  useEffect(() => {
    void loadCapabilities();
    void loadBackups();
  }, [loadCapabilities, loadBackups]);

  // Auto-poll every 4s while any backup OR restore operation is actively queued or running on the node agent
  useEffect(() => {
    const hasActiveBackup = backups.some((b) =>
      b.status === 'pending' || b.status === 'queued' || b.status === 'in_progress' || b.status === 'running'
    );
    const hasActiveRestore =
      activeRestoreOp !== null &&
      (activeRestoreOp.status === 'queued' || activeRestoreOp.status === 'dispatched');
    if (!hasActiveBackup && !hasActiveRestore) return;
    const timer = window.setInterval(() => {
      void loadBackups();
    }, 4000);
    return () => window.clearInterval(timer);
  }, [backups, activeRestoreOp, loadBackups]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim()) return;
    setCreating(true);
    try {
      const res = await apiFetch<{ backup: BackupRecord; operationId: number }>(`/api/servers/${serverId}/backups`, {
        method: 'POST',
        body: JSON.stringify({ name: newName.trim(), scope: newScope, format: newFormat }),
      });
      setNewName('');
      await loadBackups();
      notify(
        'Backup queued',
        `Queued remote ${newFormat.toUpperCase()} backup op #${res.operationId} for "${res.backup.name}".`,
        'success'
      );
    } catch (err) {
      notify('Create backup failed', err instanceof Error ? err.message : 'Error', 'warning');
    } finally {
      setCreating(false);
    }
  };

  const handlePauseUpload = () => {
    const active = activeUploadRef.current;
    if (!active) return;
    active.paused = true;
    active.abort.abort();
  };

  const handleDiscardResumableSession = async (targetSrvId: number, uploadId: string) => {
    try {
      const headers = await getAuthHeaders();
      await fetch(`/api/servers/${targetSrvId}/backups/uploads/${uploadId}`, {
        method: 'DELETE',
        headers,
      });
      await loadBackups();
      notify('Pending upload discarded', 'Removed incomplete staging data from server.', 'info');
    } catch (err) {
      notify('Discard failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleCancelUpload = async () => {
    const active = activeUploadRef.current;
    if (!active) return;
    active.paused = false;
    active.abort.abort();
    if (active.uploadId) {
      try {
        const headers = await getAuthHeaders();
        await fetch(`/api/servers/${active.serverId}/backups/uploads/${active.uploadId}`, {
          method: 'DELETE',
          headers,
        });
      } catch {
        // Best-effort cleanup on server
      }
    }
  };

  const handleImportFile = async (file: File) => {
    setUploadError(null);
    setLastImportSummary(null);
    setUploadStatusNote('');

    const normExpectedSha = expectedSha256.trim().toLowerCase();
    if (normExpectedSha && !/^[a-f0-9]{64}$/.test(normExpectedSha)) {
      setUploadError({
        fileName: file.name,
        code: 'INVALID_SHA256',
        message: 'Expected SHA-256 must be exactly 64 hexadecimal characters (or leave it blank).',
      });
      return;
    }

    if (file.size <= 0) {
      setUploadError({
        fileName: file.name,
        code: 'EMPTY_FILE',
        message: 'The selected file is empty (0 bytes). Choose a valid archive file.',
      });
      return;
    }
    if (file.size > maxUploadBytes) {
      setUploadError({
        fileName: file.name,
        code: 'FILE_TOO_LARGE',
        message: `File size (${formatBytes(file.size)}) exceeds the maximum upload limit of ${formatBytes(maxUploadBytes)}.`,
      });
      return;
    }

    // Let backend verify real magic bytes — never block valid renamed archives!
    const extHint = inferExtensionFormatHint(file.name);
    const targetServerId = destServerId || serverId;
    const targetServerObj = servers?.find((s) => s.id === targetServerId);
    const destLabel = targetServerObj ? targetServerObj.name : serverName || `Server #${targetServerId}`;
    const labelToUse = (importLabel.trim() || stripArchiveExtension(file.name) || 'Imported Backup').slice(0, 120);

    const abort = new AbortController();
    activeUploadRef.current = { abort, uploadId: null, serverId: targetServerId, paused: false };

    setUploading(true);
    setUploadPhase('initializing');
    setUploadFileName(file.name);
    setUploadTotalBytes(file.size);
    setUploadedBytes(0);
    setUploadProgress(0);
    setUploadSpeedBps(0);

    let uploadId: string | null = null;
    try {
      const initRes = await apiFetch<{
        resumed?: boolean;
        uploadId: string;
        chunkSizeBytes: number;
        totalChunks: number;
        bytesReceived?: number;
        nextChunkIndex?: number;
      }>(`/api/servers/${targetServerId}/backups/uploads/init`, {
        method: 'POST',
        body: JSON.stringify({
          fileName: file.name,
          name: labelToUse,
          scope: importScope,
          totalSize: file.size,
          fileLastModified: file.lastModified || undefined,
          expectedSha256: normExpectedSha || undefined,
          resumeIfMatch: true,
        }),
        signal: abort.signal,
      });

      uploadId = initRes.uploadId;
      activeUploadRef.current = { abort, uploadId, serverId: targetServerId, paused: false };

      const serverChunkSize = initRes.chunkSizeBytes || chunkSizeBytes;
      const totalChunks = Math.ceil(file.size / serverChunkSize);
      let index = Math.max(0, Number(initRes.nextChunkIndex || 0));
      let sentBytes = Math.min(file.size, Math.max(0, Number(initRes.bytesReceived || 0)));
      const startedBytes = sentBytes;
      const startedAt = performance.now();

      setUploadedBytes(sentBytes);
      setUploadProgress(Math.min(99, Math.round((sentBytes / file.size) * 100)));
      if (initRes.resumed && sentBytes > 0) {
        setUploadStatusNote(`Resumed at ${formatBytes(sentBytes)} (chunk ${index + 1}/${totalChunks})`);
        notify(
          'Upload resumed',
          `Continuing ${file.name} from ${formatBytes(sentBytes)} / ${formatBytes(file.size)}.`,
          'info'
        );
      }

      setUploadPhase('uploading');

      while (index < totalChunks) {
        if (abort.signal.aborted) {
          throw new DOMException(
            activeUploadRef.current?.paused ? 'Upload paused.' : 'Upload cancelled by user.',
            'AbortError'
          );
        }
        const start = index * serverChunkSize;
        const end = Math.min(start + serverChunkSize, file.size);
        const blob = file.slice(start, end);
        const chunkSha = await computeBlobSha256Hex(blob);

        let syncedFromConflict = false;
        let lastErr: Error | null = null;

        for (let attempt = 0; attempt < 6; attempt++) {
          try {
            await waitForBrowserOnline(abort.signal);
            const headers = await getAuthHeaders();
            const res = await fetch(
              `/api/servers/${targetServerId}/backups/uploads/${uploadId}/chunk?index=${index}`,
              {
                method: 'PUT',
                headers: {
                  ...headers,
                  'Content-Type': 'application/octet-stream',
                  ...(chunkSha ? { 'X-Chunk-SHA256': chunkSha } : {}),
                },
                body: blob,
                signal: abort.signal,
              }
            );
            if (!res.ok) {
              const errBody = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
              if (res.status === 409 && typeof errBody.expectedIndex === 'number') {
                index = errBody.expectedIndex;
                sentBytes =
                  typeof errBody.expectedBytes === 'number'
                    ? errBody.expectedBytes
                    : Math.min(file.size, index * serverChunkSize);
                setUploadedBytes(sentBytes);
                setUploadProgress(Math.min(99, Math.round((sentBytes / file.size) * 100)));
                syncedFromConflict = true;
                lastErr = null;
                break;
              }
              if (res.status >= 400 && res.status < 500 && res.status !== 422 && res.status !== 429) {
                throw new Error(errBody.error || `Chunk ${index + 1} rejected (HTTP ${res.status}).`);
              }
              throw new Error(errBody.error || `Chunk ${index + 1} failed (HTTP ${res.status}).`);
            }
            const okBody = (await res.json().catch(() => ({}))) as {
              bytesReceived?: number;
              nextChunkIndex?: number;
            };
            sentBytes = typeof okBody.bytesReceived === 'number' ? okBody.bytesReceived : end;
            index = typeof okBody.nextChunkIndex === 'number' ? okBody.nextChunkIndex : index + 1;
            setUploadStatusNote(`Chunk ${index}/${totalChunks}`);
            lastErr = null;
            break;
          } catch (err) {
            if (abort.signal.aborted) throw err;
            lastErr = err instanceof Error ? err : new Error('Network error uploading chunk.');
            // Re-sync exact server offset in case the response was lost after server persisted the chunk
            if (attempt >= 1 && uploadId) {
              try {
                const statusRes = await apiFetch<{ nextChunkIndex?: number; bytesReceived?: number }>(
                  `/api/servers/${targetServerId}/backups/uploads/${uploadId}`,
                  { signal: abort.signal }
                );
                if (typeof statusRes.nextChunkIndex === 'number' && statusRes.nextChunkIndex > index) {
                  index = statusRes.nextChunkIndex;
                  sentBytes = Number(statusRes.bytesReceived ?? Math.min(file.size, index * serverChunkSize));
                  syncedFromConflict = true;
                  lastErr = null;
                  break;
                }
              } catch {
                // Continue backoff retry
              }
            }
            if (attempt < 5) {
              const delayMs = Math.min(12_000, 800 * Math.pow(2, attempt));
              setUploadStatusNote(`Connection hiccup — retrying chunk ${index + 1}/${totalChunks} (${attempt + 2}/6)…`);
              await new Promise((r) => setTimeout(r, delayMs));
            }
          }
        }
        if (lastErr) throw lastErr;
        if (syncedFromConflict) continue;

        setUploadedBytes(sentBytes);
        setUploadProgress(Math.min(99, Math.round((sentBytes / file.size) * 100)));
        const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
        setUploadSpeedBps(Math.max(0, (sentBytes - startedBytes) / elapsedSec));
      }

      setUploadPhase('validating');
      setUploadProgress(100);
      setUploadStatusNote('Verifying SHA-256 checksum & archive integrity on server…');

      const completeHeaders = await getAuthHeaders();
      const completeRes = await fetch(
        `/api/servers/${targetServerId}/backups/uploads/${uploadId}/complete`,
        {
          method: 'POST',
          headers: { ...completeHeaders, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...(normExpectedSha ? { expectedSha256: normExpectedSha } : {}),
          }),
          signal: abort.signal,
        }
      );
      const completePayload = (await completeRes.json().catch(() => ({}))) as {
        ok?: boolean;
        error?: string;
        errorCode?: string;
        backup?: BackupRecord;
        validation?: BackupValidationSummary;
      };
      if (!completeRes.ok || !completePayload.ok) {
        const msg = completePayload.error || `Archive validation failed (HTTP ${completeRes.status}).`;
        setUploadError({
          fileName: file.name,
          code: completePayload.errorCode || 'VALIDATION_FAILED',
          message: msg,
        });
        notify('Backup import rejected', msg, 'error');
        if (targetServerId === serverId) await loadBackups();
        return;
      }

      setImportLabel('');
      setExpectedSha256('');
      setLastImportSummary({
        fileName: file.name,
        destLabel,
        validation: completePayload.validation || {},
      });

      const formatLabel =
        completePayload.validation?.formatLabel || getFormatBadgeLabel(completePayload.backup?.archiveFormat);
      const mismatchNote =
        completePayload.validation?.extensionMismatch && extHint ? ' (format auto-detected from file header)' : '';
      notify(
        'Backup imported & verified',
        `"${completePayload.backup?.name}" saved to ${destLabel} as ${formatLabel}${mismatchNote}.`,
        'success'
      );

      if (targetServerId === serverId) {
        await loadBackups();
      }
    } catch (err) {
      if (activeUploadRef.current?.paused) {
        notify(
          'Upload paused',
          `Progress saved on server for ${file.name}. Select the same file anytime to resume.`,
          'info'
        );
        if (targetServerId === serverId) await loadBackups();
      } else if (abort.signal.aborted || (err instanceof DOMException && err.name === 'AbortError')) {
        notify('Upload cancelled', `Cancelled upload of ${file.name}.`, 'info');
        if (targetServerId === serverId) await loadBackups();
      } else {
        const message = err instanceof Error ? err.message : 'Unexpected error uploading backup archive.';
        setUploadError({
          fileName: file.name,
          code: 'UPLOAD_ERROR',
          message: `${message} Already-uploaded chunks are preserved—select the same file again to resume.`,
        });
        notify('Upload interrupted', 'Chunks saved on server. Re-select the file to resume.', 'warning');
        if (targetServerId === serverId) await loadBackups();
      }
    } finally {
      activeUploadRef.current = null;
      setUploading(false);
      setUploadPhase('idle');
      setUploadProgress(0);
      setUploadedBytes(0);
      setUploadTotalBytes(0);
      setUploadSpeedBps(0);
      setUploadFileName('');
      setUploadStatusNote('');
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownload = async (bk: BackupRecord, format: 'original' | ExportFormatId = 'original') => {
    const key = `${bk.id}:${format}`;
    setExportingKey(key);
    setOpenExportId(null);
    try {
      const headers = await getAuthHeaders();
      const query = format === 'original' ? '' : `?format=${encodeURIComponent(format)}`;
      const res = await fetch(`/api/servers/${serverId}/backups/${bk.id}/download${query}`, { headers });
      if (!res.ok) {
        const err = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
        throw new Error(err.error || 'Download unavailable');
      }
      const detectedFmt = res.headers.get('X-TM-Archive-Format') || (format === 'original' ? bk.archiveFormat || 'zip' : format);
      const spec = getFormatSpec(detectedFmt);
      const ext = spec?.primaryExt || '.zip';
      const safeStem = sanitizeBackupDownloadName(bk.name, `backup-${bk.id}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${safeStem}${ext}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify(
        format === 'original' ? 'Download started' : 'Export complete',
        `${bk.name} (${getFormatBadgeLabel(detectedFmt)})`,
        'success'
      );
    } catch (err) {
      notify('Export failed', err instanceof Error ? err.message : 'Error', 'warning');
    } finally {
      setExportingKey(null);
    }
  };

  const handleInspect = async (bk: BackupRecord) => {
    setInspectState({ backup: bk, loading: true });
    try {
      const data = await apiFetch<{ validation: BackupValidationSummary }>(
        `/api/servers/${serverId}/backups/${bk.id}/inspect`
      );
      setInspectState({ backup: bk, loading: false, validation: data.validation });
    } catch (err) {
      setInspectState({
        backup: bk,
        loading: false,
        error: err instanceof Error ? err.message : 'Unable to inspect backup archive.',
      });
    }
  };

  const handleVerify = async (bk: BackupRecord) => {
    setVerifyingId(bk.id);
    try {
      const res = await apiFetch<{ ok: boolean; message?: string; error?: string; storageInfo?: BackupRecord['storageInfo'] }>(
        `/api/servers/${serverId}/backups/${bk.id}/verify`,
        { method: 'POST' }
      );
      await loadBackups();
      notify(
        res.ok ? 'Backup verified' : 'Verification warning',
        res.message || res.error || (res.storageInfo?.state === 'available' ? 'Size and SHA-256 verified on disk.' : 'Check storage details.'),
        res.ok ? 'success' : 'warning'
      );
    } catch (err) {
      await loadBackups();
      notify('Verification failed', err instanceof Error ? err.message : 'Archive check failed.', 'error');
    } finally {
      setVerifyingId(null);
    }
  };

  const handleReconcile = async (relinkMatching = false) => {
    setReconciling(true);
    try {
      const res = await apiFetch<{
        storageDirExists: boolean;
        totalRecords: number;
        relinkedCount: number;
        orphanedFiles: Array<{ filename: string; storagePath: string; sizeBytes: number; checksum: string }>;
        results: Array<{ state: string }>;
      }>(`/api/servers/${serverId}/backups/reconcile`, {
        method: 'POST',
        body: JSON.stringify({ relinkMatching }),
      });
      const missingCount = res.results.filter(
        (r) => r.state === 'missing' || r.state === 'invalid_path' || r.state === 'symlink_blocked'
      ).length;
      setReconcileSummary({
        storageDirExists: res.storageDirExists,
        totalRecords: res.totalRecords,
        relinkedCount: res.relinkedCount,
        missingCount,
        orphanCount: res.orphanedFiles.length,
      });
      await loadBackups();
      notify(
        'Storage reconciled',
        `${res.totalRecords} record(s) checked · ${missingCount} missing · ${res.relinkedCount} relinked · ${res.orphanedFiles.length} unlinked file(s).`,
        missingCount > 0 ? 'warning' : 'success'
      );
    } catch (err) {
      notify('Reconcile failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setReconciling(false);
    }
  };

  const handleRenameSave = async (backupId: number) => {
    if (!editName.trim()) return;
    try {
      await apiFetch(`/api/servers/${serverId}/backups/${backupId}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: editName.trim() }),
      });
      setEditingId(null);
      await loadBackups();
      notify('Backup renamed', editName.trim(), 'success');
    } catch (err) {
      notify('Rename failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/servers/${serverId}/backups/${deleteTarget.id}`, { method: 'DELETE' });
      const deletedName = deleteTarget.name;
      setDeleteTarget(null);
      await loadBackups();
      notify('Backup deleted', deletedName, 'info');
    } catch (err) {
      notify('Delete failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const handleOpenRestorePreflight = async (bk: BackupRecord) => {
    setConfirmOverwriteChecked(false);
    setCreatePreRestoreBackup(true);
    setRestoreModal({ backup: bk, loading: true, preflight: null });
    try {
      const preflight = await apiFetch<RestorePreflightResponse>(
        `/api/servers/${serverId}/backups/${bk.id}/restore-preflight`
      );
      setRestoreModal({ backup: bk, loading: false, preflight });
    } catch (err) {
      setRestoreModal({
        backup: bk,
        loading: false,
        preflight: null,
        error: err instanceof Error ? err.message : 'Failed to run restore preflight checks.',
      });
    }
  };

  const handleConfirmRestore = async () => {
    if (!restoreModal || !restoreModal.preflight?.eligible || !confirmOverwriteChecked || restoring) return;
    const targetBk = restoreModal.backup;
    setRestoring(true);
    setRestoreModal((prev) => (prev ? { ...prev, submitError: undefined } : prev));
    try {
      const res = await apiFetch<{ ok: boolean; operationId: number; message: string }>(
        `/api/servers/${serverId}/backups/${targetBk.id}/restore`,
        {
          method: 'POST',
          body: JSON.stringify({ confirmOverwrite: true, createPreRestoreBackup }),
        }
      );
      setDismissedRestoreOpId(null);
      setRestoreModal(null);
      setConfirmOverwriteChecked(false);
      setCreatePreRestoreBackup(true);
      await loadBackups();
      notify('Restore queued', res.message || `Operation #${res.operationId} queued.`, 'success');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to queue restore operation.';
      setRestoreModal((prev) => (prev ? { ...prev, submitError: msg } : prev));
      notify('Restore blocked', msg, 'error');
    } finally {
      setRestoring(false);
    }
  };

  const destinationOptions =
    servers && servers.length > 0
      ? servers
      : [{ id: serverId, name: serverName || `Server #${serverId}` }];

  return (
    <div className="space-y-4">
      {/* Storage Summary */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-white/10 dark:bg-black/20">
          <div className="flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
            <HardDrive className="h-3.5 w-3.5 text-emerald-500" /> Storage Usage
          </div>
          <p className="mt-1 text-lg font-semibold text-slate-900 dark:text-white">{formatBytes(storageUsageBytes)}</p>
          <p className="text-[11px] text-slate-500">{backups.length} snapshot(s) tracked</p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-white/10 dark:bg-black/20">
          <div className="flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-sky-500" /> Import Limit &amp; Safety
          </div>
          <p className="mt-1 text-lg font-semibold text-slate-900 dark:text-white">{formatBytes(maxUploadBytes)}</p>
          <p className="text-[11px] text-slate-500">
            {SUPPORTED_IMPORT_FORMATS.length} format families · {retentionDays}d retention
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-slate-50 p-3 dark:border-white/10 dark:bg-black/20">
          <div className="flex items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-slate-400">
            <span className="inline-flex items-center gap-2">
              <Archive className="h-3.5 w-3.5 text-amber-500" /> Persistent Storage (GCS)
            </span>
            <button
              type="button"
              onClick={() => void loadBackups(true)}
              disabled={loading}
              className="text-[10px] font-medium text-sky-600 hover:underline disabled:opacity-50 dark:text-sky-400"
            >
              Check
            </button>
          </div>
          <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-white">
            {storageHealth?.gcsConnected
              ? 'Connected'
              : storageHealth?.gcsConfigured
                ? 'Connection Error'
                : s3Configured
                  ? 'S3 Configured'
                  : 'Not Configured'}
          </p>
          <p className="truncate text-[11px] text-slate-500">
            {storageHealth?.gcsConnected && storageHealth.gcsBucket
              ? `gs://${storageHealth.gcsBucket}/${storageHealth.gcsPrefix || 'tm-hosting/backups'}`
              : storageHealth?.gcsConfigured && storageHealth.gcsBucket
                ? `Bucket: ${storageHealth.gcsBucket}`
                : 'Set GCS_BACKUP_BUCKET for durable storage'}
          </p>
        </div>
      </div>

      {storageHealth?.gcsConfigured && !storageHealth.gcsConnected && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-900 dark:text-rose-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
          <div className="space-y-1 text-[11px] leading-relaxed">
            <p>
              <strong>Google Cloud Storage is configured but not connected:</strong>{' '}
              {storageHealth.gcsError || 'Unable to verify bucket access.'}
            </p>
            <p>
              Verify bucket <span className="font-mono">{storageHealth.gcsBucket}</span> exists, grant{' '}
              <span className="font-mono">roles/storage.objectAdmin</span> to the Cloud Run runtime service account (or set{' '}
              <span className="font-mono">GCS_SERVICE_ACCOUNT_JSON</span>), then click <strong>Check</strong>. New imports are paused until GCS is reachable so they are never silently dropped onto ephemeral disk.
            </p>
          </div>
        </div>
      )}

      {!storageHealth?.gcsConfigured && !s3Configured && !persistentStorageConfigured && (
        <div
          className={`flex items-start gap-2 rounded-xl border p-3 text-xs ${
            storageHealth?.ephemeralRuntime
              ? 'border-rose-500/35 bg-rose-500/10 text-rose-900 dark:text-rose-200'
              : 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-200'
          }`}
        >
          <AlertTriangle
            className={`mt-0.5 h-4 w-4 shrink-0 ${
              storageHealth?.ephemeralRuntime ? 'text-rose-500' : 'text-amber-500'
            }`}
          />
          <p className="text-[11px] leading-relaxed">
            {storageHealth?.ephemeralRuntime ? (
              <>
                <strong>Ephemeral Cloud Run storage detected.</strong> Neither <span className="font-mono">GCS_BACKUP_BUCKET</span> nor <span className="font-mono">BACKUP_STORAGE_DIR</span> is configured. Imported archives are saved to temporary container disk (<span className="font-mono">data/backups</span>) and can vanish on restart, redeploy, memory limit, or multi-instance routing. Create a private GCS bucket, grant <span className="font-mono">roles/storage.objectAdmin</span>, and set <span className="font-mono">GCS_BACKUP_BUCKET</span> in deployment env vars.
              </>
            ) : (
              <>
                Control-plane imports use default local storage (<span className="font-mono">data/backups</span>). Set{' '}
                <span className="font-mono">GCS_BACKUP_BUCKET</span> (recommended for Cloud Run) or{' '}
                <span className="font-mono">BACKUP_STORAGE_DIR</span> to a persistent volume so imported archives survive restarts and redeploys. VPS snapshots remain safely on the node.
              </>
            )}
          </p>
        </div>
      )}

      {latestRestoreOp && latestRestoreOp.id !== dismissedRestoreOpId && (
        <div
          role={latestRestoreOp.status === 'failed' ? 'alert' : 'status'}
          className={`flex items-start justify-between gap-2 rounded-xl border p-3 text-xs ${
            latestRestoreOp.status === 'queued' || latestRestoreOp.status === 'dispatched'
              ? 'border-amber-500/35 bg-amber-500/10 text-amber-900 dark:text-amber-200'
              : latestRestoreOp.status === 'completed'
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-900 dark:text-emerald-200'
                : 'border-rose-500/35 bg-rose-500/10 text-rose-900 dark:text-rose-200'
          }`}
        >
          <div className="flex items-start gap-2">
            {latestRestoreOp.status === 'queued' || latestRestoreOp.status === 'dispatched' ? (
              <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-amber-500" />
            ) : latestRestoreOp.status === 'completed' ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            ) : (
              <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
            )}
            <div>
              <p className="font-semibold">
                Restore Operation #{latestRestoreOp.id} —{' '}
                {latestRestoreOp.status === 'queued'
                  ? 'Queued for TM Node Agent'
                  : latestRestoreOp.status === 'dispatched'
                    ? 'Running on VPS (downloading, verifying & extracting)…'
                    : latestRestoreOp.status === 'completed'
                      ? 'Completed Successfully'
                      : 'Failed'}
              </p>
              {latestRestoreOp.resultMessage && (
                <p className="mt-0.5 text-[11px] leading-relaxed">{latestRestoreOp.resultMessage}</p>
              )}
            </div>
          </div>
          {latestRestoreOp.status !== 'queued' && latestRestoreOp.status !== 'dispatched' && (
            <button
              type="button"
              onClick={() => setDismissedRestoreOpId(latestRestoreOp.id)}
              aria-label="Dismiss restore status"
              className="rounded p-0.5 hover:bg-black/10 dark:hover:bg-white/10"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {reconcileSummary && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-[11px] text-sky-900 dark:text-sky-200">
          <span>
            Storage check: <strong>{reconcileSummary.totalRecords}</strong> record(s) ·{' '}
            <strong>{reconcileSummary.missingCount}</strong> missing ·{' '}
            <strong>{reconcileSummary.relinkedCount}</strong> relinked ·{' '}
            <strong>{reconcileSummary.orphanCount}</strong> unlinked file(s)
            {!reconcileSummary.storageDirExists ? ' (control-plane backup folder does not exist yet)' : ''}. No records or files were deleted.
          </span>
          <button
            type="button"
            onClick={() => setReconcileSummary(null)}
            aria-label="Dismiss reconcile summary"
            className="rounded p-0.5 hover:bg-sky-500/20"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* Create Remote Backup + Universal Chunked Import */}
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-5">
        <form
          onSubmit={handleCreate}
          className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-white/10 dark:bg-black/20 xl:col-span-2"
        >
          <div className="flex items-center justify-between">
            <div>
              <h4 className="text-xs font-semibold text-slate-900 dark:text-white">Create Server Backup</h4>
              <p className="text-[11px] text-slate-500">Snapshot directly on the assigned TM Node Agent</p>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                disabled={reconciling}
                onClick={() => void handleReconcile(true)}
                title="Verify storage & safely relink exact checksum matches without deleting anything"
                aria-label="Reconcile backup storage"
                className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1.5 text-[10px] font-medium text-slate-600 hover:bg-slate-200/70 disabled:opacity-50 dark:border-white/10 dark:text-slate-300 dark:hover:bg-white/10"
              >
                {reconciling ? <Loader2 className="h-3 w-3 animate-spin" /> : <ShieldCheck className="h-3 w-3" />}
                Reconcile
              </button>
              <button
                type="button"
                onClick={() => void loadBackups()}
                aria-label="Refresh backups"
                className="rounded-lg border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-200/70 dark:border-white/10 dark:text-slate-300 dark:hover:bg-white/10"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>
          <div className="space-y-2">
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Backup label (e.g. Pre-Update Snapshot)"
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                aria-label="Backup scope"
                value={newScope}
                onChange={(e) => setNewScope(e.target.value as typeof newScope)}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-white/10 dark:bg-black/30 dark:text-white"
              >
                <option value="full">Full Server</option>
                <option value="world">Worlds Only</option>
                <option value="plugins">Plugins / Mods</option>
                <option value="config">Configs Only</option>
              </select>
              <select
                aria-label="Backup archive format"
                value={newFormat}
                onChange={(e) => setNewFormat(e.target.value as typeof newFormat)}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 dark:border-white/10 dark:bg-black/30 dark:text-white"
              >
                <option value="zip">Format: ZIP</option>
                <option value="tar.gz">Format: TAR.GZ</option>
                <option value="tar.zst">Format: TAR.ZST</option>
                <option value="tar">Format: TAR</option>
              </select>
            </div>
            <button
              type="submit"
              disabled={creating}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {creating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
              Create Remote Backup
            </button>
          </div>
        </form>

        {/* Universal Chunked Import Panel */}
        <div className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-white/10 dark:bg-black/20 xl:col-span-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-xs font-semibold text-slate-900 dark:text-white">
                Universal Backup Import (Up to {formatBytes(maxUploadBytes)})
              </h4>
              <p className="text-[11px] text-slate-500">
                Resumable {formatBytes(chunkSizeBytes)} chunks · per-chunk SHA-256 · safe for Android &amp; mobile connections
              </p>
            </div>
            {storageHealth && (
              <span
                className={`rounded-md border px-2 py-0.5 text-[10px] font-medium ${
                  storageHealth.gcsConnected
                    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : !storageHealth.writable || storageHealth.ephemeralRuntime || (storageHealth.gcsConfigured && !storageHealth.gcsConnected)
                      ? 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      : storageHealth.persistentStorageConfigured
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                }`}
              >
                {storageHealth.gcsConnected
                  ? `GCS Persistent${storageHealth.gcsBucket ? ` · ${storageHealth.gcsBucket}` : ''}`
                  : storageHealth.gcsConfigured && !storageHealth.gcsConnected
                    ? 'GCS Disconnected'
                    : !storageHealth.writable
                      ? 'Storage Not Writable'
                      : storageHealth.ephemeralRuntime
                        ? `Ephemeral Disk${storageHealth.freeBytes ? ` · ${formatBytes(storageHealth.freeBytes)} free` : ''}`
                        : storageHealth.persistentStorageConfigured
                          ? `Persistent Volume${storageHealth.freeBytes ? ` · ${formatBytes(storageHealth.freeBytes)} free` : ''}`
                          : `Local Disk${storageHealth.freeBytes ? ` · ${formatBytes(storageHealth.freeBytes)} free` : ''}`}
              </span>
            )}
          </div>

          {!uploading && activeUploads.length > 0 && (
            <div className="space-y-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 p-2.5">
              <p className="text-[11px] font-semibold text-sky-900 dark:text-sky-200">
                Resumable Upload(s) Saved on Server
              </p>
              {activeUploads.map((u) => (
                <div
                  key={u.uploadId}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sky-500/20 bg-white/70 px-2.5 py-1.5 text-[11px] dark:bg-black/30"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-slate-900 dark:text-white">{u.fileName}</p>
                    <p className="text-[10px] text-slate-600 dark:text-slate-400">
                      {formatBytes(u.bytesReceived)} / {formatBytes(u.totalSize)} ({u.progressPercent}%) · chunk{' '}
                      {u.nextChunkIndex}/{u.totalChunks}
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        setDestServerId(serverId);
                        if (u.expectedSha256) setExpectedSha256(u.expectedSha256);
                        fileInputRef.current?.click();
                      }}
                      className="rounded-md bg-sky-600 px-2 py-1 text-[10px] font-medium text-white hover:bg-sky-500"
                    >
                      Select File to Resume
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleDiscardResumableSession(serverId, u.uploadId)}
                      className="rounded-md border border-rose-500/30 px-2 py-1 text-[10px] text-rose-600 hover:bg-rose-500/10 dark:text-rose-300"
                    >
                      Discard
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <div>
              <label className="mb-1 block text-[10px] font-medium uppercase tracking-wide text-slate-500">
                Destination Server
              </label>
              <select
                aria-label="Destination server"
                value={destServerId}
                onChange={(e) => setDestServerId(Number(e.target.value))}
                disabled={uploading}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-white/10 dark:bg-black/30 dark:text-white"
              >
                {destinationOptions.map((srv) => (
                  <option key={srv.id} value={srv.id}>
                    {srv.name} (#{srv.id})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[10px] font-medium uppercase tracking-wide text-slate-500">
                Import Scope
              </label>
              <select
                aria-label="Import backup scope"
                value={importScope}
                onChange={(e) => setImportScope(e.target.value as typeof importScope)}
                disabled={uploading}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-white/10 dark:bg-black/30 dark:text-white"
              >
                <option value="full">Full Server</option>
                <option value="world">Worlds Only</option>
                <option value="plugins">Plugins / Mods</option>
                <option value="config">Configs Only</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[10px] font-medium uppercase tracking-wide text-slate-500">
                Label (Optional)
              </label>
              <input
                type="text"
                value={importLabel}
                onChange={(e) => setImportLabel(e.target.value)}
                disabled={uploading}
                placeholder="Auto from filename"
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-[10px] font-medium uppercase tracking-wide text-slate-500">
              Expected SHA-256 Checksum (Optional — Verified Before Saving)
            </label>
            <input
              type="text"
              value={expectedSha256}
              onChange={(e) => setExpectedSha256(e.target.value.trim())}
              disabled={uploading}
              placeholder="64-character hex SHA-256 digest (optional)"
              spellCheck={false}
              className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-[11px] text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
            />
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept={IMPORT_FILE_ACCEPT_ATTR}
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void handleImportFile(f);
            }}
          />

          <div
            onDragOver={(e) => {
              e.preventDefault();
              if (!uploading) setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              if (uploading) return;
              const f = e.dataTransfer.files?.[0];
              if (f) void handleImportFile(f);
            }}
            className={`rounded-xl border-2 border-dashed p-3.5 transition-colors ${
              dragActive
                ? 'border-emerald-500 bg-emerald-500/10'
                : 'border-slate-300 bg-white/70 dark:border-white/15 dark:bg-black/25'
            }`}
          >
            {uploading ? (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex min-w-0 items-center gap-2 font-medium text-slate-900 dark:text-white">
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-500" />
                    <span className="truncate">
                      {uploadPhase === 'initializing'
                        ? `Preparing ${uploadFileName}…`
                        : uploadPhase === 'validating'
                          ? `Validating ${uploadFileName}`
                          : `Uploading ${uploadFileName}`}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {uploadPhase === 'uploading' && (
                      <button
                        type="button"
                        onClick={handlePauseUpload}
                        className="inline-flex items-center gap-1 rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 dark:text-amber-300"
                      >
                        Pause
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void handleCancelUpload()}
                      className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <X className="h-3 w-3" /> Cancel
                    </button>
                  </div>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/10">
                  <div
                    className="h-full bg-emerald-500 transition-all duration-150"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                  <span>
                    {formatBytes(uploadedBytes)} / {formatBytes(uploadTotalBytes)} ({uploadProgress}%)
                  </span>
                  <span>
                    {uploadStatusNote ||
                      (uploadSpeedBps > 0
                        ? `${formatBytes(uploadSpeedBps)}/s · ${formatBytes(chunkSizeBytes)} chunks`
                        : `${formatBytes(chunkSizeBytes)} chunks`)}
                  </span>
                </div>
              </div>
            ) : (
              <div className="flex flex-col items-center justify-between gap-3 sm:flex-row">
                <div className="flex items-start gap-2.5 text-left">
                  <FolderArchive className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
                  <div>
                    <p className="text-xs font-medium text-slate-800 dark:text-slate-100">
                      Choose or drop your archive directly from your device (Android, PC, or tablet)
                    </p>
                    <p className="mt-1 font-mono text-[10px] leading-relaxed text-slate-500 dark:text-slate-400">
                      {IMPORT_EXT_LABELS.join(' · ')}
                    </p>
                    <p className="mt-1 text-[10px] text-slate-500 dark:text-slate-400">
                      On Android, tap Pause before switching apps or just re-select the same file later—uploads resume automatically.
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500"
                >
                  <Upload className="h-3.5 w-3.5" /> Select Archive
                </button>
              </div>
            )}
          </div>

          {uploadError && (
            <div
              role="alert"
              className="flex items-start justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-700 dark:text-rose-200"
            >
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" />
                <div>
                  <p className="font-semibold">
                    Import rejected: {uploadError.fileName}
                    {uploadError.code ? (
                      <span className="ml-1.5 rounded bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px]">
                        {uploadError.code}
                      </span>
                    ) : null}
                  </p>
                  <p className="mt-0.5 text-[11px]">{uploadError.message}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setUploadError(null)}
                aria-label="Dismiss error"
                className="rounded p-0.5 hover:bg-rose-500/20"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {lastImportSummary && (
            <div className="flex items-start justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-800 dark:text-emerald-200">
              <div className="flex items-start gap-2">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
                <div>
                  <p className="font-semibold">
                    Verified {lastImportSummary.validation.formatLabel || 'Archive'} → {lastImportSummary.destLabel}
                  </p>
                  <p className="mt-0.5 text-[11px]">
                    {lastImportSummary.validation.entryCount ?? 0} entries ·{' '}
                    {formatBytes(lastImportSummary.validation.totalUncompressedBytes ?? 0)} uncompressed
                    {lastImportSummary.validation.extensionMismatch
                      ? ' · real format detected from file header'
                      : ''}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setLastImportSummary(null)}
                aria-label="Dismiss summary"
                className="rounded p-0.5 hover:bg-emerald-500/20"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Backup List */}
      {loading ? (
        <div className="flex items-center gap-2 py-6 text-xs text-slate-500 dark:text-slate-400">
          <Loader2 className="h-4 w-4 animate-spin text-emerald-500" /> Loading backups...
        </div>
      ) : backups.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-black/15 dark:text-slate-400">
          <Archive className="mx-auto mb-2 h-6 w-6 text-slate-400" />
          No backups yet. Create a remote backup via an online TM Node Agent or import any of the 14 supported archive formats above.
        </div>
      ) : (
        <div className="space-y-2.5">
          {backups.map((bk) => {
            const isExportOpen = openExportId === bk.id;
            const isExporting = exportingKey?.startsWith(`${bk.id}:`);
            return (
              <div
                key={bk.id}
                className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-white/10 dark:bg-black/20"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    {editingId === bk.id ? (
                      <div className="flex items-center gap-2">
                        <input
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          className="rounded-lg border border-emerald-500/40 bg-white px-2 py-1 text-xs text-slate-900 dark:bg-black/40 dark:text-white"
                        />
                        <button
                          type="button"
                          onClick={() => void handleRenameSave(bk.id)}
                          className="rounded-lg bg-emerald-600 px-2 py-1 text-[11px] text-white"
                        >
                          Save
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="rounded-lg bg-slate-200 px-2 py-1 text-[11px] text-slate-700 dark:bg-white/10 dark:text-slate-300"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <FileArchive className="h-4 w-4 text-emerald-500" />
                        <span className="text-sm font-semibold text-slate-900 dark:text-white">{bk.name}</span>
                        <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-sky-700 dark:text-sky-300">
                          {getFormatBadgeLabel(bk.archiveFormat)}
                        </span>
                        <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] uppercase text-slate-600 dark:border-white/10 dark:bg-white/5 dark:text-slate-300">
                          {bk.scope}
                        </span>
                        <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] uppercase text-slate-500 dark:border-white/10 dark:bg-white/5 dark:text-slate-400">
                          {bk.sourceType || 'agent'}
                        </span>
                        {bk.storageInfo && (
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase ${
                              bk.storageInfo.state === 'missing' ||
                              bk.storageInfo.state === 'size_mismatch' ||
                              bk.storageInfo.state === 'checksum_mismatch' ||
                              bk.storageInfo.state === 'invalid_path' ||
                              bk.storageInfo.state === 'symlink_blocked'
                                ? 'border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                : bk.storageInfo.location === 'gcs' ||
                                    bk.storageInfo.location === 'vps_volume' ||
                                    bk.storageInfo.location === 'vps_agent_store'
                                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                                  : 'border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300'
                            }`}
                          >
                            {bk.storageInfo.state === 'missing'
                              ? 'File Missing'
                              : bk.storageInfo.state === 'size_mismatch'
                                ? 'Size Mismatch'
                                : bk.storageInfo.state === 'checksum_mismatch'
                                  ? 'Checksum Mismatch'
                                  : bk.storageInfo.location === 'gcs'
                                    ? 'GCS Persistent'
                                    : bk.storageInfo.location === 'vps_volume'
                                      ? 'VPS Node'
                                      : bk.storageInfo.location === 'vps_agent_store'
                                        ? 'VPS Store'
                                        : bk.storageInfo.location === 'control_plane'
                                          ? 'Control Plane'
                                          : 'Unlinked'}
                          </span>
                        )}
                        {bk.isAutomatic && (
                          <span className="rounded border border-violet-500/30 bg-violet-500/15 px-1.5 py-0.5 text-[10px] font-medium uppercase text-violet-700 dark:text-violet-300">
                            Auto Safety
                          </span>
                        )}
                        <span
                          className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase ${
                            bk.status === 'verified' || bk.status === 'completed'
                              ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                              : bk.status === 'failed'
                                ? 'border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                : 'border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                          }`}
                        >
                          {bk.status === 'verified' || bk.status === 'completed' ? (
                            <CheckCircle2 className="h-3 w-3" />
                          ) : bk.status === 'failed' ? (
                            <XCircle className="h-3 w-3" />
                          ) : (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          )}
                          {bk.status}
                          {bk.status !== 'verified' && bk.status !== 'completed' && bk.status !== 'failed' && typeof bk.progressPercent === 'number'
                            ? ` ${bk.progressPercent}%`
                            : ''}
                        </span>
                      </div>
                    )}
                    <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                      <span>
                        Size: <strong className="text-slate-900 dark:text-slate-200">{formatBytes(bk.sizeBytes)}</strong>
                      </span>
                      <span>
                        Created:{' '}
                        <strong className="text-slate-900 dark:text-slate-200">
                          {new Date(bk.createdAt).toLocaleString()}
                        </strong>
                      </span>
                      {bk.checksum && (
                        <span className="font-mono">
                          SHA-256:{' '}
                          <strong className="text-slate-800 dark:text-slate-300">{bk.checksum.slice(0, 14)}…</strong>
                        </span>
                      )}
                      {bk.storagePath && (
                        <span className="font-mono text-[10px] text-slate-500">
                          {bk.storagePath}
                        </span>
                      )}
                    </div>
                    {bk.description && (
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{bk.description}</p>
                    )}
                    {bk.errorMessage && (
                      <p className="mt-1 text-[11px] text-rose-600 dark:text-rose-300">{bk.errorMessage}</p>
                    )}
                    {bk.storageInfo && bk.storageInfo.state !== 'available' && bk.storageInfo.state !== 'remote_unverified' && bk.storageInfo.restoreBlockReason ? (
                      <div className="mt-1.5 rounded-lg border border-rose-500/25 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-700 dark:text-rose-200">
                        <p className="font-medium">{bk.storageInfo.restoreBlockReason}</p>
                        {bk.storageInfo.recoveryHint && (
                          <p className="mt-0.5 text-[10px] opacity-90">{bk.storageInfo.recoveryHint}</p>
                        )}
                      </div>
                    ) : bk.restoreEligibility && !bk.restoreEligibility.eligible && bk.restoreEligibility.primaryReason ? (
                      <div className="mt-1.5 rounded-lg border border-amber-500/25 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
                        <p className="font-medium">Restore needs attention: {bk.restoreEligibility.primaryReason}</p>
                      </div>
                    ) : bk.restoreEligibility?.requiresConversion ? (
                      <p className="mt-1 text-[10px] text-sky-700 dark:text-sky-300">
                        Restore ready: control plane converts {getFormatBadgeLabel(bk.archiveFormat)} → TAR.GZ safely before transferring to TM Node Agent.
                      </p>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      disabled={verifyingId === bk.id}
                      onClick={() => void handleVerify(bk)}
                      aria-label={`Verify backup ${bk.name}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
                    >
                      {verifyingId === bk.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <ShieldCheck className="h-3 w-3" />}
                      Verify
                    </button>
                    {bk.sourceType === 'import' && (
                      <button
                        type="button"
                        onClick={() => void handleInspect(bk)}
                        aria-label={`Inspect backup ${bk.name}`}
                        className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
                      >
                        <Eye className="h-3 w-3" /> Inspect
                      </button>
                    )}

                    {/* Download / Multi-Format Export dropdown */}
                    <div className="relative" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex overflow-hidden rounded-lg border border-slate-300 bg-white dark:border-white/10 dark:bg-white/5">
                        <button
                          type="button"
                          disabled={Boolean(isExporting)}
                          onClick={() => void handleDownload(bk, 'original')}
                          aria-label={`Download backup ${bk.name}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:text-slate-200 dark:hover:bg-white/10"
                        >
                          {isExporting ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Download className="h-3 w-3" />
                          )}
                          Export
                        </button>
                        <button
                          type="button"
                          disabled={Boolean(isExporting)}
                          onClick={() => setOpenExportId(isExportOpen ? null : bk.id)}
                          aria-label={`Choose export format for ${bk.name}`}
                          className="border-l border-slate-300 px-1.5 py-1 text-slate-600 hover:bg-slate-100 dark:border-white/10 dark:text-slate-300 dark:hover:bg-white/10"
                        >
                          <ChevronDown className="h-3 w-3" />
                        </button>
                      </div>
                      {isExportOpen && (
                        <div className="absolute right-0 z-30 mt-1 w-44 rounded-xl border border-slate-200 bg-white p-1 shadow-xl dark:border-white/15 dark:bg-slate-900">
                          <button
                            type="button"
                            onClick={() => void handleDownload(bk, 'original')}
                            className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-[11px] text-slate-800 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-white/10"
                          >
                            <span>Original</span>
                            <span className="font-mono text-[10px] text-slate-400">
                              {getFormatBadgeLabel(bk.archiveFormat)}
                            </span>
                          </button>
                          <div className="my-1 border-t border-slate-200 dark:border-white/10" />
                          {exportFormats.map((fmt) => (
                            <button
                              key={fmt.id}
                              type="button"
                              onClick={() => void handleDownload(bk, fmt.id as ExportFormatId)}
                              className="flex w-full items-center justify-between rounded-lg px-2.5 py-1.5 text-left text-[11px] text-slate-800 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-white/10"
                            >
                              <span>Convert to {fmt.label}</span>
                              <span className="font-mono text-[10px] text-slate-400">{fmt.primaryExt}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        setEditingId(bk.id);
                        setEditName(bk.name);
                      }}
                      aria-label={`Rename backup ${bk.name}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2 py-1 text-[11px] text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
                    >
                      <Edit3 className="h-3 w-3" />
                    </button>
                    <button
                      type="button"
                      disabled={restoring}
                      title={
                        bk.restoreEligibility && !bk.restoreEligibility.eligible
                          ? bk.restoreEligibility.primaryReason || 'Click to view restore requirements'
                          : 'Run preflight checks and restore backup onto VPS node'
                      }
                      onClick={() => void handleOpenRestorePreflight(bk)}
                      aria-label={`Restore backup ${bk.name}`}
                      className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors disabled:opacity-50 ${
                        bk.restoreEligibility?.eligible === false
                          ? 'border-slate-300 bg-slate-200/70 text-slate-700 hover:bg-slate-200 dark:border-white/15 dark:bg-white/5 dark:text-slate-300 dark:hover:bg-white/10'
                          : 'border-amber-500/35 bg-amber-500/15 text-amber-800 hover:bg-amber-500/25 dark:text-amber-200'
                      }`}
                    >
                      {bk.restoreEligibility?.eligible === false ? (
                        <AlertTriangle className="h-3 w-3 text-amber-500" />
                      ) : (
                        <RotateCcw className="h-3 w-3" />
                      )}
                      Restore
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(bk)}
                      aria-label={`Delete backup ${bk.name}`}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Inspect Modal */}
      {inspectState && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-2xl border border-white/15 bg-slate-950 p-5 text-white shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold">Inspect Backup Archive</h3>
                <p className="text-xs text-slate-400">{inspectState.backup.name}</p>
              </div>
              <button
                type="button"
                onClick={() => setInspectState(null)}
                aria-label="Close inspect dialog"
                className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {inspectState.loading ? (
              <div className="flex items-center gap-2 py-8 text-xs text-slate-300">
                <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
                Scanning archive headers, integrity, and Minecraft contents…
              </div>
            ) : inspectState.error ? (
              <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
                {inspectState.error}
              </div>
            ) : inspectState.validation ? (
              <div className="mt-4 space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                  <div className="rounded-lg border border-white/10 bg-white/5 p-2.5">
                    <p className="text-[10px] uppercase text-slate-400">Detected Format</p>
                    <p className="mt-0.5 font-mono font-semibold text-sky-300">
                      {getFormatBadgeLabel(inspectState.validation.format)}
                    </p>
                  </div>
                  <div className="rounded-lg border border-white/10 bg-white/5 p-2.5">
                    <p className="text-[10px] uppercase text-slate-400">Entries</p>
                    <p className="mt-0.5 font-semibold">{inspectState.validation.entryCount ?? 0}</p>
                  </div>
                  <div className="rounded-lg border border-white/10 bg-white/5 p-2.5">
                    <p className="text-[10px] uppercase text-slate-400">Uncompressed</p>
                    <p className="mt-0.5 font-semibold">
                      {formatBytes(inspectState.validation.totalUncompressedBytes ?? 0)}
                    </p>
                  </div>
                </div>

                {inspectState.validation.minecraftContents && (
                  <div className="rounded-xl border border-white/10 bg-white/5 p-3">
                    <p className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold text-slate-200">
                      <Database className="h-3.5 w-3.5 text-emerald-400" /> Detected Minecraft Contents
                    </p>
                    <div className="flex flex-wrap gap-1.5 text-[10px]">
                      {inspectState.validation.minecraftContents.worlds.length > 0 && (
                        <span className="rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                          Worlds: {inspectState.validation.minecraftContents.worlds.join(', ')}
                        </span>
                      )}
                      {inspectState.validation.minecraftContents.hasPlugins && (
                        <span className="rounded border border-sky-500/30 bg-sky-500/15 px-2 py-0.5 text-sky-300">
                          Plugins
                        </span>
                      )}
                      {inspectState.validation.minecraftContents.hasMods && (
                        <span className="rounded border border-violet-500/30 bg-violet-500/15 px-2 py-0.5 text-violet-300">
                          Mods
                        </span>
                      )}
                      {inspectState.validation.minecraftContents.hasConfigs && (
                        <span className="rounded border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-amber-300">
                          Configs
                        </span>
                      )}
                      {inspectState.validation.minecraftContents.hasDatabases && (
                        <span className="rounded border border-teal-500/30 bg-teal-500/15 px-2 py-0.5 text-teal-300">
                          Databases
                        </span>
                      )}
                      {inspectState.validation.minecraftContents.hasServerJar && (
                        <span className="rounded border border-white/20 bg-white/10 px-2 py-0.5 text-white">
                          server.jar
                        </span>
                      )}
                    </div>
                  </div>
                )}

                {inspectState.validation.sampleEntries && inspectState.validation.sampleEntries.length > 0 && (
                  <div className="rounded-xl border border-white/10 bg-black/40 p-3">
                    <p className="mb-1.5 text-[10px] font-semibold uppercase text-slate-400">Sample Entries</p>
                    <div className="max-h-40 space-y-1 overflow-y-auto font-mono text-[11px] text-slate-300">
                      {inspectState.validation.sampleEntries.map((entry, idx) => (
                        <div key={idx} className="truncate">
                          {entry}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : null}

            <div className="mt-4 flex justify-end">
              <button
                type="button"
                onClick={() => setInspectState(null)}
                className="rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-200 hover:bg-white/10"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Restore Preflight & Confirmation Dialog */}
      {restoreModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="max-h-[90vh] w-full max-w-xl overflow-y-auto rounded-2xl border border-amber-500/40 bg-slate-950 p-5 text-white shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold text-white">Restore Backup Preflight</h3>
                <p className="mt-0.5 text-xs text-slate-400">
                  {restoreModal.backup.name} ({getFormatBadgeLabel(restoreModal.backup.archiveFormat)} ·{' '}
                  {formatBytes(restoreModal.backup.sizeBytes)} · {restoreModal.backup.scope})
                </p>
              </div>
              <button
                type="button"
                disabled={restoring}
                onClick={() => setRestoreModal(null)}
                aria-label="Close restore dialog"
                className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white disabled:opacity-40"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {restoreModal.loading ? (
              <div className="flex items-center gap-2.5 py-10 text-xs text-slate-300">
                <Loader2 className="h-4 w-4 animate-spin text-amber-400" />
                Verifying archive existence, size, SHA-256, entry safety, and VPS node readiness…
              </div>
            ) : restoreModal.error ? (
              <div className="mt-4 rounded-xl border border-rose-500/35 bg-rose-500/10 p-3 text-xs text-rose-200">
                <p className="font-semibold">Preflight check failed</p>
                <p className="mt-1">{restoreModal.error}</p>
              </div>
            ) : restoreModal.preflight ? (
              <div className="mt-4 space-y-3 text-xs">
                {/* Summary Banner */}
                <div
                  className={`flex items-start gap-2 rounded-xl border p-3 ${
                    restoreModal.preflight.eligible
                      ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-100'
                      : 'border-rose-500/35 bg-rose-500/10 text-rose-100'
                  }`}
                >
                  {restoreModal.preflight.eligible ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <div>
                    <p className="font-semibold">
                      {restoreModal.preflight.eligible
                        ? 'All safety checks passed — ready to restore'
                        : `Restore blocked (${restoreModal.preflight.blockers.length} requirement${restoreModal.preflight.blockers.length === 1 ? '' : 's'} not met)`}
                    </p>
                    {restoreModal.preflight.requiresConversion && (
                      <p className="mt-0.5 text-[11px] opacity-90">
                        {getFormatBadgeLabel(restoreModal.backup.archiveFormat)} archive will be safely converted to{' '}
                        <strong>TAR.GZ</strong> on the control plane before transfer to TM Node Agent.
                      </p>
                    )}
                    {!restoreModal.preflight.eligible && restoreModal.preflight.primaryReason && (
                      <p className="mt-0.5 text-[11px] opacity-95">{restoreModal.preflight.primaryReason}</p>
                    )}
                  </div>
                </div>

                {/* Live Preflight Checklist */}
                <div className="space-y-1.5 rounded-xl border border-white/10 bg-white/5 p-3">
                  <p className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-slate-400">
                    Verification Checklist
                  </p>
                  {restoreModal.preflight.checks.map((chk) => (
                    <div key={chk.key} className="flex items-start gap-2 text-[11px]">
                      {!chk.passed ? (
                        <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
                      ) : chk.warning ? (
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
                      ) : (
                        <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      )}
                      <div>
                        <span className="font-semibold text-slate-200">{chk.label}: </span>
                        <span className={!chk.passed ? 'text-rose-200' : chk.warning ? 'text-amber-200' : 'text-slate-300'}>
                          {chk.detail}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>

                {/* What Will Be Replaced Preview */}
                {restoreModal.preflight.validation && (
                  <div className="rounded-xl border border-white/10 bg-white/5 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-200">
                        <Database className="h-3.5 w-3.5 text-sky-400" /> Contents That Will Replace Matching Files
                      </p>
                      <span className="text-[10px] text-slate-400">
                        {restoreModal.preflight.validation.entryCount ?? 0} entries ·{' '}
                        {formatBytes(restoreModal.preflight.validation.totalUncompressedBytes ?? 0)} uncompressed
                      </span>
                    </div>
                    {restoreModal.preflight.validation.minecraftContents && (
                      <div className="mt-2 flex flex-wrap gap-1.5 text-[10px]">
                        {restoreModal.preflight.validation.minecraftContents.worlds.length > 0 && (
                          <span className="rounded border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                            Worlds: {restoreModal.preflight.validation.minecraftContents.worlds.join(', ')}
                          </span>
                        )}
                        {restoreModal.preflight.validation.minecraftContents.hasPlugins && (
                          <span className="rounded border border-sky-500/30 bg-sky-500/15 px-2 py-0.5 text-sky-300">
                            Plugins
                          </span>
                        )}
                        {restoreModal.preflight.validation.minecraftContents.hasMods && (
                          <span className="rounded border border-violet-500/30 bg-violet-500/15 px-2 py-0.5 text-violet-300">
                            Mods
                          </span>
                        )}
                        {restoreModal.preflight.validation.minecraftContents.hasConfigs && (
                          <span className="rounded border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-amber-300">
                            Configs
                          </span>
                        )}
                        {restoreModal.preflight.validation.minecraftContents.hasDatabases && (
                          <span className="rounded border border-teal-500/30 bg-teal-500/15 px-2 py-0.5 text-teal-300">
                            Databases
                          </span>
                        )}
                        {restoreModal.preflight.validation.minecraftContents.hasServerJar && (
                          <span className="rounded border border-white/20 bg-white/10 px-2 py-0.5 text-white">
                            server.jar
                          </span>
                        )}
                      </div>
                    )}
                    {restoreModal.preflight.validation.sampleEntries &&
                      restoreModal.preflight.validation.sampleEntries.length > 0 && (
                        <div className="mt-2 max-h-28 space-y-0.5 overflow-y-auto rounded-lg bg-black/40 p-2 font-mono text-[10px] text-slate-300">
                          {restoreModal.preflight.validation.sampleEntries.slice(0, 20).map((entry, idx) => (
                            <div key={idx} className="truncate">
                              {entry}
                            </div>
                          ))}
                        </div>
                      )}
                  </div>
                )}

                {/* Agent Upgrade Helpful Action when blocked by older agent */}
                {!restoreModal.preflight.eligible &&
                  restoreModal.preflight.checks.some((c) => c.key === 'agent_version' && !c.passed) && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 p-3 text-[11px] text-sky-100">
                      <span>
                        Need to restore right away before upgrading TM Node Agent? Export a ready-to-upload TAR.GZ copy:
                      </span>
                      <button
                        type="button"
                        onClick={() => void handleDownload(restoreModal.backup, 'tar.gz')}
                        className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-sky-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
                      >
                        <Download className="h-3 w-3" /> Export TAR.GZ
                      </button>
                    </div>
                  )}

                {/* Safety Snapshot & Explicit Confirmation Controls */}
                {restoreModal.preflight.eligible && (
                  <div className="space-y-2">
                    <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-100">
                      <input
                        type="checkbox"
                        checked={createPreRestoreBackup}
                        onChange={(e) => setCreatePreRestoreBackup(e.target.checked)}
                        className="mt-0.5 h-4 w-4 accent-emerald-500"
                      />
                      <span>
                        <strong className="block font-semibold text-emerald-300">
                          Create automatic pre-restore safety backup
                        </strong>
                        <span className="text-[11px] text-slate-300">
                          Snapshots current server files before overwriting. Restore aborts safely if this snapshot fails.
                        </span>
                      </span>
                    </label>

                    <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 p-3 text-xs text-amber-100">
                      <input
                        type="checkbox"
                        checked={confirmOverwriteChecked}
                        onChange={(e) => setConfirmOverwriteChecked(e.target.checked)}
                        className="mt-0.5 h-4 w-4 accent-amber-500"
                      />
                      <span>
                        <strong className="block font-semibold text-amber-300">
                          I confirm matching files in this server will be replaced
                        </strong>
                        <span className="text-[11px] text-slate-300">
                          Ensure your Minecraft server is stopped. Uploaded scripts are never executed automatically.
                        </span>
                      </span>
                    </label>
                  </div>
                )}

                {restoreModal.submitError && (
                  <div role="alert" className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-2.5 text-[11px] text-rose-200">
                    {restoreModal.submitError}
                  </div>
                )}
              </div>
            ) : null}

            <div className="mt-4 flex flex-wrap justify-end gap-2">
              {restoreModal.preflight && !restoreModal.preflight.eligible && (
                <button
                  type="button"
                  onClick={() => void handleOpenRestorePreflight(restoreModal.backup)}
                  className="inline-flex items-center gap-1 rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-200 hover:bg-white/10"
                >
                  <RefreshCw className="h-3.5 w-3.5" /> Re-check
                </button>
              )}
              <button
                type="button"
                disabled={restoring}
                onClick={() => setRestoreModal(null)}
                className="rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-300 hover:bg-white/5 disabled:opacity-40"
              >
                Close
              </button>
              <button
                type="button"
                disabled={
                  restoring ||
                  restoreModal.loading ||
                  !restoreModal.preflight?.eligible ||
                  !confirmOverwriteChecked
                }
                onClick={() => void handleConfirmRestore()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-500 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {restoring && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Confirm &amp; Restore
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Delete Confirmation Dialog */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-rose-500/40 bg-slate-950 p-5 shadow-2xl">
            <h3 className="text-base font-semibold text-white">Delete Backup Permanently?</h3>
            <p className="mt-2 text-xs text-slate-300">
              This will permanently remove <strong>&quot;{deleteTarget.name}&quot;</strong> (
              {formatBytes(deleteTarget.sizeBytes)}) from your backup list and storage.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-300 hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDelete()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-50"
              >
                {deleting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Delete Backup
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
