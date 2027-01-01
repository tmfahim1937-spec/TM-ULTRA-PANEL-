import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Archive,
  Check,
  CheckCircle2,
  Copy,
  Database,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  Plug,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import type { DatabaseBackupRecord, DatabaseRecord } from '../types';
import { apiFetch, getAuthHeaders } from '../lib/api';

interface ServerDatabasesPanelProps {
  serverId: number;
  notify: (title: string, message?: string, type?: 'info' | 'success' | 'warning' | 'error') => void;
}

interface EngineHealth {
  configured: boolean;
  healthy: boolean;
  engineType: string;
  host: string;
  port: number;
  version: string;
  latencyMs: number | null;
  error?: string;
  dockerSetupSnippet?: string;
}

interface ConnectionSnippets {
  jdbcUrl: string;
  genericYaml: string;
  luckPerms: string;
  coreProtect: string;
  liteBans: string;
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ServerDatabasesPanel({ serverId, notify }: ServerDatabasesPanelProps) {
  const [databases, setDatabases] = useState<DatabaseRecord[]>([]);
  const [engineConfigured, setEngineConfigured] = useState(false);
  const [engineType, setEngineType] = useState('mariadb');
  const [engineHost, setEngineHost] = useState('');
  const [enginePort, setEnginePort] = useState(3306);
  const [dockerSnippet, setDockerSnippet] = useState('');
  const [health, setHealth] = useState<EngineHealth | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);

  const [dbName, setDbName] = useState('');
  const [remoteAccess, setRemoteAccess] = useState('%');
  const [privileges, setPrivileges] = useState<'ALL PRIVILEGES' | 'READ/WRITE' | 'READ ONLY'>('ALL PRIVILEGES');

  const [revealedPassword, setRevealedPassword] = useState<{ dbName: string; username: string; password: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState('');
  const [testingId, setTestingId] = useState<number | null>(null);

  // Connect & Plugin Snippets modal
  const [connectTarget, setConnectTarget] = useState<DatabaseRecord | null>(null);
  const [connectSnippets, setConnectSnippets] = useState<ConnectionSnippets | null>(null);
  const [connectTab, setConnectTab] = useState<'luckPerms' | 'coreProtect' | 'liteBans' | 'jdbcUrl' | 'genericYaml'>('luckPerms');
  const [connectPasswordVisible, setConnectPasswordVisible] = useState(false);
  const [connectRevealNote, setConnectRevealNote] = useState('');
  const [connectLoading, setConnectLoading] = useState(false);

  // Database SQL Backup modal
  const [backupTarget, setBackupTarget] = useState<DatabaseRecord | null>(null);
  const [dbBackups, setDbBackups] = useState<DatabaseBackupRecord[]>([]);
  const [backupsLoading, setBackupsLoading] = useState(false);
  const [creatingBackup, setCreatingBackup] = useState(false);
  const [restoringBackupId, setRestoringBackupId] = useState<number | null>(null);
  const [confirmRestoreBackup, setConfirmRestoreBackup] = useState<DatabaseBackupRecord | null>(null);

  // In-app delete confirmation modal
  const [deleteTarget, setDeleteTarget] = useState<DatabaseRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadDatabases = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiFetch<{
        databases: DatabaseRecord[];
        engineConfigured: boolean;
        engineType: string;
        engineHost: string;
        enginePort?: number;
        dockerSetupSnippet?: string;
      }>(`/api/servers/${serverId}/databases`);
      setDatabases(data.databases || []);
      setEngineConfigured(Boolean(data.engineConfigured));
      setEngineType(data.engineType || 'mariadb');
      setEngineHost(data.engineHost || '');
      setEnginePort(data.enginePort || 3306);
      if (data.dockerSetupSnippet) setDockerSnippet(data.dockerSetupSnippet);
    } catch (err) {
      notify('Database load failed', err instanceof Error ? err.message : 'Unable to fetch databases', 'error');
    } finally {
      setLoading(false);
    }
  }, [serverId, notify]);

  const handleCheckHealth = useCallback(async () => {
    setCheckingHealth(true);
    try {
      const data = await apiFetch<{ health: EngineHealth }>(`/api/servers/${serverId}/databases/health`);
      setHealth(data.health);
      if (data.health.dockerSetupSnippet) setDockerSnippet(data.health.dockerSetupSnippet);
      notify(
        data.health.healthy ? 'Database engine healthy' : 'Database engine unavailable',
        data.health.healthy
          ? `${data.health.engineType.toUpperCase()} ${data.health.version} responded in ${data.health.latencyMs}ms.`
          : data.health.error || 'Engine did not respond.',
        data.health.healthy ? 'success' : 'warning'
      );
    } catch (err) {
      notify('Health check failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setCheckingHealth(false);
    }
  }, [serverId, notify]);

  useEffect(() => {
    void loadDatabases();
  }, [loadDatabases]);

  const handleCopy = async (label: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(label);
      notify('Copied', label, 'success');
      setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      notify('Copy failed', 'Clipboard access was denied by browser.', 'warning');
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dbName.trim()) return;
    setCreating(true);
    try {
      const data = await apiFetch<{
        database: DatabaseRecord;
        generatedPassword: string;
        engineConfigured: boolean;
      }>(`/api/servers/${serverId}/databases`, {
        method: 'POST',
        body: JSON.stringify({
          name: dbName.trim(),
          remoteAccess: remoteAccess.trim() || '%',
          privileges,
        }),
      });
      setRevealedPassword({
        dbName: data.database.name,
        username: data.database.username,
        password: data.generatedPassword,
      });
      setDbName('');
      await loadDatabases();
      notify(
        data.engineConfigured ? 'Database provisioned' : 'Credentials generated (engine unconfigured)',
        data.engineConfigured
          ? `Provisioned ${data.database.name} on ${engineType.toUpperCase()}. Credentials encrypted at rest.`
          : 'No MySQL/MariaDB host is configured yet. Record marked requires_engine.',
        data.engineConfigured ? 'success' : 'warning'
      );
    } catch (err) {
      notify('Create database failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setCreating(false);
    }
  };

  const handleResetPassword = async (dbItem: DatabaseRecord) => {
    try {
      const data = await apiFetch<{ database: DatabaseRecord; generatedPassword?: string }>(
        `/api/servers/${serverId}/databases/${dbItem.id}`,
        {
          method: 'PATCH',
          body: JSON.stringify({ resetPassword: true }),
        }
      );
      if (data.generatedPassword) {
        setRevealedPassword({
          dbName: data.database.name,
          username: data.database.username,
          password: data.generatedPassword,
        });
      }
      await loadDatabases();
      notify('Password rotated', `Rotated and re-encrypted password for ${dbItem.username}.`, 'success');
    } catch (err) {
      notify('Reset failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleUpdatePrivileges = async (dbItem: DatabaseRecord, nextPriv: string) => {
    try {
      await apiFetch(`/api/servers/${serverId}/databases/${dbItem.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ privileges: nextPriv }),
      });
      await loadDatabases();
      notify('Privileges updated', `${dbItem.name} set to ${nextPriv}.`, 'success');
    } catch (err) {
      notify('Update failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleTestConnection = async (dbItem: DatabaseRecord) => {
    setTestingId(dbItem.id);
    try {
      const res = await apiFetch<{ ok: boolean; latencyMs?: number; tableCount?: number; sizeMb?: number; error?: string }>(
        `/api/servers/${serverId}/databases/${dbItem.id}/test`,
        { method: 'POST' }
      );
      await loadDatabases();
      if (res.ok) {
        notify('Connection verified', `${dbItem.name} responded in ${res.latencyMs}ms (${res.tableCount} tables · ${res.sizeMb} MB).`, 'success');
      } else {
        notify('Connection failed', res.error || 'Unable to connect.', 'warning');
      }
    } catch (err) {
      notify('Test failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setTestingId(null);
    }
  };

  const openConnectModal = async (dbItem: DatabaseRecord, reveal = false) => {
    setConnectTarget(dbItem);
    setConnectLoading(true);
    setConnectPasswordVisible(reveal);
    setConnectRevealNote('');
    try {
      const data = await apiFetch<{
        snippets: ConnectionSnippets;
        revealedPassword?: string | null;
        revealNote?: string;
      }>(`/api/servers/${serverId}/databases/${dbItem.id}/connection-info${reveal ? '?reveal=true' : ''}`);
      setConnectSnippets(data.snippets);
      if (data.revealNote) setConnectRevealNote(data.revealNote);
    } catch (err) {
      notify('Load snippets failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setConnectLoading(false);
    }
  };

  const openBackupsModal = async (dbItem: DatabaseRecord) => {
    setBackupTarget(dbItem);
    setBackupsLoading(true);
    try {
      const data = await apiFetch<{ backups: DatabaseBackupRecord[] }>(
        `/api/servers/${serverId}/databases/${dbItem.id}/backups`
      );
      setDbBackups(data.backups || []);
    } catch (err) {
      notify('Load DB backups failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setBackupsLoading(false);
    }
  };

  const handleCreateDbBackup = async () => {
    if (!backupTarget) return;
    setCreatingBackup(true);
    try {
      await apiFetch(`/api/servers/${serverId}/databases/${backupTarget.id}/backups`, { method: 'POST' });
      await openBackupsModal(backupTarget);
      await loadDatabases();
      notify('SQL backup created', `Exported gzipped SQL dump (.sql.gz) for ${backupTarget.name}.`, 'success');
    } catch (err) {
      notify('SQL backup failed', err instanceof Error ? err.message : 'Error', 'warning');
    } finally {
      setCreatingBackup(false);
    }
  };

  const handleDownloadDbBackup = async (bk: DatabaseBackupRecord) => {
    try {
      const headers = await getAuthHeaders();
      const res = await fetch(`/api/servers/${serverId}/databases/${bk.databaseId}/backups/${bk.id}/download`, { headers });
      if (!res.ok) {
        const d = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
        throw new Error(d.error || 'Download failed');
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = bk.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      notify('Download failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleRestoreDbBackup = async () => {
    if (!confirmRestoreBackup || !backupTarget) return;
    setRestoringBackupId(confirmRestoreBackup.id);
    try {
      const res = await apiFetch<{ executedStatements: number }>(
        `/api/servers/${serverId}/databases/${confirmRestoreBackup.databaseId}/backups/${confirmRestoreBackup.id}/restore`,
        {
          method: 'POST',
          body: JSON.stringify({ confirmOverwrite: true }),
        }
      );
      setConfirmRestoreBackup(null);
      notify('Database restored', `Executed ${res.executedStatements} SQL statements into ${backupTarget.name}.`, 'success');
    } catch (err) {
      notify('Restore failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setRestoringBackupId(null);
    }
  };

  const handleDeleteDbBackup = async (bk: DatabaseBackupRecord) => {
    if (!backupTarget) return;
    try {
      await apiFetch(`/api/servers/${serverId}/databases/${bk.databaseId}/backups/${bk.id}`, { method: 'DELETE' });
      await openBackupsModal(backupTarget);
      await loadDatabases();
      notify('DB backup deleted', bk.filename, 'info');
    } catch (err) {
      notify('Delete failed', err instanceof Error ? err.message : 'Error', 'error');
    }
  };

  const handleConfirmDeleteDb = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await apiFetch(`/api/servers/${serverId}/databases/${deleteTarget.id}`, { method: 'DELETE' });
      const removed = deleteTarget.name;
      setDeleteTarget(null);
      await loadDatabases();
      notify('Database deleted', `Removed ${removed}.`, 'info');
    } catch (err) {
      notify('Delete failed', err instanceof Error ? err.message : 'Error', 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Engine Status & Health Check Banner */}
      <div
        className={`flex flex-col gap-3 rounded-xl border p-3.5 text-xs ${
          engineConfigured && (!health || health.healthy)
            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-900 dark:text-emerald-100'
            : 'border-amber-500/30 bg-amber-500/10 text-amber-900 dark:text-amber-100'
        }`}
      >
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            {engineConfigured && (!health || health.healthy) ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
            )}
            <div>
              <p className="font-semibold">
                {engineConfigured
                  ? `${engineType.toUpperCase()} Provisioning Engine (${engineHost}:${enginePort})`
                  : 'MySQL / MariaDB Provisioning Engine Not Configured'}
                {health?.healthy ? (
                  <span className="ml-2 rounded bg-emerald-500/20 px-1.5 py-0.5 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
                    {health.version} · {health.latencyMs}ms
                  </span>
                ) : null}
              </p>
              <p className="mt-0.5 text-slate-700 dark:text-slate-300">
                {engineConfigured
                  ? 'Real MySQL/MariaDB databases, users, privileges, and gzipped SQL backups (.sql.gz) execute live. Credentials are encrypted with AES-256-GCM at rest and never logged.'
                  : 'Configure PROVISION_DB_HOST, PROVISION_DB_PORT, PROVISION_DB_ADMIN_USER, and PROVISION_DB_ADMIN_PASSWORD in server environment variables to enable live provisioning and SQL backups. Your TM HOSTING PostgreSQL app database remains completely separate.'}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={checkingHealth}
              onClick={() => void handleCheckHealth()}
              className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 text-[11px] font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50 dark:border-white/15 dark:bg-black/25 dark:text-white dark:hover:bg-white/10"
            >
              <Activity className={`h-3.5 w-3.5 ${checkingHealth ? 'animate-pulse text-emerald-500' : ''}`} />
              {checkingHealth ? 'Checking...' : 'Check Engine'}
            </button>
            <button
              type="button"
              onClick={() => void loadDatabases()}
              className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 text-[11px] text-slate-800 hover:bg-slate-100 dark:border-white/15 dark:bg-black/25 dark:text-white dark:hover:bg-white/10"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>

        {!engineConfigured && dockerSnippet && (
          <div className="rounded-lg border border-amber-500/20 bg-slate-950 p-3 text-slate-200">
            <div className="mb-1.5 flex items-center justify-between gap-2 text-[10px] uppercase tracking-wider text-slate-400">
              <span>Optional VPS MariaDB Setup Command</span>
              <button
                type="button"
                onClick={() => void handleCopy('Docker MariaDB command', dockerSnippet)}
                className="inline-flex items-center gap-1 text-emerald-400 hover:underline"
              >
                <Copy className="h-3 w-3" /> Copy
              </button>
            </div>
            <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-emerald-300">
              {dockerSnippet}
            </pre>
          </div>
        )}
      </div>

      {/* Generated / Rotated Password Banner */}
      {revealedPassword && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/80 p-4 text-xs text-white">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-semibold text-emerald-300">
              Database Password Generated — {revealedPassword.dbName} ({revealedPassword.username})
            </span>
            <button
              type="button"
              onClick={() => setRevealedPassword(null)}
              className="text-slate-300 hover:text-white"
            >
              Dismiss
            </button>
          </div>
          <p className="mb-2 text-slate-300">
            Stored encrypted with AES-256-GCM (and scrypt-hashed). Copy it now or view later inside Connect → Reveal Password.
          </p>
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-white/10 bg-black/40 p-2 font-mono text-sm text-emerald-200">
            <span className="flex-1 break-all">{revealedPassword.password}</span>
            <button
              type="button"
              onClick={() => void handleCopy('Database password', revealedPassword.password)}
              className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-emerald-500"
            >
              {copiedKey === 'Database password' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              Copy
            </button>
          </div>
        </div>
      )}

      {/* Create Form */}
      <form
        onSubmit={handleCreate}
        className="grid grid-cols-1 gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-white/10 dark:bg-black/20 sm:grid-cols-4"
      >
        <div>
          <label className="mb-1 block text-[11px] text-slate-600 dark:text-slate-400">Database Name</label>
          <input
            type="text"
            required
            placeholder="luckperms"
            value={dbName}
            onChange={(e) => setDbName(e.target.value)}
            className="min-h-[36px] w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
          />
        </div>
        <div>
          <label className="mb-1 block text-[11px] text-slate-600 dark:text-slate-400">Remote Access Host</label>
          <input
            type="text"
            value={remoteAccess}
            onChange={(e) => setRemoteAccess(e.target.value)}
            placeholder="% or IP"
            className="min-h-[36px] w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
          />
        </div>
        <div>
          <label className="mb-1 block text-[11px] text-slate-600 dark:text-slate-400">Privileges</label>
          <select
            value={privileges}
            onChange={(e) => setPrivileges(e.target.value as typeof privileges)}
            className="min-h-[36px] w-full rounded-lg border border-slate-300 bg-white px-2.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-white/10 dark:bg-black/30 dark:text-white"
          >
            <option value="ALL PRIVILEGES">ALL PRIVILEGES</option>
            <option value="READ/WRITE">READ/WRITE</option>
            <option value="READ ONLY">READ ONLY</option>
          </select>
        </div>
        <div className="flex items-end">
          <button
            type="submit"
            disabled={creating}
            className="inline-flex min-h-[36px] w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
          >
            {creating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
            Create Database
          </button>
        </div>
      </form>

      {/* Database List */}
      {loading ? (
        <div className="flex items-center gap-2 py-6 text-xs text-slate-500 dark:text-slate-400">
          <Loader2 className="h-4 w-4 animate-spin text-emerald-500" /> Loading databases...
        </div>
      ) : databases.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-xs text-slate-500 dark:border-white/15 dark:bg-black/15 dark:text-slate-400">
          <Database className="mx-auto mb-2 h-6 w-6 text-slate-400" />
          No databases assigned to this server yet. Create one for LuckPerms, CoreProtect, LiteBans, or custom plugins.
        </div>
      ) : (
        <div className="space-y-2.5">
          {databases.map((dbItem) => (
            <div
              key={dbItem.id}
              className="rounded-xl border border-slate-200 bg-white p-3.5 dark:border-white/10 dark:bg-black/20"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-slate-900 dark:text-white">{dbItem.name}</span>
                    <span className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-600 dark:border-white/10 dark:bg-white/5 dark:text-slate-300">
                      {dbItem.engineType || 'mariadb'}
                    </span>
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[10px] font-medium uppercase ${
                        dbItem.status === 'active'
                          ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                          : dbItem.status === 'requires_engine'
                            ? 'border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300'
                            : 'border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300'
                      }`}
                    >
                      {dbItem.status}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-600 dark:text-slate-400">
                    <span>
                      Host: <strong className="font-mono text-slate-900 dark:text-slate-200">{dbItem.hostname}:{dbItem.port}</strong>
                    </span>
                    <span>
                      User: <strong className="font-mono text-slate-900 dark:text-slate-200">{dbItem.username}</strong>
                    </span>
                    <span>
                      Access: <strong className="font-mono text-slate-900 dark:text-slate-200">{dbItem.remoteAccess}</strong>
                    </span>
                    <span>
                      Size: <strong className="text-slate-900 dark:text-slate-200">{dbItem.sizeMb} MB</strong>
                    </span>
                    <span>
                      Backups: <strong className="text-slate-900 dark:text-slate-200">{dbItem.backupCount ?? 0}</strong>
                    </span>
                  </div>
                  {dbItem.errorMessage && (
                    <p className="mt-1.5 text-[11px] text-amber-700 dark:text-amber-300/90">{dbItem.errorMessage}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <select
                    aria-label={`Privileges for ${dbItem.name}`}
                    value={dbItem.privileges}
                    onChange={(e) => void handleUpdatePrivileges(dbItem, e.target.value)}
                    className="min-h-[34px] rounded-lg border border-slate-300 bg-slate-50 px-2 text-[11px] text-slate-800 dark:border-white/10 dark:bg-black/30 dark:text-slate-200"
                  >
                    <option value="ALL PRIVILEGES">ALL PRIVILEGES</option>
                    <option value="READ/WRITE">READ/WRITE</option>
                    <option value="READ ONLY">READ ONLY</option>
                  </select>
                  <button
                    type="button"
                    disabled={testingId === dbItem.id}
                    onClick={() => void handleTestConnection(dbItem)}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-sky-500/30 bg-sky-500/10 px-2.5 text-[11px] text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-sky-200"
                  >
                    {testingId === dbItem.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Activity className="h-3.5 w-3.5" />}
                    Test
                  </button>
                  <button
                    type="button"
                    onClick={() => void openConnectModal(dbItem, false)}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 dark:text-emerald-200"
                  >
                    <Plug className="h-3.5 w-3.5" /> Connect
                  </button>
                  <button
                    type="button"
                    onClick={() => void openBackupsModal(dbItem)}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-300 bg-slate-50 px-2.5 text-[11px] text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
                  >
                    <Archive className="h-3.5 w-3.5" /> Backups
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleResetPassword(dbItem)}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-slate-300 bg-slate-50 px-2.5 text-[11px] text-slate-700 hover:bg-slate-100 dark:border-white/10 dark:bg-white/5 dark:text-slate-200 dark:hover:bg-white/10"
                  >
                    <KeyRound className="h-3.5 w-3.5" /> Reset PW
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(dbItem)}
                    aria-label={`Delete database ${dbItem.name}`}
                    className="inline-flex min-h-[34px] items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 text-[11px] text-rose-600 hover:bg-rose-500/20 dark:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Plugin Connection Snippets Modal */}
      {connectTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-white/15 bg-slate-950 p-5 text-white shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold">Connect to {connectTarget.name}</h3>
                <p className="text-xs text-slate-400">
                  Ready-to-paste Minecraft plugin configurations &amp; JDBC connection string
                </p>
              </div>
              <button
                type="button"
                aria-label="Close connect modal"
                onClick={() => {
                  setConnectTarget(null);
                  setConnectSnippets(null);
                }}
                className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-1">
                {(
                  [
                    ['luckPerms', 'LuckPerms'],
                    ['coreProtect', 'CoreProtect'],
                    ['liteBans', 'LiteBans'],
                    ['jdbcUrl', 'JDBC URL'],
                    ['genericYaml', 'Generic YAML'],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setConnectTab(k)}
                    className={`rounded-lg px-2.5 py-1.5 text-[11px] font-medium ${
                      connectTab === k
                        ? 'bg-emerald-600 text-white'
                        : 'bg-white/5 text-slate-300 hover:bg-white/10'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                disabled={connectLoading}
                onClick={() => void openConnectModal(connectTarget, !connectPasswordVisible)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200 hover:bg-amber-500/20"
              >
                {connectPasswordVisible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                {connectPasswordVisible ? 'Hide Password' : 'Reveal Password (Audited)'}
              </button>
            </div>

            {connectRevealNote && (
              <p className="mt-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                {connectRevealNote}
              </p>
            )}

            <div className="mt-3 rounded-xl border border-white/10 bg-black/50 p-3">
              {connectLoading ? (
                <div className="flex items-center gap-2 py-6 text-xs text-slate-400">
                  <Loader2 className="h-4 w-4 animate-spin text-emerald-400" /> Loading snippets...
                </div>
              ) : (
                <>
                  <div className="mb-2 flex items-center justify-between">
                    <span className="text-[10px] uppercase tracking-wider text-slate-400">{connectTab}</span>
                    <button
                      type="button"
                      onClick={() =>
                        connectSnippets && void handleCopy(`${connectTab} snippet`, connectSnippets[connectTab])
                      }
                      className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:underline"
                    >
                      <Copy className="h-3.5 w-3.5" /> Copy Snippet
                    </button>
                  </div>
                  <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all font-mono text-xs text-emerald-300">
                    {connectSnippets?.[connectTab] || ''}
                  </pre>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Database SQL Backups Modal */}
      {backupTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-2xl rounded-2xl border border-white/15 bg-slate-950 p-5 text-white shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-base font-semibold">SQL Backups — {backupTarget.name}</h3>
                <p className="text-xs text-slate-400">Compressed `.sql.gz` snapshots with SHA-256 verification</p>
              </div>
              <button
                type="button"
                aria-label="Close backups modal"
                onClick={() => {
                  setBackupTarget(null);
                  setConfirmRestoreBackup(null);
                }}
                className="rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
              <p className="text-[11px] text-slate-400">
                {dbBackups.length} snapshot(s) stored
              </p>
              <button
                type="button"
                disabled={creatingBackup}
                onClick={() => void handleCreateDbBackup()}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                {creatingBackup ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                Create SQL Backup (.sql.gz)
              </button>
            </div>

            {confirmRestoreBackup && (
              <div className="mt-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-100">
                <p className="font-semibold">
                  Restore &quot;{confirmRestoreBackup.filename}&quot; into {backupTarget.name}?
                </p>
                <p className="mt-1 text-[11px] text-slate-300">
                  Matching tables will be dropped and replaced from this snapshot.
                </p>
                <div className="mt-2.5 flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setConfirmRestoreBackup(null)}
                    className="rounded-lg border border-white/15 px-2.5 py-1 text-[11px]"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    disabled={restoringBackupId !== null}
                    onClick={() => void handleRestoreDbBackup()}
                    className="inline-flex items-center gap-1 rounded-lg bg-amber-600 px-3 py-1 text-[11px] font-medium text-white hover:bg-amber-500 disabled:opacity-50"
                  >
                    {restoringBackupId !== null && <Loader2 className="h-3 w-3 animate-spin" />}
                    Confirm Restore
                  </button>
                </div>
              </div>
            )}

            <div className="mt-3 max-h-72 space-y-2 overflow-y-auto">
              {backupsLoading ? (
                <div className="flex items-center gap-2 py-6 text-xs text-slate-400">
                  <Loader2 className="h-4 w-4 animate-spin text-emerald-400" /> Loading snapshots...
                </div>
              ) : dbBackups.length === 0 ? (
                <div className="rounded-xl border border-dashed border-white/15 p-6 text-center text-xs text-slate-400">
                  No SQL backups created yet for this database.
                </div>
              ) : (
                dbBackups.map((bk) => (
                  <div
                    key={bk.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/10 bg-white/5 p-3 text-xs"
                  >
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono font-medium text-white">{bk.filename}</p>
                      <p className="text-[11px] text-slate-400">
                        {bk.status.toUpperCase()} · {formatBytes(bk.sizeBytes)} ·{' '}
                        {new Date(bk.createdAt).toLocaleString()}
                        {bk.checksum ? ` · SHA256 ${bk.checksum.slice(0, 10)}…` : ''}
                      </p>
                      {bk.errorMessage && <p className="mt-0.5 text-[11px] text-rose-300">{bk.errorMessage}</p>}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {bk.status === 'completed' && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleDownloadDbBackup(bk)}
                            className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-white/15 bg-white/5 px-2 text-[11px] text-slate-200 hover:bg-white/10"
                          >
                            <Download className="h-3 w-3" /> .sql.gz
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmRestoreBackup(bk)}
                            className="inline-flex min-h-[32px] items-center gap-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2 text-[11px] text-amber-200 hover:bg-amber-500/20"
                          >
                            <RotateCcw className="h-3 w-3" /> Restore
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        onClick={() => void handleDeleteDbBackup(bk)}
                        aria-label={`Delete backup ${bk.filename}`}
                        className="inline-flex min-h-[32px] items-center rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 text-rose-300 hover:bg-rose-500/20"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}

      {/* Delete Database Confirmation Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4">
          <div className="w-full max-w-md rounded-2xl border border-rose-500/40 bg-slate-950 p-5 text-white shadow-2xl">
            <h3 className="text-base font-semibold">Delete Database Permanently?</h3>
            <p className="mt-2 text-xs text-slate-300">
              This will drop database <strong className="font-mono">{deleteTarget.name}</strong>, revoke user{' '}
              <strong className="font-mono">{deleteTarget.username}</strong>, and delete its stored SQL backups.
              This cannot be undone.
            </p>
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="min-h-[36px] rounded-lg border border-white/15 px-3 text-xs text-slate-300 hover:bg-white/5"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmDeleteDb()}
                className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg bg-rose-600 px-3.5 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-50"
              >
                {deleting && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                Delete Database
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
