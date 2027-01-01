import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  ListPlus,
  Package,
  Power,
  RotateCcw,
  Search,
  Trash2,
} from 'lucide-react';
import { authFetch } from '../../lib/firebase';
import type { ToastMessage, UserProfile } from '../../types';

interface ModrinthHit {
  project_id: string;
  slug: string;
  title: string;
  description: string;
  author: string;
  downloads: number;
  icon_url?: string;
  categories?: string[];
  latest_version?: string;
}

interface HangarHit {
  name: string;
  namespace: { owner: string; slug: string };
  description: string;
  stats?: { downloads?: number };
  avatarUrl?: string;
}

interface ProjectVersion {
  id: string;
  name: string;
  versionNumber: string;
  gameVersions: string[];
  loaders: string[];
  datePublished: string;
  downloads: number;
  downloadUrl: string | null;
  filename: string | null;
  fileSize: number;
  requiredDeps: number;
}

interface QueuedAddon {
  id: string;
  title: string;
  source: 'modrinth' | 'hangar';
  loader: string;
  versionNumber: string;
  filename: string | null;
  downloadUrl: string | null;
  requiredDeps: number;
  enabled: boolean;
  previousVersion?: string;
}

function formatBytes(bytes: number): string {
  if (!bytes) return '';
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function PluginInstallerTab({
  user,
  onToast,
}: {
  user: UserProfile | null;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [source, setSource] = useState<'modrinth' | 'hangar'>('modrinth');
  const [query, setQuery] = useState('');
  const [loader, setLoader] = useState('paper');
  const [mcVersion, setMcVersion] = useState('');
  const [projectType, setProjectType] = useState<'plugin' | 'mod' | 'modpack'>('plugin');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [modrinthHits, setModrinthHits] = useState<ModrinthHit[]>([]);
  const [hangarHits, setHangarHits] = useState<HangarHit[]>([]);

  const [selectedHit, setSelectedHit] = useState<ModrinthHit | null>(null);
  const [versions, setVersions] = useState<ProjectVersion[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);
  const [queue, setQueue] = useState<QueuedAddon[]>([]);

  const runSearch = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      if (source === 'modrinth') {
        const params = new URLSearchParams({
          q: query.trim(),
          type: projectType,
          loader,
          limit: '12',
        });
        if (mcVersion.trim()) params.set('version', mcVersion.trim());
        const res = await fetch(`/api/marketplace/modrinth?${params.toString()}`);
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || 'Modrinth search failed');
        setModrinthHits(Array.isArray(json.data?.hits) ? json.data.hits : []);
      } else {
        const params = new URLSearchParams({ q: query.trim(), limit: '12' });
        const res = await fetch(`/api/marketplace/hangar?${params.toString()}`);
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || 'Hangar search failed');
        setHangarHits(Array.isArray(json.data?.result) ? json.data.result : []);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach marketplace API.');
    } finally {
      setLoading(false);
    }
  }, [source, query, projectType, loader, mcVersion]);

  useEffect(() => {
    void runSearch();
  }, [source, loader, projectType]);

  const inspectVersions = async (hit: ModrinthHit) => {
    setSelectedHit(hit);
    setVersions([]);
    setVersionsLoading(true);
    try {
      const res = await fetch(`/api/marketplace/modrinth/${encodeURIComponent(hit.project_id)}/versions`);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to load versions');
      setVersions(Array.isArray(json.versions) ? json.versions : []);
    } catch (err) {
      onToast({
        type: 'error',
        title: 'Could not load project versions',
        message: err instanceof Error ? err.message : undefined,
      });
    } finally {
      setVersionsLoading(false);
    }
  };

  const addToQueue = async (item: QueuedAddon) => {
    setQueue((prev) => {
      const existing = prev.find((q) => q.id === item.id);
      if (existing) {
        return prev.map((q) =>
          q.id === item.id ? { ...item, previousVersion: existing.versionNumber } : q
        );
      }
      return [item, ...prev];
    });
    if (user) {
      try {
        await authFetch('/api/marketplace/items', {
          method: 'POST',
          body: JSON.stringify({
            source: item.source,
            externalId: item.id,
            title: item.title,
            itemType: projectType,
            loader: item.loader,
            versionNumber: item.versionNumber,
          }),
        });
      } catch {
        // Non-blocking DB tracking
      }
    }
    onToast({
      type: 'success',
      title: `Queued ${item.title} (${item.versionNumber})`,
      message: item.requiredDeps > 0 ? `${item.requiredDeps} required dependency check(s) noted.` : 'Ready for download or Pterodactyl sync.',
    });
  };

  const quickQueueModrinth = async (hit: ModrinthHit) => {
    try {
      const res = await fetch(`/api/marketplace/modrinth/${encodeURIComponent(hit.project_id)}/versions`);
      const json = await res.json();
      const list = Array.isArray(json.versions) ? (json.versions as ProjectVersion[]) : [];
      const matching =
        list.find(
          (v) =>
            (!loader || v.loaders.map((l) => l.toLowerCase()).includes(loader)) &&
            (!mcVersion.trim() || v.gameVersions.includes(mcVersion.trim()))
        ) ?? list[0];
      if (!matching) {
        onToast({ type: 'warning', title: `No downloadable release found for ${hit.title}` });
        return;
      }
      await addToQueue({
        id: hit.project_id,
        title: hit.title,
        source: 'modrinth',
        loader,
        versionNumber: matching.versionNumber,
        filename: matching.filename,
        downloadUrl: matching.downloadUrl,
        requiredDeps: matching.requiredDeps,
        enabled: true,
      });
    } catch {
      onToast({ type: 'error', title: 'Failed to resolve latest release' });
    }
  };

  const toggleAddonEnabled = (id: string) => {
    setQueue((prev) => prev.map((q) => (q.id === id ? { ...q, enabled: !q.enabled } : q)));
  };

  const rollbackAddon = (id: string) => {
    setQueue((prev) =>
      prev.map((q) =>
        q.id === id && q.previousVersion
          ? { ...q, versionNumber: q.previousVersion, previousVersion: undefined }
          : q
      )
    );
    onToast({ type: 'info', title: 'Rolled back to previous queued version' });
  };

  const removeAddon = (id: string) => {
    setQueue((prev) => prev.filter((q) => q.id !== id));
  };

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
      <div className="xl:col-span-8 space-y-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
              {(['modrinth', 'hangar'] as const).map((src) => (
                <button
                  key={src}
                  type="button"
                  onClick={() => setSource(src)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md capitalize transition-colors ${
                    source === src
                      ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {src === 'modrinth' ? 'Modrinth Live' : 'Paper Hangar'}
                </button>
              ))}
            </div>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Real upstream API search · direct official JAR links
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && void runSearch()}
              placeholder="Search plugins or mods (e.g. EssentialsX, LuckPerms, Lithium)..."
              aria-label="Search plugins or mods"
              className="sm:col-span-5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm text-slate-900 dark:text-slate-100"
            />
            {source === 'modrinth' && (
              <>
                <select
                  value={projectType}
                  onChange={(e) => setProjectType(e.target.value as 'plugin' | 'mod' | 'modpack')}
                  aria-label="Project type"
                  className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                >
                  <option value="plugin">Plugins</option>
                  <option value="mod">Mods</option>
                  <option value="modpack">Modpacks</option>
                </select>
                <select
                  value={loader}
                  onChange={(e) => setLoader(e.target.value)}
                  aria-label="Server loader"
                  className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs text-slate-900 dark:text-slate-100"
                >
                  <option value="paper">Paper</option>
                  <option value="purpur">Purpur</option>
                  <option value="spigot">Spigot</option>
                  <option value="velocity">Velocity</option>
                  <option value="fabric">Fabric</option>
                  <option value="forge">Forge</option>
                  <option value="neoforge">NeoForge</option>
                  <option value="quilt">Quilt</option>
                </select>
                <input
                  type="text"
                  value={mcVersion}
                  onChange={(e) => setMcVersion(e.target.value)}
                  placeholder="MC (1.21.5)"
                  aria-label="Filter Minecraft version"
                  className="sm:col-span-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-2.5 py-2 text-xs font-mono text-slate-900 dark:text-slate-100"
                />
              </>
            )}
            <button
              type="button"
              onClick={() => void runSearch()}
              disabled={loading}
              className={`${
                source === 'modrinth' ? 'sm:col-span-1' : 'sm:col-span-7 sm:w-32'
              } inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white text-xs font-medium disabled:opacity-50`}
              aria-label="Run search"
            >
              <Search className="w-3.5 h-3.5" />
              {source === 'hangar' && <span>Search</span>}
            </button>
          </div>
          {error && <p className="text-xs text-red-600 dark:text-red-400">{error}</p>}
        </div>

        {/* Results */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {loading ? (
            <div className="md:col-span-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-8 text-center text-sm text-slate-500">
              Querying live {source === 'modrinth' ? 'Modrinth' : 'PaperMC Hangar'} index…
            </div>
          ) : source === 'modrinth' ? (
            modrinthHits.map((hit) => (
              <div
                key={hit.project_id}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 flex flex-col gap-3"
              >
                <div className="flex items-start gap-3">
                  {hit.icon_url ? (
                    <img
                      src={hit.icon_url}
                      alt={hit.title}
                      className="w-10 h-10 rounded-lg object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                    />
                  ) : (
                    <div className="w-10 h-10 rounded-lg bg-emerald-500/10 flex items-center justify-center text-emerald-600 dark:text-emerald-400 shrink-0">
                      <Package className="w-5 h-5" />
                    </div>
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {hit.title}
                      </h3>
                      <span className="text-[11px] font-mono tabular-nums text-slate-500 shrink-0">
                        {hit.downloads.toLocaleString()} dl
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">by {hit.author}</p>
                    <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 mt-1">
                      {hit.description}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 mt-auto pt-2 border-t border-slate-100 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => void quickQueueModrinth(hit)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                  >
                    <ListPlus className="w-3.5 h-3.5" />
                    Quick Queue
                  </button>
                  <button
                    type="button"
                    onClick={() => void inspectVersions(hit)}
                    className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Versions
                  </button>
                </div>
              </div>
            ))
          ) : (
            hangarHits.map((hit) => {
              const id = `${hit.namespace.owner}/${hit.namespace.slug}`;
              return (
                <div
                  key={id}
                  className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 flex flex-col gap-3"
                >
                  <div className="flex items-start gap-3">
                    {hit.avatarUrl ? (
                      <img
                        src={hit.avatarUrl}
                        alt={hit.name}
                        className="w-10 h-10 rounded-lg object-cover border border-slate-200 dark:border-slate-700 shrink-0"
                      />
                    ) : (
                      <div className="w-10 h-10 rounded-lg bg-sky-500/10 flex items-center justify-center text-sky-600 dark:text-sky-400 shrink-0">
                        <Package className="w-5 h-5" />
                      </div>
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {hit.name}
                        </h3>
                        <span className="text-[11px] font-mono tabular-nums text-slate-500 shrink-0">
                          {(hit.stats?.downloads ?? 0).toLocaleString()} dl
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        by {hit.namespace.owner}
                      </p>
                      <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 mt-1">
                        {hit.description}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 mt-auto pt-2 border-t border-slate-100 dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() =>
                        void addToQueue({
                          id,
                          title: hit.name,
                          source: 'hangar',
                          loader: 'paper',
                          versionNumber: 'latest',
                          filename: null,
                          downloadUrl: `https://hangar.papermc.io/${id}`,
                          requiredDeps: 0,
                          enabled: true,
                        })
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                    >
                      <ListPlus className="w-3.5 h-3.5" />
                      Queue
                    </button>
                    <a
                      href={`https://hangar.papermc.io/${id}`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <ExternalLink className="w-3 h-3" />
                      Hangar Page
                    </a>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Version picker panel */}
        {selectedHit && (
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Releases for {selectedHit.title}
              </h3>
              <button
                type="button"
                onClick={() => setSelectedHit(null)}
                className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
              >
                Close
              </button>
            </div>
            {versionsLoading ? (
              <p className="text-xs text-slate-500">Fetching releases and dependency counts…</p>
            ) : versions.length === 0 ? (
              <p className="text-xs text-slate-500">No releases returned.</p>
            ) : (
              <div className="max-h-72 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
                {versions.map((v) => (
                  <div key={v.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <p className="font-mono font-medium text-slate-900 dark:text-slate-100">
                        {v.versionNumber}
                        {v.fileSize > 0 && (
                          <span className="ml-2 text-slate-500">{formatBytes(v.fileSize)}</span>
                        )}
                      </p>
                      <p className="text-[11px] text-slate-500 truncate">
                        MC: {v.gameVersions.slice(0, 4).join(', ')}
                        {v.gameVersions.length > 4 ? '…' : ''} · Loaders: {v.loaders.join(', ')}
                        {v.requiredDeps > 0 ? ` · ${v.requiredDeps} req. dep(s)` : ''}
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {v.downloadUrl && (
                        <a
                          href={v.downloadUrl}
                          download={v.filename || undefined}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Download className="w-3 h-3" />
                          JAR
                        </a>
                      )}
                      <button
                        type="button"
                        onClick={() =>
                          void addToQueue({
                            id: selectedHit.project_id,
                            title: selectedHit.title,
                            source: 'modrinth',
                            loader: v.loaders[0] || loader,
                            versionNumber: v.versionNumber,
                            filename: v.filename,
                            downloadUrl: v.downloadUrl,
                            requiredDeps: v.requiredDeps,
                            enabled: true,
                          })
                        }
                        className="px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-700 text-white font-medium"
                      >
                        Queue
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Right column: Bulk Install Queue */}
      <div className="xl:col-span-4 space-y-4">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Bulk Install Queue ({queue.length})
              </h2>
              <p className="text-[11px] text-slate-500 mt-0.5">
                Track dependencies, enable/disable state, and roll back versions.
              </p>
            </div>
            {queue.length > 0 && (
              <button
                type="button"
                onClick={() => setQueue([])}
                className="text-xs text-red-500 hover:underline"
              >
                Clear
              </button>
            )}
          </div>

          {queue.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 p-6 text-center text-xs text-slate-500">
              Queue plugins or mods from Modrinth or Hangar to review dependencies and export a manifest or download JARs.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {queue.map((item) => (
                <div
                  key={item.id}
                  className={`rounded-lg border p-3 space-y-2 ${
                    item.enabled
                      ? 'border-slate-200 dark:border-slate-800'
                      : 'border-slate-200/60 dark:border-slate-800/60 opacity-60'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <p className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                        {item.title}
                      </p>
                      <p className="text-[11px] font-mono text-slate-500">
                        {item.loader} · {item.versionNumber}
                        {item.requiredDeps > 0 ? ` · ${item.requiredDeps} dep(s)` : ''}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => removeAddon(item.id)}
                      aria-label={`Remove ${item.title}`}
                      className="text-slate-400 hover:text-red-500"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => toggleAddonEnabled(item.id)}
                      className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <Power className="w-3 h-3" />
                      {item.enabled ? 'Enabled' : 'Disabled'}
                    </button>
                    {item.previousVersion && (
                      <button
                        type="button"
                        onClick={() => rollbackAddon(item.id)}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded border border-amber-500/40 text-amber-600 dark:text-amber-400 hover:bg-amber-500/10"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Rollback ({item.previousVersion})
                      </button>
                    )}
                    {item.downloadUrl && (
                      <a
                        href={item.downloadUrl}
                        download={item.filename || undefined}
                        className="inline-flex items-center gap-1 px-2 py-1 text-[11px] rounded bg-emerald-600 hover:bg-emerald-700 text-white ml-auto"
                      >
                        <Download className="w-3 h-3" />
                        Get JAR
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {queue.length > 0 && (
            <button
              type="button"
              onClick={() => {
                const manifest = JSON.stringify(
                  { generatedAt: new Date().toISOString(), loader, addons: queue.filter((q) => q.enabled) },
                  null,
                  2
                );
                const blob = new Blob([manifest], { type: 'application/json' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `tmhosting-${loader}-plugins.json`;
                a.click();
                URL.revokeObjectURL(url);
                onToast({ type: 'success', title: 'Exported plugin install manifest' });
              }}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg border border-emerald-500/50 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/10"
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              Export Install Manifest JSON
            </button>
          )}
          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
            Direct push to <code className="font-mono">/plugins</code> requires an online TM Node Agent connected via Admin → VPS Setup Wizard.
          </p>
        </div>
      </div>
    </div>
  );
}
