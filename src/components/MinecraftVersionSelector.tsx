import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type { VersionCatalogResponse } from '../types';
import { getRequiredJavaVersion } from '../utils/minecraft';

interface BuildEntry {
  id: string;
  channel?: string;
  time?: string | null;
  downloadUrl?: string | null;
  sha256?: string | null;
  sizeBytes?: number;
}

interface MinecraftVersionSelectorProps {
  edition: 'java' | 'bedrock';
  software: string;
  minecraftVersion: string;
  softwareBuild: string;
  javaVersion: number;
  onEditionChange: (edition: 'java' | 'bedrock') => void;
  onSoftwareChange: (software: string) => void;
  onVersionChange: (version: string) => void;
  onBuildChange: (build: string) => void;
  onJavaVersionChange: (javaVersion: number) => void;
}

const JAVA_SOFTWARE_OPTIONS = [
  { id: 'paper', label: 'Paper', badge: 'Auto-install' },
  { id: 'purpur', label: 'Purpur', badge: 'Auto-install' },
  { id: 'vanilla', label: 'Vanilla', badge: 'Auto-install' },
  { id: 'fabric', label: 'Fabric', badge: 'Auto-install' },
  { id: 'folia', label: 'Folia', badge: 'Auto-install' },
  { id: 'forge', label: 'Forge', badge: 'Manual JAR' },
  { id: 'neoforge', label: 'NeoForge', badge: 'Manual JAR' },
  { id: 'spigot', label: 'Spigot', badge: 'Manual JAR' },
  { id: 'quilt', label: 'Quilt', badge: 'Manual JAR' },
];

export function MinecraftVersionSelector({
  edition,
  software,
  minecraftVersion,
  softwareBuild,
  javaVersion,
  onEditionChange,
  onSoftwareChange,
  onVersionChange,
  onBuildChange,
  onJavaVersionChange,
}: MinecraftVersionSelectorProps) {
  const [catalog, setCatalog] = useState<VersionCatalogResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [includeSnapshots, setIncludeSnapshots] = useState(false);
  const [showOlder, setShowOlder] = useState(false);
  const [filter, setFilter] = useState('');

  const [builds, setBuilds] = useState<BuildEntry[]>([]);
  const [buildsLoading, setBuildsLoading] = useState(false);
  const [buildsError, setBuildsError] = useState<string | null>(null);

  const loadVersions = useCallback(async (targetSoftware: string) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/tools/versions/${encodeURIComponent(targetSoftware)}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Failed to load versions (HTTP ${res.status})`);
      }
      setCatalog(data as VersionCatalogResponse);
      const validIds = [
        ...(data.releases || []).map((v: { id: string }) => v.id),
        ...(data.olderReleases || []).map((v: { id: string }) => v.id),
        ...(data.snapshots || []).map((v: { id: string }) => v.id),
      ];
      if (data.latest && !validIds.includes(minecraftVersion)) {
        onVersionChange(data.latest);
        if (targetSoftware !== 'bedrock') {
          onJavaVersionChange(getRequiredJavaVersion(data.latest).javaMajor);
        }
      }
    } catch (err) {
      setCatalog(null);
      setError(err instanceof Error ? err.message : 'Unable to reach official version API.');
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [minecraftVersion]);

  useEffect(() => {
    void loadVersions(edition === 'bedrock' ? 'bedrock' : software);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edition, software]);

  useEffect(() => {
    const activeSoftware = edition === 'bedrock' ? 'bedrock' : software;
    if (!minecraftVersion || !['paper', 'folia', 'purpur', 'fabric', 'velocity', 'waterfall'].includes(activeSoftware)) {
      setBuilds([]);
      setBuildsError(null);
      return;
    }
    let cancelled = false;
    setBuildsLoading(true);
    setBuildsError(null);
    fetch(`/api/tools/versions/${encodeURIComponent(activeSoftware)}/${encodeURIComponent(minecraftVersion)}/builds`)
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Could not load builds');
        if (cancelled) return;
        const list = (data.builds || []) as BuildEntry[];
        setBuilds(list);
        if (data.latestBuild && (!softwareBuild || !list.some((b) => b.id === softwareBuild))) {
          onBuildChange(String(data.latestBuild));
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setBuilds([]);
          setBuildsError(err instanceof Error ? err.message : 'Builds unavailable');
        }
      })
      .finally(() => {
        if (!cancelled) setBuildsLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edition, software, minecraftVersion]);

  const filteredVersions = useMemo(() => {
    if (!catalog) return { releases: [], older: [], snapshots: [] };
    const q = filter.trim().toLowerCase();
    const match = (id: string) => !q || id.toLowerCase().includes(q);
    return {
      releases: (catalog.releases || []).filter((v) => match(v.id)),
      older: showOlder ? (catalog.olderReleases || []).filter((v) => match(v.id)) : [],
      snapshots: includeSnapshots ? (catalog.snapshots || []).filter((v) => match(v.id)) : [],
    };
  }, [catalog, filter, includeSnapshots, showOlder]);

  const javaRec = useMemo(() => getRequiredJavaVersion(minecraftVersion || '1.21.4'), [minecraftVersion]);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs text-slate-400">Edition</label>
          <select
            aria-label="Minecraft edition"
            value={edition}
            onChange={(e) => {
              const nextEd = e.target.value as 'java' | 'bedrock';
              onEditionChange(nextEd);
              if (nextEd === 'bedrock') {
                onSoftwareChange('bedrock');
                onVersionChange('LATEST');
                onBuildChange('');
              } else {
                onSoftwareChange('paper');
              }
            }}
            className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-emerald-500/60"
          >
            <option value="java">Java Edition</option>
            <option value="bedrock">Bedrock Edition</option>
          </select>
        </div>

        <div>
          <label className="mb-1 block text-xs text-slate-400">Server Software</label>
          {edition === 'bedrock' ? (
            <input
              disabled
              value="Bedrock Dedicated Server"
              className="w-full rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm text-slate-300"
            />
          ) : (
            <select
              aria-label="Server software"
              value={software}
              onChange={(e) => {
                onSoftwareChange(e.target.value);
                onBuildChange('');
              }}
              className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-emerald-500/60"
            >
              {JAVA_SOFTWARE_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label} ({opt.badge})
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      {/* Compatibility & Source Banner */}
      {catalog && (
        <div
          className={`flex flex-wrap items-start justify-between gap-2 rounded-xl border p-3 text-xs ${
            catalog.autoInstallSupported
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-100'
              : 'border-amber-500/30 bg-amber-500/10 text-amber-100'
          }`}
        >
          <div className="flex items-start gap-2">
            {catalog.autoInstallSupported ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
            ) : (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            )}
            <div>
              <p className="font-medium">
                {catalog.autoInstallSupported
                  ? `Official automatic download supported (${catalog.source})`
                  : `Manual server.jar required (${catalog.source})`}
              </p>
              <p className="mt-0.5 text-slate-300">{catalog.note}</p>
            </div>
          </div>
          {catalog.latest && (
            <button
              type="button"
              onClick={() => {
                onVersionChange(catalog.latest!);
                if (edition === 'java') onJavaVersionChange(getRequiredJavaVersion(catalog.latest!).javaMajor);
              }}
              className="rounded-lg border border-white/15 bg-black/25 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-white/10"
            >
              Use Latest ({catalog.latest})
            </button>
          )}
        </div>
      )}

      {/* Version Selector Controls */}
      <div className="rounded-xl border border-white/10 bg-black/20 p-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-medium text-slate-200">
            Minecraft Version {minecraftVersion ? `— Selected: ${minecraftVersion}` : ''}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {edition === 'java' && (
              <>
                <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-300">
                  <input
                    type="checkbox"
                    checked={showOlder}
                    onChange={(e) => setShowOlder(e.target.checked)}
                    className="rounded border-white/20 bg-black/40 accent-emerald-500"
                  />
                  Older releases
                </label>
                <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-slate-300">
                  <input
                    type="checkbox"
                    checked={includeSnapshots}
                    onChange={(e) => setIncludeSnapshots(e.target.checked)}
                    className="rounded border-white/20 bg-black/40 accent-amber-500"
                  />
                  Snapshots
                </label>
              </>
            )}
            <button
              type="button"
              onClick={() => void loadVersions(edition === 'bedrock' ? 'bedrock' : software)}
              disabled={loading}
              aria-label="Refresh versions from official API"
              className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-[11px] text-slate-200 hover:bg-white/10 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
          </div>
        </div>

        <div className="relative mb-2">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            aria-label="Search Minecraft versions"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="Filter versions (e.g. 1.21, 1.20.4, 1.19)..."
            className="w-full rounded-lg border border-white/10 bg-black/30 py-1.5 pl-8 pr-3 text-xs text-white outline-none focus:border-emerald-500/60"
          />
        </div>

        {loading && (
          <div className="flex items-center gap-2 py-6 text-xs text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
            Fetching live versions from official API...
          </div>
        )}

        {!loading && error && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={() => void loadVersions(edition === 'bedrock' ? 'bedrock' : software)}
              className="rounded-md border border-rose-400/30 bg-black/25 px-2 py-1 text-[11px] text-rose-100 hover:bg-rose-500/20"
            >
              Retry
            </button>
          </div>
        )}

        {!loading && !error && catalog && (
          <div className="space-y-2.5">
            {filteredVersions.releases.length > 0 && (
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Current Releases
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {filteredVersions.releases.map((v) => (
                    <button
                      key={v.id}
                      type="button"
                      onClick={() => {
                        onVersionChange(v.id);
                        if (edition === 'java') onJavaVersionChange(getRequiredJavaVersion(v.id).javaMajor);
                      }}
                      className={`rounded-lg border px-2.5 py-1 text-xs font-mono transition ${
                        minecraftVersion === v.id
                          ? 'border-emerald-400 bg-emerald-500/20 text-emerald-200'
                          : 'border-white/10 bg-white/5 text-slate-300 hover:border-white/25 hover:text-white'
                      }`}
                    >
                      {v.id}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {filteredVersions.older.length > 0 && (
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                  Older Releases
                </p>
                <div className="flex max-h-28 flex-wrap gap-1.5 overflow-y-auto pr-1">
                  {filteredVersions.older.map((v) => (
                    <button
                      key={v.id}
                      type="button"
                      onClick={() => {
                        onVersionChange(v.id);
                        if (edition === 'java') onJavaVersionChange(getRequiredJavaVersion(v.id).javaMajor);
                      }}
                      className={`rounded-lg border px-2 py-0.5 text-[11px] font-mono transition ${
                        minecraftVersion === v.id
                          ? 'border-emerald-400 bg-emerald-500/20 text-emerald-200'
                          : 'border-white/10 bg-black/25 text-slate-400 hover:border-white/25 hover:text-white'
                      }`}
                    >
                      {v.id}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {filteredVersions.snapshots.length > 0 && (
              <div>
                <p className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-amber-400/80">
                  Snapshots / Pre-releases
                </p>
                <div className="flex max-h-24 flex-wrap gap-1.5 overflow-y-auto pr-1">
                  {filteredVersions.snapshots.map((v) => (
                    <button
                      key={v.id}
                      type="button"
                      onClick={() => onVersionChange(v.id)}
                      className={`rounded-lg border px-2 py-0.5 text-[11px] font-mono transition ${
                        minecraftVersion === v.id
                          ? 'border-amber-400 bg-amber-500/20 text-amber-100'
                          : 'border-amber-500/20 bg-amber-500/5 text-amber-300/80 hover:border-amber-400/50'
                      }`}
                    >
                      {v.id}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {filteredVersions.releases.length === 0 &&
              filteredVersions.older.length === 0 &&
              filteredVersions.snapshots.length === 0 && (
                <p className="py-3 text-xs text-slate-400">
                  No versions matched "{filter}". Clear the filter or enable older releases / snapshots.
                </p>
              )}
          </div>
        )}
      </div>

      {/* Build Selector & Java Runtime */}
      {edition === 'java' && (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs text-slate-400">
              Build {buildsLoading ? '(loading...)' : builds.length > 0 ? '(official)' : '(auto/latest)'}
            </label>
            {builds.length > 0 ? (
              <select
                aria-label="Software build"
                value={softwareBuild}
                onChange={(e) => onBuildChange(e.target.value)}
                className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-emerald-500/60"
              >
                <option value="">Latest stable build</option>
                {builds.map((b) => (
                  <option key={b.id} value={b.id}>
                    Build #{b.id} {b.channel ? `(${b.channel})` : ''}
                  </option>
                ))}
              </select>
            ) : (
              <input
                type="text"
                disabled
                value={buildsError ? 'Builds unavailable' : 'Latest / manual JAR'}
                className="w-full rounded-xl border border-white/10 bg-black/20 px-3 py-2 text-sm text-slate-400"
              />
            )}
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400">
              Java Runtime (recommended: Java {javaRec.javaMajor})
            </label>
            <select
              aria-label="Java runtime version"
              value={javaVersion}
              onChange={(e) => onJavaVersionChange(Number(e.target.value))}
              className="w-full rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-sm text-white outline-none focus:border-emerald-500/60"
            >
              <option value={8}>Java 8 (MC 1.16.5 and older)</option>
              <option value={11}>Java 11 (legacy modpacks)</option>
              <option value={17}>Java 17 LTS (MC 1.18 – 1.20.4)</option>
              <option value={21}>Java 21 LTS (MC 1.20.5 – 1.21.x)</option>
              <option value={25}>Java 25 (latest Paper/MC 26+)</option>
            </select>
            <p className="mt-1 text-[11px] text-slate-500">{javaRec.notes}</p>
          </div>
        </div>
      )}
    </div>
  );
}
