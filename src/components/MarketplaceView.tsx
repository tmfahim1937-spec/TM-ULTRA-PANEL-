import { useEffect, useState } from 'react';
import { Download, ExternalLink, Heart, Package, Search, X } from 'lucide-react';
import { authFetch } from '../lib/firebase';
import type { IntegrationStatus, ToastMessage, UserProfile } from '../types';
import { HonestBanner } from './Toast';

interface ModrinthHit {
  project_id: string;
  slug: string;
  title: string;
  description: string;
  downloads: number;
  follows: number;
  icon_url?: string;
  author: string;
  categories: string[];
  versions: string[];
  project_type: string;
  latest_version?: string;
}

interface HangarProject {
  name: string;
  namespace: { owner: string; slug: string };
  description: string;
  stats: { downloads: number; stars: number };
  avatarUrl?: string;
  category: string;
}

interface ProjectVersion {
  id: string;
  name: string;
  versionNumber: string;
  gameVersions: string[];
  loaders: string[];
  datePublished: string;
  downloads: number;
}

export function MarketplaceView({
  kind,
  user,
  integration,
  onToast,
}: {
  kind: 'plugin' | 'mod';
  user: UserProfile | null;
  integration: IntegrationStatus | null;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [source, setSource] = useState<'modrinth' | 'hangar'>('modrinth');
  const [subType, setSubType] = useState<'plugin' | 'mod' | 'modpack'>(kind === 'plugin' ? 'plugin' : 'mod');
  const [query, setQuery] = useState(kind === 'plugin' ? 'essentials' : 'sodium');
  const [loader, setLoader] = useState(kind === 'plugin' ? 'paper' : 'fabric');
  const [mcVersion, setMcVersion] = useState('');
  const [hits, setHits] = useState<ModrinthHit[]>([]);
  const [hangarHits, setHangarHits] = useState<HangarProject[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const [selectedHit, setSelectedHit] = useState<ModrinthHit | null>(null);
  const [versions, setVersions] = useState<ProjectVersion[]>([]);
  const [versionsLoading, setVersionsLoading] = useState(false);

  const runSearch = async () => {
    setLoading(true);
    setError('');
    try {
      if (source === 'modrinth') {
        const params = new URLSearchParams({
          q: query.trim(),
          type: subType,
          loader,
          limit: '12',
        });
        if (mcVersion.trim()) params.set('version', mcVersion.trim());
        const res = await fetch(`/api/marketplace/modrinth?${params.toString()}`);
        const json = await res.json();
        if (!res.ok) {
          setError(json.error || 'Modrinth API unavailable');
          setHits([]);
        } else {
          setHits(json.data?.hits || []);
        }
      } else {
        const res = await fetch(`/api/marketplace/hangar?q=${encodeURIComponent(query.trim())}&limit=12`);
        const json = await res.json();
        if (!res.ok) {
          setError(json.error || 'Hangar API unavailable');
          setHangarHits([]);
        } else {
          setHangarHits(json.data?.result || []);
        }
      }
    } catch {
      setError('Unable to reach marketplace backend proxy.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setSubType(kind === 'plugin' ? 'plugin' : 'mod');
    setLoader(kind === 'plugin' ? 'paper' : 'fabric');
    setQuery(kind === 'plugin' ? 'essentials' : 'sodium');
  }, [kind]);

  useEffect(() => {
    void runSearch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [source, subType, loader]);

  const openVersions = async (hit: ModrinthHit) => {
    setSelectedHit(hit);
    setVersions([]);
    setVersionsLoading(true);
    try {
      const res = await fetch(`/api/marketplace/modrinth/${encodeURIComponent(hit.project_id)}/versions`);
      const json = await res.json();
      if (res.ok) setVersions(json.versions || []);
    } finally {
      setVersionsLoading(false);
    }
  };

  const handleSaveFavorite = async (name: string, externalId: string, slug: string, iconUrl = '') => {
    if (!user) {
      onToast({ type: 'warning', title: 'Sign in required', message: 'Sign in with Google to bookmark marketplace items in PostgreSQL.' });
      return;
    }
    const res = await authFetch('/api/marketplace/items', {
      method: 'POST',
      body: JSON.stringify({
        source,
        externalId,
        slug,
        name,
        kind: subType,
        loader,
        minecraftVersion: mcVersion || '1.21.4',
        isFavorite: true,
        iconUrl,
      }),
    });
    if (res.ok) {
      onToast({ type: 'success', title: `Saved "${name}" to favorites` });
    } else {
      onToast({ type: 'error', title: 'Could not save item' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 font-display">
            {kind === 'plugin' ? 'Plugin Marketplace' : 'Mod & Modpack Center'}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            Live official API search across Modrinth v2 and PaperMC Hangar v1 with real release compatibility metadata.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-200/70 dark:bg-slate-800/80 self-start">
          <button
            type="button"
            onClick={() => setSource('modrinth')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              source === 'modrinth'
                ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            Modrinth API
          </button>
          {kind === 'plugin' && (
            <button
              type="button"
              onClick={() => setSource('hangar')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                source === 'hangar'
                  ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              Hangar API
            </button>
          )}
        </div>
      </div>

      {!integration?.curseforgeConfigured && (
        <HonestBanner
          title="CurseForge API key not configured."
          message="Modrinth and Hangar searches work live. Add CURSEFORGE_API_KEY in server secrets to enable authorized CurseForge listings."
        />
      )}

      {/* Search & Filters */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 flex flex-col lg:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void runSearch()}
            placeholder={`Search live ${source} catalog...`}
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117]"
          />
        </div>
        {source === 'modrinth' && (
          <>
            {kind === 'mod' && (
              <select
                aria-label="Content type"
                value={subType}
                onChange={(e) => setSubType(e.target.value as 'mod' | 'modpack')}
                className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
              >
                <option value="mod">Mods</option>
                <option value="modpack">Modpacks</option>
              </select>
            )}
            <select
              aria-label="Server software loader"
              value={loader}
              onChange={(e) => setLoader(e.target.value)}
              className="rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            >
              {kind === 'plugin' ? (
                <>
                  <option value="paper">Paper</option>
                  <option value="purpur">Purpur</option>
                  <option value="spigot">Spigot</option>
                  <option value="bukkit">Bukkit</option>
                  <option value="velocity">Velocity</option>
                </>
              ) : (
                <>
                  <option value="fabric">Fabric</option>
                  <option value="forge">Forge</option>
                  <option value="neoforge">NeoForge</option>
                  <option value="quilt">Quilt</option>
                </>
              )}
            </select>
            <input
              type="text"
              aria-label="Filter by Minecraft version"
              value={mcVersion}
              onChange={(e) => setMcVersion(e.target.value)}
              placeholder="Version (1.21.4)"
              className="w-full lg:w-44 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
            />
          </>
        )}
        <button
          type="button"
          onClick={() => void runSearch()}
          className="px-5 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white whitespace-nowrap"
        >
          Search
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-400/40 bg-red-500/10 p-4 text-sm text-red-600 dark:text-red-300">
          {error}
        </div>
      )}

      {/* Results Grid */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {Array.from({ length: 6 }).map((_, i) => (
            <div key={i} className="h-36 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-100/70 dark:bg-slate-800/30 animate-pulse" />
          ))}
        </div>
      ) : source === 'modrinth' ? (
        hits.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-500 rounded-xl border border-slate-200 dark:border-slate-800">
            <Package className="w-7 h-7 mx-auto mb-2 text-slate-400" />
            No projects matched your search query.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {hits.map((hit) => (
              <article
                key={hit.project_id}
                className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 flex flex-col justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  {hit.icon_url ? (
                    <img
                      src={hit.icon_url}
                      alt={`${hit.title} icon`}
                      referrerPolicy="no-referrer"
                      className="w-11 h-11 rounded-lg object-cover bg-slate-200 dark:bg-slate-800 shrink-0"
                    />
                  ) : (
                    <div className="w-11 h-11 rounded-lg bg-slate-200 dark:bg-slate-800 flex items-center justify-center shrink-0">
                      <Package className="w-5 h-5 text-slate-500" />
                    </div>
                  )}
                  <div className="min-w-0">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {hit.title}
                    </h3>
                    <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
                      by {hit.author} · {hit.downloads.toLocaleString()} downloads
                    </p>
                  </div>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 leading-relaxed">
                  {hit.description}
                </p>
                <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                  <span className="text-[11px] font-mono text-slate-500 truncate">
                    {hit.versions?.slice(-2).join(', ') || loader}
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => void handleSaveFavorite(hit.title, hit.project_id, hit.slug, hit.icon_url)}
                      aria-label={`Favorite ${hit.title}`}
                      className="p-1.5 rounded border border-slate-200 dark:border-slate-700 hover:text-emerald-500"
                    >
                      <Heart className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => void openVersions(hit)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded bg-emerald-600 hover:bg-emerald-700 text-white"
                    >
                      <Download className="w-3 h-3" /> Versions
                    </button>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {hangarHits.map((p) => (
            <article
              key={`${p.namespace.owner}/${p.namespace.slug}`}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 flex flex-col justify-between gap-3"
            >
              <div className="flex items-start gap-3">
                {p.avatarUrl ? (
                  <img
                    src={p.avatarUrl}
                    alt={`${p.name} avatar`}
                    referrerPolicy="no-referrer"
                    className="w-11 h-11 rounded-lg object-cover shrink-0"
                  />
                ) : (
                  <div className="w-11 h-11 rounded-lg bg-slate-200 dark:bg-slate-800 flex items-center justify-center shrink-0">
                    <Package className="w-5 h-5 text-slate-500" />
                  </div>
                )}
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {p.name}
                  </h3>
                  <p className="text-xs text-slate-500 tabular-nums">
                    {p.namespace.owner} · {p.stats.downloads.toLocaleString()} downloads
                  </p>
                </div>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2">{p.description}</p>
              <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-slate-800 text-xs">
                <span className="text-slate-500">{p.category}</span>
                <button
                  type="button"
                  onClick={() => void handleSaveFavorite(p.name, p.namespace.slug, p.namespace.slug, p.avatarUrl)}
                  className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 hover:underline"
                >
                  Save Favorite <ExternalLink className="w-3 h-3" />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Real Modrinth Version History Modal */}
      {selectedHit && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4" role="dialog" aria-modal="true" aria-label={`Versions for ${selectedHit.title}`}>
          <div className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#111824] p-6 max-h-[85vh] flex flex-col gap-4 shadow-2xl">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h2 className="text-lg font-semibold font-display text-slate-900 dark:text-slate-50">
                  {selectedHit.title}
                </h2>
                <p className="text-xs text-slate-500">
                  Live release history from Modrinth v2 API · Upload JARs into plugins/ or mods/ using the Server File Manager
                </p>
              </div>
              <button type="button" onClick={() => setSelectedHit(null)} aria-label="Close versions modal" className="p-1 text-slate-400 hover:text-slate-200">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-800">
              {versionsLoading ? (
                <p className="py-8 text-center text-sm text-slate-500">Fetching live releases…</p>
              ) : versions.length === 0 ? (
                <p className="py-8 text-center text-sm text-slate-500">No release versions returned.</p>
              ) : (
                versions.map((v) => (
                  <div key={v.id} className="py-3 flex items-center justify-between gap-4 text-xs">
                    <div className="min-w-0">
                      <p className="font-semibold text-slate-900 dark:text-slate-100 font-mono">
                        {v.versionNumber} <span className="font-sans font-normal text-slate-500">({v.name})</span>
                      </p>
                      <p className="text-slate-500 mt-0.5 truncate">
                        Loaders: {v.loaders.join(', ')} · MC: {v.gameVersions.slice(0, 5).join(', ')}
                      </p>
                    </div>
                    <span className="font-mono text-slate-500 tabular-nums shrink-0">
                      {new Date(v.datePublished).toLocaleDateString()}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
