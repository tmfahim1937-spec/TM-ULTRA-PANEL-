import { useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Image as ImageIcon,
  Layers,
  Palette,
  RefreshCw,
  Save,
  Search,
  Settings2,
  Upload,
  Users,
  Globe,
  AlertTriangle,
} from 'lucide-react';
import {
  diffProperties,
  generateGradientText,
  getRequiredJavaVersion,
  MC_LEGACY_COLORS,
  motdToServerProperties,
  parseMotdLine,
  serializeServerProperties,
  validateMotdCompatibility,
} from '../utils/minecraft';
import { authFetch } from '../lib/firebase';
import { SERVER_ICONS, type ToastMessage, type UserProfile } from '../types';

type StudioSubTab = 'motd' | 'icon' | 'properties' | 'players' | 'worlds' | 'versions';

const DEFAULT_PROPERTIES: Record<string, string> = {
  'server-name': 'TM HOSTING Survival Network',
  motd: 'TM HOSTING Enterprise Minecraft Server',
  'max-players': '50',
  'online-mode': 'true',
  difficulty: 'normal',
  gamemode: 'survival',
  pvp: 'true',
  'spawn-protection': '16',
  'view-distance': '10',
  'simulation-distance': '8',
  'level-name': 'world',
  'allow-nether': 'true',
  'enable-command-block': 'false',
  'allow-flight': 'false',
  'white-list': 'false',
  'enforce-whitelist': 'false',
  'enable-rcon': 'false',
  'rcon.port': '25575',
  'enable-query': 'false',
  'resource-pack': '',
  'server-port': '25565',
};

const PROPERTY_META: {
  key: string;
  label: string;
  desc: string;
  type: 'text' | 'number' | 'bool' | 'select';
  options?: string[];
}[] = [
  { key: 'server-name', label: 'Server Name', desc: 'Displayed internally and by query tools.', type: 'text' },
  { key: 'motd', label: 'MOTD', desc: 'Server list description (apply directly from MOTD Maker).', type: 'text' },
  { key: 'max-players', label: 'Max Players', desc: 'Maximum concurrent players allowed.', type: 'number' },
  { key: 'online-mode', label: 'Online Mode', desc: 'Verify player accounts against Mojang authentication servers.', type: 'bool' },
  { key: 'difficulty', label: 'Difficulty', desc: 'World combat and hunger difficulty.', type: 'select', options: ['peaceful', 'easy', 'normal', 'hard'] },
  { key: 'gamemode', label: 'Default Gamemode', desc: 'Assigned to first-time joining players.', type: 'select', options: ['survival', 'creative', 'adventure', 'spectator'] },
  { key: 'pvp', label: 'Enable PvP', desc: 'Allow player-versus-player combat.', type: 'bool' },
  { key: 'spawn-protection', label: 'Spawn Protection Radius', desc: 'Blocks protected around spawn for non-OP players.', type: 'number' },
  { key: 'view-distance', label: 'View Distance (chunks)', desc: 'Chunks sent to clients (recommended 8–12).', type: 'number' },
  { key: 'simulation-distance', label: 'Simulation Distance', desc: 'Chunks where entities and redstone tick.', type: 'number' },
  { key: 'level-name', label: 'World Folder Name', desc: 'Directory name of the active world.', type: 'text' },
  { key: 'allow-nether', label: 'Allow Nether', desc: 'Enable the Nether dimension portal.', type: 'bool' },
  { key: 'enable-command-block', label: 'Command Blocks', desc: 'Allow command block execution.', type: 'bool' },
  { key: 'allow-flight', label: 'Allow Flight', desc: 'Prevent kicking players using survival flight plugins.', type: 'bool' },
  { key: 'white-list', label: 'Whitelist Enabled', desc: 'Restrict joins to whitelisted players only.', type: 'bool' },
  { key: 'enable-rcon', label: 'Enable RCON', desc: 'Remote console protocol (use strong secret password).', type: 'bool' },
  { key: 'rcon.port', label: 'RCON Port', desc: 'Dedicated port when RCON is enabled.', type: 'number' },
  { key: 'enable-query', label: 'Enable Query', desc: 'GameSpy4 protocol for external status polling.', type: 'bool' },
  { key: 'resource-pack', label: 'Resource Pack URL', desc: 'HTTPS URL to a server resource pack ZIP.', type: 'text' },
];

const BUILTIN_MOTD_PRESETS = [
  {
    title: 'Emerald Survival Network',
    line1: '&#10B981&lTM HOSTING &8| &fSurvival &7[1.21.4]',
    line2: '&7Custom Claims &8· &aEconomy &8· &bEvents Weekly',
    version: '1.21.4',
  },
  {
    title: 'Classic Legacy SMP',
    line1: '&a&lAdventure SMP &8» &fSeason IV Live',
    line2: '&eJoin now: &fplay.tmhosting.example',
    version: '1.16.5',
  },
  {
    title: 'Skyblock Horizon',
    line1: '&#38BDF8&lSKYBLOCK HORIZON &7— &fIslands',
    line2: '&7Co-op Progression &8· &6Minions &8· &fNo Pay-to-Win',
    version: '1.21.4',
  },
];

export function MinecraftStudio({
  user,
  onToast,
}: {
  user: UserProfile | null;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [subTab, setSubTab] = useState<StudioSubTab>('motd');

  // --- MOTD Maker State ---
  const [motdTitle, setMotdTitle] = useState('Custom Server MOTD');
  const [line1, setLine1] = useState('&#10B981&lTM HOSTING &8| &fSurvival Realm &7[1.21.4]');
  const [line2, setLine2] = useState('&7Low-Latency Paper &8· &aFresh World &8· &fJoin Now');
  const [targetVersion, setTargetVersion] = useState('1.21.4');
  const [gradText, setGradText] = useState('TM HOSTING');
  const [gradStart, setGradStart] = useState('#10B981');
  const [gradEnd, setGradEnd] = useState('#38BDF8');
  const [gradBold, setGradBold] = useState(true);
  const [savedTemplates, setSavedTemplates] = useState(BUILTIN_MOTD_PRESETS);

  // --- Icon Importer State ---
  const [iconPreview, setIconPreview] = useState<string>(SERVER_ICONS[0]);
  const [iconHistory, setIconHistory] = useState<{ label: string; url: string; dims: string; bytes: number }[]>([
    { label: 'Default Survival Emblem', url: SERVER_ICONS[0], dims: '64×64 PNG', bytes: 0 },
  ]);
  const [cropMode, setCropMode] = useState<'cover' | 'contain'>('cover');
  const [iconInfo, setIconInfo] = useState<string>('Select a PNG/JPG/WebP image to crop and export a valid 64×64 server-icon.png.');
  const fileRef = useRef<HTMLInputElement | null>(null);

  // --- server.properties State ---
  const [props, setProps] = useState<Record<string, string>>(DEFAULT_PROPERTIES);
  const [baselineProps, setBaselineProps] = useState<Record<string, string>>(DEFAULT_PROPERTIES);
  const [showDiff, setShowDiff] = useState(false);

  // --- Player Management State ---
  const [uuidInput, setUuidInput] = useState('Notch');
  const [uuidResult, setUuidResult] = useState<{ username: string; uuid: string; rawUuid: string } | null>(null);
  const [uuidError, setUuidError] = useState('');
  const [uuidLoading, setUuidLoading] = useState(false);
  const [playerCmdTarget, setPlayerCmdTarget] = useState('');

  // --- Version & JAR Manager State ---
  const [jarSoftware, setJarSoftware] = useState('paper');
  const [jarVersions, setJarVersions] = useState<string[]>([]);
  const [jarSource, setJarSource] = useState('');
  const [jarLoading, setJarLoading] = useState(false);
  const [selectedJarVersion, setSelectedJarVersion] = useState('1.21.4');

  const motdCheck = validateMotdCompatibility(line1, line2, targetVersion);
  const propDiffs = diffProperties(baselineProps, props);
  const javaCompat = getRequiredJavaVersion(selectedJarVersion);

  const copyText = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    onToast({ type: 'success', title: `Copied ${label}` });
  };

  const applyMotdToProps = () => {
    const escaped = motdToServerProperties(line1, line2);
    setProps((prev) => ({ ...prev, motd: escaped }));
    onToast({
      type: 'success',
      title: 'Applied MOTD to server.properties',
      message: 'Review the change inside the server.properties Editor tab.',
    });
  };

  const handleSaveTemplate = async () => {
    const entry = { title: motdTitle.trim() || 'Untitled MOTD', line1, line2, version: targetVersion };
    setSavedTemplates((prev) => [entry, ...prev]);
    if (user) {
      try {
        const res = await authFetch('/api/motd/templates', {
          method: 'POST',
          body: JSON.stringify({
            title: entry.title,
            line1: entry.line1,
            line2: entry.line2,
            targetVersion: entry.version,
          }),
        });
        if (res.ok) {
          onToast({ type: 'success', title: 'MOTD template saved to PostgreSQL' });
          return;
        }
      } catch {
        // Fallback notice below
      }
    }
    onToast({
      type: 'info',
      title: 'Template added for this session',
      message: user ? 'Could not sync to database.' : 'Sign in to persist templates to PostgreSQL.',
    });
  };

  const handleIconFile = (file: File | null) => {
    if (!file) return;
    if (!file.type.startsWith('image/')) {
      onToast({ type: 'error', title: 'Invalid file type', message: 'Upload a PNG, JPG, or WebP image.' });
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const img = new window.Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = 64;
        canvas.height = 64;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.clearRect(0, 0, 64, 64);

        const scale =
          cropMode === 'cover'
            ? Math.max(64 / img.width, 64 / img.height)
            : Math.min(64 / img.width, 64 / img.height);
        const w = img.width * scale;
        const h = img.height * scale;
        const x = (64 - w) / 2;
        const y = (64 - h) / 2;
        ctx.drawImage(img, x, y, w, h);

        const pngDataUrl = canvas.toDataURL('image/png');
        const approxBytes = Math.round(((pngDataUrl.length - 'data:image/png;base64,'.length) * 3) / 4);
        setIconPreview(pngDataUrl);
        setIconHistory((prev) => [
          { label: file.name, url: pngDataUrl, dims: `64×64 PNG (from ${img.width}×${img.height})`, bytes: approxBytes },
          ...prev.slice(0, 7),
        ]);
        setIconInfo(`Validated: resized ${img.width}×${img.height} → 64×64 PNG (${approxBytes.toLocaleString()} bytes) with transparency preserved.`);
        onToast({ type: 'success', title: 'Icon optimized to 64×64 PNG' });
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  };

  const handleSaveIconDb = async () => {
    if (!iconPreview.startsWith('data:image/png;base64,')) {
      onToast({ type: 'warning', title: 'Upload an image first to generate a 64×64 PNG.' });
      return;
    }
    if (!user) {
      onToast({ type: 'warning', title: 'Sign in required', message: 'Sign in with Google to save icons to PostgreSQL.' });
      return;
    }
    const approxBytes = Math.round(((iconPreview.length - 22) * 3) / 4);
    const res = await authFetch('/api/studio/icons', {
      method: 'POST',
      body: JSON.stringify({ filename: 'server-icon.png', dataUrl: iconPreview, sizeBytes: approxBytes }),
    });
    if (res.ok) {
      onToast({ type: 'success', title: 'Saved 64×64 server-icon.png to PostgreSQL' });
    } else {
      onToast({ type: 'error', title: 'Failed to save icon' });
    }
  };

  const handleDownloadIcon = () => {
    const a = document.createElement('a');
    a.href = iconPreview;
    a.download = 'server-icon.png';
    a.click();
  };

  const handleUuidLookup = async () => {
    setUuidError('');
    setUuidResult(null);
    setUuidLoading(true);
    try {
      const res = await fetch(`/api/tools/player-uuid?username=${encodeURIComponent(uuidInput.trim())}`);
      const json = await res.json();
      if (!res.ok) {
        setUuidError(json.error || 'Lookup failed');
      } else {
        setUuidResult(json);
      }
    } catch {
      setUuidError('Network error contacting Mojang lookup proxy.');
    } finally {
      setUuidLoading(false);
    }
  };

  const handleFetchVersions = async (sw: string) => {
    setJarSoftware(sw);
    setJarLoading(true);
    try {
      const res = await fetch(`/api/tools/versions/${encodeURIComponent(sw)}`);
      const json = await res.json();
      if (res.ok && Array.isArray(json.versions)) {
        setJarVersions(json.versions);
        setJarSource(json.source || '');
        if (json.versions[0]) setSelectedJarVersion(json.versions[0]);
      } else {
        onToast({ type: 'error', title: 'Could not load versions', message: json.error });
      }
    } catch {
      onToast({ type: 'error', title: 'Version API unreachable' });
    } finally {
      setJarLoading(false);
    }
  };

  const handleSavePropsSnapshot = async () => {
    setBaselineProps({ ...props });
    if (user) {
      const res = await authFetch('/api/studio/properties', {
        method: 'POST',
        body: JSON.stringify({ label: `Snapshot ${new Date().toLocaleTimeString()}`, properties: props }),
      });
      if (res.ok) {
        onToast({ type: 'success', title: 'Properties snapshot saved to PostgreSQL' });
        return;
      }
    }
    onToast({ type: 'info', title: 'Baseline updated in session' });
  };

  const handleDownloadProperties = () => {
    const blob = new Blob([serializeServerProperties(props)], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'server.properties';
    a.click();
    URL.revokeObjectURL(url);
  };

  const renderMotdSpans = (raw: string) =>
    parseMotdLine(raw).map((span, i) => (
      <span
        key={i}
        style={{
          color: span.color,
          fontWeight: span.bold ? 700 : 400,
          fontStyle: span.italic ? 'italic' : 'normal',
          textDecoration: [
            span.underline ? 'underline' : '',
            span.strikethrough ? 'line-through' : '',
          ]
            .filter(Boolean)
            .join(' '),
        }}
      >
        {span.text}
      </span>
    ));

  const tabs: { id: StudioSubTab; label: string; icon: typeof Palette }[] = [
    { id: 'motd', label: 'MOTD Maker', icon: Palette },
    { id: 'icon', label: 'Server Icon', icon: ImageIcon },
    { id: 'properties', label: 'server.properties', icon: Settings2 },
    { id: 'players', label: 'Players & UUID', icon: Users },
    { id: 'worlds', label: 'Worlds', icon: Globe },
    { id: 'versions', label: 'Versions & JARs', icon: Layers },
  ];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50 font-display">
          Minecraft Studio
        </h1>
        <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
          MOTD composer, 64×64 icon optimizer, graphical server.properties editor, UUID lookup, and official version manager.
        </p>
      </div>

      {/* Sub-navigation tabs */}
      <div className="flex items-center gap-1 overflow-x-auto pb-1 border-b border-slate-200 dark:border-slate-800">
        {tabs.map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => {
                setSubTab(t.id);
                if (t.id === 'versions' && jarVersions.length === 0) {
                  void handleFetchVersions(jarSoftware);
                }
              }}
              className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-t-lg whitespace-nowrap shrink-0 border-b-2 transition-colors ${
                active
                  ? 'border-emerald-500 text-emerald-700 dark:text-emerald-400 bg-emerald-500/5'
                  : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* A. MOTD MAKER */}
      {subTab === 'motd' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          <div className="xl:col-span-7 space-y-5">
            {/* Authentic Java Server-List Preview */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Live Java Server-List Preview
                </h2>
                <span className="text-xs font-mono tabular-nums text-slate-500">
                  MC {targetVersion} · L1 {motdCheck.visibleLength1}/59 · L2 {motdCheck.visibleLength2}/59
                </span>
              </div>
              <div className="rounded-lg bg-[#141414] border border-[#2c2c2c] p-3.5 flex items-center gap-3.5 font-mono shadow-inner">
                <img
                  src={iconPreview}
                  alt="Server list preview icon"
                  className="w-16 h-16 rounded object-cover border border-[#3a3a3a] shrink-0"
                />
                <div className="min-w-0 flex-1 leading-snug">
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="text-sm text-white font-semibold truncate">
                      {props['server-name'] || 'Minecraft Server'}
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-xs text-[#AAAAAA] tabular-nums">
                        18/{props['max-players'] || '50'}
                      </span>
                      <div className="flex items-end gap-0.5 h-3" aria-hidden="true">
                        <span className="w-1 h-1 bg-emerald-400" />
                        <span className="w-1 h-1.5 bg-emerald-400" />
                        <span className="w-1 h-2 bg-emerald-400" />
                        <span className="w-1 h-3 bg-emerald-400" />
                      </div>
                    </div>
                  </div>
                  <div className="text-[13px] truncate">{renderMotdSpans(line1) || ' '}</div>
                  <div className="text-[13px] truncate">{renderMotdSpans(line2) || ' '}</div>
                </div>
              </div>
              {motdCheck.warnings.length > 0 && (
                <div className="mt-3 space-y-1">
                  {motdCheck.warnings.map((w, i) => (
                    <p key={i} className="text-xs text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      {w}
                    </p>
                  ))}
                </div>
              )}
            </div>

            {/* Editors */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="sm:col-span-2">
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Template Title
                  </label>
                  <input
                    type="text"
                    value={motdTitle}
                    onChange={(e) => setMotdTitle(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Target Version
                  </label>
                  <select
                    value={targetVersion}
                    onChange={(e) => setTargetVersion(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
                  >
                    <option value="1.21.4">1.21.4 (Hex OK)</option>
                    <option value="1.20.4">1.20.4 (Hex OK)</option>
                    <option value="1.19.4">1.19.4 (Hex OK)</option>
                    <option value="1.16.5">1.16.5 (Hex OK)</option>
                    <option value="1.12.2">1.12.2 (Legacy only)</option>
                    <option value="1.8.8">1.8.8 (Legacy only)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Line 1 (Supports &amp;0–&amp;f, &amp;l/&amp;o/&amp;n/&amp;m/&amp;r, and &amp;#RRGGBB)
                </label>
                <input
                  type="text"
                  value={line1}
                  onChange={(e) => setLine1(e.target.value)}
                  className="w-full font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Line 2
                </label>
                <input
                  type="text"
                  value={line2}
                  onChange={(e) => setLine2(e.target.value)}
                  className="w-full font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
                />
              </div>

              {/* Legacy Color Buttons & Format Controls */}
              <div>
                <p className="text-xs font-medium text-slate-600 dark:text-slate-400 mb-2">
                  Insert Color / Format Code into Line 1
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(MC_LEGACY_COLORS).map(([code, meta]) => (
                    <button
                      key={code}
                      type="button"
                      onClick={() => setLine1((prev) => `${prev}&${code}`)}
                      title={`${meta.name} (&${code})`}
                      className="inline-flex items-center gap-1.5 px-2 py-1 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-mono"
                    >
                      <span
                        className="w-2.5 h-2.5 rounded-sm border border-black/20"
                        style={{ backgroundColor: meta.hex }}
                      />
                      &amp;{code}
                    </button>
                  ))}
                  {[
                    { code: '&l', label: 'Bold' },
                    { code: '&o', label: 'Italic' },
                    { code: '&n', label: 'Underline' },
                    { code: '&m', label: 'Strike' },
                    { code: '&r', label: 'Reset' },
                  ].map((f) => (
                    <button
                      key={f.code}
                      type="button"
                      onClick={() => setLine1((prev) => `${prev}${f.code}`)}
                      className="px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium"
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-2">
                <button
                  type="button"
                  onClick={applyMotdToProps}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                >
                  <Check className="w-3.5 h-3.5" />
                  Apply to server.properties
                </button>
                <button
                  type="button"
                  onClick={() => copyText(motdToServerProperties(line1, line2), 'server.properties MOTD')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Copy className="w-3.5 h-3.5" />
                  Copy Escaped MOTD
                </button>
                <button
                  type="button"
                  onClick={handleSaveTemplate}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                >
                  <Save className="w-3.5 h-3.5" />
                  Save Template
                </button>
              </div>
            </div>
          </div>

          {/* Right column: Gradient Generator + Templates */}
          <div className="xl:col-span-5 space-y-5">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Hex Gradient Generator (1.16+)
              </h2>
              <input
                type="text"
                value={gradText}
                onChange={(e) => setGradText(e.target.value)}
                placeholder="Gradient text"
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
              />
              <div className="flex items-center gap-3">
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  Start
                  <input type="color" value={gradStart} onChange={(e) => setGradStart(e.target.value)} className="w-8 h-8 rounded cursor-pointer" />
                </label>
                <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  End
                  <input type="color" value={gradEnd} onChange={(e) => setGradEnd(e.target.value)} className="w-8 h-8 rounded cursor-pointer" />
                </label>
                <label className="flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 ml-auto">
                  <input type="checkbox" checked={gradBold} onChange={(e) => setGradBold(e.target.checked)} />
                  Bold
                </label>
              </div>
              <button
                type="button"
                onClick={() => {
                  const g = generateGradientText(gradText, gradStart, gradEnd, gradBold);
                  setLine1(`${g} &8| &fSurvival Realm`);
                  onToast({ type: 'success', title: 'Applied gradient to Line 1' });
                }}
                className="w-full px-3.5 py-2 text-xs font-medium rounded-lg border border-emerald-500/50 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/10"
              >
                Apply Gradient to Line 1
              </button>
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                MOTD Template Library
              </h2>
              <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                {savedTemplates.map((tpl, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => {
                      setLine1(tpl.line1);
                      setLine2(tpl.line2);
                      setTargetVersion(tpl.version);
                      setMotdTitle(tpl.title);
                    }}
                    className="w-full text-left p-3 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="text-xs font-medium text-slate-900 dark:text-slate-100">{tpl.title}</span>
                      <span className="text-[11px] font-mono text-slate-500">{tpl.version}</span>
                    </div>
                    <div className="rounded bg-[#141414] px-2.5 py-1.5 text-[11px] font-mono truncate">
                      {renderMotdSpans(tpl.line1)}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* B. SERVER ICON IMPORTER */}
      {subTab === 'icon' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-5">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Server Icon Optimizer (64×64 PNG)
                </h2>
                <p className="text-xs text-slate-500 mt-1">{iconInfo}</p>
              </div>
              <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-800/80">
                {(['cover', 'contain'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setCropMode(mode)}
                    className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize ${
                      cropMode === mode
                        ? 'bg-white dark:bg-[#111824] text-slate-900 dark:text-slate-100 shadow-sm'
                        : 'text-slate-500'
                    }`}
                  >
                    {mode}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-col sm:flex-row items-center gap-6">
              <div className="p-4 rounded-xl bg-[#141414] border border-slate-700/60 flex flex-col items-center gap-2 shrink-0">
                <img
                  src={iconPreview}
                  alt="Optimized 64x64 Minecraft server icon"
                  className="w-16 h-16 rounded border border-slate-600/60 object-cover"
                />
                <span className="text-[11px] font-mono text-slate-400">64×64 actual</span>
              </div>
              <div className="flex-1 w-full space-y-3">
                <input
                  ref={fileRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={(e) => handleIconFile(e.target.files?.[0] ?? null)}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileRef.current?.click()}
                  className="w-full flex items-center justify-center gap-2 py-6 rounded-xl border-2 border-dashed border-slate-300 dark:border-slate-700 hover:border-emerald-500 text-sm text-slate-600 dark:text-slate-300 transition-colors"
                >
                  <Upload className="w-4 h-4" />
                  Upload PNG / JPG / WebP to auto-resize to 64×64
                </button>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={handleDownloadIcon}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download server-icon.png
                  </button>
                  <button
                    type="button"
                    onClick={handleSaveIconDb}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    <Save className="w-3.5 h-3.5" />
                    Save Version to History
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Icon Version History &amp; Presets
            </h2>
            <div className="space-y-2">
              {iconHistory.map((item, i) => (
                <div key={i} className="flex items-center justify-between gap-3 p-2.5 rounded-lg border border-slate-200 dark:border-slate-800">
                  <div className="flex items-center gap-3 min-w-0">
                    <img src={item.url} alt={item.label} className="w-10 h-10 rounded object-cover shrink-0" />
                    <div className="min-w-0">
                      <p className="text-xs font-medium truncate text-slate-900 dark:text-slate-100">{item.label}</p>
                      <p className="text-[11px] font-mono text-slate-500">
                        {item.dims}
                        {item.bytes > 0 ? ` · ${item.bytes.toLocaleString()} B` : ''}
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setIconPreview(item.url)}
                    className="px-2.5 py-1 text-xs font-medium rounded border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    Restore
                  </button>
                </div>
              ))}
              <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                <p className="text-xs text-slate-500 mb-2">Studio Starter Icons</p>
                <div className="flex items-center gap-2">
                  {SERVER_ICONS.map((src, i) => (
                    <button
                      key={src}
                      type="button"
                      onClick={() => setIconPreview(src)}
                      className="rounded-lg border border-slate-200 dark:border-slate-700 p-1 hover:border-emerald-500"
                      aria-label={`Use starter icon ${i + 1}`}
                    >
                      <img src={src} alt={`Starter icon ${i + 1}`} className="w-12 h-12 rounded object-cover" />
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* C. SERVER.PROPERTIES EDITOR */}
      {subTab === 'properties' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-500 tabular-nums">
              {propDiffs.length} pending change(s) compared to baseline snapshot.
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setShowDiff((d) => !d)}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {showDiff ? 'Hide Diff' : `View Diff (${propDiffs.length})`}
              </button>
              <button
                type="button"
                onClick={() => setProps({ ...baselineProps })}
                className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                Reset Changes
              </button>
              <button
                type="button"
                onClick={handleDownloadProperties}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Download className="w-3.5 h-3.5" />
                Download
              </button>
              <button
                type="button"
                onClick={handleSavePropsSnapshot}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
              >
                <Save className="w-3.5 h-3.5" />
                Save Snapshot
              </button>
            </div>
          </div>

          {showDiff && (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-4 font-mono text-xs space-y-1">
              {propDiffs.length === 0 ? (
                <p className="text-slate-500">No changes relative to baseline snapshot.</p>
              ) : (
                propDiffs.map((d) => (
                  <div key={d.key} className="flex flex-wrap gap-2">
                    <span className="font-semibold text-slate-800 dark:text-slate-200">{d.key}:</span>
                    <span className="text-red-500 line-through">{d.before ?? '(none)'}</span>
                    <span className="text-slate-400">→</span>
                    <span className="text-emerald-500">{d.after ?? '(deleted)'}</span>
                  </div>
                ))
              )}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5">
            {PROPERTY_META.map((field) => (
              <div key={field.key} className="space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <label className="text-xs font-medium text-slate-900 dark:text-slate-100">
                    {field.label}
                  </label>
                  <span className="text-[11px] font-mono text-slate-400">{field.key}</span>
                </div>
                {field.type === 'bool' ? (
                  <select
                    value={props[field.key] ?? 'false'}
                    onChange={(e) => setProps((p) => ({ ...p, [field.key]: e.target.value }))}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-1.5 text-sm font-mono"
                  >
                    <option value="true">true</option>
                    <option value="false">false</option>
                  </select>
                ) : field.type === 'select' ? (
                  <select
                    value={props[field.key] ?? ''}
                    onChange={(e) => setProps((p) => ({ ...p, [field.key]: e.target.value }))}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-1.5 text-sm font-mono"
                  >
                    {field.options?.map((opt) => (
                      <option key={opt} value={opt}>{opt}</option>
                    ))}
                  </select>
                ) : (
                  <input
                    type={field.type === 'number' ? 'number' : 'text'}
                    value={props[field.key] ?? ''}
                    onChange={(e) => setProps((p) => ({ ...p, [field.key]: e.target.value }))}
                    className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-1.5 text-sm font-mono"
                  />
                )}
                <p className="text-[11px] text-slate-500">{field.desc}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* D. PLAYER MANAGEMENT & REAL MOJANG UUID LOOKUP */}
      {subTab === 'players' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Live Mojang Player UUID Lookup
            </h2>
            <p className="text-xs text-slate-500">
              Queries the official Mojang profile API through the TM HOSTING backend proxy.
            </p>
            <div className="flex gap-2">
              <input
                type="text"
                value={uuidInput}
                onChange={(e) => setUuidInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && void handleUuidLookup()}
                placeholder="Enter Minecraft username..."
                className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
              />
              <button
                type="button"
                disabled={uuidLoading}
                onClick={handleUuidLookup}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-50"
              >
                <Search className="w-3.5 h-3.5" />
                {uuidLoading ? 'Looking up…' : 'Lookup'}
              </button>
            </div>
            {uuidError && <p className="text-xs text-red-500">{uuidError}</p>}
            {uuidResult && (
              <div className="rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#0B1117] p-4 space-y-2 text-xs font-mono">
                <p className="text-slate-900 dark:text-slate-100 font-semibold">
                  Username: {uuidResult.username}
                </p>
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate text-slate-600 dark:text-slate-300">UUID: {uuidResult.uuid}</span>
                  <button
                    type="button"
                    onClick={() => copyText(uuidResult.uuid, 'Player UUID')}
                    className="text-emerald-600 dark:text-emerald-400 hover:underline shrink-0"
                  >
                    Copy
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Safe Moderation Command Shortcuts
            </h2>
            <p className="text-xs text-slate-500">
              Generate safe whitelist, OP, kick, and ban commands. Live online player lists appear when an active TM Node Agent console session is attached.
            </p>
            <input
              type="text"
              value={playerCmdTarget}
              onChange={(e) => setPlayerCmdTarget(e.target.value)}
              placeholder="Player username (e.g. Alex)"
              className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm"
            />
            <div className="grid grid-cols-2 gap-2">
              {[
                { label: 'Whitelist Add', cmd: `whitelist add ${playerCmdTarget || '<player>'}` },
                { label: 'Whitelist Remove', cmd: `whitelist remove ${playerCmdTarget || '<player>'}` },
                { label: 'Grant OP', cmd: `op ${playerCmdTarget || '<player>'}` },
                { label: 'Revoke OP', cmd: `deop ${playerCmdTarget || '<player>'}` },
                { label: 'Ban Player', cmd: `ban ${playerCmdTarget || '<player>'} Rule violation` },
                { label: 'Pardon Player', cmd: `pardon ${playerCmdTarget || '<player>'}` },
              ].map((s) => (
                <button
                  key={s.label}
                  type="button"
                  onClick={() => copyText(s.cmd, s.label)}
                  className="p-2.5 text-left rounded-lg border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 transition-colors"
                >
                  <p className="text-xs font-medium text-slate-900 dark:text-slate-100">{s.label}</p>
                  <p className="text-[11px] font-mono text-slate-500 truncate mt-0.5">{s.cmd}</p>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* E. WORLD MANAGER */}
      {subTab === 'worlds' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            World &amp; Datapack Manager
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Use the Server File Manager and Backup Center on any linked TM Node Agent server to browse world directories (<code className="font-mono text-xs">world</code>, <code className="font-mono text-xs">world_nether</code>, <code className="font-mono text-xs">world_the_end</code>), inspect datapacks, and trigger verified ZIP backups before making changes.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            {[
              { name: 'Backup Safety Policy', detail: 'World overwrites and backup restores require an explicit pre-change confirmation dialog.' },
              { name: 'Archive Format', detail: 'Supports validated .zip archives with SHA-256 verification and zip-slip protection via TM Node Agent.' },
              { name: 'Datapack Validation', detail: 'Checks pack.mcmeta pack_format against the selected Minecraft version.' },
            ].map((card) => (
              <div key={card.name} className="p-4 rounded-lg border border-slate-200 dark:border-slate-800">
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">{card.name}</p>
                <p className="text-xs text-slate-500 mt-1 leading-relaxed">{card.detail}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* F. VERSION & JAR MANAGER */}
      {subTab === 'versions' && (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111824] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Official Version &amp; JAR Installer
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Fetches live release lists from official APIs ({jarSource || 'PaperMC / Purpur / Fabric Meta'}).
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleFetchVersions(jarSoftware)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${jarLoading ? 'animate-spin' : ''}`} />
              Refresh Releases
            </button>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {['paper', 'purpur', 'fabric', 'folia', 'velocity', 'spigot', 'vanilla', 'forge', 'neoforge', 'quilt', 'bedrock'].map((sw) => (
              <button
                key={sw}
                type="button"
                onClick={() => void handleFetchVersions(sw)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg capitalize border transition-colors ${
                  jarSoftware === sw
                    ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {sw}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                Available {jarSoftware.toUpperCase()} Versions
              </label>
              <select
                value={selectedJarVersion}
                onChange={(e) => setSelectedJarVersion(e.target.value)}
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-[#0B1117] px-3 py-2 text-sm font-mono"
              >
                {(jarVersions.length > 0 ? jarVersions : ['1.21.4', '1.21.1', '1.20.4', '1.19.4']).map((v) => (
                  <option key={v} value={v}>{v}</option>
                ))}
              </select>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0B1117] p-4">
              <p className="text-xs font-medium text-slate-600 dark:text-slate-400">Java Runtime Check</p>
              <p className="text-lg font-semibold font-mono text-emerald-600 dark:text-emerald-400 mt-1">
                {jarSoftware === 'bedrock' ? 'Native Binary (no JVM)' : `Java ${javaCompat.javaMajor} LTS`}
              </p>
              <p className="text-xs text-slate-500 mt-1">
                {jarSoftware === 'bedrock'
                  ? 'Bedrock Dedicated Server runs directly in Linux Docker container.'
                  : javaCompat.notes}
              </p>
            </div>
          </div>
          <p className="text-xs text-slate-500">
            Create a backup before switching Minecraft versions or reinstalling software via Servers &amp; Console &gt; Settings.
          </p>
        </div>
      )}
    </div>
  );
}
