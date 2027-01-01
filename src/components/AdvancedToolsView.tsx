import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  Search,
  Send,
  Wrench,
} from 'lucide-react';
import {
  analyzeCrashReport,
  calculateBackupRetention,
  calculateRamAllocation,
  diffProperties,
  generateGradientText,
  generateMinecraftDnsRecords,
  getRequiredJavaVersion,
  MC_LEGACY_COLORS,
  parseServerProperties,
  validateJson,
  validateYaml,
} from '../utils/minecraft';
import {
  analyzeLogSeverity,
  buildCustomStartupCommand,
  buildSafeServerCommand,
  buildTellrawCommand,
  buildTitleCommand,
  calculateResourceCapacity,
  checkModDependencies,
  checkPluginCompatibility,
  estimateWorldBackupSize,
} from '../utils/tools';
import { authFetch } from '../lib/firebase';
import type { CustomerTab, ToastMessage, UserProfile } from '../types';

type ToolId =
  | 'command-builder'
  | 'color-codes'
  | 'gradient-gen'
  | 'status-check'
  | 'ping-checker'
  | 'java-compat'
  | 'ram-calc'
  | 'startup-builder'
  | 'yaml-validator'
  | 'json-validator'
  | 'plugin-compat'
  | 'mod-deps'
  | 'world-backup-calc'
  | 'config-diff'
  | 'log-analyzer'
  | 'crash-analyzer'
  | 'migration-assistant'
  | 'import-guide'
  | 'resource-calc'
  | 'subdomain-assistant'
  | 'dns-srv-assistant'
  | 'retention-calc'
  | 'maintenance-builder'
  | 'announcement-builder'
  | 'discord-tester'
  | 'config-templates'
  | 'setup-checklist';

interface ToolDef {
  id: ToolId | 'studio-motd' | 'studio-icon' | 'studio-props';
  num: number;
  name: string;
  category: string;
  desc: string;
}

export const ALL_30_TOOLS: ToolDef[] = [
  { id: 'studio-motd', num: 1, name: 'Minecraft MOTD Generator', category: 'Studio', desc: 'Opens the 2-line rich MOTD maker.' },
  { id: 'studio-icon', num: 2, name: 'Icon Generator & Importer', category: 'Studio', desc: 'Auto-crop and validate 64×64 PNG icons.' },
  { id: 'studio-props', num: 3, name: 'Server Properties Generator', category: 'Studio', desc: 'Graphical server.properties editor.' },
  { id: 'command-builder', num: 4, name: 'Server Command Builder', category: 'Builders', desc: 'Safe teleport, give, gamerule & admin commands.' },
  { id: 'color-codes', num: 5, name: 'Minecraft Color Code Reference', category: 'Studio', desc: 'Copy &/§ legacy and hex codes.' },
  { id: 'gradient-gen', num: 6, name: 'Gradient Text Generator', category: 'Studio', desc: 'RGB hex gradient text for MC 1.16+.' },
  { id: 'status-check', num: 7, name: 'Live Server Status Checker', category: 'Network', desc: 'Live Java/Bedrock query via mcsrvstat.us.' },
  { id: 'ping-checker', num: 8, name: 'Server Ping & Version Checker', category: 'Network', desc: 'Inspect protocol, software, MOTD & players.' },
  { id: 'java-compat', num: 9, name: 'Java Version Compatibility Checker', category: 'Runtime', desc: 'Match MC release to Java 8, 17, or 21.' },
  { id: 'ram-calc', num: 10, name: 'RAM Allocation Calculator', category: 'Calculators', desc: 'Optimal JVM heap & Docker overhead.' },
  { id: 'startup-builder', num: 11, name: 'Startup Command Builder', category: 'Runtime', desc: 'Generate Aikar G1GC, ZGC or Shenandoah flags.' },
  { id: 'yaml-validator', num: 12, name: 'YAML Validator', category: 'Validators', desc: 'Detect tabs, bad indentation & quotes.' },
  { id: 'json-validator', num: 13, name: 'JSON Validator & Formatter', category: 'Validators', desc: 'Strict parse & pretty-print JSON.' },
  { id: 'plugin-compat', num: 14, name: 'Plugin Compatibility Checker', category: 'Runtime', desc: 'Verify software/loader plugin API rules.' },
  { id: 'mod-deps', num: 15, name: 'Mod Dependency Checker', category: 'Runtime', desc: 'Check Fabric, Forge, NeoForge & Quilt deps.' },
  { id: 'world-backup-calc', num: 16, name: 'World Backup Utility Calculator', category: 'Calculators', desc: 'Estimate compressed snapshot sizes & time.' },
  { id: 'config-diff', num: 17, name: 'Configuration Diff Viewer', category: 'Validators', desc: 'Compare two server.properties configs.' },
  { id: 'log-analyzer', num: 18, name: 'Log Analyzer', category: 'Diagnostics', desc: 'Filter ERROR/WARN/INFO lines with counts.' },
  { id: 'crash-analyzer', num: 19, name: 'Crash Report Analyzer', category: 'Diagnostics', desc: 'Diagnose OOM, Java mismatch, watchdog & ports.' },
  { id: 'migration-assistant', num: 20, name: 'Server Migration Assistant', category: 'Operations', desc: 'Interactive host migration checklist.' },
  { id: 'import-guide', num: 21, name: 'Server Import Wizard Guide', category: 'Operations', desc: 'Archive import steps with Backup Center link.' },
  { id: 'resource-calc', num: 22, name: 'Resource Usage Calculator', category: 'Calculators', desc: 'Size vCPU, NVMe disk & expected TPS.' },
  { id: 'subdomain-assistant', num: 23, name: 'Subdomain Setup Assistant', category: 'Network', desc: 'Generate clean play.domain.com A records.' },
  { id: 'dns-srv-assistant', num: 24, name: 'DNS / SRV Setup Assistant', category: 'Network', desc: 'Custom port _minecraft._tcp SRV builder.' },
  { id: 'retention-calc', num: 25, name: 'Backup Retention Calculator', category: 'Calculators', desc: 'Calculate total S3 footprint & monthly cost.' },
  { id: 'maintenance-builder', num: 26, name: 'Maintenance Mode Message Builder', category: 'Operations', desc: 'Format maintenance MOTDs & kick notices.' },
  { id: 'announcement-builder', num: 27, name: 'Server Announcement Builder', category: 'Operations', desc: 'Valid escaped /tellraw & /title JSON.' },
  { id: 'discord-tester', num: 28, name: 'Discord Webhook Tester', category: 'Operations', desc: 'Deliver verified test embed to Discord.' },
  { id: 'config-templates', num: 29, name: 'Server Configuration Templates', category: 'Operations', desc: 'Copyable Paper, Fabric, Forge & Velocity presets.' },
  { id: 'setup-checklist', num: 30, name: 'One-Click Setup Checklists', category: 'Operations', desc: 'Interactive launch & security hardening list.' },
];

const MIGRATION_STEPS = [
  'Stop the old Minecraft server gracefully using /stop (never force-kill during world save).',
  'Verify world save completes cleanly (look for "All chunks saved" in latest.log).',
  'Create a full archive backup (ZIP or TAR.GZ) and record its SHA-256 checksum.',
  'Upload the archive via TM HOSTING Backup Center (supports 14 formats up to 2 GB).',
  'Confirm Java version, server.properties, and plugins/mods match the old server.',
  'Start the new server and verify TPS, worlds, and player inventories before updating DNS.',
];

const HARDENING_STEPS = [
  'Enable online-mode=true (or Velocity modern forwarding with a secret) to prevent account spoofing.',
  'Restrict ops.json to trusted administrators and remove unused operator accounts.',
  'Enable enforce-secure-profile=true on Java 1.19+ servers where appropriate.',
  'Set spawn-protection and enable whitelist=true for private SMP communities.',
  'Schedule automated daily backups and retain at least 7–14 days of snapshots.',
  'Verify Docker resource limits (18–20% headroom above JVM -Xmx) and test restart recovery.',
  'Connect a custom domain with DNS Only (grey cloud) via the Network & DNS panel.',
];

const CONFIG_PRESETS = [
  {
    id: 'paper-smp',
    name: 'Paper / Purpur Production SMP',
    meta: 'Java 21 · 6–8 GB RAM · Recommended for 20–60 players',
    snippet: `motd=\\u00a7aTM HOSTING SMP \\u00a77| \\u00a7fSurvival 1.21.4\nmax-players=50\ndifficulty=normal\nview-distance=10\nsimulation-distance=8\nnetwork-compression-threshold=256\nonline-mode=true\nenable-rcon=false`,
  },
  {
    id: 'fabric-opt',
    name: 'Fabric Optimization Server',
    meta: 'Java 21 · Lithium + FerriteCore + Krypton · 4–6 GB RAM',
    snippet: `motd=\\u00a7bFabric Fast SMP\nmax-players=30\nview-distance=10\nsimulation-distance=7\nallow-flight=false\npvp=true\nspawn-protection=16`,
  },
  {
    id: 'forge-modpack',
    name: 'Forge / NeoForge Modpack',
    meta: 'Java 17/21 · 10–16 GB RAM · Extra container headroom',
    snippet: `motd=\\u00a7dModded Adventure\nmax-players=20\nview-distance=8\nsimulation-distance=6\nmax-tick-time=120000\nallow-flight=true\nonline-mode=true`,
  },
  {
    id: 'velocity-proxy',
    name: 'Velocity Network Proxy',
    meta: 'Java 21 · 1–2 GB RAM · Modern player forwarding',
    snippet: `bind = "0.0.0.0:25565"\nmotd = "<green>TM Network Proxy</green>"\nplayer-info-forwarding-mode = "modern"\nonline-mode = true\nforce-key-authentication = true`,
  },
];

export function AdvancedToolsView({
  user,
  onNavigate,
  onToast,
}: {
  user: UserProfile | null;
  onNavigate: (tab: CustomerTab) => void;
  onToast: (t: Omit<ToastMessage, 'id'>) => void;
}) {
  const [activeTool, setActiveTool] = useState<ToolId>('ram-calc');
  const [catalogSearch, setCatalogSearch] = useState('');

  // #4 Safe Command Builder
  const [cmdAction, setCmdAction] = useState<'say' | 'kick' | 'whitelist' | 'gamerule' | 'tp' | 'give'>('gamerule');
  const [cmdTarget, setCmdTarget] = useState('@a');
  const [cmdArg1, setCmdArg1] = useState('keepInventory');
  const [cmdArg2, setCmdArg2] = useState('true');

  // #6 Gradient Text
  const [gradIn, setGradIn] = useState('TM HOSTING');
  const [gradC1, setGradC1] = useState('#10B981');
  const [gradC2, setGradC2] = useState('#6366F1');

  // #7 / #8 Status & Ping Checker
  const [statusAddr, setStatusAddr] = useState('mc.hypixel.net');
  const [statusEdition, setStatusEdition] = useState<'java' | 'bedrock'>('java');
  const [statusData, setStatusData] = useState<Record<string, unknown> | null>(null);
  const [statusLatencyMs, setStatusLatencyMs] = useState<number | null>(null);
  const [statusErr, setStatusErr] = useState('');
  const [statusLoading, setStatusLoading] = useState(false);

  // #9 Java Compat
  const [javaMcVer, setJavaMcVer] = useState('1.21.4');
  const javaInfo = getRequiredJavaVersion(javaMcVer);

  // #10 / #22 RAM & Resource Calculators
  const [ramPlayers, setRamPlayers] = useState(25);
  const [ramAddons, setRamAddons] = useState(20);
  const [ramEdition, setRamEdition] = useState<'java-vanilla' | 'java-paper' | 'java-modded' | 'bedrock'>('java-paper');
  const [ramViewDist, setRamViewDist] = useState(10);
  const ramResult = calculateRamAllocation({ players: ramPlayers, pluginsOrMods: ramAddons, edition: ramEdition, viewDistance: ramViewDist });
  const resourceResult = calculateResourceCapacity({ players: ramPlayers, pluginsOrMods: ramAddons, viewDistance: ramViewDist, edition: ramEdition });

  // #11 Startup Builder
  const [startupHeapMb, setStartupHeapMb] = useState(6144);
  const [startupGc, setStartupGc] = useState<'g1gc-aikar' | 'zgc' | 'shenandoah'>('g1gc-aikar');
  const [startupJar, setStartupJar] = useState('server.jar');
  const [startupNoGui, setStartupNoGui] = useState(true);
  const startupResult = buildCustomStartupCommand({ heapMb: startupHeapMb, gc: startupGc, jarFile: startupJar, nogui: startupNoGui });

  // #12 / #13 YAML & JSON Validators
  const [yamlText, setYamlText] = useState('settings:\n  max-players: 50\n  view-distance: 10\n');
  const [jsonText, setJsonText] = useState('{"text":"Welcome to TM HOSTING","color":"green"}');
  const yamlRes = validateYaml(yamlText);
  const jsonRes = validateJson(jsonText);

  // #14 Plugin Compatibility & #15 Mod Dependencies
  const [pluginSoftware, setPluginSoftware] = useState<'paper' | 'purpur' | 'spigot' | 'folia' | 'fabric' | 'forge' | 'velocity'>('paper');
  const [pluginMcVer, setPluginMcVer] = useState('1.21.4');
  const pluginCompat = checkPluginCompatibility({ software: pluginSoftware, mcVersion: pluginMcVer });

  const [modLoader, setModLoader] = useState<'fabric' | 'forge' | 'neoforge' | 'quilt'>('fabric');
  const [modMcVer, setModMcVer] = useState('1.21.4');
  const modDeps = checkModDependencies({ loader: modLoader, mcVersion: modMcVer });

  // #16 World Backup Calculator & #25 Retention Calculator
  const [wbOverworld, setWbOverworld] = useState(4.5);
  const [wbNether, setWbNether] = useState(1.2);
  const [wbEnd, setWbEnd] = useState(0.8);
  const [wbPlugins, setWbPlugins] = useState(0.5);
  const [wbCompression, setWbCompression] = useState<'zip' | 'tar.gz' | 'tar.zst' | 'tar'>('tar.zst');
  const wbEst = estimateWorldBackupSize({
    overworldGb: wbOverworld,
    netherGb: wbNether,
    endGb: wbEnd,
    pluginsGb: wbPlugins,
    compression: wbCompression,
  });

  const [retWorld, setRetWorld] = useState(6);
  const [retDaily, setRetDaily] = useState(2);
  const [retDays, setRetDays] = useState(14);
  const [retCostPerGb, setRetCostPerGb] = useState(0.015);
  const retRes = calculateBackupRetention({ worldSizeGb: retWorld, dailyBackups: retDaily, retentionDays: retDays });

  // #17 Config Diff
  const [diffA, setDiffA] = useState('max-players=20\ndifficulty=normal\nview-distance=10');
  const [diffB, setDiffB] = useState('max-players=50\ndifficulty=hard\nview-distance=8\npvp=true');
  const diffs = diffProperties(parseServerProperties(diffA), parseServerProperties(diffB));

  // #18 Log Analyzer & #19 Crash Analyzer
  const [logInput, setLogInput] = useState(
    "[12:01:02 INFO]: Starting minecraft server version 1.21.4\n[12:01:09 WARN]: Can't keep up! Is the server overloaded?\n[12:01:14 ERROR]: Could not load 'plugins/Broken.jar'"
  );
  const [logFilter, setLogFilter] = useState<'ALL' | 'ERROR' | 'WARN' | 'INFO'>('ALL');
  const logAnalysis = useMemo(() => analyzeLogSeverity(logInput), [logInput]);

  const [crashText, setCrashText] = useState("[ERROR] java.lang.OutOfMemoryError: Java heap space\n[WARN] Can't keep up! Is the server overloaded?");
  const crashRes = analyzeCrashReport(crashText);

  // #20 Migration & #30 Hardening Checklists
  const [migrationChecked, setMigrationChecked] = useState<Set<number>>(new Set());
  const [hardeningChecked, setHardeningChecked] = useState<Set<number>>(new Set());

  // #23 Subdomain & #24 DNS SRV
  const [dnsHost, setDnsHost] = useState('play');
  const [dnsDom, setDnsDom] = useState('example.com');
  const [dnsTarget, setDnsTarget] = useState('203.0.113.10');
  const [dnsPort, setDnsPort] = useState(25582);
  const dnsRecords = generateMinecraftDnsRecords({ subdomain: dnsHost, domain: dnsDom, ip: dnsTarget, port: dnsPort });

  // #26 Maintenance & #27 Announcements
  const [maintReason, setMaintReason] = useState('Upgrading world & plugins');
  const [maintEta, setMaintEta] = useState('15 minutes');
  const [maintMotdColor, setMaintMotdColor] = useState('c');

  const [annKind, setAnnKind] = useState<'tellraw' | 'title' | 'subtitle' | 'actionbar'>('tellraw');
  const [annTarget, setAnnTarget] = useState('@a');
  const [annPrefix, setAnnPrefix] = useState('[TM HOSTING]');
  const [annText, setAnnText] = useState('Scheduled restart in 5 minutes — save your builds!');
  const [annColor, setAnnColor] = useState('green');
  const [annBold, setAnnBold] = useState(false);

  // #28 Discord Webhook Tester
  const [whUrl, setWhUrl] = useState('');
  const [whTitle, setWhTitle] = useState('TM HOSTING Test Alert');
  const [whMsg, setWhMsg] = useState('Webhook integration verified.');
  const [whSending, setWhSending] = useState(false);
  const [whResult, setWhResult] = useState<{ ok: boolean; status: number; message: string } | null>(null);

  const handleStatusCheck = async () => {
    const clean = statusAddr.trim();
    if (!clean) {
      setStatusErr('Enter a server hostname or IP address.');
      return;
    }
    setStatusLoading(true);
    setStatusErr('');
    setStatusData(null);
    setStatusLatencyMs(null);
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/tools/mc-status?address=${encodeURIComponent(clean)}&edition=${statusEdition}`);
      const json = await res.json();
      setStatusLatencyMs(Math.round(performance.now() - t0));
      if (!res.ok) setStatusErr(json.error || `Status check failed (HTTP ${res.status})`);
      else setStatusData(json.data);
    } catch {
      setStatusErr('Network error running status check.');
    } finally {
      setStatusLoading(false);
    }
  };

  const handleDiscordTest = async () => {
    if (!user) {
      onToast({ type: 'warning', title: 'Sign in required', message: 'Sign in to send server-side webhook requests.' });
      return;
    }
    if (!whUrl.trim().startsWith('https://')) {
      setWhResult({ ok: false, status: 400, message: 'Enter a valid HTTPS Discord webhook URL.' });
      return;
    }
    setWhSending(true);
    setWhResult(null);
    try {
      const res = await authFetch('/api/tools/discord-webhook', {
        method: 'POST',
        body: JSON.stringify({ webhookUrl: whUrl.trim(), title: whTitle, message: whMsg }),
      });
      const json = await res.json().catch(() => ({}));
      if (res.ok) {
        setWhResult({ ok: true, status: res.status, message: 'Test embed delivered to Discord.' });
        onToast({ type: 'success', title: 'Discord webhook delivered!' });
      } else {
        setWhResult({ ok: false, status: res.status, message: json.error || `Discord returned HTTP ${res.status}` });
        onToast({ type: 'error', title: 'Webhook rejected', message: json.error });
      }
    } catch (err) {
      setWhResult({ ok: false, status: 0, message: err instanceof Error ? err.message : 'Network error.' });
    } finally {
      setWhSending(false);
    }
  };

  const copy = (text: string, label: string) => {
    navigator.clipboard?.writeText(text);
    onToast({ type: 'success', title: `Copied ${label}` });
  };

  const toggleIndex = (set: Set<number>, idx: number, setter: (next: Set<number>) => void) => {
    const next = new Set(set);
    if (next.has(idx)) next.delete(idx);
    else next.add(idx);
    setter(next);
  };

  const filteredTools = ALL_30_TOOLS.filter((t) =>
    `${t.num} ${t.name} ${t.category} ${t.desc}`.toLowerCase().includes(catalogSearch.toLowerCase())
  );

  const generatedAnnouncement =
    annKind === 'tellraw'
      ? buildTellrawCommand({ target: annTarget, prefix: annPrefix, text: annText, color: annColor, bold: annBold })
      : buildTitleCommand({ target: annTarget, text: annText, color: annColor, slot: annKind });

  const generatedSafeCmd = buildSafeServerCommand({ action: cmdAction, target: cmdTarget, arg1: cmdArg1, arg2: cmdArg2 });

  const maintMotd = `&${maintMotdColor}&lMAINTENANCE &8| &7${maintReason}\n&eETA: &f${maintEta} &8• &7Check Discord for updates`;
  const maintKickCmd = `/kick @a Maintenance in progress (${maintReason}). Back in ${maintEta}!`;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">
          Advanced Minecraft Tools (30)
        </h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          30 distinct calculators, validators, compatibility checkers, live diagnostics, DNS assistants, builders, and launch checklists.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        {/* Left Catalog */}
        <aside className="flex max-h-[680px] flex-col space-y-3 rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111824] xl:col-span-4">
          <div className="relative">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              value={catalogSearch}
              onChange={(e) => setCatalogSearch(e.target.value)}
              placeholder="Filter 30 tools..."
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-9 pr-3 text-sm dark:border-slate-700 dark:bg-[#0B1117]"
            />
          </div>
          <div className="flex-1 space-y-1 overflow-y-auto pr-1">
            {filteredTools.map((t) => (
              <button
                key={t.num}
                type="button"
                onClick={() => {
                  if (t.id === 'studio-motd' || t.id === 'studio-icon' || t.id === 'studio-props') {
                    onNavigate('studio');
                    return;
                  }
                  setActiveTool(t.id);
                }}
                className={`w-full rounded-lg px-3 py-2 text-left text-xs transition-colors ${
                  activeTool === t.id
                    ? 'bg-emerald-500/10 font-medium text-emerald-700 dark:text-emerald-300'
                    : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800/60'
                }`}
              >
                <span className="mr-2 font-mono tabular-nums text-slate-400">{String(t.num).padStart(2, '0')}</span>
                {t.name}
              </button>
            ))}
          </div>
        </aside>

        {/* Right Active Workbench */}
        <section className="space-y-5 rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111824] sm:p-6 xl:col-span-8">
          {/* #4 Server Command Builder */}
          {activeTool === 'command-builder' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">04 · Server Command Builder</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select value={cmdAction} onChange={(e) => setCmdAction(e.target.value as typeof cmdAction)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="gamerule">Set Gamerule (/gamerule)</option>
                  <option value="whitelist">Manage Whitelist (/whitelist)</option>
                  <option value="tp">Teleport (/tp)</option>
                  <option value="give">Give Item (/give)</option>
                  <option value="kick">Kick Player (/kick)</option>
                  <option value="say">Broadcast (/say)</option>
                </select>
                <input value={cmdTarget} onChange={(e) => setCmdTarget(e.target.value)} placeholder="Target (@a or player)" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={cmdArg1} onChange={(e) => setCmdArg1(e.target.value)} placeholder="Rule / Action / Item / Coords / Reason" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={cmdArg2} onChange={(e) => setCmdArg2(e.target.value)} placeholder="Value / Amount (optional)" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              <div className="flex items-center justify-between">
                <span className="text-xs text-slate-500">Generated Command</span>
                <button type="button" onClick={() => copy(generatedSafeCmd, 'command')} className="inline-flex items-center gap-1 text-xs text-emerald-600 hover:underline dark:text-emerald-400">
                  <Copy className="h-3.5 w-3.5" /> Copy
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#080C12] p-3.5 font-mono text-xs text-emerald-300">{generatedSafeCmd}</pre>
            </div>
          )}

          {/* #5 Color Code Reference */}
          {activeTool === 'color-codes' && (
            <div className="space-y-3">
              <h2 className="text-base font-semibold">05 · Minecraft Color Code Reference</h2>
              <p className="text-xs text-slate-500">Tap any color to copy its legacy &amp;-code (also compatible with §-codes in server.properties).</p>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {Object.entries(MC_LEGACY_COLORS).map(([k, v]) => (
                  <button key={k} type="button" onClick={() => copy(`&${k}`, v.name)} className="flex items-center gap-2 rounded-lg border border-slate-200 p-2 font-mono text-xs hover:border-emerald-500 dark:border-slate-800">
                    <span className="h-4 w-4 rounded" style={{ backgroundColor: v.hex }} />
                    <span>&amp;{k} {v.name}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* #6 Gradient Text Generator */}
          {activeTool === 'gradient-gen' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">06 · Hex Gradient Text Generator</h2>
              <input value={gradIn} onChange={(e) => setGradIn(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              <div className="flex flex-wrap items-center gap-4">
                <label className="flex items-center gap-2 text-xs text-slate-500">Start <input type="color" value={gradC1} onChange={(e) => setGradC1(e.target.value)} className="h-9 w-10 rounded" /></label>
                <label className="flex items-center gap-2 text-xs text-slate-500">End <input type="color" value={gradC2} onChange={(e) => setGradC2(e.target.value)} className="h-9 w-10 rounded" /></label>
                <button type="button" onClick={() => copy(generateGradientText(gradIn, gradC1, gradC2, true), 'gradient')} className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500">
                  <Copy className="h-3.5 w-3.5" /> Copy Output
                </button>
              </div>
              <pre className="overflow-x-auto rounded-lg bg-[#080C12] p-3 font-mono text-xs text-emerald-300">
                {generateGradientText(gradIn, gradC1, gradC2, true)}
              </pre>
            </div>
          )}

          {/* #7 Live Server Status Checker */}
          {activeTool === 'status-check' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">07 · Live Server Status Checker</h2>
              <div className="flex flex-col gap-2 sm:flex-row">
                <input type="text" value={statusAddr} onChange={(e) => setStatusAddr(e.target.value)} placeholder="play.example.com" className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <select value={statusEdition} onChange={(e) => setStatusEdition(e.target.value as 'java' | 'bedrock')} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="java">Java</option>
                  <option value="bedrock">Bedrock</option>
                </select>
                <button type="button" disabled={statusLoading} onClick={() => void handleStatusCheck()} className="rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50">
                  {statusLoading ? 'Querying…' : 'Check Status'}
                </button>
              </div>
              {statusErr && <p className="text-xs text-rose-500">{statusErr}</p>}
              {statusData && (
                <div className="space-y-1.5 rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]">
                  <p>Online: <strong className={statusData['online'] ? 'text-emerald-500' : 'text-rose-500'}>{String(Boolean(statusData['online']))}</strong></p>
                  {typeof statusData['version'] === 'string' && <p>Version: {statusData['version']}</p>}
                  {statusData['players'] && typeof statusData['players'] === 'object' ? (
                    <p>Players: {(statusData['players'] as { online?: number; max?: number }).online ?? 0} / {(statusData['players'] as { max?: number }).max ?? 0}</p>
                  ) : null}
                  {typeof statusData['hostname'] === 'string' && <p>Hostname: {statusData['hostname']}</p>}
                  {statusLatencyMs !== null && <p>Lookup RTT: {statusLatencyMs} ms</p>}
                </div>
              )}
            </div>
          )}

          {/* #8 Server Ping & Version Checker */}
          {activeTool === 'ping-checker' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">08 · Server Ping &amp; Version Checker</h2>
              <p className="text-xs text-slate-500">Inspects protocol version, software banner, MOTD lines, and round-trip lookup latency.</p>
              <div className="flex flex-col gap-2 sm:flex-row">
                <input type="text" value={statusAddr} onChange={(e) => setStatusAddr(e.target.value)} placeholder="mc.example.com:25565" className="flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <button type="button" disabled={statusLoading} onClick={() => void handleStatusCheck()} className="rounded-lg bg-sky-600 px-4 py-2 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50">
                  {statusLoading ? 'Pinging…' : 'Ping & Inspect'}
                </button>
              </div>
              {statusErr && <p className="text-xs text-rose-500">{statusErr}</p>}
              {statusData && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                    <p className="text-[11px] text-slate-500">Response RTT</p>
                    <p className="font-mono text-lg font-semibold text-sky-500">{statusLatencyMs ?? 0} ms</p>
                  </div>
                  <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                    <p className="text-[11px] text-slate-500">Protocol Version</p>
                    <p className="font-mono text-lg font-semibold">
                      {String((statusData['protocol'] as { version?: number } | undefined)?.version ?? 'N/A')}
                    </p>
                  </div>
                  <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                    <p className="text-[11px] text-slate-500">Detected Software</p>
                    <p className="truncate font-mono text-sm font-semibold">{String(statusData['software'] || statusData['version'] || 'Hidden')}</p>
                  </div>
                  {statusData['motd'] && Array.isArray((statusData['motd'] as { clean?: string[] }).clean) ? (
                    <div className="rounded-lg border border-slate-200 p-3 font-mono text-xs dark:border-slate-800 sm:col-span-3">
                      <p className="mb-1 text-[10px] uppercase text-slate-500">Clean MOTD</p>
                      {((statusData['motd'] as { clean: string[] }).clean).map((line, i) => (
                        <p key={i}>{line}</p>
                      ))}
                    </div>
                  ) : null}
                </div>
              )}
            </div>
          )}

          {/* #9 Java Compatibility */}
          {activeTool === 'java-compat' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">09 · Java Version Compatibility Checker</h2>
              <select value={javaMcVer} onChange={(e) => setJavaMcVer(e.target.value)} className="w-full max-w-xs rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                {['1.21.4', '1.21.1', '1.20.6', '1.20.4', '1.19.4', '1.18.2', '1.17.1', '1.16.5', '1.12.2', '1.8.8'].map((v) => (
                  <option key={v} value={v}>Minecraft {v}</option>
                ))}
              </select>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-[#0B1117]">
                <p className="font-mono text-2xl font-semibold text-emerald-600 dark:text-emerald-400">Java {javaInfo.javaMajor} LTS</p>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{javaInfo.notes}</p>
                <p className="mt-2 font-mono text-xs text-slate-500">Docker image: eclipse-temurin:{javaInfo.javaMajor}-jre</p>
              </div>
            </div>
          )}

          {/* #10 RAM Allocation Calculator */}
          {activeTool === 'ram-calc' && (
            <div className="space-y-4">
              <div className="flex items-center gap-2">
                <Wrench className="h-4 w-4 text-emerald-500" />
                <h2 className="text-base font-semibold">10 · RAM Allocation Calculator</h2>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div><label className="mb-1 block text-xs text-slate-500">Players</label><input type="number" min={1} max={500} value={ramPlayers} onChange={(e) => setRamPlayers(parseInt(e.target.value, 10) || 1)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Plugins / Mods</label><input type="number" min={0} max={400} value={ramAddons} onChange={(e) => setRamAddons(parseInt(e.target.value, 10) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">View Distance</label><input type="number" min={4} max={32} value={ramViewDist} onChange={(e) => setRamViewDist(parseInt(e.target.value, 10) || 8)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500">Edition</label>
                  <select value={ramEdition} onChange={(e) => setRamEdition(e.target.value as typeof ramEdition)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                    <option value="java-paper">Java Paper</option>
                    <option value="java-vanilla">Java Vanilla</option>
                    <option value="java-modded">Java Modded</option>
                    <option value="bedrock">Bedrock</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-3 gap-4 border-y border-slate-200 py-4 dark:border-slate-800">
                <div><p className="text-xs text-slate-500">Recommended Heap</p><p className="font-mono text-xl font-semibold text-emerald-500">{(ramResult.recommendedHeapMb / 1024).toFixed(1)} GB</p></div>
                <div><p className="text-xs text-slate-500">Container Limit</p><p className="font-mono text-xl font-semibold">{(ramResult.containerRamMb / 1024).toFixed(1)} GB</p></div>
                <div><p className="text-xs text-slate-500">Suggested Tier</p><p className="text-xl font-semibold">{ramResult.tier}</p></div>
              </div>
            </div>
          )}

          {/* #11 Startup Command Builder */}
          {activeTool === 'startup-builder' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">11 · Startup Command Builder</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div><label className="mb-1 block text-xs text-slate-500">Heap (MB)</label><input type="number" step={512} min={512} max={65536} value={startupHeapMb} onChange={(e) => setStartupHeapMb(parseInt(e.target.value, 10) || 4096)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500">Garbage Collector</label>
                  <select value={startupGc} onChange={(e) => setStartupGc(e.target.value as typeof startupGc)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                    <option value="g1gc-aikar">Aikar&apos;s G1GC</option>
                    <option value="zgc">Generational ZGC (Java 21+)</option>
                    <option value="shenandoah">Shenandoah GC</option>
                  </select>
                </div>
                <div><label className="mb-1 block text-xs text-slate-500">Server JAR</label><input value={startupJar} onChange={(e) => setStartupJar(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-500">
                <input type="checkbox" checked={startupNoGui} onChange={(e) => setStartupNoGui(e.target.checked)} />
                Include --nogui flag
              </label>
              <p className="text-xs text-slate-500"><strong>{startupResult.gcLabel}:</strong> {startupResult.notes}</p>
              <div className="flex justify-end">
                <button type="button" onClick={() => copy(startupResult.command, 'startup command')} className="inline-flex items-center gap-1 text-xs text-emerald-500 hover:underline">
                  <Copy className="h-3.5 w-3.5" /> Copy Startup Command
                </button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-[#080C12] p-3.5 font-mono text-xs text-emerald-300">{startupResult.command}</pre>
            </div>
          )}

          {/* #12 YAML Validator */}
          {activeTool === 'yaml-validator' && (
            <div className="space-y-3">
              <h2 className="text-base font-semibold">12 · YAML Configuration Validator</h2>
              <textarea rows={9} value={yamlText} onChange={(e) => setYamlText(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
              <div className={`flex items-center gap-2 text-xs ${yamlRes.valid ? 'text-emerald-500' : 'text-rose-500'}`}>
                {yamlRes.valid ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
                {yamlRes.valid ? 'Valid YAML structure' : `${yamlRes.errors.length} error(s) found`}
              </div>
              {yamlRes.errors.map((e, i) => <p key={i} className="font-mono text-xs text-rose-500">Line {e.line}: {e.message}</p>)}
              {yamlRes.warnings.map((w, i) => <p key={i} className="font-mono text-xs text-amber-500">Line {w.line}: {w.message}</p>)}
            </div>
          )}

          {/* #13 JSON Validator */}
          {activeTool === 'json-validator' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold">13 · JSON Validator &amp; Formatter</h2>
                {jsonRes.valid && (
                  <button type="button" onClick={() => setJsonText(jsonRes.formatted || jsonText)} className="text-xs text-emerald-500 hover:underline">Prettify JSON</button>
                )}
              </div>
              <textarea rows={9} value={jsonText} onChange={(e) => setJsonText(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
              <p className={`text-xs ${jsonRes.valid ? 'text-emerald-500' : 'text-rose-500'}`}>{jsonRes.valid ? 'Valid JSON syntax' : jsonRes.error}</p>
            </div>
          )}

          {/* #14 Plugin Compatibility Checker */}
          {activeTool === 'plugin-compat' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">14 · Plugin Compatibility Checker</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select value={pluginSoftware} onChange={(e) => setPluginSoftware(e.target.value as typeof pluginSoftware)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="paper">Paper</option>
                  <option value="purpur">Purpur</option>
                  <option value="spigot">Spigot</option>
                  <option value="folia">Folia</option>
                  <option value="velocity">Velocity Proxy</option>
                  <option value="fabric">Fabric</option>
                  <option value="forge">Forge</option>
                </select>
                <input value={pluginMcVer} onChange={(e) => setPluginMcVer(e.target.value)} placeholder="1.21.4" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              <div className="space-y-2 rounded-xl border border-slate-200 p-4 text-xs dark:border-slate-800">
                <p className="font-semibold">
                  API: <span className="text-emerald-500">{pluginCompat.apiLabel}</span> · Bukkit Plugins:{' '}
                  <strong>{pluginCompat.supportsBukkitPlugins ? 'Supported' : 'Not Supported'}</strong>
                </p>
                <p className="text-slate-600 dark:text-slate-400">{pluginCompat.recommendation}</p>
                <div className="flex flex-wrap gap-1.5 pt-2">
                  {pluginCompat.commonPlugins.map((p) => (
                    <span key={p} className="rounded border border-slate-300 px-2 py-0.5 font-mono text-[11px] dark:border-slate-700">{p}</span>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* #15 Mod Dependency Checker */}
          {activeTool === 'mod-deps' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">15 · Mod Dependency Checker</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <select value={modLoader} onChange={(e) => setModLoader(e.target.value as typeof modLoader)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="fabric">Fabric</option>
                  <option value="neoforge">NeoForge</option>
                  <option value="forge">Forge</option>
                  <option value="quilt">Quilt</option>
                </select>
                <input value={modMcVer} onChange={(e) => setModMcVer(e.target.value)} placeholder="1.21.4" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              <div className="space-y-2 rounded-xl border border-slate-200 p-4 text-xs dark:border-slate-800">
                <p>Required Core Library: <strong className="text-emerald-500">{modDeps.requiredLibrary}</strong></p>
                <p>Required Java: <strong className="font-mono">Java {modDeps.javaMajor}</strong> · Upload Folder: <strong className="font-mono">{modDeps.modFolder}</strong></p>
                <ul className="list-disc space-y-1 pl-5 text-slate-600 dark:text-slate-400">
                  {modDeps.tips.map((tip, i) => <li key={i}>{tip}</li>)}
                </ul>
              </div>
            </div>
          )}

          {/* #16 World Backup Utility Calculator */}
          {activeTool === 'world-backup-calc' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">16 · World Backup Utility Calculator</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                <div><label className="mb-1 block text-xs text-slate-500">Overworld GB</label><input type="number" step={0.5} min={0} value={wbOverworld} onChange={(e) => setWbOverworld(parseFloat(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Nether GB</label><input type="number" step={0.5} min={0} value={wbNether} onChange={(e) => setWbNether(parseFloat(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">End GB</label><input type="number" step={0.5} min={0} value={wbEnd} onChange={(e) => setWbEnd(parseFloat(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Plugins GB</label><input type="number" step={0.5} min={0} value={wbPlugins} onChange={(e) => setWbPlugins(parseFloat(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500">Format</label>
                  <select value={wbCompression} onChange={(e) => setWbCompression(e.target.value as typeof wbCompression)} className="w-full rounded-lg border border-slate-300 bg-white px-2 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                    <option value="tar.zst">TAR.ZST</option>
                    <option value="tar.gz">TAR.GZ</option>
                    <option value="zip">ZIP</option>
                    <option value="tar">TAR</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-4 border-t border-slate-200 pt-4 font-mono sm:grid-cols-4 dark:border-slate-800">
                <div><p className="font-sans text-xs text-slate-500">Raw Total</p><p className="text-lg font-semibold">{wbEst.rawTotalGb} GB</p></div>
                <div><p className="font-sans text-xs text-slate-500">Compressed</p><p className="text-lg font-semibold text-emerald-500">{wbEst.compressedGb} GB</p></div>
                <div><p className="font-sans text-xs text-slate-500">Ratio</p><p className="font-sans text-sm font-medium">{wbEst.ratioLabel}</p></div>
                <div><p className="font-sans text-xs text-slate-500">Est. Time</p><p className="text-lg font-semibold">{wbEst.estimatedTimeSec}s</p></div>
              </div>
            </div>
          )}

          {/* #17 Config Diff Viewer */}
          {activeTool === 'config-diff' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">17 · Configuration Diff Viewer</h2>
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <textarea rows={6} value={diffA} onChange={(e) => setDiffA(e.target.value)} className="rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
                <textarea rows={6} value={diffB} onChange={(e) => setDiffB(e.target.value)} className="rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              <div className="space-y-1 rounded-lg border border-slate-200 p-3 font-mono text-xs dark:border-slate-800">
                {diffs.length === 0 ? <p className="text-slate-500">Configurations are identical.</p> : diffs.map((d) => (
                  <div key={d.key} className="flex flex-wrap gap-2">
                    <strong>{d.key}:</strong>
                    <span className="text-rose-500 line-through">{d.before ?? '(none)'}</span>
                    <span>→</span>
                    <span className="text-emerald-500">{d.after ?? '(deleted)'}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* #18 Log Analyzer */}
          {activeTool === 'log-analyzer' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">18 · Log Analyzer</h2>
              <textarea rows={6} value={logInput} onChange={(e) => setLogInput(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
              <div className="flex flex-wrap gap-2 text-xs">
                {(['ALL', 'ERROR', 'WARN', 'INFO'] as const).map((lvl) => (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setLogFilter(lvl)}
                    className={`rounded-lg border px-2.5 py-1 font-mono ${logFilter === lvl ? 'border-emerald-500 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300' : 'border-slate-300 dark:border-slate-700'}`}
                  >
                    {lvl} ({lvl === 'ALL' ? logAnalysis.totalLines : lvl === 'ERROR' ? logAnalysis.errors : lvl === 'WARN' ? logAnalysis.warnings : logAnalysis.infos})
                  </button>
                ))}
              </div>
              <div className="max-h-60 space-y-1 overflow-y-auto rounded-lg border border-slate-800 bg-[#080C12] p-3 font-mono text-[11px]">
                {logAnalysis.entries
                  .filter((e) => logFilter === 'ALL' || e.level === logFilter)
                  .map((e) => (
                    <div key={e.lineNum} className={e.level === 'ERROR' ? 'text-rose-400' : e.level === 'WARN' ? 'text-amber-300' : 'text-slate-300'}>
                      <span className="mr-2 text-slate-600">{e.lineNum}</span>
                      {e.text}
                    </div>
                  ))}
              </div>
            </div>
          )}

          {/* #19 Crash Report Analyzer */}
          {activeTool === 'crash-analyzer' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">19 · Crash Report Analyzer</h2>
              <textarea rows={7} value={crashText} onChange={(e) => setCrashText(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white p-3 font-mono text-xs dark:border-slate-700 dark:bg-[#0B1117]" />
              <p className="text-xs tabular-nums text-slate-500">{crashRes.summary} ({crashRes.counts.errors} error lines · {crashRes.counts.warnings} warning lines)</p>
              <div className="space-y-2">
                {crashRes.findings.map((f, i) => (
                  <div key={i} className="rounded-lg border border-slate-200 p-3.5 text-xs dark:border-slate-800">
                    <p className="font-semibold">[{f.severity.toUpperCase()}] {f.title}</p>
                    <p className="mt-1 text-slate-600 dark:text-slate-400">{f.remedy}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* #20 Migration Assistant */}
          {activeTool === 'migration-assistant' && (
            <div className="space-y-3">
              <h2 className="text-base font-semibold">20 · Server Migration Assistant</h2>
              <p className="text-xs text-slate-500">Completed {migrationChecked.size} of {MIGRATION_STEPS.length} migration steps.</p>
              <div className="space-y-2">
                {MIGRATION_STEPS.map((step, idx) => (
                  <label key={idx} className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800">
                    <input type="checkbox" checked={migrationChecked.has(idx)} onChange={() => toggleIndex(migrationChecked, idx, setMigrationChecked)} className="mt-0.5 accent-emerald-500" />
                    <span className={migrationChecked.has(idx) ? 'line-through text-slate-400' : ''}>{step}</span>
                  </label>
                ))}
              </div>
              <button type="button" onClick={() => onNavigate('backups')} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500">
                Open Backup Center <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* #21 Import Wizard Guide */}
          {activeTool === 'import-guide' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">21 · Server Import Wizard Guide</h2>
              <p className="text-xs text-slate-500">
                TM HOSTING supports 14 archive formats (.zip, .tar, .tar.gz, .tgz, .gz, .gzip, .7z, .rar, .bz2, .tar.bz2, .xz, .tar.xz, .zst, .tar.zst) with chunked uploads up to 2 GB and magic-byte integrity validation.
              </p>
              <ol className="list-decimal space-y-2 pl-5 text-xs text-slate-600 dark:text-slate-300">
                <li>Package your worlds, plugins/mods, configs, and optional SQL dumps into one supported archive.</li>
                <li>Open <strong>Backups</strong> and select your destination server.</li>
                <li>Drag &amp; drop the archive — progress streams in chunks and verifies checksum + path traversal safety.</li>
                <li>Click <strong>Inspect</strong> to verify detected worlds, plugins, configs, and server.jar.</li>
                <li>Restore onto your stopped server with automatic pre-restore safety backup enabled.</li>
              </ol>
              <button type="button" onClick={() => onNavigate('backups')} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500">
                Go to Universal Backup Import <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* #22 Resource Usage Calculator */}
          {activeTool === 'resource-calc' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">22 · Resource Usage Calculator (CPU, Disk &amp; TPS)</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div><label className="mb-1 block text-xs text-slate-500">Players</label><input type="number" min={1} max={500} value={ramPlayers} onChange={(e) => setRamPlayers(parseInt(e.target.value, 10) || 1)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Plugins / Mods</label><input type="number" min={0} max={400} value={ramAddons} onChange={(e) => setRamAddons(parseInt(e.target.value, 10) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">View Distance</label><input type="number" min={4} max={32} value={ramViewDist} onChange={(e) => setRamViewDist(parseInt(e.target.value, 10) || 8)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500">Edition</label>
                  <select value={ramEdition} onChange={(e) => setRamEdition(e.target.value as typeof ramEdition)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                    <option value="java-paper">Java Paper</option>
                    <option value="java-vanilla">Java Vanilla</option>
                    <option value="java-modded">Java Modded</option>
                    <option value="bedrock">Bedrock</option>
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"><p className="text-[11px] text-slate-500">Recommended vCPU</p><p className="font-mono text-lg font-semibold text-emerald-500">{resourceResult.recommendedVcpu} cores</p></div>
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"><p className="text-[11px] text-slate-500">Recommended NVMe</p><p className="font-mono text-lg font-semibold">{resourceResult.recommendedDiskGb} GB</p></div>
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"><p className="text-[11px] text-slate-500">Active Chunks Est.</p><p className="font-mono text-lg font-semibold">{resourceResult.chunkLoadEstimate.toLocaleString()}</p></div>
                <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800"><p className="text-[11px] text-slate-500">Expected TPS</p><p className="text-xs font-semibold">{resourceResult.expectedTpsBand}</p></div>
              </div>
            </div>
          )}

          {/* #23 Subdomain Setup Assistant */}
          {activeTool === 'subdomain-assistant' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">23 · Subdomain Setup Assistant</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input value={dnsHost} onChange={(e) => setDnsHost(e.target.value)} placeholder="play" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={dnsDom} onChange={(e) => setDnsDom(e.target.value)} placeholder="example.com" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={dnsTarget} onChange={(e) => setDnsTarget(e.target.value)} placeholder="Public IPv4" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              {dnsRecords.filter((r) => r.type === 'A').map((r, i) => (
                <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 font-mono text-xs dark:border-slate-800">
                  <span><strong className="text-emerald-500">A</strong> {r.host} → {r.target} (DNS Only / Proxied: OFF)</span>
                  <button type="button" onClick={() => copy(`${r.type} ${r.host} ${r.target}`, 'A record')} className="inline-flex items-center gap-1 text-emerald-500 hover:underline"><Copy className="h-3.5 w-3.5" /> Copy</button>
                </div>
              ))}
              <button type="button" onClick={() => onNavigate('network')} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500">
                Automate in Network &amp; DNS <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* #24 DNS / SRV Setup Assistant */}
          {activeTool === 'dns-srv-assistant' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">24 · DNS / SRV Setup Assistant</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <input value={dnsHost} onChange={(e) => setDnsHost(e.target.value)} placeholder="play" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={dnsDom} onChange={(e) => setDnsDom(e.target.value)} placeholder="example.com" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={dnsTarget} onChange={(e) => setDnsTarget(e.target.value)} placeholder="Public IP" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input type="number" value={dnsPort} onChange={(e) => setDnsPort(parseInt(e.target.value, 10) || 25565)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              </div>
              <div className="space-y-2 font-mono text-xs">
                {dnsRecords.map((r, i) => (
                  <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-800">
                    <span>
                      <span className="mr-2 font-semibold text-emerald-500">{r.type}</span>
                      {r.host} → {r.target} {r.port ? `(prio ${r.priority}, weight ${r.weight}, port ${r.port})` : ''}
                    </span>
                    <button type="button" onClick={() => copy(r.port ? `${r.type} ${r.host} ${r.priority} ${r.weight} ${r.port} ${r.target}` : `${r.type} ${r.host} ${r.target}`, `${r.type} record`)} className="inline-flex items-center gap-1 text-emerald-500 hover:underline">
                      <Copy className="h-3.5 w-3.5" /> Copy
                    </button>
                  </div>
                ))}
              </div>
              <button type="button" onClick={() => onNavigate('network')} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-500">
                One-Click Connect in Network &amp; DNS <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {/* #25 Backup Retention Calculator */}
          {activeTool === 'retention-calc' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">25 · Backup Retention &amp; S3 Cost Calculator</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div><label className="mb-1 block text-xs text-slate-500">World Size (GB)</label><input type="number" min={0.5} step={0.5} value={retWorld} onChange={(e) => setRetWorld(parseFloat(e.target.value) || 1)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Backups / Day</label><input type="number" min={1} max={24} value={retDaily} onChange={(e) => setRetDaily(parseInt(e.target.value, 10) || 1)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">Retention Days</label><input type="number" min={1} max={365} value={retDays} onChange={(e) => setRetDays(parseInt(e.target.value, 10) || 1)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
                <div><label className="mb-1 block text-xs text-slate-500">$/GB-Month</label><input type="number" min={0} step={0.005} value={retCostPerGb} onChange={(e) => setRetCostPerGb(parseFloat(e.target.value) || 0)} className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" /></div>
              </div>
              <div className="grid grid-cols-2 gap-4 border-t border-slate-200 pt-3 font-mono sm:grid-cols-4 dark:border-slate-800">
                <div><p className="font-sans text-xs text-slate-500">Single Snapshot</p><p className="text-lg font-semibold">{retRes.compressedSingleGb} GB</p></div>
                <div><p className="font-sans text-xs text-slate-500">Total Snapshots</p><p className="text-lg font-semibold">{retRes.totalSnapshots}</p></div>
                <div><p className="font-sans text-xs text-slate-500">Required Storage</p><p className="text-lg font-semibold text-emerald-500">{retRes.totalStorageGb} GB</p></div>
                <div><p className="font-sans text-xs text-slate-500">Est. S3 Cost/Mo</p><p className="text-lg font-semibold">${(retRes.totalStorageGb * retCostPerGb).toFixed(2)}</p></div>
              </div>
            </div>
          )}

          {/* #26 Maintenance Mode Message Builder */}
          {activeTool === 'maintenance-builder' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">26 · Maintenance Mode Message Builder</h2>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <input value={maintReason} onChange={(e) => setMaintReason(e.target.value)} placeholder="Reason" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={maintEta} onChange={(e) => setMaintEta(e.target.value)} placeholder="ETA (e.g. 15 minutes)" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <select value={maintMotdColor} onChange={(e) => setMaintMotdColor(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="c">Red (&amp;c)</option>
                  <option value="e">Yellow (&amp;e)</option>
                  <option value="6">Gold (&amp;6)</option>
                  <option value="b">Aqua (&amp;b)</option>
                </select>
              </div>
              <div className="space-y-2">
                <div className="flex justify-between text-xs"><span className="text-slate-500">MOTD Banner</span><button type="button" onClick={() => copy(maintMotd, 'maintenance MOTD')} className="text-emerald-500 hover:underline">Copy</button></div>
                <pre className="rounded-lg bg-[#080C12] p-3 font-mono text-xs text-amber-300">{maintMotd}</pre>
                <div className="flex justify-between text-xs"><span className="text-slate-500">Kick All Command</span><button type="button" onClick={() => copy(maintKickCmd, 'kick command')} className="text-emerald-500 hover:underline">Copy</button></div>
                <pre className="rounded-lg bg-[#080C12] p-3 font-mono text-xs text-emerald-300">{maintKickCmd}</pre>
              </div>
            </div>
          )}

          {/* #27 Server Announcement Builder (properly escaped JSON!) */}
          {activeTool === 'announcement-builder' && (
            <div className="space-y-4">
              <h2 className="text-base font-semibold">27 · Server Announcement Builder (/tellraw &amp; /title)</h2>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <select value={annKind} onChange={(e) => setAnnKind(e.target.value as typeof annKind)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="tellraw">Chat (/tellraw)</option>
                  <option value="title">Title (/title)</option>
                  <option value="subtitle">Subtitle</option>
                  <option value="actionbar">Action Bar</option>
                </select>
                <input value={annTarget} onChange={(e) => setAnnTarget(e.target.value)} placeholder="@a" className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <input value={annPrefix} onChange={(e) => setAnnPrefix(e.target.value)} placeholder="Prefix" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
                <select value={annColor} onChange={(e) => setAnnColor(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]">
                  <option value="green">green</option>
                  <option value="gold">gold</option>
                  <option value="aqua">aqua</option>
                  <option value="red">red</option>
                  <option value="yellow">yellow</option>
                  <option value="light_purple">light_purple</option>
                </select>
              </div>
              <input value={annText} onChange={(e) => setAnnText(e.target.value)} placeholder='Supports "quotes" and special characters safely' className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              <label className="inline-flex items-center gap-2 text-xs text-slate-500">
                <input type="checkbox" checked={annBold} onChange={(e) => setAnnBold(e.target.checked)} /> Bold text
              </label>
              <div className="flex justify-end">
                <button type="button" onClick={() => copy(generatedAnnouncement, 'announcement command')} className="inline-flex items-center gap-1 text-xs text-emerald-500 hover:underline"><Copy className="h-3.5 w-3.5" /> Copy JSON Command</button>
              </div>
              <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg border border-slate-800 bg-[#080C12] p-3 font-mono text-xs text-emerald-300">{generatedAnnouncement}</pre>
            </div>
          )}

          {/* #28 Discord Webhook Tester */}
          {activeTool === 'discord-tester' && (
            <div className="space-y-3">
              <h2 className="text-base font-semibold">28 · Discord Webhook Tester</h2>
              <p className="text-xs text-slate-500">Restricted to official Discord webhook URLs and routed server-side (SSRF protected).</p>
              <input value={whUrl} onChange={(e) => setWhUrl(e.target.value)} placeholder="https://discord.com/api/webhooks/..." className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              <input value={whTitle} onChange={(e) => setWhTitle(e.target.value)} placeholder="Embed Title" className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              <textarea rows={3} value={whMsg} onChange={(e) => setWhMsg(e.target.value)} className="w-full rounded-lg border border-slate-300 bg-white p-3 text-sm dark:border-slate-700 dark:bg-[#0B1117]" />
              <button type="button" disabled={whSending} onClick={() => void handleDiscordTest()} className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50">
                <Send className="h-3.5 w-3.5" /> {whSending ? 'Sending…' : 'Send Test Embed'}
              </button>
              {whResult && (
                <div className={`rounded-lg border p-3 text-xs ${whResult.ok ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-500' : 'border-rose-500/30 bg-rose-500/10 text-rose-400'}`}>
                  HTTP {whResult.status || 'ERR'}: {whResult.message}
                </div>
              )}
            </div>
          )}

          {/* #29 Server Configuration Templates */}
          {activeTool === 'config-templates' && (
            <div className="space-y-3">
              <h2 className="text-base font-semibold">29 · Server Configuration Templates</h2>
              {CONFIG_PRESETS.map((tpl) => (
                <div key={tpl.id} className="space-y-2 rounded-lg border border-slate-200 p-4 dark:border-slate-800">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-sm font-medium">{tpl.name}</p>
                      <p className="text-xs text-slate-500">{tpl.meta}</p>
                    </div>
                    <button type="button" onClick={() => copy(tpl.snippet, tpl.name)} className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-600 dark:text-emerald-300">
                      <Copy className="h-3 w-3" /> Copy Preset
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg bg-[#080C12] p-3 font-mono text-[11px] text-slate-200">{tpl.snippet}</pre>
                </div>
              ))}
            </div>
          )}

          {/* #30 One-Click Setup Checklists */}
          {activeTool === 'setup-checklist' && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold">30 · Production Hardening &amp; Launch Checklist</h2>
                <button type="button" onClick={() => setHardeningChecked(new Set())} className="text-xs text-slate-500 hover:underline">Reset</button>
              </div>
              <p className="text-xs text-slate-500">Completed {hardeningChecked.size} of {HARDENING_STEPS.length} launch checks.</p>
              <div className="space-y-2">
                {HARDENING_STEPS.map((item, idx) => (
                  <label key={idx} className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800">
                    <input type="checkbox" checked={hardeningChecked.has(idx)} onChange={() => toggleIndex(hardeningChecked, idx, setHardeningChecked)} className="mt-0.5 accent-emerald-500" />
                    <span className={hardeningChecked.has(idx) ? 'line-through text-slate-400' : ''}>{item}</span>
                  </label>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
