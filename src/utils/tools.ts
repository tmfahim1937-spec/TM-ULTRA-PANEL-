// Pure helper logic for TM HOSTING Advanced Tools (decoupled for node:test)

export interface StartupCommandResult {
  command: string;
  flags: string;
  gcLabel: string;
  notes: string;
}

export function buildCustomStartupCommand(params: {
  heapMb: number;
  gc: 'g1gc-aikar' | 'zgc' | 'shenandoah';
  jarFile: string;
  nogui: boolean;
}): StartupCommandResult {
  const safeHeap = Math.max(512, Math.min(262144, Math.round(params.heapMb)));
  const safeJar = params.jarFile.trim().replace(/[^a-zA-Z0-9._-]/g, '') || 'server.jar';
  const suffix = `-jar ${safeJar}${params.nogui ? ' --nogui' : ''}`;

  if (params.gc === 'zgc') {
    const flags = `-Xms${safeHeap}M -Xmx${safeHeap}M -XX:+UseZGC -XX:+ZGenerational -XX:+AlwaysPreTouch -XX:+DisableExplicitGC -XX:+UnlockExperimentalVMOptions`;
    return {
      command: `java ${flags} ${suffix}`,
      flags,
      gcLabel: 'Generational ZGC (Java 21+)',
      notes: 'Sub-millisecond GC pauses ideal for large heaps (8 GB+). Requires Java 21 LTS or newer.',
    };
  }
  if (params.gc === 'shenandoah') {
    const flags = `-Xms${safeHeap}M -Xmx${safeHeap}M -XX:+UseShenandoahGC -XX:+AlwaysPreTouch -XX:+DisableExplicitGC -XX:ShenandoahGCHeuristics=adaptive`;
    return {
      command: `java ${flags} ${suffix}`,
      flags,
      gcLabel: 'Shenandoah GC',
      notes: 'Low-latency concurrent collector suitable for modpacks and latency-sensitive Paper/Purpur SMPs.',
    };
  }
  const region = safeHeap >= 12288 ? '16M' : '8M';
  const newSize = safeHeap >= 12288 ? '40' : '30';
  const maxNew = safeHeap >= 12288 ? '50' : '40';
  const flags = `-Xms${safeHeap}M -Xmx${safeHeap}M -XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200 -XX:+UnlockExperimentalVMOptions -XX:+DisableExplicitGC -XX:+AlwaysPreTouch -XX:G1NewSizePercent=${newSize} -XX:G1MaxNewSizePercent=${maxNew} -XX:G1HeapRegionSize=${region} -XX:G1ReservePercent=20 -XX:G1HeapWastePercent=5 -XX:G1MixedGCCountTarget=4 -XX:InitiatingHeapOccupancyPercent=15 -XX:G1MixedGCLiveThresholdPercent=90 -XX:G1RSetUpdatingPauseTimePercent=5 -XX:SurvivorRatio=32 -XX:+PerfDisableSharedMem -XX:MaxTenuringThreshold=1 -Dusing.aikars.flags=https://mcflags.emc.gs -Daikars.new.flags=true`;
  return {
    command: `java ${flags} ${suffix}`,
    flags,
    gcLabel: "Aikar's G1GC",
    notes: 'Battle-tested Minecraft garbage collection tuning recommended for Paper, Purpur, Spigot, and Fabric.',
  };
}

export function buildTellrawCommand(params: {
  target: string;
  prefix: string;
  text: string;
  color: string;
  bold?: boolean;
}): string {
  const safeTarget = params.target.trim().replace(/[\r\n]/g, '') || '@a';
  const components: Array<Record<string, unknown>> = [];
  if (params.prefix.trim()) {
    components.push({
      text: `${params.prefix.trim()} `,
      color: 'gold',
      bold: true,
    });
  }
  components.push({
    text: params.text,
    color: params.color || 'green',
    ...(params.bold ? { bold: true } : {}),
  });
  return `/tellraw ${safeTarget} ${JSON.stringify(components)}`;
}

export function buildTitleCommand(params: {
  target: string;
  text: string;
  color: string;
  slot: 'title' | 'subtitle' | 'actionbar';
}): string {
  const safeTarget = params.target.trim().replace(/[\r\n]/g, '') || '@a';
  const payload = { text: params.text, color: params.color || 'gold' };
  return `/title ${safeTarget} ${params.slot} ${JSON.stringify(payload)}`;
}

export function buildSafeServerCommand(params: {
  action: 'say' | 'kick' | 'whitelist' | 'gamerule' | 'tp' | 'give';
  target: string;
  arg1: string;
  arg2?: string;
}): string {
  const target = params.target.trim().replace(/[\r\n]/g, '') || '@a';
  const a1 = params.arg1.trim().replace(/[\r\n]/g, '');
  const a2 = (params.arg2 || '').trim().replace(/[\r\n]/g, '');
  switch (params.action) {
    case 'kick':
      return `/kick ${target}${a1 ? ` ${a1}` : ''}`;
    case 'whitelist':
      return `/whitelist ${a1 || 'add'} ${target}`;
    case 'gamerule':
      return `/gamerule ${a1 || 'keepInventory'} ${a2 || 'true'}`;
    case 'tp':
      return `/tp ${target} ${a1 || '0 64 0'}`;
    case 'give':
      return `/give ${target} ${a1 || 'minecraft:diamond'} ${a2 || '1'}`;
    case 'say':
    default:
      return `/say ${a1 || 'Server notice'}`;
  }
}

export function calculateResourceCapacity(params: {
  players: number;
  pluginsOrMods: number;
  viewDistance: number;
  edition: 'java-vanilla' | 'java-paper' | 'java-modded' | 'bedrock';
}): {
  recommendedVcpu: number;
  recommendedDiskGb: number;
  expectedTpsBand: string;
  chunkLoadEstimate: number;
} {
  const p = Math.max(1, params.players);
  const a = Math.max(0, params.pluginsOrMods);
  const vd = Math.max(4, Math.min(32, params.viewDistance));
  const edMult = params.edition === 'java-modded' ? 1.6 : params.edition === 'bedrock' ? 0.65 : params.edition === 'java-vanilla' ? 1.2 : 1.0;

  const baseCpu = 1 + (p / 30) * edMult + (a / 60) * 0.4 + Math.max(0, vd - 10) * 0.08;
  const recommendedVcpu = Math.min(16, Math.max(1, Math.ceil(baseCpu * 2) / 2));

  const chunkRadius = vd * 2 + 1;
  const chunkLoadEstimate = Math.round(chunkRadius * chunkRadius * Math.min(p, 12) * 0.65);

  const recommendedDiskGb = Math.max(15, Math.round((12 + p * 0.6 + a * 0.15) * edMult));

  let expectedTpsBand = '19.5–20.0 TPS (Healthy)';
  if (vd > 16 && p > 40) expectedTpsBand = '15.0–18.0 TPS (Lower view-distance to 10–12)';
  else if (params.edition === 'java-vanilla' && p > 35) expectedTpsBand = '16.0–18.5 TPS (Switch to Paper/Purpur)';
  else if (params.edition === 'java-modded' && p > 25) expectedTpsBand = '17.0–19.2 TPS (Pre-generate chunks with Chunky)';

  return { recommendedVcpu, recommendedDiskGb, expectedTpsBand, chunkLoadEstimate };
}

export function estimateWorldBackupSize(params: {
  overworldGb: number;
  netherGb: number;
  endGb: number;
  pluginsGb: number;
  compression: 'zip' | 'tar.gz' | 'tar.zst' | 'tar';
}): { rawTotalGb: number; compressedGb: number; ratioLabel: string; estimatedTimeSec: number } {
  const rawTotalGb = Math.max(0, params.overworldGb + params.netherGb + params.endGb + params.pluginsGb);
  const ratioMap: Record<string, { factor: number; label: string; mbPerSec: number }> = {
    zip: { factor: 0.72, label: '~28% smaller', mbPerSec: 85 },
    'tar.gz': { factor: 0.66, label: '~34% smaller', mbPerSec: 75 },
    'tar.zst': { factor: 0.58, label: '~42% smaller', mbPerSec: 190 },
    tar: { factor: 1.0, label: 'Uncompressed (fastest)', mbPerSec: 320 },
  };
  const spec = ratioMap[params.compression] || ratioMap['zip'];
  const compressedGb = Number((rawTotalGb * spec.factor).toFixed(2));
  const estimatedTimeSec = Math.max(1, Math.round((rawTotalGb * 1024) / spec.mbPerSec));
  return { rawTotalGb: Number(rawTotalGb.toFixed(2)), compressedGb, ratioLabel: spec.label, estimatedTimeSec };
}

export function analyzeLogSeverity(logText: string): {
  totalLines: number;
  errors: number;
  warnings: number;
  infos: number;
  entries: Array<{ lineNum: number; level: 'ERROR' | 'WARN' | 'INFO'; text: string }>;
} {
  const lines = String(logText || '').split(/\r?\n/).filter((l) => l.trim().length > 0);
  let errors = 0;
  let warnings = 0;
  let infos = 0;
  const entries: Array<{ lineNum: number; level: 'ERROR' | 'WARN' | 'INFO'; text: string }> = [];

  lines.forEach((line, idx) => {
    const upper = line.toUpperCase();
    let level: 'ERROR' | 'WARN' | 'INFO' = 'INFO';
    if (upper.includes('ERROR') || upper.includes('FATAL') || upper.includes('EXCEPTION') || upper.includes('CRASHED') || upper.includes('SEVERE')) {
      level = 'ERROR';
      errors += 1;
    } else if (upper.includes('WARN') || upper.includes("CAN'T KEEP UP") || upper.includes('OVERLOADED') || upper.includes('DEPRECATED')) {
      level = 'WARN';
      warnings += 1;
    } else {
      infos += 1;
    }
    entries.push({ lineNum: idx + 1, level, text: line });
  });

  return { totalLines: lines.length, errors, warnings, infos, entries };
}

export function checkPluginCompatibility(params: {
  software: 'paper' | 'purpur' | 'spigot' | 'folia' | 'fabric' | 'forge' | 'velocity';
  mcVersion: string;
}): { supportsBukkitPlugins: boolean; apiLabel: string; recommendation: string; commonPlugins: string[] } {
  const ver = params.mcVersion.trim();
  switch (params.software) {
    case 'paper':
    case 'purpur':
      return {
        supportsBukkitPlugins: true,
        apiLabel: 'Paper / Spigot / Bukkit API',
        recommendation: `Full compatibility for Paper, Spigot, and Bukkit plugins targeting ${ver}. Prefer Paper-native builds for async chunk support.`,
        commonPlugins: ['LuckPerms', 'CoreProtect', 'EssentialsX', 'WorldEdit', 'Spark', 'Chunky', 'GeyserMC'],
      };
    case 'spigot':
      return {
        supportsBukkitPlugins: true,
        apiLabel: 'Spigot / Bukkit API',
        recommendation: `Supports Spigot/Bukkit plugins for ${ver}. Paper-exclusive plugins (Adventure/async API) will not load — consider Paper or Purpur.`,
        commonPlugins: ['LuckPerms', 'EssentialsX', 'WorldGuard', 'Vault', 'PlaceholderAPI'],
      };
    case 'folia':
      return {
        supportsBukkitPlugins: true,
        apiLabel: 'Folia Regionized Threading API',
        recommendation: `Only plugins declaring folia-supported: true in plugin.yml can load on Folia ${ver}. Legacy single-threaded plugins will fail.`,
        commonPlugins: ['LuckPerms', 'Folia-compatible CoreProtect builds', 'Chunky', 'Spark'],
      };
    case 'velocity':
      return {
        supportsBukkitPlugins: false,
        apiLabel: 'Velocity Proxy API',
        recommendation: 'Proxy only — Bukkit/Spigot/Paper plugins will NOT load on Velocity. Use Velocity-specific plugins only.',
        commonPlugins: ['LuckPerms-Velocity', 'ViaVersion (Velocity)', 'LibertyBans', 'MiniMOTD', 'LimboAuth'],
      };
    case 'fabric':
    case 'forge':
    default:
      return {
        supportsBukkitPlugins: false,
        apiLabel: `${params.software.toUpperCase()} Mod Loader (Not Bukkit)`,
        recommendation: `Standard Spigot/Paper plugins (.jar in /plugins) do NOT load on ${params.software}. Use native mods in /mods instead.`,
        commonPlugins: params.software === 'fabric'
          ? ['Fabric API', 'Lithium', 'FerriteCore', 'Spark (Fabric)', 'LuckPerms (Fabric)']
          : ['Spark (Forge)', 'FerriteCore', 'ModernFix', 'Chunky (Forge)'],
      };
  }
}

export function checkModDependencies(params: {
  loader: 'fabric' | 'forge' | 'neoforge' | 'quilt';
  mcVersion: string;
}): { requiredLibrary: string; javaMajor: number; modFolder: string; tips: string[] } {
  const ver = params.mcVersion.trim();
  const isModern = ver.startsWith('1.21') || ver === '1.20.6' || ver === '1.20.5';
  const isMid = ver.startsWith('1.18') || ver.startsWith('1.19') || ver.startsWith('1.20');
  const javaMajor = isModern ? 21 : isMid ? 17 : ver.startsWith('1.17') ? 16 : 8;

  if (params.loader === 'fabric') {
    return {
      requiredLibrary: 'Fabric API (matching exact Minecraft version)',
      javaMajor,
      modFolder: '/mods',
      tips: [
        `Install Fabric API specifically built for Minecraft ${ver}.`,
        'Remove client-only mods (Sodium, Iris, Reese’s Options, Mod Menu) from the server /mods folder.',
        'Add Lithium + FerriteCore + Krypton for server TPS and RAM optimization.',
      ],
    };
  }
  if (params.loader === 'quilt') {
    return {
      requiredLibrary: 'Quilt Standard Libraries (QSL) / QFAPI',
      javaMajor,
      modFolder: '/mods',
      tips: [
        `Install QSL matching Minecraft ${ver}. Most Fabric mods also work via QFAPI.`,
        'Never drop client-only rendering mods into a headless VPS server.',
      ],
    };
  }
  if (params.loader === 'neoforge') {
    return {
      requiredLibrary: 'NeoForge Runtime (1.20.2+)',
      javaMajor: ver.startsWith('1.21') || ver === '1.20.6' ? 21 : 17,
      modFolder: '/mods',
      tips: [
        'Use NeoForge-tagged mods only — legacy Forge 1.20.1 JARs may crash on NeoForge 1.21+.',
        'Allocate 20% container RAM headroom above -Xmx to prevent Linux OOM kills.',
      ],
    };
  }
  return {
    requiredLibrary: 'Minecraft Forge Loader (matching build range)',
    javaMajor,
    modFolder: '/mods',
    tips: [
      `Confirm every mod lists Forge ${ver} compatibility and matching library mods (Architectury, Curios, GeckoLib, Cloth Config).`,
      'Exclude client-only shaders/HUD mods from server /mods.',
    ],
  };
}
