// Pure Minecraft, Infrastructure, Config & Security utilities (decoupled from UI for unit testing)

export interface MotdSpan {
  text: string;
  color: string;
  bold: boolean;
  italic: boolean;
  underline: boolean;
  strikethrough: boolean;
  obfuscated: boolean;
}

export const MC_LEGACY_COLORS: Record<string, { name: string; hex: string }> = {
  '0': { name: 'Black', hex: '#000000' },
  '1': { name: 'Dark Blue', hex: '#0000AA' },
  '2': { name: 'Dark Green', hex: '#00AA00' },
  '3': { name: 'Dark Aqua', hex: '#00AAAA' },
  '4': { name: 'Dark Red', hex: '#AA0000' },
  '5': { name: 'Dark Purple', hex: '#AA00AA' },
  '6': { name: 'Gold', hex: '#FFAA00' },
  '7': { name: 'Gray', hex: '#AAAAAA' },
  '8': { name: 'Dark Gray', hex: '#555555' },
  '9': { name: 'Blue', hex: '#5555FF' },
  a: { name: 'Green', hex: '#55FF55' },
  b: { name: 'Aqua', hex: '#55FFFF' },
  c: { name: 'Red', hex: '#FF5555' },
  d: { name: 'Light Purple', hex: '#FF55FF' },
  e: { name: 'Yellow', hex: '#FFFF55' },
  f: { name: 'White', hex: '#FFFFFF' },
};

export const MC_FORMAT_CODES: Record<string, string> = {
  l: 'Bold',
  o: 'Italic',
  n: 'Underline',
  m: 'Strikethrough',
  k: 'Obfuscated',
  r: 'Reset',
};

/** Parses a Minecraft MOTD line supporting &, §, and &#RRGGBB hex codes */
export function parseMotdLine(input: string): MotdSpan[] {
  const spans: MotdSpan[] = [];
  let color = '#AAAAAA';
  let bold = false;
  let italic = false;
  let underline = false;
  let strikethrough = false;
  let obfuscated = false;
  let buffer = '';

  const flush = () => {
    if (buffer.length > 0) {
      spans.push({ text: buffer, color, bold, italic, underline, strikethrough, obfuscated });
      buffer = '';
    }
  };

  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if ((ch === '&' || ch === '§') && i + 1 < input.length) {
      // Hex color format: &#RRGGBB
      if (input[i + 1] === '#' && i + 7 < input.length) {
        const hex = input.slice(i + 2, i + 8);
        if (/^[0-9a-fA-F]{6}$/.test(hex)) {
          flush();
          color = `#${hex.toUpperCase()}`;
          bold = false;
          italic = false;
          underline = false;
          strikethrough = false;
          obfuscated = false;
          i += 8;
          continue;
        }
      }
      // §x§R§R§G§G§B§B Mojang hex sequence
      const next = input[i + 1].toLowerCase();
      if (MC_LEGACY_COLORS[next]) {
        flush();
        color = MC_LEGACY_COLORS[next].hex;
        bold = false;
        italic = false;
        underline = false;
        strikethrough = false;
        obfuscated = false;
        i += 2;
        continue;
      }
      if (next === 'l') {
        flush();
        bold = true;
        i += 2;
        continue;
      }
      if (next === 'o') {
        flush();
        italic = true;
        i += 2;
        continue;
      }
      if (next === 'n') {
        flush();
        underline = true;
        i += 2;
        continue;
      }
      if (next === 'm') {
        flush();
        strikethrough = true;
        i += 2;
        continue;
      }
      if (next === 'k') {
        flush();
        obfuscated = true;
        i += 2;
        continue;
      }
      if (next === 'r') {
        flush();
        color = '#AAAAAA';
        bold = false;
        italic = false;
        underline = false;
        strikethrough = false;
        obfuscated = false;
        i += 2;
        continue;
      }
    }
    buffer += ch;
    i += 1;
  }
  flush();
  return spans;
}

/** Strips formatting codes to count visible Minecraft characters */
export function stripMotdCodes(input: string): string {
  return input
    .replace(/[&§]#[0-9a-fA-F]{6}/g, '')
    .replace(/[&§][0-9a-fk-orA-FK-OR]/g, '');
}

/** Generates hex gradient MOTD text between two #RRGGBB colors */
export function generateGradientText(
  text: string,
  startHex: string,
  endHex: string,
  bold = false
): string {
  const s = startHex.replace('#', '');
  const e = endHex.replace('#', '');
  if (!/^[0-9a-fA-F]{6}$/.test(s) || !/^[0-9a-fA-F]{6}$/.test(e) || text.length === 0) {
    return text;
  }
  const sr = parseInt(s.slice(0, 2), 16);
  const sg = parseInt(s.slice(2, 4), 16);
  const sb = parseInt(s.slice(4, 6), 16);
  const er = parseInt(e.slice(0, 2), 16);
  const eg = parseInt(e.slice(2, 4), 16);
  const eb = parseInt(e.slice(4, 6), 16);

  const chars = [...text];
  return chars
    .map((c, idx) => {
      if (c === ' ') return ' ';
      const t = chars.length <= 1 ? 0 : idx / (chars.length - 1);
      const r = Math.round(sr + (er - sr) * t)
        .toString(16)
        .padStart(2, '0');
      const g = Math.round(sg + (eg - sg) * t)
        .toString(16)
        .padStart(2, '0');
      const b = Math.round(sb + (eb - sb) * t)
        .toString(16)
        .padStart(2, '0');
      return `&#${r}${g}${b}${bold ? '&l' : ''}${c}`.toUpperCase().replace('&L', '&l');
    })
    .join('');
}

/** Checks MOTD compatibility against a Minecraft server version */
export function validateMotdCompatibility(
  line1: string,
  line2: string,
  version: string
): { warnings: string[]; visibleLength1: number; visibleLength2: number } {
  const warnings: string[] = [];
  const hasHex = /[&§]#[0-9a-fA-F]{6}/.test(line1 + line2);
  const minor = parseFloat(version.split('.').slice(0, 2).join('.')) || 1.21;
  if (hasHex && minor < 1.16) {
    warnings.push(
      `Hex RGB colors require Minecraft 1.16+ (target version ${version} only supports legacy &0–&f codes).`
    );
  }
  const len1 = stripMotdCodes(line1).length;
  const len2 = stripMotdCodes(line2).length;
  if (len1 > 59) warnings.push(`Line 1 has ${len1} visible characters (recommended max 59 to prevent truncation).`);
  if (len2 > 59) warnings.push(`Line 2 has ${len2} visible characters (recommended max 59 to prevent truncation).`);
  return { warnings, visibleLength1: len1, visibleLength2: len2 };
}

/** Converts & formatting to escaped \\u00A7 for server.properties */
export function motdToServerProperties(line1: string, line2: string): string {
  const convert = (s: string) => s.replace(/&([0-9a-fk-orA-FK-OR])/g, '\\u00A7$1');
  return line2.trim() ? `${convert(line1)}\\n${convert(line2)}` : convert(line1);
}

/** Parses server.properties file text into key-value record */
export function parseServerProperties(content: string): Record<string, string> {
  const result: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx === -1) continue;
    const key = line.slice(0, eqIdx).trim();
    const val = line.slice(eqIdx + 1);
    result[key] = val;
  }
  return result;
}

/** Serializes key-value record to clean server.properties text */
export function serializeServerProperties(props: Record<string, string>): string {
  const header = '# Minecraft server properties\n# Managed by TM HOSTING Studio\n';
  const keys = Object.keys(props).sort();
  return header + keys.map((k) => `${k}=${props[k] ?? ''}`).join('\n') + '\n';
}

/** Computes line-by-line config diff between two server.properties objects */
export interface ConfigDiffEntry {
  key: string;
  before: string | null;
  after: string | null;
  type: 'added' | 'removed' | 'changed';
}

export function diffProperties(
  before: Record<string, string>,
  after: Record<string, string>
): ConfigDiffEntry[] {
  const allKeys = Array.from(new Set([...Object.keys(before), ...Object.keys(after)])).sort();
  const diffs: ConfigDiffEntry[] = [];
  for (const key of allKeys) {
    const hasB = Object.prototype.hasOwnProperty.call(before, key);
    const hasA = Object.prototype.hasOwnProperty.call(after, key);
    if (!hasB && hasA) {
      diffs.push({ key, before: null, after: after[key], type: 'added' });
    } else if (hasB && !hasA) {
      diffs.push({ key, before: before[key], after: null, type: 'removed' });
    } else if (before[key] !== after[key]) {
      diffs.push({ key, before: before[key], after: after[key], type: 'changed' });
    }
  }
  return diffs;
}

/** Returns required Java runtime version for a given Minecraft version */
export function getRequiredJavaVersion(mcVersion: string): {
  javaMajor: number;
  minJava: number;
  notes: string;
} {
  const parts = mcVersion.split('.').map((p) => parseInt(p, 10));
  const major = parts[0] ?? 1;
  const minor = parts[1] ?? 21;
  const patch = parts[2] ?? 0;
  if (major >= 26) {
    return {
      javaMajor: 25,
      minJava: 21,
      notes: `Minecraft ${mcVersion} supports latest Java 25 LTS (verify egg Docker image supports your target server JAR).`,
    };
  }
  if (minor > 20 || (minor === 20 && patch >= 5)) {
    return { javaMajor: 21, minJava: 21, notes: 'Minecraft 1.20.5+ requires Java 21 LTS.' };
  }
  if (minor >= 18) {
    return { javaMajor: 17, minJava: 17, notes: 'Minecraft 1.18–1.20.4 requires Java 17 LTS.' };
  }
  if (minor === 17) {
    return { javaMajor: 16, minJava: 16, notes: 'Minecraft 1.17 requires Java 16 (Java 17 recommended).' };
  }
  return { javaMajor: 8, minJava: 8, notes: 'Minecraft 1.16.5 and older require Java 8 (Java 11 optional).' };
}

/** Calculates optimal Minecraft heap & container RAM allocation */
export function calculateRamAllocation(params: {
  players: number;
  pluginsOrMods: number;
  edition: 'java-vanilla' | 'java-paper' | 'java-modded' | 'bedrock';
  viewDistance: number;
}): {
  recommendedHeapMb: number;
  containerRamMb: number;
  overheadMb: number;
  flags: string;
  tier: string;
} {
  if (params.edition === 'bedrock') {
    const base = 1024 + params.players * 45 + Math.max(0, params.viewDistance - 8) * 120;
    const containerRamMb = Math.ceil(base / 512) * 512;
    return {
      recommendedHeapMb: containerRamMb,
      containerRamMb,
      overheadMb: 0,
      flags: 'Bedrock Dedicated Server (native binary — no JVM flags required)',
      tier: containerRamMb <= 2048 ? 'Starter' : containerRamMb <= 4096 ? 'Standard' : 'Performance',
    };
  }
  const baseMb =
    params.edition === 'java-modded' ? 3584 : params.edition === 'java-paper' ? 1792 : 2048;
  const perPlayer = params.edition === 'java-modded' ? 140 : 85;
  const perAddon = params.edition === 'java-modded' ? 28 : 45;
  const viewBonus = Math.max(0, params.viewDistance - 8) * 220;
  const rawHeap = baseMb + params.players * perPlayer + params.pluginsOrMods * perAddon + viewBonus;
  const recommendedHeapMb = Math.max(1024, Math.ceil(rawHeap / 512) * 512);
  // Leave ~15–20% container overhead so Docker OOM killer doesn't terminate JVM
  const overheadMb = Math.max(512, Math.ceil((recommendedHeapMb * 0.18) / 256) * 256);
  const containerRamMb = recommendedHeapMb + overheadMb;
  const highMem = recommendedHeapMb >= 12288;
  const flags = [
    `java -Xms${recommendedHeapMb}M -Xmx${recommendedHeapMb}M`,
    '-XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200',
    '-XX:+UnlockExperimentalVMOptions -XX:+DisableExplicitGC -XX:+AlwaysPreTouch',
    highMem
      ? '-XX:G1NewSizePercent=40 -XX:G1MaxNewSizePercent=50 -XX:G1HeapRegionSize=16M -XX:G1ReservePercent=15 -XX:InitiatingHeapOccupancyPercent=20'
      : '-XX:G1NewSizePercent=30 -XX:G1MaxNewSizePercent=40 -XX:G1HeapRegionSize=8M -XX:G1ReservePercent=20 -XX:InitiatingHeapOccupancyPercent=15',
    '-jar server.jar --nogui',
  ].join(' ');
  const tier =
    containerRamMb <= 4096
      ? 'Community'
      : containerRamMb <= 8192
      ? 'Growth'
      : containerRamMb <= 16384
      ? 'Enterprise'
      : 'Dedicated';
  return { recommendedHeapMb, containerRamMb, overheadMb, flags, tier };
}

/** Calculates backup retention storage footprint */
export function calculateBackupRetention(params: {
  worldSizeGb: number;
  dailyBackups: number;
  retentionDays: number;
  compressionRatio?: number;
}): {
  compressedSingleGb: number;
  totalSnapshots: number;
  totalStorageGb: number;
  monthlyChurnGb: number;
} {
  const ratio = params.compressionRatio ?? 0.62;
  const compressedSingleGb = Number((params.worldSizeGb * ratio).toFixed(2));
  const totalSnapshots = Math.max(1, Math.round(params.dailyBackups * params.retentionDays));
  const totalStorageGb = Number((compressedSingleGb * totalSnapshots).toFixed(2));
  const monthlyChurnGb = Number((compressedSingleGb * params.dailyBackups * 30).toFixed(2));
  return { compressedSingleGb, totalSnapshots, totalStorageGb, monthlyChurnGb };
}

/** Strict JSON validator returning detailed line/position error */
export function validateJson(text: string): { valid: boolean; error?: string; formatted?: string } {
  try {
    const parsed = JSON.parse(text);
    return { valid: true, formatted: JSON.stringify(parsed, null, 2) };
  } catch (err) {
    return { valid: false, error: err instanceof Error ? err.message : 'Invalid JSON syntax' };
  }
}

/** Lightweight structural YAML syntax validator (tabs, indentation, unclosed quotes) */
export function validateYaml(text: string): {
  valid: boolean;
  errors: { line: number; message: string }[];
  warnings: { line: number; message: string }[];
} {
  const errors: { line: number; message: string }[] = [];
  const warnings: { line: number; message: string }[] = [];
  const lines = text.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNum = idx + 1;
    if (!raw.trim() || raw.trim().startsWith('#')) return;
    if (/^\t+/.test(raw)) {
      errors.push({ line: lineNum, message: 'Tabs are forbidden for YAML indentation; use spaces.' });
    }
    const leadingSpaces = raw.match(/^ */)?.[0].length ?? 0;
    if (leadingSpaces % 2 !== 0) {
      warnings.push({ line: lineNum, message: `Odd indentation (${leadingSpaces} spaces); 2-space steps recommended.` });
    }
    const trimmed = raw.trim();
    if (!trimmed.startsWith('-') && !trimmed.includes(':') && trimmed !== '---' && trimmed !== '...') {
      errors.push({ line: lineNum, message: 'Expected a key: value mapping or list item (- ).' });
    }
    // Check basic quote balance outside comments
    const singleCount = (trimmed.match(/(?<!\\)'/g) || []).length;
    const doubleCount = (trimmed.match(/(?<!\\)"/g) || []).length;
    if (singleCount % 2 !== 0) {
      errors.push({ line: lineNum, message: 'Unclosed single quote.' });
    }
    if (doubleCount % 2 !== 0) {
      errors.push({ line: lineNum, message: 'Unclosed double quote.' });
    }
  });

  return { valid: errors.length === 0, errors, warnings };
}

/** Classifies Minecraft console log line severity */
export function classifyLogLevel(line: string): 'error' | 'warn' | 'info' | 'debug' {
  if (/\b(ERROR|FATAL|SEVERE|Exception|OutOfMemoryError|CRASH)\b/i.test(line)) return 'error';
  if (/\b(WARN|WARNING|deprecated|Can't keep up)\b/i.test(line)) return 'warn';
  if (/\b(DEBUG|TRACE)\b/i.test(line)) return 'debug';
  return 'info';
}

/** Diagnoses common Minecraft server crash reports */
export function analyzeCrashReport(text: string): {
  summary: string;
  findings: { severity: 'high' | 'medium' | 'low'; title: string; remedy: string }[];
  counts: { errors: number; warnings: number };
} {
  const findings: { severity: 'high' | 'medium' | 'low'; title: string; remedy: string }[] = [];
  if (/OutOfMemoryError|Java heap space/i.test(text)) {
    findings.push({
      severity: 'high',
      title: 'JVM Out of Memory (OOM)',
      remedy: 'Increase allocated RAM (-Xmx) or review memory-leaking plugins/mods and reduce view-distance.',
    });
  }
  if (/UnsupportedClassVersionError/i.test(text)) {
    findings.push({
      severity: 'high',
      title: 'Java Version Mismatch',
      remedy: 'Switch container Docker image to Java 21 (for MC 1.20.5+) or Java 17 (for MC 1.18–1.20.4).',
    });
  }
  if (/FAILED TO BIND TO PORT|Address already in use/i.test(text)) {
    findings.push({
      severity: 'high',
      title: 'Port Allocation Conflict',
      remedy: 'Verify another process is not bound to the server port and clear server-ip in server.properties.',
    });
  }
  if (/Watchdog|ServerHangWatchdog|A single server tick took/i.test(text)) {
    findings.push({
      severity: 'high',
      title: 'Tick Watchdog Timeout',
      remedy: 'Run a Spark profiler capture, inspect chunk-generating plugins, or lower simulation-distance.',
    });
  }
  if (/Missing\s+or\s+unsupported\s+mandatory\s+dependencies|MissingDependenciesException|Could not find required mod/i.test(text)) {
    findings.push({
      severity: 'high',
      title: 'Missing Mod/Plugin Dependency',
      remedy: 'Install the required library/dependency version listed right below the error trace.',
    });
  }
  if (/Invalid session|eula\.txt/i.test(text)) {
    findings.push({
      severity: 'medium',
      title: 'EULA / Authentication Notice',
      remedy: 'Confirm eula=true is set in eula.txt and online-mode matches your proxy/network configuration.',
    });
  }
  if (/Can't keep up!/i.test(text)) {
    findings.push({
      severity: 'medium',
      title: 'Server Tick Lag Detected',
      remedy: 'Reduce entity activation ranges, pre-generate chunks, or tune Aikar G1GC flags.',
    });
  }
  const lines = text.split(/\r?\n/);
  const errors = lines.filter((l) => classifyLogLevel(l) === 'error').length;
  const warnings = lines.filter((l) => classifyLogLevel(l) === 'warn').length;

  const summary =
    findings.length > 0
      ? `Detected ${findings.length} actionable diagnostic issue(s) across ${lines.length} log lines.`
      : `Scanned ${lines.length} lines (${errors} error markers, ${warnings} warnings). No known fatal crash signature matched.`;

  return { summary, findings, counts: { errors, warnings } };
}

/** Generates Minecraft DNS A and SRV records for custom domains */
export function generateMinecraftDnsRecords(params: {
  subdomain: string;
  domain: string;
  ip: string;
  port: number;
}): { type: string; host: string; target: string; ttl: string; priority?: number; weight?: number; port?: number }[] {
  const cleanSub = params.subdomain.trim().replace(/\.$/, '') || 'play';
  const cleanDomain = params.domain.trim().replace(/\.$/, '') || 'example.com';
  const records: {
    type: string;
    host: string;
    target: string;
    ttl: string;
    priority?: number;
    weight?: number;
    port?: number;
  }[] = [
    {
      type: 'A',
      host: `${cleanSub}.${cleanDomain}`,
      target: params.ip.trim() || 'UNASSIGNED_PUBLIC_IP',
      ttl: 'Auto / 300',
    },
  ];
  if (params.port !== 25565) {
    records.push({
      type: 'SRV',
      host: `_minecraft._tcp.${cleanSub}.${cleanDomain}`,
      target: `${cleanSub}.${cleanDomain}`,
      priority: 0,
      weight: 5,
      port: params.port,
      ttl: 'Auto / 300',
    });
  }
  return records;
}

/** Sanitizes a relative file manager path to prevent traversal attacks */
export function sanitizeRelativePath(input: string): string {
  const normalized = input
    .replace(/\\/g, '/')
    .replace(/\0/g, '')
    .split('/')
    .filter((segment) => segment !== '' && segment !== '.' && segment !== '..')
    .join('/');
  return '/' + normalized;
}

/** Pads a Minecraft MOTD line with leading spaces to visually center in the 45-char server list */
export function centerMotdLine(input: string, maxChars = 48): string {
  const trimmed = input.replace(/^ +/, '');
  const visible = stripMotdCodes(trimmed).length;
  if (visible >= maxChars) return trimmed;
  const padCount = Math.floor((maxChars - visible) / 2);
  return ' '.repeat(Math.max(0, padCount)) + trimmed;
}

const MINIMESSAGE_COLOR_MAP: Record<string, string> = {
  '0': 'black',
  '1': 'dark_blue',
  '2': 'dark_green',
  '3': 'dark_aqua',
  '4': 'dark_red',
  '5': 'dark_purple',
  '6': 'gold',
  '7': 'gray',
  '8': 'dark_gray',
  '9': 'blue',
  a: 'green',
  b: 'aqua',
  c: 'red',
  d: 'light_purple',
  e: 'yellow',
  f: 'white',
  l: 'bold',
  o: 'italic',
  n: 'underlined',
  m: 'strikethrough',
  k: 'obfuscated',
  r: 'reset',
};

/** Converts &/§ legacy and &#RRGGBB MOTD codes into Paper MiniMessage tags */
export function motdToMiniMessage(input: string): string {
  let out = '';
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if ((ch === '&' || ch === '§') && i + 1 < input.length) {
      if (input[i + 1] === '#' && i + 7 < input.length) {
        const hex = input.slice(i + 2, i + 8);
        if (/^[0-9a-fA-F]{6}$/.test(hex)) {
          out += `<#${hex.toUpperCase()}>`;
          i += 8;
          continue;
        }
      }
      const next = input[i + 1].toLowerCase();
      if (MINIMESSAGE_COLOR_MAP[next]) {
        out += `<${MINIMESSAGE_COLOR_MAP[next]}>`;
        i += 2;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

/** Returns recommended Minecraft datapack pack_format for a target version */
export function getDatapackFormatForVersion(mcVersion: string): number {
  const parts = mcVersion.split('.').map((p) => parseInt(p, 10));
  const major = parts[0] ?? 1;
  const minor = parts[1] ?? 21;
  const patch = parts[2] ?? 0;
  if (major >= 26) return 81;
  if (minor === 21) {
    if (patch >= 5) return 71;
    if (patch >= 4) return 61;
    if (patch >= 2) return 57;
    return 48;
  }
  if (minor === 20) {
    if (patch >= 5) return 41;
    if (patch >= 3) return 26;
    if (patch >= 2) return 18;
    return 15;
  }
  if (minor === 19) return patch >= 4 ? 12 : 10;
  if (minor === 18) return patch >= 2 ? 9 : 8;
  return 7;
}

export interface PlayerListEntry {
  uuid: string;
  name: string;
  level?: number;
  bypassesPlayerLimit?: boolean;
  reason?: string;
  expires?: string;
}

export function generateWhitelistJson(entries: PlayerListEntry[]): string {
  return JSON.stringify(
    entries.map((e) => ({ uuid: e.uuid, name: e.name })),
    null,
    2
  );
}

export function generateOpsJson(entries: PlayerListEntry[]): string {
  return JSON.stringify(
    entries.map((e) => ({
      uuid: e.uuid,
      name: e.name,
      level: e.level ?? 4,
      bypassesPlayerLimit: Boolean(e.bypassesPlayerLimit),
    })),
    null,
    2
  );
}

export function generateBannedPlayersJson(entries: PlayerListEntry[]): string {
  return JSON.stringify(
    entries.map((e) => ({
      uuid: e.uuid,
      name: e.name,
      created: new Date().toISOString(),
      source: 'TM HOSTING Control Panel',
      expires: e.expires || 'forever',
      reason: e.reason || 'Banned by an operator.',
    })),
    null,
    2
  );
}

