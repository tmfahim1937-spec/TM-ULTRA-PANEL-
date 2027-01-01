import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeCrashReport,
  calculateBackupRetention,
  calculateRamAllocation,
  centerMotdLine,
  classifyLogLevel,
  diffProperties,
  generateBannedPlayersJson,
  generateGradientText,
  generateMinecraftDnsRecords,
  generateOpsJson,
  generateWhitelistJson,
  getDatapackFormatForVersion,
  getRequiredJavaVersion,
  motdToMiniMessage,
  motdToServerProperties,
  parseMotdLine,
  parseServerProperties,
  sanitizeRelativePath,
  serializeServerProperties,
  stripMotdCodes,
  validateJson,
  validateMotdCompatibility,
  validateYaml,
} from './minecraft';

test('parseMotdLine handles legacy colors, formatting, hex, and reset', () => {
  const spans = parseMotdLine('&a&lHello &#10B981World&r!');
  assert.equal(spans[0].text, 'Hello ');
  assert.equal(spans[0].color, '#55FF55');
  assert.equal(spans[0].bold, true);
  assert.equal(spans[1].text, 'World');
  assert.equal(spans[1].color, '#10B981');
  assert.equal(spans[2].text, '!');
  assert.equal(spans[2].color, '#AAAAAA');
});

test('stripMotdCodes removes formatting codes accurately', () => {
  assert.equal(stripMotdCodes('&#FFAA00&lTM &aHOSTING'), 'TM HOSTING');
});

test('generateGradientText produces per-character hex codes', () => {
  const out = generateGradientText('AB', '#000000', '#FFFFFF', true);
  assert.ok(out.includes('&#000000&lA'));
  assert.ok(out.includes('&#FFFFFF&lB'));
});

test('validateMotdCompatibility warns on hex colors for <1.16', () => {
  const res = validateMotdCompatibility('&#10B981Hi', '', '1.12.2');
  assert.ok(res.warnings.length > 0);
  const ok = validateMotdCompatibility('&#10B981Hi', '', '1.21.4');
  assert.equal(ok.warnings.length, 0);
});

test('motdToServerProperties converts & codes to unicode section escapes', () => {
  assert.equal(motdToServerProperties('&aLine 1', '&bLine 2'), '\\u00A7aLine 1\\n\\u00A7bLine 2');
});

test('parse/serialize/diff server.properties roundtrip', () => {
  const parsed = parseServerProperties('# comment\nmax-players=20\ndifficulty=normal\n');
  assert.equal(parsed['max-players'], '20');
  const updated = { ...parsed, 'max-players': '50', pvp: 'true' };
  const diffs = diffProperties(parsed, updated);
  assert.equal(diffs.length, 2);
  assert.equal(diffs[0].key, 'max-players');
  assert.equal(diffs[0].type, 'changed');
  assert.equal(diffs[1].key, 'pvp');
  assert.equal(diffs[1].type, 'added');
  const serialized = serializeServerProperties(updated);
  assert.ok(serialized.includes('max-players=50'));
});

test('getRequiredJavaVersion maps Minecraft versions correctly', () => {
  assert.equal(getRequiredJavaVersion('1.21.4').javaMajor, 21);
  assert.equal(getRequiredJavaVersion('1.20.4').javaMajor, 17);
  assert.equal(getRequiredJavaVersion('1.16.5').javaMajor, 8);
});

test('calculateRamAllocation adds container overhead for Java servers', () => {
  const res = calculateRamAllocation({
    players: 20,
    pluginsOrMods: 15,
    edition: 'java-paper',
    viewDistance: 10,
  });
  assert.ok(res.containerRamMb > res.recommendedHeapMb);
  assert.ok(res.flags.includes(`-Xmx${res.recommendedHeapMb}M`));
});

test('calculateBackupRetention computes snapshots and compressed total', () => {
  const res = calculateBackupRetention({
    worldSizeGb: 10,
    dailyBackups: 2,
    retentionDays: 7,
    compressionRatio: 0.5,
  });
  assert.equal(res.compressedSingleGb, 5);
  assert.equal(res.totalSnapshots, 14);
  assert.equal(res.totalStorageGb, 70);
});

test('validateJson and validateYaml detect valid and invalid configs', () => {
  assert.equal(validateJson('{"ok":true}').valid, true);
  assert.equal(validateJson('{bad}').valid, false);
  assert.equal(validateYaml('server:\n  port: 25565\n').valid, true);
  assert.equal(validateYaml('\tbad: true').valid, false);
});

test('classifyLogLevel and analyzeCrashReport flag known signatures', () => {
  assert.equal(classifyLogLevel('[ERROR] java.lang.OutOfMemoryError: Java heap space'), 'error');
  assert.equal(classifyLogLevel('[WARN] Can\'t keep up!'), 'warn');
  const report = analyzeCrashReport('java.lang.UnsupportedClassVersionError\nCan\'t keep up!');
  assert.equal(report.findings.length, 2);
});

test('generateMinecraftDnsRecords emits SRV record only for non-default port', () => {
  const defaultPort = generateMinecraftDnsRecords({ subdomain: 'play', domain: 'tmhost.gg', ip: '198.51.100.5', port: 25565 });
  assert.equal(defaultPort.length, 1);
  const customPort = generateMinecraftDnsRecords({ subdomain: 'play', domain: 'tmhost.gg', ip: '198.51.100.5', port: 25570 });
  assert.equal(customPort.length, 2);
  assert.equal(customPort[1].type, 'SRV');
  assert.equal(customPort[1].port, 25570);
});

test('sanitizeRelativePath blocks directory traversal', () => {
  assert.equal(sanitizeRelativePath('../../etc/passwd'), '/etc/passwd');
  assert.equal(sanitizeRelativePath('/plugins/../config/paper.yml'), '/plugins/config/paper.yml');
});

test('getRequiredJavaVersion supports 26.x latest releases with Java 25 LTS', () => {
  assert.equal(getRequiredJavaVersion('26.1.2').javaMajor, 25);
});

test('centerMotdLine pads short lines to center visually', () => {
  const centered = centerMotdLine('&aHello', 45);
  assert.ok(centered.startsWith('                    &aHello'));
});

test('motdToMiniMessage converts legacy and hex codes', () => {
  assert.equal(motdToMiniMessage('&#10B981&lTM &aHOST'), '<#10B981><bold>TM <green>HOST');
});

test('getDatapackFormatForVersion maps 1.21.x and 26.x releases', () => {
  assert.equal(getDatapackFormatForVersion('1.21.5'), 71);
  assert.equal(getDatapackFormatForVersion('1.21.4'), 61);
  assert.equal(getDatapackFormatForVersion('26.1'), 81);
});

test('player JSON generators output valid Minecraft server files', () => {
  const sample = [{ uuid: '069a79f4-44e9-4726-a5be-fca90e38aaf5', name: 'Notch', level: 4, reason: 'Test' }];
  const wl = JSON.parse(generateWhitelistJson(sample));
  assert.equal(wl[0].name, 'Notch');
  const ops = JSON.parse(generateOpsJson(sample));
  assert.equal(ops[0].level, 4);
  const bans = JSON.parse(generateBannedPlayersJson(sample));
  assert.equal(bans[0].reason, 'Test');
  assert.equal(bans[0].expires, 'forever');
});

