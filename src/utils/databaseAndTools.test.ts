import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkDatabaseEngineHealth,
  escapeSqlValue,
  generateDatabasePassword,
  generatePluginSnippets,
  hashPasswordScrypt,
  mapPrivilegesToSql,
  normalizePrivilegeProfile,
  splitSqlStatements,
  validateRemoteHostPattern,
  validateSqlIdentifier,
} from '../server/databaseEngine.ts';
import { decryptSecret, encryptSecret, maskSecret } from '../server/crypto.ts';
import { validateOperationResultMeta } from './controlPlane.ts';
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
} from './tools.ts';

test('databaseEngine: identifier, host pattern, and privilege validation', () => {
  assert.equal(validateSqlIdentifier('mc_srv_1_luckperms').valid, true);
  assert.equal(validateSqlIdentifier('bad; DROP TABLE x;--').valid, false);
  assert.equal(validateSqlIdentifier('with-dash').valid, false);
  assert.equal(validateSqlIdentifier('').valid, false);
  assert.equal(validateSqlIdentifier('a'.repeat(49)).valid, false);

  assert.equal(validateRemoteHostPattern('%').valid, true);
  assert.equal(validateRemoteHostPattern('localhost').valid, true);
  assert.equal(validateRemoteHostPattern('192.168.1.%').valid, true);
  assert.equal(validateRemoteHostPattern("'%'; DROP USER").valid, false);
  assert.equal(validateRemoteHostPattern('bad`host').valid, false);

  assert.equal(normalizePrivilegeProfile('read only'), 'READ ONLY');
  assert.equal(normalizePrivilegeProfile('read/write'), 'READ/WRITE');
  assert.equal(normalizePrivilegeProfile('anything'), 'ALL PRIVILEGES');
  assert.equal(mapPrivilegesToSql('READ ONLY'), 'SELECT, SHOW VIEW');
  assert.match(mapPrivilegesToSql('READ/WRITE'), /SELECT, INSERT, UPDATE, DELETE/);
  assert.equal(mapPrivilegesToSql('ALL PRIVILEGES'), 'ALL PRIVILEGES');
});

test('databaseEngine: password hashing, SQL escaping, splitting, and plugin snippets', () => {
  const pw = generateDatabasePassword();
  assert.ok(pw.length >= 20);
  const hashed = hashPasswordScrypt(pw);
  assert.match(hashed, /^scrypt:[a-f0-9]{32}:[a-f0-9]{64}$/);

  assert.equal(escapeSqlValue(null), 'NULL');
  assert.equal(escapeSqlValue(true), '1');
  assert.equal(escapeSqlValue(42), '42');
  assert.equal(escapeSqlValue("O'Brien\nline2\\end"), "'O\\'Brien\\nline2\\\\end'");
  assert.equal(escapeSqlValue(Buffer.from([0xde, 0xad])), "X'dead'");

  const dump = `
    -- comment line with; semicolon
    /* block comment;
       still comment */
    DROP TABLE IF EXISTS \`players\`;
    CREATE TABLE \`players\` (id INT, note VARCHAR(64));
    INSERT INTO \`players\` VALUES (1, 'hello; world ''quoted''');
  `;
  const stmts = splitSqlStatements(dump);
  assert.equal(stmts.length, 3);
  assert.match(stmts[0], /^DROP TABLE IF EXISTS/);
  assert.match(stmts[2], /hello; world ''quoted''/);

  const snippets = generatePluginSnippets({
    hostname: 'db.example.com',
    port: 3306,
    database: 'mc_lp',
    username: 'u_lp',
    password: 'secret-value',
  });
  assert.match(snippets.jdbcUrl, /^jdbc:mysql:\/\/db\.example\.com:3306\/mc_lp/);
  assert.match(snippets.luckPerms, /storage-method: MySQL/);
  assert.match(snippets.coreProtect, /use-mysql: true/);
  assert.match(snippets.liteBans, /driver: MySQL/);
  assert.match(snippets.genericYaml, /password: "secret-value"/);
});

test('databaseEngine: checkDatabaseEngineHealth reports unconfigured honestly', async () => {
  const res = await checkDatabaseEngineHealth({
    configured: false,
    engineType: 'mariadb',
    host: '',
    port: 3306,
    adminUser: '',
    adminPassword: '',
    publicHost: '',
  });
  assert.equal(res.configured, false);
  assert.equal(res.healthy, false);
  assert.match(res.error || '', /PROVISION_DB_HOST/);
  assert.match(res.dockerSetupSnippet, /mariadb:11\.4/);
});

test('crypto: AES-256-GCM encryptSecret/decryptSecret roundtrip and tamper rejection', () => {
  const secret = 'Super$ecretDbPass_2026!';
  const encrypted = encryptSecret(secret);
  assert.notEqual(encrypted, secret);
  assert.equal(decryptSecret(encrypted), secret);
  assert.equal(decryptSecret(`${encrypted}00`), null);
  assert.equal(decryptSecret('not-valid'), null);
  assert.equal(maskSecret(secret), 'Supe••••026!');
});

test('controlPlane: backup.restore meta validation supports pre-restore snapshot fields', () => {
  const validSha = 'a'.repeat(64);
  const ok = validateOperationResultMeta('backup.restore', 11, {
    backupId: 500,
    restoredFiles: 42,
    preRestoreBackupId: 501,
    preRestoreSizeBytes: 102400,
    preRestoreChecksum: validSha,
    preRestoreArchivePath: '.tm-backups/backup-501.zip',
  });
  assert.equal(ok.valid, true, ok.error);
  assert.equal(ok.sanitized['preRestoreBackupId'], 501);
  assert.equal(ok.sanitized['preRestoreSizeBytes'], 102400);
  assert.equal(ok.sanitized['preRestoreChecksum'], validSha);

  const badPath = validateOperationResultMeta('backup.restore', 11, {
    preRestoreArchivePath: '../../etc/passwd',
  });
  assert.equal(badPath.valid, false);

  const badSha = validateOperationResultMeta('backup.restore', 11, {
    preRestoreChecksum: 'not-hex',
  });
  assert.equal(badSha.valid, false);
});

test('tools: startup flags, JSON-safe tellraw/title, safe server commands', () => {
  const g1 = buildCustomStartupCommand({ heapMb: 8192, gc: 'g1gc-aikar', jarFile: 'paper.jar', nogui: true });
  assert.match(g1.command, /-Xms8192M -Xmx8192M -XX:\+UseG1GC/);
  assert.match(g1.command, /-jar paper\.jar --nogui$/);

  const zgc = buildCustomStartupCommand({ heapMb: 16384, gc: 'zgc', jarFile: 'server.jar', nogui: false });
  assert.match(zgc.command, /-XX:\+UseZGC -XX:\+ZGenerational/);
  assert.equal(zgc.command.includes('--nogui'), false);

  const shen = buildCustomStartupCommand({ heapMb: 4096, gc: 'shenandoah', jarFile: '../evil;rm.jar', nogui: true });
  assert.match(shen.command, /-XX:\+UseShenandoahGC/);
  assert.equal(shen.command.includes(';'), false);

  const tellraw = buildTellrawCommand({
    target: '@a',
    prefix: '[Event]',
    text: 'He said "hello"\nnow!',
    color: 'aqua',
    bold: true,
  });
  assert.ok(tellraw.startsWith('/tellraw @a ['));
  const parsed = JSON.parse(tellraw.slice('/tellraw @a '.length));
  assert.equal(parsed[0].text, '[Event] ');
  assert.equal(parsed[1].text, 'He said "hello"\nnow!');
  assert.equal(parsed[1].bold, true);

  const title = buildTitleCommand({ target: '@p', text: 'Welcome "Player"!', color: 'gold', slot: 'subtitle' });
  assert.ok(title.startsWith('/title @p subtitle '));
  assert.equal(JSON.parse(title.slice('/title @p subtitle '.length)).text, 'Welcome "Player"!');

  assert.equal(buildSafeServerCommand({ action: 'kick', target: 'Steve\n/op', arg1: 'AFK' }), '/kick Steve/op AFK');
  assert.equal(buildSafeServerCommand({ action: 'gamerule', target: '@a', arg1: 'keepInventory', arg2: 'true' }), '/gamerule keepInventory true');
});

test('tools: resource capacity, backup size estimator, log analyzer, plugin/mod checks', () => {
  const cap = calculateResourceCapacity({ players: 50, pluginsOrMods: 40, viewDistance: 12, edition: 'java-paper' });
  assert.ok(cap.recommendedVcpu >= 2);
  assert.ok(cap.recommendedDiskGb >= 40);
  assert.ok(cap.chunkLoadEstimate > 0);

  const estZip = estimateWorldBackupSize({ overworldGb: 4, netherGb: 1, endGb: 1, pluginsGb: 2, compression: 'zip' });
  const estZst = estimateWorldBackupSize({ overworldGb: 4, netherGb: 1, endGb: 1, pluginsGb: 2, compression: 'tar.zst' });
  assert.equal(estZip.rawTotalGb, 8);
  assert.ok(estZst.compressedGb < estZip.compressedGb);

  const analysis = analyzeLogSeverity([
    '[12:00:00 INFO]: Done (1.2s)!',
    '[12:00:05 WARN]: Can\'t keep up! Is the server overloaded?',
    '[12:00:10 ERROR]: NullPointerException in plugin',
  ].join('\n'));
  assert.equal(analysis.totalLines, 3);
  assert.equal(analysis.infos, 1);
  assert.equal(analysis.warnings, 1);
  assert.equal(analysis.errors, 1);

  assert.equal(checkPluginCompatibility({ software: 'paper', mcVersion: '1.21.4' }).supportsBukkitPlugins, true);
  assert.equal(checkPluginCompatibility({ software: 'fabric', mcVersion: '1.21.4' }).supportsBukkitPlugins, false);
  assert.equal(checkPluginCompatibility({ software: 'velocity', mcVersion: '3.4.0' }).supportsBukkitPlugins, false);

  assert.equal(checkModDependencies({ loader: 'fabric', mcVersion: '1.21.4' }).javaMajor, 21);
  assert.equal(checkModDependencies({ loader: 'forge', mcVersion: '1.20.1' }).javaMajor, 17);
  assert.equal(checkModDependencies({ loader: 'forge', mcVersion: '1.16.5' }).javaMajor, 8);
});
