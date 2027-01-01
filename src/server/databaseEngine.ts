// Real MySQL / MariaDB Provisioning, Health Check, Backup (.sql.gz) & Restore Engine
// Never uses shell interpolation, never logs plaintext passwords, and strictly validates identifiers.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import mysql from 'mysql2/promise';

export type DatabasePrivilegeProfile = 'ALL PRIVILEGES' | 'READ/WRITE' | 'READ ONLY';

export interface ProvisionDbConfig {
  configured: boolean;
  engineType: 'mysql' | 'mariadb';
  host: string;
  port: number;
  adminUser: string;
  adminPassword: string;
  publicHost: string;
}

export interface EngineHealthResult {
  configured: boolean;
  healthy: boolean;
  engineType: 'mysql' | 'mariadb';
  host: string;
  port: number;
  version: string;
  latencyMs: number | null;
  error?: string;
  dockerSetupSnippet: string;
}

const IDENTIFIER_RE = /^[a-zA-Z0-9_]{1,48}$/;
const REMOTE_HOST_RE = /^(%|localhost|[a-zA-Z0-9._:%-]{1,64})$/;

export const DOCKER_MARIADB_SETUP_SNIPPET = `docker run -d --name tm-mariadb --restart unless-stopped \\
  -e MARIADB_ROOT_PASSWORD="REPLACE_WITH_STRONG_PASSWORD" \\
  -p 127.0.0.1:3306:3306 \\
  -v /var/lib/tm-hosting/mariadb:/var/lib/mysql \\
  mariadb:11.4`;

export function getProvisionDbConfig(): ProvisionDbConfig {
  const host = (process.env['PROVISION_DB_HOST'] || '').trim();
  const portRaw = Number(process.env['PROVISION_DB_PORT'] || 3306);
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 3306;
  const adminUser = (process.env['PROVISION_DB_ADMIN_USER'] || '').trim();
  const adminPassword = process.env['PROVISION_DB_ADMIN_PASSWORD'] || '';
  const engineRaw = (process.env['PROVISION_DB_ENGINE'] || 'mariadb').trim().toLowerCase();
  const engineType: 'mysql' | 'mariadb' = engineRaw === 'mysql' ? 'mysql' : 'mariadb';
  const publicHost = (process.env['PROVISION_DB_PUBLIC_HOST'] || host).trim();

  const configured = Boolean(host && adminUser && adminPassword);
  return { configured, engineType, host, port, adminUser, adminPassword, publicHost };
}

export function validateSqlIdentifier(raw: string): { valid: boolean; sanitized: string; error?: string } {
  const clean = String(raw || '').trim();
  if (!IDENTIFIER_RE.test(clean)) {
    return {
      valid: false,
      sanitized: '',
      error: 'Identifier must be 1–48 characters containing only letters, numbers, and underscores.',
    };
  }
  return { valid: true, sanitized: clean };
}

export function validateRemoteHostPattern(raw: string): { valid: boolean; sanitized: string; error?: string } {
  const clean = String(raw || '%').trim() || '%';
  if (!REMOTE_HOST_RE.test(clean) || clean.includes("'") || clean.includes('`') || clean.includes(';')) {
    return {
      valid: false,
      sanitized: '',
      error: 'Remote access host must be %, localhost, an IPv4/IPv6 address, or a valid hostname pattern.',
    };
  }
  return { valid: true, sanitized: clean };
}

export function normalizePrivilegeProfile(raw: string): DatabasePrivilegeProfile {
  const upper = String(raw || 'ALL PRIVILEGES').trim().toUpperCase();
  if (upper === 'READ ONLY') return 'READ ONLY';
  if (upper === 'READ/WRITE') return 'READ/WRITE';
  return 'ALL PRIVILEGES';
}

export function mapPrivilegesToSql(profile: DatabasePrivilegeProfile): string {
  switch (profile) {
    case 'READ ONLY':
      return 'SELECT, SHOW VIEW';
    case 'READ/WRITE':
      return 'SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES';
    case 'ALL PRIVILEGES':
    default:
      return 'ALL PRIVILEGES';
  }
}

export function generateDatabasePassword(): string {
  return crypto.randomBytes(20).toString('base64url');
}

export function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 32).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

export function escapeSqlValue(val: unknown): string {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'boolean') return val ? '1' : '0';
  if (typeof val === 'number') return Number.isFinite(val) ? String(val) : 'NULL';
  if (typeof val === 'bigint') return val.toString();
  if (val instanceof Date) {
    const iso = val.toISOString().slice(0, 19).replace('T', ' ');
    return `'${iso}'`;
  }
  if (Buffer.isBuffer(val)) {
    return `X'${val.toString('hex')}'`;
  }
  const str = typeof val === 'object' ? JSON.stringify(val) : String(val);
  const escaped = str
    .replace(/\\/g, '\\\\')
    .replace(/\0/g, '\\0')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\x1a/g, '\\Z')
    .replace(/'/g, "\\'")
    .replace(/"/g, '\\"');
  return `'${escaped}'`;
}

/** Splits SQL dump text into individual executable statements, respecting quotes & comments */
export function splitSqlStatements(sqlText: string): string[] {
  const statements: string[] = [];
  let current = '';
  let quote: "'" | '"' | '`' | null = null;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sqlText.length; i += 1) {
    const ch = sqlText[i];
    const next = sqlText[i + 1] || '';

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }

    if (!quote) {
      if (ch === '-' && next === '-' && (sqlText[i + 2] === ' ' || sqlText[i + 2] === '\t' || sqlText[i + 2] === '\n' || sqlText[i + 2] === '\r')) {
        inLineComment = true;
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        i += 1;
        continue;
      }
      if (ch === ';') {
        const trimmed = current.trim();
        if (trimmed) statements.push(trimmed);
        current = '';
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        quote = ch;
      }
      current += ch;
      continue;
    }

    current += ch;
    if (ch === '\\') {
      if (i + 1 < sqlText.length) {
        current += sqlText[i + 1];
        i += 1;
      }
      continue;
    }
    if (ch === quote) {
      if (next === quote) {
        current += next;
        i += 1;
      } else {
        quote = null;
      }
    }
  }

  const tail = current.trim();
  if (tail) statements.push(tail);
  return statements;
}

export function generatePluginSnippets(params: {
  hostname: string;
  port: number;
  database: string;
  username: string;
  password?: string;
}): {
  jdbcUrl: string;
  genericYaml: string;
  luckPerms: string;
  coreProtect: string;
  liteBans: string;
} {
  const pw = params.password || 'YOUR_DATABASE_PASSWORD';
  const hostPort = `${params.hostname}:${params.port}`;
  return {
    jdbcUrl: `jdbc:mysql://${hostPort}/${params.database}?useSSL=false&autoReconnect=true&characterEncoding=utf8`,
    genericYaml: `database:\n  type: mysql\n  host: "${params.hostname}"\n  port: ${params.port}\n  database: "${params.database}"\n  username: "${params.username}"\n  password: "${pw}"\n  ssl: false`,
    luckPerms: `# plugins/LuckPerms/config.yml\nstorage-method: MySQL\ndata:\n  address: ${hostPort}\n  database: ${params.database}\n  username: ${params.username}\n  password: '${pw}'\n  pool-settings:\n    maximum-pool-size: 10\n    minimum-idle: 5`,
    coreProtect: `# plugins/CoreProtect/config.yml\nuse-mysql: true\ntable-prefix: co_\nmysql-host: ${params.hostname}\nmysql-port: ${params.port}\nmysql-database: ${params.database}\nmysql-username: ${params.username}\nmysql-password: '${pw}'`,
    liteBans: `# plugins/LiteBans/config.yml\nsql:\n  driver: MySQL\n  address: ${hostPort}\n  database: '${params.database}'\n  username: '${params.username}'\n  password: '${pw}'\n  table_prefix: 'litebans_'`,
  };
}

async function openAdminConnection(cfg: ProvisionDbConfig) {
  return mysql.createConnection({
    host: cfg.host,
    port: cfg.port,
    user: cfg.adminUser,
    password: cfg.adminPassword,
    connectTimeout: 5000,
    multipleStatements: false,
  });
}

export async function checkDatabaseEngineHealth(cfg = getProvisionDbConfig()): Promise<EngineHealthResult> {
  if (!cfg.configured) {
    return {
      configured: false,
      healthy: false,
      engineType: cfg.engineType,
      host: cfg.host,
      port: cfg.port,
      version: '',
      latencyMs: null,
      error: 'PROVISION_DB_HOST, PROVISION_DB_ADMIN_USER, and PROVISION_DB_ADMIN_PASSWORD are not configured.',
      dockerSetupSnippet: DOCKER_MARIADB_SETUP_SNIPPET,
    };
  }

  const start = performance.now();
  let conn: mysql.Connection | null = null;
  try {
    conn = await openAdminConnection(cfg);
    const [rows] = await conn.query('SELECT VERSION() AS version');
    const version = Array.isArray(rows) && rows[0] ? String((rows[0] as Record<string, unknown>)['version'] || '') : '';
    const latencyMs = Math.round(performance.now() - start);
    return {
      configured: true,
      healthy: true,
      engineType: version.toLowerCase().includes('mariadb') ? 'mariadb' : cfg.engineType,
      host: cfg.publicHost || cfg.host,
      port: cfg.port,
      version,
      latencyMs,
      dockerSetupSnippet: DOCKER_MARIADB_SETUP_SNIPPET,
    };
  } catch (err) {
    return {
      configured: true,
      healthy: false,
      engineType: cfg.engineType,
      host: cfg.publicHost || cfg.host,
      port: cfg.port,
      version: '',
      latencyMs: null,
      error: err instanceof Error ? err.message : 'Unable to connect to MySQL/MariaDB engine.',
      dockerSetupSnippet: DOCKER_MARIADB_SETUP_SNIPPET,
    };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function provisionRealDatabase(params: {
  dbName: string;
  username: string;
  password: string;
  remoteAccess: string;
  privileges: DatabasePrivilegeProfile;
}): Promise<{ ok: boolean; error?: string; engineType?: 'mysql' | 'mariadb' }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) {
    return { ok: false, error: 'MySQL/MariaDB provisioning engine is not configured.' };
  }
  const dbCheck = validateSqlIdentifier(params.dbName);
  const userCheck = validateSqlIdentifier(params.username);
  const hostCheck = validateRemoteHostPattern(params.remoteAccess);
  if (!dbCheck.valid || !userCheck.valid || !hostCheck.valid) {
    return { ok: false, error: dbCheck.error || userCheck.error || hostCheck.error };
  }

  let conn: mysql.Connection | null = null;
  let dbCreated = false;
  let userCreated = false;
  try {
    conn = await openAdminConnection(cfg);
    await conn.query(
      `CREATE DATABASE IF NOT EXISTS \`${dbCheck.sanitized}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
    );
    dbCreated = true;

    await conn.query(
      `CREATE USER IF NOT EXISTS ?@? IDENTIFIED BY ?`,
      [userCheck.sanitized, hostCheck.sanitized, params.password]
    );
    userCreated = true;

    const privSql = mapPrivilegesToSql(params.privileges);
    await conn.query(
      `GRANT ${privSql} ON \`${dbCheck.sanitized}\`.* TO ?@?`,
      [userCheck.sanitized, hostCheck.sanitized]
    );
    await conn.query('FLUSH PRIVILEGES');

    return { ok: true, engineType: cfg.engineType };
  } catch (err) {
    // Clean up partially created resources safely
    if (conn) {
      if (userCreated) {
        await conn.query('DROP USER IF EXISTS ?@?', [userCheck.sanitized, hostCheck.sanitized]).catch(() => {});
      }
      if (dbCreated) {
        await conn.query(`DROP DATABASE IF EXISTS \`${dbCheck.sanitized}\``).catch(() => {});
      }
    }
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Failed to provision database on MySQL/MariaDB engine.',
    };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function updateRealDatabaseUser(params: {
  dbName: string;
  username: string;
  remoteAccess: string;
  privileges?: DatabasePrivilegeProfile;
  newPassword?: string;
}): Promise<{ ok: boolean; error?: string }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) return { ok: false, error: 'MySQL/MariaDB engine is not configured.' };

  const dbCheck = validateSqlIdentifier(params.dbName);
  const userCheck = validateSqlIdentifier(params.username);
  const hostCheck = validateRemoteHostPattern(params.remoteAccess);
  if (!dbCheck.valid || !userCheck.valid || !hostCheck.valid) {
    return { ok: false, error: dbCheck.error || userCheck.error || hostCheck.error };
  }

  let conn: mysql.Connection | null = null;
  try {
    conn = await openAdminConnection(cfg);
    if (params.newPassword) {
      await conn.query('ALTER USER ?@? IDENTIFIED BY ?', [
        userCheck.sanitized,
        hostCheck.sanitized,
        params.newPassword,
      ]);
    }
    if (params.privileges) {
      await conn.query(`REVOKE ALL PRIVILEGES ON \`${dbCheck.sanitized}\`.* FROM ?@?`, [
        userCheck.sanitized,
        hostCheck.sanitized,
      ]).catch(() => {});
      const privSql = mapPrivilegesToSql(params.privileges);
      await conn.query(`GRANT ${privSql} ON \`${dbCheck.sanitized}\`.* TO ?@?`, [
        userCheck.sanitized,
        hostCheck.sanitized,
      ]);
    }
    await conn.query('FLUSH PRIVILEGES');
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Failed to update database user.' };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function dropRealDatabase(params: {
  dbName: string;
  username: string;
  remoteAccess: string;
}): Promise<{ ok: boolean; error?: string }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) return { ok: true };

  const dbCheck = validateSqlIdentifier(params.dbName);
  const userCheck = validateSqlIdentifier(params.username);
  const hostCheck = validateRemoteHostPattern(params.remoteAccess);
  if (!dbCheck.valid || !userCheck.valid || !hostCheck.valid) {
    return { ok: false, error: 'Invalid identifier for database drop.' };
  }

  let conn: mysql.Connection | null = null;
  try {
    conn = await openAdminConnection(cfg);
    await conn.query(`DROP DATABASE IF EXISTS \`${dbCheck.sanitized}\``);
    await conn.query('DROP USER IF EXISTS ?@?', [userCheck.sanitized, hostCheck.sanitized]);
    await conn.query('FLUSH PRIVILEGES');
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Failed to drop database.' };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function measureDatabaseSizeMb(dbName: string): Promise<number> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) return 0;
  const dbCheck = validateSqlIdentifier(dbName);
  if (!dbCheck.valid) return 0;

  let conn: mysql.Connection | null = null;
  try {
    conn = await openAdminConnection(cfg);
    const [rows] = await conn.query(
      'SELECT COALESCE(ROUND(SUM(data_length + index_length) / 1024 / 1024), 0) AS size_mb FROM information_schema.TABLES WHERE table_schema = ?',
      [dbCheck.sanitized]
    );
    if (Array.isArray(rows) && rows[0]) {
      return Math.max(0, Number((rows[0] as Record<string, unknown>)['size_mb'] || 0));
    }
    return 0;
  } catch {
    return 0;
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function testCustomerDatabaseConnection(params: {
  dbName: string;
  username: string;
  password: string;
}): Promise<{ ok: boolean; latencyMs?: number; tableCount?: number; sizeMb?: number; error?: string }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) return { ok: false, error: 'MySQL/MariaDB provisioning engine is not configured.' };
  const dbCheck = validateSqlIdentifier(params.dbName);
  if (!dbCheck.valid) return { ok: false, error: dbCheck.error };

  const start = performance.now();
  let conn: mysql.Connection | null = null;
  try {
    conn = await mysql.createConnection({
      host: cfg.host,
      port: cfg.port,
      user: params.username,
      password: params.password,
      database: dbCheck.sanitized,
      connectTimeout: 5000,
    });
    const [rows] = await conn.query(
      'SELECT COUNT(*) AS table_count, COALESCE(ROUND(SUM(data_length + index_length) / 1024 / 1024), 0) AS size_mb FROM information_schema.TABLES WHERE table_schema = ?',
      [dbCheck.sanitized]
    );
    const row = Array.isArray(rows) && rows[0] ? (rows[0] as Record<string, unknown>) : {};
    return {
      ok: true,
      latencyMs: Math.round(performance.now() - start),
      tableCount: Number(row['table_count'] || 0),
      sizeMb: Number(row['size_mb'] || 0),
    };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Database connection test failed.' };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function exportDatabaseSqlDump(params: {
  dbName: string;
  outputFilePath: string;
}): Promise<{ ok: boolean; sizeBytes: number; checksum: string; tableCount: number; error?: string }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) {
    return { ok: false, sizeBytes: 0, checksum: '', tableCount: 0, error: 'MySQL/MariaDB engine is not configured.' };
  }
  const dbCheck = validateSqlIdentifier(params.dbName);
  if (!dbCheck.valid) {
    return { ok: false, sizeBytes: 0, checksum: '', tableCount: 0, error: dbCheck.error };
  }

  let conn: mysql.Connection | null = null;
  try {
    conn = await openAdminConnection(cfg);
    await conn.query(`USE \`${dbCheck.sanitized}\``);

    const chunks: string[] = [
      `-- TM HOSTING SQL Backup\n`,
      `-- Database: \`${dbCheck.sanitized}\`\n`,
      `-- Generated: ${new Date().toISOString()}\n\n`,
      `SET FOREIGN_KEY_CHECKS=0;\n\n`,
    ];

    const [tablesRaw] = await conn.query(
      'SELECT table_name, table_type FROM information_schema.TABLES WHERE table_schema = ? ORDER BY table_name',
      [dbCheck.sanitized]
    );
    const tables = Array.isArray(tablesRaw) ? (tablesRaw as Array<Record<string, unknown>>) : [];
    let tableCount = 0;

    for (const tbl of tables) {
      const tableName = String(tbl['table_name'] || tbl['TABLE_NAME'] || '');
      if (!tableName || !IDENTIFIER_RE.test(tableName)) continue;
      const tableType = String(tbl['table_type'] || tbl['TABLE_TYPE'] || '');
      if (tableType === 'VIEW') continue;
      tableCount += 1;

      const [createRaw] = await conn.query(`SHOW CREATE TABLE \`${tableName}\``);
      const createRow = Array.isArray(createRaw) && createRaw[0] ? (createRaw[0] as Record<string, unknown>) : null;
      const createSql = createRow ? String(createRow['Create Table'] || '') : '';
      if (createSql) {
        chunks.push(`DROP TABLE IF EXISTS \`${tableName}\`;\n${createSql};\n\n`);
      }

      const [rowsRaw] = await conn.query(`SELECT * FROM \`${tableName}\``);
      const rows = Array.isArray(rowsRaw) ? (rowsRaw as Array<Record<string, unknown>>) : [];
      if (rows.length > 0) {
        const cols = Object.keys(rows[0]).map((c) => `\`${c.replace(/`/g, '``')}\``).join(', ');
        for (const r of rows) {
          const values = Object.values(r).map(escapeSqlValue).join(', ');
          chunks.push(`INSERT INTO \`${tableName}\` (${cols}) VALUES (${values});\n`);
        }
        chunks.push('\n');
      }
    }

    chunks.push('SET FOREIGN_KEY_CHECKS=1;\n');
    const sqlBuf = Buffer.from(chunks.join(''), 'utf8');
    const gzBuf = zlib.gzipSync(sqlBuf, { level: 6 });

    fs.mkdirSync(path.dirname(params.outputFilePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(params.outputFilePath, gzBuf, { mode: 0o600 });
    const checksum = crypto.createHash('sha256').update(gzBuf).digest('hex');

    return { ok: true, sizeBytes: gzBuf.byteLength, checksum, tableCount };
  } catch (err) {
    try {
      if (fs.existsSync(params.outputFilePath)) fs.unlinkSync(params.outputFilePath);
    } catch {
      // ignore cleanup error
    }
    return {
      ok: false,
      sizeBytes: 0,
      checksum: '',
      tableCount: 0,
      error: err instanceof Error ? err.message : 'SQL backup export failed.',
    };
  } finally {
    if (conn) await conn.end().catch(() => {});
  }
}

export async function restoreDatabaseSqlDump(params: {
  dbName: string;
  inputFilePath: string;
}): Promise<{ ok: boolean; executedStatements: number; error?: string }> {
  const cfg = getProvisionDbConfig();
  if (!cfg.configured) {
    return { ok: false, executedStatements: 0, error: 'MySQL/MariaDB engine is not configured.' };
  }
  const dbCheck = validateSqlIdentifier(params.dbName);
  if (!dbCheck.valid) {
    return { ok: false, executedStatements: 0, error: dbCheck.error };
  }
  if (!fs.existsSync(params.inputFilePath)) {
    return { ok: false, executedStatements: 0, error: 'SQL backup archive not found on disk.' };
  }

  let conn: mysql.Connection | null = null;
  try {
    const rawGz = fs.readFileSync(params.inputFilePath);
    const sqlBuf = zlib.gunzipSync(rawGz, { maxOutputLength: 256 * 1024 * 1024 });
    const statements = splitSqlStatements(sqlBuf.toString('utf8'));
    if (statements.length === 0) {
      return { ok: false, executedStatements: 0, error: 'SQL backup archive contains no executable statements.' };
    }

    conn = await openAdminConnection(cfg);
    await conn.query(`USE \`${dbCheck.sanitized}\``);
    await conn.query('SET FOREIGN_KEY_CHECKS=0');
    let count = 0;
    for (const stmt of statements) {
      await conn.query(stmt);
      count += 1;
    }
    await conn.query('SET FOREIGN_KEY_CHECKS=1');

    return { ok: true, executedStatements: count };
  } catch (err) {
    return {
      ok: false,
      executedStatements: 0,
      error: err instanceof Error ? err.message : 'Failed to restore SQL backup.',
    };
  } finally {
    if (conn) {
      await conn.query('SET FOREIGN_KEY_CHECKS=1').catch(() => {});
      await conn.end().catch(() => {});
    }
  }
}
