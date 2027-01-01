import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import {
  AGENT_VERSION,
  apiJson,
  AUTH_EXIT_CODE,
  BACKUP_DIR_MODE,
  BACKUP_FILE_MODE,
  buildZipArchiveBuffer,
  ensureJavaServerJar,
  ensurePaperServerJar,
  executeOperation,
  extractZipArchiveSafely,
  formatVolumeAccessError,
  hasAcceptedEulaFile,
  isUnsafeArchivePath,
  isValidExistingJar,
  JAR_FILE_MODE,
  loadConfig,
  MUTABLE_FILE_MODE,
  parseDockerLogsBuffer,
  prepareServerVolume,
  processOperationBatch,
  resolveSafeServerPath,
  runDaemon,
  summarizeStartupLogs,
  syncEulaFile,
  validateAndBuildSafeContainerBody,
  validateControlPlaneUrl,
  validateDockerSocketPath,
  VOLUME_DIR_MODE,
  VOLUME_OWNER_UID,
  writeOwnedFileAtomic,
} from './agent.mjs';

function makeValidSpec(serverId = 42, root = '/var/lib/tm-hosting/servers') {
  return {
    containerName: `tm-srv-${serverId}`,
    Image: 'eclipse-temurin:21-jre',
    User: '1000:1000',
    WorkingDir: '/data',
    Cmd: ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui'],
    Env: [
      `TM_SERVER_ID=${serverId}`,
      'TM_EDITION=java',
      'TM_SOFTWARE=paper',
      'TM_MC_VERSION=1.21.4',
      'SERVER_PORT=25565',
      'SERVER_MEMORY=4096',
    ],
    ExposedPorts: { '25565/tcp': {} },
    HostConfig: {
      Privileged: false,
      Memory: 4096 * 1024 * 1024,
      MemorySwap: 4096 * 1024 * 1024,
      NanoCpus: 2_000_000_000,
      PidsLimit: 512,
      SecurityOpt: ['no-new-privileges:true'],
      CapDrop: ['ALL'],
      CapAdd: [],
      OomKillDisable: false,
      ReadonlyRootfs: false,
      NetworkMode: 'tm-isolated-net',
      Binds: [`${root}/tm-srv-${serverId}:/data:rw`],
      Mounts: [],
      Devices: [],
      PortBindings: { '25565/tcp': [{ HostIp: '0.0.0.0', HostPort: '25565' }] },
      RestartPolicy: { Name: 'on-failure', MaximumRetryCount: 3 },
    },
    Labels: {
      'tm.hosting.managed': 'true',
      'tm.hosting.server_id': String(serverId),
    },
  };
}

test('AGENT_VERSION matches package.json version', () => {
  const pkg = JSON.parse(fs.readFileSync(new URL('./package.json', import.meta.url), 'utf8'));
  assert.equal(AGENT_VERSION, pkg.version);
});

test('validateControlPlaneUrl enforces HTTPS and rejects plain HTTP', () => {
  assert.equal(validateControlPlaneUrl('https://panel.tmhost.example/'), 'https://panel.tmhost.example');
  assert.throws(() => validateControlPlaneUrl('http://panel.tmhost.example'), /HTTPS/i);
  assert.throws(() => validateControlPlaneUrl('https://user:pass@panel.tmhost.example'), /credentials/i);
  assert.equal(
    validateControlPlaneUrl('http://127.0.0.1:3000', { allowInsecureLocal: true }),
    'http://127.0.0.1:3000'
  );
  assert.throws(() => validateControlPlaneUrl('http://remote.example:3000', { allowInsecureLocal: true }), /HTTPS/i);
});

test('validateDockerSocketPath rejects TCP/HTTP endpoints and traversal', () => {
  assert.equal(validateDockerSocketPath('/var/run/docker.sock'), '/var/run/docker.sock');
  assert.throws(() => validateDockerSocketPath('tcp://0.0.0.0:2375'), /Unix socket/i);
  assert.throws(() => validateDockerSocketPath('http://127.0.0.1:2375'), /Unix socket/i);
  assert.throws(() => validateDockerSocketPath('/var/run/../docker.sock'), /traversal/i);
});

test('resolveSafeServerPath blocks traversal, symlink subdirs, and symlinked rootDir itself', () => {
  const tmpParent = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-agent-test-'));
  const realRoot = path.join(tmpParent, 'real-servers');
  const symlinkRoot = path.join(tmpParent, 'link-servers');
  const outsideDir = path.join(tmpParent, 'outside');
  try {
    fs.mkdirSync(realRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(realRoot, symlinkRoot);

    // Symlinked servers root directory MUST be rejected
    assert.throws(
      () => resolveSafeServerPath(5, 'server.properties', { serversRoot: symlinkRoot }),
      /Symbolic link rejected at servers root/i
    );

    // File path where servers root is a regular file MUST be rejected
    const fileRoot = path.join(tmpParent, 'not-a-dir');
    fs.writeFileSync(fileRoot, 'nope');
    assert.throws(
      () => resolveSafeServerPath(5, 'server.properties', { serversRoot: fileRoot }),
      /not a directory/i
    );

    const srvDir = path.join(realRoot, 'tm-srv-5');
    fs.mkdirSync(srvDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(srvDir, 'escape-link'));
    fs.symlinkSync('/nonexistent/target', path.join(srvDir, 'dangling-link'));

    const ok = resolveSafeServerPath(5, 'world/level.dat', { serversRoot: realRoot });
    assert.equal(ok.target, path.join(srvDir, 'world/level.dat'));

    assert.throws(() => resolveSafeServerPath(5, '../tm-srv-6/secret.yml', { serversRoot: realRoot }), /traversal/i);
    assert.throws(() => resolveSafeServerPath(5, 'bad\0file', { serversRoot: realRoot }), /Null byte/i);
    assert.throws(() => resolveSafeServerPath(5, 'escape-link/secret', { serversRoot: realRoot }), /Symbolic link/i);
    assert.throws(() => resolveSafeServerPath(5, 'dangling-link', { serversRoot: realRoot }), /Symbolic link/i);

    fs.symlinkSync(outsideDir, path.join(realRoot, 'tm-srv-9'));
    assert.throws(() => resolveSafeServerPath(9, 'server.properties', { serversRoot: realRoot }), /Symbolic link/i);
  } finally {
    fs.rmSync(tmpParent, { recursive: true, force: true });
  }
});

test('prepareServerVolume enforces CAP_CHOWN-only root:1000 0770 shared-group model without CAP_FOWNER or CAP_DAC_OVERRIDE', () => {
  const root = path.join(os.tmpdir(), 'tm-vol-unit');
  const newDir = path.join(root, 'tm-srv-10');

  // Case 1: brand-new directory created as root (0:0) with mode 0700 from UMask=0077
  // -> chmod 0770 runs BEFORE chown 0:1000 (no CAP_FOWNER required!)
  const callsOk = [];
  let stateOk = { exists: false, uid: 0, gid: 0, mode: 0o040700 };
  const resOk = prepareServerVolume(newDir, {
    serversRoot: root,
    processUid: 0,
    fsOps: {
      lstatSync: () => {
        if (!stateOk.exists) {
          const e = new Error('ENOENT');
          e.code = 'ENOENT';
          throw e;
        }
        return { isSymbolicLink: () => false, isDirectory: () => true, uid: stateOk.uid, gid: stateOk.gid, mode: stateOk.mode };
      },
      mkdirSync: (p, opts) => {
        callsOk.push(['mkdir', p, opts.mode]);
        stateOk = { exists: true, uid: 0, gid: 0, mode: 0o040700 }; // Simulate UMask=0077
      },
      chmodSync: (p, mode) => {
        callsOk.push(['chmod', p, mode]);
        assert.equal(stateOk.uid, 0, 'chmod must run while owned by root');
        stateOk.mode = 0o040000 | mode;
      },
      chownSync: (p, u, g) => {
        callsOk.push(['chown', p, u, g]);
        stateOk.uid = u;
        stateOk.gid = g;
      },
      rmSync: (p) => callsOk.push(['rm', p]),
    },
  });
  assert.equal(resOk.created, true);
  assert.equal(resOk.modeWarning, null);
  assert.deepEqual(callsOk, [
    ['mkdir', newDir, VOLUME_DIR_MODE],
    ['chmod', newDir, VOLUME_DIR_MODE],
    ['chown', newDir, VOLUME_OWNER_UID, 1000],
  ]);

  // Case 2: chown fails on newly created directory -> error thrown AND rmSync cleans up
  const callsFailNew = [];
  let stateNew = { exists: false, uid: 0, gid: 0, mode: 0o040700 };
  assert.throws(
    () =>
      prepareServerVolume(newDir, {
        serversRoot: root,
        processUid: 0,
        fsOps: {
          lstatSync: () => {
            if (!stateNew.exists) {
              const e = new Error('ENOENT');
              e.code = 'ENOENT';
              throw e;
            }
            return { isSymbolicLink: () => false, isDirectory: () => true, uid: stateNew.uid, gid: stateNew.gid, mode: stateNew.mode };
          },
          mkdirSync: (p) => {
            callsFailNew.push(['mkdir', p]);
            stateNew.exists = true;
          },
          chmodSync: (p, mode) => {
            callsFailNew.push(['chmod', p, mode]);
            stateNew.mode = 0o040000 | mode;
          },
          chownSync: () => {
            callsFailNew.push(['chown']);
            throw new Error('EPERM: operation not permitted');
          },
          rmSync: (p) => callsFailNew.push(['rm', p]),
        },
      }),
    /EPERM/
  );
  assert.deepEqual(callsFailNew[callsFailNew.length - 1], ['rm', newDir]);

  // Case 3: pre-existing root-owned 0750 dir -> chmod 0770 BEFORE chown 0:1000; on chown failure NEVER deletes dir
  const callsFailExisting = [];
  assert.throws(
    () =>
      prepareServerVolume(newDir, {
        serversRoot: root,
        processUid: 0,
        fsOps: {
          lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, uid: 0, gid: 0, mode: 0o040750 }),
          mkdirSync: () => callsFailExisting.push(['mkdir']),
          chmodSync: (p, mode) => callsFailExisting.push(['chmod', p, mode]),
          chownSync: () => {
            callsFailExisting.push(['chown']);
            throw new Error('EPERM');
          },
          rmSync: () => callsFailExisting.push(['rm']),
        },
      }),
    /EPERM/
  );
  assert.equal(callsFailExisting.some((c) => c[0] === 'rm'), false);
  assert.deepEqual(callsFailExisting[0], ['chmod', newDir, 0o770]);

  // Case 4: already normalized 0:1000 0770 dir -> skips BOTH chmodSync and chownSync (idempotent)
  const callsNormalized = [];
  const resNormalized = prepareServerVolume(path.join(root, 'tm-srv-6'), {
    serversRoot: root,
    processUid: 0,
    fsOps: {
      lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, uid: 0, gid: 1000, mode: 0o040770 }),
      mkdirSync: () => callsNormalized.push(['mkdir']),
      chmodSync: () => callsNormalized.push(['chmod']),
      chownSync: () => callsNormalized.push(['chown']),
      rmSync: () => callsNormalized.push(['rm']),
    },
  });
  assert.equal(resNormalized.created, false);
  assert.deepEqual(callsNormalized, []);

  // Case 5 (Regression — Boxd VPS tm-srv-6): pre-existing boxd:boxd (1000:1000) dir with mode 0750
  // -> MUST chown(0, 1000) FIRST (uses CAP_CHOWN only), THEN chmod(0770) as owner 0 (zero CAP_FOWNER!)
  const callsBoxd1000 = [];
  let state1000 = { uid: 1000, gid: 1000, mode: 0o040750 };
  const dir6 = path.join(root, 'tm-srv-6');
  const resBoxd1000 = prepareServerVolume(dir6, {
    serversRoot: root,
    processUid: 0,
    fsOps: {
      lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, ...state1000 }),
      mkdirSync: () => callsBoxd1000.push(['mkdir']),
      chmodSync: (p, mode) => {
        if (state1000.uid !== 0) {
          const e = new Error('EPERM: operation not permitted (missing CAP_FOWNER)');
          e.code = 'EPERM';
          throw e;
        }
        callsBoxd1000.push(['chmod', p, mode]);
        state1000.mode = 0o040000 | mode;
      },
      chownSync: (p, u, g) => {
        callsBoxd1000.push(['chown', p, u, g]);
        state1000.uid = u;
        state1000.gid = g;
      },
      rmSync: () => callsBoxd1000.push(['rm']),
    },
  });
  assert.equal(resBoxd1000.created, false);
  assert.deepEqual(callsBoxd1000, [
    ['chown', dir6, 0, 1000],
    ['chmod', dir6, 0o770],
  ]);

  // Case 6 (Regression — Boxd VPS): pre-existing boxd:boxd (1001:1001) dir with mode 0750 or 0700
  // -> chown(0, 1000) FIRST, then chmod(0770) as owner 0, never recursive, never deletes data
  for (const startMode of [0o040750, 0o040700]) {
    const callsBoxd1001 = [];
    let state1001 = { uid: 1001, gid: 1001, mode: startMode };
    const resBoxd1001 = prepareServerVolume(dir6, {
      serversRoot: root,
      processUid: 0,
      fsOps: {
        lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, ...state1001 }),
        mkdirSync: () => callsBoxd1001.push(['mkdir']),
        chmodSync: (p, mode) => {
          if (state1001.uid !== 0) {
            const e = new Error('EPERM: operation not permitted');
            e.code = 'EPERM';
            throw e;
          }
          callsBoxd1001.push(['chmod', p, mode]);
          state1001.mode = 0o040000 | mode;
        },
        chownSync: (p, u, g) => {
          callsBoxd1001.push(['chown', p, u, g]);
          state1001.uid = u;
          state1001.gid = g;
        },
        rmSync: () => callsBoxd1001.push(['rm']),
      },
    });
    assert.equal(resBoxd1001.created, false);
    assert.deepEqual(callsBoxd1001, [
      ['chown', dir6, 0, 1000],
      ['chmod', dir6, 0o770],
    ]);
  }

  // Case 7: insecure pre-existing boxd:boxd modes (0777, 0755, 0500, 4750, 2770)
  // -> MUST reject BEFORE calling chownSync or chmodSync and NEVER delete existing dir
  for (const badMode of [0o040777, 0o040755, 0o040500, 0o044750, 0o042770]) {
    const callsBad = [];
    assert.throws(
      () =>
        prepareServerVolume(dir6, {
          serversRoot: root,
          processUid: 0,
          fsOps: {
            lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, uid: 1001, gid: 1001, mode: badMode }),
            mkdirSync: () => callsBad.push(['mkdir']),
            chmodSync: () => callsBad.push(['chmod']),
            chownSync: () => callsBad.push(['chown']),
            rmSync: () => callsBad.push(['rm']),
          },
        }),
      /unsafe or incompatible mode.*sudo chown 0:1000.*sudo chmod 0770/
    );
    assert.deepEqual(callsBad, []);
  }
});

test('validateAndBuildSafeContainerBody accepts valid spec and rejects host/escape attempts', () => {
  const valid = validateAndBuildSafeContainerBody(makeValidSpec(42), 42);
  assert.equal(valid.containerName, 'tm-srv-42');
  assert.equal(valid.body.HostConfig.Privileged, false);
  assert.deepEqual(valid.body.HostConfig.Binds, ['/var/lib/tm-hosting/servers/tm-srv-42:/data:rw']);

  const badCases = [
    ['arbitrary root mount', (s) => { s.HostConfig.Binds = ['/:/host:rw']; }],
    ['docker.sock mount', (s) => { s.HostConfig.Binds = ['/var/run/docker.sock:/var/run/docker.sock']; }],
    ['other server mount', (s) => { s.HostConfig.Binds = ['/var/lib/tm-hosting/servers/tm-srv-1:/data:rw']; }],
    ['extra bind', (s) => { s.HostConfig.Binds.push('/etc/shadow:/shadow:ro'); }],
    ['Mounts array injection', (s) => { s.HostConfig.Mounts = [{ Type: 'bind', Source: '/', Target: '/host' }]; }],
    ['VolumesFrom injection', (s) => { s.HostConfig.VolumesFrom = ['victim']; }],
    ['Devices injection', (s) => { s.HostConfig.Devices = [{ PathOnHost: '/dev/sda', PathInContainer: '/dev/sda' }]; }],
    ['Privileged true', (s) => { s.HostConfig.Privileged = true; }],
    ['NetworkMode host', (s) => { s.HostConfig.NetworkMode = 'host'; }],
    ['PidMode host', (s) => { s.HostConfig.PidMode = 'host'; }],
    ['IpcMode host', (s) => { s.HostConfig.IpcMode = 'host'; }],
    ['CapAdd NET_ADMIN', (s) => { s.HostConfig.CapAdd = ['NET_ADMIN']; }],
    ['CapDrop removed', (s) => { s.HostConfig.CapDrop = []; }],
    ['SecurityOpt tampered', (s) => { s.HostConfig.SecurityOpt = ['apparmor=unconfined']; }],
    ['root user', (s) => { s.User = '0:0'; }],
    ['unapproved image', (s) => { s.Image = 'ubuntu:latest'; }],
    ['disallowed env', (s) => { s.Env.push('LD_PRELOAD=/evil.so'); }],
    ['port 22 binding', (s) => { s.ExposedPorts = { '22/tcp': {} }; s.HostConfig.PortBindings = { '22/tcp': [{ HostIp: '0.0.0.0', HostPort: '22' }] }; }],
    ['mismatched server label', (s) => { s.Labels['tm.hosting.server_id'] = '999'; }],
  ];

  for (const [name, mutate] of badCases) {
    const spec = makeValidSpec(42);
    mutate(spec);
    assert.throws(() => validateAndBuildSafeContainerBody(spec, 42), `Expected throw for ${name}`);
  }
});

test('executeOperation cleans up newly created volume if Docker create fails', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-cleanup-test-'));
  try {
    const failingDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath.startsWith('/images/')) {
        return { status: 200, json: { Id: 'sha256:abc' } };
      }
      if (method === 'POST' && apiPath.startsWith('/containers/create')) {
        return { status: 500, json: { message: 'image pull error' } };
      }
      return { status: 404, json: {} };
    };
    const res = await executeOperation(
      { operationType: 'server.create', serverId: 12, payload: { serverId: 12, containerSpec: makeValidSpec(12, tmpRoot) } },
      { serversRoot: tmpRoot, dockerRequest: failingDocker, skipOwnership: true }
    );
    assert.equal(res.status, 'failed');
    assert.match(res.resultMessage, /image pull error/i);
    // Newly created incomplete directory must have been cleaned up
    assert.equal(fs.existsSync(path.join(tmpRoot, 'tm-srv-12')), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('apiJson sets redirect:error, rejects 3xx redirects without retrying, retries 503, skips 401, and enforces timeouts', async () => {
  let seenRedirectOption = null;
  let attempts302 = 0;
  let attempts503 = 0;
  let attempts401 = 0;

  const server = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      attempts302++;
      res.writeHead(302, { Location: 'https://evil.example/steal' });
      res.end();
      return;
    }
    if (req.url === '/flaky') {
      attempts503++;
      if (attempts503 < 3) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'temporarily unavailable' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    if (req.url === '/revoked') {
      attempts401++;
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'revoked' }));
      return;
    }
    if (req.url === '/slow') {
      setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ late: true }));
      }, 400);
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const spyFetch = (url, opts) => {
    seenRedirectOption = opts.redirect;
    return fetch(url, opts);
  };
  try {
    await assert.rejects(
      () => apiJson(baseUrl, '/redirect', { method: 'GET' }, { allowInsecureLocal: true, fetchImpl: spyFetch, maxRetries: 2, baseDelayMs: 10, timeoutMs: 1000 }),
      /redirect/i
    );
    assert.equal(seenRedirectOption, 'error');
    assert.equal(attempts302, 1);

    const ok = await apiJson(baseUrl, '/flaky', { method: 'GET' }, { allowInsecureLocal: true, maxRetries: 2, baseDelayMs: 20, timeoutMs: 1000 });
    assert.deepEqual(ok, { ok: true });
    assert.equal(attempts503, 3);

    await assert.rejects(
      () => apiJson(baseUrl, '/revoked', { method: 'GET' }, { allowInsecureLocal: true, maxRetries: 2, baseDelayMs: 20, timeoutMs: 1000 }),
      /revoked/i
    );
    assert.equal(attempts401, 1);

    await assert.rejects(
      () => apiJson(baseUrl, '/slow', { method: 'GET' }, { allowInsecureLocal: true, maxRetries: 0, timeoutMs: 80 }),
      /timed out|abort/i
    );
  } finally {
    server.close();
  }
});

test('processOperationBatch continues after one failed /result POST and stops immediately on 401/403', async () => {
  const reportedIds = [];
  const res = await processOperationBatch(
    [{ id: 1 }, { id: 2 }, { id: 3 }],
    {
      logger: { error: () => {} },
      executeOperation: async (op) => ({ status: 'completed', exitCode: 0, resultMessage: `ok ${op.id}` }),
      reportResult: async (op) => {
        if (op.id === 1) throw new Error('temporary network failure');
        reportedIds.push(op.id);
      },
    }
  );
  assert.deepEqual(reportedIds, [2, 3]);
  assert.equal(res.reported, 2);
  assert.equal(res.failedReports, 1);
  assert.equal(res.authFailed, false);

  const authReported = [];
  const authRes = await processOperationBatch(
    [{ id: 10 }, { id: 11 }],
    {
      logger: { error: () => {} },
      executeOperation: async () => ({ status: 'completed', exitCode: 0, resultMessage: 'ok' }),
      reportResult: async (op) => {
        if (op.id === 10) {
          const err = new Error('revoked');
          err.status = 401;
          throw err;
        }
        authReported.push(op.id);
      },
    }
  );
  assert.equal(authRes.authFailed, true);
  assert.deepEqual(authReported, []);
});

test('runDaemon clears intervals and exits with code 78 when token receives 401/403', async () => {
  const cleared = [];
  let nextTimerId = 1;
  let exitCode = null;

  const daemon = await runDaemon({
    config: { panelUrl: 'https://panel.example', nodeId: 1, agentToken: `tmnode_${'a'.repeat(64)}` },
    checkDocker: async () => ({ healthy: true, version: '27.0.1', containerCount: 0, runningContainers: 0 }),
    setInterval: () => nextTimerId++,
    clearInterval: (id) => cleared.push(id),
    exitFn: (code) => { exitCode = code; },
    logger: { log: () => {}, error: () => {} },
    apiJson: async (_url, apiPath) => {
      if (apiPath === '/api/agent/heartbeat') return { ok: true };
      const err = new Error('revoked token');
      err.status = 401;
      throw err;
    },
  });

  await daemon.pollOperations();
  assert.equal(exitCode, AUTH_EXIT_CODE);
  assert.deepEqual(cleared.sort(), [1, 2]);
});

test('loadConfig rejects insecure file permissions (0644) and plain HTTP panelUrl', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-cfg-test-'));
  const cfgPath = path.join(dir, 'config.json');
  try {
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({ panelUrl: 'https://panel.example', nodeId: 1, agentToken: `tmnode_${'a'.repeat(64)}` }),
      { mode: 0o644 }
    );
    fs.chmodSync(cfgPath, 0o644);
    assert.throws(() => loadConfig(cfgPath), /Insecure permissions/i);

    fs.chmodSync(cfgPath, 0o600);
    assert.equal(loadConfig(cfgPath).nodeId, 1);

    fs.writeFileSync(
      cfgPath,
      JSON.stringify({ panelUrl: 'http://panel.example', nodeId: 1, agentToken: `tmnode_${'a'.repeat(64)}` }),
      { mode: 0o600 }
    );
    fs.chmodSync(cfgPath, 0o600);
    assert.throws(() => loadConfig(cfgPath), /HTTPS/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('install.sh and tm-node-agent.service enforce CAP_CHOWN-only, SupplementaryGroups=1000, drop-in cleanup, CapEff=0x1 check, static version parsing, and exit code 78', () => {
  const dir = path.dirname(new URL(import.meta.url).pathname);
  const installer = path.resolve(dir, 'install.sh');
  const unitFile = path.resolve(dir, 'tm-node-agent.service');
  const agentFile = path.resolve(dir, 'agent.mjs');

  execFileSync('bash', ['-n', installer]);
  const sh = fs.readFileSync(installer, 'utf8');
  const unit = fs.readFileSync(unitFile, 'utf8');

  // Must grant ONLY CAP_CHOWN, add SupplementaryGroups=1000, and prevent restart loop on 78
  for (const content of [sh, unit]) {
    assert.match(content, /^CapabilityBoundingSet=CAP_CHOWN$/m);
    assert.match(content, /^AmbientCapabilities=$/m);
    assert.match(content, /^SupplementaryGroups=1000$/m);
    assert.match(content, /^RestartPreventExitStatus=78$/m);
    assert.match(content, /^ProtectHome=true$/m);
    assert.match(content, /^NoNewPrivileges=true$/m);
    assert.match(content, /^RestrictSUIDSGID=true$/m);
  }

  // Must never grant CAP_FOWNER or CAP_DAC_OVERRIDE in unit configuration
  assert.equal(/^CapabilityBoundingSet=.*(?:CAP_FOWNER|CAP_DAC_OVERRIDE|CAP_DAC_READ_SEARCH)/m.test(sh), false);
  assert.equal(/^CapabilityBoundingSet=.*(?:CAP_FOWNER|CAP_DAC_OVERRIDE|CAP_DAC_READ_SEARCH)/m.test(unit), false);

  // Must remove unsafe permissions.conf drop-in, scan remaining drop-ins, and verify CapEff=0x1
  assert.match(sh, /DROPIN_DIR="\/etc\/systemd\/system\/tm-node-agent\.service\.d"/);
  assert.match(sh, /rm -f "\$DROPIN_DIR\/permissions\.conf"/);
  assert.match(sh, /CAP_FOWNER\|CAP_DAC_OVERRIDE\|CAP_DAC_READ_SEARCH/);
  assert.match(sh, /CAP_EFF_NORM.*!= "1"/);

  // Must NOT dynamically import downloaded agent.mjs
  assert.equal(/import\s*\{\s*AGENT_VERSION/.test(sh), false);
  // Must forbid redirects and enforce TLS 1.2+
  assert.match(sh, /--proto '=https' --tlsv1\.2 --max-redirs 0/);
  // Must support safe restart & rollback on upgrade
  assert.match(sh, /systemctl restart tm-node-agent/);
  assert.match(sh, /agent\.mjs\.prev/);

  // Verify the exact static regex used by install.sh parses AGENT_VERSION cleanly
  const src = fs.readFileSync(agentFile, 'utf8');
  const match = src.match(/^export\s+const\s+AGENT_VERSION\s*=\s*['"](\d+\.\d+\.\d+)['"];?$/m);
  assert.ok(match);
  assert.equal(match[1], AGENT_VERSION);
});

test('server.create verifies image exists locally before touching disk or creating container', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-missing-img-'));
  try {
    const calls = [];
    const mockDocker = async (method, apiPath) => {
      calls.push(`${method} ${apiPath}`);
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') return { status: 404, json: {} };
      if (method === 'GET' && apiPath.startsWith('/images/')) return { status: 404, json: { message: 'No such image' } };
      return { status: 500, json: { message: 'unexpected call' } };
    };
    const spec = makeValidSpec(2, tmpRoot);
    spec.Image = 'eclipse-temurin:25-jre';
    const res = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: mockDocker, skipOwnership: true }
    );
    assert.equal(res.status, 'failed');
    assert.match(res.resultMessage, /eclipse-temurin:25-jre/);
    assert.match(res.resultMessage, /docker pull/i);
    assert.equal(calls.some((c) => c.startsWith('POST /containers/create')), false);
    assert.equal(fs.existsSync(path.join(tmpRoot, 'tm-srv-2')), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('server.create succeeds when image exists and preserves labels, limits, isolation, and volume security', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-create-ok-'));
  try {
    let createdBody = null;
    const validId = 'deadbeef'.repeat(8);
    const mockDocker = async (method, apiPath, body) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') return { status: 404, json: {} };
      if (method === 'GET' && apiPath === `/images/${encodeURIComponent('eclipse-temurin:25-jre')}/json`) {
        return { status: 200, json: { Id: 'sha256:temurin25' } };
      }
      if (method === 'POST' && apiPath === '/containers/create?name=tm-srv-2') {
        createdBody = body;
        return { status: 201, json: { Id: validId } };
      }
      return { status: 404, json: {} };
    };
    const spec = makeValidSpec(2, tmpRoot);
    spec.Image = 'eclipse-temurin:25-jre';
    const res = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: mockDocker, skipOwnership: true, skipJarInstall: true }
    );
    assert.equal(res.status, 'completed');
    assert.equal(res.exitCode, 0);
    assert.equal(res.meta.containerId, validId);
    assert.equal(res.meta.containerName, 'tm-srv-2');
    assert.equal(res.meta.serverStatus, 'offline');
    assert.equal(createdBody.Image, 'eclipse-temurin:25-jre');
    assert.deepEqual(createdBody.Cmd, ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui']);
    assert.equal(createdBody.User, '1000:1000');
    assert.equal(createdBody.Labels['tm.hosting.managed'], 'true');
    assert.equal(createdBody.Labels['tm.hosting.server_id'], '2');
    assert.equal(createdBody.HostConfig.NetworkMode, 'tm-isolated-net');
    assert.deepEqual(createdBody.HostConfig.CapDrop, ['ALL']);
    assert.equal(createdBody.HostConfig.Privileged, false);
    assert.ok(createdBody.HostConfig.Memory > 0);
    assert.ok(createdBody.HostConfig.NanoCpus > 0);
    assert.ok(createdBody.HostConfig.PidsLimit >= 64);
    assert.equal(fs.existsSync(path.join(tmpRoot, 'tm-srv-2')), true);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('server.create is idempotent for existing owned containers with Cmd and 409 races, and rejects unmanaged or Cmd=null collisions', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-idemp-'));
  try {
    const existingId = '12345678'.repeat(8);
    let createCalls = 0;
    const alreadyExistsDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') {
        return {
          status: 200,
          json: {
            Id: existingId,
            State: { Running: false },
            Config: {
              Cmd: ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui'],
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '2' },
            },
          },
        };
      }
      if (method === 'POST' && apiPath.startsWith('/containers/create')) createCalls++;
      return { status: 404, json: {} };
    };
    const spec = makeValidSpec(2, tmpRoot);
    spec.Image = 'eclipse-temurin:25-jre';
    const res1 = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: alreadyExistsDocker, skipOwnership: true, skipJarInstall: true }
    );
    assert.equal(res1.status, 'completed');
    assert.equal(res1.meta.containerId, existingId);
    assert.equal(res1.meta.serverStatus, 'offline');
    assert.equal(createCalls, 0);

    // Unmanaged container sharing tm-srv-2 name must be rejected
    const unmanagedDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') {
        return {
          status: 200,
          json: { Id: existingId, State: { Running: true }, Config: { Labels: { 'tm.hosting.server_id': '999' } } },
        };
      }
      return { status: 404, json: {} };
    };
    const res2 = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: unmanagedDocker, skipOwnership: true, skipJarInstall: true }
    );
    assert.equal(res2.status, 'failed');
    assert.match(res2.resultMessage, /unmanaged or cross-server/i);

    // Existing container with Cmd=null must NOT be silently adopted as healthy
    const nullCmdDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') {
        return {
          status: 200,
          json: {
            Id: existingId,
            State: { Running: false, ExitCode: 0 },
            Config: {
              Cmd: null,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '2' },
            },
          },
        };
      }
      return { status: 404, json: {} };
    };
    const resNull = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: nullCmdDocker, skipOwnership: true, skipJarInstall: true }
    );
    assert.equal(resNull.status, 'failed');
    assert.match(resNull.resultMessage, /Cmd=null/i);
    assert.match(resNull.resultMessage, /server\.repair/i);

    // 409 race condition: container appears between initial check and POST /containers/create
    const volDir = path.join(tmpRoot, 'tm-srv-2');
    fs.mkdirSync(volDir, { mode: 0o750 });
    fs.writeFileSync(path.join(volDir, 'world.dat'), 'keep');
    let inspectCount = 0;
    const raceDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-2/json') {
        inspectCount++;
        if (inspectCount === 1) return { status: 404, json: {} };
        return {
          status: 200,
          json: {
            Id: existingId,
            State: { Running: true },
            Config: {
              Cmd: ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui'],
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '2' },
            },
          },
        };
      }
      if (method === 'GET' && apiPath.startsWith('/images/')) return { status: 200, json: {} };
      if (method === 'POST' && apiPath.startsWith('/containers/create')) {
        return { status: 409, json: { message: 'Conflict. The container name "/tm-srv-2" is already in use.' } };
      }
      return { status: 404, json: {} };
    };
    const res3 = await executeOperation(
      { operationType: 'server.create', serverId: 2, payload: { serverId: 2, containerSpec: spec } },
      { serversRoot: tmpRoot, dockerRequest: raceDocker, skipOwnership: true, skipJarInstall: true }
    );
    assert.equal(res3.status, 'completed');
    assert.equal(res3.meta.containerId, existingId);
    assert.equal(res3.meta.serverStatus, 'running');
    // Existing server volume data must remain intact
    assert.equal(fs.readFileSync(path.join(volDir, 'world.dat'), 'utf8'), 'keep');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('server.start blocks Cmd=null, missing JAR, unaccepted EULA, catches early exits with log tail, and confirms running', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-start-life-'));
  try {
    const validId = 'cafebabe'.repeat(8);
    const validCmd = ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui'];
    const srvDir = path.join(tmpRoot, 'tm-srv-5');
    fs.mkdirSync(srvDir, { mode: 0o750 });

    // Case 1: missing container
    const rMissing = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerName: 'tm-srv-5' } },
      { serversRoot: tmpRoot, dockerRequest: async () => ({ status: 404, json: {} }) }
    );
    assert.equal(rMissing.status, 'failed');
    assert.match(rMissing.resultMessage, /retry provisioning/i);

    // Case 2: Cmd=null container (exact tm-srv-5 bug!)
    const nullCmdDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === `/containers/${validId}/json`) {
        return {
          status: 200,
          json: {
            Id: validId,
            State: { Running: false, ExitCode: 0 },
            Config: {
              Image: 'eclipse-temurin:21-jre',
              Cmd: null,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '5' },
            },
          },
        };
      }
      return { status: 404, json: {} };
    };
    const rNullCmd = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerId: validId } },
      { serversRoot: tmpRoot, dockerRequest: nullCmdDocker, skipOwnership: true }
    );
    assert.equal(rNullCmd.status, 'failed');
    assert.equal(rNullCmd.exitCode, 78);
    assert.match(rNullCmd.resultMessage, /Cmd=null/i);
    assert.match(rNullCmd.resultMessage, /Repair Container/i);

    // Case 3: Missing server.jar blocked before calling Docker start
    const validContainerDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === `/containers/${validId}/json`) {
        return {
          status: 200,
          json: {
            Id: validId,
            State: { Running: false, ExitCode: 0 },
            Config: {
              Image: 'eclipse-temurin:21-jre',
              Cmd: validCmd,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '5' },
            },
          },
        };
      }
      throw new Error(`Unexpected Docker call: ${method} ${apiPath}`);
    };
    const rNoJar = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerId: validId, eulaAccepted: true } },
      { serversRoot: tmpRoot, dockerRequest: validContainerDocker, skipOwnership: true, minJarBytes: 16 }
    );
    assert.equal(rNoJar.status, 'failed');
    assert.match(rNoJar.resultMessage, /server\.jar/i);

    // Place valid fake JAR bytes (ZIP magic header PK\x03\x04)
    const fakeJar = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(64, 0x41)]);
    fs.writeFileSync(path.join(srvDir, 'server.jar'), fakeJar);

    // Case 4: EULA not accepted -> never creates eula.txt, refuses start
    const rNoEula = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerId: validId, eulaAccepted: false } },
      { serversRoot: tmpRoot, dockerRequest: validContainerDocker, skipOwnership: true, minJarBytes: 16 }
    );
    assert.equal(rNoEula.status, 'failed');
    assert.match(rNoEula.resultMessage, /EULA/i);
    assert.equal(fs.existsSync(path.join(srvDir, 'eula.txt')), false);

    // Case 5: Docker start succeeds (204), container exits during startup health check with log tail
    const makeMuxFrame = (stream, text) => {
      const data = Buffer.from(text, 'utf8');
      const hdr = Buffer.alloc(8);
      hdr[0] = stream;
      hdr.writeUInt32BE(data.length, 4);
      return Buffer.concat([hdr, data]);
    };
    const streamedLines = [];
    let exitedCalls = 0;
    const exitedDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === `/containers/${validId}/json`) {
        exitedCalls++;
        return {
          status: 200,
          json: {
            Id: validId,
            State: { Running: exitedCalls === 2, ExitCode: 1 },
            Config: {
              Image: 'eclipse-temurin:21-jre',
              Cmd: validCmd,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '5' },
            },
          },
        };
      }
      if (method === 'POST' && apiPath === `/containers/${validId}/start`) return { status: 204, json: null };
      if (method === 'GET' && apiPath.startsWith(`/containers/${validId}/logs`)) {
        const buf = Buffer.concat([
          makeMuxFrame(1, '[Server thread/INFO]: Starting minecraft server\n'),
          makeMuxFrame(2, '[Server thread/ERROR]: You need to agree to the EULA in order to run the server.\n'),
        ]);
        return { status: 200, text: '', buffer: buf };
      }
      return { status: 404, json: {} };
    };
    const rExited = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerId: validId, eulaAccepted: true } },
      {
        serversRoot: tmpRoot,
        dockerRequest: exitedDocker,
        skipOwnership: true,
        minJarBytes: 16,
        startupCheckDelaysMs: [0],
        onConsoleLine: async (srvId, line) => streamedLines.push({ srvId, line }),
      }
    );
    assert.equal(rExited.status, 'failed');
    assert.equal(rExited.meta.serverStatus, 'offline');
    assert.match(rExited.resultMessage, /EULA/i);
    assert.equal(hasAcceptedEulaFile(srvDir), true);
    assert.ok(streamedLines.some((l) => l.srvId === 5 && l.line.includes('EULA')));

    // Case 6: Container confirmed running after full startup health check with "Done (" log
    let runCalls = 0;
    const runningDocker = async (method, apiPath) => {
      if (method === 'GET' && apiPath === `/containers/${validId}/json`) {
        runCalls++;
        return {
          status: 200,
          json: {
            Id: validId,
            State: { Running: runCalls >= 2, ExitCode: 0 },
            Config: {
              Image: 'eclipse-temurin:21-jre',
              Cmd: validCmd,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '5' },
            },
          },
        };
      }
      if (method === 'POST' && apiPath === `/containers/${validId}/start`) return { status: 204, json: null };
      if (method === 'GET' && apiPath.startsWith(`/containers/${validId}/logs`)) {
        return { status: 200, buffer: makeMuxFrame(1, '[Server thread/INFO]: Done (2.341s)! For help, type "help"\n') };
      }
      return { status: 404, json: {} };
    };
    const rRunning = await executeOperation(
      { operationType: 'server.start', serverId: 5, payload: { serverId: 5, containerId: validId, eulaAccepted: true } },
      {
        serversRoot: tmpRoot,
        dockerRequest: runningDocker,
        skipOwnership: true,
        minJarBytes: 16,
        startupCheckDelaysMs: [0],
      }
    );
    assert.equal(rRunning.status, 'completed');
    assert.equal(rRunning.meta.serverStatus, 'running');
    assert.match(rRunning.resultMessage, /Done \(2\.341s\)!/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('validateAndBuildSafeContainerBody rejects missing Cmd, shell injection, and excessive -Xmx', () => {
  const noCmd = makeValidSpec(5);
  delete noCmd.Cmd;
  assert.throws(() => validateAndBuildSafeContainerBody(noCmd, 5), /Cmd/i);

  const nullCmd = makeValidSpec(5);
  nullCmd.Cmd = null;
  assert.throws(() => validateAndBuildSafeContainerBody(nullCmd, 5), /Cmd/i);

  const shellCmd = makeValidSpec(5);
  shellCmd.Cmd = ['/bin/sh', '-c', 'java -jar server.jar'];
  assert.throws(() => validateAndBuildSafeContainerBody(shellCmd, 5), /Cmd/i);

  const hugeHeap = makeValidSpec(5);
  hugeHeap.Cmd = ['java', '-Xms256M', '-Xmx4096M', '-jar', 'server.jar', '--nogui'];
  assert.throws(() => validateAndBuildSafeContainerBody(hugeHeap, 5), /headroom/i);

  const ok = validateAndBuildSafeContainerBody(makeValidSpec(5), 5);
  assert.deepEqual(ok.body.Cmd, ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui']);
});

test('ensurePaperServerJar verifies official PaperMC v3 host, SHA-256, and ZIP magic bytes', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-paper-'));
  try {
    const validJarBytes = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(128, 0x2a)]);
    const validSha = crypto.createHash('sha256').update(validJarBytes).digest('hex');

    // Happy path
    const okFetch = async (url) => {
      if (String(url).includes('/builds')) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: 194,
              channel: 'STABLE',
              downloads: {
                'server:default': {
                  url: 'https://fill-data.papermc.io/v1/objects/abc/paper-1.21.4-194.jar',
                  checksums: { sha256: validSha },
                },
              },
            },
          ],
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => String(validJarBytes.length) },
        arrayBuffer: async () => validJarBytes,
      };
    };
    const rOk = await ensurePaperServerJar(tmpDir, '1.21.4', {
      fetchFn: okFetch,
      skipOwnership: true,
      minBytes: 16,
    });
    assert.equal(rOk.downloaded, true);
    assert.equal(rOk.build, 194);
    assert.equal(isValidExistingJar(tmpDir, { minBytes: 16 }), true);

    // Idempotent: skips re-download when existing valid JAR is present
    const rCached = await ensurePaperServerJar(tmpDir, '1.21.4', {
      fetchFn: async () => {
        throw new Error('Should not re-download valid server.jar');
      },
      skipOwnership: true,
      minBytes: 16,
    });
    assert.equal(rCached.downloaded, false);
    assert.equal(rCached.reason, 'existing_valid');

    // Rejects SHA-256 mismatch
    const badShaDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-paper-badsha-'));
    try {
      const badShaFetch = async (url) => {
        if (String(url).includes('/builds')) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              {
                id: 194,
                channel: 'STABLE',
                downloads: {
                  'server:default': {
                    url: 'https://fill-data.papermc.io/v1/objects/abc/paper.jar',
                    checksums: { sha256: '0'.repeat(64) },
                  },
                },
              },
            ],
          };
        }
        return { ok: true, status: 200, headers: { get: () => '132' }, arrayBuffer: async () => validJarBytes };
      };
      await assert.rejects(
        () => ensurePaperServerJar(badShaDir, '1.21.4', { fetchFn: badShaFetch, skipOwnership: true, minBytes: 16 }),
        /SHA-256 mismatch/i
      );
      assert.equal(fs.existsSync(path.join(badShaDir, 'server.jar')), false);
    } finally {
      fs.rmSync(badShaDir, { recursive: true, force: true });
    }

    // Rejects non-ZIP HTML error page even if checksum matches
    const htmlDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-paper-html-'));
    try {
      const htmlBuf = Buffer.from('<!doctype html><html>error</html>'.repeat(4));
      const htmlSha = crypto.createHash('sha256').update(htmlBuf).digest('hex');
      const htmlFetch = async (url) => {
        if (String(url).includes('/builds')) {
          return {
            ok: true,
            status: 200,
            json: async () => [
              {
                id: 194,
                channel: 'STABLE',
                downloads: {
                  'server:default': {
                    url: 'https://fill-data.papermc.io/v1/objects/abc/paper.jar',
                    checksums: { sha256: htmlSha },
                  },
                },
              },
            ],
          };
        }
        return { ok: true, status: 200, headers: { get: () => String(htmlBuf.length) }, arrayBuffer: async () => htmlBuf };
      };
      await assert.rejects(
        () => ensurePaperServerJar(htmlDir, '1.21.4', { fetchFn: htmlFetch, skipOwnership: true, minBytes: 16 }),
        /magic bytes/i
      );
    } finally {
      fs.rmSync(htmlDir, { recursive: true, force: true });
    }

    // Rejects untrusted download host
    const evilDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-paper-evil-'));
    try {
      const evilFetch = async () => ({
        ok: true,
        status: 200,
        json: async () => [
          {
            id: 194,
            channel: 'STABLE',
            downloads: {
              'server:default': {
                url: 'https://evil.example/paper.jar',
                checksums: { sha256: validSha },
              },
            },
          },
        ],
      });
      await assert.rejects(
        () => ensurePaperServerJar(evilDir, '1.21.4', { fetchFn: evilFetch, skipOwnership: true, minBytes: 16 }),
        /untrusted PaperMC download host/i
      );
    } finally {
      fs.rmSync(evilDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('syncEulaFile never silently writes eula=true without explicit acceptance', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-eula-'));
  try {
    const r1 = syncEulaFile(tmpDir, false, { skipOwnership: true });
    assert.equal(r1.written, false);
    assert.equal(r1.accepted, false);
    assert.equal(fs.existsSync(path.join(tmpDir, 'eula.txt')), false);

    const r2 = syncEulaFile(tmpDir, true, { skipOwnership: true });
    assert.equal(r2.written, true);
    assert.equal(r2.accepted, true);
    assert.match(fs.readFileSync(path.join(tmpDir, 'eula.txt'), 'utf8'), /eula=true/);

    // Calling again is idempotent (no redundant rewrite)
    const r3 = syncEulaFile(tmpDir, true, { skipOwnership: true });
    assert.equal(r3.written, false);
    assert.equal(r3.accepted, true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('server.repair replaces Cmd=null container tm-srv-5 without deleting volume data or passing v=1', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-repair-5-'));
  try {
    const volDir = path.join(tmpRoot, 'tm-srv-5');
    fs.mkdirSync(volDir, { mode: 0o750 });
    fs.writeFileSync(path.join(volDir, 'world-data.txt'), 'preserve-me');

    const oldId = 'aaaaaaaaaaaa'.repeat(5) + 'aaaa';
    const newId = 'bbbbbbbbbbbb'.repeat(5) + 'bbbb';
    const validJar = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(64, 0x55)]);
    const validSha = crypto.createHash('sha256').update(validJar).digest('hex');

    let deletedPath = '';
    let createdBody = null;
    const mockDocker = async (method, apiPath, body) => {
      if (method === 'GET' && apiPath === '/containers/tm-srv-5/json') {
        return {
          status: 200,
          json: {
            Id: oldId,
            State: { Running: false, ExitCode: 0 },
            Config: {
              Image: 'eclipse-temurin:21-jre',
              Cmd: null,
              Labels: { 'tm.hosting.managed': 'true', 'tm.hosting.server_id': '5' },
            },
          },
        };
      }
      if (method === 'GET' && apiPath.startsWith('/images/')) return { status: 200, json: { Id: 'sha256:java21' } };
      if (method === 'DELETE' && apiPath.startsWith('/containers/tm-srv-5')) {
        deletedPath = apiPath;
        return { status: 204, json: null };
      }
      if (method === 'POST' && apiPath === '/containers/create?name=tm-srv-5') {
        createdBody = body;
        return { status: 201, json: { Id: newId } };
      }
      return { status: 404, json: {} };
    };
    const mockFetch = async (url) => {
      if (String(url).includes('/builds')) {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              id: 200,
              channel: 'STABLE',
              downloads: {
                'server:default': {
                  url: 'https://fill-data.papermc.io/v1/objects/xyz/paper-1.21.4-200.jar',
                  checksums: { sha256: validSha },
                },
              },
            },
          ],
        };
      }
      return { ok: true, status: 200, headers: { get: () => String(validJar.length) }, arrayBuffer: async () => validJar };
    };

    const res = await executeOperation(
      {
        operationType: 'server.repair',
        serverId: 5,
        payload: {
          serverId: 5,
          software: 'paper',
          minecraftVersion: '1.21.4',
          eulaAccepted: false,
          containerSpec: makeValidSpec(5, tmpRoot),
        },
      },
      {
        serversRoot: tmpRoot,
        dockerRequest: mockDocker,
        fetchFn: mockFetch,
        skipOwnership: true,
        minJarBytes: 16,
      }
    );

    assert.equal(res.status, 'completed');
    assert.equal(res.meta.containerId, newId);
    assert.equal(res.meta.serverStatus, 'offline');
    assert.equal(deletedPath, '/containers/tm-srv-5?force=true');
    assert.equal(deletedPath.includes('v=1'), false);
    assert.deepEqual(createdBody.Cmd, ['java', '-Xms256M', '-Xmx3328M', '-jar', 'server.jar', '--nogui']);
    // Existing volume data preserved AND Paper JAR installed AND EULA untouched
    assert.equal(fs.readFileSync(path.join(volDir, 'world-data.txt'), 'utf8'), 'preserve-me');
    assert.equal(isValidExistingJar(volDir, { minBytes: 16 }), true);
    assert.equal(fs.existsSync(path.join(volDir, 'eula.txt')), false);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('parseDockerLogsBuffer and summarizeStartupLogs handle multiplexed Docker streams cleanly', () => {
  const frame = (type, str) => {
    const body = Buffer.from(str, 'utf8');
    const hdr = Buffer.alloc(8);
    hdr[0] = type;
    hdr.writeUInt32BE(body.length, 4);
    return Buffer.concat([hdr, body]);
  };
  const buf = Buffer.concat([
    frame(1, '[INFO] Loading libraries\n'),
    frame(2, 'Error: Invalid or corrupt jarfile server.jar\n'),
  ]);
  const lines = parseDockerLogsBuffer(buf);
  assert.equal(lines.length, 2);
  assert.match(summarizeStartupLogs(lines), /Invalid or corrupt jarfile/i);
});

test('v1.1.0 files.* operations enforce confinement and roundtrip create/list/read/copy/rename/compress/extract/delete', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-files-test-'));
  const volDir = path.join(tmpRoot, 'tm-srv-9');
  fs.mkdirSync(volDir, { recursive: true, mode: 0o750 });
  const deps = { serversRoot: tmpRoot, skipOwnership: true };
  try {
    const mkdirRes = await executeOperation(
      { id: 1, serverId: 9, operationType: 'files.mkdir', payload: { path: '/plugins' } },
      deps
    );
    assert.equal(mkdirRes.status, 'completed');

    const writeRes = await executeOperation(
      {
        id: 2,
        serverId: 9,
        operationType: 'files.write',
        payload: { path: '/plugins/config.yml', content: 'debug: false\n', encoding: 'utf8' },
      },
      deps
    );
    assert.equal(writeRes.status, 'completed');

    const listRes = await executeOperation(
      { id: 3, serverId: 9, operationType: 'files.list', payload: { directory: '/plugins' } },
      deps
    );
    assert.equal(listRes.status, 'completed');
    assert.equal(listRes.resultData.entries.length, 1);
    assert.equal(listRes.resultData.entries[0].name, 'config.yml');

    const readRes = await executeOperation(
      { id: 4, serverId: 9, operationType: 'files.read', payload: { path: '/plugins/config.yml', encoding: 'utf8' } },
      deps
    );
    assert.equal(readRes.resultData.content, 'debug: false\n');

    const dupRes = await executeOperation(
      { id: 5, serverId: 9, operationType: 'files.duplicate', payload: { path: '/plugins/config.yml' } },
      deps
    );
    assert.equal(dupRes.status, 'completed');

    const compRes = await executeOperation(
      {
        id: 6,
        serverId: 9,
        operationType: 'files.compress',
        payload: { directory: '/', archiveName: 'bundle.zip', paths: ['/plugins'] },
      },
      deps
    );
    assert.equal(compRes.status, 'completed');
    assert.ok(compRes.resultData.sizeBytes > 0);
    assert.equal(compRes.resultData.fileCount, 2);

    const extRes = await executeOperation(
      { id: 7, serverId: 9, operationType: 'files.extract', payload: { path: '/bundle.zip', destination: '/restored' } },
      deps
    );
    assert.equal(extRes.status, 'completed');
    assert.equal(extRes.resultData.extractedCount, 2);

    // Reject path traversal on files.read and files.delete
    const travRes = await executeOperation(
      { id: 8, serverId: 9, operationType: 'files.read', payload: { path: '../../etc/passwd' } },
      deps
    );
    assert.equal(travRes.status, 'failed');

    const rootDel = await executeOperation(
      { id: 9, serverId: 9, operationType: 'files.delete', payload: { paths: ['/'] } },
      deps
    );
    assert.equal(rootDel.status, 'failed');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.0 backup.create and backup.restore roundtrip verified ZIP archives and reject zip-slip', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-backup-test-'));
  const volDir = path.join(tmpRoot, 'tm-srv-11');
  fs.mkdirSync(path.join(volDir, 'world'), { recursive: true, mode: 0o750 });
  fs.writeFileSync(path.join(volDir, 'server.properties'), 'motd=BackupMe\n');
  fs.writeFileSync(path.join(volDir, 'world', 'level.dat'), 'world-bytes');
  const deps = { serversRoot: tmpRoot, skipOwnership: true };
  try {
    const createRes = await executeOperation(
      { id: 10, serverId: 11, operationType: 'backup.create', payload: { serverId: 11, backupId: 77, scope: 'full' } },
      deps
    );
    assert.equal(createRes.status, 'completed');
    assert.equal(createRes.meta.backupId, 77);
    assert.equal(createRes.meta.archiveFormat, 'zip');
    assert.match(createRes.meta.checksum, /^[a-f0-9]{64}$/);
    assert.ok(createRes.meta.sizeBytes > 0);
    assert.equal(createRes.meta.fileCount, 2);

    // Mutate file and restore from verified backup
    fs.writeFileSync(path.join(volDir, 'server.properties'), 'motd=Corrupted\n');
    const restoreRes = await executeOperation(
      {
        id: 11,
        serverId: 11,
        operationType: 'backup.restore',
        payload: { serverId: 11, backupId: 77, archivePath: createRes.meta.archivePath },
      },
      deps
    );
    assert.equal(restoreRes.status, 'completed');
    assert.equal(fs.readFileSync(path.join(volDir, 'server.properties'), 'utf8'), 'motd=BackupMe\n');

    // Verify zip-slip entry path check blocks malicious names
    assert.equal(isUnsafeArchivePath('../escape.txt'), true);
    assert.throws(() => buildZipArchiveBuffer([{ name: '../escape.txt', content: Buffer.from('x') }]));
    const evilZip = buildZipArchiveBuffer([{ name: 'safe.txt', content: Buffer.from('ok') }]);
    const okExtract = extractZipArchiveSafely(evilZip, 11, '/check', deps);
    assert.equal(okExtract.extractedCount, 1);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.0 ensureJavaServerJar supports Purpur/Vanilla/Fabric and gives honest manual guidance for Forge', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-jar-test-'));
  const volDir = path.join(tmpRoot, 'tm-srv-12');
  fs.mkdirSync(volDir, { recursive: true, mode: 0o750 });
  const fakeJar = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(128, 1)]);
  try {
    await assert.rejects(
      () => ensureJavaServerJar(volDir, 'forge', '1.21.4', { skipOwnership: true, minBytes: 32 }),
      /manual/i
    );

    const purpurRes = await ensureJavaServerJar(volDir, 'purpur', '1.21.4', {
      skipOwnership: true,
      minBytes: 32,
      fetchFn: async (url) => {
        assert.match(String(url), /^https:\/\/api\.purpurmc\.org\/v2\/purpur\/1\.21\.4\/latest\/download$/);
        return new Response(fakeJar, { status: 200, headers: { 'content-length': String(fakeJar.length) } });
      },
    });
    assert.equal(purpurRes.downloaded, true);
    assert.equal(purpurRes.software, 'purpur');
    assert.equal(isValidExistingJar(volDir, { minBytes: 32 }), true);

    fs.unlinkSync(path.join(volDir, 'server.jar'));
    const sha1 = crypto.createHash('sha1').update(fakeJar).digest('hex');
    const vanillaRes = await ensureJavaServerJar(volDir, 'vanilla', '1.21.4', {
      skipOwnership: true,
      minBytes: 32,
      fetchFn: async (url) => {
        const s = String(url);
        if (s.includes('version_manifest_v2.json')) {
          return new Response(
            JSON.stringify({ versions: [{ id: '1.21.4', url: 'https://piston-meta.mojang.com/v1/packages/abc/1.21.4.json' }] }),
            { status: 200 }
          );
        }
        if (s.includes('1.21.4.json')) {
          return new Response(
            JSON.stringify({ downloads: { server: { url: 'https://piston-data.mojang.com/v1/objects/xyz/server.jar', sha1 } } }),
            { status: 200 }
          );
        }
        return new Response(fakeJar, { status: 200, headers: { 'content-length': String(fakeJar.length) } });
      },
    });
    assert.equal(vanillaRes.downloaded, true);
    assert.equal(vanillaRes.software, 'vanilla');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.1 regression: files.list returns actionable non-recursive remediation on unmigrated boxd:boxd 0750 EACCES and works on 0:1000 0770', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-perm-list-'));
  const volDir = path.join(tmpRoot, 'tm-srv-6');
  fs.mkdirSync(volDir, { recursive: true, mode: 0o770 });
  fs.writeFileSync(path.join(volDir, 'server.properties'), 'motd=keep-me\n');
  try {
    // Unmigrated boxd:boxd 0750 simulating EACCES on scandir without CAP_DAC_OVERRIDE
    const eaccesFs = {
      ...fs,
      existsSync: () => true,
      lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, uid: 1001, gid: 1001, mode: 0o040750 }),
      readdirSync: () => {
        const e = new Error("EACCES: permission denied, scandir '" + volDir + "'");
        e.code = 'EACCES';
        throw e;
      },
    };
    const denied = await executeOperation(
      { operationType: 'files.list', serverId: 6, payload: { serverId: 6, directory: '/' } },
      { serversRoot: tmpRoot, fsOps: eaccesFs, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(denied.status, 'failed');
    assert.match(denied.resultMessage, /1001:1001 mode 0750/);
    assert.match(denied.resultMessage, /CAP_CHOWN-only/);
    assert.match(denied.resultMessage, /sudo chown 0:1000 ".*tm-srv-6" && sudo chmod 0770/);

    // Healthy 0:1000 0770 volume succeeds and lists server.properties
    const ok = await executeOperation(
      { operationType: 'files.list', serverId: 6, payload: { serverId: 6, directory: '/' } },
      { serversRoot: tmpRoot, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(ok.status, 'completed');
    assert.equal(ok.resultData.entries.some((e) => e.name === 'server.properties'), true);
    assert.equal(fs.readFileSync(path.join(volDir, 'server.properties'), 'utf8'), 'motd=keep-me\n');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.1 regression: writeOwnedFileAtomic enforces chmod before chown, creates 0:1000 0640 JARs, and formats EACCES on .server.jar.tmp', () => {
  const dir = path.join(os.tmpdir(), 'tm-atomic-jar-test', 'tm-srv-6');
  const jarPath = path.join(dir, 'server.jar');
  const ops = [];
  let tmpOwner = 0;

  writeOwnedFileAtomic(jarPath, Buffer.from([0x50, 0x4b, 0x03, 0x04]), {
    baseDir: dir,
    mode: JAR_FILE_MODE,
    fsOps: {
      writeFileSync: (p) => {
        assert.match(path.basename(p), /^\.server\.jar\.tmp\./);
        ops.push(['write', path.basename(p)]);
        tmpOwner = 0;
      },
      chmodSync: (p, mode) => {
        assert.equal(tmpOwner, 0, 'chmod MUST run before chown');
        ops.push(['chmod', mode]);
      },
      chownSync: (p, uid, gid) => {
        ops.push(['chown', uid, gid]);
        tmpOwner = uid;
      },
      renameSync: (src, dst) => ops.push(['rename', path.basename(dst)]),
      existsSync: () => false,
      unlinkSync: () => {},
    },
  });
  assert.deepEqual(ops[1], ['chmod', 0o640]);
  assert.deepEqual(ops[2], ['chown', 0, 1000]);
  assert.deepEqual(ops[3], ['rename', 'server.jar']);

  // Verify EACCES creating .server.jar.tmp surfaces exact remediation without touching existing files
  assert.throws(
    () =>
      writeOwnedFileAtomic(jarPath, Buffer.from('jar'), {
        baseDir: dir,
        mode: JAR_FILE_MODE,
        fsOps: {
          writeFileSync: () => {
            const e = new Error("EACCES: permission denied, open '.server.jar.tmp'");
            e.code = 'EACCES';
            throw e;
          },
          lstatSync: () => ({ isSymbolicLink: () => false, isDirectory: () => true, uid: 1001, gid: 1001, mode: 0o040750 }),
          existsSync: () => false,
        },
      }),
    /sudo chown 0:1000.*tm-srv-6.*sudo chmod 0770/
  );
});

test('v1.1.1 regression: server.repair normalizes existing boxd-owned tm-srv-6 non-recursively, creates temp JAR, and preserves existing volume data', async () => {
  const tmpRoot = path.join(os.tmpdir(), 'tm-repair-srv6');
  const baseDir = path.join(tmpRoot, 'tm-srv-6');
  const files = new Map([[path.join(baseDir, 'world', 'level.dat'), Buffer.from('world-bytes')]]);
  const calls = [];
  let dirState = { uid: 1001, gid: 1001, mode: 0o040750 };
  const fakeJar = Buffer.concat([Buffer.from([0x50, 0x4b, 0x03, 0x04]), Buffer.alloc(128, 7)]);

  const mockFs = {
    lstatSync: (p) => {
      if (p === baseDir) {
        return { isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false, ...dirState };
      }
      if (files.has(p)) {
        const b = files.get(p);
        return { isSymbolicLink: () => false, isDirectory: () => false, isFile: () => true, size: b.length, uid: 1001, gid: 1001, mode: 0o100640 };
      }
      const e = new Error(`ENOENT: ${p}`);
      e.code = 'ENOENT';
      throw e;
    },
    writeFileSync: (p, data) => {
      // Simulate real Linux DAC check: root without CAP_DAC_OVERRIDE fails if dir is still 1001:1001 0750!
      if (dirState.uid !== 0) {
        const e = new Error(`EACCES: permission denied, open '${p}'`);
        e.code = 'EACCES';
        throw e;
      }
      calls.push(['write', path.basename(p)]);
      files.set(p, Buffer.from(data));
    },
    chmodSync: (p, mode) => {
      calls.push(['chmod', p, mode]);
      if (p === baseDir) {
        if (dirState.uid !== 0) {
          const e = new Error('EPERM: missing CAP_FOWNER');
          e.code = 'EPERM';
          throw e;
        }
        dirState.mode = 0o040000 | mode;
      }
    },
    chownSync: (p, u, g) => {
      calls.push(['chown', p, u, g]);
      if (p === baseDir) {
        dirState.uid = u;
        dirState.gid = g;
      }
    },
    renameSync: (src, dst) => {
      calls.push(['rename', path.basename(src), path.basename(dst)]);
      files.set(dst, files.get(src));
      files.delete(src);
    },
    existsSync: (p) => p === baseDir || files.has(p),
    unlinkSync: (p) => files.delete(p),
    rmSync: (p) => calls.push(['rm', p]),
  };

  const mockDocker = async (method, apiPath) => {
    if (method === 'GET' && apiPath === '/containers/tm-srv-6/json') return { status: 404, json: {} };
    if (method === 'GET' && apiPath.startsWith('/images/')) return { status: 200, json: { Id: 'sha256:abc' } };
    if (method === 'POST' && apiPath.startsWith('/containers/create')) {
      return { status: 201, json: { Id: 'aabbccddeeff00112233445566778899' } };
    }
    return { status: 200, json: {} };
  };

  const res = await executeOperation(
    {
      operationType: 'server.repair',
      serverId: 6,
      payload: {
        serverId: 6,
        software: 'purpur',
        mcVersion: '1.21.4',
        containerSpec: makeValidSpec(6, tmpRoot),
      },
    },
    {
      serversRoot: tmpRoot,
      fsOps: mockFs,
      minJarBytes: 32,
      dockerRequest: mockDocker,
      fetchFn: async () => new Response(fakeJar, { status: 200, headers: { 'content-length': String(fakeJar.length) } }),
    }
  );
  assert.equal(res.status, 'completed', res.resultMessage);
  assert.deepEqual(calls[0], ['chown', baseDir, 0, 1000]);
  assert.deepEqual(calls[1], ['chmod', baseDir, 0o770]);
  assert.equal(calls.some((c) => c[0] === 'chown' && String(c[1]).includes('world')), false, 'must NOT recursively chown existing data');
  assert.equal(calls.some((c) => c[0] === 'rm'), false, 'must NEVER delete existing volume');
  assert.equal(files.get(path.join(baseDir, 'world', 'level.dat')).toString(), 'world-bytes');
  assert.equal(files.has(path.join(baseDir, 'server.jar')), true);
});

test('v1.1.1 regression: backup.create creates private 0:0 0700 .tm-backups and 0:0 0600 backup ZIPs, mutable files use 0660', async () => {
  const tmpRoot = path.join(os.tmpdir(), 'tm-backup-priv');
  const baseDir = path.join(tmpRoot, 'tm-srv-6');
  const backupsDir = path.join(baseDir, '.tm-backups');
  const calls = [];
  const stored = new Map([[path.join(baseDir, 'server.properties'), Buffer.from('level-name=world\n')]]);

  const mockFs = {
    existsSync: (p) => p === baseDir || stored.has(p),
    lstatSync: (p) => {
      if (p === baseDir) return { isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false, size: 0, uid: 0, gid: 1000, mode: 0o040770 };
      if (stored.has(p)) {
        const b = stored.get(p);
        return { isSymbolicLink: () => false, isDirectory: () => false, isFile: () => true, size: b.length, uid: 0, gid: 1000, mode: 0o100660 };
      }
      const e = new Error('ENOENT');
      e.code = 'ENOENT';
      throw e;
    },
    readdirSync: (p) => (p === baseDir ? ['server.properties'] : []),
    readFileSync: (p) => stored.get(p),
    mkdirSync: (p, opts) => calls.push(['mkdir', p, opts.mode]),
    writeFileSync: (p, data) => {
      calls.push(['write', p]);
      stored.set(p, Buffer.from(data));
    },
    chmodSync: (p, mode) => calls.push(['chmod', p, mode]),
    chownSync: (p, u, g) => calls.push(['chown', p, u, g]),
    renameSync: (src, dst) => {
      calls.push(['rename', dst]);
      stored.set(dst, stored.get(src));
      stored.delete(src);
    },
    unlinkSync: (p) => stored.delete(p),
  };

  const res = await executeOperation(
    { operationType: 'backup.create', serverId: 6, payload: { serverId: 6, backupId: 99, scope: 'config' } },
    { serversRoot: tmpRoot, fsOps: mockFs, dockerRequest: async () => ({ status: 200, json: {} }) }
  );
  assert.equal(res.status, 'completed', res.resultMessage);
  assert.deepEqual(calls.find((c) => c[0] === 'mkdir' && c[1] === backupsDir), ['mkdir', backupsDir, BACKUP_DIR_MODE]);
  assert.deepEqual(calls.find((c) => c[0] === 'chmod' && c[1] === backupsDir), ['chmod', backupsDir, 0o700]);
  assert.deepEqual(calls.find((c) => c[0] === 'chown' && c[1] === backupsDir), ['chown', backupsDir, 0, 0]);
  const zipChmod = calls.find((c) => c[0] === 'chmod' && String(c[1]).includes('.zip.tmp'));
  const zipChown = calls.find((c) => c[0] === 'chown' && String(c[1]).includes('.zip.tmp'));
  assert.equal(zipChmod[2], BACKUP_FILE_MODE);
  assert.equal(zipChown[2], 0);
  assert.equal(zipChown[3], 0);
  assert.equal(MUTABLE_FILE_MODE, 0o660);

  // formatVolumeAccessError preserves error code cleanly
  const e = Object.assign(new Error('denied'), { code: 'EACCES' });
  const formatted = formatVolumeAccessError(e, baseDir, baseDir, mockFs);
  assert.equal(formatted.code, 'EACCES');
  assert.match(formatted.message, /sudo chown 0:1000/);
});

test('v1.1.2 regression: backup.create normalizes pre-existing boxd:boxd 0750 baseDir and .tm-backups non-recursively without EACCES', async () => {
  const tmpRoot = path.join(os.tmpdir(), 'tm-backup-boxd-norm');
  const baseDir = path.join(tmpRoot, 'tm-srv-6');
  const backupsDir = path.join(baseDir, '.tm-backups');
  const dirMeta = new Map([
    [baseDir, { uid: 1001, gid: 1001, mode: 0o040750 }],
    [backupsDir, { uid: 1001, gid: 1001, mode: 0o040750 }],
  ]);
  const stored = new Map([[path.join(baseDir, 'server.properties'), Buffer.from('motd=Boxd\n')]]);
  const calls = [];

  const mockFs = {
    existsSync: (p) => dirMeta.has(p) || stored.has(p),
    lstatSync: (p) => {
      if (dirMeta.has(p)) {
        const m = dirMeta.get(p);
        return { isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false, size: 0, uid: m.uid, gid: m.gid, mode: m.mode };
      }
      if (stored.has(p)) {
        return { isSymbolicLink: () => false, isDirectory: () => false, isFile: () => true, size: stored.get(p).length, uid: 1000, gid: 1000, mode: 0o100660 };
      }
      const e = new Error('ENOENT');
      e.code = 'ENOENT';
      throw e;
    },
    readdirSync: (p) => {
      const bm = dirMeta.get(p);
      if (p === baseDir && bm && bm.uid === 1001) {
        const e = new Error('EACCES scandir');
        e.code = 'EACCES';
        throw e;
      }
      return p === baseDir ? ['server.properties', '.tm-backups'] : [];
    },
    readFileSync: (p) => stored.get(p),
    mkdirSync: (p, opts) => {
      calls.push(['mkdir', p, opts?.mode]);
      dirMeta.set(p, { uid: 0, gid: 0, mode: 0o040000 | (opts?.mode ?? 0o700) });
    },
    writeFileSync: (p, data) => stored.set(p, Buffer.from(data)),
    chmodSync: (p, mode) => {
      calls.push(['chmod', p, mode]);
      const m = dirMeta.get(p);
      if (m) {
        if (m.uid !== 0) throw Object.assign(new Error('EPERM: no CAP_FOWNER'), { code: 'EPERM' });
        m.mode = 0o040000 | mode;
      }
    },
    chownSync: (p, u, g) => {
      calls.push(['chown', p, u, g]);
      const m = dirMeta.get(p);
      if (m) {
        m.uid = u;
        m.gid = g;
      }
    },
    renameSync: (src, dst) => {
      stored.set(dst, stored.get(src));
      stored.delete(src);
    },
    unlinkSync: (p) => stored.delete(p),
  };

  const res = await executeOperation(
    { operationType: 'backup.create', serverId: 6, payload: { serverId: 6, backupId: 101, scope: 'config', format: 'zip' } },
    { serversRoot: tmpRoot, fsOps: mockFs, dockerRequest: async () => ({ status: 200, json: {} }) }
  );
  assert.equal(res.status, 'completed', res.resultMessage);
  assert.deepEqual(dirMeta.get(baseDir), { uid: 0, gid: 1000, mode: 0o040770 });
  assert.deepEqual(dirMeta.get(backupsDir), { uid: 0, gid: 0, mode: 0o040700 });
  assert.equal(calls.some((c) => c[0] === 'chown' && String(c[1]).includes('server.properties')), false);
});

test('v1.1.2 regression: backup.create falls back to agent-store when volume .tm-backups returns EACCES and backup.restore roundtrips it', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-agent-store-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-7');
  const volBackups = path.join(baseDir, '.tm-backups');
  try {
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'level-name=world\nmotd=Fallback\n');

    // Wrap real fs to inject EACCES only on volume .tm-backups mkdir
    const wrappedFs = {
      ...fs,
      mkdirSync: (p, opts) => {
        if (p === volBackups) throw Object.assign(new Error('EACCES writing volume .tm-backups'), { code: 'EACCES' });
        return fs.mkdirSync(p, opts);
      },
    };

    const createRes = await executeOperation(
      { operationType: 'backup.create', serverId: 7, payload: { serverId: 7, backupId: 202, scope: 'config', format: 'tar.gz' } },
      { serversRoot: tmpRoot, fsOps: wrappedFs, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(createRes.status, 'completed', createRes.resultMessage);
    assert.match(createRes.meta.archivePath, /^agent-store:tm-srv-7\/backup-202-.*\.tar\.gz$/);
    assert.equal(createRes.meta.archiveFormat, 'tar.gz');

    // Modify file, then restore from agent-store archive
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=Overwritten\n');
    const restoreRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 7,
        payload: { serverId: 7, backupId: 202, archivePath: createRes.meta.archivePath, archiveFormat: 'tar.gz' },
      },
      { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(restoreRes.status, 'completed', restoreRes.resultMessage);
    assert.match(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), /motd=Fallback/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.2 regression: backup.create roundtrips zip, tar, tar.gz, and tar.zst formats and handles unreadable files honestly', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-backup-fmts-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-8');
  try {
    fs.mkdirSync(path.join(baseDir, 'world'), { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'gamemode=survival\n');
    fs.writeFileSync(path.join(baseDir, 'world', 'level.dat'), 'world-ok');

    for (const fmt of ['zip', 'tar', 'tar.gz', 'tar.zst']) {
      const cRes = await executeOperation(
        { operationType: 'backup.create', serverId: 8, payload: { serverId: 8, backupId: 300, scope: 'full', format: fmt } },
        { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
      );
      assert.equal(cRes.status, 'completed', `${fmt} create failed: ${cRes.resultMessage}`);
      assert.equal(cRes.meta.archiveFormat, fmt);

      fs.writeFileSync(path.join(baseDir, 'server.properties'), 'gamemode=changed\n');
      const rRes = await executeOperation(
        {
          operationType: 'backup.restore',
          serverId: 8,
          payload: { serverId: 8, backupId: 300, archivePath: cRes.meta.archivePath, archiveFormat: fmt },
        },
        { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
      );
      assert.equal(rRes.status, 'completed', `${fmt} restore failed: ${rRes.resultMessage}`);
      assert.equal(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), 'gamemode=survival\n');
    }

    // All files unreadable -> must fail clearly with formatVolumeAccessError
    const unreadableFs = {
      ...fs,
      readFileSync: (p, enc) => {
        if (String(p).includes('server.properties') || String(p).includes('level.dat')) {
          throw Object.assign(new Error('EACCES read'), { code: 'EACCES' });
        }
        return fs.readFileSync(p, enc);
      },
    };
    const failRes = await executeOperation(
      { operationType: 'backup.create', serverId: 8, payload: { serverId: 8, backupId: 301, scope: 'full', format: 'zip' } },
      { serversRoot: tmpRoot, fsOps: unreadableFs, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(failRes.status, 'failed');
    assert.match(failRes.resultMessage, /EACCES|permission/i);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.3: files.list returns type, isDirectory, and extension for nested folders and files', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-files-list-v113-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-9');
  try {
    for (const dirName of ['plugins', 'world', 'libraries', 'logs', 'config', 'cache']) {
      fs.mkdirSync(path.join(baseDir, dirName), { recursive: true, mode: 0o770 });
    }
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=Hello\n');
    fs.writeFileSync(path.join(baseDir, 'server.jar'), 'PK\x03\x04dummy');
    fs.mkdirSync(path.join(baseDir, 'world', 'region'), { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'world', 'level.dat'), 'nbt');

    const rootRes = await executeOperation(
      { operationType: 'files.list', serverId: 9, payload: { serverId: 9, directory: '/' } },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(rootRes.status, 'completed', rootRes.resultMessage);
    const entries = rootRes.resultData.entries;
    for (const dirName of ['plugins', 'world', 'libraries', 'logs', 'config', 'cache']) {
      const found = entries.find((e) => e.name === dirName);
      assert.ok(found, `Expected folder ${dirName} to be listed`);
      assert.equal(found.type, 'directory');
      assert.equal(found.isDirectory, true);
      assert.equal(found.extension, '');
      assert.equal(found.editable, false);
    }
    const props = entries.find((e) => e.name === 'server.properties');
    assert.equal(props.type, 'file');
    assert.equal(props.isDirectory, false);
    assert.equal(props.extension, 'properties');
    assert.equal(props.editable, true);

    const jar = entries.find((e) => e.name === 'server.jar');
    assert.equal(jar.type, 'file');
    assert.equal(jar.isDirectory, false);
    assert.equal(jar.extension, 'jar');
    assert.equal(jar.editable, false);

    // Nested folder listing
    const worldRes = await executeOperation(
      { operationType: 'files.list', serverId: 9, payload: { serverId: 9, directory: '/world' } },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(worldRes.status, 'completed', worldRes.resultMessage);
    const region = worldRes.resultData.entries.find((e) => e.name === 'region');
    assert.equal(region.type, 'directory');
    assert.equal(region.isDirectory, true);
    assert.equal(region.path, '/world/region');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.3: backup.create skips live session.lock and tolerates ENOENT mid-walk', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-backup-live-v113-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-10');
  try {
    fs.mkdirSync(path.join(baseDir, 'world'), { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'level-name=world\n');
    fs.writeFileSync(path.join(baseDir, 'world', 'level.dat'), 'live-world-ok');
    fs.writeFileSync(path.join(baseDir, 'world', 'session.lock'), 'locked');
    fs.writeFileSync(path.join(baseDir, 'world', 'vanishing.tmp'), 'gone');

    const flakyFs = {
      ...fs,
      readFileSync: (p, enc) => {
        if (String(p).endsWith('vanishing.tmp')) {
          throw Object.assign(new Error('ENOENT: file vanished'), { code: 'ENOENT' });
        }
        if (String(p).endsWith('session.lock')) {
          throw Object.assign(new Error('EBUSY: session.lock must be skipped'), { code: 'EBUSY' });
        }
        return fs.readFileSync(p, enc);
      },
    };

    const res = await executeOperation(
      { operationType: 'backup.create', serverId: 10, payload: { serverId: 10, backupId: 401, scope: 'full', format: 'zip' } },
      { serversRoot: tmpRoot, fsOps: flakyFs, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(res.status, 'completed', res.resultMessage);
    assert.equal(res.meta.fileCount, 2); // server.properties + world/level.dat
    assert.ok(res.meta.sizeBytes > 0);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.3: backup.restore creates atomic pre-restore safety snapshot before overwriting and aborts on failure', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-prerestore-v113-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-11');
  try {
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=Original\n');

    // Create initial backup #500
    const bRes = await executeOperation(
      { operationType: 'backup.create', serverId: 11, payload: { serverId: 11, backupId: 500, scope: 'config', format: 'zip' } },
      { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(bRes.status, 'completed', bRes.resultMessage);

    // Mutate file before restoring
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=BeforeRestore\n');

    // Restore #500 with automatic pre-restore snapshot #501
    const rRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 11,
        payload: {
          serverId: 11,
          backupId: 500,
          archivePath: bRes.meta.archivePath,
          archiveFormat: 'zip',
          createPreRestoreBackup: true,
          preRestoreBackupId: 501,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(rRes.status, 'completed', rRes.resultMessage);
    assert.equal(rRes.meta.preRestoreBackupId, 501);
    assert.ok(rRes.meta.preRestoreSizeBytes > 0);
    assert.match(rRes.meta.preRestoreChecksum, /^[a-f0-9]{64}$/);
    assert.ok(rRes.meta.preRestoreArchivePath);
    assert.equal(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), 'motd=Original\n');

    // Restore the pre-restore snapshot #501 to confirm it actually captured BeforeRestore!
    const undoRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 11,
        payload: {
          serverId: 11,
          backupId: 501,
          archivePath: rRes.meta.preRestoreArchivePath,
          archiveFormat: 'zip',
          createPreRestoreBackup: false,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(undoRes.status, 'completed', undoRes.resultMessage);
    assert.equal(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), 'motd=BeforeRestore\n');

    // Abort cleanly if pre-restore backup fails (never overwrites existing /data)
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=MustNotBeLost\n');
    const failWriteFs = {
      ...fs,
      writeFileSync: (p, data, opts) => {
        if (String(p).includes('backup-502-')) {
          throw Object.assign(new Error('ENOSPC: disk full'), { code: 'ENOSPC' });
        }
        return fs.writeFileSync(p, data, opts);
      },
    };
    const abortRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 11,
        payload: {
          serverId: 11,
          backupId: 500,
          archivePath: bRes.meta.archivePath,
          archiveFormat: 'zip',
          createPreRestoreBackup: true,
          preRestoreBackupId: 502,
        },
      },
      { serversRoot: tmpRoot, fsOps: failWriteFs, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(abortRes.status, 'failed');
    assert.match(abortRes.resultMessage, /aborted safely.*pre-restore/i);
    assert.equal(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), 'motd=MustNotBeLost\n');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.4: agent ALLOWED_RESULT_DATA_KEYS_BY_OP matches controlPlane.ts exactly and sanitizeResultDataForOp strips extra fields', async () => {
  const { ALLOWED_RESULT_DATA_KEYS_BY_OP: agentSchema, sanitizeResultDataForOp } = await import('./agent.mjs');
  const { ALLOWED_RESULT_DATA_KEYS_BY_OP: cpSchema } = await import('../src/utils/controlPlane.ts');
  assert.deepEqual(agentSchema, cpSchema);

  assert.deepEqual(
    sanitizeResultDataForOp('files.move', { from: '/a.jar', to: '/plugins/a.jar', evil: true }),
    { from: '/a.jar', to: '/plugins/a.jar' }
  );
  assert.deepEqual(
    sanitizeResultDataForOp('files.write', { path: '/plugins/cfg.yml', sizeBytes: 42, extra: 'drop' }),
    { path: '/plugins/cfg.yml', sizeBytes: 42 }
  );
  assert.equal(sanitizeResultDataForOp('server.start', { foo: 'bar' }), undefined);
});

test('v1.1.4: files.move supports moving into an existing directory and files.list handles plugins EACCES with CAP_CHOWN-only single-dir fix', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-v114-move-plugins-'));
  const baseDir = path.join(tmpRoot, 'tm-srv-12');
  const pluginsDir = path.join(baseDir, 'plugins');
  try {
    fs.mkdirSync(pluginsDir, { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'sample.jar'), 'jar-bytes');
    fs.writeFileSync(path.join(pluginsDir, 'config.yml'), 'enabled: true\n');

    // Moving file into existing /plugins directory appends basename cleanly
    const moveRes = await executeOperation(
      { operationType: 'files.move', serverId: 12, payload: { serverId: 12, from: '/sample.jar', to: '/plugins' } },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(moveRes.status, 'completed', moveRes.resultMessage);
    assert.deepEqual(moveRes.resultData, { from: '/sample.jar', to: '/plugins/sample.jar' });
    assert.equal(fs.existsSync(path.join(pluginsDir, 'sample.jar')), true);
    assert.equal(fs.existsSync(path.join(baseDir, 'sample.jar')), false);

    // Simulate plugins/ owned by 1000:1000 mode 0700 causing EACCES on readdirSync until single-dir chown+chmod
    let pluginStat = { uid: 1000, gid: 1000, mode: 0o040700 };
    const opsLog = [];
    const mockFs = {
      ...fs,
      lstatSync: (p) => {
        if (p === baseDir) {
          return {
            isSymbolicLink: () => false,
            isDirectory: () => true,
            isFile: () => false,
            size: 0,
            mtime: new Date(),
            uid: 0,
            gid: 1000,
            mode: 0o040770,
          };
        }
        if (p === pluginsDir) {
          return {
            isSymbolicLink: () => false,
            isDirectory: () => true,
            isFile: () => false,
            size: 0,
            mtime: new Date(),
            ...pluginStat,
          };
        }
        return fs.lstatSync(p);
      },
      readdirSync: (p) => {
        if (p === pluginsDir && pluginStat.uid !== 0) {
          throw Object.assign(new Error('EACCES: permission denied, scandir'), { code: 'EACCES' });
        }
        return fs.readdirSync(p);
      },
      chownSync: (p, u, g) => {
        opsLog.push(['chown', p, u, g]);
        if (p === pluginsDir) {
          pluginStat.uid = u;
          pluginStat.gid = g;
        }
      },
      chmodSync: (p, m) => {
        opsLog.push(['chmod', p, m]);
        if (p === pluginsDir) {
          if (pluginStat.uid !== 0) throw Object.assign(new Error('EPERM: no CAP_FOWNER'), { code: 'EPERM' });
          pluginStat.mode = 0o040000 | m;
        }
      },
    };
    const listRes = await executeOperation(
      { operationType: 'files.list', serverId: 12, payload: { serverId: 12, directory: '/plugins' } },
      { serversRoot: tmpRoot, fsOps: mockFs, skipOwnership: false }
    );
    assert.equal(listRes.status, 'completed', listRes.resultMessage);
    assert.equal(listRes.resultData.entries.length, 2);
    assert.deepEqual(opsLog, [
      ['chown', pluginsDir, 0, 1000],
      ['chmod', pluginsDir, 0o770],
    ]);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.4: backup.create falls back to sibling hosting /backups store when volume & serversRoot .tm-backups return EACCES', async () => {
  const hostingRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-hosting-v114-'));
  const serversRoot = path.join(hostingRoot, 'servers');
  const baseDir = path.join(serversRoot, 'tm-srv-13');
  const volBackups = path.join(baseDir, '.tm-backups');
  const rootBackups = path.join(serversRoot, '.tm-backups');
  try {
    fs.mkdirSync(baseDir, { recursive: true, mode: 0o770 });
    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=SiblingStore\n');

    const wrappedFs = {
      ...fs,
      mkdirSync: (p, opts) => {
        if (p === volBackups || p === rootBackups) {
          throw Object.assign(new Error('EACCES: cannot create backup dir'), { code: 'EACCES' });
        }
        return fs.mkdirSync(p, opts);
      },
    };

    const createRes = await executeOperation(
      { operationType: 'backup.create', serverId: 13, payload: { serverId: 13, backupId: 601, scope: 'config', format: 'zip' } },
      { serversRoot, fsOps: wrappedFs, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(createRes.status, 'completed', createRes.resultMessage);
    assert.match(createRes.meta.archivePath, /^agent-store:tm-srv-13\/backup-601-.*\.zip$/);

    fs.writeFileSync(path.join(baseDir, 'server.properties'), 'motd=Changed\n');
    const restoreRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 13,
        payload: { serverId: 13, backupId: 601, archivePath: createRes.meta.archivePath, archiveFormat: 'zip' },
      },
      { serversRoot, skipOwnership: true, dockerRequest: async () => ({ status: 200, json: {} }) }
    );
    assert.equal(restoreRes.status, 'completed', restoreRes.resultMessage);
    assert.equal(fs.readFileSync(path.join(baseDir, 'server.properties'), 'utf8'), 'motd=SiblingStore\n');
  } finally {
    fs.rmSync(hostingRoot, { recursive: true, force: true });
  }
});

test('v1.1.4: apiJson sets Connection:close and surfaces cause details, processOperationBatch separates HTTP 400 from transient errors', async () => {
  let seenConnectionHeader = null;
  await assert.rejects(
    () =>
      apiJson(
        'https://panel.example',
        '/api/agent/heartbeat',
        { method: 'POST' },
        {
          maxRetries: 0,
          timeoutMs: 500,
          fetchImpl: async (_url, opts) => {
            seenConnectionHeader = opts.headers.Connection;
            const e = new TypeError('fetch failed', { cause: Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' }) });
            throw e;
          },
        }
      ),
    /fetch failed \[UND_ERR_SOCKET: other side closed\]/
  );
  assert.equal(seenConnectionHeader, 'close');

  const logs = [];
  let sentPayload = null;
  const batch = await processOperationBatch(
    [
      { id: 1, operationType: 'files.move' },
      { id: 2, operationType: 'files.write' },
    ],
    {
      logger: { error: (m) => logs.push(m) },
      executeOperation: async (op) =>
        op.id === 1
          ? { status: 'completed', exitCode: 0, resultMessage: 'moved', resultData: { from: '/a', to: '/b', badKey: 'strip' } }
          : { status: 'completed', exitCode: 0, resultMessage: 'saved', resultData: { path: '/c', sizeBytes: 5 } },
      reportResult: async (op, result) => {
        if (op.id === 1) {
          sentPayload = result;
          throw Object.assign(new Error('bad schema'), { status: 400 });
        }
      },
    }
  );
  assert.deepEqual(sentPayload.resultData, { from: '/a', to: '/b' });
  assert.equal(batch.failedReports, 1);
  assert.equal(batch.transientReportFailures, 0);
  assert.equal(batch.reported, 1);
  assert.match(logs[0], /op #1 \(files\.move\) \[HTTP 400\]/);
});

function buildUstarTarBuffer(entries) {
  const parts = [];
  for (const e of entries) {
    const hdr = Buffer.alloc(512, 0);
    const nameBytes = Buffer.from(e.name, 'utf8');
    nameBytes.copy(hdr, 0, 0, Math.min(nameBytes.length, 100));
    const isDir = Boolean(e.isDir);
    const content = isDir ? Buffer.alloc(0) : Buffer.from(e.content || '');
    hdr.write(isDir ? '0000755\0' : '0000644\0', 100, 'ascii');
    hdr.write('0000000\0', 108, 'ascii');
    hdr.write('0000000\0', 116, 'ascii');
    hdr.write(`${content.length.toString(8).padStart(11, '0')}\0`, 124, 'ascii');
    hdr.write('00000000000\0', 136, 'ascii');
    hdr.fill(0x20, 148, 156);
    hdr[156] = isDir ? 0x35 : 0x30;
    hdr.write('ustar\0', 257, 'ascii');
    hdr.write('00', 263, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i++) sum += hdr[i];
    hdr.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148, 'ascii');
    parts.push(hdr);
    if (!isDir && content.length > 0) {
      parts.push(content);
      const pad = (512 - (content.length % 512)) % 512;
      if (pad > 0) parts.push(Buffer.alloc(pad, 0));
    }
  }
  parts.push(Buffer.alloc(1024, 0));
  return Buffer.concat(parts);
}

test('v1.1.5: backup.restore verifies existence, non-symlink, size, SHA-256, and format BEFORE creating pre-restore snapshot', async () => {
  const { createHash } = await import('node:crypto');
  const { gzipSync } = await import('node:zlib');
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-agent-restore-v115-'));
  try {
    const srvDir = path.join(tmpRoot, 'tm-srv-6');
    const bkDir = path.join(srvDir, '.tm-backups');
    fs.mkdirSync(bkDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(srvDir, 'server.properties'), 'motd=BeforeRestore\n');

    // 1. Reject control-plane local: path directly on agent
    const localRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 99,
          archivePath: 'local:backup-99-abcdef012345.7z',
          createPreRestoreBackup: true,
          preRestoreBackupId: 901,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(localRes.status, 'failed');
    assert.equal(localRes.exitCode, 409);
    assert.match(localRes.resultMessage, /control plane/i);

    // Build a valid tar.gz containing '.' and './server.properties' and './world/level.dat'
    const tarRaw = buildUstarTarBuffer([
      { name: '.', isDir: true },
      { name: './server.properties', content: 'motd=RestoredFromBackup13\n' },
      { name: './world/level.dat', content: 'LEVELDATA' },
    ]);
    const gzBuf = gzipSync(tarRaw);
    const gzSha = createHash('sha256').update(gzBuf).digest('hex');
    const bk13Path = path.join(bkDir, 'backup-13-1798777217724.tar.gz');
    fs.writeFileSync(bk13Path, gzBuf, { mode: 0o600 });

    // 2. Reject size mismatch BEFORE creating pre-restore backup
    const badSizeRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 13,
          archivePath: '.tm-backups/backup-13-1798777217724.tar.gz',
          expectedSizeBytes: gzBuf.length + 5,
          expectedChecksum: gzSha,
          createPreRestoreBackup: true,
          preRestoreBackupId: 902,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(badSizeRes.status, 'failed');
    assert.equal(badSizeRes.exitCode, 409);
    assert.match(badSizeRes.resultMessage, /size mismatch/i);
    assert.equal(fs.readdirSync(bkDir).length, 1, 'must NOT create pre-restore snapshot on bad size');

    // 3. Reject SHA-256 mismatch BEFORE creating pre-restore backup
    const badShaRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 13,
          archivePath: '.tm-backups/backup-13-1798777217724.tar.gz',
          expectedSizeBytes: gzBuf.length,
          expectedChecksum: '0'.repeat(64),
          createPreRestoreBackup: true,
          preRestoreBackupId: 903,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(badShaRes.status, 'failed');
    assert.equal(badShaRes.exitCode, 409);
    assert.match(badShaRes.resultMessage, /SHA-256 mismatch/i);
    assert.equal(fs.readdirSync(bkDir).length, 1, 'must NOT create pre-restore snapshot on checksum mismatch');

    // 4. Reject symlink archive BEFORE creating pre-restore backup
    const symPath = path.join(bkDir, 'backup-14-sym.tar.gz');
    fs.symlinkSync(bk13Path, symPath);
    const symRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 14,
          archivePath: '.tm-backups/backup-14-sym.tar.gz',
          createPreRestoreBackup: true,
          preRestoreBackupId: 904,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(symRes.status, 'failed');
    assert.match(symRes.resultMessage, /symlink|symbolic link/i);
    assert.equal(fs.readdirSync(bkDir).length, 2, 'must NOT create pre-restore snapshot on symlink');

    // 5. Reject unsupported 7z archive BEFORE creating pre-restore backup
    const fake7z = path.join(bkDir, 'backup-15-fake.7z');
    fs.writeFileSync(fake7z, Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04]));
    const sevenZRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 15,
          archivePath: '.tm-backups/backup-15-fake.7z',
          createPreRestoreBackup: true,
          preRestoreBackupId: 905,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(sevenZRes.status, 'failed');
    assert.equal(sevenZRes.exitCode, 400);
    assert.match(sevenZRes.resultMessage, /Unsupported VPS restore format/i);

    // 6. Successful verified restore of backup-13 tar.gz with exact size + SHA-256 + pre-restore safety snapshot
    const okRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 13,
          archivePath: '.tm-backups/backup-13-1798777217724.tar.gz',
          expectedSizeBytes: gzBuf.length,
          expectedChecksum: gzSha,
          createPreRestoreBackup: true,
          preRestoreBackupId: 906,
        },
      },
      { serversRoot: tmpRoot, skipOwnership: true }
    );
    assert.equal(okRes.status, 'completed', okRes.resultMessage);
    assert.equal(okRes.meta.backupId, 13);
    assert.equal(okRes.meta.restoredFiles, 2);
    assert.equal(okRes.meta.preRestoreBackupId, 906);
    assert.equal(fs.readFileSync(path.join(srvDir, 'server.properties'), 'utf8'), 'motd=RestoredFromBackup13\n');
    assert.equal(fs.readFileSync(path.join(srvDir, 'world', 'level.dat'), 'utf8'), 'LEVELDATA');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('v1.1.6: backup.restore streams control-plane archive securely, blocks SSRF/bad SHA-256, snapshots before overwrite, and cleans temp file', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-v116-cp-restore-'));
  try {
    const srvDir = path.join(tmpRoot, 'tm-srv-6');
    const bkDir = path.join(srvDir, '.tm-backups');
    fs.mkdirSync(path.join(srvDir, 'world'), { recursive: true });
    fs.mkdirSync(bkDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(srvDir, 'server.properties'), 'motd=OldServer\n');

    const { gzipSync } = await import('node:zlib');
    const tarBuf = buildUstarTarBuffer([
      { name: 'server.properties', content: 'motd=RestoredFromCP7Z\n' },
      { name: 'world/level.dat', content: 'NEW_WORLD_LEVEL_DAT' },
    ]);
    const gzBuf = gzipSync(tarBuf);
    const gzSha = crypto.createHash('sha256').update(gzBuf).digest('hex');

    // 1. Reject SSRF / invalid downloadPath without calling fetch
    let fetchCalled = false;
    const ssrfRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 21,
          archiveSource: 'control_plane',
          downloadPath: 'https://evil.example/steal.tar.gz',
          archiveFormat: 'tar.gz',
          sourceArchiveFormat: '7z',
          createPreRestoreBackup: true,
          preRestoreBackupId: 910,
        },
      },
      {
        serversRoot: tmpRoot,
        skipOwnership: true,
        panelUrl: 'https://panel.tmhosting.test',
        authHeaders: { Authorization: 'Bearer tm_node_test' },
        fetchImpl: async () => {
          fetchCalled = true;
          throw new Error('fetch must not be called for invalid downloadPath');
        },
      }
    );
    assert.equal(ssrfRes.status, 'failed');
    assert.equal(ssrfRes.exitCode, 400);
    assert.equal(fetchCalled, false);

    // 2. Reject SHA-256 mismatch BEFORE creating pre-restore snapshot and clean up temp download
    const badShaRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 21,
          archiveSource: 'control_plane',
          downloadPath: '/api/agent/operations/77/restore-archive',
          archiveFormat: 'tar.gz',
          sourceArchiveFormat: '7z',
          createPreRestoreBackup: true,
          preRestoreBackupId: 911,
        },
      },
      {
        serversRoot: tmpRoot,
        skipOwnership: true,
        panelUrl: 'https://panel.tmhosting.test',
        authHeaders: { Authorization: 'Bearer tm_node_test' },
        fetchImpl: async () =>
          new Response(gzBuf, {
            status: 200,
            headers: {
              'content-type': 'application/gzip',
              'x-tm-archive-format': 'tar.gz',
              'x-tm-archive-size': String(gzBuf.length),
              'x-tm-archive-sha256': '0'.repeat(64),
              'x-tm-converted-from': '7z',
            },
          }),
      }
    );
    assert.equal(badShaRes.status, 'failed');
    assert.equal(badShaRes.exitCode, 409);
    assert.match(badShaRes.resultMessage, /SHA-256 mismatch/i);
    assert.equal(fs.readdirSync(bkDir).length, 0, 'temp download must be deleted and no snapshot created');
    assert.equal(fs.readFileSync(path.join(srvDir, 'server.properties'), 'utf8'), 'motd=OldServer\n');

    // 3. Successful control-plane converted 7z -> tar.gz restore with auth header, SHA-256 check, pre-restore snapshot, and temp cleanup
    let capturedAuth = '';
    const okRes = await executeOperation(
      {
        operationType: 'backup.restore',
        serverId: 6,
        payload: {
          serverId: 6,
          backupId: 21,
          archiveSource: 'control_plane',
          downloadPath: '/api/agent/operations/78/restore-archive',
          archiveFormat: 'tar.gz',
          sourceArchiveFormat: '7z',
          expectedSizeBytes: 123456, // original 7z size differs from converted tar.gz size
          expectedChecksum: 'a'.repeat(64), // original 7z sha differs from converted tar.gz sha
          createPreRestoreBackup: true,
          preRestoreBackupId: 912,
        },
      },
      {
        serversRoot: tmpRoot,
        skipOwnership: true,
        panelUrl: 'https://panel.tmhosting.test',
        authHeaders: { Authorization: 'Bearer tm_node_verified_token' },
        fetchImpl: async (url, init) => {
          assert.equal(url, 'https://panel.tmhosting.test/api/agent/operations/78/restore-archive');
          assert.equal(init.redirect, 'error');
          capturedAuth = init.headers.Authorization;
          return new Response(gzBuf, {
            status: 200,
            headers: {
              'content-type': 'application/gzip',
              'x-tm-archive-format': 'tar.gz',
              'x-tm-archive-size': String(gzBuf.length),
              'x-tm-archive-sha256': gzSha,
              'x-tm-converted-from': '7z',
            },
          });
        },
      }
    );
    assert.equal(capturedAuth, 'Bearer tm_node_verified_token');
    assert.equal(okRes.status, 'completed', okRes.resultMessage);
    assert.equal(okRes.meta.backupId, 21);
    assert.equal(okRes.meta.restoredFiles, 2);
    assert.equal(okRes.meta.preRestoreBackupId, 912);
    assert.equal(fs.readFileSync(path.join(srvDir, 'server.properties'), 'utf8'), 'motd=RestoredFromCP7Z\n');
    assert.equal(fs.readFileSync(path.join(srvDir, 'world', 'level.dat'), 'utf8'), 'NEW_WORLD_LEVEL_DAT');
    const leftoverFiles = fs.readdirSync(bkDir);
    assert.equal(leftoverFiles.some((f) => f.startsWith('.restore-dl-')), false, 'temp download must be cleaned up');
    assert.equal(leftoverFiles.some((f) => f.includes('912')), true, 'pre-restore safety snapshot must exist');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
