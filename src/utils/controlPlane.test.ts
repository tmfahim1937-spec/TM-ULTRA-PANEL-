import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildDockerContainerSpec,
  buildJavaStartupCmd,
  canSendPowerSignal,
  computeEffectiveNodeStatus,
  computeObservedTls,
  computeSafeJvmHeapMb,
  evaluateProvisionRetryEligibility,
  evaluateServerRepairEligibility,
  formatNodeStatusLabel,
  generateVpsSetupSteps,
  isAllowedOperationType,
  isRegistrationTokenValid,
  isValidAgentTokenFormat,
  isValidDockerVersion,
  isValidJarMagicBytes,
  isValidRegistrationTokenFormat,
  MAX_OPERATION_RESULT_META_BYTES,
  SlidingWindowRateLimiter,
  validateContainerRef,
  validateControlPlaneUrl,
  validateDockerContainerSpec,
  validateJavaStartupCmd,
  getSoftwareSupportInfo,
  validateOperationResultData,
  validateOperationResultMeta,
  validatePortAllocation,
  validateSafeJvmFlags,
} from './controlPlane';

test('computeEffectiveNodeStatus reports honest offline/pending/online states', () => {
  const now = 1_700_000_000_000;
  assert.equal(computeEffectiveNodeStatus({ agentStatus: 'not_configured', nowMs: now }), 'not_configured');
  assert.equal(computeEffectiveNodeStatus({ agentStatus: 'pending_installation', nowMs: now }), 'pending_installation');
  assert.equal(computeEffectiveNodeStatus({ agentStatus: 'awaiting_registration', nowMs: now }), 'awaiting_registration');
  assert.equal(
    computeEffectiveNodeStatus({ agentStatus: 'online', lastHeartbeatAt: new Date(now - 30_000), nowMs: now }),
    'online'
  );
  assert.equal(
    computeEffectiveNodeStatus({ agentStatus: 'online', lastHeartbeatAt: new Date(now - 120_000), nowMs: now }),
    'offline'
  );
  assert.equal(
    computeEffectiveNodeStatus({ agentStatus: 'online', maintenanceMode: true, lastHeartbeatAt: new Date(now), nowMs: now }),
    'maintenance'
  );
  assert.equal(formatNodeStatusLabel('awaiting_registration'), 'Awaiting Registration');
});

test('isRegistrationTokenValid enforces revocation, one-time use, and expiration', () => {
  const now = 1_700_000_000_000;
  assert.equal(isRegistrationTokenValid({ revoked: false, usedAt: null, expiresAt: new Date(now + 60_000), nowMs: now }).valid, true);
  assert.equal(isRegistrationTokenValid({ revoked: true, usedAt: null, expiresAt: new Date(now + 60_000), nowMs: now }).valid, false);
  assert.equal(isRegistrationTokenValid({ revoked: false, usedAt: new Date(now - 1_000), expiresAt: new Date(now + 60_000), nowMs: now }).valid, false);
  assert.equal(isRegistrationTokenValid({ revoked: false, usedAt: null, expiresAt: new Date(now - 1_000), nowMs: now }).valid, false);
});

test('token format validators enforce strict prefixes and entropy lengths', () => {
  assert.equal(isValidRegistrationTokenFormat(`tmreg_${'a'.repeat(48)}`), true);
  assert.equal(isValidRegistrationTokenFormat('tmreg_short'), false);
  assert.equal(isValidRegistrationTokenFormat(`tmnode_${'a'.repeat(64)}`), false);
  assert.equal(isValidAgentTokenFormat(`tmnode_${'0f'.repeat(32)}`), true);
  assert.equal(isValidAgentTokenFormat('tmnode_invalid'), false);
});

test('validateControlPlaneUrl requires HTTPS and rejects embedded credentials', () => {
  assert.equal(validateControlPlaneUrl('https://panel.tmhost.example').valid, true);
  assert.equal(validateControlPlaneUrl('http://panel.tmhost.example').valid, false);
  assert.equal(validateControlPlaneUrl('https://user:pass@panel.tmhost.example').valid, false);
  assert.equal(validateControlPlaneUrl('https://panel.tmhost.example?x=1').valid, false);
  assert.equal(validateControlPlaneUrl('http://127.0.0.1:3000', { allowInsecureLocal: true }).valid, true);
  assert.equal(validateControlPlaneUrl('http://example.com', { allowInsecureLocal: true }).valid, false);
});

test('validatePortAllocation rejects privileged ports, reserved Docker ports, invalid IPv4, and conflicts', () => {
  assert.equal(validatePortAllocation({ ip: '0.0.0.0', port: 22, existing: [] }).valid, false);
  assert.equal(validatePortAllocation({ ip: '0.0.0.0', port: 2375, existing: [] }).valid, false);
  assert.equal(validatePortAllocation({ ip: '0.0.0.0', port: 2376, existing: [] }).valid, false);
  assert.equal(validatePortAllocation({ ip: '999.999.999.999', port: 25565, existing: [] }).valid, false);
  assert.equal(validatePortAllocation({ ip: 'bad-ip', port: 25565, existing: [] }).valid, false);
  assert.equal(validatePortAllocation({ ip: '0.0.0.0', port: 25565, existing: [{ ip: '0.0.0.0', port: 25565 }] }).valid, false);
  assert.equal(validatePortAllocation({ ip: '203.0.113.10', port: 25566, existing: [{ ip: '203.0.113.10', port: 25565 }] }).valid, true);
});

test('validateContainerRef strictly scopes container name to serverId', () => {
  assert.equal(validateContainerRef('tm-srv-42', 42).valid, true);
  assert.equal(validateContainerRef('a'.repeat(64), 42).valid, true);
  assert.equal(validateContainerRef('tm-srv-99', 42).valid, false);
  assert.equal(validateContainerRef('my-arbitrary-container', 42).valid, false);
});

test('buildDockerContainerSpec passes strict validateDockerContainerSpec for Java and Bedrock', () => {
  const javaSpec = buildDockerContainerSpec({
    serverId: 42,
    edition: 'java',
    software: 'paper',
    minecraftVersion: '1.21.4',
    memoryMb: 4096,
    cpuQuotaPercent: 200,
    port: 25565,
    javaMajor: 21,
  });
  const javaCheck = validateDockerContainerSpec(javaSpec, { serverId: 42, allowedPorts: [25565] });
  assert.equal(javaCheck.valid, true, javaCheck.errors.join('; '));
  assert.equal(javaSpec.containerName, 'tm-srv-42');
  assert.equal(specBind(javaSpec), '/var/lib/tm-hosting/servers/tm-srv-42:/data:rw');

  const bedrockSpec = buildDockerContainerSpec({
    serverId: 7,
    edition: 'bedrock',
    software: 'bedrock',
    minecraftVersion: '1.21.50',
    memoryMb: 2048,
    cpuQuotaPercent: 100,
    port: 19132,
  });
  const bedrockCheck = validateDockerContainerSpec(bedrockSpec, { serverId: 7, allowedPorts: [19132] });
  assert.equal(bedrockCheck.valid, true, bedrockCheck.errors.join('; '));
});

function specBind(spec: ReturnType<typeof buildDockerContainerSpec>): string {
  return spec.HostConfig.Binds[0];
}

test('validateDockerContainerSpec rejects arbitrary mounts, privileges, namespaces, devices, bad images, and unsafe ports', () => {
  const base = () =>
    buildDockerContainerSpec({
      serverId: 42,
      edition: 'java',
      software: 'paper',
      minecraftVersion: '1.21.4',
      memoryMb: 4096,
      cpuQuotaPercent: 200,
      port: 25565,
      javaMajor: 21,
    });

  const mutations: Array<[string, (s: Record<string, any>) => void]> = [
    ['root bind mount', (s) => { s.HostConfig.Binds = ['/:/host:rw']; }],
    ['docker.sock bind mount', (s) => { s.HostConfig.Binds = ['/var/run/docker.sock:/var/run/docker.sock']; }],
    ['cross-server bind mount', (s) => { s.HostConfig.Binds = ['/var/lib/tm-hosting/servers/tm-srv-99:/data:rw']; }],
    ['extra bind mount', (s) => { s.HostConfig.Binds.push('/etc:/etc:ro'); }],
    ['path traversal bind', (s) => { s.HostConfig.Binds = ['/var/lib/tm-hosting/servers/tm-srv-42/../../etc:/data:rw']; }],
    ['Mounts array', (s) => { s.HostConfig.Mounts = [{ Type: 'bind', Source: '/etc', Target: '/mnt' }]; }],
    ['VolumesFrom', (s) => { s.HostConfig.VolumesFrom = ['other']; }],
    ['Devices', (s) => { s.HostConfig.Devices = [{ PathOnHost: '/dev/fuse', PathInContainer: '/dev/fuse' }]; }],
    ['DeviceCgroupRules', (s) => { s.HostConfig.DeviceCgroupRules = ['a *:* rwm']; }],
    ['Privileged true', (s) => { s.HostConfig.Privileged = true; }],
    ['NetworkMode host', (s) => { s.HostConfig.NetworkMode = 'host'; }],
    ['PidMode host', (s) => { s.HostConfig.PidMode = 'host'; }],
    ['IpcMode host', (s) => { s.HostConfig.IpcMode = 'host'; }],
    ['UsernsMode host', (s) => { s.HostConfig.UsernsMode = 'host'; }],
    ['CapAdd SYS_ADMIN', (s) => { s.HostConfig.CapAdd = ['SYS_ADMIN']; }],
    ['CapDrop empty', (s) => { s.HostConfig.CapDrop = []; }],
    ['SecurityOpt unconfined', (s) => { s.HostConfig.SecurityOpt = ['seccomp=unconfined']; }],
    ['root User', (s) => { s.User = '0:0'; }],
    ['unapproved Image', (s) => { s.Image = 'attacker.io/evil:latest'; }],
    ['wrong containerName', (s) => { s.containerName = 'tm-srv-99'; }],
    ['LD_PRELOAD env', (s) => { s.Env.push('LD_PRELOAD=/tmp/pwn.so'); }],
    ['DOCKER_HOST env', (s) => { s.Env.push('DOCKER_HOST=tcp://127.0.0.1:2375'); }],
    ['port 2375 binding', (s) => { s.ExposedPorts = { '2375/tcp': {} }; s.HostConfig.PortBindings = { '2375/tcp': [{ HostIp: '0.0.0.0', HostPort: '2375' }] }; }],
  ];

  for (const [label, mutate] of mutations) {
    const mutated = base() as unknown as Record<string, any>;
    mutate(mutated);
    const res = validateDockerContainerSpec(mutated, { serverId: 42 });
    assert.equal(res.valid, false, `Expected rejection for: ${label}`);
    assert.ok(res.errors.length > 0, `Expected error message for: ${label}`);
  }
});

test('isAllowedOperationType rejects arbitrary shell operations', () => {
  assert.equal(isAllowedOperationType('server.start'), true);
  assert.equal(isAllowedOperationType('docker.check'), true);
  assert.equal(isAllowedOperationType('shell.exec'), false);
  assert.equal(isAllowedOperationType('rm -rf /'), false);
});

test('generateVpsSetupSteps produces all 8 Ubuntu wizard steps with HTTPS installer URL and safe registration', () => {
  const steps = generateVpsSetupSteps({
    controlPlaneUrl: 'https://panel.tmhost.example',
    nodeName: 'mumbai-01',
    fqdn: 'bom1.tmhost.example',
    registrationToken: 'tmreg_sample',
  });
  assert.equal(steps.length, 8);
  assert.ok(steps[3].commands[1].includes('TM_CONTROL_PLANE_URL="https://panel.tmhost.example"'));
  assert.ok(steps[3].commands[0].includes("--proto '=https' --tlsv1.2"));
  assert.ok(steps[4].commands[0].includes('TM_REGISTRATION_TOKEN'));
  assert.ok(steps[4].commands[1].includes('tmreg_sample'));
  assert.equal(steps[0].isInstructionOnly, true);
  assert.equal(steps[4].isInstructionOnly, false);

  // Plain HTTP URL must be rejected/replaced with safe placeholder
  const insecureSteps = generateVpsSetupSteps({
    controlPlaneUrl: 'http://insecure.example',
    nodeName: 'node-02',
    fqdn: 'n2.example.com',
  });
  assert.equal(insecureSteps[3].commands[0].includes('http://insecure.example'), false);
});

test('isValidDockerVersion validates version strings and rejects injection/oversized inputs', () => {
  assert.equal(isValidDockerVersion('27.3.1'), true);
  assert.equal(isValidDockerVersion('24.0.7-0ubuntu4.1'), true);
  assert.equal(isValidDockerVersion('26.1.4+dfsg1-1'), true);
  assert.equal(isValidDockerVersion(''), false);
  assert.equal(isValidDockerVersion('27.3.1; rm -rf /'), false);
  assert.equal(isValidDockerVersion('abc'), false);
  assert.equal(isValidDockerVersion('1.' + '0'.repeat(70)), false);
  assert.equal(isValidDockerVersion(null), false);
});

test('computeObservedTls derives TLS strictly from server-observed request properties', () => {
  assert.equal(computeObservedTls({ secure: true }), true);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: 'https' }), true);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: 'https, http' }), true);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: 'HTTPS' }), true);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: 'http' }), false);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: 'http, https' }), false);
  assert.equal(computeObservedTls({ secure: false }), false);
  assert.equal(computeObservedTls({ secure: false, forwardedProto: ['https', 'http'] }), true);
});

test('validateOperationResultMeta enforces per-operation allowlists, value checks, key counts, and byte limits', () => {
  const validDocker = validateOperationResultMeta('docker.check', null, {
    healthy: true,
    version: '27.3.1',
    containerCount: 4,
    runningContainers: 2,
  });
  assert.equal(validDocker.valid, true);
  assert.deepEqual(validDocker.sanitized, {
    healthy: true,
    version: '27.3.1',
    containerCount: 4,
    runningContainers: 2,
  });

  const validCreate = validateOperationResultMeta('server.create', 42, {
    containerId: 'a'.repeat(64),
    containerName: 'tm-srv-42',
    volumePath: '/var/lib/tm-hosting/servers/tm-srv-42',
    serverStatus: 'offline',
  });
  assert.equal(validCreate.valid, true);
  assert.equal(validCreate.sanitized.containerName, 'tm-srv-42');

  // Disallowed key for operation type
  const crossOp = validateOperationResultMeta('server.start', 42, {
    containerId: 'a'.repeat(64),
  });
  assert.equal(crossOp.valid, false);

  // Wrong containerName / volumePath for serverId
  const wrongName = validateOperationResultMeta('server.create', 42, {
    containerName: 'tm-srv-99',
  });
  assert.equal(wrongName.valid, false);

  const wrongVolume = validateOperationResultMeta('server.create', 42, {
    volumePath: '/etc/passwd',
  });
  assert.equal(wrongVolume.valid, false);

  // runningContainers > containerCount
  const inconsistentCounts = validateOperationResultMeta('docker.check', null, {
    healthy: true,
    containerCount: 1,
    runningContainers: 5,
  });
  assert.equal(inconsistentCounts.valid, false);

  // Invalid serverStatus
  const badStatus = validateOperationResultMeta('server.start', 42, {
    serverStatus: 'root_shell',
  });
  assert.equal(badStatus.valid, false);

  // Too many keys (> 12)
  const tooManyKeys: Record<string, unknown> = {};
  for (let i = 0; i < 13; i += 1) tooManyKeys[`k${i}`] = 'v';
  assert.equal(validateOperationResultMeta('docker.check', null, tooManyKeys).valid, false);

  // Exceeds MAX_OPERATION_RESULT_META_BYTES
  const oversized = validateOperationResultMeta('docker.check', null, {
    version: 'x'.repeat(MAX_OPERATION_RESULT_META_BYTES + 10),
  });
  assert.equal(oversized.valid, false);

  // Null/undefined accepted as empty metadata
  assert.deepEqual(validateOperationResultMeta('server.stop', 42, null), { valid: true, sanitized: {} });
});

test('SlidingWindowRateLimiter enforces per-key quota, retryAfterSec, window expiry, and maxKeys bound', () => {
  let now = 1_000_000;
  const limiter = new SlidingWindowRateLimiter({
    maxRequests: 2,
    windowMs: 10_000,
    maxKeys: 2,
  });

  assert.equal(limiter.check('ip1', now).allowed, true);
  assert.equal(limiter.check('ip1', now).allowed, true);
  const blocked = limiter.check('ip1', now);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);

  // Different key still allowed
  assert.equal(limiter.check('ip2', now).allowed, true);
  // Adding a 3rd key evicts oldest key (ip1) so memory stays bounded
  assert.equal(limiter.check('ip3', now).allowed, true);
  assert.equal(limiter.size, 2);

  // After window expires, quota resets
  now += 10_001;
  assert.equal(limiter.check('ip2', now).allowed, true);
});

test('evaluateProvisionRetryEligibility enforces pending_provision, online node, and duplicate prevention', () => {
  // Happy path: FREEFUN-MC (#2) stuck in pending_provision on an online node with no active create op
  const ok = evaluateProvisionRetryEligibility({
    serverStatus: 'pending_provision',
    containerId: '',
    nodeId: 1,
    nodeEffectiveStatus: 'online',
    hasActiveCreateOperation: false,
  });
  assert.equal(ok.allowed, true);
  assert.equal(ok.httpStatus, 200);

  // Duplicate active server.create operation blocked
  const dup = evaluateProvisionRetryEligibility({
    serverStatus: 'pending_provision',
    containerId: '',
    nodeId: 1,
    nodeEffectiveStatus: 'online',
    hasActiveCreateOperation: true,
  });
  assert.equal(dup.allowed, false);
  assert.equal(dup.httpStatus, 409);

  // Already provisioned server blocked
  const already = evaluateProvisionRetryEligibility({
    serverStatus: 'offline',
    containerId: 'a'.repeat(64),
    nodeId: 1,
    nodeEffectiveStatus: 'online',
    hasActiveCreateOperation: false,
  });
  assert.equal(already.allowed, false);
  assert.equal(already.httpStatus, 409);

  // Offline node blocked
  const offlineNode = evaluateProvisionRetryEligibility({
    serverStatus: 'pending_provision',
    containerId: '',
    nodeId: 1,
    nodeEffectiveStatus: 'offline',
    hasActiveCreateOperation: false,
  });
  assert.equal(offlineNode.allowed, false);
  assert.equal(offlineNode.httpStatus, 503);

  // Missing node assignment blocked
  const noNode = evaluateProvisionRetryEligibility({
    serverStatus: 'pending_provision',
    containerId: '',
    nodeId: null,
    nodeEffectiveStatus: 'not_configured',
    hasActiveCreateOperation: false,
  });
  assert.equal(noNode.allowed, false);
  assert.equal(noNode.httpStatus, 409);
});

test('canSendPowerSignal blocks power actions until container is confirmed provisioned', () => {
  assert.equal(canSendPowerSignal({ serverStatus: 'pending_provision', containerId: '' }).allowed, false);
  assert.equal(canSendPowerSignal({ serverStatus: 'offline', containerId: '' }).allowed, false);
  assert.equal(canSendPowerSignal({ serverStatus: 'offline', containerId: 'not-a-hex-id' }).allowed, false);
  assert.equal(canSendPowerSignal({ serverStatus: 'offline', containerId: 'a'.repeat(64) }).allowed, true);
  assert.equal(canSendPowerSignal({ serverStatus: 'running', containerId: 'deadbeef1234' }).allowed, true);
});

test('buildJavaStartupCmd and validateJavaStartupCmd enforce safe non-shell Cmd arrays and heap headroom', () => {
  const heap512 = computeSafeJvmHeapMb(512);
  assert.ok(heap512.xmxMb >= 256 && heap512.xmxMb <= 384);
  const heap4096 = computeSafeJvmHeapMb(4096);
  assert.ok(heap4096.xmxMb < 4096 && heap4096.xmsMb <= heap4096.xmxMb);

  const cmd = buildJavaStartupCmd({ memoryMb: 4096 });
  assert.equal(cmd[0], 'java');
  assert.equal(cmd[3], '-jar');
  assert.equal(cmd[4], 'server.jar');
  assert.equal(cmd[5], '--nogui');
  assert.equal(validateJavaStartupCmd(cmd, 4096 * 1024 * 1024).valid, true);

  // Rejects null, empty, shell injection, -javaagent, wrong JAR, and excessive heap
  assert.equal(validateJavaStartupCmd(null, 4096 * 1024 * 1024).valid, false);
  assert.equal(validateJavaStartupCmd([], 4096 * 1024 * 1024).valid, false);
  assert.equal(validateJavaStartupCmd(['/bin/sh', '-c', 'java -jar server.jar'], 4096 * 1024 * 1024).valid, false);
  assert.equal(validateJavaStartupCmd(['java', '-Xms256M', '-Xmx4096M', '-jar', 'server.jar', '--nogui'], 4096 * 1024 * 1024).valid, false);
  assert.equal(validateJavaStartupCmd(['java', '-Xms256M', '-Xmx1024M', '-jar', '../evil.jar', '--nogui'], 4096 * 1024 * 1024).valid, false);
  assert.equal(validateJavaStartupCmd(['java', '-Xms256M', '-Xmx1024M', '-jar', 'server.jar;id', '--nogui'], 4096 * 1024 * 1024).valid, false);

  // buildDockerContainerSpec sets Cmd for Java; validateDockerContainerSpec rejects Cmd=null on Java
  const spec = buildDockerContainerSpec({
    serverId: 5,
    edition: 'java',
    software: 'paper',
    minecraftVersion: '1.21.4',
    memoryMb: 2048,
    cpuQuotaPercent: 200,
    port: 25565,
    javaMajor: 21,
  });
  assert.ok(Array.isArray(spec.Cmd) && spec.Cmd[0] === 'java');
  assert.equal(validateDockerContainerSpec(spec, { serverId: 5, allowedPorts: [25565] }).valid, true);
  const brokenSpec = { ...spec, Cmd: null };
  assert.equal(validateDockerContainerSpec(brokenSpec, { serverId: 5, allowedPorts: [25565] }).valid, false);
});

test('isValidJarMagicBytes and server.repair eligibility/metadata work correctly', () => {
  assert.equal(isValidJarMagicBytes(Uint8Array.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00])), true);
  assert.equal(isValidJarMagicBytes(Buffer.from('<!doctype html>')), false);
  assert.equal(isValidJarMagicBytes(new Uint8Array(2)), false);

  assert.equal(isAllowedOperationType('server.repair'), true);
  assert.equal(
    evaluateServerRepairEligibility({
      nodeId: 5,
      nodeEffectiveStatus: 'online',
      hasActiveProvisionOperation: false,
    }).allowed,
    true
  );
  assert.equal(
    evaluateServerRepairEligibility({
      nodeId: 5,
      nodeEffectiveStatus: 'online',
      hasActiveProvisionOperation: true,
    }).httpStatus,
    409
  );
  assert.equal(
    evaluateServerRepairEligibility({
      nodeId: 5,
      nodeEffectiveStatus: 'offline',
      hasActiveProvisionOperation: false,
    }).httpStatus,
    503
  );
  assert.equal(
    validateOperationResultMeta('server.repair', 5, {
      containerId: 'a'.repeat(64),
      containerName: 'tm-srv-5',
      volumePath: '/var/lib/tm-hosting/servers/tm-srv-5',
      serverStatus: 'offline',
    }).valid,
    true
  );
});

test('v1.1.0 files.* allowlist and backup.create metadata validation work properly', () => {
  for (const op of [
    'files.list',
    'files.read',
    'files.write',
    'files.mkdir',
    'files.delete',
    'files.rename',
    'files.copy',
    'files.move',
    'files.duplicate',
    'files.compress',
    'files.extract',
  ]) {
    assert.equal(isAllowedOperationType(op), true, `Expected ${op} to be allowed`);
  }
  const bkMeta = validateOperationResultMeta('backup.create', 5, {
    backupId: 12,
    sizeBytes: 4096,
    checksum: 'a'.repeat(64),
    archiveFormat: 'zip',
    archivePath: '.tm-backups/backup-12.zip',
    fileCount: 7,
  });
  assert.equal(bkMeta.valid, true);
  assert.equal(
    validateOperationResultMeta('backup.create', 5, {
      archivePath: '../../etc/passwd',
    }).valid,
    false
  );
});

test('validateOperationResultData accepts bounded JSON for all files.* ops and rejects extra, invalid, oversized, or disallowed payloads', () => {
  assert.equal(validateOperationResultData('files.list', { directory: '/', entries: [{ name: 'server.properties' }] }).valid, true);
  assert.equal(validateOperationResultData('files.list', undefined).valid, true);
  assert.equal(validateOperationResultData('files.read', { path: '/server.properties', encoding: 'utf8', sizeBytes: 12, content: 'motd=hi' }).valid, true);
  assert.equal(validateOperationResultData('files.write', { path: '/server.properties', sizeBytes: 12 }).valid, true);
  assert.equal(validateOperationResultData('files.mkdir', { path: '/plugins' }).valid, true);
  assert.equal(validateOperationResultData('files.rename', { from: '/a.txt', to: '/b.txt' }).valid, true);
  assert.equal(validateOperationResultData('files.move', { from: '/a.jar', to: '/plugins/a.jar' }).valid, true);
  assert.equal(validateOperationResultData('files.copy', { from: '/a.yml', to: '/b.yml' }).valid, true);
  assert.equal(validateOperationResultData('files.duplicate', { path: '/a-copy.yml' }).valid, true);
  assert.equal(validateOperationResultData('files.compress', { archivePath: '/arc.zip', sizeBytes: 512, fileCount: 2, checksum: 'a'.repeat(64) }).valid, true);
  assert.equal(validateOperationResultData('files.extract', { destination: '/plugins', extractedCount: 3 }).valid, true);
  assert.equal(validateOperationResultData('files.delete', { deleted: 1 }).valid, true);

  // Strict field allowlist & type checks
  assert.equal(validateOperationResultData('files.move', { from: '/a', to: '/b', extra: 'nope' }).valid, false);
  assert.equal(validateOperationResultData('files.write', { path: '/a', sizeBytes: -5 }).valid, false);
  assert.equal(validateOperationResultData('server.start', { foo: 'bar' }).valid, false);
  const huge = { content: 'x'.repeat(2_200_000) };
  assert.equal(validateOperationResultData('files.read', huge).valid, false);
});

test('validateSafeJvmFlags accepts Aikar flags and rejects unsafe overrides/shell injection', () => {
  assert.equal(validateSafeJvmFlags('-XX:+UseG1GC -XX:+ParallelRefProcEnabled -XX:MaxGCPauseMillis=200').valid, true);
  assert.equal(validateSafeJvmFlags('').valid, true);
  assert.equal(validateSafeJvmFlags('-javaagent:/tmp/evil.jar').valid, false);
  assert.equal(validateSafeJvmFlags('-XX:+UseG1GC; rm -rf /').valid, false);
  assert.equal(validateSafeJvmFlags('-Xmx64G').valid, false);
});

test('getSoftwareSupportInfo accurately distinguishes auto-install vs manual JAR software', () => {
  assert.equal(getSoftwareSupportInfo('paper').autoInstallSupported, true);
  assert.equal(getSoftwareSupportInfo('folia').autoInstallSupported, true);
  assert.equal(getSoftwareSupportInfo('purpur').autoInstallSupported, true);
  assert.equal(getSoftwareSupportInfo('vanilla').autoInstallSupported, true);
  assert.equal(getSoftwareSupportInfo('fabric').autoInstallSupported, true);
  assert.equal(getSoftwareSupportInfo('forge').autoInstallSupported, false);
  assert.equal(getSoftwareSupportInfo('neoforge').autoInstallSupported, false);
  assert.equal(getSoftwareSupportInfo('spigot').autoInstallSupported, false);
});



