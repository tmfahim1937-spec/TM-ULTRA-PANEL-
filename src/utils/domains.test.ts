import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildManagedDnsPlan,
  computeDomainOverallStatus,
  detectDnsConflicts,
  formatJavaConnectionAddress,
  isPublicRoutableIpv4,
  isSafeManagedRecordToDelete,
  isValidIpv4,
  isValidPort,
  validateDomainName,
  validateSubdomain,
  type CloudflareDnsRecordLite,
} from './domains.ts';
import { decryptSecret, encryptSecret, maskSecret } from '../server/crypto.ts';
import {
  CloudflareApiError,
  listCloudflareZones,
  verifyCloudflareToken,
  verifyDnsResolution,
} from '../server/cloudflare.ts';
import { executeCloudflareDnsSync } from '../server/routes/domains.ts';

const VALID_ZONE_ID = '0123456789abcdef0123456789abcdef';
const REC_A_ID = 'aaaa1111bbbb2222cccc3333dddd4444';
const REC_SRV_ID = 'eeee5555ffff6666aaaa7777bbbb8888';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('validateDomainName accepts valid domains and rejects protocols/paths/invalid labels', () => {
  assert.deepEqual(validateDomainName('Example.COM.'), { valid: true, value: 'example.com' });
  assert.equal(validateDomainName('sub.example.co.uk').valid, true);
  assert.equal(validateDomainName('https://example.com').valid, false);
  assert.equal(validateDomainName('example.com/path').valid, false);
  assert.equal(validateDomainName('example.com:25565').valid, false);
  assert.equal(validateDomainName('localhost').valid, false);
  assert.equal(validateDomainName('-bad.com').valid, false);
  assert.equal(validateDomainName('').valid, false);
});

test('validateSubdomain accepts valid labels and rejects apex, wildcard, protocols, spaces', () => {
  assert.deepEqual(validateSubdomain(' PLAY '), { valid: true, value: 'play' });
  assert.deepEqual(validateSubdomain('mc.eu'), { valid: true, value: 'mc.eu' });
  assert.equal(validateSubdomain('@').valid, false);
  assert.equal(validateSubdomain('*').valid, false);
  assert.equal(validateSubdomain('').valid, false);
  assert.equal(validateSubdomain('https://play').valid, false);
  assert.equal(validateSubdomain('play server').valid, false);
  assert.equal(validateSubdomain('-play').valid, false);
  assert.equal(validateSubdomain('play-').valid, false);
});

test('isValidIpv4 and isPublicRoutableIpv4 block private, loopback, CGNAT, and RFC 5737 example IPs', () => {
  assert.equal(isValidIpv4('198.252.206.16'), true);
  assert.equal(isValidIpv4('01.2.3.4'), false);
  assert.equal(isValidIpv4('256.1.1.1'), false);
  assert.equal(isValidIpv4('not-an-ip'), false);

  // Public routable IPv4 should pass
  assert.equal(isPublicRoutableIpv4('198.252.206.16').routable, true);
  assert.equal(isPublicRoutableIpv4('1.1.1.1').routable, true);
  assert.equal(isPublicRoutableIpv4('8.8.8.8').routable, true);

  // Non-public and documentation/example IPs must be rejected
  for (const blocked of [
    '0.0.0.0',
    '10.0.0.5',
    '100.64.0.10',
    '127.0.0.1',
    '169.254.1.1',
    '172.16.0.5',
    '192.0.0.1',
    '192.0.2.1',
    '192.168.1.25',
    '198.18.0.1',
    '198.51.100.5',
    '203.0.113.10',
    '224.0.0.1',
  ]) {
    assert.equal(isPublicRoutableIpv4(blocked).routable, false, `Expected ${blocked} to be rejected`);
  }
});

test('isValidPort enforces valid TCP port bounds', () => {
  assert.equal(isValidPort(25565), true);
  assert.equal(isValidPort(25570), true);
  assert.equal(isValidPort(1), true);
  assert.equal(isValidPort(65535), true);
  assert.equal(isValidPort(0), false);
  assert.equal(isValidPort(65536), false);
  assert.equal(isValidPort(25565.5), false);
  assert.equal(isValidPort('abc'), false);
});

test('buildManagedDnsPlan creates DNS-only A record for port 25565 and A + SRV for non-default ports', () => {
  const defaultPlan = buildManagedDnsPlan({
    subdomain: 'play',
    zoneName: 'example.com',
    publicIp: '198.252.206.16',
    port: 25565,
    serverId: 5,
  });
  assert.equal(defaultPlan.fqdn, 'play.example.com');
  assert.equal(defaultPlan.requiresSrv, false);
  assert.equal(defaultPlan.aRecord.proxied, false);
  assert.equal(defaultPlan.aRecord.type, 'A');
  assert.equal(defaultPlan.aRecord.content, '198.252.206.16');
  assert.equal(defaultPlan.srvRecord, null);

  const customPortPlan = buildManagedDnsPlan({
    subdomain: 'survival',
    zoneName: 'example.com',
    publicIp: '198.252.206.16',
    port: 25570,
    serverId: 6,
  });
  assert.equal(customPortPlan.fqdn, 'survival.example.com');
  assert.equal(customPortPlan.requiresSrv, true);
  assert.equal(customPortPlan.aRecord.proxied, false);
  assert.ok(customPortPlan.srvRecord);
  assert.equal(customPortPlan.srvRecord!.type, 'SRV');
  assert.equal(customPortPlan.srvRecord!.name, '_minecraft._tcp.survival.example.com');
  assert.equal(customPortPlan.srvRecord!.proxied, false);
  assert.deepEqual(customPortPlan.srvRecord!.data, {
    service: '_minecraft',
    proto: '_tcp',
    name: 'survival.example.com',
    priority: 0,
    weight: 5,
    port: 25570,
    target: 'survival.example.com',
  });

  // Must refuse RFC 5737 example IP
  assert.throws(() =>
    buildManagedDnsPlan({
      subdomain: 'play',
      zoneName: 'example.com',
      publicIp: '203.0.113.10',
      port: 25565,
      serverId: 5,
    })
  );
});

test('detectDnsConflicts ignores unrelated records, blocks conflicting A/AAAA/CNAME/SRV, and reuses own IDs', () => {
  const plan = buildManagedDnsPlan({
    subdomain: 'play',
    zoneName: 'example.com',
    publicIp: '198.252.206.16',
    port: 25570,
    serverId: 5,
  });

  const existing: CloudflareDnsRecordLite[] = [
    { id: 'txt1', type: 'TXT', name: 'play.example.com', content: 'v=spf1 -all' },
    { id: 'mx1', type: 'MX', name: 'example.com', content: 'mail.example.com' },
    { id: 'other-a', type: 'A', name: 'www.example.com', content: '198.252.206.99', proxied: true },
    { id: 'conflict-a', type: 'A', name: 'play.example.com', content: '1.2.3.4', proxied: true },
    {
      id: 'conflict-srv',
      type: 'SRV',
      name: '_minecraft._tcp.play.example.com',
      data: { port: 25580, target: 'other.example.com' },
    },
  ];

  const blocked = detectDnsConflicts({ existing, plan });
  assert.equal(blocked.conflicts.length, 2);
  assert.equal(blocked.reusableARecord, null);
  assert.equal(blocked.reusableSrvRecord, null);

  // Own managed record IDs should be reusable with zero conflicts
  const owned = detectDnsConflicts({
    existing,
    plan,
    managedARecordId: 'conflict-a',
    managedSrvRecordId: 'conflict-srv',
  });
  assert.equal(owned.conflicts.length, 0);
  assert.equal(owned.reusableARecord?.id, 'conflict-a');
  assert.equal(owned.reusableSrvRecord?.id, 'conflict-srv');

  // CNAME and AAAA on exact target hostname also conflict
  const cnameConflict = detectDnsConflicts({
    existing: [{ id: 'c1', type: 'CNAME', name: 'play.example.com', content: 'proxy.example.net' }],
    plan,
  });
  assert.equal(cnameConflict.conflicts.length, 1);
  assert.equal(cnameConflict.conflicts[0].type, 'CNAME');
});

test('isSafeManagedRecordToDelete checks exact record type and hostname ownership', () => {
  assert.equal(
    isSafeManagedRecordToDelete({
      record: { id: REC_A_ID, type: 'A', name: 'play.example.com.' },
      expectedType: 'A',
      expectedName: 'play.example.com',
    }),
    true
  );
  assert.equal(
    isSafeManagedRecordToDelete({
      record: { id: REC_A_ID, type: 'TXT', name: 'play.example.com' },
      expectedType: 'A',
      expectedName: 'play.example.com',
    }),
    false
  );
  assert.equal(
    isSafeManagedRecordToDelete({
      record: { id: REC_SRV_ID, type: 'SRV', name: '_minecraft._tcp.other.example.com' },
      expectedType: 'SRV',
      expectedName: '_minecraft._tcp.play.example.com',
    }),
    false
  );
});

test('computeDomainOverallStatus never reports connection_verified without real DNS and TCP verification', () => {
  assert.equal(
    computeDomainOverallStatus({
      recordsCreated: false,
      requiresSrv: false,
      aVerified: false,
      srvVerified: false,
      tcpReachable: false,
    }).overallStatus,
    'configuring'
  );

  // Records created, TCP open, but DNS not verified yet => dns_pending (NOT connection_verified)
  assert.equal(
    computeDomainOverallStatus({
      recordsCreated: true,
      requiresSrv: false,
      aVerified: false,
      srvVerified: false,
      tcpReachable: true,
    }).overallStatus,
    'dns_pending'
  );

  // Non-default port with A verified but SRV missing => dns_pending
  assert.equal(
    computeDomainOverallStatus({
      recordsCreated: true,
      requiresSrv: true,
      aVerified: true,
      srvVerified: false,
      tcpReachable: true,
    }).overallStatus,
    'dns_pending'
  );

  // DNS verified, TCP unreachable => dns_verified (NOT connection_verified)
  const dnsOnly = computeDomainOverallStatus({
    recordsCreated: true,
    requiresSrv: true,
    aVerified: true,
    srvVerified: true,
    tcpReachable: false,
  });
  assert.equal(dnsOnly.overallStatus, 'dns_verified');
  assert.equal(dnsOnly.connectionStatus, 'unreachable');

  // DNS verified AND TCP reachable => connection_verified
  const full = computeDomainOverallStatus({
    recordsCreated: true,
    requiresSrv: true,
    aVerified: true,
    srvVerified: true,
    tcpReachable: true,
  });
  assert.equal(full.overallStatus, 'connection_verified');
  assert.equal(full.dnsStatus, 'dns_verified');
  assert.equal(full.connectionStatus, 'connection_verified');

  // Explicit failure
  assert.equal(
    computeDomainOverallStatus({
      recordsCreated: true,
      requiresSrv: false,
      aVerified: false,
      srvVerified: false,
      tcpReachable: false,
      failed: true,
    }).overallStatus,
    'failed'
  );
});

test('formatJavaConnectionAddress returns clean domain on 25565 or verified SRV and IP:PORT fallback otherwise', () => {
  assert.deepEqual(
    formatJavaConnectionAddress({
      fqdn: 'play.example.com',
      publicIp: '198.252.206.16',
      port: 25565,
      requiresSrv: false,
      aVerified: true,
      srvVerified: false,
    }),
    {
      primaryAddress: 'play.example.com',
      fallbackAddress: '198.252.206.16',
      usesSrv: false,
      usingFallback: false,
    }
  );

  assert.deepEqual(
    formatJavaConnectionAddress({
      fqdn: 'survival.example.com',
      publicIp: '198.252.206.16',
      port: 25570,
      requiresSrv: true,
      aVerified: true,
      srvVerified: true,
    }),
    {
      primaryAddress: 'survival.example.com',
      fallbackAddress: '198.252.206.16:25570',
      usesSrv: true,
      usingFallback: false,
    }
  );

  assert.deepEqual(
    formatJavaConnectionAddress({
      fqdn: 'survival.example.com',
      publicIp: '198.252.206.16',
      port: 25570,
      requiresSrv: true,
      aVerified: true,
      srvVerified: false,
    }),
    {
      primaryAddress: '198.252.206.16:25570',
      fallbackAddress: '198.252.206.16:25570',
      usesSrv: false,
      usingFallback: true,
    }
  );
});

test('encryptSecret, decryptSecret, and maskSecret protect Cloudflare API tokens at rest', () => {
  const sampleToken = 'cf_scoped_token_example_1234567890abcdef';
  const encrypted = encryptSecret(sampleToken);
  assert.notEqual(encrypted, sampleToken);
  assert.equal(encrypted.includes(sampleToken), false);
  assert.equal(decryptSecret(encrypted), sampleToken);

  const masked = maskSecret(sampleToken);
  assert.equal(masked.includes('1234567890'), false);
  assert.equal(masked.length > 0, true);
});

test('verifyCloudflareToken and listCloudflareZones enforce strict HTTPS redirects=error and validation', async () => {
  await assert.rejects(() => verifyCloudflareToken('short'), CloudflareApiError);

  const seenInits: Array<RequestInit | undefined> = [];
  const fakeFetch = async (url: string, init?: RequestInit): Promise<Response> => {
    seenInits.push(init);
    if (url.endsWith('/user/tokens/verify')) {
      return jsonResponse({ success: true, result: { id: 'tok_123', status: 'active' } });
    }
    if (url.includes('/zones?')) {
      return jsonResponse({
        success: true,
        result: [{ id: VALID_ZONE_ID, name: 'Example.COM', status: 'active' }],
        result_info: { page: 1, total_pages: 1 },
      });
    }
    return jsonResponse({ success: false, errors: [{ message: 'Unexpected URL' }] }, 404);
  };

  const verified = await verifyCloudflareToken('cf_valid_scoped_token_1234567890', fakeFetch);
  assert.equal(verified.valid, true);
  assert.equal(verified.tokenId, 'tok_123');

  const zones = await listCloudflareZones('cf_valid_scoped_token_1234567890', fakeFetch);
  assert.deepEqual(zones, [{ id: VALID_ZONE_ID, name: 'example.com', status: 'active' }]);
  assert.ok(seenInits.every((i) => i?.redirect === 'error'));
});

test('executeCloudflareDnsSync creates DNS-only A for 25565, A+SRV for 25570, and returns 409 on conflict', async () => {
  const createdPayloads: Array<Record<string, unknown>> = [];
  const fakeFetchPort25565 = async (url: string, init?: RequestInit): Promise<Response> => {
    if (init?.method === 'GET' && url.includes('/dns_records?')) {
      return jsonResponse({ success: true, result: [], result_info: { page: 1, total_pages: 1 } });
    }
    if (init?.method === 'POST' && url.endsWith('/dns_records')) {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      createdPayloads.push(body);
      return jsonResponse({ success: true, result: { id: REC_A_ID, ...body } });
    }
    return jsonResponse({ success: false, errors: [{ message: 'Unexpected' }] }, 500);
  };

  const resDefault = await executeCloudflareDnsSync({
    token: 'cf_valid_scoped_token_1234567890',
    zoneId: VALID_ZONE_ID,
    zoneName: 'example.com',
    subdomain: 'play',
    publicIp: '198.252.206.16',
    port: 25565,
    serverId: 5,
    fetchFn: fakeFetchPort25565,
  });
  assert.equal(resDefault.ok, true);
  assert.equal(createdPayloads.length, 1);
  assert.equal(createdPayloads[0]['type'], 'A');
  assert.equal(createdPayloads[0]['proxied'], false);
  if (resDefault.ok) {
    assert.equal(resDefault.aRecordId, REC_A_ID);
    assert.equal(resDefault.srvRecordId, '');
  }

  // Non-default port 25570 creates both A and _minecraft._tcp SRV
  createdPayloads.length = 0;
  const fakeFetchNonDefault = async (url: string, init?: RequestInit): Promise<Response> => {
    if (init?.method === 'GET' && url.includes('/dns_records?')) {
      return jsonResponse({ success: true, result: [], result_info: { page: 1, total_pages: 1 } });
    }
    if (init?.method === 'POST' && url.endsWith('/dns_records')) {
      const body = JSON.parse(String(init.body)) as Record<string, unknown>;
      createdPayloads.push(body);
      return jsonResponse({
        success: true,
        result: { id: body['type'] === 'A' ? REC_A_ID : REC_SRV_ID, ...body },
      });
    }
    return jsonResponse({ success: false, errors: [{ message: 'Unexpected' }] }, 500);
  };

  const resCustom = await executeCloudflareDnsSync({
    token: 'cf_valid_scoped_token_1234567890',
    zoneId: VALID_ZONE_ID,
    zoneName: 'example.com',
    subdomain: 'mc',
    publicIp: '198.252.206.16',
    port: 25570,
    serverId: 6,
    fetchFn: fakeFetchNonDefault,
  });
  assert.equal(resCustom.ok, true);
  assert.equal(createdPayloads.length, 2);
  assert.equal(createdPayloads[0]['type'], 'A');
  assert.equal(createdPayloads[0]['proxied'], false);
  assert.equal(createdPayloads[1]['type'], 'SRV');
  assert.equal(createdPayloads[1]['name'], '_minecraft._tcp.mc.example.com');
  if (resCustom.ok) {
    assert.equal(resCustom.aRecordId, REC_A_ID);
    assert.equal(resCustom.srvRecordId, REC_SRV_ID);
  }

  // Conflict returns 409 without issuing any POST/PUT/DELETE
  let mutated = false;
  const fakeFetchConflict = async (_url: string, init?: RequestInit): Promise<Response> => {
    if (init?.method !== 'GET') mutated = true;
    return jsonResponse({
      success: true,
      result: [{ id: 'existing-a', type: 'A', name: 'play.example.com', content: '198.51.100.88', proxied: false }],
      result_info: { page: 1, total_pages: 1 },
    });
  };
  const conflictRes = await executeCloudflareDnsSync({
    token: 'cf_valid_scoped_token_1234567890',
    zoneId: VALID_ZONE_ID,
    zoneName: 'example.com',
    subdomain: 'play',
    publicIp: '198.252.206.16',
    port: 25565,
    serverId: 5,
    fetchFn: fakeFetchConflict,
  });
  assert.equal(conflictRes.ok, false);
  assert.equal(mutated, false);
  if (!conflictRes.ok) {
    assert.equal(conflictRes.status, 409);
    assert.equal(conflictRes.conflicts.length, 1);
  }
});

test('verifyDnsResolution verifies A and SRV records via resolver and Cloudflare DoH', async () => {
  const resDefault = await verifyDnsResolution({
    fqdn: 'play.example.com',
    expectedIp: '198.252.206.16',
    expectedPort: 25565,
    requiresSrv: false,
    resolve4Fn: async () => ['198.252.206.16'],
    resolveSrvFn: async () => [],
    fetchFn: async () => jsonResponse({ Answer: [{ data: '198.252.206.16' }] }),
  });
  assert.equal(resDefault.aVerified, true);
  assert.equal(resDefault.srvVerified, true);
  assert.equal(resDefault.dohPropagatedA, true);

  const resSrv = await verifyDnsResolution({
    fqdn: 'survival.example.com',
    expectedIp: '198.252.206.16',
    expectedPort: 25570,
    requiresSrv: true,
    resolve4Fn: async () => ['198.252.206.16'],
    resolveSrvFn: async () => [{ priority: 0, weight: 5, port: 25570, name: 'survival.example.com.' }],
    fetchFn: async (url) => {
      if (url.includes('type=SRV')) {
        return jsonResponse({ Answer: [{ data: '0 5 25570 survival.example.com.' }] });
      }
      return jsonResponse({ Answer: [{ data: '198.252.206.16' }] });
    },
  });
  assert.equal(resSrv.aVerified, true);
  assert.equal(resSrv.srvVerified, true);
  assert.equal(resSrv.dohPropagatedSrv, true);

  const resPending = await verifyDnsResolution({
    fqdn: 'new.example.com',
    expectedIp: '198.252.206.16',
    expectedPort: 25570,
    requiresSrv: true,
    resolve4Fn: async () => ['198.252.206.16'],
    resolveSrvFn: async () => [],
    fetchFn: async (url) => {
      if (url.includes('type=SRV')) return jsonResponse({ Answer: [] });
      return jsonResponse({ Answer: [{ data: '198.252.206.16' }] });
    },
  });
  assert.equal(resPending.aVerified, true);
  assert.equal(resPending.srvVerified, false);
});
