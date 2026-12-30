// tests/tls_inventory_real_tls.test.mjs
//
// The TLS facts a service record carries for an inventory (`tlsInventory`): the key exchange, the certificate key and its
// signature per connection, and the ONE extra connection that offers only the three key-exchange groups a default client
// does not offer. Facts only: no field a finding, a grade or a comparison reads may move because of it.
// Real node:tls on both ends: a stub can answer a call the real client does not have.
import './helpers/no_operator_dotenv.mjs';
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

process.env.TLS_SCANNER_SNI = 'localhost';
process.env.TLS_SCANNER_TIMEOUT_MS = '1500';
delete process.env.TLS_SCANNER_VERSIONS;

const { default: scanner, COMMON_HYBRID_GROUP, EXTRA_KEY_EXCHANGE_GROUPS, __setTlsModuleForTests } = await import('../plugins/tls_scanner.mjs');
const { default: concluder } = await import('../plugins/result_concluder.mjs');
const { conclusionFindings } = await import('../utils/service_flags.mjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-inv-'));
const servers = [];
const held = new Set();
const cert = {};
function make(name, args) {
  const key = path.join(dir, `${name}.key`), crt = path.join(dir, `${name}.pem`);
  execFileSync('openssl', ['req', '-x509', ...args, '-nodes', '-keyout', key, '-out', crt, '-days', '30', '-subj', `/CN=localhost/O=${name}`], { stdio: 'ignore' });
  return { key: fs.readFileSync(key), cert: fs.readFileSync(crt) };
}
before(() => {
  cert.rsa = make('rsa', ['-newkey', 'rsa:2048', '-sha256']);
  cert.ec = make('ec', ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-sha256']);
  try { cert.mldsa = make('mldsa', ['-newkey', 'mldsa65']); } catch { cert.mldsa = null; }
});
after(() => { for (const s of held) s.destroy(); for (const s of servers) s.close(); fs.rmSync(dir, { recursive: true, force: true }); });

async function listen(server) {
  server.on('connection', (s) => { held.add(s); s.on('error', () => {}); s.on('close', () => held.delete(s)); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  return server.address().port;
}
async function tlsServer(opts) {
  let connections = 0;
  const server = tls.createServer({ ...cert.ec, minVersion: 'TLSv1.2', ...opts }, (s) => { s.on('error', () => {}); s.end(); });
  server.on('tlsClientError', () => {});
  server.on('connection', () => { connections += 1; });
  const port = await listen(server);
  return { port, count: () => connections };
}
async function scan(ports, opts) {
  process.env.TLS_SCANNER_PORTS = [ports].flat().map((p) => `${p}:https`).join(',');
  const raw = await scanner.run('127.0.0.1', 0, opts);
  const conclusion = await concluder.run({ results: [{ id: '011', name: 'TLS Scanner', result: raw }] });
  return { raw, conclusion, at: (p) => conclusion.services.find((s) => s.port === p) };
}
// The two extra connections of a record: the one that offers only the common hybrid, and the one that offers the other three.
const hybridOf = (svc) => svc.tlsInventory.extra.find((x) => x.offered.length === 1);
const extraOf = (svc) => svc.tlsInventory.extra.find((x) => x.offered.length === 3);
const conn = (svc, v) => svc.tlsInventory.connections.find((c) => c.tlsVersion === v);

test('the three groups are the ones a default client does not offer', () => {
  assert.deepEqual([...EXTRA_KEY_EXCHANGE_GROUPS], ['SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'MLKEM768']);
  assert.equal(COMMON_HYBRID_GROUP, 'X25519MLKEM768');
});

describe('the connections the scan makes anyway', () => {
  test('a hybrid server: the group used is named, and the certificate key and signature are read', async () => {
    const s = await tlsServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' });
    const svc = (await scan(s.port)).at(s.port);
    const c = conn(svc, 'TLSv1.3');
    assert.equal(c.keyExchange.name, 'X25519MLKEM768');
    assert.match(c.cipher, /^TLS_/);
    assert.equal(c.certificate.keyType, 'ec');
    assert.equal(c.certificate.keyCurve, 'prime256v1');
    assert.equal(c.certificate.signatureAlgorithm, 'ecdsa-with-SHA256');
  });

  test('a classical server: X25519 per version, RSA key size', async () => {
    const s = await tlsServer({ ...cert.rsa, ecdhCurve: 'X25519' });
    const svc = (await scan(s.port)).at(s.port);
    assert.deepEqual(svc.tlsInventory.connections.map((c) => [c.tlsVersion, c.keyExchange.name]),
      [['TLSv1.2', 'X25519'], ['TLSv1.3', 'X25519']]);
    assert.deepEqual([conn(svc, 'TLSv1.2').certificate.keyType, conn(svc, 'TLSv1.2').certificate.keyBits], ['rsa', 2048]);
  });

  test('static RSA key transport is named, not left blank', async () => {
    const s = await tlsServer({ ...cert.rsa, maxVersion: 'TLSv1.2', ciphers: 'AES128-GCM-SHA256' });
    const svc = (await scan(s.port)).at(s.port);
    assert.equal(conn(svc, 'TLSv1.2').cipher, 'AES128-GCM-SHA256');
    assert.equal(conn(svc, 'TLSv1.2').keyExchange.name, 'RSA');
  });

  test('finite-field DHE is named with its size', async () => {
    const s = await tlsServer({ ...cert.rsa, maxVersion: 'TLSv1.2', ciphers: 'DHE-RSA-AES128-GCM-SHA256', dhparam: 'auto' });
    const kx = conn((await scan(s.port)).at(s.port), 'TLSv1.2').keyExchange;
    assert.deepEqual([kx.name, kx.bits >= 2048], ['DH', true]);
  });

  test('an ML-DSA certificate is named by its key type and signature', async (t) => {
    if (!cert.mldsa) { t.skip('this openssl cannot make an ML-DSA certificate'); return; }
    const s = await tlsServer({ ...cert.mldsa, minVersion: 'TLSv1.3' });
    const c = conn((await scan(s.port)).at(s.port), 'TLSv1.3').certificate;
    assert.deepEqual([c.keyType, c.signatureAlgorithm], ['ml-dsa-65', 'ML-DSA-65']);
  });
});

describe('the extra connection', () => {
  test('a server that accepts only one of the three: no handshake as before, and the group is named', async () => {
    const s = await tlsServer({ minVersion: 'TLSv1.3', ecdhCurve: 'SecP384r1MLKEM1024' });
    const svc = (await scan(s.port)).at(s.port);
    assert.equal(svc.tlsNoHandshake, true, 'the graded record says what it said');
    assert.equal(svc.tls, undefined);
    assert.deepEqual(svc.tlsInventory.connections, []);
    const x = extraOf(svc);
    assert.deepEqual([x.outcome, x.chosen, x.connection.tlsVersion, x.connection.certificate.keyType], ['chosen', 'SecP384r1MLKEM1024', 'TLSv1.3', 'ec']);
    assert.deepEqual(x.offered, [...EXTRA_KEY_EXCHANGE_GROUPS]);
  });

  test('a server that uses X25519 and also has MLKEM768: used and chosen are two facts', async () => {
    const s = await tlsServer({ ecdhCurve: 'X25519:MLKEM768' });
    const svc = (await scan(s.port)).at(s.port);
    assert.equal(svc.tlsInventory.connections.at(-1).keyExchange.name, 'X25519');
    assert.equal(extraOf(svc).chosen, 'MLKEM768');
  });

  test('a classical TLS 1.3 server refuses it: refused, no group chosen', async () => {
    const s = await tlsServer({ ecdhCurve: 'X25519' });
    const svc = (await scan(s.port)).at(s.port);
    for (const x of [hybridOf(svc), extraOf(svc)]) assert.deepEqual([x.outcome, x.chosen], ['refused', null]);
  });

  test('a server that prefers X25519 and also has the common hybrid: supported, not used', async () => {
    // OpenSSL group preference: the server's own order wins, so the ordinary connection agrees on X25519.
    const s = await tlsServer({ ecdhCurve: 'X25519/X25519MLKEM768', honorCipherOrder: true });
    const svc = (await scan(s.port)).at(s.port);
    assert.equal(conn(svc, 'TLSv1.3').keyExchange.name, 'X25519', 'control: the hybrid was not used');
    assert.deepEqual([hybridOf(svc).outcome, hybridOf(svc).chosen], ['chosen', 'X25519MLKEM768']);
  });

  test('where the ordinary connection used the common hybrid, it is not asked for again', async () => {
    const s = await tlsServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' });
    const svc = (await scan(s.port)).at(s.port);
    assert.equal(hybridOf(svc), undefined);
    assert.equal(s.count(), 5, 'four version probes and the one connection for the other three groups');
  });

  test('a TLS 1.2 server is not asked: the groups exist in TLS 1.3 only', async () => {
    const s = await tlsServer({ maxVersion: 'TLSv1.2' });
    const svc = (await scan(s.port)).at(s.port);
    for (const x of [hybridOf(svc), extraOf(svc)]) assert.deepEqual([x.outcome, x.reason, x.chosen], ['not-asked', 'no-tls13', null]);
  });

  test('a list of versions without TLS 1.3 leaves the groups not asked, and says why', async () => {
    const s = await tlsServer({ ecdhCurve: 'X25519' });
    process.env.TLS_SCANNER_VERSIONS = 'TLSv1.2';
    try {
      for (const x of (await scan(s.port)).at(s.port).tlsInventory.extra) assert.deepEqual([x.outcome, x.reason], ['not-asked', 'tls13-not-read']);
    } finally { delete process.env.TLS_SCANNER_VERSIONS; }
  });

  test('a port that is not TLS gets no extra connection and no inventory', async () => {
    let n = 0;
    const port = await listen(net.createServer((c) => { n += 1; c.on('error', () => {}); c.end('HTTP/1.1 400 Bad Request\r\n\r\n'); }));
    const { raw } = await scan(port);
    assert.equal(n, 4, 'the four version probes and nothing more');
    assert.equal(raw.data[0].tlsEvidence.inventory, undefined);
  });

  test('a server that resets the extra connection: no answer, not a refusal', async () => {
    const inner = await tlsServer({ ecdhCurve: 'X25519' });
    let n = 0;
    const port = await listen(net.createServer((c) => {
      n += 1; c.on('error', () => {});
      if (n > 4) { c.resetAndDestroy(); return; }
      const up = net.connect(inner.port, '127.0.0.1'); up.on('error', () => {}); c.pipe(up).pipe(c);
    }));
    const svc = (await scan(port)).at(port);
    assert.deepEqual([hybridOf(svc).outcome, extraOf(svc).outcome], ['no-answer', 'no-answer']);
  });

  test('a server that goes silent on the extra connection: no answer, and the measured versions stay', async () => {
    const inner = await tlsServer({ ecdhCurve: 'X25519' });
    let n = 0;
    const port = await listen(net.createServer((c) => {
      n += 1; c.on('error', () => {});
      if (n > 4) return;
      const up = net.connect(inner.port, '127.0.0.1'); up.on('error', () => {}); c.pipe(up).pipe(c);
    }));
    const svc = (await scan(port)).at(port);
    assert.equal(svc.tls, true);
    assert.equal(svc.tlsInventory.connections.length, 2);
    assert.deepEqual([hybridOf(svc).outcome, extraOf(svc).outcome, extraOf(svc).chosen], ['no-answer', 'no-answer', null]);
  });

  test('with too little of the budget left, it is not made', async () => {
    const s = await tlsServer({ ecdhCurve: 'X25519' });
    const svc = (await scan(s.port, { context: { effectiveTimeoutMs: 3000 } })).at(s.port);
    assert.equal(svc.tls, true);
    for (const x of svc.tlsInventory.extra) assert.deepEqual([x.outcome, x.reason], ['not-asked', 'no-time-left']);
    assert.equal(svc.tlsInventory.extra.length, 2);
    assert.equal(s.count(), 4, 'the four version probes and nothing more');
    await scan(s.port);
    assert.equal(s.count(), 10, 'control: with the default budget the same scan makes two more');
  });
});

test('no finding reads the inventory: the same record with and without it grades the same', async () => {
  const s = await tlsServer({ ...cert.rsa, ecdhCurve: 'X25519' });
  const { conclusion } = await scan(s.port);
  const bare = structuredClone(conclusion);
  for (const x of bare.services) delete x.tlsInventory;
  const got = conclusionFindings(conclusion, '127.0.0.1');
  assert.ok(got.length > 0, 'control: the self-signed certificate is graded');
  assert.deepEqual(got, conclusionFindings(bare, '127.0.0.1'));
});

test('a TLS module without the two calls leaves the fields null, and the scan completes', async () => {
  const stub = await import('./_tls_producer_stub.mjs');
  process.env.TLS_PRODUCER_SCENARIO = 'clean';
  __setTlsModuleForTests(stub.default);
  try {
    const svc = (await scan(443)).at(443);
    assert.deepEqual(svc.tlsInventory.connections.map((c) => [c.keyExchange, c.certificate]), [[null, null], [null, null]]);
  } finally { __setTlsModuleForTests(null); }
});

test('the AI payload carries the service and none of its inventory', async () => {
  const { buildAIPayload } = await import('../cli.mjs');
  const { default: concluder } = await import('../plugins/result_concluder.mjs');
  const tlsEvidence = { tls: true, versions: ['TLSv1.3'], refused: [], silent: [], offered: ['TLSv1.3'],
    inventory: { connections: [{ tlsVersion: 'TLSv1.3', cipher: 'C', keyExchange: { type: 'TLSGroup', name: 'X25519MLKEM768', bits: null }, certificate: null }], extra: [] } };
  const results = [{ id: '011', name: 'TLS Scanner', result: { up: true, data: [{ probe_protocol: 'tcp', probe_port: 443, probe_service: 'https',
    probe_info: 'TLS: TLSv1.3', response_banner: null, tlsEvidence }] } }];
  const conclusion = { result: await concluder.run(results) };
  assert.match(JSON.stringify(conclusion.result.services), /X25519MLKEM768/, 'the conclusion holds the inventory');
  for (const redact of [true, false]) {
    const payload = buildAIPayload({ host: '127.0.0.1', summary: '', results, conclusion, redact });
    assert.deepEqual(payload.services.map((s) => s.port), [443]);
    assert.doesNotMatch(JSON.stringify(payload), /tlsInventory|MLKEM768/);
  }
});
