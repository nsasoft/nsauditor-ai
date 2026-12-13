// tests/tls_scanner_no_cipher_banner_null.test.mjs
// Board (ep), producer half (architect ruling v558, census site tls_scanner:367/:398). 011 wrote
// `response_banner: JSON.stringify({ ciphers, debug })` on EVERY row, so a port that negotiated no cipher carried the
// plugin's own placeholder `{"ciphers":{}}` as its "banner". conclusion_utils states that a non-empty banner is bytes the
// port sent. On a port that answers in something other than TLS (plain HTTP: ERR_SSL_WRONG_VERSION_NUMBER), 011's record
// is `closed`, deferred, and attachUnidentified fills the Port Scanner record's BLANK banner with that placeholder: a
// program-Unknown, open service whose "banner" the peer never sent.
//
// Now: no cipher negotiated → `response_banner` null. A handshake row keeps `{"ciphers":{…}}` (what the peer negotiated).
// The debug errors (TLS_SCANNER_DEBUG) move out of the banner to their own row field, `debug`.
// C1: the conclusion on that path, before (the 1.6.0 placeholder) and after, differs in `banner` alone.
// C2: `report --since` from a 1.6.0-shaped run to a 1.7.0 run reads nothing new, resolved or changed from it.
// REAL node:tls / node:http servers, the REAL Port Scanner (003) and TLS Scanner (011), the concluder, the run writers.
import './helpers/no_operator_home.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import concluder from '../plugins/result_concluder.mjs';
import portScanner from '../plugins/port_scanner.mjs';
import { assertSinceReadsNoChange } from './helpers/since_drive.mjs';

process.env.TLS_SCANNER_SNI = 'localhost';
process.env.TLS_SCANNER_TIMEOUT_MS = '4000';
const { default: tlsScanner, __setTlsModuleForTests } = await import('../plugins/tls_scanner.mjs');

const HOST = '127.0.0.1';
let dir; const servers = []; const sockets = new Set();
let pHttp; let pTls; let pAlert;
const track = (s) => { s.on('connection', (c) => { sockets.add(c); c.on('close', () => sockets.delete(c)); }); servers.push(s); return s; };
const listen = (s) => new Promise((r) => s.listen(0, HOST, () => r(s.address().port)));

before(async () => {
  __setTlsModuleForTests(null);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-tls-bnull-'));
  const key = path.join(dir, 'k.pem'); const cert = path.join(dir, 'c.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', key, '-out', cert, '-days', '2', '-nodes',
    '-subj', '/CN=localhost'], { stdio: 'ignore' });
  const creds = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  pHttp = await listen(track(http.createServer((q, r) => r.end('ok'))));
  pTls = await listen(track(tls.createServer(creds, (s) => s.end())));
  // A fatal handshake_failure alert to every ClientHello: TLS answered, no handshake (011 identifies it, program TLS).
  pAlert = await listen(track(net.createServer((c) => { c.on('error', () => {}); c.once('data', () => c.end(Buffer.from([0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]))); })));
  process.env.TLS_SCANNER_PORTS = `${pHttp}:https,${pTls}:https,${pAlert}:https`;
});
after(async () => {
  for (const c of sockets) c.destroy();
  await Promise.all(servers.map((s) => new Promise((r) => s.close(() => r()))));
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

async function scan({ versions = null, debug = false } = {}) {
  if (versions) process.env.TLS_SCANNER_VERSIONS = versions; else delete process.env.TLS_SCANNER_VERSIONS;
  if (debug) process.env.TLS_SCANNER_DEBUG = '1'; else delete process.env.TLS_SCANNER_DEBUG;
  try {
    const ps = await portScanner.run(HOST, 0, { tcpPorts: [pHttp, pTls, pAlert], udpPorts: [] });
    const result = await tlsScanner.run(HOST, 0, {});
    return { ps, result, row: (p) => result.data.find((d) => d.probe_port === p) };
  } finally { delete process.env.TLS_SCANNER_DEBUG; delete process.env.TLS_SCANNER_VERSIONS; }
}
const resultsOf = (ps, tlsResult) => [{ id: '003', name: 'Port Scanner', result: ps }, { id: '011', name: 'TLS Scanner', result: tlsResult }];
async function conclude(results) { const c = await concluder.run(results); return (c.result ?? c).services; }
// What 1.6.0's 011 wrote on every row (debug off): the negotiated ciphers, `{}` when none, as JSON.
const as160 = (result) => ({ ...result, data: result.data.map((d) => ({ ...d, response_banner: JSON.stringify({ ciphers: d.tlsEvidence?.ciphers ?? {} }) })) });
const withoutBanner = (svc) => ({ ...svc, banner: '<x>', evidence: (svc.evidence ?? []).map((e) => ({ ...e, response_banner: '<x>', banner: '<x>' })) });

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(fourth quadrant, first) a HANDSHAKE row keeps its banner: the negotiated ciphers as JSON, and nothing else', async () => {
  const s = await scan();
  const b = s.row(pTls).response_banner;
  assert.equal(typeof b, 'string');
  const obj = JSON.parse(b);
  assert.deepEqual(Object.keys(obj), ['ciphers']);
  assert.ok(Object.keys(obj.ciphers).length >= 1, `the peer negotiated a cipher: ${b}`);
  assert.equal('debug' in s.row(pTls), false, 'no debug field with debug off');
});

// ── THE DEFECT ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('no cipher negotiated → response_banner null: plain HTTP on the port, and a TLS alert to every hello', async () => {
  const s = await scan();
  assert.match(s.row(pHttp).probe_info, /./);
  assert.equal(s.row(pHttp).response_banner, null, 'plain HTTP: the peer sent no TLS, the plugin has nothing to show');
  assert.equal(s.row(pAlert).response_banner, null, 'TLS answered with an alert: no cipher, no banner');
  assert.equal(s.row(pHttp).tlsEvidence.ciphers && Object.keys(s.row(pHttp).tlsEvidence.ciphers).length, 0, 'tlsEvidence unchanged: ciphers {}');
});

test('NOT MEASURED (every listed version name refused by the runtime) → response_banner null', async () => {
  const s = await scan({ versions: 'SSLv3' });
  for (const p of [pHttp, pTls, pAlert]) {
    assert.match(s.row(p).probe_info, /^NOT MEASURED/, `${p}`);
    assert.equal(s.row(p).response_banner, null, `${p}`);
  }
});

test('TLS_SCANNER_DEBUG: the errors are their own row field `debug`, never in the banner', async () => {
  const s = await scan({ debug: true });
  for (const p of [pHttp, pAlert]) {
    assert.equal(s.row(p).response_banner, null, `${p}`);
    assert.ok(Array.isArray(s.row(p).debug) && s.row(p).debug.length > 0, `${p}: the errors are kept, as data`);
  }
  assert.deepEqual(Object.keys(JSON.parse(s.row(pTls).response_banner)), ['ciphers']);
  assert.ok(Array.isArray(s.row(pTls).debug));
  const m = await scan({ versions: 'SSLv3', debug: true });
  assert.equal(m.row(pTls).response_banner, null);
  assert.ok(Array.isArray(m.row(pTls).debug) && m.row(pTls).debug.length > 0);
});

// ── C1: THE CONCLUSION, BEFORE AND AFTER ─────────────────────────────────────────────────────────────────────────────
test('C1: the conclusion differs in `banner` alone; the plain-HTTP port loses the placeholder and keeps status open from 003', async () => {
  const s = await scan();
  const before160 = await conclude(resultsOf(s.ps, as160(s.result)));
  const after170 = await conclude(resultsOf(s.ps, s.result));
  const at = (svcs, p) => svcs.filter((x) => x.port === p && x.protocol === 'tcp');
  // Premise: 1.6.0's placeholder WAS on the Port Scanner's program-Unknown record.
  assert.equal(at(before160, pHttp).length, 1);
  assert.equal(at(before160, pHttp)[0].banner, '{"ciphers":{}}', 'premise: the 1.6.0 placeholder reached the service');
  assert.equal(at(before160, pHttp)[0].program, 'Unknown');
  assert.equal(at(after170, pHttp)[0].banner, null);
  for (const p of [pHttp, pTls, pAlert]) {
    const [b] = at(before160, p); const [a] = at(after170, p);
    assert.deepEqual(withoutBanner(a), withoutBanner(b), `${p}: status, service, program, version and evidence unchanged`);
    assert.equal(a.status, 'open', `${p}: the status never rested on the placeholder`);
  }
  assert.deepEqual(after170.map((x) => `${x.protocol}/${x.port}`).sort(), before160.map((x) => `${x.protocol}/${x.port}`).sort());
});

// ── C2: `report --since` FROM A 1.6.0-SHAPED RUN ─────────────────────────────────────────────────────────────────────
test('C2: `report --since` from the 1.6.0-shaped run to the 1.7.0 run reads exactly what the same run against itself reads', async () => {
  const s = await scan();
  const r160 = resultsOf(s.ps, as160(s.result)); const r170 = resultsOf(s.ps, s.result);
  await assertSinceReadsNoChange(HOST, [await conclude(r160), r160], [await conclude(r170), r170]);
});
