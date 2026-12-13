// tests/opensearch_scanner_no_answer_banner_null.test.mjs
// Board (ep), producer half (architect ruling v558, census site opensearch_scanner:226). The plugin wrote
// `response_banner: JSON.stringify({ headers, body, scheme, debug })` on EVERY row, so a port where no HTTP answer was
// received carried the plugin's own placeholder `{"headers":{},"body":null,"scheme":null}`. Its record is `unknown`,
// deferred, and attachUnidentified fills the Port Scanner record's BLANK banner with it: a program-Unknown, open service
// whose "banner" the peer never sent (9200 is in the default sweep).
//
// Now: no HTTP answer received → `response_banner` null. An answer keeps `{headers, body, scheme}` (what the peer sent).
// The debug error (OPENSEARCH_SCANNER_DEBUG) moves out of the banner to its own row field, `debug`.
// C1: the conclusion on that path, before (the 1.6.0 placeholder) and after, differs in `banner` alone.
// C2: `report --since` from a 1.6.0-shaped run to a 1.7.0 run reads nothing new, resolved or changed from it.
// REAL node:net / node:http servers, the REAL Port Scanner (003), the plugin with the runtime's own fetch, the concluder.
import './helpers/no_operator_home.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import concluder from '../plugins/result_concluder.mjs';
import portScanner from '../plugins/port_scanner.mjs';
import opensearchScanner from '../plugins/opensearch_scanner.mjs';
import { assertSinceReadsNoChange } from './helpers/since_drive.mjs';

const HOST = '127.0.0.1';
const servers = []; const sockets = new Set();
let pDead; let pHttp;
const track = (s) => { s.on('connection', (c) => { sockets.add(c); c.on('close', () => sockets.delete(c)); }); servers.push(s); return s; };
const listen = (s) => new Promise((r) => s.listen(0, HOST, () => r(s.address().port)));

before(async () => {
  // Accepts the connection and closes it: the Port Scanner reads it open, and no HTTP answer ever comes.
  pDead = await listen(track(net.createServer((c) => { c.on('error', () => {}); c.destroy(); })));
  // A web server that is not OpenSearch: it answers, so the peer's headers and body are the banner.
  pHttp = await listen(track(http.createServer((q, r) => { r.setHeader('server', 'quux-httpd'); r.end('hello'); })));
  process.env.OPENSEARCH_SCANNER_PORTS = `${pDead}:opensearch,${pHttp}:opensearch`;
  process.env.OPENSEARCH_SCANNER_SCHEMES = 'http';
  process.env.OPENSEARCH_SCANNER_TIMEOUT_MS = '1500';
});
after(async () => {
  for (const c of sockets) c.destroy();
  await Promise.all(servers.map((s) => new Promise((r) => s.close(() => r()))));
  for (const k of ['OPENSEARCH_SCANNER_PORTS', 'OPENSEARCH_SCANNER_SCHEMES', 'OPENSEARCH_SCANNER_TIMEOUT_MS']) delete process.env[k];
});

async function scan({ debug = false, transport = false } = {}) {
  if (debug) process.env.OPENSEARCH_SCANNER_DEBUG = '1'; else delete process.env.OPENSEARCH_SCANNER_DEBUG;
  if (transport) process.env.OPENSEARCH_SCANNER_INCLUDE_TRANSPORT = '1'; else delete process.env.OPENSEARCH_SCANNER_INCLUDE_TRANSPORT;
  try {
    const ps = await portScanner.run(HOST, 0, { tcpPorts: [pDead, pHttp], udpPorts: [] });
    const result = await opensearchScanner.run(HOST);
    return { ps, result, row: (p) => result.data.find((d) => d.probe_port === p) };
  } finally { delete process.env.OPENSEARCH_SCANNER_DEBUG; delete process.env.OPENSEARCH_SCANNER_INCLUDE_TRANSPORT; }
}
const resultsOf = (ps, r) => [{ id: '003', name: 'Port Scanner', result: ps }, { id: '012', name: 'OpenSearch Scanner', result: r }];
async function conclude(results) { const c = await concluder.run(results); return (c.result ?? c).services; }
// What 1.6.0 wrote on a row with no answer (debug off): the empty structure as JSON.
const PLACEHOLDER = JSON.stringify({ headers: {}, body: null, scheme: null });
const as160 = (result) => ({ ...result, data: result.data.map((d) => (d.response_banner == null ? { ...d, response_banner: PLACEHOLDER } : d)) });
const withoutBanner = (svc) => ({ ...svc, banner: '<x>', evidence: (svc.evidence ?? []).map((e) => ({ ...e, response_banner: '<x>', banner: '<x>' })) });

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(fourth quadrant, first) a port that ANSWERED keeps its banner: the peer\'s headers, body and scheme, and nothing else', async () => {
  const s = await scan();
  const obj = JSON.parse(s.row(pHttp).response_banner);
  assert.deepEqual(Object.keys(obj).sort(), ['body', 'headers', 'scheme']);
  assert.equal(obj.headers.server, 'quux-httpd');
  assert.equal(obj.body, 'hello');
  assert.equal('debug' in s.row(pHttp), false);
});

// ── THE DEFECT ────────────────────────────────────────────────────────────────────────────────────────────────────────
test('no HTTP answer received → response_banner null', async () => {
  const s = await scan();
  assert.match(s.row(pDead).probe_info, /^No banner/);
  assert.equal(s.row(pDead).response_banner, null);
});

test('the opt-in transport row (9300, not HTTP, never fetched) → response_banner null', async () => {
  const s = await scan({ transport: true });
  const t = s.row(9300);
  assert.ok(t, 'premise: the transport row exists');
  assert.equal(t.response_banner, null);
});

test('OPENSEARCH_SCANNER_DEBUG: the error is its own row field `debug`, never in the banner', async () => {
  const s = await scan({ debug: true });
  assert.equal(s.row(pDead).response_banner, null);
  assert.equal(typeof s.row(pDead).debug?.error, 'string');
  assert.deepEqual(Object.keys(JSON.parse(s.row(pHttp).response_banner)).sort(), ['body', 'headers', 'scheme']);
  assert.deepEqual(s.row(pHttp).debug, { error: null });
});

// ── C1 / C2 ───────────────────────────────────────────────────────────────────────────────────────────────────────────
test('C1: the conclusion differs in `banner` alone; the dead port loses the placeholder and keeps status open from 003', async () => {
  const s = await scan();
  const before160 = await conclude(resultsOf(s.ps, as160(s.result)));
  const after170 = await conclude(resultsOf(s.ps, s.result));
  const at = (svcs, p) => svcs.filter((x) => x.port === p && x.protocol === 'tcp');
  assert.equal(at(before160, pDead).length, 1);
  assert.equal(at(before160, pDead)[0].banner, PLACEHOLDER, 'premise: the 1.6.0 placeholder reached the service');
  assert.equal(at(before160, pDead)[0].program, 'Unknown');
  assert.equal(at(after170, pDead)[0].banner, null);
  for (const p of [pDead, pHttp]) {
    const [b] = at(before160, p); const [a] = at(after170, p);
    assert.deepEqual(withoutBanner(a), withoutBanner(b), `${p}: status, service, program, version and evidence unchanged`);
    assert.equal(a.status, 'open', `${p}: the status never rested on the placeholder`);
  }
});

test('C2: `report --since` from the 1.6.0-shaped run to the 1.7.0 run reads exactly what the same run against itself reads', async () => {
  const s = await scan();
  const r160 = resultsOf(s.ps, as160(s.result)); const r170 = resultsOf(s.ps, s.result);
  await assertSinceReadsNoChange(HOST, [await conclude(r160), r160], [await conclude(r170), r170]);
});
