// tests/webapp_detector_redirect_guard.test.mjs
// 1.3.0 lane 2, item D (operator ruling R2: the per-hop SSRF guard is IN).
//
// Plugin 010 fetched with `redirect: 'follow'`: undici follows any 3xx to any host, up to 20 hops, and
// the scan-entry guard (CLI / MCP) had run once, on the host the OPERATOR named. So a target could send
// the scanner to 127.0.0.1 or 169.254.169.254 — addresses the entry guard refuses — and the redirect's
// response headers landed in the result banner. The TARGET chooses a hop, not the operator, so every
// hop to a different host now goes through the same classifier and resolver as the MCP guard: loopback,
// link-local, metadata and unspecified are refused in every configuration; private ranges only under
// NSA_ALLOW_ALL_HOSTS; a name is refused if ANY answer is. A hop to the host the operator named (any
// port, any scheme between http and https) was admitted at entry and is followed. At most 5 hops.
//
// Harness (EE Z-1 item 5: 010 sends through the target HTTP waist, utils/target_http.mjs, never the global fetch). Every leg
// drives the REAL plugin against REAL loopback listeners, under the suite's ONE destination double (tests/helpers/
// destination_double.mjs, EE VERDICT-v475 ADDENDUM-1 D-1…D-8): each (address, port) a leg gives it connects to a listener the
// test owns, the default https:443 to a port the test opened and closed, and ANY other ask is refused before a socket opens.
// It changes the destination and nothing else — Host, SNI and the TLS identity check are node's own, against the host 010
// ASKED for — so the legs scan 203.0.113.5 and follow hops to the very URLs the fetch-stub legs named (79f561a), asserting
// what 010 asked for (`asked`) and what node's own lookup answered for a hop name (`resolved`) by value. A refusal is the
// EXACT fixed text on that chain's own row, with code EREDIRECT — a default port's miss carries ECONNREFUSED, so it can never
// satisfy (or hide) a hop refusal. G62, stated: a hop NAME arriving at its checked address is shown ONLY through the double —
// a listener with no double cannot show it. Q2's two halves: (ii) Q2-a/b is the rebind leg at the end of this file; the
// positive half (Q2-c), a hop pinned inside the scan's pin reaching its checked address, is tests/target_http.test.mjs's
// NESTED-pin leg, where loopback is admissible.
// Two resolver doubles stand beside it, neither in the plugin, the waist or the destination double:
//   - the hop CHECK's resolver: utils/net_validation.mjs reads `lookup` off node:dns/promises' default export at call time,
//     so a leg stubs that (stubDns) to give a hop name its answers;
//   - the CONNECT's resolver outside a scan pin: node:dns' callback `lookup` (connectZone) answers only the names a leg plants,
//     never the network (IP literals and `localhost` go to the real resolver). Inside the plugin's hop pin, utils/scan_pin.mjs
//     answers the checked set itself, as in production.
// A TLS listener the waist must trust presents a throwaway certificate naming the asked address, added to the default CA set
// for that leg only — the waist accepts no TLS override.

import './helpers/no_operator_dotenv.mjs';
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import cbDns from 'node:dns';
import dns from 'node:dns/promises';
import { fileURLToPath } from 'node:url';
import webappDetector from '../plugins/webapp_detector.mjs';
import { requestTarget } from '../utils/target_http.mjs';
import { installDestinationDouble, closedPort, makeCert, withTrustedCa } from './helpers/destination_double.mjs';

const SRC = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'plugins', 'webapp_detector.mjs'), 'utf8');
const WP = '<html><head><meta name="generator" content="WordPress 6.5.2"/></head><body>ok</body></html>';
const page = () => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP });
const SCANNED = '203.0.113.5';   // the host the operator named, as in the fetch-stub legs
const ENV = ['WAPPALYZER_TIMEOUT_MS', 'HTTP_EXTRA_HEADERS', 'NSA_ALLOW_ALL_HOSTS'];
const savedEnv = {};
const realLookup = dns.lookup;
const realCbLookup = cbDns.lookup;

// ── the connect resolver outside a pin: planted names only ──────────────────
const zone = new Map();
const zoneAsked = [];   // every name the connect resolver was asked for, in order (Q2-b counts it)
function connectZone(hostname, options, callback) {
  if (typeof options === 'function') { callback = options; options = {}; }
  zoneAsked.push(hostname);
  if (net.isIP(hostname) || hostname === 'localhost') return realCbLookup.call(cbDns, hostname, options, callback);
  const list = zone.get(hostname);
  if (!list) return process.nextTick(callback, Object.assign(new Error(`getaddrinfo ENOTFOUND ${hostname}`), { code: 'ENOTFOUND', hostname }));
  const answers = list.map((address) => ({ address, family: net.isIP(address) }));
  return options?.all ? process.nextTick(callback, null, answers) : process.nextTick(callback, null, answers[0].address, answers[0].family);
}

// ── certificates ────────────────────────────────────────────────────────────
let certDir = null;
let TRUSTED = null;
const withTrusted = (fn) => withTrustedCa(TRUSTED.cert, fn);

before(() => {
  for (const k of ENV) { savedEnv[k] = process.env[k]; delete process.env[k]; }
  certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-010-hop-'));
  TRUSTED = makeCert(certDir, 'c', { ips: ['127.0.0.1', SCANNED] });
  cbDns.lookup = connectZone;
});
afterEach(() => {
  dns.lookup = realLookup;
  zone.clear();
  zoneAsked.length = 0;
  wire.length = 0;
  for (const k of ENV) delete process.env[k];
});
after(() => {
  cbDns.lookup = realCbLookup;
  dns.lookup = realLookup;
  for (const k of ENV) { if (savedEnv[k] === undefined) delete process.env[k]; else process.env[k] = savedEnv[k]; }
  fs.rmSync(certDir, { recursive: true, force: true });
});

/** The hop CHECK's answers: utils/net_validation.mjs resolves through node:dns/promises' default export. */
function stubDns(answers) {
  const askedNames = [];
  dns.lookup = async (name) => {
    askedNames.push(name);
    const a = answers[name];
    if (!a) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${name}`), { code: 'ENOTFOUND' });
    return a.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  };
  return askedNames;
}

// ── real listeners ──────────────────────────────────────────────────────────
const wire = [];   // every request any listener received, in arrival order
function recorder(tag, reply, seen) {
  return (req, res) => {
    const rec = { tag, method: req.method, url: req.url, headers: { ...req.headers }, socket: req.socket };
    seen.push(rec);
    wire.push(rec);
    req.resume();
    const r = reply(req) ?? { status: 404, headers: { 'content-type': 'text/plain' }, body: 'not found' };
    if (r.destroy) { req.socket.destroy(); return; }
    res.writeHead(r.status, r.headers ?? {});
    res.end(r.body ?? '');
  };
}
/** A real listener on 127.0.0.1 (HTTPS with `creds`). `reply(req)` → { status, headers, body } | { destroy } | null (404). */
async function serve(reply, { creds = null, tag = '' } = {}) {
  const seen = [];
  let connections = 0;
  const server = creds ? https.createServer(creds, recorder(tag, reply, seen)) : http.createServer(recorder(tag, reply, seen));
  server.on('connection', () => { connections++; });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { port: server.address().port, seen, connections: () => connections,
    close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }) };
}
/**
 * One 010 run at `host` under the destination double. `routes`: `host:port` → 127.0.0.1 port (an ask not given is refused);
 * the default `<host>:443` (and `<host>:80`, unless given) go to a port the test opened and closed. `opts` is 010's options.
 * Returns the result and the double's records: `asked` as `host:port` strings in order, `resolved` as { name, answers }.
 */
async function runAt(host, routes, { planted = [], opts = {} } = {}) {
  const shut = await closedPort();
  const d = installDestinationDouble({ routes: { [`${host}:443`]: shut, [`${host}:80`]: shut, ...routes }, planted });
  try {
    const r = await webappDetector.run(host, 0, opts);
    return { r, asked: d.asked.map((a) => `${net.isIPv6(a.host) ? `[${a.host}]` : a.host}:${a.port}`), resolved: d.resolved };
  } finally { d.restore(); }
}
/** A positive control: one request outside any scan, under the double with `routes` — the status, and what it asked. */
async function reaches(url, routes, planted = []) {
  const d = installDestinationDouble({ routes, planted });
  try { return (await requestTarget(url, { timeoutMs: 5000 })).status; } finally { d.restore(); }
}
/** The row of the chain that starts at http:<port> — the chain under test. */
const rowFor = (r, port) => r.data.filter((d) => d.probe_port === port && d.probe_protocol === 'http').at(-1);
const REFUSED_SSRF = 'Webapp detect error: redirect refused by the SSRF guard';
const ENTRY = `${SCANNED}:443`;   // the default https ask, refused at a closed port, then http:80 starts the chain

// ── ACCEPT ───────────────────────────────────────────────────────────────────

test('(fourth quadrant, first) a redirect to the SAME host the operator named — another scheme or port — is followed and detection works', { timeout: 20000 }, async () => {
  const T = await serve(page, { creds: TRUSTED, tag: 'T' });
  const A = await serve((req) => (req.url === '/' ? { status: 301, headers: { location: `https://${SCANNED}:8443/` } } : null), { tag: 'A' });
  try {
    const { r, asked } = await withTrusted(() => runAt(SCANNED, { [`${SCANNED}:80`]: A.port, [`${SCANNED}:8443`]: T.port }));
    assert.equal(r.up, true);
    assert.match(rowFor(r, 80).probe_info, /WordPress/);
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`, `${SCANNED}:8443`], 'http entry, then the https hop on another port — the URLs the fetch-stub leg named');
    assert.deepEqual(wire.map((q) => [q.tag, q.url, q.headers.host]), [['A', '/', SCANNED], ['T', '/', `${SCANNED}:8443`]]);
  } finally { await A.close(); await T.close(); }
});

test('(fourth quadrant) a hop to a PUBLIC name whose every answer is public is followed — and it connects to its CHECKED answers (shown only through the double, G62)', { timeout: 20000 }, async () => {
  const ANSWERS = ['93.184.215.14', '2606:2800:21f:cb07:6820:80da:af6b:8b2c'];
  stubDns({ 'www.example.net': ANSWERS });
  const B = await serve(page, { tag: 'B' });
  const A = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: 'http://www.example.net/' } } : null), { tag: 'A' });
  try {
    const { r, asked, resolved } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, 'www.example.net:80': B.port }, { planted: ANSWERS });
    assert.equal(r.up, true);
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`, 'www.example.net:80']);
    assert.deepEqual(wire.map((q) => [q.tag, q.headers.host]), [['A', SCANNED], ['B', 'www.example.net']]);
    const hop = resolved.filter((e) => e.name === 'www.example.net');
    assert.equal(hop.length, 1, `node's own lookup answered the hop once: ${JSON.stringify(resolved)}`);
    assert.ok(hop[0].answers.length > 0 && hop[0].answers.every((a) => ANSWERS.includes(a)), `the hop connected to its checked answers: ${JSON.stringify(hop)}`);
  } finally { await A.close(); await B.close(); }
});

test('(fourth quadrant) under NSA_ALLOW_ALL_HOSTS=1 a hop to a PRIVATE address is followed — the operator admitted private ranges', { timeout: 20000 }, async () => {
  process.env.NSA_ALLOW_ALL_HOSTS = '1';
  const B = await serve(page, { tag: 'B' });
  const A = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: 'http://10.0.0.9/' } } : null), { tag: 'A' });
  try {
    const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, '10.0.0.9:80': B.port });
    assert.equal(r.up, true);
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`, '10.0.0.9:80']);
    assert.deepEqual(wire.map((q) => [q.tag, q.headers.host]), [['A', SCANNED], ['B', '10.0.0.9']]);
  } finally { await A.close(); await B.close(); }
});

test('(fourth quadrant) the UNFILTERED result: https:443 is tried FIRST, then http:80; the default miss is a row with the waist\'s fixed refused text and code ECONNREFUSED — never EREDIRECT, so no hop-refusal assertion here can be satisfied by a default port\'s miss', { timeout: 20000 }, async () => {
  const A = await serve(page, { tag: 'A' });
  try {
    const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port });
    assert.equal(r.up, true);
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`]);
    assert.deepEqual(r.data.map((d) => [d.probe_protocol, d.probe_port]), [['https', 443], ['http', 80]], 'https:443 first, then http:80');
    assert.equal(r.data[0].probe_info, 'Webapp detect error: target request failed (ECONNREFUSED)');
    assert.equal(r.data[0].error_code, 'ECONNREFUSED');
    assert.ok(!r.data.some((d) => d.error_code === 'EREDIRECT'), 'no default miss reads as a hop refusal');
    assert.deepEqual(A.seen.map((q) => q.url), ['/'], 'the refused default never reached the entry listener');
  } finally { await A.close(); }
});

// ── DEFECT ───────────────────────────────────────────────────────────────────

test('every request goes through the waist, which never follows a redirect — the plugin follows hops itself, one request per hop (on fetch: redirect: "manual")', { timeout: 20000 }, async () => {
  const A = await serve((req) => (req.url === '/' ? { status: 301, headers: { location: `http://${SCANNED}/home` } }
    : req.url === '/home' ? page() : null), { tag: 'A' });
  try {
    const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port });
    assert.equal(r.up, true);
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`, `${SCANNED}:80`], 'one connect per hop');
    assert.deepEqual(A.seen.map((q) => q.url), ['/', '/home'], 'the 301 reached the plugin, which made the hop');
    assert.equal(new Set(A.seen.map((q) => q.socket)).size, 2, 'each hop is its own request on its own connection');
    assert.deepEqual(A.seen.map((q) => q.headers.connection), ['close', 'close']);
    assert.equal((SRC.match(/(?<![\w.$])fetch\s*\(/g) ?? []).length, 0, 'the plugin never calls the global fetch');
    assert.equal((SRC.match(/\bredirect\s*:/g) ?? []).length, 0, 'and hands no transport a redirect mode');
  } finally { await A.close(); }
});

test('a hop to cloud metadata or loopback is REFUSED in every configuration — no request, and a row names the refused hop', { timeout: 40000 }, async () => {
  // Every target is routed to L: a hop the guard let through would land there and be counted.
  const L = await serve(page, { tag: 'L' });
  let location = '';
  const A = await serve(() => ({ status: 302, headers: { location } }), { tag: 'A' });
  const targets = ['http://169.254.169.254/latest/meta-data/', 'http://127.0.0.1:8080/', 'http://[::ffff:7f00:1]/', 'http://0x7f000001/'];
  const toL = { '169.254.169.254:80': L.port, '127.0.0.1:8080': L.port, '[::ffff:7f00:1]:80': L.port, '127.0.0.1:80': L.port };
  try {
    for (const allowAll of [undefined, '1']) {
      if (allowAll) process.env.NSA_ALLOW_ALL_HOSTS = allowAll; else delete process.env.NSA_ALLOW_ALL_HOSTS;
      for (const target of targets) {
        location = target;
        const [atL, atA] = [L.connections(), A.seen.length];
        const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, ...toL });
        assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`], `${target} (allow-all ${allowAll}): nothing was asked after the entry`);
        assert.equal(L.connections(), atL, `${target} (allow-all ${allowAll}): no request may follow the refused hop`);
        assert.equal(A.seen.length, atA + 1, 'the entry was asked once');
        assert.equal(r.up, false);
        const row = rowFor(r, 80);
        assert.equal(row?.probe_info, REFUSED_SSRF, `${target}: ${JSON.stringify(r.data)}`);
        assert.equal(row.error_code, 'EREDIRECT');
      }
    }
    for (const target of targets) {
      const atL = L.connections();
      assert.equal(await reaches(target, toL), 200, `positive control: ${target} is a request L would see`);
      assert.equal(L.connections(), atL + 1);
    }
  } finally { await A.close(); await L.close(); }
});

test('a hop to a PRIVATE address is refused unless the operator allowed all hosts', { timeout: 20000 }, async () => {
  delete process.env.NSA_ALLOW_ALL_HOSTS;
  const L = await serve(page, { tag: 'L' });
  const A = await serve(() => ({ status: 302, headers: { location: 'http://192.168.1.1/' } }), { tag: 'A' });
  try {
    const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, '192.168.1.1:80': L.port });
    assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`]);
    assert.equal(A.seen.length, 1);
    assert.equal(L.connections(), 0);
    assert.equal(rowFor(r, 80)?.probe_info, REFUSED_SSRF);
    assert.equal(rowFor(r, 80).error_code, 'EREDIRECT');
    assert.equal(await reaches('http://192.168.1.1/', { '192.168.1.1:80': L.port }), 200, 'positive control: the hop target would have answered');
    assert.equal(L.connections(), 1);
  } finally { await A.close(); await L.close(); }
});

test('a hop to a name with ANY blocked answer, or one that does not resolve, is refused', { timeout: 20000 }, async () => {
  stubDns({ 'mixed.example': ['93.184.215.14', '127.0.0.1'] });
  zone.set('mixed.example', ['93.184.215.14', '127.0.0.1']);
  const L = await serve(page, { tag: 'L' });
  let location = '';
  const A = await serve(() => ({ status: 302, headers: { location } }), { tag: 'A' });
  const toL = { 'mixed.example:80': L.port, 'nowhere.example:80': L.port };
  try {
    for (const name of ['mixed.example', 'nowhere.example']) {
      location = `http://${name}/`;
      const atA = A.seen.length;
      const { r, asked, resolved } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, ...toL }, { planted: ['93.184.215.14'] });
      assert.equal(A.seen.length, atA + 1, name);
      assert.equal(L.connections(), 0, name);
      assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`], `${name}: no request was made for it`);
      assert.deepEqual(resolved, [], `${name}: no connect-time lookup either`);
      assert.equal(rowFor(r, 80)?.probe_info, REFUSED_SSRF, name);
      assert.equal(rowFor(r, 80).error_code, 'EREDIRECT', name);
    }
    assert.equal(await reaches('http://mixed.example/', toL, ['93.184.215.14']), 200, 'positive control: a request for mixed.example reaches L');
    assert.equal(L.connections(), 1);
  } finally { await A.close(); await L.close(); }
});

test('a hop to a non-http(s) scheme is refused', { timeout: 20000 }, async () => {
  // The fetch-stub leg's own targets. A refused scheme never connects, so the gopher address needs no route: the double
  // would refuse it anyway, and the row must be the SCHEME text, exactly — never the SSRF guard's.
  const L = await serve(page, { tag: 'L' });
  let location = '';
  const A = await serve(() => ({ status: 302, headers: { location } }), { tag: 'A' });
  try {
    for (const loc of ['file:///etc/passwd', 'gopher://203.0.113.9/']) {
      location = loc;
      const atA = A.seen.length;
      const { r, asked } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, '203.0.113.9:70': L.port });
      assert.equal(A.seen.length, atA + 1, loc);
      assert.deepEqual(asked, [ENTRY, `${SCANNED}:80`], `${loc}: nothing was asked after the entry`);
      assert.equal(rowFor(r, 80)?.probe_info, 'Webapp detect error: redirect refused: only http and https hops are followed', loc);
      assert.equal(rowFor(r, 80).error_code, 'EREDIRECT', loc);
    }
    assert.equal(L.connections(), 0);
    assert.equal(await reaches('http://203.0.113.9:70/', { '203.0.113.9:70': L.port }), 200, 'positive control: an http request to that address is one the double connects');
    assert.equal(L.connections(), 1);
  } finally { await A.close(); await L.close(); }
});

test('the hop chain is bounded at 5 — the sixth redirect is not followed', { timeout: 20000 }, async () => {
  const A = await serve((req) => {
    const i = req.url === '/' ? 0 : Number(req.url.slice(1));
    return i <= 6 ? { status: 302, headers: { location: `http://${SCANNED}/${i + 1}` } } : null;
  }, { tag: 'A' });
  try {
    const { r } = await runAt(SCANNED, { [`${SCANNED}:80`]: A.port });
    assert.deepEqual(A.seen.map((q) => q.url), ['/', '/1', '/2', '/3', '/4', '/5'], 'the first request plus 5 hops');
    assert.equal(rowFor(r, 80)?.probe_info, 'Webapp detect error: redirect limit (5 hops) reached');
    assert.equal(rowFor(r, 80).error_code, 'EREDIRECT');
  } finally { await A.close(); }
});

// ── the operator's extra headers never travel to another origin ──────────────
// (Security review of the first hop-loop commit: following hops itself, the detector re-sent every header
// — HTTP_EXTRA_HEADERS included, where an operator puts an Authorization or an API key — to whatever host
// the target named. undici's own follow drops Authorization on a cross-origin hop; this drops ALL the
// operator's extra headers once the chain leaves the origin the operator named, and never re-adds them.)
const SECRET = { Authorization: 'Bearer operator-secret', 'X-Api-Key': 'k-123' };
const carriesSecret = (h) => Object.keys(h).some((k) => /^(authorization|x-api-key)$/i.test(k));

test('(fourth quadrant) a hop within the SAME origin keeps the operator\'s extra headers', { timeout: 20000 }, async () => {
  process.env.HTTP_EXTRA_HEADERS = JSON.stringify(SECRET);
  const A = await serve((req) => (req.url === '/' ? { status: 301, headers: { location: '/home' } } : req.url === '/home' ? page() : null), { tag: 'A' });
  try {
    await runAt(SCANNED, { [`${SCANNED}:80`]: A.port });
    assert.deepEqual(A.seen.map((q) => [q.url, carriesSecret(q.headers)]), [['/', true], ['/home', true]]);
  } finally { await A.close(); }
});

test('a hop to ANOTHER HOST carries none of the operator\'s extra headers — and they are not re-added on the way back', { timeout: 20000 }, async () => {
  process.env.HTTP_EXTRA_HEADERS = JSON.stringify(SECRET);
  stubDns({ 'www.example.net': ['93.184.215.14'] });
  zone.set('www.example.net', ['93.184.215.14']);
  const B = await serve(() => ({ status: 302, headers: { location: `http://${SCANNED}/back` } }), { tag: 'B' });
  const A = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: 'http://www.example.net/' } }
    : req.url === '/back' ? page() : null), { tag: 'A' });
  try {
    await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, 'www.example.net:80': B.port }, { planted: ['93.184.215.14'] });
    assert.deepEqual(wire.map((q) => [`http://${q.headers.host}${q.url}`, carriesSecret(q.headers)]), [
      [`http://${SCANNED}/`, true], ['http://www.example.net/', false], [`http://${SCANNED}/back`, false]]);
  } finally { await A.close(); await B.close(); }
});

test('a same-host hop that changes scheme or port is another origin — the extra headers are dropped', { timeout: 20000 }, async () => {
  process.env.HTTP_EXTRA_HEADERS = JSON.stringify(SECRET);
  // SCHEME only: https://203.0.113.5/landing. That https root is also the default https:443 candidate, tried first, so the
  // TLS listener cuts that one request (as the fetch stub's https:443 was refused) and the chain starts at http:80.
  const S = await serve((req) => (req.url === '/' ? { destroy: true } : req.url === '/landing' ? page() : null), { creds: TRUSTED, tag: 'S' });
  const A1 = await serve((req) => (req.url === '/' ? { status: 301, headers: { location: `https://${SCANNED}/landing` } } : null), { tag: 'A1' });
  try {
    const { asked } = await withTrusted(() => runAt(SCANNED, { [`${SCANNED}:443`]: S.port, [`${SCANNED}:80`]: A1.port }));
    assert.deepEqual(asked, [`${SCANNED}:443`, `${SCANNED}:80`, `${SCANNED}:443`]);
    const entry = A1.seen.find((q) => q.url === '/');
    const hop = S.seen.find((q) => q.url === '/landing');
    assert.ok(entry && hop, `the chain ran: ${JSON.stringify(wire.map((q) => [q.tag, q.url]))}`);
    assert.deepEqual([entry, hop].map((q) => carriesSecret(q.headers)), [true, false], `https://${SCANNED}/landing`);
  } finally { await A1.close(); await S.close(); }
  // PORT only: http://203.0.113.5:8080/.
  const Q = await serve(page, { tag: 'Q' });
  const A = await serve((req) => (req.url === '/' ? { status: 301, headers: { location: `http://${SCANNED}:8080/` } } : null), { tag: 'A' });
  try {
    await runAt(SCANNED, { [`${SCANNED}:80`]: A.port, [`${SCANNED}:8080`]: Q.port });
    assert.deepEqual([A.seen[0], Q.seen[0]].map((q) => carriesSecret(q.headers)), [true, false], `http://${SCANNED}:8080/`);
  } finally { await A.close(); await Q.close(); }
});

// ── REAL servers: the waist between loopback listeners ──────────────────────

test('real servers: A on 127.0.0.1 redirects to B on the SAME host (another port) — followed, B answers', { timeout: 20000 }, async () => {
  const B = await serve(page, { tag: 'B' });
  const A = await serve(() => ({ status: 302, headers: { location: `http://127.0.0.1:${B.port}/` } }), { tag: 'A' });
  try {
    const { r, asked } = await runAt('127.0.0.1', { [`127.0.0.1:${A.port}`]: A.port, [`127.0.0.1:${B.port}`]: B.port }, { opts: { ports: String(A.port) } });
    assert.deepEqual(asked, ['127.0.0.1:443', '127.0.0.1:80', `127.0.0.1:${A.port}`, `127.0.0.1:${A.port}`, `127.0.0.1:${B.port}`]);
    assert.equal(B.seen.length, 1);
    assert.equal(r.up, true);
  } finally { await A.close(); await B.close(); }
});

test('real servers: A on 127.0.0.1 redirects to "localhost" (a different host, loopback answers) — refused, B receives NOTHING', { timeout: 20000 }, async () => {
  delete process.env.NSA_ALLOW_ALL_HOSTS;
  const B = await serve(page, { tag: 'B' });
  const A = await serve(() => ({ status: 302, headers: { location: `http://localhost:${B.port}/` } }), { tag: 'A' });
  const toB = { [`localhost:${B.port}`]: B.port };
  try {
    const { r, asked } = await runAt('127.0.0.1', { [`127.0.0.1:${A.port}`]: A.port, ...toB }, { opts: { ports: String(A.port) } });
    assert.equal(A.seen.length >= 1, true, 'positive control: A was asked');
    assert.ok(!asked.includes(`localhost:${B.port}`), 'the hop was never asked for');
    assert.equal(B.connections(), 0, 'the target steered the scanner to a loopback name; the hop must not be made');
    assert.equal(rowFor(r, A.port)?.probe_info, REFUSED_SSRF, JSON.stringify(r.data));
    assert.equal(rowFor(r, A.port).error_code, 'EREDIRECT');
    assert.equal(await reaches(`http://localhost:${B.port}/`, toB), 200, 'positive control: a request for localhost reaches B');
    assert.equal(B.seen.length, 1);
  } finally { await A.close(); await B.close(); }
});

test('real servers: a hop to a NAME that rebinds between its check and its request is made to the CHECKED answer — never to where it rebinds (EE 2.0.0, R1b)', { timeout: 20000 }, async () => {
  // The hop check resolves through node:dns/promises (stubbed: a public answer); a connect resolves through the callback
  // node:dns (the zone: loopback, where B listens) — the two answers a rebinding name gives. The checked answer is NOT
  // planted, so the double refuses that answer (EHARNESS_NOROUTE, the harness's code, delivered through the lookup callback
  // after the hop pin answered — not a node connect code): nothing at all answers at the checked address.
  const B = await serve((req) => ({ status: 200, headers: { connection: 'close', 'content-type': 'text/html' }, body: WP }), { tag: 'B' });
  const A = await serve(() => ({ status: 302, headers: { location: `http://rebind.test:${B.port}/` } }), { tag: 'A' });
  delete process.env.NSA_ALLOW_ALL_HOSTS;
  const checkAsked = stubDns({ 'rebind.test': ['203.0.113.10'] });
  zone.set('rebind.test', ['127.0.0.1']);
  const toB = { [`rebind.test:${B.port}`]: B.port };
  try {
    assert.equal(await reaches(`http://rebind.test:${B.port}/`, toB), 200);
    assert.equal(B.seen.length, 1, 'positive control: an unpinned request for the name lands on B — else this leg measures nothing');
    assert.equal(B.connections(), 1, 'Q2-a: the unpinned request is one connection on B');
    assert.deepEqual(zoneAsked.filter((n) => n === 'rebind.test'), ['rebind.test'], 'Q2-a: the unpinned request asked the connect-time resolver (the zone) for the name');
    zoneAsked.length = 0;
    const { r, asked, resolved } = await runAt('127.0.0.1', { [`127.0.0.1:${A.port}`]: A.port, ...toB }, { opts: { ports: String(A.port) } });
    assert.ok(A.seen.length >= 1, 'A was asked, and redirected to the name');
    assert.equal(B.seen.length, 1, 'the hop did not reach B — it did not connect where the name REBOUND');
    assert.deepEqual(resolved.filter((e) => e.name === 'rebind.test').map((e) => e.answers), [['203.0.113.10']], 'the hop resolved to its CHECKED answer');
    // W-g (VERDICT-v477, G66): `resolved` shows where the hop went; `asked` shows how it was asked for (ADDENDUM-1 D-4).
    assert.deepEqual(asked.filter((k) => k.startsWith('rebind.test:') || k.startsWith('203.0.113.10:')), [`rebind.test:${B.port}`],
      'Q2-b: the hop was asked for by NAME on its own port, once, and the checked address was never asked for as a literal');
    assert.equal(rowFor(r, A.port)?.probe_info, 'Webapp detect error: target request failed (EHARNESS_NOROUTE)', `the pinned hop fails (the double refuses the checked address): ${JSON.stringify(r.data)}`);
    // Q2-b (EE VERDICT-v474), each by name.
    assert.equal(B.connections(), 1, 'Q2-b: B received 0 connections for the hop (the one it holds is the positive control\'s)');
    assert.deepEqual(zoneAsked.filter((n) => n === 'rebind.test'), [], 'Q2-b: during the run the connect-time resolver was asked for the hop name 0 times — the hop pin answered');
    assert.deepEqual(checkAsked, ['rebind.test'], 'Q2-b: the check\'s resolver was asked for the hop name once');
    // W-h (VERDICT-v477, G66/G67). The checked answer is not planted, so the one outcome here is the double's refusal of that
    // answer, delivered through the lookup callback AFTER the hop pin answered. It is the harness's code, not a node connect
    // code. Never a resolution code (ENOTFOUND, EAI_AGAIN), never error text: the row is built from the code.
    const HOP_OUTCOME_CODES = ['EHARNESS_NOROUTE'];
    assert.ok(!HOP_OUTCOME_CODES.some((c) => ['ENOTFOUND', 'EAI_AGAIN'].includes(c)), 'the declared set holds no resolution code');
    const row = rowFor(r, A.port);
    assert.ok(HOP_OUTCOME_CODES.includes(row.error_code), `Q2-b: the hop's outcome is in the declared set (${row.error_code})`);
    assert.equal(row.probe_info, `Webapp detect error: target request failed (${row.error_code})`, 'Q2-b: the text is built from the code alone');
  } finally { await A.close(); await B.close(); }
});
