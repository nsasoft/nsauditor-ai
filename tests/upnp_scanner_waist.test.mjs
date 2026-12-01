// tests/upnp_scanner_waist.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// EE Z-1 item 5, the third site onto the waist (C-4): plugins/upnp_scanner.mjs (028) fetches a device's description through
// utils/target_http.mjs, test-first on REAL listeners (EE RULINGS-v472 §3 ALL THREE A2–A6 + UPNP U1–U4, as changed by
// RULINGS-v495 1–4). Every run drives the real plugin over the suite's fake UPnP library (one or two devices whose SSDP
// LOCATION names a listener this file opened) under the suite's ONE destination double: every connect this file makes is
// routed to a port it owns, anything else is refused before a socket opens, and each run asserts it asked for nothing else.
//
// What 028 reads from its own request is the description XML in the banner (descriptionXML, 2000 characters). The device's
// friendlyName, manufacturer and model come from node-upnp-utils' OWN description fetch (G-20), which is not on the waist,
// when the library has one; a device the library listed WITHOUT one (these doubles list none) takes them from 028's own
// read, parsed as the library parses its own (G96, EE VERDICT-v511 R3) — so U2's row carries name="Plain", and U2's first
// leg pins it (EE VERDICT-v512 S5).
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import zlib from 'node:zlib';
import * as upnpModule from '../plugins/upnp_scanner.mjs';
import { requestTarget } from '../utils/target_http.mjs';
import { installDestinationDouble, closedPort, makeCert, withTrustedCa } from './helpers/destination_double.mjs';
import { dropSoloDiscovery } from './helpers/upnp_solo_discovery.mjs';

// A namespace import: a missing export is a red LEG, never a file that fails to load.
const upnpPlugin = upnpModule.default;
const descriptionUrlAllowed = (...a) => upnpModule.descriptionUrlAllowed(...a);
const descriptionHostAllowed = upnpModule.descriptionHostAllowed;

const ENV = ['UPNP_TEST_FAKE', 'UPNP_INCLUDE_NON_MATCHED', 'NSA_UPNP_TIMEOUT_MS', 'DEBUG_MODE', 'UPNP_DEBUG'];
const saved = {};
const savedFactory = globalThis.__upnpFakeFactory;
before(() => { for (const k of ENV) { saved[k] = process.env[k]; delete process.env[k]; } });
after(() => {
  for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  globalThis.__upnpFakeFactory = savedFactory;
});

// The texts and the gap row, DECLARED here (never read from the plugin): a test that computed them would agree with any text.
const HOST_REFUSED = 'description refused (LOCATION is not on the answering device)';
const SHAPE_REFUSED = 'description refused (LOCATION is not an http or https URL without credentials)';
const notReadText = (reason) => `description not read (${reason})`;
const GAP_TITLE = '[COVERAGE GAP] UPnP: the body of a device description reply was not read';
const GAP_DETAIL =
  'A device answered a description request with a 2xx reply whose body was not read (a coded reply, a body over the 1 MiB ' +
  'cap, or a body that timed out or failed): its description XML is not in the device row. Devices are still listed from ' +
  'their SSDP answers. This is not a pass.';
const UA = 'UPnP-Scanner/1.0';
const XML = (name) => `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>${name}</friendlyName></device></root>`;

/** A real server. `reply(req, res)` writes the reply; every request is recorded with its headers. */
async function serve(reply, { tls = null } = {}) {
  const seen = [];
  const handler = (req, res) => { seen.push({ method: req.method, url: req.url, headers: { ...req.headers }, raw: [...req.rawHeaders] }); req.resume(); reply(req, res); };
  const server = tls ? https.createServer(tls, handler) : http.createServer(handler);
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { port: server.address().port, seen, close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }) };
}
const xml200 = (name) => (q, r) => { r.writeHead(200, { 'content-type': 'text/xml' }); r.end(XML(name)); };
const gzip200 = (name) => (q, r) => { r.writeHead(200, { 'content-type': 'text/xml', 'content-encoding': 'gzip' }); r.end(zlib.gzipSync(XML(name))); };
const dev = (address, location, usn = 'uuid:waist-0001') => ({ address, headers: { '$': 'HTTP/1.1 200 OK', 'CACHE-CONTROL': 'max-age=600',
  LOCATION: location, SERVER: 'Linux/5.10 UPnP/1.0 Waist/1.0', ST: 'upnp:rootdevice', USN: `${usn}::upnp:rootdevice` } });

/**
 * 028's run() at 127.0.0.1 over the fake library reporting `devices`, under the destination double with `routes`.
 * Asserts the run asked for nothing outside `routes`. Returns the result, the elapsed ms and the asks.
 */
async function run028(devices, routes, { env = {} } = {}) {
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({ discover: async () => devices.map((d) => structuredClone(d)) });
  const prev = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  Object.assign(process.env, env);
  const d = installDestinationDouble({ routes });
  const t0 = Date.now();
  try {
    const r = await upnpPlugin.run('127.0.0.1', 1900, { timeoutMs: 200 });
    return { r, ms: Date.now() - t0, asked: d.asked.map((a) => `${a.host}:${a.port}`) };
  } finally {
    d.restore();
    const asked = d.asked.map((a) => `${a.host}:${a.port}`);
    assert.deepEqual(asked.filter((k) => !Object.hasOwn(routes, k)), [], 'D-5: the run asked for nothing outside the ports this leg owns');
    for (const [k, v] of Object.entries(prev)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    delete process.env.UPNP_TEST_FAKE;
  }
}
const deviceRows = (r, address) => r.data.filter((x) => x.probe_protocol === 'upnp' && x.probe_info.includes(` address=${address}`));
const oneRow = (r, address = '127.0.0.1') => {
  const rows = deviceRows(r, address);
  assert.equal(rows.length, 1, `one device row for ${address}: ${JSON.stringify(r.data).slice(0, 400)}`);
  return { row: rows[0], banner: JSON.parse(rows[0].response_banner) };
};
const route = (port) => ({ [`127.0.0.1:${port}`]: port });

// ── U1: the shapes the waist throws on, DERIVED by feeding each shape to both ───────────────────────────────────────────
// Fourth quadrant first: a URL on the answering device's own address is admitted by both and reaches the listener.
const FED = [
  // [label, location builder (listener port), answering address]
  ['valid http', (p) => `http://127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['valid upper-case scheme', (p) => `HTTP://127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['valid empty userinfo "@"', (p) => `http://@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['valid hex host', (p) => `http://0x7f000001:${p}/d.xml`, '127.0.0.1'],
  ['valid crlf in path', (p) => `http://127.0.0.1:${p}/d.xml\r\nX-A: b`, '127.0.0.1'],
  ['port 0', () => 'http://127.0.0.1:0/d.xml', '127.0.0.1'],
  ['scheme ftp', (p) => `ftp://127.0.0.1:${p}/`, '127.0.0.1'],
  ['scheme file', () => 'file:///etc/hosts', '127.0.0.1'],
  ['scheme javascript', () => 'javascript:alert(1)', '127.0.0.1'],
  ['scheme data', () => 'data:text/plain,x', '127.0.0.1'],
  ['scheme ws', (p) => `ws://127.0.0.1:${p}/`, '127.0.0.1'],
  ['credentials user', (p) => `http://u@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['credentials user:pass', (p) => `http://u:p@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['credentials :pass', (p) => `http://:p@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['credentials percent-encoded', (p) => `http://%75:%70@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['credentials https', (p) => `https://u:p@127.0.0.1:${p}/d.xml`, '127.0.0.1'],
  ['credentials ipv6', (p) => `http://u:p@[::1]:${p}/d.xml`, '::1'],
  ['unparsable text', () => 'not a url', '127.0.0.1'],
  ['unparsable empty', () => '', '127.0.0.1'],
  ['unparsable host', () => 'http://[::1/', '::1'],
  ['port 65536', () => 'http://127.0.0.1:65536/', '127.0.0.1'],
  ['port -1', () => 'http://127.0.0.1:-1/', '127.0.0.1'],
];
// What the derivation found on Node 24 (Z/v401/u1). A change in validate() turns this red: re-derive, never edit to fit.
const DERIVED = ['scheme ftp', 'scheme file', 'scheme javascript', 'scheme data', 'scheme ws', 'credentials user',
  'credentials user:pass', 'credentials :pass', 'credentials percent-encoded', 'credentials https', 'credentials ipv6',
  'unparsable text', 'unparsable empty', 'unparsable host', 'port 65536', 'port -1'];

test('(U1, fourth quadrant first) a same-address URL is admitted and reaches the listener; the shapes the waist throws on are derived by feeding each to it, and descriptionUrlAllowed refuses every one (port 0 is fed and is not one)', async () => {
  const L = await serve(xml200('U1'));
  const routes = { ...route(L.port), [`[::1]:${L.port}`]: L.port };
  const d = installDestinationDouble({ routes });
  const derived = [];
  const admitted = [];
  try {
    for (const [label, build, from] of FED) {
      const loc = build(L.port);
      let typeError = false;
      try { await requestTarget(loc, { method: 'GET', headers: { 'user-agent': UA }, timeoutMs: 1500 }); } catch (e) { typeError = e instanceof TypeError; }
      if (typeError) derived.push(label);
      if (descriptionUrlAllowed(loc, from)) admitted.push(label);
    }
  } finally { d.restore(); await L.close(); }
  assert.deepEqual(derived, DERIVED, 'the shapes validate() throws on');
  assert.deepEqual(admitted.filter((l) => derived.includes(l)), [], 'descriptionUrlAllowed refuses every derived shape');
  assert.deepEqual(admitted, ['valid http', 'valid upper-case scheme', 'valid empty userinfo "@"', 'valid hex host', 'valid crlf in path', 'port 0'],
    'positive control: the same-address URLs (port 0 among them: the waist sends it and it fails as a code) are admitted');
  assert.ok(L.seen.length >= 5, `positive control: the admitted URLs reached the listener (${L.seen.length})`);
});

test('(RULINGS-v495 2a) descriptionHostAllowed is the host-only predicate: it admits a same-address credentialed LOCATION, which descriptionUrlAllowed refuses', () => {
  assert.equal(typeof descriptionHostAllowed, 'function', 'descriptionHostAllowed is exported');
  for (const loc of ['http://u:p@192.168.1.24:5000/d.xml', 'http://u@192.168.1.24/d.xml']) {
    assert.equal(descriptionHostAllowed(loc, '192.168.1.24'), true, `host-only: ${loc}`);
    assert.equal(descriptionUrlAllowed(loc, '192.168.1.24'), false, `with the shape check: ${loc}`);
  }
  assert.equal(descriptionHostAllowed('http://192.168.1.24:5000/d.xml', '::ffff:192.168.1.24'), true);
  assert.equal(descriptionHostAllowed('http://localhost:5000/d.xml', '127.0.0.1'), false, 'a name is still refused');
});

// ── U1 at the plugin: a credentialed LOCATION is refused before the waist, the device row stays ─────────────────────────
for (const [label, userinfo] of [['user only', 'u1user77'], ['user:pass', 'u:u1pass77']]) {
  test(`(U1) a credentialed LOCATION on the device's own address (${label}): no request, the device row stays and says the shape cause, no gap`, async () => {
    const L = await serve(xml200('Cred'));
    try {
      const { r } = await run028([dev('127.0.0.1', `http://${userinfo}@127.0.0.1:${L.port}/desc.xml`)], route(L.port));
      assert.equal(L.seen.length, 0, 'no request was made');
      const { row, banner } = oneRow(r);
      assert.ok(row.probe_info.includes(SHAPE_REFUSED), row.probe_info);
      assert.ok(!row.probe_info.includes(HOST_REFUSED), 'not the host cause');
      assert.equal(banner.descriptionRefused, true);
      assert.equal(banner.descriptionXML, null);
      assert.deepEqual(r.details.notRead, [], 'a refusal is not a notRead entry');
      assert.equal(r.findings, undefined, 'no gap');
      assert.ok(!JSON.stringify(r).includes(userinfo.split(':').at(-1)), 'the userinfo is in no field');
    } finally { await L.close(); }
  });
}

test('(RULINGS-v495 2c) the host cause keeps its text byte for byte: a LOCATION on a name is refused with no request', async () => {
  const L = await serve(xml200('Name'));
  try {
    const { r } = await run028([dev('127.0.0.1', `http://localhost:${L.port}/desc.xml`)], route(L.port));
    assert.equal(L.seen.length, 0);
    const { row, banner } = oneRow(r);
    assert.ok(row.probe_info.includes(HOST_REFUSED), row.probe_info);
    assert.ok(!row.probe_info.includes(SHAPE_REFUSED));
    assert.equal(banner.descriptionRefused, true);
    assert.deepEqual(r.details.notRead, []);
  } finally { await L.close(); }
});

// ── U2: status first; a 2xx read is kept, a 2xx not read is a gap, everything else is null and never a gap ──────────────
test('(U2, fourth quadrant first) a 2xx XML reply is read into the banner: no notRead entry and no findings key; the request carries 028\'s User-Agent byte for byte and asks for identity', async () => {
  const L = await serve(xml200('Plain'));
  try {
    const t0 = Date.now();
    const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
    const t1 = Date.now();
    const { row, banner } = oneRow(r);
    assert.equal(banner.descriptionXML, XML('Plain'));
    assert.equal(banner.descriptionRefused, undefined);
    assert.equal(banner.descriptionNotRead, undefined);
    assert.ok(!/description (refused|not read)/.test(row.probe_info), row.probe_info);
    // EE VERDICT-v512 S5: the device has no library description, so its identity comes from 028's own read (VERDICT-v511
    // R3). Pinned here: before R3 no leg of this file read this row's identity fields at all.
    assert.match(row.probe_info, /name="Plain"/, 'the name from 028\'s own description read');
    assert.deepEqual(dropSoloDiscovery(r, t0, t1, { heard: true }).details, { notRead: [] });   // G96: the library listed the target
    assert.equal(Object.hasOwn(r, 'findings'), false, 'no findings key when nothing was left unread');
    assert.equal(L.seen.length, 1);
    const q = L.seen[0];
    assert.equal(q.method, 'GET'); assert.equal(q.url, '/desc.xml');
    assert.equal(q.headers['user-agent'], UA);
    assert.equal(q.headers['accept-encoding'], 'identity');
    assert.equal(q.headers.host, `127.0.0.1:${L.port}`);
    assert.deepEqual(Object.keys(q.headers).sort(), ['accept', 'accept-encoding', 'accept-language', 'connection', 'host', 'sec-fetch-mode', 'user-agent']);
  } finally { await L.close(); }
});

for (const [label, reply] of [
  ['404', (q, r) => { r.writeHead(404); r.end('nope'); }],
  ['500 carrying XML', (q, r) => { r.writeHead(500, { 'content-type': 'text/xml' }); r.end(XML('Err')); }],
  ['500 gzip-coded (a non-2xx is never a gap, whatever notRead says)', (q, r) => { r.writeHead(500, { 'content-encoding': 'gzip' }); r.end(zlib.gzipSync('x')); }],
]) {
  test(`(U2) a non-2xx reply (${label}) is null and never a gap`, async () => {
    const L = await serve(reply);
    try {
      const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
      assert.equal(L.seen.length, 1, 'positive control: the request was made');
      const { row, banner } = oneRow(r);
      assert.equal(banner.descriptionXML, null);
      assert.equal(banner.descriptionNotRead, undefined);
      assert.ok(!/description (refused|not read)/.test(row.probe_info), row.probe_info);
      assert.deepEqual(r.details.notRead, []);
      assert.equal(r.findings, undefined);
    } finally { await L.close(); }
  });
}

test('(U2) a redirect is not followed: the second listener receives nothing, the 302 is null and never a gap', async () => {
  const L2 = await serve(xml200('Second'));
  const L = await serve((q, r) => { r.writeHead(302, { location: `http://127.0.0.1:${L2.port}/x.xml` }); r.end(); });
  try {
    const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], { ...route(L.port), ...route(L2.port) });
    assert.equal(L.seen.length, 1); assert.equal(L2.seen.length, 0, 'the redirect was not followed');
    assert.equal(oneRow(r).banner.descriptionXML, null);
    assert.deepEqual(r.details.notRead, []); assert.equal(r.findings, undefined);
  } finally { await L.close(); await L2.close(); }
});

test('(U2) a failed connection is null and never a gap', async () => {
  const shut = await closedPort();
  const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${shut}/desc.xml`)], route(shut));
  assert.equal(oneRow(r).banner.descriptionXML, null);
  assert.deepEqual(r.details.notRead, []); assert.equal(r.findings, undefined);
});

test('(U2) a timeout before the headers is null and never a gap, at the 3 s deadline', { timeout: 20000 }, async () => {
  const L = await serve((q, r) => { setTimeout(() => r.socket?.destroy(), 8000); /* never answers */ });
  try {
    const { r, ms } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
    assert.equal(L.seen.length, 1);
    assert.ok(ms >= 2900 && ms < 5000, `the deadline held at about 3 s (${ms} ms)`);
    assert.equal(oneRow(r).banner.descriptionXML, null);
    assert.deepEqual(r.details.notRead, []); assert.equal(r.findings, undefined);
  } finally { await L.close(); }
});

// ── the gap: a 2xx whose body was not read ──────────────────────────────────────────────────────────────────────────
test('(gap) a gzip-coded 2xx is not read: ONE gap row at port 1900, the entry names the device by its answering address, the description port and a constant path; the device row and banner say not read', async () => {
  const L = await serve(gzip200('Coded'));
  try {
    const t0 = Date.now();
    const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
    const t1 = Date.now();
    const entry = { address: '127.0.0.1', port: L.port, path: 'device-description', method: 'GET', reason: 'encoded-body', encoding: ['gzip'] };
    assert.deepEqual(dropSoloDiscovery(r, t0, t1, { heard: true }).details, { notRead: [entry] });   // G96: the library listed the target
    assert.deepEqual(r.findings, { coverage: [{ severity: 'info', check: 'upnp_description_not_read', title: GAP_TITLE, detail: GAP_DETAIL,
      port: 1900, details: { evidenceGap: true, gapOnly: true, notRead: [entry] } }] });
    const { row, banner } = oneRow(r);
    assert.ok(row.probe_info.includes(notReadText('encoded-body')), row.probe_info);
    assert.deepEqual(banner.descriptionNotRead, { reason: 'encoded-body', encoding: ['gzip'] });
    assert.equal(banner.descriptionXML, null);
    assert.equal(banner.descriptionRefused, undefined);
  } finally { await L.close(); }
});

// The listener destroys the socket at 8 s, so a site whose body read has no deadline (fetch's, Z/v401/a2) returns at ~8 s and
// fails the timing assertion by name instead of hanging the file.
test('(RULINGS-v495 3c) a 2xx whose body stalls is a body-timeout gap at about 3 s (under fetch the body read had no deadline: Z/v401/a2)', { timeout: 20000 }, async () => {
  const L = await serve((q, r) => { r.writeHead(200, { 'content-type': 'text/xml' }); r.write('<root>'); setTimeout(() => r.socket?.destroy(), 8000); });
  try {
    const { r, ms } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
    assert.ok(ms >= 2900 && ms < 5000, `about 3 s (${ms} ms)`);
    assert.deepEqual(r.details.notRead.map((e) => e.reason), ['body-timeout']);
    assert.equal(r.findings.coverage.length, 1);
    assert.ok(oneRow(r).row.probe_info.includes(notReadText('body-timeout')));
  } finally { await L.close(); }
});

test('(A5) a 2xx body over the 1 MiB cap is a body-cap gap, and no partial description reaches the banner', async () => {
  const L = await serve((q, r) => { r.writeHead(200, { 'content-type': 'text/xml' }); r.end('<!--' + 'x'.repeat(1.5 * 1024 * 1024) + '-->' + XML('Big')); });
  try {
    const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port));
    assert.deepEqual(r.details.notRead.map((e) => e.reason), ['body-cap']);
    assert.equal(oneRow(r).banner.descriptionXML, null);
  } finally { await L.close(); }
});

test('(RULINGS-v495 4c) two devices (two USNs) behind one address and port, both not read for one reason, make ONE entry; their two rows each say not read', async () => {
  const L = await serve(gzip200('Twin'));
  try {
    const loc = `http://127.0.0.1:${L.port}/desc.xml`;
    const { r } = await run028([dev('127.0.0.1', loc, 'uuid:twin-a'), dev('127.0.0.1', loc, 'uuid:twin-b')], route(L.port));
    assert.equal(L.seen.length, 2, 'positive control: both descriptions were requested');
    const rows = deviceRows(r, '127.0.0.1');
    assert.equal(rows.length, 2);
    assert.ok(rows.every((x) => x.probe_info.includes(notReadText('encoded-body'))));
    assert.equal(r.details.notRead.length, 1, 'unique by field equality');
    assert.equal(r.findings.coverage.length, 1);
  } finally { await L.close(); }
});

test('(RULINGS-v495 1 (ii)) an SSDP answer from an IPv4-mapped source: the entry holds the dotted address descriptionUrlAllowed compared', async () => {
  const L = await serve(gzip200('Mapped'));
  try {
    const { r } = await run028([dev('::ffff:127.0.0.1', `http://127.0.0.1:${L.port}/desc.xml`)], route(L.port), { env: { UPNP_INCLUDE_NON_MATCHED: '1' } });
    assert.equal(L.seen.length, 1, 'positive control: the description was requested');
    assert.deepEqual(r.details.notRead.map((e) => e.address), ['127.0.0.1']);
    assert.equal(r.findings.coverage[0].port, 1900, 'the gap row\'s port is 1900, whatever device it names');
  } finally { await L.close(); }
});

test('(RULINGS-v495 4b) the entry\'s port is an integer: 80 when an http LOCATION names none', async () => {
  const L = await serve(gzip200('Port80'));
  try {
    const { r } = await run028([dev('127.0.0.1', 'http://127.0.0.1/desc.xml')], { '127.0.0.1:80': L.port });
    assert.equal(L.seen.length, 1);
    assert.deepEqual(r.details.notRead.map((e) => e.port), [80]);
  } finally { await L.close(); }
});

test('(RULINGS-v495 4b) the entry\'s port is an integer: 443 when an https LOCATION names none (a certificate the run trusts)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-upnp-tls-'));
  const cert = makeCert(dir, 'u', { ips: ['127.0.0.1'] });
  const L = await serve(gzip200('Port443'), { tls: cert });
  try {
    const { r } = await withTrustedCa(cert.cert, () => run028([dev('127.0.0.1', 'https://127.0.0.1/desc.xml')], { '127.0.0.1:443': L.port }));
    assert.equal(L.seen.length, 1, 'positive control: the TLS request arrived');
    assert.deepEqual(r.details.notRead.map((e) => e.port), [443]);
  } finally { await L.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('(A6) the gap entry and the gap row carry nothing of the LOCATION\'s path or query', async () => {
  const CANARY = 'a6canary91';
  const L = await serve(gzip200('Canary'));
  try {
    const { r } = await run028([dev('127.0.0.1', `http://127.0.0.1:${L.port}/${CANARY}/desc.xml?k=${CANARY}`)], route(L.port));
    assert.equal(L.seen[0]?.url, `/${CANARY}/desc.xml?k=${CANARY}`, 'positive control: the canary was in the request');
    assert.equal(r.findings.coverage.length, 1);
    assert.ok(!JSON.stringify(r.findings).includes(CANARY), 'the gap row');
    assert.ok(!JSON.stringify(r.details).includes(CANARY), 'details.notRead');
  } finally { await L.close(); }
});

test('details.notRead is on every return of run(): a non-local target and a run with no device', async () => {
  const skipped = await upnpPlugin.run('192.0.2.10', 1900, { timeoutMs: 200 });
  assert.equal(skipped.skipped, true, 'the premise: a documentation address is not local');
  assert.deepEqual(skipped.details, { notRead: [] });
  assert.equal(Object.hasOwn(skipped, 'findings'), false);
  const t0 = Date.now();
  const { r } = await run028([], {});
  const t1 = Date.now();
  assert.deepEqual(dropSoloDiscovery(r, t0, t1).details, { notRead: [] });
  assert.equal(Object.hasOwn(r, 'findings'), false);
});
