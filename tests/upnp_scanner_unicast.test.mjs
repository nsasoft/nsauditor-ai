// G96 (EE VERDICT-v509 P4-P7 as changed by VERDICT-v510 K1): 028 adds ONE unicast M-SEARCH to the scan target beside the
// shared multicast discovery. Measured first (EE Z/v406): the router at 192.168.1.1 skipped whole MULTICAST searches for
// seconds to minutes while it answered a unicast search to its own address 141 of 141 times, 29 of 29 in the cycles where
// multicast heard nothing. The unicast leg is ADDITIVE: it never writes the shared discovery record (G91 D7), it takes an
// answer only from the pinned address, and every answer it takes goes through the same parse, the same row build, the
// same deviceText reduction and the same description rules as a multicast answer.
//
// The request is the measured one (Z/v406/g96/scripts/probeD.mjs): HOST <address>:1900, ST ssdp:all ALONE, MAN, MX 1,
// three sends 100 ms apart from an ephemeral port, a listen to 1500 ms after the first send cut to the run's budget.
//
// THE PORT SEAM: opts.upnpUnicastTestPort, honoured ONLY under the existing double key (UPNP_TEST_FAKE and
// globalThis.__upnpFakeFactory, both). Under the key WITHOUT the seam the leg is not attempted, so no test of this suite
// sends a packet to a port it does not own. No new environment variable.
//
// Legs T1-T9 of VERDICT-v509 P7, the fourth quadrant first (T1, T2), then two B3 legs (the slot assigned last).
// Every oracle is DECLARED, never computed from the plugin.
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import http from 'node:http';
import xml2js from 'xml2js';
import upnpLib from 'node-upnp-utils';
import * as upnp from '../plugins/upnp_scanner.mjs';

const ENV = ['UPNP_TEST_FAKE', 'UPNP_INCLUDE_NON_MATCHED', 'NSA_UPNP_TIMEOUT_MS', 'DEBUG_MODE', 'UPNP_DEBUG'];
const saved = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));
for (const k of ENV) delete process.env[k];
const savedFactory = globalThis.__upnpFakeFactory;
after(() => {
  for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  globalThis.__upnpFakeFactory = savedFactory;
});

// ── the declared vocabulary (VERDICT-v509 P5, P6) ──────────────────────────────────────────────────────────────────────
const SENTENCE_ONE = 'No UPnP/SSDP answer from the target address within the window (multicast search of the segment, unicast search of the target); a device that is present can go unheard';
const SENTENCE_TWO = 'No UPnP/SSDP answer from the target address within the window (multicast search of the segment; no unicast search was sent); a device that is present can go unheard';
const BANNER_REASON = 'No answer from the target address';
// EE VERDICT-v511 R4: the target answered the unicast search, and no answer was a device answer.
const SENTENCE_THREE = 'The target address answered the unicast UPnP/SSDP search with no device answer (HTTP 200 OK carrying a USN); not read as a device, never a reading of no devices';
const BANNER_REASON_THREE = 'Answers from the target address were not device answers';
const NOT_IPV4 = 'the target address is not an IPv4 unicast address';
const NO_TEST_PORT = 'test library without a unicast port';
const NO_BUDGET = "the run's budget ended before the unicast search";
// The measured request, byte for byte (probeD.mjs :42), to the scan target 127.0.0.1.
const MSEARCH = 'M-SEARCH * HTTP/1.1\r\nHOST: 127.0.0.1:1900\r\nST: ssdp:all\r\nMAN: "ssdp:discover"\r\nMX: 1\r\n\r\n';
const UNICAST_KEYS = ['answered', 'attempted', 'error', 'ignored', 'reason', 'sent', 'usnBases'];
const NOT_ATTEMPTED = (reason) => ({ attempted: false, reason, sent: 0, answered: 0, usnBases: 0, ignored: 0, error: null });

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const BUILT = /^(Matched host|Discovered) — type=/;
const SUMMARY = /^Host .+ confirmed via UPnP\/SSDP - /;
const delay = (ms) => new Promise((ok) => setTimeout(ok, ms));
const built = (r) => r.data.filter((x) => BUILT.test(x.probe_info));
const has = (r, info) => r.data.some((x) => x.probe_info === info);
const udpHandles = () => process.getActiveResourcesInfo().filter((x) => x === 'UDPWrap').length;

// The three row-build-time paths, replaced by PATH (the G91 rule, RULINGS-v504 6): nothing else is normalised.
function normaliseData(data) {
  return data.map((row) => {
    const r = structuredClone(row);
    if (BUILT.test(r.probe_info)) {
      assert.match(String(r.ssdpHeaders?.timestamp), ISO); r.ssdpHeaders.timestamp = '<T>';
      const b = JSON.parse(r.response_banner);
      assert.match(String(b.ssdpAnalysis?.timestamp), ISO); b.ssdpAnalysis.timestamp = '<T>';
      r.response_banner = JSON.stringify(b);
    } else if (SUMMARY.test(r.probe_info)) {
      const b = JSON.parse(r.response_banner);
      assert.match(String(b.discoveredAt), ISO); b.discoveredAt = '<T>';
      r.response_banner = JSON.stringify(b);
    }
    return r;
  });
}

// ── doubles ────────────────────────────────────────────────────────────────────────────────────────────────────────────
const answer = (location) => 'HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=600\r\nEXT:\r\n' + (location ? `LOCATION: ${location}\r\n` : '') +
  'SERVER: Linux/5.10 UPnP/1.0 G96/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:g96-t::upnp:rootdevice\r\n\r\n';
const DESC_XML = '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>' +
  '<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Bench IGD</friendlyName>' +
  '<manufacturer>Acme</manufacturer><modelName>G96</modelName><UDN>uuid:g96-t</UDN></device></root>';

/** A loopback UDP responder on a port this test owns. `reply(text)` returns the datagram to answer with, or null. */
async function responder(reply = () => null) {
  const sock = dgram.createSocket('udp4');
  const got = [];
  sock.on('message', (buf, rinfo) => {
    got.push({ text: buf.toString('utf8'), port: rinfo.port, at: performance.now() });
    const out = reply(buf.toString('utf8'));
    if (out) sock.send(Buffer.from(out), rinfo.port, rinfo.address);
  });
  await new Promise((ok) => sock.bind({ port: 0, address: '127.0.0.1' }, ok));
  return { port: sock.address().port, got, close: () => new Promise((ok) => sock.close(ok)) };
}
const answering = (location) => responder((text) => (text.startsWith('M-SEARCH') ? answer(location) : null));
const silent = () => responder(() => null);

/** A device description server on loopback: what the library and 028 each fetch. */
async function descServer(t) {
  const srv = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/xml' }); res.end(DESC_XML); });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  t.after(() => new Promise((ok) => srv.close(ok)));
  return `http://127.0.0.1:${srv.address().port}/desc.xml`;
}

/** The device the REAL library lists for the same datagram: its own header parse, and (when it fetched one) its own
 *  description parse — xml2js with the library's options (upnp-utils-dd.js :174, explicitRoot false, explicitArray false). */
async function libraryDevice(location) {
  const headers = upnpLib._parseSdpResponseHeader(answer(location));
  const description = await xml2js.parseStringPromise(DESC_XML, { explicitRoot: false, explicitArray: false });
  return { address: '127.0.0.1', headers, description, descriptionXML: DESC_XML };
}

function useFake(lib) {
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => lib;
  return () => { delete process.env.UPNP_TEST_FAKE; globalThis.__upnpFakeFactory = savedFactory; };
}
const fakeLib = (devices = [], perSearchMs = 1) => {
  const lib = { calls: 0 };
  lib.discover = async ({ st }) => { lib.calls += 1; await delay(perSearchMs); return st === 'ssdp:all' ? devices : []; };
  return lib;
};
async function run028(host, { lib = fakeLib(), port, budgetMs, timeoutMs = 200 } = {}) {
  const restore = useFake(lib);
  const opts = { timeoutMs, ...(port !== undefined ? { upnpUnicastTestPort: port } : {}),
    ...(budgetMs !== undefined ? { context: { effectiveTimeoutMs: budgetMs } } : {}) };
  try { return await upnp.default.run(host, 1900, opts); } finally { restore(); }
}
// Q7 (EE VERDICT-v511): the reason set is CLOSED — null, or one of the three constants — on every run this file reads.
const REASONS = new Set([NOT_IPV4, NO_TEST_PORT, NO_BUDGET]);
function unicastOf(r) {
  assert.deepEqual(Object.keys(r.details.unicast).sort(), UNICAST_KEYS, 'details.unicast carries exactly the P5 fields');
  const { reason } = r.details.unicast;
  assert.ok(reason === null || REASONS.has(reason), `details.unicast.reason is outside the closed set: ${JSON.stringify(reason)}`);
  return r.details.unicast;
}

// ── T1, the fourth quadrant: without the key the seam is inert ────────────────────────────────────────────────────────
// R2 (EE VERDICT-v511): every UDP send of the run is recorded (passed through unchanged), so the leg proves where the unicast
// search went and that this file sends nothing to the segment's multicast group.
test('(T1) inert without the key: opts carries a port, the key is absent, the loopback responder receives nothing; the search goes to 127.0.0.1:1900 and nothing to the multicast group', { timeout: 60_000 }, async () => {
  const rsp = await answering();
  // The real library object with its four discovery seams stubbed, as upnp_receive_guard does: no search of the segment.
  const SEAMS = ['startDiscovery', 'wait', 'stopDiscovery', 'getActiveDeviceList'];
  upnpLib.startDiscovery = async () => {};
  upnpLib.wait = async () => {};
  upnpLib.stopDiscovery = async () => {};
  upnpLib.getActiveDeviceList = () => [];
  const sends = [];
  const original = dgram.Socket.prototype.send;
  dgram.Socket.prototype.send = function recorded(msg, ...rest) {
    const head = (Buffer.isBuffer(msg) ? msg.toString('utf8') : String(msg)).split('\r\n')[0];
    sends.push({ to: `${rest.filter((x) => typeof x === 'string').at(-1)}:${rest.filter((x) => typeof x === 'number').at(-1)}`, head });
    return original.call(this, msg, ...rest);
  };
  try {
    // No UPNP_TEST_FAKE and no factory: the real library object; the unicast leg goes to 1900.
    const r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 1, upnpUnicastTestPort: rsp.port });
    assert.equal(rsp.got.length, 0, 'the responder on the seam port received nothing');
    assert.equal(unicastOf(r).attempted, true, 'the leg ran, to the real port');
    const own = sends.filter((x) => x.head === 'M-SEARCH * HTTP/1.1');
    assert.deepEqual(own.filter((x) => x.to.startsWith('239.')), [], 'no M-SEARCH to the multicast group from this file');
    assert.deepEqual(own.map((x) => x.to), Array(3).fill('127.0.0.1:1900'), 'the three unicast sends, to the real port');
  } finally { dgram.Socket.prototype.send = original; for (const k of SEAMS) delete upnpLib[k]; await rsp.close(); }
});

// ── T2: a silent responder ───────────────────────────────────────────────────────────────────────────────────────────
test('(T2) a silent target: sentence one, the banner\'s constant reason, details.unicast { attempted, sent 3, answered 0 }; the measured request, 3 sends ~100 ms apart', async () => {
  const rsp = await silent();
  let r;
  try { r = await run028('127.0.0.1', { port: rsp.port }); } finally { await rsp.close(); }
  assert.deepEqual(unicastOf(r), { attempted: true, reason: null, sent: 3, answered: 0, usnBases: 0, ignored: 0, error: null });
  assert.equal(r.details.multicastHeardTarget, false);
  assert.equal(rsp.got.length, 3, 'three sends');
  for (const g of rsp.got) assert.equal(g.text, MSEARCH, 'the measured request, byte for byte');
  assert.equal(new Set(rsp.got.map((g) => g.port)).size, 1, 'one ephemeral socket');
  assert.notEqual(rsp.got[0].port, 1900);
  for (let i = 1; i < 3; i++) assert.ok(rsp.got[i].at - rsp.got[i - 1].at >= 80, `send ${i} ~100 ms after send ${i - 1}`);
  assert.equal(r.data.length, 1);
  assert.equal(r.data[0].probe_info, SENTENCE_ONE);
  assert.equal(JSON.parse(r.data[0].response_banner).reason, BANNER_REASON);
  assert.equal(r.up, false);
  assert.equal(r.error, undefined);
});

// ── T3: the red leg — the target answers unicast only ────────────────────────────────────────────────────────────────
test('(T3) the target answers unicast only and the library lists no target device: the device row and the summary are written', async () => {
  const rsp = await answering();
  let r;
  try { r = await run028('127.0.0.1', { port: rsp.port, lib: fakeLib([{ address: '10.9.9.9', headers: upnpLib._parseSdpResponseHeader(answer()) }]) }); }
  finally { await rsp.close(); }
  assert.equal(r.up, true);
  const rows = built(r);
  assert.equal(rows.length, 1, 'one device row (its three answers are one USN)');
  assert.match(rows[0].probe_info, /^Matched host — type=upnp:rootdevice .*address=127\.0\.0\.1$/);
  assert.equal(JSON.parse(rows[0].response_banner).headers.USN, 'uuid:g96-t::upnp:rootdevice');
  assert.match(r.data[0].probe_info, /^Host 127\.0\.0\.1 confirmed via UPnP\/SSDP - 1 device\(s\) found: upnp:rootdevice$/);
  assert.deepEqual(unicastOf(r), { attempted: true, reason: null, sent: 3, answered: 3, usnBases: 1, ignored: 0, error: null });
  assert.equal(r.details.multicastHeardTarget, false, 'the library\'s device was another address');
  assert.ok(!has(r, SENTENCE_ONE) && !has(r, SENTENCE_TWO));
});

// ── T4: an answer from another address (a leg on the filter function; see the comment) ───────────────────────────────
// A socket-level form needs a second source address on loopback, which macOS does not configure (127.0.0.2 is absent
// there), so this leg is taken on the exported classifier the socket handler calls for every datagram.
test('(T4) an answer from another source address is counted as ignored and yields no device; the same bytes from the target yield one', () => {
  assert.equal(typeof upnp.classifyUnicastDatagram, 'function', 'classifyUnicastDatagram is exported');
  const buf = Buffer.from(answer());
  const other = upnp.classifyUnicastDatagram(buf, { address: '127.0.0.2', port: 1900 }, '127.0.0.1');
  assert.deepEqual(other, { from: 'other' });
  const mapped = upnp.classifyUnicastDatagram(buf, { address: '::ffff:127.0.0.1', port: 1900 }, '127.0.0.1');
  assert.deepEqual(mapped, { from: 'other' }, 'the comparison is on the udp4 source address as the socket reports it');
  const own = upnp.classifyUnicastDatagram(buf, { address: '127.0.0.1', port: 50000 }, '127.0.0.1');
  assert.equal(own.from, 'target');
  assert.deepEqual(own.device, { address: '127.0.0.1', headers: upnpLib._parseSdpResponseHeader(answer()) });
  // From the target, but not an answer: an M-SEARCH, a NOTIFY, a 200 without USN, a non-SSDP datagram.
  for (const text of [MSEARCH, 'NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: uuid:x\r\nLOCATION: http://127.0.0.1/d.xml\r\n\r\n',
    'HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n', 'garbage']) {
    assert.deepEqual(upnp.classifyUnicastDatagram(Buffer.from(text), { address: '127.0.0.1', port: 1900 }, '127.0.0.1'), { from: 'target', device: null }, JSON.stringify(text.slice(0, 20)));
  }
});

// ── T5: a send error ─────────────────────────────────────────────────────────────────────────────────────────────────
// The test patches dgram's send for M-SEARCH datagrams only, so the responder's own sends are untouched.
function patchSend(mode) {
  const original = dgram.Socket.prototype.send;
  dgram.Socket.prototype.send = function patched(msg, ...rest) {
    const text = Buffer.isBuffer(msg) ? msg.toString('utf8') : String(msg);
    if (!text.startsWith('M-SEARCH')) return original.call(this, msg, ...rest);
    const cb = rest.find((x) => typeof x === 'function');
    if (mode === 'callback-error') { process.nextTick(() => cb?.(Object.assign(new Error('unreachable'), { code: 'EHOSTUNREACH' }))); return; }
    if (mode === 'sync-throw') throw Object.assign(new RangeError('bad port'), { code: 'ERR_SOCKET_BAD_PORT' });
    if (mode === 'socket-error') {   // the send goes out; then the socket reports a failure (an abort of the leg)
      const r = original.call(this, msg, ...rest);
      process.nextTick(() => this.emit('error', Object.assign(new Error('reset'), { code: 'ECONNRESET' })));
      return r;
    }
    return original.call(this, msg, ...rest);
  };
  return () => { dgram.Socket.prototype.send = original; };
}

test('(T5) a send error is recorded, never thrown: attempted, error set, sent 0, 028 completes as without the leg, sentence two', async () => {
  for (const [mode, code] of [['callback-error', 'EHOSTUNREACH'], ['sync-throw', 'ERR_SOCKET_BAD_PORT']]) {
    const rsp = await silent();
    const restore = patchSend(mode);
    let r;
    try { r = await run028('127.0.0.1', { port: rsp.port }); } finally { restore(); await rsp.close(); }
    assert.deepEqual(unicastOf(r), { attempted: true, reason: null, sent: 0, answered: 0, usnBases: 0, ignored: 0, error: code }, mode);
    assert.equal(rsp.got.length, 0, `${mode}: nothing reached the responder`);
    assert.equal(r.error, undefined, `${mode}: no \`error\` key — the leg does not change 028's status`);
    assert.equal(r.data[0].probe_info, SENTENCE_TWO, `${mode}: nothing was sent, so sentence two`);
  }
});

// ── T6: not an IPv4 unicast address ──────────────────────────────────────────────────────────────────────────────────
test('(T6) a target that is not an IPv4 unicast address: attempted false with the reason, no socket bound, sentence two', async () => {
  const original = dgram.Socket.prototype.bind;
  let binds = 0;
  for (const host of ['169.254.10.20', '0.0.0.0', '::1', 'fe80::1', '::ffff:192.168.1.1']) {
    const rsp = await silent();
    dgram.Socket.prototype.bind = function counted(...a) { binds += 1; return original.apply(this, a); };
    let r;
    try { r = await run028(host, { port: rsp.port }); } finally { dgram.Socket.prototype.bind = original; await rsp.close(); }
    assert.deepEqual(unicastOf(r), NOT_ATTEMPTED(NOT_IPV4), host);
    assert.equal(rsp.got.length, 0, host);
    assert.equal(r.data[0].probe_info, SENTENCE_TWO, host);
  }
  assert.equal(binds, 0, 'no socket was bound for any of them');
});

test('(T6b) under the key without the seam port the leg is not attempted (no packet to a port the test does not own)', async () => {
  const r = await run028('127.0.0.1');
  assert.deepEqual(unicastOf(r), NOT_ATTEMPTED(NO_TEST_PORT));
  assert.equal(r.data[0].probe_info, SENTENCE_TWO);
  assert.equal(JSON.parse(r.data[0].response_banner).reason, BANNER_REASON);
});

// ── T7: isolation ────────────────────────────────────────────────────────────────────────────────────────────────────
// A and B share ONE discovery (B joins it in flight). A's budget cuts A's listen to ~0.6 s after the discovery; B listens
// the full 1.5 s, so B's pass over the shared record runs ~0.8 s AFTER A's unicast answers were taken. An answer A wrote
// into the shared record, or into anything the module keeps, would be in B's rows: B scans the SAME address.
test('(T7) isolation: host A\'s unicast answers are in neither host B\'s rows nor the shared record', async () => {
  const rA = await answering();
  const rB = await silent();
  const lib = fakeLib([], 50);   // seven searches, ~350 ms in flight
  const restore = useFake(lib);
  let a, b;
  try {
    const pa = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200, upnpUnicastTestPort: rA.port, context: { effectiveTimeoutMs: 1000 } });
    await delay(20);
    const pb = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200, upnpUnicastTestPort: rB.port });
    [a, b] = await Promise.all([pa, pb]);
  } finally { restore(); await rA.close(); await rB.close(); }
  assert.equal(lib.calls, 7, 'one discovery');
  assert.equal(b.details.discovery.shared, true, 'B joined A\'s discovery');
  assert.equal(built(a).length, 1, 'A has its unicast device row');
  assert.equal(unicastOf(a).answered > 0, true);
  assert.equal(built(b).length, 0, 'B has no device row');
  assert.equal(b.up, false);
  assert.deepEqual(unicastOf(b), { attempted: true, reason: null, sent: 3, answered: 0, usnBases: 0, ignored: 0, error: null });
  assert.equal(b.data[0].probe_info, SENTENCE_ONE);
  assert.equal(b.details.multicastHeardTarget, false);
});

// ── T8: identity ─────────────────────────────────────────────────────────────────────────────────────────────────────
test('(T8) identity: the result rows are byte-equal whether multicast only, unicast only or both heard the device; the path is in details', async (t) => {
  const loc = await descServer(t);
  const dev = await libraryDevice(loc);
  const arms = {};
  for (const [arm, devices, rspf] of [['multicast', [dev], silent], ['unicast', [], () => answering(loc)], ['both', [dev], () => answering(loc)]]) {
    const rsp = await rspf();
    try { arms[arm] = await run028('127.0.0.1', { port: rsp.port, lib: fakeLib(devices) }); } finally { await rsp.close(); }
  }
  for (const r of Object.values(arms)) {
    assert.equal(built(r).length, 1);
    assert.match(built(r)[0].probe_info, /name="Bench IGD" manufacturer="Acme" model="G96"/, 'the description reached the row');
  }
  const m = JSON.stringify(normaliseData(arms.multicast.data));
  assert.equal(JSON.stringify(normaliseData(arms.unicast.data)), m, 'unicast only = multicast only');
  assert.equal(JSON.stringify(normaliseData(arms.both.data)), m, 'both = multicast only');
  const strip = (r) => { const c = structuredClone(r); delete c.data; delete c.details.unicast; delete c.details.multicastHeardTarget; delete c.details.discovery; return c; };
  assert.equal(JSON.stringify(strip(arms.unicast)), JSON.stringify(strip(arms.multicast)), 'and every other key but the path\'s');
  assert.equal(arms.multicast.details.multicastHeardTarget, true);
  assert.equal(arms.unicast.details.multicastHeardTarget, false);
  assert.equal(arms.both.details.multicastHeardTarget, true);
  assert.equal(unicastOf(arms.multicast).answered, 0);
  assert.equal(unicastOf(arms.unicast).answered, 3);
});

// ── T8c: identity when the LIBRARY's description is absent (EE VERDICT-v511 R3, G3) ──────────────────────────────────
// The library lists a device before it fetches the description, and the next search's start resets its table under an
// in-flight fetch (upnp_receive_guard case 1), so a multicast-heard device can reach 028 with no description. 028 fetched
// the same description itself: the row must be the row a unicast-only hearing of the same device builds.
test('(T8c) identity: a multicast-heard device WITHOUT the library\'s description reads the same rows as the unicast-only arm', async (t) => {
  const loc = await descServer(t);
  const bare = { address: '127.0.0.1', headers: upnpLib._parseSdpResponseHeader(answer(loc)) };
  const arms = {};
  for (const [arm, devices, rspf] of [['unicast', [], () => answering(loc)], ['multicast-bare', [bare], silent], ['both-bare', [bare], () => answering(loc)]]) {
    const rsp = await rspf();
    try { arms[arm] = await run028('127.0.0.1', { port: rsp.port, lib: fakeLib(devices) }); } finally { await rsp.close(); }
  }
  for (const [arm, r] of Object.entries(arms)) {
    assert.equal(built(r).length, 1, arm);
    assert.match(built(r)[0].probe_info, /name="Bench IGD" manufacturer="Acme" model="G96"/, `${arm}: 028's description reached the row`);
  }
  const u = JSON.stringify(normaliseData(arms.unicast.data));
  assert.equal(JSON.stringify(normaliseData(arms['multicast-bare'].data)), u, 'multicast without the library\'s description = unicast only');
  assert.equal(JSON.stringify(normaliseData(arms['both-bare'].data)), u, 'both, the multicast form kept = unicast only');
  assert.equal(arms['multicast-bare'].details.multicastHeardTarget, true);
});

// ── T10: the target answered, with no device answer (EE VERDICT-v511 R4, G4) ─────────────────────────────────────────
// `answered` counts every datagram from the target; a row needs HTTP 200 OK carrying a USN. Without this branch the row
// read "No UPnP/SSDP answer from the target address" beside details.unicast.answered 3, and it would do so on every scan if
// a library release dropped _parseSdpResponseHeader (the classifier fails closed).
test('(T10) answers from the target that are not device answers: sentence three and its banner reason, never a no-device sentence; answered 3, usnBases 0', async () => {
  const noUsn = 'HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=600\r\nST: upnp:rootdevice\r\n\r\n';
  const non200 = 'HTTP/1.1 404 Not Found\r\nST: upnp:rootdevice\r\nUSN: uuid:g96-t::upnp:rootdevice\r\n\r\n';
  const arms = [
    ['a 200 OK without a USN', () => noUsn, false],
    ['a non-200 start line', () => non200, false],
    ['the library\'s _parseSdpResponseHeader absent', () => answer(), true],
  ];
  for (const [arm, reply, dropParser] of arms) {
    const rsp = await responder((text) => (text.startsWith('M-SEARCH') ? reply() : null));
    const had = Object.getOwnPropertyDescriptor(upnpLib, '_parseSdpResponseHeader');
    if (dropParser) Object.defineProperty(upnpLib, '_parseSdpResponseHeader', { value: undefined, configurable: true, writable: true });
    let r;
    try { r = await run028('127.0.0.1', { port: rsp.port }); }
    finally {
      if (dropParser) { if (had) Object.defineProperty(upnpLib, '_parseSdpResponseHeader', had); else delete upnpLib._parseSdpResponseHeader; }
      await rsp.close();
    }
    if (dropParser) assert.equal(typeof upnpLib._parseSdpResponseHeader, 'function', 'the parser is restored');
    const u = unicastOf(r);
    assert.equal(u.answered, 3, arm);
    assert.equal(u.usnBases, 0, arm);
    assert.equal(built(r).length, 0, `${arm}: no device row`);
    assert.equal(r.data.length, 1, arm);
    assert.equal(r.data[0].probe_info, SENTENCE_THREE, arm);
    assert.ok(!has(r, SENTENCE_ONE) && !has(r, SENTENCE_TWO), `${arm}: neither no-device sentence`);
    assert.equal(JSON.parse(r.data[0].response_banner).reason, BANNER_REASON_THREE, arm);
    // H7 (EE board, unrated): `up` when the target answered with no device answer. This pins what 028 does today, so a
    // change is seen; it is not a ruling that false is right.
    assert.equal(r.up, false, arm);
    assert.equal(r.error, undefined, `${arm}: the status is unchanged`);
  }
});

// ── T11: what multicastHeardTarget says when a search failed (EE VERDICT-v512 S4) ──────────────────────────────────────
// true: a completed multicast search heard the target · false: every search completed and none heard it · null: a search
// failed and no completed one heard it, so whether multicast would have heard the target was NOT MEASURED. A run that is
// incomplete only because a device row was not built read every search, and keeps true or false.
const FAILS = 'upnp:rootdevice';
function searchLib(perSt) {
  const lib = { calls: 0 };
  lib.discover = async ({ st }) => { lib.calls += 1; await delay(1); return perSt(st); };
  return lib;
}
const failing = (devicesOnAll) => searchLib((st) => { if (st === FAILS) throw new RangeError('g96-t11'); return st === 'ssdp:all' ? devicesOnAll : []; });
const targetDevice = (address) => ({ address, headers: upnpLib._parseSdpResponseHeader(answer()) });
function brokenHeaders(address) {
  const headers = upnpLib._parseSdpResponseHeader(answer());
  Object.defineProperty(headers, 'SERVER', { enumerable: true, get() { throw new TypeError('g96-t11-row'); } });
  return { address, headers };
}

test('(T11) multicastHeardTarget is true, false or null: null only when a multicast search failed and no completed one heard the target', async () => {
  // Arm 1: every search completed and none heard the target.
  const a1 = await run028('127.0.0.1', { lib: searchLib(() => []) });
  assert.equal(a1.details.incomplete, undefined, 'arm 1 is complete');
  assert.equal(a1.details.multicastHeardTarget, false, 'arm 1: complete and silent is false');

  // Arm 2: one search failed, the others completed and silent.
  const a2 = await run028('127.0.0.1', { lib: failing([]) });
  assert.deepEqual(a2.details.incomplete.searchTargetsFailed, [FAILS], 'arm 2: the failed search is named');
  assert.equal(a2.details.multicastHeardTarget, null, 'arm 2: not measured is null, never false');

  // Arm 3: one search failed, another heard the target.
  const a3 = await run028('127.0.0.1', { lib: failing([targetDevice('127.0.0.1')]) });
  assert.deepEqual(a3.details.incomplete.searchTargetsFailed, [FAILS]);
  assert.equal(a3.details.multicastHeardTarget, true, 'arm 3: heard is true whatever else failed');

  // Arm 4: every search completed; one device row was not built. Heard (4a) and not heard (4b): never null.
  const a4a = await run028('127.0.0.1', { lib: searchLib((st) => (st === 'ssdp:all' ? [brokenHeaders('127.0.0.1')] : [])) });
  assert.deepEqual([a4a.details.incomplete.searchTargetsFailed, a4a.details.incomplete.deviceRowsNotBuilt], [[], 1], 'arm 4a: incomplete by a row');
  assert.equal(a4a.details.multicastHeardTarget, true, 'arm 4a: the searches were all read, and one heard the target');
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';   // the other address's row is attempted only with this set
  let a4b;
  try { a4b = await run028('127.0.0.1', { lib: searchLib((st) => (st === 'ssdp:all' ? [brokenHeaders('127.0.0.9')] : [])) }); }
  finally { delete process.env.UPNP_INCLUDE_NON_MATCHED; }
  assert.deepEqual([a4b.details.incomplete.searchTargetsFailed, a4b.details.incomplete.deviceRowsNotBuilt], [[], 1], 'arm 4b: incomplete by a row');
  assert.equal(a4b.details.multicastHeardTarget, false, 'arm 4b: the searches were all read, and none heard the target');
});

// ── T9: lifecycle ────────────────────────────────────────────────────────────────────────────────────────────────────
// A UDP handle leaves process.getActiveResourcesInfo() one loop turn after its close callback (measured on v24.22.3), so
// the count is read after a 20 ms timer. The responder is open across both reads.
test('(T9) lifecycle: no UDP handle is left open after an answered, a silent, a send-error, an aborted or a deadline-cut leg', async () => {
  const arms = [
    ['answered', answering, null, undefined, (u) => u.answered === 3],
    ['silent', silent, null, undefined, (u) => u.answered === 0 && u.sent === 3],
    ['send error', silent, 'callback-error', undefined, (u) => u.error === 'EHOSTUNREACH'],
    ['abort (the socket reports an error)', silent, 'socket-error', undefined, (u) => u.error === 'ECONNRESET'],
    ['deadline', silent, null, 700, (u) => u.sent === 3 && u.error === null],
  ];
  for (const [arm, rspf, mode, budgetMs, check] of arms) {
    const rsp = await rspf();
    try {
      await delay(20);   // an earlier leg's closed handle leaves the list one turn after its close callback
      const before = udpHandles();
      const restore = mode ? patchSend(mode) : () => {};
      const t0 = performance.now();
      let r;
      try { r = await run028('127.0.0.1', { port: rsp.port, budgetMs }); } finally { restore(); }
      const took = performance.now() - t0;
      await delay(20);
      assert.equal(udpHandles(), before, `${arm}: the leg's socket is closed`);
      assert.ok(check(unicastOf(r)), `${arm}: ${JSON.stringify(r.details.unicast)}`);
      if (budgetMs) assert.ok(took < 1200, `${arm}: the listen was cut to the budget (${Math.round(took)} ms)`);
      if (arm === 'abort (the socket reports an error)') assert.ok(took < 1200, `${arm}: the leg ended at the error (${Math.round(took)} ms)`);
    } finally { await rsp.close(); }
  }
});

test('(T9b) a budget already spent when the leg would start: not attempted, the reason, no socket', async () => {
  const rsp = await silent();
  let r;
  try { r = await run028('127.0.0.1', { port: rsp.port, budgetMs: 5, lib: fakeLib([], 5) }); } finally { await rsp.close(); }
  assert.deepEqual(unicastOf(r), NOT_ATTEMPTED(NO_BUDGET));
  assert.equal(rsp.got.length, 0);
});

// ── B3 (VERDICT-v508 H3, the v405 board): the slot is assigned LAST ──────────────────────────────────────────────────
test('(B3a) a throw while a discovery is being started leaves no half-built record in the slot: the next run starts its own', async () => {
  let throwOnce = true;
  const lib = fakeLib();
  Object.defineProperty(lib, Symbol.for('nsauditor.upnp.droppedResponses'), {
    get() { if (throwOnce) { throwOnce = false; throw new Error('counter read failed'); } return {}; },
  });
  const restore = useFake(lib);
  try {
    await assert.rejects(upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }), /counter read failed/);
    const r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    assert.equal(lib.calls, 7, 'the second run started its own discovery');
    assert.equal(r.error, undefined);
    assert.equal(r.data[0].probe_info, SENTENCE_TWO);
  } finally { restore(); }
});

test('(B3b) a discovery whose every search throws synchronously settles OUT of the slot: the next run starts a new one', async () => {
  const lib = { calls: 0, discover(/* not async */) { lib.calls += 1; throw new RangeError('sync'); } };
  const restore = useFake(lib);
  try {
    const r1 = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    assert.ok(r1.error, 'the first run is incomplete');
    const r2 = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    assert.equal(lib.calls, 14, 'the second run did not join the settled discovery');
    assert.ok(r2.error);
  } finally { restore(); }
});
