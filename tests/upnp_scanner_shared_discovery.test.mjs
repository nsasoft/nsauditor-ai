// G91 (EE RULINGS-v502 D1-D9 as amended by RULINGS-v504): overlapping 028 runs in one process share ONE discovery.
// Measured first: with --parallel, every overlapping host but one read 'error' — the library's singleton refuses a second
// discovery while one is in flight (EE Z/v402/k1, Z/v403/g91; the real CLI on CE 2c18f27, EE Z/v404/cond2-neg: 192.168.1.1
// 'error' in 2 ms beside 192.168.0.1 'ran'). A queue was REFUSED as the close (it turns host 5 to 'timeout').
//
// D1 the discovery is shared, never the rows · D2 in flight only · D3 a sharer of a failed discovery is never no-device ·
// D4 rows byte-equal to solo, the sharing facts in details.discovery only · D5 one key (wait, mx, SEARCH_TARGETS) ·
// D6 the discovery belongs to the module · D7 no aliasing · D8 one host's device does not fail another.
//
// Every oracle is DECLARED, never computed from the plugin. The fourth quadrant comes first (S0).
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import dgram from 'node:dgram';
import upnpLib from 'node-upnp-utils';
import * as upnp from '../plugins/upnp_scanner.mjs';
import { installDestinationDouble } from './helpers/destination_double.mjs';

const ENV = ['UPNP_TEST_FAKE', 'UPNP_INCLUDE_NON_MATCHED', 'NSA_UPNP_TIMEOUT_MS', 'DEBUG_MODE', 'UPNP_DEBUG'];
const saved = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));
for (const k of ENV) delete process.env[k];
const savedFactory = globalThis.__upnpFakeFactory;
after(() => {
  for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  globalThis.__upnpFakeFactory = savedFactory;
});

const TARGETS = ['ssdp:all', 'upnp:rootdevice', 'urn:schemas-upnp-org:device:MediaRenderer:1', 'urn:schemas-upnp-org:device:MediaServer:1',
  'urn:schemas-upnp-org:service:ContentDirectory:1', 'urn:schemas-upnp-org:service:ConnectionManager:1', 'urn:schemas-wifialliance-org:device:WFADevice:1'];
const NOT_MEASURED_INFO = 'UPnP/SSDP discovery did not complete: not measured, never a reading of no devices';
const NO_DEVICE_INFO_PRE_G96 = 'No UPnP/SSDP devices relevant to target IP discovered within timeout window';
const NO_DEVICE_INFO = 'No UPnP/SSDP answer from the target address within the window (multicast search of the segment; no unicast search was sent); a device that is present can go unheard';
const errorText = ({ targets = [], rows = 0, loop = false, classes, codes = ['EOTHER'] }) =>
  `UPnP/SSDP discovery did not complete (search targets failed: ${targets.length ? targets.join(', ') : 'none'}; ` +
  `device rows not built: ${rows}; device loop failed: ${loop ? 'yes' : 'no'}; ${classes.join(', ')}; ${codes.join(', ')})`;

// S0's two captures, taken on CE 2c18f27 BEFORE any G91 edit and sealed: EE Z/v404/s0 (s0-capture.mjs, s0.out; SHA256SUMS
// bfa85469…80b0). Fake library, run() at 127.0.0.1, timeoutMs 200. The no-device one equals G89's NO_DEVICE_RESULT_CC2C3E3.
const NO_DEVICE_RESULT_2C18F27 = "{\"up\":false,\"program\":\"UPnP/SSDP\",\"version\":\"1.1-Enhanced\",\"os\":null,\"osVersion\":null,\"type\":\"upnp\",\"deviceCount\":0,\"searchTargets\":[\"ssdp:all\",\"upnp:rootdevice\",\"urn:schemas-upnp-org:device:MediaRenderer:1\",\"urn:schemas-upnp-org:device:MediaServer:1\",\"urn:schemas-upnp-org:service:ContentDirectory:1\",\"urn:schemas-upnp-org:service:ConnectionManager:1\",\"urn:schemas-wifialliance-org:device:WFADevice:1\"],\"waitPerTargetSec\":1,\"upnpLibraryErrors\":0,\"upnpLibraryErrorsByName\":{},\"upnpRefusedAnnouncements\":0,\"data\":[{\"probe_protocol\":\"upnp\",\"probe_port\":1900,\"probe_info\":\"No UPnP/SSDP devices relevant to target IP discovered within timeout window\",\"response_banner\":\"{\\\"searchTargets\\\":[\\\"ssdp:all\\\",\\\"upnp:rootdevice\\\",\\\"urn:schemas-upnp-org:device:MediaRenderer:1\\\",\\\"urn:schemas-upnp-org:device:MediaServer:1\\\",\\\"urn:schemas-upnp-org:service:ContentDirectory:1\\\",\\\"urn:schemas-upnp-org:service:ConnectionManager:1\\\",\\\"urn:schemas-wifialliance-org:device:WFADevice:1\\\"],\\\"timeout\\\":200,\\\"waitPerTargetSec\\\":1,\\\"reason\\\":\\\"No responses received\\\"}\"}],\"details\":{\"notRead\":[]}}";

// G96 (EE VERDICT-v509 P6): the no-device row MOVED, deliberately. Its sentence speaks of the TARGET ADDRESS and says which
// searches were sent (sentence two here: the test library without the unicast seam sends none), and the banner's reason is
// the constant 'No answer from the target address'. Two substitutions, each found exactly once in the capture; nothing
// else in it moves. details.unicast and details.multicastHeardTarget are asserted and dropped by dropSoloDiscovery.
const NO_DEVICE_REASON = 'No answer from the target address';
const g96Moved = (capture) => {
  for (const old of [NO_DEVICE_INFO_PRE_G96, 'No responses received']) assert.equal(capture.split(old).length, 2, `once: ${old}`);
  return capture.replace(NO_DEVICE_INFO_PRE_G96, NO_DEVICE_INFO).replace('No responses received', NO_DEVICE_REASON);
};
const NO_DEVICE_RESULT_G96 = g96Moved(NO_DEVICE_RESULT_2C18F27);
const BENIGN_RESULT_2C18F27 = "{\"up\":true,\"program\":\"UPnP/SSDP\",\"version\":\"1.1-Enhanced\",\"os\":\"Linux\",\"osVersion\":\"5.10\",\"type\":\"upnp\",\"deviceCount\":1,\"searchTargets\":[\"ssdp:all\",\"upnp:rootdevice\",\"urn:schemas-upnp-org:device:MediaRenderer:1\",\"urn:schemas-upnp-org:device:MediaServer:1\",\"urn:schemas-upnp-org:service:ContentDirectory:1\",\"urn:schemas-upnp-org:service:ConnectionManager:1\",\"urn:schemas-wifialliance-org:device:WFADevice:1\"],\"waitPerTargetSec\":1,\"upnpLibraryErrors\":0,\"upnpLibraryErrorsByName\":{},\"upnpRefusedAnnouncements\":0,\"data\":[{\"probe_protocol\":\"upnp\",\"probe_port\":1900,\"probe_info\":\"Host 127.0.0.1 confirmed via UPnP/SSDP - 1 device(s) found: upnp:rootdevice\",\"response_banner\":\"{\\\"summary\\\":true,\\\"matchedDevices\\\":1,\\\"deviceTypes\\\":[\\\"upnp:rootdevice\\\"],\\\"discoveredAt\\\":\\\"2026-12-01T04:56:40.378Z\\\"}\"},{\"probe_protocol\":\"upnp\",\"probe_port\":1900,\"probe_info\":\"Matched host — type=upnp:rootdevice name=\\\"Bench\\\" manufacturer=\\\"Acme\\\" os=\\\"Linux 5.10\\\" maxAge=600s address=127.0.0.1\",\"response_banner\":\"{\\\"address\\\":\\\"127.0.0.1\\\",\\\"headers\\\":{\\\"USN\\\":\\\"uuid:g91-s0::upnp:rootdevice\\\",\\\"SERVER\\\":\\\"Linux/5.10 UPnP/1.0 G91/1.0\\\",\\\"ST\\\":\\\"upnp:rootdevice\\\",\\\"LOCATION\\\":\\\"\\\",\\\"CACHE-CONTROL\\\":\\\"max-age=600\\\"},\\\"ssdpAnalysis\\\":{\\\"timestamp\\\":\\\"2026-12-01T04:56:40.378Z\\\",\\\"sourceIP\\\":\\\"127.0.0.1\\\",\\\"sourcePort\\\":1900,\\\"searchTarget\\\":\\\"upnp:rootdevice\\\",\\\"uniqueServiceName\\\":\\\"uuid:g91-s0::upnp:rootdevice\\\",\\\"server\\\":\\\"Linux/5.10 UPnP/1.0 G91/1.0\\\",\\\"location\\\":\\\"\\\",\\\"cacheControl\\\":\\\"max-age=600\\\",\\\"maxAge\\\":600},\\\"deviceInfo\\\":{\\\"friendlyName\\\":\\\"Bench\\\",\\\"manufacturer\\\":\\\"Acme\\\",\\\"manufacturerURL\\\":null,\\\"modelName\\\":null,\\\"modelNumber\\\":null,\\\"modelDescription\\\":null,\\\"serialNumber\\\":null,\\\"UDN\\\":null,\\\"deviceType\\\":null,\\\"services\\\":[]},\\\"descriptionXML\\\":null,\\\"xmlTruncated\\\":null}\",\"os\":\"Linux\",\"osVersion\":\"5.10\",\"ssdpHeaders\":{\"timestamp\":\"2026-12-01T04:56:40.378Z\",\"sourceIP\":\"127.0.0.1\",\"sourcePort\":1900,\"searchTarget\":\"upnp:rootdevice\",\"uniqueServiceName\":\"uuid:g91-s0::upnp:rootdevice\",\"server\":\"Linux/5.10 UPnP/1.0 G91/1.0\",\"location\":\"\",\"cacheControl\":\"max-age=600\",\"maxAge\":600},\"deviceDetails\":{\"friendlyName\":\"Bench\",\"manufacturer\":\"Acme\",\"manufacturerURL\":null,\"modelName\":null,\"modelNumber\":null,\"modelDescription\":null,\"serialNumber\":null,\"UDN\":null,\"deviceType\":null,\"services\":[]}}],\"details\":{\"notRead\":[]}}";

// THE THREE ROW-BUILD-TIME PATHS (RULINGS-v504 6), declared once and replaced by PATH, never by pattern: a built device
// row's ssdpHeaders.timestamp and its banner's ssdpAnalysis.timestamp, and the summary row's banner discoveredAt. Each is
// asserted present and ISO-shaped before it is replaced. Nothing else is normalised: an ISO string anywhere else stays.
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const BUILT = /^(Matched host|Discovered) — type=/;
const SUMMARY = /^Host .+ confirmed via UPnP\/SSDP - /;
function normaliseRows(data) {
  return data.map((row) => {
    const r = structuredClone(row);
    if (BUILT.test(r.probe_info)) {
      assert.match(String(r.ssdpHeaders?.timestamp), ISO, 'path 1: ssdpHeaders.timestamp is present and ISO');
      r.ssdpHeaders.timestamp = '<T>';
      const b = JSON.parse(r.response_banner);
      assert.match(String(b.ssdpAnalysis?.timestamp), ISO, 'path 2: the banner\'s ssdpAnalysis.timestamp is present and ISO');
      b.ssdpAnalysis.timestamp = '<T>';
      r.response_banner = JSON.stringify(b);
    } else if (SUMMARY.test(r.probe_info)) {
      const b = JSON.parse(r.response_banner);
      assert.equal(b.summary, true);
      assert.match(String(b.discoveredAt), ISO, 'path 3: the summary banner\'s discoveredAt is present and ISO');
      b.discoveredAt = '<T>';
      r.response_banner = JSON.stringify(b);
    }
    return r;
  });
}
const normalise = (result) => ({ ...result, data: normaliseRows(result.data) });

/** Asserts details.discovery (D4: three fields, nothing else) and returns the result without that one key. */
function takeDiscovery(r, { shared, joined, t0, t1, heard }) {
  const d = r?.details?.discovery;
  assert.ok(d, 'details.discovery is present');
  assert.deepEqual(Object.keys(d).sort(), ['joinedAfterMs', 'shared', 'startedAt'], 'three fields only');
  assert.equal(d.shared, shared, `shared ${shared}`);
  assert.match(d.startedAt, ISO, 'startedAt is ISO');
  if (t0 !== undefined) assert.ok(Date.parse(d.startedAt) >= t0 && Date.parse(d.startedAt) <= t1, 'startedAt inside the call');
  if (joined) assert.ok(Number.isInteger(d.joinedAfterMs) && d.joinedAfterMs > 0, `a joiner's joinedAfterMs > 0 (${d.joinedAfterMs})`);
  else assert.equal(d.joinedAfterMs, 0, 'the starter\'s joinedAfterMs is 0');
  // G96 (VERDICT-v509 P5): every caller runs under the test library without the unicast seam, so the unicast search is not
  // attempted; multicastHeardTarget is the caller's declared `heard` when given, else asserted boolean. Both are dropped.
  assert.deepEqual(r.details.unicast, { attempted: false, reason: 'test library without a unicast port', sent: 0, answered: 0, usnBases: 0, ignored: 0, error: null });
  if (heard !== undefined) assert.equal(r.details.multicastHeardTarget, heard, `multicastHeardTarget ${heard}`);
  else assert.equal(typeof r.details.multicastHeardTarget, 'boolean');
  const c = structuredClone(r);
  delete c.details.discovery;
  delete c.details.unicast;
  delete c.details.multicastHeardTarget;
  return c;
}

const H = (usn, over = {}) => ({ '$': 'HTTP/1.1 200 OK', 'CACHE-CONTROL': 'max-age=600', LOCATION: '',
  SERVER: 'Linux/5.10 UPnP/1.0 G91/1.0', ST: 'upnp:rootdevice', USN: `uuid:${usn}::upnp:rootdevice`, ...over });
const device = (address, usn, name, over = {}) => ({ address, headers: H(usn, over), ...(name ? { description: { device: { friendlyName: name } } } : {}) });
const has = (r, info) => r.data.some((x) => x.probe_info === info);
const built = (r) => r.data.filter((x) => BUILT.test(x.probe_info));
const delay = (ms) => new Promise((ok) => setTimeout(ok, ms));

// THE FAKE SINGLETON, declared from the real library (RULINGS-v504 7(i)): node-upnp-utils' discover() (CE
// node_modules/node-upnp-utils/lib/upnp-utils.js :107-110) rejects with exactly 'The discovery process is running.' while
// a discovery is in flight on the instance — K1 measured that text on the real singleton (EE Z/v402/k1/before-cc2c3e3.out)
// — and the flag is set synchronously at the call (:165, before its first await). `answer(params, n)` gives the devices of
// the n-th call (or throws). `hold` keeps the FIRST call in flight until `release()`; every other call takes 1 ms.
function fakeSingleton(answer, { hold = false } = {}) {
  let release = null;
  const held = hold ? new Promise((ok) => { release = ok; }) : null;
  const lib = { calls: [], release: () => release?.() };
  let discovering = false;
  lib.discover = async (params) => {
    if (discovering) throw new Error('The discovery process is running.');
    discovering = true;
    lib.calls.push({ ...params });
    const n = lib.calls.length;
    try {
      if (held && n === 1) await held; else await delay(1);
      return answer(params, n);
    } finally { discovering = false; }
  };
  return lib;
}
function useFake(lib) {
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => lib;
  return () => { delete process.env.UPNP_TEST_FAKE; };
}
const answersFirst = (devices) => ({ st }) => (st === TARGETS[0] ? devices : []);

/** One host through the REAL plugin manager (L5's shape); `plugin` defaults to 028 as shipped. */
async function viaManager(host, plugin = upnp.default) {
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  const mgr = new PluginManager('/nonexistent');
  mgr.plugins = [{ ...plugin, requirements: {}, runStrategy: 'single' }];
  const out = await mgr._runOrchestrated(host, mgr.plugins);
  assert.equal(out.manifest.length, 1, 'one manifest entry');
  return { manifest: out.manifest[0], result: out.results.find((x) => String(x.id) === '028')?.result ?? null };
}
const quiet = async (fn) => { const o = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = o; } };

// ── S0, the fourth quadrant: a solo run is the 2c18f27 result plus details.discovery, nothing else ─────────────────────
test('(S0) a solo run equals the 2c18f27 capture except details.discovery {shared:false, startedAt, joinedAfterMs:0}: no device byte for byte; a benign device under the three declared paths', async () => {
  for (const [arm, devices, capture, norm] of [['none', [], NO_DEVICE_RESULT_G96, false], ['benign', [{ address: '127.0.0.1', headers: H('g91-s0'), description: { device: { friendlyName: 'Bench', manufacturer: 'Acme' } } }], BENIGN_RESULT_2C18F27, true]]) {
    const restore = useFake({ discover: async ({ st }) => (st === TARGETS[0] ? devices : []) });
    const t0 = Date.now();
    let r;
    try { r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); } finally { restore(); }
    const t1 = Date.now();
    const rest = takeDiscovery(r, { shared: false, joined: false, t0, t1, heard: arm === 'benign' });
    if (norm) assert.equal(JSON.stringify(normalise(rest)), JSON.stringify(normalise(JSON.parse(capture))), `${arm}: equal under the three paths`);
    else assert.equal(JSON.stringify(rest), capture, `${arm}: byte for byte`);
  }
});

test('(S0) a run that returns before any discovery (a non-local target) carries no discovery key', async () => {
  const r = await upnp.default.run('8.8.8.8', 1900, { timeoutMs: 200 });
  assert.equal(r.skipped, true);
  assert.equal(r.details.discovery, undefined);
});

// ── S1: the REAL library's singleton, the production branch ─────────────────────────────────────────────────────────
test('(S1) five hosts started together on the REAL singleton (production branch, loopback stubs): all five \'ran\', discover() called 7 times not 35, each host\'s rows equal its solo rows', async () => {
  // Replaced on the singleton, as in K1 and Z/v403/g91: the socket bind (a loopback udp4 socket), multicast membership,
  // and the M-SEARCH send (one SSDP 200-OK from a loopback sender). Real: discover/startDiscovery/wait/stopDiscovery/
  // getActiveDeviceList, the in-flight flag, the library's own description fetch. A stub that cannot bind FAILS the leg.
  const server = http.createServer((q, res) => { q.resume(); res.writeHead(200, { 'content-type': 'text/xml' });
    res.end('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>G91</friendlyName></device></root>'); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const port = server.address().port;
  const sender = dgram.createSocket('udp4');
  await new Promise((ok, no) => { sender.once('error', no); sender.bind(0, '127.0.0.1', ok); });
  const ANSWER = ['HTTP/1.1 200 OK', 'CACHE-CONTROL: max-age=600', 'EXT:', `LOCATION: http://127.0.0.1:${port}/g91.xml`,
    'SERVER: Linux/5.10 UPnP/1.0 G91/1.0', 'ST: upnp:rootdevice', 'USN: uuid:g91-s1::upnp:rootdevice', '', ''].join('\r\n');
  const own = ['_addMembership', '_dropMembership', '_startListening', '_startMsearch', 'discover'];
  const before = Object.fromEntries(own.map((k) => [k, Object.prototype.hasOwnProperty.call(upnpLib, k) ? upnpLib[k] : undefined]));
  let discoverCalls = 0;
  const realDiscover = upnpLib.discover;
  upnpLib._addMembership = function () {};
  upnpLib._dropMembership = function () {};
  upnpLib._startListening = function () {
    return new Promise((resolve, reject) => {
      this._udp = dgram.createSocket('udp4');
      this._udp.on('message', (buf, rinfo) => { this._receivePacket(buf, rinfo); });
      this._udp.once('error', reject);
      this._udp.bind(0, '127.0.0.1', () => resolve());
    });
  };
  upnpLib._startMsearch = function () {
    const p = this._udp.address().port;
    return new Promise((ok, no) => sender.send(Buffer.from(ANSWER), p, '127.0.0.1', (e) => (e ? no(e) : ok())));
  };
  upnpLib.discover = function (...a) { discoverCalls += 1; return realDiscover.apply(this, a); };
  delete process.env.UPNP_TEST_FAKE;
  process.env.NSA_UPNP_TIMEOUT_MS = '7000';   // wait 1 s per search
  const d = installDestinationDouble({ routes: { [`127.0.0.1:${port}`]: port } });
  try {
    const solo1 = await quiet(() => viaManager('127.0.0.1'));
    const solo2 = await quiet(() => viaManager('127.0.0.2'));
    assert.equal(solo1.manifest.status, 'ran');
    assert.equal(solo1.result.up, true, 'positive control: the loopback device is read');
    assert.equal(solo2.manifest.status, 'ran');
    discoverCalls = 0;
    const hosts = ['127.0.0.1', '127.0.0.2', '127.0.0.3', '127.0.0.4', '127.0.0.5'];
    const five = await quiet(() => Promise.all(hosts.map((h) => viaManager(h))));
    assert.deepEqual(five.map((x) => x.manifest.status), ['ran', 'ran', 'ran', 'ran', 'ran'], JSON.stringify(five.map((x) => x.manifest)));
    assert.equal(discoverCalls, 7, 'one discovery for five hosts');
    assert.deepEqual(normaliseRows(five[0].result.data), normaliseRows(solo1.result.data), 'host 1 rows equal its solo rows');
    for (const x of five.slice(1)) assert.deepEqual(normaliseRows(x.result.data), normaliseRows(solo2.result.data), 'hosts 2-5 rows equal their solo rows');
    assert.equal(five.filter((x) => x.result.details.discovery.joinedAfterMs === 0).length, 1, 'one starter');
    assert.ok(five.every((x) => x.result.details.discovery.shared === true), 'every sharer reads shared true');
  } finally {
    d.restore();
    delete process.env.NSA_UPNP_TIMEOUT_MS;
    for (const k of own) { if (before[k] === undefined) delete upnpLib[k]; else upnpLib[k] = before[k]; }
    sender.close();
    server.closeAllConnections?.();
    await new Promise((ok) => server.close(ok));
  }
});

// ── S2: two devices at two target addresses ──────────────────────────────────────────────────────────────────────────
test('(S2) two devices at two target addresses, one shared discovery: each host lists its own device and nothing of the other\'s (D1, D8)', async () => {
  const lib = fakeSingleton(answersFirst([device('127.0.0.1', 'g91-a', 'Alpha'), device('127.0.0.2', 'g91-b', 'Bravo')]), { hold: true });
  const restore = useFake(lib);
  try {
    const p1 = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    const p2 = upnp.default.run('127.0.0.2', 1900, { timeoutMs: 200 });
    setTimeout(lib.release, 20);
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(lib.calls.length, 7, 'one discovery');
    assert.deepEqual(built(r1).map((x) => x.probe_info), ['Matched host — type=upnp:rootdevice name="Alpha" os="Linux 5.10" maxAge=600s address=127.0.0.1']);
    assert.deepEqual(built(r2).map((x) => x.probe_info), ['Matched host — type=upnp:rootdevice name="Bravo" os="Linux 5.10" maxAge=600s address=127.0.0.2']);
    assert.ok(!JSON.stringify(r1).includes('Bravo') && !JSON.stringify(r1).includes('127.0.0.2'), 'nothing of host 2 in host 1\'s record');
    assert.ok(!JSON.stringify(r2).includes('Alpha') && !JSON.stringify(r2).includes('127.0.0.1'), 'nothing of host 1 in host 2\'s record');
    assert.equal(r1.up, true);
    assert.equal(r2.up, true);
  } finally { restore(); }
});

// ── S3: the cardinal leg ─────────────────────────────────────────────────────────────────────────────────────────────
test('(S3) a search throws during a shared discovery: EVERY sharer carries `error` naming it and the not-measured row; none writes the no-device row (D3)', async () => {
  const lib = fakeSingleton(({ st }) => { if (st === 'upnp:rootdevice') throw new Error('g91-marker-S3'); return []; }, { hold: true });
  const restore = useFake(lib);
  try {
    const ps = ['127.0.0.1', '127.0.0.2', '127.0.0.3'].map((h) => upnp.default.run(h, 1900, { timeoutMs: 200 }));
    setTimeout(lib.release, 20);
    const rs = await Promise.all(ps);
    assert.equal(lib.calls.length, 7, 'one discovery');
    for (const r of rs) {
      assert.equal(r.error, errorText({ targets: ['upnp:rootdevice'], classes: ['Error'] }));
      assert.deepEqual(r.details.incomplete.searchTargetsFailed, ['upnp:rootdevice']);
      assert.ok(has(r, NOT_MEASURED_INFO));
      assert.ok(!has(r, NO_DEVICE_INFO) && !JSON.stringify(r).includes(NO_DEVICE_REASON));
      assert.ok(!JSON.stringify(r).includes('g91-marker-S3'));
    }
    assert.equal(rs.filter((r) => r.details.discovery.joinedAfterMs > 0).length, 2, 'two of the three joined');
  } finally { restore(); }
});

// ── S4: D8 as written, through the REAL manager ──────────────────────────────────────────────────────────────────────
test('(S4) D8, both hosts in one discovery, without UPNP_INCLUDE_NON_MATCHED: a device at host A whose row cannot be built gives A \'error\' and the row-not-built line; host B reads \'ran\' with its own row and nothing of A\'s', async () => {
  const desc = { device: {} };
  Object.defineProperty(desc.device, 'friendlyName', { enumerable: true, get() { throw new Error('g91-marker-S4'); } });
  const lib = fakeSingleton(answersFirst([{ address: '127.0.0.1', headers: H('g91-s4a'), description: desc }, device('127.0.0.2', 'g91-s4b', 'Bravo')]), { hold: true });
  const restore = useFake(lib);
  try {
    const pa = viaManager('127.0.0.1');
    const pb = viaManager('127.0.0.2');
    setTimeout(lib.release, 50);
    const [a, b] = await Promise.all([pa, pb]);
    assert.equal(lib.calls.length, 7, 'one discovery');
    assert.equal(a.manifest.status, 'error');
    assert.ok(has(a.result, 'Matched host — device row not built (row, Error) address=127.0.0.1'));
    assert.equal(b.manifest.status, 'ran', JSON.stringify(b.manifest));
    assert.deepEqual(built(b.result).map((x) => x.probe_info), ['Matched host — type=upnp:rootdevice name="Bravo" os="Linux 5.10" maxAge=600s address=127.0.0.2']);
    assert.ok(!JSON.stringify(b.result).includes('127.0.0.1') && !JSON.stringify(b.result).includes('row not built'), 'nothing of A in B');
  } finally { restore(); }
});

// ── S5: a joiner mid-flight ──────────────────────────────────────────────────────────────────────────────────────────
test('(S5) a joiner mid-flight: shared true, startedAt before its own start, joinedAfterMs > 0, and its rows equal its solo rows (D4)', async () => {
  const devices = [device('127.0.0.2', 'g91-s5', 'Echo')];
  const lib = fakeSingleton(answersFirst(devices), { hold: true });
  const restore = useFake(lib);
  let starter, joiner, tJoin;
  try {
    const pa = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    await delay(30);
    tJoin = Date.now();
    const pb = upnp.default.run('127.0.0.2', 1900, { timeoutMs: 200 });
    setTimeout(lib.release, 20);
    [starter, joiner] = await Promise.all([pa, pb]);
  } finally { restore(); }
  assert.equal(lib.calls.length, 7, 'the joiner started no discovery');
  takeDiscovery(starter, { shared: true, joined: false });
  const rest = takeDiscovery(joiner, { shared: true, joined: true });
  assert.ok(Date.parse(joiner.details.discovery.startedAt) < tJoin, 'the window began before the joiner\'s 028 run did');
  assert.equal(joiner.details.discovery.startedAt, starter.details.discovery.startedAt, 'one discovery, one start');
  const soloLib = fakeSingleton(answersFirst(devices));
  const restore2 = useFake(soloLib);
  let solo;
  try { solo = await upnp.default.run('127.0.0.2', 1900, { timeoutMs: 200 }); } finally { restore2(); }
  const soloRest = takeDiscovery(solo, { shared: false, joined: false });
  assert.equal(JSON.stringify(normalise(rest)), JSON.stringify(normalise(soloRest)), 'the joiner\'s record equals its solo record but for details.discovery');
});

// ── S5b: the joiner's floor (RULINGS-v505 2) ─────────────────────────────────────────────────────────────────────────
test('(S5b) joiners arriving in the starter\'s own tick read joinedAfterMs >= 1 (a ceiling in whole ms on the monotonic clock, floored at 1), and exactly one sharer reads 0', async () => {
  const lib = fakeSingleton(answersFirst([]), { hold: true });
  const restore = useFake(lib);
  try {
    const ps = ['127.0.0.1', '127.0.0.2', '127.0.0.3'].map((h) => upnp.default.run(h, 1900, { timeoutMs: 200 }));   // one tick
    setTimeout(lib.release, 10);
    const v = (await Promise.all(ps)).map((r) => r.details.discovery.joinedAfterMs);
    assert.equal(lib.calls.length, 7, 'one discovery');
    assert.equal(v.filter((x) => x === 0).length, 1, `exactly one sharer reads 0: ${v}`);
    assert.ok(v.every((x) => x === 0 || (Number.isInteger(x) && x >= 1)), `every joiner reads a whole number >= 1: ${v}`);
  } finally { restore(); }
});

// ── S6: an arrival after settle ──────────────────────────────────────────────────────────────────────────────────────
test('(S6) an arrival after the discovery settled starts a new one: discover() reaches 14 and startedAt differs (D2)', async () => {
  const lib = fakeSingleton(answersFirst([device('127.0.0.1', 'g91-s6', 'Fox')]));
  const restore = useFake(lib);
  try {
    const a = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    await delay(5);
    const b = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    assert.equal(lib.calls.length, 14);
    takeDiscovery(a, { shared: false, joined: false });
    takeDiscovery(b, { shared: false, joined: false });
    assert.notEqual(a.details.discovery.startedAt, b.details.discovery.startedAt);
  } finally { restore(); }
});

// ── S6b: the library counters belong to the discovery (RULINGS-v504 2) ──────────────────────────────────────────────
test('(S6b) a library error during the SECOND discovery is counted by its host; the first discovery\'s host, finishing after it, reports 0', async () => {
  // Host A's pass is slow (its device's description is served after 300 ms) so it is still running when host B's
  // discovery starts. A library error is injected into the guard during B's first search.
  const slow = http.createServer((q, res) => { q.resume(); setTimeout(() => { res.writeHead(200, { 'content-type': 'text/xml' });
    res.end('<?xml version="1.0"?><root><device><friendlyName>Slow</friendlyName></device></root>'); }, 300); });
  await new Promise((ok) => slow.listen(0, '127.0.0.1', ok));
  const port = slow.address().port;
  const lib = fakeSingleton(({ st }, n) => {
    if (n === 8) lib._receivePacket(Buffer.from('HTTP/1.1 200 OK\r\n\r\n'), { address: '127.0.0.9', port: 1900 });
    if (st !== TARGETS[0]) return [];
    return n === 1 ? [device('127.0.0.1', 'g91-s6b-a', null, { LOCATION: `http://127.0.0.1:${port}/d.xml` })] : [device('127.0.0.2', 'g91-s6b-b', 'Golf')];
  });
  lib._receivePacket = async () => { throw new Error('g91-marker-S6b'); };
  upnp.guardReceivePacket(lib);
  const restore = useFake(lib);
  const d = installDestinationDouble({ routes: { [`127.0.0.1:${port}`]: port } });
  try {
    let aDone = 0;
    const pa = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }).then((r) => { aDone = Date.now(); return r; });
    while (lib.calls.length < 7) await delay(2);
    await delay(20);
    const b = await upnp.default.run('127.0.0.2', 1900, { timeoutMs: 200 });
    const bDone = Date.now();
    const a = await pa;
    assert.equal(lib.calls.length, 14, 'two discoveries');
    assert.ok(aDone > bDone, 'positive control: A finished after B\'s discovery');
    assert.equal(b.upnpLibraryErrors, 1, 'positive control: B counts the error in its own discovery');
    assert.deepEqual(b.upnpLibraryErrorsByName, { Error: 1 });
    assert.equal(a.upnpLibraryErrors, 0, 'a later discovery\'s events never enter an earlier host\'s record');
    assert.deepEqual(a.upnpLibraryErrorsByName, {});
  } finally {
    d.restore();
    restore();
    slow.closeAllConnections?.();
    await new Promise((ok) => slow.close(ok));
  }
});

// ── S7: the starter abandoned by the REAL manager's race ─────────────────────────────────────────────────────────────
test('(S7) the starter abandoned by the REAL manager at an injected 40 ms budget: its joiners still read \'ran\', and the next arrival reads \'ran\' with a fresh discovery (D6)', async () => {
  const lib = fakeSingleton(answersFirst([device('127.0.0.2', 'g91-s7', 'Hotel')]), { hold: true });
  const restore = useFake(lib);
  try {
    const ps = viaManager('127.0.0.1', { ...upnp.default, timeoutMs: 40 });
    await delay(10);
    const pj = [viaManager('127.0.0.2'), viaManager('127.0.0.3')];
    setTimeout(lib.release, 150);
    const s = await ps;
    assert.equal(s.manifest.status, 'timeout', 'positive control: the starter was abandoned');
    const js = await Promise.all(pj);
    assert.deepEqual(js.map((x) => x.manifest.status), ['ran', 'ran'], JSON.stringify(js.map((x) => x.manifest)));
    for (const j of js) assert.ok(j.result.details.discovery.shared === true && j.result.details.discovery.joinedAfterMs > 0, 'they joined the abandoned starter');
    assert.equal(lib.calls.length, 7);
    assert.ok(built(js[0].result)[0].probe_info.includes('name="Hotel"'));
    const next = await viaManager('127.0.0.2');
    assert.equal(next.manifest.status, 'ran');
    assert.equal(lib.calls.length, 14, 'the next arrival started cleanly');
    assert.equal(next.result.details.discovery.shared, false);
  } finally { restore(); }
});

// ── S8: D7, no aliasing ──────────────────────────────────────────────────────────────────────────────────────────────
test('(S8) the shared result is not mutated by any host\'s pass: it deep-equals a copy taken before the hosts read it — a duplicate USN whose description arrives on the SECOND occurrence, read by two hosts (D7)', async () => {
  const snapshots = [];
  const lib = fakeSingleton(({ st }) => {
    if (st !== TARGETS[0]) return [];
    const out = [{ address: '127.0.0.1', headers: H('g91-s8') },
      { address: '127.0.0.1', headers: H('g91-s8', { ST: 'urn:schemas-upnp-org:device:MediaServer:1' }),
        description: { device: { friendlyName: { _: 'Shared', $: { lang: 'en' } }, manufacturer: 'Acme' } } }];
    snapshots.push({ out, copy: structuredClone(out) });
    return out;
  }, { hold: true });
  const restore = useFake(lib);
  try {
    const ps = [upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }), upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 })];
    setTimeout(lib.release, 20);
    const rs = await Promise.all(ps);
    assert.equal(snapshots.length, 1, 'one discovery');
    for (const r of rs) assert.ok(built(r)[0].probe_info.includes('name="Shared"'), 'positive control: the second occurrence\'s description was read');
    assert.deepEqual(snapshots[0].out, snapshots[0].copy);
  } finally { restore(); }
});

// ── S9: D5, one key ──────────────────────────────────────────────────────────────────────────────────────────────────
test('(S9) a run with a different wait neither joins nor errors: through the REAL manager it waits, then starts its own discovery and reads \'ran\' (D5)', async () => {
  const lib = fakeSingleton(answersFirst([]), { hold: true });
  const restore = useFake(lib);
  try {
    const pa = viaManager('127.0.0.1');
    await delay(10);
    const wider = { ...upnp.default, run: (h, p, o) => upnp.default.run(h, p, { ...o, timeoutMs: 21000 }) };
    const pb = viaManager('127.0.0.2', wider);
    setTimeout(lib.release, 100);
    const [a, b] = await Promise.all([pa, pb]);
    assert.deepEqual([a.manifest.status, b.manifest.status], ['ran', 'ran']);
    assert.equal(lib.calls.length, 14, 'two discoveries');
    assert.deepEqual(lib.calls.map((c) => c.wait), [...Array(7).fill(2), ...Array(7).fill(3)], 'the second ran with its own wait, after the first');
    assert.equal(b.result.details.discovery.shared, false);
    assert.equal(b.result.error, undefined);
  } finally { restore(); }
});

test('(S9) no context (no manager): a different wait waits for the in-flight discovery and completes with no `error`', async () => {
  const lib = fakeSingleton(answersFirst([]), { hold: true });
  const restore = useFake(lib);
  try {
    const pa = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    const pb = upnp.default.run('127.0.0.2', 1900, { timeoutMs: 21000 });
    setTimeout(lib.release, 30);
    const [a, b] = await Promise.all([pa, pb]);
    assert.equal(a.error, undefined);
    assert.equal(b.error, undefined);
    assert.ok(has(b, NO_DEVICE_INFO));
    assert.deepEqual(lib.calls.map((c) => c.wait), [...Array(7).fill(1), ...Array(7).fill(3)]);
    assert.equal(b.details.discovery.shared, false);
  } finally { restore(); }
});

test('(S9) a waiting run whose manager budget ends while it waits is dropped and starts nothing (D6)', async () => {
  const lib = fakeSingleton(answersFirst([]), { hold: true });
  const restore = useFake(lib);
  try {
    const pa = viaManager('127.0.0.1');
    await delay(10);
    const wider = { ...upnp.default, timeoutMs: 40, run: (h, p, o) => upnp.default.run(h, p, { ...o, timeoutMs: 21000 }) };
    const b = await viaManager('127.0.0.2', wider);
    assert.equal(b.manifest.status, 'timeout', 'positive control: its budget ended while it waited');
    setTimeout(lib.release, 10);
    const a = await pa;
    assert.equal(a.manifest.status, 'ran');
    await delay(50);
    assert.deepEqual(lib.calls.map((c) => c.wait), Array(7).fill(2), 'the dropped run started no discovery');
  } finally { restore(); }
});

// ── S9c: the waiter's deadline is on the monotonic clock (VERDICT-v506 A4 / E3) ─────────────────────────────────────
// A wall-clock step forward while a run waits must not drop a run whose budget remains: a drop for having waited is an
// `error` (a rejected run) that D5 refuses. Date.now is stepped one hour forward after both runs started; the budget is
// 60 s and the wait about 30 ms, so only a deadline on the wall clock reads as passed.
test('(S9c) a wall-clock step forward while a run waits does not drop it: its budget is read on the monotonic clock, it starts its own discovery and completes with no `error` (A4)', async () => {
  const lib = fakeSingleton(answersFirst([]), { hold: true });
  const restore = useFake(lib);
  const realNow = Date.now;
  try {
    const pa = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    const pb = upnp.default.run('127.0.0.2', 1900, { timeoutMs: 21000, context: { effectiveTimeoutMs: 60000 } });
    await delay(5);
    const stepped = realNow() + 3600000;
    Date.now = () => stepped;
    assert.ok(Date.now() - realNow() > 60000, 'positive control: the wall clock now reads past the 60 s budget');
    setTimeout(lib.release, 30);
    const [a, b] = await Promise.all([pa, pb]);
    assert.equal(a.error, undefined);
    assert.equal(b.error, undefined, 'the waiter was not dropped');
    assert.ok(has(b, NO_DEVICE_INFO));
    assert.deepEqual(lib.calls.map((c) => c.wait), [...Array(7).fill(1), ...Array(7).fill(3)], 'the waiter ran its own discovery after the first');
    assert.equal(b.details.discovery.shared, false);
  } finally { Date.now = realNow; restore(); }
});
