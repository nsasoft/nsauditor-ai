// G89 (EE RULINGS-v496 (c) as replaced by RULINGS-v498): a throw inside 028's discovery is never written as "No responses
// received". S1: extractDeviceInfo emits string or null for every device field it keeps. S2: per-device containment — a
// throw while reading a device's headers or building its row makes that device a fixed-text row and the loop goes on.
// S3: the outer catch rethrows a TypeError (the waist's, S-4) and keeps every row and notRead entry otherwise. The inner
// per-search-target catch records the target by name. An incomplete run carries `error` (manifest 'error') and a
// not-measured row; the no-device row is written only when nothing threw.
//
// Measured first: EE Z/v402/measure (C8/C10/C18/C19: a device's description made the template in the row throw a TypeError
// and the outer catch wrote "No responses received"; C16: a library throw out of discover() hit the inner catch) and
// Z/v402/k1 (two concurrent runs on the singleton: the second's seven searches threw and it wrote "No responses received").
//
// Every oracle below is DECLARED, never computed from the plugin. The fourth quadrant comes first (L0).
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import zlib from 'node:zlib';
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
const GAP_TITLE = '[COVERAGE GAP] UPnP: the body of a device description reply was not read';

// Today's no-device result at timeoutMs 200, captured on CE cc2c3e3 before any G89 edit: L0 requires it byte for byte.
const NO_DEVICE_RESULT_CC2C3E3 = '{"up":false,"program":"UPnP/SSDP","version":"1.1-Enhanced","os":null,"osVersion":null,"type":"upnp","deviceCount":0,"searchTargets":["ssdp:all","upnp:rootdevice","urn:schemas-upnp-org:device:MediaRenderer:1","urn:schemas-upnp-org:device:MediaServer:1","urn:schemas-upnp-org:service:ContentDirectory:1","urn:schemas-upnp-org:service:ConnectionManager:1","urn:schemas-wifialliance-org:device:WFADevice:1"],"waitPerTargetSec":1,"upnpLibraryErrors":0,"upnpLibraryErrorsByName":{},"upnpRefusedAnnouncements":0,"data":[{"probe_protocol":"upnp","probe_port":1900,"probe_info":"No UPnP/SSDP devices relevant to target IP discovered within timeout window","response_banner":"{\\"searchTargets\\":[\\"ssdp:all\\",\\"upnp:rootdevice\\",\\"urn:schemas-upnp-org:device:MediaRenderer:1\\",\\"urn:schemas-upnp-org:device:MediaServer:1\\",\\"urn:schemas-upnp-org:service:ContentDirectory:1\\",\\"urn:schemas-upnp-org:service:ConnectionManager:1\\",\\"urn:schemas-wifialliance-org:device:WFADevice:1\\"],\\"timeout\\":200,\\"waitPerTargetSec\\":1,\\"reason\\":\\"No responses received\\"}"}],"details":{"notRead":[]}}';

// G96 (EE VERDICT-v509 P6): the no-device row MOVED, deliberately. Its sentence speaks of the TARGET ADDRESS and says which
// searches were sent (sentence two here: the test library without the unicast seam sends none), and the banner's reason is
// the constant 'No answer from the target address'. Two substitutions, each found exactly once in the capture; nothing
// else in it moves. details.unicast and details.multicastHeardTarget are asserted and dropped by dropSoloDiscovery.
const NO_DEVICE_REASON = 'No answer from the target address';
const g96Moved = (capture) => {
  for (const old of [NO_DEVICE_INFO_PRE_G96, 'No responses received']) assert.equal(capture.split(old).length, 2, `once: ${old}`);
  return capture.replace(NO_DEVICE_INFO_PRE_G96, NO_DEVICE_INFO).replace('No responses received', NO_DEVICE_REASON);
};
const NO_DEVICE_RESULT_G96 = g96Moved(NO_DEVICE_RESULT_CC2C3E3);

const H = (usn, over = {}) => ({ '$': 'HTTP/1.1 200 OK', 'CACHE-CONTROL': 'max-age=600', LOCATION: '',
  SERVER: 'Linux/5.10 UPnP/1.0 G89/1.0', ST: 'upnp:rootdevice', USN: `uuid:${usn}::upnp:rootdevice`, ...over });
const device = (usn, description, over = {}) => ({ address: '127.0.0.1', headers: H(usn, over), ...(description ? { description } : {}) });
/** A fake library whose discover() answers `devices` for the first search target and nothing after. */
const answersOnce = (devices) => async ({ st }) => (st === TARGETS[0] ? devices : []);

/** 028's run() at 127.0.0.1 over a fake library, under the destination double. Nothing outside `routes` is asked. */
async function run028(discover, { routes = {} } = {}) {
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({ discover });
  const d = installDestinationDouble({ routes });
  try { return await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); }
  finally { d.restore(); delete process.env.UPNP_TEST_FAKE; }
}
/** The same run through the REAL plugin manager (010's (A3) shape). Returns the manifest entry and the outputs entry. */
async function viaManager(discover, { routes = {} } = {}) {
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({ discover });
  const d = installDestinationDouble({ routes });
  try {
    const mgr = new PluginManager('/nonexistent');
    mgr.plugins = [{ ...upnp.default, requirements: {}, runStrategy: 'single' }];
    const out = await mgr._runOrchestrated('127.0.0.1', mgr.plugins);
    assert.equal(out.manifest.length, 1, 'one manifest entry');
    const entry = out.results.find((x) => x.id === '028');
    assert.ok(entry, 'one outputs entry for 028');
    return { manifest: out.manifest[0], output: entry };
  } finally { d.restore(); delete process.env.UPNP_TEST_FAKE; }
}
async function gzipListener(name) {
  const server = http.createServer((q, r) => {
    q.resume();
    r.writeHead(200, { 'content-type': 'text/xml', 'content-encoding': 'gzip' });
    r.end(zlib.gzipSync(`<?xml version="1.0"?><root><device><friendlyName>${name}</friendlyName></device></root>`));
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  const port = server.address().port;
  return { port, routes: { [`127.0.0.1:${port}`]: port }, close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }) };
}

const built = (r) => r.data.filter((x) => /^(Matched host|Discovered) — type=/.test(x.probe_info));
const notBuilt = (r) => r.data.filter((x) => / — device row not built \(/.test(x.probe_info));
const has = (r, info) => r.data.some((x) => x.probe_info === info);
const noMarker = (value, marker) => assert.ok(!JSON.stringify(value).includes(marker), `the thrown message (${marker}) is in no written field`);

/** A description whose friendlyName getter throws `err` (S1 cannot remove a getter's throw). Counts its calls. */
function throwingDescription(err) {
  const hits = { n: 0 };
  const desc = { device: {} };
  Object.defineProperty(desc.device, 'friendlyName', { enumerable: true, get() { hits.n += 1; throw err; } });
  return { desc, hits };
}
const SCALARS = ['friendlyName', 'manufacturer', 'manufacturerURL', 'modelName', 'modelNumber', 'modelDescription', 'serialNumber', 'UDN', 'deviceType'];
const SERVICE_FIELDS = ['serviceType', 'serviceId', 'controlURL', 'eventSubURL', 'SCPDURL'];
const stringOrNull = (v) => v === null || typeof v === 'string';

// ── L0, the fourth quadrant: nothing threw, so nothing changed ───────────────────────────────────────────────────────
test('(L0) no device and no throw: today\'s result byte for byte (captured on cc2c3e3), no `error`, and the REAL plugin manager records 028 as ran', async () => {
  const t0 = Date.now();
  const r = await run028(async () => []);
  const t1 = Date.now();
  // G91 (EE RULINGS-v504 1, RULINGS-v505 1), this file's one edit: a solo run's details.discovery, then the rest byte for byte.
  const { dropSoloDiscovery } = await import('./helpers/upnp_solo_discovery.mjs');
  dropSoloDiscovery(r, t0, t1);
  assert.equal(JSON.stringify(r), NO_DEVICE_RESULT_G96);
  assert.equal(r.error, undefined);
  const m = await viaManager(async () => []);
  assert.equal(m.manifest.status, 'ran', `manifest: ${JSON.stringify(m.manifest)}`);
  assert.equal(m.manifest.reason, null);
  assert.equal(m.output.result.error, undefined);
});

test('(L0) a benign device: its row text is unchanged; the one named change is that a field absent under a present description is null where it was undefined', async () => {
  const r = await run028(answersOnce([device('g89-c0', { device: { friendlyName: 'Bench', manufacturer: 'Acme' } })]));
  assert.equal(r.error, undefined);
  assert.equal(r.details.incomplete, undefined);
  const [row] = built(r);
  assert.equal(row.probe_info, 'Matched host — type=upnp:rootdevice name="Bench" manufacturer="Acme" os="Linux 5.10" maxAge=600s address=127.0.0.1');
  const expected = { friendlyName: 'Bench', manufacturer: 'Acme', manufacturerURL: null, modelName: null, modelNumber: null,
    modelDescription: null, serialNumber: null, UDN: null, deviceType: null, services: [] };
  assert.deepEqual(row.deviceDetails, expected);
  assert.deepEqual(JSON.parse(row.response_banner).deviceInfo, expected, 'the banner now carries the absent keys as null');
  assert.equal(r.deviceCount, 1);
  assert.equal(r.up, true);
});

// ── L1, S1: string or null, nothing else ─────────────────────────────────────────────────────────────────────────────
test('(L1, S1) the measured shapes C8, C10, C11 and C20 build rows: every one of the fourteen leaf fields is a string or null, C11 reads model="M", no `error`', async () => {
  const devices = [
    device('g89-c8', { device: { friendlyName: { toString: 'x' } } }),
    device('g89-c10', { device: { friendlyName: 'S10', modelNumber: { toString: '1' } } }),
    device('g89-c11', { device: { friendlyName: 'S11', modelName: { _: 'M', $: { a: 'b' } } } }),
    device('g89-c20', { device: { friendlyName: 'S20', serviceList: { service: [
      { serviceType: { toString: 'x' }, serviceId: 'id1' },
      { serviceType: { _: 'urn:t', $: { a: 'b' } }, serviceId: { valueOf: '1' } },
    ] } } }),
  ];
  const r = await run028(answersOnce(devices));
  assert.equal(r.error, undefined, `no error: ${r.error}`);
  assert.equal(r.details.incomplete, undefined);
  assert.equal(r.deviceCount, 4);
  const rows = built(r);
  assert.equal(rows.length, 4);
  for (const row of rows) {
    for (const info of [row.deviceDetails, JSON.parse(row.response_banner).deviceInfo]) {
      for (const k of SCALARS) assert.ok(stringOrNull(info[k]), `${k} is a string or null in ${row.probe_info}: ${JSON.stringify(info[k])}`);
      for (const svc of info.services) for (const k of SERVICE_FIELDS) assert.ok(stringOrNull(svc[k]), `service ${k}: ${JSON.stringify(svc[k])}`);
    }
    assert.ok(!row.probe_info.includes('[object Object]'), row.probe_info);
  }
  const c8 = rows.find((x) => JSON.parse(x.response_banner).headers.USN.startsWith('uuid:g89-c8'));
  assert.equal(c8.deviceDetails.friendlyName, null, 'C8: an element holding only child elements is no text');
  assert.ok(!c8.probe_info.includes('name='), c8.probe_info);
  const c11 = rows.find((x) => x.probe_info.includes('name="S11"'));
  assert.ok(c11.probe_info.includes('model="M"'), `C11 reads model="M" (it read model="[object Object]"): ${c11.probe_info}`);
  const c20 = rows.find((x) => x.probe_info.includes('name="S20"'));
  assert.deepEqual(c20.deviceDetails.services, [
    { serviceType: null, serviceId: 'id1', controlURL: null, eventSubURL: null, SCPDURL: null },
    { serviceType: 'urn:t', serviceId: null, controlURL: null, eventSubURL: null, SCPDURL: null },
  ]);
});

// ── L2, S2: one device's throw is that device's row ──────────────────────────────────────────────────────────────────
test('(L2, S2) a throw S1 cannot remove, in the FIRST device\'s description: the second device\'s row is built, the first is the fixed-text row with its address, `error` is set, deviceCount counts built rows', async () => {
  const { desc, hits } = throwingDescription(new Error('g89-marker-L2'));
  const r = await run028(answersOnce([device('g89-l2a', desc), device('g89-l2b', { device: { friendlyName: 'Second' } })]));
  assert.equal(hits.n > 0, true, 'positive control: the getter threw');
  assert.equal(built(r).length, 1);
  assert.ok(built(r)[0].probe_info.includes('name="Second"'));
  assert.equal(notBuilt(r).length, 1);
  assert.equal(notBuilt(r)[0].probe_info, 'Matched host — device row not built (row, Error) address=127.0.0.1');
  assert.deepEqual(JSON.parse(notBuilt(r)[0].response_banner), { address: '127.0.0.1', rowNotBuilt: true, stage: 'row', class: 'Error', code: 'EOTHER' });
  assert.equal(r.error, errorText({ rows: 1, classes: ['Error'] }));
  assert.deepEqual(r.details.incomplete, { searchTargetsFailed: [], deviceRowsNotBuilt: 1, deviceLoopFailed: false, classes: ['Error'], codes: ['EOTHER'] });
  assert.equal(r.deviceCount, 1);
  assert.equal(r.up, true);
  assert.ok(has(r, NOT_MEASURED_INFO), 'an incomplete run with rows writes the not-measured row too');
  assert.ok(!has(r, NO_DEVICE_INFO));
  noMarker(r, 'g89-marker-L2');
});

test('(L2, S2) a throw while reading a device\'s headers (a TypeError, contained, never rethrown) makes the headers-stage row, and an answer from the target address still sets matched', async () => {
  const hits = { n: 0 };
  const headers = H('g89-l2h');
  Object.defineProperty(headers, 'SERVER', { enumerable: true, get() { hits.n += 1; throw new TypeError('g89-marker-L2h'); } });
  const r = await run028(answersOnce([{ address: '127.0.0.1', headers }]));
  assert.ok(hits.n > 0, 'positive control: the getter threw');
  assert.equal(built(r).length, 0);
  assert.deepEqual(notBuilt(r).map((x) => x.probe_info), ['Matched host — device row not built (headers, TypeError) address=127.0.0.1']);
  assert.equal(r.up, true, 'an answer from the target address is never recorded as no device');
  assert.equal(r.deviceCount, 0);
  assert.equal(r.error, errorText({ rows: 1, classes: ['TypeError'] }));
  assert.ok(has(r, NOT_MEASURED_INFO));
  assert.ok(!has(r, NO_DEVICE_INFO) && !JSON.stringify(r).includes(NO_DEVICE_REASON));
  noMarker(r, 'g89-marker-L2h');
});

test('(L9, S2) ONE device at the target address whose ROW cannot be built (zone B): it still sets matched — up, the summary row counts it, deviceCount counts built rows only, and deviceRowsNotBuilt reconciles the two', async () => {
  const { desc, hits } = throwingDescription(new Error('g89-marker-L9'));
  const r = await run028(answersOnce([device('g89-l9', desc)]));
  assert.ok(hits.n > 0, 'positive control: the getter threw');
  assert.equal(r.up, true, 'an answer from the target address is never recorded as no device, in zone B as in zone A');
  assert.match(r.data[0].probe_info, /1 device\(s\) found: unknown$/, 'the first data row is the summary row, and it counts the device whose row was not built');
  assert.ok(has(r, 'Matched host — device row not built (row, Error) address=127.0.0.1'));
  assert.equal(built(r).length, 0);
  assert.equal(r.deviceCount, 0, 'deviceCount counts built rows (RULINGS-v498 5)');
  assert.equal(r.details.incomplete.deviceRowsNotBuilt, 1, 'the one field that reconciles "1 device(s) found" with deviceCount 0');
  assert.equal(r.error, errorText({ rows: 1, classes: ['Error'] }));
  assert.ok(!has(r, NO_DEVICE_INFO) && !JSON.stringify(r).includes(NO_DEVICE_REASON));
  noMarker(r, 'g89-marker-L9');
});

// ── L3: the C18 shape — what was built before the throw is kept ──────────────────────────────────────────────────────
test('(L3) C18\'s shape: a benign device whose 2xx is gzip, then a device whose description throws — the benign row, its notRead entry and the coverage gap are all kept', async () => {
  const g = await gzipListener('First');
  try {
    const { desc } = throwingDescription(new Error('g89-marker-L3'));
    const first = device('g89-l3a', null, { LOCATION: `http://127.0.0.1:${g.port}/d.xml` });
    const r = await run028(answersOnce([first, device('g89-l3b', desc)]), { routes: g.routes });
    assert.equal(built(r).length, 1);
    assert.ok(built(r)[0].probe_info.includes('description not read (encoded-body)'), built(r)[0].probe_info);
    assert.equal(r.details.notRead.length, 1);
    assert.equal(r.details.notRead[0].reason, 'encoded-body');
    assert.equal(r.findings?.coverage?.length, 1);
    assert.equal(r.findings.coverage[0].title, GAP_TITLE);
    assert.equal(notBuilt(r).length, 1);
    assert.equal(r.error, errorText({ rows: 1, classes: ['Error'] }));
    noMarker(r, 'g89-marker-L3');
  } finally { await g.close(); }
});

// ── L4: the inner catch records the search target by name ────────────────────────────────────────────────────────────
test('(L4) discover() throws for ONE search target: the other targets\' rows are kept and `error` names that target', async () => {
  const r = await run028(async ({ st }) => {
    if (st === 'upnp:rootdevice') throw new Error('g89-marker-L4');
    return st === TARGETS[0] ? [device('g89-l4', { device: { friendlyName: 'Kept' } })] : [];
  });
  assert.equal(built(r).length, 1);
  assert.ok(built(r)[0].probe_info.includes('name="Kept"'));
  assert.equal(r.error, errorText({ targets: ['upnp:rootdevice'], classes: ['Error'] }));
  assert.deepEqual(r.details.incomplete.searchTargetsFailed, ['upnp:rootdevice']);
  assert.ok(has(r, NOT_MEASURED_INFO));
  noMarker(r, 'g89-marker-L4');
});

test('(L4) discover() throws for ALL seven targets (C16, K1): the not-measured row, never the no-device row or "No responses received"', async () => {
  const r = await run028(async () => { throw new RangeError('g89-marker-L4all'); });
  assert.deepEqual(r.data.map((x) => x.probe_info), [NOT_MEASURED_INFO]);
  assert.ok(!JSON.stringify(r).includes(NO_DEVICE_REASON));
  assert.equal(r.up, false);
  assert.equal(r.deviceCount, 0);
  assert.equal(r.error, errorText({ targets: TARGETS, classes: ['RangeError'] }));
  assert.deepEqual(r.details.incomplete, { searchTargetsFailed: TARGETS, deviceRowsNotBuilt: 0, deviceLoopFailed: false, classes: ['RangeError'], codes: ['EOTHER'] });
  const banner = JSON.parse(r.data[0].response_banner);
  assert.equal(banner.reason, 'Discovery did not complete');
  assert.deepEqual(banner.incomplete, r.details.incomplete);
  noMarker(r, 'g89-marker-L4all');
});

// ── L8 (S3): a throw that reaches the OUTER catch after a row was built ─────────────────────────────────────────────
test('(L8, S3) a non-TypeError out of the description step (zone W) reaches the outer catch AFTER a row was built: that row is kept and the loop is recorded as failed', async () => {
  const hits = { n: 0 };
  // The second device's address reads as 127.0.0.1 everywhere except inside net_validation's literalOf, which zone W reaches
  // through descriptionHostAllowed: a RangeError out of fetchDeviceDescription, before its own try.
  const address = { toString() { if (new Error().stack.includes('literalOf')) { hits.n += 1; throw new RangeError('g89-marker-L8'); } return '127.0.0.1'; } };
  const second = { address, headers: H('g89-l8b', { LOCATION: 'http://127.0.0.1:9/d.xml' }) };
  const r = await run028(answersOnce([device('g89-l8a', { device: { friendlyName: 'Before' } }), second]));
  assert.ok(hits.n > 0, 'positive control: the throw came from zone W');
  assert.equal(built(r).length, 1);
  assert.ok(built(r)[0].probe_info.includes('name="Before"'));
  assert.equal(r.error, errorText({ loop: true, classes: ['RangeError'] }));
  assert.equal(r.details.incomplete.deviceLoopFailed, true);
  assert.ok(has(r, NOT_MEASURED_INFO));
  noMarker(r, 'g89-marker-L8');
});

// ── L5: through the REAL plugin manager ──────────────────────────────────────────────────────────────────────────────
test('(L5) through the REAL plugin manager: an incomplete run is manifest status "error" with the fixed reason, and its outputs entry still carries the rows and findings.coverage', async () => {
  const g = await gzipListener('First');
  try {
    const { desc } = throwingDescription(new Error('g89-marker-L5'));
    const first = device('g89-l5a', null, { LOCATION: `http://127.0.0.1:${g.port}/d.xml` });
    const m = await viaManager(answersOnce([first, device('g89-l5b', desc)]), { routes: g.routes });
    const reason = errorText({ rows: 1, classes: ['Error'] });
    assert.equal(m.manifest.id, '028');
    assert.equal(m.manifest.status, 'error', `manifest: ${JSON.stringify(m.manifest)}`);
    assert.equal(m.manifest.reason, reason);
    assert.equal(m.output.result.error, reason);
    const infos = m.output.result.data.map((x) => x.probe_info);
    assert.ok(infos.some((x) => x.includes('description not read (encoded-body)')), 'the built row');
    assert.ok(infos.includes('Matched host — device row not built (row, Error) address=127.0.0.1'), 'the not-built row');
    assert.ok(infos.includes(NOT_MEASURED_INFO), 'the not-measured row');
    assert.equal(m.output.result.findings?.coverage?.length, 1);
    noMarker(m, 'g89-marker-L5');
  } finally { await g.close(); }
});

// ── L6: the waist's TypeError propagates (U1's last sentence) ────────────────────────────────────────────────────────
test('(L6, U1) requestTarget throws a TypeError: run() rejects with THAT TypeError, and through the REAL plugin manager 028 is status "error"', async () => {
  const original = net.Socket.prototype.connect;
  const hits = { n: 0 };
  const marker = new TypeError('g89-marker-L6');
  net.Socket.prototype.connect = function () { hits.n += 1; throw marker; };
  const dev = () => [device('g89-l6', null, { LOCATION: 'http://127.0.0.1:9/d.xml' })];
  try {
    process.env.UPNP_TEST_FAKE = '1';
    globalThis.__upnpFakeFactory = () => ({ discover: answersOnce(dev()) });
    const err = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }).then(() => null, (e) => e);
    assert.ok(hits.n > 0, 'positive control: the request reached connect');
    assert.equal(err, marker, `run() rejected with the waist's TypeError (got ${err})`);
    const { default: PluginManager } = await import('../plugin_manager.mjs');
    const mgr = new PluginManager('/nonexistent');
    mgr.plugins = [{ ...upnp.default, requirements: {}, runStrategy: 'single' }];
    globalThis.__upnpFakeFactory = () => ({ discover: answersOnce(dev()) });
    const out = await mgr._runOrchestrated('127.0.0.1', mgr.plugins);
    assert.equal(out.manifest[0].status, 'error', `manifest: ${JSON.stringify(out.manifest)}`);
    assert.match(out.manifest[0].reason, /g89-marker-L6/, 'the reason is the rejected TypeError');
  } finally {
    net.Socket.prototype.connect = original;
    delete process.env.UPNP_TEST_FAKE;
  }
});

// ── L7: no written field carries a thrown message ────────────────────────────────────────────────────────────────────
test('(L7) at every throw site (headers, row, search target, outer catch) the thrown message is in no written field, the `error` text included', async () => {
  const sites = [];
  {
    const headers = H('g89-l7h');
    Object.defineProperty(headers, 'SERVER', { enumerable: true, get() { throw new Error('g89-L7-headers'); } });
    sites.push(['g89-L7-headers', answersOnce([{ address: '127.0.0.1', headers }])]);
  }
  sites.push(['g89-L7-row', answersOnce([device('g89-l7r', throwingDescription(new Error('g89-L7-row')).desc)])]);
  sites.push(['g89-L7-target', async ({ st }) => { if (st === TARGETS[2]) throw new Error('g89-L7-target'); return []; }]);
  {
    const address = { toString() { if (new Error().stack.includes('literalOf')) throw new RangeError('g89-L7-loop'); return '127.0.0.1'; } };
    sites.push(['g89-L7-loop', answersOnce([{ address, headers: H('g89-l7l', { LOCATION: 'http://127.0.0.1:9/d.xml' }) }])]);
  }
  for (const [marker, discover] of sites) {
    const r = await run028(discover);
    assert.ok(typeof r.error === 'string' && r.error.startsWith('UPnP/SSDP discovery did not complete ('), `positive control (${marker}): the run is incomplete: ${r.error}`);
    noMarker(r, marker);
  }
});
