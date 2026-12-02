// N200 (EE tasks/todo.md board; EE VERDICT-v525 Q4, VERDICT-v527, VERDICT-v529 T1-T9): WHICH of a device's answers 028
// keeps. A device answers one search with several datagrams, one per search target (ST) it offers, and all of them share
// its USN base (the part before `::`). Through CE 1.2.1 028 kept the answer that ARRIVED FIRST for a USN base and copied
// it into seven row paths: probe_info's type=, the banner's headers.ST and headers.USN, ssdpAnalysis.searchTarget and
// .uniqueServiceName, and ssdpHeaders.searchTarget and .uniqueServiceName. Rows were listed in arrival order too, and the
// summary row's deviceTypes followed the rows. Measured on one router (EE Z/v412/diag D2a, D2b, D2c): type= was the
// device's uuid on 50 of 60 rows before 998babb and 59 of 60 after, the device's own type 2 of 20 scans before and 0 of
// 20 after, and the two releases wrote different rows on 7 of 20 scan pairs of the unchanged device.
//
// THE RULE (VERDICT-v529 T1 as ruled by VERDICT-v530 R1-R7; the ROW ORDER ruled O1 and R8 added by VERDICT-v532):
//   Of the answers one USN base sent from one address, the row keeps the one whose ST ranks first: a device type
//   (urn:<domain>:device:<type>:<version>, any case), then a service type (urn:<domain>:service:<type>:<version>, any
//   case), then upnp:rootdevice (this exact text), then any other form, then the non-types: an ST starting `uuid:` or
//   equal to `ssdp:all` (any case). Equal ranks go to the lower ST in code-unit order;
//   the same ST twice goes to the answer whose header block (every header but DATE, in code-unit order) is lower:
//   never arrival, never which search heard it. Every one of
//   the seven paths comes from that one answer. When only non-types were heard, type= prints `unknown` while headers.ST
//   and USN keep the answer's own text. "Matched" is a field, never read back from the row text. Matched rows first,
//   then by USN base, then address, in code-unit order (O1); rows not built follow every built row in the same order,
//   and the not-measured row is last (K7). deviceTypes are the kept types sorted in code-unit order. The result's os and
//   osVersion are ONE row's pair: the first matched row, in that order, that carries an OS; never another address's (R8).
//   The rule removes ORDER, not the SET heard: a lost answer still changes the row (VERDICT-v530 C5).
//
// THE ST SET of the arrival-order legs is the one sealed in EE Z/v412/diag D2a for the router 192.168.0.1: the STs kept
// for its three USN bases across both releases, verbatim. Only the KEPT ST of each scan is in the evidence, so this set is
// a subset of what the router sent; K15 runs the FULL set, from the arms' tap records (EE Z/v413/stset: every answer
// ST of each base, in 30 of 30 runs in both arms). The uuids are PLACEHOLDERS: the sealed ones identify a real device, and CE is public.
// Every expected value below is DECLARED by hand, never computed by the plugin.
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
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

// ── the declared vocabulary ────────────────────────────────────────────────────────────────────────────────────────────
const B16 = 'uuid:00000000-0000-4000-8000-000000000016';
const B17 = 'uuid:00000000-0000-4000-8000-000000000017';
const B18 = 'uuid:00000000-0000-4000-8000-000000000018';
const B19 = 'uuid:00000000-0000-4000-8000-000000000019';
const IGD = 'urn:schemas-upnp-org:device:InternetGatewayDevice:1';
const WCIC = 'urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1';
const WPPP = 'urn:schemas-upnp-org:service:WANPPPConnection:1';
const WIP = 'urn:schemas-upnp-org:service:WANIPConnection:1';
// Z/v412/diag D2a, 192.168.0.1: B16 kept {uuid, IGD}; B17 kept {uuid, WCIC}; B18 kept {uuid, WPPP, WIP}.
const ROUTER = [[B16, B16], [B16, IGD], [B17, B17], [B17, WCIC], [B18, B18], [B18, WPPP], [B18, WIP]];
// What the rule keeps for the router, in the order the rows are listed (by USN base).
const ROUTER_KEPT = [[IGD, `${B16}::${IGD}`], [WCIC, `${B17}::${WCIC}`], [WIP, `${B18}::${WIP}`]];
const ROUTER_TYPES = [IGD, WCIC, WIP];
// Z/v413/stset, 192.168.0.1, every ANSWER (first line HTTP/1.1 200) in 30 of 30 runs of each arm.
const L3F = 'urn:schemas-upnp-org:service:Layer3Forwarding:1';
const WAND = 'urn:schemas-upnp-org:device:WANDevice:1';
const WCD = 'urn:schemas-upnp-org:device:WANConnectionDevice:1';
const FULL = {
  [B16]: [[B16, 'upnp:rootdevice'], [B16, IGD], [B16, L3F], [B16, B16]],
  [B17]: [[B17, WAND], [B17, WCIC], [B17, B17]],
  [B18]: [[B18, WCD], [B18, WIP], [B18, WPPP], [B18, B18]]
};

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const BUILT = /^(Matched host|Discovered) — type=/;
const SUMMARY = /^Host .+ confirmed via UPnP\/SSDP - /;
const NOT_MEASURED_INFO = 'UPnP/SSDP discovery did not complete: not measured, never a reading of no devices';
const built = (r) => r.data.filter((x) => BUILT.test(x.probe_info));
const summaryOf = (r) => r.data.filter((x) => SUMMARY.test(x.probe_info));
const delay = (ms) => new Promise((ok) => setTimeout(ok, ms));
const row = (type, address = '127.0.0.1') => `Matched host — type=${type} os="Linux 5.10" maxAge=600s address=${address}`;
const summaryText = (host, types) => `Host ${host} confirmed via UPnP/SSDP - ${types.length} device(s) found: ${types.join(', ')}`;

// ── doubles ────────────────────────────────────────────────────────────────────────────────────────────────────────────
const usnOf = (base, st) => (st === base ? base : `${base}::${st}`);
const SERVER = 'Linux/5.10 UPnP/1.0 N200/1.0';
// `extra`: header lines after USN, each ending CRLF (VERDICT-v571 R1 (ii), (iii)); '' writes the datagram every older leg sends.
const datagram = (base, st, server = SERVER, extra = '') => `HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=600\r\nEXT:\r\nSERVER: ${server}\r\n` +
  `ST: ${st}\r\nUSN: ${usnOf(base, st)}\r\n${extra}\r\n`;
/** The device the REAL library lists for that datagram: its own header parse. Built fresh for every run. */
const libDevice = (address, pair, extra = {}) => ({ address, headers: upnpLib._parseSdpResponseHeader(datagram(...pair)), ...extra });

function useFake(lib) {
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => lib;
  return () => { delete process.env.UPNP_TEST_FAKE; globalThis.__upnpFakeFactory = savedFactory; };
}
/** The fake library's ssdp:all search lists `devices` in the order given: the order the answers arrived. */
const multicastLib = (devices) => ({ discover: async ({ st }) => (st === 'ssdp:all' ? devices : []) });

/** One run on 127.0.0.1, every device answer from the multicast search, in the order given. */
async function runMulticast(pairs, extras = []) {
  const restore = useFake(multicastLib(pairs.map((p, i) => libDevice('127.0.0.1', p, extras[i] || {}))));
  try { return await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); } finally { restore(); }
}

/** A loopback responder on a port this test owns: every M-SEARCH is answered with `pairs`' datagrams, in that order. */
async function responder(pairs) {
  const sock = dgram.createSocket('udp4');
  sock.on('message', (buf, rinfo) => {
    if (!buf.toString('utf8').startsWith('M-SEARCH')) return;
    for (const p of pairs) sock.send(Buffer.from(datagram(...p)), rinfo.port, rinfo.address);
  });
  await new Promise((ok) => sock.bind({ port: 0, address: '127.0.0.1' }, ok));
  return { port: sock.address().port, close: () => new Promise((ok) => sock.close(ok)) };
}
/** One run on 127.0.0.1: `multicast` from the fake library's ssdp:all search, `unicast` from the owned responder. */
async function runUnicast(multicast, unicast) {
  const resp = await responder(unicast);
  const restore = useFake(multicastLib(multicast.map((p) => libDevice('127.0.0.1', p))));
  try { return await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200, upnpUnicastTestPort: resp.port }); }
  finally { restore(); await resp.close(); }
}

/** Two hosts in ONE shared discovery (the G91 shape): the first discovery is held until both runs have started. */
async function runShared(devices) {
  let release = null;
  const held = new Promise((ok) => { release = ok; });
  let calls = 0;
  let discovering = false;
  const lib = {
    discover: async ({ st }) => {
      if (discovering) throw new Error('The discovery process is running.');
      discovering = true;
      calls += 1;
      try { if (calls === 1) await held; else await delay(1); return st === 'ssdp:all' ? devices : []; } finally { discovering = false; }
    }
  };
  const restore = useFake(lib);
  try {
    const p1 = upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 });
    const p2 = upnp.default.run('127.0.0.2', 1900, { timeoutMs: 200 });
    setTimeout(release, 5);
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(calls, 7, 'one shared discovery');
    return [r1, r2];
  } finally { restore(); }
}

// The three row-build-time paths, replaced by PATH (the G91 rule): nothing else is normalised.
function normaliseData(data) {
  return data.map((r0) => {
    const r = structuredClone(r0);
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
const normal = (r) => JSON.stringify(normaliseData(r.data));

/** The seven paths the diagnostic named, of one device row. */
function sevenPaths(r) {
  const b = JSON.parse(r.response_banner);
  return [r.probe_info, b.headers.ST, b.headers.USN, b.ssdpAnalysis.searchTarget, b.ssdpAnalysis.uniqueServiceName,
    r.ssdpHeaders.searchTarget, r.ssdpHeaders.uniqueServiceName];
}
const expectSeven = (type, st, usn, address = '127.0.0.1') => [row(type, address), st, usn, st, usn, st, usn];

/** The declared rows of a scan, device rows and summary. `kept` is [[type, st, usn], …] in row order. */
function assertRows(r, kept, types, host = '127.0.0.1', where = '') {
  const rows = built(r);
  assert.deepEqual(rows.map(sevenPaths), kept.map(([type, st, usn]) => expectSeven(type, st, usn, host)), `seven paths ${where}`);
  const s = summaryOf(r);
  assert.equal(s.length, 1, `one summary row ${where}`);
  assert.equal(s[0].probe_info, summaryText(host, types), `summary text ${where}`);
  assert.deepEqual(JSON.parse(s[0].response_banner).deviceTypes, types, `summary deviceTypes ${where}`);
}

function permutations(xs) {
  if (xs.length <= 1) return [xs.slice()];
  const out = [];
  xs.forEach((x, i) => { for (const p of permutations([...xs.slice(0, i), ...xs.slice(i + 1)])) out.push([x, ...p]); });
  return out;
}

// The single-ST table (T2): one answer per device. The other form is a declared one, not from the capture.
const SINGLE = [
  { pair: [B16, IGD], type: IGD },
  { pair: [B17, WCIC], type: WCIC },
  { pair: [B16, 'upnp:rootdevice'], type: 'upnp:rootdevice' },
  { pair: [B16, 'acme:ecp'], type: 'acme:ecp' },
  { pair: [B16, B16], type: 'unknown' },
  { pair: [B16, 'ssdp:all'], type: 'unknown' },   // the scanner's own question echoed (VERDICT-v530 R2)
  { pair: [B16, 'unknown'], type: 'unknown' }     // the word itself: headers.ST tells the two apart (R1)
];
const singleKept = ({ pair: [base, st], type }) => [[type, st, usnOf(base, st)]];

// ── K1 (T2, the fourth quadrant first): a device that sends ONE ST ───────────────────────────────────────────────────────
test('(K1) one ST per device, from the multicast search: the row is what the rule says (the uuid form alone prints type=unknown)', async () => {
  for (const s of SINGLE) {
    const r = await runMulticast([s.pair]);
    assertRows(r, singleKept(s), [s.type], '127.0.0.1', `(${s.pair[1]})`);
  }
});

test('(K1u) one ST per device, from the unicast search alone: the same rows as from the multicast search', async () => {
  for (const s of SINGLE) {
    const r = await runUnicast([], [s.pair]);
    assertRows(r, singleKept(s), [s.type], '127.0.0.1', `(unicast ${s.pair[1]})`);
    assert.equal(normal(r), normal(await runMulticast([s.pair])), `byte-equal to the multicast run (${s.pair[1]})`);
  }
});

test('(K1s) one ST per device, two hosts in one shared discovery: each host\'s row is what the rule says', async () => {
  for (const s of SINGLE) {
    const other = [B19, 'upnp:rootdevice'];
    const [r1, r2] = await runShared([libDevice('127.0.0.1', s.pair), libDevice('127.0.0.2', other)]);
    assertRows(r1, singleKept(s), [s.type], '127.0.0.1', `(shared host 1, ${s.pair[1]})`);
    assertRows(r2, [['upnp:rootdevice', 'upnp:rootdevice', `${B19}::upnp:rootdevice`]], ['upnp:rootdevice'], '127.0.0.2', '(shared host 2)');
  }
});

// ── K2 (T3, T4): every arrival order of the router's sealed ST set ───────────────────────────────────────────────────────
test('(K2) every one of the 5040 arrival orders of the router\'s seven answers writes the same rows, and the declared ones', async () => {
  const orders = permutations(ROUTER);
  assert.equal(orders.length, 5040);
  const kept = ROUTER_KEPT.map(([st, usn]) => [st, st, usn]);
  let first = null;
  const differing = [];
  for (const [i, order] of orders.entries()) {
    const r = await runMulticast(order);
    if (i === 0) { assertRows(r, kept, ROUTER_TYPES, '127.0.0.1', '(order 0)'); first = normal(r); continue; }
    if (normal(r) !== first) differing.push(i);
  }
  assert.deepEqual(differing.slice(0, 5), [], `${differing.length} of 5039 orders wrote rows unlike order 0`);
});

// ── K3 (T5): the same set from the unicast search, and split between the two searches ────────────────────────────────────
const UNICAST_ORDERS = {
  identity: ROUTER,
  reverse: [...ROUTER].reverse(),
  'uuid forms first': [...ROUTER.filter(([b, s]) => b === s), ...ROUTER.filter(([b, s]) => b !== s)],
  'uuid forms last': [...ROUTER.filter(([b, s]) => b !== s), ...ROUTER.filter(([b, s]) => b === s)],
  'rotated by 3': [...ROUTER.slice(3), ...ROUTER.slice(0, 3)],
  'rotated by 5': [...ROUTER.slice(5), ...ROUTER.slice(0, 5)]
};

test('(K3) the router\'s answers from the unicast search alone, in six declared orders: byte-equal to the multicast rows', async () => {
  const kept = ROUTER_KEPT.map(([st, usn]) => [st, st, usn]);
  const reference = normal(await runMulticast(ROUTER));
  for (const [name, order] of Object.entries(UNICAST_ORDERS)) {
    const r = await runUnicast([], order);
    assertRows(r, kept, ROUTER_TYPES, '127.0.0.1', `(unicast, ${name})`);
    assert.equal(normal(r), reference, `byte-equal to the multicast rows (${name})`);
  }
});

test('(K3m) one device\'s answers split between the searches: the kept answer does not depend on which search heard it', async () => {
  const kept = [[IGD, IGD, `${B16}::${IGD}`]];
  const a = await runUnicast([[B16, B16]], [[B16, IGD]]);
  const b = await runUnicast([[B16, IGD]], [[B16, B16]]);
  assertRows(a, kept, [IGD], '127.0.0.1', '(uuid by multicast, type by unicast)');
  assertRows(b, kept, [IGD], '127.0.0.1', '(type by multicast, uuid by unicast)');
  assert.equal(normal(a), normal(b), 'byte-equal');
});

// ── K4 (T5): two hosts in one shared discovery, the router at one of them ────────────────────────────────────────────────
test('(K4) the router at host 1 and a second device at host 2 in one shared discovery, 220 interleavings: each host\'s rows are its own declared rows', async () => {
  const kept = ROUTER_KEPT.map(([st, usn]) => [st, st, usn]);
  const other = [B19, 'upnp:rootdevice'];
  const orders = permutations(ROUTER).filter((_, i) => i % 23 === 0);   // stride 23: no fixed tail (VERDICT-v530)
  assert.equal(orders.length, 220);
  for (const [i, order] of orders.entries()) {
    const devices = order.map((p) => libDevice('127.0.0.1', p));
    devices.splice(i % 8, 0, libDevice('127.0.0.2', other));
    const [r1, r2] = await runShared(devices);
    assertRows(r1, kept, ROUTER_TYPES, '127.0.0.1', `(shared host 1, interleaving ${i})`);
    assertRows(r2, [['upnp:rootdevice', 'upnp:rootdevice', `${B19}::upnp:rootdevice`]], ['upnp:rootdevice'], '127.0.0.2', `(shared host 2, interleaving ${i})`);
  }
});

// ── K5 (T7, G2): the summary reads the kept value, never the row text ────────────────────────────────────────────────────
test('(K5) an ST holding a space: the summary names it whole, as the row does', async () => {
  const st = 'acme:two words';
  const r = await runMulticast([[B16, st]]);
  assertRows(r, [[st, st, `${B16}::${st}`]], [st], '127.0.0.1', '(an ST with a space)');
});

// ── K6 (T8, G3): an ST is host-chosen text; the kept one is written as 1.2.1 wrote the single one ─────────────────────────
// H7: this leg pins today's behaviour and is not a ruling. Which SSDP header texts reach a row, a banner or an LLM prompt
// is board item N201 (EE VERDICT-v530 Q3), measured before anything is decided.
test('(K6) a control character and a userinfo URL as the ST: written as 1.2.1 wrote them (028 applies no text handling to an ST; N201)', async () => {
  for (const st of ['acme:\u0007bell', 'http://user:pass@192.0.2.1/x']) {
    const r = await runMulticast([[B16, st]]);
    assertRows(r, [[st, st, `${B16}::${st}`]], [st], '127.0.0.1', `(${JSON.stringify(st)})`);
  }
});

// ── K7 (VERDICT-v532 Q1, O1): the TOTAL order of data ───────────────────────────────────────────────────────────────────
// (1) the summary row, when the target matched; (2) built device rows, matched first, then by USN base, then address, both
// in code-unit order; (3) rows not built (their record carries no USN base) after every built row, matched first, then by
// their device's USN base, then address; (4) the no-device row, alone, when there is no row and discovery completed (a
// single row: not driven here); (5) the not-measured row, last, when discovery did not complete.
// Placeholders, in code-unit order: P('00') < P('01') < P('0f') < P('AB') < P('a1') < P('ab') < P('c3').
// CODE-UNIT order, separated from FOUR look-alikes (VERDICT-v533 F5, VERDICT-v543 G1), and from the fixture's own order:
//   - the two matched built rows have bases that differ ONLY IN CASE, P('AB') with WIP and P('ab') with IGD: code-unit
//     order lists the upper-case base first, so WIP; localeCompare on the base lists 'ab' first, so IGD;
//   - TYPE text lists IGD below WIP (device < service), so "matched, then type" lists IGD first;
//   - one base answers from 127.0.0.10 (WAND) and 127.0.0.9 (WCD): code-unit order lists .10 first, so WAND; a numeric
//     address compare lists .9 first, so WCD;
//   - TYPE text lists WCD below WAND ('WANC' < 'WAND'), so "base, then type in place of address" lists WCD first;
//   - make() lists IGD before WIP and WCD before WAND, so arrival in fixture order is wrong on both pairs too.
// 028 folds no USN case: its USN reads split on '::' only. So K7 pins that two USN bases differing only in case are TWO
// devices: this pins today's behaviour and is not a ruling (as K6's words say). Whether 1.2.1 lists such a device twice is
// boarded, measurement first (EE tasks/todo.md, VERDICT-v543 G3).
// SAMPLING (VERDICT-v533 F4): stride 181, prime, drives 223 orders. A stride that is a multiple of 3! leaves the last three
// arrivals in fixture order in every sample (180 gave 1 of 6 last-three arrangements, 2 of 24 last-four); 181 gives 6 of
// 6 and 24 of 24, asserted below so a stride that fixes the tail again fails here.
test('(K7) the total order (O1) in 223 of the 40320 arrival orders of eight devices: matched first, then USN base, then address, both in code-unit order; rows not built after built rows; not-measured last', async () => {
  const P = (s) => `uuid:00000000-0000-4000-8000-0000000000${s}`;
  const throwing = (address, base) => {   // a SERVER header that throws: the headers-stage row not built (as L2's)
    const headers = upnpLib._parseSdpResponseHeader(datagram(base, 'upnp:rootdevice'));
    Object.defineProperty(headers, 'SERVER', { enumerable: true, get() { throw new TypeError('n200-k7-marker'); } });
    return { address, headers };
  };
  const make = () => [
    libDevice('127.0.0.1', [P('ab'), IGD]), libDevice('127.0.0.1', [P('AB'), WIP]),
    libDevice('127.0.0.9', [P('01'), 'upnp:rootdevice']), libDevice('127.0.0.9', [P('a1'), WCD]), libDevice('127.0.0.10', [P('a1'), WAND]),
    throwing('127.0.0.1', P('c3')), throwing('127.0.0.4', P('00')), throwing('127.0.0.3', P('0f'))
  ];
  const disc = (type, address) => `Discovered — type=${type} os="Linux 5.10" maxAge=600s address=${address}`;
  const want = [
    summaryText('127.0.0.1', ['unknown', IGD, WIP]),
    row(WIP), row(IGD),
    disc('upnp:rootdevice', '127.0.0.9'), disc(WAND, '127.0.0.10'), disc(WCD, '127.0.0.9'),
    'Matched host — device row not built (headers, TypeError) address=127.0.0.1',
    'Discovered — device row not built (headers, TypeError) address=127.0.0.4',
    'Discovered — device row not built (headers, TypeError) address=127.0.0.3',
    NOT_MEASURED_INFO
  ];
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';
  try {
    const all = permutations([0, 1, 2, 3, 4, 5, 6, 7]);
    const STRIDE = 181;   // one constant for both loops: the premise checks the stride the run drives
    const tail = (order, k) => { const t = order.slice(-k); return t.map((v) => t.filter((w) => w < v).length).join(''); };
    const tails3 = new Set();
    const tails4 = new Set();
    for (let i = 0; i < all.length; i += STRIDE) { tails3.add(tail(all[i], 3)); tails4.add(tail(all[i], 4)); }
    assert.deepEqual([tails3.size, tails4.size], [6, 24], 'sampling premise: every last-three and last-four arrangement is driven');
    let n = 0;
    for (let i = 0; i < all.length; i += STRIDE) {
      const devices = make();
      const restore = useFake(multicastLib(all[i].map((k) => devices[k])));
      let r;
      try { r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); } finally { restore(); }
      assert.deepEqual(r.data.map((x) => x.probe_info), want, `arrival order ${all[i].join('')}`);
      n += 1;
    }
    assert.equal(n, 223, 'orders driven');
  } finally { delete process.env.UPNP_INCLUDE_NON_MATCHED; }
});

// ── K8: the description travels with the device, whichever answer carried it ────────────────────────────────────────────
test('(K8) the kept answer carries no description and another of the device\'s answers does: the row has the description, in either order', async () => {
  const desc = { description: { device: { friendlyName: 'Bench IGD', manufacturer: 'Acme', modelName: 'N200' } } };
  const want = `Matched host — type=${IGD} name="Bench IGD" manufacturer="Acme" model="N200" os="Linux 5.10" maxAge=600s address=127.0.0.1`;
  const a = await runMulticast([[B16, B16], [B16, IGD]], [desc, {}]);
  const b = await runMulticast([[B16, IGD], [B16, B16]], [{}, desc]);
  assert.deepEqual(built(a).map((x) => x.probe_info), [want], 'uuid answer first');
  assert.deepEqual(built(b).map((x) => x.probe_info), [want], 'type answer first');
  assert.equal(normal(a), normal(b), 'byte-equal');
});


// ── K9 (R3, R4): the same ST twice, the answers differing in another header: content decides ─────────────────────────
test('(K9) one ST twice, SERVER differing: every order in each search and one from each search, swapped, keep the lower header block', async () => {
  const lo = [B16, IGD, 'Linux/5.10 UPnP/1.0 N200/1.0'];
  const hi = [B16, IGD, 'Linux/6.1 UPnP/1.0 N200/1.0'];
  const kept = [[IGD, IGD, `${B16}::${IGD}`]];
  const runs = {
    'multicast lo then hi': await runMulticast([lo, hi]),
    'multicast hi then lo': await runMulticast([hi, lo]),
    'unicast lo then hi': await runUnicast([], [lo, hi]),
    'unicast hi then lo': await runUnicast([], [hi, lo]),
    'lo by multicast, hi by unicast': await runUnicast([lo], [hi]),
    'hi by multicast, lo by unicast': await runUnicast([hi], [lo])
  };
  for (const [name, r] of Object.entries(runs)) {
    assertRows(r, kept, [IGD], '127.0.0.1', `(${name})`);
    assert.equal(r.os, 'Linux', name);
    assert.equal(r.data.find((x) => BUILT.test(x.probe_info)).osVersion, '5.10', `the lower SERVER's version (${name})`);
  }
});

// ── K10 (C6): the rank table, every pair of the five ranks in both orders, then the whole ladder ─────────────────────────
const RANKS = [[IGD, IGD], [WIP, WIP], ['upnp:rootdevice', 'upnp:rootdevice'], ['acme:ecp', 'acme:ecp'], [B16, 'unknown']];
test('(K10) each of the ten pairs of ranks, both orders, the higher rank kept; then every order of the ladder with each top removed', async () => {
  for (let i = 0; i < RANKS.length; i++) {
    for (let j = i + 1; j < RANKS.length; j++) {
      const [st, type] = RANKS[i];
      for (const order of [[[B16, RANKS[i][0]], [B16, RANKS[j][0]]], [[B16, RANKS[j][0]], [B16, RANKS[i][0]]]]) {
        const r = await runMulticast(order);
        assertRows(r, [[type, st, usnOf(B16, st)]], [type], '127.0.0.1', `(${RANKS[i][0]} over ${RANKS[j][0]})`);
      }
    }
  }
  for (let top = 0; top < RANKS.length; top++) {
    const present = RANKS.slice(top);
    const [st, type] = present[0];
    const orders = permutations(present.map(([x]) => [B16, x]));
    for (const [n, order] of orders.entries()) {
      assertRows(await runMulticast(order), [[type, st, usnOf(B16, st)]], [type], '127.0.0.1', `(ladder top ${st}, order ${n})`);
    }
  }
});

// ── K11: one USN base at two addresses: a neighbour never chooses another host's row ─────────────────────────────────────
test('(K11) one USN base answering from 127.0.0.1 (upnp:rootdevice) and 127.0.0.2 (a device type, higher), one shared discovery, both orders: each host keeps its own', async () => {
  for (const flip of [false, true]) {
    const mine = libDevice('127.0.0.1', [B16, 'upnp:rootdevice']);
    const theirs = libDevice('127.0.0.2', [B16, IGD]);
    const [r1, r2] = await runShared(flip ? [theirs, mine] : [mine, theirs]);
    assertRows(r1, [['upnp:rootdevice', 'upnp:rootdevice', `${B16}::upnp:rootdevice`]], ['upnp:rootdevice'], '127.0.0.1', `(host 1, flip ${flip})`);
    assertRows(r2, [[IGD, IGD, `${B16}::${IGD}`]], [IGD], '127.0.0.2', `(host 2, flip ${flip})`);
  }
});

// ── K12 (R5): "Matched" is a field; a device named "Matched host" at another address is not the target's ──────────────────
test('(K12) UPNP_INCLUDE_NON_MATCHED, a device at 127.0.0.9 named "Matched host": not in the summary, not sorted as matched, both orders', async () => {
  const B01 = 'uuid:00000000-0000-4000-8000-000000000001';   // lower than B16: by USN base alone it would list first
  const named = { description: { device: { friendlyName: 'Matched host' } } };
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';
  try {
    for (const flip of [false, true]) {
      const devices = [libDevice('127.0.0.1', [B16, IGD]), libDevice('127.0.0.9', [B01, 'upnp:rootdevice'], named)];
      const restore = useFake(multicastLib(flip ? devices.reverse() : devices));
      let r;
      try { r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); } finally { restore(); }
      assert.deepEqual(built(r).map((x) => x.probe_info), [row(IGD),
        'Discovered — type=upnp:rootdevice name="Matched host" os="Linux 5.10" maxAge=600s address=127.0.0.9'], `rows (flip ${flip})`);
      assert.deepEqual(summaryOf(r).map((x) => x.probe_info), [summaryText('127.0.0.1', [IGD])], `summary (flip ${flip})`);
    }
  } finally { delete process.env.UPNP_INCLUDE_NON_MATCHED; }
});

// ── K13 (R7): the grammar, one row each ─────────────────────────────────────────────────────────────────────────────────
test('(K13) the grammar: case, a malformed URN, and what the non-types are', async () => {
  const CASED = 'URN:SCHEMAS-UPNP-ORG:DEVICE:InternetGatewayDevice:1';
  const table = [
    { why: 'a device type in another case ranks as a device type', pairs: [[B16, WIP], [B16, CASED]], st: CASED, type: CASED },
    { why: 'a service type in another case ranks as a service type', pairs: [[B16, 'upnp:rootdevice'], [B16, 'URN:x:SERVICE:y:1']], st: 'URN:x:SERVICE:y:1', type: 'URN:x:SERVICE:y:1' },
    { why: 'urn:x:device: (no type, no version) is another form, below upnp:rootdevice', pairs: [[B16, 'urn:x:device:'], [B16, 'upnp:rootdevice']], st: 'upnp:rootdevice', type: 'upnp:rootdevice' },
    { why: 'urn:x:device:Foo (no version) is another form, above the uuid form', pairs: [[B16, B16], [B16, 'urn:x:device:Foo']], st: 'urn:x:device:Foo', type: 'urn:x:device:Foo' },
    { why: 'an ST starting uuid: in another case is a non-type', pairs: [[B16, 'UUID:abc']], st: 'UUID:abc', type: 'unknown' },
    { why: 'an ST starting uuid: that is not the USN base is a non-type', pairs: [[B16, 'uuid:other']], st: 'uuid:other', type: 'unknown' },
    { why: 'ssdp:all in another case is a non-type', pairs: [[B16, 'SSDP:ALL']], st: 'SSDP:ALL', type: 'unknown' }
  ];
  for (const t of table) {
    for (const order of [t.pairs, [...t.pairs].reverse()]) {
      assertRows(await runMulticast(order), [[t.type, t.st, usnOf(B16, t.st)]], [t.type], '127.0.0.1', `(${t.why})`);
    }
  }
});

// ── K14: the rank test reads host text, so a long ST must not cost time ───────────────────────────────────────────────────
test('(K14) a 100,000-character ST and an ST of 100,000 colons: each run ends inside 1 second', async () => {
  for (const st of ['urn:a:device:' + 'x'.repeat(100000) + ':1', ':'.repeat(100000), 'urn:' + ':'.repeat(100000)]) {
    const t0 = performance.now();
    const r = await runMulticast([[B16, st], [B16, B16]]);
    const ms = performance.now() - t0;
    assert.ok(ms < 1000, `${ms.toFixed(0)} ms for an ST of ${st.length} characters`);
    assert.equal(built(r).length, 1);
  }
});

// ── K15: the router's FULL answer sets, from the arms' tap records (EE Z/v413/stset) ─────────────────────────────────────
test('(K15) each base\'s full ST set in every order, and all eleven answers in 220 orders: every row is the base\'s device type', async () => {
  const want = { [B16]: IGD, [B17]: WAND, [B18]: WCD };
  for (const [base, set] of Object.entries(FULL)) {
    for (const order of permutations(set)) {
      assertRows(await runMulticast(order), [[want[base], want[base], `${base}::${want[base]}`]], [want[base]], '127.0.0.1', `(${base.slice(-2)})`);
    }
  }
  const all = [...FULL[B16], ...FULL[B17], ...FULL[B18]];
  let seed = 7;
  const rand = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };
  for (let n = 0; n < 220; n++) {
    const order = [...all];
    for (let i = order.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [order[i], order[j]] = [order[j], order[i]]; }
    assertRows(await runMulticast(order), [[IGD, IGD, `${B16}::${IGD}`], [WAND, WAND, `${B17}::${WAND}`], [WCD, WCD, `${B18}::${WCD}`]],
      [IGD, WCD, WAND], '127.0.0.1', `(all eleven, order ${n})`);
  }
});

// ── K16, K17 (VERDICT-v532 R8): the result's os and osVersion are ONE row's pair, and only a matched row's ─────────────────
test('(K16) the target\'s rows carry no OS and a device at another address does (UPNP_INCLUDE_NON_MATCHED): the result\'s os and osVersion are null, both orders', async () => {
  const B01 = 'uuid:00000000-0000-4000-8000-000000000001';
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';
  try {
    for (const flip of [false, true]) {
      const devices = [libDevice('127.0.0.1', [B16, IGD, 'UPnP/1.0 N200/1.0']),
        libDevice('127.0.0.9', [B01, 'upnp:rootdevice', 'Linux/3.8.13 UPnP/1.0 N200/1.0'])];
      const restore = useFake(multicastLib(flip ? devices.reverse() : devices));
      let r;
      try { r = await upnp.default.run('127.0.0.1', 1900, { timeoutMs: 200 }); } finally { restore(); }
      assert.equal(r.up, true, `premise: the target matched (flip ${flip})`);
      assert.ok(built(r).some((x) => x.probe_info.startsWith('Discovered — ') && x.probe_info.endsWith('address=127.0.0.9') && x.os === 'Linux'),
        `positive control: the other address's row is in the result and carries an OS (flip ${flip})`);
      assert.deepEqual([r.os, r.osVersion], [null, null], `os and osVersion (flip ${flip})`);
    }
  } finally { delete process.env.UPNP_INCLUDE_NON_MATCHED; }
});

// One subtest per case, so each case's state before the edit reads on its own line (VERDICT-v533 K17):
//   (1) and (2) are red before the edit: today's two independent any-row finds follow arrival order and can pair one row's
//       OS with another row's version.
//   (3) separates "the first matched row with an OS" from "the first matched row" (F6). It is GREEN before the edit, by
//       construction: both of today's finds skip the row with no OS and land on the second row. It exists for the mutant
//       "the first matched row, whatever it carries", which returns [null, null] here.
//   (4) one matched row with both: unchanged from today, green before the edit and after it.
test('(K17) matched rows and their OS: os and osVersion are the pair of ONE row, the first matched row by O1 that carries an OS, every order (four cases)', async (t) => {
  const lo = 'uuid:00000000-0000-4000-8000-0000000000a1';
  const hi = 'uuid:00000000-0000-4000-8000-0000000000b2';
  const cases = [
    { name: '(1) the OS-only row lists first', pairs: [[lo, IGD, 'POSIX UPnP/1.0 N200/1.0'], [hi, WAND, 'Windows/10.0 UPnP/1.0 N200/1.0']], want: ['POSIX', null] },
    { name: '(2) the row with both lists first', pairs: [[lo, IGD, 'Windows/10.0 UPnP/1.0 N200/1.0'], [hi, WAND, 'POSIX UPnP/1.0 N200/1.0']], want: ['Windows', '10.0'] },
    { name: '(3) the row listing first carries no OS, the second carries both: the second row\'s pair', pairs: [[lo, IGD, 'UPnP/1.0 N200/1.0'], [hi, WAND, 'Windows/10.0 UPnP/1.0 N200/1.0']], want: ['Windows', '10.0'] },
    { name: '(4) one matched row with both: its pair', pairs: [[lo, IGD, 'Windows/10.0 UPnP/1.0 N200/1.0']], want: ['Windows', '10.0'] }
  ];
  for (const c of cases) {
    await t.test(c.name, async () => {
      const orders = c.pairs.length === 1 ? [c.pairs] : [c.pairs, [...c.pairs].reverse()];
      for (const order of orders) {
        const r = await runMulticast(order);
        assert.equal(r.up, true, `premise: the target matched (${c.name})`);
        assert.equal(built(r).length, c.pairs.length, `premise: ${c.pairs.length} built row(s) (${c.name})`);
        assert.deepEqual([r.os, r.osVersion], c.want, `${c.name}; ${order[0][0].slice(-2)} answered first`);
      }
    });
  }
});

// ── VERDICT-v571 R1: three rows added after the red half was sealed (ce-tests-red), each shown red against the unedited
// plugin before the edit and sealed beside it. They answer the three questions of N200's design notes (VERDICT-v571 Q1-Q3).
// No older leg's declared row changed to admit them.

// (K13w) Q1: whitespace inside a URN component is malformed, so the ST is another form (the rank of urn:x:device:Foo): a
// malformed string never outranks a well-formed one on the device's own word. It is printed whole, as K5's ST is.
test('(K13w) a URN whose type holds a space is another form: below upnp:rootdevice, above the uuid form, printed whole, both orders', async () => {
  const SPACED = 'urn:x:device:a b:1';
  const table = [
    { why: 'beside upnp:rootdevice, upnp:rootdevice is kept', pairs: [[B16, SPACED], [B16, 'upnp:rootdevice']], st: 'upnp:rootdevice', type: 'upnp:rootdevice' },
    { why: 'beside the uuid form, the spaced ST is kept, printed whole', pairs: [[B16, SPACED], [B16, B16]], st: SPACED, type: SPACED }
  ];
  for (const t of table) {
    for (const order of [t.pairs, [...t.pairs].reverse()]) {
      assertRows(await runMulticast(order), [[t.type, t.st, usnOf(B16, t.st)]], [t.type], '127.0.0.1', `(${t.why}; ${order[0][1]} first)`);
    }
  }
});

/** The six runs of K9's shape for two answers of one base and one ST: each search in both orders, and one from each, swapped. */
async function sixRuns(lo, hi) {
  return {
    'multicast lo then hi': await runMulticast([lo, hi]),
    'multicast hi then lo': await runMulticast([hi, lo]),
    'unicast lo then hi': await runUnicast([], [lo, hi]),
    'unicast hi then lo': await runUnicast([], [hi, lo]),
    'lo by multicast, hi by unicast': await runUnicast([lo], [hi]),
    'hi by multicast, lo by unicast': await runUnicast([hi], [lo])
  };
}

// (K9d) Q2: DATE decides LAST. Of answers whose header blocks (DATE left out) are equal, the one whose DATE text is lower in
// code-unit order is kept, and an answer with no DATE before one with a DATE. It is an ORDER, not "the earlier time": THU
// below is the LATER day and the LOWER text ('T' < 'W'), so a rule that kept the earlier time keeps WED and fails here.
test('(K9d) one ST twice, every header equal but DATE: every order in each search and one from each, swapped, keep the lower DATE text (an order, not a time); no DATE before a DATE', async () => {
  const THU = 'Thu, 03 Dec 2026 10:00:00 GMT';
  const WED = 'Wed, 02 Dec 2026 10:00:00 GMT';
  const kept = [[IGD, IGD, `${B16}::${IGD}`]];
  const cases = [
    { name: 'two DATEs', lo: [B16, IGD, SERVER, `DATE: ${THU}\r\n`], hi: [B16, IGD, SERVER, `DATE: ${WED}\r\n`], date: THU },
    { name: 'no DATE and a DATE', lo: [B16, IGD, SERVER], hi: [B16, IGD, SERVER, `DATE: ${WED}\r\n`], date: undefined }
  ];
  for (const c of cases) {
    for (const [name, r] of Object.entries(await sixRuns(c.lo, c.hi))) {
      const where = `${c.name}, ${name}`;
      assertRows(r, kept, [IGD], '127.0.0.1', `(${where})`);
      const dev = built(r)[0];
      const b = JSON.parse(dev.response_banner);
      assert.deepEqual([b.headers.DATE, b.ssdpAnalysis.date, dev.ssdpHeaders.date], [c.date, c.date, c.date], `the kept DATE (${where})`);
    }
  }
});

// (K9l) Q3: LOCATION comes from the kept answer only. It is a header, so it is inside the header block and the rule orders
// it: the answer whose header block is lower is kept, with its LOCATION. Both LOCATIONs name a host other than the
// answering device, so no request is made (descriptionHostAllowed) and the row carries the refusal's fixed text.
test('(K9l) one ST twice, LOCATION differing: every order in each search and one from each, swapped, keep the lower header block and its LOCATION', async () => {
  const LA = 'http://192.0.2.1/a.xml';
  const LB = 'http://192.0.2.1/b.xml';
  const lo = [B16, IGD, SERVER, `LOCATION: ${LA}\r\n`];
  const hi = [B16, IGD, SERVER, `LOCATION: ${LB}\r\n`];
  const want = `Matched host — type=${IGD} os="Linux 5.10" maxAge=600s address=127.0.0.1 location=${LA} description refused (LOCATION is not on the answering device)`;
  for (const [name, r] of Object.entries(await sixRuns(lo, hi))) {
    const rows = built(r);
    assert.deepEqual(rows.map((x) => x.probe_info), [want], `the row (${name})`);
    const b = JSON.parse(rows[0].response_banner);
    assert.deepEqual([b.headers.ST, b.headers.USN, b.headers.LOCATION, b.ssdpAnalysis.location, rows[0].ssdpHeaders.location],
      [IGD, `${B16}::${IGD}`, LA, LA, LA], `the kept answer's ST, USN and LOCATION (${name})`);
    assert.deepEqual(summaryOf(r).map((x) => x.probe_info), [summaryText('127.0.0.1', [IGD])], `summary (${name})`);
  }
});

// ── VERDICT-v572 R1: three rows for parts of the rule the code held and no test did, each shown red against the unedited
// plugin (75c7f270) before it was run green, and sealed as a second supplement beside ce-tests-red. No older leg changed.

// (K2s) G1: equal RANKS go to the lower ST, whatever the header block says. WIP is the lower ST of the two service types
// ('WANI' < 'WANP') and carries the HIGHER header block (its SERVER 'Linux/6.1' sorts above 'Linux/5.10', and SERVER sorts
// before ST), so a rule that let the header block decide first would keep WPPP.
test('(K2s) two service types of one base, the lower ST with the higher header block: every order in each search and one from each, swapped, keep the lower ST', async () => {
  const wip = [B16, WIP, 'Linux/6.1 UPnP/1.0 N200/1.0'];
  const wppp = [B16, WPPP, 'Linux/5.10 UPnP/1.0 N200/1.0'];
  const want = `Matched host — type=${WIP} os="Linux 6.1" maxAge=600s address=127.0.0.1`;
  for (const [name, r] of Object.entries(await sixRuns(wip, wppp))) {
    const rows = built(r);
    assert.deepEqual(rows.map((x) => x.probe_info), [want], `the row (${name})`);
    const b = JSON.parse(rows[0].response_banner);
    assert.deepEqual([b.headers.ST, b.headers.USN, b.headers.SERVER], [WIP, `${B16}::${WIP}`, wip[2]], `the kept answer's ST, USN and SERVER (${name})`);
    assert.deepEqual([r.os, r.osVersion], ['Linux', '6.1'], `os and osVersion (${name})`);
    assert.deepEqual(summaryOf(r).map((x) => x.probe_info), [summaryText('127.0.0.1', [WIP])], `summary (${name})`);
  }
});

// (K8b) G2: the description is the kept answer's own, else the FIRST IN KEEPING ORDER that carries one, never the first to
// arrive. The kept answer (IGD) carries none; WIP (rank 1) and the uuid form (rank 4) carry different names.
test('(K8b) three answers of one base, the kept one with no description and two others with different ones: all six orders name the row from the next in keeping order', async () => {
  const named = (friendlyName) => ({ description: { device: { friendlyName } } });
  const answers = [[[B16, IGD], {}], [[B16, WIP], named('FROM-WIP')], [[B16, B16], named('FROM-UUID')]];
  const want = `Matched host — type=${IGD} name="FROM-WIP" os="Linux 5.10" maxAge=600s address=127.0.0.1`;
  const orders = permutations([0, 1, 2]);
  assert.equal(orders.length, 6);
  for (const order of orders) {
    const r = await runMulticast(order.map((i) => answers[i][0]), order.map((i) => answers[i][1]));
    assert.deepEqual(built(r).map((x) => x.probe_info), [want], `arrival order ${order.join('')}`);
    assert.deepEqual(summaryOf(r).map((x) => x.probe_info), [summaryText('127.0.0.1', [IGD])], `summary (arrival order ${order.join('')})`);
  }
});

// (K13c) G3: only the exact text `upnp:rootdevice` ranks as rootdevice. Another case is another form and prints its own text,
// so beside another other form the lower ST in code-unit order is kept ('A' < 'U').
test('(K13c) UPNP:RootDevice beside ACME:ecp: both are another form, ACME:ecp is kept and printed, both orders', async () => {
  const pairs = [[B16, 'UPNP:RootDevice'], [B16, 'ACME:ecp']];
  for (const order of [pairs, [...pairs].reverse()]) {
    assertRows(await runMulticast(order), [['ACME:ecp', 'ACME:ecp', `${B16}::ACME:ecp`]], ['ACME:ecp'], '127.0.0.1', `(${order[0][1]} first)`);
  }
});
