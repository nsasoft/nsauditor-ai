// N202 (EE tasks/todo.md board; EE VERDICT-v532 E5, ADDENDUM-v537 P1-P5, VERDICT-v570 R3, VERDICT-v573 R3, VERDICT-v574
// R2-R5): WHOSE UPnP friendlyName becomes host.name. Through CE 1.2.1 the Result Concluder took the name from the FIRST 028
// row whose banner carried a friendlyName, whatever address answered (result_concluder.mjs extractHostNameFromUpnp), so with
// UPNP_INCLUDE_NON_MATCHED set a host that gave no UPnP name of its own was named after another device (EE D0, sealed
// aa1a46d0…52df). And the concluder held no target to compare with: plugin_manager.mjs runConcluder called
// `concluder.run(resultsArray, { adapters })` (run.length is 0), so the positional host it read was the results array.
//
// THE RULE (VERDICT-v574 R2, one clause per line; the battery names one mutant per clause):
//   C1. plugin_manager: runConcluder(resultsArray, host) puts `host` in the opts of BOTH branches (the arity-3 call and the
//       (results, opts) call); pm.run passes its own host; runByName passes its host when it is a string; runCloud none.
//   C2. the concluder's target is targetAddressFor(opts.host) when opts.host is a string (utils/scan_pin.mjs: an IP literal
//       is its own, a NAME its pinned answer, IPv4 first); otherwise there is no target. The positional args[0] is not one.
//   C3. no target (undefined, null, or empty after trim): 028 contributes no name; host.name keeps what it held.
//   C4. a row counts only when its banner parses to an object whose `address` is a STRING and trim(address) equals
//       trim(target). A number, an array, an absent field, a banner that does not parse: never.
//   C5. among counting rows, the first with a friendlyName, in row order, as before.
//   C6. the target's own UPnP name replaces an earlier plugin's name; no own name leaves the earlier one.
//   C7. probe_info is never read (P4): "matched" is the banner's `address` FIELD, never the row text.
// The address is a datagram's source address, unauthenticated: the rule makes the name the target ADDRESS's, not true, and
// not safe as prompt text (VERDICT-v574 G4; N201). The description the name is read from is fetched only from a URL on the
// answering address (upnp_scanner.mjs descriptionHostAllowed, :317), so it is not another host's text.
//
// Every leg drives the PRODUCTION form (pm.runConcluder / pm.run / runByName) unless its name says otherwise. Expected values
// are declared by hand. P2 first: the leg the defect does not exercise (ADDENDUM-v537 P2).
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_home.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { runPinned } from '../utils/scan_pin.mjs';
import { installDestinationDouble } from './helpers/destination_double.mjs';
import { PluginManager } from '../plugin_manager.mjs';
import concluder from '../plugins/result_concluder.mjs';
import upnp from '../plugins/upnp_scanner.mjs';

const ENV = ['UPNP_TEST_FAKE', 'UPNP_INCLUDE_NON_MATCHED', 'NSA_UPNP_TIMEOUT_MS', 'DEBUG_MODE', 'UPNP_DEBUG'];
const saved = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));
for (const k of ENV) delete process.env[k];
const savedFactory = globalThis.__upnpFakeFactory;
after(() => {
  for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  globalThis.__upnpFakeFactory = savedFactory;
});

// ── the declared vocabulary ────────────────────────────────────────────────────────────────────────────────────────────
const T = '192.168.1.24';        // the scan's target
const N1 = '192.168.1.25';       // a neighbour
const N2 = '192.168.1.26';       // another neighbour
const ELSEWHERE = '192.168.1.30';
const SUPER = '192.168.1.245';   // its text CONTAINS the target's (VERDICT-v577 G1)
const SUB = '192.168.1.2';       // the target's text CONTAINS it
const TAIL_OF = '::ffff:192.168.1.24'; // the target's text is its END (the IPv4-mapped form; VERDICT-v578 G1)
const TAIL = '2.168.1.24';       // it is the END of the target's text, and not empty
const NAME = 'gate-router.test';
const UPNP = 'Enhanced UPnP Scanner';
const xml = (fn) => `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>${fn}</friendlyName></device></root>`;

/** A built 028 row in the shape upnp_scanner.mjs writes (:868-895): `address` and descriptionXML in the banner. probe_info
 *  carries no address, so a rule that read it would find nothing to read (C7 has its own leg with text that lies). */
const upnpRow = (address, friendly, banner = {}) => ({ probe_protocol: 'upnp', probe_port: 1900, probe_info: 'type=unknown',
  response_banner: JSON.stringify({ ...(address === undefined ? {} : { address }), headers: {},
    descriptionXML: friendly == null ? null : xml(friendly), ...banner }) });
/** 028's summary row (:1035-1046): no address, no description. */
const SUMMARY_ROW = { probe_protocol: 'upnp', probe_port: 1900, probe_info: `Host ${T} confirmed via UPnP/SSDP - 1 device(s) found: x`,
  response_banner: JSON.stringify({ summary: true, matchedDevices: 1, deviceTypes: ['x'], discoveredAt: '2026-12-02T00:00:00.000Z' }) };
const r028 = (rows) => ({ id: '028', name: UPNP, result: { up: true, data: rows } });
const r027 = (name) => ({ id: '027', name: 'mDNS Scanner', result: { up: true, data: [{ probe_protocol: 'udp', probe_port: 5353,
  probe_info: 'mDNS', response_banner: JSON.stringify({ txt: { fn: name } }) }] } });
const pinned = (address, fn) => runPinned({ [NAME]: [{ address, family: 4 }] }, fn);
const orders = (xs) => (xs.length <= 1 ? [xs] : xs.flatMap((x, i) => orders([...xs.slice(0, i), ...xs.slice(i + 1)]).map((r) => [x, ...r])));

const pm = await PluginManager.create({ plugins: [concluder] });
/** host.name from the production call. `host` omitted: runConcluder is called with ONE argument, as before C1. */
async function nameOf(results, ...host) {
  const c = await pm.runConcluder(results, ...host);
  assert.equal(c?.error, undefined, JSON.stringify(c));
  return c.result.host.name;
}

// ── P2 FIRST: the target's own row keeps its name, in every order ─────────────────────────────────────────────────────
test('(P2, first) the target\'s own named row keeps its name in every order, beside rows that do not count', async () => {
  const rows = [upnpRow(T, 'OWN'), SUMMARY_ROW, upnpRow(N1, null)];
  for (const order of orders(rows)) {
    assert.equal(await nameOf([r028(order)], T), 'OWN', JSON.stringify(order.map((r) => r.response_banner.slice(0, 40))));
  }
});

test('(P2b) the target\'s own name, with a NAMED neighbour before or after it: the target\'s own, in both orders', async () => {
  for (const order of orders([upnpRow(T, 'OWN'), upnpRow(N1, 'NEIGH')])) {
    assert.equal(await nameOf([r028(order)], T), 'OWN');
  }
});

// ── (a)-(e), VERDICT-v570 R3 ───────────────────────────────────────────────────────────────────────────────────────────
test('(a) target silent, one neighbour named: no name, never the neighbour\'s', async () => {
  assert.equal(await nameOf([r028([upnpRow(N1, 'NEIGH')])], T), null);
});

test('(b) target silent, two neighbours named, both orders: no name', async () => {
  for (const order of orders([upnpRow(N1, 'NEIGH-A'), upnpRow(N2, 'NEIGH-B')])) {
    assert.equal(await nameOf([r028(order)], T), null);
  }
});

test('(c) target answers with no name, neighbour named, both orders: no name', async () => {
  for (const order of orders([upnpRow(T, null), upnpRow(N1, 'NEIGH')])) {
    assert.equal(await nameOf([r028(order)], T), null);
  }
});

test('(d) another plugin named the host earlier and only a neighbour carries a UPnP name: the earlier name stands', async () => {
  assert.equal(await nameOf([r027('MDNS-NAME'), r028([upnpRow(N1, 'NEIGH')])], T), 'MDNS-NAME');
});

test('(e) the target\'s own UPnP name still replaces an earlier plugin\'s name, as before', async () => {
  assert.equal(await nameOf([r027('MDNS-NAME'), r028([upnpRow(T, 'OWN')])], T), 'OWN');
});

// ── (f) VERDICT-v573: a row with no address, or a banner that does not parse, never names the host ────────────────────
test('(f) a banner with no `address`, one that does not parse, or one that parses to a non-object: never', async () => {
  assert.equal(await nameOf([r028([upnpRow(undefined, 'NO-ADDRESS')])], T), null, 'no address');
  const raw = (banner) => r028([{ probe_protocol: 'upnp', probe_port: 1900, probe_info: 'type=unknown', response_banner: banner }]);
  assert.equal(await nameOf([raw(`not json ${xml('UNPARSED')}`)], T), null, 'does not parse');
  assert.equal(await nameOf([raw(JSON.stringify(xml('A-STRING')))], T), null, 'parses to a string');
  assert.equal(await nameOf([raw('null')], T), null, 'parses to null');
});

// ── (g) NEW (VERDICT-v574 R4, G3): no target, and an address that is not a string ──────────────────────────────────────
test('(g) no target — host absent, \'\', \'  \', a NAME with no pin — with an empty or absent address: never', async () => {
  const rows = [upnpRow('', 'EMPTY-ADDRESS'), upnpRow(undefined, 'NO-ADDRESS'), upnpRow('  ', 'BLANK-ADDRESS')];
  for (const row of rows) {
    assert.equal(await nameOf([r028([row])]), null, 'host absent');
    for (const host of ['', '  ', NAME]) assert.equal(await nameOf([r028([row])], host), null, `host ${JSON.stringify(host)}`);
  }
});

test('(g) an `address` that is a one-element array, or a number, equal to the target as text: never', async () => {
  assert.equal(await nameOf([r028([upnpRow([T], 'ARRAY-ADDRESS')])], T), null, 'array');
  // A target that is a number's text exists only through a pin; the pin path is the one C2 names for a NAME.
  await pinned('7', async () => {
    assert.equal(await nameOf([r028([upnpRow('7', 'STRING-7')])], NAME), 'STRING-7', 'positive control: the string form counts');
    assert.equal(await nameOf([r028([upnpRow(7, 'NUMBER-7')])], NAME), null, 'number');
  });
});

test('(g, C4) the address and the target are compared trimmed, as 028 compares them', async () => {
  assert.equal(await nameOf([r028([upnpRow(` ${T}\t`, 'PADDED')])], T), 'PADDED');
});

// ── (h) NEW, G1: the target is the ADDRESS the scan resolved, and pm.run's host may be a NAME ──────────────────────────
test('(h) a NAME target pinned to the answering address keeps the target\'s own name; pinned elsewhere, none', async () => {
  await pinned(T, async () => assert.equal(await nameOf([r028([upnpRow(T, 'OWN')])], NAME), 'OWN'));
  await pinned(ELSEWHERE, async () => assert.equal(await nameOf([r028([upnpRow(T, 'OWN')])], NAME), null));
});

// ── C7: probe_info is never read ──────────────────────────────────────────────────────────────────────────────────────
test('(C7) probe_info that says the opposite of the banner\'s address changes nothing', async () => {
  const lie = (row, text) => ({ ...row, probe_info: text });
  assert.equal(await nameOf([r028([lie(upnpRow(N1, 'NEIGH'), `Matched host — type=x address=${T}`)])], T), null);
  assert.equal(await nameOf([r028([lie(upnpRow(T, 'OWN'), `Discovered — type=x address=${N1}`)])], T), 'OWN');
});

// ── (l) NEW: the positional string form is not a target ────────────────────────────────────────────────────────────────
test('(l) run(\'<target>\', 0, { results }) with no opts.host: 028 contributes no name (C2)', async () => {
  const c = await concluder.run(T, 0, { results: [r028([upnpRow(T, 'OWN')])] });
  assert.equal(c.host.name, null);
});

// ── (j) NEW: both branches of runConcluder, and runByName ──────────────────────────────────────────────────────────────
test('(j) a concluder of arity 3 as plugin 008 receives the target as opts.host (the positional host stays null)', async () => {
  const seen = [];
  const stub = { id: '008', name: 'Result Concluder', priority: 100000, runStrategy: 'single', requirements: {},
    async run(host, port, opts) { seen.push({ host, port, opts }); return { summary: '', host: {}, services: [], evidence: [] }; } };
  const m = await PluginManager.create({ plugins: [stub] });
  await m.runConcluder([r028([])], T);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].host, null);
  assert.equal(seen[0].opts.host, T);
  assert.ok(Array.isArray(seen[0].opts.results));
});

/** The SHIPPED concluder, spied: arity 0 like the real one, so runConcluder takes the branch production takes. */
function spiedConcluder(seen) {
  return { ...concluder, run(...args) { seen.push(args); return concluder.run(...args); } };
}

test('(j) runByName(\'008\', <string host>, { results }) hands the shipped concluder that host; a non-string host, none', async () => {
  const seen = [];
  const m = await PluginManager.create({ plugins: [spiedConcluder(seen)] });
  assert.equal(seen.length, 0);
  await m.runByName('008', T, { results: [r028([upnpRow(T, 'OWN')])] });
  assert.equal(seen.length, 1);
  assert.ok(Array.isArray(seen[0][0]), 'args[0] is the results array');
  assert.equal(seen[0][1].host, T);
  await m.runByName('008', { results: [r028([upnpRow(T, 'OWN')])] });
  assert.equal(seen.length, 2);
  assert.equal(seen[1][1].host, undefined);
});

// ── (k) NEW, PINNED NOT ENDORSED ───────────────────────────────────────────────────────────────────────────────────────
// Every adapter's conclude is handed `host: undefined` in production: result_concluder.mjs reads args[0], which is the
// results array (VERDICT-v574 G2). N202 does not change it. This leg pins TODAY's behaviour so that a change to it is a
// deliberate act: when the board line EE tasks/todo.md N215 is worked, flip this leg there, with that item's measurement.
test('(k) PINNED, NOT ENDORSED: an adapter\'s conclude still receives host undefined, with the target in runConcluder', async () => {
  const got = [];
  const adapter = { id: '990', name: 'Probe Adapter', priority: 990, runStrategy: 'single', requirements: {},
    run: async () => ({ up: true, data: [] }), conclude: ({ host }) => { got.push(host); return []; } };
  const m = await PluginManager.create({ plugins: [concluder, adapter] });
  await m.runConcluder([{ id: '990', name: 'Probe Adapter', result: { up: true, data: [] } }], T);
  assert.deepEqual(got, [undefined]);
});

// ── 028 DRIVEN BY ITS SEAM: the real plugin, its own description fetch, the real concluder over the rows it built ─────
// The fake library lists each device; 028 requests the device's description from the LOCATION it advertised, through the
// suite's destination double, routed to a listener this file opens (the friendlyName is the URL's file name). Every run
// is under the double key without the seam port, so 028 does not attempt its unicast search (upnp_scanner.mjs :593-595);
// the send-time helper imported first fails the file on any send to port 1900 outside loopback.
const listener = http.createServer((q, r) => {
  const fn = decodeURIComponent(String(q.url).replace(/^\/|\.xml$/g, ''));
  r.writeHead(200, { 'content-type': 'text/xml' }); r.end(xml(fn));
});
await new Promise((ok) => listener.listen(0, '127.0.0.1', ok));
after(() => { listener.closeAllConnections?.(); listener.close(); });

const urlHost = (a) => (a.includes(':') ? `[${a}]` : a);
const device = (address, friendly, n) => ({ address, headers: { $: 'HTTP/1.1 200 OK',
  LOCATION: `http://${urlHost(address)}:1990/${encodeURIComponent(friendly)}.xml`, SERVER: 'POSIX UPnP/1.0',
  ST: 'upnp:rootdevice', USN: `uuid:00000000-0000-4000-8000-0000000000${String(n).padStart(2, '0')}::upnp:rootdevice` } });
/** `fn` with 028 on its seam: `devices` from the fake library, descriptions from the listener. */
async function onSeam(devices, fn) {
  const routes = {};
  for (const d of devices) routes[`${urlHost(d.address.toLowerCase())}:1990`] = listener.address().port;
  const dd = installDestinationDouble({ routes });
  process.env.UPNP_TEST_FAKE = '1';
  process.env.UPNP_INCLUDE_NON_MATCHED = '1';
  process.env.NSA_UPNP_TIMEOUT_MS = '300';
  globalThis.__upnpFakeFactory = () => ({ discover: async ({ st }) => (st === 'ssdp:all' ? devices.map((d) => ({ ...d })) : []) });
  try { return await fn(); } finally {
    dd.restore();
    for (const k of ['UPNP_TEST_FAKE', 'UPNP_INCLUDE_NON_MATCHED', 'NSA_UPNP_TIMEOUT_MS']) delete process.env[k];
    globalThis.__upnpFakeFactory = savedFactory;
    const off = dd.asked.map((a) => `${urlHost(a.host)}:${a.port}`).filter((k) => !Object.hasOwn(routes, k));
    assert.deepEqual(off, [], '028 asked for nothing outside its routes');
  }
}
const deviceRows = (out) => out.data.filter((r) => /^(Matched host|Discovered) — type=/.test(String(r.probe_info)));

// ── PARITY: 028's matched decision and the concluder's are the same, row by row (VERDICT-v574 R3) ──────────────────────
// [label, host, pin (or null), answering address, declared decision]. A NAME with no pin: 028 does not attempt the target.
const PARITY = [
  ['equal IPv4', T, null, T, true],
  ['differing IPv4', T, null, N1, false],
  ['a NAME pinned to the answering address', NAME, T, T, true],
  ['a NAME pinned elsewhere', NAME, ELSEWHERE, T, false],
  ['a NAME with no pin', NAME, null, T, false],
  ['an IPv6 pair, equal', 'fd00::a', null, 'fd00::a', true],
  ['an IPv6 pair differing only in case', 'fd00::a', null, 'FD00::A', false],
  ['an IPv4 whose text contains the target\'s', T, null, SUPER, false],
  ['an IPv4 the target\'s text contains', T, null, SUB, false],
  ['an IPv4 the target\'s text ends with', T, null, TAIL, false],
];
for (const [label, host, pin, answering, declared] of PARITY) {
  test(`(parity) ${label}: 028 and the concluder decide ${declared ? 'MATCHED' : 'NOT MATCHED'}, both`, async () => {
    const friendly = `FN-${label.replace(/[^A-Za-z0-9]+/g, '-')}`;
    const run = () => onSeam([device(answering, friendly, 1)], async () => {
      const out = await upnp.run(host, 1900, {});
      const rows = deviceRows(out);
      const decided028 = rows.some((r) => String(r.probe_info).startsWith('Matched host — '));
      // The LOCATION header carries the name too (it is the URL's file name): read the description field, not the whole banner.
      if (rows.length > 0) assert.ok(rows.some((r) => String(JSON.parse(r.response_banner).descriptionXML).includes(`<friendlyName>${friendly}</friendlyName>`)), 'positive control: 028 read the description');
      const name = await nameOf([{ id: '028', name: UPNP, result: out }], host);
      return { decided028, decidedConcluder: name === friendly, rows: rows.length };
    });
    const got = pin ? await pinned(pin, run) : await run();
    assert.equal(got.decided028, declared, `028: ${JSON.stringify(got)}`);
    assert.equal(got.decidedConcluder, declared, `concluder: ${JSON.stringify(got)}`);
  });
}

// ── (i) NEW: what production SENDS — pm.run with a NAME inside runPinned, 028 on its seam, the shipped concluder spied ──
test('(i) pm.run(<NAME>) inside runPinned: the shipped concluder gets the results array and opts.host; a silent target is not named after its neighbour', async () => {
  const seen = [];
  const plugin028 = { ...upnp };
  const m = await PluginManager.create({ plugins: [plugin028, spiedConcluder(seen)] });
  const out = await pinned(T, () => onSeam([device(N1, 'NEIGH', 2)], () => m.run(NAME, 'all', {})));
  const results = out.results ?? [];
  const r = results.find((x) => String(x.id) === '028');
  assert.ok(r, 'positive control: 028 ran through the manager');
  assert.ok(deviceRows(r.result).some((x) => String(x.response_banner).includes('NEIGH')), 'positive control: the neighbour\'s row carries its name');
  assert.equal(seen.length, 1, 'the concluder ran once');
  assert.ok(Array.isArray(seen[0][0]), 'args[0] is the results array');
  assert.equal(seen[0][1]?.host, NAME, 'args[1].host is the host pm.run was given');
  const conclusionHost = out.conclusion?.result?.host;
  assert.ok(conclusionHost && typeof conclusionHost === 'object', `the conclusion's host object exists: ${String(JSON.stringify(out.conclusion)).slice(0, 300)}`);
  assert.equal(conclusionHost.name, null);
});

// ── L5 (VERDICT-v575 R1): the positive arm through pm.run — the target's own name arrives through :1184 ───────────────
test('(L5) pm.run(<NAME>) inside runPinned, a device AT the target named OWN: the conclusion\'s host.name is OWN', async () => {
  const m = await PluginManager.create({ plugins: [{ ...upnp }, concluder] });
  const out = await pinned(T, () => onSeam([device(T, 'OWN', 3)], () => m.run(NAME, 'all', {})));
  const r = (out.results ?? []).find((x) => String(x.id) === '028');
  assert.ok(r && deviceRows(r.result).some((x) => String(x.probe_info).startsWith('Matched host — ')), 'positive control: 028 matched the device at the target');
  const conclusionHost = out.conclusion?.result?.host;
  assert.ok(conclusionHost && typeof conclusionHost === 'object', 'the conclusion\'s host object exists');
  assert.equal(conclusionHost.name, 'OWN');
});

// ── L1-L4 (VERDICT-v575 R1: C5, C3's empty after trim, C2's type test, C4's target-side trim) ──────────────────────────
test('(L1, C5) two rows AT the target: the first with a friendlyName, in row order; a neighbour\'s row between changes nothing', async () => {
  assert.equal(await nameOf([r028([upnpRow(T, 'FIRST'), upnpRow(T, 'SECOND')])], T), 'FIRST');
  assert.equal(await nameOf([r028([upnpRow(T, 'SECOND'), upnpRow(T, 'FIRST')])], T), 'SECOND');
  assert.equal(await nameOf([r028([upnpRow(T, null), upnpRow(T, 'SECOND')])], T), 'SECOND');
  assert.equal(await nameOf([r028([upnpRow(T, 'FIRST'), upnpRow(N1, 'NEIGH'), upnpRow(T, 'SECOND')])], T), 'FIRST');
  assert.equal(await nameOf([r028([upnpRow(T, 'SECOND'), upnpRow(N1, 'NEIGH'), upnpRow(T, 'FIRST')])], T), 'SECOND');
});

test('(L2, C3) a target empty after trim — a NAME pinned to \'\' or to \'  \' — with a named row whose address is \'\' or \'  \': never', async () => {
  for (const pin of ['', '  ']) {
    await pinned(pin, async () => {
      for (const address of ['', '  ']) {
        assert.equal(await nameOf([r028([upnpRow(address, 'EMPTY')])], NAME), null, `pin ${JSON.stringify(pin)}, address ${JSON.stringify(address)}`);
      }
    });
  }
});

test('(L3, C2) a host that is not a string — a one-element array holding the target — is no target', async () => {
  assert.equal(await nameOf([r028([upnpRow(T, 'OWN')])], [T]), null);
});

test('(L4, C4) the target is trimmed: a NAME pinned to the target padded with a space and a tab, a row at the target', async () => {
  await pinned(` ${T}\t`, async () => assert.equal(await nameOf([r028([upnpRow(T, 'OWN')])], NAME), 'OWN'));
});

// ── L6 (VERDICT-v577 R2): C4 is EQUALITY. A comparison by containment, either way, passed every leg above (v577 G1) ─────
for (const [label, address] of [[`${SUPER}, whose text contains the target's`, SUPER], [`${SUB}, which the target's text contains`, SUB],
  [`${TAIL_OF}, which ends with the target's text`, TAIL_OF], [`${TAIL}, which the target's text ends with`, TAIL],
  ["''", ''], ["'  '", '  ']]) {
  test(`(L6, C4) equality, not containment: a named row at ${label}: alone, never; beside the target's own row, the target's own, in both orders`, async () => {
    assert.equal(await nameOf([r028([upnpRow(address, 'OTHER')])], T), null, 'alone');
    for (const order of orders([upnpRow(address, 'OTHER'), upnpRow(T, 'OWN')])) {
      assert.equal(await nameOf([r028(order)], T), 'OWN', `order ${JSON.stringify(order.map((r) => JSON.parse(r.response_banner).address))}`);
    }
  });
}
