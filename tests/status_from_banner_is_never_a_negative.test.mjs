// tests/status_from_banner_is_never_a_negative.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// TEXT THE SCANNED HOST WROTE NEVER DECIDES A NEGATIVE STATUS (G2, architect ruling v495; release-coupled).
//
// `statusFrom` (utils/conclusion_utils.mjs) matched /connection refused|closed/ and /filtered|no route|host unreachable/
// over a row's info AND BANNER, with no word boundary. A banner is bytes the port sent. DRIVEN (Z/v495/dev-g2-drive/):
// the real FTP plugin (004) against a server whose banner read "220 ProFTPD 1.3.5 Server ready. Closed to the public."
// (or "… (enclosed network)") gave its record `closed`; the concluder deferred it as unidentified, the port scanner's
// tcp/21 stayed open with program and version Unknown, and Enterprise's CVE mapper wrote nothing — the CVE row went 1 → 0
// with no gap record. The same code is at the Community 1.3.0 tag (read there, not driven).
//
// THE RULE: the banner is never an input to `closed` or `filtered`; a non-empty banner reads `open` before any text is
// read. `closed` / `filtered` come from `info` only, and only from word-bounded tokens the plugins themselves write for a
// refusal or a filter. A bare "closed" is no longer a refusal: "connection closed" means the port accepted. There is no
// "got an answer" flag: 004 sets `up: true` on ECONNREFUSED (census, v495), so the banner is the answer. A caller whose
// banner field can hold its own error text (dns_scanner's AXFR row) passes no banner.
//
// FOURTH QUADRANT FIRST: a plugin that got no answer and wrote ECONNREFUSED still reads `closed` on TCP.
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/no_operator_home.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { statusFrom } from '../utils/conclusion_utils.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Words a scanned host can put in a banner (or that a plugin may copy from one) — none is a measurement of the port.
const HOST_WORDS = ['Closed to the public.', '(enclosed network)', 'disclosed', 'connection refused', 'ECONNREFUSED',
  'filtered', 'unfiltered', 'no route', 'host unreachable'];

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(first) no answer, no banner, a refusal the plugin wrote → closed', () => {
  // The plugins' own refusal text (ftp_banner_check, ssh_scanner write it on ECONNREFUSED).
  for (const info of ['Connection refused - host up, FTP port closed', 'Connection refused - host up, SSH port closed', 'Connection refused']) {
    assert.equal(statusFrom({ info, banner: null }), 'closed', info);
    assert.equal(statusFrom({ info, banner: '' }), 'closed', `${info} (empty banner)`);
    assert.equal(statusFrom({ info, banner: null, fallbackUp: false }), 'closed', `${info} (fallbackUp:false)`);
  }
});
test('(first) no answer, no banner, a filter the plugin wrote → filtered', () => {
  for (const info of ['filtered', 'No route to host', 'connect EHOSTUNREACH — host unreachable']) {
    assert.equal(statusFrom({ info, banner: null }), 'filtered', info);
  }
});
test('(first) no new negative: a bare ECONNREFUSED code was never a closed token, and is not now', () => {
  // The old pattern never matched it; adding it would WIDEN `closed`, which G2 does not do.
  assert.equal(statusFrom({ info: 'connect ECONNREFUSED 192.0.2.9:3306', banner: null }), 'unknown');
});
test('(first) the fallbacks stand: no tokens → fallbackUp decides, else unknown', () => {
  assert.equal(statusFrom({ info: 'Timeout', banner: null, fallbackUp: true }), 'open');
  assert.equal(statusFrom({ info: 'Timeout', banner: null, fallbackUp: false }), 'unknown');
  assert.equal(statusFrom({ info: null, banner: null }), 'unknown');
});

// ── G2: THE BANNER ────────────────────────────────────────────────────────────────────────────────────────────────────
test('G2: a non-empty banner reads open, whatever words it holds — with or without an answer flag', () => {
  for (const w of HOST_WORDS) {
    const banner = `220 ProFTPD 1.3.5 Server ready. ${w}`;
    for (const flags of [{}, { fallbackUp: false }, { fallbackUp: true }]) {
      assert.equal(statusFrom({ info: null, banner, ...flags }), 'open', `"${w}" ${JSON.stringify(flags)}`);
    }
  }
});
test('G2: host text in info beside a banner (004 writes "Detected FTP server: <program> <version>") reads open', () => {
  for (const w of HOST_WORDS) {
    assert.equal(statusFrom({ info: `Detected FTP server: ${w} 1.0`, banner: `220 (${w} 1.0)` }), 'open', w);
  }
});

// ── G2: INFO, WORD-BOUNDED, ONLY WITHOUT AN ANSWER ────────────────────────────────────────────────────────────────────
test('G2: a bare "closed" is not a refusal — "connection closed" means the port accepted', () => {
  for (const info of ['Connection closed before banner', 'socket closed', 'Closed', 'enclosed', 'disclosed']) {
    assert.notEqual(statusFrom({ info, banner: null }), 'closed', info);
  }
});
test('G2: the tokens are word-bounded — "unfiltered", "ECONNREFUSEDX" and "no router" are not tokens', () => {
  assert.notEqual(statusFrom({ info: 'unfiltered', banner: null }), 'filtered');
  assert.notEqual(statusFrom({ info: 'xECONNREFUSEDx', banner: null }), 'closed');
  assert.notEqual(statusFrom({ info: 'no routers found', banner: null }), 'filtered');
});

// ── G2 THROUGH THE REAL CONCLUDER: THE DRIVEN BANNERS (Z/v495/dev-g2-drive/RUN.txt) ───────────────────────────────────
// 004's own output shape for an identified server (read off the drive), and the port scanner's tcp/21 open record.
const ftpResult = (banner, up = true) => ({ id: '004', name: 'FTP Banner Check', result: { up, program: 'ProFTPD', version: '1.3.5',
  data: [{ probe_protocol: 'tcp', probe_port: 21, probe_info: 'Detected FTP server: ProFTPD 1.3.5', response_banner: banner }] } });
const portScanner = (open, closed = []) => ({ id: '003', name: 'Port Scanner', result: { up: open.length > 0, tcpOpen: open, tcpClosed: closed,
  data: [...open.map((p) => ({ probe_protocol: 'tcp', probe_port: p, probe_info: 'Connected', response_banner: null, status: 'open' })),
    ...closed.map((p) => ({ probe_protocol: 'tcp', probe_port: p, probe_info: 'Connection refused', response_banner: null, status: 'closed' }))] } });
const ftp21 = (c) => (c.result ?? c).services.filter((s) => Number(s.port) === 21).map((s) => `${s.protocol}/${s.port} ${s.service} ${s.status} ${s.program}/${s.version}`);

test('G2, driven banners: an identified FTP server whose banner holds "closed" or "enclosed" keeps its identity', async () => {
  const { default: concluder } = await import('../plugins/result_concluder.mjs');
  for (const banner of ['220 ProFTPD 1.3.5 Server ready.', '220 ProFTPD 1.3.5 Server ready. Closed to the public.',
    '220 ProFTPD 1.3.5 Server (enclosed network)', '220 ProFTPD 1.3.5 Server ready. connection refused, filtered, no route']) {
    const c = await concluder.run([portScanner([21]), ftpResult(banner)]);
    assert.deepEqual(ftp21(c), ['tcp/21 ftp open ProFTPD/1.3.5'], banner);
  }
});
test('G2, fourth quadrant: 004\'s REAL refused shape (up: true, its own refusal text, no banner) reads closed — never open', async () => {
  // 004 sets up: true on ECONNREFUSED ("host up, FTP port closed"); a statusFrom that trusted `up` would read it open.
  const { conclude } = await import('../plugins/ftp_banner_check.mjs');
  const refused = { up: true, program: 'Unknown', version: 'Unknown',
    data: [{ probe_protocol: 'tcp', probe_port: 21, probe_info: 'Connection refused - host up, FTP port closed', response_banner: null }] };
  assert.deepEqual((await conclude({ host: '192.0.2.21', result: refused })).map((r) => r.status), ['closed']);
  const { default: concluder } = await import('../plugins/result_concluder.mjs');
  const c = await concluder.run([portScanner([], [21]), { id: '004', name: 'FTP Banner Check', result: refused }]);
  assert.equal(ftp21(c).some((x) => / open /.test(x)), false, JSON.stringify(ftp21(c)));
});

// ── G2: THE OTHER CALLERS, AT THEIR ADAPTERS (shapes from the v495 census of each plugin's writers) ───────────────────
test('G2, ssh: "Connection closed before banner" on an accepted connection (up: true) is not closed; its own refusal is', async () => {
  const { conclude } = await import('../plugins/ssh_scanner.mjs');
  const st = async (up, info, banner = null) => (await conclude({ host: 'h', result: { up,
    data: [{ probe_protocol: 'tcp', probe_port: 22, probe_info: info, response_banner: banner }] } })).map((r) => r.status);
  assert.deepEqual(await st(true, 'Connection closed before banner'), ['open']);
  assert.deepEqual(await st(false, 'Connection refused - host up, SSH port closed'), ['closed']);
  assert.deepEqual(await st(true, 'SSH banner received', 'SSH-2.0-OpenSSH_9.6 closed enclosed filtered'), ['open']);
});
test('G2, dns: with no answer, the AXFR row\'s banner (the plugin\'s own "ECONNREFUSED") is not read as bytes the port sent', async () => {
  const { conclude } = await import('../plugins/dns_scanner.mjs');
  const res = { up: false, data: [{ probe_protocol: 'tcp', probe_port: 53, probe_service: 'dns',
    probe_info: 'AXFR example.com not measured — ECONNREFUSED', response_banner: 'ECONNREFUSED' }] };
  const recs = await conclude({ host: 'h', result: res });
  assert.equal(recs[0].info, 'AXFR example.com not measured — ECONNREFUSED', 'positive control: the AXFR row was picked');
  // (ep) census, architect ruling v558: the record no longer keeps that plugin text as its banner (it was "kept for
  // display"); tests/dns_scanner_axfr_row_no_banner.test.mjs.
  assert.equal(recs[0].banner, null);
  assert.notEqual(recs[0].status, 'open', 'a UDP `open` is a measurement (udpPortMeasurement)');
  assert.deepEqual((await conclude({ host: 'h', result: { ...res, up: true } })).map((r) => r.status), ['open'], 'fourth quadrant: an answer');
});
test('G2, syn: nmap\'s "unfiltered" stays filtered (not the host-level fallback\'s open); "closed|filtered" reads filtered, never closed', async () => {
  const { conclude } = await import('../plugins/syn_scanner.mjs');
  const st = async (state) => (await conclude({ host: 'h', result: { up: true,
    data: [{ probe_protocol: 'tcp', probe_port: 80, probe_info: `SYN scan: ${state} (http)`, response_banner: null, status: state }] } }))
    .filter((r) => Number(r.port) === 80).map((r) => r.status);
  assert.deepEqual(await st('unfiltered'), ['filtered']);
  assert.deepEqual(await st('closed|filtered'), ['filtered'], 'an ambiguous nmap state is not a measured negative');
  assert.deepEqual(await st('open|filtered'), ['filtered']);
  for (const [state, want] of [['open', 'open'], ['closed', 'closed'], ['filtered', 'filtered']]) assert.deepEqual(await st(state), [want], state);
});

// ── THE UNIVERSE: EVERY CALLER OF statusFrom ──────────────────────────────────────────────────────────────────────────
// Each caller, with what it passes. A new caller reds here until it is read and declared. (Enterprise's 1023 imports the
// name and calls nothing; Enterprise's own census holds that.)
const DECLARED_CALLERS = Object.freeze({
  'plugins/ftp_banner_check.mjs': 'always, with up: result.up (G2)',
  'plugins/ssh_scanner.mjs': 'a TCP row whose info is not a timeout, with fallbackUp: result.up',
  'plugins/syn_scanner.mjs': 'a row whose SYN state is not open/closed/filtered, with fallbackUp: result.up',
  'plugins/db_scanner.mjs': 'only when result.up is falsy',
  'plugins/dns_scanner.mjs': 'only when result.up is falsy',
  'plugins/netbios_scanner.mjs': 'only when result.up is falsy',
});
test('(universe) every caller of statusFrom in plugins/ and utils/ is declared', () => {
  const found = new Set();
  for (const dir of ['plugins', 'utils']) {
    for (const f of fs.readdirSync(path.join(ROOT, dir)).filter((x) => x.endsWith('.mjs'))) {
      const code = fs.readFileSync(path.join(ROOT, dir, f), 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*)/.test(l)).join('\n');
      if (/(?<![\w$.])statusFrom\s*\(/.test(code.replace(/export function statusFrom\s*\(/, ''))) found.add(`${dir}/${f}`);
    }
  }
  assert.ok(found.has('plugins/ftp_banner_check.mjs'), 'positive control: the census reads 004\'s call');
  assert.deepEqual([...found].sort(), Object.keys(DECLARED_CALLERS).sort(), 'a new or removed caller of statusFrom: read it and declare it here');
});

// ── NIT (c), architect verdicts v494/v495: THE DOWN PATHS NEVER READ A BANNER, AND THE SINK DOES NOT LOAD THE DELTA ────
// db and netbios call statusFrom only when their plugin is down; their down rows carry null banners today (census v495),
// so a banner there would be the plugin's text, not bytes the port sent — netbios writes a udp/137 record, where `open` is
// a measurement (deviation 3's direction). They pass no banner, as dns does.
test('nit (c): db and netbios, down, never read `open` from a banner; up still reads open', async () => {
  const { conclude: db } = await import('../plugins/db_scanner.mjs');
  const dbRes = (up) => ({ up, data: [{ probe_protocol: 'tcp', probe_port: 3306, probe_info: 'TCP error: timeout', response_banner: 'TDS (no response)' }] });
  assert.notEqual((await db({ host: 'h', result: dbRes(false) }))[0].status, 'open');
  assert.equal((await db({ host: 'h', result: dbRes(true) }))[0].status, 'open', 'fourth quadrant');
  const { conclude: nb } = await import('../plugins/netbios_scanner.mjs');
  const nbRes = (up) => ({ up, data: [{ probe_protocol: 'udp', probe_port: 137, probe_info: 'No NBSTAT response', response_banner: 'MAC 00:11:22:33:44:55' }] });
  const down = await nb({ host: 'h', result: nbRes(false) });
  assert.equal(down[0].banner, 'MAC 00:11:22:33:44:55', 'positive control: the record keeps its banner for display');
  assert.notEqual(down[0].status, 'open');
  assert.equal((await nb({ host: 'h', result: nbRes(true) }))[0].status, 'open', 'fourth quadrant');
});
test('nit (c): the sink (conclusion_utils) reads the ONE transport table without loading the delta module', async () => {
  const src = fs.readFileSync(path.join(ROOT, 'utils', 'conclusion_utils.mjs'), 'utf8');
  assert.doesNotMatch(src, /from\s+['"]\.\/scan_delta\.mjs['"]/, 'a scan-time module must not load the delta module');
  assert.match(src, /from\s+['"]\.\/transport_labels\.mjs['"]/);
  const TL = await import('../utils/transport_labels.mjs');
  const SD = await import('../utils/scan_delta.mjs');
  // ONE table: the delta's exported names are the same objects, so the two cannot drift.
  assert.equal(SD.isUdpTransport, TL.isUdpTransport);
  assert.equal(SD.TRANSPORT_OF_LABEL, TL.TRANSPORT_OF_LABEL);
  assert.equal(SD.UDP_TRANSPORT_LABELS, TL.UDP_TRANSPORT_LABELS);
});
