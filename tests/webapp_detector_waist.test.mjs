// tests/webapp_detector_waist.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// EE Z-1 item 5, the second site onto the waist (C-4): plugins/webapp_detector.mjs (010) sends through utils/target_http.mjs,
// test-first on REAL servers (EE RULINGS-v472 §3 ALL THREE A2–A6 + WEBAPP W1–W6; VERDICT-v474 interim Q1, Q2). Each run
// drives the real plugin at 127.0.0.1 with the listener's port as an ADDED --ports port: 443 and 80 are tried first and
// refused at ports this file opened and closed (D-5, under the suite's ONE destination double), https:PORT fails its
// handshake against a plain listener, http:PORT is the subject.
// Stated limit (G62): no leg here shows a redirect hop to a second NAME arriving at its checked address on a real listener —
// loopback is refused to a hop in every configuration. Q2-a/b is the rebind leg in tests/webapp_detector_redirect_guard.test.mjs
// (through the double); the positive half (Q2-c) is tests/target_http.test.mjs's NESTED-pin leg.
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import webapp, { conclude } from '../plugins/webapp_detector.mjs';
import { WAIST_OWNED_HEADERS, MAX_TIMEOUT_MS } from '../utils/target_http.mjs';
import { installDestinationDouble, closedPort } from './helpers/destination_double.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = fs.readFileSync(path.join(ROOT, 'plugins', 'webapp_detector.mjs'), 'utf8');
const ENV = ['WAPPALYZER_TIMEOUT_MS', 'HTTP_EXTRA_HEADERS', 'NSA_ALLOW_ALL_HOSTS'];
const saved = {};
before(() => { for (const k of ENV) { saved[k] = process.env[k]; delete process.env[k]; } });
after(() => { for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });
const withEnv = async (vars, fn) => {
  const prev = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  Object.assign(process.env, vars);
  try { return await fn(); } finally { for (const [k, v] of Object.entries(prev)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
};

const UA = 'Mozilla/5.0 (compatible; NetworkSecurityAuditor/1.18.0; +https://example.invalid)';
const WP = '<!doctype html><html><head><meta name="generator" content="WordPress 6.5.2"/></head><body>ok</body></html>';
const gzipJunk = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);

/** A real server. `reply(req)` returns { status, headers, body, delayMs } (a 404 when null). Records every request. */
async function serve(reply) {
  const seen = [];
  let connections = 0;
  const server = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, headers: { ...req.headers } });
    req.resume();
    const r = reply(req) ?? { status: 404, headers: { 'content-type': 'text/plain' }, body: 'not found' };
    const send = () => { res.writeHead(r.status, r.headers ?? {}); res.end(r.body ?? ''); };
    if (r.delayMs) setTimeout(send, r.delayMs); else send();
  });
  server.on('connection', () => { connections++; });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { port: server.address().port, seen, connections: () => connections, close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }) };
}
// D-5 (EE VERDICT-v475 ADDENDUM-1): no leg depends on a port it does not own. The default https:443 and http:80 go to ports
// this run opened and closed, the subject port and any other origin a leg names (`more`) to its own listener, and anything
// else is refused before a socket opens. Every run asserts it asked for nothing outside its routes.
async function run(port, more = []) {
  const routes = { '127.0.0.1:443': await closedPort(), '127.0.0.1:80': await closedPort(), [`127.0.0.1:${port}`]: port };
  for (const p of more) routes[`127.0.0.1:${p}`] = p;
  const d = installDestinationDouble({ routes });
  let returned = false;
  try {
    const r = await webapp.run('127.0.0.1', 0, { ports: String(port) });
    returned = true;
    return r;
  } finally {
    d.restore();
    const asked = d.asked.map((a) => `${a.host}:${a.port}`);
    assert.deepEqual(asked.filter((k) => !Object.hasOwn(routes, k)), [], 'D-5: the run asked for nothing outside the ports this leg owns');
    // W-f (VERDICT-v477, G65): the subset line above passes over an EMPTY record, so a run() that lost the double would
    // ask this machine's :443 and :80 again with no leg saying so. A run that returned must have been seen asking for its
    // own subject port.
    if (returned) assert.ok(asked.includes(`127.0.0.1:${port}`), 'D-5 positive control: the double recorded this run asking for its subject port');
  }
}
const rowFor = (r, port) => r.data.filter((d) => d.probe_port === port && d.probe_protocol === 'http').at(-1);
const appNames = (r) => (r.apps ?? []).map((a) => a.name).sort();
// WordPress implies PHP in the fingerprinter, so a positive control asserts WordPress is AMONG the apps, never the whole set.
const detectsWP = (r) => appNames(r).includes('WordPress');
const text = (x) => JSON.stringify(x);

// ── A3: the timer is read STRICTLY, by 050's rule (digits only after trim, a TypeError naming the variable) ──────────────
test('(A3, first) WAPPALYZER_TIMEOUT_MS: unset and plain digits (spaces allowed) are read; anything else throws a TypeError naming the variable, before any request', { timeout: 15000 }, async () => {
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  try {
    for (const v of [undefined, '', '2000', ' 2000 ']) {
      const r = await withEnv(v === undefined ? {} : { WAPPALYZER_TIMEOUT_MS: v }, () => run(s.port));
      assert.ok(detectsWP(r), `fourth quadrant: ${JSON.stringify(v)} is read and the scan detects`);
    }
    const before = s.seen.length;
    for (const v of ['1e3', '30s', '5000ms', '0x10', '0', '-5', '2.5', '99999999999']) {
      await assert.rejects(withEnv({ WAPPALYZER_TIMEOUT_MS: v }, () => run(s.port)),
        (e) => e instanceof TypeError && e.message === `WAPPALYZER_TIMEOUT_MS must be an integer number of milliseconds from 1 to ${MAX_TIMEOUT_MS}`,
        `${JSON.stringify(v)} throws a TypeError naming the variable, a FIXED text (so it cannot echo the value)`);
    }
    assert.equal(s.seen.length, before, 'an unreadable value sends nothing: it is never a down reading');
  } finally { await s.close(); }
});

// ── W1: ONE deadline for the whole chain ─────────────────────────────────────────────────────────────────────────────
test('(W1) the redirect chain keeps ONE deadline: each hop gets what is left, and a chain that outlasts it is a timeout', { timeout: 20000 }, async () => {
  const s = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: '/b' }, delayMs: 400 }
    : req.url === '/b' ? { status: 200, headers: { 'content-type': 'text/html' }, body: WP, delayMs: 400 } : null));
  try {
    const fits = await withEnv({ WAPPALYZER_TIMEOUT_MS: '3000' }, () => run(s.port));
    assert.ok(detectsWP(fits), 'fourth quadrant: the chain fits its budget and detects');
    const over = await withEnv({ WAPPALYZER_TIMEOUT_MS: '600' }, () => run(s.port));
    assert.deepEqual(appNames(over), [], 'each hop alone fits 600 ms, the chain does not');
    assert.equal(rowFor(over, s.port)?.probe_info, 'Webapp detect error: timeout', 'the chain read as a timeout');
  } finally { await s.close(); }
});

// ── W3 / S-1: what is a gap ──────────────────────────────────────────────────────────────────────────────────────────
test('(W3, first) a 3xx with a Location inside the hop limit is never a gap, even with a coded body; the final reply read → no gap', { timeout: 15000 }, async () => {
  const s = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: '/final', 'content-encoding': 'gzip' }, body: gzipJunk }
    : req.url === '/final' ? { status: 200, headers: { 'content-type': 'text/html' }, body: WP } : null));
  try {
    const r = await run(s.port);
    assert.ok(detectsWP(r), 'the final reply is read and detects');
    assert.deepEqual(r.details?.notRead, [], 'the stable key is present and empty');
    assert.equal(r.findings, undefined, 'no gap: no findings key at all, as before the move (050 adds coverage only when not empty)');
    assert.equal(rowFor(r, s.port).probe_info, 'Detected web apps: PHP, WordPress', 'the text as before the move with nothing missing');
  } finally { await s.close(); }
});

test('(W3) the FINAL reply not read is a gap: header-derived apps are still reported, body-derived ones are not, and no text reads as a completed detection', { timeout: 15000 }, async () => {
  const s = await serve(() => ({ status: 200, headers: { 'content-encoding': 'gzip', 'content-type': 'text/html', 'x-powered-by': 'Express' }, body: gzipJunk }));
  try {
    const r = await run(s.port);
    assert.deepEqual(appNames(r), ['Express'], 'the header-derived app fires; no body was read, so nothing body-derived');
    assert.deepEqual(r.details.notRead, [{ path: '/', method: 'GET', reason: 'encoded-body', encoding: ['gzip'] }]);
    const gap = r.findings.coverage;
    assert.equal(gap.length, 1);
    assert.equal(gap[0].details.evidenceGap, true);
    assert.equal(gap[0].details.gapOnly, true);
    assert.equal(gap[0].port, s.port, 'the port PROBED');
    assert.match(gap[0].title, /^\[COVERAGE GAP\]/);
    const info = rowFor(r, s.port).probe_info;
    assert.ok(info.startsWith('Detected web apps from headers only: Express'), info);
    assert.match(info, /not read \(encoded-body\)/);
    const recs = await conclude({ host: '127.0.0.1', result: r });
    assert.ok(recs.length === 1 && /detection incomplete/.test(recs[0].info), `conclude says the detection is incomplete: ${text(recs)}`);
  } finally { await s.close(); }
});

test('(W3) a 3xx with NO Location is the final reply (a coded one is a gap); a gap after a hop carries a constant label, never the target\'s path (A6)', { timeout: 15000 }, async () => {
  const s = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: '/secret-path-canary' } }
    : req.url === '/secret-path-canary' ? { status: 302, headers: { 'content-encoding': 'gzip' }, body: gzipJunk } : null));
  try {
    const r = await run(s.port);
    assert.deepEqual(r.details.notRead, [{ path: 'redirect-hop', method: 'GET', reason: 'encoded-body', encoding: ['gzip'] }]);
    assert.ok(!text(r).includes('secret-path-canary'), 'the hop path is nowhere in the result');
  } finally { await s.close(); }
});

test('(A5) the 1 MiB default cap: a body over it is not read, and that is a gap (no body-derived detection decided)', { timeout: 15000 }, async () => {
  const big = WP + 'x'.repeat(1024 * 1024 + 10);
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html', 'content-length': String(Buffer.byteLength(big)) }, body: big }));
  try {
    const r = await run(s.port);
    assert.deepEqual(appNames(r), []);
    assert.deepEqual(r.details.notRead, [{ path: '/', method: 'GET', reason: 'body-cap' }]);
  } finally { await s.close(); }
});

// ── A6 + C4-R4: a gap ENTRY carries nothing of the target's; the body canary with its positive control ────────────────────
// A6 (RULINGS-v472) is about the gap ENTRIES (details.notRead, findings.coverage). The banner is the HTTP probe's banner rule,
// unchanged by the move: a picked header of a coded reply reaches it as any reply's does (the coded positive control below).
test('(A6, C4-R4) a coded reply: a header canary is in no gap entry and not in conclude\'s output, a body canary is nowhere; positive controls: the header canary reaches the banner of that same reply and of an uncoded one, and an uncoded body\'s detection fires with its canary absent', { timeout: 20000 }, async () => {
  const HC = 'zz-hdr-canary-7f3a';
  const BC = 'zz-body-canary-91c2';
  const coded = await serve(() => ({ status: 200, headers: { 'content-encoding': 'gzip', 'x-c': HC, 'www-authenticate': `Basic realm="${HC}"` }, body: Buffer.concat([gzipJunk, Buffer.from(BC)]) }));
  const plainServer = await serve(() => ({ status: 200, headers: { server: `nginx ${HC}`, 'content-type': 'text/html' }, body: WP }));
  const plainBody = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP.replace('ok', BC) }));
  try {
    const a = await run(coded.port);
    assert.equal(a.details.notRead.length, 1, 'the coded reply is a gap');
    assert.ok(!text(a.details).includes(HC) && !text(a.findings).includes(HC), 'the header canary is in no gap entry');
    assert.ok(!text(await conclude({ host: '127.0.0.1', result: a })).includes(HC), 'nor in conclude\'s output');
    assert.ok(!text(a).includes(BC), 'the body canary of a coded reply is nowhere: its body was never read');
    assert.ok(rowFor(a, coded.port).response_banner.includes(HC), 'positive control: the leg sees header text (the banner keeps www-authenticate)');
    assert.ok(text(await run(plainServer.port)).includes(HC), 'positive control: the banner carries Server: of an uncoded reply');
    const b = await run(plainBody.port);
    assert.ok(detectsWP(b), 'positive control: body-derived detection fires');
    assert.ok(!text(b).includes(BC) && !text(await conclude({ host: '127.0.0.1', result: b })).includes(BC), 'the body canary is nowhere');
  } finally { await coded.close(); await plainServer.close(); await plainBody.close(); }
});


// ── W4 / Q1: the operator's headers ──────────────────────────────────────────────────────────────────────────────────
/** Two real origins (two ports): entry '/' → other '/' → entry '/back' (the way back to the entry origin). */
async function twoOrigins(final = { status: 200, headers: { 'content-type': 'text/html' }, body: WP }) {
  let entryPort = 0;
  const other = await serve(() => ({ status: 302, headers: { location: `http://127.0.0.1:${entryPort}/back` } }));
  const entry = await serve((req) => (req.url === '/' ? { status: 302, headers: { location: `http://127.0.0.1:${other.port}/` } }
    : req.url === '/back' ? final : null));
  entryPort = entry.port;
  return { entry, other, close: async () => { await entry.close(); await other.close(); } };
}

test('(W4, first) HTTP_EXTRA_HEADERS on two real origins: sent to the entry origin, not after leaving it, not on the way back; an accept-encoding given there arrives as identity; its values are nowhere in the output', { timeout: 20000 }, async () => {
  const o = await twoOrigins();
  try {
    const r = await withEnv({ HTTP_EXTRA_HEADERS: JSON.stringify({ 'X-Op': 'op-secret-1', 'Accept-Encoding': 'gzip' }) }, () => run(o.entry.port, [o.other.port]));
    assert.ok(detectsWP(r), 'positive control: the chain completed');
    const [first, back] = [o.entry.seen.find((q) => q.url === '/'), o.entry.seen.find((q) => q.url === '/back')];
    const hop = o.other.seen.find((q) => q.url === '/');
    assert.equal(first.headers['x-op'], 'op-secret-1', 'sent to the entry origin');
    assert.equal(first.headers['accept-encoding'], 'identity', 'the operator\'s accept-encoding arrives as identity');
    assert.equal(hop.headers['x-op'], undefined, 'not sent after leaving the entry origin');
    assert.equal(back.headers['x-op'], undefined, 'not sent on the way back');
    assert.ok(!text(r).includes('op-secret-1') && !text(await conclude({ host: '127.0.0.1', result: r })).includes('op-secret-1'));
  } finally { await o.close(); }
});

test('(Q1-a) every waist-owned name, read from the waist, given with a sentinel value: no throw, and the server never receives the sentinel', { timeout: 30000 }, async () => {
  assert.ok(WAIST_OWNED_HEADERS.length >= 11 && Object.isFrozen(WAIST_OWNED_HEADERS), 'the exported set is frozen and whole');
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  try {
    for (const name of WAIST_OWNED_HEADERS) {
      const SENT = `sentinel-${name}`;
      const r = await withEnv({ HTTP_EXTRA_HEADERS: JSON.stringify({ [name]: SENT, 'X-Keep': 'kept' }) }, () => run(s.port));
      assert.ok(detectsWP(r), `${name}: the run completed`);
      const q = s.seen.at(-1);
      assert.ok(!text(q.headers).includes(SENT), `${name}: the sentinel never reached the server (${text(q.headers)})`);
      assert.equal(q.headers['x-keep'], 'kept', `${name}: the operator's other header still went out`);
    }
    assert.ok(!SRC.match(/['"]proxy-connection['"]/), 'no second list of waist-owned names in the site');
  } finally { await s.close(); }
});

test('(Q1-d) values: a non-string is String()ed, and space, tab, CR and LF are stripped at both ends (as fetch did); a CR LF INSIDE a value is a TypeError before any request whose message carries no value (Q1-f)', { timeout: 20000 }, async () => {
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  try {
    await withEnv({ HTTP_EXTRA_HEADERS: JSON.stringify({ 'X-N': 5, 'X-B': true, 'X-Z': null, 'X-O': {}, 'X-S': ' \tv\r\n' }) }, () => run(s.port));
    const h = s.seen.at(-1).headers;
    assert.deepEqual([h['x-n'], h['x-b'], h['x-z'], h['x-o'], h['x-s']], ['5', 'true', 'null', '[object Object]', 'v']);
    const before = s.seen.length;
    const SECRET = 'crlf-secret-9';
    const err = await withEnv({ HTTP_EXTRA_HEADERS: JSON.stringify({ 'X-Api-Key': `a\r\n${SECRET}` }) }, () => run(s.port)).then(() => null, (e) => e);
    assert.ok(err instanceof TypeError, `a TypeError (got ${err})`);
    assert.ok(!String(err.message).includes(SECRET) && !String(err.stack).includes(SECRET), 'the thrown message carries no value');
    assert.equal(s.seen.length, before, 'nothing was sent');
  } finally { await s.close(); }
});

// ── A3 + Q1-f + G60 through the REAL plugin manager (050's (t-7b) shape: the real run()/conclude(), the gate emptied) ─────
test('(A3, Q1-f, G60) through the REAL plugin manager: an unreadable WAPPALYZER_TIMEOUT_MS and a CR LF inside an operator header value each end the run as status "error", asking for nothing — never a down reading, never ran-and-clean; the header VALUE is nowhere, its NAME reaches the reason', { timeout: 30000 }, async () => {
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  const SECRET = 'crlf-secret-q1f-4d1e';
  const viaManager = async (vars) => {
    const routes = { '127.0.0.1:443': await closedPort(), '127.0.0.1:80': s.port };
    const d = installDestinationDouble({ routes });
    try {
      const mgr = new PluginManager('/nonexistent');
      mgr.plugins = [{ ...webapp, requirements: {}, runStrategy: 'single' }];
      const out = await withEnv(vars, () => mgr._runOrchestrated('127.0.0.1', mgr.plugins));
      return { out, asked: d.asked.map((a) => `${a.host}:${a.port}`) };
    } finally { d.restore(); }
  };
  try {
    // Positive control: a readable run through the same manager is not an error, and it asked the routes it was given.
    const ok = await viaManager({});
    assert.equal(ok.out.manifest.length, 1);
    assert.notEqual(ok.out.manifest[0].status, 'error', `positive control: ${text(ok.out.manifest)}`);
    assert.ok(ok.asked.includes('127.0.0.1:80') && s.seen.length >= 1, 'positive control: the run reached the listener');
    const before = s.seen.length;
    // A3: the unreadable timer.
    const a3 = await viaManager({ WAPPALYZER_TIMEOUT_MS: 'abc' });
    assert.equal(a3.out.manifest[0].id, '010');
    assert.equal(a3.out.manifest[0].status, 'error', 'A3: a thrown run, never ran-and-clean');
    assert.match(a3.out.manifest[0].reason, /WAPPALYZER_TIMEOUT_MS/, 'A3: the reason names the variable');
    assert.deepEqual(a3.asked, [], 'A3: nothing was asked, so it can never be a down reading');
    // Q1-f / G60: a CR LF inside a value.
    const q1f = await viaManager({ HTTP_EXTRA_HEADERS: JSON.stringify({ 'X-Api-Key': `a\r\n${SECRET}` }) });
    assert.equal(q1f.out.manifest[0].status, 'error', 'Q1-f: a thrown run, never ran-and-clean');
    assert.match(q1f.out.manifest[0].reason, /\["x-api-key"\]/i, 'Q1-f positive control: the reason IS the TypeError message, and it names the header (the waist sends names lower-cased)');
    assert.deepEqual(q1f.asked, [], 'Q1-f: the TypeError comes before any request');
    assert.ok(!text(q1f.out).includes(SECRET), 'Q1-f: the value is in no manifest entry and no result row');
    assert.equal(s.seen.length, before, 'neither throw sent anything');
  } finally { await s.close(); }
});

// ── Q1-e: every CE doc line that names HTTP_EXTRA_HEADERS says which names are never sent and what the Host is ───────────
/** The doc lines a reader of THIS release reads: README.md, docs/**.md, and CHANGELOG.md's Unreleased section (a released
 *  section is a record of what was true then and is not rewritten). */
function docLinesNaming(word) {
  const out = [];
  const take = (rel, lines, offset = 0) => lines.forEach((l, i) => { if (l.includes(word)) out.push({ at: `${rel}:${i + 1 + offset}`, line: l }); });
  take('README.md', fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8').split('\n'));
  const walk = (dir) => { if (!fs.existsSync(dir)) return; for (const n of fs.readdirSync(dir).sort()) { const p = path.join(dir, n);
    if (fs.statSync(p).isDirectory()) walk(p); else if (n.endsWith('.md')) take(path.relative(ROOT, p), fs.readFileSync(p, 'utf8').split('\n')); } };
  walk(path.join(ROOT, 'docs'));
  const cl = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8').split('\n');
  // The newest section: `## Unreleased` between releases, the release's own heading once it is cut (Community 1.3.0 at
  // cc7d17c turned Unreleased into `## 1.3.0 (…)`, and this leg then read no CHANGELOG line at all).
  const start = cl.findIndex((l) => l === '## Unreleased' || /^## \d+\.\d+\.\d+ /.test(l));
  assert.ok(start >= 0, 'CHANGELOG.md has an Unreleased or release section');
  const end = cl.findIndex((l, i) => i > start && l.startsWith('## '));
  take('CHANGELOG.md', cl.slice(start, end < 0 ? cl.length : end), start);
  return out;
}
test('(Q1-e) every CE doc line naming HTTP_EXTRA_HEADERS names every header the waist owns as never sent, and says the Host is always the name being requested', () => {
  const found = docLinesNaming('HTTP_EXTRA_HEADERS');
  assert.ok(found.some((f) => f.at.startsWith('README.md:')), 'positive control: the README names the variable');
  for (const { at, line } of found) {
    const missing = WAIST_OWNED_HEADERS.filter((n) => !line.toLowerCase().includes(`\`${n}\``));
    assert.deepEqual(missing, [], `${at}: names every waist-owned header (read from the waist), each in backticks`);
    assert.match(line, /never sent/i, `${at}: says they are never sent`);
    assert.match(line, /Host is always the (?:name being scanned|scanned name)/i, `${at}: says what the Host is`);
  }
});

// ── W5 / C-6: set-cookie reduced in ONE named function, last value ────────────────────────────────────────────────────
test('(W5) set-cookie is reduced to its LAST value by one named function; no cookie value is in the result; the last cookie\'s NAME still reaches the banner', { timeout: 15000 }, async () => {
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html',
    'set-cookie': ['sid=session-secret-1; Path=/', 'theme=theme-secret-2', 'last_one=ticket-secret-3; HttpOnly'] }, body: WP }));
  try {
    const r = await run(s.port);
    for (const v of ['session-secret-1', 'theme-secret-2', 'ticket-secret-3']) assert.ok(!text(r).includes(v), `no cookie value: ${v}`);
    const banner = rowFor(r, s.port).response_banner;
    assert.match(banner, /set-cookie: last_one=/, 'the last cookie\'s name is kept');
    assert.ok(!/set-cookie: sid=|theme=/.test(banner), 'only the last value');
    assert.equal((SRC.match(/function lastSetCookie\(/g) ?? []).length, 1, 'one named reducer');
    // ADDENDUM-1 W5-a: the limit PINNED. No shipped signature keys on a cookie, so "a detection keyed on a cookie NAME still
    // fires" has no subject today; the banner's cookie NAME above is the positive control that exists.
    const FP = fs.readFileSync(path.join(ROOT, 'utils', 'tech_fingerprint.mjs'), 'utf8');
    assert.equal((FP.match(/\bcookie\s*:/g) ?? []).length, 0,
      'no shipped signature defines `cookie` today; the day one is added this leg gains "that detection still fires on the reduced header"');
  } finally { await s.close(); }
});

// ── W6 / S-2 / A4: errors are codes or fixed texts ───────────────────────────────────────────────────────────────────
test('(W6, S-2) a real refused port records `target request failed (ECONNREFUSED)`, built from the code; error rows carry an error_code', async () => {
  const s = await serve(() => null);
  const port = s.port;
  await s.close();
  const r = await run(port);
  const row = rowFor(r, port);
  assert.equal(row.probe_info, 'Webapp detect error: target request failed (ECONNREFUSED)');
  assert.equal(row.error_code, 'ECONNREFUSED');
  assert.equal(r.up, false);
  assert.deepEqual(await conclude({ host: '127.0.0.1', result: r }), [], 'conclude emits nothing for a run with no answer (as before)');
  // S-2, the re-label DRIVEN through the REAL concluder. plugins/result_concluder.mjs's fallbackRecord re-labels a row whose
  // probe_info matches /refused|ECONNREFUSED/ as a CLOSED service, but only on its fallback path. 010's adapter returns [],
  // which is a result, so the concluder takes the adapter path: no service from 010, and the row goes to evidence as it is.
  const { default: concluder } = await import('../plugins/result_concluder.mjs');
  const c = await concluder.run([{ id: '010', name: webapp.name, result: r }]);
  assert.deepEqual(c.services, [], 'S-2: no service from 010 — the re-label is never reached');
  const rowsAt = r.data.filter((d) => d.probe_port === port);
  assert.ok(rowsAt.length >= 1 && rowsAt.every((d) => d.probe_info === 'Webapp detect error: target request failed (ECONNREFUSED)'), 'the premise: every row for the port carries the coded text (one per scheme tried)');
  assert.deepEqual(c.evidence.filter((e) => e.port === port).map((e) => e.info), rowsAt.map((d) => d.probe_info), 'S-2: each row reaches evidence, its text unchanged');
  // Positive control: the SAME result under an id with no adapter reaches fallbackRecord, and the re-label does fire on this
  // text — so "never reached" above is a statement about the path, not about a regex that cannot match.
  // fallbackRecord reads the FIRST row only: here the default https:443 attempt, refused at the port the double routed it to.
  const first = r.data.find(Boolean);
  assert.equal(first.probe_info, 'Webapp detect error: target request failed (ECONNREFUSED)', 'the premise: the first row carries the coded text');
  const f = await concluder.run([{ id: '9010', name: 'no adapter', result: r }]);
  assert.deepEqual(f.services.map((x) => [x.port, x.status]), [[first.probe_port, 'closed']], 'positive control: on the fallback path the row is re-labelled closed');
});

test('(A4) a redirect refused or unreadable is recorded as a FIXED text: no Location, no host, no URL, never a throw', { timeout: 20000 }, async () => {
  const C = 'loc-canary-55';
  const cases = [
    [`http://169.254.169.254/${C}`, 'Webapp detect error: redirect refused by the SSRF guard'],
    [`ftp://127.0.0.1/${C}`, 'Webapp detect error: redirect refused: only http and https hops are followed'],
    [`http://[${C}`, 'Webapp detect error: redirect refused: the Location is not a URL'],
  ];
  for (const [location, want] of cases) {
    const s = await serve(() => ({ status: 302, headers: { location } }));
    try {
      const r = await run(s.port);
      assert.equal(rowFor(r, s.port).probe_info, want, location);
      assert.ok(!text(r).includes(C), `the Location is nowhere: ${location}`);
    } finally { await s.close(); }
  }
  let n = 0;
  const loop = await serve(() => ({ status: 302, headers: { location: `/${C}-${n++}` } }));
  try {
    const r = await run(loop.port);
    assert.equal(rowFor(r, loop.port).probe_info, 'Webapp detect error: redirect limit (5 hops) reached');
    assert.ok(!text(r).includes(C));
  } finally { await loop.close(); }
});

// ── W-b (EE VERDICT-v475): a Location carrying credentials ─────────────────────────────────────────────────────────────
// The refusal is the plugin's own (:150), ahead of the waist's TypeError for a URL with credentials: a userinfo canary, in
// the username and in the password, is in no thrown message, row, result, gap or conclude output, and the Location's host
// receives nothing. Positive control: the same canary in a Server header of a plain reply DOES reach the result, so the
// absence above is a reading. The report half rides with the C4-R3 artifact legs.
test('(W-b) a Location carrying credentials is refused with a FIXED text and never followed; its userinfo is in no thrown message, row, result, gap or conclude output; positive control: the canary in a Server header reaches the result', { timeout: 20000 }, async () => {
  const C = 'cred-canary-77';
  const L = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  try {
    for (const userinfo of [C, `u:${C}`]) {
      const s = await serve(() => ({ status: 302, headers: { location: `http://${userinfo}@127.0.0.1:${L.port}/` } }));
      try {
        const r = await run(s.port, [L.port]).catch((e) => assert.fail(`never a throw (${String(e?.message).includes(C) ? 'and its message CARRIES the canary' : e?.message})`));
        assert.equal(rowFor(r, s.port)?.probe_info, 'Webapp detect error: redirect refused: a Location carrying credentials is not followed', userinfo);
        assert.ok(!text(r).includes(C), `the userinfo is in no row, result or gap: ${userinfo}`);
        assert.ok(!text(await conclude({ host: '127.0.0.1', result: r })).includes(C), `nor in conclude's output: ${userinfo}`);
      } finally { await s.close(); }
    }
    assert.equal(L.seen.length, 0, 'the hop was never followed: the Location\'s host received nothing');
    const p = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html', server: C }, body: WP }));
    try { assert.ok(text(await run(p.port)).includes(C), 'positive control: the canary in a Server header reaches the result'); }
    finally { await p.close(); }
  } finally { await L.close(); }
});

// ── v388 items 12, 13: the User-Agent is byte-identical; the method set is {GET} ─────────────────────────────────────
test('(RULINGS-v388 12, 13) the User-Agent arrives byte-identical; every method the file sends is GET, by its literals and by what the server received', { timeout: 15000 }, async () => {
  const s = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: WP }));
  try {
    await run(s.port);
    assert.ok(s.seen.length > 0);
    assert.deepEqual([...new Set(s.seen.map((q) => q.headers['user-agent']))], [UA]);
    assert.deepEqual([...new Set(s.seen.map((q) => q.method))], ['GET']);
    const literals = [...SRC.matchAll(/\bmethod:\s*([^,}\n]+)/g)].map((m) => m[1].trim());
    assert.deepEqual([...new Set(literals)], ["'GET'"], `every method: value is the literal 'GET' (${literals})`);
  } finally { await s.close(); }
});
