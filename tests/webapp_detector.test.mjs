// tests/webapp_detector.test.mjs
// Run with: npm test  (node --test)
//
// EE Z-1 item 5: 010 sends through the target HTTP waist (utils/target_http.mjs), never the global fetch, so these legs drive
// the REAL plugin against REAL loopback servers. No leg depends on a port it does not own (EE VERDICT-v475 ADDENDUM-1 D-5):
// the suite's one destination double (tests/helpers/destination_double.mjs) connects every (address, port) a leg gives it to
// a listener the test owns, or to a port the test opened and closed for a refusal, and refuses any other ask before a socket
// opens. It changes the destination and nothing else — Host, SNI and the TLS identity check are node's own, against the
// address 010 ASKED for — and records every (address, port) asked, which the legs assert by value (D-4). So the --ports legs
// scan 203.0.113.60 again, as they did over the fetch stub, and assert what 010 asked for. An HTTPS listener the waist must
// TRUST presents a throwaway certificate naming the asked address, added to the default CA set for that leg only (the waist
// accepts no TLS override).

import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { installDestinationDouble, closedPort, makeCert, withTrustedCa } from './helpers/destination_double.mjs';

import webappDetector, { conclude } from '../plugins/webapp_detector.mjs';
import { detectFromHtml } from '../plugins/webapp_detector.mjs';
import { requestTarget } from '../utils/target_http.mjs';

// --- env the plugin reads, scrubbed around every leg ---------------------------
const ENV = ['WAPPALYZER_TIMEOUT_MS', 'HTTP_EXTRA_HEADERS', 'NSA_ALLOW_ALL_HOSTS'];
const saved = {};
let certDir = null;
const T = '203.0.113.60';  // the --ports legs' target, as over the fetch stub (a documentation address the double connects)
let TRUSTED = null;     // a certificate this file adds to the default CA set, for one leg at a time
let UNTRUSTED = null;   // a self-signed certificate nothing trusts
before(() => {
  for (const k of ENV) { saved[k] = process.env[k]; delete process.env[k]; }
  certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-010-'));
  TRUSTED = makeCert(certDir, 'trusted', { ips: ['127.0.0.1', T] });
  UNTRUSTED = makeCert(certDir, 'untrusted', { ips: ['127.0.0.1'] });
});
after(() => {
  for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  fs.rmSync(certDir, { recursive: true, force: true });
});

/** Run `fn` with TRUSTED in the default CA set; the set is restored whatever happens. */
const withTrusted = (fn) => withTrustedCa(TRUSTED.cert, fn);

// --- helpers ---------------------------------------------------------------

function wpHtml() {
  return `<!doctype html>
<html><head>
<meta name="generator" content="WordPress 6.5.2"/>
<link rel="stylesheet" href="/wp-includes/css/style.css">
<script src="/wp-includes/js/wp-emoji.js"></script>
</head><body>ok</body></html>`;
}

function joomlaHtml() {
  return `<!doctype html>
<html><head>
<meta name="generator" content="Joomla! - Open Source Content Management"/>
</head><body>ok</body></html>`;
}

/** The request handler every listener here uses: records each request, answers `reply(req)` (a 404 when null). */
function recorder(reply, seen) {
  return (req, res) => {
    seen.push({ method: req.method, url: req.url, headers: { ...req.headers } });
    req.resume();
    const r = reply(req) ?? { status: 404, headers: { 'content-type': 'text/plain' }, body: 'not found' };
    res.writeHead(r.status, r.headers ?? {});
    res.end(r.body ?? '');
  };
}

/** A real listener on 127.0.0.1: plain HTTP, or HTTPS with `creds`. Records every request and counts every connection. */
async function serve(reply, creds = null) {
  const seen = [];
  let connections = 0;
  const server = creds ? https.createServer(creds, recorder(reply, seen)) : http.createServer(recorder(reply, seen));
  server.on('connection', () => { connections++; });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { port: server.address().port, seen, connections: () => connections,
    close: () => new Promise((ok) => { server.closeAllConnections?.(); server.close(ok); }) };
}

/** ONE port that speaks TLS (with `creds`) to a client that opens with a TLS handshake and plain HTTP to any other. */
async function serveDual(creds, reply) {
  const tlsSeen = [];
  const plainSeen = [];
  const secure = https.createServer(creds, recorder(reply, tlsSeen));
  const plain = http.createServer(recorder(reply, plainSeen));
  const sockets = new Set();
  const server = net.createServer({ pauseOnConnect: true }, (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.once('readable', () => {
      const first = sock.read(1);
      if (!first) { sock.destroy(); return; }
      sock.unshift(first);
      (first[0] === 0x16 ? secure : plain).emit('connection', sock);
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  return { port: server.address().port, tlsSeen, plainSeen,
    close: () => new Promise((ok) => { for (const s of sockets) s.destroy(); server.close(ok); }) };
}

// Utility: find an app by name (case-insensitive) inside result.apps
function hasApp(result, name) {
  const apps = Array.isArray(result?.apps) ? result.apps : [];
  return apps.some(a => new RegExp(name, 'i').test(String(a?.name || a?.label || '')));
}
/** The URLs a run TRIED, in order: the plugin writes one data row per candidate URL it tried. */
const tried = (res) => res.data.map((d) => [d.probe_protocol, d.probe_port]);
/**
 * One 010 run at `host` under the destination double: `routes` maps `port → 127.0.0.1 port` for `host`; every default
 * (443, 80) not routed goes to a port the test opened and closed. Returns the result and every (address, port) 010 asked.
 */
async function run(host, port, ports, routes = {}) {
  const shut = await closedPort();
  const table = { [`${host}:443`]: shut, [`${host}:80`]: shut };
  for (const [p, to] of Object.entries(routes)) table[`${host}:${p}`] = to;
  const d = installDestinationDouble({ routes: table });
  try {
    const res = await webappDetector.run(host, port, ports === undefined ? {} : { ports });
    return { res, asked: d.asked.map((a) => `${a.host}:${a.port}`) };
  } finally { d.restore(); }
}

// --- tests -----------------------------------------------------------------

test('webapp_detector: falls back to HTTP and detects WordPress', { timeout: 20000 }, async (t) => {
  // One port: its HTTPS side presents a self-signed certificate (the waist verifies, so https fails), its HTTP side serves
  // a WordPress page with nginx and PHP headers.
  const site = await serveDual(UNTRUSTED, () => ({ status: 200,
    headers: { 'server': 'nginx', 'content-type': 'text/html', 'x-powered-by': 'PHP/8.1.0' }, body: wpHtml() }));
  try {
    const { res, asked } = await run('127.0.0.1', 0, String(site.port), { [site.port]: site.port });
    assert.deepEqual(asked, ['127.0.0.1:443', '127.0.0.1:80', `127.0.0.1:${site.port}`, `127.0.0.1:${site.port}`]);
    assert.equal(res.up, true, 'result.up should be true when HTTP fallback works');

    // Must report apps and include WordPress
    assert.ok(Array.isArray(res.apps), 'result.apps should be an array');
    assert.equal(hasApp(res, 'WordPress'), true, 'apps should include WordPress');

    // Should have at least one data row marking HTTP probe
    assert.ok(Array.isArray(res.data) && res.data.length > 0, 'result.data present');
    const httpsRow = res.data.find(d => d.probe_protocol === 'https' && d.probe_port === site.port);
    assert.equal(httpsRow?.error_code, 'DEPTH_ZERO_SELF_SIGNED_CERT', 'the HTTPS attempt failed on its certificate');
    // The detecting row, picked by what it HAS — its protocol and the listener's port (ADDENDUM-1, W-e) — never by an absence.
    const row = res.data.find(d => d.probe_protocol === 'http' && d.probe_port === site.port);
    assert.ok(row, 'expected an HTTP data row on the same port as the failed HTTPS (fallback)');
    assert.equal(row.error_code, undefined, 'and it carries no error');
    assert.match(row.response_banner ?? '', /^200/, 'and it carries the reply');
    assert.equal(site.plainSeen.length, 1, 'the HTTP request reached the server');
  } finally {
    await site.close();
  }
});

test('webapp_detector: prefers HTTPS and detects Joomla', { timeout: 20000 }, async (t) => {
  // One port that answers Joomla over HTTPS (a certificate the waist trusts in this leg) AND over plain HTTP — HTTP would
  // also work, but the HTTPS answer comes first and HTTP is not needed.
  const site = await serveDual(TRUSTED, () => ({ status: 200,
    headers: { 'server': 'Apache', 'content-type': 'text/html' }, body: joomlaHtml() }));
  try {
    const { res, asked } = await withTrusted(() => run('127.0.0.1', 443, String(site.port), { [site.port]: site.port }));
    assert.deepEqual(asked, ['127.0.0.1:443', '127.0.0.1:80', `127.0.0.1:${site.port}`], 'https on the added port answered; http there was never asked');
    assert.equal(res.up, true);

    // Should detect Joomla
    assert.equal(hasApp(res, 'Joomla'), true, 'apps should include Joomla');

    // Verify it recorded HTTPS probe
    const row = res.data.find(d => d.probe_protocol === 'https' && d.probe_port === site.port);
    assert.ok(row, 'expected an HTTPS data row on the added port');
    assert.equal(row.error_code, undefined, 'and it carries no error');
    assert.match(row.response_banner ?? '', /^200/, 'and it carries the reply');
    assert.equal(site.tlsSeen.length, 1, 'the HTTPS request reached the server');
    assert.equal(site.plainSeen.length, 0, 'the HTTP side was never asked');
    const live = await requestTarget(`http://127.0.0.1:${site.port}/`, { timeoutMs: 5000 });
    assert.equal(live.status, 200, 'positive control: the HTTP side was there to answer');
  } finally {
    await site.close();
  }
});

test('conclude() emits detected apps as service records', async () => {
  const result = {
    up: true,
    apps: [
      { name: 'WordPress', version: '6.4', categories: ['CMS'] },
      { name: 'jQuery', version: '3.6.0', categories: ['JavaScript frameworks'] },
    ],
    data: [{ probe_protocol: 'https', probe_port: 443, probe_info: 'ok', response_banner: null }],
  };
  const records = await conclude({ host: '10.0.0.1', result });
  assert.equal(records.length, 2);
  assert.equal(records[0].service, 'WordPress');
  assert.equal(records[0].version, '6.4');
  assert.equal(records[0].port, 443);
  assert.equal(records[0].protocol, 'https');
  assert.equal(records[0].authoritative, false);
});

test('conclude() returns [] when result is not up', async () => {
  const records = await conclude({ host: '10.0.0.1', result: { up: false, apps: [] } });
  assert.equal(records.length, 0);
});

test('conclude() returns [] when no apps detected', async () => {
  const records = await conclude({ host: '10.0.0.1', result: { up: true, apps: [], data: [] } });
  assert.equal(records.length, 0);
});

test('webapp_detector: both HTTPS and HTTP fail → up=false and error row recorded', { timeout: 20000 }, async (t) => {
  // Both defaults go to a port the test opened and closed: both connects are refused on the wire. (The fetch-stub leg named
  // `nope.local` and threw ENOTFOUND; a real name would need a real resolver, so the target is an address.)
  const { res, asked } = await run('127.0.0.1', 0);
  assert.deepEqual(asked, ['127.0.0.1:443', '127.0.0.1:80']);
  assert.deepEqual(res.data.map((d) => d.error_code), ['ECONNREFUSED', 'ECONNREFUSED']);
  assert.equal(res.up, false, 'result.up should be false on total failure');
  assert.ok(Array.isArray(res.apps) && res.apps.length === 0, 'apps should be empty on failure');
  assert.ok(res.data.some(d => /error/i.test(String(d?.probe_info || ''))), 'should record an error row');
});

test('detectFromHtml uses the in-house fingerprinter (nginx + WordPress, no network)', async () => {
  const html = '<meta name="generator" content="WordPress 6.5"><script src="/wp-includes/a.js"></script>';
  const apps = await detectFromHtml('http://x/', html, 200, { server: 'nginx/1.25.0' });
  const names = apps.map(a => a.name);
  assert.ok(names.includes('Nginx'), 'Nginx detected');
  assert.ok(names.includes('WordPress'), 'WordPress detected');
});

// ── 1.3.0 lane 4, item 12: --ports reaches the detector in the form the CLI passes ─────────────────────────────────────
// The CLI keeps --ports as a STRING ('8443,9090/udp'); the detector read opts.ports only as an ARRAY, so the flag never
// reached it. 443 and 80 go to a port the test opened and closed, so the loop goes on to the added ports (it stops at the
// first that answers — the stated reach, item 12's ruling). What a run tried is read from the double's record of what 010
// ASKED for (by value, at the target 203.0.113.60), from its rows (one per URL tried) and from what each listener received.

test('(fourth quadrant, first) no --ports: https:443 then http:80, nothing else', { timeout: 20000 }, async () => {
  const { res, asked } = await run(T, 0);
  assert.deepEqual(asked, [`${T}:443`, `${T}:80`]);
  assert.deepEqual(tried(res), [['https', 443], ['http', 80]]);
  assert.deepEqual(res.data.map((d) => d.error_code), ['ECONNREFUSED', 'ECONNREFUSED'], 'both were tried on the wire');
});

test('the CLI STRING form reaches the detector: after 443 and 80, each added TCP port, both schemes', { timeout: 20000 }, async () => {
  const site = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: wpHtml() }), TRUSTED);
  try {
    const { res, asked } = await withTrusted(() => run(T, 0, '8443', { 8443: site.port }));
    assert.deepEqual(asked, [`${T}:443`, `${T}:80`, `${T}:8443`]);
    assert.deepEqual(tried(res), [['https', 443], ['http', 80], ['https', 8443]]);
    assert.equal(res.up, true, 'the added port answered');
    assert.equal(res.data.at(-1).probe_port, 8443);
    assert.deepEqual(site.seen.map((q) => [q.method, q.url]), [['GET', '/']], 'one request reached the added port, over HTTPS');
  } finally { await site.close(); }
});

test('a /udp port adds no URL; malformed entries are skipped (the port scanner\'s own parse)', { timeout: 20000 }, async () => {
  const site = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: wpHtml() }));
  try {
    const { res, asked } = await run(T, 0, '9090/udp,abc', { 9090: site.port });
    assert.deepEqual(asked, [`${T}:443`, `${T}:80`], 'the /udp port number was never asked for over TCP');
    assert.deepEqual(tried(res), [['https', 443], ['http', 80]]);
    assert.equal(site.connections(), 0, 'and the listener it would reach counted no connection');
    const control = await run(T, 0, '9090', { 9090: site.port });
    assert.ok(control.asked.includes(`${T}:9090`) && site.connections() > 0 && control.res.up, 'positive control: the same port given as TCP is connected to');
  } finally { await site.close(); }
});

test('the ARRAY form is ADDED to the defaults too — it used to replace them', { timeout: 20000 }, async () => {
  const site = await serve(() => null);
  try {
    const { res, asked } = await run(T, 0, [8443], { 8443: site.port });
    assert.deepEqual(asked, [`${T}:443`, `${T}:80`, `${T}:8443`, `${T}:8443`]);
    assert.deepEqual(tried(res), [['https', 443], ['http', 80], ['https', 8443], ['http', 8443]]);
    assert.deepEqual(site.seen.map((q) => q.url), ['/'], 'the plain-HTTP request reached the added port');
  } finally { await site.close(); }
});

test('the detector stops at the first URL that answers: an added port is not fetched when 443 answers (the stated reach)', { timeout: 20000 }, async () => {
  const tls443 = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: wpHtml() }), TRUSTED);
  const added = await serve(() => ({ status: 200, headers: { 'content-type': 'text/html' }, body: wpHtml() }));
  try {
    const { res, asked } = await withTrusted(() => run(T, 0, '8443', { 443: tls443.port, 8443: added.port }));
    assert.deepEqual(asked, [`${T}:443`], 'the ASKED address: https at 203.0.113.60, and nothing after');
    assert.deepEqual(tried(res), [['https', 443]]);
    assert.equal(res.up, true);
    assert.equal(tls443.seen.length, 1, 'https:443 answered');
    assert.equal(added.connections(), 0, 'the added port was never touched');
    const live = await requestTarget(`http://127.0.0.1:${added.port}/`, { timeoutMs: 5000 });
    assert.equal(live.status, 200, 'positive control: the added port was there to be fetched');
  } finally {
    await tls443.close();
    await added.close();
  }
});
