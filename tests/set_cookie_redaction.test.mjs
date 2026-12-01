// tests/set_cookie_redaction.test.mjs
// 1.3.0 — a scanned service's Set-Cookie VALUES never reach a record, an artifact or an AI prompt (the audit seat's
// ruling (A), at BOTH seams, the SNMP precedent).
//
// THE FINDING: the HTTP probe's (006) banner picked `set-cookie` among its fingerprinting headers since CE v0.1.3, so a
// scanned service's live session token reached the raw result and the scan artifacts; since 1.3.0 (a4) its adapter also
// puts that banner and the evidence rows on the service record, so it reached the conclusion and — the AI redactor did not
// know cookies — the AI prompt. The cookie NAME fingerprints a framework (PHPSESSID, JSESSIONID); the VALUE is the
// target's secret. Same for a Location header's query string, which can carry an SSO ticket or an OAuth code.
//
// PRODUCER seam: a REAL loopback server and a REAL 006 run, asserted on the result, the record, its evidence rows and the
// conclusion. 006 picks its scheme by port 80 / 443, so the suite's one destination double (tests/helpers/
// destination_double.mjs, EE VERDICT-v475 ADDENDUM-1) connects that ask to the listener; nothing else about it changes.
// The webapp detector (010) reflected its headers the same way — `set-cookie` and `location` verbatim in its banner — and
// takes the same producer fix (the next Community release after 1.0.0): its PRODUCER seam drives the REAL 010 run against a
// REAL loopback server (EE Z-1 item 5: 010 sends through the target HTTP waist, utils/target_http.mjs, not `fetch`), the
// listener's port given as an added --ports port; the default https:443 and http:80 asks go to a port the test opened and
// closed (the double), never to the machine's own :443/:80. The server sends TWO Set-Cookie lines, as a real server does
// (ADDENDUM-1 S-2, S-3); a folded line holding both cookies, as an intermediary can produce, is its own leg (S-4).
// REDACTOR seam: redactSensitiveForAI over 006-shaped and 010-shaped records — so the AI path holds even where a producer
// does not.
import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { installDestinationDouble, closedPort, makeCert } from './helpers/destination_double.mjs';
import probe from '../plugins/http_probe.mjs';
import webapp from '../plugins/webapp_detector.mjs';
import concluder from '../plugins/result_concluder.mjs';
import { setCookieValues } from '../utils/cookie_redaction.mjs';

const { redactSensitiveForAI } = await import('../cli.mjs');
const SECRETS = ['session-secret-1', 'theme-secret-2', 'ticket-secret-3'];
const leaks = (x) => SECRETS.filter((v) => JSON.stringify(x).includes(v));

let tls = null;
let certDir = null;
before(() => {
  certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-cookie-'));
  tls = makeCert(certDir, 'c', { ips: ['127.0.0.1'], names: ['localhost'] });   // 006 runs with insecureHttps
});
after(() => fs.rmSync(certDir, { recursive: true, force: true }));

async function realRun(port) {
  const handler = (req, res) => {
    res.writeHead(302, { 'Set-Cookie': [`PHPSESSID=${SECRETS[0]}; Path=/; HttpOnly`, `theme=${SECRETS[1]}`],
      Location: `https://sso.example/login?ticket=${SECRETS[2]}#top`, Server: 'loopback', Allow: 'GET, OPTIONS' });
    res.end();
  };
  const srv = port === 443 ? https.createServer(tls, handler) : http.createServer(handler);
  const methods = [];
  srv.on('request', (req) => methods.push(req.method));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const d = installDestinationDouble({ routes: { [`127.0.0.1:${port}`]: srv.address().port } });
  try {
    let result;
    try { result = await probe.run('127.0.0.1', port, { insecureHttps: true }); } finally { d.restore(); }
    const conclusion = await concluder.run([{ id: '006', name: 'HTTP Probe', result }]);
    return { result, conclusion, record: conclusion.services.find((s) => s.port === port), methods, asked: d.asked };
  } finally {
    await new Promise((r) => srv.close(r));
  }
}

// ── PRODUCER ──────────────────────────────────────────────────────────────────────────────────────────────────────────
for (const port of [80, 443]) {
  test(`(fourth quadrant, first) port ${port}: the cookie NAMES and the redirect PATH survive — the fingerprint is kept`, { timeout: 20000 }, async () => {
    const { record, methods, asked } = await realRun(port);
    assert.deepEqual([...methods].sort(), ['GET', 'OPTIONS'], 'the listener read the real path: GET and OPTIONS');
    assert.ok(asked.length >= 1 && asked.every((a) => a.host === '127.0.0.1' && a.port === port), `006 asked 127.0.0.1:${port} and nothing else: ${JSON.stringify(asked)}`);
    assert.match(record.banner, /set-cookie: PHPSESSID=<redacted>; Path=\/; HttpOnly/);
    assert.match(record.banner, /set-cookie: theme=<redacted>/);
    assert.match(record.banner, /location: https:\/\/sso\.example\/login\?<redacted>/);
  });

  test(`port ${port}: no cookie VALUE and no Location query reaches the result, the record, its evidence or the conclusion`, { timeout: 20000 }, async () => {
    const { result, conclusion, record } = await realRun(port);
    assert.deepEqual(leaks(result), [], 'the raw result (what the artifacts are written from)');
    assert.deepEqual(leaks(record), [], 'the service record, banner and evidence rows');
    assert.deepEqual(leaks(conclusion), [], 'the whole conclusion');
  });
}

// ── PRODUCER: the webapp detector (010) ────────────────────────────────────────────────────────────────────────────────
// 010 keeps the LAST Set-Cookie line (RULINGS-v472 W5, "the last value as today"; tests/webapp_detector_waist.test.mjs).
// "As today" is MEASURED, not assumed (EE VERDICT-v475 ADDENDUM-1 S-1): 79f561a's 010 under fetch, against a real listener
// sending two lines, put `set-cookie: theme=<redacted>; Path=/` alone in its banner — the first cookie's name nowhere —
// byte-identical to the waist's (Z/v391/webapp/s1). The env 010 reads is scrubbed around the run.
const WEBAPP_ENV = ['WAPPALYZER_TIMEOUT_MS', 'HTTP_EXTRA_HEADERS', 'NSA_ALLOW_ALL_HOSTS'];
const TWO_LINES = [`PHPSESSID=${SECRETS[0]}; Path=/; HttpOnly`, `theme=${SECRETS[1]}; Path=/`];
const FOLDED = `PHPSESSID=${SECRETS[0]}; Path=/; HttpOnly, theme=${SECRETS[1]}; Path=/`;
async function webappRun(setCookie) {
  const requests = [];
  const wire = [];   // the Set-Cookie lines node:http WROTE (res._header): the positive control that the secrets were sent
  const srv = http.createServer((req, res) => {
    requests.push(req.url);
    res.writeHead(200, { 'content-type': 'text/html', server: 'nginx/1.25', 'x-powered-by': 'PHP/8.2',
      'set-cookie': setCookie, location: `https://sso.example/login?ticket=${SECRETS[2]}` });
    wire.push(...res._header.split('\r\n').filter((l) => /^set-cookie:/i.test(l)));
    res.end('<html><head><title>x</title></head><body>ok</body></html>');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const L = srv.address().port;
  const shut = await closedPort();
  const prior = Object.fromEntries(WEBAPP_ENV.map((k) => [k, process.env[k]]));
  for (const k of WEBAPP_ENV) delete process.env[k];
  const d = installDestinationDouble({ routes: { '127.0.0.1:443': shut, '127.0.0.1:80': shut, [`127.0.0.1:${L}`]: L } });
  try {
    const result = await webapp.run('127.0.0.1', 0, { ports: String(L) });
    d.restore();
    const conclusion = await concluder.run([{ id: '010', name: 'Webapp Detector', result }]);
    return { result, conclusion, requests, wire, asked: d.asked, L };
  } finally {
    d.restore();
    for (const [k, v] of Object.entries(prior)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
  }
}
const bannerOf = (result) => result.data.find((r) => r.response_banner)?.response_banner ?? '';
test('(fourth quadrant, first) 010, TWO Set-Cookie lines: the LAST cookie\'s name, the redirect PATH and the server string survive; the first cookie\'s name is not in the banner (a LIMIT, stated)', { timeout: 20000 }, async () => {
  const { result, requests, wire, asked, L } = await webappRun(TWO_LINES);
  assert.deepEqual(requests, ['/'], 'the real server answered the run');
  assert.equal(wire.length, 2, 'positive control: the listener wrote two Set-Cookie lines');
  assert.deepEqual(asked, [{ host: '127.0.0.1', port: 443 }, { host: '127.0.0.1', port: 80 }, { host: '127.0.0.1', port: L }, { host: '127.0.0.1', port: L }],
    'what 010 asked for, by value: https:443, http:80, then https and http on the added port');
  const banner = bannerOf(result);
  assert.match(banner, /set-cookie: theme=<redacted>; Path=\//);
  assert.doesNotMatch(banner, /PHPSESSID/, 'LIMIT: 010 keeps the last Set-Cookie line, so the first cookie\'s NAME is not fingerprinted (as at 79f561a)');
  assert.match(banner, /location: https:\/\/sso\.example\/login\?<redacted>/);
  assert.match(banner, /server: nginx\/1\.25/);
  assert.match(banner, /x-powered-by: PHP\/8\.2/);
});
test('010, TWO Set-Cookie lines: neither cookie VALUE and no Location query reaches its result or the conclusion', { timeout: 20000 }, async () => {
  const { result, conclusion, requests, wire } = await webappRun(TWO_LINES);
  assert.ok(requests.length === 1 && result.up === true, 'positive control: the reply carrying the secrets was read');
  assert.ok(wire.some((l) => l.includes(SECRETS[0])) && wire.some((l) => l.includes(SECRETS[1])), 'positive control: the listener sent BOTH values');
  assert.deepEqual(leaks(result), [], 'the raw result');
  assert.deepEqual(leaks(conclusion), [], 'the whole conclusion');
  assert.deepEqual(setCookieValues(result), []);
  assert.deepEqual(setCookieValues(conclusion), []);
});
test('010, ONE folded Set-Cookie line holding both cookies (as an intermediary can produce): both NAMES reach the banner, neither VALUE anything', { timeout: 20000 }, async () => {
  const { result, conclusion, wire } = await webappRun(FOLDED);
  assert.equal(wire.length, 1, 'positive control: one Set-Cookie line on the wire');
  assert.ok(wire[0].includes(SECRETS[0]) && wire[0].includes(SECRETS[1]), 'positive control: it carries BOTH values');
  assert.match(bannerOf(result), /set-cookie: PHPSESSID=<redacted>; Path=\/; HttpOnly, theme=<redacted>; Path=\//);
  assert.deepEqual(leaks(result), [], 'the raw result: redaction reaches the SECOND value of the folded line');
  assert.deepEqual(leaks(conclusion), [], 'the whole conclusion');
  assert.deepEqual(setCookieValues(result), []);
});

// ── REDACTOR ──────────────────────────────────────────────────────────────────────────────────────────────────────────
test('the AI redactor removes Set-Cookie values from a 006-shaped and a 010-shaped record, banner and evidence alike — names kept', () => {
  const s006 = { port: 443, banner: `200 OK\r\nserver: x\r\nset-cookie: PHPSESSID=${SECRETS[0]}; Path=/`,
    evidence: [{ response_banner: `200 OK\r\nset-cookie: theme=${SECRETS[1]}` },
      // Node lowercases header names, so no producer emits this spelling — a hand-shaped or composed string could, and
      // the redactor's match is case-insensitive for it (the audit seat's surviving mutant, /gi → /g).
      { probe_info: `relayed: SET-COOKIE: up=${SECRETS[2]}` }] };
  // 010 joins its banner lines with a literal backslash-r-backslash-n, and fetch merges several cookies into one value.
  const s010 = { port: 80, banner: `200\\r\\nserver: x\\r\\nset-cookie: sid=${SECRETS[0]}; Path=/, lang=${SECRETS[1]}; Expires=Wed, 21 Oct 2026 07:28:00 GMT\\r\\nx-powered-by: php, build=7` };
  const out = redactSensitiveForAI({ host: 'x', summary: '', services: [s006, s010], evidence: [] }, 'x');
  assert.deepEqual(leaks(out), [], JSON.stringify(out));
  const text = JSON.stringify(out);
  for (const name of ['PHPSESSID=<redacted>', 'theme=<redacted>', 'sid=<redacted>', 'lang=<redacted>']) assert.ok(text.includes(name), `${name} kept`);
  assert.ok(text.includes('Expires=Wed, 21 Oct 2026'), 'a cookie attribute is not a value to redact');
  assert.ok(text.includes('x-powered-by: php, build=7'), 'the line after a Set-Cookie line is left alone — 010 ends lines with a literal \\r\\n');
});

// ── CENSUS SIBLING: no set-cookie VALUE on any record any adapter lands ──────────────────────────────────────────────
test('setCookieValues finds an unredacted value anywhere in a structure, and nothing in a redacted one', () => {
  assert.deepEqual(setCookieValues({ a: [{ b: `set-cookie: sid=${SECRETS[0]}` }] }), [`sid=${SECRETS[0]}`], 'positive control: a planted value is found');
  assert.deepEqual(setCookieValues({ banner: 'set-cookie: sid=<redacted>; Path=/' }), []);
});
