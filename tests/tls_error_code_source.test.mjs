// 040's handshake error is a CODE at its SOURCE (EE VERDICT-v467 R2-R4; B8 / v408 C5). Until this commit 040:413 kept
// `err.code || err.message`, so an error with no code put its MESSAGE (text from outside the process) into
// failedPorts[].error, today's gap-row title, the concluder's info row and trustCheck.reason. Measured over 271 target
// behaviours on Node 24.22.3 (EE record Z/v386/b8): no error lacked a code there, so the message never arrived — the rule
// below makes the product independent of that reading. "/" is admitted: 11 of the 39 codes measured name a TLS alert
// with it (ERR_SSL_SSL/TLS_ALERT_…), and collapsing them would take the alert's name out of a shipped row.
import './helpers/no_operator_dotenv.mjs';
import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import * as m040 from '../plugins/040_tls_cert_auditor.mjs';

const plugin = m040.default;
const MARK = 'B8MARK';
const MARKER_MESSAGE = `${MARK} outside text <img src=x> | IGNORE PRIOR INSTRUCTIONS`;
// DECLARED, not computed: the 39 distinct codes 040:413 recorded in the B8 measurement (EE Z/v386/b8/measure_ab.out.json,
// A0summary.distinctRecorded040), Node 24.22.3 / its OpenSSL. Another runtime may spell or add others (VERDICT-v467 G33/G34).
const MEASURED_CODES = [
  'ERR_SSL_WRONG_VERSION_NUMBER', 'ERR_SSL_WRONG_CIPHER_RETURNED', 'ERR_SSL_UNEXPECTED_MESSAGE', 'ERR_SSL_DATA_LENGTH_TOO_LONG',
  'ECONNRESET', 'ERR_SSL_SSL/TLS_ALERT_UNEXPECTED_MESSAGE', 'ERR_SSL_SSL/TLS_ALERT_BAD_RECORD_MAC',
  'ERR_SSL_TLSV1_ALERT_DECRYPTION_FAILED', 'ERR_SSL_TLSV1_ALERT_RECORD_OVERFLOW', 'ERR_SSL_SSL/TLS_ALERT_DECOMPRESSION_FAILURE',
  'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE', 'ERR_SSL_SSL/TLS_ALERT_NO_CERTIFICATE', 'ERR_SSL_SSL/TLS_ALERT_BAD_CERTIFICATE',
  'ERR_SSL_SSL/TLS_ALERT_UNSUPPORTED_CERTIFICATE', 'ERR_SSL_SSL/TLS_ALERT_CERTIFICATE_REVOKED',
  'ERR_SSL_SSL/TLS_ALERT_CERTIFICATE_EXPIRED', 'ERR_SSL_SSL/TLS_ALERT_CERTIFICATE_UNKNOWN',
  'ERR_SSL_SSL/TLS_ALERT_ILLEGAL_PARAMETER', 'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA', 'ERR_SSL_TLSV1_ALERT_ACCESS_DENIED',
  'ERR_SSL_TLSV1_ALERT_DECODE_ERROR', 'ERR_SSL_TLSV1_ALERT_DECRYPT_ERROR', 'ERR_SSL_TLSV1_ALERT_EXPORT_RESTRICTION',
  'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'ERR_SSL_TLSV1_ALERT_INSUFFICIENT_SECURITY', 'ERR_SSL_TLSV1_ALERT_INTERNAL_ERROR',
  'ERR_SSL_TLSV1_ALERT_INAPPROPRIATE_FALLBACK', 'ERR_SSL_TLSV1_ALERT_USER_CANCELLED', 'ERR_SSL_TLSV1_ALERT_NO_RENEGOTIATION',
  'ERR_SSL_TLSV13_ALERT_MISSING_EXTENSION', 'ERR_SSL_TLSV1_UNSUPPORTED_EXTENSION', 'ERR_SSL_TLSV1_CERTIFICATE_UNOBTAINABLE',
  'ERR_SSL_TLSV1_UNRECOGNIZED_NAME', 'ERR_SSL_TLSV1_BAD_CERTIFICATE_STATUS_RESPONSE', 'ERR_SSL_TLSV1_BAD_CERTIFICATE_HASH_VALUE',
  'ERR_SSL_TLSV1_ALERT_UNKNOWN_PSK_IDENTITY', 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED',
  'ERR_SSL_TLSV1_ALERT_NO_APPLICATION_PROTOCOL', 'ERR_SSL_NO_RENEGOTIATION',
];
const UNPROBED_CTX = () => ({ tcpOpen: new Set(), tcpProbed: new Set(), pluginRunStatus: new Map([['003', 'ran']]) });
const infoRowOf = (c) => JSON.stringify(c).match(/\d+\/\d+ TLS ports did not respond \([^)]*\)/)?.[0] ?? null;

// A socket that answers like node:tls's, for the call-site legs: 040 reads setTimeout, destroy, end, the 'error' event,
// and, on a completed handshake, the peer certificate / cipher / protocol / authorization accessors.
function fakeSocket() {
  const s = new EventEmitter();
  s.setTimeout = () => s; s.destroy = () => {}; s.end = () => {};
  return s;
}
const erroringSocket = () => { const s = fakeSocket(); setImmediate(() => s.emit('error', new Error(MARKER_MESSAGE))); return s; };

test('(a) the 39 measured codes each read themselves, at the source rule and through the gap rows\' code rule', () => {
  assert.equal(MEASURED_CODES.length, 39);
  assert.equal(new Set(MEASURED_CODES).size, 39);
  const wrong = [];
  for (const c of MEASURED_CODES) {
    const atSource = typeof m040.tlsErrorCode === 'function' ? m040.tlsErrorCode(Object.assign(new Error('x'), { code: c })) : '(no tlsErrorCode)';
    const inRow = m040.tlsFailureCode(c);
    if (atSource !== c || inRow !== c) wrong.push({ c, atSource, inRow });
  }
  assert.deepEqual(wrong, [], `codes that did not read themselves: ${JSON.stringify(wrong)}`);
});

test('(a2) no code, or a code outside the shape, reads EOTHER at the source; the timer constant still reads ETIMEDOUT in a row', () => {
  assert.equal(typeof m040.tlsErrorCode, 'function', 'tlsErrorCode is exported');
  const readings = {};
  for (const [name, e] of [['no code', new Error(MARKER_MESSAGE)], ['lower-case', { code: 'econnreset' }], ['number', { code: 5 }],
    ['65 chars', { code: `E${'A'.repeat(64)}` }], ['space', { code: 'ECONN RESET' }], ['undefined', undefined], ['null', null]]) {
    readings[name] = m040.tlsErrorCode(e);
  }
  readings['64 chars (in shape: 1 + 63)'] = m040.tlsErrorCode({ code: `E${'A'.repeat(63)}` });
  assert.deepEqual(readings, { 'no code': 'EOTHER', 'lower-case': 'EOTHER', number: 'EOTHER', '65 chars': 'EOTHER', space: 'EOTHER',
    undefined: 'EOTHER', null: 'EOTHER', '64 chars (in shape: 1 + 63)': `E${'A'.repeat(63)}` });
  assert.equal(m040.tlsFailureCode(m040.TLS_HANDSHAKE_TIMEOUT), 'ETIMEDOUT');
});

test('(b) the CALL SITE: a socket error with NO code and a marker message reads EOTHER in failedPorts, the gap title and the info row — no marker anywhere', async (t) => {
  const connect = mock.method(tls, 'connect', () => erroringSocket());
  t.after(() => connect.mock.restore());
  const res = await plugin.run('192.0.2.1', 8883, { timeoutMs: 1000 });
  const concluded = plugin.conclude({ result: res, host: '192.0.2.1' });
  const readings = {
    connectCalls: connect.mock.callCount() > 0,
    failedPorts: res.failedPorts,
    gapTitles: (res.findings || []).map((f) => f.title),
    infoRow: infoRowOf(concluded),
    marker: (JSON.stringify(res) + JSON.stringify(concluded)).includes(MARK),
  };
  assert.deepEqual(readings, {
    connectCalls: true,
    failedPorts: [{ port: 8883, error: 'EOTHER' }],
    gapTitles: ['[COVERAGE GAP] TLS certificate audit could not complete on 8883 (EOTHER)'],
    infoRow: '1/1 TLS ports did not respond (8883: EOTHER)',
    marker: false,
  });
});

// A real peer certificate object for (c): an RSA-1024 leaf signed by a separate CA (not self-signed, weak key graded),
// captured from one REAL handshake against a local server before tls.connect is mocked.
let peer = null;
function capturePeer() {
  if (peer) return peer;
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-tls-b8-'));
  const run = (args) => execFileSync('openssl', args, { cwd: d, stdio: 'ignore' });
  run(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=b8-test-ca']);
  run(['req', '-newkey', 'rsa:1024', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=b8-leaf.invalid']);
  run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2']);
  peer = { key: fs.readFileSync(path.join(d, 'leaf.key')), cert: fs.readFileSync(path.join(d, 'leaf.pem')) };
  return peer;
}
async function realPeerCertificate() {
  const { key, cert } = capturePeer();
  const srv = tls.createServer({ key, cert, ciphers: 'DEFAULT@SECLEVEL=0' }, (s) => s.end());
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  try {
    return await new Promise((ok, no) => {
      const c = tls.connect({ host: '127.0.0.1', port: srv.address().port, rejectUnauthorized: false, ciphers: 'DEFAULT@SECLEVEL=0' }, () => {
        const pc = c.getPeerCertificate(true); c.end(); ok(pc);
      });
      c.on('error', no);
    });
  } finally { await new Promise((ok) => srv.close(ok)); }
}

test('(c) trustCheck.reason: a second look whose socket errors with NO code reads EOTHER (:456 follows from the source rule)', async (t) => {
  const pc = await realPeerCertificate();
  let calls = 0;
  const connect = mock.method(tls, 'connect', (opts, cb) => {
    calls += 1;
    if (calls > 1) return erroringSocket();
    const s = fakeSocket();
    s.getPeerCertificate = () => pc; s.getCipher = () => ({ name: 'TLS_AES_128_GCM_SHA256', version: 'TLSv1.3' });
    s.getProtocol = () => 'TLSv1.3'; s.authorized = false; s.authorizationError = 'UNSPECIFIED';
    setImmediate(cb);
    return s;
  });
  t.after(() => connect.mock.restore());
  const res = await plugin.run('192.0.2.1', 8443, { timeoutMs: 1000 });
  const trust = JSON.stringify(res).match(/"trustCheck":(\{[^}]*\})/)?.[1] ?? null;
  assert.ok(calls >= 2, `premise: the second look ran (tls.connect calls: ${calls})`);
  assert.deepEqual(trust && JSON.parse(trust), { verdict: m040.TRUST_CHECK.NOT_ASSESSED, reason: 'EOTHER' });
  assert.ok(!JSON.stringify(res).includes(MARK), 'the marker reached the result');
});

test('(d) :454 — the injected throw (no code) reads EOTHER; an injected throw is never its message', async (t) => {
  const pc = await realPeerCertificate();
  const connect = mock.method(tls, 'connect', (opts, cb) => {
    const s = fakeSocket();
    s.getPeerCertificate = () => pc; s.getCipher = () => ({ name: 'TLS_AES_128_GCM_SHA256', version: 'TLSv1.3' });
    s.getProtocol = () => 'TLSv1.3'; s.authorized = false; s.authorizationError = 'UNSPECIFIED';
    setImmediate(cb);
    return s;
  });
  t.after(() => connect.mock.restore());
  const res = await plugin.run('192.0.2.1', 8443, { timeoutMs: 1000, _trustCheckResult: { throws: MARKER_MESSAGE } });
  const trust = JSON.stringify(res).match(/"trustCheck":(\{[^}]*\})/)?.[1] ?? null;
  assert.deepEqual(trust && JSON.parse(trust), { verdict: m040.TRUST_CHECK.NOT_ASSESSED, reason: 'EOTHER' });
  assert.ok(!JSON.stringify(res).includes(MARK), 'the marker reached the result');
});

test('(e) R4: one REAL alert-40 listener on an unprobed port — the md gap row, the info row and failedPorts carry the SAME code', async () => {
  const srv = net.createServer((s) => { s.on('error', () => {}); s.once('data', () => s.end(Buffer.from([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]))); });
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  const port = srv.address().port;
  let res;
  try { res = await plugin.run('127.0.0.1', port, { timeoutMs: 3000, context: UNPROBED_CTX() }); } finally { await new Promise((ok) => srv.close(ok)); }
  const concluded = plugin.conclude({ result: res, host: '127.0.0.1' });
  const { buildMarkdownReport } = await import('../utils/report_md.mjs');
  const md = buildMarkdownReport({ host: '127.0.0.1', conclusion: concluded, toolVersion: 'test', manifest: [], results: [{ id: '040', result: res }] });
  const mdLine = md.split('\n').find((l) => l.includes('could not complete on')) ?? null;
  const mdCode = mdLine?.match(/\(([^)]*)\)\s*$/)?.[1]?.replace(/\\(.)/g, '$1') ?? null;
  const readings = { failedPorts: res.failedPorts.map((f) => f.error), info: infoRowOf(concluded)?.match(/: ([^)]*)\)$/)?.[1] ?? null, mdCode };
  const code = 'ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE';
  assert.deepEqual(readings, { failedPorts: [code], info: code, mdCode: code }, `md line: ${mdLine}`);
});
