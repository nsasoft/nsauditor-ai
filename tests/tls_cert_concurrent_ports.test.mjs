// G-76 (EE VERDICT-v432 Q1 (a) + Q2, R2 and R5): 040 AUDITS ITS PORTS AT ONCE, AND A RUN THAT DID NOT RETURN IS SAID.
//
// Measured on CE 69786d1 (Z/g76-measure-v365): run() audited its ten ports ONE AFTER ANOTHER, each idle port costing one
// handshake timer, so four dropped ports cost 32 s and the manager's 30 s plugin timer took the whole result, 443's rows with
// it. conclude() then saw an envelope with neither array and wrote a sentence that said no TLS service was found — over a
// live certificate, in the raw conclusion and the HTML, and into an LLM's context through scan_host.
//
// The listeners are real sockets (a silent one accepts and sends nothing; a reset one resets; a refused port is bound and
// released; a real TLS server with a throwaway certificate). run() is driven with its port list pointed at them.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import tlsCert, { auditPorts, TLS_HANDSHAKE_TIMEOUT } from '../plugins/040_tls_cert_auditor.mjs';

const HOST = '127.0.0.1';
const PLUGIN_SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'plugins', '040_tls_cert_auditor.mjs');
const listen = (server) => new Promise((r) => server.listen(0, HOST, () => r(server.address().port)));

async function silentPort(t) { // accepts, never writes: the handshake waits for 040's own timer
  const sockets = new Set();
  const server = net.createServer((s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => {}); });
  const port = await listen(server);
  t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
  return port;
}
async function resetPort(t) {
  const server = net.createServer((s) => s.resetAndDestroy());
  const port = await listen(server);
  t.after(() => server.close());
  return port;
}
async function refusedPort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((r) => server.close(r));
  return port;
}
function certMaterial(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tls-g76-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'),
      '-days', '2', '-nodes', '-subj', '/CN=g76.test'], { stdio: 'ignore' });
  } catch {
    if (process.env.CI) assert.fail('openssl is required to build the real TLS server — refusing to skip in CI');
    return null;
  }
  return { key: fs.readFileSync(path.join(dir, 'k.pem')), cert: fs.readFileSync(path.join(dir, 'c.pem')) };
}
async function tlsPort(t) {
  const m = certMaterial(t);
  if (!m) return null;
  const server = tls.createServer({ key: m.key, cert: m.cert }, (s) => s.end());
  const port = await listen(server);
  t.after(() => server.close());
  return port;
}
const runOn = (ports, opts = {}, namedPort = 0) => tlsCert.run.call({ ...tlsCert, ports }, HOST, namedPort, { timeoutMs: 3000, ...opts });
const NOT_TESTED = 'not-tested';
// The manager's two failure envelopes, verbatim in shape (plugin_manager.mjs, both runners).
const managerTimeout = (ms) => ({ up: false, error: `Plugin "TLS Certificate & Cipher Auditor" timed out after ${ms}ms`, data: [], timedOut: true });
const managerError = (message) => ({ up: false, error: message, data: [], timedOut: false });

// ── FOURTH QUADRANT FIRST: a run that RETURNED is measured, whatever it measured, and writes no NOT TESTED row ──────────

test('G-76 4Q: an all-refused run is a MEASUREMENT — the tls-not-responding row, and no not-tested row', async () => {
  const ports = [await refusedPort(), await refusedPort(), await refusedPort()];
  const result = await runOn(ports);
  assert.equal(result.portResults.length, 0);
  assert.deepEqual(result.failedPorts.map((f) => f.error), ['ECONNREFUSED', 'ECONNREFUSED', 'ECONNREFUSED']);
  const items = tlsCert.conclude({ host: HOST, result });
  assert.equal(items.length, 1);
  assert.equal(items[0].status, 'tls-not-responding');
  assert.match(items[0].info, /^3\/3 TLS ports did not respond \(/);
  assert.ok(items.every((i) => i.status !== NOT_TESTED), 'a run that returned is never NOT TESTED');
});

test('G-76 R5: every run that returns holds ONE record per port scanned — so both arrays are empty only when run() did not return', async (t) => {
  const tp = await tlsPort(t);
  const ports = [await silentPort(t), await refusedPort(), await resetPort(t), ...(tp ? [tp] : [])];
  const result = await runOn(ports, { timeoutMs: 800 });
  assert.equal(result.portResults.length + result.failedPorts.length, ports.length);
  assert.equal(result.summary.portsScanned, ports.length);
  const named = await runOn(ports, { timeoutMs: 800 }, ports[1]); // a call naming one port audits that port alone
  assert.equal(named.portResults.length + named.failedPorts.length, 1);
  assert.ok(tlsCert.conclude({ host: HOST, result }).every((i) => i.status !== NOT_TESTED));
});

// ── Q1 (a): the ports are audited AT ONCE ───────────────────────────────────────────────────────────────────────────

test('G-76 Q1: five silent listeners finish in about ONE handshake timer, not five', async (t) => {
  const timeoutMs = 800;
  const ports = [];
  for (let i = 0; i < 5; i++) ports.push(await silentPort(t));
  const t0 = Date.now();
  const result = await runOn(ports, { timeoutMs });
  const elapsed = Date.now() - t0;
  assert.deepEqual(result.failedPorts.map((f) => f.error), Array(5).fill(TLS_HANDSHAKE_TIMEOUT));
  assert.ok(elapsed >= timeoutMs - 50, `each port waited out its own timer (elapsed ${elapsed} ms)`);
  // Sequential audit costs 5 × 800 = 4000 ms here; at once, one timer. 3× is the margin for a loaded runner.
  assert.ok(elapsed < 3 * timeoutMs, `five silent ports took ${elapsed} ms — audited one after another, not at once`);
});

test('G-76 R2: results come back in PORT order, not in the order the audits finish', async (t) => {
  const tp = await tlsPort(t);
  // The silent port finishes LAST (its timer) and is listed FIRST; a refusal finishes first and is listed second.
  const ports = [await silentPort(t), await refusedPort(), ...(tp ? [tp] : []), await resetPort(t)];
  const result = await runOn(ports, { timeoutMs: 800 });
  assert.deepEqual(result.failedPorts.map((f) => f.port), ports.filter((p) => p !== tp));
  if (tp) assert.deepEqual(result.portResults.map((r) => r.port), [tp]);
});

test('G-76 R2: auditPorts starts every port before any finishes, and returns them in port order', async () => {
  const delays = { 1: 40, 2: 5, 3: 20 };
  const started = [], finished = [];
  const audit = async (_host, port) => {
    started.push(Date.now());
    await new Promise((r) => setTimeout(r, delays[port]));
    finished.push(Date.now());
    return { port, up: false, error: 'ECONNREFUSED' };
  };
  const results = await auditPorts(HOST, [1, 2, 3], {}, audit);
  assert.deepEqual(results.map((r) => r.port), [1, 2, 3]);
  assert.ok(Math.max(...started) <= Math.min(...finished), 'every audit was started before the first one finished');
});

test('G-76 R2: one port\'s throw never loses another port\'s record — and prints a CODE, never the error\'s message', async () => {
  const audit = (host, port) => {
    if (port === 2) return Promise.reject(Object.assign(new Error('outside text from the target <b>2</b>'), { code: 'ECONNRESET' }));
    if (port === 3) throw new Error('outside text thrown synchronously');                 // no code at all
    if (port === 4) return Promise.reject(Object.assign(new Error('x'), { code: 'not a code, outside text' }));
    return Promise.resolve({ port, up: false, error: 'ECONNREFUSED', issues: [] });
  };
  const results = await auditPorts(HOST, [1, 2, 3, 4, 5], {}, audit);
  assert.deepEqual(results.map((r) => r.port), [1, 2, 3, 4, 5]);
  assert.deepEqual(results.map((r) => r.up), [false, false, false, false, false]);
  assert.deepEqual(results.map((r) => r.error), ['ECONNREFUSED', 'ECONNRESET', 'EOTHER', 'EOTHER', 'ECONNREFUSED']);
  assert.ok(!JSON.stringify(results).includes('outside text'), 'an error message reached a port record');
});

// ── Q2: a run that did NOT return is a NOT TESTED row, in the manager's own words or a code ─────────────────────────────

test('G-76 Q2: the manager\'s TIMEOUT envelope gives ONE not-tested row in the manager\'s words, with no port', () => {
  const items = tlsCert.conclude({ host: HOST, result: managerTimeout(30000) });
  assert.equal(items.length, 1);
  const [row] = items;
  assert.equal(row.status, NOT_TESTED);
  assert.equal(row.severity, 'info');
  assert.equal(row.protocol, 'tcp');
  assert.equal(row.service, 'tls');
  assert.equal(row.source, 'tls-cert-auditor');
  assert.equal(row.info, 'TLS certificate audit (040) not tested: timed out after 30000ms');
  assert.equal('port' in row, false, 'the row names no port — the run that did not return measured none');
});

test('G-76 Q2: a timeout envelope NOT in the manager\'s template keeps the fact and drops the text', () => {
  const items = tlsCert.conclude({ host: HOST, result: { up: false, error: 'connect to evil.example timed out (outside)', data: [], timedOut: true } });
  assert.equal(items[0].info, 'TLS certificate audit (040) not tested: timed out');
  assert.ok(!JSON.stringify(items).includes('outside'));
});

test('G-76 Q2: the manager\'s ERROR envelope gives the not-tested row with a CODE through safeCode, never the message', () => {
  const msg = tlsCert.conclude({ host: HOST, result: managerError('Cannot read properties of <outside text>') });
  assert.equal(msg.length, 1);
  assert.equal(msg[0].status, NOT_TESTED);
  assert.equal(msg[0].info, 'TLS certificate audit (040) not tested: the audit failed (EOTHER)');
  assert.ok(!JSON.stringify(msg).includes('outside text'));
  const code = tlsCert.conclude({ host: HOST, result: managerError('ECONNRESET') });
  assert.equal(code[0].info, 'TLS certificate audit (040) not tested: the audit failed (ECONNRESET)');
});

test('G-76 Q2: a gate skip and an envelope with no recognised shape are NOT TESTED too — never a statement about TLS', () => {
  const skip = tlsCert.conclude({ host: HOST, result: { up: false, skipped: true, data: [] } });
  assert.equal(skip[0].status, NOT_TESTED);
  assert.equal(skip[0].info, 'TLS certificate audit (040) not tested: skipped by plugin gate');
  for (const result of [{}, { up: false, data: [] }, { portResults: null, failedPorts: null }, null, undefined]) {
    const items = tlsCert.conclude({ host: HOST, result });
    assert.equal(items.length, 1, JSON.stringify(result));
    assert.equal(items[0].status, NOT_TESTED, JSON.stringify(result));
    assert.equal(items[0].info, 'TLS certificate audit (040) not tested: no result was returned', JSON.stringify(result));
  }
});

test('G-76 Q2: the sentence that had no true case is gone from the plugin source', () => {
  const src = fs.readFileSync(PLUGIN_SRC, 'utf8');
  assert.equal(src.includes('No TLS services found'), false);
  assert.equal(src.includes('no_tls_detected'), false);
});
