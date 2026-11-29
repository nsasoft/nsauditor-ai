// B39 (EE RULINGS-v439 ADDENDUM-1, S1-S6): 040 reads its four threshold values through the ONE rule B38 gave the timer.
// Through CE 1.2.0 (and at 4ae5d78) each was parseInt(option || env || default). A value parseInt cannot read gave NaN, and every
// comparison with NaN is false, so the finding that value governs was not reported, with nothing on stderr:
//   TLS_AUDIT_EXPIRY_WARN_DAYS=abc → no cert_expiring_soon · TLS_AUDIT_MIN_RSA_BITS=abc → no weak_rsa_key ·
//   TLS_AUDIT_MIN_EC_BITS=abc → no weak_ec_key · TLS_AUDIT_EXPIRY_CRITICAL_DAYS=abc → a certificate inside the critical window
//   read MEDIUM cert_expiring_soon, not CRITICAL cert_expiring_critical.
// parseInt also read a value by its leading digits: `2k` was 2, `1e4` was 1, `-5` was -5 — the same miss by another road.
// The rule: digits only, that a JavaScript number holds exactly → that number (`0` keeps today's meaning: the check it governs
// is off); anything else → that value's default, said once per audit on stderr, naming the variable (or the option) and never
// echoing the value. Which source wins is unchanged: the option when it is set, then the environment.
// Measured before and after: EE Z/b39-v371. The timer's own legs: tests/tls_cert_timeout_value.test.mjs (unedited by B39).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import { spawn, execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { loadConfig, analyzeKeyStrength } from '../plugins/040_tls_cert_auditor.mjs';

const PLUGIN = new URL('../plugins/040_tls_cert_auditor.mjs', import.meta.url).href;

// The four values, their defaults and their lines — DECLARED here, never read from the module under test.
const V = {
  expiryWarnDays:     { env: 'TLS_AUDIT_EXPIRY_WARN_DAYS',     def: 30,   unit: 'days' },
  expiryCriticalDays: { env: 'TLS_AUDIT_EXPIRY_CRITICAL_DAYS', def: 7,    unit: 'days' },
  minRsaBits:         { env: 'TLS_AUDIT_MIN_RSA_BITS',         def: 2048, unit: 'bits' },
  minEcBits:          { env: 'TLS_AUDIT_MIN_EC_BITS',          def: 256,  unit: 'bits' },
};
const envLine = (k) => `[040] ${V[k].env} is not a whole number of ${V[k].unit}; using ${V[k].def}.`;
const optLine = (k) => `[040] the ${k} option is not a whole number of ${V[k].unit}; using ${V[k].def}.`;
const DEFAULTS = { expiryWarnDays: 30, expiryCriticalDays: 7, minRsaBits: 2048, minEcBits: 256 };

function read(opts, env) {
  const lines = [];
  const c = loadConfig(opts, env, (l) => lines.push(l));
  return { values: { expiryWarnDays: c.expiryWarnDays, expiryCriticalDays: c.expiryCriticalDays, minRsaBits: c.minRsaBits, minEcBits: c.minEcBits }, timeoutMs: c.timeoutMs, lines };
}

// ── The fourth quadrant, FIRST: unset, valid values and 0 are used as written, and nothing is said ─────────────────────
test('(B39) unset → the four defaults 30 / 7 / 2048 / 256, nothing on stderr; an empty value is unset, as through 1.2.0', () => {
  assert.deepEqual(read({}, {}), { values: DEFAULTS, timeoutMs: 8000, lines: [] });
  const empty = Object.fromEntries(Object.values(V).map((v) => [v.env, '']));
  assert.deepEqual(read({}, empty), { values: DEFAULTS, timeoutMs: 8000, lines: [] });
});

test('(B39) a whole number in digits is used as written: 60 days, 3 days, 4096 bits, 384 bits; nothing on stderr', () => {
  const r = read({}, { TLS_AUDIT_EXPIRY_WARN_DAYS: '60', TLS_AUDIT_EXPIRY_CRITICAL_DAYS: '3', TLS_AUDIT_MIN_RSA_BITS: '4096', TLS_AUDIT_MIN_EC_BITS: '384' });
  assert.deepEqual(r.values, { expiryWarnDays: 60, expiryCriticalDays: 3, minRsaBits: 4096, minEcBits: 384 });
  assert.deepEqual(r.lines, []);
  assert.deepEqual(read({ minRsaBits: 1024, expiryWarnDays: 45 }, {}).values, { ...DEFAULTS, minRsaBits: 1024, expiryWarnDays: 45 },
    'an option given as a number is used as written');
});

test('(B39) 0 → 0 for each of the four, nothing on stderr (today\'s meaning: the check it governs is off)', () => {
  const r = read({}, { TLS_AUDIT_EXPIRY_WARN_DAYS: '0', TLS_AUDIT_EXPIRY_CRITICAL_DAYS: '0', TLS_AUDIT_MIN_RSA_BITS: '0', TLS_AUDIT_MIN_EC_BITS: '0' });
  assert.deepEqual(r, { values: { expiryWarnDays: 0, expiryCriticalDays: 0, minRsaBits: 0, minEcBits: 0 }, timeoutMs: 8000, lines: [] });
});

test('(B39) which source wins is unchanged: a set option first, then the environment; an option of 0 is not set', () => {
  for (const k of Object.keys(V)) {
    assert.equal(read({ [k]: '11' }, { [V[k].env]: '22' }).values[k], 11, `${k}: the option wins`);
    assert.equal(read({ [k]: 0 }, { [V[k].env]: '22' }).values[k], 22, `${k}: an option of 0 is not set, as through 1.2.0`);
  }
});

// ── Replaced by its default, and said once, for each value on its own ─────────────────────────────────────────────────
// 9007199254740993 and a 20-digit value are digits only but no JavaScript number holds them exactly (Number.isSafeInteger).
const BAD = ['abc', '-5', '1.5', '2k', '1e4', '2048abc', '9007199254740993', '12345678901234567890', '9'.repeat(400)];
// The other three are set to valid values that are NOT their defaults, so a replaced value cannot reset its neighbours unseen.
const OTHER = { expiryWarnDays: 60, expiryCriticalDays: 3, minRsaBits: 4096, minEcBits: 384 };
for (const k of Object.keys(V)) {
  for (const v of [...BAD, ` ${V[k].def}`]) {
    const shown = v.length > 20 ? `"9" x ${v.length}` : JSON.stringify(v);
    test(`(B39) ${V[k].env}=${shown} → the default ${V[k].def}, one stderr line naming the variable, never the value; the other three untouched`, () => {
      const others = Object.fromEntries(Object.keys(V).filter((o) => o !== k).map((o) => [V[o].env, String(OTHER[o])]));
      const { values, lines } = read({}, { ...others, [V[k].env]: v });
      assert.deepEqual(values, { ...OTHER, [k]: V[k].def });
      assert.deepEqual(lines, [envLine(k)]);
      assert.ok(!lines[0].includes(v.trim()) || v.trim() === String(V[k].def), 'the value is not echoed');
    });
  }
  for (const v of [-5, 1.5, 'abc', 1e21]) {
    test(`(B39) the ${k} option ${JSON.stringify(v)} → the default ${V[k].def}, one line naming the option`, () => {
      const { values, lines } = read({ [k]: v }, { [V[k].env]: '99' });
      assert.equal(values[k], V[k].def);
      assert.deepEqual(lines, [optLine(k)]);
    });
  }
}

test('(B39) every value unreadable at once: five lines, one per value, in loadConfig\'s order, the timer\'s text unchanged', () => {
  const env = { TLS_AUDIT_TIMEOUT_MS: 'abc', ...Object.fromEntries(Object.values(V).map((v) => [v.env, 'abc'])) };
  const r = read({}, env);
  assert.deepEqual(r, { values: DEFAULTS, timeoutMs: 8000, lines: [
    '[040] TLS_AUDIT_TIMEOUT_MS is not a whole number of milliseconds; using 8000.',
    envLine('expiryWarnDays'), envLine('expiryCriticalDays'), envLine('minRsaBits'), envLine('minEcBits'),
  ] });
});

// ── Certificates: made here with openssl, one at a time. In CI a certificate that cannot be made is a HARD failure (a silent
// skip proves nothing); elsewhere only the legs that need THAT certificate skip, and the skip says why.
const CERT_DIR = (() => { try { return fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-b39-')); } catch (e) { return e; } })();
function mk(name, newkey, days) {
  try {
    if (CERT_DIR instanceof Error) throw CERT_DIR;
    const key = path.join(CERT_DIR, `${name}.key`), cert = path.join(CERT_DIR, `${name}.pem`);
    execFileSync('openssl', ['req', '-x509', '-newkey', ...newkey, '-keyout', key, '-out', cert, '-days', String(days), '-nodes',
      '-subj', '/CN=localhost/O=NSAuditorTest', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: ['ignore', 'ignore', 'pipe'] });
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  } catch (e) {
    return { error: `${name}: ${(e.stderr?.toString().trim().split('\n')[0]) || e.message.split('\n')[0]}` };
  }
}
const CERTS = {
  a: mk('a-rsa1536-20d', ['rsa:1536'], 20),      // a finding under the defaults: weak_rsa_key + cert_expiring_soon
  b: mk('b-rsa2048-5d', ['rsa:2048'], 5),        // inside the 7-day critical window
  c: mk('c-rsa2048-45d', ['rsa:2048'], 45),      // clean on key and expiry under the defaults
  p224: mk('p224-45d', ['ec', '-pkeyopt', 'ec_paramgen_curve:secp224r1'], 45), // an EC key shorter than 256 bits
};
function requireCert(t, which) {
  const m = CERTS[which];
  if (!m.error) return m;
  if (process.env.CI) assert.fail(`openssl could not make the B39 certificate ${m.error} — refusing to skip in CI`);
  t.skip(`cannot make the B39 certificate ${m.error} (would hard-fail in CI)`);
  return null;
}

// ── MIN_EC_BITS at the FUNCTION, not over TLS: node:tls completes no handshake on a P-224 certificate (measured: the server
// answers ERR_SSL_NO_SUITABLE_SIGNATURE_ALGORITHM to node's default client; P-192 is refused at load, "ee key too small").
// So auditPort's key check, analyzeKeyStrength, is driven with the certificate as node parses it (toLegacyObject gives the
// fields getPeerCertificate gives; equal on a P-256 certificate served over TLS — EE Z/b39-v371) and the config loadConfig builds.
function ecRead(t, env) {
  const m = requireCert(t, 'p224'); if (!m) return null;
  const lines = [];
  const cert = new X509Certificate(m.cert).toLegacyObject();
  const { issues } = analyzeKeyStrength(cert, loadConfig({}, env, (l) => lines.push(l)));
  return { checks: issues.map((i) => `${i.check}/${i.severity}`), detail: issues[0]?.detail ?? null, lines };
}
test('(B39) the key check on a P-224 certificate, unset: weak_ec_key HIGH against the default 256, nothing on stderr', (t) => {
  const r = ecRead(t, {}); if (!r) return;
  assert.deepEqual(r, { checks: ['weak_ec_key/high'], detail: 'EC key is 224 bits (minimum recommended: 256)', lines: [] });
});
test('(B39) the key check on a P-224 certificate with TLS_AUDIT_MIN_EC_BITS=abc: weak_ec_key HIGH against 256, one stderr line', (t) => {
  const r = ecRead(t, { TLS_AUDIT_MIN_EC_BITS: 'abc' }); if (!r) return;
  assert.deepEqual(r, { checks: ['weak_ec_key/high'], detail: 'EC key is 224 bits (minimum recommended: 256)', lines: [envLine('minEcBits')] });
});
test('(B39) the key check on a P-224 certificate with TLS_AUDIT_MIN_EC_BITS=0 or 224: no finding, as today; nothing on stderr', (t) => {
  for (const v of ['0', '224']) {
    const r = ecRead(t, { TLS_AUDIT_MIN_EC_BITS: v }); if (!r) return;
    assert.deepEqual(r, { checks: [], detail: null, lines: [] }, v);
  }
});

// ── The artifact: the REAL plugin over real node:tls, one child process per arm, the servers in THIS process ───────────
const CHILD = (port) => `
const { default: p } = await import(${JSON.stringify(PLUGIN)});
const r = await p.run("127.0.0.1", ${port}, {});
const pr = (r.portResults || [])[0];
process.stdout.write("RESULT " + JSON.stringify(pr ? { checks: pr.issues.map((i) => i.check + "/" + i.severity).sort() } : { failedPorts: r.failedPorts }) + "\\n");
`;
async function serve(material) {
  const srv = tls.createServer({ key: material.key, cert: material.cert, ciphers: 'DEFAULT@SECLEVEL=0' }, (s) => { try { s.end(); } catch { /* ignore */ } });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return srv;
}
async function drive(t, which, extra) {
  const m = requireCert(t, which); if (!m) return null;
  const srv = await serve(m);
  try {
    const env = { ...process.env };
    for (const k of Object.keys(env)) if (k.startsWith('TLS_AUDIT_')) delete env[k];
    Object.assign(env, extra);
    const { code, out, err } = await new Promise((resolve) => {
      const ch = spawn(process.execPath, ['--input-type=module', '-e', CHILD(srv.address().port)], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let o = '', e = '';
      ch.stdout.on('data', (d) => (o += d));
      ch.stderr.on('data', (d) => (e += d));
      const kill = setTimeout(() => ch.kill('SIGKILL'), 30000);
      ch.on('close', (k) => { clearTimeout(kill); resolve({ code: k, out: o, err: e }); });
    });
    assert.equal(code, 0, err.slice(0, 300));
    assert.match(out, /^RESULT \{[^\n]*\}\n$/, 'stdout carries only the child\'s own line: 040 writes nothing there');
    return { checks: JSON.parse(out.replace(/^RESULT /, '')).checks, err };
  } finally {
    srv.close();
  }
}
const A_DEFAULT = ['cert_expiring_soon/medium', 'self_signed/high', 'weak_rsa_key/high'];

test('(B39) the real plugin, unset, RSA-1536 ending in 20 days: the three checks M1 read, nothing on stderr', async (t) => {
  const r = await drive(t, 'a', {}); if (!r) return;
  assert.deepEqual(r, { checks: A_DEFAULT, err: '' });
});
test('(B39) the real plugin, unset, RSA-2048 ending in 45 days: self_signed alone; 60 days and 4096 bits are used as written', async (t) => {
  const base = await drive(t, 'c', {}); if (!base) return;
  assert.deepEqual(base, { checks: ['self_signed/high'], err: '' });
  assert.deepEqual(await drive(t, 'c', { TLS_AUDIT_EXPIRY_WARN_DAYS: '60' }), { checks: ['cert_expiring_soon/medium', 'self_signed/high'], err: '' });
  assert.deepEqual(await drive(t, 'c', { TLS_AUDIT_MIN_RSA_BITS: '4096' }), { checks: ['self_signed/high', 'weak_rsa_key/high'], err: '' });
});
test('(B39) the real plugin with 0: WARN_DAYS=0 drops cert_expiring_soon, MIN_RSA_BITS=0 drops weak_rsa_key, CRITICAL_DAYS=0 reads MEDIUM — as today', async (t) => {
  const w = await drive(t, 'a', { TLS_AUDIT_EXPIRY_WARN_DAYS: '0' }); if (!w) return;
  assert.deepEqual(w, { checks: ['self_signed/high', 'weak_rsa_key/high'], err: '' });
  assert.deepEqual(await drive(t, 'a', { TLS_AUDIT_MIN_RSA_BITS: '0' }), { checks: ['cert_expiring_soon/medium', 'self_signed/high'], err: '' });
  assert.deepEqual(await drive(t, 'b', { TLS_AUDIT_EXPIRY_CRITICAL_DAYS: '0' }), { checks: ['cert_expiring_soon/medium', 'self_signed/high'], err: '' });
});

for (const v of ['abc', '-5', '1.5', '2k']) {
  test(`(B39) the real plugin with TLS_AUDIT_EXPIRY_WARN_DAYS=${JSON.stringify(v)}: cert_expiring_soon is reported, one stderr line`, async (t) => {
    const r = await drive(t, 'a', { TLS_AUDIT_EXPIRY_WARN_DAYS: v }); if (!r) return;
    assert.deepEqual(r, { checks: A_DEFAULT, err: envLine('expiryWarnDays') + '\n' });
  });
  test(`(B39) the real plugin with TLS_AUDIT_MIN_RSA_BITS=${JSON.stringify(v)}: weak_rsa_key is reported, one stderr line`, async (t) => {
    const r = await drive(t, 'a', { TLS_AUDIT_MIN_RSA_BITS: v }); if (!r) return;
    assert.deepEqual(r, { checks: A_DEFAULT, err: envLine('minRsaBits') + '\n' });
  });
}
// The behaviour change for values that used to work, in the direction that costs a finding: 1.2.0 took ` 4096` and `3072bits` by
// their prefix as a STRICTER bar than the default; each now gives the default 2048, so a 2048-bit key is no longer a finding.
// The stderr line is the only trace (and over MCP the client does not show stderr: B40, on the board).
for (const v of [' 4096', '3072bits']) {
  test(`(B39) the real plugin, RSA-2048, TLS_AUDIT_MIN_RSA_BITS=${JSON.stringify(v)}: the default 2048 is used, no weak_rsa_key, one stderr line`, async (t) => {
    const r = await drive(t, 'c', { TLS_AUDIT_MIN_RSA_BITS: v }); if (!r) return;
    assert.deepEqual(r, { checks: ['self_signed/high'], err: envLine('minRsaBits') + '\n' });
  });
}
test('(B39) the real plugin, RSA-2048 ending in 5 days: unset reads CRITICAL cert_expiring_critical; CRITICAL_DAYS=abc reads the same, with one stderr line', async (t) => {
  const base = await drive(t, 'b', {}); if (!base) return;
  assert.deepEqual(base, { checks: ['cert_expiring_critical/critical', 'self_signed/high'], err: '' });
  assert.deepEqual(await drive(t, 'b', { TLS_AUDIT_EXPIRY_CRITICAL_DAYS: 'abc' }),
    { checks: ['cert_expiring_critical/critical', 'self_signed/high'], err: envLine('expiryCriticalDays') + '\n' });
});

// ── Once per AUDIT, for the thresholds too: three refusing ports in one run() (the plugin's own port list, as run() uses it
// when no port is named), then two run() calls in one process (the MCP server is long-lived). A reader moved to the per-port
// probe would say it three times; a once-per-process latch would silence the second audit. No TLS server is needed: the
// config is read before any port is probed.
const FREE = `const { createServer } = await import("node:net");
const free = async () => { const s = createServer(); await new Promise((r) => s.listen(0, "127.0.0.1", r)); const p = s.address().port; await new Promise((r) => s.close(r)); return p; };
const { default: p } = await import(${JSON.stringify(PLUGIN)});`;
const CHILD_3PORTS = `${FREE}
const ports = [await free(), await free(), await free()];
const r = await p.run.call({ ...p, ports }, "127.0.0.1", undefined, {});
process.stdout.write("RESULT " + JSON.stringify({ ports, failedPorts: r.failedPorts }) + "\\n");`;
const CHILD_2RUNS = `${FREE}
const a = await p.run("127.0.0.1", await free(), {});
const b = await p.run("127.0.0.1", await free(), {});
process.stdout.write("RESULT " + JSON.stringify({ failedPorts: [...a.failedPorts, ...b.failedPorts] }) + "\\n");`;
function spawnWith(code, extra) {
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith('TLS_AUDIT_')) delete env[k];
  Object.assign(env, extra);
  return new Promise((resolve) => {
    const ch = spawn(process.execPath, ['--input-type=module', '-e', code], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let o = '', e = '';
    ch.stdout.on('data', (d) => (o += d));
    ch.stderr.on('data', (d) => (e += d));
    const kill = setTimeout(() => ch.kill('SIGKILL'), 30000);
    ch.on('close', (k) => { clearTimeout(kill); resolve({ code: k, out: o, err: e }); });
  });
}
const TWO_BAD = { TLS_AUDIT_EXPIRY_WARN_DAYS: 'abc', TLS_AUDIT_MIN_RSA_BITS: 'abc' };
const PER_AUDIT = envLine('expiryWarnDays') + '\n' + envLine('minRsaBits') + '\n';

test('(B39) one audit over three refusing ports with WARN_DAYS=abc and MIN_RSA_BITS=abc says each ONCE, not once per port', async () => {
  const { code, out, err } = await spawnWith(CHILD_3PORTS, TWO_BAD);
  assert.equal(code, 0, err.slice(0, 300));
  const r = JSON.parse(out.replace(/^RESULT /, ''));
  assert.deepEqual(r.failedPorts.map((f) => f.port).sort(), [...r.ports].sort(), 'all three ports were audited');
  assert.ok(r.failedPorts.every((f) => f.error === 'ECONNREFUSED'), JSON.stringify(r.failedPorts));
  assert.equal(err, PER_AUDIT, 'one line per replaced value for the audit');
});

test('(B39) two audits in one process with WARN_DAYS=abc and MIN_RSA_BITS=abc say each twice: once per audit, never once per process', async () => {
  const { code, out, err } = await spawnWith(CHILD_2RUNS, TWO_BAD);
  assert.equal(code, 0, err.slice(0, 300));
  const r = JSON.parse(out.replace(/^RESULT /, ''));
  assert.equal(r.failedPorts.length, 2);
  assert.equal(err, PER_AUDIT + PER_AUDIT, 'the two lines per audit, two audits');
});
