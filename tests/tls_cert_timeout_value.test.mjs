// B38 (EE RULINGS-v438 ADDENDUM-1, S1-S5): 040 reads its handshake timer through ONE rule, for both sources.
// Through CE 1.2.0 it read parseInt(opts.timeoutMs || TLS_AUDIT_TIMEOUT_MS || "8000"): `abc` gave NaN and the first refused
// port ended the PROCESS; `-5` and a 400-digit value listed a port that was never probed as failed (ERR_OUT_OF_RANGE);
// `1.5`, `5e3` and `8s` silently became 1, 5 and 8 ms. Measured before and after: EE Z/b38-v370.
// The rule: a whole number of milliseconds written in digits only, that a JavaScript number holds exactly → that number
// (`0` keeps the timer off); anything else → the default 8000, said once per audit on stderr, naming the variable and never
// echoing the value. Which source wins is unchanged: the option when it is set, then the environment.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { tlsAuditTimeoutMs, TLS_AUDIT_TIMEOUT_DEFAULT_MS } from '../plugins/040_tls_cert_auditor.mjs';

const PLUGIN = new URL('../plugins/040_tls_cert_auditor.mjs', import.meta.url).href;
const ENV_LINE = '[040] TLS_AUDIT_TIMEOUT_MS is not a whole number of milliseconds; using 8000.';
const OPT_LINE = '[040] the timeoutMs option is not a whole number of milliseconds; using 8000.';

function read(opts, env) {
  const lines = [];
  const ms = tlsAuditTimeoutMs(opts, env, (l) => lines.push(l));
  return { ms, lines };
}

// ── The fourth quadrant, FIRST: values used as written, and nothing said ──────────────────────────────────────────────
test('(B38) unset → the default 8000, nothing on stderr', () => {
  assert.equal(TLS_AUDIT_TIMEOUT_DEFAULT_MS, 8000);
  assert.deepEqual(read({}, {}), { ms: 8000, lines: [] });
  assert.deepEqual(read({}, { TLS_AUDIT_TIMEOUT_MS: '' }), { ms: 8000, lines: [] }, 'an empty value is unset, as through 1.2.0');
});

test('(B38) a whole number in digits is used as written: 5000 → 5000, 12000 → 12000, 0 → 0 (timer off, as today)', () => {
  assert.deepEqual(read({}, { TLS_AUDIT_TIMEOUT_MS: '5000' }), { ms: 5000, lines: [] });
  assert.deepEqual(read({}, { TLS_AUDIT_TIMEOUT_MS: '12000' }), { ms: 12000, lines: [] });
  assert.deepEqual(read({}, { TLS_AUDIT_TIMEOUT_MS: '0' }), { ms: 0, lines: [] });
  assert.deepEqual(read({ timeoutMs: 5000 }, {}), { ms: 5000, lines: [] }, 'the option, as a number');
});

test('(B38) which source wins is unchanged: a set option first, then the environment', () => {
  assert.deepEqual(read({ timeoutMs: '3000' }, { TLS_AUDIT_TIMEOUT_MS: '5000' }), { ms: 3000, lines: [] });
  assert.deepEqual(read({ timeoutMs: 0 }, { TLS_AUDIT_TIMEOUT_MS: '5000' }), { ms: 5000, lines: [] },
    'an option of 0 is not set, as through 1.2.0');
});

// ── Replaced by the default, and said once ────────────────────────────────────────────────────────────────────────────
for (const v of ['abc', '-5', '1.5', '5e3', '8000abc', '8s', ' 5000', '9'.repeat(400)]) {
  const shown = v.length > 20 ? `"9" x ${v.length}` : JSON.stringify(v);
  test(`(B38) TLS_AUDIT_TIMEOUT_MS=${shown} → the default 8000, one stderr line naming the variable, never the value`, () => {
    const { ms, lines } = read({}, { TLS_AUDIT_TIMEOUT_MS: v });
    assert.equal(ms, 8000);
    assert.deepEqual(lines, [ENV_LINE]);
    assert.ok(!lines[0].includes(v.trim()), 'the value is not echoed');
  });
}

test('(B38) an option whose string and number disagree is judged by the string it was tested as', () => {
  const odd = { toString: () => '5', valueOf: () => -1 };
  assert.deepEqual(read({ timeoutMs: odd }, {}), { ms: 5, lines: [] }, 'never the -1 its valueOf gives');
});

for (const v of [-5, 1.5, 'abc', 1e21]) {
  test(`(B38) the timeoutMs option ${JSON.stringify(v)} → the default 8000, one line naming the option`, () => {
    assert.deepEqual(read({ timeoutMs: v }, { TLS_AUDIT_TIMEOUT_MS: '5000' }), { ms: 8000, lines: [OPT_LINE] });
  });
}

// ── The README says what the rule does, and no longer that the scan can fail ──────────────────────────────────────────
test('(B38) the README TLS_AUDIT_TIMEOUT_MS line states the rule as driven, and the crash sentence is gone', async () => {
  const { readFileSync } = await import('node:fs');
  const line = readFileSync(new URL('../README.md', import.meta.url), 'utf8').split('\n').find((l) => l.startsWith('- `TLS_AUDIT_TIMEOUT_MS`')) ?? '';
  assert.ok(line.endsWith('Any other value is replaced by the default 8000, and 040 says so on stderr once per host it audits, naming the variable but not the value: driven through 040 on a port that refuses with `abc`, `-5`, `1.5`, `5e3` and `8000abc`, and with the CLI for `abc`, which ran the scan, exited 0 and wrote its report.'), line.slice(-300));
  assert.ok(!line.includes('the scan can fail'), 'the sentence the fix made false is gone');
});

// ── The artifact: the real plugin, real node:tls, a port that refuses, one child process per value ─────────────────────
const CHILD = `
import { createServer } from "node:net";
const srv = createServer(); await new Promise((r) => srv.listen(0, "127.0.0.1", r));
const port = srv.address().port; await new Promise((r) => srv.close(r));
const { default: p } = await import(${JSON.stringify(PLUGIN)});
const r = await p.run("127.0.0.1", port, {});
process.stdout.write("RESULT " + JSON.stringify({ port, up: r.up, failedPorts: r.failedPorts }) + "\\n");
`;
// Three refusing ports in ONE audit (the plugin's own port list, as run() uses it when no port is named): "once" is per
// audit, so three ports still give one line. A warning moved to the per-port probe would give three.
const CHILD_3 = `
import { createServer } from "node:net";
const ports = [];
for (let i = 0; i < 3; i++) { const s = createServer(); await new Promise((r) => s.listen(0, "127.0.0.1", r)); ports.push(s.address().port); await new Promise((r) => s.close(r)); }
const { default: p } = await import(${JSON.stringify(PLUGIN)});
const r = await p.run.call({ ...p, ports }, "127.0.0.1", undefined, {});
process.stdout.write("RESULT " + JSON.stringify({ ports, failedPorts: r.failedPorts }) + "\\n");
`;
function drive(value, child = CHILD) {
  const env = { ...process.env };
  delete env.TLS_AUDIT_TIMEOUT_MS;
  if (value !== null) env.TLS_AUDIT_TIMEOUT_MS = value;
  return new Promise((resolve) => {
    const c = spawn(process.execPath, ['--input-type=module', '-e', child], { env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    c.stdout.on('data', (d) => (out += d));
    c.stderr.on('data', (d) => (err += d));
    const kill = setTimeout(() => c.kill('SIGKILL'), 30000);
    c.on('close', (code) => { clearTimeout(kill); resolve({ code, out, err }); });
  });
}

test('(B38) the real plugin, unset, on a refusing port: exit 0, the port refused, nothing on stderr', async () => {
  const { code, out, err } = await drive(null);
  assert.equal(code, 0, err);
  const r = JSON.parse(out.replace(/^RESULT /, ''));
  assert.deepEqual(r.failedPorts, [{ port: r.port, error: 'ECONNREFUSED' }]);
  assert.equal(err, '');
});

for (const v of ['abc', '-5', '9'.repeat(400)]) {
  const shown = v.length > 20 ? `"9" x ${v.length}` : JSON.stringify(v);
  test(`(B38) the real plugin with TLS_AUDIT_TIMEOUT_MS=${shown} on a refusing port: the process lives, the port reads ECONNREFUSED, one stderr line, nothing else on stdout`, async () => {
    const { code, out, err } = await drive(v);
    assert.equal(code, 0, `the process ended with ${code}: ${err.slice(0, 300)}`);
    assert.match(out, /^RESULT \{[^\n]*\}\n$/, 'stdout carries only the child\'s own line: 040 writes nothing there');
    const r = JSON.parse(out.replace(/^RESULT /, ''));
    assert.deepEqual(r.failedPorts, [{ port: r.port, error: 'ECONNREFUSED' }], 'the port was probed and refused, not ERR_OUT_OF_RANGE');
    assert.equal(err, ENV_LINE + '\n');
  });
}

test('(B38) one audit over three refusing ports with TLS_AUDIT_TIMEOUT_MS=abc says so ONCE, not once per port', async () => {
  const { code, out, err } = await drive('abc', CHILD_3);
  assert.equal(code, 0, err.slice(0, 300));
  const r = JSON.parse(out.replace(/^RESULT /, ''));
  assert.deepEqual(r.failedPorts.map((f) => f.port).sort(), [...r.ports].sort(), 'all three ports were audited');
  assert.ok(r.failedPorts.every((f) => f.error === 'ECONNREFUSED'), JSON.stringify(r.failedPorts));
  assert.equal(err, ENV_LINE + '\n', 'one line for the audit');
});

// Two audits in ONE process (the MCP server is long-lived and runs 040 once per scan_host call): each says so. A latch
// that let the line through once per process would silence every call after the first. EE RULINGS-v439 P2.
const CHILD_2RUNS = `
import { createServer } from "node:net";
const free = async () => { const s = createServer(); await new Promise((r) => s.listen(0, "127.0.0.1", r)); const p = s.address().port; await new Promise((r) => s.close(r)); return p; };
const { default: p } = await import(${JSON.stringify(PLUGIN)});
const a = await p.run("127.0.0.1", await free(), {});
const b = await p.run("127.0.0.1", await free(), {});
process.stdout.write("RESULT " + JSON.stringify({ failedPorts: [...a.failedPorts, ...b.failedPorts] }) + "\\n");
`;
test('(B38) two audits in one process with TLS_AUDIT_TIMEOUT_MS=abc say so twice: once per audit, never once per process', async () => {
  const { code, out, err } = await drive('abc', CHILD_2RUNS);
  assert.equal(code, 0, err.slice(0, 300));
  const r = JSON.parse(out.replace(/^RESULT /, ''));
  assert.equal(r.failedPorts.length, 2);
  assert.ok(r.failedPorts.every((f) => f.error === 'ECONNREFUSED'), JSON.stringify(r.failedPorts));
  assert.equal(err, ENV_LINE + '\n' + ENV_LINE + '\n', 'one line per audit, two audits');
});
