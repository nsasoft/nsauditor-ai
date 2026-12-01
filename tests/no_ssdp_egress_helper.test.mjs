// THE SEND-TIME LEG OF THE G96 CENSUS, PROVEN ON ITS OWN SHAPE (EE VERDICT-v512 S2 (ii)-(iii)). tests/helpers/
// no_ssdp_egress.mjs must fail a FILE that sends to port 1900 outside 127.0.0.0/8 and pass a file whose port-1900 sends are
// all loopback. Each arm is a child `node --test` over a fixture file written to a temp directory. The fixture imports a
// SINK before the helper: the sink replaces dgram's send with a recorder that never sends, so whatever the helper passes
// on lands in the sink and no packet leaves this machine whether the helper is right or wrong. The destinations are
// TEST-NET-1 (192.0.2.1) and the SSDP group, so nothing here depends on the runner's LAN.
// Every oracle is DECLARED, never computed from the helper.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HELPER = pathToFileURL(fileURLToPath(new URL('./helpers/no_ssdp_egress.mjs', import.meta.url))).href;
const PORT = 1900;

// The sink: records every send's destination as node would read it for the simple forms used below, never sends.
const SINK = `import dgram from 'node:dgram';
import { appendFileSync } from 'node:fs';
dgram.Socket.prototype.send = function sink(msg, ...rest) {
  let remote = null; try { remote = this.remoteAddress(); } catch {}
  const nums = rest.filter((x) => typeof x === 'number'); const strs = rest.filter((x) => typeof x === 'string');
  const to = remote ? remote.address + ':' + remote.port : (strs.at(-1) ?? 'default') + ':' + nums.at(-1);
  appendFileSync(process.env.SINK_OUT, to + '\\n');
  const cb = rest.find((x) => typeof x === 'function'); if (cb) process.nextTick(cb, null, 1);   // 1: 'the sink took it'
};
`;

function runFixture(body) {
  const dir = mkdtempSync(join(tmpdir(), 'g96-egress-'));
  try {
    writeFileSync(join(dir, 'sink.mjs'), SINK);
    const file = join(dir, 'fixture.test.mjs');
    writeFileSync(file, `import './sink.mjs';\nimport ${JSON.stringify(HELPER)};\nimport test from 'node:test';\nimport assert from 'node:assert/strict';\n` +
      `import dgram from 'node:dgram';\nconst buf = Buffer.from('M-SEARCH * HTTP/1.1\\r\\n\\r\\n');\n` +
      `const sent = (sock, ...args) => new Promise((ok) => sock.send(buf, ...args, (err, n) => ok([err, n])));\n${body}\n`);
    const sinkOut = join(dir, 'sink.out');
    const env = { ...process.env, SINK_OUT: sinkOut };
    delete env.NODE_TEST_CONTEXT;   // a node --test child of a node --test run reports to its parent unless this is cleared
    const r = spawnSync(process.execPath, ['--test', file], { env, encoding: 'utf8', timeout: 60_000 });
    const sunk = existsSync(sinkOut) ? readFileSync(sinkOut, 'utf8').split('\n').filter(Boolean) : [];
    return { status: r.status, out: (r.stdout || '') + (r.stderr || ''), sunk, file };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

test('(E1) the fourth quadrant: port-1900 sends to 127.0.0.0/8 and to the default address, and a send to another port, all pass; the file is green', () => {
  const r = runFixture(`test('loopback', async () => {
  const s = dgram.createSocket('udp4');
  for (const a of [[${PORT}, '127.0.0.1'], [${PORT}, '127.0.0.5'], [${PORT}], [1901, '192.0.2.1']]) assert.deepEqual(await sent(s, ...a), [null, 1]);
  s.close();
});`);
  assert.equal(r.status, 0, r.out);
  assert.deepEqual(r.sunk, ['127.0.0.1:1900', '127.0.0.5:1900', 'default:1900', '192.0.2.1:1901'], 'every send was passed on, once');
  assert.ok(!r.out.includes('no_ssdp_egress:'), 'nothing reported as blocked');
});

test('(E2) a routable port-1900 send in each argument form and on a connected socket is not passed on, its callback completes with 0 bytes, and the FILE fails by its path while its test passes', () => {
  const r = runFixture(`test('routable', async () => {
  const s = dgram.createSocket('udp4');
  const a = await sent(s, ${PORT}, '192.0.2.1');
  const b = await new Promise((ok) => s.send(buf, 0, buf.length, ${PORT}, '192.0.2.1', (err, n) => ok([err, n])));
  assert.deepEqual(a, [null, 0]); assert.deepEqual(b, [null, 0]);
  s.close();
  const c = dgram.createSocket('udp4');
  await new Promise((ok) => c.connect(${PORT}, '192.0.2.1', ok));
  assert.deepEqual(await new Promise((ok) => c.send(buf, (err, n) => ok([err, n]))), [null, 0]);
  c.close();
});`);
  assert.notEqual(r.status, 0, 'the file fails');
  assert.deepEqual(r.sunk, [], 'nothing was passed on to the sink');
  assert.match(r.out, /✖ .*fixture\.test\.mjs/, 'the runner names the FILE');
  assert.match(r.out, /ℹ pass 1/, 'the test itself passed: only the file-level record fails it');
  assert.ok(r.out.includes('no_ssdp_egress: 3 send(s) to port 1900 outside 127.0.0.0/8'), r.out);
  assert.ok(r.out.includes('{"address":"192.0.2.1","port":1900}'));
});

test('(E3) the SSDP multicast group (the R2 class), a name, and IPv6 loopback on port 1900 are blocked too; a send without a callback is still recorded', () => {
  const r = runFixture(`test('others', async () => {
  const s = dgram.createSocket('udp4');
  for (const a of [[${PORT}, '239.255.255.250'], [${PORT}, 'localhost']]) assert.deepEqual(await sent(s, ...a), [null, 0]);
  s.send(buf, ${PORT}, '192.0.2.1');
  s.close();
  const six = dgram.createSocket('udp6');
  assert.deepEqual(await sent(six, ${PORT}, '::1'), [null, 0]);
  six.close();
});`);
  assert.notEqual(r.status, 0);
  assert.deepEqual(r.sunk, []);
  assert.ok(r.out.includes('no_ssdp_egress: 4 send(s)'), r.out);
  for (const a of ['239.255.255.250', 'localhost', '192.0.2.1', '::1']) assert.ok(r.out.includes(`{"address":"${a}","port":1900}`), a);
});

// ── CHILDREN (EE VERDICT-v513 U2, J2): a process a census file spawns inherits the guard through its environment ──────
// The fixture file imports the helper; its test spawns child.mjs with the environment it inherited. The SINK reaches the
// fixture and its child through NODE_OPTIONS (never an import), so whatever the child's guard passes on lands in the sink
// and nothing leaves this machine whether the helper is right or wrong. The record variable is DECLARED here and deleted
// from the fixture's environment, so the fixture is a top-level file however this file is run; `extraEnv` puts values
// back on purpose (E7, E8).
const RECORD_ENV = 'NO_SSDP_EGRESS_RECORD';
function runChildFixture(child, spawnOpts = '{ encoding: \'utf8\', timeout: 20000 }', extraEnv = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'g96-egress-child-'));
  try {
    writeFileSync(join(dir, 'sink.mjs'), SINK);
    writeFileSync(join(dir, 'child.mjs'), child);
    const file = join(dir, 'fixture.test.mjs');
    writeFileSync(file, `import ${JSON.stringify(HELPER)};\nimport test from 'node:test';\nimport { spawnSync } from 'node:child_process';\n` +
      `test('spawns', () => {\n  const r = spawnSync(process.execPath, [${JSON.stringify(join(dir, 'child.mjs'))}], ${spawnOpts});\n` +
      `  console.log('CHILD-STATUS ' + r.status + ' ' + String(r.stdout).trim());\n});\n`);
    const sinkOut = join(dir, 'sink.out');
    const sinkImport = `--import ${JSON.stringify(pathToFileURL(join(dir, 'sink.mjs')).href)}`;
    const env = { ...process.env, SINK_OUT: sinkOut, NODE_OPTIONS: [process.env.NODE_OPTIONS, sinkImport].filter(Boolean).join(' ') };
    delete env.NODE_TEST_CONTEXT;
    delete env[RECORD_ENV];
    Object.assign(env, extraEnv);
    const r = spawnSync(process.execPath, ['--test', file], { env, encoding: 'utf8', timeout: 60_000 });
    const sunk = existsSync(sinkOut) ? readFileSync(sinkOut, 'utf8').split('\n').filter(Boolean) : [];
    return { status: r.status, out: (r.stdout || '') + (r.stderr || ''), sunk };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}
const CHILD_SENDS = (dests) => `import dgram from 'node:dgram';
const s = dgram.createSocket('udp4'); const buf = Buffer.from('M-SEARCH * HTTP/1.1\\r\\n\\r\\n'); const out = [];
for (const [p, a] of ${JSON.stringify(dests)}) out.push(await new Promise((ok) => s.send(buf, p, a, (e, n) => ok([e ? e.code : null, n]))));
s.close();
console.log(dgram.Socket.prototype.send.name + ' ' + JSON.stringify(out));
`;

const BLOCKED_DESTS = [[PORT, '192.0.2.1'], [PORT, '239.255.255.250']];
const PASSED_DESTS = [[PORT, '127.0.0.1'], [1901, '192.0.2.1']];
function assertChildBlocked(r) {
  assert.deepEqual(r.sunk, [], 'nothing the child sent was passed on');
  assert.notEqual(r.status, 0, `the parent file fails: ${r.out}`);
  assert.match(r.out, /✖ .*fixture\.test\.mjs/, 'the runner names the parent FILE');
  assert.match(r.out, /CHILD-STATUS 1 noSsdpEgress \[\[null,0\],\[null,0\]\]/, 'the child loaded the guard, its callbacks completed with 0 bytes, and it failed itself');
  assert.ok(r.out.includes('no_ssdp_egress: 2 send(s) to port 1900 outside 127.0.0.0/8 were blocked in a child process and fail this file'), r.out);
  for (const a of ['192.0.2.1', '239.255.255.250']) assert.ok(r.out.includes(`"address":"${a}","port":1900`), a);
}
function assertChildPasses(r) {
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /CHILD-STATUS 0 noSsdpEgress \[\[null,1\],\[null,1\]\]/, 'the child loaded the guard and both sends were passed on');
  assert.deepEqual(r.sunk, ['127.0.0.1:1900', '192.0.2.1:1901']);
  assert.ok(!r.out.includes('no_ssdp_egress:'), 'nothing reported as blocked');
}

test('(E4) a CHILD that inherits the environment: its port-1900 sends outside loopback are not passed on, complete with 0 bytes, and fail the PARENT file by its path (the J2 shape)', () => {
  assertChildBlocked(runChildFixture(CHILD_SENDS(BLOCKED_DESTS)));
});

test('(E5) the fourth quadrant: a child that sends to port 1900 on loopback and to another port carries the guard, passes both on, and the file is green', () => {
  assertChildPasses(runChildFixture(CHILD_SENDS(PASSED_DESTS)));
});

// EE VERDICT-v514 W1: the record variable alone must not make a file a child. A file whose environment already holds a
// record variable (stale, from a shell or a non-parent process) and no helper in NODE_OPTIONS is a top-level file.
const STALE_RECORD = { [RECORD_ENV]: join(tmpdir(), `no_ssdp_egress-stale-${process.pid}-absent-dir`, 'record.jsonl') };

test('(E7) a file started with a STALE record variable is still the parent: its child is guarded and fails the file (W1)', () => {
  assertChildBlocked(runChildFixture(CHILD_SENDS(BLOCKED_DESTS), undefined, STALE_RECORD));
});

test('(E8) the fourth quadrant of E7: under the same stale variable, a loopback and an other-port send are passed on and the file is green', () => {
  assertChildPasses(runChildFixture(CHILD_SENDS(PASSED_DESTS), undefined, STALE_RECORD));
});

test('(E6) the STATED LIMIT: a child given an environment without NODE_OPTIONS does not load the guard (it sends nothing here)', () => {
  const r = runChildFixture(`import dgram from 'node:dgram';\nconsole.log('guarded=' + (dgram.Socket.prototype.send.name === 'noSsdpEgress'));\n`,
    '{ encoding: \'utf8\', timeout: 20000, env: { PATH: process.env.PATH } }');
  assert.equal(r.status, 0, r.out);
  assert.match(r.out, /CHILD-STATUS 0 guarded=false/, 'the child runs without the guard: this shape is outside it');
});
