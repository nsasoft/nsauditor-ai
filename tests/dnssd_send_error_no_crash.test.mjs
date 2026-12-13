// Board (dx), 2026-12-13: on a network with no default route (Docker `--internal`), a scan crashed about 41 s in, exit 1,
// "send ENETUNREACH 224.0.0.251:5353", and its run record kept `finishedAt: null`. The path, read in dnssd 0.4.1: a failed
// socket send calls NetworkInterface._onError, which stops the interface and emits 'error'; each Browser's once-listener
// stops that browser and emits 'error' on the browser, which the plugin never listened for. An 'error' event with no
// listener is thrown by Node's EventEmitter, so the process died.
//
// This drives the REAL dnssd library, with every UDP send made to fail as that network made it fail, in a child process,
// so an uncaught exception shows as what it was in the field: a non-zero exit. The plugin must finish, say that discovery
// could not run, and report the host as not seen by this plugin.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const PLUGIN = pathToFileURL(path.join(ROOT, 'plugins', 'dnssd-scanner.mjs')).href;

const CHILD = `
import dgram from 'node:dgram';
dgram.Socket.prototype.send = function (...args) {
  const cb = [...args].reverse().find((a) => typeof a === 'function');
  const err = Object.assign(new Error('send ENETUNREACH 224.0.0.251:5353'),
    { code: 'ENETUNREACH', errno: -51, syscall: 'send', address: '224.0.0.251', port: 5353 });
  if (cb) setImmediate(() => cb(err));
};
const plugin = (await import(${JSON.stringify(PLUGIN)})).default;
const r = await plugin.run('10.99.0.5', 5353, { timeoutMs: 1500 });
process.stdout.write(JSON.stringify(r));
// Late errors (a send callback after the browsers stopped) must not crash the process either.
setTimeout(() => process.exit(0), 1500);
`;

test('(dx) every mDNS send failing with ENETUNREACH: the plugin finishes, names the failure once, and the process does not crash', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dnssd-enetunreach-'));
  try {
    const file = path.join(dir, 'child.mjs');
    fs.writeFileSync(file, CHILD);
    const env = { ...process.env };
    delete env.DNSSD_TEST_FAKE; // the real library, not the fake factory
    const r = spawnSync(process.execPath, [file], { cwd: ROOT, encoding: 'utf8', env, timeout: 30000 });
    assert.equal(r.status, 0, `the process crashed (exit ${r.status}):\n${r.stderr}`);
    const out = JSON.parse(r.stdout);
    assert.equal(out.up, false);
    const failed = out.data.filter((d) => /^DNS-SD discovery failed: send ENETUNREACH 224\.0\.0\.251:5353$/.test(d.probe_info));
    assert.equal(failed.length, 1, `one row names the failure: ${JSON.stringify(out.data)}`);
    assert.equal(failed[0].probe_protocol, 'dnssd');
    assert.equal(failed[0].probe_port, 5353);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// The second path, CONSTRUCTED (not seen in the field): two failed sends in flight together. The first stops the shared
// interface and spends the browsers' once-only listeners on it; the second is emitted on the interface itself, which then
// has no listener, and Node throws it. Measured on a stubbed network where the first send succeeds and later ones fail:
// 1 run in 6 threw. Here the stub holds the failures until two are in flight and fires them back to back.
const CHILD_TWO_IN_FLIGHT = `
import dgram from 'node:dgram';
let n = 0;
const held = [];
dgram.Socket.prototype.send = function (...args) {
  n += 1;
  const cb = [...args].reverse().find((a) => typeof a === 'function');
  if (!cb) return;
  if (n === 1) { setImmediate(() => cb(null)); return; }
  held.push(cb);
  if (held.length === 2) {
    const err = Object.assign(new Error('send ENETUNREACH 224.0.0.251:5353'), { code: 'ENETUNREACH', syscall: 'send' });
    for (const h of held.splice(0)) setImmediate(() => h(err));
  }
};
const plugin = (await import(${JSON.stringify(PLUGIN)})).default;
const r = await plugin.run('10.99.0.5', 5353, { timeoutMs: 4500 });
process.stdout.write(JSON.stringify({ r, sends: n }));
setTimeout(() => process.exit(0), 1500);
`;

test('(dx) two failed sends in flight together: the second, emitted on the stopped interface, does not crash the process', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dnssd-two-in-flight-'));
  try {
    const file = path.join(dir, 'child.mjs');
    fs.writeFileSync(file, CHILD_TWO_IN_FLIGHT);
    const env = { ...process.env };
    delete env.DNSSD_TEST_FAKE;
    const r = spawnSync(process.execPath, [file], { cwd: ROOT, encoding: 'utf8', env, timeout: 30000 });
    assert.equal(r.status, 0, `the process crashed (exit ${r.status}):\n${r.stderr}`);
    const { r: out, sends } = JSON.parse(r.stdout);
    assert.ok(sends >= 3, `premise: two failing sends were in flight together (sends: ${sends})`);
    assert.equal(out.data.filter((d) => /^DNS-SD discovery failed: send ENETUNREACH/.test(d.probe_info)).length, 1, JSON.stringify(out.data));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
