// Field run 2026-12-14 (Community 1.7.0, packed, on a Docker `--internal` network with no default route): once the DNS-SD
// plugin no longer ended the scan, the WS-Discovery Scanner did. Its multicast send failed (ENETUNREACH); the send callback
// closed the socket and rejected; the discovery timer, never cleared, then called close() a second time, and Node threw
// ERR_SOCKET_DGRAM_NOT_RUNNING from the timer: an uncaught exception, exit 1, after the report was written
// (plugins/wsd_scanner.mjs:137 in the trace).
//
// This drives the REAL plugin in a child process, with the UDP socket made to fail as that network made it fail, so an
// uncaught exception shows as what it was in the field: a non-zero exit. The plugin must finish, write its one failure
// row, and the process must outlive the discovery timer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const PLUGIN = pathToFileURL(path.join(ROOT, 'plugins', 'wsd_scanner.mjs')).href;

// `patch` replaces one dgram.Socket method in the child before the plugin is loaded.
const child = (patch) => `
import dgram from 'node:dgram';
${patch}
const plugin = (await import(${JSON.stringify(PLUGIN)})).default;
const r = await plugin.run('10.99.0.5', 3702, { timeout: 300 });
process.stdout.write(JSON.stringify(r));
// Outlive the plugin's 300 ms discovery timer: a second close() from it would throw here.
setTimeout(() => process.exit(0), 900);
`;

const SEND_FAILS = `
dgram.Socket.prototype.send = function (...args) {
  const cb = [...args].reverse().find((a) => typeof a === 'function');
  const err = Object.assign(new Error('send ENETUNREACH 239.255.255.250:3702'),
    { code: 'ENETUNREACH', errno: -51, syscall: 'send', address: '239.255.255.250', port: 3702 });
  if (cb) setImmediate(() => cb(err));
};`;

// The socket's own 'error' event (here from bind), the plugin's other close-and-reject path.
const BIND_FAILS = `
dgram.Socket.prototype.bind = function () {
  const err = Object.assign(new Error('bind EADDRNOTAVAIL'), { code: 'EADDRNOTAVAIL', syscall: 'bind' });
  setImmediate(() => this.emit('error', err));
  return this;
};`;

function runChild(src) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsd-enetunreach-'));
  try {
    const file = path.join(dir, 'child.mjs');
    fs.writeFileSync(file, src);
    return spawnSync(process.execPath, [file], { encoding: 'utf8', timeout: 20000 });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

for (const [name, patch, needle] of [
  ['the multicast send fails with ENETUNREACH', SEND_FAILS, 'ENETUNREACH'],
  ['the socket emits an error (bind fails)', BIND_FAILS, 'EADDRNOTAVAIL'],
]) {
  test(`WS-Discovery: ${name}: the plugin finishes with one failure row and the process does not crash`, () => {
    const r = runChild(child(patch));
    assert.equal(r.status, 0, `the child process died (status ${r.status}, signal ${r.signal}):\n${r.stderr}`);
    assert.doesNotMatch(r.stderr, /ERR_SOCKET_DGRAM_NOT_RUNNING/);
    const out = JSON.parse(r.stdout);
    assert.equal(out.up, false);
    assert.equal(out.data.length, 1, JSON.stringify(out.data));
    assert.equal(out.data[0].probe_info, 'WS-Discovery scan failed');
    assert.match(out.data[0].response_banner, new RegExp(needle));
  });
}
