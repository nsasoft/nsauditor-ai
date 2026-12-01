// NO SSDP EGRESS FROM A TEST FILE (G96; EE VERDICT-v512 S2). Imported FIRST by every file in the census table
// (tests/upnp_unicast_egress_census.test.mjs) whose class is not no-run; C3 reads that import as each class's witness.
//
// It wraps dgram.Socket.prototype.send. A send to port 1900 whose destination is not a dotted IPv4 address in
// 127.0.0.0/8 is NOT passed on: it is recorded, its callback (when it has one) completes as a send of zero bytes, and
// the FILE fails. Every other send passes through unchanged: any port other than 1900, and port 1900 on loopback (T1's
// three unicast sends to 127.0.0.1:1900, the responders the tests own).
//
// WHY NO ERROR TO THE CALLBACK (measured in a copy of CE ae3771e, EE Z/v409/probes): with an error, the real library's
// discovery socket stayed open after its send failed, the run returned in 308 ms, and the file then never exited (cancelled
// after 637 s, its exit handler never run). A hung file is not a failed file. Completed as a send of zero bytes, the
// library takes its normal path, closes its socket, and the file fails on the 21 sends it recorded.
//
// WHY THE FILE AND NOT A TEST: the UPnP plugin records a send error as a code and its run stays green (T5), so no
// assertion inside a test would see a blocked send. The record is read at process exit and a non-empty one sets a
// non-zero exit code. Measured on Node v24.22.3 before building on it: node --test reports that as a failure of THIS file,
// by its path. A root `after` hook also fails the run, but it names the helper rather than the file and it does not see a
// send made after it ran.
//
// The destination is read the way node reads send(msg[, offset, length][, port][, address][, callback]) (lib/dgram.js);
// a connected socket's is its remoteAddress(). An omitted address is node's default, loopback, and passes. A NAME
// ('localhost') is not resolved here: on port 1900 it is blocked.
//
// CHILDREN (EE VERDICT-v513 U2, J2). A process the file spawns runs outside this module unless it loads it too. So the
// file's process adds this module to NODE_OPTIONS and names a record file in NO_SSDP_EGRESS_RECORD; a node child that
// inherits the environment loads it, does not pass its own blocked sends on, fails itself, and appends each one to the
// record file at the moment it blocks it. The file's exit handler reads the record and fails the FILE, so a child whose
// exit status nobody asserts still fails the file that spawned it. Measured before building on it: a test appended to
// location_userinfo_redaction whose child drops UPNP_TEST_FAKE and runs the real library at 10.0.0.5 read 36 of 36,
// exit 0, with 24 sends caught by a sink (EE Z/architect-v513/measure, Z/v410/u2).
//
// A process is a child only when this module is ALREADY in its NODE_OPTIONS (it was preloaded); the record variable
// alone does not make it one, so a stale value from a shell or another process cannot switch the hand-on off (EE
// VERDICT-v514 W1; E7, E8).
//
// Stated limits: a child given an environment without NODE_OPTIONS is not guarded (tests/no_ssdp_egress_helper.test.mjs
// E6); a child that keeps NODE_OPTIONS and loses the record variable blocks its own sends and fails itself, and the
// parent file is not failed by it; a full environment (both variables) inherited from a process that is not the file's
// parent writes to a record nobody reads; a child still sending after the file has exited is not read; a
// socket made by something other than node:dgram (a native addon) is not wrapped; and this file reads only the files that
// import it and their children, which is why the suite under the UDP tap stays the measurement (VERDICT-v512 H2).
import dgram from 'node:dgram';
import { appendFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';

const SSDP_PORT = 1900;
export const blocked = [];

// The file's process makes the record and hands the guard on; a child finds the record already named and writes to it.
export const RECORD_ENV = 'NO_SSDP_EGRESS_RECORD';
const self = import.meta.url;
const options = process.env.NODE_OPTIONS ?? '';
const preloaded = options.includes(self);
const inheritedRecord = preloaded ? (process.env[RECORD_ENV] || null) : null;
const record = inheritedRecord ?? join(tmpdir(), `no_ssdp_egress-${process.pid}-${randomBytes(6).toString('hex')}.jsonl`);
if (!inheritedRecord) {
  process.env[RECORD_ENV] = record;
  if (!preloaded) process.env.NODE_OPTIONS = `${options} --import ${JSON.stringify(self)}`.trim();
}

const LOOPBACK = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const isLoopbackV4 = (a) => typeof a === 'string' && LOOPBACK.test(a) && a.split('.').every((x) => Number(x) <= 255);

/** Where a send goes: { port, address, callback }; address undefined means node's default (loopback). */
export function destination(sock, args) {
  let remote = null;
  try { remote = sock.remoteAddress(); } catch { /* not connected: the arguments name the destination */ }
  const callback = [...args].reverse().find((x) => typeof x === 'function');
  if (remote) return { port: remote.port, address: remote.address, callback };
  const [, offset, length, port, address] = args;
  if (address || (port && typeof port !== 'function')) {
    return { port, address: typeof address === 'function' ? undefined : address, callback };
  }
  return { port: offset, address: typeof length === 'function' ? undefined : length, callback };
}

export const passes = ({ port, address }) => Number(port) !== SSDP_PORT || address === undefined || isLoopbackV4(address);

const original = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function noSsdpEgress(...args) {
  const dest = destination(this, args);
  if (passes(dest)) return original.apply(this, args);
  const entry = { address: String(dest.address), port: Number(dest.port) };
  blocked.push(entry);
  if (inheritedRecord) appendFileSync(record, `${JSON.stringify({ ...entry, pid: process.pid })}\n`);
  if (dest.callback) process.nextTick(() => dest.callback(null, 0));
  return undefined;
};

/** The record's lines, each a blocked send of a child; a line a child was still writing is skipped, never fatal. */
export function readRecord(path) {
  let text = '';
  try { text = readFileSync(path, 'utf8'); } catch { return []; }
  return text.split('\n').filter(Boolean).flatMap((line) => { try { return [JSON.parse(line)]; } catch { return []; } });
}

process.on('exit', () => {
  const children = inheritedRecord ? [] : readRecord(record);
  if (!inheritedRecord) rmSync(record, { force: true });
  if (blocked.length > 0) {
    process.stderr.write(`no_ssdp_egress: ${blocked.length} send(s) to port ${SSDP_PORT} outside 127.0.0.0/8 were blocked and fail this file: ` +
      `${JSON.stringify(blocked)}\n`);
    process.exitCode = 1;
  }
  if (children.length > 0) {
    process.stderr.write(`no_ssdp_egress: ${children.length} send(s) to port ${SSDP_PORT} outside 127.0.0.0/8 were blocked in a child process ` +
      `and fail this file: ${JSON.stringify(children)}\n`);
    process.exitCode = 1;
  }
});
