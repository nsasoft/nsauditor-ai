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
// ('localhost') is not resolved here: on port 1900 it is blocked. Stated limits: a socket made by something other than
// node:dgram (a native addon, a child process) is not wrapped; and this file reads only the files that import it, which is
// why the suite under the UDP tap stays the measurement (VERDICT-v512 H2).
import dgram from 'node:dgram';

const SSDP_PORT = 1900;
export const blocked = [];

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
  blocked.push({ address: String(dest.address), port: Number(dest.port) });
  if (dest.callback) process.nextTick(() => dest.callback(null, 0));
  return undefined;
};

process.on('exit', () => {
  if (blocked.length === 0) return;
  process.stderr.write(`no_ssdp_egress: ${blocked.length} send(s) to port ${SSDP_PORT} outside 127.0.0.0/8 were blocked and fail this file: ` +
    `${JSON.stringify(blocked)}\n`);
  process.exitCode = 1;
});
