// tests/helpers/destination_double.mjs
// The suite's ONE destination double (EE VERDICT-v475 ADDENDUM-1, D-1…D-8). Its own legs: tests/destination_double.test.mjs.
//
// THE SEAM IS THE SOCKET. While installed, net.Socket.prototype.connect — which node:http (net.createConnection) and
// node:tls (tls.connect) both reach — changes the DESTINATION of a TCP connect and nothing else:
//   - an IP literal given as `host:port` connects to 127.0.0.1 on the port the test gave for it;
//   - a NAME given as `name:port` connects on the given port, and the lookup node would have called anyway (the connect's
//     own `lookup` option, else node:dns' callback `lookup` read at that moment — the scan pin's inside a pinned run) is
//     called EXACTLY ONCE, by node, through a wrapper that records its answers and connects a PLANTED or loopback answer
//     to 127.0.0.1. The double makes no resolver call of its own;
//   - ANYTHING ELSE — an (address, port) not given, a path, a name whose answer is neither planted nor loopback — is refused
//     with code EHARNESS_NOROUTE before any socket opens (a synchronous throw for a literal; the lookup's error for a name).
// Method, path, every header (Host included), SNI, the agent and the TLS identity check are node's own, against the host
// the code ASKED for: a certificate must name the asked address or name (makeCert). Every ask is recorded by value in
// `asked` ({ host, port }, in order) and every lookup answer in `resolved` ({ name, answers }).
// A refusal the test owns is a port it opened and closed (closedPort); no leg depends on a port it does not own (D-5).

import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ORIGINAL_CONNECT = net.Socket.prototype.connect;
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
let installed = false;

const keyOf = (host, port) => `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
const refused = (what) => Object.assign(new Error(`destination double: no route to ${what}`), { code: 'EHARNESS_NOROUTE' });

/**
 * @param {{ routes: Record<string, number> | Map<string, number>, planted?: string[] }} spec
 *   routes: `host:port` (an IPv6 literal bracketed) → the 127.0.0.1 port that ask connects to.
 *   planted: addresses a NAME's lookup answer may carry; each connects to 127.0.0.1.
 * @returns {{ asked: {host: string, port: number}[], resolved: {name: string, answers: string[]}[], restore: () => void }}
 */
export function installDestinationDouble({ routes, planted = [] }) {
  if (installed || net.Socket.prototype.connect !== ORIGINAL_CONNECT) throw new Error('destination double: already installed');
  const table = new Map(routes instanceof Map ? routes : Object.entries(routes));
  const plantedSet = new Set(planted);
  const asked = [];
  const resolved = [];

  function patched(...args) {
    const normalized = Array.isArray(args[0]) ? args[0] : null;
    const first = normalized ? normalized[0] : args[0];
    let opts;
    let rest;
    if (first !== null && typeof first === 'object') { opts = first; rest = normalized ? [normalized[1]] : args.slice(1); }
    else { opts = { port: first, host: typeof args[1] === 'string' ? args[1] : 'localhost' }; rest = args.slice(typeof args[1] === 'string' ? 2 : 1); }
    // node:http's agent passes `path: null` on a TCP connect; a non-null path is an IPC connect, refused like any other.
    if (opts.path != null || opts.port == null) throw refused(`path ${String(opts.path)}`);
    const host = String(opts.host ?? 'localhost').replace(/^\[|\]$/g, '');
    const port = Number(opts.port);
    asked.push({ host, port });
    const key = keyOf(host, port);
    if (!table.has(key)) throw refused(key);
    const out = { ...opts, port: table.get(key) };
    if (net.isIP(host)) {
      out.host = '127.0.0.1';
    } else {
      const base = opts.lookup;
      out.lookup = (name, lookupOptions, callback) => (base ?? dns.lookup).call(dns, name, lookupOptions, (err, address, family) => {
        if (err) return callback(err);
        const list = Array.isArray(address) ? address : [{ address, family }];
        resolved.push({ name, answers: list.map((a) => a.address) });
        if (!list.every((a) => plantedSet.has(a.address) || LOOPBACK.has(a.address))) return callback(refused(`${name} → ${list.map((a) => a.address).join(', ')}`));
        return lookupOptions?.all ? callback(null, [{ address: '127.0.0.1', family: 4 }]) : callback(null, '127.0.0.1', 4);
      });
    }
    if (normalized) {
      const copy = [out, normalized[1]];
      for (const s of Object.getOwnPropertySymbols(normalized)) copy[s] = normalized[s];
      return ORIGINAL_CONNECT.call(this, copy);
    }
    return ORIGINAL_CONNECT.call(this, out, ...rest);
  }

  net.Socket.prototype.connect = patched;
  installed = true;
  return {
    asked,
    resolved,
    restore() {
      net.Socket.prototype.connect = ORIGINAL_CONNECT;
      installed = false;
    },
  };
}

/** A port this process opened and closed: connecting to it is a refusal the test owns. */
export async function closedPort() {
  const server = net.createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return port;
}

/** A throwaway self-signed certificate naming the given IPs and names (openssl on PATH). Returns { key, cert } as strings. */
export function makeCert(dir, name, { ips = [], names = [] }) {
  const key = path.join(dir, `${name}.key.pem`);
  const cert = path.join(dir, `${name}.cert.pem`);
  const san = [...ips.map((ip) => `IP:${ip}`), ...names.map((n) => `DNS:${n}`)].join(',');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1',
    '-subj', `/CN=${names[0] ?? ips[0] ?? 'nsa-test'}`, '-addext', `subjectAltName=${san}`], { stdio: 'ignore', env: { PATH: process.env.PATH } });
  return { key: fs.readFileSync(key, 'utf8'), cert: fs.readFileSync(cert, 'utf8') };
}

/** Run fn with `certPem` added to the default CA set, restored after — the waist accepts no TLS override. */
export async function withTrustedCa(certPem, fn) {
  const prior = tls.getCACertificates('default');
  tls.setDefaultCACertificates([...prior, certPem]);
  try { return await fn(); } finally { tls.setDefaultCACertificates(prior); }
}
