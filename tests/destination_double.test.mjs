// tests/destination_double.test.mjs
// The suite's ONE destination double (EE VERDICT-v475 ADDENDUM-1, D-1…D-8): tests/helpers/destination_double.mjs. It changes
// the DESTINATION of a TCP connect (address, port) and nothing else, at the socket seam (net.Socket.prototype.connect), so
// node:http, node:https and node:tls stay whole: method, path, every header (Host included), SNI and the TLS identity check
// are the real ones, against the host the code ASKED for. For a NAME it wraps the lookup node itself calls and makes none.
// Fourth quadrant first: an address it was not given is refused with a throw before any socket opens.

import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import { installDestinationDouble, closedPort, makeCert, withTrustedCa } from './helpers/destination_double.mjs';

const ORIGINAL_CONNECT = net.Socket.prototype.connect;
let dir = null;
let CERT = null;
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-dest-double-'));
  CERT = makeCert(dir, 'c', { ips: ['127.0.0.1', '203.0.113.60'], names: ['app.example.test'] });
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

/** A real loopback listener that counts the connections it accepted and records every request it read. */
async function listener(kind = 'http') {
  const seen = [];
  let connections = 0;
  const handler = (req, res) => {
    seen.push({ method: req.method, url: req.url, headers: { ...req.headers }, servername: req.socket.servername ?? null });
    res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
    res.end('ok');
  };
  const server = kind === 'https' ? https.createServer({ key: CERT.key, cert: CERT.cert }, handler) : http.createServer(handler);
  server.on('connection', () => { connections += 1; });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: server.address().port, seen, connections: () => connections, close: () => new Promise((r) => server.close(r)) };
}

/** One request through the real node:http / node:https; never throws: a synchronous throw is returned as { thrown }. */
function ask(mod, url, options = {}) {
  return new Promise((resolve) => {
    let req;
    try {
      req = mod.request(url, { agent: false, ...options }, (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode }));
      });
    } catch (err) {
      resolve({ thrown: err });
      return;
    }
    req.on('error', (err) => resolve({ error: err }));
    req.end();
  });
}

/** A test zone standing in for a DNS server: node:dns' callback lookup answers planted names and counts each ask. */
function zone(answers) {
  const real = dns.lookup;
  const asked = [];
  dns.lookup = (name, options, callback) => {
    if (typeof options === 'function') { callback = options; options = {}; }
    asked.push(name);
    if (!Object.hasOwn(answers, name)) return real.call(dns, name, options, callback);
    const list = answers[name].map((address) => ({ address, family: net.isIP(address) }));
    return process.nextTick(() => (options?.all ? callback(null, list) : callback(null, list[0].address, list[0].family)));
  };
  return { asked, restore: () => { dns.lookup = real; } };
}

test('(dd-1, first) an address the double was NOT given is refused with a throw before any socket opens; a given one arrives', async () => {
  const l = await listener();
  try {
    const d = installDestinationDouble({ routes: {} });
    let r;
    try { r = await ask(http, `http://127.0.0.1:${l.port}/`); } finally { d.restore(); }
    assert.ok(r.thrown, 'the request threw synchronously');
    assert.equal(r.thrown.code, 'EHARNESS_NOROUTE');
    assert.ok(!(r.thrown instanceof TypeError), 'a refusal is no TypeError (the waist maps it to a coded error, never a thrown run)');
    assert.match(r.thrown.message, new RegExp(`127\\.0\\.0\\.1:${l.port}`));
    assert.deepEqual(d.asked, [{ host: '127.0.0.1', port: l.port }], 'the refused ask is still recorded');
    const planted = installDestinationDouble({ routes: {} });
    try { r = await ask(http, 'http://203.0.113.77/'); } finally { planted.restore(); }
    assert.equal(r.thrown?.code, 'EHARNESS_NOROUTE', 'a public address not given is refused too');
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(l.connections(), 0, 'the listener accepted no connection: nothing opened');
    // Positive control: the same ask, given, arrives.
    const given = installDestinationDouble({ routes: { [`127.0.0.1:${l.port}`]: l.port } });
    try { r = await ask(http, `http://127.0.0.1:${l.port}/`); } finally { given.restore(); }
    assert.equal(r.status, 200);
    assert.equal(l.connections(), 1, 'the given ask arrived: one connection');
  } finally { await l.close(); }
});

test('(dd-2) it changes the destination and nothing else: method, path, query, every header and Host reach the listener as asked', async () => {
  const l = await listener();
  try {
    const d = installDestinationDouble({ routes: { '203.0.113.60:80': l.port, 'localhost:80': l.port } });
    let r1, r2;
    try {
      r1 = await ask(http, 'http://203.0.113.60/a/b?c=1', { method: 'PUT', headers: { 'x-canary': 'k1', connection: 'close' } });
      r2 = await ask(http, 'http://localhost/z', { headers: { connection: 'close' } });
    } finally { d.restore(); }
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(l.seen[0].method, 'PUT');
    assert.equal(l.seen[0].url, '/a/b?c=1');
    assert.equal(l.seen[0].headers.host, '203.0.113.60', 'Host is the asked address, written by node:http, not by the double');
    assert.equal(l.seen[0].headers['x-canary'], 'k1');
    assert.equal(l.seen[1].headers.host, 'localhost', 'a name keeps its Host');
    assert.deepEqual(d.asked, [{ host: '203.0.113.60', port: 80 }, { host: 'localhost', port: 80 }], 'every (address, port) asked, by value');
  } finally { await l.close(); }
});

test('(dd-3) TLS stays whole: SNI and the identity check are against the ASKED host, never 127.0.0.1', async () => {
  const l = await listener('https');
  const z = zone({ 'app.example.test': ['203.0.113.10'] });
  try {
    await withTrustedCa(CERT.cert, async () => {
      const d = installDestinationDouble({
        routes: { '203.0.113.60:443': l.port, 'app.example.test:443': l.port, '203.0.113.61:443': l.port },
        planted: ['203.0.113.10'],
      });
      let ip, name, wrong;
      try {
        ip = await ask(https, 'https://203.0.113.60/', { headers: { connection: 'close' } });
        name = await ask(https, 'https://app.example.test/', { headers: { connection: 'close' } });
        wrong = await ask(https, 'https://203.0.113.61/', { headers: { connection: 'close' } });
      } finally { d.restore(); }
      assert.equal(ip.status, 200, 'the certificate names IP:203.0.113.60, the asked address');
      assert.equal(name.status, 200);
      assert.equal(l.seen[0].servername, false, 'no SNI for an IP literal, as node:tls decides');
      assert.equal(l.seen[1].servername, 'app.example.test', 'SNI is the asked name');
      // The certificate names 127.0.0.1 too, and the socket went to 127.0.0.1: the identity check failing proves it ran
      // against the ASKED host 203.0.113.61.
      assert.equal(wrong.error?.code, 'ERR_TLS_CERT_ALTNAME_INVALID');
      assert.deepEqual(d.resolved, [{ name: 'app.example.test', answers: ['203.0.113.10'] }], 'the answer node\'s own lookup returned');
    });
  } finally { z.restore(); await l.close(); }
  assert.deepEqual(z.asked, ['app.example.test'], 'the zone was asked ONCE for the name: the double made no resolver call of its own');
});

test('(dd-4) a NAME whose answer is neither planted nor loopback is refused before any socket opens', async () => {
  const l = await listener();
  const z = zone({ 'other.example.test': ['198.51.100.5'] });
  try {
    const d = installDestinationDouble({ routes: { 'other.example.test:80': l.port }, planted: ['203.0.113.10'] });
    let r;
    try { r = await ask(http, 'http://other.example.test/'); } finally { d.restore(); }
    assert.equal(r.error?.code, 'EHARNESS_NOROUTE');
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.equal(l.connections(), 0);
    assert.deepEqual(d.resolved, [{ name: 'other.example.test', answers: ['198.51.100.5'] }]);
  } finally { z.restore(); await l.close(); }
  assert.deepEqual(z.asked, ['other.example.test']);
});

test('(dd-5) a port the test opened and closed is a refusal the test owns; restore is asserted by identity; no second install', async () => {
  const port = await closedPort();
  const d = installDestinationDouble({ routes: { '127.0.0.1:443': port } });
  assert.notEqual(net.Socket.prototype.connect, ORIGINAL_CONNECT, 'installed');
  assert.throws(() => installDestinationDouble({ routes: {} }), /already installed/);
  let r;
  try { r = await ask(https, 'https://127.0.0.1/'); } finally { d.restore(); }
  assert.equal(net.Socket.prototype.connect, ORIGINAL_CONNECT, 'restored: the patched function is the original again');
  assert.equal(r.error?.code, 'ECONNREFUSED', 'the machine\'s own :443 was never asked: the ask went to the closed port');
  assert.deepEqual(d.asked, [{ host: '127.0.0.1', port: 443 }]);
});
