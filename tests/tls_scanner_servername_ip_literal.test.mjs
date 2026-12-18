// tests/tls_scanner_servername_ip_literal.test.mjs
// The TLS scanner handed node:tls `servername: <IP>` for a target scanned by IP with no reverse DNS name (and for a
// TLS_SCANNER_SNI that is an IP). RFC 6066 §3 forbids an IP literal as a server name: Node 24 warns (DEP0123) and Node
// 26.15.1 THROWS ERR_INVALID_ARG_VALUE, so on 26 every TLS port of such a target read NOT MEASURED (measured with
// Community 1.8.0, architect [a6719a]). The scanner now omits `servername` when the value is an IP literal (v4 or v6),
// wherever it came from; a hostname — the target's, its reverse name, a TLS_SCANNER_SNI name — is passed as before.
// The assertions read the OPTIONS handed to the TLS API, so this is RED on Node 24 as well, not a test of the throw.
import { test, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import EventEmitter from 'node:events';
import dnsP from 'node:dns/promises';

const { default: tlsScanner, __setTlsModuleForTests } = await import('../plugins/tls_scanner.mjs');

const seen = [];
let accept = false; // false: every connect is refused; true: every connect completes a handshake at the probed version
class StubSocket extends EventEmitter {
  constructor(options) { super(); this._v = options.minVersion; }
  setTimeout() {}
  getProtocol() { return this._v; }
  getCipher() { return { name: 'TLS_STUB_CIPHER' }; }
  end() { this.emit('end'); }
  destroy() { this.emit('close'); }
}
__setTlsModuleForTests({
  connect(options, onSecure) {
    seen.push({ ...options });
    const s = new StubSocket(options);
    queueMicrotask(() => {
      if (accept) { if (typeof onSecure === 'function') onSecure(); s.emit('secureConnect'); }
      else s.emit('error', Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }));
    });
    return s;
  },
});
const realReverse = dnsP.reverse;
after(() => { __setTlsModuleForTests(null); dnsP.reverse = realReverse; });
afterEach(() => { dnsP.reverse = realReverse; delete process.env.TLS_SCANNER_SNI; accept = false; });

const ENV = { TLS_SCANNER_PORTS: '443:https', TLS_SCANNER_VERSIONS: 'TLSv1.2', TLS_SCANNER_TIMEOUT_MS: '2000' };
Object.assign(process.env, ENV);

async function servernamesFor(host, { reverse = null, sni = null } = {}) {
  dnsP.reverse = async () => { if (reverse) return [reverse]; throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); };
  if (sni) process.env.TLS_SCANNER_SNI = sni;
  seen.length = 0;
  await tlsScanner.run(host, 0, {});
  assert.ok(seen.length >= 1, 'the TLS API was called');
  return [...new Set(seen.map((o) => ('servername' in o ? String(o.servername) : '<absent>')))];
}

// Declared: target, reverse name, TLS_SCANNER_SNI -> what `servername` the TLS API receives.
const FIXTURES = [
  { name: 'IPv4 target, no reverse name', host: '192.168.0.1', want: ['<absent>'] },
  { name: 'IPv6 target, no reverse name', host: '::1', want: ['<absent>'] },
  { name: 'IPv4 target with a reverse name', host: '192.168.1.1', reverse: 'router.example.lan', want: ['router.example.lan'] },
  { name: 'a hostname target', host: 'gw.example.lan', want: ['gw.example.lan'] },
  { name: 'TLS_SCANNER_SNI a hostname', host: '192.168.0.1', sni: 'localhost', want: ['localhost'] },
  { name: 'TLS_SCANNER_SNI an IPv4', host: 'gw.example.lan', sni: '10.0.0.5', want: ['<absent>'] },
  { name: 'TLS_SCANNER_SNI an IPv6', host: '192.168.0.1', sni: 'fe80::1', want: ['<absent>'] },
];

for (const f of FIXTURES) {
  test(`servername: ${f.name} -> ${f.want.join(', ')}`, async () => {
    assert.deepEqual(await servernamesFor(f.host, f), f.want);
  });
}

test('the rest of the options are unchanged: host, port, the probed version', async () => {
  await servernamesFor('192.168.0.1');
  assert.equal(seen[0].host, '192.168.0.1');
  assert.equal(seen[0].port, 443);
  assert.equal(seen[0].minVersion, 'TLSv1.2');
  assert.equal(seen[0].rejectUnauthorized, false);
});

// The row names the server name only when one was SENT (architect [a6719a] S1): until 1.8.0 an IP TLS_SCANNER_SNI was
// sent on Node 24 and the row said so truly; it is no longer sent, so the row no longer names it.
const ROWS = [
  { name: 'TLS_SCANNER_SNI an IPv4 other than the target', host: '192.168.0.1', sni: '10.0.0.5', info: 'TLS: TLSv1.2' },
  { name: 'TLS_SCANNER_SNI an IPv6 other than the target', host: '192.168.0.1', sni: 'fe80::1', info: 'TLS: TLSv1.2' },
  { name: 'TLS_SCANNER_SNI a hostname', host: '192.168.0.1', sni: 'localhost', info: 'TLS: TLSv1.2 | SNI: localhost' },
  { name: 'a reverse name', host: '192.168.1.1', reverse: 'router.example.lan', info: 'TLS: TLSv1.2 | SNI: router.example.lan' },
  { name: 'an IPv4 target, no reverse name, no TLS_SCANNER_SNI', host: '192.168.0.1', info: 'TLS: TLSv1.2' },
];
for (const f of ROWS) {
  test(`row text: ${f.name} -> ${JSON.stringify(f.info)}`, async () => {
    dnsP.reverse = async () => { if (f.reverse) return [f.reverse]; throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); };
    if (f.sni) process.env.TLS_SCANNER_SNI = f.sni;
    accept = true;
    const result = await tlsScanner.run(f.host, 0, {});
    const row = result.data.find((d) => d.probe_port === 443);
    assert.equal(row.probe_info, f.info);
  });
}
