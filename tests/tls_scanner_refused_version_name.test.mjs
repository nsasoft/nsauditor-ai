// tests/tls_scanner_refused_version_name.test.mjs
// Board (cm), operator ruling 2026-12-12 "Fix now in 1.6.0": a TLS_SCANNER_VERSIONS name Node's TLS refuses (SSLv2,
// SSLv3, a misspelt name) threw synchronously inside check()'s Promise; the port was dropped (no row, no record) or,
// with TLS_SCANNER_DEBUG, read "No TLS supported", closed — on EVERY TLS port of the host (driven v542, record
// audit-evidence-samples/ee-2.2.1/z1/v542/tls-versions/). Now the refused name is NOT PROBED, said on the row with
// Node's reason, the other names are still probed, and a port where every name was refused reads NOT MEASURED, never
// clean and never closed, and is listed in `failedPorts` (the shape Enterprise's not-measured-port gap reads).
//
// REAL node:tls against two local servers, as the record: A accepts TLS 1.2 and later, B TLS 1.0 and later.
// FOURTH QUADRANT FIRST: the default list reads both ports exactly as before.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

process.env.TLS_SCANNER_SNI = 'localhost';
process.env.TLS_SCANNER_TIMEOUT_MS = '4000';
const { default: tlsScanner, conclude, __setTlsModuleForTests } = await import('../plugins/tls_scanner.mjs');
__setTlsModuleForTests(null);

let dir; let A; let B; let pa; let pb;
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-tls-cm-'));
  const key = path.join(dir, 'k.pem'); const cert = path.join(dir, 'c.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', key, '-out', cert, '-days', '2', '-nodes',
    '-subj', '/CN=localhost'], { stdio: 'ignore' });
  const m = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  A = tls.createServer({ ...m, minVersion: 'TLSv1.2' }, (s) => s.end());
  B = tls.createServer({ ...m, minVersion: 'TLSv1', ciphers: 'DEFAULT:@SECLEVEL=0' }, (s) => s.end());
  await new Promise((r) => A.listen(0, '127.0.0.1', r));
  await new Promise((r) => B.listen(0, '127.0.0.1', r));
  [pa, pb] = [A.address().port, B.address().port];
  process.env.TLS_SCANNER_PORTS = `${pa}:https,${pb}:https`;
});
after(() => { A?.close(); B?.close(); if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

async function scan(versions, { debug = false } = {}) {
  if (versions) process.env.TLS_SCANNER_VERSIONS = versions; else delete process.env.TLS_SCANNER_VERSIONS;
  if (debug) process.env.TLS_SCANNER_DEBUG = '1'; else delete process.env.TLS_SCANNER_DEBUG;
  try {
    const result = await tlsScanner.run('127.0.0.1', 0, {});
    const records = await conclude({ host: '127.0.0.1', result });
    const row = (p) => result.data.find((d) => d.probe_port === p);
    const rec = (p) => records.find((i) => i.port === p);
    return { result, row, rec };
  } finally { delete process.env.TLS_SCANNER_DEBUG; delete process.env.TLS_SCANNER_VERSIONS; }
}

test('(fourth quadrant, first) the default list reads both ports as before: no name refused, nothing listed as failed', async () => {
  const s = await scan(null);
  assert.equal(s.row(pa).probe_info, 'TLS: TLSv1.2, TLSv1.3 | SNI: localhost');
  assert.equal(s.row(pb).probe_info, 'TLS: TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 | OLD: yes | SNI: localhost');
  assert.deepEqual(s.rec(pb).weakProtocols, ['TLSv1', 'TLSv1.1']);
  assert.deepEqual([s.rec(pa).status, s.rec(pb).status], ['open', 'open']);
  assert.equal(s.result.failedPorts, undefined);
  assert.deepEqual([s.row(pa).tlsEvidence.notProbed, s.row(pb).tlsEvidence.notProbed], [undefined, undefined]);
});

test('SSLv3 added: both ports read as with the default list, and the row says SSLv3 was NOT PROBED, with Node\'s reason', async () => {
  const base = await scan(null);
  const s = await scan('SSLv3,TLSv1,TLSv1.1,TLSv1.2,TLSv1.3');
  for (const p of [pa, pb]) {
    assert.ok(s.row(p).probe_info.startsWith(base.row(p).probe_info), `${p}: the default reading stands: ${s.row(p).probe_info}`);
    assert.match(s.row(p).probe_info, / \| not probed: SSLv3 \(ERR_TLS_INVALID_PROTOCOL_VERSION: this runtime's TLS cannot offer it\)$/);
    assert.deepEqual(s.row(p).tlsEvidence.notProbed, ['SSLv3']);
    assert.equal(s.rec(p).status, 'open');
  }
  assert.deepEqual(s.rec(pb).weakProtocols, ['TLSv1', 'TLSv1.1'], 'server B still yields its two weak protocols');
  assert.equal(s.result.failedPorts, undefined, 'a port measured with the other names is not a failed port');
});

test('a misspelt name beside the four: the four are probed, B still yields [TLSv1, TLSv1.1], the name is NOT PROBED', async () => {
  const s = await scan('TLSv1,TLSv1.1,tlsv1.2,TLSv1.2,TLSv1.3');
  assert.deepEqual(s.rec(pb).weakProtocols, ['TLSv1', 'TLSv1.1']);
  for (const p of [pa, pb]) assert.deepEqual(s.row(p).tlsEvidence.notProbed, ['tlsv1.2']);
  assert.match(s.row(pa).probe_info, /^TLS: TLSv1\.2, TLSv1\.3 \| SNI: localhost \| not probed: tlsv1\.2 \(/);
});

test('a misspelt name IN PLACE of one: that version is not probed and the row says so (the weak protocols read only from the names probed)', async () => {
  const s = await scan('TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3');
  assert.deepEqual(s.rec(pb).weakProtocols, ['TLSv1.1']);
  assert.match(s.row(pb).probe_info, /not probed: TLSv1\.0 \(ERR_TLS_INVALID_PROTOCOL_VERSION/);
});

test('every name refused: each port reads NOT MEASURED — never "No TLS supported", never closed, never clean — and is a failed port', async () => {
  for (const debug of [false, true]) {
    const s = await scan('SSLv3,TLSv1.0', { debug });
    for (const p of [pa, pb]) {
      const info = s.row(p).probe_info;
      assert.match(info, /^NOT MEASURED — not probed: SSLv3, TLSv1\.0 \(ERR_TLS_INVALID_PROTOCOL_VERSION: this runtime's TLS cannot offer them\)$/, `debug ${debug}: ${info}`);
      assert.doesNotMatch(info, /No TLS supported/);
      assert.equal(s.rec(p).status, 'unknown', `debug ${debug}: not closed`);
      assert.equal(s.rec(p).weakProtocols, undefined, 'no TLS-quality field: nothing reads clean');
      assert.equal(s.rec(p).tls, undefined);
      assert.equal(s.row(p).tlsEvidence.measured, false);
    }
    assert.equal(s.result.up, false);
    assert.deepEqual(s.result.failedPorts.map((f) => f.port).sort(), [pa, pb].sort(), `debug ${debug}`);
    for (const f of s.result.failedPorts) assert.match(f.error, /^not probed: SSLv3, TLSv1\.0 \(ERR_TLS_INVALID_PROTOCOL_VERSION/);
  }
});
