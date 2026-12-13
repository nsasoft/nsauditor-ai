// tests/tls_weak_protocol_per_version.test.mjs
// Board (co), operator ruling 2026-12-12 "Fix now in 1.6.0". The weak TLS protocol finding was measured per ROW (`tls ===
// true`), so where a later run's TLS_SCANNER_VERSIONS left a version unprobed (a misspelt name in its place, or a list
// narrowed on purpose) the earlier run's finding for that version read RESOLVED in `report --since` and CLEARED on the
// history line, though the scanner never offered it. 011's record now carries the versions it offered
// (`tlsVersionsOffered`, an added optional field), and the weakProtocols row is measured per version from it:
//   - a version offered in both runs and gone reads RESOLVED / CLEARED, as before (the fourth quadrant, first);
//   - a version the later run did not offer reads NOT COMPARABLE, with a reason that says it was not offered;
//   - reversed, a version the earlier run did not offer never reads NEW (not comparable / first observed);
//   - a record without the field (saved by Community 1.5.0 or earlier) keeps the per-row reading.
// Board (cp), operator ruling 2026-12-12 "Fix now in 1.6.0" (architect [f40b1f] G1 on the (co) build): "offered" was
// "tried", so a version whose probe got NO answer (a timeout, a connect that failed) read measured, and an earlier finding
// for it read RESOLVED / CLEARED. 011 now also records the offered versions that got no answer (`tlsVersionsUnanswered`,
// written only where one did); they leave the compared set with their own reason, never the "did not offer" sentence. A
// server's refusal is an answer: a TLS alert, a reset or a close (measured on Node 24 / OpenSSL 3.5: the alert surfaces as
// ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION, a reset and a close as ECONNRESET), so a version refused that way still reads
// RESOLVED (the fourth quadrant, first).
// REAL node:tls against two local servers (A: TLS 1.2 and later; B: TLS 1.0 and later), 011's own run() and concluder,
// runs written by the real writers and loaded by the real loader, the history line built the way the CLI builds it.
import './helpers/no_operator_home.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import concluder from '../plugins/result_concluder.mjs';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { loadRun, FINDINGS_COUNT_BASIS } from '../utils/report_inputs.mjs';
import { buildScanDelta } from '../utils/scan_delta.mjs';
import { computeDiff, historyServiceEntries, historyHostEntry } from '../utils/scan_history.mjs';
import { FLAGS_BASIS, serviceFlagState, withNoTlsVersionOffered } from '../utils/service_flags.mjs';

process.env.TLS_SCANNER_SNI = 'localhost';
process.env.TLS_SCANNER_TIMEOUT_MS = '4000';
const { default: tlsScanner, __setTlsModuleForTests, answeredByServer } = await import('../plugins/tls_scanner.mjs');
__setTlsModuleForTests(null);

const HOST = '127.0.0.1';
const FULL = null; // the default list: TLSv1, TLSv1.1, TLSv1.2, TLSv1.3
const MISSPELT = 'TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3'; // TLSv1.0 is not a name Node's TLS accepts: TLS 1.0 is not offered
const NARROW = 'TLSv1.2,TLSv1.3';
const ALL_REFUSED = 'SSLv3,TLSv1.0';

let dir; let A; let B; let pa; let pb; let creds;
const legacy = (minVersion) => tls.createServer({ ...creds, minVersion, ciphers: 'DEFAULT:@SECLEVEL=0' }, (s) => s.end());
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-tls-co-'));
  const key = path.join(dir, 'k.pem'); const cert = path.join(dir, 'c.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', key, '-out', cert, '-days', '2', '-nodes',
    '-subj', '/CN=localhost'], { stdio: 'ignore' });
  creds = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  A = tls.createServer({ ...creds, minVersion: 'TLSv1.2' }, (s) => s.end());
  B = legacy('TLSv1');
  await new Promise((r) => A.listen(0, HOST, r));
  await new Promise((r) => B.listen(0, HOST, r));
  [pa, pb] = [A.address().port, B.address().port];
  process.env.TLS_SCANNER_PORTS = `${pa}:https,${pb}:https`;
});
after(() => { A?.close(); B?.close(); if (dir) fs.rmSync(dir, { recursive: true, force: true }); });
/** Serve B's port with another minimum version (a server that dropped TLS 1.0), then restore it. */
async function withB(minVersion, fn) {
  await new Promise((r) => B.close(r));
  B = legacy(minVersion);
  await new Promise((r) => B.listen(pb, HOST, r));
  try { return await fn(); } finally {
    await new Promise((r) => B.close(r));
    B = legacy('TLSv1');
    await new Promise((r) => B.listen(pb, HOST, r));
  }
}

/** 011's run() with a version list, then the concluder over its result: the services a scan's conclusion holds. */
// With `withPortScanner`, the Port Scanner's (003) reading rides along: both ports open, as a CLI scan of the host records.
const portScanner = () => ({ id: '003', name: 'Port Scanner', result: { up: true, type: 'port-scanner', tcpOpen: [pa, pb], tcpClosed: [],
  tcpFiltered: [], udpOpen: [], udpClosed: [], udpNoResponse: [], data: [] } });
async function scan(versions, { withPortScanner = false } = {}) {
  if (versions) process.env.TLS_SCANNER_VERSIONS = versions; else delete process.env.TLS_SCANNER_VERSIONS;
  try {
    const result = await tlsScanner.run(HOST, 0, {});
    const results = [...(withPortScanner ? [portScanner()] : []), { id: '011', name: 'TLS Scanner', result }];
    const c = await concluder.run(results);
    const services = (c.result ?? c).services;
    return { result, results, services, at: (p) => services.find((s) => s.port === p), row: (p) => result.data.find((d) => d.probe_port === p) };
  } finally { delete process.env.TLS_SCANNER_VERSIONS; }
}

let n = 0;
async function writeRun(services, { ceVersion = '1.6.0', results = null } = {}) {
  n += 1;
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-co-'));
  const startedAt = '2026-12-12T11:00:00.000Z';
  const runId = `20261212T1100${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  const ids = results ? results.map((r) => r.id) : ['011'];
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: ids, portsRequested: null,
    tier: 'community', ceVersion, eeVersion: null });
  const d = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, d), { recursive: true });
  const raw = { runId, pluginStatus: (results ?? [{ id: '011', name: 'TLS Scanner' }]).map((r) => ({ id: r.id, name: r.name, status: 'ran', reason: null })),
    results: results ?? [{ id: '011', name: 'TLS Scanner', result: { up: true } }], conclusion: { result: { host: HOST, services, evidence: [] } } };
  fs.writeFileSync(path.join(outRoot, d, 'scan_conclusion_raw.json'), JSON.stringify(raw), 'utf8');
  await appendHostWritten(outRoot, runId, { host: HOST, dir: d });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  const run = await loadRun(outRoot, runId);
  assert.equal(run.ok, true, `positive control: the run loads (${run.message ?? ''})`);
  const record = JSON.parse(fs.readFileSync(path.join(outRoot, fs.readdirSync(outRoot).find((f) => f.startsWith('scan_run_') && f.endsWith('.json'))), 'utf8'));
  fs.rmSync(outRoot, { recursive: true, force: true });
  return { record, findings: run.model.findings, pluginStatus: run.model.plugins.byHost };
}
/** `report --since`: the delta between two runs, as the weak-protocol rows read it. */
async function since(baseline, current, { baselineResults = null, currentResults = null } = {}) {
  const d = buildScanDelta({ baseline: await writeRun(baseline, { results: baselineResults }), current: await writeRun(current, { results: currentResults }) });
  assert.equal(d.comparable, true, 'positive control: the two runs compare');
  const weak = (rows) => rows.filter((f) => f.serviceFlag === 'weakProtocols' && f.port === pb).map((f) => f.item ?? f.title).sort();
  return { d, newF: weak(d.newFindings), resolved: weak(d.resolved), unchanged: weak(d.unchanged),
    nc: d.notComparable.filter((f) => f.serviceFlag === 'weakProtocols' && f.port === pb) };
}
/** The history line as the CLI writes it (with the run's plugin results), and computeDiff's reading at port B. */
const line = (services, results = []) => ({ findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'community',
  services: historyServiceEntries(services, results), ...historyHostEntry({ result: { services, evidence: [] } }) });
const historyAtB = (current, previous, cr = [], pr = []) => computeDiff(line(current, cr), line(previous, pr)).changedFlags.find((c) => c.port === pb) ?? null;
const titleOf = (v) => `Weak TLS protocol enabled: ${v}`;
const pick = (rows, v) => rows.filter((t) => t.endsWith(v) || t === v);

// ── THE PRODUCER: 011 records the versions it offered ──────────────────────────────────────────────────────────────
test('(fourth quadrant, first) the default list offers all four versions on both ports; the record carries them', async () => {
  const s = await scan(FULL);
  const all = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
  assert.deepEqual([s.row(pa).tlsEvidence.versionsOffered, s.row(pb).tlsEvidence.versionsOffered], [all, all],
    'A refuses TLS 1.0 and 1.1, but they were offered (tried: A answered with an alert)');
  assert.deepEqual([s.at(pa).tlsVersionsOffered, s.at(pb).tlsVersionsOffered], [all, all]);
  assert.deepEqual([s.row(pa).tlsEvidence.versionsUnanswered, s.row(pb).tlsEvidence.versionsUnanswered], [[], []],
    '(cp) A\'s alert is an answer: no version went unanswered');
  assert.deepEqual([s.at(pa).tlsVersionsUnanswered, s.at(pb).tlsVersionsUnanswered], [undefined, undefined],
    '(cp) the record carries the field only where a version went unanswered');
  assert.deepEqual(s.at(pb).weakProtocols, ['TLSv1', 'TLSv1.1']);
  assert.deepEqual(serviceFlagState(s.at(pb)).checks.weakProtocols, { tried: all, notTried: 'not-offered' });
});

test('a name Node refuses is not offered; a name listed twice is offered once', async () => {
  const m = await scan(MISSPELT);
  assert.deepEqual(m.at(pb).tlsVersionsOffered, ['TLSv1.1', 'TLSv1.2', 'TLSv1.3']);
  assert.deepEqual(m.at(pb).weakProtocols, ['TLSv1.1']);
  const s = await scan(`SSLv3,${NARROW},TLSv1.2`);
  assert.deepEqual(s.at(pb).tlsVersionsOffered, ['TLSv1.2', 'TLSv1.3']);
  const r = await scan(ALL_REFUSED);
  assert.deepEqual(r.row(pb).tlsEvidence.versionsOffered, [], 'every name refused: nothing offered');
  assert.equal(r.at(pb), undefined, 'and no service record (status unknown, an evidence row only), as v542');
});

// ── report --since AND THE HISTORY LINE ─────────────────────────────────────────────────────────────────────────────
test('(fourth quadrant, first) a version offered in both runs and gone reads RESOLVED, and CLEARED on the history line', async () => {
  const a = await scan(FULL);
  const b = await withB('TLSv1.1', () => scan(FULL));
  assert.deepEqual(b.at(pb).weakProtocols, ['TLSv1.1'], 'premise: the server dropped TLS 1.0; the scanner offered it');
  assert.equal(b.at(pb).tlsVersionsUnanswered, undefined, '(cp) the server refused TLS 1.0 with an alert: answered');
  const r = await since(a.services, b.services);
  assert.deepEqual([r.resolved, r.nc.length, r.newF], [[titleOf('TLSv1')], 0, []]);
  assert.deepEqual(pick(r.unchanged, 'TLSv1.1'), [titleOf('TLSv1.1')]);
  assert.deepEqual(historyAtB(b.services, a.services)?.cleared, ['weakProtocols:TLSv1']);
  const same = await since(a.services, (await scan(FULL)).services);
  assert.deepEqual([same.newF, same.resolved, same.nc.length], [[], [], 0], 'two identical runs: unchanged');
});

test('(co) a misspelt name in place of TLSv1: the TLS 1.0 finding is NOT COMPARABLE, "not offered" — never resolved, never cleared', async () => {
  const a = await scan(FULL);
  const b = await scan(MISSPELT);
  const r = await since(a.services, b.services);
  assert.deepEqual(r.resolved, [], 'report --since: not RESOLVED');
  assert.equal(r.nc.length, 1);
  assert.match(r.nc[0].detail, /the TLS scanner did not offer TLSv1 in this run, so this finding is NOT reported as fixed/);
  assert.deepEqual(pick(r.unchanged, 'TLSv1.1'), [titleOf('TLSv1.1')], 'the version offered in both runs still compares');
  const h = historyAtB(b.services, a.services);
  assert.deepEqual(h?.cleared, [], 'history line: not CLEARED');
  assert.deepEqual(h?.notCompared, [{ id: 'weakProtocols:TLSv1', reason: 'the TLS scanner did not offer TLSv1 this run' }]);
});

test('(co) a list narrowed to TLSv1.2,TLSv1.3: both weak findings are NOT COMPARABLE, never resolved or cleared', async () => {
  const a = await scan(FULL);
  const b = await scan(NARROW);
  assert.deepEqual([b.at(pb).weakProtocols, b.at(pb).tlsVersionsOffered], [[], ['TLSv1.2', 'TLSv1.3']]);
  const r = await since(a.services, b.services);
  assert.deepEqual([r.resolved, r.nc.length], [[], 2]);
  for (const nc of r.nc) assert.match(nc.detail, /the TLS scanner did not offer TLSv1(\.1)? in this run/);
  const h = historyAtB(b.services, a.services);
  assert.deepEqual(h?.cleared, []);
  assert.deepEqual(h?.notCompared.map((x) => x.id), ['weakProtocols:TLSv1', 'weakProtocols:TLSv1.1']);
});

test('(co) reversed: a version the earlier run did not offer never reads NEW (not comparable; first observed on the history line)', async () => {
  const a = await scan(MISSPELT);
  const b = await scan(FULL);
  const r = await since(a.services, b.services);
  assert.deepEqual(r.newF, [], 'report --since: not NEW');
  assert.equal(r.nc.length, 1);
  assert.match(r.nc[0].detail, /the TLS scanner did not offer TLSv1 in the baseline run, so this finding is NOT reported as new/);
  const h = historyAtB(b.services, a.services);
  assert.deepEqual([h?.appeared, h?.firstObserved], [[], ['weakProtocols:TLSv1']]);
});

// Measured before the fix (v543): with every listed name refused, 011 writes no service record for the port (an evidence
// row, status unknown, and `failedPorts`). Where nothing else records the port, `report --since` read the earlier run's
// weak-protocol and self-signed findings there RESOLVED (driven through the CLI with `--plugins 011`: record
// Z/v543/tls-versions-since/drive-allrefused-011-only.out.txt); the history line read them not compared ("the service is
// not in this scan"). The Port Scanner reading in this file is a stub with no data rows, so it leaves no record either. A
// real Port Scanner's record stays on the port, and before the fix --since read "the check did not run on this service"
// there (Z/v543/tls-versions-since-before/, R6). The loader now reads 011's `failedPorts`: every 011 row at that port is
// `no-version-offered`. (A CLI scan whose Port Scanner reading gives the port a service record: the next leg and the
// v543 record.)
for (const withPortScanner of [false, true]) {
  test(`(co) the all-refused later run${withPortScanner ? ' (Port Scanner: both ports open)' : ''}: every 011 finding at the port is NOT COMPARABLE, "not offered"`, async () => {
    const a = await scan(FULL, { withPortScanner });
    const b = await scan(ALL_REFUSED, { withPortScanner });
    assert.equal(b.at(pb), undefined, 'premise: no service record at the port');
    assert.deepEqual(b.result.failedPorts.map((f) => f.port).sort(), [pa, pb].sort(), 'premise: 011 lists both ports as failed');
    const opts = { baselineResults: withPortScanner ? a.results : null, currentResults: b.results };
    const r = await since(a.services, b.services, opts);
    assert.equal(r.d.resolved.filter((f) => f.port === pb || f.port === pa).length, 0, 'nothing at either port reads RESOLVED');
    const none = (side, as) => `the TLS scanner offered no TLS version on this port in ${side}, so this finding is NOT reported as ${as}.`;
    assert.deepEqual(r.nc.map((x) => x.detail), [none('this run', 'fixed'), none('this run', 'fixed')], 'TLSv1 and TLSv1.1');
    const cert = r.d.notComparable.filter((f) => f.port === pb && f.serviceFlag === 'certSelfSigned');
    assert.deepEqual(cert.map((f) => f.detail), [none('this run', 'fixed')]);
    const back = await since(b.services, a.services, { baselineResults: b.results, currentResults: withPortScanner ? a.results : null });
    assert.equal(back.d.newFindings.filter((f) => f.port === pb).length, 0, 'reversed: nothing at the port reads NEW');
    assert.deepEqual(back.nc.map((x) => x.detail), [none('the baseline run', 'new'), none('the baseline run', 'new')]);
    const h = historyAtB(b.services, a.services, b.results, a.results);
    assert.deepEqual(h?.cleared, [], 'history line: never cleared');
    assert.deepEqual([...new Set(h?.notCompared.map((x) => x.reason))], ['the service is not in this scan'], 'no record on the port: as before (stated)');
  });
}

test('(co) the history line, where the all-refused port has a service record (a CLI scan\'s Port Scanner reading): every 011 row "offered no TLS version"', async () => {
  const a = await scan(FULL);
  const b = await scan(ALL_REFUSED);
  // As the v543 CLI drive saved it: the Port Scanner's open record on the port, carrying no 011 field.
  const portRecord = { port: pb, protocol: 'tcp', service: 'https', status: 'open', source: 'port-scanner' };
  assert.equal(serviceFlagState(portRecord).checks.weakProtocols, undefined, 'premise: no 011 row applies to that record');
  const h = historyAtB([portRecord], a.services, b.results, a.results);
  assert.deepEqual(h?.cleared, []);
  const reason = 'the TLS scanner offered no TLS version on this port this run';
  assert.deepEqual(h?.notCompared, [{ id: 'certificate:self_signed', reason }, { id: 'weakProtocols:TLSv1', reason },
    { id: 'weakProtocols:TLSv1.1', reason }, { id: 'weakCiphers', reason }, { id: 'certExpiry', reason }]);
  const without = historyAtB([portRecord], a.services, [], a.results);
  assert.match(without?.notCompared[0]?.reason ?? '', /the check did not run on this service this run/, 'without 011\'s results: as before');
  assert.deepEqual(historyServiceEntries([portRecord], b.results)[0].checks, withNoTlsVersionOffered(),
    'the entry gains the 011 rows; nothing is added beside it');
  assert.equal(historyServiceEntries([], b.results).length, 0, 'no service record: no entry is invented');
  const quic = { port: pb, protocol: 'udp', service: 'quic', status: 'open', source: 'udp' };
  assert.deepEqual(historyServiceEntries([quic], b.results)[0].checks, {}, 'a UDP entry on the same port number is not 011\'s');
  // Another plugin's failedPorts (040's TLS certificate audit writes the same shape) is not 011's: it says nothing of
  // the versions 011 offered.
  const cert040 = { id: '040', name: 'TLS Cert Auditor', result: { up: false, failedPorts: [{ port: pb, error: 'ETIMEDOUT' }] } };
  assert.deepEqual(historyServiceEntries([portRecord], [cert040])[0].checks, {}, '040\'s failedPorts alone: nothing added');
  assert.deepEqual(historyServiceEntries([portRecord], [cert040, ...b.results])[0].checks, withNoTlsVersionOffered(), '011\'s, read past 040\'s');
});

// ── A RECORD WITHOUT THE FIELD (saved by Community 1.5.0 or earlier) ──────────────────────────────────────────────
const asSavedBy150 = (services) => services.map(({ tlsVersionsOffered, ...rest }) => rest);
test('a record saved before the field: that side reads per row, as before; the side that carries it reads per version', async () => {
  const a = await scan(FULL);
  const b = await scan(MISSPELT);
  assert.equal(serviceFlagState(asSavedBy150(b.services).find((s) => s.port === pb)).checks.weakProtocols, true);
  const old = await since(asSavedBy150(a.services), asSavedBy150(b.services));
  assert.deepEqual(old.resolved, [titleOf('TLSv1')], 'both records without the field: RESOLVED, as Community 1.5.0 read it (stated)');
  const mixed = await since(asSavedBy150(a.services), b.services);
  assert.deepEqual([mixed.resolved, mixed.nc.length], [[], 1], 'the later record carries the field: not comparable');
  assert.equal(FLAGS_BASIS, 'service-flags-v2', 'the history basis does not move: a v2 reader reads { tried } already');
});

// ── weakCiphers: the cipher each version NEGOTIATED ────────────────────────────────────────────────────────────────
// PINNED, NOT ENDORSED: a weak cipher is keyed by its name, not by the version it was negotiated on, so it is not
// compared per version. Gone, it never reads resolved (an empty list is not proof: `negotiated-only`, as before). A weak
// cipher seen in the later run only on a version the earlier run did not offer reads NEW. The 1.6.0 CHANGELOG states it.
// The records are 011's own shape through its own concluder (a local server negotiating a weak cipher on TLS 1.0 only is
// not one Node 24's OpenSSL serves).
test('PINNED, NOT ENDORSED (co): a weak cipher seen only on a version the earlier run did not offer reads NEW', async () => {
  const { conclude: c011 } = await import('../plugins/tls_scanner.mjs');
  const rec = async (ciphers) => (await c011({ host: HOST, result: { data: [{ probe_protocol: 'tcp', probe_port: pb, probe_service: 'https',
    probe_info: `TLS: ${Object.keys(ciphers).join(', ')}`, tlsEvidence: { tls: true, supportedVersions: Object.keys(ciphers), ciphers,
      versionsOffered: Object.keys(ciphers) } }] } }))[0];
  const before = await rec({ 'TLSv1.2': 'ECDHE-RSA-AES128-GCM-SHA256' });
  const later = await rec({ TLSv1: 'DES-CBC3-SHA', 'TLSv1.2': 'ECDHE-RSA-AES128-GCM-SHA256' });
  assert.deepEqual([before.weakCiphers, later.weakCiphers], [[], ['DES-CBC3-SHA']], 'premise: the records 011 writes');
  const d = buildScanDelta({ baseline: await writeRun([before]), current: await writeRun([later]) });
  assert.deepEqual(d.newFindings.filter((f) => f.serviceFlag === 'weakCiphers').map((f) => f.item ?? f.title).length, 1, 'NEW');
});


// ── (cp) A VERSION THAT GOT NO ANSWER IS NOT COMPARED; A REFUSAL IS AN ANSWER ────────────────────────────────────
// Re-stated from the PINNED, NOT ENDORSED (co) leg (architect [f40b1f] G1): it pinned that a probe with NO answer counted
// as offered, so an earlier finding for that version read RESOLVED and CLEARED. Operator ruling 2026-12-12 "Fix now in
// 1.6.0": the same drive now reads NOT COMPARABLE with its own reason. Driven: a TCP front before server B that passes
// everything, then either never answers (`swallow`) or resets (`reset`) a ClientHello of TLS 1.1 or lower
// (client_version 0x0301 / 0x0302).
function front(targetPort) {
  let mode = null;
  let oldSeen = 0; // the old ClientHellos seen since the mode was set, so one probe of a version listed twice can be swallowed
  const open = new Set();
  const srv = net.createServer((c) => {
    open.add(c); c.on('close', () => open.delete(c));
    c.on('error', () => {});
    c.once('data', (first) => {
      const old = first[0] === 0x16 && first[5] === 0x01 && first[9] === 0x03 && first[10] < 0x03;
      const k = old ? oldSeen++ : -1;
      if (old && (mode === 'swallow' || (mode === 'swallow-first' && k === 0) || (mode === 'swallow-second' && k === 1)
        || (mode === 'swallow-tls10' && first[10] === 0x01))) return; // never answered: the probe times out
      if (mode === 'reset' && old) { c.resetAndDestroy(); return; } // the server refuses with a TCP reset
      const up = net.connect(targetPort, HOST, () => { up.write(first); c.pipe(up).pipe(c); });
      open.add(up); up.on('close', () => open.delete(up));
      up.on('error', () => c.destroy());
    });
  });
  return { srv, set: (m) => { mode = m; oldSeen = 0; }, close: () => new Promise((r) => { for (const x of open) x.destroy(); srv.close(r); }) };
}
async function viaFront(fn, target = pb) {
  const f = front(target);
  await new Promise((r) => f.srv.listen(0, HOST, r));
  const pf = f.srv.address().port;
  const saved = { ports: process.env.TLS_SCANNER_PORTS, timeout: process.env.TLS_SCANNER_TIMEOUT_MS };
  process.env.TLS_SCANNER_PORTS = `${pf}:https`;
  process.env.TLS_SCANNER_TIMEOUT_MS = '1500';
  try {
    const at = (s) => s.services.find((x) => x.port === pf);
    const delta = async (a, b) => {
      const d = buildScanDelta({ baseline: await writeRun(a.services), current: await writeRun(b.services) });
      const weak = (rows) => rows.filter((x) => x.port === pf && x.serviceFlag === 'weakProtocols');
      return { resolved: weak(d.resolved).map((x) => x.title).sort(), newF: weak(d.newFindings).map((x) => x.title).sort(),
        nc: weak(d.notComparable).map((x) => x.detail).sort() };
    };
    const hist = (b, a) => computeDiff(line(b.services), line(a.services)).changedFlags.find((c) => c.port === pf) ?? null;
    return await fn({ f, pf, at, delta, hist });
  } finally {
    process.env.TLS_SCANNER_PORTS = saved.ports;
    process.env.TLS_SCANNER_TIMEOUT_MS = saved.timeout;
    await f.close();
  }
}
const ALL = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
const OLD = ['weakProtocols:TLSv1', 'weakProtocols:TLSv1.1'];

test('(cp, fourth quadrant, first) a version the server refused with a RESET in the later run is answered: RESOLVED and CLEARED', async () => {
  await viaFront(async ({ f, pf, at, delta, hist }) => {
    const a = await scan(FULL);
    f.set('reset');
    const b = await scan(FULL);
    assert.deepEqual([at(a).weakProtocols, at(b).weakProtocols], [['TLSv1', 'TLSv1.1'], []], 'premise: TLS 1.0 and 1.1 accepted, then reset');
    assert.deepEqual(b.row(pf).tlsEvidence.versionsUnanswered, [], 'a reset is an answer');
    assert.deepEqual([a.row(pf).probe_info, b.row(pf).probe_info], ['TLS: TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 | OLD: yes | SNI: localhost',
      'TLS: TLSv1.2, TLSv1.3 | SNI: localhost'], 'every version answered: the rows read as before (cp)');
    assert.deepEqual([at(b).tlsVersionsOffered, at(b).tlsVersionsUnanswered], [ALL, undefined]);
    const r = await delta(a, b);
    assert.deepEqual([r.resolved, r.nc], [[titleOf('TLSv1'), titleOf('TLSv1.1')], []], 'report --since: RESOLVED');
    assert.deepEqual(hist(b, a)?.cleared, OLD, 'history line: CLEARED');
  });
});

test('(cp) re-stated: a version whose probe got NO answer is NOT COMPARABLE, "tried and got no answer" — never resolved, never cleared', async () => {
  await viaFront(async ({ f, pf, at, delta, hist }) => {
    const a = await scan(FULL);
    f.set('swallow');
    const b = await scan(FULL);
    assert.deepEqual([at(a).weakProtocols, at(b).weakProtocols], [['TLSv1', 'TLSv1.1'], []], 'premise: TLS 1.0 and 1.1 answered, then not');
    // Architect [95530b] G1 on 1b59de0: the row named only the versions accepted, so the scan's own reading of the port
    // was clean over the two it got no answer for. It names them now (no error code in it: see the 011 comment).
    assert.equal(b.row(pf).probe_info, 'TLS: TLSv1.2, TLSv1.3 | SNI: localhost | no answer, not measured: TLSv1, TLSv1.1');
    assert.deepEqual(at(b).tlsVersionsOffered, ALL, '"offered" still names every version tried');
    assert.deepEqual([b.row(pf).tlsEvidence.versionsUnanswered, at(b).tlsVersionsUnanswered], [['TLSv1', 'TLSv1.1'], ['TLSv1', 'TLSv1.1']]);
    assert.deepEqual(serviceFlagState(at(b)).checks.weakProtocols, { tried: ['TLSv1.2', 'TLSv1.3'], notTried: 'not-offered',
      notTriedBy: { TLSv1: 'version-unanswered', 'TLSv1.1': 'version-unanswered' } });
    const r = await delta(a, b);
    assert.deepEqual(r.resolved, [], 'report --since: not RESOLVED');
    assert.deepEqual(r.nc, ['TLSv1', 'TLSv1.1'].map((v) => `the TLS scanner tried ${v} and got no answer in this run, so this finding is NOT reported as fixed.`));
    const h = hist(b, a);
    assert.deepEqual(h?.cleared, [], 'history line: not CLEARED');
    assert.deepEqual(h?.notCompared, OLD.map((id) => ({ id, reason: `the TLS scanner tried ${id.slice(14)} and got no answer this run` })));
    // Reversed: the earlier run got no answer, the later one finds TLS 1.0 and 1.1 accepted — never NEW.
    const back = await delta(b, a);
    assert.deepEqual(back.newF, [], 'report --since: not NEW');
    assert.deepEqual(back.nc, ['TLSv1', 'TLSv1.1'].map((v) => `the TLS scanner tried ${v} and got no answer in the baseline run, so this finding is NOT reported as new.`));
    assert.deepEqual([hist(a, b)?.appeared, hist(a, b)?.firstObserved], [[], OLD], 'history line: first observed, not appeared');
  });
});

test('(cp) a version listed twice and answered once, first or second, was answered: it compares', async () => {
  await viaFront(async ({ f, pf, at, delta }) => {
    const a = await scan('TLSv1,TLSv1,TLSv1.2');
    f.set('swallow-first');
    const b = await scan('TLSv1,TLSv1,TLSv1.2');
    assert.deepEqual([at(a).weakProtocols, at(b).weakProtocols], [['TLSv1', 'TLSv1'], ['TLSv1']], 'premise: the second TLS 1.0 probe answered');
    assert.deepEqual([b.row(pf).tlsEvidence.versionsUnanswered, at(b).tlsVersionsUnanswered], [[], undefined]);
    assert.deepEqual((await delta(a, b)).nc, [], 'TLS 1.0 compares');
    f.set('swallow-second');
    const c = await scan('TLSv1,TLSv1,TLSv1.2');
    assert.deepEqual(at(c).weakProtocols, ['TLSv1'], 'premise: the first TLS 1.0 probe answered, the second did not');
    assert.deepEqual([c.row(pf).tlsEvidence.versionsUnanswered, at(c).tlsVersionsUnanswered], [[], undefined], 'the order does not matter');
  });
});

test('(cp) a port with no handshake, one version refused and one unanswered: the row names the version it got no answer for', async () => {
  await viaFront(async ({ f, pf }) => {
    // Before server A (TLS 1.2 and later): TLS 1.0 never answered, TLS 1.1 refused by A with an alert.
    f.set('swallow-tls10');
    const s = await scan('TLSv1,TLSv1.1');
    assert.deepEqual([s.row(pf).tlsEvidence.tls, s.row(pf).tlsEvidence.versionsUnanswered], [false, ['TLSv1']], 'premise');
    // F1 (Community 1.6.0) RE-STATED: TLS 1.1 was refused with an alert, so the port answered in TLS and the row leads
    // with that (it read 'SNI: localhost | …' before); the unanswered version keeps its own clause.
    assert.equal(s.row(pf).probe_info, 'TLS answered, no handshake: TLSv1.1 refused | SNI: localhost | no answer, not measured: TLSv1');
    f.set('swallow');
    const n = await scan('TLSv1,TLSv1.1');
    assert.deepEqual(n.row(pf).tlsEvidence.versionsUnanswered, ['TLSv1', 'TLSv1.1']);
    assert.equal(n.row(pf).probe_info, 'ETIMEDOUT | SNI: localhost', 'every attempt failed in transport: the transport class leads, as before (no bit added)');
  }, pa);
});

test('(cp) a connect that failed for one version (a real ECONNREFUSED): that version alone is not compared', async () => {
  const z = net.createServer();
  await new Promise((r) => z.listen(0, HOST, r));
  const closed = z.address().port;
  await new Promise((r) => z.close(r));
  const a = await scan(FULL);
  // Real node:tls throughout; TLS 1.0's connect goes to a port nothing listens on, as if the service went down for it.
  __setTlsModuleForTests({ connect: (o, cb) => tls.connect(o.port === pb && o.minVersion === 'TLSv1' ? { ...o, port: closed } : o, cb) });
  let b;
  try { b = await scan(FULL); } finally { __setTlsModuleForTests(null); }
  assert.deepEqual(b.at(pb).weakProtocols, ['TLSv1.1'], 'premise: TLS 1.1 still answered and accepted');
  assert.deepEqual([b.at(pb).tlsVersionsUnanswered, b.at(pa).tlsVersionsUnanswered], [['TLSv1'], undefined]);
  const r = await since(a.services, b.services);
  assert.deepEqual([r.resolved, pick(r.unchanged, 'TLSv1.1')], [[], [titleOf('TLSv1.1')]]);
  assert.deepEqual(r.nc.map((x) => x.detail), ['the TLS scanner tried TLSv1 and got no answer in this run, so this finding is NOT reported as fixed.']);
  assert.deepEqual(historyAtB(b.services, a.services)?.notCompared, [{ id: 'weakProtocols:TLSv1', reason: 'the TLS scanner tried TLSv1 and got no answer this run' }]);
});

test('(cp) which failures are an ANSWER: a server-sent TLS error, a reset or a close; any other failure is not', () => {
  // Declared, not computed. The first four were measured above or in the 011 transport-class tests on Node 24 / OpenSSL 3.5.
  for (const code of ['ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE', 'ERR_SSL_WRONG_VERSION_NUMBER',
    'ERR_SSL_PACKET_LENGTH_TOO_LONG', 'ECONNRESET', 'EPIPE']) assert.equal(answeredByServer(code), true, code);
  // Not an answer: the probe's own timeout, a connect that failed, a route that failed, a local abort, a client-side
  // refusal (nothing was sent), and any failure this build does not name — the direction that reads NOT COMPARABLE.
  for (const code of ['ETIMEDOUT', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'ECONNABORTED',
    'ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'EAI_AGAIN', null, undefined, '']) assert.equal(answeredByServer(code), false, String(code));
});

test('(cp) a record with tlsVersionsOffered and without tlsVersionsUnanswered reads every offered version as compared, as before', () => {
  const rec = { port: 443, protocol: 'tcp', service: 'https', status: 'open', tls: true, weakProtocols: [], tlsVersionsOffered: ALL };
  assert.deepEqual(serviceFlagState(rec).checks.weakProtocols, { tried: ALL, notTried: 'not-offered' });
  assert.deepEqual(serviceFlagState({ ...rec, tlsVersionsUnanswered: [] }).checks.weakProtocols, { tried: ALL, notTried: 'not-offered' });
  assert.deepEqual(serviceFlagState({ ...rec, tlsVersionsUnanswered: ['TLSv1.3', 'SSLv3'] }).checks.weakProtocols,
    { tried: ['TLSv1', 'TLSv1.1', 'TLSv1.2'], notTried: 'not-offered', notTriedBy: { 'TLSv1.3': 'version-unanswered' } },
    'a name the record did not offer stays "not offered"');
});

// ── THE LOADER'S MERGE, AND 011'S DEBUG ROW ─────────────────────────────────────────────────────────────────────────
test('(co) a service another producer recorded on the all-refused port keeps its own checks; 011\'s rows are added where it has none', async () => {
  const { serviceFlagStatesOf } = await import('../utils/report_inputs.mjs');
  // Planted: a record on the port that already carries a TLS state of its own (`tls: true`, read per row) and HTTP's.
  const svc = { port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'http', methodsTested: true, dangerousMethods: [], tls: true };
  const raw = { results: [{ id: '011', name: 'TLS Scanner', result: { up: false, failedPorts: [{ port: 443, error: 'x' }, { port: 8443, error: 'x' }] } }],
    conclusion: { result: { host: HOST, services: [svc], evidence: [] } } };
  const st = serviceFlagStatesOf(raw);
  const at = (p) => st.services.find((s) => s.port === p);
  assert.equal(at(443).checks.dangerousMethods, true, 'HTTP\'s own check stays');
  assert.equal(at(443).checks.weakProtocols, true, 'a state the record measured itself is not overwritten');
  assert.equal(at(443).checks.weakCiphers, true);
  assert.deepEqual(at(8443), { port: 8443, transport: 'tcp', flags: [], checks: { weakProtocols: 'no-version-offered',
    weakCiphers: 'no-version-offered', certSelfSigned: 'no-version-offered', certExpiry: 'no-version-offered' } });
  assert.equal(serviceFlagStatesOf({ ...raw, results: [] }).services.length, 1, 'no 011 result: nothing added');
});

test('a port whose probe threw: with TLS_SCANNER_DEBUG, run() keeps its debug row and carries no offered list', async () => {
  const boom = { connect: () => ({ setTimeout: () => { throw new Error('boom'); }, on: () => {} }) };
  __setTlsModuleForTests(boom);
  process.env.TLS_SCANNER_DEBUG = '1';
  try {
    const result = await tlsScanner.run(HOST, 0, {});
    assert.deepEqual(result.data.map((d) => [d.probe_port, d.tlsEvidence.versionsOffered]).sort(), [[pa, undefined], [pb, undefined]].sort());
  } finally { __setTlsModuleForTests(null); delete process.env.TLS_SCANNER_DEBUG; }
});
