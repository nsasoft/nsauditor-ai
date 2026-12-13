// tests/tls_no_handshake_hold.test.mjs
// F1, operator ruling 2026-12-12 "Fix now in 1.6.0 / 2.6.0". A server that accepts ONLY TLS 1.0 and 1.1, re-scanned with
// TLS_SCANNER_VERSIONS=TLSv1.2,TLSv1.3, completes no handshake: 011 wrote its port as closed with no TLS field, so the
// earlier run's weak-version and certificate findings there were read as if the scan had measured the port. Measured on
// Node 24.24.0 / OpenSSL 3.5.10 (v547, /Volumes/T9/dev/v547/f1-measure/): with a real Port Scanner record, `report
// --since` read the three findings NOT COMPARABLE with a false reason ("the check did not run on this service"); with no
// Port Scanner record at the port, it read them RESOLVED.
//
// What the server answered decides it. A refusal IN TLS — an alert (ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION) or a ServerHello
// naming a version outside the offer (ERR_SSL_UNSUPPORTED_PROTOCOL) — says the port speaks TLS, so 011 now IDENTIFIES the
// port (status open: a protocol-specific response) and records that no handshake completed (`tlsNoHandshake`) with the
// versions it offered. It never writes `tls: true` (Enterprise's crypto agent reads that as "a handshake was observed").
// Then a weak version offered and refused compares (it is not accepted: RESOLVED), one not offered reads NOT COMPARABLE,
// and every row that needs a handshake (the certificate, the ciphers) reads NOT COMPARABLE, "no TLS handshake".
// FOURTH QUADRANT, FIRST: a port that answers in something other than TLS (plain HTTP, an SSH banner:
// ERR_SSL_WRONG_VERSION_NUMBER on every version) and a closed port (ECONNREFUSED) gain no such record — a hold that fired
// there would turn every retired TLS port into a gap that never clears.
// C1 (architect [09c0ff] on 1aa2541, measured): a refusal that names no version measures no version. A port that answers
// every hello with a handshake_failure alert (ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE on all four versions, Node 24.24.0 /
// OpenSSL 3.5.10) is identified as TLS as above, but a front end can answer so for a reason that is not the version (a
// name it does not serve, no shared cipher) while the server behind it still accepts TLS 1.0. On a no-handshake port a
// version is measured only where ITS OWN attempt's code names a version refusal (`tlsVersionsRefused`); every other
// offered version reads NOT COMPARABLE, "the answer did not name the version". On a handshake port nothing changes.
// REAL node:tls / node:http / node:net servers, the REAL Port Scanner (003) and TLS Scanner (011), the concluder, runs
// written by the real writers and loaded by the real loader, the history line built the way the CLI builds it.
import './helpers/no_operator_home.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import concluder from '../plugins/result_concluder.mjs';
import portScanner from '../plugins/port_scanner.mjs';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { loadRun, FINDINGS_COUNT_BASIS } from '../utils/report_inputs.mjs';
import { buildScanDelta } from '../utils/scan_delta.mjs';
import { computeDiff, historyServiceEntries, historyHostEntry } from '../utils/scan_history.mjs';
import { serviceFlagState, NOT_COMPARED_REASONS } from '../utils/service_flags.mjs';

process.env.TLS_SCANNER_SNI = 'localhost';
process.env.TLS_SCANNER_TIMEOUT_MS = '4000';
const { default: tlsScanner, __setTlsModuleForTests } = await import('../plugins/tls_scanner.mjs');

const HOST = '127.0.0.1';
const WEAK_ONLY = { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' };
const STRONG_LIST = 'TLSv1.2,TLSv1.3';
const V10 = 'Weak TLS protocol enabled: TLSv1'; const V11 = 'Weak TLS protocol enabled: TLSv1.1'; const SELF = 'Self-signed TLS certificate';
let dir; let creds; let port; let srv;
const sockets = new Set();
const track = (s) => { s.on('connection', (c) => { sockets.add(c); c.on('close', () => sockets.delete(c)); }); return s; };
const shut = async () => {
  if (!srv) return;
  for (const c of sockets) c.destroy();
  sockets.clear();
  await new Promise((r) => srv.close(() => r()));
  srv = null;
};
/** Serve the port with one kind of server (or none, 'closed'). */
async function serve(kind) {
  await shut();
  if (kind === 'closed') return;
  srv = track(kind === 'weak-only' ? tls.createServer({ ...creds, ...WEAK_ONLY }, (s) => s.end())
    : kind === 'tls13-only' ? tls.createServer({ ...creds, minVersion: 'TLSv1.3' }, (s) => s.end())
      : kind === 'http' ? http.createServer((q, r) => r.end('ok'))
        : kind === 'ssh-banner' ? net.createServer((s) => { s.on('error', () => {}); s.write('SSH-2.0-OpenSSH_9.6\r\n'); })
          // C1: a fatal handshake_failure alert (level 2, description 40) to every ClientHello — a refusal naming no version.
          : kind === 'alert-hf' ? net.createServer((c) => { c.on('error', () => {}); c.once('data', () => c.end(Buffer.from([0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x28]))); })
            : null);
  await new Promise((r) => srv.listen(port, HOST, r));
}
before(async () => {
  __setTlsModuleForTests(null);
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-tls-nohs-'));
  const key = path.join(dir, 'k.pem'); const cert = path.join(dir, 'c.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', key, '-out', cert, '-days', '2', '-nodes',
    '-subj', '/CN=localhost'], { stdio: 'ignore' });
  creds = { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  const probe = net.createServer();
  await new Promise((r) => probe.listen(0, HOST, r));
  port = probe.address().port;
  await new Promise((r) => probe.close(() => r()));
  process.env.TLS_SCANNER_PORTS = `${port}:https`;
});
after(async () => { await shut(); if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

/** One scan of the port: the real Port Scanner (unless `withPortScanner` is false), then 011, then the concluder. */
async function scan(versions, { withPortScanner = true } = {}) {
  if (versions) process.env.TLS_SCANNER_VERSIONS = versions; else delete process.env.TLS_SCANNER_VERSIONS;
  try {
    const ps = withPortScanner ? await portScanner.run(HOST, 0, { tcpPorts: [port], udpPorts: [] }) : null;
    const result = await tlsScanner.run(HOST, 0, {});
    const results = [...(ps ? [{ id: '003', name: 'Port Scanner', result: ps }] : []), { id: '011', name: 'TLS Scanner', result }];
    const c = await concluder.run(results);
    const services = (c.result ?? c).services;
    return { ps, result, results, services, at: services.find((s) => s.port === port), row: result.data.find((d) => d.probe_port === port) };
  } finally { delete process.env.TLS_SCANNER_VERSIONS; }
}

let n = 0;
async function writeRun(services, results) {
  n += 1;
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-nohs-'));
  const startedAt = '2026-12-12T11:00:00.000Z';
  const runId = `20261212T1100${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: results.map((r) => r.id), portsRequested: null,
    tier: 'community', ceVersion: '1.6.0', eeVersion: null });
  const d = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, d), { recursive: true });
  const raw = { runId, pluginStatus: results.map((r) => ({ id: r.id, name: r.name, status: 'ran', reason: null })),
    results, conclusion: { result: { host: HOST, services, evidence: [] } } };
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
/** `report --since` between two scans, read at the port: every 011 row by bucket. */
async function since(a, b) {
  const d = buildScanDelta({ baseline: await writeRun(a.services, a.results), current: await writeRun(b.services, b.results) });
  assert.equal(d.comparable, true, 'positive control: the two runs compare');
  const at = (rows) => rows.filter((f) => f.port === port && f.plugin === '011').map((f) => f.title).sort();
  const nc = d.notComparable.filter((f) => f.port === port && f.plugin === '011');
  return { d, resolved: at(d.resolved), newF: at(d.newFindings), unchanged: at(d.unchanged), nc,
    ncBy: Object.fromEntries(nc.map((f) => [f.title, f.detail])) };
}
const line = (s) => ({ findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'community',
  services: historyServiceEntries(s.services, s.results), ...historyHostEntry({ result: { services: s.services, evidence: [] } }) });
const historyAt = (current, previous) => computeDiff(line(current), line(previous)).changedFlags.find((c) => c.port === port) ?? null;

// The baseline every leg compares against: the weak-only server under the default list — TLS 1.0 and 1.1 found weak, the
// self-signed certificate found.
async function baseline() {
  await serve('weak-only');
  const a = await scan(null);
  assert.deepEqual([a.at?.tls, a.at?.weakProtocols, a.at?.certSelfSigned], [true, ['TLSv1', 'TLSv1.1'], true],
    'positive control: the baseline found both weak versions and the self-signed certificate');
  return a;
}

// ── FOURTH QUADRANT, FIRST: a port that does not speak TLS, and a closed port ──────────────────────────────────────────
for (const kind of ['http', 'ssh-banner']) {
  test(`(fourth quadrant, first) a port that answers in ${kind === 'http' ? 'plain HTTP' : 'an SSH banner'}: no TLS answer, no no-handshake record — as before`, async () => {
    await serve(kind);
    for (const versions of [null, STRONG_LIST]) {
      const b = await scan(versions);
      assert.equal(b.row.tlsEvidence.tlsAnsweredNoHandshake, undefined, 'the row does not say the port answered in TLS');
      assert.equal(b.at?.tlsNoHandshake, undefined, 'no record carries tlsNoHandshake');
      assert.equal(b.at?.source, 'port_scanner', 'the port keeps the Port Scanner\'s record; 011 identifies nothing');
      assert.equal(b.at?.tls, undefined);
      assert.equal(b.ps.tcpOpen.includes(port), true, 'premise: the Port Scanner read the port open');
    }
  });
}

test('(fourth quadrant, first) a closed port: no record, and report --since reads the three findings RESOLVED, as before', async () => {
  const a = await baseline();
  await serve('closed');
  const b = await scan(STRONG_LIST);
  assert.equal(b.ps.tcpClosed.includes(port), true, 'premise: the Port Scanner read the port closed');
  assert.equal(b.at, undefined, 'no service record at the port');
  assert.equal(b.row.tlsEvidence.tlsAnsweredNoHandshake, undefined);
  const r = await since(a, b);
  assert.deepEqual(r.resolved, [SELF, V10, V11]);
  assert.deepEqual(r.nc, []);
});

// ── F1: the weak-only server, re-scanned with a list that offers none of its versions ────────────────────────────────
test('(F1) the weak-only server, later list TLSv1.2,TLSv1.3: 011 records the refusal in TLS — open, tlsNoHandshake, the versions offered; never tls: true', async () => {
  await serve('weak-only');
  const b = await scan(STRONG_LIST);
  assert.equal(b.row.tlsEvidence.tlsAnsweredNoHandshake, true);
  assert.deepEqual(b.row.tlsEvidence.versionsOffered, ['TLSv1.2', 'TLSv1.3']);
  assert.match(b.row.probe_info, /^TLS answered, no handshake: TLSv1\.2, TLSv1\.3 refused\b/);
  assert.doesNotMatch(b.row.probe_info, /TLS: /, 'never the handshake form 011\'s concluder reads as a handshake');
  const s = b.at;
  assert.equal(s?.status, 'open');
  assert.equal(s?.source, 'tls-scanner');
  assert.equal(s?.tlsNoHandshake, true);
  assert.deepEqual(s?.tlsVersionsOffered, ['TLSv1.2', 'TLSv1.3']);
  // C1: each refusal named the version (ERR_SSL_UNSUPPORTED_PROTOCOL, ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION): both measured.
  assert.deepEqual([b.row.tlsEvidence.versionsRefused, s?.tlsVersionsRefused], [['TLSv1.2', 'TLSv1.3'], ['TLSv1.2', 'TLSv1.3']]);
  for (const k of ['tls', 'weakProtocols', 'weakCiphers', 'certSelfSigned', 'certExpiry', 'tlsVersionsUnanswered']) {
    assert.equal(k in s, false, `no ${k}: nothing a handshake decides is written`);
  }
  assert.equal(b.result.up, false, 'up still means a handshake completed');
  assert.equal(b.result.failedPorts, undefined, 'not a failed port: the port answered');
});

for (const withPortScanner of [true, false]) {
  test(`(F1) report --since and the history line: the two weak findings NOT COMPARABLE "not offered", the certificate NOT COMPARABLE "no TLS handshake" — never resolved${withPortScanner ? '' : ' (011 alone, no Port Scanner record)'}`, async () => {
    const a = await baseline();
    const b = await scan(STRONG_LIST, { withPortScanner });
    const r = await since(a, b);
    assert.deepEqual(r.resolved, [], 'nothing at the port reads RESOLVED');
    assert.deepEqual(Object.keys(r.ncBy).sort(), [SELF, V10, V11]);
    assert.match(r.ncBy[V10], /the TLS scanner did not offer TLSv1 in this run/);
    assert.match(r.ncBy[V11], /the TLS scanner did not offer TLSv1\.1 in this run/);
    assert.match(r.ncBy[SELF], /no TLS handshake was observed/);
    for (const detail of Object.values(r.ncBy)) assert.doesNotMatch(detail, /did not run on this service/, 'the check ran: never "did not run"');
    const h = historyAt(b, a);
    assert.deepEqual(h?.cleared, [], 'history line: never cleared');
    assert.deepEqual(h?.notCompared.map((x) => x.id).sort(), ['certificate:self_signed', 'certExpiry', 'weakCiphers', 'weakProtocols:TLSv1', 'weakProtocols:TLSv1.1'].sort());
  });
}

test('(F1) weak versions OFFERED and refused in TLS compare: a TLS 1.3-only server offered TLSv1..TLSv1.2 reads them RESOLVED; the certificate NOT COMPARABLE', async () => {
  const a = await baseline();
  await serve('tls13-only');
  const b = await scan('TLSv1,TLSv1.1,TLSv1.2');
  assert.equal(b.at?.tlsNoHandshake, true, 'premise: every offered version refused in TLS');
  assert.deepEqual(b.at?.tlsVersionsRefused, ['TLSv1', 'TLSv1.1', 'TLSv1.2'], 'premise (C1): each refusal named the version (a protocol_version alert)');
  const r = await since(a, b);
  assert.deepEqual(r.resolved, [V10, V11], 'offered and refused: not accepted, so fixed');
  assert.deepEqual(Object.keys(r.ncBy), [SELF]);
  assert.match(r.ncBy[SELF], /no TLS handshake was observed/);
});

test('(F1) the same server under the default list: a handshake, as before — no tlsNoHandshake', async () => {
  await serve('weak-only');
  const b = await scan(null);
  assert.equal(b.at?.tls, true);
  assert.equal(b.at?.tlsNoHandshake, undefined);
  assert.equal(b.row.tlsEvidence.tlsAnsweredNoHandshake, undefined);
});

// ── C1 (architect [09c0ff] on 1aa2541): A REFUSAL THAT NAMES NO VERSION MEASURES NO VERSION ─────────────────────────────
const ALL = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
test('(C1) a port that answers every hello with a handshake_failure alert: identified (open, tlsNoHandshake), no version refused by name; the row never says "refused"', async () => {
  await serve('alert-hf');
  for (const [versions, offered] of [[null, ALL], [STRONG_LIST, ['TLSv1.2', 'TLSv1.3']]]) {
    const b = await scan(versions);
    assert.equal(b.row.tlsEvidence.tlsAnsweredNoHandshake, true, 'the port answered in TLS (an alert record)');
    assert.deepEqual(b.row.tlsEvidence.versionsRefused, [], 'no attempt named a version refusal');
    assert.equal(b.row.probe_info, `TLS answered, no handshake: no version named for ${offered.join(', ')} | SNI: localhost`);
    assert.doesNotMatch(b.row.probe_info, /refused/, 'the row says "refused" only for a version the answer named');
    const s = b.at;
    assert.deepEqual([s?.status, s?.source, s?.tlsNoHandshake, s?.tlsVersionsOffered, s?.tlsVersionsRefused],
      ['open', 'tls-scanner', true, offered, []], 'identified as TLS, no handshake: the certificate and cipher hold stands');
    assert.equal('tls' in s, false);
  }
});

for (const withPortScanner of [true, false]) {
  test(`(C1) report --since and the history line over the handshake_failure port: NOTHING resolved, all three held — the weak versions "did not name the version"${withPortScanner ? '' : ' (011 alone, no Port Scanner record)'}`, async () => {
    const a = await baseline();
    await serve('alert-hf');
    const b = await scan(null, { withPortScanner });
    const r = await since(a, b);
    assert.deepEqual(r.resolved, [], 'nothing at the port reads RESOLVED (the 1aa2541 build read both weak versions RESOLVED)');
    assert.deepEqual(Object.keys(r.ncBy).sort(), [SELF, V10, V11]);
    for (const [t, v] of [[V10, 'TLSv1'], [V11, 'TLSv1.1']]) {
      assert.match(r.ncBy[t], new RegExp(`the TLS scanner offered ${v.replace('.', '\\.')}, got no handshake, and the answer did not name the version in this run`));
    }
    assert.match(r.ncBy[SELF], /no TLS handshake was observed/);
    const h = historyAt(b, a);
    assert.deepEqual(h?.cleared, [], 'history line: never cleared');
    assert.deepEqual(h?.notCompared.filter((x) => x.id.startsWith('weakProtocols:')),
      ['TLSv1', 'TLSv1.1'].map((v) => ({ id: `weakProtocols:${v}`, reason: NOT_COMPARED_REASONS['version-not-named'](v) })));
  });
}

test('(C1) the record table: on a no-handshake record only a version in tlsVersionsRefused is measured; a handshake record reads as (cp) did', () => {
  const noHs = (extra) => ({ port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-scanner', tlsNoHandshake: true,
    tlsVersionsOffered: ALL, ...extra });
  const wp = (rec) => serviceFlagState(rec).checks.weakProtocols;
  const notNamed = (vs) => Object.fromEntries(vs.map((v) => [v, 'version-not-named']));
  assert.deepEqual(wp(noHs({ tlsVersionsRefused: ALL })), { tried: ALL, notTried: 'not-offered' }, 'every refusal named the version');
  assert.deepEqual(wp(noHs({ tlsVersionsRefused: [] })), { tried: [], notTried: 'not-offered', notTriedBy: notNamed(ALL) });
  assert.deepEqual(wp(noHs({})), { tried: [], notTried: 'not-offered', notTriedBy: notNamed(ALL) },
    'a no-handshake record without the field measures no version (the hold direction)');
  assert.deepEqual(wp(noHs({ tlsVersionsRefused: ['TLSv1.2', 'TLSv1.3'], tlsVersionsUnanswered: ['TLSv1'] })),
    { tried: ['TLSv1.2', 'TLSv1.3'], notTried: 'not-offered', notTriedBy: { TLSv1: 'version-unanswered', 'TLSv1.1': 'version-not-named' } });
  assert.equal(wp(noHs({ tlsVersionsOffered: undefined, tlsVersionsRefused: ALL })), 'no-handshake',
    'a no-handshake record that names no offer measures nothing (never "true")');
  // Fourth quadrant: a handshake record compares every answered offered version, as (cp) did — the completed version anchors it.
  const hs = { port: 443, protocol: 'tcp', service: 'https', status: 'open', tls: true, weakProtocols: [], tlsVersionsOffered: ALL };
  assert.deepEqual(wp(hs), { tried: ALL, notTried: 'not-offered' });
  assert.deepEqual(wp({ ...hs, tlsVersionsRefused: [] }), { tried: ALL, notTried: 'not-offered' }, 'the field is read on a no-handshake record only');
  const said = NOT_COMPARED_REASONS['version-not-named']('TLSv1');
  assert.equal(said, 'the TLS scanner offered TLSv1, got no handshake, and the answer did not name the version this run');
  assert.ok(said.endsWith(' this run'), 'the delta re-phrases " this run" to " in this run"');
});
