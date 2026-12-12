// tests/service_flag_report_reach.test.mjs
// Board (s1b), the fix (rides Community 1.6.0; the operator held the release for it, 2026-12-12). A finding the concluder
// records as a FLAG on a service row (the MCP Critical `mcpAnonymousToolList`, a dangerous HTTP method, an anonymous FTP
// login, an SMB null session, ...) was graded by `--fail-on`, SARIF, the Markdown report and the history line, and read by
// nothing that builds the report rows: the executive report printed CRITICAL 0 over a host `--fail-on critical` failed
// (driven, Enterprise Z/v541/bw-since). The rows now carry it. What is held here:
//   THE SET IS DERIVED: every SERVICE_FLAGS row is shaped, or declared in FLAGS_REPORTED_BY_PRODUCER with a reason, and a
//     declared row whose premise fails on a host is shaped there after all (noise, never silence).
//   ONE SEVERITY SOURCE: a shaped row carries the grade `--fail-on` and SARIF read (conclusionFindings).
//   ONE FINDING, ONE ROW: an analysis agent's queue entry that restates a flag the rows already carry is set aside, its
//     remediation kept on the flag's row; an agent entry with no such flag row stays.
//   THE COMPARISON reads both runs' saved flags: present in both reads unchanged; new only where the baseline measured
//     the check; never new (not comparable, with the reason) where the baseline did not measure it or recorded no
//     service checks at all; never resolved where this run did not measure it.
//   THE HISTORY COUNT reads them too, so its basis moved (loader-shaped-v3) and a count across the bases is refused.
// Runs are written by the real writers, loaded by the real loader, rendered by the real renderer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import concluder from '../plugins/result_concluder.mjs';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { loadRun, countHostFindings, FINDINGS_COUNT_BASIS, shapeHostFindings } from '../utils/report_inputs.mjs';
import { renderExecutiveReport } from '../utils/executive_report.mjs';
import { buildScanDelta } from '../utils/scan_delta.mjs';
import { SERVICE_FLAGS, FLAGS_REPORTED_BY_PRODUCER, AGENT_FLAG_RESTATEMENTS, conclusionFindings } from '../utils/service_flags.mjs';
import { computeDiff, historyServiceEntry, historyHostEntry } from '../utils/scan_history.mjs';

const HOST = '10.0.0.9';
const RENDERED_AT = new Date('2026-12-12T12:00:00.000Z');

const mcp = (flags) => ({ port: 8765, protocol: 'tcp', service: 'mcp', program: 'MCP Server', version: '2025-06-18', status: 'open',
  source: 'mcp', ...flags });
const ftp = (flags) => ({ port: 21, protocol: 'tcp', service: 'ftp', program: 'vsftpd', version: '3.0.3', status: 'open', source: 'ftp',
  ...flags });
const http006 = (fields) => ({ id: '006', name: 'HTTP Probe', result: { up: true, program: 'nginx', version: '1.18.0', ...fields,
  data: [{ probe_protocol: 'http', probe_port: 80, probe_info: 'Server: nginx/1.18.0' }] } });
const agentEntry = (source, raw, { port = 21, title = 'Anonymous FTP login', severity = 'MEDIUM', summary = 'Disable anonymous FTP.' } = {}) => ({
  id: `F-${source}-${Object.keys(raw)[0]}-${port}`, category: 'AUTH', status: 'UNVERIFIED', severity, cvss: 5.3, title,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc', program: 'p', version: 'v' },
  evidence: { source, cve: [], mitre: [], raw }, remediation: { summary, effort: 'low', references: [] } });

let n = 0;
async function writeRun({ services, results = [], plugins = ['070'], queue = null, tier = 'community', ceVersion = '1.6.0',
  eeVersion = null, conclusion = true, startedAt = '2026-12-12T11:00:00.000Z' }) {
  n += 1;
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-s1b-'));
  const runId = `20261212T1100${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: plugins, portsRequested: null,
    tier, ceVersion, eeVersion });
  const dir = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
  const raw = { runId, pluginStatus: plugins.map((id) => ({ id, name: `p${id}`, status: 'ran', reason: null })),
    results: results.length ? results : plugins.map((id) => ({ id, name: `p${id}`, result: { up: true } })) };
  if (conclusion) raw.conclusion = { result: { host: HOST, services, evidence: [] } };
  fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify(raw), 'utf8');
  if (queue) fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
  await appendHostWritten(outRoot, runId, { host: HOST, dir });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  const run = await loadRun(outRoot, runId);
  assert.equal(run.ok, true, `positive control: the run loads (${run.message ?? ''})`);
  const record = JSON.parse(fs.readFileSync(path.join(outRoot, fs.readdirSync(outRoot).find((f) => f.startsWith('scan_run_') && f.endsWith('.json'))), 'utf8'));
  fs.rmSync(outRoot, { recursive: true, force: true });
  return { model: run.model, record, raw };
}
const side = ({ model, record }) => ({ record, findings: model.findings, pluginStatus: model.plugins.byHost });
const bars = (html) => Object.fromEntries([...html.matchAll(/data-severity="([A-Z]+)" data-count="(\d+)"/g)].map((m) => [m[1], Number(m[2])]));
const flagRows = (model) => model.findings.filter((f) => f.serviceFlag != null);

// ── FOURTH QUADRANT FIRST: two identical runs compare quiet ─────────────────────────────────────────────────────────
test('two identical runs carrying the MCP flags compare as unchanged — never new, never resolved', async () => {
  const flags = { mcpAnonymousToolList: ['tool_0', 'tool_1'], mcpCleartextTransport: true };
  const a = await writeRun({ services: [mcp(flags)] });
  const b = await writeRun({ services: [mcp(flags)] });
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.equal(d.comparable, true);
  assert.deepEqual([d.newFindings.length, d.resolved.length, d.notComparable.length], [0, 0, 0]);
  assert.equal(d.unchanged.filter((f) => f.serviceFlag != null).length, 2, 'both flag rows read unchanged');
});

test('the executive report lists and counts the MCP Critical: severity chart, Top Risks, findings table', async () => {
  const { model } = await writeRun({ services: [mcp({ mcpAnonymousToolList: ['tool_0'], mcpCleartextTransport: true })] });
  const html = renderExecutiveReport(model, {}, { renderedAt: RENDERED_AT });
  const b = bars(html);
  assert.equal(b.CRITICAL, 1, 'the severity chart counts the anonymous tool list');
  assert.equal(b.HIGH, 1, 'and the cleartext transport');
  assert.match(html, /MCP server lists its tools without authentication/);
  const top = html.slice(html.indexOf('Top Risks'), html.indexOf('Top Risks') + 4000);
  assert.match(top, /MCP server lists its tools without authentication/, 'a Top Risks row');
  const row = flagRows(model).find((f) => f.serviceFlag === 'mcpAnonymousToolList');
  assert.deepEqual([row.plugin, row.port, row.protocol, row.severity], ['070', 8765, 'tcp', 'CRITICAL']);
});

test('ONE SEVERITY SOURCE: each shaped flag row carries the grade --fail-on and SARIF read (conclusionFindings)', async () => {
  const services = (await concluder.run([http006({ methodsTested: true, allowedMethods: ['GET', 'PUT'], dangerousMethods: ['PUT'] })])).services;
  services.push(mcp({ mcpAnonymousAccess: true, mcpDeprecatedProtocol: '2024-11-05', mcpInspectorExposed: true }),
    ftp({ anonymousLogin: true, anonymousLoginTested: true }));
  const { model } = await writeRun({ services, plugins: ['006', '070', '004'] });
  const graded = conclusionFindings({ result: { services } }, HOST)
    .filter((f) => !(f.key in FLAGS_REPORTED_BY_PRODUCER))
    .map((f) => `${f.key}|${f.port}|${f.title}|${String(f.severity).toUpperCase()}`).sort();
  const rows = flagRows(model).map((f) => `${f.serviceFlag}|${f.port}|${f.title}|${f.severity}`).sort();
  assert.ok(graded.length >= 5, 'positive control: the conclusion grades the planted flags');
  assert.deepEqual(rows, graded);
});

// ── THE SET IS DERIVED ───────────────────────────────────────────────────────────────────────────────────────────
test('UNIVERSE PIN: every SERVICE_FLAGS row is shaped, or declared reported by its producer with a written reason', () => {
  const keys = SERVICE_FLAGS.map((r) => r.key);
  for (const [k, reason] of Object.entries(FLAGS_REPORTED_BY_PRODUCER)) {
    assert.ok(keys.includes(k), `${k} is a SERVICE_FLAGS row`);
    assert.ok(typeof reason === 'string' && reason.length > 40, `${k} carries its reason`);
  }
  assert.deepEqual(Object.keys(FLAGS_REPORTED_BY_PRODUCER).sort(), ['certAudit', 'dnsSecurity', 'tribeHealth'],
    'a new declaration is a decision: re-derive it from the producer, never add it here to make a row disappear');
  for (const target of Object.values(AGENT_FLAG_RESTATEMENTS)) assert.ok(keys.includes(target), `${target} is a SERVICE_FLAGS row`);
});

test('a DECLARED row whose producer rows are absent on the host is shaped after all — noise, never silence', async () => {
  const rec = { port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-cert-auditor',
    certAudit: { issues: [{ check: 'cert_expired', severity: 'high', detail: 'Certificate expired 2020-01-01' }] } };
  const { model } = await writeRun({ services: [rec], plugins: ['040'] });
  const rows = flagRows(model).filter((f) => f.serviceFlag === 'certAudit');
  assert.equal(rows.length, 1, 'no 040 portResults row on the host, so the flag row is shaped');
  assert.equal(rows[0].severity, 'HIGH');
});

test('a DECLARED row whose producer reached the rows is not shaped a second time', async () => {
  const rec = { port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-cert-auditor',
    certAudit: { issues: [{ check: 'cert_expired', severity: 'high', detail: 'Certificate expired 2020-01-01' }] } };
  const results = [{ id: '040', name: 'TLS Certificate Auditor', result: { up: true,
    portResults: [{ port: 443, issues: [{ check: 'cert_expired', severity: 'high', detail: 'Certificate expired 2020-01-01' }] }] } }];
  const { model } = await writeRun({ services: [rec], plugins: ['040'], results });
  assert.equal(flagRows(model).length, 0);
  assert.equal(model.findings.filter((f) => f.plugin === '040' && f.severity === 'HIGH').length, 1, 'one finding, one row');
});

// ── ONE FINDING, ONE ROW (Pro and Enterprise) ───────────────────────────────────────────────────────────────────────
test('an agent entry that restates a flag the rows carry is set aside; its remediation rides the flag row', async () => {
  const queue = [agentEntry('auth_agent', { anonymousLogin: true }),
    agentEntry('auth_agent', { authMethods: 'password' }, { port: 22, title: 'SSH password authentication', summary: 'Use keys.' })];
  const { model } = await writeRun({ services: [ftp({ anonymousLogin: true, anonymousLoginTested: true })], plugins: ['004'],
    queue, tier: 'pro', eeVersion: '2.6.0' });
  const ftpRows = model.findings.filter((f) => f.port === 21);
  assert.equal(ftpRows.length, 1, 'one finding, one row');
  assert.deepEqual([ftpRows[0].serviceFlag, ftpRows[0].severity, ftpRows[0].remediation], ['anonymousLogin', 'CRITICAL', 'Disable anonymous FTP.']);
  assert.equal(model.findings.filter((f) => f.port === 22 && f.plugin === 'auth_agent').length, 1, 'an agent entry with no flag row stays');
});

test('two agents restating one default community (auth_agent and config_agent) are ONE row, at the table\'s grade', async () => {
  const queue = [agentEntry('auth_agent', { community: 'public' }, { port: 161, title: 'SNMP default community', severity: 'HIGH',
      summary: 'Restrict SNMP access.' }),
    agentEntry('config_agent', { community: 'public' }, { port: 161, title: "SNMP community string is 'public'", severity: 'HIGH',
      summary: 'Change SNMP community to a strong random string.' })];
  for (const q of queue) q.target.protocol = 'udp';
  const rec = { port: 161, protocol: 'udp', service: 'snmp', status: 'open', source: 'snmp', community: 'public', communitiesTried: ['public'] };
  const { model } = await writeRun({ services: [rec], plugins: ['007'], queue, tier: 'pro', eeVersion: '2.6.0' });
  assert.deepEqual(model.findings.map((f) => [f.serviceFlag, f.port, f.protocol, f.severity]), [['community', 161, 'udp', 'HIGH']]);
  assert.equal(model.findings[0].remediation, 'Restrict SNMP access.', 'the first restating entry\'s remediation rides the row');
});

test('an agent entry whose flag did not grade a finding stays (it is not a restatement of a row the report carries)', async () => {
  const queue = [agentEntry('auth_agent', { community: 'PUBLIC' }, { port: 161, title: 'SNMP default community', severity: 'HIGH' })];
  const rec = { port: 161, protocol: 'udp', service: 'snmp', status: 'open', source: 'snmp', community: 'PUBLIC', communitiesTried: ['public'] };
  const { model } = await writeRun({ services: [rec], plugins: ['007'], queue, tier: 'pro', eeVersion: '2.6.0' });
  assert.equal(flagRows(model).length, 0, 'positive control: the table grades only the listed default communities');
  assert.equal(model.findings.filter((f) => f.plugin === 'auth_agent').length, 1);
});

// ── THE COMPARISON ───────────────────────────────────────────────────────────────────────────────────────────────
test('a dangerous method appearing where the baseline measured the methods reads NEW', async () => {
  const conclude = async (fields) => (await concluder.run([http006(fields)])).services;
  const a = await writeRun({ services: await conclude({ methodsTested: true, allowedMethods: ['GET'], dangerousMethods: [] }), plugins: ['006'] });
  const b = await writeRun({ services: await conclude({ methodsTested: true, allowedMethods: ['GET', 'PUT'], dangerousMethods: ['PUT'] }), plugins: ['006'] });
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.deepEqual(d.newFindings.map((f) => [f.serviceFlag, f.port]), [['dangerousMethods', 80]]);
  const back = buildScanDelta({ baseline: side(b), current: side(a) });
  assert.deepEqual(back.resolved.map((f) => [f.serviceFlag, f.port]), [['dangerousMethods', 80]], 'and RESOLVED the other way');
});

test('NEVER NEW where the baseline did not measure the check: not comparable, with the reason', async () => {
  const conclude = async (fields) => (await concluder.run([http006(fields)])).services;
  const a = await writeRun({ services: await conclude({ methodsTested: false, allowedMethods: [], dangerousMethods: [] }), plugins: ['006'] });
  const b = await writeRun({ services: await conclude({ methodsTested: true, allowedMethods: ['GET', 'PUT'], dangerousMethods: ['PUT'] }), plugins: ['006'] });
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.equal(d.newFindings.length, 0);
  const nc = d.notComparable.find((f) => f.serviceFlag === 'dangerousMethods');
  assert.ok(nc, 'the row is not comparable');
  assert.match(nc.detail, /no Allow header was read/);
  assert.match(nc.detail, /the baseline run/);
  const back = buildScanDelta({ baseline: side(b), current: side(a) });
  assert.equal(back.resolved.length, 0, 'and NEVER RESOLVED where this run did not measure it');
  assert.match(back.notComparable.find((f) => f.serviceFlag === 'dangerousMethods')?.detail ?? '', /this run/);
});

test('NEVER NEW against a baseline that recorded no service checks for the host', async () => {
  const a = await writeRun({ services: [], conclusion: false });
  const b = await writeRun({ services: [mcp({ mcpAnonymousToolList: ['tool_0'] })] });
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.equal(d.newFindings.length, 0);
  assert.match(d.notComparable.find((f) => f.serviceFlag === 'mcpAnonymousToolList')?.detail ?? '', /recorded no service checks/);
});

// ── THE HISTORY COUNT ────────────────────────────────────────────────────────────────────────────────────────────
test('the history count reads the flags, under a moved basis (loader-shaped-v3); a count across the bases is refused', async () => {
  const services = [mcp({ mcpAnonymousToolList: ['tool_0'], mcpCleartextTransport: true })];
  const raw = { results: [{ id: '070', name: 'p070', result: { up: true } }], conclusion: { result: { services, evidence: [] } } };
  assert.equal(countHostFindings(HOST, raw), 2);
  assert.equal(FINDINGS_COUNT_BASIS, 'loader-shaped-v3');
  const line = (count, basis) => ({ findingsCount: count, findingsCountBasis: basis, tier: 'community', services: [] });
  const d = computeDiff(line(2, FINDINGS_COUNT_BASIS), line(0, 'loader-shaped-v2'));
  assert.deepEqual([d.findingsNotComparable, d.findingsNotComparableReason, d.newFindings], [true, 'basis-changed', null],
    'a v2 line and a v3 line are not differenced');
});

// ── GRADED AT THE RUN'S SCAN TIME (architect G1 on dec6a94) ─────────────────────────────────────────────────────────
const tlsRec = (certExpiry) => ({ port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-scanner', tls: true, certExpiry });
const EXPIRY = '2026-06-01T00:00:00.000Z';

// R13/F2 (operator ruling 2026-12-12): SSLv2/SSLv3 grade High. The loader grades BOTH runs of a --since with today's
// table, so a record stamped 1.5.0 (whose loader graded the protocol Medium) and one stamped 1.6.0 read the same row,
// unchanged, at HIGH on both sides: the comparison shows no change, and the earlier page, re-rendered, reads HIGH too.
// The records are planted: no release's 011 can write SSLv3 (Node's TLS refuses it; PINNED in service_flag_table).
test('(R13/F2) SSLv3 on a run saved by 1.5.0 and on one saved by 1.6.0: the row reads unchanged, HIGH on both sides', async () => {
  const tls = { port: 443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-scanner', tls: true, weakProtocols: ['SSLv3', 'TLSv1'] };
  const a = await writeRun({ services: [tls], plugins: ['011'], ceVersion: '1.5.0' });
  const b = await writeRun({ services: [tls], plugins: ['011'] });
  const grades = (m) => flagRows(m).map((f) => `${f.serviceFlag}|${f.item ?? f.title}|${f.severity}`).sort();
  assert.deepEqual(flagRows(a.model).map((f) => f.severity).sort(), ['HIGH', 'MEDIUM'], 'positive control: both protocol rows shaped');
  assert.deepEqual(grades(a.model), grades(b.model), 'the same rows at the same grades on both sides');
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.equal(d.comparable, true);
  assert.deepEqual([d.newFindings.length, d.resolved.length, d.notComparable.length], [0, 0, 0]);
  assert.deepEqual(d.unchanged.filter((f) => f.serviceFlag === 'weakProtocols').map((f) => f.severity).sort(), ['HIGH', 'MEDIUM']);
  const chart = bars(renderExecutiveReport(a.model, {}, { renderedAt: RENDERED_AT }));
  assert.deepEqual([chart.HIGH, chart.MEDIUM], [1, 1], 'the 1.5.0 run, rendered again: the severity chart counts SSLv3 HIGH, TLSv1 MEDIUM');
});

test('G1: a saved run is graded at its own scan time — a certificate that expired AFTER the scan is not expired on its page', async () => {
  const { model } = await writeRun({ services: [tlsRec(EXPIRY)], plugins: ['011'], startedAt: '2026-01-01T00:00:00.000Z' });
  assert.ok(new Date() > new Date(EXPIRY), 'positive control: graded at load time, the certificate would read expired');
  assert.equal(flagRows(model).filter((f) => f.serviceFlag === 'certExpiry').length, 0);
  const html = (at) => renderExecutiveReport(model, {}, { renderedAt: new Date(at) });
  assert.deepEqual(bars(html('2026-01-02T00:00:00Z')), bars(html('2027-01-02T00:00:00Z')), 'one chart, whatever day it is rendered');
});

test('G1: a certificate that expired BETWEEN two runs reads NEW in --since (each side graded at its own scan time)', async () => {
  const a = await writeRun({ services: [tlsRec(EXPIRY)], plugins: ['011'], startedAt: '2026-01-01T00:00:00.000Z' });
  const b = await writeRun({ services: [tlsRec(EXPIRY)], plugins: ['011'], startedAt: '2026-07-01T00:00:00.000Z' });
  assert.equal(flagRows(b.model).filter((f) => f.serviceFlag === 'certExpiry').length, 1, 'positive control: expired at B\'s scan');
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.deepEqual(d.newFindings.map((f) => f.serviceFlag), ['certExpiry']);
});

test('G1: with no recorded scan time the row is graded when the report is made, and says so', () => {
  const raw = { results: [{ id: '011', name: 'TLS Scanner', result: { up: true } }],
    conclusion: { result: { services: [tlsRec('2001-01-01T00:00:00.000Z')], evidence: [] } } };
  const [row] = shapeHostFindings(HOST, raw, [], { now: null }).filter((f) => f.serviceFlag === 'certExpiry');
  assert.match(row.detail, /Graded when this report was made: the run recorded no scan time\./);
  const [timed] = shapeHostFindings(HOST, raw, [], { now: '2026-12-12T00:00:00Z' }).filter((f) => f.serviceFlag === 'certExpiry');
  assert.doesNotMatch(timed.detail, /Graded when this report was made/);
});

// ── THE DECLARED THREE, PER FINDING (architect G2 on dec6a94) ───────────────────────────────────────────────────────
// Each producer's own result runs through the REAL concluder (its adapter) and the REAL loader: every finding its flag
// carries is matched to one row the producer wrote, so none is shaped a second time. Result shapes as in
// tests/concluder_reaches_every_adapter.test.mjs.
const cert = { expired: false, daysToExpiry: 90, selfSigned: true, hostnameValid: false, subject: 'CN=x', issuer: 'CN=x', names: [],
  validFrom: '', validTo: '', signatureAlgorithm: 'sha256', keyType: 'RSA', keyBits: 2048 };
const auditor = (port, issues) => ({ up: true, portResults: [{ port, service: 'https', severity: 'high', certificate: cert,
  negotiation: { protocol: 'TLSv1.2', cipher: 'X', forwardSecrecy: false }, chain: { depth: 1 }, authorized: false, issues }] });
const TRIBE = { up: true, overallSeverity: 'critical', summary: { critical: 1, high: 1, medium: 0 }, serverInfo: { name: 'tribe' },
  findings: { auth: [{ severity: 'critical', check: 'no_auth', detail: 'no auth on the API' }],
    debug: [{ severity: 'high', check: 'debug_endpoint', detail: '/debug open' }],
    health: [{ severity: 'pass', check: 'health_ok', detail: 'fine' }] } };
const DNSSEC = { up: true, overallSeverity: 'high', summary: { actionable: 3 },
  details: { spfRecord: null, dmarcRecord: null, dkimSelectors: [], dnssec: { hasDNSKEY: false } },
  findings: { spf: [{ severity: 'high', check: 'missing_spf', detail: 'no SPF record' }],
    dmarc: [{ severity: 'high', check: 'missing_dmarc', detail: 'no DMARC record' }],
    ns: [{ severity: 'medium', check: 'single_ns', detail: 'one NS' }], mx: [{ severity: 'pass', check: 'mx_ok', detail: 'fine' }] } };
const DNS_009 = { id: '009', name: 'dns_scanner', result: { up: true, program: 'BIND', version: '9.18',
  data: [{ probe_port: 53, probe_protocol: 'udp', probe_info: 'version.bind' }] } };
const through = async (results) => {
  const c = await concluder.run(results);
  const raw = { results, conclusion: { result: c } };
  return { graded: conclusionFindings({ result: c }, HOST), rows: shapeHostFindings(HOST, raw, [], { now: '2026-12-12T00:00:00Z' }) };
};
for (const [label, key, results] of [
  ['040 (TLS-certificate audit)', 'certAudit', [{ id: '040', name: 'TLS Certificate & Cipher Auditor', result: auditor(8443, [
    { severity: 'high', check: 'hostname_mismatch', detail: 'hostname mismatch' }, { severity: 'info', check: 'not_tls13', detail: 'not actionable' }]) }]],
  ['050 (debug-endpoint audit)', 'tribeHealth', [{ id: '050', name: 'TRIBE v2 Neural API Security Probe', result: TRIBE }]],
  ['060 (DNS-security audit) on a 53/udp service', 'dnsSecurity', [DNS_009, { id: '060', name: 'DNS Security Auditor', result: DNSSEC }]],
  ['060 (DNS-security audit) in evidence (no 53/udp service)', 'dnsSecurity', [{ id: '060', name: 'DNS Security Auditor', result: DNSSEC }]],
]) {
  test(`G2: ${label} — every finding its flag carries matches one row the producer wrote; zero shaped twice`, async () => {
    const { graded, rows } = await through(results);
    assert.ok(graded.filter((f) => f.key === key).length >= 1, 'positive control: the adapter landed the flag and the table grades it');
    assert.deepEqual(rows.filter((f) => f.serviceFlag === key).map((f) => f.title), []);
  });
}

test('G2: three unrelated 040 rows on 443 do NOT cover two flag findings on 8443 — those two are shaped', async () => {
  const on443 = auditor(443, ['a', 'b', 'c'].map((x) => ({ severity: 'high', check: `other_${x}`, detail: `unrelated ${x}` })));
  const rec8443 = { port: 8443, protocol: 'tcp', service: 'https', status: 'open', source: 'tls-cert-auditor',
    certAudit: { issues: [{ severity: 'high', check: 'cert_expired', detail: 'expired' }, { severity: 'high', check: 'weak_key', detail: 'weak key' }] } };
  const raw = { results: [{ id: '040', name: 'TLS Certificate & Cipher Auditor', result: on443 }],
    conclusion: { result: { services: [rec8443], evidence: [] } } };
  const rows = shapeHostFindings(HOST, raw, [], { now: '2026-12-12T00:00:00Z' });
  assert.equal(rows.filter((f) => f.plugin === '040' && f.port === 443).length, 3, 'positive control: the three 443 rows');
  assert.deepEqual(rows.filter((f) => f.serviceFlag === 'certAudit').map((f) => [f.port, f.title]).sort(),
    [[8443, 'TLS certificate: expired'], [8443, 'TLS certificate: weak key']]);
});

// (co), RE-STATED (it was PINNED, NOT ENDORSED: architect [dc73f0] G1 on 1a58189; operator ruling 2026-12-12 "Fix now in
// 1.6.0"). weakProtocols was measured per ROW, so a version the later run's list left unprobed (a misspelt name in its
// place, or a list narrowed on purpose) read RESOLVED in `report --since` and CLEARED on the history line. 011's record
// now carries the versions it offered (`tlsVersionsOffered`) and the row is measured per version: that finding is NOT
// COMPARABLE, with a reason that says the version was not offered. Records as 011 writes them, through its own concluder.
// The other quadrants, against real servers: tests/tls_weak_protocol_per_version.test.mjs.
test('(co) a version the later run did not offer reads NOT COMPARABLE in --since and NOT COMPARED on the history line, never resolved or cleared', async () => {
  const { conclude: c011 } = await import('../plugins/tls_scanner.mjs');
  const rec = async (versions, offered, notProbed) => (await c011({ host: HOST, result: { data: [{ probe_protocol: 'tcp', probe_port: 443,
    probe_service: 'https', probe_info: `TLS: ${versions.join(', ')}`, tlsEvidence: { tls: true, supportedVersions: versions, ciphers: {},
      versionsOffered: offered, ...(notProbed ? { notProbed } : {}) } }] } }))[0];
  const all = ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'];
  const before = await rec(all, all);
  const after = await rec(['TLSv1.1', 'TLSv1.2', 'TLSv1.3'], ['TLSv1.1', 'TLSv1.2', 'TLSv1.3'], ['TLSv1.0']);
  assert.deepEqual([before.weakProtocols, after.weakProtocols], [['TLSv1', 'TLSv1.1'], ['TLSv1.1']], 'premise: the records 011 writes');
  assert.deepEqual(after.tlsVersionsOffered, ['TLSv1.1', 'TLSv1.2', 'TLSv1.3']);
  const a = await writeRun({ services: [before], plugins: ['011'] });
  const b = await writeRun({ services: [after], plugins: ['011'] });
  const d = buildScanDelta({ baseline: side(a), current: side(b) });
  assert.deepEqual(d.resolved.filter((f) => f.serviceFlag === 'weakProtocols'), [], 'report --since: not RESOLVED');
  assert.deepEqual(d.notComparable.filter((f) => f.serviceFlag === 'weakProtocols').map((f) => f.detail),
    ['the TLS scanner did not offer TLSv1 in this run, so this finding is NOT reported as fixed.']);
  const line = (svc) => ({ findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'community', services: [historyServiceEntry(svc)],
    ...historyHostEntry({ result: { services: [svc], evidence: [] } }) });
  const h = computeDiff(line(after), line(before));
  const at443 = h.changedFlags.find((c) => c.port === 443);
  assert.deepEqual(at443?.cleared, [], `history line: not CLEARED: ${JSON.stringify(h.changedFlags)}`);
  assert.deepEqual(at443?.notCompared, [{ id: 'weakProtocols:TLSv1', reason: 'the TLS scanner did not offer TLSv1 this run' }]);
});
