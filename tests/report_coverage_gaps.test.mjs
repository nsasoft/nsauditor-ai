// tests/report_coverage_gaps.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// G-72 (EE Z-1, architect RULINGS-v392 items 1-2, as replaced by VERDICT-v395 §4 and RULINGS-v396 C1-C5): a row that
// carries the coverage-gap marker (`evidenceGap`) is always LISTED, in the md report and in the executive html report. It
// leaves the executive COUNT only when its producer DECLARES (`gapOnly`) that the row records nothing but a surface the
// scanner could not read. A gap-flagged row with no declaration is counted as before AND listed: on Enterprise cloud rows
// the marker is additive (a public bucket whose object sample was truncated is one row), so the rule fails toward counting.
// Today the declaring producers are CE's 010, 040 and 050 and the loader's 060 row; no Enterprise producer declares.
//
// One fixture per loader SOURCE path, each driven by the REAL producer where one exists in CE:
//   040 result.findings[] (array)        a port the port scanner saw open whose every connection is RESET (two ports)
//   050 result.findings.coverage (dict)  every reply gzip-coded, so no body was read
//   010 result.findings.coverage (dict)  the FINAL reply gzip-coded, so its body was not read (C4-R3: the webapp detector
//                                        moved onto the waist); run under the suite's ONE destination double (D-5)
//   060 result.details.notMeasured[]     the DMARC lookup times out, on a 120-char zone (the loader cuts its title: Q1)
//   a MEDIUM array gap                   shape copied from the Gate-2 aws run, plugin 1120, result.findings[] (v394 M2)
//   the EE finding queue                 shape copied from EE utils/service_set_input_gap.mjs:103-127 (v394 M4)
//   F-A / F-B / F-C                      Enterprise rows on which the marker is additive (support/…/_cloud_mixed_rows.mjs),
//                                        their bars, findings rows and Top Risks captured at CE 6618bae BEFORE the change
// The conclusion files the executive legs read are written by the REAL scanSingleHost (v393 G-B); the run records by the
// real record writers. The queue file is the one file written here: no EE producer runs in CE.
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/no_ssdp_egress.mjs';
import './helpers/resolver_follows_dns_stubs.mjs'; // 060 asks a Resolver of its own (Community 1.8.2): the dns.promises stubs below still answer it
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { serveTable } from './helpers/table_dns_server.mjs';

// 060's resolver, patched BEFORE 060 loads (as tests/dns_posture_resolver_failure_not_absence.test.mjs does). The resolve*
// family only: 040 and 050 need real loopback sockets, and 060 opens none without the zone-transfer opt-in.
const dnsP = createRequire(import.meta.url)('node:dns').promises;
const ZONE = `${'a'.repeat(63)}.${'b'.repeat(43)}.example.test`; // 120 chars: long enough that the loader cuts the title
let TABLE = {};
const answer = (t, n) => {
  const k = n.startsWith('nsauditor-wildcard-probe-') ? `A *.${ZONE}` : `${t} ${n}`;
  const v = k in TABLE ? TABLE[k] : 'ENODATA';
  if (typeof v === 'string') throw Object.assign(new Error(`query ${v} ${k}`), { code: v });
  return v;
};
for (const [fn, t] of [['resolve4', 'A'], ['resolve6', 'AAAA'], ['resolveCname', 'CNAME'], ['resolveMx', 'MX'], ['resolveNs', 'NS'],
  ['resolveSoa', 'SOA'], ['resolveTxt', 'TXT'], ['resolveCaa', 'CAA'], ['resolveAny', 'ANY']]) dnsP[fn] = async (n) => answer(t, n);
dnsP.resolve = async (n, t = 'A') => answer(t, n);

const { default: p040 } = await import('../plugins/040_tls_cert_auditor.mjs');
const { default: p050 } = await import('../plugins/050_tribe_health.mjs');
// G-75 (b): 060 asks SOA, DNSKEY and DS by raw DNS to dns.getServers(). Point it at a localhost server answering from
// the same table, or this file sends real UDP to the machine's resolver.
await serveTable(answer);
const { default: p060 } = await import('../plugins/060_dns_sec_auditor.mjs');
const { default: p010 } = await import('../plugins/webapp_detector.mjs');
const { default: p028 } = await import('../plugins/upnp_scanner.mjs');
const { installDestinationDouble, closedPort } = await import('./helpers/destination_double.mjs');
const { countHostFindings } = await import('../utils/report_inputs.mjs');
const { default: concluder } = await import('../plugins/result_concluder.mjs');
const { buildMarkdownReport } = await import('../utils/report_md.mjs');
const { shapeHostFindings } = await import('../utils/report_inputs.mjs');
const { escapeHtml } = await import('../utils/brand.mjs');
const { EVIDENCE_GAPS_RECORDED } = await import('../utils/scan_delta.mjs');
const { describeFinding } = await import('../utils/cloud_finding_summary.mjs');
const { MIXED_PLUGINS, MIXED_RESULTS, MIXED_LABELS } = await import('./support/report_coverage_gaps/_cloud_mixed_rows.mjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURES = path.join(ROOT, 'tests', 'support', 'report_coverage_gaps'); // captured at CE 6618bae, BEFORE the G-72 change
const HOST = '192.0.2.10'; // RFC 5737: scanSingleHost's target guard refuses a private address
const SCAN_TIME = '2026-11-26T00:00:00.000Z'; // v394 M1: every md is built at a FIXED time, never compared across instants
const listen = (srv) => new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port)));
const isGap = (f) => f?.evidenceGap === true;
// The declaration, read independently of the writers' isGapOnly: exactly `true`, and only on a gap-flagged row.
const isDeclared = (f) => isGap(f) && f?.gapOnly === true;
// Captured at CE 6618bae by `git archive 6618bae` + the same realRun/runReport path (EE Z/g72-v343/, sealed there).
const GOLD_MIXED = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'cloud-mixed-6618bae.json'), 'utf8')).pages;
const GOLD_IDENTITY = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'gap-identity-6618bae.json'), 'utf8')).rows;
/** Each listener port replaced by a fixed token before shaping, exactly as the 6618bae capture did (C5). */
const pinPorts = (result, ports) => {
  let s = JSON.stringify(result);
  ports.forEach((p, i) => { s = s.replace(new RegExp(`\\b${p}\\b`, 'g'), String(50001 + i)); });
  return JSON.parse(s);
};

// ── the real gap results ──────────────────────────────────────────────────────────────────────────────────────────────
async function run040({ pin = false } = {}) {
  const servers = [net.createServer((s) => s.resetAndDestroy()), net.createServer((s) => s.resetAndDestroy())];
  const ports = [];
  for (const s of servers) ports.push(await listen(s));
  try {
    const r = await p040.run.call({ ...p040, ports }, '127.0.0.1', 0,
      { timeoutMs: 3000, context: { tcpOpen: new Set(ports), pluginRunStatus: new Map([['003', 'ran']]) } });
    return pin ? pinPorts(r, ports) : r;
  } finally { for (const s of servers) s.close(); }
}
async function run050({ pin = false } = {}) {
  const gz = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
  const srv = http.createServer((req, res) => { req.resume(); res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'application/json' }); res.end(gz); });
  const port = await listen(srv);
  try { const r = await p050.run('127.0.0.1', port, { timeoutMs: 3000 }); return pin ? pinPorts(r, [port]) : r; } finally { srv.close(); srv.closeAllConnections?.(); }
}
async function run060() {
  // The zone's apex SOA: since G-75 (b) the DNSSEC check walks up to it by raw DNS, and a zone without one reads ENOAPEX — a
  // second 060 gap row this file does not describe. With it, DNSSEC is the measured no_dnssec it was at every pinned capture.
  TABLE = { [`SOA ${ZONE}`]: { nsname: `ns1.${ZONE}`, hostmaster: `hostmaster.${ZONE}`, serial: 1 }, [`A ${ZONE}`]: ['192.0.2.10'], [`TXT ${ZONE}`]: [['v=spf1 -all']], [`TXT _dmarc.${ZONE}`]: 'ETIMEOUT', [`A *.${ZONE}`]: 'ENOTFOUND' };
  return p060.run(ZONE, 0, { dkimSelectors: 'google' });
}
// 010 under the suite's ONE destination double (EE VERDICT-v475 ADDENDUM-1 D-5): its default https:443 and http:80 go to
// ports this run opened and closed, its subject port to the listener, anything else is refused. `sent` is the listener's
// own wire record of each reply's head (`res._header`: writeHead's object form never goes through setHeader).
const COOKIE_VALUES = ['wsid-secret-81', 'wtheme-secret-82'];   // S-3: two Set-Cookie lines, each value a canary
const CRED = 'wcred-canary-83';                                  // W-b: a userinfo canary in a Location
async function under010(reply) {
  const sent = [];
  const srv = http.createServer((req, res) => { req.resume(); reply(res); sent.push(res._header); });
  const port = await listen(srv);
  const routes = { '127.0.0.1:443': await closedPort(), '127.0.0.1:80': await closedPort(), [`127.0.0.1:${port}`]: port };
  const d = installDestinationDouble({ routes });
  try {
    const r = await p010.run('127.0.0.1', 0, { ports: String(port) });
    const asked = d.asked.map((a) => `${a.host}:${a.port}`);
    assert.deepEqual(asked.filter((k) => !Object.hasOwn(routes, k)), [], '010 asked for nothing outside its routes');
    assert.ok(asked.includes(`127.0.0.1:${port}`), '010 asked for its subject port');
    return { r, sent };
  } finally { d.restore(); srv.close(); srv.closeAllConnections?.(); }
}
async function run010() {
  const gz = Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef]);
  const { r, sent } = await under010((res) => { res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'text/html',
    'set-cookie': [`wsid=${COOKIE_VALUES[0]}; Path=/; HttpOnly`, `wtheme=${COOKIE_VALUES[1]}`] }); res.end(gz); });
  for (const v of COOKIE_VALUES) assert.equal(sent.filter((h) => h.includes(`=${v}`)).length, sent.length, `positive control: every reply carried ${v}`);
  assert.equal(r.findings?.coverage?.length, 1, 'the premise: one 010 gap row');
  return r;
}
async function run010cred() {
  const { r, sent } = await under010((res) => { res.writeHead(302, { location: `http://u:${CRED}@127.0.0.1:9/` }); res.end(); });
  assert.ok(sent.length >= 1 && sent.every((h) => h.includes(CRED)), 'positive control: the Location the listener sent carries the canary');
  return r;
}
// 028 over the suite's fake UPnP library (one device at 127.0.0.1) whose LOCATION names a listener answering a gzip-coded
// 200, under the ONE destination double (EE Z-1 item 5): its description request is not read, so 028 writes one gap row.
async function run028() {
  const srv = http.createServer((req, res) => { req.resume(); res.writeHead(200, { 'content-encoding': 'gzip', 'content-type': 'text/xml' }); res.end(Buffer.from([0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef])); });
  const port = await listen(srv);
  const routes = { [`127.0.0.1:${port}`]: port };
  const prev = { fake: process.env.UPNP_TEST_FAKE, factory: globalThis.__upnpFakeFactory };
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({ discover: async () => [{ address: '127.0.0.1', headers: { '$': 'HTTP/1.1 200 OK',
    'CACHE-CONTROL': 'max-age=600', LOCATION: `http://127.0.0.1:${port}/desc.xml`, SERVER: 'Linux/5.10 UPnP/1.0 Gap/1.0', ST: 'upnp:rootdevice', USN: 'uuid:gap-0001::upnp:rootdevice' } }] });
  const d = installDestinationDouble({ routes });
  try {
    const r = await p028.run('127.0.0.1', 1900, { timeoutMs: 200 });
    assert.deepEqual(d.asked.map((a) => `${a.host}:${a.port}`), [`127.0.0.1:${port}`], '028 asked for its description port alone');
    assert.equal(r.findings?.coverage?.length, 1, 'the premise: one 028 gap row');
    return r;
  } finally {
    d.restore(); srv.close(); srv.closeAllConnections?.();
    if (prev.fake === undefined) delete process.env.UPNP_TEST_FAKE; else process.env.UPNP_TEST_FAKE = prev.fake;
    globalThis.__upnpFakeFactory = prev.factory;
  }
}
// v394 M2: a gap at MEDIUM, its shape copied from the Gate-2 aws run (plugin 1120, result.findings[], a replication
// destination whose region could not be read). Names are examples, not the account's. A graded MEDIUM sits beside it.
const p1120 = { id: '1120', name: 'AWS S3 Lifecycle + Cross-Region Replication Auditor', priority: 100, requirements: {}, runStrategy: 'single' };
const r1120 = () => ({ up: true, findings: [
  { resource: 's3:bucket:repl-src-example', severity: 'medium', region: 'us-east-1',
    issues: ["S3 bucket 'repl-src-example' replication rule 'r1' is Enabled → destination arn:aws:s3:::repl-dst-example; destination region UNDETERMINED (NoSuchBucket). Conservative classification: unverified IS NOT verified-OK."],
    details: { category: 's3-replication-dest-region-unknown', bucketName: 'repl-src-example', ruleId: 'r1', destBucketArn: 'arn:aws:s3:::repl-dst-example', sourceBucketRegion: 'us-east-1', evidenceGap: true } },
  { resource: 's3:bucket:logs-example', severity: 'medium', region: 'us-east-1',
    issues: ["S3 bucket 'logs-example' has no lifecycle rule for noncurrent versions."], details: { category: 's3-lifecycle', bucketName: 'logs-example' } },
] });
// v394 M4: an EE queue entry, the shape of agentInputGapRecord (EE utils/service_set_input_gap.mjs:103-127). Title and
// description are that function's output for ('crypto_agent', host, [{ id: '003', status: 'timeout' }]), compared string
// for string (RULINGS-v399; EE Z/g72-r1r4-v344/queue-vs-agentInputGapRecord.txt). Its title is the gap statement and its
// description does not repeat it: the row R1's title-and-detail branch exists for.
const QUEUE_GAP = { id: 'F-g72-input-gap', category: 'CRYPTO', status: 'UNVERIFIED', severity: 'INFO', cvss: null,
  title: '[COVERAGE GAP] INPUT GAP — a plugin that feeds the service set did not complete, so transport-encryption checks (TLS versions, cipher suites, certificates, cleartext protocols) were NOT assessed for the services it would have contributed',
  description: 'This analysis ran over a service set that was INCOMPLETE: one or more plugins that feed it were requested and NOT measured on this host. Its findings are a FLOOR, not the surface — the services those plugins would have contributed were never offered to it, so no conclusion can be drawn about them, and the absence of a finding here is not evidence that none exists.',
  target: { host: HOST, port: 0, protocol: 'tcp', service: 'service-set', program: 'upstream-plugins', version: 'unknown' },
  evidence: { source: 'crypto_agent', cve: [], mitre: [], raw: { evidenceGap: true, gapClass: 'input_gap', notMeasured: [{ id: '003', status: 'timeout' }] } } };

/** The same result with its gap rows removed — the paired control, stripped where each source path writes the gap. */
function strip(id, r) {
  const y = structuredClone(r);
  if (id === '050' || id === '010' || id === '028') { delete y.findings.coverage; y.details.notRead = []; } else if (id === '060') y.details.notMeasured = [];
  else y.findings = y.findings.filter((f) => f?.details?.evidenceGap !== true);
  return y;
}

const R = { '040': await run040(), '050': await run050(), '060': await run060(), 1120: r1120(), '010': await run010(), '010-cred': await run010cred(), '028': await run028() };
const PLUGIN = { '040': p040, '050': p050, '060': p060, 1120: p1120, '010': p010, '028': p028, ...MIXED_PLUGINS };

// ── the real writers ──────────────────────────────────────────────────────────────────────────────────────────────────
const conclusionFiles = (root) => fs.readdirSync(root, { recursive: true }).map(String).filter((f) => f.endsWith('scan_conclusion_raw.json'));
const KEEP = { out: process.env.SCAN_OUT_PATH, lic: process.env.NSAUDITOR_LICENSE_KEY, ai: process.env.OPENAI_OUT_PATH };
after(() => { for (const [k, v] of [['SCAN_OUT_PATH', KEEP.out], ['NSAUDITOR_LICENSE_KEY', KEEP.lic], ['OPENAI_OUT_PATH', KEEP.ai]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });

/** One run: record by the real writers, conclusion file by the REAL scanSingleHost; the queue file, if any, beside it. */
async function realRun(outRoot, id, result, { queue = null, startedAt = '2026-09-08T10:00:00.000Z' } = {}) {
  const { scanSingleHost } = await import('../cli.mjs');
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  const { newRunId, writeRunStart, finalizeRunRecord } = await import('../utils/run_record.mjs');
  const { sealRunRecord } = await import('../utils/run_chain.mjs');
  process.env.SCAN_OUT_PATH = outRoot; process.env.NSAUDITOR_LICENSE_KEY = 'not-a-licence'; delete process.env.OPENAI_OUT_PATH;
  const runId = newRunId();
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: [id], portsRequested: '443',
    tier: 'pro', ceVersion: '0.2.54', eeVersion: null, prevDigest: null });
  const pm = await PluginManager.create({ plugins: [{ ...PLUGIN[id], requirements: {}, runStrategy: 'single', run: async () => result }, concluder] });
  const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
  const before = new Set(conclusionFiles(outRoot));
  await scanSingleHost(pm, HOST, 'all', { resolveEE: absent, runId }, 'basic');
  const made = conclusionFiles(outRoot).filter((f) => !before.has(f));
  assert.equal(made.length, 1, `scanSingleHost wrote one conclusion file: ${made}`);
  const file = JSON.parse(fs.readFileSync(path.join(outRoot, made[0]), 'utf8'));
  assert.equal(file.pluginStatus?.find((p) => String(p?.id) === id)?.status, 'ran', `the conclusion file records ${id} as ran`);
  if (queue) fs.writeFileSync(path.join(outRoot, path.dirname(made[0]), 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  return { runId, file, queue: queue ?? [] };
}
const normalise = (h) => h.replace(/Report rendered [^<.]*/g, 'Report rendered X').replace(/\d{8}T\d{6}Z-[0-9a-f]{6}/g, 'RUN')
  .replace(/_\d{8}_\d{6}(?:_\d+)?/g, '_STAMP');
/** The executive html of the newest run in a fresh root (Pro), optionally --since a baseline run. */
async function executive(id, result, { queue = null, since = null } = {}) {
  const { runReport } = await import('../cli.mjs');
  const { resolveCapabilities } = await import('../utils/capabilities.mjs');
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-g72-exec-'));
  const base = since ? await realRun(outRoot, id, since, { startedAt: '2026-09-01T10:00:00.000Z' }) : null;
  const cur = await realRun(outRoot, id, result, { queue });
  const out = path.join(outRoot, 'exec.html');
  const rep = await runReport({ from: outRoot, format: 'executive', run: cur.runId, ...(base ? { since: base.runId } : {}), out }, resolveCapabilities('pro'));
  assert.equal(rep.code, 0, rep.stderr);
  const loader = shapeHostFindings(HOST, cur.file, cur.queue);
  return { html: normalise(fs.readFileSync(out, 'utf8')), loader, gaps: loader.filter(isGap) };
}
const bars = (h) => Object.fromEntries([...h.matchAll(/data-severity="(\w+)" data-count="(\d+)"/g)].map((m) => [m[1], +m[2]]));
const severityRows = (h) => [...h.matchAll(/<tr data-row-severity="[^"]*">[\s\S]*?<\/tr>/g)].map((m) => m[0]);
const gapRows = (h) => [...h.matchAll(/<tr data-coverage-gap="true">[\s\S]*?<\/tr>/g)].map((m) => m[0]);
const section = (h, id) => h.match(new RegExp(`<section id="${id}">[\\s\\S]*?</section>`))?.[0] ?? '';
const coverNumber = (h) => { const m = section(h, 'cover').match(/(\d+) coverage-gap rows? recorded/); return m ? +m[1] : 0; };
/** The cells of a data-coverage-gap row: host, port, severity, counted in the chart, text. */
const cells = (row) => [...row.matchAll(/<td>([\s\S]*?)<\/td>/g)].map((m) => m[1]);
// The two sentences a reader can take as "this row is not a defect". VERDICT-v395 G2: neither may govern an undeclared row.
const FALSE_OVER_UNDECLARED = /could not (?:be )?read|not (?:a )?findings?\b|not counted/;
/**
 * The text a writer shows for a gap row (v394 Q1, and the architect's closing note on it): its title, or — when the title IS
 * describeFinding's cut of `[resource — ]detail` — that whole text. Keyed on EQUALITY with the public describeFinding's own
 * output, never on a prefix match: the cut is describeFinding's (a 160-char slice less the trailing partial word, which on a
 * 120-char zone takes the whole zone and leaves 68 chars), and the 1120 title is cut after a resource prefix, where a
 * prefix match on `detail` never holds. Derived here independently of the writers' helper (coverageGapText).
 */
const shownDeclared = (f) => [f.resource ? `${f.resource} — ${f.detail}` : null, f.detail]
  .find((s) => s && f.title && s !== f.title && describeFinding({ issues: [s] }) === f.title) ?? f.title ?? f.detail;
/**
 * VERDICT-v398 R1 as amended by RULINGS-v399 Q1: an UNDECLARED gap row with a detail shows the title's words AND the whole
 * detail — `[resource — ]detail` when the detail holds the title (less a leading `resource — ` and one trailing '…'), else
 * `[resource — ]title — detail`. The rule restated for the legs that locate a row by its text; the r1 legs pin its VALUES by
 * literal strings and by the CE 93866c7 capture, never by this helper.
 */
const shown = (f) => {
  if (!isGap(f) || isDeclared(f) || f.detail == null) return shownDeclared(f);
  const flat = (v) => String(v ?? '').replace(/\s+/g, ' ').trim();
  const [res, ttl, det] = [flat(f.resource), flat(f.title), flat(f.detail)];
  const lead = res && ttl.startsWith(`${res} — `) ? ttl.slice(res.length + 3) : ttl;
  const body = det.includes(lead.replace(/…$/, '')) ? det : `${lead} — ${det}`;
  return res ? `${res} — ${body}` : body;
};
const dump = (name, body) => { if (process.env.G72_DUMP) fs.writeFileSync(path.join(process.env.G72_DUMP, name), body, 'utf8'); };
const md = async (id, result, extra = {}) => buildMarkdownReport({ host: HOST, scanTime: SCAN_TIME, toolVersion: 'm', manifest: [],
  conclusion: { id: 'concluder', name: 'concluder', result: await concluder.run([{ id, name: PLUGIN[id].name, result }]) },
  results: [{ id, name: PLUGIN[id].name, result }], ...extra });

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(g-1) no finding and no gap: the executive html and the md are byte-identical to the pages CE 6618bae built', async () => {
  const clean = strip('040', R['040']);
  assert.deepEqual(clean.findings, [], 'the premise: no finding, no gap');
  const { html } = await executive('040', clean);
  const m = await md('040', clean);
  dump('no-finding-no-gap.html', html); dump('no-finding-no-gap.md', m);
  assert.equal(html, fs.readFileSync(path.join(FIXTURES, 'no-finding-no-gap.html'), 'utf8'));
  assert.equal(m, fs.readFileSync(path.join(FIXTURES, 'no-finding-no-gap.md'), 'utf8'));
  assert.match(section(html, 'cover'), /<p>No findings were recorded for the 1 hosts scanned in this run\.<\/p>/);
  assert.match(section(html, 'top-risks'), /<p>No findings were recorded in this run\.<\/p>/);
});

test('(g-1b) findings and no gap: the md is byte-identical to the page CE 6618bae built (results given, none a gap)', async () => {
  const m = await md('050', strip('050', R['050']));
  dump('findings-no-gap-050.md', m);
  assert.equal(m, fs.readFileSync(path.join(FIXTURES, 'findings-no-gap-050.md'), 'utf8'));
});

test('(g-2) an ordinary INFO finding stays in its bar: the 050 run\'s permissions-policy row is INFO 1, with the gap and without', async () => {
  const g = await executive('050', R['050']); const n = await executive('050', strip('050', R['050']));
  assert.equal(bars(g.html).INFO, 1); assert.equal(bars(n.html).INFO, 1);
  assert.equal(severityRows(g.html).filter((r) => r.includes('data-row-severity="INFO"')).length, 1);
});

// G-72 C3 (RULINGS-v396): the declaration counts only as `gapOnly === true` on a gap-flagged row. Fourth quadrant first: a
// declaration with no gap marker, and a gap marker with a declaration that is not exactly `true`, are both COUNTED.
const gapBlock = (h) => [...h.matchAll(/<h4>Coverage gaps<\/h4>[\s\S]*?<\/table>/g)].map((m) => m[0]).join('\n');
const r1120With = (details) => ({ up: true, findings: [{ resource: 's3:bucket:decl-example', severity: 'medium', region: 'us-east-1',
  issues: ["S3 bucket 'decl-example' replication destination region UNDETERMINED (NoSuchBucket)."], details }] });
const queueWith = (raw) => [{ ...structuredClone(QUEUE_GAP), evidence: { ...structuredClone(QUEUE_GAP.evidence), raw } }];
const QUEUE_CONTROL = () => strip('040', R['040']);

test('(c3-a) gapOnly true with NO gap marker is counted and not listed — on the details path and on the evidence.raw path', async () => {
  const d = await executive('1120', r1120With({ category: 'x', gapOnly: true }));
  assert.equal(d.loader.length, 1); assert.equal(d.gaps.length, 0, 'the premise: no gap marker');
  assert.equal(severityRows(d.html).length, 1, 'details path: counted'); assert.equal(bars(d.html).MEDIUM, 1);
  assert.equal(gapRows(d.html).length, 0, 'details path: not listed'); assert.equal(coverNumber(d.html), 0);
  const q = await executive('040', QUEUE_CONTROL(), { queue: queueWith({ gapOnly: true, gapClass: 'input_gap' }) });
  const n = await executive('040', QUEUE_CONTROL());
  assert.equal(q.gaps.length, 0, 'the premise: no gap marker on the queue entry');
  assert.equal(severityRows(q.html).length, severityRows(n.html).length + 1, 'evidence.raw path: counted');
  assert.equal(bars(q.html).INFO, (bars(n.html).INFO ?? 0) + 1);
  assert.equal(gapRows(q.html).length, 0, 'evidence.raw path: not listed'); assert.equal(coverNumber(q.html), 0);
});

for (const v of ['true', 1]) {
  test(`(c3-b) a gap marker with gapOnly ${JSON.stringify(v)} is counted AND listed — on the details path and on the evidence.raw path`, async () => {
    const d = await executive('1120', r1120With({ category: 'x', evidenceGap: true, gapOnly: v }));
    assert.equal(d.gaps.length, 1); assert.equal(d.gaps.filter(isDeclared).length, 0, 'the premise: not exactly true');
    assert.equal(severityRows(d.html).length, 1, 'details path: counted'); assert.equal(bars(d.html).MEDIUM, 1);
    assert.equal(gapRows(d.html).length, 1, 'details path: listed'); assert.equal(cells(gapRows(d.html)[0])[3], 'Yes');
    const q = await executive('040', QUEUE_CONTROL(), { queue: queueWith({ evidenceGap: true, gapOnly: v, gapClass: 'input_gap' }) });
    const n = await executive('040', QUEUE_CONTROL());
    assert.equal(q.gaps.length, 1);
    assert.equal(severityRows(q.html).length, severityRows(n.html).length + 1, 'evidence.raw path: counted');
    assert.equal(gapRows(q.html).length, 1, 'evidence.raw path: listed'); assert.equal(cells(gapRows(q.html)[0])[3], 'Yes');
  });
}

test('(c3-d) the predicate itself: isGapOnly is exactly-true AND gap-flagged, whatever the shaping did upstream', async () => {
  const { isGapOnly } = await import('../utils/report_inputs.mjs');
  assert.equal(isGapOnly({ evidenceGap: true, gapOnly: true }), true);
  for (const v of ['true', 1, {}, false, null, undefined]) assert.equal(isGapOnly({ evidenceGap: true, gapOnly: v }), false, `gapOnly ${JSON.stringify(v)}`);
  assert.equal(isGapOnly({ gapOnly: true }), false, 'no gap marker: not declared');
  assert.equal(isGapOnly({ evidenceGap: 'true', gapOnly: true }), false, 'a marker that is not exactly true: not a gap');
});

test('(c3-c) every non-gap row the loader shapes from the real 050 run carries gapOnly false (040: tls_cert_coverage_gap c′)', () => {
  const rows = shapeHostFindings(HOST, { results: [{ id: '050', name: p050.name, result: R['050'] }] });
  const plain = rows.filter((f) => !isGap(f));
  assert.ok(plain.length >= 1, 'the premise: the 050 run shapes non-gap rows');
  for (const f of plain) assert.equal(f.gapOnly, false, `a non-gap 050 row is not declared: ${f.title}`);
});

// ── C4: every declaring site has a leg that fails when its declaration is removed ─────────────────────────────────────
test('(c4) the declaring sites: 050\'s REAL gap row and the loader\'s 060 row declare gapOnly, and the shaped rows carry it (040: tls_cert_coverage_gap d)', () => {
  const cov = R['050'].findings.coverage;
  const raw050 = (Array.isArray(cov) ? cov : [cov]).filter((f) => f?.details?.evidenceGap === true);
  assert.equal(raw050.length, 1, 'the premise: the real 050 run wrote one gap row');
  assert.equal(raw050[0].details.gapOnly, true, '050 declares its gap row');
  for (const [id, n] of [['040', 1], ['050', 1], ['060', 1]]) {
    const gaps = shapeHostFindings(HOST, { results: [{ id, name: PLUGIN[id].name, result: R[id] }] }).filter(isGap);
    assert.equal(gaps.length, n, `${id}: the premise`);
    for (const f of gaps) assert.equal(f.gapOnly, true, `${id}: the shaped gap row is declared`);
  }
  assert.equal(R['060'].details.notMeasured.length >= 1, true, 'the premise: 060 recorded an unmeasured check (the loader writes the row)');
});

// ── C5: the identity of the declared rows is the value captured at CE 6618bae, before the change ─────────────────────
test('(c5) id and contentDigest of the 040, 050 and 060 gap rows equal the values captured at CE 6618bae', async () => {
  for (const [id, run] of [['040', () => run040({ pin: true })], ['050', () => run050({ pin: true })], ['060', run060]]) {
    const rows = shapeHostFindings(HOST, { results: [{ id, name: PLUGIN[id].name, result: await run() }] }).filter(isGap);
    assert.deepEqual(rows.map((f) => ({ id: f.id, contentDigest: f.contentDigest, title: f.title })), GOLD_IDENTITY[id],
      `${id}: the identity the cross-run delta keys on did not move`);
  }
});

// ── THE GAP FIXTURES: the executive html ──────────────────────────────────────────────────────────────────────────────
// counted = every row the loader shapes less the DECLARED gap rows; listed = every gap-flagged row. Declared: 040, 050, 060.
// Undeclared (counted AND listed): the 1120 MEDIUM row and the EE queue row. The DECLARED MEDIUM row is synthetic — v395 §4 (2):
// no shipped producer declares a gap at MEDIUM today — and is what the plugin-id mutant and M2's any-severity property need.
const FIX = [
  ['040 array (two reset ports)', '040', () => R['040'], null],
  ['050 dict (every reply coded)', '050', () => R['050'], null],
  ['060 details.notMeasured (120-char zone)', '060', () => R['060'], null],
  ['a MEDIUM array gap (1120 shape), undeclared', '1120', () => R[1120], null],
  ['a MEDIUM array gap, DECLARED (synthetic)', '1120', () => { const r = structuredClone(R[1120]); r.findings[0].details.gapOnly = true; return r; }, null],
  ['the EE queue (input-gap shape), undeclared', '040', () => strip('040', R['040']), [QUEUE_GAP]],
];
const SEV = (f) => String(f.severity).toUpperCase();
for (const [label, id, gapResult, queue] of FIX) {
  test(`(g-3) ${label}: counted = loader less declared; listed = every gap row; the cover names the listed count`, async () => {
    const g = await executive(id, gapResult(), { queue });
    const n = await executive(id, queue ? gapResult() : strip(id, gapResult()));
    assert.ok(g.gaps.length >= 1, 'the premise: the loader shapes at least one gap row');
    assert.equal(n.gaps.length, 0, 'the control carries none');
    const counted = g.loader.filter((f) => !isDeclared(f));
    const undeclared = g.gaps.filter((f) => !isDeclared(f));
    const want = { ...bars(n.html) };
    for (const f of undeclared) want[SEV(f)] = (want[SEV(f)] ?? 0) + 1;
    assert.deepEqual(bars(g.html), want, 'every bar is the stripped run\'s bar plus the undeclared gap rows at their own severity (M2: any severity)');
    const sum = Object.values(bars(g.html)).reduce((a, b) => a + b, 0);
    assert.equal(sum, severityRows(g.html).length, 'the bars sum to the findings rows');
    assert.equal(severityRows(g.html).length, counted.length, 'the findings rows are the loader rows less the declared gap rows');
    assert.equal(gapRows(g.html).length, g.gaps.length, 'one data-coverage-gap row per loader gap row, declared or not');
    assert.equal(coverNumber(g.html), g.gaps.length, 'the cover names the listed count');
    // G6 (VERDICT-v395): on the 050 fixture the Top Risks check below cannot fail. Its gap is INFO and at least ten counted
    // rows rank above INFO, so Top Risks (ten rows) is full before an INFO row could rank. The premise is pinned here.
    if (id === '050') assert.ok(counted.filter((f) => !['INFO', 'PASS'].includes(SEV(f))).length >= 10, 'G6: the 050 Top Risks leg is vacuous');
    for (const f of g.gaps) {
      const text = escapeHtml(shown(f));
      const row = gapRows(g.html).find((r) => r.includes(text));
      assert.ok(row, `the gap is listed under Coverage gaps: ${shown(f).slice(0, 60)}`);
      assert.equal(cells(row)[3], isDeclared(f) ? 'No' : 'Yes', 'the listing says whether the row is also counted');
      // A findings row and Top Risks print the row's TITLE, which for a cut title is not its whole text: look for both.
      const forms = [text, f.title ? escapeHtml(f.title) : null].filter(Boolean);
      const inRows = severityRows(g.html).some((r) => forms.some((t) => r.includes(t)));
      if (isDeclared(f)) {
        assert.ok(!inRows, 'no findings row carries a declared gap');
        assert.ok(!forms.some((t) => section(g.html, 'top-risks').includes(t)), 'Top Risks does not rank a declared gap');
      } else {
        assert.ok(inRows, 'an undeclared gap row is ALSO a findings row');
      }
    }
    for (const r of gapRows(g.html)) assert.doesNotMatch(r, /class="sev-|null/, 'a gap row carries no sev- class and prints no null');
  });
}

test('(g-4) the 040 two-port gap row names both ports and prints no null; the 060 row shows the full detail the title lost', async () => {
  const g4 = await executive('040', R['040']);
  const [row] = gapRows(g4.html);
  const ports = R['040'].findings.find((f) => f.details?.evidenceGap).details.failedPorts.map((p) => String(p.port));
  assert.equal(ports.length, 2);
  for (const p of ports) assert.ok(row.includes(p), `port ${p} named`);
  const g6 = await executive('060', R['060']);
  const [f] = g6.gaps;
  assert.ok(f.title.endsWith('…') && !/\(ETIMEOUT\)/.test(f.title), 'the premise (v394 Q1): the loader cut the title and lost the code');
  assert.ok(gapRows(g6.html)[0].includes('(ETIMEOUT)') && gapRows(g6.html)[0].includes(ZONE), 'the row shows the zone and the code');
  // The MEDIUM 1120 gap: its title is cut AFTER the resource prefix, so the reason the region could not be read is lost.
  const g11 = await executive('1120', R[1120]);
  const [f11] = g11.gaps;
  assert.ok(f11.title.endsWith('…') && !f11.title.includes('UNDETERMINED (NoSuchBucket)'), 'the premise: the cut lost the reason');
  const [row11] = gapRows(g11.html);
  assert.ok(row11.includes('UNDETERMINED (NoSuchBucket)') && row11.includes('s3:bucket:repl-src-example'), `the row shows the resource and the reason: ${row11}`);
});

test('(u-1) coverageGapText is keyed on describeFinding\'s cut, not on a prefix match', async () => {
  const { coverageGapText } = await import('../utils/report_inputs.mjs');
  const [g060] = shapeHostFindings(HOST, { results: [{ id: '060', name: 'x', result: R['060'] }] }).filter(isGap);
  assert.equal(coverageGapText(g060), g060.detail, 'a title describeFinding cut from the detail shows the whole detail');
  const [g1120] = shapeHostFindings(HOST, { results: [{ id: '1120', name: 'x', result: R[1120] }] }).filter(isGap);
  assert.equal(coverageGapText(g1120), `${g1120.resource} — ${g1120.detail}`, 'a cut after a resource prefix shows resource and detail');
  // FOURTH QUADRANT: a producer title that ENDS in '…' and BEGINS like its detail, but is not the rule's cut of it, is shown as
  // it is. A prefix match reads it as a cut and swaps in the detail; this is the case that tells the two apart.
  const detail = 'Evidence gap: the DMARC check was not measured — the TXT lookup failed (ETIMEOUT)';
  assert.equal(coverageGapText({ title: 'Evidence gap: the DMARC…', detail, resource: null }), 'Evidence gap: the DMARC…');
  assert.equal(coverageGapText({ title: 'A whole title', detail, resource: null }), 'A whole title', 'an uncut title is shown');
  assert.equal(coverageGapText({ title: null, detail, resource: null }), detail, 'no title: the detail');
});

test('(g-5) the tie to scan_delta.mjs:1377 — the page that prints "gaps are listed under coverage" lists them there, and counts none', async () => {
  const withGap = await executive('050', R['050'], { since: strip('050', R['050']) });
  const noGap = await executive('050', strip('050', R['050']), { since: strip('050', R['050']) });
  assert.ok(withGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the page prints the limit');
  assert.ok(!noGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the control does not');
  assert.equal(gapRows(withGap.html).length, withGap.gaps.length);
  assert.equal(coverNumber(withGap.html), withGap.gaps.length);
  assert.deepEqual(bars(withGap.html), bars(noGap.html), 'no bar counts a gap');
  assert.equal(severityRows(withGap.html).length, severityRows(noGap.html).length, 'no findings row counts a gap');
});

test('(g-6) a gap-only run is not a clean result: the cover, Top Risks and the host section say so, with the count', async () => {
  const g = await executive('040', R['040']);
  assert.equal(g.loader.length, 1); assert.equal(g.gaps.length, 1);
  assert.equal(g.gaps.filter(isDeclared).length, 1, 'the premise: the row is declared, so nothing is counted');
  assert.match(section(g.html, 'cover'), /No findings were recorded for the 1 hosts scanned in this run, and 1 coverage-gap row is listed in the appendix, declared by its producer to record a surface the scanner could not read: this is not a clean result\./);
  assert.match(section(g.html, 'top-risks'), /No findings were recorded in this run, and 1 coverage-gap row is listed in the appendix, declared by its producer to record a surface the scanner could not read: this is not a clean result\./);
  assert.match(section(g.html, 'appendix'), /No findings were recorded for this host, and 1 coverage-gap row is listed below, declared by its producer to record a surface the scanner could not read: this is not a clean result\./);
  assert.doesNotMatch(g.html, /<p>No findings were recorded in this run\.<\/p>/, 'never the bare sentence beside a gap');
});

// ── C4-R3: 010's gap through the four readers (conclusion file, md — the m-2 loop —, executive html, report --since);
// S-3 and W-b, the report half ─────────────────────────────────────────────────────────────────────────────────────────
test('(w-1) C4-R3 010: the conclusion file scanSingleHost writes carries the gap row and no cookie value; the history count leaves the gap row out (positive control: without the marker, it is counted)', async () => {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-c4r3-'));
  const { file } = await realRun(outRoot, '010', R['010']);
  assert.equal(file.results.find((x) => String(x.id) === '010')?.result?.findings?.coverage?.length, 1, 'the conclusion file carries the gap row');
  const gaps = shapeHostFindings(HOST, file).filter(isGap);
  assert.equal(gaps.length, 1); assert.equal(gaps.filter(isDeclared).length, 1, 'declared gap-only by its producer');
  // The history count leaves out EVERY gap-flagged row, declared or not (report_inputs.mjs, above isCoverageGap); the md and
  // the executive leave out only a declared one (w-3, m-2). Positive control: the same row WITHOUT the marker is counted.
  const unmarked = structuredClone(file);
  unmarked.results.find((x) => String(x.id) === '010').result.findings.coverage[0].details.evidenceGap = false;
  assert.equal(countHostFindings(HOST, unmarked), countHostFindings(HOST, file) + 1, 'positive control: the count reads 010\'s rows — without the gap marker the same row is counted');
  for (const v of COOKIE_VALUES) assert.ok(!JSON.stringify(file).includes(v), `no cookie value in the conclusion file: ${v}`);
});

test('(w-2) S-3 / W-b, the report half: neither cookie value is in the md or the executive html of the 010 gap run, and the userinfo canary is in neither for the credentials run (positive controls: the listener sent each, in run010 / run010cred)', async () => {
  const m = await md('010', R['010']); const g = await executive('010', R['010']);
  for (const v of COOKIE_VALUES) { assert.ok(!m.includes(v), `md: ${v}`); assert.ok(!g.html.includes(v), `html: ${v}`); }
  const mc = await md('010', R['010-cred']); const gc = await executive('010', R['010-cred']);
  assert.ok(!JSON.stringify(R['010-cred']).includes(CRED), 'the canary is not in the result the writers are given');
  assert.ok(!mc.includes(CRED), 'md: the userinfo canary'); assert.ok(!gc.html.includes(CRED), 'html: the userinfo canary');
});

test('(w-3) C4-R3 010: the executive html lists the gap row outside the chart and counts nothing for it; a gap-only run is not a clean result', async () => {
  const g = await executive('010', R['010']); const g0 = await executive('010', strip('010', R['010']));
  assert.equal(g.gaps.length, 1); assert.equal(g.gaps.filter(isDeclared).length, 1);
  const rows = gapRows(g.html);
  assert.equal(rows.length, 1, 'the gap row is listed');
  assert.equal(cells(rows[0])[3], 'No', 'its "counted in the chart" cell reads No');
  assert.deepEqual(bars(g.html), bars(g0.html), 'no bar counts it');
  assert.equal(severityRows(g.html).length, severityRows(g0.html).length, 'no findings row counts it');
  assert.match(section(g.html, 'cover'), /1 coverage-gap row is listed in the appendix, declared by its producer to record a surface the scanner could not read: this is not a clean result\./);
});

test('(w-4) C4-R3 010, report --since: the page prints the evidence-gaps limit, lists the gap there, and counts none', async () => {
  const withGap = await executive('010', R['010'], { since: strip('010', R['010']) });
  const noGap = await executive('010', strip('010', R['010']), { since: strip('010', R['010']) });
  assert.ok(withGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the page prints the limit');
  assert.ok(!noGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the control does not');
  assert.equal(gapRows(withGap.html).length, 1);
  assert.equal(coverNumber(withGap.html), 1);
  assert.deepEqual(bars(withGap.html), bars(noGap.html), 'no bar counts a gap');
  assert.equal(severityRows(withGap.html).length, severityRows(noGap.html).length, 'no findings row counts a gap');
});

// ── C4-R3: 028's gap through the four readers (conclusion file + the concluder's record, md — the m-2 loop —, executive
// html, report --since). EE RULINGS-v495 4: one gap row per result at port 1900. ───────────────────────────────────────
test('(u-1) C4-R3 028: the conclusion file carries the gap row, declared; the history count leaves it out; the concluder writes the SAME upnp/1900 record with the gap as without it', async () => {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-c4r3-028-'));
  const { file } = await realRun(outRoot, '028', R['028']);
  assert.equal(file.results.find((x) => String(x.id) === '028')?.result?.findings?.coverage?.length, 1, 'the conclusion file carries the gap row');
  const gaps = shapeHostFindings(HOST, file).filter(isGap);
  assert.equal(gaps.length, 1); assert.equal(gaps.filter(isDeclared).length, 1, 'declared gap-only by its producer');
  const unmarked = structuredClone(file);
  unmarked.results.find((x) => String(x.id) === '028').result.findings.coverage[0].details.evidenceGap = false;
  assert.equal(countHostFindings(HOST, unmarked), countHostFindings(HOST, file) + 1, 'positive control: without the gap marker the same row is counted');
  // What the concluder writes for 028 (no adapter: the fallback record, B285) does not read findings: the gap moves nothing.
  const withGap = (await concluder.run([{ id: '028', name: p028.name, result: R['028'] }])).services.filter((x) => x.port === 1900);
  const noGap = (await concluder.run([{ id: '028', name: p028.name, result: strip('028', R['028']) }])).services.filter((x) => x.port === 1900);
  assert.equal(withGap.length, 1, `one upnp/1900 record: ${JSON.stringify(withGap)}`);
  assert.deepEqual(withGap, noGap, 'the concluder\'s 1900 record is the same with and without the gap');
  assert.equal(withGap[0].service, 'enhanced', 'the fallback record names the service "enhanced" (B285), as before this commit');
});

test('(u-3) C4-R3 028: the executive html lists the gap row outside the chart and counts nothing for it', async () => {
  const g = await executive('028', R['028']); const g0 = await executive('028', strip('028', R['028']));
  assert.equal(g.gaps.length, 1); assert.equal(g.gaps.filter(isDeclared).length, 1);
  const rows = gapRows(g.html);
  assert.equal(rows.length, 1, 'the gap row is listed');
  assert.equal(cells(rows[0])[3], 'No', 'its "counted in the chart" cell reads No');
  assert.deepEqual(bars(g.html), bars(g0.html), 'no bar counts it');
  assert.equal(severityRows(g.html).length, severityRows(g0.html).length, 'no findings row counts it');
});

test('(u-4) C4-R3 028, report --since: the page prints the evidence-gaps limit, lists the gap there, and counts none', async () => {
  const withGap = await executive('028', R['028'], { since: strip('028', R['028']) });
  const noGap = await executive('028', strip('028', R['028']), { since: strip('028', R['028']) });
  assert.ok(withGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the page prints the limit');
  assert.ok(!noGap.html.includes(escapeHtml(EVIDENCE_GAPS_RECORDED)), 'the control does not');
  assert.equal(gapRows(withGap.html).length, 1);
  assert.deepEqual(bars(withGap.html), bars(noGap.html), 'no bar counts a gap');
  assert.equal(severityRows(withGap.html).length, severityRows(noGap.html).length, 'no findings row counts a gap');
});

test('(g-7) a declared row beside an undeclared one: the cover lists both, and each sentence names its own count, taken by a filter', async () => {
  const g = await executive('040', R['040'], { queue: [QUEUE_GAP] });
  assert.equal(g.gaps.length, 2); assert.equal(g.gaps.filter(isDeclared).length, 1, 'the premise: one declared (040), one not (the queue)');
  const cover = section(g.html, 'cover');
  assert.equal(coverNumber(g.html), 2, 'the cover number is the listed count, never listed less counted');
  assert.match(cover, /2 coverage-gap rows recorded, listed per host under Coverage gaps in the appendix\./);
  assert.match(cover, / 1 row is declared by its producer to record only a surface the scanner could not read, and is not counted in the severity chart or in Top Risks\./);
  // R4 (VERDICT-v398 G4): the cover says WHERE an undeclared row is counted, not that it is a finding.
  // R5 (VERDICT-v400 G5): one spelling whether or not a declared row is beside it; the declared sentence is unchanged.
  assert.match(cover, / 1 row carries the gap marker with no gap-only declaration and is also counted in the severity chart and the findings table at its producer's severity\./);
  assert.doesNotMatch(cover, /counted as (?:a )?findings?/);
  assert.doesNotMatch(g.html, /this is not a clean result/, 'a counted row is present: the page states no gap-only result');
  const block = gapBlock(g.html);
  assert.match(block, /<p>2 rows on this host carry a coverage-gap marker\. 1 row is declared by its producer/);
  assert.match(block, /1 row carries the marker with no gap-only declaration: it is also counted in the findings table above and may state a defect as well as a gap\./);
  assert.doesNotMatch(g.html, /that declaration/, 'R5: no sentence points at a declaration it has not named');
  assert.match(block, /<th>Counted in the chart<\/th>/); assert.doesNotMatch(block, /Not read|Counted as a finding|counted as (?:a )?findings?/, 'the header and intro are R4\'s');
  assert.deepEqual(gapRows(g.html).map((r) => cells(r)[3]).sort(), ['No', 'Yes']);
});

// g-8 (VERDICT-v398 Q3): no shipped producer writes this row. Any contract-v1 plugin can: a PASS-severity row with the gap marker
// and no declaration. It is the only leg that kills M3e.
test('(g-8) SYNTHETIC: Top Risks empty beside an UNDECLARED gap row (a PASS-severity row is counted, not ranked): no could-not-read clause, and the cover says where it is counted', async () => {
  const pass = structuredClone(r1120With({ category: 'x', evidenceGap: true })); pass.findings[0].severity = 'pass';
  const p = await executive('1120', pass);
  assert.equal(p.gaps.length, 1); assert.equal(p.gaps.filter(isDeclared).length, 0, 'the premise: one undeclared gap row');
  assert.equal(severityRows(p.html).length, 1, 'the premise: the PASS row is counted');
  const top = section(p.html, 'top-risks');
  assert.match(top, /No findings were recorded in this run, and 1 coverage-gap row is listed in the appendix: this is not a clean result\./);
  assert.doesNotMatch(top, FALSE_OVER_UNDECLARED, 'the clause names no unread surface over a row nobody declared');
  // R4 (VERDICT-v398 G4): Top Risks says "No findings were recorded", so the cover may not call this row a finding.
  assert.doesNotMatch(section(p.html, 'cover'), /counted as a finding/, 'one page, one answer about one row');
  assert.match(section(p.html, 'cover'), /is also counted in the severity chart and the findings table at its producer's severity\./);
});

// ── F-A / F-B / F-C: Enterprise rows on which the marker is additive (VERDICT-v395 G1, G2) ────────────────────────────
for (const id of Object.keys(MIXED_RESULTS)) {
  test(`(f) ${MIXED_LABELS[id]}: bars, findings rows and Top Risks equal the CE 6618bae page; the row is also listed; no false sentence governs it`, async () => {
    const g = await executive(id, MIXED_RESULTS[id]());
    assert.equal(g.loader.length, 1); assert.equal(g.gaps.length, 1); assert.equal(g.gaps.filter(isDeclared).length, 0, 'the premise: one undeclared gap row');
    assert.deepEqual(bars(g.html), GOLD_MIXED[id].bars, 'the bars of the 6618bae page');
    assert.deepEqual(severityRows(g.html), GOLD_MIXED[id].severityRows, 'the findings rows of the 6618bae page');
    assert.equal(section(g.html, 'top-risks'), GOLD_MIXED[id].topRisks, 'the Top Risks of the 6618bae page');
    const [row] = gapRows(g.html);
    assert.ok(row && row.includes(escapeHtml(shown(g.gaps[0]))), 'the row is also listed, with its text');
    assert.equal(cells(row)[3], 'Yes', 'the listing says it is counted');
    assert.equal(coverNumber(g.html), 1);
    for (const where of ['cover', 'top-risks']) assert.doesNotMatch(section(g.html, where), FALSE_OVER_UNDECLARED, `${where}: no sentence calls it unread or not a finding`);
    assert.doesNotMatch(gapBlock(g.html).replace(row, ''), FALSE_OVER_UNDECLARED, 'the listing\'s own sentences call it neither');
  });
}

// ── THE MD REPORT ─────────────────────────────────────────────────────────────────────────────────────────────────────
const gapSection = (m) => m.split('\n## ').find((s) => s.startsWith('Coverage gaps\n')) ?? null;
const DECLARED_MARK = '**gap only:**';
const UNDECLARED_MARK = '**may also state a finding (not declared gap-only by its producer):**';
const headline = (m) => m.split('\n').find((l) => l.startsWith('- **Security findings:**'));
// The severity each mixed row's producer wrote, declared here rather than read off the shaped row (R2's legs).
const MIXED_SEVERITY = { 1222: 'HIGH', 1020: 'CRITICAL', 1022: 'MEDIUM' };

test('(m-1) ABSENT is not EMPTY: an md built without plugin results says coverage gaps were not evaluated, and lists none', async () => {
  const m = await md('050', R['050'], { results: undefined });
  assert.match(m, /^- \*\*Coverage gaps:\*\* not evaluated — this report was built without the plugin results/m);
  assert.equal(gapSection(m), null);
});

for (const id of ['040', '050', '060', '010', '028']) {
  test(`(m-2) ${id}: the md lists each gap under "Coverage gaps" marked gap only, counts it beside the headline, and the headline does not move`, async () => {
    const m = await md(id, R[id]); const m0 = await md(id, strip(id, R[id]));
    const gaps = shapeHostFindings(HOST, { results: [{ id, name: PLUGIN[id].name, result: R[id] }] }).filter(isGap);
    assert.equal(headline(m), headline(m0), 'the Security findings headline is the same with and without the gap');
    assert.match(m, new RegExp(`^- \\*\\*Coverage gaps:\\*\\* ${gaps.length} rows?, listed under Coverage gaps below \\(Security findings counts service checks only, so no coverage-gap row is part of it\\)$`, 'm'));
    const sec = gapSection(m);
    assert.ok(sec, 'the section is present');
    assert.match(sec, /Enterprise analysis-agent gaps are not listed in this report/);
    const lines = sec.split('\n').filter((l) => l.startsWith('- '));
    assert.equal(lines.length, gaps.length, 'one line per loader gap row');
    assert.ok(lines.every((l) => l.startsWith(`- ${HOST}`) && !/null/.test(l)), 'each line names the host and prints no null');
    assert.ok(lines.every((l) => l.includes(` — ${DECLARED_MARK} `)), 'each declared row is marked gap only');
    // R2 (VERDICT-v398 G2): every line prints its producer's severity, as the html table does. These declared rows are INFO.
    gaps.forEach((g, i) => assert.ok(lines[i].includes(` — ${g.severity} — ${DECLARED_MARK} `), `the severity is printed: ${lines[i]}`));
    assert.ok(gaps.every((g) => g.severity === 'INFO'), 'the premise: the declared rows are INFO');
    assert.match(sec, /A row marked \*\*gap only\*\* is declared by its producer to record only a surface the scanner could not read/);
    assert.ok(!sec.includes('may also state a finding'), 'no undeclared row, so no sentence about one');
    if (id === '050') assert.match(lines[0], /the body of 37 replies on port \d+ was not read/);
    if (id === '040') for (const p of R['040'].findings[0].details.failedPorts) assert.ok(lines[0].includes(String(p.port)));
    if (id === '060') assert.ok(lines[0].includes('\\(ETIMEOUT\\)') || lines[0].includes('(ETIMEOUT)'), 'the full detail, code included');
  });
}

test('(m-3) a gap-only md: the Findings sentence names the gap count; it never reads as a clean result', async () => {
  const m = await md('040', R['040']);
  assert.match(m, /_None of the counted service checks found anything, and 1 coverage-gap row was recorded, listed under Coverage gaps below\. This is not a clean result\./);
});

// m-7 (VERDICT-v395 §4 (2)): the md's Security findings counts the concluder's service checks and never a loader row, so it
// can say "counted" of no gap row. An undeclared row is marked as one that may also state a finding, and no sentence of the
// section calls it unread or not a finding.
for (const id of Object.keys(MIXED_RESULTS)) {
  test(`(m-7) ${MIXED_LABELS[id]}: the md lists the row marked "may also state a finding", and no sentence calls it unread`, async () => {
    const m = await md(id, MIXED_RESULTS[id]()); const m0 = await md(id, { up: true, findings: [] });
    assert.equal(headline(m), headline(m0), 'the Security findings headline does not move');
    assert.match(m, /^- \*\*Coverage gaps:\*\* 1 row, listed under Coverage gaps below/m);
    const sec = gapSection(m);
    assert.ok(sec, 'the section is present');
    const lines = sec.split('\n').filter((l) => l.startsWith('- '));
    assert.equal(lines.length, 1);
    assert.ok(lines[0].includes(` — ${UNDECLARED_MARK} `), `marked undeclared: ${lines[0]}`);
    // R2 (VERDICT-v398 G2): the line gives the producer's severity, so a CRITICAL bucket does not print like an INFO DNS gap.
    assert.ok(lines[0].includes(` — ${MIXED_SEVERITY[id]} — ${UNDECLARED_MARK} `), `the severity ${MIXED_SEVERITY[id]} is printed: ${lines[0]}`);
    assert.doesNotMatch(sec.replace(lines[0], ''), FALSE_OVER_UNDECLARED, 'no sentence of the section calls the row unread or not a finding');
    assert.match(sec, /A row marked \*\*may also state a finding \(not declared gap-only by its producer\)\*\* carries the marker without that declaration/);
  });
}

test('(m-4) every gap line is escaped: a title carrying [x](y) and a pipe renders as text', async () => {
  const r = structuredClone(R['040']); r.findings[0].title = '[COVERAGE GAP] [x](y) | <b>z</b>';
  const sec = gapSection(await md('040', r));
  assert.ok(sec.includes('\\[COVERAGE GAP\\] \\[x\\](y) \\| \\<b\\>z\\</b\\>'), sec);
});

// ── THE ARTIFACTS: the md the real CLI wrote, and the real scan_host handler's markdown (v394 Q2 b) ───────────────────
test('(m-5) the scan_report.md the real CLI path writes lists the 060 gaps (cli.mjs hands the writer its results)', async () => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-g72-cli-'));
  const out = path.join(work, 'out');
  const env = { ...process.env, AI_ENABLED: 'false', NSA_DNS_STUB_RECORD_CODE: 'ETIMEOUT' };
  delete env.NODE_TEST_CONTEXT;
  const { withNoDotenv } = await import('./helpers/no_operator_dotenv.mjs');
  const code = await new Promise((resolve) => {
    const child = cp.spawn(process.execPath, ['--import', path.join(ROOT, 'tests', 'helpers', 'dns_nxdomain_stub.mjs'), path.join(ROOT, 'cli.mjs'),
      'scan', '--host', 'example.test', '--plugins', '060', '--output-format', 'md', '--out', out], { cwd: work, env: withNoDotenv(env) });
    child.stdout.resume(); child.stderr.resume(); child.on('close', resolve);
  });
  const mdPath = path.join(out, 'scan_report.md');
  assert.ok(fs.existsSync(mdPath), `the CLI wrote scan_report.md (exit ${code})`);
  const m = fs.readFileSync(mdPath, 'utf8');
  assert.doesNotMatch(m, /Coverage gaps:\*\* not evaluated/, 'the CLI passed the results');
  const sec = gapSection(m);
  assert.ok(sec && /DMARC check was not measured/.test(sec), `the 060 gaps are listed:\n${m.slice(0, 1200)}`);
});

test('(m-6) the real scan_host handler\'s markdown lists the 050 gap (mcp_server.mjs hands the writer its results)', async () => {
  const { handleScanHost, _setPluginManager, _setValidateHost } = await import('../mcp_server.mjs');
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  _setValidateHost(async (raw) => raw);
  _setPluginManager(await PluginManager.create({ plugins: [{ ...p050, requirements: {}, runStrategy: 'single', run: async () => R['050'] }, concluder], tier: 'ce' }));
  try {
    const out = await handleScanHost({ host: 'lan-host' });
    assert.doesNotMatch(out.markdown, /Coverage gaps:\*\* not evaluated/, 'the handler passed the results');
    const sec = gapSection(out.markdown);
    assert.ok(sec && /the body of 37 replies on port \d+ was not read/.test(sec), out.markdown.slice(0, 1200));
  } finally { _setValidateHost(null); _setPluginManager(null); }
});

// ── R1 (VERDICT-v398 G1, amended by RULINGS-v399 Q1): an UNDECLARED row lists the title's words AND its whole detail ────
// Nobody declared which clause of an undeclared row is the gap, so its title can be the defect clause alone (F-B: the first
// clause, uncut; F-A: the second, cut). The listing then stated no gap, and in the md the row is printed nowhere else. A
// DECLARED row keeps the cut rule.
const mdUnescape = (l) => l.replace(/\\(.)/g, '$1');
const mdGapLines = (m) => (gapSection(m) ?? '').split('\n').filter((l) => l.startsWith('- '));
const GOLD_LISTED = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'gap-listed-93866c7.json'), 'utf8')).rows;
const gapRowsOf = (id, result) => shapeHostFindings(HOST, { results: [{ id, name: PLUGIN[id]?.name ?? 'x', result }] }).filter(isGap);
const listedText = async (f) => (await import('../utils/report_inputs.mjs')).coverageGapText(f);

test('(r1-i) FOURTH QUADRANT: the declared 040, 050 and 060 rows list the text CE 93866c7 listed (its capture); an undeclared row with no detail lists its title', async () => {
  const pinned = { '040': await run040({ pin: true }), '050': await run050({ pin: true }), '060': R['060'] };
  for (const id of ['040', '050', '060']) {
    const rows = gapRowsOf(id, pinned[id]);
    assert.equal(rows.length, 1); assert.ok(isDeclared(rows[0]) && GOLD_LISTED[id][0].declared, `the premise: the ${id} row is declared`);
    assert.equal(await listedText(rows[0]), GOLD_LISTED[id][0].listed, `${id}: byte-equal to 93866c7`);
  }
  const [bare] = gapRowsOf('1120', { findings: [{ title: 'A gap title with no detail', severity: 'medium', details: { evidenceGap: true } }] });
  assert.ok(!isDeclared(bare) && bare.detail == null, 'the premise: undeclared, no detail');
  assert.equal(await listedText(bare), 'A gap title with no detail');
});

test('(r1-c) FOURTH QUADRANT (RULINGS-v399 C2 c): 1022 and 1120, whose detail holds the title, list the text CE 93866c7 listed (its capture)', async () => {
  for (const [id, result] of [['1022', MIXED_RESULTS[1022]()], ['1120', R[1120]]]) {
    const [f] = gapRowsOf(id, result);
    assert.ok(!isDeclared(f) && !GOLD_LISTED[id][0].declared, `the premise: the ${id} row is undeclared`);
    assert.equal(await listedText(f), GOLD_LISTED[id][0].listed, `${id}: byte-equal to 93866c7`);
  }
});

for (const [id, clause] of [['1222', 'key enumeration could not complete'], ['1020', 'Sample truncated: 1000 of >1000']]) {
  test(`(r1-${id === '1222' ? 'ii' : 'iii'}) ${MIXED_LABELS[id]}: the html listing row and the md line both carry "${clause}"`, async () => {
    const g = await executive(id, MIXED_RESULTS[id]());
    assert.ok(!g.gaps[0].title.includes(clause), 'the premise: the title does not carry the gap clause');
    const [row] = gapRows(g.html);
    assert.ok(cells(row)[4].includes(escapeHtml(clause)), `the html listing cell carries it: ${cells(row)[4]}`);
    const [line] = mdGapLines(await md(id, MIXED_RESULTS[id]()));
    assert.ok(mdUnescape(line).includes(clause), `the md line carries it: ${line}`);
  });
}

test('(r1-b) RULINGS-v399 C2 b: F-B\'s detail holds its title, so the defect clause is listed exactly ONCE', async () => {
  const clause = 'Bucket ACL grants public access';
  const [f] = gapRowsOf('1020', MIXED_RESULTS[1020]());
  assert.equal((await listedText(f)).split(clause).length - 1, 1, 'once in the listed text');
  const [row] = gapRows((await executive('1020', MIXED_RESULTS[1020]())).html);
  assert.equal(cells(row)[4].split(clause).length - 1, 1, 'once in the html listing cell');
});

// The md lists no Enterprise analysis-agent gap (its section says so), so the md half drives the same title and detail
// written by a plugin: the same branch, on the path the md reads.
test('(r1-a) RULINGS-v399 C2 a: a row whose detail does not repeat its title (the EE queue row) lists both — html cell and md line', async () => {
  const g = await executive('040', strip('040', R['040']), { queue: [QUEUE_GAP] });
  const row = gapRows(g.html).find((r) => r.includes('INPUT GAP'));
  assert.ok(row, 'the queue row is listed');
  for (const w of ['were NOT assessed', 'INCOMPLETE']) assert.ok(cells(row)[4].includes(w), `html: "${w}" in ${cells(row)[4]}`);
  const plugin = { up: true, findings: [{ title: QUEUE_GAP.title, detail: QUEUE_GAP.description, severity: 'info', details: { evidenceGap: true } }] };
  const [line] = mdGapLines(await md('1120', plugin));
  for (const w of ['were NOT assessed', 'INCOMPLETE']) assert.ok(mdUnescape(line).includes(w), `md: "${w}" in ${line}`);
});

test('(r1-d) RULINGS-v399 C2 d: a title leading with a resource the row does not carry fails containment and lists title AND detail', async () => {
  const long = 'could not read the destination region: UNDETERMINED (NoSuchBucket) ' + 'padding-word '.repeat(14) + 'TAILCODE-E42';
  const [f] = gapRowsOf('1120', { findings: [{ bucket: 'bucket-a', severity: 'MEDIUM', issues: [long], details: { evidenceGap: true } }] });
  assert.ok(!isDeclared(f) && f.title.startsWith('bucket-a — ') && f.title.endsWith('…'), 'the premise: undeclared, titled under a resource key the row does not carry, cut');
  assert.ok(f.resource == null || !f.title.startsWith(`${f.resource} — `), 'the premise: the row\'s resource is not the title\'s');
  assert.equal(await listedText(f), `${f.title} — ${f.detail}`, 'title and detail: a repeated clause, nothing lost');
});

for (const [branch, findings, tokens] of [
  ['the detail holds the title', [{ resource: 's3:bucket:esc-example', severity: 'medium', region: 'us-east-1',
    issues: ["S3 bucket 'esc-example' replication destination is cross-account.", 'region [x](y) | <script>alert(1)</script> UNDETERMINED'],
    details: { evidenceGap: true } }], ['[x](y) | <script>alert(1)</script>']],
  ['title and detail', [{ title: 'gap [t](u) | <script>t()</script> title', detail: 'cause [x](y) | <script>d()</script> text',
    severity: 'medium', details: { evidenceGap: true } }], ['[t](u) | <script>t()</script>', '[x](y) | <script>d()</script>']],
]) {
  test(`(r1-iv) m-4 on the undeclared path, branch "${branch}" (RULINGS-v399 C2 e): [x](y), a pipe and a <script> token are escaped in both reports`, async () => {
    const r = { up: true, findings };
    const [f] = gapRowsOf('1120', r);
    assert.ok(!isDeclared(f), 'the premise: undeclared');
    const both = branch === 'title and detail';
    assert.equal((await listedText(f)) === `${f.title} — ${f.detail}`, both, `the premise: the ${branch} branch`);
    if (!both) assert.ok(!f.title.includes('[x](y)'), 'the premise: the token is in the detail only');
    const g = await executive('1120', r);
    const cell = cells(gapRows(g.html)[0])[4];
    for (const t of tokens) assert.ok(cell.includes(escapeHtml(t)), `html: escaped in the listing cell: ${cell}`);
    assert.doesNotMatch(gapBlock(g.html), /<script>/);
    const [line] = mdGapLines(await md('1120', r));
    for (const t of tokens) assert.ok(line.includes(t.replace(/[[\]|<>]/g, (c) => `\\${c}`)), `md: escaped: ${line}`);
  });
}

test('(r1-p) RULINGS-v399 Q2: an undeclared row\'s EE gap prefix is listed in both reports; a declared prefixed row is listed as today', async () => {
  const pre = 'Evidence gap (scan time budget exceeded): ';
  const und = { up: true, findings: [{ resource: 'acct-example', severity: 'info',
    issues: [`${pre}region us-west-2 was not scanned before the scan time budget ran out.`], details: { evidenceGap: true } }] };
  const [f] = gapRowsOf('1120', und);
  assert.ok(!f.title.includes('Evidence gap ('), 'the premise: describeFinding stripped the prefix from the title');
  assert.equal(await listedText(f), `acct-example — ${pre}region us-west-2 was not scanned before the scan time budget ran out.`);
  assert.ok(cells(gapRows((await executive('1120', und)).html)[0])[4].includes(escapeHtml(pre)), 'html');
  assert.ok(mdUnescape(mdGapLines(await md('1120', und))[0]).includes(pre), 'md');
  const why = 'region eu-west-1 could not be enumerated ' + 'pad '.repeat(30) + 'TAIL-Z9';
  const [d] = gapRowsOf('1120', { findings: [{ resource: 'acct-example', severity: 'info',
    issues: [`Evidence gap (multi-region enumeration incomplete): ${why}`], details: { evidenceGap: true, gapOnly: true } }] });
  assert.ok(isDeclared(d) && d.title.endsWith('…'), 'the premise: declared, title cut');
  assert.equal(await listedText(d), `acct-example — ${why}`, 'as today: the cut title recovered, the prefix stripped by textBeforeCut');
});

// ── textBeforeCut's two stated limits, now reachable only by a DECLARED row (VERDICT-v398 R1, RULINGS-v399 C4 C5) ──────
test('(t-0) RULINGS-v399 C4: the REAL declaring producers reach neither limit — 040 titled whole past 160 characters, 050 titled whole, the loader\'s 060 row listed as its whole detail', async () => {
  const { tlsCoverageGap } = await import('../plugins/040_tls_cert_auditor.mjs');
  const ports = Array.from({ length: 12 }, (_, i) => 44301 + i);
  const row = tlsCoverageGap(ports.map((port) => ({ port, error: 'ECONNRESET' })), { tcpOpen: new Set(ports), pluginRunStatus: new Map([['003', 'ran']]) });
  assert.ok(row.title.length > 160, `the premise: the producer's title passes 160 characters (${row.title.length})`);
  const [f40] = gapRowsOf('040', { findings: [row] });
  assert.ok(isDeclared(f40) && f40.title === row.title && !f40.title.endsWith('…'), '040: the title is taken whole, never cut');
  assert.equal(await listedText(f40), row.title);
  // 050's title is "[COVERAGE GAP] TRIBE API probe: the body of N replies on port P was not read": under 160 characters for
  // any N below a billion and any port, so it cannot be cut.
  const [f50] = gapRowsOf('050', R['050']);
  assert.ok(isDeclared(f50) && !f50.title.endsWith('…') && f50.title.length < 160);
  assert.equal(await listedText(f50), f50.title);
  const [f60] = gapRowsOf('060', R['060']);
  assert.ok(isDeclared(f60) && f60.title.endsWith('…'), 'the premise: the loader cut the 060 title');
  assert.equal(await listedText(f60), f60.detail, '060: the whole detail');
});

test('(t-1) limit 1, on a SYNTHETIC declared row (t-0: no declaring producer reaches it): a title cut from a lead clause that is not the first issue is not recognised', async () => {
  const r = MIXED_RESULTS[1222](); r.findings[0].details.gapOnly = true;
  const [f] = gapRowsOf('1222', r);
  assert.ok(isDeclared(f), 'the premise: declared');
  assert.ok(f.title.endsWith('…') && f.title.includes('grants the highly-privileged role'), 'the premise: the title is the SECOND clause, cut');
  assert.ok(f.detail.includes('(least-privilege erosion)'), 'the premise: the detail holds the whole clause');
  // If this goes RED because the listing now shows the whole clause, the limit closed: rewrite it in textBeforeCut.
  assert.equal(await listedText(f), f.title, 'the listing shows the cut title and loses the tail');
});

test('(t-2) limit 2, on a SYNTHETIC declared row (t-0): a resource read under another key (bucket:) is not recognised — the listing keeps the cut title', async () => {
  const long = 'could not read the destination region: UNDETERMINED (NoSuchBucket) ' + 'padding-word '.repeat(14) + 'TAILCODE-E42';
  const [f] = gapRowsOf('1120', { findings: [{ bucket: 'bucket-a', severity: 'MEDIUM', issues: [long], details: { evidenceGap: true, gapOnly: true } }] });
  assert.ok(isDeclared(f), 'the premise: declared');
  assert.ok(f.title.endsWith('…') && f.detail.includes('TAILCODE-E42'), 'the premise: the title was cut, the detail is whole');
  // If this goes RED because the listing now shows TAILCODE-E42, the limit closed: rewrite it in textBeforeCut.
  assert.equal(await listedText(f), f.title); assert.ok(!(await listedText(f)).includes('TAILCODE-E42'));
});

// ── R5 (VERDICT-v400 G5): "without that declaration" named no declaration on a page with no declared row — every
// Enterprise cloud page, since no Enterprise producer declares. One spelling now, whatever stands beside it.
test('(r5-i) FOURTH QUADRANT: a page whose gap rows are all declared prints neither undeclared sentence', async () => {
  const g = await executive('040', R['040']);
  assert.equal(g.gaps.length, 1); assert.ok(isDeclared(g.gaps[0]), 'the premise: declared only');
  assert.doesNotMatch(g.html, /no gap-only declaration|that declaration/);
});

test('(r5-ii) an undeclared-only page (F-B): the cover and the listing say "with no gap-only declaration"; nothing says "that declaration"', async () => {
  const g = await executive('1020', MIXED_RESULTS[1020]());
  assert.equal(g.gaps.filter(isDeclared).length, 0, 'the premise: no declared row on the page');
  assert.match(section(g.html, 'cover'), / 1 row carries the gap marker with no gap-only declaration and is also counted in the severity chart and the findings table at its producer's severity\./);
  assert.match(gapBlock(g.html), /1 row carries the marker with no gap-only declaration: it is also counted in the findings table above/);
  assert.doesNotMatch(g.html, /that declaration/);
});

// ── R6 (VERDICT-v400 G6, G7): the escaping of the producer-chosen severity, and the flattening of the undeclared text ──
test('(r6-i) md: a severity carrying a pipe, [x](y) and a newline + heading prints ONE escaped gap line and no heading', async () => {
  const r = { up: true, findings: [{ resource: 's3:bucket:sev-example', severity: 'high | [x](y)\n## H', issues: ['replication destination region UNDETERMINED'], details: { evidenceGap: true } }] };
  const sec = gapSection(await md('1120', r));
  const lines = sec.split('\n').filter((l) => l.startsWith('- '));
  assert.equal(lines.length, 1, `one gap line: ${sec}`);
  assert.ok(lines[0].includes('\\|'), `the pipe is escaped: ${lines[0]}`);
  assert.ok(!sec.split('\n').some((l) => l.startsWith('## H')), 'no line of the section starts a heading');
});

test('(r6-ii) html: a <script> severity is escaped in the coverage-gap table', async () => {
  const r = { up: true, findings: [{ resource: 's3:bucket:sev-example', severity: '<script>x()</script>', issues: ['replication destination region UNDETERMINED'], details: { evidenceGap: true } }] };
  const g = await executive('1120', r);
  assert.equal(gapRows(g.html).length, 1, 'the premise: the row is listed');
  assert.doesNotMatch(gapBlock(g.html), /<SCRIPT/i, 'no raw script tag in the gap block');
});

test('(r6-iii) an undeclared row whose cut clause holds a newline lists that clause once (the detail is flattened before the containment test)', async () => {
  const issue = "S3 bucket 'nl-example' replication destination\nregion UNDETERMINED (NoSuchBucket) " + 'padding-word '.repeat(12) + 'TAIL-N1';
  const [f] = gapRowsOf('1120', { findings: [{ resource: 's3:bucket:nl-example', severity: 'medium', issues: [issue], details: { evidenceGap: true } }] });
  assert.ok(!isDeclared(f) && f.detail.includes('\n') && f.title.endsWith('…'), 'the premise: undeclared, a newline in the detail, the title cut');
  const listed = await listedText(f);
  assert.equal(listed.split("S3 bucket 'nl-example' replication destination").length - 1, 1, `listed once: ${listed}`);
});

test('(r6-iv) an undeclared row whose explicit title holds a newline, flattened into the detail, lists it once (the title is flattened before the containment test)', async () => {
  const [f] = gapRowsOf('1120', { findings: [{ title: "Vault 'kv-t'\ngrants Owner", detail: "Vault 'kv-t' grants Owner to 1 principal; key enumeration could not complete", severity: 'high', details: { evidenceGap: true } }] });
  assert.ok(!isDeclared(f) && f.title.includes('\n'), 'the premise: undeclared, the explicit title kept verbatim with its newline');
  const listed = await listedText(f);
  assert.equal(listed.split("Vault 'kv-t'").length - 1, 1, `listed once: ${listed}`);
});
