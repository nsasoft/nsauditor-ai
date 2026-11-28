// B32 (EE VERDICT-v434 G2; ADDENDUM-1 S1-S4, ruled into G-76 by the operator 2026-11-28): the "## Findings" paragraph of
// the md report no longer reads as clean beside a host-level audit that did not complete. The architect's forced arm
// printed "_None of the counted service checks found anything. This is not a statement …" with 8443 OPEN and the
// TLS-certificate audit (040) timed out — while the natural arm, which lost ONE port's handshake, read "… 1 coverage-gap
// row was recorded … This is not a clean result." The lesser loss was called not clean and the whole audit's loss was
// not.
//
// S1: a HOST_AUDITS entry whose manifest status is `timeout` or `error` is NAMED in the paragraph, which then says "This
//     is not a clean result." — the gap form's sentence, printed once when gap rows are there too.
// S2: three exclusions, each byte-equal to today's paragraph in the gap and the no-gap form, written FIRST:
//     (a) no HOST_AUDITS entry, or every one `ran`; (b) a `skipped` entry — 060 declining an IP-address target, which is
//     on every default scan of an address (measured on the real CLI, record Z/b32-v368), and 040's host-up gate; the
//     Summary line still says NOT TESTED, and the paragraph saying nothing more is a stated LIMIT; (c) per-service NOT
//     TESTED checks only. And (d): a manifest entry OUTSIDE HOST_AUDITS (050, 007) that timed out adds nothing — B30/B23.
// S3: a 040 the scan_host deadline never started is status `timeout` with SCAN_HOST_NOT_STARTED_REASON, so S1 covers it.
// S4: the paragraph reads manifestNotTested — the reader the Summary line uses — so the two cannot disagree; the status
//     rides on what it returns.
//
// The audits are NAMED rather than counted: the Summary also lists a skipped audit as NOT TESTED, so "1 host-level audit
// was not tested" beside two not-tested lines in Summary would be a count disagreeing with its own list.
import './helpers/no_operator_home.mjs';   // FIRST: the MCP call log is computed from homedir() at load
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tlsCert from '../plugins/040_tls_cert_auditor.mjs';
import concluder from '../plugins/result_concluder.mjs';
import PluginManager, { SCAN_HOST_NOT_STARTED_REASON } from '../plugin_manager.mjs';
import { buildMarkdownReport } from '../utils/report_md.mjs';
import { HOST_AUDITS, manifestNotTested } from '../utils/service_flags.mjs';
import { handleScanHost, _setPluginManager, _setValidateHost, SCAN_HOST_CALL_RESERVE_MS } from '../mcp_server.mjs';

const HOST = '127.0.0.1';

// ── The oracle: DECLARED, never computed from the writer under test ──────────────────────────────────────────────────
const TAIL = 'Nor is it a statement that the host has no known vulnerabilities — CVE lookups and analysis-agent findings '
  + 'are not part of this count (see Scope above), and anonymous FTP login, zone transfer and the SMB null session are '
  + 'tested only when enabled._';
/** Today's two forms (CE 9c123d9), verbatim. */
const TODAY_NO_GAP = '_None of the counted service checks found anything. This is not a statement that the host has no '
  + 'known vulnerabilities — CVE lookups and analysis-agent findings are not part of this count (see Scope above), and '
  + 'anonymous FTP login, zone transfer and the SMB null session are tested only when enabled._';
const TODAY_GAP_1 = '_None of the counted service checks found anything, and 1 coverage-gap row was recorded, listed under '
  + `Coverage gaps below. This is not a clean result. ${TAIL}`;
/** The new forms. */
const ONE_040 = '_None of the counted service checks found anything, and the TLS-certificate audit (040) did not complete '
  + `(its not-tested line under Summary gives the reason). This is not a clean result. ${TAIL}`;
const ONE_060 = '_None of the counted service checks found anything, and the DNS-security audit (060) did not complete '
  + `(its not-tested line under Summary gives the reason). This is not a clean result. ${TAIL}`;
const BOTH = '_None of the counted service checks found anything, and the TLS-certificate audit (040) and the DNS-security '
  + 'audit (060) did not complete (their not-tested lines under Summary give the reasons). This is not a clean result. '
  + TAIL;
const GAP_1_AND_040 = '_None of the counted service checks found anything, 1 coverage-gap row was recorded, listed under '
  + 'Coverage gaps below, and the TLS-certificate audit (040) did not complete (its not-tested line under Summary gives '
  + `the reason). This is not a clean result. ${TAIL}`;

// ── Fixtures ──────────────────────────────────────────────────────────────────────────────────────────────────────────
const IP_DECLINE = `DNS posture needs a domain name — ${HOST} is an IP address, which has no SPF, DMARC or NS records to audit`;
const entry = (id, status, reason = null) => ({ id, name: `Plugin ${id}`, status, reason, duration_ms: 1 });
const GAP_RESULTS = [{ id: '1120', name: 'Gap Stub', result: { findings: [
  { severity: 'INFO', title: 'surface not read', description: 'd', details: { evidenceGap: true, gapOnly: true } }] } }];
const OPEN_8443 = { services: [{ port: 8443, protocol: 'tcp', service: 'unknown', status: 'open' }] };
const md = ({ manifest = [], results = [], services = OPEN_8443 } = {}) =>
  buildMarkdownReport({ host: HOST, conclusion: { result: services }, manifest, results });
/** The paragraph under "## Findings", whole. */
const para = (m) => {
  const at = m.indexOf('\n## Findings\n\n');
  assert.ok(at >= 0, 'the report has a Findings section');
  return m.slice(at + '\n## Findings\n\n'.length).split('\n')[0];
};
const summaryLine = (m, check) => m.split('\n').find((l) => l.startsWith(`- **${check} not tested:**`));
const notClean = (m) => (m.match(/This is not a clean result\./g) || []).length;
const FORMS = [['no-gap', [], TODAY_NO_GAP], ['gap', GAP_RESULTS, TODAY_GAP_1]];

// ── S2, FOURTH QUADRANT FIRST: byte-equal to today's paragraph ────────────────────────────────────────────────────────
for (const [form, results, today] of FORMS) {
  test(`(S2 a, ${form}) no HOST_AUDITS entry in the manifest: the paragraph is byte-equal to today's`, () => {
    assert.equal(para(md({ results })), today);
    assert.equal(para(md({ results, manifest: [] })), today);
  });

  test(`(S2 a, ${form}) every HOST_AUDITS entry RAN: byte-equal to today's`, () => {
    const manifest = HOST_AUDITS.map((a) => entry(a.id, 'ran'));
    assert.equal(manifest.length, 2, 'premise: the manifest reader names 040 and 060');
    assert.equal(para(md({ results, manifest })), today);
  });

  test(`(S2 b, ${form}) 060 SKIPPED — the IP-address decline on every default scan of an address: byte-equal; Summary still says NOT TESTED`, () => {
    const m = md({ results, manifest: [entry('040', 'ran'), entry('060', 'skipped', IP_DECLINE)] });
    assert.ok(summaryLine(m, 'DNS-security audit (060)'), 'positive control: the Summary line names the declined audit');
    assert.equal(para(m), today);
  });

  test(`(S2 b, ${form}) 040 SKIPPED by its host-up gate: byte-equal; Summary still says NOT TESTED`, () => {
    const m = md({ results, manifest: [entry('040', 'skipped', 'no evidence the host is up')] });
    assert.equal(summaryLine(m, 'TLS-certificate audit (040)'), `- **TLS-certificate audit (040) not tested:** ${HOST} — no evidence the host is up`);
    assert.equal(para(m), today);
  });

  test(`(S2 c, ${form}) per-service NOT TESTED checks only (HTTP methods, anonymous FTP): byte-equal`, () => {
    const services = { services: [
      { port: 80, protocol: 'tcp', service: 'http', status: 'open', dangerousMethods: null, methodsTested: false },
      { port: 21, protocol: 'tcp', service: 'ftp', status: 'open', anonymousLogin: null, anonymousLoginTested: 'opt-in-off' }] };
    const m = md({ results, services });
    assert.ok(summaryLine(m, 'HTTP methods') && summaryLine(m, 'Anonymous FTP login'), 'positive control: both per-service lines print');
    assert.equal(para(m), today);
  });

  test(`(S2 d, ${form}) an entry OUTSIDE HOST_AUDITS that timed out or errored (050, 007): byte-equal — B30, B23`, () => {
    assert.ok(!HOST_AUDITS.some((a) => a.id === '050' || a.id === '007'), 'premise: neither is a HOST_AUDITS entry');
    const m = md({ results, manifest: [entry('050', 'timeout', 'Plugin "Debug" timed out after 3000ms'), entry('007', 'error', 'boom')] });
    assert.equal(para(m), today);
  });
}

test('(S2 e) with findings the Findings section is unchanged by a timed-out 040 — the paragraph exists only when nothing was found', () => {
  const services = { services: [{ port: 21, protocol: 'tcp', service: 'ftp', status: 'open', anonymousLogin: true, anonymousLoginTested: true }] };
  const findings = (m) => m.slice(m.indexOf('\n## Findings\n'), m.indexOf('\n## ', m.indexOf('\n## Findings\n') + 1));
  const without = md({ services });
  const withTimeout = md({ services, manifest: [entry('040', 'timeout', 'Plugin "TLS" timed out after 3000ms')] });
  assert.doesNotMatch(findings(without), /None of the counted/, 'positive control: there is a finding');
  assert.equal(findings(withTimeout), findings(without));
});

// ── S1 ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('(S1) 040 TIMED OUT, no gap row: the paragraph names it and says it is not a clean result', () => {
  const m = md({ manifest: [entry('040', 'timeout', 'Plugin "TLS Certificate & Cipher Auditor" timed out after 3000ms')] });
  assert.equal(para(m), ONE_040);
  assert.equal(notClean(m), 1);
});

test('(S1) 040 ERRORED: the same paragraph', () => {
  assert.equal(para(md({ manifest: [entry('040', 'error', 'ECONNRESET')] })), ONE_040);
});

test('(S1) 040 timed out WITH a gap row: both are named and the sentence prints ONCE', () => {
  const m = md({ results: GAP_RESULTS, manifest: [entry('040', 'timeout', 'Plugin "TLS" timed out after 3000ms')] });
  assert.equal(para(m), GAP_1_AND_040);
  assert.equal(notClean(m), 1);
});

test('(S1) 060 TIMED OUT: the paragraph names the DNS-security audit', () => {
  assert.equal(para(md({ manifest: [entry('060', 'timeout', 'Plugin "DNS Security Auditor" timed out after 3000ms')] })), ONE_060);
});

test('(S1) 040 timed out AND 060 errored: both named, in HOST_AUDITS order whatever the manifest order', () => {
  assert.equal(para(md({ manifest: [entry('040', 'timeout', 't'), entry('060', 'error', 'e')] })), BOTH);
  assert.equal(para(md({ manifest: [entry('060', 'error', 'e'), entry('040', 'timeout', 't')] })), BOTH);
});

test('(S1 × S2 b) 040 timed out beside 060 SKIPPED — the IP-target case: only 040 is named; Summary carries both lines', () => {
  const m = md({ manifest: [entry('040', 'timeout', 't'), entry('060', 'skipped', IP_DECLINE)] });
  assert.ok(summaryLine(m, 'TLS-certificate audit (040)') && summaryLine(m, 'DNS-security audit (060)'), 'two not-tested lines in Summary');
  assert.equal(para(m), ONE_040);
});

// R1 (VERDICT-v435 G2): the Summary line lists every status but `ran` (manifestNotTested), so the paragraph names every
// status but `skipped` — a status the manager does not write today (it writes ran, skipped, timeout, error) is named,
// never passed over, or the line two rows up and this paragraph disagree.
test('(R1) a 040 with a status the manager does not write today (aborted) is named, as the Summary line lists it', () => {
  const m = md({ manifest: [entry('040', 'aborted', 'the run was aborted')] });
  assert.ok(summaryLine(m, 'TLS-certificate audit (040)'), 'positive control: the Summary line lists it');
  assert.equal(para(m), ONE_040);
});

test('(S1) a 040 entry listed twice is named once', () => {
  assert.equal(para(md({ manifest: [entry('040', 'timeout', 'a'), entry('040', 'error', 'b')] })), ONE_040);
});

// ── S4: one reader ────────────────────────────────────────────────────────────────────────────────────────────────────
test('(S4) manifestNotTested carries the status, so the paragraph reads the reader the Summary line reads', () => {
  const got = manifestNotTested([entry('040', 'timeout', 'r'), entry('060', 'skipped', 's'), entry('050', 'timeout', 'x'), entry('040', 'ran')], HOST);
  assert.deepEqual(got.map((n) => [n.check, n.status]), [['TLS-certificate audit (040)', 'timeout'], ['DNS-security audit (060)', 'skipped']]);
});

// ── S1 / S3 on the real manager and the real scan_host writer ────────────────────────────────────────────────────────
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const listen = (server) => new Promise((r) => server.listen(0, HOST, () => r(server.address().port)));
async function refusedPort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((r) => server.close(r));
  return port;
}
async function silentPort(t) { // accepts, never writes: the handshake outlives the manager's timer
  const sockets = new Set();
  const server = net.createServer((s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => {}); });
  const port = await listen(server);
  t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
  return port;
}
const hostUp = { id: '9401', name: 'Host Up Stub', priority: 10, requirements: {}, runStrategy: 'single', run: async () => ({ up: true, data: [] }) };
const tls040 = (ports, extra = {}) => ({ ...tlsCert, ports, ...extra });
const manager = (plugins) => PluginManager.create({ plugins: [...plugins, concluder] });
const at040 = (manifest) => manifest.find((m) => String(m.id) === '040');
async function scanHost(plugins, { wall } = {}) {
  if (wall === undefined) delete process.env.SCAN_HOST_WALL_MS; else process.env.SCAN_HOST_WALL_MS = String(wall);
  _setValidateHost(async (h) => h);
  _setPluginManager(await manager(plugins));
  return handleScanHost({ host: HOST });
}
afterEach(() => { _setValidateHost(null); _setPluginManager(null); delete process.env.SCAN_HOST_WALL_MS; });

test('(S1, real manager) a 040 the manager TIMED OUT: the CLI writer\'s paragraph names it', async (t) => {
  const out = await (await manager([hostUp, tls040([await silentPort(t)], { timeoutMs: 200 })])).run(HOST, 'all');
  assert.equal(at040(out.manifest)?.status, 'timeout', 'positive control: the manager timed 040 out');
  const m = buildMarkdownReport({ host: HOST, conclusion: out.conclusion, manifest: out.manifest ?? [], results: out.results });
  assert.equal(para(m), ONE_040);
});

test('(S1, real manager, fourth quadrant) a 040 that RAN: the CLI writer\'s paragraph is today\'s', async () => {
  const out = await (await manager([hostUp, tls040([await refusedPort()])])).run(HOST, 'all');
  assert.equal(at040(out.manifest)?.status, 'ran', 'positive control: 040 ran');
  const m = buildMarkdownReport({ host: HOST, conclusion: out.conclusion, manifest: out.manifest ?? [], results: out.results });
  assert.equal(para(m), TODAY_NO_GAP);
});

test('(S3) a 040 the scan_host deadline NEVER STARTED is status timeout, so the scan_host writer\'s paragraph names it', async () => {
  const slow = { id: '9402', name: 'Slow Stub', priority: 20, requirements: {}, runStrategy: 'single', run: async () => { await sleep(3000); return { up: true, data: [] }; } };
  const res = await scanHost([hostUp, slow, tls040([await refusedPort()])], { wall: SCAN_HOST_CALL_RESERVE_MS + 400 });
  assert.ok(res.callWall?.notStarted.includes('040'), 'positive control: the deadline stopped 040 before it started');
  assert.deepEqual([at040(res.manifest)?.status, at040(res.manifest)?.reason], ['timeout', SCAN_HOST_NOT_STARTED_REASON]);
  assert.equal(para(res.markdown), ONE_040);
});
