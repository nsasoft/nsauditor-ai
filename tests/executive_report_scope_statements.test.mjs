// tests/executive_report_scope_statements.test.mjs
// C2 of the N247 fix series, D7b / G-73 (Enterprise Z/v455/architect-c2-p3a-directions.txt e5f68141...73f3 D7b,
// Z/v455/architect-c2-q123-answers.txt 8f9aa463...748e A1 a-d, Z/v455/architect-c2-a1b-a2a-answers.txt ff594e1e...1252
// Q1 a-c): the executive html stops counting scope statements in its severity bars and totals and lists them apart.
//   ONE predicate (A1 a): a row is a scope statement when scan_delta.mjs's exported isScopeStatement says so
//     (deferredScope === true and evidenceGap !== true). A row carrying BOTH flags is a gap and stays where it is counted
//     today. The bars and the delta set aside the same rows.
//   EVERY deferredScope row (A1): the os-family-read statement and the static capability marker alike.
//   Listed with its severity as written (Q1 a): a statement written HIGH is listed HIGH and drawn in no bar.
//   Reconciliation on the written page (A1 c): the bars' total + the statements listed + the rows listed apart and not
//     counted (declared gap-only rows) = the rows the report received.
//   Zero counted findings beside a statement is never the bare "No findings were recorded" sentence (a check that did
//     not run is not a clean result).
// One run is written to disk and loaded by the real loader; the page is the real renderer's output.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { loadRun, isNotCounted } from '../utils/report_inputs.mjs';
import { renderExecutiveReport } from '../utils/executive_report.mjs';
import { isScopeStatement, buildScanDelta } from '../utils/scan_delta.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HOST = '10.0.0.7';
const AGENT = 'agent_x';
const RENDERED_AT = new Date('2026-12-04T12:00:00.000Z');

const queueRow = (title, severity, raw = {}, port = 22) => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity, cvss: null, title,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc', program: AGENT, version: 'unknown' },
  evidence: { source: AGENT, cve: [], mitre: [], raw },
});
const osStatement = (title, severity = 'INFO', port = 22) => queueRow(title, severity,
  { deferredScope: true, scopeBasis: 'os-family-read', gapClass: 'x_class', check: 'a', port, protocol: 'tcp',
    scopeTitles: ['Check A finding on this host'] }, port);
const F_MED = queueRow('A medium finding', 'MEDIUM');
const F_INFO = queueRow('An info finding', 'INFO', {}, 23);
const ST_OS = osStatement('STATEMENT — check A not run on tcp/22');
const ST_HIGH = osStatement('STATEMENT HIGH — check B not run on tcp/25', 'HIGH', 25);
// Both flags: a GAP (undeclared, so counted at its severity and listed under coverage gaps), never a statement.
const GAP_DS = queueRow('A gap that also says deferredScope', 'MEDIUM', { deferredScope: true, evidenceGap: true }, 26);
// Envelope rows (the plugin path): a static capability marker, and a declared gap-only row.
const STATIC_MARKER = { title: 'Plugin scope: this plugin does not examine X', severity: 'INFO', details: { deferredScope: true } };
const GAP_DECLARED = { title: 'Could not read surface Y', severity: 'INFO', details: { evidenceGap: true, gapOnly: true } };

let n = 0;
async function page(queue, envelopeFindings = [], extraStatus = []) {
  n += 1;
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-exs-'));
  const runId = `20261204T1100${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  const startedAt = '2026-12-04T11:00:00.000Z';
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: ['010'], portsRequested: null,
    tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0' });
  const dir = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
  fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({
    runId, pluginStatus: [{ id: '010', name: 'p010', status: 'ran', reason: null }, ...extraStatus],
    results: [{ id: '010', name: 'p010', result: { up: true, findings: envelopeFindings } }],
  }), 'utf8');
  fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
  await appendHostWritten(outRoot, runId, { host: HOST, dir });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  const run = await loadRun(outRoot, runId);
  const model = run.model;
  const html = renderExecutiveReport(model, {}, { renderedAt: RENDERED_AT });
  fs.rmSync(outRoot, { recursive: true, force: true });
  return { html, model };
}

const bars = (html) => Object.fromEntries([...html.matchAll(/data-severity="([A-Z]+)" data-count="(\d+)"/g)]
  .map((m) => [m[1], Number(m[2])]));
const barTotal = (html) => Object.values(bars(html)).reduce((a, b) => a + b, 0);
const cells = (tr) => [...tr.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map((m) => m[1]);
const rowsOf = (html, attr) => [...html.matchAll(new RegExp(`<tr ${attr}="true">([\\s\\S]*?)</tr>`, 'g'))].map((m) => cells(m[1]));
// Statement listing cells: Host | Port | Severity | Statement | Detail.
const statementRows = (html) => rowsOf(html, 'data-scope-statement');
// Coverage-gap listing cells: Host | Port | Severity | Counted in the chart | Text.
const gapRows = (html) => rowsOf(html, 'data-coverage-gap');
const appendixSeverityRows = (html) => [...html.matchAll(/data-row-severity="([A-Z]+)"/g)].map((m) => m[1]);
const topRisks = (html) => html.slice(html.indexOf('<section id="top-risks">'), html.indexOf('</section>', html.indexOf('<section id="top-risks">')));
const occurrences = (s, needle) => s.split(needle).length - 1;

test('(fq-1) FOURTH QUADRANT: a row carrying deferredScope AND evidenceGap is a gap — counted at its severity, listed under coverage gaps, absent from the statements listing', async () => {
  const { html, model } = await page([F_MED, GAP_DS]);
  assert.equal(model.findings.length, 2, 'precondition: both rows reached the model');
  assert.equal(bars(html).MEDIUM, 2, 'the gap row (undeclared) is counted at MEDIUM beside the finding, as today');
  assert.deepEqual(gapRows(html).map((c) => c[3]), ['Yes'], 'the gap row is listed, and listed as counted');
  assert.equal(statementRows(html).length, 0, 'a row with both flags is not a scope statement');
  assert.equal(isScopeStatement(model.findings.find((f) => f.title === GAP_DS.title)), false);
});

test('(fq-0) A1 d: with no deferredScope row the executive html is byte-identical to the page Community 99b721a rendered (four scenarios: counted, zero, zero + one not-clean clause, zero + two)', async () => {
  const { buildPages, SCENARIOS } = await import('./support/executive_report_scope_statements/_build_pages.mjs');
  const gold = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'support', 'executive_report_scope_statements', 'gold-99b721a.json'), 'utf8'));
  assert.deepEqual(Object.keys(gold.pages).sort(), Object.keys(SCENARIOS).sort(), 'the gold names every scenario');
  const pages = await buildPages(ROOT);
  for (const name of Object.keys(SCENARIOS)) assert.equal(pages[name], gold.pages[name], `${name}: byte-identical to 99b721a`);
  // The gold reaches the sentences G-73 edits on the no-statement path (else identity proves nothing about them).
  assert.ok(gold.pages.zero.includes('No findings were recorded in this run.</p>'), 'the bare zero sentence');
  assert.equal(occurrences(gold.pages['zero-one-clause'], 'this is not a clean result'), 3, 'one clause, three sentences');
  assert.equal(occurrences(gold.pages['zero-two-clauses'], 'did not complete'), 3, 'two clauses, three sentences');
});

test('(fq-0b) D7a: with no os-family-read row, `report --since` stdout and its delta section equal Community 99b721a\'s; with no deferredScope row at all, the whole page does', async () => {
  const { buildSincePages, SINCE_SCENARIOS } = await import('./support/executive_report_scope_statements/_build_pages.mjs');
  const gold = JSON.parse(fs.readFileSync(path.join(ROOT, 'tests', 'support', 'executive_report_scope_statements', 'gold-99b721a.json'), 'utf8')).since;
  assert.deepEqual(Object.keys(gold).sort(), Object.keys(SINCE_SCENARIOS).sort(), 'the gold names every --since scenario');
  const got = await buildSincePages(ROOT);
  for (const name of Object.keys(SINCE_SCENARIOS)) {
    assert.equal(got[name].code, 0, `${name}: the view ran`);
    assert.equal(got[name].stdout, gold[name].stdout, `${name}: stdout byte-identical to 99b721a`);
    assert.equal(got[name].deltaSection, gold[name].deltaSection, `${name}: the delta section byte-identical to 99b721a`);
  }
  assert.equal(got['no-deferredScope'].html, gold['no-deferredScope'].html, 'no deferredScope row: the whole page byte-identical');
  // The gold reaches the delta (else identity proves nothing about it): a new row, a not-comparable row, a limit.
  assert.match(gold['no-deferredScope'].stdout, /1 new · 0 resolved · 0 changed · 1 not-comparable · 1 unchanged/);
  assert.ok(gold['static-marker'].deltaSection.includes('<table class="delta">'), 'the static-marker delta section is a real delta table');
});

test('(fq-2) FOURTH QUADRANT: deferredScope that is not exactly true (the string "true", 1, false) is counted as a finding and not listed apart', async () => {
  const q = [queueRow('string true', 'INFO', { deferredScope: 'true' }, 30), queueRow('one', 'INFO', { deferredScope: 1 }, 31),
    queueRow('false', 'INFO', { deferredScope: false }, 32)];
  const { html } = await page(q);
  assert.equal(bars(html).INFO, 3);
  assert.equal(statementRows(html).length, 0);
  assert.ok(!html.includes('Scope statements'), 'no statements section on a page without one');
});

test('(d7b-1) an os-family statement leaves the INFO bar, Top Risks and the findings table, and is listed once with its severity', async () => {
  const { html } = await page([F_MED, F_INFO, ST_OS]);
  assert.equal(bars(html).INFO, 1, 'the INFO bar counts the finding only');
  assert.equal(bars(html).MEDIUM, 1);
  assert.equal(barTotal(html), 2);
  assert.deepEqual(appendixSeverityRows(html).sort(), ['INFO', 'MEDIUM'], 'the findings table lists the two findings only');
  assert.ok(!topRisks(html).includes(ST_OS.title), 'Top Risks does not rank the statement');
  const st = statementRows(html);
  assert.equal(st.length, 1);
  assert.equal(st[0][2], 'INFO', 'listed at the severity its producer wrote');
  assert.equal(occurrences(html, ST_OS.title), 1, 'the statement is on the page once');
});

test('(d7b-2) a static capability marker (deferredScope, no scopeBasis) leaves the bars too: EVERY deferredScope row (A1)', async () => {
  const { html } = await page([F_INFO], [STATIC_MARKER]);
  assert.equal(bars(html).INFO, 1, 'the marker is not drawn in the INFO bar');
  assert.deepEqual(statementRows(html).map((c) => c[3]), [STATIC_MARKER.title]);
});

test('(d7b-3) Q1 a: a statement written HIGH is listed HIGH, drawn in no bar, and the page still reconciles', async () => {
  const { html, model } = await page([F_MED, ST_HIGH]);
  assert.equal(bars(html).HIGH, 0, 'no HIGH bar for a statement');
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['HIGH'], 'listed with HIGH as written');
  assert.equal(barTotal(html) + statementRows(html).length, model.findings.length);
});

// The cover's reconciliation sentence, as printed: received · drawn in the chart · scope statements · gap rows not counted.
const RECEIVED_RE = /The report received (\d+) rows?: (\d+) (?:is|are) drawn in the severity chart, (\d+) (?:is a scope statement|are scope statements) listed per host, and (\d+) (?:is a coverage-gap row|are coverage-gap rows) listed per host and not counted\./;

test('(d7b-4) A1 c reconciliation an operator can check ON THE PAGE: the printed received figure = bars + statements listed + declared gap-only rows', async () => {
  const { html, model } = await page([F_MED, F_INFO, ST_OS, ST_HIGH, GAP_DS], [STATIC_MARKER, GAP_DECLARED]);
  assert.equal(model.findings.length, 7, 'precondition: every row reached the model');
  const listedApartNotCounted = gapRows(html).filter((c) => c[3] === 'No').length;
  assert.equal(listedApartNotCounted, 1, 'the declared gap-only row is listed and not counted');
  assert.equal(statementRows(html).length, 3, 'ST_OS, ST_HIGH and the static marker are listed as statements');
  const m = html.match(RECEIVED_RE);
  assert.ok(m, 'the cover prints the received figure and its three parts');
  const [received, drawn, stmts, gapOnly] = m.slice(1).map(Number);
  assert.equal(received, model.findings.length, 'the printed received figure is the rows the report received');
  assert.equal(drawn, barTotal(html), 'the printed chart figure is the bars\' total');
  assert.equal(stmts, statementRows(html).length, 'the printed statement figure is the rows listed');
  assert.equal(gapOnly, listedApartNotCounted, 'the printed gap figure is the rows listed as not counted');
  assert.equal(drawn + stmts + gapOnly, received, 'the page adds up');
  assert.equal(barTotal(html) + statementRows(html).length + listedApartNotCounted, model.findings.length);
  // The chart/table invariant holds with the statements out of both.
  assert.equal(appendixSeverityRows(html).length, barTotal(html));
});

test('(d7b-5) A1 a: ONE predicate — the rows the page lists as statements are the rows the delta sets aside, and the history count leaves out', async () => {
  const { html, model } = await page([F_MED, ST_OS, ST_HIGH, GAP_DS], [STATIC_MARKER]);
  const listed = statementRows(html).map((c) => c[3]).sort();
  assert.deepEqual(listed, model.findings.filter(isScopeStatement).map((f) => f.title).sort());
  const delta = buildScanDelta({ baseline: { findings: model.findings }, current: { findings: model.findings } });
  const setAside = (delta.coverage?.scopeStatementsInCurrent ?? []).map((s) => (typeof s === 'string' ? s : s.title)).sort();
  assert.deepEqual(setAside, listed, 'the delta sets aside the same rows the page lists');
  for (const f of model.findings) {
    assert.equal(isNotCounted(f), f.evidenceGap === true || isScopeStatement(f), `isNotCounted agrees on ${f.title}`);
  }
  // The renderer reaches the field only through the import: no second spelling of the test.
  const src = fs.readFileSync(path.join(ROOT, 'utils', 'executive_report.mjs'), 'utf8');
  assert.ok(!/\bdeferredScope\b/.test(src.replace(/\/\/.*$/gm, '')), 'executive_report.mjs does not restate the predicate');
});

test('(d7b-6) zero counted findings beside a statement is not the bare clean sentence — cover, Top Risks and the host section name the statements', async () => {
  const { html } = await page([ST_OS]);
  assert.equal(barTotal(html), 0);
  assert.ok(!html.includes('No findings were recorded in this run.</p>'), 'Top Risks is not the bare sentence');
  assert.ok(!/No findings were recorded for the \d+ hosts scanned in this run\.<\/p>/.test(html), 'the cover is not the bare sentence');
  assert.ok(!html.includes('No findings recorded for this host.'), 'the host section is not the bare sentence');
  assert.equal(occurrences(html, '1 scope statement is listed'), 3, 'each zero sentence names the listed statement');
  assert.equal(occurrences(html, 'this is not a clean result'), 3);
});

test('(d7b-8) three not-clean clauses (a gap, a statement, an audit that did not complete): one sentence, the clauses kept apart by semicolons', async () => {
  const { html } = await page([ST_OS], [GAP_DECLARED], [{ id: '040', name: 'p040', status: 'error', reason: 'boom' }]);
  assert.equal(barTotal(html), 0);
  const top = topRisks(html);
  assert.match(top, /No findings were recorded in this run, 1 coverage-gap row is listed in the appendix, declared by its producer to record a surface the scanner could not read; 1 scope statement is listed in the appendix; and the TLS-certificate audit \(040\) did not complete on 1 host \(see the plugin table for each host in the appendix\): this is not a clean result\./);
  assert.equal(occurrences(html, 'this is not a clean result'), 3, 'cover, Top Risks and the host section');
});

test('(d7b-7) the statement row prints inert: markup in a producer-chosen title and detail is escaped', async () => {
  const row = osStatement('<script>x</script> STATEMENT', 'INFO', 40);
  row.description = 'line1\n<img src=x onerror=y>';
  const { html } = await page([row]);
  assert.ok(!html.includes('<script>x</script>'));
  assert.ok(!html.includes('<img src=x'));
  const st = statementRows(html);
  assert.equal(st.length, 1, 'the statement is listed');
  assert.equal(st[0][3], '&lt;script&gt;x&lt;/script&gt; STATEMENT', 'its title cell carries the escaped text');
  assert.ok(st[0][4].includes('&lt;img src=x onerror=y&gt;'), 'its detail cell carries the escaped text');
});

// ── R-1 (verdict 74895521…9824, G-1): a statement its producer rated above INFO is NAMED on the cover and LEADS its table ──
// Measured by the architect at 3a2f307: a statement written CRITICAL beside one MEDIUM finding left the CRITICAL bar at 0 and
// Top Risks without it, and the cover named no rating. The row stays out of the chart and Top Risks (it is not a finding); the
// cover now says how many statements are rated above INFO and the highest rating, and the host's table lists the rated ones
// first. The table is ordered by SEVERITY ONLY, and within one severity it keeps the order it was given: a sort by port
// (comparePresentation) would put tcp/22 before tcp/111 in (r1-a) and break that leg, which pins 3a2f307's bytes.
const ST_INFO_111 = osStatement('STATEMENT — check A not run on tcp/111', 'INFO', 111);
const ST_LOW = osStatement('STATEMENT LOW — check C not run on tcp/27', 'LOW', 27);
const ST_CRIT = osStatement('STATEMENT CRITICAL — check D not run on tcp/28', 'CRITICAL', 28);
const coverStatementsPara = (html) => html.match(/<p>\d+ scope statements? recorded[\s\S]*?<\/p>/)?.[0];
const scopeTable = (html) => {
  const i = html.indexOf('<table class="scope-statements">');
  return i < 0 ? null : html.slice(i, html.indexOf('</table>', i) + '</table>'.length);
};
const RATED_RE = /of them (?:is|are) rated above INFO/;
// The bytes Community 3a2f307 (the commit this fold amends) rendered for [F_MED, ST_INFO_111, ST_OS] + [STATIC_MARKER],
// captured from that tree before any R-1 edit (scratch capture_r1a.mjs, Z/v456/c2-ce-fold).
const PARA_3A2F307 = '<p>3 scope statements recorded, listed per host under Scope statements in the appendix at the severity each '
  + 'producer wrote. A scope statement records a check its producer did not run or a surface it does not examine: it is not a '
  + 'finding, and it is not counted in the severity chart or in Top Risks. The report received 4 rows: 1 is drawn in the '
  + 'severity chart, 3 are scope statements listed per host, and 0 are coverage-gap rows listed per host and not counted.</p>';
const TABLE_3A2F307 = '<table class="scope-statements">\n<thead><tr><th>Host</th><th>Port</th><th>Severity</th><th>Statement</th>'
  + '<th>Detail</th></tr></thead>\n<tbody>\n'
  + '<tr data-scope-statement="true">\n<td>10.0.0.7</td>\n<td></td>\n<td>INFO</td>\n<td>Plugin scope: this plugin does not examine X</td>\n<td></td>\n</tr>\n'
  + '<tr data-scope-statement="true">\n<td>10.0.0.7</td>\n<td>111</td>\n<td>INFO</td>\n<td>STATEMENT — check A not run on tcp/111</td>\n<td></td>\n</tr>\n'
  + '<tr data-scope-statement="true">\n<td>10.0.0.7</td>\n<td>22</td>\n<td>INFO</td>\n<td>STATEMENT — check A not run on tcp/22</td>\n<td></td>\n</tr>\n'
  + '</tbody>\n</table>';

test('(r1-a) FOURTH QUADRANT: statements all INFO — the cover paragraph and the table are byte-equal to 3a2f307\'s, input order kept', async () => {
  const { html } = await page([F_MED, ST_INFO_111, ST_OS], [STATIC_MARKER]);
  assert.equal(coverStatementsPara(html), PARA_3A2F307, 'the cover paragraph gains no sentence');
  assert.equal(scopeTable(html), TABLE_3A2F307, 'the table is unchanged: tcp/111 stays before tcp/22');
  assert.doesNotMatch(html, RATED_RE);
});

test('(r1-b) one HIGH among INFO: the cover names 1 and HIGH in the statements paragraph, before the received sentence, and the HIGH row leads its table', async () => {
  const { html } = await page([F_MED, ST_OS, ST_HIGH]);
  const para = coverStatementsPara(html);
  assert.ok(para, 'the statements paragraph is on the cover');
  // Before the received sentence, so "them" are the scope statements, never the rows received.
  assert.ok(para.includes('it is not counted in the severity chart or in Top Risks. 1 of them is rated above INFO by its '
    + 'producer (highest: HIGH): read it under Scope statements before relying on the chart. The report received 3 rows:'), para);
  assert.equal(occurrences(html, 'rated above INFO'), 1, 'said once, on the cover');
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['HIGH', 'INFO'], 'the HIGH row is first');
  assert.equal(bars(html).HIGH, 0, 'still drawn in no bar');
});

test('(r1-c) CRITICAL + LOW beside INFO: the cover names 2 and CRITICAL, and the table runs CRITICAL, LOW, INFO', async () => {
  const { html } = await page([F_MED, ST_LOW, ST_CRIT, ST_OS]);
  const para = coverStatementsPara(html);
  assert.ok(para.includes('in Top Risks. 2 of them are rated above INFO by their producer (highest: CRITICAL): read them '
    + 'under Scope statements before relying on the chart. The report received 4 rows:'), para);
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['CRITICAL', 'LOW', 'INFO']);
  assert.equal(bars(html).CRITICAL, 0, 'G-1\'s row is still not a finding');
  assert.ok(!topRisks(html).includes(ST_CRIT.title), 'nor in Top Risks');
});

// ── R-8 (verdict 7b0fba68…39e8, G-5, closes N260 for statements): a severity word outside the six ─────────────────────
// The loader uppercases a severity and does not trim it. Measured by the architect at 6e75d11: "HIGH " (a trailing space a
// browser does not show) sat UNDER INFO and the cover's count left it out; "URGENT" was in no bar and named nowhere. A
// statement's severity is now trimmed for the cover sentence and the order, and a word outside the six ranks after LOW and
// before INFO and is counted by a second sentence. The Severity cell still prints the producer's text as written. A
// FINDING written "HIGH " is unchanged (it stays in the OTHER bar, where it is seen).
const ST_HIGH_SP = osStatement('STATEMENT HIGH-SPACE — check E not run on tcp/29', 'HIGH ', 29);
const ST_URG = osStatement('STATEMENT URGENT — check F not run on tcp/30', 'urgent', 30);
const ST_URG2 = osStatement('STATEMENT URGENT 2 — check G not run on tcp/31', 'URGENT', 31);
const UNRANKED_RE = /does not rank/;

test('(r8-a) "HIGH " beside INFO: sentence one names 1 and HIGH, no second sentence, the row leads its table, OTHER bar 0', async () => {
  const { html } = await page([F_MED, ST_OS, ST_HIGH_SP]);
  const para = coverStatementsPara(html);
  assert.ok(para.includes('in Top Risks. 1 of them is rated above INFO by its producer (highest: HIGH): read it under Scope '
    + 'statements before relying on the chart. The report received 3 rows:'), para);
  assert.doesNotMatch(html, UNRANKED_RE);
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['HIGH ', 'INFO'], 'first, printed as its producer wrote it');
  assert.equal(bars(html).OTHER, 0);
});

test('(r8-b) URGENT + CRITICAL + INFO: sentence one names 1 and CRITICAL, sentence two names 1, the order is CRITICAL, URGENT, INFO', async () => {
  const { html } = await page([F_MED, ST_OS, ST_URG, ST_CRIT]);
  const para = coverStatementsPara(html);
  assert.ok(para.includes('in Top Risks. 1 of them is rated above INFO by its producer (highest: CRITICAL): read it under Scope '
    + 'statements before relying on the chart. 1 of them carries a severity this report does not rank: read it under Scope '
    + 'statements before relying on the chart. The report received 4 rows:'), para);
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['CRITICAL', 'URGENT', 'INFO']);
});

test('(r8-c) two URGENT beside INFO: no sentence one, sentence two names 2 ("carry … them"), both lead INFO', async () => {
  const { html } = await page([F_MED, ST_OS, ST_URG, ST_URG2]);
  const para = coverStatementsPara(html);
  assert.doesNotMatch(html, RATED_RE);
  assert.ok(para.includes('in Top Risks. 2 of them carry a severity this report does not rank: read them under Scope '
    + 'statements before relying on the chart. The report received 4 rows:'), para);
  assert.deepEqual(statementRows(html).map((c) => c[2]), ['URGENT', 'URGENT', 'INFO']);
});
