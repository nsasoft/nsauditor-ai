// tests/os_family_scope_statement_page.test.mjs
// C2 of the N247 fix series, D7a + A2 (a) (Enterprise Z/v455/architect-c2-p3a-directions.txt e5f68141...73f3,
// Z/v455/architect-c2-q123-answers.txt 8f9aa463...748e, Z/v455/architect-c2-a1b-a2a-answers.txt ff594e1e...1252):
// what `report --since` WRITES about an os-family-read statement. Two real runs are written to disk, sealed by the real
// chain, loaded by the real loader and compared by the real view; the page is the real executive renderer's output.
//   D7a: the delta page carries a section, present only when there is such a statement, listing the baseline's and
//        this run's statements as two labelled lists, each line the row's own title and description; stdout carries
//        ONE count line and no rows. A static marker (deferredScope with no scopeBasis) is not printed by it.
//   A2 (a): a finding that appears over the baseline's statement is on the page as not comparable with its title and
//        severity, on stdout as today (direction, title, reason, detail), and is counted in this run's open totals.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { loadRun } from '../utils/report_inputs.mjs';
import { buildSinceView } from '../utils/scan_delta_view.mjs';
import { renderExecutiveReport } from '../utils/executive_report.mjs';

const HOST = '10.0.0.7';
const AGENT = 'agent_x';
const T_A = 'Check A finding on this host';
const HEADING = 'Checks not run on an operating-system reading (unverified)';
const statement = (port, desc = 'The family read is X. If this host runs the family the check is written for, check A did not run for this service.') => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity: 'INFO', cvss: null,
  title: `STATEMENT HEAD — check A not run on tcp/${port}`, description: desc,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc', program: AGENT, version: 'unknown' },
  evidence: { source: AGENT, cve: [], mitre: [],
    raw: { deferredScope: true, scopeBasis: 'os-family-read', gapClass: 'x_class', check: 'a', port, protocol: 'tcp', scopeTitles: [T_A] } },
});
const finding = (port, title = T_A, severity = 'MEDIUM') => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity, cvss: 5.3, title,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc' }, evidence: { source: AGENT, cve: [], mitre: [], raw: {} },
});
const staticMarker = { title: 'Plugin scope: this plugin does not examine X', severity: 'INFO', details: { deferredScope: true } };

let n = 0;
async function mkRun(outRoot, queue, envelopeFindings = []) {
  n += 1;
  const runId = `20261204T1000${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  const startedAt = `2026-12-04T10:00:00.${String(n).padStart(3, '0')}Z`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: ['010'], portsRequested: null,
    tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0' });
  const dir = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
  fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({
    runId, pluginStatus: [{ id: '010', name: 'p010', status: 'ran', reason: null }],
    results: [{ id: '010', name: 'p010', result: { up: true, findings: envelopeFindings } }],
  }), 'utf8');
  fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
  await appendHostWritten(outRoot, runId, { host: HOST, dir });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  return runId;
}
/** Two runs → { out: stdout lines, html: the written executive page, view }. */
async function since(baseQueue, curQueue, { baseEnv = [], curEnv = [] } = {}) {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-osf-'));
  const base = await mkRun(outRoot, baseQueue, baseEnv);
  const cur = await mkRun(outRoot, curQueue, curEnv);
  const loaded = await loadRun(outRoot, { runId: cur, allowPartial: false }, { tier: 'enterprise' });
  assert.equal(loaded.ok, true, loaded.message);
  const view = await buildSinceView({ outRoot, model: loaded.model, since: base, allowPartial: false, tier: 'enterprise' });
  assert.equal(view.code, 0, JSON.stringify(view.err ?? view.out));
  const html = renderExecutiveReport(loaded.model, {}, { renderedAt: new Date('2026-12-04T12:00:00Z'), delta: view.delta });
  return { out: view.out, html, view };
}
const count = (s, sub) => s.split(sub).length - 1;
const deltaSection = (html) => html.slice(html.indexOf('<section id="delta">'), html.indexOf('</section>', html.indexOf('<section id="delta">')));

// ── FOURTH QUADRANTS FIRST: no os-family-read statement → no section, no count line ───────────────────────────────
test('D7a: a delta with no statement, or with only a static marker, prints no section and no count line', async () => {
  for (const [label, run] of [
    ['no statement', () => since([finding(111)], [])],
    ['only a static marker', () => since([], [], { baseEnv: [staticMarker], curEnv: [staticMarker] })],
  ]) {
    const { out, html } = await run();
    assert.equal(count(html, HEADING), 0, `${label}: the page carries no section`);
    assert.equal(out.filter((l) => l.includes('CHECKS NOT RUN')).length, 0, `${label}: stdout carries no count line`);
  }
});

test('D7a: the page lists the baseline\'s and this run\'s statements as two labelled lists, each line the row\'s own title and description', async () => {
  const { html, out } = await since([statement(111), finding(139)], [statement(139, 'Second description.'), statement(111)]);
  const sec = deltaSection(html);
  assert.equal(count(sec, HEADING), 1);
  const iBase = sec.indexOf('In the baseline run (1)');
  const iCur = sec.indexOf('In this run (2)');
  assert.ok(iBase > 0 && iCur > iBase, 'two labelled lists, baseline first, each with its count');
  assert.ok(sec.indexOf('STATEMENT HEAD — check A not run on tcp/111') > iBase);
  assert.ok(sec.lastIndexOf('STATEMENT HEAD — check A not run on tcp/139') > iCur);
  assert.ok(sec.includes('Second description.'));
  const lines = out.filter((l) => l.includes('CHECKS NOT RUN'));
  assert.deepEqual(lines, ['[report]   CHECKS NOT RUN on an operating-system reading (unverified): 1 in the baseline run · 2 in this run']);
  assert.equal(out.filter((l) => l.includes('STATEMENT HEAD')).length, 0, 'stdout lists no statement row');
});

test('D7a: the row\'s own text is escaped on the page', async () => {
  const { html } = await since([], [statement(111, 'Desc with <script>alert(1)</script> & more')]);
  const sec = deltaSection(html);
  assert.ok(!sec.includes('<script>alert(1)</script>'));
  assert.ok(sec.includes('&lt;script&gt;alert(1)&lt;/script&gt; &amp; more'));
});

test('D7a: a statement title carrying markup prints inert in the page\'s list (review item 4: the title, not only the description)', async () => {
  const st = { ...statement(111), title: '<img src=x onerror=alert(1)> STATEMENT' };
  const { html } = await since([], [st]);
  const sec = deltaSection(html);
  assert.ok(!sec.includes('<img src=x'), 'no live markup from the title');
  assert.ok(sec.includes('&lt;img src=x onerror=alert(1)&gt; STATEMENT'), 'the title is in the list, escaped');
});

test('correction 3 on the WRITTEN surfaces (review item 7): a producer value carrying markup and line breaks prints inert on the page and on ONE stdout line', async () => {
  const evil = 'agent<b>x</b>\nINJECTED\u2028LINE';
  const withSource = (r) => ({ ...r, target: { ...r.target, program: evil }, evidence: { ...r.evidence, source: evil } });
  const { html, out } = await since([withSource(finding(111))], [withSource(statement(111))]);
  const sec = deltaSection(html);
  assert.ok(!sec.includes('<b>x</b>'), 'no live markup in the page');
  assert.ok(sec.includes('agent&lt;b&gt;x&lt;/b&gt; INJECTED LINE recorded in this run'), 'the producer is in the Basis cell, escaped, on one line');
  const nc = out.filter((l) => l.includes('NOT COMPARABLE'));
  assert.equal(nc.length, 1);
  assert.ok(nc[0].includes('agent<b>x</b> INJECTED LINE recorded in this run'), 'stdout carries the sentence on the same line as its producer');
  assert.equal(out.filter((l) => l.startsWith('INJECTED') || l.startsWith('LINE')).length, 0, 'no stdout line starts inside the producer value');
});

test('A2 (a): the finding that appears over the baseline\'s statement is on the page as not comparable with title and severity, on stdout as today, and counted in this run\'s totals', async () => {
  const { html, out, view } = await since([statement(111)], [finding(111, T_A, 'HIGH')]);
  assert.equal(view.delta.newFindings.length, 0);
  const sec = deltaSection(html);
  const row = sec.slice(sec.indexOf(T_A) - 400, sec.indexOf(T_A) + 600);
  assert.match(row, /HIGH/, 'the page row carries the severity');
  assert.match(row, /scope-not-scanned/);
  const nc = out.filter((l) => l.includes('NOT COMPARABLE'));
  assert.equal(nc.length, 1);
  assert.ok(nc[0].startsWith(`[report]   NOT COMPARABLE (appeared)  ${T_A} — scope-not-scanned: producer agent_x recorded in the baseline run`));
  // Counted in this run's open totals: the chart's HIGH bar counts it.
  assert.match(html, /data-severity="HIGH" data-count="1"/);
});

// ── R-2 (verdict 74895521…9824, G-2, Q1): each D7a line names its host and port ──────────────────────────────────────
// renderOsFamilyStatements printed title + description only, so on a multi-host --since two hosts' statements were the same
// line: a "check not run" record nobody can attribute to a system. Each line now opens `<host> · port <N>` or
// `<host> · no port recorded` (the port through scan_delta's port token, never null, undefined or unknown), then
// " — <title> — <description>". stdout keeps its one count line.
const HOST_2 = '10.0.0.8';
const onHost = (host, row) => ({ ...row, target: { ...row.target, host } });
async function mkRunHosts(outRoot, perHost) {
  n += 1;
  const runId = `20261204T1000${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  const startedAt = `2026-12-04T10:00:00.${String(n).padStart(3, '0')}Z`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: perHost.map((p) => p.host), pluginsRequested: ['010'],
    portsRequested: null, tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0' });
  for (const [i, { host, queue }] of perHost.entries()) {
    const dir = `d${i}-${runId}`;
    fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
    fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({
      runId, pluginStatus: [{ id: '010', name: 'p010', status: 'ran', reason: null }],
      results: [{ id: '010', name: 'p010', result: { up: true, findings: [] } }],
    }), 'utf8');
    fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
    await appendHostWritten(outRoot, runId, { host, dir });
  }
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  return runId;
}
async function sinceHosts(basePerHost, curPerHost) {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-osf2-'));
  const base = await mkRunHosts(outRoot, basePerHost);
  const cur = await mkRunHosts(outRoot, curPerHost);
  const loaded = await loadRun(outRoot, { runId: cur, allowPartial: false }, { tier: 'enterprise' });
  assert.equal(loaded.ok, true, loaded.message);
  const view = await buildSinceView({ outRoot, model: loaded.model, since: base, allowPartial: false, tier: 'enterprise' });
  assert.equal(view.code, 0, JSON.stringify(view.err ?? view.out));
  const render = (delta) => renderExecutiveReport(loaded.model, {}, { renderedAt: new Date('2026-12-04T12:00:00Z'), delta });
  return { out: view.out, html: render(view.delta), view, render };
}
const listItems = (sec) => [...sec.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => m[1]);
const DESC = 'The family read is X. If this host runs the family the check is written for, check A did not run for this service.';

test('R-2: two hosts with the same statement title print two different lines, each opening with its host and port', async () => {
  const { html, out } = await sinceHosts(
    [{ host: HOST, queue: [] }, { host: HOST_2, queue: [] }],
    [{ host: HOST, queue: [statement(111)] }, { host: HOST_2, queue: [onHost(HOST_2, statement(111))] }]);
  const items = listItems(deltaSection(html));
  assert.equal(items.length, 2, 'one line per statement');
  assert.notEqual(items[0], items[1], 'the two hosts\' statements are not the same line');
  assert.deepEqual(items.slice().sort(), [
    `${HOST} · port 111 — STATEMENT HEAD — check A not run on tcp/111 — ${DESC}`,
    `${HOST_2} · port 111 — STATEMENT HEAD — check A not run on tcp/111 — ${DESC}`,
  ]);
  assert.deepEqual(out.filter((l) => l.includes('CHECKS NOT RUN')),
    ['[report]   CHECKS NOT RUN on an operating-system reading (unverified): 0 in the baseline run · 2 in this run'],
    'stdout keeps its one count line');
  assert.equal(out.filter((l) => l.includes(HOST_2)).length, 0, 'stdout lists no statement row');
});

test('R-2: a statement with no port reads "no port recorded" — never null, undefined or unknown', async () => {
  const st = { ...statement(null), title: 'STATEMENT HEAD — check A not run (no port)' };
  const { html } = await since([], [st]);
  const items = listItems(deltaSection(html));
  assert.deepEqual(items, [`${HOST} · no port recorded — STATEMENT HEAD — check A not run (no port) — ${DESC}`]);
  assert.ok(!/null|undefined|unknown/.test(items[0]));
});

test('R-2: markup in the host prints inert, and a row with no host prints "host not recorded" (the renderer, over the delta it is given)', async () => {
  const { view, render } = await sinceHosts([{ host: HOST, queue: [] }], [{ host: HOST, queue: [statement(111)] }]);
  const withHost = (host) => {
    const d = structuredClone(view.delta);
    d.coverage.osFamilyStatementsInCurrent = d.coverage.osFamilyStatementsInCurrent.map((r) => ({ ...r, host }));
    return listItems(deltaSection(render(d)));
  };
  const evil = withHost('<img src=x onerror=alert(1)>');
  assert.equal(evil.length, 1);
  assert.ok(!evil[0].includes('<img src=x'), 'no live markup from the host');
  assert.ok(evil[0].startsWith('&lt;img src=x onerror=alert(1)&gt; · port 111 — '), evil[0]);
  for (const missing of [null, undefined, '', '   ']) {
    assert.ok(withHost(missing)[0].startsWith('host not recorded · port 111 — '), `host ${JSON.stringify(missing)}`);
  }
});

test('R-2 (review fold): the line\'s port is the decision\'s token — "0x16", "<b>22</b>" and 70000 print "no port recorded", never the raw value', async () => {
  const at = (port, i) => ({ ...statement(port), title: `STATEMENT HEAD ${i} — check A not run` });
  const { html } = await since([], [at('0x16', 1), at('<b>22</b>', 2), at(70000, 3)]);
  const sec = deltaSection(html);
  assert.deepEqual(listItems(sec), [1, 2, 3].map((i) => `${HOST} · no port recorded — STATEMENT HEAD ${i} — check A not run — ${DESC}`));
  assert.ok(!sec.includes('<b>22</b>'), 'no producer-written port reaches the page');
});
