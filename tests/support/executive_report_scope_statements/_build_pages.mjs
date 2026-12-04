// tests/support/executive_report_scope_statements/_build_pages.mjs (a declared helper: the leading underscore)
// The pages G-73's byte-identity leg pins (A1 d of Enterprise Z/v455/architect-c2-q123-answers.txt 8f9aa463...748e): an
// executive report with no deferredScope row is byte-identical to the page Community 99b721a rendered. Each scenario is a
// run written to disk and loaded by the loader of the tree under `root`, then rendered by that tree's renderer, so the same
// function captured the gold from a `git archive 99b721a` copy and builds the page the leg compares against it.
// Every input is fixed (run ids, times, the rendered-at instant), and no scenario carries a deferredScope row.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const HOST = '10.0.0.7';
const AGENT = 'agent_x';
const queueRow = (title, severity, raw = {}, port = 22) => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity, cvss: null, title,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc', program: AGENT, version: 'unknown' },
  evidence: { source: AGENT, cve: [], mitre: [], raw },
});
const GAP_DECLARED = { title: 'Could not read surface Y', severity: 'INFO', details: { evidenceGap: true, gapOnly: true } };

/** name → { queue, envelope, pluginStatus }. Chosen to reach every sentence G-73 edits on its no-statement path: the
 *  counted page, the zero page, the zero page with ONE not-clean clause (a gap) and with TWO (a gap and an audit). */
export const SCENARIOS = Object.freeze({
  'findings-and-gaps': { queue: [queueRow('A medium finding', 'MEDIUM'), queueRow('An info finding', 'INFO', {}, 23),
    queueRow('An undeclared gap', 'MEDIUM', { evidenceGap: true }, 26)], envelope: [GAP_DECLARED], status: 'ran' },
  'zero': { queue: [], envelope: [], status: 'ran' },
  'zero-one-clause': { queue: [], envelope: [GAP_DECLARED], status: 'ran' },
  // 040 is a host-level audit (service_flags.mjs HOST_AUDITS): its `error` status adds the did-not-complete clause.
  'zero-two-clauses': { queue: [], envelope: [GAP_DECLARED], status: 'error', audit: '040' },
});

/** Render every scenario with the tree at `root`; → { name: html }. */
export async function buildPages(root) {
  const imp = (rel) => import(pathToFileURL(path.join(root, rel)).href);
  const { writeRunStart, appendHostWritten, finalizeRunRecord } = await imp('utils/run_record.mjs');
  const { sealRunRecord } = await imp('utils/run_chain.mjs');
  const { loadRun } = await imp('utils/report_inputs.mjs');
  const { renderExecutiveReport } = await imp('utils/executive_report.mjs');
  const out = {};
  let n = 0;
  for (const [name, sc] of Object.entries(SCENARIOS)) {
    n += 1;
    const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-g73-'));
    const runId = `20261204T1200${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
    const startedAt = '2026-12-04T12:00:00.000Z';
    await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: ['010'], portsRequested: null,
      tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0' });
    const dir = `d-${runId}`;
    fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
    fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({
      runId, pluginStatus: [{ id: '010', name: 'p010', status: 'ran', reason: null },
        ...(sc.audit ? [{ id: sc.audit, name: `p${sc.audit}`, status: sc.status, reason: 'boom' }] : [])],
      results: [{ id: '010', name: 'p010', result: { up: true, findings: sc.envelope } }],
    }), 'utf8');
    fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(sc.queue), 'utf8');
    await appendHostWritten(outRoot, runId, { host: HOST, dir });
    await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
    await sealRunRecord(outRoot, runId);
    const { model } = await loadRun(outRoot, runId);
    out[name] = renderExecutiveReport(model, { title: 'G-73 identity' }, { renderedAt: new Date('2026-12-04T12:30:00.000Z') });
    fs.rmSync(outRoot, { recursive: true, force: true });
  }
  return out;
}

// D7a (review item 6): `report --since` with no os-family-read row — its stdout lines and the page it writes — pinned the
// same way. 'no-deferredScope' pins the whole page; 'static-marker' pins stdout and the delta section only, because a static
// marker leaves the severity bars by design (G-73), so the rest of that page moves.
const STATIC = { title: 'Plugin scope: this plugin does not examine X', severity: 'INFO', details: { deferredScope: true } };
export const SINCE_SCENARIOS = Object.freeze({
  'no-deferredScope': { base: [queueRow('Fixed one', 'HIGH'), queueRow('Kept one', 'MEDIUM', {}, 23)],
    cur: [queueRow('Kept one', 'MEDIUM', {}, 23), queueRow('New one', 'LOW', {}, 24), queueRow('A gap', 'INFO', { evidenceGap: true }, 25)], env: [] },
  'static-marker': { base: [queueRow('Kept one', 'MEDIUM', {}, 23)], cur: [queueRow('Kept one', 'MEDIUM', {}, 23)], env: [STATIC] },
});

/** Render every --since scenario with the tree at `root`; → { name: { stdout, deltaSection, html } }. */
export async function buildSincePages(root) {
  const imp = (rel) => import(pathToFileURL(path.join(root, rel)).href);
  const { writeRunStart, appendHostWritten, finalizeRunRecord } = await imp('utils/run_record.mjs');
  const { sealRunRecord } = await imp('utils/run_chain.mjs');
  const { loadRun } = await imp('utils/report_inputs.mjs');
  const { buildSinceView } = await imp('utils/scan_delta_view.mjs');
  const { renderExecutiveReport } = await imp('utils/executive_report.mjs');
  const out = {};
  let n = 0;
  for (const [name, sc] of Object.entries(SINCE_SCENARIOS)) {
    const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-g73s-'));
    const ids = [];
    for (const queue of [sc.base, sc.cur]) {
      n += 1;
      const runId = `20261204T1300${String(n).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
      const startedAt = `2026-12-04T13:00:00.${String(n).padStart(3, '0')}Z`;
      await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [HOST], pluginsRequested: ['010'], portsRequested: null,
        tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0' });
      const dir = `d-${runId}`;
      fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
      fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({ runId,
        pluginStatus: [{ id: '010', name: 'p010', status: 'ran', reason: null }],
        results: [{ id: '010', name: 'p010', result: { up: true, findings: sc.env } }] }), 'utf8');
      fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
      await appendHostWritten(outRoot, runId, { host: HOST, dir });
      await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
      await sealRunRecord(outRoot, runId);
      ids.push(runId);
    }
    const loaded = await loadRun(outRoot, { runId: ids[1], allowPartial: false }, { tier: 'enterprise' });
    const view = await buildSinceView({ outRoot, model: loaded.model, since: ids[0], allowPartial: false, tier: 'enterprise' });
    const html = renderExecutiveReport(loaded.model, { title: 'G-73 identity' }, { renderedAt: new Date('2026-12-04T13:30:00.000Z'), delta: view.delta });
    const at = html.indexOf('<section id="delta">');
    out[name] = { code: view.code, stdout: view.out.join('\n'), deltaSection: html.slice(at, html.indexOf('</section>', at)), html };
    fs.rmSync(outRoot, { recursive: true, force: true });
  }
  return out;
}
