// tests/helpers/since_drive.mjs
// `report --since` between two concluded scans, as the CLI reads them: each pair (services, results) is written by the
// REAL run writers (start, host written, finalize, seal), loaded by the REAL loader, and compared by buildScanDelta. The
// history line is built the way the CLI builds it. Used by the (ep) producer drives (C2, architect ruling v558): a 1.6.0-
// shaped run against a 1.7.0 run must read exactly what the 1.7.0 run reads against itself.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { writeRunStart, appendHostWritten, finalizeRunRecord } from '../../utils/run_record.mjs';
import { sealRunRecord } from '../../utils/run_chain.mjs';
import { loadRun, FINDINGS_COUNT_BASIS } from '../../utils/report_inputs.mjs';
import { buildScanDelta } from '../../utils/scan_delta.mjs';
import { computeDiff, historyServiceEntries, historyHostEntry } from '../../utils/scan_history.mjs';

let n = 0;
export async function writeRun(host, services, results) {
  n += 1;
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-since-drive-'));
  const startedAt = '2026-12-13T11:00:00.000Z';
  const runId = `20261213T1100${String(n % 100).padStart(2, '0')}Z-${String(n).padStart(6, '0')}`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [host], pluginsRequested: results.map((r) => r.id), portsRequested: null,
    tier: 'community', ceVersion: '1.7.0', eeVersion: null });
  const d = `d-${runId}`;
  fs.mkdirSync(path.join(outRoot, d), { recursive: true });
  const raw = { runId, pluginStatus: results.map((r) => ({ id: r.id, name: r.name, status: 'ran', reason: null })),
    results, conclusion: { result: { host, services, evidence: [] } } };
  fs.writeFileSync(path.join(outRoot, d, 'scan_conclusion_raw.json'), JSON.stringify(raw), 'utf8');
  await appendHostWritten(outRoot, runId, { host, dir: d });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  await sealRunRecord(outRoot, runId);
  const run = await loadRun(outRoot, runId);
  assert.equal(run.ok, true, `positive control: the run loads (${run.message ?? ''})`);
  const record = JSON.parse(fs.readFileSync(path.join(outRoot, fs.readdirSync(outRoot).find((f) => f.startsWith('scan_run_') && f.endsWith('.json'))), 'utf8'));
  fs.rmSync(outRoot, { recursive: true, force: true });
  return { record, findings: run.model.findings, pluginStatus: run.model.plugins.byHost };
}

const line = (services, results) => ({ findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'community',
  services: historyServiceEntries(services, results), ...historyHostEntry({ result: { services, evidence: [] } }) });
const buckets = (d) => ({ resolved: d.resolved.map((f) => f.title).sort(), newFindings: d.newFindings.map((f) => f.title).sort(),
  notComparable: d.notComparable.map((f) => `${f.title}|${f.reason}`).sort() });

/**
 * Assert that `report --since` from the OLD pair to the NEW pair reads exactly what the NEW pair reads against itself:
 * nothing NEW, RESOLVED or set aside, and no history-line change, comes from what differs between them.
 */
export async function assertSinceReadsNoChange(host, oldPair, newPair) {
  const control = buildScanDelta({ baseline: await writeRun(host, ...newPair), current: await writeRun(host, ...newPair) });
  const d = buildScanDelta({ baseline: await writeRun(host, ...oldPair), current: await writeRun(host, ...newPair) });
  assert.equal(d.comparable, true, 'positive control: the two runs compare');
  assert.deepEqual(buckets(d), buckets(control), 'nothing NEW, RESOLVED or set aside comes from the difference');
  assert.deepEqual(d.resolved, []);
  assert.deepEqual(d.newFindings, []);
  assert.deepEqual(computeDiff(line(...newPair), line(...oldPair)), computeDiff(line(...newPair), line(...newPair)),
    'the history line reads no change either');
  return d;
}
