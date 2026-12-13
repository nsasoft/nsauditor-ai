// A FORWARD CLASSIFICATION: `banner_not_identified` is a lookup-failed class (board (ep), architect ruling v558).
//
// Enterprise's engine is to record `[COVERAGE GAP] banner_not_identified — <proto>/<service>` when a service SENT a
// banner and no product was identified in it, so no CVE lookup ran for that port. Nothing in this Community release,
// and no released Enterprise, writes it; the table classifies it now so that a Community 1.7.0 delta reads the record
// correctly when an Enterprise that writes it ships. Enterprise's test holds this table in two-way equality with its
// engine's GAP_CLASSES.
//
// The false clean it closes, driven: the baseline identified the FTP daemon and carried CVE rows on 21/tcp; a later
// run's banner no longer parses (program Unknown). With no record on 21 the delta read those rows RESOLVED. With the gap
// row on 21 they are set aside as evidence-gap. A row on ANOTHER port keeps today's verdict.
//
// DECLARED LIMIT (not built here, boarded): when the later run collects NO banner on that open port, nothing is
// recorded and the baseline's rows still read RESOLVED.
//
// FOURTH QUADRANT FIRST.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as SD from '../utils/scan_delta.mjs';
const { buildScanDelta } = SD;

const HOST = '192.0.2.21';
const CLASS = 'banner_not_identified';
const run = (id) => ({
  schema: 1, runId: id, startedAt: '2026-12-13T00:00:00Z', finishedAt: '2026-12-13T01:00:00Z',
  hostsRequested: [HOST], hostsWritten: [{ host: HOST, dir: 'd' }], pluginsRequested: ['003'], portsRequested: null,
  tier: 'enterprise', ceVersion: '1.7.0', eeVersion: '2.6.0',
  kevLoaded: false, kevSnapshot: null, epssLoaded: false, epssSnapshot: null,
});
const ENG = { plugin: 'intelligence_engine', pluginName: 'intelligence_engine', producerKind: 'agent' };
const cve = (port, id) => ({ host: HOST, port, protocol: 'tcp', severity: 'HIGH', title: `${id} — tcp/svc${port}`,
  evidenceGap: false, gapClass: null, ...ENG });
const gap = (port) => ({ host: HOST, port, protocol: 'tcp', severity: 'INFO', title: `[COVERAGE GAP] ${CLASS} — tcp/ftp`,
  evidenceGap: false, gapClass: CLASS, ...ENG });
// Both ports measured open in both runs, so only the lookup-gap rule can decide.
const status = () => [{ host: HOST, dir: 'd', pluginStatusRecorded: true, status: [{ id: '003', status: 'ran' }],
  portScan: { tcpOpen: [21, 22], tcpClosed: [] } }];
const delta = (base, cur) => buildScanDelta({
  baseline: { record: run('A'), findings: base, pluginStatus: status() },
  current: { record: run('B'), findings: cur, pluginStatus: status() },
});
const BASE = [cve(21, 'CVE-2015-3306'), cve(21, 'CVE-2019-12815'), cve(22, 'CVE-2023-38408')];

test('(fourth quadrant, first) with NO gap row on 21, today\'s verdict: every baseline row that vanished reads RESOLVED', () => {
  const d = delta(BASE, []);
  assert.deepEqual(d.resolved.map((r) => r.title).sort(), BASE.map((r) => r.title).sort());
});

test('the table classifies the class `lookup-failed`, as no_version_detected', () => {
  assert.equal(SD.ENGINE_GAP_CLASS_KIND[CLASS], 'lookup-failed');
  assert.equal(SD.isEngineLookupGap(gap(21)), true);
});

test('THE DRIVE: the gap on 21 sets 21\'s CVE rows aside (evidence-gap); 22\'s row still reads RESOLVED; the gap row is neither NEW nor RESOLVED', () => {
  const d = delta(BASE, [gap(21)]);
  assert.deepEqual(d.resolved.map((r) => r.title), [cve(22, 'CVE-2023-38408').title], 'only the other port resolves');
  assert.deepEqual(d.newFindings, [], 'the gap row that appeared is scope, not a new finding');
  const on21 = d.notComparable.filter((n) => /^CVE-/.test(n.title)).map((n) => [n.title, n.reason, n.direction]).sort();
  assert.deepEqual(on21, [[cve(21, 'CVE-2015-3306').title, 'evidence-gap', 'disappeared'],
    [cve(21, 'CVE-2019-12815').title, 'evidence-gap', 'disappeared']]);
  const gapNc = d.notComparable.filter((n) => n.title === gap(21).title);
  assert.deepEqual(gapNc.map((n) => [n.reason, n.direction]), [['evidence-gap', 'appeared']]);
  const detail = d.notComparable.find((n) => n.title === cve(21, 'CVE-2015-3306').title)?.detail ?? '';
  assert.match(detail, new RegExp(CLASS), 'the reason names the class');
});

test('the APPEARED direction: the baseline\'s banner was not identified, CVE rows appear on 21 now → not NEW', () => {
  const d = delta([gap(21)], [cve(21, 'CVE-2015-3306')]);
  assert.deepEqual(d.newFindings, []);
  assert.deepEqual(d.resolved, [], 'the gap row that vanished is not a fix');
  const row = d.notComparable.find((n) => n.title === cve(21, 'CVE-2015-3306').title);
  assert.deepEqual([row?.reason, row?.direction], ['evidence-gap', 'appeared']);
});
