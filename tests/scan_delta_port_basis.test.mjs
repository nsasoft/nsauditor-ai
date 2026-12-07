// A ROW DERIVED FROM THE OPEN-PORT LIST IS NOT COMPARABLE WHEN A PORT THAT DECIDES IT WAS NOT MEASURED (N342).
//
// Measured on a real pair (scan 2 → scan 4 of one Linux host, sshd up, tcp/22 filtered in scan 4): every tcp/22 CVE
// row read NOT COMPARABLE, yet the same page read RESOLVED "Management ports open (22) — restrict to management VLAN"
// and "Management ports (22) require strong authentication…", and NEW "Good segmentation — minimal port exposure" and
// "No default credential or anonymous access indicators detected". Those rows are host-wide: they carry no `port`, so the
// port leg could not see them. The Zero Trust producer judges ONE run's port list, so only the delta can see a port
// that was open in one run and not measured in the other; the producer publishes what it judged (`portBasis`):
//   judged          the ports it judged open, by transport
//   dependsOn       the port numbers whose presence or absence decides this row
//   countThreshold  where the number of judged ports decides the row: present above it (or at/under it)
// "Not measured" in a run: tcp — neither judged open nor recorded closed by that run's port scanner; udp — not judged
// open (UDP silence is never a measurement; a port known only from a service listing that did not answer is silence).
//
// FOURTH QUADRANT FIRST: every leg that must not move is written beside the defect legs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildScanDelta, PORT_NOT_MEASURED_REASON, RUN_NAMES } from '../utils/scan_delta.mjs';

const HOST = '192.0.2.49';
const run = (id, eeVersion) => ({
  schema: 1, runId: id, startedAt: '2026-12-06T00:00:00Z', finishedAt: '2026-12-06T01:00:00Z',
  hostsRequested: [HOST], hostsWritten: [{ host: HOST, dir: 'd' }], pluginsRequested: ['003', '1023'], portsRequested: null,
  tier: 'enterprise', ceVersion: '1.4.0', eeVersion, kevLoaded: false, kevSnapshot: null, epssLoaded: false, epssSnapshot: null,
});
const scanned = (portScan) => [{ host: HOST, dir: 'd', pluginStatusRecorded: true,
  status: [{ id: '003', status: 'ran' }, { id: '1023', status: 'ran' }], portScan }];
const delta = (base, baseScan, cur, curScan, versions = ['2.4.0', '2.4.0']) => buildScanDelta({
  baseline: { record: run('A', versions[0]), findings: base, pluginStatus: scanned(baseScan) },
  current: { record: run('B', versions[1]), findings: cur, pluginStatus: scanned(curScan) },
});
const zt = (title, basis, over = {}) => ({ host: HOST, port: null, plugin: '1023', pluginName: 'Zero Trust Assessment',
  producerKind: 'plugin', severity: 'MEDIUM', title, evidenceGap: false, gapClass: null, portBasis: basis, ...over });

// The producer's category sets, as plugin 1023 declares them.
const MGMT = [22, 23, 3389, 5900, 5985, 5986];
const DB = [3306, 5432, 1433, 27017, 6379, 9200, 9300];
const APP = [80, 443, 8080, 8443, 8000, 8888];
const ENC_UNENC = [443, 8443, 80, 8080];
const SMB_RDP = [135, 139, 445, 3389];
const basis = (judged, dependsOn, countThreshold) => ({ judged, dependsOn,
  ...(countThreshold != null ? { countThreshold } : {}) });

const EXPOSURE = 'Open-port exposure — a high number of open ports weakens micro-segmentation';
const MGMT_OPEN = 'Management ports open (22) — restrict to management VLAN';
const MGMT_AUTH = 'Management ports (22) require strong authentication — verify MFA/certificate-based auth';
const NO_APP = 'No application ports detected to assess encryption';
const SMB = 'SMB/RPC ports exposed — potential lateral movement vector';
const GOOD_SEG = 'Good segmentation — minimal port exposure';
const NO_CRED = 'No default credential or anonymous access indicators detected';

// The measured pair. Scan 2 judged tcp 22/111/139/445 and udp 111/47348 (count 6; udp 47348 is known only from the
// portmapper's own listing). Scan 4 ran with rpcbind stopped: tcp 111 recorded CLOSED, tcp 22 in neither list.
const J2 = { tcp: [22, 111, 139, 445], udp: [111, 47348] };
const J4 = { tcp: [139, 445], udp: [] };
const SCAN2 = { tcpOpen: [22, 111, 139, 445], tcpClosed: [443, 3306, 3389, 80], tcpFiltered: [53] };
const SCAN4 = { tcpOpen: [139, 445], tcpClosed: [443, 111, 3306, 3389, 80], tcpFiltered: [22, 53] };
const scan2Rows = (j = J2) => [
  zt(EXPOSURE, basis(j, [], 5)),
  zt(MGMT_OPEN, basis(j, [...MGMT, ...APP])),
  zt(NO_APP, basis(j, [...ENC_UNENC, 23, ...DB]), { severity: 'LOW' }),
  zt(MGMT_AUTH, basis(j, MGMT)),
  zt(SMB, basis(j, SMB_RDP)),
];
const scan4Rows = (j = J4) => [
  zt(GOOD_SEG, basis(j, [...MGMT, ...DB], 5), { severity: 'LOW' }),
  zt(NO_APP, basis(j, [...ENC_UNENC, 23, ...DB]), { severity: 'LOW' }),
  zt(NO_CRED, basis(j, [21, ...MGMT]), { severity: 'LOW' }),
  zt(SMB, basis(j, SMB_RDP)),
];
const titles = (rows) => rows.map((r) => r.title).sort();

test('the measured pair: the rows that 22 decides are NOT COMPARABLE, the exposure row stays RESOLVED (ceiling 5, rule > 5)', () => {
  const d = delta(scan2Rows(), SCAN2, scan4Rows(), SCAN4);
  assert.deepEqual(titles(d.resolved), [EXPOSURE]);
  assert.deepEqual(d.newFindings, []);
  assert.deepEqual(titles(d.notComparable), [GOOD_SEG, MGMT_AUTH, MGMT_OPEN, NO_CRED].sort());
  for (const r of d.notComparable) assert.equal(r.reason, PORT_NOT_MEASURED_REASON, r.title);
  const open = d.notComparable.find((r) => r.title === MGMT_OPEN);
  assert.match(open.detail, /22\/tcp \(open in the baseline run, not measured in this run\)/);
  const seg = d.notComparable.find((r) => r.title === GOOD_SEG);
  assert.equal(seg.direction, 'appeared');
  assert.match(seg.detail, /22\/tcp \(open in the baseline run, not measured in this run\)/);
  assert.doesNotMatch(open.detail, /comparable/);
});

test('count leg, DISAPPEARED frame: one more baseline port unmeasured now lifts the ceiling to 6 → NOT COMPARABLE', () => {
  const j2 = { tcp: [...J2.tcp, 2049], udp: J2.udp };
  const d = delta(scan2Rows(j2), { ...SCAN2, tcpOpen: [...SCAN2.tcpOpen, 2049] }, scan4Rows(), SCAN4);
  const ex = d.notComparable.find((r) => r.title === EXPOSURE);
  assert.ok(ex, 'the exposure row must be held');
  assert.equal(ex.reason, PORT_NOT_MEASURED_REASON);
  assert.match(ex.detail, /judged 2 open/);
  assert.match(ex.detail, /as high as 6/);
  assert.deepEqual(d.resolved, []);
});

test('count leg, DISAPPEARED frame, control: the same port measured CLOSED now keeps the ceiling at 5 → RESOLVED', () => {
  const j2 = { tcp: [...J2.tcp, 2049], udp: J2.udp };
  const d = delta(scan2Rows(j2), { ...SCAN2, tcpOpen: [...SCAN2.tcpOpen, 2049] },
    scan4Rows(), { ...SCAN4, tcpClosed: [...SCAN4.tcpClosed, 2049] });
  assert.deepEqual(titles(d.resolved), [EXPOSURE]);
});

test('count leg, APPEARED frame: baseline judged 4 with 2 of this run\'s ports unmeasured there → ceiling 6 → NOT NEW', () => {
  const jb = { tcp: [139, 445, 111], udp: [137] };
  const jc = { tcp: [139, 445, 111, 2049, 8081], udp: [137] };
  const base = [zt(SMB, basis(jb, SMB_RDP))];
  const cur = [zt(SMB, basis(jc, SMB_RDP)), zt(EXPOSURE, basis(jc, [], 5))];
  const d = delta(base, { tcpOpen: [139, 445, 111], tcpClosed: [22] }, cur, { tcpOpen: jc.tcp, tcpClosed: [22] });
  assert.deepEqual(d.newFindings, []);
  const ex = d.notComparable.find((r) => r.title === EXPOSURE);
  assert.equal(ex?.direction, 'appeared');
  assert.match(ex.detail, /the baseline run judged 4 open/);
});

test('count leg, APPEARED frame, control: one of those ports measured CLOSED in the baseline → ceiling 5 → NEW', () => {
  const jb = { tcp: [139, 445, 111], udp: [137] };
  const jc = { tcp: [139, 445, 111, 2049, 8081], udp: [137] };
  const d = delta([zt(SMB, basis(jb, SMB_RDP))], { tcpOpen: [139, 445, 111], tcpClosed: [22, 2049] },
    [zt(SMB, basis(jc, SMB_RDP)), zt(EXPOSURE, basis(jc, [], 5))], { tcpOpen: jc.tcp, tcpClosed: [22] });
  assert.deepEqual(titles(d.newFindings), [EXPOSURE]);
});

test('a row no port decides (empty dependsOn, no threshold) is untouched by an unmeasured port → RESOLVED', () => {
  const snmp = 'SNMP using default community string — equivalent to no authentication';
  const d = delta([...scan2Rows(), zt(snmp, basis(J2, []), { severity: 'HIGH' })], SCAN2, scan4Rows(), SCAN4);
  assert.ok(d.resolved.some((r) => r.title === snmp));
});

test('a closed decisive port was measured: 22 recorded CLOSED now → the management rows RESOLVE, the positives are NEW', () => {
  const d = delta(scan2Rows(), SCAN2, scan4Rows(), { ...SCAN4, tcpClosed: [...SCAN4.tcpClosed, 22], tcpFiltered: [53] });
  assert.deepEqual(titles(d.resolved), [EXPOSURE, MGMT_AUTH, MGMT_OPEN].sort());
  assert.deepEqual(titles(d.newFindings), [GOOD_SEG, NO_CRED].sort());
  assert.deepEqual(d.notComparable, []);
});

test('a run whose port scanner answered nothing: every tcp port it did not judge open is unmeasured → port-derived rows hold', () => {
  // What the producer writes over an empty judged list: a clean row in every dimension.
  const none = { tcp: [], udp: [] };
  const cur = [
    zt(GOOD_SEG, basis(none, [...MGMT, ...DB], 5), { severity: 'LOW' }),
    zt(NO_APP, basis(none, [...ENC_UNENC, 23, ...DB]), { severity: 'LOW' }),
    zt(NO_CRED, basis(none, [21, ...MGMT]), { severity: 'LOW' }),
    zt('Minimal lateral movement risk — no management or SMB/RPC ports exposed', basis(none, [...SMB_RDP, 22, 5900]), { severity: 'LOW' }),
  ];
  const d = delta(scan2Rows(), SCAN2, cur, { tcpOpen: [], tcpClosed: [] });
  assert.deepEqual(d.resolved, []);
  assert.deepEqual(d.newFindings, []);
  assert.ok(d.notComparable.some((r) => r.title === EXPOSURE), 'ceiling 0 + 6 > 5');
  assert.ok(d.notComparable.some((r) => r.title === SMB), '139/445 open in the baseline, not measured now');
});

test('MIXED PAIR: a baseline written before portBasis → its unmatched rows and this run\'s are NOT COMPARABLE, with that sentence', () => {
  const strip = (rows) => rows.map(({ portBasis, ...r }) => ({ ...r, portBasis: null }));
  const d = delta(strip(scan2Rows()), SCAN2, scan4Rows(), SCAN4, ['2.3.0', '2.4.0']);
  assert.deepEqual(d.resolved, []);
  assert.deepEqual(d.newFindings, []);
  assert.deepEqual(titles(d.notComparable), [EXPOSURE, GOOD_SEG, MGMT_AUTH, MGMT_OPEN, NO_CRED].sort());
  for (const r of d.notComparable) {
    assert.equal(r.reason, PORT_NOT_MEASURED_REASON);
    assert.match(r.detail, /the baseline run records no set of ports judged by plugin Zero Trust Assessment/);
    assert.doesNotMatch(r.detail, /present in both runs/);
  }
});

test('MIXED PAIR, the other way round: this run written before portBasis → held with the frame named', () => {
  const strip = (rows) => rows.map(({ portBasis, ...r }) => ({ ...r, portBasis: null }));
  const d = delta(scan2Rows(), SCAN2, strip(scan4Rows()), SCAN4, ['2.4.0', '2.3.0']);
  assert.deepEqual(d.resolved, []);
  assert.deepEqual(d.newFindings, []);
  for (const r of d.notComparable) assert.match(r.detail, /this run records no set of ports judged/);
});

test('STATED LIMIT: neither run records portBasis → the delta reads the rows as before (RESOLVED / NEW)', () => {
  const strip = (rows) => rows.map(({ portBasis, ...r }) => ({ ...r, portBasis: null }));
  const d = delta(strip(scan2Rows()), SCAN2, strip(scan4Rows()), SCAN4, ['2.3.0', '2.3.0']);
  assert.deepEqual(titles(d.resolved), [EXPOSURE, MGMT_AUTH, MGMT_OPEN].sort());
  assert.deepEqual(titles(d.newFindings), [GOOD_SEG, NO_CRED].sort());
});

test('an evidence-gap row of the producer is not port-derived: the gap legs keep it, this leg never reads it', () => {
  const gapRow = zt('[COVERAGE GAP] PORT SURFACE NOT MEASURED — 192.0.2.49', null, { severity: 'INFO', evidenceGap: true });
  const d = delta([gapRow], SCAN2, [], SCAN4);
  assert.ok(!d.notComparable.some((r) => /records no set of ports judged/.test(r.detail ?? '')));
});

test('the frame names are the delta\'s own run names', () => {
  assert.equal(RUN_NAMES.baseline, 'the baseline run');
  assert.equal(RUN_NAMES.current, 'this run');
});

// ── THE LOADER CARRIES IT, measured through the real `loadRun` over a Zero Trust envelope (never a hand-built model) ──
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadRun } from '../utils/report_inputs.mjs';
import { newRunId, writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';

test('the loader carries a valid portBasis from result.zeroTrust.<dim>.findings, nulls a malformed one, and keeps it out of identity', async () => {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-pb-'));
  const runId = newRunId();
  await writeRunStart(outRoot, { runId, startedAt: '2026-12-06T10:00:00.000Z', hostsRequested: [HOST],
    pluginsRequested: ['003', '1023'], tier: 'enterprise', ceVersion: '1.4.0', eeVersion: '2.4.0' });
  fs.mkdirSync(path.join(outRoot, 'd1'), { recursive: true });
  const good = basis(J4, [21, ...MGMT]);
  fs.writeFileSync(path.join(outRoot, 'd1', 'scan_conclusion_raw.json'), JSON.stringify({
    runId, pluginStatus: [{ id: '003', name: 'Port Scanner', status: 'ran' }, { id: '1023', name: 'Zero Trust Assessment', status: 'ran' }],
    results: [{ id: '1023', name: 'Zero Trust Assessment', result: { up: true, zeroTrust: {
      identity: { score: 100, findings: [{ severity: 'low', description: NO_CRED, details: {}, portBasis: good }] },
      segmentation: { score: 100, findings: [{ severity: 'low', description: GOOD_SEG, details: {},
        portBasis: { judged: { tcp: [139, 'x'], udp: [] }, dependsOn: [] } }] },
    } } }],
  }), 'utf8');
  await appendHostWritten(outRoot, runId, { host: HOST, dir: 'd1' });
  await finalizeRunRecord(outRoot, runId, { finishedAt: '2026-12-06T11:00:00.000Z' });
  const loaded = await loadRun(outRoot, { runId, allowPartial: false }, { tier: 'enterprise' });
  assert.equal(loaded.ok, true, loaded.message);
  const byTitle = Object.fromEntries(loaded.model.findings.map((f) => [f.title, f]));
  assert.deepEqual(byTitle[NO_CRED].portBasis, { judged: { tcp: [139, 445], udp: [] }, dependsOn: [21, ...MGMT].sort((a, b) => a - b) });
  assert.equal(byTitle[GOOD_SEG].portBasis, null, 'a malformed basis is no basis');
  assert.doesNotMatch(String(byTitle[NO_CRED].id), /139|445/);
});

// ── G1 (architect v493 on 823f5da): a run in which the producer ASSESSED NOTHING on the host (003 not requested, so 1023
// wrote no row at all) is not a run "written by a release before" the basis — same release, no surface read. The hold
// stays; the sentence says what is true. Both directions; the release clause must be absent.
test('G1: the other run holds NO assessed row of the producer (same release, surface not read) → held, and the sentence says so, not "a release before"', () => {
  const dOut = delta(scan2Rows(), SCAN2, [], SCAN4);
  assert.deepEqual(dOut.resolved, []);
  assert.equal(dOut.notComparable.length, scan2Rows().filter((r) => r.portBasis.dependsOn.length || r.portBasis.countThreshold != null).length);
  for (const r of dOut.notComparable) {
    assert.match(r.detail, /^this run holds no row assessed by plugin Zero Trust Assessment \(1023\) on 192\.0\.2\.49/);
    assert.doesNotMatch(r.detail, /release before/);
  }
  const dIn = delta([], SCAN2, scan4Rows(), SCAN4);
  assert.deepEqual(dIn.newFindings, []);
  for (const r of dIn.notComparable) {
    assert.match(r.detail, /^the baseline run holds no row assessed by plugin Zero Trust Assessment \(1023\)/);
    assert.doesNotMatch(r.detail, /release before/);
  }
});

// ── N346 WITHDRAWN (G1-b, architect verdict v494 option A): A UDP `closed` RECORD IS NOT A MEASUREMENT ──────────────────
// N346 counted a UDP port judged open in one run as MEASURED in the other when that run's UDP service record said
// `closed`, on the premise that the concluder wrote it only from ECONNREFUSED. The premise was false (G1): the writers
// matched text a scanned host can write, and a stored raw written before G1 can still carry one. So the leg reads a UDP
// port as measured in a run only when the producer judged it open there; a closed record, like silence, is not a
// measurement. N346's arms stand, inverted: each closed record that once measured the port now leaves the row held.
const scannedU = (portScan, udpServices) => [{ host: HOST, dir: 'd', pluginStatusRecorded: true,
  status: [{ id: '003', status: 'ran' }, { id: '1023', status: 'ran' }], portScan, ...(udpServices ? { udpServices } : {}) }];
const deltaU = (base, baseScan, baseUdp, cur, curScan, curUdp) => buildScanDelta({
  baseline: { record: run('A', '2.4.0'), findings: base, pluginStatus: scannedU(baseScan, baseUdp) },
  current: { record: run('B', '2.4.0'), findings: cur, pluginStatus: scannedU(curScan, curUdp) },
});
const udp = (port, status, service = 'rpcbind') => ({ port, protocol: 'udp', service, status, program: null, version: null });
const RPC_ROW = 'RPC row decided by port 111'; // a row whose dependsOn names 111 (tcp 111 is recorded CLOSED in scan 4)
const rpcRows = (j) => [zt(RPC_ROW, basis(j, [111])), zt(SMB, basis(j, SMB_RDP))];

test('G1-b dependsOn leg: 111/udp judged open in the baseline and recorded CLOSED in this run is NOT measured → held, never RESOLVED', () => {
  const d = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open')], rpcRows(J4).slice(1), SCAN4, [udp(111, 'closed')]);
  assert.equal(d.resolved.some((r) => r.title === RPC_ROW), false, 'a UDP closed record must not resolve the row');
  const held = d.notComparable.find((r) => r.title === RPC_ROW);
  assert.ok(held, 'the row 111 decides must stay held');
  assert.match(held.detail, /111\/udp \(open in the baseline run, not measured in this run\)/);
});

test('G1-b dependsOn leg, fourth quadrant: every other reading of 111/udp in this run leaves the row held too', () => {
  for (const [why, curUdp] of [
    ['no response', [udp(111, 'no response')]],
    ['open in the service record, not judged by the producer', [udp(111, 'open')]],
    ['no UDP record on 111', [udp(137, 'open', 'netbios-ns')]],
    ['closed on another port', [udp(137, 'closed', 'netbios-ns')]],
    ['no service set at all', undefined],
  ]) {
    const d = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open')], rpcRows(J4).slice(1), SCAN4, curUdp);
    const held = d.notComparable.find((r) => r.title === RPC_ROW);
    assert.ok(held, `${why}: the row must stay held`);
    assert.match(held.detail, /111\/udp \(open in the baseline run, not measured in this run\)/, why);
  }
  // Positive control: the producer judging 111/udp in this run IS a measurement — the row resolves.
  const judged = { tcp: J4.tcp, udp: [...J4.udp, 111] };
  const m = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open')], rpcRows(judged).slice(1), SCAN4, [udp(111, 'open')]);
  assert.ok(m.resolved.some((r) => r.title === RPC_ROW), 'control: judged in both runs, the verdict stands');
});

test('G1-b: a closed record in the run that JUDGED the port open does not stand for the other run → still held', () => {
  // Two directories of one host pool their records: the baseline judged 111/udp open and also holds a closed record.
  const d = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open'), udp(111, 'closed')], rpcRows(J4).slice(1), SCAN4, [udp(111, 'no response')]);
  assert.ok(d.notComparable.some((r) => r.title === RPC_ROW));
});

test('G1-b APPEARED frame: 111/udp judged open now and recorded CLOSED in the baseline is NOT measured there → held, never NEW', () => {
  const jb = { tcp: [139, 445], udp: [] };
  const jc = { tcp: [139, 445], udp: [111] };
  for (const baseUdp of [[udp(111, 'closed')], [udp(111, 'no response')]]) {
    const d = deltaU([zt(SMB, basis(jb, SMB_RDP))], { tcpOpen: [139, 445], tcpClosed: [22, 111] }, baseUdp,
      [zt(SMB, basis(jc, SMB_RDP)), zt(RPC_ROW, basis(jc, [111]))], { tcpOpen: [139, 445], tcpClosed: [22, 111] }, [udp(111, 'open')]);
    assert.equal(d.newFindings.some((r) => r.title === RPC_ROW), false, `${baseUdp[0].status} in the baseline: not NEW`);
    assert.ok(d.notComparable.some((r) => r.title === RPC_ROW && r.direction === 'appeared'), `${baseUdp[0].status}: held as appeared`);
  }
});

test('G1-b count leg: a UDP port recorded CLOSED now does NOT lower the ceiling — it stays at 6, as for silence → held', () => {
  const j2 = { tcp: [...J2.tcp, 2049], udp: J2.udp };
  const base = scan2Rows(j2); const baseScan = { ...SCAN2, tcpOpen: [...SCAN2.tcpOpen, 2049] };
  for (const status of ['closed', 'no response']) {
    const d = deltaU(base, baseScan, [udp(111, 'open'), udp(47348, 'open', 'status')], scan4Rows(), SCAN4, [udp(47348, status, 'status')]);
    assert.equal(d.resolved.some((r) => r.title === EXPOSURE), false, `${status}: not RESOLVED`);
    const ex = d.notComparable.find((r) => r.title === EXPOSURE);
    assert.ok(ex, `${status}: the ceiling stays at 6`);
    assert.match(ex.detail, /as high as 6/, status);
  }
});

// (b), architect verdict v495: "rescan to compare" cannot come true for a UDP service that stopped, so where a held port
// is udp the sentence says what a rescan can and cannot compare (the UDP row leg's precedent: "confirm the service
// directly"). A hold over TCP ports alone keeps the plain closing.
const UDP_RESCAN = / For a UDP port a rescan compares only if both runs judge it open: a UDP service that stopped stays not measured, so confirm the service directly\.$/;
test('G1-b wording: the held sentence makes no claim that a closed record measures a UDP port (the pre-N346 sentence)', () => {
  for (const curUdp of [[udp(111, 'no response')], [udp(111, 'closed')]]) {
    const d = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open')], rpcRows(J4).slice(1), SCAN4, curUdp);
    const held = d.notComparable.find((r) => r.title === RPC_ROW);
    assert.match(held.detail, /for udp, not heard \(UDP silence is never a measurement\)\. So /);
    assert.doesNotMatch(held.detail, /recorded closed in that run's UDP service records|hold it closed|records a UDP port closed/);
    assert.match(held.detail, /rescan to compare\.(?: |$)/);
  }
});
test('(b) a hold over a UDP port says a rescan compares it only if both runs judge it open; a TCP-only hold does not', () => {
  const d = deltaU(rpcRows(J2), SCAN2, [udp(111, 'open')], rpcRows(J4).slice(1), SCAN4, [udp(111, 'no response')]);
  const held = d.notComparable.find((r) => r.title === RPC_ROW);
  assert.match(held.detail, /111\/udp \(open in the baseline run, not measured in this run\)/, 'non-vacuity: a udp port is held');
  assert.match(held.detail, UDP_RESCAN);
  // The count leg: its unmeasured ports include udp ones (J2 judged 111/udp and 47348/udp, J4 none).
  const j2 = { tcp: [...J2.tcp, 2049], udp: J2.udp };
  const cnt = deltaU(scan2Rows(j2), { ...SCAN2, tcpOpen: [...SCAN2.tcpOpen, 2049] }, [udp(111, 'open')], scan4Rows(), SCAN4, [udp(111, 'no response')])
    .notComparable.find((r) => r.title === EXPOSURE);
  assert.ok(cnt, 'non-vacuity: the count row is held');
  assert.match(cnt.detail, /\/udp/, 'non-vacuity: its unmeasured ports name a udp one');
  assert.match(cnt.detail, UDP_RESCAN);
  // Fourth quadrant: a hold whose ports are all tcp keeps the plain closing, with no UDP clause it would not be about.
  const tcpOnly = delta(scan2Rows(), SCAN2, scan4Rows(), SCAN4).notComparable.find((r) => r.title === MGMT_OPEN);
  assert.ok(tcpOnly, 'non-vacuity: a TCP-only hold');
  assert.doesNotMatch(tcpOnly.detail, /\d+\/udp/, 'non-vacuity: it names no udp port');
  assert.doesNotMatch(tcpOnly.detail, /For a UDP port/);
  assert.match(tcpOnly.detail, /rescan to compare\.$/);
});
