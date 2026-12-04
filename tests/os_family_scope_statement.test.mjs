// tests/os_family_scope_statement.test.mjs
// C2 of the N247 fix series (Enterprise PREREG Z/v452/fix-prereg + AMENDMENT-1, P1, P4, P5; directions
// Z/v455/architect-c2-p3a-directions.txt e5f68141...73f3, D7): a PER-SCAN applicability statement on the queue.
//
// An analysis agent that did not run a check because THIS scan read the host's operating system as a family the
// check is not written for writes one INFO row per matching service and check, flagged
// `evidence.raw.deferredScope: true` with `evidence.raw.scopeBasis: 'os-family-read'`, naming in
// `evidence.raw.scopeTitles` the titles of the findings that check writes. Community holds none of those titles:
// the decision is generic. A row of THAT producer, on THAT port, whose title is in the statement's list, is not
// comparable between the two scans (reason 'scope-not-scanned'): the check did not run on one side, so its absence
// there is not a fix and its presence on the other side is not new. A row on another port, another producer's row,
// or a title not in the list pairs as before.
//
// Every fixture is a QUEUE entry driven through the real loader (shapeHostFindings), as Enterprise's compliance phase
// drives it, so the agent-producer path is the real one.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildScanDelta, SCOPE_NOT_SCANNED_REASON, CONSUMED_FINDING_FIELDS,
  OS_FAMILY_READ_SCOPE_BASIS, osFamilyScopeHolds, heldByOsFamilyScope } from '../utils/scan_delta.mjs';
import { shapeHostFindings, shapeFinding } from '../utils/report_inputs.mjs';

const HOST = '192.0.2.10';
const AGENT = 'agent_x';
const T_A = 'Check A finding on this host';
const T_B = 'Check B finding on this host';
const T_OTHER = 'An unrelated finding of the same agent';

/** A statement for ONE service and ONE check, as an agent writes it on the queue. */
const statement = (port, titles, raw = {}) => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity: 'INFO', cvss: null,
  title: `STATEMENT HEAD — check A not run on tcp/${port ?? 'unknown'}`,
  description: 'The family read is X. If this host runs the family the check is written for, check A did not run for this service.',
  target: { host: HOST, port, protocol: 'tcp', service: 'svc', program: AGENT, version: 'unknown' },
  evidence: { source: AGENT, cve: [], mitre: [],
    raw: { deferredScope: true, scopeBasis: OS_FAMILY_READ_SCOPE_BASIS, gapClass: 'x_class', check: 'a', port, protocol: 'tcp',
      scopeTitles: titles, ...raw } },
});
/** A finding of the same agent. */
const finding = (port, title, source = AGENT) => ({
  category: 'CONFIG', status: 'UNVERIFIED', severity: 'MEDIUM', cvss: 5.3, title,
  target: { host: HOST, port, protocol: 'tcp', service: 'svc' },
  evidence: { source, cve: [], mitre: [], raw: {} },
});
const shape = (queue) => shapeHostFindings(HOST, { results: [] }, queue);
const run = (id) => ({
  schema: 1, runId: id, startedAt: '2026-12-04T00:00:00Z', finishedAt: '2026-12-04T01:00:00Z',
  hostsRequested: [HOST], hostsWritten: [{ host: HOST, dir: 'd' }], pluginsRequested: ['003'],
  portsRequested: null, tier: 'enterprise', ceVersion: '1.2.1', eeVersion: '2.2.0',
  kevLoaded: false, kevSnapshot: null, epssLoaded: false, epssSnapshot: null,
});
const delta = (bQueue, cQueue) => buildScanDelta({
  baseline: { record: run('A'), findings: shape(bQueue), pluginStatus: [] },
  current: { record: run('B'), findings: shape(cQueue), pluginStatus: [] },
});
const titles = (rows) => rows.map((r) => r.title).sort();

// ── THE LOADER ──────────────────────────────────────────────────────────────────────────────
test('the loader carries scopeBasis and scopeTitles off the queue (strings only), and off an envelope as shape parity', () => {
  const [s] = shape([statement(111, [T_A, 7, null, T_B])]);
  assert.equal(s.deferredScope, true);
  assert.equal(s.scopeBasis, 'os-family-read');
  assert.deepEqual(s.scopeTitles, [T_A, T_B], 'a non-string title is dropped, never coerced');
  const [f] = shape([finding(111, T_A)]);
  assert.equal(f.scopeBasis, null);
  assert.deepEqual(f.scopeTitles, []);
  const e = shapeFinding(HOST, { title: 't', severity: 'info', details: { deferredScope: true, scopeBasis: 'os-family-read', scopeTitles: [T_A, {}] } }, '1110', 'p');
  assert.equal(e.scopeBasis, 'os-family-read');
  assert.deepEqual(e.scopeTitles, [T_A]);
  const plain = shapeFinding(HOST, { title: 't', severity: 'info' }, '1110', 'p');
  assert.equal(plain.scopeBasis, null);
  assert.deepEqual(plain.scopeTitles, []);
  assert.ok(CONSUMED_FINDING_FIELDS.includes('scopeBasis') && CONSUMED_FINDING_FIELDS.includes('scopeTitles'));
});

// ── THE DECISION (exported: Enterprise's MTTR calls it) — FOURTH QUADRANTS FIRST ─────────────
test('the decision holds NOTHING it should not: another port, another producer, a title not in the list, a static marker, a gap, another basis', () => {
  const holds = osFamilyScopeHolds(shape([statement(111, [T_A])]));
  const row = (o) => ({ host: HOST, plugin: AGENT, port: 111, title: T_A, ...o });
  assert.equal(heldByOsFamilyScope(holds, row({ port: 161 })), false, 'another port pairs as before (the hold is not host-wide)');
  assert.equal(heldByOsFamilyScope(holds, row({ plugin: 'agent_y' })), false, 'another producer pairs as before');
  assert.equal(heldByOsFamilyScope(holds, row({ title: T_OTHER })), false, 'a title the statement does not list pairs as before');
  assert.equal(heldByOsFamilyScope(holds, row({ host: '192.0.2.11' })), false, 'another host pairs as before');
  for (const [why, raw] of [
    ['a static marker (no scopeBasis)', { scopeBasis: undefined }],
    ['a row carrying both flags is a GAP', { evidenceGap: true }],
    ['another basis', { scopeBasis: 'static' }],
    ['no titles', { scopeTitles: [] }],
  ]) {
    const h = osFamilyScopeHolds(shape([statement(111, [T_A], raw)]));
    assert.equal(heldByOsFamilyScope(h, row({})), false, `${why} holds nothing`);
  }
});

test('the decision holds the producer\'s listed title on the statement\'s port; a port that is not an integer matches only another such port', () => {
  const holds = osFamilyScopeHolds(shape([statement(111, [T_A, T_B])]));
  assert.equal(heldByOsFamilyScope(holds, { host: HOST, plugin: AGENT, port: 111, title: T_A }), true);
  assert.equal(heldByOsFamilyScope(holds, { host: HOST, plugin: AGENT, port: '111', title: T_B }), true, 'a port read as text is the same port');
  // P4: a service matched by name alone carries no integer port, in the statement and in the finding alike (stated limit).
  const noPort = osFamilyScopeHolds(shape([statement(undefined, [T_A])]));
  assert.equal(heldByOsFamilyScope(noPort, { host: HOST, plugin: AGENT, port: null, title: T_A }), true);
  assert.equal(heldByOsFamilyScope(noPort, { host: HOST, plugin: AGENT, port: 111, title: T_A }), false);
  assert.equal(heldByOsFamilyScope(holds, { host: HOST, plugin: AGENT, port: null, title: T_A }), false);
});

test('R-3 (verdict G-3): a string is a port only when its trimmed text is digits — "0x16" is not 22, "2e1" is not 20; " 111 " still is 111', () => {
  // Measured by the architect at 3a2f307: Number() read "0x16" as 22 and "2e1" as 20, so either held a row on that port.
  const noPort = osFamilyScopeHolds(shape([statement(undefined, [T_A])]));
  for (const [text, n] of [['0x16', 22], ['2e1', 20]]) {
    const onN = osFamilyScopeHolds(shape([statement(n, [T_A])]));
    assert.equal(heldByOsFamilyScope(onN, { host: HOST, plugin: AGENT, port: text, title: T_A }), false, `"${text}" is not port ${n}`);
    assert.equal(heldByOsFamilyScope(noPort, { host: HOST, plugin: AGENT, port: text, title: T_A }), true,
      `"${text}" matches only another no-port row`);
  }
  // The accept case: whitespace around digits is still the port (the trim the comment names).
  const on111 = osFamilyScopeHolds(shape([statement(111, [T_A])]));
  assert.equal(heldByOsFamilyScope(on111, { host: HOST, plugin: AGENT, port: ' 111 ', title: T_A }), true);
  // Review fold: a port is 1 to 65535. Above it the token was "70000" or "1e+21" (and two digit strings past 2^53 shared one),
  // while the page printed "no port recorded": now every such value is no port, as the page says.
  for (const big of [70000, '70000', 1e21, '1000000000000000000000', '9007199254740993', 0, '000']) {
    assert.equal(heldByOsFamilyScope(noPort, { host: HOST, plugin: AGENT, port: big, title: T_A }), true, `${JSON.stringify(big)} is no port`);
  }
  const on65535 = osFamilyScopeHolds(shape([statement(65535, [T_A])]));
  assert.equal(heldByOsFamilyScope(on65535, { host: HOST, plugin: AGENT, port: '65535', title: T_A }), true, '65535 is a port');
});

// ── THE DELTA ───────────────────────────────────────────────────────────────────────────────
test('control: with no statement in the current scan the vanished finding reads RESOLVED', () => {
  const d = delta([finding(111, T_A)], []);
  assert.deepEqual(titles(d.resolved), [T_A]);
  assert.equal(d.notComparable.length, 0);
});

test('Q4-3 analog: a statement on port 111 does not hold the same agent\'s fixed row on port 161 (not host-wide)', () => {
  const d = delta([finding(111, T_A), finding(161, T_OTHER)], [statement(111, [T_A])]);
  assert.deepEqual(titles(d.resolved), [T_OTHER]);
  assert.deepEqual(d.notComparable.map((n) => n.title), [T_A]);
});

test('the defect (c\'): a prior row the current scan\'s statement stands in for reads NOT COMPARABLE (scope-not-scanned), never RESOLVED', () => {
  const d = delta([finding(111, T_A)], [statement(111, [T_A])]);
  assert.equal(d.resolved.length, 0, 'the check did not run in the current scan: its absence there is not a fix');
  assert.equal(d.notComparable.length, 1);
  assert.equal(d.notComparable[0].reason, SCOPE_NOT_SCANNED_REASON);
  assert.equal(d.notComparable[0].title, T_A);
  assert.match(d.notComparable[0].detail, /did not run/);
  assert.match(d.notComparable[0].detail, /111/);
  assert.equal(d.newFindings.length, 0, 'the statement itself is never NEW');
});

test('the other direction: a finding present now, over a baseline that carried the statement, reads NOT COMPARABLE, never NEW', () => {
  const d = delta([statement(111, [T_A])], [finding(111, T_A)]);
  assert.equal(d.newFindings.length, 0, 'the check did not run in the baseline: its presence now is not new');
  assert.equal(d.notComparable.length, 1);
  assert.equal(d.notComparable[0].reason, SCOPE_NOT_SCANNED_REASON);
  assert.equal(d.resolved.length, 0);
});

test('P2a (Community side): statement in scan N, statement gone in N+1 — the statement reads neither NEW nor RESOLVED', () => {
  const d = delta([statement(111, [T_A])], []);
  assert.equal(d.resolved.length, 0);
  assert.equal(d.newFindings.length, 0);
  const e = delta([], [statement(111, [T_A])]);
  assert.equal(e.resolved.length, 0);
  assert.equal(e.newFindings.length, 0);
});

// ── A2 (c) and A3 (a) of the architect's answers (Z/v455/architect-c2-q123-answers.txt 8f9aa463...748e) ─────────────
test('A2 (c): over a baseline statement, the same producer\'s finding of ANOTHER check, or of the same check on ANOTHER port, is NEW as today', () => {
  const d = delta([statement(111, [T_A])], [finding(111, T_OTHER), finding(161, T_A)]);
  assert.deepEqual(titles(d.newFindings), [T_A, T_OTHER].sort());
  assert.equal(d.notComparable.length, 0);
});

test('A3 (a): with a no-port statement, a prior no-port row whose title it does NOT list reads RESOLVED, and a listed title from ANOTHER producer is not held', () => {
  const d = delta([finding(undefined, T_OTHER), finding(undefined, T_A, 'agent_y')], [statement(undefined, [T_A])]);
  assert.deepEqual(titles(d.resolved), [T_A, T_OTHER].sort());
  assert.equal(d.notComparable.length, 0);
});

test('A3: a no-port statement holds the prior no-port row of a listed title from its own producer (the stated limit, driven)', () => {
  const d = delta([finding(undefined, T_A)], [statement(undefined, [T_A])]);
  assert.equal(d.resolved.length, 0);
  assert.deepEqual(d.notComparable.map((n) => [n.title, n.reason]), [[T_A, SCOPE_NOT_SCANNED_REASON]]);
  assert.match(d.notComparable[0].detail, /this service \(no port recorded\)/);
});

// ── THE DETAIL SENTENCES (Z/v455/architect-c2-a1b-a2a-answers.txt ff594e1e...1252, corrections 1-4) ──────────────────
const DISAPPEARED_111 = 'producer agent_x recorded in this run that the check writing this finding did not run on port 111, '
  + 'because this run read the host\'s operating system as a family the check is not written for (a reading the scanner '
  + 'does not verify). It is not reported as fixed; a scan that reads the host as the family the check is written for, or '
  + 'that finds the service closed, decides it.';
const APPEARED_111 = 'producer agent_x recorded in the baseline run that the check writing this finding did not run on port 111, '
  + 'because that run read the host\'s operating system as a family the check is not written for (a reading the scanner '
  + 'does not verify). The finding is open in this run. It is not reported as new: whether it was present at the baseline '
  + 'is not known from these two runs.';

test('correction 1: the sentence is keyed on the frame — DISAPPEARED names this run, APPEARED names the baseline run', () => {
  assert.equal(delta([finding(111, T_A)], [statement(111, [T_A])]).notComparable[0].detail, DISAPPEARED_111);
  assert.equal(delta([statement(111, [T_A])], [finding(111, T_A)]).notComparable[0].detail, APPEARED_111);
});

test('correction 2: a no-port record reads "for this service (no port recorded)", and no port prints as null, undefined or unknown', () => {
  for (const [b, c] of [[[finding(undefined, T_A)], [statement(undefined, [T_A])]], [[statement(undefined, [T_A])], [finding(undefined, T_A)]]]) {
    const { detail } = delta(b, c).notComparable[0];
    assert.match(detail, / did not run for this service \(no port recorded\), because /);
    assert.doesNotMatch(detail, /port (null|undefined|unknown|none)\b/);
  }
});

test('correction 3: a producer value carrying markup or a line break prints inert in the sentence (one line, the markup as text)', () => {
  const evil = 'agent<b>x</b>\nINJECTED\u2028LINE';
  const d = delta([finding(111, T_A, evil)], [{ ...statement(111, [T_A]), evidence: { ...statement(111, [T_A]).evidence, source: evil } }]);
  assert.equal(d.notComparable.length, 1);
  const { detail } = d.notComparable[0];
  assert.doesNotMatch(detail, /[\n\r\u2028\u2029]/, 'the sentence stays one line');
  assert.match(detail, /^producer agent<b>x<\/b> INJECTED LINE recorded in this run /);
});

test('correction 4: Community\'s sentence names no suppression (an Enterprise capability)', () => {
  for (const d of [delta([finding(111, T_A)], [statement(111, [T_A])]), delta([statement(111, [T_A])], [finding(111, T_A)])]) {
    assert.doesNotMatch(d.notComparable[0].detail, /suppress/i);
  }
});
