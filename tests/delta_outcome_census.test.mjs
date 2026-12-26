// THE OUTCOME CENSUS WITH AN EQUALITY RATCHET (board item C7).
//
// ⚠️ THE CLASS THIS EXISTS FOR: a guard can be disarmed by a FIX THAT NARROWS ITS SUBJECT, with
// nothing failing and nobody editing the guard. It happened twice in two commits in this lane —
// the collision limit and the NOT-COMPARABLE reasons — and both times the only thing that caught
// it was a human re-running the mutation battery. That is discipline, not mechanism. This is the
// mechanism: every declared outcome must be PRODUCED by something that drives the SHIPPED entry
// point, so when a later fix narrows a trigger until an outcome is unreachable, this file fails
// BY NAME instead of going quietly green.
//
// ⚠️ WHAT IT DOES NOT COVER, stated here because a mechanism sold past its reach is the defect
// this lane has spent the cycle hunting. It makes REACHABILITY loud, not CORRECTNESS: an outcome
// produced by one trivial fixture passes here while still being wrong. It reaches only guards
// expressible as a DISCRETE NAMED OUTCOME — a branch that merely adjusts a number has no code to
// census, and for those the mutation battery is still the only instrument. This SHRINKS the
// surface that depends on discipline. It does not eliminate it.
//
// The obvious objection — a seat could write one throwaway fixture per code just to satisfy the
// census — is not an objection. That fixture PINS the trigger condition, so when the condition
// narrows it fails. The cheat-path is the intended path.
import './helpers/no_operator_dotenv.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runReport } from '../cli.mjs';
import { resolveCapabilities } from '../utils/capabilities.mjs';
import { escapeHtml } from '../utils/brand.mjs';
import {
  DECLARED_OUTCOMES, DECLARED_UNREACHABLE_OUTCOMES, DECLARED_LIMITS, OUTCOME_PROBE_CHARS,
} from '../utils/scan_delta.mjs';
import { newRunId, writeRunStart, appendHostWritten, finalizeRunRecord, runRecordPath } from '../utils/run_record.mjs';
import { sealRunRecord, chainDigestPath } from '../utils/run_chain.mjs';

const PRO = () => resolveCapabilities('pro');
const s3 = (resource, severity = 'HIGH', extra = {}) =>
  ({ severity, title: 'No public access block configured', port: 443, resource, ...extra });

// ⚠️ IDS in `pluginsRequested`, because that is what cli.mjs writes. A fixture spelled in the
// DISPLAY-NAME vocabulary is what kept G2 invisible: both sides agreed, so the suite could not
// tell a working comparison from one that can never match on a real record.
function writeHostDir(outRoot, dir, runId, findings, { status = 'ran', omitResult = false,
  queue = null, omitPluginStatus = false, host = '10.0.0.7', pluginId = '010',
  pluginName = 'aws-s3', portScan = null, services = null } = {}) {
  fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
  const env = { runId, results: omitResult ? [] : [{ id: pluginId, name: pluginName, result: { up: true, findings } }] };
  if (!omitPluginStatus) env.pluginStatus = [{ id: pluginId, name: pluginName, status, reason: status === 'ran' ? null : 'credential expired' }];
  // The port scanner's own record (EE 1.1.0 build 12), as 003 writes it — the delta's port-state oracle.
  if (portScan) {
    env.results.push({ id: '003', name: 'Port Scanner', result: { up: true, ...portScan } });
    env.pluginStatus = [...(env.pluginStatus ?? []), { id: '003', name: 'Port Scanner', status: 'ran', reason: null }];
  }
  // The concluder's service set (1.2.0 build 2) — the delta's service-identity oracle, as the scan writes it.
  if (services) env.conclusion = { result: { services } };
  fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify(env), 'utf8');
  if (queue) fs.writeFileSync(path.join(outRoot, dir, 'scan_finding_queue.json'), JSON.stringify(queue), 'utf8');
  return host;
}

async function mkRun(outRoot, { startedAt, findings = [], seal = true, tier = 'pro',
  eeVersion = '1.1.0', ceVersion = '0.2.55', plugins = ['010'], host = '10.0.0.7',
  status, omitResult, queue, omitPluginStatus, prevDigest, pluginId, pluginName,
  scopeScanned, portScan, services } = {}) {
  const runId = newRunId();
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: [host],
    pluginsRequested: plugins, portsRequested: '443', tier, ceVersion, eeVersion, prevDigest });
  writeHostDir(outRoot, `d-${runId}`, runId, findings, { status, omitResult, queue, omitPluginStatus, host, pluginId, pluginName, portScan, services });
  await appendHostWritten(outRoot, runId, { host, dir: `d-${runId}`, scopeScanned });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  if (seal) await sealRunRecord(outRoot, runId);
  return runId;
}

// EVERY production goes through `runReport` — the function the CLI dispatches to. That is the
// board's correction to the v56 spec, and it is the half that matters: an outcome reachable only
// by calling `buildScanDelta` with hand-built inputs is an outcome no customer can ever see.
async function drive(outRoot, current, since, { tier = 'pro', ...seams } = {}) {
  const outFile = path.join(outRoot, `r-${current}.html`);
  const r = await runReport({ from: outRoot, format: 'executive', run: current, since, out: outFile },
    resolveCapabilities(tier), seams);
  return {
    code: r.code,
    stdout: `${r.stdout ?? ''}\n${r.stderr ?? ''}`,
    html: fs.existsSync(outFile) ? fs.readFileSync(outFile, 'utf8') : null,
  };
}

const tmp = (tag) => fs.mkdtempSync(path.join(os.tmpdir(), `nsa-census-${tag}-`));

// ⚠️ `seal: false` IS NOT ENOUGH AND THAT COST A FIXTURE. `finalizeRunRecord` seals every record
// it writes, so a "don't seal it" knob produces a SEALED record and the *-unchained outcomes
// could never fire from it. `chain-absent` means "written before chaining shipped", which is a
// record with NO sidecar AND no `prevDigest` key — a missing sidecar ALONE is `chain-unreadable`,
// deliberately, so that deleting a sidecar cannot be laundered into "this predates chaining".
function makeLegacy(outRoot, runId) {
  fs.rmSync(chainDigestPath(outRoot, runId), { force: true });
  const p = runRecordPath(outRoot, runId);
  const rec = JSON.parse(fs.readFileSync(p, 'utf8'));
  delete rec.prevDigest;
  fs.writeFileSync(p, JSON.stringify(rec), 'utf8');
}

// ── ONE PRODUCER PER DECLARED CODE. Each drives the shipped entry point and returns its output.
const PRODUCERS = {
  'host-not-scanned': async () => {
    const outRoot = tmp('hns');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], host: '10.0.0.7' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], host: '10.0.0.9' });
    return drive(outRoot, current, baseline);
  },
  'plugin-not-run': async () => {
    const outRoot = tmp('pnr');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], plugins: ['010'] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], plugins: ['020'] });
    return drive(outRoot, current, baseline);
  },
  'plugin-not-measured': async () => {
    const outRoot = tmp('pnm');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], status: 'error', omitResult: true });
    return drive(outRoot, current, baseline);
  },
  'probe-not-measured': async () => {
    // ⚠️ THE LIVE ROW (EE 1.1.0 build 8's acceptance run). The port scanner saw 443 open; the HTTPS probe's
    // handshake there was RESET, so crypto_agent's row about 443 could not be produced, and without this
    // reason the delta called it RESOLVED. Enterprise now records the port as not measured: an input gap
    // carrying port 443. The baseline row on that port must read not-comparable.
    const outRoot = tmp('ppm');
    const row = { id: 'F-443', severity: 'HIGH', title: 'No transport encryption: http on port 443',
      target: { port: 443 }, evidence: { source: 'crypto_agent' } };
    const gap = { id: 'F-G443', severity: 'INFO', title: '[COVERAGE GAP] INPUT GAP — port 443 was not measured',
      target: { port: 443 }, evidence: { source: 'crypto_agent', raw: { evidenceGap: true, gapClass: 'input_gap' } } };
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [], queue: [row] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], queue: [gap] });
    return drive(outRoot, current, baseline);
  },
  'port-not-measured': async () => {
    // ⚠️ THE LIVE ROWS (Gate 2 on build 11). The gateway answered nothing on 21 for three minutes: the port scanner
    // RAN and classified it FILTERED, and the delta called "No transport encryption: ftp on port 21" RESOLVED. Both
    // runs' port scans are the oracle: 21 open in the baseline, in neither list now.
    const outRoot = tmp('portnm');
    const row = { id: 'F-21', severity: 'MEDIUM', title: 'No transport encryption: ftp on port 21',
      target: { port: 21 }, evidence: { source: 'crypto_agent' } };
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [], queue: [row],
      portScan: { tcpOpen: [21, 443], tcpClosed: [22], tcpFiltered: [] } });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], queue: [],
      portScan: { tcpOpen: [443], tcpClosed: [22], tcpFiltered: [21] } });
    return drive(outRoot, current, baseline);
  },
  'vulnerability-data-changed': async () => {
    // ⚠️ THE LIVE ROWS (the 1.2.0 build-1 smoke, measured by the audit seat on the real pair). Both runs identified
    // `dns · dnsmasq · 2.78 · open` on 53/udp; NVD stopped matching five CVEs to it, and the delta called all five
    // RESOLVED. The mapper attributes on program and version alone, so the estate did not move — the data did.
    const outRoot = tmp('vdc');
    const dns = [{ port: 53, protocol: 'udp', service: 'dns', status: 'open', program: 'dnsmasq', version: '2.78' }];
    const row = { id: 'F-CVE', severity: 'HIGH', title: 'CVE-2026-4890 — udp/dns',
      target: { port: 53, protocol: 'udp', service: 'dns', program: 'dnsmasq', version: '2.78' }, evidence: { source: 'intelligence_engine', cve: ['CVE-2026-4890'] } };
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [], queue: [row], services: dns });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], queue: [], services: dns });
    return drive(outRoot, current, baseline);
  },
  // (s1b, Community 1.6.0) A flag on a service record is a report row; whether the OTHER run measured its check is read
  // from that run's saved record. Both reasons are driven with the record shapes the concluder writes.
  'service-checks-not-recorded': async () => {
    // The baseline's raw carries no concluded service set (a run whose conclusion was not written): nothing to compare.
    const outRoot = tmp('flagnr');
    const mcpRec = [{ port: 8765, protocol: 'tcp', service: 'mcp', status: 'open', source: 'mcp', mcpAnonymousToolList: ['tool_0'] }];
    const opts = { plugins: ['070'], pluginId: '070', pluginName: 'MCP Scanner' };
    const baseline = await mkRun(outRoot, { startedAt: '2026-12-01T10:00:00.000Z', ...opts });
    const current = await mkRun(outRoot, { startedAt: '2026-12-08T10:00:00.000Z', ...opts, services: mcpRec });
    return drive(outRoot, current, baseline);
  },
  'service-check-not-measured': async () => {
    // The baseline's HTTP probe read no Allow header (methodsTested false), so a dangerous method now is not NEW.
    const outRoot = tmp('flagnm');
    const http = (fields) => [{ port: 80, protocol: 'tcp', service: 'http', status: 'open', source: 'http', allowedMethods: [], ...fields }];
    const opts = { plugins: ['006'], pluginId: '006', pluginName: 'HTTP Probe' };
    const baseline = await mkRun(outRoot, { startedAt: '2026-12-01T10:00:00.000Z', ...opts,
      services: http({ methodsTested: false, dangerousMethods: [] }) });
    const current = await mkRun(outRoot, { startedAt: '2026-12-08T10:00:00.000Z', ...opts,
      services: http({ methodsTested: true, allowedMethods: ['GET', 'PUT'], dangerousMethods: ['PUT'] }) });
    return drive(outRoot, current, baseline);
  },
  'evidence-gap': async () => {
    const outRoot = tmp('gap');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z',
      findings: [s3('bucket-a', 'INFO', { details: { evidenceGap: true } })] });
    return drive(outRoot, current, baseline);
  },
  'scope-not-scanned': async () => {
    // ⚠️ THE LIVE ROW, DRIVEN THROUGH THE SHIPPED ENTRY POINT. Two AWS passes differing only in
    // `--aws-region`: the baseline covered eu-west-1 and found GuardDuty disabled there; the
    // current covered us-east-1 only. Without the recorded scope the delta calls that RESOLVED —
    // measured on the real estate, eight such rows in one pair.
    const outRoot = tmp('scope');
    const gd = { severity: 'HIGH', title: "AWS GuardDuty is NOT ENABLED in region 'eu-west-1'",
      resource: 'guardduty:account', region: 'eu-west-1' };
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', host: 'aws',
      findings: [gd], scopeScanned: { unit: 'region', scanned: ['us-east-1', 'eu-west-1'] } });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', host: 'aws',
      findings: [], scopeScanned: { unit: 'region', scanned: ['us-east-1'] } });
    return drive(outRoot, current, baseline);
  },
  'identity-basis-changed': async () => {
    // ⚠️ DRIVEN THROUGH THE SHIPPED ENTRY POINT LIKE EVERY OTHER OUTCOME. Plugin 1170 is in
    // `IDENTITY_BASIS_CHANGED_AT`: before EE 1.1.0 it claimed the REGION as its object, and now
    // it names the security group. The baseline is written by a 1.0.0 run whose finding carries
    // no usable object id and the current by a 1.1.0 run that names one — the same exposure
    // wearing two keys, which without the declaration reads as one resolved plus one new.
    const outRoot = tmp('ibc');
    const sg = (resource) => ({ severity: 'CRITICAL', title: 'Security Group permits world ingress',
      port: 443, resource, details: { groupId: 'sg-0def2fbb3db67eae5' } });
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z',
      findings: [sg(null)], plugins: ['1170'], pluginId: '1170', pluginName: 'aws-ec2-sg',
      eeVersion: '1.0.0' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z',
      findings: [sg('sg-0def2fbb3db67eae5')], plugins: ['1170'], pluginId: '1170',
      pluginName: 'aws-ec2-sg', eeVersion: '1.1.0' });
    return drive(outRoot, current, baseline);
  },
  'producer-unknown': async () => {
    const outRoot = tmp('unk');
    // A queue entry with no `evidence.source` carries no producer identity at all.
    const q = [{ id: 'F-1', severity: 'HIGH', title: 'Anonymous producer finding', target: { port: 443 }, evidence: {} }];
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [], queue: q });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [] });
    return drive(outRoot, current, baseline);
  },
  'ee-presence-differs': async () => {
    const outRoot = tmp('eep');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: '1.1.0' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: null });
    return drive(outRoot, current, baseline);
  },
  'tier-differs': async () => {
    const outRoot = tmp('tier');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], tier: 'pro' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], tier: 'enterprise' });
    return drive(outRoot, current, baseline, { tier: 'enterprise' });
  },
  'finding-count-semantics-boundary': async () => {
    const outRoot = tmp('fcb');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: '0.45.0' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: '1.1.0' });
    return drive(outRoot, current, baseline);
  },
  'run-record-schema-differs': async () => {
    const outRoot = tmp('sch');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], seal: false });
    const p = runRecordPath(outRoot, baseline);
    const rec = JSON.parse(fs.readFileSync(p, 'utf8'));
    rec.schema = 99;
    fs.writeFileSync(p, JSON.stringify(rec), 'utf8');
    await sealRunRecord(outRoot, baseline);
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')] });
    return drive(outRoot, current, baseline);
  },
  'baseline-chain-broken': async () => {
    const outRoot = tmp('bcb');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [] });
    // Tamper AFTER sealing: the digest no longer describes the bytes.
    const p = runRecordPath(outRoot, baseline);
    const rec = JSON.parse(fs.readFileSync(p, 'utf8'));
    rec.portsRequested = '8443';
    fs.writeFileSync(p, JSON.stringify(rec), 'utf8');
    return drive(outRoot, current, baseline);
  },
  'baseline-integrity-unmeasurable': async () => {
    const outRoot = tmp('biu');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [] });
    fs.writeFileSync(chainDigestPath(outRoot, baseline), '{ this is not json', 'utf8');
    return drive(outRoot, current, baseline);
  },
  'baseline-unchained': async () => {
    const outRoot = tmp('bun');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')] });
    makeLegacy(outRoot, baseline);
    return drive(outRoot, current, baseline);
  },
  'current-unchained': async () => {
    const outRoot = tmp('cun');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')] });
    makeLegacy(outRoot, current);
    return drive(outRoot, current, baseline);
  },
  'current-chain-link-broken': async () => {
    const outRoot = tmp('clb');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const doomed = await mkRun(outRoot, { startedAt: '2026-09-04T10:00:00.000Z', findings: [s3('bucket-a')] });
    // ⚠️ THE PREDECESSOR IS NAMED EXPLICITLY, AND THE DEFAULT IS WHY. `writeRunStart` falls back to
    // `latestSealedDigest`, which sorts run-record FILENAMES lexically — and `newRunId()` is
    // `<ISO-seconds>-<6 random hex>`, so for records written inside the same second the "latest"
    // is decided by the random suffix. This fixture chained to the baseline on some runs and to
    // `doomed` on others, from identical code. Boarded as a finding in its own right; pinned here
    // so the census measures the outcome and not the coin flip.
    const prevDigest = fs.readFileSync(chainDigestPath(outRoot, doomed), 'utf8').trim();
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], prevDigest });
    fs.rmSync(runRecordPath(outRoot, doomed));
    fs.rmSync(chainDigestPath(outRoot, doomed), { force: true });
    return drive(outRoot, current, baseline);
  },
  'corrected-messages-not-read': async () => {
    // Two Enterprise versions, and the Enterprise installed beside the report carries no list of corrected messages.
    const outRoot = tmp('cmn');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: '1.1.0' });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')], eeVersion: '1.2.0' });
    return drive(outRoot, current, baseline, { importEE: async () => ({ EE_VERSION: '1.2.0' }) });
  },
  'scope-not-evaluated': async () => {
    const outRoot = tmp('sne');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')], omitPluginStatus: true });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')] });
    return drive(outRoot, current, baseline);
  },
  'evidence-gaps-recorded': async () => PRODUCERS['evidence-gap'](),
  // ⚠️ THE SAME FIXTURE AS `run-record-schema-differs`, AND THAT IS THE POINT. A record whose
  // schema this build does not understand is refused by `loadRun` — which is WHY that code is
  // unreachable, and WHAT `baseline-unloadable` was declared to name. One fixture, two facts:
  // the reachable code is produced, and the unreachable one is proven still unreachable.
  'baseline-unloadable': async () => PRODUCERS['run-record-schema-differs'](),
  'agent-scope-from-tier': async () => {
    const outRoot = tmp('agt');
    const q = [{ id: 'F-1', severity: 'HIGH', title: 'Agent-produced finding', target: { port: 443 },
      evidence: { source: 'intelligence_engine' } }];
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [], queue: q });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [], queue: q });
    return drive(outRoot, current, baseline);
  },
  'identity-collapse': async () => {
    const outRoot = tmp('col');
    // Same host, plugin, resource, port, qualifier AND content — two records, one identity.
    const twin = [s3('bucket-a'), s3('bucket-a')];
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: twin });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: twin });
    return drive(outRoot, current, baseline);
  },
  'chain-assurance': async () => {
    const outRoot = tmp('cha');
    const baseline = await mkRun(outRoot, { startedAt: '2026-09-01T10:00:00.000Z', findings: [s3('bucket-a')] });
    const current = await mkRun(outRoot, { startedAt: '2026-09-08T10:00:00.000Z', findings: [s3('bucket-a')] });
    return drive(outRoot, current, baseline);
  },
  'framework-movement-not-evaluated': async () => PRODUCERS['chain-assurance'](),
};

const probeOf = (code) => DECLARED_OUTCOMES[code].probe;

// ⚠️ TOKEN-ANCHORED, NOT A SUBSTRING — and the reviewing seat's R2 mutant is why. Printing
// `plugin-${f.reason}` on the operator's NOT COMPARABLE line left LEG 2 GREEN, because
// `identity-basis-changed` is a SUBSTRING of `plugin-identity-basis-changed`. The seam was still
// covered — LEG 1c tokenises stdout and went red — but the leg NAMED for "reaches BOTH stdout and
// the client artifact" was not the one covering it. That is the name-versus-assertion class this
// round has now hit three times, and the third instance is in a leg I wrote to close the first two.
// Driven: mutant applied, LEG 1c red / LEG 2 green before this; LEG 2 red after.
//
// `\b` cannot express it: the codes are kebab-case, and between the `-` of `plugin-` and the `i`
// of `identity` there IS a word boundary. The boundary has to exclude the hyphen explicitly.
const escapeRe = (t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// ⚠️ THE RIGHT BOUNDARY IS SPECIES-DEPENDENT AND THAT IS NOT A CONVENIENCE. A limit's probe is
// `text.slice(0, OUTCOME_PROBE_CHARS)` — an arbitrary CHARACTER cut of a sentence, so it routinely
// ends mid-word and the sentinel legitimately continues past it. Demanding a right boundary there
// would fail on correct output. A code's probe is a whole token, so it gets both sides.
const tokenIn = (hay, probe, species) => new RegExp(
  `(?<![\\w-])${escapeRe(probe)}${species === 'limit' ? '' : '(?![\\w-])'}`).test(hay);

// ── SELF-CHECK. A census whose probes collide reports on the wrong outcome, and it would do so
// silently. Written before the legs that depend on it.
test('CENSUS SELF-CHECK — every declared probe is distinct and non-trivial', () => {
  const probes = Object.keys(DECLARED_OUTCOMES).map(probeOf);
  assert.equal(new Set(probes).size, probes.length,
    'two outcomes share a probe: the census would credit one production to both');
  for (const [code, o] of Object.entries(DECLARED_OUTCOMES)) {
    assert.ok(o.probe.length >= 12, `${code}: a probe this short will match something it does not mean`);
    assert.ok(['not-comparable', 'refusal', 'limit'].includes(o.species), `${code}: unknown species ${o.species}`);
  }
  for (const [code, text] of Object.entries(DECLARED_LIMITS)) {
    assert.ok(text.startsWith(DECLARED_OUTCOMES[code].probe),
      `${code}: the probe must be a PREFIX of the sentinel, or it is a second copy that can drift`);
    assert.ok(text.length >= OUTCOME_PROBE_CHARS, `${code}: sentinel shorter than the probe window`);
  }
});

// ── LEG 1 — PRODUCED. Set EQUALITY, both directions fatal.
test('LEG 1 — every declared outcome is PRODUCED through the SHIPPED entry point, and nothing is produced undeclared', async () => {
  const declared = new Set(Object.keys(DECLARED_OUTCOMES));
  const unreachable = new Set(Object.keys(DECLARED_UNREACHABLE_OUTCOMES));
  const expected = new Set([...declared].filter((c) => !unreachable.has(c)));

  const produced = new Set();
  const noProducer = [];
  for (const code of expected) {
    const make = PRODUCERS[code];
    if (!make) { noProducer.push(code); continue; }
    const r = await make();
    const surfaces = `${r.stdout}\n${r.html ?? ''}`;
    if (surfaces.includes(probeOf(code)) || surfaces.includes(escapeHtml(probeOf(code)))) produced.add(code);
  }

  assert.deepEqual(noProducer, [],
    'DECLARED BUT NO PRODUCER: an outcome nothing drives is a declared behaviour with no evidence it '
    + 'still fires. Write the fixture, or move it to DECLARED_UNREACHABLE_OUTCOMES with the limit that discloses it.');

  const missing = [...expected].filter((c) => !produced.has(c));
  assert.deepEqual(missing, [],
    'DECLARED BUT NEVER PRODUCED — this is the decay. A fix narrowed a trigger until the outcome '
    + 'became unreachable, and nothing else in the suite noticed.');
});

// ── LEG 1c — THE OTHER DIRECTION, and leg 1 is only half an equality without it.
//
// Leg 1 asks "is every declared outcome produced?". This asks "is every produced outcome
// declared?" — the direction that catches a new limit or a new reason added without joining the
// vocabulary, which is how the census would quietly stop covering the thing it was built for.
//
// ⚠️ ANCHORED ON THE ROW PREFIX, NOT ON A BARE PHRASE. `scripts/board_probe_delta_driver.mjs`
// harvested reasons with a bare /NOT COMPARABLE/ and matched a LIMIT sentence containing the
// words, reporting a bucket no finding was in. The anchors here are the emitting line's own
// prefix, for the same reason.
//
// ⚠️ STATED SCOPE: `REFUSED:` lines are NOT harvested. Two of them — the current-run chain
// refusal and the `--since prior` subject-substitution refusal — carry no declared code today,
// and requiring one would turn this leg red over honest output. That is a coverage gap in this
// leg, named here rather than hidden by a filter.
test('LEG 1c — every outcome the engine EMITS is one this module DECLARES', async () => {
  const limitProbes = Object.entries(DECLARED_OUTCOMES)
    .filter(([, o]) => o.species === 'limit').map(([, o]) => o.probe);
  const reasons = new Set(Object.entries(DECLARED_OUTCOMES)
    .filter(([, o]) => o.species === 'not-comparable').map(([c]) => c));

  const undeclared = [];
  for (const code of Object.keys(PRODUCERS)) {
    const r = await PRODUCERS[code]();
    for (const line of r.stdout.split('\n')) {
      const lim = line.match(/^\[report\]\s+LIMIT:\s+(.*)$/);
      if (lim && !limitProbes.some((p) => lim[1].startsWith(p))) {
        undeclared.push(`LIMIT emitted by ${code} matches no declared limit: "${lim[1].slice(0, 70)}…"`);
      }
      const nc = line.match(/^\[report\]\s+NOT COMPARABLE \([^)]*\)\s+.*? — ([a-z][a-z0-9-]*):/);
      if (nc && !reasons.has(nc[1])) {
        undeclared.push(`NOT-COMPARABLE reason emitted by ${code} is undeclared: "${nc[1]}"`);
      }
    }
  }
  assert.deepEqual([...new Set(undeclared)], [],
    'PRODUCED BUT NOT DECLARED — an outcome joined the engine without joining the vocabulary, so '
    + 'the census stopped covering it the moment it was added.');
});

// ── LEG 1b — the UNREACHABLE set is not a waiver. Each member's premise is CHECKED here.
test('LEG 1b — every UNREACHABLE outcome is STILL unreachable, and what speaks INSTEAD is produced', async () => {
  // ⚠️ AN EXEMPTION IS NOT A WAIVER AND IT IS CHECKED IN BOTH DIRECTIONS. Forward: the thing that
  // speaks instead must actually speak, or the outcome is SILENT rather than disclosed. Backward:
  // the code must still be absent — the day someone wires it, this goes RED and says to move it
  // into LEG 1, so the exemption cannot rot into a parking space for a working outcome.
  for (const [code, d] of Object.entries(DECLARED_UNREACHABLE_OUTCOMES)) {
    assert.ok(d.reason && d.reason.length > 40, `${code}: an exemption without a written reason is a bare allowlist`);
    const viaOutcome = d.disclosedBy ? DECLARED_OUTCOMES[d.disclosedBy] : null;
    assert.ok(viaOutcome || d.instead,
      `${code}: names neither a disclosing outcome nor the text that speaks instead`);

    const make = PRODUCERS[d.disclosedBy] ?? PRODUCERS[code];
    assert.ok(make, `${code}: nothing drives it, so its premise is unchecked — write the fixture`);
    const r = await make();
    const surfaces = `${r.stdout}\n${r.html ?? ''}`;

    const spoken = viaOutcome ? probeOf(d.disclosedBy) : d.instead;
    assert.ok(surfaces.includes(spoken) || surfaces.includes(escapeHtml(spoken)),
      `${code}: what was supposed to speak INSTEAD ("${spoken}") was not produced either — `
      + 'the outcome is silent, not disclosed');

    if (PRODUCERS[code]) {
      const own = await PRODUCERS[code]();
      const ownSurfaces = `${own.stdout}\n${own.html ?? ''}`;
      assert.ok(!ownSurfaces.includes(probeOf(code)),
        `${code}: declared UNREACHABLE but its own fixture produced it. It works — move it into `
        + 'LEG 1 and delete the exemption.');
    }
  }
});

// ── LEG 2 — RENDERED, on BOTH surfaces.
//
// ⚠️ BOTH, because leg 1 alone passes a bare count: the code is still produced internally, and a
// fix that solves the problem on stdout while leaving the client artifact silent re-opens it on
// the surface that matters more. The consultant's deliverable is the HTML, not their terminal.
test('LEG 2 — every outcome that must reach a human reaches BOTH stdout and the client artifact', async () => {
  const failures = [];
  for (const [code, o] of Object.entries(DECLARED_OUTCOMES)) {
    // ⚠️ REFUSALS JOIN THIS LEG AS OF C9. They used to be excluded because a refused comparison
    // wrote no artifact at all — which was the defect, not the design: the client got a STALE
    // file or none, and `executive_report.mjs`'s refusal block was unreachable. A refused
    // comparison now renders, so its reason owes BOTH surfaces like every other outcome.
    if (DECLARED_UNREACHABLE_OUTCOMES[code]) continue;
    const r = await PRODUCERS[code]();
    const p = probeOf(code);
    const sp = o.species;
    if (!tokenIn(r.stdout, p, sp)) failures.push(`${code}: absent from STDOUT`);
    if (r.html === null) failures.push(`${code}: NO client artifact was written at all`);
    else if (!tokenIn(r.html, escapeHtml(p), sp) && !tokenIn(r.html, p, sp)) failures.push(`${code}: absent from the CLIENT ARTIFACT`);
  }
  assert.deepEqual(failures, [], failures.join('\n'));
});

// ── LEG 2b — the refusal species, and the asymmetry stated rather than scoped away.
test('LEG 2b — a REFUSED comparison exits 2, writes a FRESH artifact, and names NO finding', async () => {
  // ⚠️ THIS LEG PINNED THE OPPOSITE CONTRACT UNTIL C9, AND ITS OWN INSTRUCTION IS WHAT MOVED IT.
  // It asserted that a refusal writes no artifact — true of the code, and the wrong behaviour:
  // a consultant running `report --out client.html` over a refused comparison was left with the
  // PREVIOUS run's file at that path. The leg carried the sentence "that may be the right change
  // — decide deliberately and move this species into LEG 2", and that is what happened.
  //
  // The exit contract it now pins has two kinds of 2, distinguished by the artifact:
  //   WITH a file    — the report rendered; the COMPARISON was refused and the file says so.
  //   WITHOUT a file — the REQUEST or the RUN itself was refused (those paths carry no delta and
  //                    are covered by tests/report_since_refusal_artifact.test.mjs).
  for (const [code, o] of Object.entries(DECLARED_OUTCOMES)) {
    if (o.species !== 'refusal') continue;
    if (DECLARED_UNREACHABLE_OUTCOMES[code]) continue;   // LEG 1b owns these, in both directions
    const r = await PRODUCERS[code]();
    assert.equal(r.code, 2, `${code}: could-not-measure stays loud — a refusal is never exit 0`);
    assert.ok(r.stdout.includes(probeOf(code)), `${code}: the refusal must NAME its reason`);
    assert.ok(r.html !== null, `${code}: a refused COMPARISON must still write the client artifact`);
    assert.match(r.html, /No comparison was made/, `${code}: and the artifact must say so`);
    for (const bucket of ['delta-resolved', 'delta-new', 'delta-changed']) {
      assert.ok(!r.html.includes(bucket),
        `${code}: a refused comparison names NO finding — a ${bucket} row invites exactly the `
        + 'verdict the refusal exists to withhold');
    }
  }
});
