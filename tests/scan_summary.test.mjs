import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';   // FIRST: this file imports cli.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { countFindings, printsFullJson, scanSummaryLines } from '../utils/scan_summary.mjs';
import { deriveFindingsCount, resolveFindingQueue, shapeHostFindings } from '../utils/report_inputs.mjs';
import { parseArgs } from '../cli.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli.mjs');
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-summary-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };

/** A host folder as a scan writes it: three cloud findings (one a coverage gap), any `more` rows, and one queue entry. */
function hostFolder(t, { queue = [{ title: 'CVE-2020-0001 on nginx', severity: 'CRITICAL', source: 'x' }], up = true, empty = false, result = {}, more = [] } = {}) {
  const dir = path.join(tmp(t), 'aws_20260101_000000'); fs.mkdirSync(dir);
  const findings = [
    { resource: 'b1', severity: 'HIGH', issues: ['public bucket'] },
    { resource: 'b2', severity: 'medium', issues: ['no versioning'] },
    { resource: 'b3', severity: 'MEDIUM', issues: ['bucket policy could not be read'], details: { evidenceGap: true } },
    ...more,
  ];
  const conclusion = { result: { summary: up ? 'Host is UP' : 'No answer\u001b[2J here', host: { up }, services: [], evidence: [], ...result } };
  const raw = { host: 'aws', results: empty ? [] : [{ id: '1020', name: 'AWS S3', result: { up, findings } }], conclusion };
  fs.writeFileSync(path.join(dir, 'scan_conclusion_raw.json'), JSON.stringify(raw));
  fs.writeFileSync(path.join(dir, 'scan_finding_queue.json'), JSON.stringify(empty ? [] : queue));
  return dir;
}
const output = (dir, extra = {}) => ({ host: 'aws', ai_file_paths: { folder: dir }, pluginStatus: [
  { id: '1020', name: 'AWS S3', status: 'ran' }, { id: '003', name: 'Port Scanner', status: 'skipped', reason: 'x' },
  { id: '1030', name: 'AWS IAM', status: 'timeout' }, { id: '1040', name: 'AWS EC2', status: 'error' }], ...extra });

test('full JSON whenever stdout is not a terminal, and on a terminal only with --json', () => {
  assert.equal(printsFullJson({ json: false, isTTY: undefined }), true);
  assert.equal(printsFullJson({ json: false, isTTY: false }), true);
  assert.equal(printsFullJson({ json: false, isTTY: true }), false);
  assert.equal(printsFullJson({ json: true, isTTY: true }), true);
});

test('--json is read by the scan parser, and is off by default', async () => {
  assert.equal((await parseArgs(['node', 'cli', 'scan', '--host', 'aws', '--json'])).json, true);
  assert.equal((await parseArgs(['node', 'cli', 'scan', '--host', 'aws'])).json, false);
});

test('findings are counted as the scan history counts them; a coverage gap is apart', async (t) => {
  const dir = hostFolder(t);
  const c = await countFindings(dir, 'aws');
  assert.equal(c.total, (await deriveFindingsCount(dir, 'aws')).count);
  assert.deepEqual([c.total, c.bySeverity.critical, c.bySeverity.high, c.bySeverity.medium, c.notChecked], [3, 1, 1, 1, 1]);
});

test('a row its check graded PASS is not a finding: apart, and never "with no severity"', async (t) => {
  // The shape Enterprise's cloud plugins write (1060, 1070, 1030; an AWS scan of 2026-12-27 held 20 of them).
  const more = [{ resource: 't1', severity: 'pass', issues: ['recovery is enabled'] }, { userName: 'u', severity: 'PASS', issues: [] }];
  const dir = hostFolder(t, { more });
  const c = await countFindings(dir, 'aws');
  assert.deepEqual([c.total, c.passRows, c.bySeverity.ungraded], [3, 2, 0]);
  assert.equal(c.total + c.passRows, (await deriveFindingsCount(dir, 'aws')).count, 'the history counts both');
  const text = (await scanSummaryLines([output(dir)])).join('\n');
  assert.match(text, /Findings: 3 \(1 critical, 1 high, 1 medium, 0 low, 0 info\)\n/);
  assert.match(text, /Checks that passed: 2 \(not findings; the total in the scan history includes them\)/);
  const odd = hostFolder(t, { more: [{ resource: 'z', severity: 'odd', issues: ['x'] }] });
  assert.match((await scanSummaryLines([output(odd)])).join('\n'), /Findings: 4 \(.*, 1 with no severity\)/);
});

test('every row the scan wrote is accounted for: findings, passed, could not be checked, not assessed', async (t) => {
  const more = [{ resource: 't1', severity: 'pass', issues: ['recovery is enabled'] },
    { resource: 'account', severity: 'INFO', issues: ['replication rules are not evaluated'], details: { deferredScope: true } },
    { resource: 'account', severity: 'INFO', issues: ['a boundary that is also a gap'], details: { deferredScope: true, evidenceGap: true } }];
  const dir = hostFolder(t, { more });
  const raw = JSON.parse(fs.readFileSync(path.join(dir, 'scan_conclusion_raw.json'), 'utf8'));
  const rows = shapeHostFindings('aws', raw, resolveFindingQueue(dir, raw)).length;
  const text = (await scanSummaryLines([output(dir)])).join('\n');
  const n = (re) => Number(text.match(re)?.[1] ?? NaN);
  const printed = [n(/Findings: (\d+)/), n(/Checks that passed: (\d+)/), n(/Could not be checked: (\d+)/), n(/Not assessed by this release: (\d+) item\(s\), listed in the reports/)];
  assert.deepEqual(printed, [3, 1, 2, 1]);
  assert.equal(printed.reduce((a, b) => a + b), rows);
});

test('the summary names plugins that timed out or failed, the findings and the files', async (t) => {
  const text = (await scanSummaryLines([output(hostFolder(t))])).join('\n');
  assert.match(text, /Hosts: 1 scanned, 0 not scanned/);
  assert.match(text, /Plugins: 1 ran, 1 skipped, 1 timed out, 1 failed/);
  assert.match(text, /1030 AWS IAM: timed out/);
  assert.match(text, /1040 AWS EC2: failed/);
  assert.match(text, /Findings: 3 \(1 critical, 1 high, 1 medium, 0 low, 0 info\)/);
  assert.match(text, /Could not be checked: 1 item/);
  assert.match(text, /Files in aws_20260101_000000: scan_conclusion_raw\.json, scan_finding_queue\.json/);
});

test('it gives no verdict and names no AI provider', async (t) => {
  const text = (await scanSummaryLines([output(hostFolder(t, { queue: [] }), { ai_status: 'skipped' })])).join('\n');
  assert.doesNotMatch(text, /\b(clean|secure|safe|pass(ed)?|compliant|no issues|OpenAI|Claude|Ollama|model)\b/i);
});

test('an unreadable result is "not counted", never 0 findings', async (t) => {
  const dir = hostFolder(t); fs.writeFileSync(path.join(dir, 'scan_conclusion_raw.json'), '{');
  const text = (await scanSummaryLines([output(dir), output(null)])).join('\n');
  assert.equal(text.match(/Findings: not counted/g).length, 2);
  assert.doesNotMatch(text, /Findings: 0/);
});

test('a host that was not scanned is counted and named; control characters do not reach the terminal', async (t) => {
  const text = (await scanSummaryLines([output(hostFolder(t)), { host: 'x.invalid', error: 'refused\u001b[2J\nnow' }])).join('\n');
  assert.match(text, /Hosts: 1 scanned, 1 not scanned/);
  assert.match(text, /x\.invalid\n  Not scanned: refused \[2J now/);
  assert.equal(text.includes('\u001b'), false);
});

test('a host that gave no answer is never "0 findings": its own line, and apart in the header', async (t) => {
  const quiet = { ...output(hostFolder(t, { up: false, empty: true })), host: '203.0.113.9' };
  const text = (await scanSummaryLines([output(hostFolder(t)), quiet])).join('\n');
  assert.match(text, /Hosts: 1 scanned, 1 with no answer, 0 not scanned/);
  assert.match(text, /203\.0\.113\.9\n  Host: No answer \[2J here\n/);
  assert.match(text, /Findings: none recorded\. The scan saw no evidence the host is up, so this is not a result for the host\./);
  assert.doesNotMatch(text, /Findings: 0/);
});

test('a cloud account that returned nothing is described as an account, not as a host that is down', async (t) => {
  const text = (await scanSummaryLines([output(hostFolder(t, { up: false, empty: true }))])).join('\n');
  assert.match(text, /Findings: none recorded\. No plugin got a result from the cloud account, so this is not a result for it\./);
  assert.doesNotMatch(text, /Findings: 0|evidence the host is up/);
});

test('findings recorded on a host that gave no answer are still counted, with the caveat beside them', async (t) => {
  const text = (await scanSummaryLines([{ ...output(hostFolder(t, { up: false })), host: '203.0.113.9' }])).join('\n');
  assert.match(text, /Findings: 3 \(1 critical/);
  assert.match(text, /The scan saw no evidence the host is up, so this is not a full result for the host\./);
});

test('no plugin ran: findings are "not counted", never 0', async (t) => {
  const dir = hostFolder(t, { empty: true });
  const skipped = [{ id: '1020', name: 'AWS S3', status: 'skipped' }, { id: '1030', name: 'AWS IAM', status: 'timeout' }];
  const text = (await scanSummaryLines([output(dir, { pluginStatus: skipped }), output(dir, { pluginStatus: [] })])).join('\n');
  assert.match(text, /Findings: not counted \(no plugin ran to completion\)/);
  assert.match(text, /Findings: not counted \(no record of which plugins ran\)/);
  assert.doesNotMatch(text, /Findings: 0/);
});

// What Enterprise's utils/cloud_conclusion.mjs writes for a cloud account: a total of its own, "Top risks", an advisory.
const REGIONS = '2 enabled region(s) were not scanned: eu-west-1, eu-west-2.';
const CLOUD = { summary: `Cloud scan (AWS): 174 findings — 11 CRITICAL · 53 HIGH. Top risks: [1020] a ; [1030] b (+62 more). ⚠ ${REGIONS}`,
  cloudFindingsSummary: { aws: { counts: { CRITICAL: 11, HIGH: 53 } }, _incompleteCoverage: { text: REGIONS } } };

test('a cloud account that answered: one total, no "Top risks", and the regions that were not scanned are still said', async (t) => {
  const text = (await scanSummaryLines([output(hostFolder(t, { result: CLOUD }))])).join('\n');
  assert.equal(text.match(/\d+ findings|Findings: \d+/g).length, 1);
  assert.doesNotMatch(text, /Top risks|174/);
  assert.match(text, /aws\n  Coverage: 2 enabled region\(s\) were not scanned: eu-west-1, eu-west-2\.\n/);
  const whole = { ...CLOUD, cloudFindingsSummary: { aws: { counts: {} } } };
  assert.doesNotMatch((await scanSummaryLines([output(hostFolder(t, { result: whole }))])).join('\n'), /Coverage:|Account:/);
});

test('a cloud account: the scan\'s line is printed when there was no answer, or when its own summary could not be built', async (t) => {
  const line = async (o) => (await scanSummaryLines([output(hostFolder(t, o))])).join('\n');
  assert.match(await line({ up: false, empty: true, result: { summary: 'Cloud scan (AWS): no cloud plugin results were available' } }), /  Account: Cloud scan \(AWS\): no cloud/);
  assert.match(await line({ result: { summary: 'Cloud scan (AWS): coverage UNVERIFIED — the findings summary could not be built (x).' } }), /  Account: Cloud scan \(AWS\): coverage UNVERIFIED/);
});

test('contrast: a host that answered, with plugins run and nothing found, reads 0', async (t) => {
  const text = (await scanSummaryLines([{ ...output(hostFolder(t, { empty: true })), host: '127.0.0.1' }])).join('\n');
  assert.match(text, /Hosts: 1 scanned, 0 not scanned/);
  assert.match(text, /  Host: Host is UP\n/);
  assert.match(text, /Findings: 0 \(0 critical/);
});

const drive = (t, extra, hook, host = '127.0.0.1') => {
  const d = tmp(t);
  const env = { ...process.env, HOME: d, NSA_ALLOW_ALL_HOSTS: '1', NSAUDITOR_LICENSE_KEY: 'not-a-licence', AI_ENABLED: '' };
  const code = `process.argv = [process.argv[0], 'driver', 'scan', '--host', ${JSON.stringify(host)}, '--plugins', '001', '--out', ${JSON.stringify(path.join(d, 'out'))}, ...${JSON.stringify(extra)}];
    const { main } = await import(${JSON.stringify(CLI)}); await main(${JSON.stringify(hook)});`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { cwd: d, env: withNoDotenv(env), encoding: 'utf8', timeout: 60_000 });
  assert.equal(r.status, 0, r.stderr.slice(-800));
  return r.stdout;
};
const jsonOf = (s) => JSON.parse(s.slice(s.indexOf('{\n  "host"')).split('\n}\n')[0] + '\n}');

test('driven, stdout a pipe: the full JSON and no summary', (t) => {
  const s = drive(t, [], {});
  assert.equal(jsonOf(s).host, '127.0.0.1');
  assert.doesNotMatch(s, /=== Scan summary ===/);
});
test('driven, stdout a terminal: the summary and no JSON; with --json, the JSON', (t) => {
  const s = drive(t, [], { stdoutIsTTY: true });
  assert.match(s, /=== Scan summary ===\nHosts: 1 scanned, 0 not scanned/);
  assert.equal(s.includes('{\n  "host"'), false);
  assert.equal(jsonOf(drive(t, ['--json'], { stdoutIsTTY: true })).host, '127.0.0.1');
});
test('driven: an address where nothing answers (TEST-NET-3) is not "0 findings"', (t) => {
  const s = drive(t, [], { stdoutIsTTY: true }, '203.0.113.9');
  assert.match(s, /Hosts: 0 scanned, 1 with no answer, 0 not scanned/);
  assert.match(s, /Host: No evidence the host is up/);
  assert.match(s, /Findings: none recorded\./);
  assert.doesNotMatch(s, /Findings: 0/);
});
