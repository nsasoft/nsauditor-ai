// G-76 COMMIT 2 — THE MARKDOWN SAYS A TLS-CERTIFICATE AUDIT (040) THAT DID NOT RUN WAS NOT TESTED (EE VERDICT-v432 Q3,
// R8 + R9; VERDICT-v433 C1; the architect's rulings of 2026-11-28 on R8's error reason (1a-1d) and R9's scope (2a-2c)).
//
// Commit 1 made a 040 run that did not return a NOT TESTED row in the conclusion. Both Markdown writers (the CLI's
// `--output-format md` and scan_host's `markdown`) read no such row: under a timed-out 040 the report said "Security
// findings: 0" with the port's service "unknown" and nothing more — the 1.2.0 false clean on the customer's face (v433
// G1). 040 joins the manifest reader the DNS-security audit (060) already uses (utils/service_flags.mjs HOST_AUDITS), so a
// 040 whose status is timeout, error or skipped prints "TLS-certificate audit (040) not tested: <host> — <the MANIFEST's
// reason>", one rule for every entry. A 040 the scan_host deadline never started prints SCAN_HOST_NOT_STARTED_REASON —
// the manifest's reason for it — never a plugin timeout. For `error`, the JSON row prints a code (EOTHER, or the message
// when the whole of it is code-shaped) while this line prints the manifest's reason: the thrown message after
// scrubThrown, through escapeCell.
//
// R9: every plugin id the Scope line names in parentheses has a NOT TESTED path, derived from the labels and DRIVEN
// through the real manager, the real concluder and the real writer — except the one declared absence (050, B30).
//
// FOURTH QUADRANT FIRST: a 040 that RAN adds no line, on both writers.
import './helpers/resolver_follows_dns_stubs.mjs'; // 060 asks a Resolver of its own (Community 1.8.2): the dns.promises stubs below still answer it
import './helpers/no_operator_home.mjs';   // FIRST: the MCP call log is computed from homedir() at load
import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import { test, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import tlsCert from '../plugins/040_tls_cert_auditor.mjs';
import concluder from '../plugins/result_concluder.mjs';
import PluginManager, { SCAN_HOST_NOT_STARTED_REASON } from '../plugin_manager.mjs';
import { buildMarkdownReport } from '../utils/report_md.mjs';
import { HOST_AUDITS, SERVICE_FLAGS } from '../utils/service_flags.mjs';
import { handleScanHost, _setPluginManager, _setValidateHost, SCAN_HOST_CALL_RESERVE_MS } from '../mcp_server.mjs';

const HOST = '127.0.0.1';
const LINE_040 = /^- \*\*TLS-certificate audit \(040\) not tested:\*\* (.+?) — (.+)$/m;
const ANY_040 = /TLS-certificate audit \(040\) not tested/;
const PLUGINS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'plugins');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** The writer's escapeCell, restated: the markdown prints a reason with its active characters escaped. */
const esc = (v) => String(v).replace(/[\r\n]+/g, ' ').replace(/[\\`*_[\]<>!|~]/g, (c) => `\\${c}`);
const listen = (server) => new Promise((r) => server.listen(0, HOST, () => r(server.address().port)));

async function refusedPort() {
  const server = net.createServer();
  const port = await listen(server);
  await new Promise((r) => server.close(r));
  return port;
}
async function silentPort(t) { // accepts, never writes: the handshake waits for 040's own 8 s timer
  const sockets = new Set();
  const server = net.createServer((s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); s.on('error', () => {}); });
  const port = await listen(server);
  t.after(() => { for (const s of sockets) s.destroy(); server.close(); });
  return port;
}
/** A plugin that says the host is up, so 040's `host: "up"` gate opens. */
const hostUp = { id: '9401', name: 'Host Up Stub', priority: 10, requirements: {}, runStrategy: 'single', run: async () => ({ up: true, data: [] }) };
/** The REAL 040 aimed at the given ports (run() reads this.ports under runStrategy "single"). */
const tls040 = (ports, extra = {}) => ({ ...tlsCert, ports, ...extra });
const manager = (plugins) => PluginManager.create({ plugins: [...plugins, concluder] });
/** The CLI's writer, called as cli.mjs calls it: the run's manifest and results beside the conclusion. */
const cliMd = (out) => buildMarkdownReport({ host: HOST, conclusion: out.conclusion, manifest: out.manifest ?? [], results: out.results });
const at040 = (manifest) => manifest.find((m) => String(m.id) === '040');

async function scanHost(plugins, { wall } = {}) {
  if (wall === undefined) delete process.env.SCAN_HOST_WALL_MS; else process.env.SCAN_HOST_WALL_MS = String(wall);
  _setValidateHost(async (h) => h);
  _setPluginManager(await manager(plugins));
  return handleScanHost({ host: HOST });
}
afterEach(() => { _setValidateHost(null); _setPluginManager(null); delete process.env.SCAN_HOST_WALL_MS; });

// ── R8, FOURTH QUADRANT FIRST: a 040 that RAN adds no line ─────────────────────────────────────────────────────────────
test('(R8, first) a 040 that RAN adds no not-tested line — the CLI writer', async () => {
  const out = await (await manager([hostUp, tls040([await refusedPort()])])).run(HOST, 'all');
  assert.equal(at040(out.manifest)?.status, 'ran', 'positive control: 040 ran (a returned all-refused run is measured)');
  assert.doesNotMatch(cliMd(out), ANY_040);
});

test('(R8, first) a 040 that RAN adds no not-tested line — the scan_host writer', async () => {
  const res = await scanHost([hostUp, tls040([await refusedPort()])]);
  assert.equal(at040(res.manifest)?.status, 'ran', 'positive control: 040 ran');
  assert.doesNotMatch(res.markdown, ANY_040);
});

// ── R8: timeout, not started, skipped, error ───────────────────────────────────────────────────────────────────────────
test('(R8) a 040 the manager TIMED OUT: both writers print the line with the manifest\'s reason, verbatim', async (t) => {
  const port = await silentPort(t);
  const out = await (await manager([hostUp, tls040([port], { timeoutMs: 200 })])).run(HOST, 'all');
  const cliEntry = at040(out.manifest);
  assert.equal(cliEntry?.status, 'timeout');
  assert.match(cliEntry.reason, /timed out after 200ms$/, 'the manager\'s own words, with its N');
  const cli = LINE_040.exec(cliMd(out));
  assert.deepEqual([cli?.[1], cli?.[2]], [HOST, esc(cliEntry.reason)], 'the CLI writer');

  const res = await scanHost([hostUp, tls040([port], { timeoutMs: 200 })]);
  const mcpEntry = at040(res.manifest);
  assert.equal(mcpEntry?.status, 'timeout');
  const mcp = LINE_040.exec(res.markdown);
  assert.deepEqual([mcp?.[1], mcp?.[2]], [HOST, esc(mcpEntry.reason)], 'the scan_host writer');
  assert.equal(res.markdown.split('\n').filter((l) => ANY_040.test(l)).length, 1, 'one line, not one per port');
});

test('(R8) a 040 the scan_host deadline NEVER STARTED prints the not-started reason, never a plugin timeout', async () => {
  const slow = { id: '9402', name: 'Slow Stub', priority: 20, requirements: {}, runStrategy: 'single', run: async () => { await sleep(3000); return { up: true, data: [] }; } };
  const res = await scanHost([hostUp, slow, tls040([await refusedPort()])], { wall: SCAN_HOST_CALL_RESERVE_MS + 400 });
  assert.ok(res.callWall?.notStarted.includes('040'), 'positive control: the deadline stopped 040 before it started');
  assert.deepEqual([at040(res.manifest)?.status, at040(res.manifest)?.reason], ['timeout', SCAN_HOST_NOT_STARTED_REASON]);
  const m = LINE_040.exec(res.markdown);
  assert.deepEqual([m?.[1], m?.[2]], [HOST, esc(SCAN_HOST_NOT_STARTED_REASON)], 'the manifest\'s reason, as escapeCell prints it');
  assert.doesNotMatch(m[2], /timed out after/, 'a plugin that never started did not time out');
});

test('(R8, 1d) a 040 the REAL manager gate-skipped (no evidence the host is up): the line carries the manager\'s reason', async () => {
  const out = await (await manager([tls040([await refusedPort()])])).run(HOST, 'all');
  const entry = at040(out.manifest);
  assert.deepEqual([entry?.status, entry?.reason], ['skipped', 'no evidence the host is up'], 'the manager wrote the skip');
  const cli = LINE_040.exec(cliMd(out));
  assert.deepEqual([cli?.[1], cli?.[2]], [HOST, esc(entry.reason)], 'the CLI writer');
  assert.equal(cli[0], '- **TLS-certificate audit (040) not tested:** 127.0.0.1 — no evidence the host is up', 'the line as printed');
  const res = await scanHost([tls040([await refusedPort()])]);
  assert.equal(LINE_040.exec(res.markdown)?.[0], cli[0], 'the scan_host writer prints the same line');
});

// 1a: an error reason is the thrown message (after scrubThrown), printed through escapeCell — for EVERY HOST_AUDITS entry.
const HOSTILE = 'line one\nline two | a `tick` and [a link](http://evil.example/x) <b>';
for (const { id, check } of HOST_AUDITS) {
  test(`(R8, 1a) ${check}: an ERROR whose message carries a newline, a pipe, a backtick and a link prints ONE escaped line`, async () => {
    const file = fs.readdirSync(PLUGINS_DIR).find((f) => f.startsWith(`${id}_`));
    assert.ok(file, `HOST_AUDITS names ${id}, and no CE plugin file starts with "${id}_"`);
    const real = (await import(pathToFileURL(path.join(PLUGINS_DIR, file)).href)).default;
    const stub = { ...real, requirements: {}, run: async () => { throw new Error(HOSTILE); } };
    const out = await (await manager([stub])).run(HOST, 'all');
    const entry = out.manifest.find((m) => String(m.id) === id);
    assert.equal(entry?.status, 'error');
    assert.equal(entry.reason, HOSTILE, 'positive control: the manifest carries the hostile message whole');
    const md = cliMd(out);
    const lines = md.split('\n').filter((l) => l.includes(`${check} not tested`));
    assert.equal(lines.length, 1, 'one line — the newline did not split it');
    assert.equal(lines[0], `- **${check} not tested:** ${HOST} — line one line two \\| a \\\`tick\\\` and \\[a link\\](http://evil.example/x) \\<b\\>`);
    assert.equal(md.includes('line one\nline two'), false);
  });
}

// 1b: the PREMISE of the ruling and of R5 — a returned 040 run, every port failed, carries no top-level error or timedOut.
test('(R8, 1b) a REAL 040 run() over ports that all fail returns per-port records and no top-level error or timedOut', async () => {
  const ports = [await refusedPort(), await refusedPort()];
  const result = await tls040(ports).run(HOST, 0, {});
  assert.deepEqual(result.failedPorts.map((f) => f.port), ports, 'positive control: every port failed');
  assert.equal('error' in result, false, 'a top-level error would read as the manager\'s error envelope');
  assert.equal('timedOut' in result, false);
  const out = await (await manager([hostUp, tls040(ports)])).run(HOST, 'all');
  assert.equal(at040(out.manifest)?.status, 'ran', 'and the manager calls that run ran');
});

// ── C1: the timeout envelope from the REAL manager reaches 040's conclude() with its N ─────────────────────────────────
const neverReturns = (extra = {}) => tls040(tlsCert.ports, { requirements: {}, timeoutMs: 50, run: () => new Promise(() => {}), ...extra });
test('(C1) the REAL manager\'s run() timeout envelope gives 040\'s row the manager\'s N', async () => {
  const out = await (await manager([neverReturns()])).run(HOST, 'all');
  const envelope = out.results.find((r) => String(r.id) === '040')?.result;
  assert.equal(envelope?.timedOut, true, 'positive control: the manager timed it out');
  const [row] = tlsCert.conclude({ host: HOST, result: envelope });
  assert.equal(row.info, 'TLS certificate audit (040) not tested: timed out after 50ms');
  const evidence = out.conclusion?.result?.evidence ?? [];
  assert.ok(evidence.some((e) => e.info === row.info), 'the real concluder keeps the row');
});

test('(C1) the REAL manager\'s _runOne timeout envelope (probe_service\'s runner) gives the same row', async () => {
  const pm = await manager([]);
  const wrapped = await pm._runOne(neverReturns(), HOST, 0, {});
  assert.equal(wrapped.result?.timedOut, true, 'positive control: the manager timed it out');
  assert.equal(tlsCert.conclude({ host: HOST, result: wrapped.result })[0].info, 'TLS certificate audit (040) not tested: timed out after 50ms');
});

// ── R9: every plugin id the Scope line names has a NOT TESTED path ─────────────────────────────────────────────────────
// The ids are DERIVED from the Scope labels (the parenthesised three digits); each is DRIVEN: a stub carrying the real
// plugin's object (so the real adapter concludes it), run() never returning, a 50 ms budget, the real manager, the real
// concluder, the real writer. A "path" is a "<check> (<id>…) not tested:" line in that markdown.
// An id is the digits that OPEN a parenthesis, whatever follows them ("(040)", "(060; …)", "(040, …)"), three or four of them.
const scopeIds = () => [...new Set(SERVICE_FLAGS.flatMap((r) => [...String(r.label ?? '').matchAll(/\((\d{3,4})\b/g)].map((m) => m[1])))].sort();
// THE ONE DECLARED ABSENCE (B30, boarded beside B23; the architect's ruling 2 of 2026-11-28). Stated as the markdown
// READS it, from the drive (Z/g76-fix-c2-v367): not "out of scope". ⚠️ IT PINS A KNOWN FALSE CLEAN, not intended
// behaviour: the same defect class 040 leaves in this commit. When B30 gives 050 a path this leg goes red, and the repair
// is to DELETE the entry, never to restore the reading.
const NO_PATH = Object.freeze({
  '050': {
    said: 'a debug-endpoint audit (050) whose run did not return: the markdown reads "Security findings: 0", carries no line '
      + 'about 050, and lists 8080/tcp tribe-v2 as a service with status unknown',
    reads: [/^- \*\*Security findings:\*\* 0$/m, /^\| 8080 \| tcp \| tribe-v2 \|  \|  \| unknown \|$/m],
  },
});
async function driveNotReturned(id) {
  const file = fs.readdirSync(PLUGINS_DIR).find((f) => f.startsWith(`${id}_`));
  const real = file ? (await import(pathToFileURL(path.join(PLUGINS_DIR, file)).href)).default : { id, name: `Plugin ${id}` };
  const stub = { ...real, requirements: {}, timeoutMs: 50, run: () => new Promise(() => {}) };
  const out = await (await manager([stub])).run(HOST, 'all');
  return { out, md: cliMd(out) };
}
const pathLine = (id) => new RegExp(`^- \\*\\*[^\\n]*\\(${id}\\) not tested:\\*\\*`, 'm');

test('(R9, first) for every id the Scope line names, a manifest entry that RAN adds no not-tested line', () => {
  const ids = scopeIds();
  assert.ok(ids.length > 0, 'the derivation found ids');
  for (const id of ids) {
    const md = buildMarkdownReport({ host: HOST, conclusion: {}, manifest: [{ id, name: `Plugin ${id}`, status: 'ran', reason: null }] });
    assert.doesNotMatch(md, pathLine(id), id);
  }
});

test('(R9) the ids with a NOT TESTED path are exactly the ids the Scope line names in parentheses, minus the declared absence — driven, both ways', async () => {
  const ids = scopeIds();
  assert.ok(ids.length > 0, 'refuses an empty derivation');
  assert.ok(ids.includes('060'), 'positive control: 060 is among the derived ids');
  assert.ok(ids.includes('040'), 'and 040');
  for (const id of Object.keys(NO_PATH)) assert.ok(ids.includes(id), `the declared absence ${id} is still a Scope id`);
  const withPath = [];
  for (const id of ids) {
    const { out, md } = await driveNotReturned(id);
    assert.equal(out.manifest.find((m) => String(m.id) === id)?.status, 'timeout', `positive control: ${id} timed out`);
    if (pathLine(id).test(md)) withPath.push(id);
    else if (NO_PATH[id]) {
      for (const re of NO_PATH[id].reads) assert.match(md, re, NO_PATH[id].said);
      assert.deepEqual(md.split('\n').filter((l) => /not tested/i.test(l) && l.includes(`(${id}`)), [], NO_PATH[id].said);
    }
  }
  assert.deepEqual(withPath, ids.filter((id) => !(id in NO_PATH)), 'ids with a path == derived minus the declared set');
});

// ── THE CLI's OWN GLUE, driven once: the real CLI hands its writer the manifest for 040 too ────────────────────────────
const CLI = fileURLToPath(new URL('../cli.mjs', import.meta.url));
const STUB = fileURLToPath(new URL('./helpers/dns_nxdomain_stub.mjs', import.meta.url));
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-g76-c2-'));
after(() => fs.rmSync(WORK, { recursive: true, force: true }));

test('(R8) THE CLI\'s --output-format md: a 040 the gate skipped is NOT TESTED in the report it writes', async () => {
  const out = path.join(WORK, 'cli-skip');
  const env = { ...process.env, AI_ENABLED: 'false' };
  delete env.NODE_TEST_CONTEXT;
  let stderr = '';
  const code = await new Promise((resolve) => {
    const child = cp.spawn(process.execPath, ['--import', STUB, CLI, 'scan', '--host', '192.0.2.1', '--plugins', '040',
      '--output-format', 'md', '--out', out], { cwd: WORK, env: withNoDotenv(env), stdio: ['ignore', 'ignore', 'pipe'] });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('close', resolve);
  });
  const mdPath = path.join(out, 'scan_report.md');
  assert.ok(fs.existsSync(mdPath), `the Markdown report was written (exit ${code}): ${stderr.slice(-400)}`);
  const hostDir = fs.readdirSync(out).find((n) => /_\d{8}_\d{6}$/.test(n));
  const raw = JSON.parse(fs.readFileSync(path.join(out, hostDir, 'scan_conclusion_raw.json'), 'utf8'));
  assert.deepEqual((raw.pluginStatus ?? []).map((p) => [String(p.id), p.status]), [['040', 'skipped']],
    'positive control: the run requested 040 alone and the gate skipped it — no host-up plugin was pulled in');
  const m = LINE_040.exec(fs.readFileSync(mdPath, 'utf8'));
  assert.deepEqual([m?.[1], m?.[2]], ['192.0.2.1', 'no evidence the host is up']);
});
