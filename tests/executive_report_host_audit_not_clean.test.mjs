// B34 (EE VERDICT-v435 G1; ADDENDUM-1 S1-S5, ruled into G-76 by the operator 2026-11-28): the `report` page no longer
// reads as clean beside a host-level audit that did not complete. The architect's forced arm printed, on the cover, "No
// findings were recorded for the 1 hosts scanned in this run.", in Top Risks "No findings were recorded in this run." and
// for the host "No findings recorded for this host." — directly under a plugin-table row "TLS Certificate & Cipher
// Auditor | timeout | …". One lost handshake (a gap row) read "… this is not a clean result." on all three.
//
// S1: ONE rule in ONE place — hostAuditsNotCompleted (utils/service_flags.mjs): the HOST_AUDITS entries whose manifest
//     status is anything but `skipped` (R1). The md writer and this page both call it; neither holds a copy.
// S2: the host sentence names the audit(s) in HOST_AUDITS order and says it is not a clean result, once, with or without
//     gap rows; it points at the plugin table above it and does not repeat the reason (manifest text; B33).
// S3: the cover and Top Risks speak of the RUN: each audit named with the number of hosts it did not complete on —
//     DERIVED from the same per-host sets, pinned by two-host legs — and where to look (each host's plugin table).
// S4: fourth quadrant FIRST, green before the edit; the three sentences byte-equal to today's in the gap and no-gap
//     forms: (a) no entry / every entry ran; (b) skipped (060's IP decline, 040's host-up gate); (c) 050/007 timed out;
//     (d) a conclusion file with NO pluginStatus (pluginStatusRecorded false) over a run whose 040 timed out — nothing is
//     inferred from absence; (e) two hosts, the clean host's sentence byte-equal.
// S5: with findings nothing is added.
// Every fixture goes through the REAL manager (it writes the statuses: a declared budget times a stub out, a throw is an
// error, a {skipped} return is skipped), the REAL scanSingleHost (it writes the conclusion file) and the REAL `report`
// command (runReport, Pro), as tests/report_coverage_gaps.test.mjs drives it.
import './helpers/no_operator_dotenv.mjs';
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import concluder from '../plugins/result_concluder.mjs';
import PluginManager from '../plugin_manager.mjs';
import { scanSingleHost, runReport } from '../cli.mjs';
import { resolveCapabilities } from '../utils/capabilities.mjs';
import { newRunId, writeRunStart, finalizeRunRecord } from '../utils/run_record.mjs';
import { sealRunRecord } from '../utils/run_chain.mjs';
import { HOST_AUDITS } from '../utils/service_flags.mjs';

const A = '192.0.2.10'; // RFC 5737: scanSingleHost's target guard refuses a private address
const B = '192.0.2.11';
const START = '2026-11-28T10:00:00.000Z';
const KEEP = { out: process.env.SCAN_OUT_PATH, lic: process.env.NSAUDITOR_LICENSE_KEY, ai: process.env.OPENAI_OUT_PATH };
after(() => { for (const [k, v] of [['SCAN_OUT_PATH', KEEP.out], ['NSAUDITOR_LICENSE_KEY', KEEP.lic], ['OPENAI_OUT_PATH', KEEP.ai]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── Stubs: the manager writes every status itself ─────────────────────────────────────────────────────────────────────
const stub = (id, name, run, extra = {}) => ({ id, name, priority: 50, requirements: {}, runStrategy: 'single', run, ...extra });
const TLS = 'TLS Certificate & Cipher Auditor';
const DNS = 'DNS Security Auditor';
const ran = (id, name) => stub(id, name, async () => ({ up: true, data: [] }));
const timedOut = (id, name) => stub(id, name, async () => { await sleep(400); return { up: true, data: [] }; }, { timeoutMs: 40 });
const errored = (id, name) => stub(id, name, async () => { throw new Error('stub threw'); });
const skipped = (id, name, reason) => stub(id, name, async () => ({ up: false, skipped: true, reason }));
const IP_DECLINE = (h) => `DNS posture needs a domain name — ${h} is an IP address, which has no SPF, DMARC or NS records to audit`;
const GAP = stub('1120', 'Gap Stub', async () => ({ findings: [
  { severity: 'INFO', title: 'surface not read', description: 'd', details: { evidenceGap: true, gapOnly: true } }] }));
const FINDING = stub('1120', 'Finding Stub', async () => ({ findings: [{ severity: 'HIGH', title: 'counted finding', description: 'd' }] }));

// ── The real writers ──────────────────────────────────────────────────────────────────────────────────────────────────
const conclusionFiles = (root) => fs.readdirSync(root, { recursive: true }).map(String).filter((f) => f.endsWith('scan_conclusion_raw.json'));
const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
/** One run over the given hosts, each with its own stubs; the executive html of it (Pro). `strip`: delete pluginStatus
 *  from every conclusion file before the run is sealed — a record written before pluginStatus existed. `rewrite`
 *  ({ id: status }): after the manager's status is checked, set that entry's status in the conclusion file before the
 *  run is sealed — a status the manager does not write today (R2 a). */
async function page(hosts, { strip = false, rewrite = {}, expect = {} } = {}) {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-b34-'));
  process.env.SCAN_OUT_PATH = outRoot; process.env.NSAUDITOR_LICENSE_KEY = 'not-a-licence'; delete process.env.OPENAI_OUT_PATH;
  const runId = newRunId();
  await writeRunStart(outRoot, { runId, startedAt: START, hostsRequested: hosts.map((h) => h.host), pluginsRequested: ['040'],
    portsRequested: '443', tier: 'pro', ceVersion: '1.2.0', eeVersion: null, prevDigest: null });
  for (const h of hosts) {
    const pm = await PluginManager.create({ plugins: [...h.plugins, concluder] });
    const before = new Set(conclusionFiles(outRoot));
    await scanSingleHost(pm, h.host, 'all', { resolveEE: absent, runId }, 'basic');
    const made = conclusionFiles(outRoot).filter((f) => !before.has(f));
    assert.equal(made.length, 1, `scanSingleHost wrote one conclusion file for ${h.host}`);
    const file = path.join(outRoot, made[0]);
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const [id, status] of Object.entries(h.expect ?? {})) {
      assert.equal(j.pluginStatus?.find((p) => String(p?.id) === id)?.status, status, `positive control: the manager wrote ${id} ${status} for ${h.host}`);
    }
    for (const [id, status] of Object.entries(rewrite)) {
      const entry = j.pluginStatus?.find((p) => String(p?.id) === id);
      assert.ok(entry, `the conclusion file for ${h.host} carries a ${id} entry to rewrite`);
      entry.status = status;
    }
    if (strip) delete j.pluginStatus;
    if (strip || Object.keys(rewrite).length) fs.writeFileSync(file, JSON.stringify(j), 'utf8');
  }
  await finalizeRunRecord(outRoot, runId, { finishedAt: START });
  await sealRunRecord(outRoot, runId);
  const out = path.join(outRoot, 'exec.html');
  const rep = await runReport({ from: outRoot, format: 'executive', run: runId, out }, resolveCapabilities('pro'));
  assert.equal(rep.code, 0, rep.stderr);
  return fs.readFileSync(out, 'utf8');
}
const section = (h, id) => h.match(new RegExp(`<section id="${id}">[\\s\\S]*?</section>`))?.[0] ?? '';
const noFindings = (s) => s.match(/<p>No findings[\s\S]*?<\/p>/g) ?? [];
const one = (list, where) => { assert.equal(list.length, 1, `one "No findings" sentence in ${where}`); return list[0]; };
/** The three sentences: cover, Top Risks, and each host's (keyed by host name). */
const sentences = (h) => ({
  cover: one(noFindings(section(h, 'cover')), 'the cover'),
  top: one(noFindings(section(h, 'top-risks')), 'Top Risks'),
  host: Object.fromEntries([...h.matchAll(/<section class="host">\n<h3>([^ ]+) — [\s\S]*?<\/section>/g)]
    .map((m) => [m[1], one(noFindings(m[0]), `the ${m[1]} section`)])),
});

// ── The oracle: DECLARED, never computed from the renderer under test ────────────────────────────────────────────────
const GAP_TEXT = '1 coverage-gap row is listed in the appendix, declared by its producer to record a surface the scanner could not read';
const GAP_TEXT_HOST = '1 coverage-gap row is listed below, declared by its producer to record a surface the scanner could not read';
/** Today's sentences (CE fbf6833), verbatim. */
const TODAY = {
  'no-gap': { cover: (n) => `<p>No findings were recorded for the ${n} hosts scanned in this run.</p>`,
    top: '<p>No findings were recorded in this run.</p>', host: '<p>No findings recorded for this host.</p>' },
  gap: { cover: (n) => `<p>No findings were recorded for the ${n} hosts scanned in this run, and ${GAP_TEXT}: this is not a clean result.</p>`,
    top: `<p>No findings were recorded in this run, and ${GAP_TEXT}: this is not a clean result.</p>`,
    host: `<p>No findings were recorded for this host, and ${GAP_TEXT_HOST}: this is not a clean result.</p>` },
};
const WHERE_RUN = '(see the plugin table for each host in the appendix): this is not a clean result.</p>';
const WHERE_HOST_1 = '(see its row in the plugin table above): this is not a clean result.</p>';
const WHERE_HOST_N = '(see their rows in the plugin table above): this is not a clean result.</p>';
const C040 = 'the TLS-certificate audit (040)';
const C060 = 'the DNS-security audit (060)';
const assertToday = (h, form, n, hosts) => {
  const s = sentences(h);
  assert.equal(s.cover, TODAY[form].cover(n), 'cover');
  assert.equal(s.top, TODAY[form].top, 'Top Risks');
  for (const x of hosts) assert.equal(s.host[x], TODAY[form].host, `host ${x}`);
};
const FORMS = [['no-gap', []], ['gap', [GAP]]];

// ── S4, FOURTH QUADRANT FIRST: byte-equal to today's ─────────────────────────────────────────────────────────────────
for (const [form, extra] of FORMS) {
  test(`(S4 a, ${form}) no HOST_AUDITS entry: the three sentences are byte-equal to today's`, async () => {
    assertToday(await page([{ host: A, plugins: [ran('9401', 'Other Stub'), ...extra] }]), form, 1, [A]);
  });

  test(`(S4 a, ${form}) every HOST_AUDITS entry RAN: byte-equal`, async () => {
    const h = await page([{ host: A, plugins: [ran('040', TLS), ran('060', DNS), ...extra], expect: { '040': 'ran', '060': 'ran' } }]);
    assertToday(h, form, 1, [A]);
  });

  test(`(S4 b, ${form}) 060 SKIPPED (the IP-address decline) and 040 SKIPPED (its host-up gate): byte-equal`, async () => {
    const h = await page([{ host: A, plugins: [skipped('040', TLS, 'no evidence the host is up'), skipped('060', DNS, IP_DECLINE(A)), ...extra],
      expect: { '040': 'skipped', '060': 'skipped' } }]);
    assertToday(h, form, 1, [A]);
  });

  test(`(S4 c, ${form}) 050 timed out and 007 errored — outside HOST_AUDITS: byte-equal (B30, B23)`, async () => {
    assert.ok(!HOST_AUDITS.some((a) => a.id === '050' || a.id === '007'), 'premise');
    const h = await page([{ host: A, plugins: [timedOut('050', 'Debug Stub'), errored('007', 'SNMP Stub'), ...extra], expect: { '050': 'timeout', '007': 'error' } }]);
    assertToday(h, form, 1, [A]);
  });

  test(`(S4 d, ${form}) no pluginStatus in the conclusion file (pluginStatusRecorded false) over a run whose 040 timed out: byte-equal`, async () => {
    const h = await page([{ host: A, plugins: [timedOut('040', TLS), ...extra], expect: { '040': 'timeout' } }], { strip: true });
    assert.match(h, /No plugin status was recorded for this host\./, 'positive control: the page read no pluginStatus');
    assertToday(h, form, 1, [A]);
  });
}

test('(S4 e) two hosts, 040 timed out on A and ran on B: B\'s sentence is byte-equal to today\'s', async () => {
  const h = await page([{ host: A, plugins: [timedOut('040', TLS)], expect: { '040': 'timeout' } }, { host: B, plugins: [ran('040', TLS)], expect: { '040': 'ran' } }]);
  assert.equal(sentences(h).host[B], TODAY['no-gap'].host);
});

test('(S5) with a counted finding nothing is added: no "No findings" sentence and no "did not complete" anywhere', async () => {
  const h = await page([{ host: A, plugins: [timedOut('040', TLS), FINDING], expect: { '040': 'timeout' } }]);
  assert.match(section(h, 'top-risks'), /counted finding/, 'positive control: the finding is listed');
  assert.deepEqual(noFindings(h), []);
  assert.doesNotMatch(h, /did not complete/);
});

// ── S1, S2, S3 ────────────────────────────────────────────────────────────────────────────────────────────────────────
// R2 (b) (EE VERDICT-v436 G3): every leg that reads Top Risks reads the cover too, and every S2/S3 leg reads both, so
// the cover is asserted wherever Top Risks is (the two call the same function today; nothing in the suite said so).
/** The 040 TIMED OUT leg's three sentences, one host, no gap row — the ERRORED and `aborted` legs equal them. */
const T040 = {
  cover: `<p>No findings were recorded for the 1 hosts scanned in this run, and ${C040} did not complete on 1 host ${WHERE_RUN}`,
  top: `<p>No findings were recorded in this run, and ${C040} did not complete on 1 host ${WHERE_RUN}`,
  host: `<p>No findings were recorded for this host, and ${C040} did not complete ${WHERE_HOST_1}`,
};
const assertT040 = (s) => {
  assert.equal(s.cover, T040.cover, 'cover');
  assert.equal(s.top, T040.top, 'Top Risks');
  assert.equal(s.host[A], T040.host, `host ${A}`);
};

test('(S2, S3) 040 TIMED OUT, no gap row: the three sentences name it and say it is not a clean result', async () => {
  assertT040(sentences(await page([{ host: A, plugins: [timedOut('040', TLS)], expect: { '040': 'timeout' } }])));
});

test('(S2, S3) 040 ERRORED: the same three sentences', async () => {
  assertT040(sentences(await page([{ host: A, plugins: [errored('040', TLS)], expect: { '040': 'error' } }])));
});

// R2 (a) (EE VERDICT-v436 G2): the one-rule source leg below pins the IMPORT, not the rule — an allow-list of
// timeout/error put in front of hostAuditsNotCompleted on the page names neither HOST_AUDITS nor 'skipped' and passed
// every leg, because no page leg used another status. This one does: the real run's 040 entry, rewritten to `aborted`
// in the conclusion file (as S4 d rewrites it), reads exactly as TIMED OUT. It is green on landing; its proof is the
// mutant record (the page allow-list and the shared rule back to a status list, each red on this leg by name).
// R3 (EE VERDICT-v437 G1): ONE probe status is pinned by a list that names it — an allow-list of timeout, error AND
// aborted passed. So the leg runs over two: `aborted`, and a token no status list would carry. Each has its own
// positive control (its table cell on the page, no timeout cell left).
for (const status of ['aborted', 'zz-no-list-names-this']) {
  test(`(R2 a, ${status}) 040 with a status the manager does not write today (rewritten in the conclusion file): the TIMED OUT leg's three sentences`, async () => {
    const h = await page([{ host: A, plugins: [timedOut('040', TLS)], expect: { '040': 'timeout' } }], { rewrite: { '040': status } });
    assert.ok(h.includes(`<td>${TLS.replace('&', '&amp;')}</td>\n<td>${status}</td>`), `positive control: the page read the rewritten status ${status}`);
    assert.ok(!h.includes('<td>timeout</td>'), 'positive control: no timeout status is left on the page');
    assertT040(sentences(h));
  });
}

test('(S2, S3) 040 timed out WITH a gap row: both named, "not a clean result" ONCE in each sentence', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('040', TLS), GAP], expect: { '040': 'timeout' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 1 hosts scanned in this run, ${GAP_TEXT}, and ${C040} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, ${GAP_TEXT}, and ${C040} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.host[A], `<p>No findings were recorded for this host, ${GAP_TEXT_HOST}, and ${C040} did not complete ${WHERE_HOST_1}`);
  for (const x of [s.cover, s.top, s.host[A]]) assert.equal(x.match(/not a clean result/g).length, 1);
});

test('(S2, S3) 060 TIMED OUT: the DNS-security audit is named', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('060', DNS)], expect: { '060': 'timeout' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 1 hosts scanned in this run, and ${C060} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, and ${C060} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.host[A], `<p>No findings were recorded for this host, and ${C060} did not complete ${WHERE_HOST_1}`);
});

test('(S2, S3) 040 timed out AND 060 errored on one host: both named in HOST_AUDITS order, each with its host count', async () => {
  const s = sentences(await page([{ host: A, plugins: [errored('060', DNS), timedOut('040', TLS)], expect: { '040': 'timeout', '060': 'error' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 1 hosts scanned in this run, and ${C040} did not complete on 1 host and ${C060} on 1 host ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, and ${C040} did not complete on 1 host and ${C060} on 1 host ${WHERE_RUN}`);
  assert.equal(s.host[A], `<p>No findings were recorded for this host, and ${C040} and ${C060} did not complete ${WHERE_HOST_N}`);
});

test('(S2 × S4 b) 040 timed out beside 060 SKIPPED — the IP-target case: only 040 is named', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('040', TLS), skipped('060', DNS, IP_DECLINE(A))], expect: { '040': 'timeout', '060': 'skipped' } }]));
  assertT040(s);
});

test('(S3, two hosts) 040 timed out on A only: the RUN sentences say 1 host; A is named, B reads as today', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('040', TLS)], expect: { '040': 'timeout' } }, { host: B, plugins: [ran('040', TLS)], expect: { '040': 'ran' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 2 hosts scanned in this run, and ${C040} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, and ${C040} did not complete on 1 host ${WHERE_RUN}`);
  assert.equal(s.host[A], `<p>No findings were recorded for this host, and ${C040} did not complete ${WHERE_HOST_1}`);
  assert.equal(s.host[B], TODAY['no-gap'].host);
});

test('(S3, two hosts) 040 timed out on BOTH: the count is derived — 2 hosts', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('040', TLS)], expect: { '040': 'timeout' } }, { host: B, plugins: [errored('040', TLS)], expect: { '040': 'error' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 2 hosts scanned in this run, and ${C040} did not complete on 2 hosts ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, and ${C040} did not complete on 2 hosts ${WHERE_RUN}`);
  for (const x of [A, B]) assert.equal(s.host[x], `<p>No findings were recorded for this host, and ${C040} did not complete ${WHERE_HOST_1}`);
});

test('(S3, two hosts) 040 timed out on A and 060 on B: each audit with its own count; each host names only its own', async () => {
  const s = sentences(await page([{ host: A, plugins: [timedOut('040', TLS), ran('060', DNS)], expect: { '040': 'timeout' } }, { host: B, plugins: [ran('040', TLS), timedOut('060', DNS)], expect: { '060': 'timeout' } }]));
  assert.equal(s.cover, `<p>No findings were recorded for the 2 hosts scanned in this run, and ${C040} did not complete on 1 host and ${C060} on 1 host ${WHERE_RUN}`);
  assert.equal(s.top, `<p>No findings were recorded in this run, and ${C040} did not complete on 1 host and ${C060} on 1 host ${WHERE_RUN}`);
  assert.equal(s.host[A], `<p>No findings were recorded for this host, and ${C040} did not complete ${WHERE_HOST_1}`);
  assert.equal(s.host[B], `<p>No findings were recorded for this host, and ${C060} did not complete ${WHERE_HOST_1}`);
});

// ── S1: one rule, one place ───────────────────────────────────────────────────────────────────────────────────────────
test('(S1) hostAuditsNotCompleted: every status but skipped, in HOST_AUDITS order, entries outside HOST_AUDITS ignored', async () => {
  const { hostAuditsNotCompleted } = await import('../utils/service_flags.mjs'); // dynamic: this file loads before the rule exists
  assert.equal(typeof hostAuditsNotCompleted, 'function', 'the rule is exported');
  const e = (id, status) => ({ id, status, reason: 'r' });
  assert.deepEqual(hostAuditsNotCompleted([e('060', 'error'), e('040', 'timeout')]).map((a) => a.id), ['040', '060']);
  assert.deepEqual(hostAuditsNotCompleted([e('040', 'aborted'), e('060', 'skipped')]).map((a) => a.id), ['040']);
  assert.deepEqual(hostAuditsNotCompleted([e('040', 'ran'), e('050', 'timeout'), e('060', 'skipped')]), []);
  assert.deepEqual(hostAuditsNotCompleted(undefined), []);
});

test('(S1) neither writer holds a copy of the rule: each imports hostAuditsNotCompleted and names no HOST_AUDITS, no status', () => {
  const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'utils');
  for (const f of ['report_md.mjs', 'executive_report.mjs']) {
    const src = fs.readFileSync(path.join(dir, f), 'utf8');
    assert.match(src, /^import \{[^}]*\bhostAuditsNotCompleted\b[^}]*\} from '\.\/service_flags\.mjs';$/m, `${f} imports the rule`);
    assert.match(src, /\bhostAuditsNotCompleted\(/, `${f} calls the rule`);
    assert.doesNotMatch(src, /\bHOST_AUDITS\b/, `${f} reads no HOST_AUDITS of its own`);
    assert.doesNotMatch(src, /['"]skipped['"]/, `${f} names no status to compare against`);
  }
});
