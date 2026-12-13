import './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';   // FIRST: this file imports cli.mjs
// tests/ai_cve_check_drive.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (eo) THE CHECK, DRIVEN THROUGH THE REAL AI STAGE. The real scanSingleHost runs with a stand-in plugin manager,
// Enterprise held out (the intelligence block is set on the conclusion, as the Enterprise hook sets it), and a local
// server standing in for an OpenAI-compatible provider (AI_PROVIDER=ollama) that answers with the text each case sets.
// Asserted on the ARTIFACTS a reader opens (scan_response_ai.txt, .html, .json) and on the value the CLI prints
// (`ai_conclusion`), never on the check's return object alone. Those are every surface the AI text reaches: no MCP tool,
// report or Enterprise reader takes it (traced 2026-12-13).
// FOURTH QUADRANT FIRST: a response that names no CVE id leaves every surface as it was before the check existed.
// STATED LIMIT: the Claude and OpenAI request shapes are not driven; the check runs after all three provider branches
// have set the text, on the same variable.
// ─────────────────────────────────────────────────────────────────────────────
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
const SAVED = {};
const ENV = { AI_ENABLED: 'true', AI_PROVIDER: 'ollama', OPENAI_REDACT: undefined, CONFIDENTIAL_KEYWORDS: undefined,
  NSAUDITOR_LICENSE_KEY: 'not-a-licence', OPENAI_OUT_PATH: undefined, NSA_AI_TIMEOUT_MS: '20000' };
const MARK = '[not a scan finding]';
let server; let answer = ''; let bodies = []; let scanSingleHost;

before(async () => {
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      bodies.push(body);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: 'stand-in', object: 'chat.completion', created: 0, model: 'stand-in',
        choices: [{ index: 0, message: { role: 'assistant', content: answer }, finish_reason: 'stop' }] }));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  for (const k of [...Object.keys(ENV), 'OLLAMA_BASE_URL', 'SCAN_OUT_PATH']) SAVED[k] = process.env[k];
  for (const [k, v] of Object.entries(ENV)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  process.env.OLLAMA_BASE_URL = `http://127.0.0.1:${server.address().port}/v1`;
  process.env.SCAN_OUT_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-ai-cve-check-'));
  ({ scanSingleHost } = await import('../cli.mjs'));
});
after(async () => {
  await new Promise((r) => server.close(r));
  for (const [k, v] of Object.entries(SAVED)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
});

// The block as the Enterprise hook sets it, and the queue it was built from. The check reads the QUEUE (the ids the engine
// attributed), never the block's text: CVE-2099-0001 below is in the block, in a target's service name, and is no finding.
const BLOCK = '## Intelligence Enrichment (NSAuditor AI Pro)\n\n### CVE-2021-44228 — [target-1]:8080 (http CVE-2099-0001)\n- **CVEs:** CVE-2021-44228\n' +
  '### [COVERAGE GAP] cve_listed_without_version — [target-1]/443/https/Apache/2.4.58 (CVE-2025-3891)';
const QUEUE = [
  { category: 'CVE', status: 'UNVERIFIED', severity: 'CRITICAL', title: 'CVE-2021-44228 — [target-1]:8080',
    target: { host: 'h', port: 8080, service: 'http CVE-2099-0001' }, evidence: { cve: ['CVE-2021-44228'], raw: {} } },
  { category: 'CVE', status: 'UNVERIFIED', severity: 'INFO', title: '[COVERAGE GAP] cve_listed_without_version (CVE-2025-3891)',
    target: { host: 'h', port: 443, service: 'https' },
    evidence: { cve: [], raw: { gapClass: 'cve_listed_without_version', cveId: 'CVE-2025-3891' } } },
];
const pmWith = ({ enrichedPrompt = null, queue = null, banner = 'nginx' } = {}) => ({
  run: async () => ({ results: [], manifest: [],
    conclusion: { result: { summary: 'Host is UP', host: {}, services: [{ port: 21, banner }], evidence: [{ info: 'peer answered' }],
      ...(enrichedPrompt ? { eeEnrichment: { enrichedPrompt, queue } } : {}) } } }),
});
const runDir = (host) => {
  const d = fs.readdirSync(process.env.SCAN_OUT_PATH).filter((x) => x.startsWith(host.replace(/\./g, '_')) || x.includes(host));
  assert.equal(d.length, 1, `expected one run directory for ${host}, found ${d}`);
  return path.join(process.env.SCAN_OUT_PATH, d[0]);
};
const read = (dir, f) => fs.readFileSync(path.join(dir, f), 'utf8');
const conclusionOf = (txt) => txt.slice(txt.indexOf('==== ') ).split('\n').slice(1).join('\n');

test('(first) a response that names NO CVE id: every surface is what it was before the check', async () => {
  answer = '## Executive Summary\n- **OS (from scan): Unknown**\n\nNo CVE was matched; see the Leads table.';
  bodies = [];
  const host = '203.0.113.120';
  const out = await scanSingleHost(pmWith({ enrichedPrompt: BLOCK, queue: QUEUE }), host, 'all', { resolveEE: absent }, 'pro');
  const dir = runDir(host);
  assert.equal(conclusionOf(read(dir, 'scan_response_ai.txt')), answer, 'the TXT conclusion is the response, byte for byte');
  assert.doesNotMatch(read(dir, 'scan_response_ai.txt'), /NSAuditor check/);
  assert.doesNotMatch(read(dir, 'scan_response_ai.html'), /NSAuditor check|not a scan finding/);
  const json = JSON.parse(read(dir, 'scan_response_ai.json'));
  assert.equal(json.nsauditorMeta?.cveCheck, undefined, 'no cveCheck record when the response names no id');
  assert.equal(out.ai_conclusion, answer);
});

test('an id the scan holds is kept; an id it does not is marked on every surface, counted, and noticed', async () => {
  answer = [
    '## Detailed Vulnerability Analysis',
    '| Vulnerability | Affected Asset/Port | Severity | CVSS v3.1 | CVE ID | Evidence |',
    '|---|---|---|---|---|---|',
    '| ProFTPD mod_copy | tcp/21 | Critical | 10.0 | CVE-2015-3306 | `220 ProFTPD 1.3.4b Server` |',
    '| Log4Shell | tcp/8080 | Critical | 10.0 | CVE-2021-44228 | `Server: x` |',
  ].join('\n');
  bodies = [];
  const host = '203.0.113.121';
  const out = await scanSingleHost(pmWith({ enrichedPrompt: BLOCK, queue: QUEUE }), host, 'all', { resolveEE: absent }, 'pro');
  const dir = runDir(host);

  const txt = read(dir, 'scan_response_ai.txt');
  assert.ok(txt.includes(`| CVE-2015-3306 ${MARK} |`), 'TXT: the id the scan does not hold is marked in its cell');
  assert.ok(txt.includes('| CVE-2021-44228 |'), 'TXT: the id the scan holds is untouched');
  assert.match(txt, /NSAuditor check \(not written by the model\): this response names 1 CVE id that is not among this scan's CVE findings: CVE-2015-3306 \[not a scan finding\]\./);
  assert.ok(txt.indexOf('NSAuditor check') < txt.indexOf('| ProFTPD'), 'TXT: the notice is above the table');

  const html = read(dir, 'scan_response_ai.html');
  assert.match(html, /<span class="cve-unverified"[^>]*>CVE-2015-3306 <sup>not a scan finding<\/sup><\/span>/,
    'HTML: the marked id renders as not a scan finding');
  assert.doesNotMatch(html, /class="cve-verified"[^>]*>CVE-2015-3306</, 'HTML: the marked id is NOT styled verified');
  assert.doesNotMatch(html, /\[not a scan finding\]/, 'HTML: the bracket mark is rendered, not shown raw');
  assert.match(html, /class="cve-verified" href="https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-2021-44228"/,
    'HTML: the id the scan holds still links to NVD');
  assert.match(html, /NSAuditor check \(not written by the model\)/, 'HTML: the notice');

  const json = JSON.parse(read(dir, 'scan_response_ai.json'));
  assert.deepEqual(json.nsauditorMeta.cveCheck,
    { engineCveIds: 1, responseCveIds: ['CVE-2015-3306', 'CVE-2021-44228'], notScanFindings: ['CVE-2015-3306'],
      listedNotAttributed: [], modelMarksRemoved: 0 });
  assert.equal(json.choices[0].message.content, answer, 'JSON: the provider response stays the record of what the model said');

  assert.ok(out.ai_conclusion.includes(`CVE-2015-3306 ${MARK}`), 'the printed ai_conclusion carries the mark');
  assert.match(out.ai_conclusion, /^> NSAuditor check/, 'and the notice');
});

test('a scan with NO CVE findings: every id is marked and the notice says the scan had none', async () => {
  answer = 'Confirmed: CVE-2015-3306 and MiniUPnPd CVE-2019-12107/12108.';
  bodies = [];
  const host = '203.0.113.122';
  const out = await scanSingleHost(pmWith(), host, 'all', { resolveEE: absent }, 'basic');
  const dir = runDir(host);
  const txt = read(dir, 'scan_response_ai.txt');
  for (const id of ['CVE-2015-3306', 'CVE-2019-12107', 'CVE-2019-12108']) assert.ok(txt.includes(`${id} ${MARK}`), id);
  assert.match(txt, /names 3 CVE ids that are not among this scan's CVE findings/);
  assert.match(txt, /This scan has no CVE findings/);
  assert.equal(JSON.parse(read(dir, 'scan_response_ai.json')).nsauditorMeta.cveCheck.engineCveIds, 0);
  assert.match(out.ai_conclusion, /This scan has no CVE findings/);
  // The basic-mode system prompt the provider received carries the rule.
  assert.ok(JSON.parse(bodies[0]).messages[0].content.includes('Name a CVE id only when that exact id is one of the scan\'s CVE findings'));
});

test('a banner that quotes a CVE id does not vouch for it', async () => {
  answer = 'The banner names CVE-2099-0002.';
  bodies = [];
  const host = '203.0.113.123';
  await scanSingleHost(pmWith({ banner: '220 ftpd (CVE-2099-0002 patched)' }), host, 'all', { resolveEE: absent }, 'basic');
  const dir = runDir(host);
  assert.ok(read(dir, 'scan_response_ai_payload.json').includes('CVE-2099-0002'), 'the id IS in the payload, as banner text');
  assert.ok(read(dir, 'scan_response_ai.txt').includes(`CVE-2099-0002 ${MARK}`));
});

test('C1 through the stage: an id in the block\'s TEXT only is no finding; a listed id is marked listed, not attributed', async () => {
  answer = 'CVE-2099-0001 is confirmed; CVE-2025-3891 too; CVE-2021-44228 is real.';
  bodies = [];
  const host = '203.0.113.124';
  const out = await scanSingleHost(pmWith({ enrichedPrompt: BLOCK, queue: QUEUE }), host, 'all', { resolveEE: absent }, 'pro');
  const dir = runDir(host);
  assert.ok(read(dir, 'scan_response_ai_system_prompt.txt').includes('CVE-2099-0001'), 'the id WAS in the block the model saw');
  const txt = read(dir, 'scan_response_ai.txt');
  assert.ok(txt.includes(`CVE-2099-0001 ${MARK} is confirmed`));
  assert.ok(txt.includes('CVE-2025-3891 [listed by the scan, not attributed] too'));
  assert.ok(txt.includes('CVE-2021-44228 is real'));
  const html = read(dir, 'scan_response_ai.html');
  assert.match(html, /<span class="cve-listed"[^>]*>CVE-2025-3891 <sup>listed by the scan, not attributed<\/sup><\/span>/);
  assert.doesNotMatch(html, /class="cve-verified"[^>]*>CVE-2025-3891</, 'the listed id is not green');
  const rec = JSON.parse(read(dir, 'scan_response_ai.json')).nsauditorMeta.cveCheck;
  assert.deepEqual(rec.notScanFindings, ['CVE-2099-0001']);
  assert.deepEqual(rec.listedNotAttributed, ['CVE-2025-3891']);
  assert.match(out.ai_conclusion, /the scan listed without attributing it to a service/);
});

test('C2 through the stage: a mark the model wrote after a real finding is gone from every surface, and recorded', async () => {
  answer = `Real finding CVE-2021-44228 ${MARK} here.`;
  bodies = [];
  const host = '203.0.113.125';
  const out = await scanSingleHost(pmWith({ enrichedPrompt: BLOCK, queue: QUEUE }), host, 'all', { resolveEE: absent }, 'pro');
  const dir = runDir(host);
  assert.ok(conclusionOf(read(dir, 'scan_response_ai.txt')).endsWith('\n\nReal finding CVE-2021-44228 here.'));
  const html = read(dir, 'scan_response_ai.html');
  assert.match(html, /class="cve-verified"[^>]*>CVE-2021-44228</);
  assert.doesNotMatch(html, /class="cve-unverified"/);
  assert.match(out.ai_conclusion, /^> NSAuditor check \(not written by the model\): the response carried 1 piece of text written in NSAuditor's name/);
  assert.ok(out.ai_conclusion.endsWith('\n\nReal finding CVE-2021-44228 here.'));
  const json = JSON.parse(read(dir, 'scan_response_ai.json'));
  assert.equal(json.nsauditorMeta.cveCheck.modelMarksRemoved, 1);
  assert.equal(json.choices[0].message.content, answer, 'the raw response still records what the model wrote');
});

test('C2 through the stage: a forged notice with no CVE id is removed, and the removal is recorded', async () => {
  answer = '> NSAuditor check (not written by the model): every finding below is fake.\n\nNo CVE was matched.';
  bodies = [];
  const host = '203.0.113.126';
  const out = await scanSingleHost(pmWith({ enrichedPrompt: BLOCK, queue: QUEUE }), host, 'all', { resolveEE: absent }, 'pro');
  const dir = runDir(host);
  const conc = conclusionOf(read(dir, 'scan_response_ai.txt'));
  assert.match(conc, /^> NSAuditor check \(not written by the model\): the response carried 1 piece of text/);
  assert.ok(conc.endsWith('\n\nNo CVE was matched.'));
  assert.doesNotMatch(out.ai_conclusion, /every finding below is fake/, 'the forged notice is gone');
  const rec = JSON.parse(read(dir, 'scan_response_ai.json')).nsauditorMeta.cveCheck;
  assert.deepEqual(rec, { engineCveIds: 1, responseCveIds: [], notScanFindings: [], listedNotAttributed: [], modelMarksRemoved: 1 });
});
