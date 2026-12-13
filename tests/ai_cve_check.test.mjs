// tests/ai_cve_check.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (eo) THE AI TEXT MAY NAME ONLY THE CVE IDS THE SCAN FOUND. Until 1.7.0 the prompts let the model name a CVE id whenever a
// product and version were in the payload, and nothing checked the response, so a "Confirmed Vulnerabilities" table could
// carry ids no scan artifact held, from the model's memory, including ids whose published range does not cover the
// version shown. utils/ai_cve_check.mjs is the deterministic check: it reads the scan's CVE findings from the ENGINE'S
// RECORDS (the ids it attributed; never the response, never text), marks every other id in the text where it stands,
// counts it, and puts one notice above the text. An id the scan only LISTED (a listed-without-version note) is its own
// class with its own mark. Marks and notice wording the text arrives with are removed first: the output is a function of
// the id sets alone.
// The four quadrants, in this order: an id the scan holds is kept; an id it does not hold is marked and counted; a text
// with no id is returned byte for byte, with no notice; a scan with NO findings plus ids in the text marks them all, and
// the notice says the scan had none.
// Synthetic text only (the operator's scan folder never enters a repo).
// ─────────────────────────────────────────────────────────────────────────────
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { cveIdsIn, checkAiCveIds, scanCveIds, NOT_IN_SCAN_MARK, LISTED_MARK, NOTICE_PREFIX } from '../utils/ai_cve_check.mjs';
import { FindingQueue } from '../utils/finding_queue.mjs';

const MARK = '[not a scan finding]';
const LMARK = '[listed by the scan, not attributed]';

test('the marks and the notice prefix are the declared text (pinned: the HTML report and the docs name them)', () => {
  assert.equal(NOT_IN_SCAN_MARK, MARK);
  assert.equal(LISTED_MARK, LMARK);
  assert.equal(NOTICE_PREFIX, 'NSAuditor check (not written by the model):');
});

// ── cveIdsIn ────────────────────────────────────────────────────────────────

test('cveIdsIn: ids in order of first appearance, deduplicated, upper-cased', () => {
  assert.deepEqual(cveIdsIn('CVE-2021-44228, cve-2023-44487 and CVE-2021-44228 again'),
    ['CVE-2021-44228', 'CVE-2023-44487']);
});

test('cveIdsIn: a model\'s non-ASCII hyphens are the same id', () => {
  // U+2011 NON-BREAKING HYPHEN and U+2013 EN DASH, both seen in model output.
  assert.deepEqual(cveIdsIn('CVE‑2015‑3306 and CVE–2017–7418'), ['CVE-2015-3306', 'CVE-2017-7418']);
});

test('cveIdsIn: the slash shorthand names every id in it', () => {
  assert.deepEqual(cveIdsIn('MiniUPnPd (CVE-2019-12107/12108/12109)'),
    ['CVE-2019-12107', 'CVE-2019-12108', 'CVE-2019-12109']);
});

test('cveIdsIn: no id, empty, null and non-string give an empty list', () => {
  for (const v of ['No vulnerabilities here.', '', null, undefined, 42, {}]) assert.deepEqual(cveIdsIn(v), []);
});

test('cveIdsIn: a year or sequence that is too short is not an id', () => {
  assert.deepEqual(cveIdsIn('CVE-15-3306 CVE-2015-330 CVE-2015-'), []);
});

test('STATED LIMIT (docs/openai.md): other separators and markup inside an id are not read', () => {
  assert.deepEqual(cveIdsIn('CVE−2023−1234 · CVE 2023 1234 · CVE-2023-**1234**'), []);
});

// ── checkAiCveIds: the four quadrants ───────────────────────────────────────

test('(1) an id the scan holds is kept, unmarked, and there is no notice', () => {
  const text = '| Log4Shell | tcp/8080 | Critical | 10.0 | CVE-2021-44228 | `Server: x` |';
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2021-44228']) });
  assert.equal(r.text, text);
  assert.equal(r.notice, null);
  assert.deepEqual(r.record, { engineCveIds: 1, responseCveIds: ['CVE-2021-44228'], notScanFindings: [],
    listedNotAttributed: [], modelMarksRemoved: 0 });
});

test('(2) an id the scan does not hold is marked where it stands, counted, and named in the notice', () => {
  const text = [
    '| ProFTPD — mod_copy | tcp/21 | Critical | 10.0 | CVE-2015-3306 | `220 ProFTPD 1.3.4b Server` |',
    '| Log4Shell | tcp/8080 | Critical | 10.0 | CVE-2021-44228 | `Server: x` |',
    '',
    '### Critical — ProFTPD (CVE-2015-3306)',
  ].join('\n');
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2021-44228']) });
  assert.equal(r.text, text.replaceAll('CVE-2015-3306', `CVE-2015-3306 ${MARK}`), 'every occurrence is marked, nothing else moves');
  assert.ok(r.text.includes('| CVE-2021-44228 |'), 'the id the scan holds is untouched');
  assert.deepEqual(r.record.notScanFindings, ['CVE-2015-3306']);
  assert.deepEqual(r.record.responseCveIds, ['CVE-2015-3306', 'CVE-2021-44228']);
  assert.match(r.notice, /^NSAuditor check \(not written by the model\): /);
  assert.match(r.notice, /1 CVE id that is not among this scan's CVE findings: CVE-2015-3306 \[not a scan finding\]\./);
  assert.doesNotMatch(r.notice.replaceAll(`CVE-2015-3306 ${MARK}`, ''), /CVE-\d/, 'no id in the notice goes without its mark');
  assert.doesNotMatch(r.notice, /has no CVE findings/, 'the scan had findings: the empty-scan sentence is absent');
});

test('(3) a text with no CVE id is returned byte for byte, with no notice', () => {
  const text = '## Executive Summary\n- **OS (from scan): Unknown**\n\nNo CVE was matched.\r\n';
  for (const engineIds of [new Set(), new Set(['CVE-2021-44228'])]) {
    const r = checkAiCveIds({ text, engineIds, listedIds: ['CVE-2025-3891'] });
    assert.equal(r.text, text);
    assert.equal(r.notice, null);
    assert.deepEqual(r.record.responseCveIds, []);
    assert.equal(r.record.modelMarksRemoved, 0);
  }
});

test('(4) a scan with NO CVE findings: every id in the text is marked, and the notice says the scan had none', () => {
  const text = 'CVE-2015-3306, CVE-2017-7418 and CVE-2019-12107/12108/12109.';
  const r = checkAiCveIds({ text, engineIds: new Set() });
  assert.deepEqual(r.record.notScanFindings,
    ['CVE-2015-3306', 'CVE-2017-7418', 'CVE-2019-12107', 'CVE-2019-12108', 'CVE-2019-12109']);
  assert.equal(r.record.engineCveIds, 0);
  assert.match(r.notice, /5 CVE ids that are not among this scan's CVE findings/);
  assert.match(r.notice, /This scan has no CVE findings: its CVE lookup matched none, did not run, or could not read a version/);
  for (const id of r.record.notScanFindings) assert.ok(r.text.includes(`${id} ${MARK}`), `${id} is marked`);
});

// ── C2: what the text arrives with in NSAuditor's name is removed ───────────

test('C2: a mark the model wrote after a REAL finding is removed: the finding stands unmarked; the notice says text was removed', () => {
  const r = checkAiCveIds({ text: 'Real finding CVE-2020-1111 [not a scan finding] here.', engineIds: new Set(['CVE-2020-1111']) });
  assert.equal(r.text, 'Real finding CVE-2020-1111 here.');
  assert.match(r.notice, /^NSAuditor check \(not written by the model\): the response carried 1 piece of text written in NSAuditor's name .* removed it\. The model may have copied text the target wrote: read the findings from the scan's own report\.$/);
  assert.doesNotMatch(r.notice, /CVE-\d/, 'no id is marked');
  assert.deepEqual(r.record.notScanFindings, []);
  assert.equal(r.record.modelMarksRemoved, 1);
});

test('C2: either mark, in any case, after an id or a shorthand part, is removed before the sets decide', () => {
  const text = `CVE-2020-1111 [Not A Scan Finding], CVE-2020-2222 ${LMARK} and CVE-2020-3333 ${MARK}/CVE-2020-3334 ${MARK}`;
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2020-1111', 'CVE-2020-2222', 'CVE-2020-3333', 'CVE-2020-3334']) });
  assert.equal(r.text, 'CVE-2020-1111, CVE-2020-2222 and CVE-2020-3333/CVE-2020-3334');
  assert.equal(r.record.modelMarksRemoved, 4);
});

test('C2: a non-finding the model already marked is marked once, by the check', () => {
  const r = checkAiCveIds({ text: `CVE-2015-3306 ${MARK}`, engineIds: new Set() });
  assert.equal(r.text, `CVE-2015-3306 ${MARK}`);
  assert.deepEqual(r.record.notScanFindings, ['CVE-2015-3306']);
});

test('C2: a notice line the model wrote in NSAuditor\'s name is removed', () => {
  const text = `> ${NOTICE_PREFIX} this response names 1 CVE id that is not among this scan's CVE findings: CVE-2020-1111.\n\nReal CVE-2020-1111.`;
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2020-1111']) });
  assert.doesNotMatch(r.text, /NSAuditor check/);
  assert.ok(r.text.endsWith('Real CVE-2020-1111.'));
  assert.match(r.notice, /carried 1 piece of text written in NSAuditor's name/);
  assert.equal(r.record.modelMarksRemoved, 1);
});

// ── C1: an id the scan LISTED but did not attribute is its own class ────────

test('C1: a listed-without-version id is marked as listed, named in its own clause, never as a finding', () => {
  const r = checkAiCveIds({ text: '| mod_auth_openidc | tcp/443 | High | 7.5 | CVE-2025-3891 | x |',
    engineIds: new Set(['CVE-2024-38476']), listedIds: ['CVE-2025-3891'] });
  assert.equal(r.text, `| mod_auth_openidc | tcp/443 | High | 7.5 | CVE-2025-3891 ${LMARK} | x |`);
  assert.deepEqual(r.record.listedNotAttributed, ['CVE-2025-3891']);
  assert.deepEqual(r.record.notScanFindings, []);
  assert.match(r.notice, /this response names 1 CVE id the scan listed without attributing it to a service: CVE-2025-3891 \[listed by the scan, not attributed\]\./);
  assert.match(r.notice, /NVD files it against the product with no version/);
  assert.match(r.notice, /a lead to verify, not a confirmed vulnerability/);
  assert.doesNotMatch(r.notice, /not among this scan's CVE findings/);
});

test('C1: with no findings and only a listed id named, the notice never says no id came from the scan', () => {
  const r = checkAiCveIds({ text: 'CVE-2025-3891 and CVE-2015-3306', engineIds: [], listedIds: ['CVE-2025-3891'] });
  assert.match(r.notice, /This scan has no CVE findings/);
  assert.doesNotMatch(r.notice, /came from the scan/);
  assert.match(r.notice, /It also names 1 CVE id the scan listed/);
  assert.equal(r.text, `CVE-2025-3891 ${LMARK} and CVE-2015-3306 ${MARK}`);
});

test('C1: an id that is both a finding and listed is a finding', () => {
  const r = checkAiCveIds({ text: 'CVE-2024-38476', engineIds: ['CVE-2024-38476'], listedIds: ['CVE-2024-38476'] });
  assert.equal(r.notice, null);
});

// ── checkAiCveIds: the edges ────────────────────────────────────────────────

test('the slash shorthand: a part the scan holds stays bare, the rest are written out and marked', () => {
  const r = checkAiCveIds({ text: 'MiniUPnPd (CVE-2019-12107/12108/12109)', engineIds: new Set(['CVE-2019-12108']) });
  assert.equal(r.text, `MiniUPnPd (CVE-2019-12107 ${MARK}/CVE-2019-12108/CVE-2019-12109 ${MARK})`);
  assert.deepEqual(r.record.notScanFindings, ['CVE-2019-12107', 'CVE-2019-12109']);
});

test('the slash shorthand the scan holds in full is left as written', () => {
  const text = 'MiniUPnPd (CVE-2019-12107/12108)';
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2019-12107', 'CVE-2019-12108']) });
  assert.equal(r.text, text);
  assert.equal(r.notice, null);
});

test('case and hyphen variants of an id the scan holds are kept as written; of one it does not, marked as written', () => {
  const r = checkAiCveIds({ text: 'cve-2021-44228 / CVE‑2015‑3306', engineIds: new Set(['CVE-2021-44228']) });
  assert.equal(r.text, `cve-2021-44228 / CVE‑2015‑3306 ${MARK}`);
  assert.deepEqual(r.record.notScanFindings, ['CVE-2015-3306']);
});

test('an id inside a URL is not marked (the link would break); the visible id beside it is', () => {
  const text = '[CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) and https://example.test/?q=CVE-2015-3306';
  const r = checkAiCveIds({ text, engineIds: new Set() });
  assert.equal(r.text,
    `[CVE-2015-3306 ${MARK}](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) and https://example.test/?q=CVE-2015-3306`);
  assert.deepEqual(r.record.notScanFindings, ['CVE-2015-3306'], 'still counted once');
});

test('a slash between two FULL ids is not a URL: both are marked', () => {
  const r = checkAiCveIds({ text: 'CVE-2019-12107/CVE-2019-12108', engineIds: new Set() });
  assert.equal(r.text, `CVE-2019-12107 ${MARK}/CVE-2019-12108 ${MARK}`);
});

test('an id with more than seven sequence digits is still an id (no length cap lets one pass)', () => {
  const r = checkAiCveIds({ text: 'CVE-2031-12345678', engineIds: new Set() });
  assert.deepEqual(r.record.notScanFindings, ['CVE-2031-12345678']);
});

test('an id that appears ONLY inside a URL is still counted and named in the notice', () => {
  const r = checkAiCveIds({ text: 'see https://nvd.nist.gov/vuln/detail/CVE-2015-3306', engineIds: new Set() });
  assert.deepEqual(r.record.notScanFindings, ['CVE-2015-3306']);
  assert.match(r.notice, /CVE-2015-3306/);
});

test('the check is idempotent: its own output, checked again, is the same text', () => {
  const once = checkAiCveIds({ text: 'CVE-2015-3306 and CVE-2019-12107/12108 and CVE-2025-3891', engineIds: new Set(),
    listedIds: ['CVE-2025-3891'] });
  const twice = checkAiCveIds({ text: once.text, engineIds: new Set(), listedIds: ['CVE-2025-3891'] });
  assert.equal(twice.text, once.text);
});

test('a longer id is not read as a shorter one the scan holds', () => {
  const r = checkAiCveIds({ text: 'CVE-2021-442281', engineIds: new Set(['CVE-2021-44228']) });
  assert.deepEqual(r.record.notScanFindings, ['CVE-2021-442281']);
});

test('engineIds given in lower case or with other hyphens still match', () => {
  const r = checkAiCveIds({ text: 'CVE-2021-44228', engineIds: new Set(['cve‑2021‑44228']) });
  assert.equal(r.notice, null);
});

test('a non-string text (no conclusion) passes through, with an empty record', () => {
  for (const text of [null, undefined, '']) {
    const r = checkAiCveIds({ text, engineIds: new Set() });
    assert.equal(r.text, text);
    assert.equal(r.notice, null);
    assert.deepEqual(r.record.notScanFindings, []);
  }
});

// ── scanCveIds: where the scan's CVE ids are read ───────────────────────────

const finding = (over) => ({ category: 'CVE', status: 'UNVERIFIED', severity: 'INFO', title: 't', target: { host: 'h', port: 443, service: 'https' },
  evidence: { source: 'intelligence-engine', cve: [], mitre: [], raw: {} }, ...over });
const QUEUE = [
  finding({ title: 'CVE-2024-38476 — h/443', evidence: { cve: ['CVE-2024-38476'], raw: {} } }),
  finding({ evidence: { cve: [{ id: 'CVE-2024-0002' }, { cveId: 'cve-2024-0003' }], raw: {} } }),
  finding({ status: 'FALSE_POSITIVE', evidence: { cve: ['CVE-2024-0009'], raw: {} } }),
  finding({ title: '[COVERAGE GAP] cve_listed_without_version — h/443/https/Apache/2.4.58 (CVE-2025-3891)',
    description: 'NVD files CVE-2025-3891 against apache:http_server with no version (NA)',
    remediation: { summary: 'Check whether the component CVE-2025-3891 describes is present' },
    evidence: { cve: [], raw: { gapClass: 'cve_listed_without_version', cveId: 'CVE-2025-3891' } } }),
  finding({ target: { host: 'h', port: 21, service: 'ftp CVE-2099-0001' }, title: 'banner says CVE-2099-0002',
    evidence: { cve: [], raw: { banner: 'CVE-2099-0003' } } }),
];

test('scanCveIds: findings are the ATTRIBUTED ids (evidence.cve, every shape), false positives left out', () => {
  const { findings } = scanCveIds({ queue: QUEUE });
  assert.deepEqual([...findings].sort(), ['CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-38476']);
});

test('scanCveIds: a listed-without-version note\'s id is LISTED, not a finding; text in titles, targets and raw is not read', () => {
  const { findings, listed } = scanCveIds({ queue: QUEUE });
  assert.deepEqual([...listed], ['CVE-2025-3891']);
  for (const id of ['CVE-2025-3891', 'CVE-2099-0001', 'CVE-2099-0002', 'CVE-2099-0003', 'CVE-2024-0009']) {
    assert.equal(findings.has(id), false, `${id} is not a finding`);
  }
});

test('scanCveIds: a listed id that is also attributed elsewhere is a finding only', () => {
  const q = [...QUEUE, finding({ evidence: { cve: ['CVE-2025-3891'], raw: {} } })];
  const { findings, listed } = scanCveIds({ queue: q });
  assert.ok(findings.has('CVE-2025-3891'));
  assert.equal(listed.size, 0);
});

test('scanCveIds: the live FindingQueue, its JSON and a wrapped file read the same', () => {
  const live = new FindingQueue();
  for (const f of QUEUE) live.add(structuredClone(f));
  const ref = scanCveIds({ queue: QUEUE });
  for (const queue of [live, JSON.parse(JSON.stringify(live)), { findings: QUEUE }, { queue: QUEUE }]) {
    const got = scanCveIds({ queue });
    assert.deepEqual([...got.findings].sort(), [...ref.findings].sort());
    assert.deepEqual([...got.listed], [...ref.listed]);
  }
});

test('scanCveIds: a CVE field on a payload service, in each shape service_flags reads', () => {
  const payload = { services: [
    { port: 1, cves: ['CVE-2020-0001', { id: 'CVE-2020-0002' }, { cveId: 'cve-2020-0003' }] },
    { port: 2, cve: 'CVE-2020-0004' },
    { port: 3, cve: [{ id: 'CVE-2020-0005', severity: 'HIGH' }] },
    { port: 4, cves: null }, null, 'x',
  ] };
  assert.deepEqual([...scanCveIds({ payload }).findings].sort(),
    ['CVE-2020-0001', 'CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0004', 'CVE-2020-0005']);
});

test('scanCveIds: an id in a banner, an evidence line or the summary is NOT a finding (the target wrote it)', () => {
  const payload = {
    summary: 'Host is UP. CVE-2099-0001 mentioned',
    services: [{ port: 21, banner: '220 ftpd (CVE-2099-0002 patched)', evidence: [{ response_banner: 'CVE-2099-0003' }] }],
    evidence: [{ info: 'Server: x CVE-2099-0004' }],
  };
  assert.equal(scanCveIds({ payload }).findings.size, 0);
});

test('scanCveIds: nothing given, or the wrong types, gives empty sets', () => {
  for (const a of [undefined, {}, { payload: null, queue: null }, { payload: { services: 'x' }, queue: 42 },
    { queue: { toJSON: () => { throw new Error('x'); } } }, { queue: [null, 'x', 1] }]) {
    const r = scanCveIds(a);
    assert.equal(r.findings.size + r.listed.size, 0);
  }
});

// ── the HTML report renders the marks ───────────────────────────────────────

test('HTML: every marked id in a text node renders as not a scan finding, never as a verified NVD link', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const md = [
    `| a | CVE-2015-3306 ${MARK} | x |`,
    '|---|---|---|',
    `| b | CVE-2017-7418 ${MARK} and CVE-2016-3125 ${MARK}, CVE-2021-44228 | y |`,
    '',
    `Shorthand: CVE-2019-12107 ${MARK}/CVE-2019-12108 ${MARK}. Hyphen: CVE‑2019‑12109 ${MARK}. Case: cve-2019-12110 ${MARK}.`,
  ].join('\n');
  const notScanFindings = ['CVE-2015-3306', 'CVE-2017-7418', 'CVE-2016-3125', 'CVE-2019-12107', 'CVE-2019-12108', 'CVE-2019-12109', 'CVE-2019-12110'];
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-13T00:00:00Z', model: 'm', md, cveMarks: { notScanFindings } });
  for (const id of ['CVE-2015-3306', 'CVE-2017-7418', 'CVE-2016-3125', 'CVE-2019-12107', 'CVE-2019-12108', 'CVE‑2019‑12109', 'cve-2019-12110']) {
    assert.match(html, new RegExp(`<span class="cve-unverified" title="[^"]*">${id} <sup>not a scan finding</sup></span>`), id);
    assert.doesNotMatch(html, new RegExp(`class="cve-verified"[^>]*>${id}<`), `${id} is not styled verified`);
  }
  assert.doesNotMatch(html, /\[not a scan finding\]/, 'no raw mark is left');
  assert.match(html, /class="cve-verified" href="https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-2021-44228"/, 'the unmarked id still links');
});

test('HTML: a listed id renders as listed, not attributed: amber, never linked, never verified', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm',
    md: `| x | [CVE-2025-3891 ${LMARK}](https://nvd.nist.gov/vuln/detail/CVE-2025-3891) | CVE-2024-38476 |`,
    cveMarks: { notScanFindings: [], listedNotAttributed: ['CVE-2025-3891'] } });
  assert.match(html, /<span class="cve-listed" title="[^"]*">CVE-2025-3891 <sup>listed by the scan, not attributed<\/sup><\/span>/);
  assert.doesNotMatch(html, /href="[^"]*CVE-2025-3891"/, 'no link to the listed id');
  assert.doesNotMatch(html, /class="cve-verified"[^>]*>CVE-2025-3891</);
  assert.doesNotMatch(html, /\[listed by the scan, not attributed\]/, 'no raw mark is left');
  assert.match(html, /class="cve-verified"[^>]*>CVE-2024-38476</);
});

test('HTML: a text with no mark renders as it did before', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: 'Found CVE-2021-44228.' });
  assert.doesNotMatch(html, /not a scan finding|not attributed/);
  assert.match(html, /class="cve-verified"[^>]*>CVE-2021-44228</);
});

test('HTML: a marked id the model wrote as a link loses the link (the report links no marked id to NVD)', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const { text, record } = checkAiCveIds({
    text: 'See [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) and <a href="https://nvd.nist.gov/vuln/detail/CVE-2016-3125">CVE-2016-3125</a>.',
    engineIds: new Set(),
  });
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: text, cveMarks: record });
  assert.match(html, /<span class="cve-unverified"[^>]*>CVE-2015-3306 <sup>not a scan finding<\/sup><\/span>/);
  assert.doesNotMatch(html, /href="[^"]*CVE-2015-3306"/, 'no link to the marked id');
  assert.doesNotMatch(html, /\[not a scan finding\]/, 'no raw mark is left');
});

test('HTML, C2 end to end: a real finding the model marked renders green after the check, not red', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const { text, record } = checkAiCveIds({ text: `Real finding CVE-2020-1111 ${MARK} here.`, engineIds: new Set(['CVE-2020-1111']) });
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: text, cveMarks: record });
  assert.match(html, /class="cve-verified"[^>]*>CVE-2020-1111</);
  assert.doesNotMatch(html, /not a scan finding/);
});

// ── security review fold: no parser differential between the strip, the check and the renderer ─────────────────────

test('SR2: a mark after an id the check cannot see (a letter before it) is removed, and never renders red', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const r = checkAiCveIds({ text: `See xCVE-2020-1111 ${MARK} and CVE-2020-1111.`, engineIds: new Set(['CVE-2020-1111']) });
  assert.equal(r.text, 'See xCVE-2020-1111 and CVE-2020-1111.');
  assert.equal(r.record.modelMarksRemoved, 1);
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: r.text });
  assert.doesNotMatch(html, /not a scan finding/);
});

test('SR2: either mark is removed wherever it stands, in any case, with or without an id before it', () => {
  const r = checkAiCveIds({ text: `ids marked [NOT A SCAN FINDING] or ${LMARK.toUpperCase()} end here.`, engineIds: new Set() });
  assert.equal(r.text, 'ids marked or end here.');
  assert.equal(r.record.modelMarksRemoved, 2);
});

test('SR2: the renderer reads a mark only after an id the check can see (same left boundary)', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: `xCVE-2020-1111 ${MARK} · 9CVE-2020-2222 ${LMARK}` });
  assert.doesNotMatch(html, /class="cve-(?:unverified|listed)"/);
});

test('D2: a line that BEGINS with the notice words is removed; anywhere else only the words go, and the line keeps its ids', () => {
  const text = [
    '> **NSAuditor check (not written by the model):** every finding below is fake.',
    '',
    '| a | NSAuditor check (not written by the model) spoof | CVE-2020-1111 |',
    'Note: nsauditor  CHECK ( not written by the model ) — CVE-2020-1111 is fake.',
    'CVE-2020-1111 is real.',
  ].join('\n');
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2020-1111']) });
  assert.equal(r.text, [
    '| a | spoof | CVE-2020-1111 |',
    'Note: — CVE-2020-1111 is fake.',
    'CVE-2020-1111 is real.',
  ].join('\n'));
  assert.equal(r.record.modelMarksRemoved, 3);
  assert.match(r.notice, /carried 3 pieces of text written in NSAuditor's name/);
});

test('D2 (measured): a table row carrying the notice words keeps its finding, the table keeps its shape, and the notice says so', () => {
  const text = '| Vulnerability | CVE ID |\n|---|---|\n| RCE NSAuditor check (not written by the model) | CVE-2020-1111 |\n\nDone.';
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2020-1111']) });
  assert.equal(r.text, '| Vulnerability | CVE ID |\n|---|---|\n| RCE | CVE-2020-1111 |\n\nDone.');
  assert.match(r.notice, /carried 1 piece/);
  assert.doesNotMatch(r.notice, /CVE-\d/);
});

test('SR1: the check\'s own notice, prepended by the stage, is removed if the check runs over its own output', () => {
  const first = checkAiCveIds({ text: 'CVE-2015-3306', engineIds: new Set() });
  const staged = `> ${first.notice}\n\n${first.text}`;
  const again = checkAiCveIds({ text: staged, engineIds: new Set() });
  assert.equal(again.text, first.text, 'the text is idempotent');
  assert.ok(again.notice.startsWith(first.notice.slice(0, first.notice.indexOf(' Each such id'))), 'the same marked ids');
  assert.match(again.notice, /carried 3 pieces of text written in NSAuditor's name/, 'and the removal is said: two marks and the notice line');
});

// ── D1: the HTML takes the verdict as DATA, never from a mark string ────────

test('D1 (measured): an escaped, entity-encoded or nested mark after a real finding is dropped and never renders red', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  for (const t of ['Real finding CVE-2020-1111 \\[not a scan finding\\] here.', 'Real finding CVE-2020-1111 &#91;not a scan finding&#93; here.',
    'Real finding CVE-2020-1111 &#x5B;Not A Scan Finding&#x5D; here.', 'Real finding CVE-2020-1111 [not a scan fin[not a scan finding]ding] here.']) {
    const r = checkAiCveIds({ text: t, engineIds: new Set(['CVE-2020-1111']) });
    assert.equal(r.text, 'Real finding CVE-2020-1111 here.', t);
    const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: r.text, cveMarks: r.record });
    assert.match(html, /class="cve-verified"[^>]*>CVE-2020-1111</, t);
    assert.doesNotMatch(html, /class="cve-unverified"/, t);
  }
});

test('D1: even fed a mark string directly, the renderer colours by the lists alone', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const md = 'Real CVE-2020-1111 \\[not a scan finding\\] here.\n\nFake CVE-2015-3306 with no mark.';
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md, cveMarks: { notScanFindings: ['CVE-2015-3306'], listedNotAttributed: [] } });
  assert.match(html, /class="cve-verified"[^>]*>CVE-2020-1111</);
  assert.match(html, /<span class="cve-unverified"[^>]*>CVE-2015-3306 <sup>not a scan finding<\/sup><\/span>/, 'red with its mark missing');
  assert.doesNotMatch(html, /not a scan finding\]/, 'the mark string after an id is dropped');
});

test('D1: with no verdict passed (other callers of buildHtmlReport), nothing is coloured red or amber', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: `CVE-2015-3306 ${MARK} and CVE-2025-3891 ${LMARK}` });
  assert.doesNotMatch(html, /class="cve-(?:unverified|listed)"/);
});
