// tests/ai_cve_check.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (eo) THE AI TEXT MAY NAME ONLY THE CVE IDS THE SCAN FOUND. Until 1.7.0 the prompts let the model name a CVE id whenever a
// product and version were in the payload, and nothing checked the response, so a "Confirmed Vulnerabilities" table could
// carry ids no scan artifact held, from the model's memory, including ids whose published range does not cover the
// version shown. utils/ai_cve_check.mjs is the deterministic check: it reads the scan's CVE findings from what the ENGINE
// sent (never from the response), marks every other id in the text where it stands, counts it, and puts one notice
// above the text.
// The four quadrants, in this order: an id the scan holds is kept; an id it does not hold is marked and counted; a text
// with no id is returned byte for byte, with no notice; a scan with NO ids plus ids in the text marks them all, and the
// notice says the scan's CVE findings were empty.
// Synthetic text only (the operator's scan folder never enters a repo).
// ─────────────────────────────────────────────────────────────────────────────
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { cveIdsIn, checkAiCveIds, engineCveIds, NOT_IN_SCAN_MARK } from '../utils/ai_cve_check.mjs';

const MARK = '[not a scan finding]';

test('the mark is the declared text (pinned: the HTML report and the docs name it)', () => {
  assert.equal(NOT_IN_SCAN_MARK, MARK);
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

// ── checkAiCveIds: the four quadrants ───────────────────────────────────────

test('(1) an id the scan holds is kept, unmarked, and there is no notice', () => {
  const text = '| Log4Shell | tcp/8080 | Critical | 10.0 | CVE-2021-44228 | `Server: x` |';
  const r = checkAiCveIds({ text, engineIds: new Set(['CVE-2021-44228']) });
  assert.equal(r.text, text);
  assert.equal(r.notice, null);
  assert.deepEqual(r.record.responseCveIds, ['CVE-2021-44228']);
  assert.deepEqual(r.record.notScanFindings, []);
  assert.equal(r.record.engineCveIds, 1);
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
  assert.match(r.notice, /1 CVE id that is not among this scan's CVE findings: CVE-2015-3306 \[not a scan finding\]\./);
  assert.doesNotMatch(r.notice.replaceAll(`CVE-2015-3306 ${MARK}`, ''), /CVE-\d/, 'no id in the notice goes without its mark');
  assert.ok(r.notice.includes(MARK), 'the notice names the mark the reader will see');
  assert.match(r.notice, /not written by the model/i);
  assert.doesNotMatch(r.notice, /has no CVE findings/, 'the scan had findings: the empty-scan sentence is absent');
});

test('(3) a text with no CVE id is returned byte for byte, with no notice', () => {
  const text = '## Executive Summary\n- **OS (from scan): Unknown**\n\nNo CVE was matched.\r\n';
  for (const engineIds of [new Set(), new Set(['CVE-2021-44228'])]) {
    const r = checkAiCveIds({ text, engineIds });
    assert.equal(r.text, text);
    assert.equal(r.notice, null);
    assert.deepEqual(r.record.responseCveIds, []);
    assert.deepEqual(r.record.notScanFindings, []);
  }
});

test('(4) a scan with NO CVE findings: every id in the text is marked, and the notice says the scan had none', () => {
  const text = 'CVE-2015-3306, CVE-2017-7418 and CVE-2019-12107/12108/12109.';
  const r = checkAiCveIds({ text, engineIds: new Set() });
  assert.deepEqual(r.record.notScanFindings,
    ['CVE-2015-3306', 'CVE-2017-7418', 'CVE-2019-12107', 'CVE-2019-12108', 'CVE-2019-12109']);
  assert.equal(r.record.engineCveIds, 0);
  assert.match(r.notice, /5 CVE ids that are not among this scan's CVE findings/);
  assert.match(r.notice, /This scan has no CVE findings/);
  assert.match(r.notice, /matched none|did not run|could not read/);
  for (const id of r.record.notScanFindings) assert.ok(r.text.includes(`${id} ${MARK}`), `${id} is marked`);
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

test('the check is idempotent: an already-marked text is not marked twice', () => {
  const once = checkAiCveIds({ text: 'CVE-2015-3306 and CVE-2019-12107/12108', engineIds: new Set() });
  const twice = checkAiCveIds({ text: once.text, engineIds: new Set() });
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

// ── engineCveIds: where the scan's CVE findings are read ────────────────────

const BLOCK = [
  '## Intelligence Enrichment (NSAuditor AI Pro)',
  '### CVE-2021-44228 — [target-1]:8080 (http)',
  '- **CVEs:** CVE-2021-44228, CVE-2021-45046',
  '- KEV: listed (via CVE-2021-44228)',
  '### [COVERAGE GAP] cve_listed_without_version — CVE-2019-0001 named without a version',
].join('\n');

test('engineCveIds: every id in the engine\'s intelligence block (finding titles, CVE lines, coverage-gap rows)', () => {
  assert.deepEqual([...engineCveIds({ payload: { services: [] }, enrichedPrompt: BLOCK })].sort(),
    ['CVE-2019-0001', 'CVE-2021-44228', 'CVE-2021-45046']);
});

test('engineCveIds: a CVE field on a payload service, in each shape service_flags reads', () => {
  const payload = { services: [
    { port: 1, cves: ['CVE-2020-0001', { id: 'CVE-2020-0002' }, { cveId: 'cve-2020-0003' }] },
    { port: 2, cve: 'CVE-2020-0004' },
    { port: 3, cve: [{ id: 'CVE-2020-0005', severity: 'HIGH' }] },
    { port: 4, cves: null }, null, 'x',
  ] };
  assert.deepEqual([...engineCveIds({ payload })].sort(),
    ['CVE-2020-0001', 'CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0004', 'CVE-2020-0005']);
});

test('engineCveIds: an id in a banner, an evidence line or the summary is NOT a finding (the target wrote it)', () => {
  const payload = {
    summary: 'Host is UP. CVE-2099-0001 mentioned',
    services: [{ port: 21, banner: '220 ftpd (CVE-2099-0002 patched)', evidence: [{ response_banner: 'CVE-2099-0003' }] }],
    evidence: [{ info: 'Server: x CVE-2099-0004' }],
  };
  assert.equal(engineCveIds({ payload }).size, 0);
  const r = checkAiCveIds({ text: 'CVE-2099-0002', engineIds: engineCveIds({ payload }) });
  assert.deepEqual(r.record.notScanFindings, ['CVE-2099-0002'], 'a banner cannot vouch for an id');
});

test('engineCveIds: nothing given, or the wrong types, gives an empty set', () => {
  for (const a of [undefined, {}, { payload: null, enrichedPrompt: null }, { payload: { services: 'x' }, enrichedPrompt: 42 }]) {
    assert.equal(engineCveIds(a).size, 0);
  }
});

// ── the HTML report renders the mark ────────────────────────────────────────

test('HTML: every marked id in a text node renders as not a scan finding, never as a verified NVD link', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const md = [
    `| a | CVE-2015-3306 ${MARK} | x |`,
    '|---|---|---|',
    `| b | CVE-2017-7418 ${MARK} and CVE-2016-3125 ${MARK}, CVE-2021-44228 | y |`,
    '',
    `Shorthand: CVE-2019-12107 ${MARK}/CVE-2019-12108 ${MARK}. Hyphen: CVE‑2019‑12109 ${MARK}.`,
  ].join('\n');
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-13T00:00:00Z', model: 'm', md });
  for (const id of ['CVE-2015-3306', 'CVE-2017-7418', 'CVE-2016-3125', 'CVE-2019-12107', 'CVE-2019-12108', 'CVE‑2019‑12109']) {
    assert.match(html, new RegExp(`<span class="cve-unverified" title="[^"]*">${id} <sup>not a scan finding</sup></span>`), id);
    assert.doesNotMatch(html, new RegExp(`class="cve-verified"[^>]*>${id}<`), `${id} is not styled verified`);
  }
  assert.doesNotMatch(html, /\[not a scan finding\]/, 'no raw mark is left');
  assert.match(html, /class="cve-verified" href="https:\/\/nvd\.nist\.gov\/vuln\/detail\/CVE-2021-44228"/, 'the unmarked id still links');
});

test('HTML: a text with no mark renders as it did before', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: 'Found CVE-2021-44228.' });
  assert.doesNotMatch(html, /not a scan finding/);
  assert.match(html, /class="cve-verified"[^>]*>CVE-2021-44228</);
});

test('HTML: a marked id the model wrote as a link loses the link (the report links no marked id to NVD)', async () => {
  const { buildHtmlReport } = await import('../utils/report_html.mjs');
  const { text } = checkAiCveIds({
    text: 'See [CVE-2015-3306](https://nvd.nist.gov/vuln/detail/CVE-2015-3306) and <a href="https://nvd.nist.gov/vuln/detail/CVE-2016-3125">CVE-2016-3125</a>.',
    engineIds: new Set(),
  });
  const html = await buildHtmlReport({ host: 'h', whenIso: 'w', model: 'm', md: text });
  assert.match(html, /<span class="cve-unverified"[^>]*>CVE-2015-3306 <sup>not a scan finding<\/sup><\/span>/);
  assert.doesNotMatch(html, /href="[^"]*CVE-2015-3306"/, 'no link to the marked id');
  assert.doesNotMatch(html, /\[not a scan finding\]/, 'no raw mark is left');
});
