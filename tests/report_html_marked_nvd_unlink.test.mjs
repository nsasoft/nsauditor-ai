// (fr) Operator ruling 2026-12-13 (Q4, "Unlink it, after 1.7.0"): the HTML report drops a link the model wrote to the NVD
// page of an id the check marked, and keeps the link's text. 1.7.0 removed the link only when its whole text was the
// marked id; every other form kept a working NVD link (measured: link text other than the id, the id plus words, a bare
// or <autolinked> URL, a reference-style link, a query or a fragment on the address). Each form is driven here through
// the real pipeline (checkAiCveIds, then buildHtmlReport with the check's record as data), for a red id (not a scan
// finding) and an amber one (listed by the scan, not attributed). The controls hold what must stay: a model-written link
// to an UNMARKED id's NVD page, a link to another address that holds a marked id, and an ordinary bare URL.
import test from 'node:test';
import assert from 'node:assert/strict';

import { checkAiCveIds } from '../utils/ai_cve_check.mjs';
import { buildHtmlReport } from '../utils/report_html.mjs';

const RED = 'CVE-2021-9999';
const AMBER = 'CVE-2025-3891';
const FOUND = 'CVE-2021-44228';
const nvd = (id) => `https://nvd.nist.gov/vuln/detail/${id}`;

async function render(text, { engineIds = [], listedIds = [] } = {}) {
  const { text: checked, record } = checkAiCveIds({ text, engineIds, listedIds });
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-14T00:00:00.000Z', model: 'm', md: checked, cveMarks: record });
  return { html, record };
}
// Every anchor in the report body, as [href, inner HTML]. The report's own chrome links no NVD page and no id.
const anchors = (html) => [...html.matchAll(/<a\b[^>]*\bhref="([^"]*)"[^>]*>([\s\S]*?)<\/a>/gi)].map((m) => [m[1], m[2]]);
const nvdAnchorsFor = (html, id) => anchors(html).filter(([href]) => /nvd\.nist\.gov/i.test(href) && href.toUpperCase().includes(id));
const anyNvdDetailAnchor = (html) => anchors(html).filter(([href]) => /nvd\.nist\.gov\/vuln\/detail/i.test(href));

const RED_FORMS = [
  ['link text other than the id', `See the [NVD entry](${nvd(RED)}).`, ['NVD entry']],
  ['the id plus words as link text', `See [${RED} details](${nvd(RED)}).`, ['details']],
  ['a bare URL (markdown-it linkify)', `Details: ${nvd(RED)}`, ['https://nvd.nist.gov/vuln/detail/']],
  ['an <autolink>', `Details: <${nvd(RED)}>`, ['https://nvd.nist.gov/vuln/detail/']],
  ['a reference-style link', `See [NVD][r].\n\n[r]: ${nvd(RED)}`, ['NVD']],
  ['a query on the address', `See [NVD](${nvd(RED)}?x=1).`, ['NVD']],
  ['a fragment on the address', `See [NVD](${nvd(RED)}#range).`, ['NVD']],
  ['http and a trailing slash', `See [NVD](http://nvd.nist.gov/vuln/detail/${RED}/).`, ['NVD']],
];

for (const [label, text, kept] of RED_FORMS) {
  test(`(fr) red id, ${label}: no link to its NVD page survives, and the link text stays`, async () => {
    const { html, record } = await render(text);
    assert.ok(record.notScanFindings.includes(RED), 'precondition: the check records the id as not a scan finding');
    assert.deepEqual(nvdAnchorsFor(html, RED), [], 'no anchor links the marked id to NVD');
    assert.deepEqual(anyNvdDetailAnchor(html), [], 'no anchor to an NVD detail page is left (a cut-off address included)');
    for (const t of kept) assert.ok(html.includes(t), `the link text "${t}" stays in the report`);
  });
}

test('(fr) red id written as the id plus words: the id is still shown red inside the kept text', async () => {
  const { html } = await render(`See [${RED} details](${nvd(RED)}).`);
  assert.match(html, new RegExp(`<span class="cve-unverified"[^>]*>${RED} <sup>not a scan finding</sup></span> details`));
});

test('(fr) amber id with link text other than the id: no link to its NVD page survives', async () => {
  const { html, record } = await render(`See the [NVD entry](${nvd(AMBER)}).`, { listedIds: [AMBER] });
  assert.ok(record.listedNotAttributed.includes(AMBER), 'precondition: the check records the id as listed, not attributed');
  assert.deepEqual(nvdAnchorsFor(html, AMBER), []);
  assert.ok(html.includes('NVD entry'));
});

test('(fr) control: a model-written link to an UNMARKED id\'s NVD page stays', async () => {
  const { html, record } = await render(`See the [NVD entry](${nvd(FOUND)}).`, { engineIds: [FOUND] });
  assert.ok(!record.notScanFindings.includes(FOUND) && !record.listedNotAttributed.includes(FOUND), 'precondition: the id is a scan finding');
  assert.equal(nvdAnchorsFor(html, FOUND).length, 1, 'the link to the unmarked id survives');
});

test('(fr) control: a link to another address that holds a marked id stays (the ruling names NVD links)', async () => {
  const href = `https://www.cve.org/CVERecord?id=${RED}`;
  const { html, record } = await render(`See [cve.org](${href}).`);
  assert.ok(record.notScanFindings.includes(RED), 'precondition');
  assert.ok(anchors(html).some(([h]) => h.includes('www.cve.org') && h.includes(RED)), 'the cve.org link survives');
});

test('(fr) control: an ordinary bare URL is still linked', async () => {
  const { html } = await render(`Vendor advisory: https://example.com/advisory and ${RED}.`);
  assert.ok(anchors(html).some(([h]) => h === 'https://example.com/advisory'), 'the bare URL is linked');
});
