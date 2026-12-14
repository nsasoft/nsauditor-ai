// (fr) Operator ruling 2026-12-13 (Q4, "Unlink it, after 1.7.0"): the HTML report drops a link the model wrote to the NVD
// page of an id the check marked, and keeps the link's text. 1.7.0 removed the link only when its whole text was the
// marked id; every other form kept a working NVD link (measured: link text other than the id, the id plus words, a bare
// or <autolinked> URL, a reference-style link, a query or a fragment on the address). Each form is driven here through
// the real pipeline (checkAiCveIds, then buildHtmlReport with the check's record as data), for a red id (not a scan
// finding) and an amber one (listed by the scan, not attributed). The controls hold what must stay: a model-written link
// to an UNMARKED id's NVD page, a link to another address that holds a marked id, and an ordinary bare URL.
// C1 (architect [ffd98f] on 5981aaa, measured there): the first fold matched a path, so a port, an encoded id, NVD's older
// address form, a change-record path, a doubled slash, a search and the API kept a working link. The address is now
// parsed; those forms are rows below, with two controls (an NVD address holding an UNMARKED id stays; a marked id is
// matched whole, never as the prefix of a longer id).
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
// C1 (architect [ffd98f] on 5981aaa): any anchor to an nvd.nist.gov host (a subdomain or a port included), whatever its path.
const anyNvdHostAnchor = (html) => anchors(html).filter(([href]) => /^https?:\/\/(?:[^/?#]*\.)?nvd\.nist\.gov(?::\d+)?(?:[/?#]|$)/i.test(href.replace(/&amp;/g, '&')));

const RED_FORMS = [
  ['link text other than the id', `See the [NVD entry](${nvd(RED)}).`, ['NVD entry']],
  ['the id plus words as link text', `See [${RED} details](${nvd(RED)}).`, ['details']],
  ['a bare URL (markdown-it linkify)', `Details: ${nvd(RED)}`, ['https://nvd.nist.gov/vuln/detail/']],
  ['an <autolink>', `Details: <${nvd(RED)}>`, ['https://nvd.nist.gov/vuln/detail/']],
  ['a reference-style link', `See [NVD][r].\n\n[r]: ${nvd(RED)}`, ['NVD']],
  ['a query on the address', `See [NVD](${nvd(RED)}?x=1).`, ['NVD']],
  ['a fragment on the address', `See [NVD](${nvd(RED)}#range).`, ['NVD']],
  ['http and a trailing slash', `See [NVD](http://nvd.nist.gov/vuln/detail/${RED}/).`, ['NVD']],
  // C1 (architect [ffd98f] on 5981aaa, measured there: each kept its href whole):
  ['an explicit port', `See [NVD](https://nvd.nist.gov:443/vuln/detail/${RED}).`, ['NVD']],
  // The check reads ids from the text, so an id written only percent-encoded is never marked (README: a non-standard
  // form is not seen); the case that matters is a marked id with an encoded link beside it.
  ['a percent-encoded id beside the marked id', `${RED}: see [NVD](https://nvd.nist.gov/vuln/detail/CVE%2D2021%2D9999).`, ['NVD']],
  ["NVD's older address form", `See [NVD](https://web.nvd.nist.gov/view/vuln/detail?vulnId=${RED}).`, ['NVD']],
  ['a change-record path', `See [NVD](https://nvd.nist.gov/vuln/detail/${RED}/change-record?changeRecordedOn=1).`, ['NVD']],
  ['a doubled slash', `See [NVD](https://nvd.nist.gov//vuln/detail/${RED}).`, ['NVD']],
  ['an NVD search for the id', `See [NVD](https://nvd.nist.gov/vuln/search/results?query=${RED}).`, ['NVD']],
  ['the NVD API for the id', `See [NVD](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${RED}).`, ['NVD']],
  ['the older address form, bare', `Details: https://web.nvd.nist.gov/view/vuln/detail?vulnId=${RED}`, ['https://web.nvd.nist.gov/view/vuln/detail?vulnId=']],
];

for (const [label, text, kept] of RED_FORMS) {
  test(`(fr) red id, ${label}: no link to its NVD page survives, and the link text stays`, async () => {
    const { html, record } = await render(text);
    assert.ok(record.notScanFindings.includes(RED), 'precondition: the check records the id as not a scan finding');
    assert.deepEqual(nvdAnchorsFor(html, RED), [], 'no anchor links the marked id to NVD');
    assert.deepEqual(anyNvdDetailAnchor(html), [], 'no anchor to an NVD detail page is left (a cut-off address included)');
    assert.deepEqual(anyNvdHostAnchor(html), [], 'no anchor to any nvd.nist.gov address is left');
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

test('(fr) C1 control: an nvd.nist.gov address holding an UNMARKED id stays, in the older form too', async () => {
  const href = `https://web.nvd.nist.gov/view/vuln/detail?vulnId=${FOUND}`;
  const { html } = await render(`See [NVD](${href}) and ${RED}.`, { engineIds: [FOUND] });
  assert.ok(anchors(html).some(([h]) => h.replace(/&amp;/g, '&') === href), 'the link to the unmarked id survives');
});

test('(fr) C1 control: a marked id is matched whole, never as the prefix of a longer unmarked id in the address', async () => {
  const LONGER = 'CVE-2021-99990';
  const { html, record } = await render(`See [NVD](${nvd(LONGER)}) and ${RED}.`, { engineIds: [LONGER] });
  assert.ok(record.notScanFindings.includes(RED) && !record.notScanFindings.includes(LONGER), 'precondition');
  assert.equal(nvdAnchorsFor(html, LONGER).length, 1, 'the link to the longer, unmarked id survives');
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
