// (ha) Operator ruling 2026-12-14 ("the CVE rule: yes"): (fr) removed a model-written link to an nvd.nist.gov address
// that holds a marked id; a link to any other site that holds it stayed (cve.org, MITRE, an advisory search, a vendor
// page), so a reader could still follow the model to a record for an id the scan did not find. Now a link the model wrote
// is removed, and its text kept, when its address holds a marked id (red: not a scan finding; amber: listed by the scan,
// not attributed), whatever the site. The (hb) forms fall in the same rule: a trailing dot on the host and a
// scheme-relative address. Driven through the real pipeline (checkAiCveIds, then buildHtmlReport with the check's record).
// FOURTH QUADRANT FIRST: a link to another site that holds an UNMARKED id stays, a link that holds no id stays, and a
// marked id is matched whole (never as the prefix of a longer id in the address).
import test from 'node:test';
import assert from 'node:assert/strict';

import { checkAiCveIds } from '../utils/ai_cve_check.mjs';
import { buildHtmlReport } from '../utils/report_html.mjs';

const RED = 'CVE-2021-9999';
const AMBER = 'CVE-2025-3891';
const FOUND = 'CVE-2021-44228';

async function render(text, { engineIds = [], listedIds = [] } = {}) {
  const { text: checked, record } = checkAiCveIds({ text, engineIds, listedIds });
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-14T00:00:00.000Z', model: 'm', md: checked, cveMarks: record });
  return { html, record };
}
const anchors = (html) => [...html.matchAll(/<a\b[^>]*\bhref="([^"]*)"[^>]*>([\s\S]*?)<\/a>/gi)].map((m) => [m[1], m[2]]);
const anchorsHolding = (html, id) => anchors(html).filter(([href]) => decodeURIComponent(href.replace(/&amp;/g, '&')).toUpperCase().includes(id));

test('(fourth quadrant, first) a link to another site that holds an UNMARKED id stays', async () => {
  const { html, record } = await render(`${FOUND}: see [cve.org](https://www.cve.org/CVERecord?id=${FOUND}).`, { engineIds: [FOUND] });
  assert.deepEqual(record.notScanFindings, [], 'precondition: nothing is marked');
  assert.equal(anchorsHolding(html, FOUND).filter(([h]) => h.includes('www.cve.org')).length, 1);
});

test('(fourth quadrant) a link that holds no id stays, beside a marked id', async () => {
  const { html, record } = await render(`${RED} is discussed in [the docs](https://example.com/docs).`);
  assert.ok(record.notScanFindings.includes(RED), 'precondition');
  assert.ok(anchors(html).some(([h]) => h === 'https://example.com/docs'));
});

test('(fourth quadrant) a marked id is matched whole: an address holding a longer unmarked id stays', async () => {
  // The check reads ids from the whole text, the address included, so the longer id is made a scan finding (unmarked).
  const { html, record } = await render(`${RED}: see [record](https://www.cve.org/CVERecord?id=${RED}0).`, { engineIds: [`${RED}0`] });
  assert.deepEqual(record.notScanFindings, [RED], 'precondition: only the shorter id is marked');
  assert.ok(anchors(html).some(([h]) => h === `https://www.cve.org/CVERecord?id=${RED}0`));
});

const FORMS = [
  ['a cve.org record', (id) => `See [cve.org](https://www.cve.org/CVERecord?id=${id}).`, ['cve.org']],
  ['the MITRE address', (id) => `See [MITRE](https://cve.mitre.org/cgi-bin/cvename.cgi?name=${id}).`, ['MITRE']],
  ['an advisory search', (id) => `See [advisories](https://github.com/advisories?query=${id}).`, ['advisories']],
  ['a vendor page with the id in its path', (id) => `See [the vendor](https://example.com/security/${id}.html).`, ['the vendor']],
  ['a bare cve.org address', (id) => `Details: https://www.cve.org/CVERecord?id=${id}`, ['https://www.cve.org/CVERecord?id=']],
  ['an <autolink> to cve.org', (id) => `Details: <https://www.cve.org/CVERecord?id=${id}>`, ['https://www.cve.org/CVERecord?id=']],
  ['(hb) a trailing dot on the NVD host', (id) => `See [NVD](https://nvd.nist.gov./vuln/detail/${id}).`, ['NVD']],
  ['(hb) a scheme-relative NVD address', (id) => `See [NVD](//nvd.nist.gov/vuln/detail/${id}).`, ['NVD']],
];

for (const [label, make, kept] of FORMS) {
  for (const [kind, id, opts, field] of [['red', RED, {}, 'notScanFindings'], ['amber', AMBER, { listedIds: [AMBER] }, 'listedNotAttributed']]) {
    test(`(ha) ${kind} id, ${label}: no link holding the id survives, and the link text stays`, async () => {
      const { html, record } = await render(`${id} ${make(id)}`, opts);
      assert.ok((record[field] ?? []).includes(id), `precondition: the check records the id (${field})`);
      assert.deepEqual(anchorsHolding(html, id), [], 'no link whose address holds the marked id');
      for (const t of kept) assert.ok(html.includes(t), `the link text "${t}" stays in the report`);
    });
  }
}
