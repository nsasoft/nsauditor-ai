// (eo) The README says what the AI files carry since the CVE-id check: the raw response with `nsauditorMeta.cveCheck`
// beside it, the marked text with its notice, and an HTML report that links no marked id to NVD. The README is frozen on
// npm at publish, so its sentences are pinned here. The two marks are READ from the code that writes them
// (utils/ai_cve_check.mjs), so renaming a mark turns this red until the README says the new one.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { NOT_IN_SCAN_MARK, LISTED_MARK, checkAiCveIds } from '../utils/ai_cve_check.mjs';
import { buildHtmlReport } from '../utils/report_html.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
const fileRow = (name) => README.split('\n').find((l) => l.startsWith(`| \`${name}\` |`));
const aiSection = () => {
  const start = README.indexOf('## AI Analysis');
  assert.ok(start >= 0, 'precondition: the section exists');
  const end = README.indexOf('\n## ', start + 1);
  return README.slice(start, end < 0 ? undefined : end);
};
// C1 (architect, on 07a4922): an id inside a link target the model wrote is left as written. (fr) (operator ruling
// 2026-12-13, "Unlink it, after 1.7.0"): the HTML report removes a model-written link to a marked id's NVD page, so the
// sentence no longer says the link still works, and the removal sentence is pinned beside it.
const LINK_TARGET_LIMIT = 'An id inside a link target the model wrote is left as written in the text, and the notice still names it.';
// (ha) 2026-12-14: widened from nvd.nist.gov to any site; the old sentence ended "A link to any other site stays."
const NVD_LINK_REMOVED = "it also removes a link the model wrote whose address holds the id, on any site (NVD, cve.org, MITRE, an advisory search, a vendor page), keeping the link's text.";

test('(eo) the scan_response_ai.json row names nsauditorMeta.cveCheck and says the file is the response with one key added', () => {
  const row = fileRow('scan_response_ai.json');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /Raw AI API response as the provider sent it, with one top-level key added, `nsauditorMeta`/);
  assert.match(row, /`nsauditorMeta\.cveCheck`/);
});

test('(eo) the scan_response_ai.txt row says a CVE id that is not a scan finding is marked and the text opens with a notice', () => {
  const row = fileRow('scan_response_ai.txt');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /not one of the scan's CVE findings is marked where it stands/);
  assert.match(row, /the conclusion opens with a notice/);
});

test('(eo) the scan_response_ai.html row says the report adds no NVD link to a marked id (never "is not linked")', () => {
  const row = fileRow('scan_response_ai.html');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /marked CVE id is shown in amber or red and the report adds no NVD link to it/);
  assert.doesNotMatch(row, /is not linked to NVD/);
});

test('(eo) the AI Analysis section names both marks as the code writes them, and says the prompt is an instruction', () => {
  const section = aiSection();
  assert.ok(section.includes(`\`${LISTED_MARK}\``), `the section does not show ${LISTED_MARK}`);
  assert.ok(section.includes(`\`${NOT_IN_SCAN_MARK}\``), `the section does not show ${NOT_IN_SCAN_MARK}`);
  assert.match(section, /an instruction to the model, not a guarantee/);
  assert.match(section, /does not judge whether a CVE the scan found applies to the version shown/);
  assert.match(section, /docs\/openai\.md/);
});

test('(eo) C1: the section states the link-target limit and never says a marked id is linked nowhere', () => {
  const section = aiSection();
  assert.ok(section.includes(LINK_TARGET_LIMIT), 'the link-target limit sentence is missing');
  assert.ok(section.includes(`adds no NVD link to it; ${NVD_LINK_REMOVED}`), 'the removal sentence is missing');
  assert.doesNotMatch(section, /link still works/);
  assert.doesNotMatch(section, /links it nowhere/);
});

test('(eo) C1 + (fr), driven: an id in a model-written link target is named by the notice and its NVD link is removed, as the README says', async () => {
  const id = 'CVE-2021-9999';
  const href = `https://nvd.nist.gov/vuln/detail/${id}`;
  const checked = checkAiCveIds({ text: `See the [NVD entry](${href}).`, engineIds: [], listedIds: [] });
  assert.ok(checked.record.notScanFindings.includes(id), 'the check counts the id');
  assert.ok(checked.notice && checked.notice.includes(id), 'the notice names the id');
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-13T00:00:00.000Z', model: 'm',
    md: `> ${checked.notice}\n\n${checked.text}`, cveMarks: checked.record });
  // (fr) Until 1.7.0 this link survived; if it ever survives again, this leg turns red and the README must say so.
  assert.ok(!html.includes(`href="${href}"`), 'the model-written link to the id is removed from the HTML');
  assert.ok(html.includes('NVD entry'), "the link's text stays");
  // (ha): the same for another site, as the README now says.
  const other = `https://www.cve.org/CVERecord?id=${id}`;
  const c2 = checkAiCveIds({ text: `See the [record](${other}).`, engineIds: [], listedIds: [] });
  const html2 = await buildHtmlReport({ host: 'h', whenIso: '2026-12-13T00:00:00.000Z', model: 'm', md: c2.text, cveMarks: c2.record });
  assert.ok(!html2.includes(`href="${other}"`) && html2.includes('record'), 'the cve.org link is removed and its text stays');
  assert.ok(README.includes(LINK_TARGET_LIMIT) && README.includes(NVD_LINK_REMOVED), 'the README states the behaviour this leg shows');
});
