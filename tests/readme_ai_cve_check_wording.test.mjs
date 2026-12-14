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
// C1 (architect, on 07a4922): an id inside a link target the model wrote is left as written, so the link still works.
const LINK_TARGET_LIMIT = 'An id inside a link target the model wrote is left as written, so that link still works; the notice still names it.';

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
  assert.match(section, /adds no NVD link to it; a link the model wrote whose address holds the id stays/);
  assert.doesNotMatch(section, /links it nowhere/);
});

test('(eo) C1, driven: an id in a model-written link target is named by the notice and its href survives, as the README says', async () => {
  const id = 'CVE-2021-9999';
  const href = `https://nvd.nist.gov/vuln/detail/${id}`;
  const checked = checkAiCveIds({ text: `See the [NVD entry](${href}).`, engineIds: [], listedIds: [] });
  assert.ok(checked.record.notScanFindings.includes(id), 'the check counts the id');
  assert.ok(checked.notice && checked.notice.includes(id), 'the notice names the id');
  const html = await buildHtmlReport({ host: 'h', whenIso: '2026-12-13T00:00:00.000Z', model: 'm',
    md: `> ${checked.notice}\n\n${checked.text}`, cveMarks: checked.record });
  // If the product ever unlinks it, this leg turns red, and the README's limit sentence must change with it.
  assert.ok(html.includes(`href="${href}"`), 'the model-written link to the id survives in the HTML');
  assert.ok(README.includes(LINK_TARGET_LIMIT), 'the README states the limit this behaviour shows');
});
