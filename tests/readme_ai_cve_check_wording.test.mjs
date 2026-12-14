// (eo) The README says what the AI files carry since the CVE-id check: the raw response with `nsauditorMeta.cveCheck`
// beside it, the marked text with its notice, and an HTML report that links no marked id to NVD. The README is frozen on
// npm at publish, so its sentences are pinned here. The two marks are READ from the code that writes them
// (utils/ai_cve_check.mjs), so renaming a mark turns this red until the README says the new one.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { NOT_IN_SCAN_MARK, LISTED_MARK } from '../utils/ai_cve_check.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
const fileRow = (name) => README.split('\n').find((l) => l.startsWith(`| \`${name}\` |`));

test('(eo) the scan_response_ai.json row names nsauditorMeta.cveCheck and keeps "raw" for the response', () => {
  const row = fileRow('scan_response_ai.json');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /Raw AI API response/);
  assert.match(row, /`nsauditorMeta\.cveCheck`/);
});

test('(eo) the scan_response_ai.txt row says a CVE id that is not a scan finding is marked and the text opens with a notice', () => {
  const row = fileRow('scan_response_ai.txt');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /not one of the scan's CVE findings is marked where it stands/);
  assert.match(row, /opens with a notice/);
});

test('(eo) the scan_response_ai.html row says a marked id is not linked to NVD', () => {
  const row = fileRow('scan_response_ai.html');
  assert.ok(row, 'precondition: the row exists');
  assert.match(row, /marked CVE id is shown in amber or red and is not linked to NVD/);
});

test('(eo) the AI Analysis section names both marks as the code writes them, and says the prompt is an instruction', () => {
  const start = README.indexOf('## AI Analysis');
  assert.ok(start >= 0, 'precondition: the section exists');
  const end = README.indexOf('\n## ', start + 1);
  const section = README.slice(start, end < 0 ? undefined : end);
  assert.ok(section.includes(`\`${LISTED_MARK}\``), `the section does not show ${LISTED_MARK}`);
  assert.ok(section.includes(`\`${NOT_IN_SCAN_MARK}\``), `the section does not show ${NOT_IN_SCAN_MARK}`);
  assert.match(section, /an instruction to the model, not a guarantee/);
  assert.match(section, /does not judge whether a CVE the scan found applies to the version shown/);
  assert.match(section, /docs\/openai\.md/);
});
