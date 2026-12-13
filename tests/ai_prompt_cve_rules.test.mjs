// tests/ai_prompt_cve_rules.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (eo) THE PROMPT TEXT, PINNED. Until 1.7.0 the prompts told the model it MAY map a CVE whenever a product and version are
// in the payload, so a "Confirmed Vulnerabilities" table could be filled from the model's memory, and nothing kept the
// model from recommending a firmware update where the scan never read the firmware version. Every prompt mode now carries the
// two rules below, word for word. They are instructions to the model; utils/ai_cve_check.mjs is the check
// (tests/ai_cve_check.test.mjs, tests/ai_cve_check_drive.test.mjs).
// The expected text is DECLARED here, not imported: a test that reads the constant it checks cannot see the constant change.
// ─────────────────────────────────────────────────────────────────────────────
import { test } from 'node:test';
import assert from 'node:assert/strict';

import * as prompts from '../utils/prompts.mjs';

const CVE_RULE = 'Name a CVE id only when that exact id is one of the scan\'s CVE findings: on a "CVEs:" line of the intelligence block when there is one, or in a CVE field on a service in the payload. A coverage-gap note that names a CVE id is not a finding: put it in the "Leads (Needs Verification)" table. Never add a CVE id from your own knowledge, or from a banner or header that quotes one, even when a product and version are present: the scan either matched no CVE for it or could not look it up. Put such a product in the "Leads (Needs Verification)" table and say the scan matched no CVE for it. NSAuditor checks every CVE id in your response against the scan\'s findings and marks the others.';
const UPDATE_RULE = 'Recommend updating firmware or software only when the payload shows the installed version of that firmware or software; otherwise recommend checking whether an update exists.';

const MODES = ['openaiSimplePrompt', 'openaiPrompt', 'openaiPromptOptimized'];

test('the exported rules are the declared text', () => {
  assert.equal(prompts.AI_CVE_RULE, CVE_RULE);
  assert.equal(prompts.AI_UPDATE_RULE, UPDATE_RULE);
});

for (const mode of MODES) {
  test(`${mode} carries both rules word for word`, () => {
    const p = prompts[mode];
    assert.equal(typeof p, 'string');
    assert.ok(p.includes(CVE_RULE), `${mode}: the CVE rule`);
    assert.ok(p.includes(UPDATE_RULE), `${mode}: the update rule`);
    assert.doesNotMatch(p, /\$\{/, `${mode}: no unexpanded template`);
  });

  test(`${mode} no longer lets a product and version alone license a CVE id`, () => {
    const p = prompts[mode];
    assert.doesNotMatch(p, /Only map to CVEs when BOTH product AND version/i);
    assert.doesNotMatch(p, /If a product AND version are not both present[^.]*do NOT map to a CVE/i);
    assert.doesNotMatch(p, /only when product\+version are proven by evidence/i);
    assert.doesNotMatch(p, /CVE mappings have supporting product\+version evidence/i);
  });
}

test('the rule does not spell out the marks (a model told the words can write them: they are removed on arrival anyway)', async () => {
  const { NOT_IN_SCAN_MARK, LISTED_MARK } = await import('../utils/ai_cve_check.mjs');
  for (const mode of MODES) {
    assert.ok(!prompts[mode].includes(NOT_IN_SCAN_MARK), `${mode}: no "${NOT_IN_SCAN_MARK}"`);
    assert.ok(!prompts[mode].includes(LISTED_MARK), `${mode}: no "${LISTED_MARK}"`);
  }
});
