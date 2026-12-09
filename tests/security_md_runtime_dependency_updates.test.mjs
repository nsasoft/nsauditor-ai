/**
 * SECURITY.md's Node.js runtime section says what the floor's advisory fixes on the 24.x line. The December 2026 advisory
 * (https://nodejs.org/en/blog/vulnerability/december-2026-security-releases, which names 24.24.0) lists sixteen CVEs for 24.x
 * AND, in its "Dependency updates" section, updates llhttp, openssl, undici and zstd on 24.x "to address public
 * vulnerabilities", naming no CVE for them. A section that listed the CVEs and limited "not assessed" to them would present the
 * CVE list as everything the release changes for security (architect v510 verdict on NODE-B, C1). This pins the sentence that
 * says so, in its place: after the CVEs' not-assessed paragraph, before the previous floor's paragraph. When the floor moves to
 * another advisory, rewrite this test from that advisory's own sections.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const flat = (s) => s.replace(/\s+/g, ' ');
const DOC = flat(fs.readFileSync(path.join(ROOT, 'SECURITY.md'), 'utf8'));
const SENTENCE = 'The same advisory states that the release also updates llhttp, OpenSSL, undici and zstd on the 24.x line "to address public vulnerabilities" and names no CVE for them; what those updates reach in NSAuditor code was not assessed for this release either.';
const BEFORE = 'What each of them reaches in NSAuditor code was not assessed for this release:';
const AFTER = 'From Community 1.2.0 until 1.4.0 the supported runtime floor was';
const count = (s, sub) => s.split(sub).length - 1;

test("SECURITY.md names the advisory's dependency updates for 24.x and says their reach was not assessed, once, in place", () => {
  assert.equal(count(DOC, SENTENCE), 1, 'the dependency-updates sentence occurs exactly once');
  assert.equal(count(DOC, BEFORE), 1, 'the CVEs\' not-assessed paragraph occurs once');
  assert.equal(count(DOC, AFTER), 1, "the previous floor's paragraph occurs once");
  const i = DOC.indexOf(SENTENCE);
  assert.ok(DOC.indexOf(BEFORE) < i && i < DOC.indexOf(AFTER), "it sits after the CVEs' not-assessed paragraph and before the previous floor's paragraph");
});

test("the section it completes is the December 2026 advisory's, at the floor package.json declares", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.engines.node, '>=24.24.0');
  assert.ok(DOC.includes('## The Node.js runtime: 24.24.0 or newer'), 'the section heading names the floor');
  assert.ok(DOC.includes('https://nodejs.org/en/blog/vulnerability/december-2026-security-releases'), 'the section cites the advisory');
});
