// tests/cpe_unread_version_placeholder.test.mjs
// generateCpe built a CPE whose version was the probes' word for "no version read": a bare "Server: nginx" header gave
// the row version "Unknown" and the CPE cpe:2.3:a:f5:nginx:Unknown, and Enterprise 2.8.0's local store listed 42 CVE ids
// for it (measured 2026-12-17) — findings for a version the scan never read. generateCpe now gives NO CPE for such a
// version. The placeholder set is DERIVED here from what the Community probes write when the version is unread (the
// literal after `||` in a `version` expression), printed, and every member is driven against every CPE_MAP key.
// A null, undefined or empty version keeps today's behaviour (the `*` version), pinned below.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { generateCpe, CPE_MAP } from '../utils/cpe.mjs';

const PLUGINS = join(dirname(fileURLToPath(import.meta.url)), '..', 'plugins');
// One expression: it stops at `;` `,` `}` or a line end, so a neighbouring key's fallback is not read as the version's.
const FALLBACK = /\bversion\s*[:=][^;,}\n]*?\|\|\s*(['"])([^'"\n]*)\1/g;

function census() {
  const sites = [];
  for (const f of readdirSync(PLUGINS).filter((n) => n.endsWith('.mjs')).sort()) {
    const src = readFileSync(join(PLUGINS, f), 'utf8');
    for (const m of src.matchAll(FALLBACK)) sites.push({ file: f, literal: m[2] });
  }
  return sites;
}

const SITES = census();
const DERIVED = [...new Set(SITES.map((s) => s.literal))].sort();
// The empty string is falsy: generateCpe reads it as NO version (absent), the branch pinned at the end.
const PLACEHOLDERS = DERIVED.filter((v) => v !== '');

test('census: the plugins write an unread-version fallback at many sites (must-match control)', (t) => {
  t.diagnostic(`fallback sites: ${SITES.length}; derived literals: ${JSON.stringify(DERIVED)}`);
  assert.ok(SITES.length >= 15, `only ${SITES.length} fallback sites matched — the census pattern stopped matching`);
  assert.ok(SITES.some((s) => s.file === 'http_probe.mjs'), 'the HTTP probe adapter\'s own fallback is in the census');
  assert.ok(SITES.some((s) => s.file === 'result_concluder.mjs'), 'the concluder\'s generic fallback is in the census');
  assert.ok(PLACEHOLDERS.length >= 1);
});

for (const p of PLACEHOLDERS) {
  test(`generateCpe(<every CPE_MAP key>, ${JSON.stringify(p)}) gives no CPE: an unread version is no version`, () => {
    for (const key of Object.keys(CPE_MAP)) {
      assert.equal(generateCpe(key, p), null, `${key} with ${JSON.stringify(p)}`);
    }
  });
}

test('a version that WAS read still builds its CPE', () => {
  assert.equal(generateCpe('nginx', '1.18.0'), 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*');
  assert.equal(generateCpe('OpenSSH', '8.3p1'), 'cpe:2.3:a:openbsd:openssh:8.3:p1:*:*:*:*:*:*');
});

test('a null, undefined or empty version keeps today\'s CPE (the * version), pinned', () => {
  for (const v of [null, undefined, '']) {
    assert.equal(generateCpe('nginx', v), 'cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*', `version ${JSON.stringify(v)}`);
  }
});

test('a program that is an Object.prototype property, not a CPE_MAP key, gives no CPE (no cpe:2.3:a:undefined:undefined)', () => {
  for (const p of ['constructor', '__proto__', 'Constructor']) {
    assert.equal(generateCpe(p, '1.0'), null, p);
  }
});
