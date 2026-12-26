/**
 * What `feed import` prints about the records it left out. NVD lists many CVEs with no product data (CPE); no lookup by
 * CPE can return them, so the line must say that a scan cannot report them, and never that nothing was lost. Enterprise
 * 2.12.0 and newer splits that count by publication year and NVD status; an older Enterprise returns the total alone.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { importSkipLines } from '../utils/feed_output.mjs';

const BASE = { imported: 10, skipped: 9, skippedRejected: 2, skippedNoCpe: 7, skippedMalformed: 0 };
const SPLIT = { 2024: { Deferred: 4 }, 2026: { 'Awaiting Analysis': 2, Deferred: 1 } };

test('the no-CPE records are stated as CVEs a scan cannot report, with their years and statuses', () => {
  const text = importSkipLines({ ...BASE, skippedNoCpeByYear: SPLIT }).join('\n');
  assert.match(text, /2 withdrawn by NVD \(Rejected\), 7 with no CPE match data/);
  assert.match(text, /by year published: 2024: 4, 2026: 3/);
  assert.match(text, /by NVD status: Deferred: 5, Awaiting Analysis: 2/);
  assert.match(text, /NVD lists 7 CVE records? without product data \(CPE\)/);
  assert.match(text, /cannot be matched/);
  assert.match(text, /no CVE/i);
  assert.doesNotMatch(text, /not data loss/i);
  assert.doesNotMatch(text, /Malformed/);
});

test('an older Enterprise, without the split: the total and the same sentence', () => {
  const lines = importSkipLines(BASE);
  assert.match(lines.join('\n'), /NVD lists 7 CVE records/);
  assert.doesNotMatch(lines.join('\n'), /by year published|by NVD status|undefined|NaN/);
});

test('withdrawn records alone: no sentence about product data', () => {
  const text = importSkipLines({ ...BASE, skipped: 2, skippedNoCpe: 0, skippedNoCpeByYear: {} }).join('\n');
  assert.match(text, /2 withdrawn by NVD/);
  assert.doesNotMatch(text, /product data|by year/);
});

test('malformed records still ask for the file again; nothing left out prints nothing', () => {
  assert.match(importSkipLines({ ...BASE, skippedMalformed: 1 }).join('\n'), /re-download the feed and check its checksum/);
  assert.deepEqual(importSkipLines({ imported: 3, skipped: 0 }), []);
  assert.deepEqual(importSkipLines({ imported: 3, skipped: 4, skippedSuperseded: 4 }), []);
});

test('the CLI prints through this helper and nowhere says "not data loss"', () => {
  const src = fs.readFileSync(new URL('../cli.mjs', import.meta.url), 'utf8');
  assert.match(src, /importSkipLines\(out\)/);
  assert.doesNotMatch(src, /not data loss/i);
});
