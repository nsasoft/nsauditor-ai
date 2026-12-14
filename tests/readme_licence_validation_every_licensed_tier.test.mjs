// README:98 said offline licence validation runs at "every tier". Community has no licence (its column in that row is
// "—"), so "every tier" claimed a validation that does not exist there. The Enterprise README says "every licensed tier"
// (README:30, :73, :840). The README is frozen on npm at publish, so the wording is pinned here.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readLicenceTierLines = (text) => text.split('\n').filter((l) => /licen[cs]e validation/i.test(l));

test('no README line ties licence validation to "every tier" without "licensed"', () => {
  const lines = readLicenceTierLines(fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8'));
  assert.ok(lines.length > 0, 'precondition: the README names licence validation');
  const bare = lines.filter((l) => /\bevery tier\b/i.test(l));
  assert.deepEqual(bare, [], 'licence validation said to run at "every tier" (Community has no licence)');
});

test('the air-gapped operation row says "every licensed tier"', () => {
  const row = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8').split('\n')
    .find((l) => l.startsWith('| Air-gapped **operation**'));
  assert.ok(row, 'precondition: the air-gapped operation row exists');
  assert.match(row, /offline licence validation \(local ES256, no callback, every licensed tier\)/);
});
