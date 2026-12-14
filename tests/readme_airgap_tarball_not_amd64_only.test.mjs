// (eh) The Community README's restricted-delivery row said the offline installation tarball is "amd64 only". It is not:
// the tarball is JavaScript, and its install script was driven on a native aarch64 host with the network interface down
// (Enterprise README, "Offline installer bundle": "It is not architecture-restricted"). The amd64-only limit belongs to the
// Enterprise CONTAINER IMAGE. The README is frozen on npm at publish, so the row is pinned here.
//
// Declared, not computed: the row is found by its own words, and each assertion names the phrase it reads.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');

const deliveryRows = README.split('\n').filter((l) => l.startsWith('|') && /air-gapped \*\*DELIVERY\*\*/.test(l));
// A sentence ends at a full stop followed by a space or the cell's closing pipe.
const sentencesOf = (row) => row.split(/\.(?=\s)/).map((s) => s.trim()).filter(Boolean);

test('(eh) precondition: exactly one restricted-delivery row, and it names the offline installation tarball', () => {
  assert.equal(deliveryRows.length, 1, `rows found: ${deliveryRows.length}`);
  assert.match(deliveryRows[0], /offline installation tarball/);
});

test('(eh) every sentence of the row that says amd64-only names the container image as its subject, never the tarball', () => {
  const amd64Only = sentencesOf(deliveryRows[0]).filter((s) => /amd64[ -]only|amd64\*\* only|amd64 only/i.test(s));
  for (const s of amd64Only) {
    assert.match(s, /container image/i, `an amd64-only limit not tied to the container image: "${s}"`);
  }
});

test('(eh) the row says the tarball is not architecture-restricted and names native aarch64', () => {
  assert.match(deliveryRows[0], /not architecture-restricted/);
  assert.match(deliveryRows[0], /native `aarch64`/);
});

test('(eh) the arm64 IMAGE withdrawal is still stated: the fix moves the limit to the image, it does not drop it', () => {
  assert.match(deliveryRows[0], /arm64 images remain WITHDRAWN/);
  assert.match(deliveryRows[0], /No container image bundle ships|no container image bundle ships/);
});
