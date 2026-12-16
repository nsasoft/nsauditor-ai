/**
 * The Community copy of the EULA, §6 and its header (operator, 2026-12-16 UTC: "2.1, align all of §6"; the EULA is
 * Version 2.1, the Community copy's §6 is the Enterprise copy's §6 word for word, and one effective date is set at the
 * Community release that first ships it, 1.8.0). Word-for-word parity is pinned in Enterprise, which can read both
 * copies; this file pins what this package alone can check.
 *
 * (s1) §6 has its six clauses, 6.1 to 6.6, in order.
 * (s2) §6.6 does not say this package ships the egress register: `npm pack --dry-run` here has no
 *      utils/egress_register.mjs, so the sentence must name the editions that do (the Pro and Enterprise Editions).
 * (s3) §6.6's "get_vulnerabilities honors that setting from …" names a Community version that has shipped or is this
 *      one: "the Community Edition release after X" only while this package is X or older; "Community Edition X" only
 *      once this package is X or newer. So the release commit must rewrite it (red at a bump that leaves it).
 * (s4) From VERSION_2_1_FROM, the header reads Version 2.1 and the Effective Date is that release's CHANGELOG date.
 *
 * LIMITS: (s3) reads the version the sentence names, not the code; the refusal itself is pinned in
 * tests/mcp_get_vulnerabilities_offline.test.mjs. (s4) checks one date against one heading: it cannot tell the date
 * was set from `date -u`.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const run = promisify(execFile);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EULA = readFileSync(path.join(ROOT, 'docs/EULA-nsauditor-ai.md'), 'utf8');
const VERSION = JSON.parse(readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const CHANGELOG = readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
const VERSION_2_1_FROM = '1.8.0';   // the operator's ruling: Version 2.1 ships first with Community 1.8.0
const REGISTER_FILE = 'utils/egress_register.mjs';

const cmp = (a, b) => {
  const [x, y] = [a, b].map((v) => v.split('.').map(Number));
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
};
const clause = (md, id) => md.split('\n').find((l) => l.startsWith(`**${id} `)) ?? '';

export function section6Ids(md) {
  const at = md.indexOf('\n## 6. ');
  const end = md.indexOf('\n## 7. ', at);
  return [...md.slice(at, end).matchAll(/^\*\*(6\.\d+) /gm)].map((m) => m[1]);
}

export function registerDefects(p66, shipsRegister) {
  const m = p66.match(/egress register, which is distributed with (.+?) \(`([^`]+)`/);
  if (!m) return ['§6.6 does not say what distributes the egress register'];
  if (shipsRegister) return [];
  if (/\b(the Software|the Community Edition)\b/.test(m[1])) return [`§6.6 says the register is distributed with ${m[1]}, and this package does not ship ${m[2]}`];
  return m[1] === 'the Pro and Enterprise Editions' ? [] : [`§6.6 names "${m[1]}" as distributing the register`];
}

export function honorsFromDefects(p66, version) {
  const after = p66.match(/honors that setting from the Community Edition release after (\d+\.\d+\.\d+)/);
  const from = p66.match(/honors that setting from Community Edition (\d+\.\d+\.\d+)/);
  if (!after && !from) return ['§6.6 does not say from which Community version get_vulnerabilities honors the setting'];
  if (after && cmp(version, after[1]) > 0) return [`this package is ${version}: "the Community Edition release after ${after[1]}" is now ${version}`];
  if (from && cmp(from[1], version) > 0) return [`§6.6 names Community Edition ${from[1]}, and this package is ${version}`];
  return [];
}

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
export function headerDefects(md, changelog, version) {
  if (cmp(version, VERSION_2_1_FROM) < 0) return [];
  const defects = [];
  const v = md.match(/^\*\*Version: ([\d.]+)\*\*$/m)?.[1];
  if (v !== '2.1') defects.push(`the header says Version ${v}, not 2.1`);
  const iso = changelog.match(new RegExp(`^## ${VERSION_2_1_FROM.replace(/\./g, '\\.')} \\((\\d{4})-(\\d{2})-(\\d{2})\\)`, 'm'));
  if (!iso) return [...defects, `CHANGELOG has no dated ${VERSION_2_1_FROM} heading`];
  const want = `${MONTHS[Number(iso[2]) - 1]} ${Number(iso[3])}, ${iso[1]}`;
  const got = md.match(/^\*\*Effective Date: (.+)\*\*$/m)?.[1];
  if (got !== want) defects.push(`the Effective Date is "${got}", not ${want} (the ${VERSION_2_1_FROM} release date)`);
  return defects;
}

test('the readers are not vacuous: each planted form is caught and each ruled form passes', () => {
  assert.deepEqual(section6Ids('\n## 6. X\n**6.1 A.** a\n**6.2 B.** b\n## 7. Y\n**7.1 C.** c'), ['6.1', '6.2'], 'control: §6 is read up to §7');
  const reg = 'egress register, which is distributed with the Pro and Enterprise Editions (`utils/egress_register.mjs` in the @nsasoft/nsauditor-ai-ee package) and';
  assert.deepEqual(registerDefects(reg, false), [], 'control: the ruled form passes');
  assert.equal(registerDefects(reg.replace('the Pro and Enterprise Editions', 'the Software'), false).length, 1, 'planted: "with the Software"');
  assert.equal(registerDefects(reg.replace('the Pro and Enterprise Editions', 'the Community Edition'), false).length, 1, 'planted: "with the Community Edition"');
  const after = 'the `get_vulnerabilities` tool honors that setting from the Community Edition release after 1.7.1, and not before.';
  const from = 'the `get_vulnerabilities` tool honors that setting from Community Edition 1.8.0, and not before.';
  assert.deepEqual(honorsFromDefects(after, '1.7.1'), [], 'control: "after 1.7.1" while this is 1.7.1');
  assert.equal(honorsFromDefects(after, '1.8.0').length, 1, 'planted: a bump that leaves "after 1.7.1"');
  assert.deepEqual(honorsFromDefects(from, '1.8.0'), [], 'control: "1.8.0" at 1.8.0');
  assert.equal(honorsFromDefects(from, '1.7.1').length, 1, 'planted: naming 1.8.0 before it ships');
  const head = '**Effective Date: December 16, 2026**\n**Version: 2.1**';
  const log = '## 1.8.0 (2026-12-16) — x';
  assert.deepEqual(headerDefects(head, log, '1.8.0'), [], 'control: the ruled header passes');
  assert.equal(headerDefects(head.replace('2.1', '2.0'), log, '1.8.0').length, 1, 'planted: Version 2.0 at 1.8.0');
  assert.equal(headerDefects(head.replace('December 16', 'December 17'), log, '1.8.0').length, 1, 'planted: a date not the release date');
  assert.equal(headerDefects(head, '## Unreleased', '1.8.0').length, 1, 'planted: no dated 1.8.0 heading');
  assert.deepEqual(headerDefects('**Version: 2.0**', '', '1.7.1'), [], 'control: before 1.8.0 the header is not checked');
});

test('(s1) EULA §6 has clauses 6.1 to 6.6 in order', () => {
  assert.deepEqual(section6Ids(EULA), ['6.1', '6.2', '6.3', '6.4', '6.5', '6.6']);
});

test('(s2) EULA §6.6 does not say this package ships the egress register (measured with npm pack --dry-run)', async () => {
  const { stdout } = await run('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 });
  const files = JSON.parse(stdout)[0].files.map((f) => f.path);
  assert.ok(files.includes('docs/EULA-nsauditor-ai.md'), 'control: the EULA ships in this package');
  assert.deepEqual(registerDefects(clause(EULA, '6.6'), files.includes(REGISTER_FILE)), []);
  // (s2b) the document §6.6 says reproduces the register "is distributed with every edition": it is in THIS package.
  const cite = (p66) => p66.match(/and reproduced in `([^`]+)`, which is distributed with every edition of the Software\./)?.[1] ?? null;
  assert.equal(cite('and reproduced in its technical documentation (`docs/architecture.md`, "The egress register").'), null, 'planted: the former citation is not the ruled form');
  const cited = cite(clause(EULA, '6.6'));
  assert.ok(cited, '§6.6 does not cite the register document in the ruled form');
  assert.ok(files.includes(cited), `${cited}, which §6.6 says every edition distributes, is not in this package`);
});

test('(s3) EULA §6.6 names a Community version for get_vulnerabilities that this package is not older than, or the release after this one', () => {
  assert.deepEqual(honorsFromDefects(clause(EULA, '6.6'), VERSION), []);
});

test(`(s4) from Community ${VERSION_2_1_FROM}, the header is Version 2.1 with that release's date`, () => {
  assert.deepEqual(headerDefects(EULA, CHANGELOG, VERSION), []);
});
