// A PLUGIN MESSAGE ENTERPRISE CORRECTED IS THE SAME FINDING IN `report --since`.
//
// The delta keys a plugin row on its title and on a digest of its messages, so a corrected sentence would read RESOLVED in its
// old words beside NEW in its new ones. The list of corrected messages is Enterprise's: `report --since` reads it from the
// installed Enterprise and keys an older message in the current words; the report shows the words each run recorded. With no
// list, the report says in one line what the comparison cannot tell.
//
// The rows here are invented. Enterprise's own rows are driven in Enterprise's suite (tests/finding_reworded_identity.test.mjs).
import './helpers/no_operator_dotenv.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runReport } from '../cli.mjs';
import { resolveCapabilities } from '../utils/capabilities.mjs';
import { newRunId, writeRunStart, appendHostWritten, finalizeRunRecord } from '../utils/run_record.mjs';
import { shapeFinding } from '../utils/report_inputs.mjs';
import { currentPluginText, rewordedTextOf } from '../utils/finding_identity.mjs';
import { CORRECTED_MESSAGES_NOT_READ } from '../utils/scan_delta.mjs';

const WAS = 'is off, which rule 9 forbids.'; const NOW = 'is off. Rule 9 names no setting.';
const ROWS = [{ plugin: '1070', was: WAS, now: NOW }];
const EE = { EE_VERSION: '9.2.0', REWORDED_PLUGIN_TEXT: ROWS };
const LONG = 'a long lead that pushes the words past the cut of the title '.repeat(4);
const f = (text, resource = 'object-1') => ({ severity: 'MEDIUM', resource, issues: [text] });

async function mkRun(outRoot, { startedAt, findings, eeVersion, pluginId }) {
  const runId = newRunId(); const dir = `d-${runId}`;
  await writeRunStart(outRoot, { runId, startedAt, hostsRequested: ['aws'], pluginsRequested: [pluginId], portsRequested: '', tier: 'enterprise', ceVersion: '1.9.0', eeVersion });
  fs.mkdirSync(path.join(outRoot, dir), { recursive: true });
  fs.writeFileSync(path.join(outRoot, dir, 'scan_conclusion_raw.json'), JSON.stringify({ runId,
    pluginStatus: [{ id: pluginId, name: 'p', status: 'ran', reason: null }], results: [{ id: pluginId, name: 'p', result: { up: true, findings } }] }));
  await appendHostWritten(outRoot, runId, { host: 'aws', dir });
  await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
  return runId;
}

/** Two saved runs compared by the function the CLI dispatches to. `counts`: new, resolved, changed, not comparable, unchanged. */
async function compare(before, after, { ee = EE, versions = ['9.1.0', '9.2.0'], pluginId = '1070', seams = null, since = 'prior' } = {}) {
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-reworded-'));
  try {
    await mkRun(outRoot, { startedAt: '2026-12-01T00:00:00.000Z', findings: before, eeVersion: versions[0], pluginId });
    const run = await mkRun(outRoot, { startedAt: '2026-12-08T00:00:00.000Z', findings: after, eeVersion: versions[1], pluginId });
    const out = path.join(outRoot, 'r.html');
    const r = await runReport({ from: outRoot, format: 'executive', run, since, out }, resolveCapabilities('pro'), seams ?? { importEE: async () => ee });
    assert.equal(r.code, 0, r.stderr);
    const m = /delta vs \S+: (\d+) new · (\d+) resolved · (\d+) changed · (\d+) not-comparable · (\d+) unchanged/.exec(r.stdout);
    return { counts: m?.slice(1).map(Number), html: fs.readFileSync(out, 'utf8'),
      lines: r.stdout.split('\n').filter((l) => l.includes(CORRECTED_MESSAGES_NOT_READ)).length };
  } finally { fs.rmSync(outRoot, { recursive: true, force: true }); }
}
let asked = 0;
const absent = { resolveEE: () => { asked += 1; throw Object.assign(new Error('not found'), { code: 'ERR_MODULE_NOT_FOUND' }); } };

test('(first) without a list row, an edited message is one resolved and one new', async () => {
  assert.deepEqual((await compare([f('one message')], [f('another message')])).counts, [1, 1, 0, 0, 0]);
});

test('a corrected message is one unchanged finding, whichever run holds the old words, inside the title and past its cut', async () => {
  for (const lead of ['', LONG]) {
    const old = f(`${lead}Key k ${WAS} After.`); const cur = f(`${lead}Key k ${NOW} After.`);
    for (const [b, c] of [[old, cur], [cur, old], [old, old]]) {
      const r = await compare([b], [c]);
      assert.deepEqual([r.counts, r.lines], [[0, 0, 0, 0, 1], 0]);
    }
  }
});

test('two objects stay two, and another plugin\'s row is not rewritten', async () => {
  assert.deepEqual((await compare([f(WAS)], [f(NOW), f(NOW, 'object-2')])).counts, [1, 0, 0, 0, 1]);
  assert.deepEqual((await compare([f(WAS)], [f(NOW)], { pluginId: '1020' })).counts, [1, 1, 0, 0, 0]);
});

test('with no usable list the finding shows twice, and one line in the terminal and in the report says why', async () => {
  const cases = { 'not installed': { seams: absent }, 'does not load': { seams: { importEE: async () => { throw new Error('broken'); } } },
    'older, no list': { ee: { EE_VERSION: '9.2.0' } }, 'a row that cannot be applied': { ee: { ...EE, REWORDED_PLUGIN_TEXT: [...ROWS, { plugin: '1070', was: '', now: 'x' }] } } };
  for (const [name, opts] of Object.entries(cases)) {
    const r = await compare([f(WAS)], [f(NOW)], opts);
    assert.deepEqual([r.counts, r.lines], [[1, 1, 0, 0, 0], 1], name);
    assert.ok(r.html.includes(CORRECTED_MESSAGES_NOT_READ.slice(0, 48)), name);
  }
  assert.equal(asked, 1, 'the absent case is decided by the resolver');
});

test('an installed Enterprise older than a run still applies its list, and the line says that list may be short', async () => {
  const r = await compare([f(WAS)], [f(NOW)], { versions: ['9.1.0', '9.3.0'] });
  assert.deepEqual([r.counts, r.lines], [[0, 0, 0, 0, 1], 1]);
});

test('no line where nothing can have been corrected: one Enterprise version, or runs without Enterprise', async () => {
  for (const versions of [['9.1.0', '9.1.0'], [null, null]]) {
    assert.equal((await compare([f('m')], [f('m')], { versions, seams: absent })).lines, 0, String(versions));
  }
});

test('the report shows the words the run recorded, and only a list changes the key', () => {
  const plain = shapeFinding('aws', f(`Key k ${WAS}`), '1070', 'p'); const keyed = shapeFinding('aws', f(`Key k ${WAS}`), '1070', 'p', ROWS);
  assert.ok(keyed.title.includes(WAS)); assert.equal(keyed.detail, plain.detail); assert.equal(keyed.id, plain.id);
  assert.equal(plain.identityTitle, null); assert.ok(keyed.identityTitle.includes(NOW)); assert.notEqual(keyed.contentDigest, plain.contentDigest);
  assert.equal(currentPluginText(1070, `x ${WAS}`, ROWS), `x ${NOW}`, 'a numeric id is the same plugin');
  assert.equal(currentPluginText('1070', WAS), WAS);
  assert.equal(rewordedTextOf(null), null); assert.deepEqual(rewordedTextOf({ REWORDED_PLUGIN_TEXT: [] }), []);
});
