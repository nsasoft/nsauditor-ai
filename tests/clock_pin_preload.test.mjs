// tests/clock_pin_preload.test.mjs — tests/helpers/clock_pin_preload.mjs, driven in a child node (board N285; it pins the clock
// of tests/dns_posture_dnssec_cli.test.mjs L8's after-scan child). A pin moves the no-argument clock and nothing built from a
// value, and a pin that cannot be read refuses to load: a silent no-op would run L8 on the real clock while claiming not to.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import cp from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PIN = fileURLToPath(new URL('./helpers/clock_pin_preload.mjs', import.meta.url));
const PROBE = [
  "const t0 = Date.now(), d = new Date(), s = Date(), fixed = new Date(0), parsed = Date.parse('2000-01-01T00:00:00Z');",
  'class Sub extends Date {} const sub = new Sub();',
  'console.log(JSON.stringify({ t0, d: d.getTime(), s: Date.parse(s), fixed: fixed.getTime(), parsed, utc: Date.UTC(2000, 0, 1),',
  '  isDate: d instanceof Date, subOk: sub instanceof Sub && sub instanceof Date, sub: sub.getTime() }));',
].join('\n');

function child(at) {
  const env = { ...process.env };
  for (const k of ['NODE_TEST_CONTEXT', 'NODE_OPTIONS', 'NSA_TEST_CLOCK_AT']) delete env[k];
  if (at !== undefined) env.NSA_TEST_CLOCK_AT = at;
  return cp.spawnSync(process.execPath, ['--import', PIN, '--input-type=module', '-e', PROBE], { env, encoding: 'utf8', timeout: 30_000 });
}

test('(fourth quadrant, first) a pin moves the no-argument clock to the pinned instant, and nothing built from a value', () => {
  const at = '2026-11-28T01:25:18.802Z';
  const pin = Date.parse(at);
  const r = child(at);
  assert.equal(r.status, 0, r.stderr);
  const o = JSON.parse(r.stdout);
  for (const k of ['t0', 'd', 'sub']) assert.ok(o[k] >= pin && o[k] < pin + 10_000, `${k}: ${new Date(o[k]).toISOString()} vs pin ${at}`);
  // Date() called as a function prints whole seconds.
  assert.ok(o.s >= pin - 1000 && o.s < pin + 10_000, `Date(): ${new Date(o.s).toISOString()} vs pin ${at}`);
  assert.deepEqual([o.fixed, o.parsed, o.utc], [0, Date.parse('2000-01-01T00:00:00Z'), Date.UTC(2000, 0, 1)]);
  assert.deepEqual([o.isDate, o.subOk], [true, true]);
});

test('a missing, empty or unparseable NSA_TEST_CLOCK_AT refuses to load, naming the variable', () => {
  for (const at of [undefined, '', 'not-a-date']) {
    const r = child(at);
    assert.notEqual(r.status, 0, `exit status for ${JSON.stringify(at)}`);
    assert.match(r.stderr, /clock_pin_preload: NSA_TEST_CLOCK_AT must be an ISO instant/, `stderr for ${JSON.stringify(at)}`);
  }
});
