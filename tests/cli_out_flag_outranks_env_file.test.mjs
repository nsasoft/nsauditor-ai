import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';
// tests/cli_out_flag_outranks_env_file.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (cy), Community 1.6.0 — AN --out ON THE COMMAND LINE IS WHERE THE SCAN WRITES (operator ruling 2026-12-12, verbatim: "if
// in command line client is specified output it just go there").
//
// `--out` was stored as SCAN_OUT_PATH while the arguments were read, and the --env file was applied on top of the
// environment afterwards (override-on), so a SCAN_OUT_PATH line in that file won: the host folder, the run record and
// scan_history.jsonl went to the file's folder, not the one the user named. Measured on Community 1.6.0 before this fix
// (v547, /Volumes/T9/dev/v547/cy/): an absolute and a relative --out both lost to the file; --out won over the exported
// environment; with no --out the file's, or the exported, SCAN_OUT_PATH applied. And the scan named the folder only inside
// its JSON dump.
// Now: --out wins over the file and the exported environment; with no --out the file, then the exported environment,
// apply as before (FOURTH QUADRANT FIRST); and the scan's last stderr lines name the folder it wrote to.
// THE PUBLISHED BIN, offline: the target is 192.0.2.1 (RFC 5737) and the one plugin run is 060, which declines an IP literal.
// ─────────────────────────────────────────────────────────────────────────────
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BIN = path.join(HERE, '..', 'bin', 'nsauditor-ai.mjs');
const WORK = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-out-flag-')));
after(() => fs.rmSync(WORK, { recursive: true, force: true }));

let n = 0;
/** Run the bin's scan in a fresh working directory holding `scan.env` (SCAN_OUT_PATH=from-envfile/). */
function scanIn(args, { exported = null } = {}) {
  const cwd = path.join(WORK, `cwd-${n += 1}`);
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'scan.env'), 'SCAN_OUT_PATH=from-envfile/\n');
  const env = { ...process.env, AI_ENABLED: 'false' };
  for (const k of ['SCAN_OUT_PATH', 'OPENAI_OUT_PATH', 'NSA_ALLOW_ALL_HOSTS', 'NODE_TEST_CONTEXT']) delete env[k];
  if (exported) env.SCAN_OUT_PATH = exported;
  const r = spawnSync(process.execPath, [BIN, 'scan', '--host', '192.0.2.1', '--plugins', '060', ...args],
    { cwd, env: withNoDotenv(env), encoding: 'utf8', timeout: 120_000 });
  /** The folder (relative to cwd) holding the run record, or null. */
  const recordDirs = fs.readdirSync(cwd, { recursive: true }).filter((f) => /^scan_run_.+\.json$/.test(path.basename(f)))
    .map((f) => path.dirname(f));
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, cwd, recordDirs };
}
const ok = (r) => assert.equal(r.status, 0, `exit ${r.status}; stderr: ${r.stderr.slice(-400)}`);

// ── FOURTH QUADRANT FIRST: with no --out, the file's SCAN_OUT_PATH and then the exported one still apply ─────────────
test('(first) no --out, --env file with SCAN_OUT_PATH: the scan writes to the file\'s folder, as before', () => {
  const r = scanIn(['--env', './scan.env']);
  ok(r);
  assert.deepEqual(r.recordDirs, ['from-envfile']);
});
test('(first) no --out, SCAN_OUT_PATH exported: the scan writes to the exported folder, as before', () => {
  const r = scanIn([], { exported: 'from-exported' });
  ok(r);
  assert.deepEqual(r.recordDirs, ['from-exported']);
});

// ── (cy): --out wins ──────────────────────────────────────────────────────────────────────────────────────────────
test('(cy) an absolute --out beside an --env file that sets SCAN_OUT_PATH: the scan writes to --out, nothing to the file\'s folder', () => {
  const r = scanIn(['--out', '__ABS__', '--env', './scan.env'].map((a) => (a === '__ABS__' ? path.join(WORK, `abs-${n + 1}`) : a)));
  ok(r);
  assert.deepEqual(r.recordDirs, [], 'nothing under the working directory (from-envfile/ included)');
  const abs = path.join(WORK, `abs-${n}`);
  assert.equal(fs.readdirSync(abs).some((f) => /^scan_run_.+\.json$/.test(f)), true, 'the run record is under --out');
  assert.equal(fs.existsSync(path.join(abs, 'scan_history.jsonl')), true, 'and the scan history');
});
test('(cy) a relative --out beside the --env file: under the working directory, at --out', () => {
  const r = scanIn(['--out', 'flag-rel', '--env', './scan.env']);
  ok(r);
  assert.deepEqual(r.recordDirs, ['flag-rel']);
  assert.equal(fs.existsSync(path.join(r.cwd, 'from-envfile')), false, 'the file\'s folder is not created');
});
test('(cy) --out beside the --env file AND an exported SCAN_OUT_PATH: --out', () => {
  const r = scanIn(['--env', './scan.env', '--out', 'flag-rel'], { exported: 'from-exported' });
  ok(r);
  assert.deepEqual(r.recordDirs, ['flag-rel']);
});

// ── (cy): the scan says where it wrote ───────────────────────────────────────────────────────────────────────────
test('(cy) the scan\'s stderr names the output folder and the host\'s folder, as absolute paths, after the JSON', () => {
  const r = scanIn(['--out', 'flag-rel', '--env', './scan.env']);
  ok(r);
  const lines = r.stderr.trim().split('\n');
  const root = path.join(r.cwd, 'flag-rel');
  assert.ok(lines.includes(`[scan] output folder: ${root}`), `stderr: ${r.stderr.slice(-600)}`);
  const host = lines.find((l) => l.startsWith('[scan] 192.0.2.1: '));
  assert.ok(host, 'a line for the host');
  const dir = host.slice('[scan] 192.0.2.1: '.length);
  assert.ok(dir.startsWith(`${root}${path.sep}192.0.2.1_`) && fs.statSync(dir).isDirectory(), `the host folder exists under --out: ${dir}`);
  const noOut = scanIn(['--env', './scan.env']);
  ok(noOut);
  assert.ok(noOut.stderr.includes(`[scan] output folder: ${path.join(noOut.cwd, 'from-envfile')}`), 'with no --out: the folder the file named');
});
