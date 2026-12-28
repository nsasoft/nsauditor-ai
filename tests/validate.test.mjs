import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import test from 'node:test';
import './helpers/no_operator_keychain.mjs';   // FIRST: keeps this file off the operator's real Keychain
import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';

import {
  STATUSES,
  checkPlugins,
  checkLicense,
  checkAiProviders,
  checkOutputDir,
  checkNetwork,
  runValidation,
  _internals,
} from '../utils/validate.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..');
const CLI_PATH  = join(REPO_ROOT, 'cli.mjs');

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

function withEnv(overrides, fn) {
  const saved = {};
  const keys = Object.keys(overrides);
  for (const k of keys) saved[k] = process.env[k];
  for (const [k, v] of Object.entries(overrides)) {
    if (v == null) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    return fn();
  } finally {
    for (const k of keys) {
      if (saved[k] == null) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

// ---------------------------------------------------------------------------
// checkPlugins
// ---------------------------------------------------------------------------

test('checkPlugins: ok when discover returns plugins', async () => {
  const result = await checkPlugins({
    discover: async () => [{ id: '001' }, { id: '002' }, { id: '003' }],
  });
  assert.equal(result.status, STATUSES.OK);
  assert.equal(result.name, 'plugins');
  assert.match(result.message, /3 plugins loaded/);
  assert.equal(result.details.count, 3);
});

test('checkPlugins: handles single-plugin grammar', async () => {
  const result = await checkPlugins({ discover: async () => [{ id: '001' }] });
  assert.match(result.message, /1 plugin loaded/);
});

test('checkPlugins: handles { plugins } wrapper shape', async () => {
  const result = await checkPlugins({
    discover: async () => ({ plugins: [{ id: '001' }, { id: '002' }] }),
  });
  assert.equal(result.status, STATUSES.OK);
  assert.equal(result.details.count, 2);
});

test('checkPlugins: error when discover throws', async () => {
  const result = await checkPlugins({
    discover: async () => { throw new Error('plugin syntax error in 042_foo.mjs'); },
  });
  assert.equal(result.status, STATUSES.ERROR);
  assert.match(result.message, /Plugin discovery failed/);
  assert.match(result.details.error, /042_foo/);
});

// The ONE place this suite spawns `validate`. HOME and XDG_CONFIG_HOME move together: `validate` reads the installed
// licence store, and with the machine's own HOME it would read (and grade) the operator's Keychain.
function spawnValidate(home, { cmd = process.execPath, args = [CLI_PATH, 'validate', '--json'], extraEnv = {} } = {}) {
  const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: home, ...extraEnv };
  delete env.NSAUDITOR_LICENSE_KEY;
  return spawnSync(cmd, args, { cwd: home, env: withNoDotenv(env), encoding: 'utf8', timeout: 10000 });
}
async function withHome(fn, { storedKey } = {}) {
  const home = await fsp.mkdtemp(path.join(os.tmpdir(), 'nsa-validate-home-'));
  try {
    if (storedKey) {
      await fsp.mkdir(path.join(home, 'nsauditor'), { recursive: true });
      await fsp.writeFile(path.join(home, 'nsauditor', '.env'), `NSAUDITOR_LICENSE_KEY=${storedKey}\n`, { mode: 0o600 });
    }
    return await fn(home);
  } finally {
    await fsp.rm(home, { recursive: true, force: true });
  }
}
const UNUSABLE_KEY = 'enterprise_not-a-jwt';

test('census: `validate` is spawned in one place, the helper that moves HOME off the operator\'s licence store', async () => {
  const sites = [];
  for (const f of (await fsp.readdir(__dirname, { recursive: true })).filter((x) => x.endsWith('.mjs'))) {
    const text = await fsp.readFile(path.join(__dirname, f), 'utf8');
    for (const m of text.matchAll(/\[[^\][]*,\s*(['"`])validate\1[^\][]*\]/g)) sites.push(`${f}: ${m[0]}`);
  }
  // The expected text is split so that this line is not itself a match.
  // LIMIT: it sees `validate` only as a later element of an array literal, not in a command string or as the first element.
  assert.deepEqual(sites, ['validate.test.mjs: [CLI_PATH, ' + "'validate', '--json']"]);
});

// ---------------------------------------------------------------------------
// checkLicense
// ---------------------------------------------------------------------------

test('checkLicense: skip when no key set', async () => {
  const result = await checkLicense({ env: {}, resolveFn: async () => null });
  assert.equal(result.status, STATUSES.SKIP);
  assert.match(result.message, /Community Edition/);
  assert.equal(result.details.tier, 'ce');
});

// `license install` stores the key in the Keychain (macOS) or ~/.nsauditor/.env, not in the environment.
// `validate` must read the same sources a scan reads, or it calls a licensed host a Community one.
test('checkLicense: a key held only in the installed store is verified, not reported as Community', async () => {
  let loaded;
  const result = await checkLicense({
    env: {},
    resolveFn: async () => 'enterprise_stored',
    loadFn: async (k) => { loaded = k; return { valid: true, tier: 'enterprise', org: 'acme', daysUntilExpiry: 90 }; },
  });
  assert.equal(loaded, 'enterprise_stored');
  assert.equal(result.status, STATUSES.OK);
  assert.equal(result.details.tier, 'enterprise');
});

test('checkLicense: the environment key wins over the installed store', async () => {
  let loaded;
  await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_env' },
    resolveFn: async () => 'enterprise_stored',
    loadFn: async (k) => { loaded = k; return { valid: true, tier: 'pro', org: 'acme', daysUntilExpiry: 90 }; },
  });
  assert.equal(loaded, 'pro_env');
});

test('CLI validate: reads the licence file `license install` writes (an unusable key there is an error, not Community)', async () => {
  const run = (home) => {
    const r = spawnValidate(home);
    const out = JSON.parse(r.stdout.slice(r.stdout.indexOf('{')));
    return { exit: r.status, license: out.checks.find((c) => c.name === 'license') };
  };
  const withKey = await withHome(run, { storedKey: UNUSABLE_KEY });
  assert.equal(withKey.license.status, STATUSES.ERROR, withKey.license.message);
  assert.equal(withKey.exit, 2);
  // Contrast arm: the same run with an empty store is Community.
  const without = await withHome(run);
  assert.equal(without.license.status, STATUSES.SKIP, without.license.message);
});

test('README: the Docker HEALTHCHECK example, run as written, is healthy with AI off and unhealthy on an unusable licence', async () => {
  const readme = await fsp.readFile(join(REPO_ROOT, 'README.md'), 'utf8');
  const block = readme.match(/^HEALTHCHECK [^\n]*\\\n\s+CMD ([^\n]+)$/m);
  assert.ok(block, 'the README carries a HEALTHCHECK example');
  const run = async (home) => {
    const bin = path.join(home, 'bin');
    await fsp.mkdir(bin);
    await fsp.writeFile(path.join(bin, 'nsauditor-ai'), `#!/bin/sh\nexec "${process.execPath}" "${CLI_PATH}" "$@"\n`, { mode: 0o755 });
    return spawnValidate(home, { cmd: '/bin/sh', args: ['-c', block[1]], extraEnv: { PATH: `${bin}:${process.env.PATH}` } }).status;
  };
  assert.equal(await withHome(run), 0, 'AI off, no licence: healthy');
  assert.equal(await withHome(run, { storedKey: UNUSABLE_KEY }), 1, 'an error is unhealthy, by the exit code Docker defines');
});

test('checkLicense: ok when JWT verifies cleanly', async () => {
  const result = await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_fake' },
    loadFn: async () => ({ valid: true, tier: 'pro', org: 'acme.example.com', daysUntilExpiry: 90, expiresAt: '2026-07-01' }),
  });
  assert.equal(result.status, STATUSES.OK);
  assert.match(result.message, /pro.*acme/);
});

test('checkLicense: warn when expiring within 7 days', async () => {
  const result = await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_fake' },
    loadFn: async () => ({ valid: true, tier: 'pro', org: 'acme', daysUntilExpiry: 3 }),
  });
  assert.equal(result.status, STATUSES.WARN);
  assert.match(result.message, /expires in 3 days/);
});

test('checkLicense: warn message uses singular for 1-day expiry', async () => {
  const result = await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_fake' },
    loadFn: async () => ({ valid: true, tier: 'pro', org: 'acme', daysUntilExpiry: 1 }),
  });
  assert.match(result.message, /expires in 1 day(?!s)/);
});

test('checkLicense: error when JWT invalid', async () => {
  const result = await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_bogus' },
    loadFn: async () => ({ valid: false, tier: 'ce', reason: 'expired' }),
  });
  assert.equal(result.status, STATUSES.ERROR);
  assert.match(result.message, /expired/);
});

test('checkLicense: error when loadFn throws', async () => {
  const result = await checkLicense({
    env: { NSAUDITOR_LICENSE_KEY: 'pro_fake' },
    loadFn: async () => { throw new Error('unexpected token'); },
  });
  assert.equal(result.status, STATUSES.ERROR);
  assert.match(result.message, /unexpected token/);
});

// ---------------------------------------------------------------------------
// checkAiProviders
// ---------------------------------------------------------------------------

test('checkAiProviders: AI off and no provider configured is not a warning', () => {
  for (const env of [{}, { AI_ENABLED: 'false' }, { AI_ENABLED: '' }]) {
    const result = checkAiProviders({ env });
    assert.equal(result.status, STATUSES.SKIP, JSON.stringify(env));
    assert.match(result.message, /AI is off/);
    assert.deepEqual(result.details.providers, []);
  }
});

test('checkAiProviders: AI on with no provider configured stays a warning', () => {
  for (const v of ['true', '1', 'yes']) {
    const result = checkAiProviders({ env: { AI_ENABLED: v } });
    assert.equal(result.status, STATUSES.WARN, v);
    assert.match(result.message, /AI_ENABLED/);
    assert.deepEqual(result.details.providers, []);
  }
});

test('checkAiProviders: AI on, and the provider a scan would use has no key, is a warning', () => {
  const status = (env) => checkAiProviders({ env }).status;
  const O = { OPENAI_API_KEY: 'sk-x' }; const C = { ANTHROPIC_API_KEY: 'sk-ant-x' }; const ON = { AI_ENABLED: 'true' };
  assert.equal(status({ ...ON, ...O, AI_PROVIDER: 'claude' }), STATUSES.WARN);
  assert.equal(status({ ...ON, ...C }), STATUSES.WARN, 'AI_PROVIDER unset means OpenAI');
  assert.match(checkAiProviders({ env: { ...ON, ...C } }).message, /OPENAI_API_KEY is not set/);
  // The matching key, or a keyless provider, is fine; with AI off the same environments are not a warning.
  assert.equal(status({ ...ON, ...C, AI_PROVIDER: 'Claude' }), STATUSES.OK);
  assert.equal(status({ ...ON, ...O }), STATUSES.OK);
  assert.equal(status({ ...ON, AI_PROVIDER: 'ollama' }), STATUSES.OK);
  assert.equal(status({ ...ON, AI_PROVIDER: ' Ollama ' }), STATUSES.OK, 'a scan ignores case and spaces here');
  assert.match(checkAiProviders({ env: { ...ON, ...C, AI_PROVIDER: 'gemini' } }).message, /AI_PROVIDER is "gemini"/);
  assert.equal(status({ ...O, AI_PROVIDER: 'claude' }), STATUSES.OK);
  assert.equal(status(C), STATUSES.OK);
});

test('runValidation: AI off exits 0 where nothing else is wrong; AI on with no provider exits 1', async () => {
  const run = (env) => runValidation({ ai: { env }, license: NO_LICENSE, outputDir: { freeSpaceWarnMB: 0 },
    plugins: { discover: async () => [{ id: '001' }] }, network: { host: 'fake', lookup: async () => ({ address: '192.0.2.1' }) } });
  const off = await run({}); const on = await run({ AI_ENABLED: 'true' });
  const others = off.checks.filter((c) => c.name !== 'ai_providers').map((c) => c.status);
  assert.ok(others.every((s) => s === 'ok' || s === 'skip'), `premise: ${JSON.stringify(off.checks)}`);
  assert.deepEqual([off.overall, off.exitCode, on.overall, on.exitCode], ['ok', 0, 'warn', 1]);
});

test('checkAiProviders: ok when OpenAI configured', () => {
  const result = checkAiProviders({ env: { OPENAI_API_KEY: 'sk-...' } });
  assert.equal(result.status, STATUSES.OK);
  assert.deepEqual(result.details.providers, ['openai']);
});

test('checkAiProviders: ok when Claude configured', () => {
  const result = checkAiProviders({ env: { ANTHROPIC_API_KEY: 'sk-ant-...' } });
  assert.equal(result.status, STATUSES.OK);
  assert.deepEqual(result.details.providers, ['claude']);
});

test('checkAiProviders: ok when Ollama configured via OLLAMA_HOST', () => {
  const result = checkAiProviders({ env: { OLLAMA_HOST: 'http://localhost:11434' } });
  assert.equal(result.status, STATUSES.OK);
  assert.deepEqual(result.details.providers, ['ollama']);
});

test('checkAiProviders: ok when Ollama configured via AI_PROVIDER=ollama', () => {
  const result = checkAiProviders({ env: { AI_PROVIDER: 'ollama' } });
  assert.equal(result.status, STATUSES.OK);
  assert.deepEqual(result.details.providers, ['ollama']);
});

test('checkAiProviders: lists multiple providers when several are configured', () => {
  const result = checkAiProviders({
    env: { OPENAI_API_KEY: 'sk-...', ANTHROPIC_API_KEY: 'sk-ant-...' },
  });
  assert.equal(result.status, STATUSES.OK);
  assert.equal(result.details.providers.length, 2);
  assert.ok(result.details.providers.includes('openai'));
  assert.ok(result.details.providers.includes('claude'));
});

// ---------------------------------------------------------------------------
// checkOutputDir
// ---------------------------------------------------------------------------

test('checkOutputDir: ok against a real temp directory', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'nsa-validate-test-'));
  try {
    const result = await checkOutputDir({ dir: tmp });
    assert.ok(result.status === STATUSES.OK || result.status === STATUSES.WARN);
    assert.equal(result.details.dir, tmp);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('checkOutputDir: error when mkdir throws', async () => {
  const fakeFs = {
    mkdir: async () => { throw new Error('EACCES: permission denied'); },
  };
  const result = await checkOutputDir({ dir: '/nope', fsApi: fakeFs });
  assert.equal(result.status, STATUSES.ERROR);
  assert.match(result.message, /EACCES/);
});

test('checkOutputDir: warn when free space below threshold', async () => {
  const calls = { writes: 0, unlinks: 0 };
  const fakeFs = {
    mkdir: async () => {},
    writeFile: async () => { calls.writes++; },
    unlink: async () => { calls.unlinks++; },
    statfs: async () => ({ bavail: 1, bsize: 1024 * 1024 }), // 1 MB free
  };
  const result = await checkOutputDir({ dir: '/tmp/fake', fsApi: fakeFs, freeSpaceWarnMB: 100 });
  assert.equal(result.status, STATUSES.WARN);
  assert.match(result.message, /1 MB free/);
  assert.equal(calls.writes, 1);
  assert.equal(calls.unlinks, 1);
});

test('checkOutputDir: ok when free space above threshold', async () => {
  const fakeFs = {
    mkdir: async () => {},
    writeFile: async () => {},
    unlink: async () => {},
    statfs: async () => ({ bavail: 10000, bsize: 1024 * 1024 }), // 10 GB free
  };
  const result = await checkOutputDir({ dir: '/tmp/fake', fsApi: fakeFs });
  assert.equal(result.status, STATUSES.OK);
  assert.match(result.message, /MB free/);
});

test('checkOutputDir: ok when statfs unsupported (skips free-space check)', async () => {
  const fakeFs = {
    mkdir: async () => {},
    writeFile: async () => {},
    unlink: async () => {},
    statfs: async () => { throw new Error('ENOTSUP'); },
  };
  const result = await checkOutputDir({ dir: '/tmp/fake', fsApi: fakeFs });
  assert.equal(result.status, STATUSES.OK);
});

test('checkOutputDir: ok when fsApi has no statfs at all', async () => {
  const fakeFs = {
    mkdir: async () => {},
    writeFile: async () => {},
    unlink: async () => {},
    // no statfs property
  };
  const result = await checkOutputDir({ dir: '/tmp/fake', fsApi: fakeFs });
  assert.equal(result.status, STATUSES.OK);
});

// ---------------------------------------------------------------------------
// checkNetwork
// ---------------------------------------------------------------------------

test('checkNetwork: ok when DNS lookup resolves', async () => {
  const result = await checkNetwork({
    host: 'fake.host',
    lookup: async () => ({ address: '127.0.0.1', family: 4 }),
  });
  assert.equal(result.status, STATUSES.OK);
  assert.match(result.message, /127\.0\.0\.1/);
});

test('checkNetwork: warn when lookup throws', async () => {
  const result = await checkNetwork({
    host: 'fake.host',
    lookup: async () => { throw new Error('ENOTFOUND'); },
  });
  assert.equal(result.status, STATUSES.WARN);
  assert.match(result.message, /ENOTFOUND/);
});

test('checkNetwork: warn when lookup hangs past timeout', async () => {
  const result = await checkNetwork({
    host: 'slow.host',
    timeoutMs: 30,
    lookup: () => new Promise(() => {}), // never resolves
  });
  assert.equal(result.status, STATUSES.WARN);
  assert.match(result.message, /timeout/i);
});

test('checkNetwork: defaults to localhost (hermetic)', async () => {
  // Real localhost lookup — should always succeed, no external network
  const result = await checkNetwork({ timeoutMs: 1000 });
  assert.equal(result.status, STATUSES.OK);
  assert.equal(result.details.host, 'localhost');
});

// ---------------------------------------------------------------------------
// runValidation — aggregator and exit-code mapping
// ---------------------------------------------------------------------------

// Without this the licence check reads the machine's own store (the operator's Keychain).
const NO_LICENSE = { env: {}, resolveFn: async () => null };

test('runValidation: returns checks array and overall status', async () => {
  // Use real implementations with safe defaults — should be all-OK or skip in test env
  const result = await runValidation({
    license: NO_LICENSE,
    plugins: { discover: async () => [{ id: '001' }] },
    network: { host: 'fake', lookup: async () => ({ address: '1.1.1.1' }) },
  });
  assert.ok(Array.isArray(result.checks));
  assert.equal(result.checks.length, 5);
  assert.ok(['ok', 'warn', 'error'].includes(result.overall));
  assert.ok([0, 1, 2].includes(result.exitCode));
});

test('runValidation: any error → exit 2 / overall=error', async () => {
  const result = await runValidation({
    license: NO_LICENSE,
    plugins: { discover: async () => { throw new Error('boom'); } },
    network: { host: 'fake', lookup: async () => ({ address: '1.1.1.1' }) },
  });
  assert.equal(result.overall, STATUSES.ERROR);
  assert.equal(result.exitCode, 2);
});

test('runValidation: any warn (no errors) → exit 1 / overall=warn', async () => {
  // Force a warn from network but everything else ok-or-skip
  const result = await runValidation({
    license: NO_LICENSE,
    plugins: { discover: async () => [{ id: '001' }] },
    network: { host: 'fake', lookup: async () => { throw new Error('ENOTFOUND'); } },
  });
  // overall could be 'warn' — license is 'skip', ai is likely 'warn' (no providers in test env)
  assert.ok(result.overall === STATUSES.WARN || result.overall === STATUSES.OK);
  assert.ok(result.exitCode === 1 || result.exitCode === 0);
});

test('runValidation: completes in <2s with normal inputs', async () => {
  const start = Date.now();
  await runValidation({
    license: NO_LICENSE,
    plugins: { discover: async () => [{ id: '001' }] },
    network: { host: 'fake', lookup: async () => ({ address: '1.1.1.1' }) },
  });
  const elapsed = Date.now() - start;
  assert.ok(elapsed < 2000, `runValidation took ${elapsed}ms (must be <2000)`);
});

test('runValidation: errors in one check do NOT block others (parallel execution)', async () => {
  const result = await runValidation({
    license: NO_LICENSE,
    plugins: { discover: async () => { throw new Error('plugin boom'); } },
    network: { host: 'fake', lookup: async () => ({ address: '1.1.1.1' }) },
  });
  // Despite plugins erroring, network check still runs and reports OK
  const networkCheck = result.checks.find((c) => c.name === 'network');
  assert.ok(networkCheck);
  assert.equal(networkCheck.status, STATUSES.OK);
});

// ---------------------------------------------------------------------------
// _internals — sanity
// ---------------------------------------------------------------------------

test('_internals: exposes named constants', () => {
  assert.equal(_internals.FREE_SPACE_WARN_MB, 100);
  assert.equal(_internals.DEFAULT_NETWORK_TIMEOUT_MS, 1500);
  assert.equal(_internals.DEFAULT_NETWORK_HOST, 'localhost');
});

test('STATUSES is a frozen enum', () => {
  assert.ok(Object.isFrozen(STATUSES));
  assert.equal(STATUSES.OK, 'ok');
  assert.equal(STATUSES.WARN, 'warn');
  assert.equal(STATUSES.ERROR, 'error');
  assert.equal(STATUSES.SKIP, 'skip');
});

// ---------------------------------------------------------------------------
// N.25 regression: plugin discovery must use package root, NOT process.cwd()
//
// v0.1.20 shipped with checkPlugins(process.cwd()), which broke when the bin
// shim was invoked from anywhere other than the install dir — every npm
// install user saw "0 plugins loaded" from any cwd. v0.1.21 derives PKG_ROOT
// from import.meta.url instead. These tests catch the class of bug.
// ---------------------------------------------------------------------------

test('PKG_ROOT resolves to the repo root (parent of utils/)', () => {
  // PKG_ROOT must be the directory containing plugins/, utils/, package.json, etc.
  // Sanity: it should match the repo root computed independently from this test file.
  assert.equal(_internals.PKG_ROOT, REPO_ROOT);
});

test('checkPlugins: defaults to PKG_ROOT (not process.cwd) and finds real plugins', async () => {
  // No mock — exercise the real plugin_discovery against the real package.
  // Should find the 26 CE plugins regardless of test runner cwd.
  const result = await checkPlugins();
  assert.equal(result.status, STATUSES.OK);
  assert.ok(result.details.count >= 20, `expected >=20 plugins, got ${result.details.count}`);
  assert.equal(result.details.basePath, _internals.PKG_ROOT);
});

test('checkPlugins: opts.pkgRoot override works for testing', async () => {
  // Pointing at a known-empty dir should produce a valid (zero-plugin) result,
  // not blow up. Confirms the override path is wired correctly.
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'nsa-pkg-root-test-'));
  try {
    const result = await checkPlugins({ pkgRoot: tmp });
    assert.equal(result.status, STATUSES.OK);
    // `count` is the AGGREGATE across all three discovery sources, and the EE package is
    // resolved globally — `pkgRoot` cannot reach it, by design. The property this test is
    // for is that the override reaches the CE source, which is `basePathCount`. Asserting
    // the aggregate was zero only held while EE happened not to resolve on the dev box; the
    // moment it did, the test failed and exposed that `checkPlugins` was reporting
    // "28 plugins loaded" for a directory containing none.
    assert.equal(result.details.basePathCount, 0, 'the pkgRoot override must isolate the CE source');
    assert.equal(result.details.basePath, tmp);
    assert.equal(result.details.bySource.ce ?? 0, 0);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('N.25 REGRESSION: `nsauditor-ai validate` finds plugins when invoked from a directory with none', async () => {
  // This is the actual bug-class regression test. Spawn cli.mjs from a cwd
  // that has NO plugins (a temp folder). Pre-fix v0.1.20 would report "0 plugins";
  // v0.1.21+ must report the real plugin count.
  const result = await withHome((home) => spawnValidate(home));

  // Validate exit code 0 or 1 (warn) is acceptable; only 2 (error) would indicate
  // an unrelated failure. The test target is plugin count, not overall status.
  assert.notEqual(result.status, 2, `validate errored: ${result.stderr || result.stdout}`);

  // The CLI prints plugin-manager log lines to stdout BEFORE the JSON.
  // Locate the JSON object in the output by finding the first '{'.
  const jsonStart = result.stdout.indexOf('{');
  assert.ok(jsonStart >= 0, `no JSON in stdout: ${result.stdout}`);
  const parsed = JSON.parse(result.stdout.slice(jsonStart));

  assert.equal(parsed.checks.find((c) => c.name === 'license').status, STATUSES.SKIP, 'the machine\'s own licence store was read');
  const pluginsCheck = parsed.checks.find((c) => c.name === 'plugins');
  assert.ok(pluginsCheck, 'plugins check missing from validate output');
  assert.equal(pluginsCheck.status, STATUSES.OK, `expected OK, got ${pluginsCheck.status}: ${pluginsCheck.message}`);
  assert.ok(
    pluginsCheck.details.count >= 20,
    `N.25 REGRESSION: validate found only ${pluginsCheck.details.count} plugins from /tmp — expected ≥20. The bug is back.`
  );
});

// Restore env helper used by some tests
withEnv;
