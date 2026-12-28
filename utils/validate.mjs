// utils/validate.mjs
//
// Pre-flight environment validation for the `nsauditor-ai validate` CLI command.
// Verifies that the runtime environment is correctly configured WITHOUT running
// a scan: plugins load, license JWT is valid (if set), at least one AI provider
// is configured, output dir is writable with adequate free space, and DNS
// resolution works.
//
// Designed to:
//   - Complete in <2s end-to-end (each check has its own timeout)
//   - Run hermetically in CI (no real network required — uses 'localhost')
//   - Be Docker HEALTHCHECK friendly (exit code 0/1/2)
//   - Support both human-readable and JSON output modes (CLI handles formatting)
//
// Each check returns a CheckResult: { name, status, message, details? }
//   status:  'ok' | 'warn' | 'error' | 'skip'
//
// Dependencies are injectable via opts so tests can substitute fakes.

import fsp from 'node:fs/promises';
import path from 'node:path';
import dnsP from 'node:dns/promises';
import { fileURLToPath } from 'node:url';
import { resolveBaseOutDir } from './output_dir.mjs';
import { parseBool } from './parse_bool.mjs';
import { aiKeyEnvVar } from './ai_stage.mjs';

// Package root — derived from THIS file's location (utils/validate.mjs) by
// going up one directory. Used as the default plugin-discovery base so that
// `nsauditor-ai validate` finds the plugins shipped with the package, NOT
// whatever happens to be in the user's cwd. Fixed in v0.1.21 (Task N.25).
const PKG_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const STATUSES = Object.freeze({
  OK:    'ok',
  WARN:  'warn',
  ERROR: 'error',
  SKIP:  'skip',
});

const FREE_SPACE_WARN_MB = 100;
const DEFAULT_NETWORK_TIMEOUT_MS = 1500;
const DEFAULT_NETWORK_HOST = 'localhost'; // hermetic — no external dependency

/**
 * Verify all installed plugins load without error.
 *
 * Discovery base is the **package root** (derived from this file's location),
 * not `process.cwd()`. Critical: when the bin shim is invoked from anywhere
 * other than the install dir, `process.cwd()` is the user's working
 * directory — which has no plugins. v0.1.20 had this bug; fixed in v0.1.21.
 *
 * @param {object} [opts]
 * @param {Function} [opts.discover] - Override for testing.
 * @param {string}   [opts.pkgRoot]  - Override package root path (test injection).
 */
export async function checkPlugins({ discover, pkgRoot = PKG_ROOT } = {}) {
  try {
    const fn = discover || (await import('./plugin_discovery.mjs')).discoverPlugins;
    const result = await fn(pkgRoot);
    const plugins = Array.isArray(result) ? result : (result?.plugins ?? []);
    // `discoverPlugins` reads THREE sources: CE plugins under `pkgRoot`, the EE package
    // resolved GLOBALLY (it is a separate npm package, so `pkgRoot` cannot and should not
    // reach it), and NSAUDITOR_PLUGIN_PATH. Reporting the aggregate count beside a single
    // `basePath` produced "28 plugins loaded / basePath: <dir>" for a directory containing
    // NONE of them — a false report from the command an operator runs to check their install.
    // Each plugin already carries `_source`; use it, so `basePath` describes what it counts.
    const bySource = {};
    for (const p of plugins) bySource[p?._source ?? 'unknown'] = (bySource[p?._source ?? 'unknown'] ?? 0) + 1;
    const ceCount = bySource.ce ?? 0;
    const others = Object.entries(bySource).filter(([k]) => k !== 'ce');
    // Only claim attribution we actually have. An injected `discover` (tests, embedders) may
    // return plugins without `_source`; asserting "0 at basePath" there would be a different
    // false report from the one this fix removes.
    const attributable = Object.keys(bySource).some((k) => k !== 'unknown');
    const suffix = others.length ? ` (+ ${others.map(([k, n]) => `${n} ${k}`).join(', ')})` : '';
    return {
      name: 'plugins',
      status: STATUSES.OK,
      message: attributable
        ? `${ceCount} plugin${ceCount === 1 ? '' : 's'} at basePath${suffix}`
        : `${plugins.length} plugin${plugins.length === 1 ? '' : 's'} loaded`,
      details: {
        count: plugins.length,
        basePathCount: attributable ? ceCount : plugins.length,
        bySource,
        basePath: pkgRoot,
      },
    };
  } catch (err) {
    return {
      name: 'plugins',
      status: STATUSES.ERROR,
      message: `Plugin discovery failed: ${err.message}`,
      details: { error: err.message, basePath: pkgRoot },
    };
  }
}

/**
 * Verify the licence key a scan would use and report the resolved tier. The key comes from the
 * environment or, with none there, from the store `license install` writes (the macOS Keychain or
 * the licence file), through the resolver every other command uses. With no key anywhere the
 * check is skipped (CE works fine without a license).
 */
export async function checkLicense({ loadFn, resolveFn, env = process.env } = {}) {
  let key = env.NSAUDITOR_LICENSE_KEY;
  if (!key) {
    const resolve = resolveFn || (await import('./license.mjs')).resolveLicenseKey;
    key = await resolve();
  }
  if (!key) {
    return {
      name: 'license',
      status: STATUSES.SKIP,
      message: 'No license key set — running as Community Edition',
      details: { tier: 'ce' },
    };
  }
  try {
    const fn = loadFn || (await import('./license.mjs')).loadLicense;
    const result = await fn(key);
    if (!result.valid) {
      return {
        name: 'license',
        status: STATUSES.ERROR,
        message: `License invalid: ${result.reason || 'unknown reason'}`,
        details: { tier: result.tier ?? 'ce', reason: result.reason },
      };
    }
    // Warn if expiring within 7 days
    const days = Number(result.daysUntilExpiry);
    if (Number.isFinite(days) && days <= 7) {
      return {
        name: 'license',
        status: STATUSES.WARN,
        message: `License valid (${result.tier}) but expires in ${days} day${days === 1 ? '' : 's'}`,
        details: { tier: result.tier, daysUntilExpiry: days, expiresAt: result.expiresAt },
      };
    }
    return {
      name: 'license',
      status: STATUSES.OK,
      message: `License valid (${result.tier}, ${result.org || 'unknown org'})`,
      details: { tier: result.tier, org: result.org, expiresAt: result.expiresAt },
    };
  } catch (err) {
    return {
      name: 'license',
      status: STATUSES.ERROR,
      message: `License verification threw: ${err.message}`,
      details: { error: err.message },
    };
  }
}

/**
 * Report the configured AI providers. AI is optional: with AI off, no provider is a neutral result ('skip'). With
 * AI_ENABLED on and no provider it is a warning, because the AI step a scan was asked for cannot run.
 * This reads configuration only; it calls no provider.
 */
export function checkAiProviders({ env = process.env } = {}) {
  const providers = [];
  // A scan uses ONE provider, the one AI_PROVIDER names (OpenAI when unset): another provider's key does not serve it.
  const selected = (env.AI_PROVIDER || 'openai').toLowerCase().trim();
  if (env.OPENAI_API_KEY)    providers.push('openai');
  if (env.ANTHROPIC_API_KEY) providers.push('claude');
  // Ollama is host-based, not key-based — presence of OLLAMA_HOST or default localhost both count
  if (env.OLLAMA_HOST || selected === 'ollama') providers.push('ollama');

  if (providers.length === 0 && !parseBool(env.AI_ENABLED)) {
    return {
      name: 'ai_providers',
      status: STATUSES.SKIP,
      message: 'AI is off (AI_ENABLED is not set to true) and no AI provider is configured; AI analysis is optional',
      details: { providers: [] },
    };
  }
  if (providers.length === 0) {
    return {
      name: 'ai_providers',
      status: STATUSES.WARN,
      message: 'AI_ENABLED is on but no AI provider is configured — AI analysis will be skipped (set OPENAI_API_KEY, ANTHROPIC_API_KEY, or AI_PROVIDER=ollama)',
      details: { providers: [] },
    };
  }
  const keyVar = aiKeyEnvVar(selected);
  if (parseBool(env.AI_ENABLED) && keyVar && !env[keyVar]) {
    return {
      name: 'ai_providers',
      status: STATUSES.WARN,
      message: `AI_ENABLED is on and a scan would use ${keyVar} (AI_PROVIDER is ${env.AI_PROVIDER ? `"${selected}"` : 'not set'}), but ${keyVar} is not set — AI analysis will be skipped`,
      details: { providers, selected },
    };
  }
  return {
    name: 'ai_providers',
    status: STATUSES.OK,
    message: `${providers.length} provider${providers.length === 1 ? '' : 's'} configured: ${providers.join(', ')}`,
    details: { providers },
  };
}

/**
 * Verify the resolved output directory is writable. Warn if free space is below
 * the configured threshold (100 MB by default).
 *
 * @param {object} [opts]
 * @param {string} [opts.dir] - Override resolved dir for testing.
 * @param {object} [opts.fsApi] - Override fsp for testing.
 */
export async function checkOutputDir({ dir, fsApi = fsp, freeSpaceWarnMB = FREE_SPACE_WARN_MB } = {}) {
  const target = dir ?? resolveBaseOutDir();
  try {
    await fsApi.mkdir(target, { recursive: true });
    // Round-trip a tiny file to prove writability
    const probe = path.join(target, `.nsauditor-validate-${process.pid}`);
    await fsApi.writeFile(probe, 'ok', 'utf8');
    await fsApi.unlink(probe);
  } catch (err) {
    return {
      name: 'output_dir',
      status: STATUSES.ERROR,
      message: `Output dir not writable (${target}): ${err.message}`,
      details: { dir: target, error: err.message },
    };
  }
  // Free-space check — fs.promises.statfs is Node 19+ (project requires Node 24+).
  // If the API throws (rare; some filesystems don't support it), surface as a warn,
  // not an error — writability already proved.
  let freeBytes = null;
  try {
    if (typeof fsApi.statfs === 'function') {
      const st = await fsApi.statfs(target);
      // bavail is blocks available to non-root user; bsize is block size
      freeBytes = Number(st.bavail) * Number(st.bsize);
    }
  } catch { /* statfs unsupported — skip the free-space portion */ }

  if (freeBytes != null) {
    const freeMB = Math.floor(freeBytes / (1024 * 1024));
    if (freeMB < freeSpaceWarnMB) {
      return {
        name: 'output_dir',
        status: STATUSES.WARN,
        message: `Output dir writable (${target}) but only ${freeMB} MB free (threshold ${freeSpaceWarnMB} MB)`,
        details: { dir: target, freeMB, threshold: freeSpaceWarnMB },
      };
    }
    return {
      name: 'output_dir',
      status: STATUSES.OK,
      message: `Output dir writable (${target}), ${freeMB} MB free`,
      details: { dir: target, freeMB },
    };
  }
  return {
    name: 'output_dir',
    status: STATUSES.OK,
    message: `Output dir writable (${target})`,
    details: { dir: target },
  };
}

/**
 * Verify DNS resolution works. Defaults to 'localhost' for hermetic CI runs;
 * override via `host` for environments where the user wants to test external
 * resolution.
 *
 * @param {object} [opts]
 * @param {string} [opts.host] - Hostname to resolve.
 * @param {number} [opts.timeoutMs]
 * @param {Function} [opts.lookup] - Override dnsP.lookup for testing.
 */
export async function checkNetwork({
  host = DEFAULT_NETWORK_HOST,
  timeoutMs = DEFAULT_NETWORK_TIMEOUT_MS,
  lookup = dnsP.lookup,
} = {}) {
  let timer;
  const lookupP = lookup(host).then((res) => {
    // dns.lookup returns { address, family }
    return res?.address || (Array.isArray(res) ? res[0]?.address : null);
  });
  const timeoutP = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`DNS timeout after ${timeoutMs}ms`)), timeoutMs);
  });
  try {
    const address = await Promise.race([lookupP, timeoutP]);
    return {
      name: 'network',
      status: STATUSES.OK,
      message: `DNS resolution OK (${host} → ${address})`,
      details: { host, address },
    };
  } catch (err) {
    return {
      name: 'network',
      status: STATUSES.WARN,
      message: `DNS resolution failed (${host}): ${err.message}`,
      details: { host, error: err.message },
    };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Run all validation checks in parallel and aggregate results.
 *
 * Exit-code mapping (computed here for the CLI):
 *   - any 'error' → exit 2
 *   - any 'warn'  → exit 1
 *   - else        → exit 0
 *
 * @param {object} [opts] - Forwarded to individual check functions for testability.
 * @returns {Promise<{ overall: 'ok'|'warn'|'error', checks: object[], exitCode: 0|1|2 }>}
 */
export async function runValidation(opts = {}) {
  const checks = await Promise.all([
    checkPlugins(opts.plugins ?? {}),
    checkLicense(opts.license ?? {}),
    Promise.resolve(checkAiProviders(opts.ai ?? {})),
    checkOutputDir(opts.outputDir ?? {}),
    checkNetwork(opts.network ?? {}),
  ]);

  let overall = STATUSES.OK;
  for (const c of checks) {
    if (c.status === STATUSES.ERROR) { overall = STATUSES.ERROR; break; }
    if (c.status === STATUSES.WARN && overall !== STATUSES.ERROR) overall = STATUSES.WARN;
  }
  const exitCode = overall === STATUSES.ERROR ? 2 : overall === STATUSES.WARN ? 1 : 0;
  return { overall, checks, exitCode };
}

// Internal constants exposed for testing.
export const _internals = {
  FREE_SPACE_WARN_MB,
  DEFAULT_NETWORK_TIMEOUT_MS,
  DEFAULT_NETWORK_HOST,
  PKG_ROOT,
};
