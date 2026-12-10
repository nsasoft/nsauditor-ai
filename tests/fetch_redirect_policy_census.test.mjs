// tests/fetch_redirect_policy_census.test.mjs
//
// EVERY `fetch` THIS PACKAGE SHIPS CARRIES AN EXPLICIT `redirect: 'manual'` (EE board B158's Community half; the release
// paired with Enterprise 2.2.0).
//
// A redirect policy is a credential-forwarding decision before it is a transport one: on Node 24.22.1 `fetch` strips
// `Authorization` and `Cookie` on a cross-origin redirect but FORWARDS a custom header (`apiKey`, `x-api-key`) wherever it
// points (EE audit-evidence-samples/ee-2.2.0/b129/04). The NVD client's `apiKey` did exactly that until this release.
// This census holds every first-party `fetch` in the shipped tree (package.json `files`) to the pin, DENY-BY-DEFAULT,
// keyed on the CALL, never on the string `fetch(`. Comments and string literals are blanked first. The pin counts when it
// is in the call's own arguments, or in the object literal a bare-identifier argument names in the same file
// (`fetch(url, fetchOpts)`). Aliases are DERIVED: `x = …fetch` binding fetch as a VALUE, and `x = await provider()` where
// the provider function's body returns `fetch`. A `typeof fetch` check is not a use. Any other reference is reported.
//
// Enterprise holds its own tree to the same rule (EE tests/fetch_redirect_policy_census.test.mjs); no test here reads it.
// A fetch HANDED to a client is a reference too, with one derived exception (B162, with (ad)): a client constructor's
// `fetch:` option whose value names neither fetch nor an alias is a hand-off, recorded and not reported. The AI stage hands
// the Anthropic and OpenAI clients the sender `aiProviderFetch` builds (utils/ai_stage.mjs), whose one call is pinned, so
// the SDKs' own unpinned fetch — which carried `x-api-key` across a redirect — is no longer used there.
// STATED LIMITS, printed: a `fetch` inside a dependency is not first-party and not read; a hand-off's value is not resolved
// across files, so the shipped-tree test pins the three hand-offs and the sender's call by name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { stripCommentsAndStrings } from './support/strip_comments_and_strings.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PIN = '__NSA_REDIRECT_MANUAL__';
const FETCH_REF = /(?<![\w$])(?:globalThis\.)?fetch(?![\w$])/g;
// fetch as a VALUE: `x = opts._fetch ?? globalThis.fetch` — never `x = await fetch(...)`, which binds a call's result, and
// never across a `(` or `{`: in `c = new X({ fetch })` the fetch is handed to X, and c is not an alias (that read made the
// shorthand hand-off invisible; found by the B162 hand-off controls).
const VALUE_ALIAS = /(?<![\w$])(?:this\.)?([A-Za-z_$][\w$]*)\s*=[^;=({]*?(?<![\w$.])(?:globalThis\.)?fetch(?![\w$])(?!\s*\()/g;

function balanced(code, open, o, c) {
  let depth = 0;
  for (let i = open; i < code.length; i += 1) {
    if (code[i] === o) depth += 1;
    else if (code[i] === c) { depth -= 1; if (depth === 0) return code.slice(open + 1, i); }
  }
  return null;
}
/** The functions whose body returns `fetch` (a fetch PROVIDER), and the spans of those return statements. */
function providers(code) {
  const out = new Map();
  for (const m of code.matchAll(/(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/g)) {
    const body = balanced(code, m.index + m[0].length - 1, '{', '}');
    if (body == null) continue;
    const start = m.index + m[0].length;
    const returns = [...body.matchAll(/(?<![\w$])return\s+(?:globalThis\.)?fetch(?![\w$])\s*;/g)];
    if (returns.length) out.set(m[1], returns.map((r) => start + r.index + r[0].indexOf('fetch')));
  }
  return out;
}
/** Is the pin in this call's arguments, or in the object literal a bare identifier argument names in the same file? */
function pinned(code, args) {
  if (args == null) return false;
  if (args.includes(`redirect: ${PIN}`)) return true;
  for (const [, id] of args.matchAll(/(?:^|,)\s*([A-Za-z_$][\w$]*)\s*(?=,|$)/g)) {
    const def = code.match(new RegExp(`(?:const|let|var)\\s+${id.replace(/\$/g, '\\$')}\\s*=\\s*\\{`));
    if (def && (balanced(code, def.index + def[0].length - 1, '{', '}') ?? '').includes(`redirect: ${PIN}`)) return true;
  }
  return false;
}

/**
 * B162 / (ad): the `fetch:` options of a client CONSTRUCTOR — `new X({ …, fetch: <value>, … })`, top level of the object
 * only. Its KEY is a property name, not a reference to fetch. Its VALUE is read like any other text, so a fetch reference
 * in it is still reported, and `accepted` is false when the value names fetch or a derived alias. Any other `fetch:` — a
 * call's options, a destructuring, a parameter pattern, a ternary arm — is not here and stays a reference.
 * @returns {{ keyAt: number, value: string, accepted: boolean }[]}
 */
function constructorFetchOptions(code, aliases) {
  const out = [];
  for (const m of code.matchAll(/new\s+[A-Za-z_$][\w$.]*\s*\(\s*\{/g)) {
    const open = m.index + m[0].length - 1;
    const body = balanced(code, open, '{', '}');
    if (body == null) continue;
    let depth = 0; let segStart = 0;
    const segments = [];
    for (let i = 0; i <= body.length; i += 1) {
      const ch = body[i];
      if (i === body.length || (ch === ',' && depth === 0)) { segments.push([segStart, body.slice(segStart, i)]); segStart = i + 1; continue; }
      if ('{(['.includes(ch)) depth += 1; else if ('})]'.includes(ch)) depth -= 1;
    }
    for (const [at, seg] of segments) {
      const k = seg.match(/^(\s*)fetch\s*:\s*([\s\S]*?)\s*$/);
      if (!k) continue;
      const value = k[2];
      FETCH_REF.lastIndex = 0;
      const accepted = !FETCH_REF.test(value) && !aliases.has(value);
      FETCH_REF.lastIndex = 0;
      out.push({ keyAt: open + 1 + at + k[1].length, value, accepted });
    }
  }
  return out;
}

/** Census one source text: { aliases, calls: [{ name, pinned }], unbound: [snippet], handoffs: [value] }. */
export function censusSource(src) {
  const code = stripCommentsAndStrings(src.replace(/redirect\s*:\s*(['"])manual\1/g, `redirect: ${PIN}`));
  const aliases = new Set();
  const skip = [];
  for (const m of code.matchAll(VALUE_ALIAS)) { aliases.add(m[1]); skip.push([m.index, m.index + m[0].length]); }
  const prov = providers(code);
  for (const [name, refs] of prov) {
    for (const at of refs) skip.push([at, at + 5]);
    for (const m of code.matchAll(new RegExp(`(?<![\\w$])(?:this\\.)?([A-Za-z_$][\\w$]*)\\s*=\\s*(?:await\\s+)?${name}\\s*\\(`, 'g'))) aliases.add(m[1]);
  }
  const calls = [];
  const unbound = [];
  const handoffs = [];
  for (const h of constructorFetchOptions(code, aliases)) {
    skip.push([h.keyAt, h.keyAt + 5]);
    if (h.accepted) handoffs.push(h.value);
    else if (aliases.has(h.value)) unbound.push(`fetch: ${h.value} (an alias of fetch handed to a client)`);
  }
  for (const m of code.matchAll(FETCH_REF)) {
    if (skip.some(([a, b]) => m.index >= a && m.index < b)) continue;
    if (/typeof\s+$/.test(code.slice(Math.max(0, m.index - 10), m.index))) continue;
    const open = code.slice(m.index + m[0].length).match(/^\s*\(/);
    if (!open) { unbound.push(code.slice(Math.max(0, m.index - 30), m.index + 40).replace(/\s+/g, ' ')); continue; }
    calls.push({ name: 'fetch', pinned: pinned(code, balanced(code, m.index + m[0].length + open[0].length - 1, '(', ')')) });
  }
  for (const name of aliases) {
    for (const m of code.matchAll(new RegExp(`(?<![\\w$])(?:this\\.)?${name.replace(/\$/g, '\\$')}\\s*\\(`, 'g'))) {
      calls.push({ name, pinned: pinned(code, balanced(code, m.index + m[0].length - 1, '(', ')')) });
    }
  }
  return { aliases: [...aliases].sort(), calls, unbound, handoffs };
}

const SDK_SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|\bimport\s+)(['"`])(?:@anthropic-ai\/sdk|openai)(?:\/[^'"`]*)?\1/g;
const SDK_CONSTRUCTION = /(?<![\w$])new\s+(?:Anthropic|OpenAI)\s*\(/g;
/**
 * Architect C1 (the hand-off rule's blind side): a provider client constructed WITHOUT a `fetch:` option uses the SDK's own
 * fetch, which follows redirects with the key, and the hand-off rule cannot see an option that is absent. So the provider
 * SDKs are imported (static, dynamic, require or re-export; a subpath counts; raw text) only in cli.mjs, every
 * `new Anthropic(` / `new OpenAI(` (comments and strings blanked) is in cli.mjs, and there both counts equal the hand-offs.
 * STATED LIMITS (architect 3f28f4e verdict, measured M3/M5/M6): a client class constructed under another name — inside
 * cli.mjs (`const K = OpenAI; new K(…)`) or passed out of it — is not read; a provider SDK other than `@anthropic-ai/sdk`
 * and `openai` is not read, so a new AI provider dependency must add its specifier here. A backtick specifier IS read.
 * @param {[string, string][]} sources [rel, raw text] @param {string[]} handoffs `${rel} · ${value}` @returns {string[]} problems
 */
export function sdkClientProblems(sources, handoffs) {
  const imports = new Map();
  const constructions = new Map();
  for (const [rel, raw] of sources) {
    const i = (raw.match(SDK_SPECIFIER) || []).length;
    const c = (stripCommentsAndStrings(raw).match(SDK_CONSTRUCTION) || []).length;
    if (i) imports.set(rel, i);
    if (c) constructions.set(rel, c);
  }
  const problems = [];
  const files = [...imports.keys()].sort();
  if (JSON.stringify(files) !== JSON.stringify(['cli.mjs'])) problems.push(`a provider SDK is imported in ${JSON.stringify(files)}, not only cli.mjs`);
  for (const rel of constructions.keys()) if (rel !== 'cli.mjs') problems.push(`${rel} constructs a provider client`);
  const h = handoffs.filter((x) => x.startsWith('cli.mjs · ')).length;
  if ((imports.get('cli.mjs') ?? 0) !== h) problems.push(`cli.mjs imports a provider SDK ${imports.get('cli.mjs') ?? 0} time(s) for ${h} hand-off(s)`);
  if ((constructions.get('cli.mjs') ?? 0) !== h) problems.push(`cli.mjs constructs ${constructions.get('cli.mjs') ?? 0} provider client(s) for ${h} hand-off(s)`);
  return problems;
}

function shippedFiles() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const out = [];
  const walk = (rel) => {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) return;
    if (fs.statSync(abs).isDirectory()) { for (const e of fs.readdirSync(abs)) walk(path.join(rel, e)); return; }
    if (/\.(?:mjs|js|cjs)$/.test(rel)) out.push(rel);
  };
  for (const entry of pkg.files) walk(entry.replace(/\/$/, ''));
  return out.sort();
}

test('(control, first) the census FLAGS an unpinned call, an alias call, a follow policy, a comment-only pin, a pin on another call, and a provider\'s unpinned call', () => {
  const flagged = (src) => censusSource(src).calls.filter((c) => !c.pinned).length;
  assert.equal(flagged('const r = await fetch(url, { headers });'), 1, 'a bare unpinned call');
  assert.deepEqual(censusSource('const r = await fetch(url, {});').aliases, [], 'a call RESULT assigned is not an alias');
  assert.equal(flagged("const f = opts._fetch ?? globalThis.fetch;\nawait f(url, { method: 'POST' });"), 1, 'a call through an alias');
  assert.equal(flagged("await fetch(url, { redirect: 'follow' });"), 1, 'an explicit follow');
  assert.equal(flagged("// redirect: 'manual'\nawait fetch(url, {});"), 1, 'a pin in a comment only');
  assert.equal(flagged("await fetch(a, { redirect: 'manual' });\nawait fetch(b, {});"), 1, 'the pin on a different call');
  assert.equal(flagged("async function getFetch() { if (typeof fetch === 'function') return fetch; }\nconst doFetch = await getFetch();\nawait doFetch(url, {});"), 1, 'a provider\'s alias, unpinned');
  assert.equal(flagged("const opts = { headers };\nawait fetch(url, opts);"), 1, 'an options object without the pin');
});

test('(control) the census PASSES a pinned call, an options object that carries the pin, and a provider\'s pinned call', () => {
  const r = censusSource("const fetchOpts = { signal, redirect: 'manual' };\nawait fetch(url, fetchOpts);\nasync function getFetch() { if (typeof fetch === 'function') return fetch; }\nconst doFetch = await getFetch();\nawait doFetch(url, { redirect: \"manual\" });\n// fetch(x)\nconst s = 'fetch(y)';");
  assert.deepEqual(r.calls.map((c) => [c.name, c.pinned]).sort(), [['doFetch', true], ['fetch', true]]);
  assert.deepEqual(r.unbound, []);
});

test('(control) a bare reference to fetch that is neither a call, a value alias, a provider\'s return nor a typeof check is reported', () => {
  assert.equal(censusSource('register(globalThis.fetch);').unbound.length, 1);
});

test('(control, first) a fetch HANDED to a client is reported unless it is a constructor\'s `fetch:` option naming neither fetch nor an alias', () => {
  const reported = (src) => { const r = censusSource(src); return r.unbound.length + r.calls.filter((c) => !c.pinned).length; };
  assert.equal(reported('const c = new Anthropic({ apiKey, fetch: globalThis.fetch });'), 1, 'the global fetch handed over');
  assert.equal(reported('const c = new Anthropic({ apiKey, fetch: fetch });'), 1, 'the bare global handed over');
  assert.equal(reported('const f = globalThis.fetch;\nconst c = new Anthropic({ fetch: f });'), 1, 'an alias of the global handed over');
  assert.equal(reported('const c = new Anthropic({ apiKey, fetch });'), 1, 'shorthand is a reference to the binding');
  assert.equal(reported('client.configure({ fetch: pf.send });'), 1, 'only a constructor\'s options object is a hand-off');
  assert.equal(reported('const { fetch: g } = globalThis;'), 1, 'a destructuring binds the global');
  assert.equal(reported('function make({ fetch: impl }) { return impl; }'), 1, 'a parameter pattern is not a hand-off');
  assert.equal(reported('const x = ok ? fetch : other;\nawait x(url, {});'), 1, 'a ternary arm is a value alias, and its call is held to the pin');
});

test('(control) a constructor\'s `fetch:` option naming a first-party sender is a HAND-OFF, recorded and not reported', () => {
  const r = censusSource("const pf = aiProviderFetch();\nconst c = new Anthropic({ apiKey: key, maxRetries: 0, fetch: pf.send });\nconst o = new OpenAI({ fetch: pf.send, apiKey: key });");
  assert.deepEqual(r.unbound, []);
  assert.deepEqual(r.calls, []);
  assert.deepEqual(r.handoffs, ['pf.send', 'pf.send']);
});

test('(control, first; architect C1) a provider client built WITHOUT the sender is reported: a fourth construction, or one in another file', () => {
  const cli = "const { default: Anthropic } = await import('@anthropic-ai/sdk');\nconst a = new Anthropic({ apiKey, fetch: pf.send });\n" +
    "const { default: OpenAI } = await import('openai');\nconst o = new OpenAI({ fetch: pf.send });\n" +
    "const { default: OpenAI2 } = await import('openai');\nconst p = new OpenAI({ fetch: pf.send });\n";
  const hand = (n) => Array.from({ length: n }, () => 'cli.mjs · pf.send');
  assert.deepEqual(sdkClientProblems([['cli.mjs', cli]], hand(3)), [], 'today\'s shape: three imports, three constructions, three hand-offs');
  assert.equal(sdkClientProblems([['cli.mjs', `${cli}const q = new OpenAI({ apiKey: key, maxRetries: 0 });\n`]], hand(3)).length, 1,
    'M1: a fourth construction reusing an import, without the sender');
  assert.ok(sdkClientProblems([['cli.mjs', cli], ['mcp_server.mjs', 'const c = new A(__o);\nconst d = new Anthropic({ ...__o });\n']], hand(3)).length >= 1,
    'M2: a construction in another file');
  assert.ok(sdkClientProblems([['cli.mjs', cli], ['utils/x.mjs', "export { default as A } from '@anthropic-ai/sdk';\n"]], hand(3)).length >= 1,
    'an import or re-export of a provider SDK in another file');
  assert.ok(sdkClientProblems([['cli.mjs', `${cli}const { default: B } = await import('openai/index.mjs');\nconst r = new B({});\n`]], hand(3)).length >= 1,
    'a fourth import (a subpath counts) for three hand-offs');
  assert.ok(sdkClientProblems([['cli.mjs', cli], ['mcp_server.mjs', 'const { default: Client } = await import(`openai`);\nconst c = new Client({ apiKey });\n']], hand(3)).length >= 1,
    'architect M5: a backtick specifier in another file');
  assert.deepEqual(sdkClientProblems([['cli.mjs', `${cli}// new OpenAI({ apiKey })\nconst s = 'new Anthropic(';\n`]], hand(3)), [],
    'a construction in a comment or a string is not a client');
});

test('every fetch in the shipped tree carries `redirect: \'manual\'` — deny-by-default, keyed on the call', () => {
  const unpinned = [];
  const unbound = [];
  const population = [];
  const handoffs = [];
  for (const rel of shippedFiles()) {
    const r = censusSource(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
    for (const c of r.calls) { population.push(`${rel} · ${c.name}`); if (!c.pinned) unpinned.push(`${rel} · ${c.name}`); }
    for (const u of r.unbound) unbound.push(`${rel} · ${u}`);
    for (const h of r.handoffs) handoffs.push(`${rel} · ${h}`);
  }
  // B162 / (ad): the AI stage hands each provider client the sender aiProviderFetch builds, and that sender's one call is
  // pinned in utils/ai_stage.mjs. The census does not resolve a hand-off's value across files: these two pins are what
  // tie the three hand-offs to the pinned call, so a new hand-off, or a sender that moves, fails here.
  assert.deepEqual(handoffs, ['cli.mjs · providerFetch.send', 'cli.mjs · providerFetch.send', 'cli.mjs · providerFetch.send'],
    'a fetch handed to a client names the pinned sender, and only these three do');
  assert.ok(population.includes('utils/ai_stage.mjs · fetch'), `the census no longer sees the AI sender's call: ${JSON.stringify(population)}`);
  // Architect C1: a client built WITHOUT a `fetch:` option uses the SDK's own fetch and is invisible to the hand-off rule.
  assert.deepEqual(sdkClientProblems(shippedFiles().map((rel) => [rel, fs.readFileSync(path.join(ROOT, rel), 'utf8')]), handoffs), [],
    'every provider client the package builds is handed the pinned sender (LIMITS: a client class constructed under another ' +
    'name, and a provider SDK other than @anthropic-ai/sdk and openai, are not read)');
  assert.deepEqual(unbound, [], 'a reference to fetch the census cannot follow');
  assert.deepEqual(unpinned, [], 'a shipped fetch follows redirects — pin `redirect: \'manual\'` with a named refusal, or declare why not');
  for (const site of ['utils/nvd_client.mjs · fetch', 'plugins/opensearch_scanner.mjs · doFetch']) {
    assert.ok(population.includes(site), `the census no longer sees ${site}: ${JSON.stringify(population)}`);
  }
  // EE Z-1 C-4: 050 sends through utils/target_http.mjs (tests/tribe_health_waist.test.mjs); a fetch there is a regression.
  assert.deepEqual(population.filter((x) => x.startsWith('plugins/050_tribe_health.mjs ')), []);
  // EE Z-1 item 5 (C-4): 010 sends through utils/target_http.mjs too (tests/webapp_detector_waist.test.mjs); a fetch there is a regression.
  assert.deepEqual(population.filter((x) => x.startsWith('plugins/webapp_detector.mjs ')), []);
  // EE Z-1 item 5 (C-4): 028 requests the device description through utils/target_http.mjs too
  // (tests/upnp_scanner_waist.test.mjs); a fetch there is a regression.
  assert.deepEqual(population.filter((x) => x.startsWith('plugins/upnp_scanner.mjs ')), []);
});
