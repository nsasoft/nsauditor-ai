import './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';   // FIRST: this file imports cli.mjs
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// With AI off a scan makes no AI request, so no line it prints may name an AI provider or a model. The local
// files it writes are named by what they are. Driven through the real scan path with a fixed conclusion.
const NAMED = /OpenAI|Claude|Ollama|Anthropic|\bgpt-|\bmodel\b/i;
const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
const KEYS = ['AI_ENABLED', 'AI_PROVIDER', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'OPENAI_MODEL', 'NSAUDITOR_LICENSE_KEY', 'OPENAI_OUT_PATH', 'SCAN_OUT_PATH'];
const SAVED = {};
let scanSingleHost;
before(async () => {
  for (const k of KEYS) { SAVED[k] = process.env[k]; delete process.env[k]; }
  process.env.NSAUDITOR_LICENSE_KEY = 'not-a-licence';
  process.env.SCAN_OUT_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-ai-off-'));
  ({ scanSingleHost } = await import('../cli.mjs'));
});
after(() => {
  fs.rmSync(process.env.SCAN_OUT_PATH, { recursive: true, force: true });
  for (const [k, v] of Object.entries(SAVED)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
});
const pm = (summary) => ({ run: async () => ({ results: [], manifest: [],
  conclusion: { result: { summary, host: {}, services: [{ port: 443, banner: 'nginx' }], evidence: [] } } }) });

async function linesOf(host, { summary = 'Host is UP', env = {} } = {}) {
  const lines = [];
  const real = {};
  for (const m of ['log', 'warn', 'error', 'info']) { real[m] = console[m]; console[m] = (...a) => lines.push(a.map(String).join(' ').replaceAll(process.env.SCAN_OUT_PATH, '<out>')); }   // the folder is the runner's, not the product's
  Object.assign(process.env, env);
  try { await scanSingleHost(pm(summary), host, 'all', { resolveEE: absent }, 'basic'); }
  finally { Object.assign(console, real); for (const k of Object.keys(env)) delete process.env[k]; }
  return lines;
}

for (const provider of [undefined, 'claude', 'ollama']) {
  test(`AI off, AI_PROVIDER ${provider ?? 'unset'}: no printed line names a provider or a model`, async () => {
    const lines = await linesOf(`203.0.113.${provider ? provider.length + 150 : 150}`, { env: provider ? { AI_PROVIDER: provider } : {} });
    assert.ok(lines.some((l) => /AI_ENABLED is not set to true/.test(l)), `the reason is not printed:\n${lines.join('\n')}`);
    assert.ok(lines.some((l) => /scan_response_raw|admin/i.test(l) && /wrote/i.test(l)), `the raw file's line is gone:\n${lines.join('\n')}`);
    assert.deepEqual(lines.filter((l) => NAMED.test(l)), []);
  });
}

test('AI off, no summary to work from: that line names no provider either', async () => {
  const lines = await linesOf('203.0.113.160', { summary: null });
  assert.ok(lines.some((l) => /No conclusion\.summary/.test(l)), lines.join('\n'));
  assert.deepEqual(lines.filter((l) => NAMED.test(l)), []);
});

test('contrast: AI on with no key still names the provider and the variable to set', async () => {
  const lines = await linesOf('203.0.113.161', { env: { AI_ENABLED: 'true', AI_PROVIDER: 'claude' } });
  assert.ok(lines.some((l) => /\[Claude\].*ANTHROPIC_API_KEY/.test(l)), lines.join('\n'));
});
