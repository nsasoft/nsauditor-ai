import './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';   // FIRST: this file imports cli.mjs
// tests/ai_connect_failure_drive.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (ad) DRIVEN: the real scanSingleHost, the real Anthropic SDK (AI_PROVIDER=claude), and either a fetch rejection of the
// shape Node's fetch produces or a REAL refusal from a closed local port. Asserted on the two ARTIFACTS the operator
// reads — scan_response_ai_error.json and the scan_response_ai.txt failure stub — never on the returned object alone.
// The first test is the demo's shape: the SDK turns undici's connect timeout into "Request timed out." and drops the cause.
// STATED LIMITS: the connect-timeout and headers-timeout rejections are stand-ins of undici's shape (a real connect timeout
// needs an unroutable address and 10 s; a real headers timeout needs 300 s); the refusal is real. The OpenAI client is
// driven once, through AI_PROVIDER=ollama against the same closed port; the OpenAI cloud branch is not driven.
// FOURTH QUADRANT FIRST: the same SDK message from a rejection that may have reached the provider is not re-sent and is
// not called "could not connect".
// ─────────────────────────────────────────────────────────────────────────────
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
const SAVED = {};
const ENV = { AI_ENABLED: 'true', AI_PROVIDER: 'claude', ANTHROPIC_API_KEY: 'sk-ant-stand-in', AI_MODEL: undefined,
  ANTHROPIC_MODEL: undefined, OPENAI_REDACT: undefined, CONFIDENTIAL_KEYWORDS: undefined, NSAUDITOR_LICENSE_KEY: 'not-a-licence',
  OPENAI_OUT_PATH: undefined, NSA_AI_TIMEOUT_MS: '60000', ANTHROPIC_BASE_URL: undefined, SCAN_OUT_PATH: undefined,
  OLLAMA_BASE_URL: undefined };
const realFetch = globalThis.fetch;
let scanSingleHost; let closedPort;

before(async () => {
  for (const k of Object.keys(ENV)) SAVED[k] = process.env[k];
  for (const [k, v] of Object.entries(ENV)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  process.env.SCAN_OUT_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-ai-connect-'));
  const probe = net.createServer();
  await new Promise((r) => probe.listen(0, '127.0.0.1', r));
  closedPort = probe.address().port;
  await new Promise((r) => probe.close(r));
  // Nothing in this file may reach a real provider: the default base URL is the closed port.
  process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${closedPort}`;
  ({ scanSingleHost } = await import('../cli.mjs'));
});
afterEach(() => { globalThis.fetch = realFetch; process.env.AI_PROVIDER = 'claude'; delete process.env.OLLAMA_BASE_URL; process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${closedPort}`; process.env.NSA_AI_TIMEOUT_MS = '60000'; });
after(() => {
  globalThis.fetch = realFetch;
  for (const [k, v] of Object.entries(SAVED)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
});

const pm = { run: async () => ({ results: [], manifest: [],
  conclusion: { result: { summary: 'Host is UP', host: {}, services: [{ port: 443, banner: 'nginx' }], evidence: [] } } }) };
const runDir = (host) => {
  const d = fs.readdirSync(process.env.SCAN_OUT_PATH).filter((x) => x.startsWith(host.replace(/\./g, '_')) || x.includes(host));
  assert.equal(d.length, 1, `expected one run directory for ${host}, found ${d}`);
  return path.join(process.env.SCAN_OUT_PATH, d[0]);
};
const artifacts = (host) => {
  const dir = runDir(host);
  const errPath = path.join(dir, 'scan_response_ai_error.json');
  return { dir, err: fs.existsSync(errPath) ? JSON.parse(fs.readFileSync(errPath, 'utf8')) : null,
    stub: fs.readFileSync(path.join(dir, 'scan_response_ai.txt'), 'utf8') };
};
/** undici's rejection shape: TypeError('fetch failed') whose cause names the class, the code and (a system error) the syscall. */
const undiciRejection = (name, code, message, syscall) =>
  new TypeError('fetch failed', { cause: Object.assign(new Error(message), { name, code }, syscall ? { syscall } : {}) });
/** Replace fetch for the provider's /v1/messages only; count those calls. */
const stubMessages = (handler) => {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    if (!String(url).includes('/v1/messages')) return realFetch(url, init);
    calls.push(String(url));
    assert.equal(init?.redirect, 'manual', 'B162: the provider send is pinned');
    return handler(calls.length, url, init);
  };
  return calls;
};

test('(first) the demo\'s SDK message from a HEADERS timeout (it reached the provider): one attempt, kind connection, no remedy', async () => {
  const calls = stubMessages(async () => { throw undiciRejection('HeadersTimeoutError', 'UND_ERR_HEADERS_TIMEOUT', 'Headers Timeout Error'); });
  const host = '203.0.113.120';
  await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
  const { err, stub } = artifacts(host);
  assert.equal(calls.length, 1, 'not re-sent');
  assert.equal(err.error, 'Request timed out.', 'the real SDK reclassifies the headers timeout as a timeout');
  assert.equal(err.failureKind, 'connection');
  assert.equal(err.attempts, 1);
  assert.deepEqual(err.cause.map((c) => c.codes), [['UND_ERR_HEADERS_TIMEOUT']]);
  assert.doesNotMatch(stub, /NSA_AI_TIMEOUT_MS=|could not connect|aborted after|re-run the scan\./i);
  assert.match(stub, /did not start its reply within ~300 s/);
  assert.match(stub, /not re-sent/);
});

test('the demo: a CONNECT timeout twice — the SDK says "Request timed out."; the artifacts say could not connect, after N s, 2 attempts', async () => {
  const calls = stubMessages(async () => {
    throw undiciRejection('ConnectTimeoutError', 'UND_ERR_CONNECT_TIMEOUT', 'Connect Timeout Error (attempted address: provider.invalid:443, timeout: 10000ms)');
  });
  const host = '203.0.113.121';
  const logged = [];
  const savedLog = console.log;
  console.log = (...a) => { logged.push(a.join(' ')); };
  try { await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic'); } finally { console.log = savedLog; }
  const { err, stub } = artifacts(host);
  // Architect C2: the end-of-scan line, the most-read surface.
  assert.deepEqual(logged.filter((l) => l.startsWith('AI conclusion:')),
    [`AI conclusion: FAILED (${host}) — could not connect to the AI provider (UND_ERR_CONNECT_TIMEOUT) — not the AI timeout`]);
  assert.equal(calls.length, 2, 're-sent once');
  assert.equal(err.error, 'Request timed out.', 'the message the demo carried, unchanged');
  assert.equal(err.failureKind, 'connect');
  assert.equal(err.windowFired, false);
  assert.equal(err.attempts, 2);
  assert.equal(err.timeoutMs, 60_000);
  assert.ok(Number.isInteger(err.elapsedMs) && err.elapsedMs >= 0 && err.elapsedMs < err.timeoutMs, `elapsedMs ${err.elapsedMs}`);
  assert.deepEqual(err.cause.map((c) => c.codes), [['UND_ERR_CONNECT_TIMEOUT'], ['UND_ERR_CONNECT_TIMEOUT']]);
  assert.match(err.cause[0].causeMessage, /^Connect Timeout Error/);
  assert.doesNotMatch(stub, /NSA_AI_TIMEOUT_MS=|aborted after|looks like a TIMEOUT/);
  assert.match(stub, /could not connect to Claude/);
  assert.match(stub, /2 attempts/);
});

test('a connect failure then a provider answer: the retry carries the scan to a conclusion, no error file', async () => {
  const calls = stubMessages(async (n) => {
    if (n === 1) throw undiciRejection('Error', 'ECONNREFUSED', 'connect ECONNREFUSED 127.0.0.1:443', 'connect');
    return new Response(JSON.stringify({ id: 'msg_stand_in', type: 'message', role: 'assistant', model: 'stand-in',
      content: [{ type: 'text', text: 'stand-in assessment' }], stop_reason: 'end_turn', usage: { input_tokens: 1, output_tokens: 1 } }),
    { status: 200, headers: { 'content-type': 'application/json' } });
  });
  const host = '203.0.113.122';
  await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
  const { err, stub } = artifacts(host);
  assert.equal(calls.length, 2);
  assert.equal(err, null);
  assert.match(stub, /stand-in assessment/);
});

test('(review) a connect failure, then the retry is ANSWERED with HTTP 500: kind other — never "could not connect"', async () => {
  const calls = stubMessages(async (n) => {
    if (n === 1) throw undiciRejection('Error', 'ECONNREFUSED', 'connect ECONNREFUSED 127.0.0.1:443', 'connect');
    return new Response(JSON.stringify({ type: 'error', error: { type: 'api_error', message: 'stand-in failure' } }),
      { status: 500, headers: { 'content-type': 'application/json' } });
  });
  const host = '203.0.113.127';
  await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
  const { err, stub } = artifacts(host);
  assert.equal(calls.length, 2);
  assert.equal(err.failureKind, 'other');
  assert.equal(err.attempts, 2);
  assert.deepEqual(err.cause.map((c) => c.codes), [['ECONNREFUSED']], 'the first attempt stays on the record');
  assert.doesNotMatch(stub, /could not connect|no request reached|NSA_AI_TIMEOUT_MS/);
});

test('(B162) a provider REDIRECT to another origin is not followed: the target receives nothing, so no x-api-key leaves', async () => {
  const seen = [];
  const target = http.createServer((req, res) => { seen.push({ url: req.url, key: req.headers['x-api-key'] ?? null }); req.resume(); res.end('{}'); });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const redirector = http.createServer((req, res) => {
    req.resume();
    res.writeHead(307, { location: `http://localhost:${target.address().port}${req.url}` }); res.end();
  });
  await new Promise((r) => redirector.listen(0, '127.0.0.1', r));
  try {
    // POSITIVE CONTROL: this Node's fetch, unpinned, DOES carry x-api-key to the other origin — the hazard is live here.
    await realFetch(`http://127.0.0.1:${redirector.address().port}/v1/messages`, { method: 'POST', headers: { 'x-api-key': 'control-key' }, body: '{}' });
    assert.deepEqual(seen, [{ url: '/v1/messages', key: 'control-key' }], 'the control must see the forwarded key, or this drive proves nothing');
    seen.length = 0;
    process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${redirector.address().port}`;
    const host = '203.0.113.128';
    await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
    const { err, stub } = artifacts(host);
    assert.deepEqual(seen, [], 'the redirect target received no request');
    assert.equal(err.failureKind, 'other');
    assert.match(stub, /answered with a redirect \(HTTP 307\)/, 'architect C3: the remedy is in the notice');
    assert.match(stub, /final URL/);
    assert.match(err.error, /^307\b/, 'the SDK reports the unfollowed redirect as the provider\'s answer');
  } finally {
    await new Promise((r) => redirector.close(r));
    await new Promise((r) => target.close(r));
  }
});

test('a REAL refusal (closed local port, real undici): kind connect, ECONNREFUSED observed, 2 attempts', async () => {
  const host = '203.0.113.123';
  await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
  const { err, stub } = artifacts(host);
  assert.equal(err.failureKind, 'connect');
  assert.equal(err.attempts, 2);
  assert.ok(err.cause.every((c) => c.codes.includes('ECONNREFUSED')), JSON.stringify(err.cause));
  assert.match(stub, /could not connect to Claude/);
  assert.match(stub, /ECONNREFUSED/);
});

test('the OpenAI client (AI_PROVIDER=ollama) is handed the same fetch: a REAL refusal is kind connect, 2 attempts', async () => {
  process.env.AI_PROVIDER = 'ollama';
  process.env.OLLAMA_BASE_URL = `http://127.0.0.1:${closedPort}/v1`;
  const host = '203.0.113.126';
  await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
  const { err, stub } = artifacts(host);
  assert.equal(err.provider, 'ollama');
  assert.equal(err.failureKind, 'connect');
  assert.equal(err.attempts, 2);
  assert.ok(err.cause.every((c) => c.codes.includes('ECONNREFUSED')), JSON.stringify(err.cause));
  assert.match(stub, /could not connect to Ollama/);
});

test('the window firing (a provider that never answers, NSA_AI_TIMEOUT_MS=1500): kind timeout, a longer window advised', async () => {
  const sockets = new Set();
  const server = http.createServer(() => { /* never answers */ });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${server.address().port}`;
    process.env.NSA_AI_TIMEOUT_MS = '1500';
    const host = '203.0.113.124';
    await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
    const { err, stub } = artifacts(host);
    assert.equal(err.failureKind, 'timeout');
    assert.equal(err.windowFired, true);
    assert.equal(err.attempts, 1);
    assert.ok(err.elapsedMs >= 1_400, `elapsedMs ${err.elapsedMs}`);
    assert.match(stub, /TIMEOUT/);
    assert.match(stub, /NSA_AI_TIMEOUT_MS=3000 /);
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise((r) => server.close(r));
  }
});

test('a provider that ANSWERS with an error (HTTP 500): kind other, one request, no connection or timeout words', async () => {
  let received = 0;
  const server = http.createServer((req, res) => {
    received++; req.resume();
    req.on('end', () => { res.writeHead(500, { 'content-type': 'application/json' }); res.end(JSON.stringify({ type: 'error', error: { type: 'api_error', message: 'stand-in failure' } })); });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    process.env.ANTHROPIC_BASE_URL = `http://127.0.0.1:${server.address().port}`;
    const host = '203.0.113.125';
    await scanSingleHost(pm, host, 'all', { resolveEE: absent }, 'basic');
    const { err, stub } = artifacts(host);
    assert.equal(received, 1, 'maxRetries:0 still holds for an answered request');
    assert.equal(err.failureKind, 'other');
    assert.equal(err.attempts, 1);
    assert.equal(err.cause, null);
    assert.doesNotMatch(stub, /NSA_AI_TIMEOUT_MS|could not connect|may have reached/);
  } finally { await new Promise((r) => server.close(r)); }
});
