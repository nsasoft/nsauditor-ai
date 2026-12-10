// tests/ai_connect_failure.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// (ad) A CONNECTION FAILURE IS NOT THE AI TIMEOUT. In the 2.3.0 demo the payload was written at 20:39:14 and the error +
// failure stub at 20:39:24, yet the stub said "aborted after ~600s" and advised NSA_AI_TIMEOUT_MS=600000 — already the
// computed window. The Anthropic SDK throws "Request timed out." for ANY fetch rejection whose text matches timed-out
// (client.mjs, the isTimeout test), undici's 10 s connect timeout among them, and it drops the cause. So the stage cannot
// read the class from the SDK's message; it reads it from what it OBSERVED: whether its own AbortController fired, and the
// fetch rejection the SDK was handed (recorded by the fetch the stage gives the SDK).
// These are the units; tests/ai_connect_failure_drive.test.mjs drives the real stage, the real SDK and a real refusal.
// FOURTH QUADRANT FIRST: a rejection that may have reached the provider is never re-sent and never called "could not connect".
// ─────────────────────────────────────────────────────────────────────────────
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  AI_CONNECT_PHASE_CODES,
  fetchErrorCodes,
  isConnectPhaseError,
  aiProviderFetch,
  classifyAiFailure,
  aiFailureStubText,
  aiSummaryLine,
} from '../utils/ai_stage.mjs';

/** The shape Node's fetch (undici) rejects with: TypeError('fetch failed') whose cause carries the code and, for a
 * system error, the syscall that raised it. The default syscall is the one each code is raised by before a connection. */
const DEFAULT_SYSCALL = { ECONNREFUSED: 'connect', EHOSTUNREACH: 'connect', ENETUNREACH: 'connect', ENOTFOUND: 'getaddrinfo', EAI_AGAIN: 'getaddrinfo' };
const fetchFailed = (code, syscall = DEFAULT_SYSCALL[code]) => {
  const cause = Object.assign(new Error(`${code} stand-in`), { code }, syscall ? { syscall } : {});
  return new TypeError('fetch failed', { cause });
};
/** Run fn with globalThis.fetch replaced (the sender reads it at call time). */
const withFetch = async (impl, fn) => {
  const saved = globalThis.fetch;
  globalThis.fetch = impl;
  try { return await fn(); } finally { globalThis.fetch = saved; }
};
const OK = { ok: true, stand: 'response' };
const BASE = { host: 'h', model: 'm', providerLabel: 'Claude', whenIso: '2026-12-09T00:00:00.000Z' };

// ─── which rejections happened before a connection existed ────────────────────

test('(first) a rejection that may have reached the provider is NOT connect-phase: headers/body timeout, reset, socket, abort, none', () => {
  for (const code of ['UND_ERR_HEADERS_TIMEOUT', 'UND_ERR_BODY_TIMEOUT', 'ECONNRESET', 'UND_ERR_SOCKET', 'EPIPE', 'ETIMEDOUT']) {
    assert.equal(isConnectPhaseError(fetchFailed(code)), false, code);
  }
  assert.equal(isConnectPhaseError(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })), false);
  assert.equal(isConnectPhaseError(new TypeError('fetch failed')), false, 'no code observed: fail closed');
  assert.equal(isConnectPhaseError(null), false);
});

test('a rejection raised before any connection existed IS connect-phase, for each listed code', () => {
  assert.deepEqual([...AI_CONNECT_PHASE_CODES].sort(),
    ['EAI_AGAIN', 'ECONNREFUSED', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'UND_ERR_CONNECT_TIMEOUT']);
  for (const code of AI_CONNECT_PHASE_CODES) assert.equal(isConnectPhaseError(fetchFailed(code)), true, code);
});

test('(review) a code alone is not the phase: a system code needs the syscall that raised it before a connection', () => {
  for (const code of ['EHOSTUNREACH', 'ENETUNREACH', 'ECONNREFUSED']) {
    for (const syscall of ['read', 'write', undefined]) {
      assert.equal(isConnectPhaseError(new TypeError('fetch failed', { cause: Object.assign(new Error(code), { code }, syscall ? { syscall } : {}) })),
        false, `${code} raised by ${syscall ?? 'no syscall'} may follow a sent request`);
    }
    assert.equal(isConnectPhaseError(fetchFailed(code, 'connect')), true, `${code} raised by connect`);
  }
  assert.equal(isConnectPhaseError(fetchFailed('ENOTFOUND', 'getaddrinfo')), true);
  assert.equal(isConnectPhaseError(fetchFailed('UND_ERR_CONNECT_TIMEOUT', undefined)), true, 'undici raises this code only while connecting');
});

test('an AggregateError cause (both address families tried) is connect-phase only when EVERY member is', () => {
  const agg = (codes) => new TypeError('fetch failed', {
    cause: Object.assign(new AggregateError(codes.map((c) => Object.assign(new Error(c), { code: c, syscall: 'connect' }))), { code: codes[0] }) });
  assert.deepEqual(fetchErrorCodes(agg(['ECONNREFUSED', 'ENETUNREACH'])).sort(), ['ECONNREFUSED', 'ENETUNREACH']);
  assert.equal(isConnectPhaseError(agg(['ECONNREFUSED', 'ENETUNREACH'])), true);
  assert.equal(isConnectPhaseError(agg(['ECONNREFUSED', 'ECONNRESET'])), false, 'one member may have connected');
});

// ─── the fetch the stage hands the SDK ─────────────────────────────────────────

test('(first) no re-send when the rejection may have reached the provider: one attempt, the error passes through untouched', async () => {
  for (const code of ['UND_ERR_HEADERS_TIMEOUT', 'ECONNRESET']) {
    const e = fetchFailed(code);
    let calls = 0;
    const pf = aiProviderFetch({ retryDelayMs: 0 });
    await withFetch(async () => { calls++; throw e; }, () => assert.rejects(pf.send('u', { body: '{}' }), (x) => x === e));
    assert.equal(calls, 1, code);
    assert.equal(pf.record.attempts, 1);
    assert.deepEqual(pf.record.errors, [e]);
    assert.equal(pf.record.lastOk, false);
  }
});

test('(B162) every send pins redirect: \'manual\' — the provider key is never carried to a redirect target — and the caller\'s init is not mutated', async () => {
  const seen = [];
  const init = { method: 'POST', headers: { 'x-api-key': 'k' }, body: '{}', redirect: 'follow' };
  await withFetch(async (url, i) => { seen.push(i); return OK; }, () => aiProviderFetch().send('u', init));
  assert.deepEqual(seen, [{ method: 'POST', headers: { 'x-api-key': 'k' }, body: '{}', redirect: 'manual' }]);
  assert.equal(init.redirect, 'follow', 'the SDK\'s own object is untouched');
});

test('a connect-phase rejection is re-sent ONCE, with the same url and init; a success is returned as is', async () => {
  const seen = [];
  const e = fetchFailed('UND_ERR_CONNECT_TIMEOUT');
  const retried = [];
  const pf = aiProviderFetch({ retryDelayMs: 0, onRetry: (err, codes) => retried.push([err, codes]) });
  const init = { method: 'POST', body: '{"a":1}' };
  const got = await withFetch(async (url, i) => { seen.push([url, i]); if (seen.length === 1) throw e; return OK; },
    () => pf.send('https://p/v1/messages', init));
  assert.equal(got, OK);
  assert.equal(seen.length, 2);
  assert.deepEqual(seen[1], ['https://p/v1/messages', { ...init, redirect: 'manual' }]);
  assert.equal(pf.record.attempts, 2);
  assert.deepEqual(pf.record.errors, [e]);
  assert.equal(pf.record.lastOk, true, 'the final attempt is recorded as answered');
  assert.deepEqual(retried, [[e, ['UND_ERR_CONNECT_TIMEOUT']]]);
});

test('a second connect-phase rejection is thrown (no third attempt), and both are recorded', async () => {
  const e1 = fetchFailed('ECONNREFUSED'); const e2 = fetchFailed('ECONNREFUSED'); const e3 = fetchFailed('ECONNREFUSED');
  const queue = [e1, e2, e3];
  let calls = 0;
  const pf = aiProviderFetch({ retryDelayMs: 0 });
  await withFetch(async () => { calls++; throw queue.shift() ?? new Error('fourth'); }, async () => {
    await assert.rejects(pf.send('u', {}), (x) => x === e2);
    assert.equal(calls, 2);
    assert.deepEqual(pf.record.errors, [e1, e2]);
    await assert.rejects(pf.send('u', {}), (x) => x === e3, 'a later connect-phase rejection is thrown, not re-sent');
  });
  assert.equal(calls, 3, 'one retry per stage: a later call is not re-sent');
});

test('no re-send when the signal is aborted, or when the body cannot be replayed', async () => {
  const ac = new AbortController(); ac.abort();
  let calls = 0; const retries = [];
  const failing = async () => { calls++; throw fetchFailed('ECONNREFUSED'); };
  const t0 = Date.now();
  await withFetch(failing, () => assert.rejects(aiProviderFetch({ retryDelayMs: 5_000, onRetry: (e) => retries.push(e) })
    .send('u', { signal: ac.signal, body: '{}' })));
  assert.equal(calls, 1, 'aborted signal');
  assert.equal(retries.length, 0, 'no "retrying once" line for a call already aborted');
  assert.ok(Date.now() - t0 < 2_000, 'no delay waited');
  calls = 0;
  await withFetch(failing, () => assert.rejects(aiProviderFetch({ retryDelayMs: 0 }).send('u', { body: new ReadableStream() })));
  assert.equal(calls, 1, 'a stream body is consumed by the first attempt');
});

test('an abort DURING the retry delay stops the re-send', async () => {
  const ac = new AbortController();
  let calls = 0;
  const pf = aiProviderFetch({ retryDelayMs: 5_000 });
  const t0 = Date.now();
  await withFetch(async () => { calls++; throw fetchFailed('ECONNREFUSED'); }, () => {
    const p = pf.send('u', { signal: ac.signal, body: '{}' });
    setTimeout(() => ac.abort(), 20);
    return assert.rejects(p);
  });
  assert.equal(calls, 1);
  assert.ok(Date.now() - t0 < 2_000, 'did not wait out the delay');
});

test('the sender reads globalThis.fetch at CALL time (a stub installed after it was built is honoured)', async () => {
  const pf = aiProviderFetch({ retryDelayMs: 0 });
  assert.equal(await withFetch(async () => OK, () => pf.send('u', {})), OK);
});

// ─── the class, from what the stage observed ──────────────────────────────────

test('(first) the SDK message alone never makes a timeout: "Request timed out." with the window NOT fired is not kind timeout', () => {
  const sdkTimeout = new Error('Request timed out.');
  assert.equal(classifyAiFailure({ err: sdkTimeout, fetchErrors: [], windowFired: false, elapsedMs: 10_050, timeoutMs: 600_000 }).kind, 'connection');
  assert.equal(classifyAiFailure({ err: sdkTimeout, fetchErrors: [fetchFailed('UND_ERR_HEADERS_TIMEOUT')], windowFired: false,
    elapsedMs: 300_010, timeoutMs: 600_000 }).kind, 'connection', 'a headers timeout reached the provider');
  assert.equal(classifyAiFailure({ err: new Error('Connection error.'), fetchErrors: [fetchFailed('ECONNRESET')], windowFired: false,
    elapsedMs: 5, timeoutMs: 600_000 }).kind, 'connection');
});

test('kind connect: the last fetch rejection was connect-phase and the window did not fire; codes, attempts and times carried', () => {
  const f = classifyAiFailure({ err: new Error('Request timed out.'), windowFired: false, elapsedMs: 21_034, timeoutMs: 600_000,
    attempts: 2, fetchErrors: [fetchFailed('UND_ERR_CONNECT_TIMEOUT'), fetchFailed('UND_ERR_CONNECT_TIMEOUT')] });
  assert.deepEqual(f, { kind: 'connect', windowFired: false, elapsedMs: 21_034, timeoutMs: 600_000, attempts: 2,
    codes: ['UND_ERR_CONNECT_TIMEOUT'], status: null });
});

test('(review) after a retry that was ANSWERED, an earlier connect rejection does not class the failure: an HTTP error is kind other', () => {
  const f = classifyAiFailure({ err: new Error('529 overloaded'), fetchErrors: [fetchFailed('ENOTFOUND')], lastOk: true, windowFired: false,
    elapsedMs: 1_200, timeoutMs: 120_000, attempts: 2 });
  assert.equal(f.kind, 'other');
  assert.deepEqual(f.codes, ['ENOTFOUND'], 'the earlier rejection stays on the record');
});

test('kind timeout: the stage\'s own AbortController fired, whatever the message', () => {
  for (const msg of ['Request was aborted.', 'Request timed out.', 'anything']) {
    assert.equal(classifyAiFailure({ err: new Error(msg), fetchErrors: [], windowFired: true, elapsedMs: 600_001, timeoutMs: 600_000 }).kind,
      'timeout', msg);
  }
});

test('kind other: a provider answer (HTTP 401/500) or a local error, with no fetch rejection and no connection wording', () => {
  for (const msg of ['401 {"type":"error"}', '500 stand-in failure', 'Cannot read properties of undefined']) {
    assert.equal(classifyAiFailure({ err: new Error(msg), fetchErrors: [], windowFired: false, elapsedMs: 40, timeoutMs: 120_000 }).kind,
      'other', msg);
  }
});

// ─── the words the operator reads ─────────────────────────────────────────────

test('(first) the stub for a connect failure never says timeout-after-the-window and never advises NSA_AI_TIMEOUT_MS=', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: 'Request timed out.', timeoutMs: 600_000,
    failure: { kind: 'connect', windowFired: false, elapsedMs: 10_042, timeoutMs: 600_000, attempts: 2, codes: ['UND_ERR_CONNECT_TIMEOUT'] } });
  assert.match(txt, /FAILED/);
  assert.match(txt, /Error: Request timed out\./, 'the SDK message is still quoted');
  assert.doesNotMatch(txt, /aborted after/);
  assert.doesNotMatch(txt, /looks like a TIMEOUT/);
  assert.doesNotMatch(txt, /NSA_AI_TIMEOUT_MS=/, 'no command line that raises the window');
  assert.match(txt, /could not connect to Claude/i);
  assert.match(txt, /after ~10 s/);
  assert.match(txt, /UND_ERR_CONNECT_TIMEOUT/);
  assert.match(txt, /2 attempts/);
  assert.match(txt, /no request reached the provider/i);
  assert.match(txt, /not the AI timeout/i);
  assert.match(txt, /~600 s/, 'names the window it was not');
});

test('the stub for a connection failure says the request may have reached the provider and was not re-sent', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: 'Connection error.', timeoutMs: 600_000,
    failure: { kind: 'connection', windowFired: false, elapsedMs: 41_011, timeoutMs: 600_000, attempts: 1, codes: ['ECONNRESET'] } });
  assert.doesNotMatch(txt, /NSA_AI_TIMEOUT_MS=/);
  assert.doesNotMatch(txt, /could not connect/i);
  assert.match(txt, /connection to Claude failed after ~41 s/);
  assert.match(txt, /before this run's ~600 s AI timeout/);
  assert.match(txt, /ECONNRESET/);
  assert.match(txt, /may have reached the provider/);
  assert.match(txt, /not re-sent/);
});

test('(review) a HEADERS timeout names fetch\'s 300 s limit, which neither a longer NSA_AI_TIMEOUT_MS nor a plain re-run lifts', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: 'Request timed out.', timeoutMs: 600_000,
    failure: { kind: 'connection', windowFired: false, elapsedMs: 300_011, timeoutMs: 600_000, attempts: 1, codes: ['UND_ERR_HEADERS_TIMEOUT'] } });
  assert.doesNotMatch(txt, /NSA_AI_TIMEOUT_MS=/);
  assert.doesNotMatch(txt, /re-run the scan\./, 'a plain re-run fails the same way');
  assert.match(txt, /did not start its reply within ~300 s/);
  assert.match(txt, /UND_ERR_HEADERS_TIMEOUT/);
  assert.match(txt, /reached the provider/);
  assert.match(txt, /not re-sent/);
  assert.match(txt, /smaller/);
});

test('(review) the timeout advice never exceeds fetch\'s 300 s headers limit from a window under it, and says why', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: 'Request was aborted.', timeoutMs: 200_000,
    failure: { kind: 'timeout', windowFired: true, elapsedMs: 200_002, timeoutMs: 200_000, attempts: 1, codes: [] } });
  assert.match(txt, /NSA_AI_TIMEOUT_MS=300000 /);
  assert.match(txt, /300 s/);
  const small = aiFailureStubText({ ...BASE, errorMessage: 'Request was aborted.', timeoutMs: 120_000,
    failure: { kind: 'timeout', windowFired: true, elapsedMs: 120_001, timeoutMs: 120_000, attempts: 1, codes: [] } });
  assert.match(small, /NSA_AI_TIMEOUT_MS=240000 /);
});

test('the stub for the window firing advises a LONGER window than the one that ran out, never the same value', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: 'Request was aborted.', timeoutMs: 600_000,
    failure: { kind: 'timeout', windowFired: true, elapsedMs: 600_003, timeoutMs: 600_000, attempts: 1, codes: [] } });
  assert.match(txt, /TIMEOUT/);
  assert.match(txt, /~600 s/);
  assert.match(txt, /NSA_AI_TIMEOUT_MS=1200000 /);
  assert.doesNotMatch(txt, /NSA_AI_TIMEOUT_MS=600000/);
});

test('the stub for kind other adds no network or timeout advice', () => {
  const txt = aiFailureStubText({ ...BASE, errorMessage: '401 invalid x-api-key', timeoutMs: 120_000,
    failure: { kind: 'other', windowFired: false, elapsedMs: 40, timeoutMs: 120_000, attempts: 1, codes: [] } });
  assert.match(txt, /401 invalid x-api-key/);
  assert.doesNotMatch(txt, /NSA_AI_TIMEOUT_MS|connect|TIMEOUT/i);
});

// ─── architect C2: the end-of-scan line, the most-read surface ────────────────

test('(first; C2) the end-of-scan line for a connect failure never quotes "Request timed out." and says it is not the AI timeout', () => {
  const line = aiSummaryLine({ host: 'h', ai_status: 'failed', ai_error: 'Request timed out.',
    ai_failure: { kind: 'connect', codes: ['UND_ERR_CONNECT_TIMEOUT'], attempts: 2 } });
  assert.equal(line, 'AI conclusion: FAILED (h) — could not connect to the AI provider (UND_ERR_CONNECT_TIMEOUT) — not the AI timeout');
});

test('(C2) the end-of-scan line for a headers timeout names the 300 s limit; every other failure reads as before', () => {
  assert.equal(aiSummaryLine({ host: 'h', ai_status: 'failed', ai_error: 'Request timed out.',
    ai_failure: { kind: 'connection', codes: ['UND_ERR_HEADERS_TIMEOUT'] } }),
  'AI conclusion: FAILED (h) — the provider did not start its reply within 300 s');
  for (const ai_failure of [undefined, null, { kind: 'timeout', codes: [] }, { kind: 'other', codes: [] }, { kind: 'connection', codes: ['ECONNRESET'] }]) {
    assert.equal(aiSummaryLine({ host: 'h', ai_status: 'failed', ai_error: 'Request was aborted.', ai_failure }),
      'AI conclusion: FAILED (h) — Request was aborted.', JSON.stringify(ai_failure));
  }
});

// ─── architect C3: the one working configuration the pin breaks gets its remedy ──

test('(first; C3) a 3xx answer carries its status on the class and a remedy in the notice; a 4xx/5xx does not get it', () => {
  const f = classifyAiFailure({ err: Object.assign(new Error('307 status code (no body)'), { status: 307 }), fetchErrors: [], lastOk: true,
    windowFired: false, elapsedMs: 12, timeoutMs: 120_000, attempts: 1 });
  assert.equal(f.kind, 'other');
  assert.equal(f.status, 307);
  const txt = aiFailureStubText({ ...BASE, providerLabel: 'Ollama', errorMessage: '307 status code (no body)', timeoutMs: 120_000, failure: f });
  assert.match(txt, /answered with a redirect \(HTTP 307\)/);
  assert.match(txt, /Redirects are not followed/);
  assert.match(txt, /OLLAMA_BASE_URL/);
  assert.match(txt, /final URL/);
  for (const status of [401, 500]) {
    const g = classifyAiFailure({ err: Object.assign(new Error(`${status} x`), { status }), lastOk: true, timeoutMs: 120_000 });
    assert.equal(g.status, status);
    assert.doesNotMatch(aiFailureStubText({ ...BASE, errorMessage: `${status} x`, timeoutMs: 120_000, failure: g }), /redirect/i);
  }
  assert.equal(classifyAiFailure({ err: new Error('x') }).status, null, 'no status: null');
});
