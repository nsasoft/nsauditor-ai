// utils/ai_stage.mjs
//
// Pure, testable helpers for the CLI AI-conclusion stage (cli.mjs
// maybeSendToOpenAI). Extracted so the BUG1 (payload-scaled timeout +
// fail-visible failure) and BUG2(a) (disabled-vs-key bail message) logic can be
// unit-tested without importing the CLI entrypoint. No I/O, no side effects —
// except aiProviderFetch's sender, which calls the global fetch (read at call time).

/** Display label for an AI provider id. */
export function aiProviderLabel(aiProvider) {
  return aiProvider === 'claude' ? 'Claude' : aiProvider === 'ollama' ? 'Ollama' : 'OpenAI';
}

/** The env var an operator sets for a provider's key (null for keyless ollama). */
export function aiKeyEnvVar(aiProvider) {
  if (aiProvider === 'claude') return 'ANTHROPIC_API_KEY';
  if (aiProvider === 'ollama') return null;
  return 'OPENAI_API_KEY';
}

/**
 * BUG2(a): the AI-stage bail message. The old code printed a single
 * "AI_ENABLED=false; not sending" for BOTH `!sendEnabled` and `!key`, so an
 * operator who set AI_ENABLED=true but whose key failed to resolve (unset env or
 * a missing `keychain:<label>` entry) was told AI was disabled — a misdiagnosis.
 * This distinguishes the two, and on a key miss names the provider-specific env
 * var + the keychain-reference possibility.
 *
 * @returns {string} the log line to print at the bail site.
 */
export function aiBailMessage({ sendEnabled, key, aiProvider, model }) {
  // No request is made here, so the line names no provider and no model.
  if (!sendEnabled) return '[AI] AI_ENABLED is not set to true — no AI request was made.';
  const label = aiProviderLabel(aiProvider);
  // sendEnabled === true but the key did not resolve.
  const envVar = aiKeyEnvVar(aiProvider);
  const ref = envVar
    ? `\`${envVar}\` is unset/empty, or its \`keychain:<label>\` reference did not resolve`
    : 'the provider key did not resolve';
  return `[${label}] AI_ENABLED=true but the API key could not be resolved — ${ref}. Skipping AI conclusion. Model=${model}`;
}

/**
 * BUG1: scale the AI-call timeout with the payload size. The fixed 120s
 * AbortController aborted cloud-scale scans (AWS 28KB / Azure 40KB payloads with
 * 200+ findings) whose 16k-token conclusions take longer than 2 min to generate,
 * while a small 4-5KB network-host payload finished well inside 120s. An explicit
 * NSA_AI_TIMEOUT_MS (envOverride) always wins. Otherwise: floor 120s (preserves
 * network-host behavior), +15s per KB of payload, ceiling 600s (10 min).
 *
 * @param {{payloadBytes?: number, host?: string, envOverride?: string|number}} o
 * @returns {number} timeout in ms.
 */
export function computeAiTimeoutMs({ payloadBytes = 0, host = '', envOverride } = {}) {
  const explicit = Number(envOverride);
  // optional fold: an explicit override wins, truncated to an integer ms (a
  // fractional value would otherwise be passed verbatim to setTimeout/the SDK).
  if (Number.isFinite(explicit) && explicit > 0) return Math.trunc(explicit);
  const FLOOR_MS = 120_000; // 2 min — unchanged for small network-host payloads
  const CEIL_MS = 600_000;  // 10 min hard cap
  const MS_PER_KB = 15_000;
  const kb = Math.max(0, Number(payloadBytes) || 0) / 1024;
  const scaled = FLOOR_MS + Math.round(kb * MS_PER_KB);
  return Math.min(CEIL_MS, Math.max(FLOOR_MS, scaled));
}

/**
 * (ad) Fetch-level error codes that can be raised before a connection to the provider existed: undici's own connect
 * timeout (10 s, measured on Node 24.24.0), a refusal, a name that did not resolve, an unreachable host or network.
 * A code alone is not the phase (isConnectPhaseError): Linux raises EHOSTUNREACH and ENETUNREACH on an established
 * socket too. ETIMEDOUT is not here at all.
 */
export const AI_CONNECT_PHASE_CODES = Object.freeze([
  'UND_ERR_CONNECT_TIMEOUT', 'ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH',
]);
/** The system calls that raise those codes before a connection exists. */
const CONNECT_SYSCALLS = Object.freeze(['connect', 'getaddrinfo']);

/**
 * The codes a fetch rejection carries: its own `code`, its cause's, and — when the cause is an AggregateError
 * (Node tried more than one address) — every member's. Deduplicated, in the order met.
 * @returns {string[]}
 */
export function fetchErrorCodes(e) {
  const out = [];
  const add = (x) => { if (x && typeof x.code === 'string' && !out.includes(x.code)) out.push(x.code); };
  const members = (x) => (x && Array.isArray(x.errors) ? x.errors : []);
  if (!e || typeof e !== 'object') return out;
  const cause = e.cause && typeof e.cause === 'object' ? e.cause : null;
  if (members(cause).length) members(cause).forEach(add);
  else if (members(e).length) members(e).forEach(add);
  else { add(cause); add(e); }
  return out;
}

/**
 * True only when the rejection names at least one error and EVERY one was raised before a connection existed: undici's
 * ConnectTimeoutError code, or a listed system code raised by `connect` or `getaddrinfo` (review fold: the code alone
 * cannot tell a connect from an established socket). An AggregateError cause is read member by member. Unknown fails closed.
 */
export function isConnectPhaseError(e) {
  if (!e || typeof e !== 'object') return false;
  const cause = e.cause && typeof e.cause === 'object' ? e.cause : e;
  const members = Array.isArray(cause.errors) && cause.errors.length ? cause.errors : [cause];
  return members.every((x) => x && (x.code === 'UND_ERR_CONNECT_TIMEOUT'
    || (AI_CONNECT_PHASE_CODES.includes(x.code) && CONNECT_SYSCALLS.includes(x.syscall))));
}

const replayableBody = (b) => b == null || typeof b === 'string' || b instanceof ArrayBuffer || ArrayBuffer.isView(b)
  || b instanceof URLSearchParams;

/**
 * (ad) The sender the AI stage hands each provider client as its `fetch` option (the Anthropic and OpenAI clients both
 * take one).
 * 1. It PINS `redirect: 'manual'` on every send (B162): an SDK's own fetch follows a redirect and carries a custom
 *    header such as `x-api-key` to wherever it points; a 3xx now reaches the SDK as the provider's answer.
 * 2. It RECORDS every rejection, and whether the final attempt was answered: the Anthropic SDK turns any rejection
 *    whose text matches "timed out" into APIConnectionTimeoutError("Request timed out.") and drops its cause, so the
 *    record is the only place the class survives (undici's connect timeout and its headers timeout read the same).
 * 3. It RE-SENDS ONCE when the first rejection was connect-phase (isConnectPhaseError): nothing reached the provider,
 *    so the re-send cannot duplicate a billed request, and it runs under the same signal, so the stage's single
 *    AI timeout still bounds the whole call (R-3: the SDKs keep maxRetries:0). One re-send per stage, not per call.
 * @param {{ retryDelayMs?: number, onRetry?: (err: Error, codes: string[]) => void }} [o]
 * @returns {{ send: Function, record: { attempts: number, errors: Error[], lastOk: boolean|null } }}
 */
export function aiProviderFetch({ retryDelayMs = 1000, onRetry = null } = {}) {
  const record = { attempts: 0, errors: [], lastOk: null };
  let retried = false;
  const once = async (url, init) => {
    record.attempts++;
    try {
      const res = await globalThis.fetch(url, { ...init, redirect: 'manual' });
      record.lastOk = true;
      return res;
    } catch (e) { record.errors.push(e); record.lastOk = false; throw e; }
  };
  const wait = (ms, signal) => new Promise((resolve) => {
    if (!(ms > 0) || signal?.aborted) return resolve();
    const t = setTimeout(done, ms);
    function done() { clearTimeout(t); signal?.removeEventListener?.('abort', done); resolve(); }
    signal?.addEventListener?.('abort', done, { once: true });
  });
  const send = async (url, init) => {
    try {
      return await once(url, init);
    } catch (e) {
      if (retried || !isConnectPhaseError(e) || init?.signal?.aborted || !replayableBody(init?.body)) throw e;
      retried = true;
      if (typeof onRetry === 'function') onRetry(e, fetchErrorCodes(e));
      await wait(retryDelayMs, init?.signal);
      if (init?.signal?.aborted) throw e;
      return once(url, init);
    }
  };
  return { send, record };
}

/**
 * (ad) The failure's class, from what the stage OBSERVED — never from the SDK's message alone:
 *   'timeout'    — the stage's own AbortController fired: the AI timeout ran out (NSA_AI_TIMEOUT_MS addresses it).
 *   'connect'    — the final attempt was rejected before a connection existed: no request reached the provider.
 *   'connection' — the final attempt was rejected otherwise, or the SDK's connection wording with none recorded: the
 *                  request may have reached the provider, and the AI timeout had not run out.
 *   'other'      — the provider answered (an HTTP error, also after a re-send — review fold) or the failure was local.
 * `codes` lists every recorded rejection's codes, the answered attempts' predecessors included. `status` is the HTTP status
 * the SDK error carries (a provider answer), else null (architect C3: a 3xx is the answer the redirect pin produces).
 * @returns {{ kind: string, windowFired: boolean, elapsedMs: number|null, timeoutMs: number|null, attempts: number|null, codes: string[], status: number|null }}
 */
export function classifyAiFailure({ err, fetchErrors = [], lastOk = null, windowFired = false, elapsedMs = null, timeoutMs = null, attempts = null } = {}) {
  const last = fetchErrors.length && lastOk !== true ? fetchErrors[fetchErrors.length - 1] : null;
  const codes = [];
  for (const e of fetchErrors) for (const c of fetchErrorCodes(e)) if (!codes.includes(c)) codes.push(c);
  let kind;
  if (windowFired) kind = 'timeout';
  else if (last && isConnectPhaseError(last)) kind = 'connect';
  else if (last || (lastOk !== true && /^(Request timed out|Connection error)\.?$/i.test(String(err?.message ?? '')))) kind = 'connection';
  else kind = 'other';
  const status = Number.isInteger(err?.status) ? err.status : null;
  return { kind, windowFired: Boolean(windowFired), elapsedMs, timeoutMs, attempts, codes, status };
}

/**
 * The longest Node's fetch waits for a response to START (undici's headersTimeout default, 300 s): a non-streaming
 * request whose reply takes longer fails at this limit with UND_ERR_HEADERS_TIMEOUT, whatever NSA_AI_TIMEOUT_MS says.
 */
export const FETCH_HEADERS_LIMIT_MS = 300_000;

/**
 * BUG1 (fail-VISIBLE): on an AI failure the pipeline used to write only a JSON
 * error file + a console.error that scrolls away in a 3-cloud run, so the
 * operator just saw "no AI conclusion". This produces a human-readable
 * scan_response_ai.txt body that names the error and what to do about it.
 *
 * (ad) With `failure` (classifyAiFailure's result) the advice follows the OBSERVED class: the NSA_AI_TIMEOUT_MS
 * remedy only when the stage's own timeout fired, and then a LONGER value than the one that ran out; a connect failure
 * reads as a network failure after the measured time. Without `failure` (a caller that has not observed the call) the
 * legacy message match below still applies.
 *
 * @returns {string} the scan_response_ai.txt body for the failure case.
 */
export function aiFailureStubText({ host, model, providerLabel, errorMessage, timeoutMs, whenIso, failure = null }) {
  const lines = [
    `Model: ${model}`,
    `Provider: ${providerLabel}`,
    `When: ${whenIso}`,
    `Host: ${host}`,
    ``,
    `==== ${providerLabel} Conclusion: FAILED ====`,
    `The AI conclusion could NOT be generated for this scan.`,
    `Error: ${errorMessage}`,
  ];
  if (failure && typeof failure === 'object') {
    const s = (ms) => Math.round((Number(ms) || 0) / 1000);
    const windowMs = Number(failure.timeoutMs ?? timeoutMs) || 0;
    const codes = Array.isArray(failure.codes) && failure.codes.length ? ` (${failure.codes.join(', ')})` : '';
    if (failure.kind === 'timeout') {
      // Review fold: from a window under fetch's headers limit, advise no more than that limit (a larger value cannot
      // take effect on a reply that has not started); from a window at or above it the reply had started, so double it.
      const w = Math.max(1, windowMs);
      const next = w < FETCH_HEADERS_LIMIT_MS ? Math.min(w * 2, FETCH_HEADERS_LIMIT_MS) : w * 2;
      lines.push(
        ``,
        `This was a TIMEOUT: the request was aborted when this run's AI timeout (~${s(windowMs)} s) ran out. Large`,
        `cloud-scan payloads can exceed it. Re-run with a longer timeout, e.g.:`,
        `  NSA_AI_TIMEOUT_MS=${next} nsauditor-ai --host <target> ...`,
      );
      if (w < FETCH_HEADERS_LIMIT_MS && w * 2 > FETCH_HEADERS_LIMIT_MS) {
        lines.push(`Node's fetch waits at most ~${s(FETCH_HEADERS_LIMIT_MS)} s for the provider to start its reply, so a value above ${FETCH_HEADERS_LIMIT_MS} does not lift that limit.`);
      }
    } else if (failure.kind === 'connect') {
      const n = Number(failure.attempts) || 1;
      lines.push(
        ``,
        `This was a NETWORK failure, not the AI timeout: the scan could not connect to ${providerLabel}${codes}.`,
        `It failed after ~${s(failure.elapsedMs)} s on ${n} attempt${n === 1 ? '' : 's'}; no request reached the provider.`,
        `Raising NSA_AI_TIMEOUT_MS will not help (this run's AI timeout was ~${s(windowMs)} s). Check this machine's`,
        `network path to the provider (DNS, proxy, firewall, VPN), then re-run the scan.`,
      );
    } else if (failure.kind === 'connection' && (failure.codes || []).includes('UND_ERR_HEADERS_TIMEOUT')) {
      // Review fold: fetch's own limit, so a plain re-run fails the same way.
      lines.push(
        ``,
        `The provider did not start its reply within ~${s(FETCH_HEADERS_LIMIT_MS)} s, the longest Node's fetch waits for it${codes};`,
        `it failed after ~${s(failure.elapsedMs)} s. The request reached the provider, so it was not re-sent. Neither a longer`,
        `NSA_AI_TIMEOUT_MS nor a plain re-run lifts that limit: a smaller scan payload (fewer regions, services or findings)`,
        `may let the reply start in time.`,
      );
    } else if (failure.kind === 'connection') {
      lines.push(
        ``,
        `The connection to ${providerLabel} failed after ~${s(failure.elapsedMs)} s, before this run's ~${s(windowMs)} s AI timeout${codes}.`,
        `The request may have reached the provider, so it was not re-sent. Raising NSA_AI_TIMEOUT_MS will not`,
        `help; re-run the scan.`,
      );
    }
    if (Number.isInteger(failure.status) && failure.status >= 300 && failure.status < 400) {
      // Architect C3: redirects are not followed (B162), so a redirecting base URL is the one working setup that now fails.
      lines.push(
        ``,
        `The provider answered with a redirect (HTTP ${failure.status}). Redirects are not followed, so the API key and the`,
        `scan content go only to the configured URL. Set the provider base URL (for Ollama, OLLAMA_BASE_URL)`,
        `to the final URL and re-run.`,
      );
    }
    return lines.join('\n');
  }
  // review fold 9 + R-3 (legacy, no observation): match the local AbortController abort ("Request was
  // aborted.") AND the SDK request-timeout ("Request timed out."). (ad): the SDK says "Request timed out." for a
  // connect failure too, which is why the CLI passes `failure` and never reaches this branch.
  const aborted = /\babort|request timed out/i.test(String(errorMessage || ''));
  if (aborted) {
    const secs = Math.round((Number(timeoutMs) || 0) / 1000);
    lines.push(
      ``,
      `This looks like a TIMEOUT — the request was aborted${secs ? ` after ~${secs}s` : ''}. Large`,
      `cloud-scan payloads can exceed the AI timeout. Re-run with a longer timeout, e.g.:`,
      `  NSA_AI_TIMEOUT_MS=600000 nsauditor-ai --host <target> ...`,
    );
  }
  return lines.join('\n');
}

/**
 * One-line end-of-scan summary so an AI failure/skip is visible without scrolling
 * the per-stage logs. `ai_status` covers EVERY value maybeSendToOpenAI returns:
 *   'ok'            — a conclusion was generated
 *   'empty'         — provider returned 200 but no extractable text (NOT ok)
 *   'skipped'       — AI disabled (AI_ENABLED not true)
 *   'key_unresolved'— AI enabled but the API key did not resolve
 *   'no_summary'    — no scan summary to send
 *   'failed'        — the provider call threw (carries ai_error as the cause)
 * Any unknown status falls to the FAILED branch (fail-visible default).
 */
// B113a (2.1.1): AN ASSESSMENT OF PART OF THE SCAN MUST SAY SO. The provider's reported input tokens are compared with the
// input's own size estimate (characters / 4). Measured on the B87 e2e (2026-10-28): every OpenAI run read 1.12–1.26 of the
// estimate (its tokenizer counts a little more than chars/4), while a local Ollama model behind its default context window
// read 0.10 (2,050 of an input estimated at ~20,000). 0.5 sits in that gap.
export const AI_INPUT_TRUNCATION_RATIO = 0.5;

/** `{ providerInputTokens, estimatedInputTokens, inputTruncated }`, or null when the provider reported no input count. */
export function aiInputCoverage({ resp, promptText, userContent }) {
  const usage = resp?.usage ?? {};
  const reported = [usage.input_tokens, usage.prompt_tokens].find((n) => Number.isFinite(n) && n >= 0);
  const estimatedInputTokens = Math.ceil((String(promptText ?? '').length + String(userContent ?? '').length) / 4);
  if (reported === undefined || estimatedInputTokens <= 0) return null;   // unknown is never read as "whole"
  return { providerInputTokens: reported, estimatedInputTokens,
    inputTruncated: reported < estimatedInputTokens * AI_INPUT_TRUNCATION_RATIO };
}

/** The ONE caveat line, the same words in the TXT, the HTML and the summary line. */
export function aiTruncationCaveat(cov) {
  return `⚠️ Partial input: the provider reports reading ${cov.providerInputTokens} tokens of an input estimated at `
    + `${cov.estimatedInputTokens}; this assessment covers part of the scan.`;
}

export function aiSummaryLine({ host, ai_status, ai_error, ai_input_coverage = null, ai_failure = null }) {
  // Architect C2: the end-of-scan line is the most-read surface; on a connect failure the SDK's "Request timed out." is
  // the misreport (ad) removes from the notice, so the line follows the observed class too.
  if (ai_status === 'failed' && ai_failure?.kind === 'connect') {
    const codes = Array.isArray(ai_failure.codes) && ai_failure.codes.length ? ` (${ai_failure.codes.join(', ')})` : '';
    return `AI conclusion: FAILED (${host}) — could not connect to the AI provider${codes} — not the AI timeout`;
  }
  if (ai_status === 'failed' && ai_failure?.kind === 'connection' && (ai_failure.codes || []).includes('UND_ERR_HEADERS_TIMEOUT')) {
    return `AI conclusion: FAILED (${host}) — the provider did not start its reply within ${Math.round(FETCH_HEADERS_LIMIT_MS / 1000)} s`;
  }
  switch (ai_status) {
    case 'ok':             return `AI conclusion: OK (${host})${ai_input_coverage?.inputTruncated ? ` — ${aiTruncationCaveat(ai_input_coverage)}` : ''}`;
    case 'empty':          return `AI conclusion: EMPTY — provider returned no text (${host})`;
    case 'skipped':        return `AI conclusion: SKIPPED — AI_ENABLED not set (${host})`;
    case 'key_unresolved': return `AI conclusion: SKIPPED — API key could not be resolved (${host})`;
    case 'no_summary':     return `AI conclusion: SKIPPED — no scan summary to send (${host})`;
    default:               return `AI conclusion: FAILED (${host})${ai_error ? ` — ${ai_error}` : ''}`;
  }
}
