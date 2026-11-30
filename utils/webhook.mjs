// utils/webhook.mjs
// Webhook notification utilities — pure Node.js, no external deps.

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { isBlockedIp, resolveAndValidate, canonicalIp } from './net_validation.mjs';

/**
 * Validate that a URL is http or https.
 * @param {string} url
 * @returns {boolean}
 */
function isValidWebhookUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * Resolve a webhook URL to the ONE address the request will connect to, or null when the URL is unsafe (blocks SSRF
 * targets). The fast path refuses obvious loopback, link-local, metadata and private spellings; DNS resolution then
 * refuses a name ANY of whose answers is blocked (rebinding, decimal/octal IPs, IPv6-mapped addresses).
 *
 * ⚠️ THE ADDRESS IS THE POINT (EE 2.0.0, R1 for the webhook sink — the architect seat's F6). The check used to answer
 * yes/no and the request then resolved the NAME AGAIN at connect, so a name answering a public address to the check
 * and loopback to the connect passed the guard and reached loopback (DNS rebinding). `sendWebhook` now connects to the
 * address returned here, and the name still rides as the Host header and the TLS server name.
 * @param {string} url
 * @returns {Promise<{ address: string, family: 4|6 } | null>}
 */
export async function resolveWebhookTarget(url) {
  if (!isValidWebhookUrl(url)) return null;
  const host = new URL(url).hostname.toLowerCase();
  // Fast path, without a lookup: an IP LITERAL in a blocked range (the address classifier, in any spelling) and the names
  // that are loopback or metadata by definition — `localhost`, its subdomains (RFC 6761), the GCP metadata name. A NAME
  // that merely starts like a private literal (10.example.com, metadata.googleapis.com) is resolved and checked below.
  const bare = host.replace(/\.$/, '');
  if (bare === 'localhost' || bare.endsWith('.localhost') || bare === 'metadata.google.internal') return null;
  if (canonicalIp(host) && isBlockedIp(host)) return null;

  // DNS resolution check — catches rebinding at the check, decimal/octal IPs, IPv6-mapped addrs
  let address;
  try {
    address = await resolveAndValidate(host);
  } catch {
    return null;
  }
  const family = net.isIP(address);
  return family ? { address, family } : null;
}

/**
 * Validate that a webhook URL is safe for external use (blocks SSRF targets). Apply this at the CLI/user-input
 * boundary; `sendWebhook` resolves again itself and PINS what it resolved.
 * @param {string} url
 * @returns {Promise<boolean>}
 */
export async function isSafeWebhookUrl(url) {
  return (await resolveWebhookTarget(url)) !== null;
}

/**
 * A `lookup` for http(s).request that answers the address the check already resolved — in both shapes Node asks for
 * (`{ all: true }` under autoSelectFamily, and the single-answer form) — so the connect never resolves the name again.
 */
export function pinnedLookup({ address, family }) {
  return (hostname, options, callback) => {
    if (typeof options === 'function') { callback = options; options = {}; }
    if (options?.all) callback(null, [{ address, family }]);
    else callback(null, address, family);
  };
}

/**
 * The variables read as a forward-proxy URL, whose userinfo authenticates to the proxy. DERIVED (EE 2.2.0 I3, C2 of the
 * architect's verdict of 2026-11-12) from the packed closure, and held equal to that derivation by Enterprise's
 * tests/proxy_variable_census.test.mjs: Node 24's env-proxy support, gaxios, teeny-request and @typespec/ts-http-runtime
 * read the upper- and lower-case HTTP(S)_PROXY (ts-http-runtime also ALL_PROXY, lower-casing each name at run time), and
 * @grpc/grpc-js reads grpc_proxy first. NOT read by the closure: npm_config_proxy, npm_config_https_proxy.
 */
export const PROXY_VARIABLES = Object.freeze(['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'grpc_proxy']);
/** The userinfo of each proxy variable as written, or none. The userinfo runs to the LAST @. */
function writtenUserinfo(env) {
  const out = [];
  for (const k of PROXY_VARIABLES) {
    const v = typeof env[k] === 'string' ? env[k].trim() : '';
    const m = /^[a-z][a-z0-9+.-]*:\/\/([\s\S]*)@[^@]*$/i.exec(v);
    if (m && m[1]) out.push(m[1]);
  }
  return out;
}
const tryDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };   // not percent-encoded
const reEncode = (s) => { try { return encodeURIComponent(s); } catch { return s; } };    // a lone surrogate
const jsonEscape = (s) => JSON.stringify(s).slice(1, -1);
const longestFirst = (set) => [...set].sort((a, b) => b.length - a.length);

/**
 * The userinfo (`user:password`) of every proxy variable Node's env-proxy support reads, exactly as written and decoded.
 * Measured on Node 24.12 (2026-10-11): Node ACCEPTS a raw space or a raw `@` inside a proxy password and still routes
 * through the proxy, and its tunnel error then prints the URL verbatim — no URL-shaped pattern can bound a userinfo that
 * contains whitespace. Reading the variables Node itself reads removes the exact string, whatever it contains.
 * (The raw-space routing was NOT re-measured on 24.22.x; the 2026-11-11 re-measurement below covers the tunnel message.)
 * @param {Record<string, string|undefined>} [env]
 * @returns {string[]} longest first
 */
export function proxyUserinfo(env = process.env) {
  const out = new Set();
  for (const info of writtenUserinfo(env)) { out.add(info); out.add(tryDecode(info)); }
  return longestFirst(out);
}

/**
 * The shortest proxy password replaced BARE (EE 2.2.0, I3). A shorter one would shred ordinary text wherever its
 * characters happen to occur, so it is removed only inside a URL's userinfo (the first two passes), never on its own.
 */
export const PROXY_SECRET_MIN_LENGTH = 8;

/**
 * The secret of every proxy variable, longest first, in five forms: as written, percent-decoded, the decoded value
 * re-encoded (encodeURIComponent), and the written and decoded values JSON-escaped (what JSON.stringify of a stderr string
 * holds; EE 2.2.0 I3, C1 of the architect's verdict of 2026-11-12). Each FORM is kept when it is at least
 * PROXY_SECRET_MIN_LENGTH characters by its own length, so a 7-character password with a `"` is replaced in its 8-character
 * escaped form and not bare. A password with no character that escaping or encoding changes yields one form. NOT covered:
 * a Base64 `Proxy-Authorization` value, and any other encoding. The secret is the password: the userinfo after its FIRST `:` (a `:` inside the
 * password is kept, and the split is made on the written form, so an encoded `%3A` is never a separator). A user name
 * is not a secret, with or without a password: a userinfo with no `:` yields none, and is removed only inside a URL.
 *
 * Why (EE 2.2.0, I3, measured 2026-11-11 on Node 24.22.3): @aws-sdk/credential-provider-process carries a configured
 * child's full stderr into the CredentialsProviderError it throws, and a child can print the proxy password alone or
 * percent-decoded, where no `@` follows it. google-auth-library's pluggable-auth handler and @azure/identity's
 * AzureCliCredential carry a child's stderr into their errors the same way (read from code; `az` was not measured).
 * @param {Record<string, string|undefined>} [env]
 * @returns {string[]} longest first
 */
export function proxySecrets(env = process.env) {
  const out = new Set();
  for (const info of writtenUserinfo(env)) {
    const colon = info.indexOf(':');
    if (colon < 0) continue;   // a user name alone is not a secret: replaced bare it would shred host names and banners
    const secret = info.slice(colon + 1);
    const decoded = tryDecode(secret);
    for (const s of [secret, decoded, reEncode(decoded), jsonEscape(secret), jsonEscape(decoded)]) {
      if (s.length >= PROXY_SECRET_MIN_LENGTH) out.add(s);
    }
  }
  return longestFirst(out);
}

/**
 * Credentials replaced, wherever they appear in a message. Measured on Node 24.12 (2026-10-11): with NODE_USE_ENV_PROXY and
 * an HTTPS_PROXY carrying `user:password@`, a failed tunnel's error reads "Failed to establish tunnel to <host> via
 * http://user:password@proxy:port", and that string is what this module returns as `error` — which callers print to stderr
 * and Enterprise writes into the drift file. Re-measured on Node 24.22.1 and 24.22.3 (2026-11-11, the 24.22.3 floor's C1):
 * the tunnel error no longer carries the userinfo, and neither the drift file nor the returned errors carried the password
 * in any shape tried; the two passes stay for a runtime that prints it and for any other message that does. Every error this module returns passes through here. Two passes: the EXACT
 * userinfo of the proxy variables (any characters, a raw space included), then any URL's userinfo up to the last `@`
 * before the path (an `@` in a PATH is not userinfo: the userinfo segment ends at the first `/`, `?` or `#`).
 */
export function redactUrlCredentials(message, env = process.env) {
  return credentialRedactor(env)(message);
}

const PLACEHOLDER = '<credentials>';

// ── any URL's userinfo, in ONE linear pass (1.2.1, EE boards B289 and B290; VERDICT-v480 B) ────────────────────────
// Three rules, each a spelling a WHATWG parser reads as credentials. Each ends the userinfo at the LAST `@` of one run of
// characters that cannot end an authority, and replaces it with <credentials>:
//  (A) after `scheme://`, any scheme — the run is everything but whitespace, `/`, `?` and `#`, a backslash included
//      (a non-special scheme's userinfo may hold one);
//  (B) after a special scheme (http, https, ws, wss, ftp, file) and any run of `/` and `\`, none included: `http:\\…@`,
//      `http:///…@`, `https:…@`; inside one token, the FIRST special scheme;
//  (C) after a run of two or more `/` or `\` that no word character precedes — a network-path reference, `//…@`.
// In (B) and (C) the run is a TOKEN, which stops at `\` as well. The rules are not regexes over the string: a regex retries
// every start position and scans forward from each, so a long run a scanned host wrote (letters, `http:` repeated, a
// slash run) made 1.2.0's scrub quadratic — 128k characters took 17.7 s. Here every run is found once, and each rule looks
// back a bounded or once-only distance from it. The output equals that of the three rules written as regexes and applied
// in order (A, B, C); tests/location_userinfo_redaction.test.mjs holds those regexes as its oracle.
// THE LIMIT, stated (VERDICT-v480 G72): the scrub is LEXICAL and stops at whitespace. A userinfo holding a space or a tab,
// or a slash run split by a tab, passes it; a parser reads those, and so do the producers that parse a Location (006 and
// 028, through redactLocation), which remove them. The test pins this limit.
const URL_RUN = /[^\s/?#]+/g;
const TOKEN = /[^\s/\\?#]+/g;
const FIRST_SPECIAL_SCHEME = /\b(?:https?|wss?|ftp|file):/i;
const SPECIAL_SCHEMES = ['https', 'http', 'wss', 'ws', 'ftp', 'file'];
const WORD = /\w/;
const SCHEME_CHAR = /[A-Za-z0-9+.-]/;
const LETTER = /[A-Za-z]/;
const isSlash = (c) => c === '/' || c === '\\';

/** Whether a scheme (a letter, then letters, digits, `+`, `.` or `-`) ends at index p. Walks back to its first letter. */
function schemeEndsAt(s, p) {
  for (let q = p; q >= 0 && SCHEME_CHAR.test(s[q]); q--) if (LETTER.test(s[q])) return true;
  return false;
}

/** Whether a special scheme and its `:` end just before index j, with no word character before the scheme. */
function specialSchemeEndsAt(s, j) {
  if (s[j - 1] !== ':') return false;
  for (const name of SPECIAL_SCHEMES) {
    const k = j - 1 - name.length;
    if (k >= 0 && s.slice(k, j - 1).replace(/[A-Z]/g, (c) => c.toLowerCase()) === name && (k === 0 || !WORD.test(s[k - 1]))) return true;
  }
  return false;
}

/** Every URL userinfo in `s` replaced by <credentials> — rules (A), (B) and (C) above. */
function redactUrlUserinfo(s) {
  const spans = [];
  for (const m of s.matchAll(URL_RUN)) { // (A): a run that starts right after `scheme://`
    const at = m[0].lastIndexOf('@');
    const a = m.index;
    if (at >= 0 && a >= 4 && s[a - 1] === '/' && s[a - 2] === '/' && s[a - 3] === ':' && schemeEndsAt(s, a - 4)) spans.push([a, a + at]);
  }
  for (const m of s.matchAll(TOKEN)) {
    const at = m[0].lastIndexOf('@');
    if (at < 0) continue;
    const t = m.index;
    let j = t;
    while (j > 0 && isSlash(s[j - 1])) j--; // the slash run before the token
    if (t - j >= 2 && (j === 0 || !WORD.test(s[j - 1]))) spans.push([t, t + at]); // (C)
    else if (t - j >= 1 && specialSchemeEndsAt(s, j)) spans.push([t, t + at]); // (B), its run before the token
    const f = FIRST_SPECIAL_SCHEME.exec(m[0]); // (B), inside the token
    if (f && f.index + f[0].length <= at) spans.push([t + f.index + f[0].length, t + at]);
  }
  if (spans.length === 0) return s;
  // Spans end at an `@` and are nested or disjoint; the outermost of each nest is replaced.
  spans.sort((x, y) => x[0] - y[0] || y[1] - x[1]);
  const parts = [];
  let pos = 0;
  let start = -1;
  let end = -1;
  for (const [a, b] of spans) {
    if (start >= 0 && (a < end || (a === end && b === end))) { if (b > end) end = b; continue; }
    if (start >= 0) { parts.push(s.slice(pos, start), PLACEHOLDER); pos = end; }
    start = a;
    end = b;
  }
  parts.push(s.slice(pos, start), PLACEHOLDER, s.slice(end));
  return parts.join('');
}

/**
 * redactUrlCredentials with the environment read ONCE, for a caller that redacts many strings (the plugin manager walks
 * every string a plugin returns or throws). Three passes, in order: the EXACT userinfo of the proxy variables followed by
 * `@`; any URL's userinfo (redactUrlUserinfo: three rules, one linear pass, lexical — it stops at whitespace); then each
 * proxy secret (proxySecrets) wherever it appears, replaced by `<credentials>`.
 * A string with no `@` that contains no secret is returned as it came — every pass needs one or the other.
 * @param {Record<string, string|undefined>} [env]
 * @returns {(message: unknown) => string}
 */
export function credentialRedactor(env = process.env) {
  const infos = proxyUserinfo(env);
  const secrets = proxySecrets(env);
  return (message) => {
    let out = String(message ?? '');
    if (!out.includes('@') && !secrets.some((s) => out.includes(s))) return out;
    for (const info of infos) out = out.split(`${info}@`).join('<credentials>@');
    out = redactUrlUserinfo(out);
    // Each secret is replaced BETWEEN placeholders, never inside one: a password such as `credentials` would otherwise
    // rewrite `<credentials>` itself, and redacting twice would not give the same text.
    for (const s of secrets) out = out.split(PLACEHOLDER).map((seg) => seg.split(s).join(PLACEHOLDER)).join(PLACEHOLDER);
    return out;
  };
}

// Injectable SSRF checker — overridable in tests only (see _setWebhookSafeChecker).
let _safeChecker = isSafeWebhookUrl;

/**
 * Override the SSRF checker used by sendWebhook. Test-only — throws in production.
 * @internal
 */
export function _setWebhookSafeChecker(fn) {
  if (process.env.NODE_ENV === 'production') throw new Error('_setWebhookSafeChecker is not available in production');
  _safeChecker = fn ?? isSafeWebhookUrl;
}

/**
 * Send a JSON payload to a webhook URL via HTTP POST.
 * @param {string} url - webhook endpoint (http or https)
 * @param {object} payload - JSON-serializable data
 * @param {object} [opts]
 * @param {number} [opts.timeout=10000] - request timeout in ms
 * @param {number} [opts.retries=2] - retry count on failure
 * @param {number} [opts.retryDelayMs=1000] - delay between retries in ms
 * @returns {Promise<{ success: boolean, statusCode: number, error?: string }>}
 */
export async function sendWebhook(url, payload, opts = {}) {
  // Enforce SSRF safety at the function level — covers scheduler, programmatic,
  // and any other callers that bypass CLI parseArgs validation. The production check RESOLVES and the request is
  // PINNED to what it resolved (R1); a test-only checker override decides yes/no and connects as the URL says.
  let target = null;
  if (_safeChecker === isSafeWebhookUrl) {
    target = await resolveWebhookTarget(url);
    if (!target) return { success: false, statusCode: 0, error: 'URL rejected by SSRF guard' };
  } else if (!(await _safeChecker(url))) {
    return { success: false, statusCode: 0, error: 'URL rejected by SSRF guard' };
  }

  const timeout = opts.timeout ?? 10000;
  const retries = opts.retries ?? 2;
  const retryDelayMs = opts.retryDelayMs ?? 1000;

  const body = JSON.stringify(payload);
  const parsed = new URL(url);
  const transport = parsed.protocol === 'https:' ? https : http;

  const requestOptions = {
    method: 'POST',
    hostname: parsed.hostname,
    port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
    path: parsed.pathname + parsed.search,
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    },
    timeout,
    // Every attempt, retries included, connects to the checked address; the name stays the Host header and TLS name.
    ...(target ? { lookup: pinnedLookup(target) } : {}),
    // Its OWN agent, keep-alive off: the default agent pools sockets by host and port, so an idle socket another caller
    // opened to this host:port (by name, unpinned) could carry the alert, and the alert's socket would be left for the
    // next request. Configured like the default agent — its proxy settings (NODE_USE_ENV_PROXY) included.
    agent: new transport.Agent({ ...transport.globalAgent.options, keepAlive: false }),
  };

  let lastError = null;
  const maxAttempts = 1 + retries;

  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (attempt > 0 && retryDelayMs > 0) {
      await new Promise((r) => setTimeout(r, retryDelayMs));
    }

    try {
      const result = await new Promise((resolve, reject) => {
        const req = transport.request(requestOptions, (res) => {
          // Consume response body to free socket
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const statusCode = res.statusCode;
            const success = statusCode >= 200 && statusCode < 300;
            resolve({ success, statusCode });
          });
        });

        req.on('timeout', () => {
          req.destroy();
          reject(new Error('Request timed out'));
        });

        req.on('error', (err) => {
          reject(err);
        });

        req.write(body);
        req.end();
      });

      if (result.success) return result;
      // 4xx = client error, won't succeed on retry
      if (result.statusCode >= 400 && result.statusCode < 500) {
        return { success: false, statusCode: result.statusCode, error: `HTTP ${result.statusCode}` };
      }
      // 5xx or other: retry
      lastError = `HTTP ${result.statusCode}`;
      if (attempt === maxAttempts - 1) {
        return { success: false, statusCode: result.statusCode, error: lastError };
      }
    } catch (err) {
      lastError = redactUrlCredentials(err?.message || String(err));
      if (attempt === maxAttempts - 1) {
        return { success: false, statusCode: 0, error: lastError };
      }
    }
  }

  // Should not reach here, but safety net
  return { success: false, statusCode: 0, error: lastError || 'Unknown error' };
}

/** The watch alert's payload modes (`--alert-payload`). `full` is the default and is unchanged. */
export const ALERT_PAYLOADS = Object.freeze(['full', 'minimal']);

/**
 * The drift notification's vocabularies (`--notify-format` / `--notify-payload` / `--notify-severity`, EE 2.0.0). Kept
 * HERE, in a module with no side effects, so Enterprise's suite can hold its own copy equal to these without loading
 * cli.mjs (which applies the operator's --env file). Enterprise validates every value again before it sends.
 */
export const NOTIFY_FORMATS = Object.freeze(['generic', 'slack', 'teams']);
export const NOTIFY_PAYLOADS = Object.freeze(['minimal', 'full']);
export const NOTIFY_SEVERITIES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

/**
 * Build a standardised alert payload for webhook delivery.
 * @param {string} host - scanned host
 * @param {object[]} findings - array of finding objects
 * @param {string} [severity='high'] - alert severity level
 * @param {{ payload?: 'full'|'minimal' }} [opts] - `minimal` (EE 2.0.0, offered, NOT the default — the architect seat's
 *   ruling: a relay parsing `details[]` must not break silently) drops the host, the service and the description: a
 *   count, the alert severity, and per finding its port, protocol and severity only.
 * @returns {object} alert payload
 */
export function buildAlertPayload(host, findings, severity = 'high', { payload = 'full' } = {}) {
  const items = Array.isArray(findings) ? findings : [];

  if (payload === 'minimal') {
    return {
      timestamp: new Date().toISOString(),
      payload: 'minimal',
      severity,
      findingsCount: items.length,
      summary: `${items.length} finding(s) detected at severity ${severity} or above`,
      details: items.map((f) => ({
        port: f.port ?? null,
        protocol: f.protocol === null ? null : (f.protocol ?? 'tcp'),
        severity: f.severity ?? severity,
      })),
    };
  }

  return {
    timestamp: new Date().toISOString(),
    host,
    severity,
    findingsCount: items.length,
    summary: `${items.length} finding(s) detected on ${host} at severity ${severity} or above`,
    details: items.map((f) => ({
      port: f.port ?? null,
      // A finding with no port (a domain's DNS posture) carries protocol null — no transport — and keeps it.
      protocol: f.protocol === null ? null : (f.protocol ?? 'tcp'),
      service: f.service ?? null,
      description: f.description ?? f.summary ?? null,
      severity: f.severity ?? severity,
    })),
  };
}
