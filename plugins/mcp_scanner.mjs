// plugins/mcp_scanner.mjs
//
// MCP (Model Context Protocol) server detection and security audit.
//
// Detects HTTP/SSE-transport MCP servers on the target host by sending a safe,
// canonical JSON-RPC `initialize` request to a curated set of candidate paths
// on candidate ports. Identifies the MCP server's transport (HTTP vs SSE),
// protocol version, server info, auth requirement, and (when no auth is
// required) enumerates the exposed tools.
//
// Maps observations to the audit checklist in `tasks/mcp-server-audit-research.md`
// §5 and produces structured findings via per-service flags consumed by the
// concluder, AI prompt, Markdown report, and SARIF/CSV exporters.
//
// SAFETY: All probes are read-only at the application layer:
//   - GET  → for SSE Content-Type detection (no body sent)
//   - POST → only the canonical JSON-RPC `initialize` and `tools/list` calls
//            (defined by the MCP spec as introspection operations, equivalent
//            to a "what protocol are you" handshake — not exploitation)
//   - No tool/X invocation is ever attempted (would actually call MCP tools)
//   - No payload variations or fuzzing
//
// LIMITATIONS:
//   - STDIO-transport MCP servers do NOT bind ports → invisible to network
//     scanning. Per research §2.1, stdio is the dominant local pattern. This
//     plugin only catches HTTP/SSE transport. STDIO audit requires file-system
//     inspection of MCP host configs (e.g. claude_desktop_config.json) — a
//     different scope, not covered here.
//
// Reference: tasks/mcp-server-audit-research.md (in-tree research file).

import http from 'node:http';
import https from 'node:https';
import { mapLimit } from '../utils/concurrency.mjs';

/* ------------------------------ constants ------------------------------ */

// Per research §2.2 — common MCP-server ports (plus 8090 from real-world
// SSE deployment observed during N.27 verification).
export const MCP_CANDIDATE_PORTS = [1967, 3000, 3005, 5173, 6274, 6277, 8000, 8090];

// Per research §2.2 + 7.4 — Inspector dev tooling that should NEVER be
// network-reachable. Detection on a non-loopback target = MEDIUM finding.
export const MCP_INSPECTOR_PORTS = new Set([5173, 6274, 6277]);

// The grade of each security flag buildFindings() sets, declared beside the code that sets it (the research grades in
// its comments). The shared service-flag table (utils/service_flags.mjs) reads this, so every reader grades a flag the
// moment it is added here — and tests/service_flag_table.test.mjs fails if buildFindings sets a flag this does not grade.
export const MCP_FLAG_SEVERITY = Object.freeze({
  mcpAnonymousAccess: 'Critical',
  mcpAnonymousToolList: 'Critical',
  mcpCleartextTransport: 'High',
  mcpDeprecatedProtocol: 'High',
  mcpInspectorExposed: 'Medium',
});

// MCP RPC method paths (in priority order — try canonical mountpoints first)
export const MCP_PROBE_PATHS = ['/', '/mcp', '/jsonrpc', '/sse', '/messages'];

// Open TCP ports the port scan found in this range join the candidates (research §2.2: MCP servers' usual range).
export const MCP_DYNAMIC_PORT_MIN = 3000;
export const MCP_DYNAMIC_PORT_MAX = 9000;

// A probe call ends when it makes no progress for the probe timeout (MCP_PROBE_TIMEOUT_MS overrides the default) —
// connecting included — and MCP_PROBE_CAP_FACTOR × that timeout after it started, however the server keeps it going.
// The SSE check's timeout is the smaller of the probe timeout and MCP_SSE_CHECK_MAX_MS.
export const MCP_PROBE_TIMEOUT_MS_DEFAULT = 2000;
export const MCP_PROBE_CAP_FACTOR = 3;
export const MCP_SSE_CHECK_MAX_MS = 1000;

// ── THE PROBE TIMEOUT VALUE: ONE RULE FOR EVERY SOURCE (1.6.0, the architect seat's G1 on 77a6941) ─────────────────
// Through 1.5.0 the value was parseInt(opts.timeoutMs ?? MCP_PROBE_TIMEOUT_MS ?? 2000): `0` meant no timer, `abc` and `-5`
// made the plugin throw ERR_OUT_OF_RANGE, `1.5` became 1 ms. Under the two timers below, `0`, `abc` and `-5` each became a
// 1 ms probe, and every port read "no MCP response" over a live server — a false clean; so does any value whose cap a
// timer cannot hold (Node sets a delay over 2147483647 ms to 1 ms). The rule, 040's: a positive whole number of
// milliseconds, digits only, whose cap a timer holds → that number. Anything else → the default, said once per run on
// stderr, naming the source and never echoing the value (stdout is scan_host's protocol). `0` is not "off": an unbounded
// probe would void README's derived budget sentence. tests/mcp_probe_timeout_value.test.mjs holds the legs.
const TIMER_MAX_MS = 2147483647;
const stderrLine = (line) => process.stderr.write(line + '\n');
const unset = (v) => v === undefined || v === null || v === '';
export function mcpProbeTimeoutMs(opts = {}, env = process.env, warn = stderrLine) {
  const fromOption = !unset(opts.timeoutMs);
  const raw = fromOption ? opts.timeoutMs : env.MCP_PROBE_TIMEOUT_MS;
  if (unset(raw)) return MCP_PROBE_TIMEOUT_MS_DEFAULT;
  const text = String(raw);                       // ONE coercion: the string tested is the string converted
  const n = /^[0-9]+$/.test(text) ? Number(text) : NaN;
  if (Number.isSafeInteger(n) && n > 0 && n * MCP_PROBE_CAP_FACTOR <= TIMER_MAX_MS) return n;
  warn(`[070] ${fromOption ? 'the timeoutMs option' : 'MCP_PROBE_TIMEOUT_MS'} is not a positive whole number of milliseconds a timer can hold; using ${MCP_PROBE_TIMEOUT_MS_DEFAULT}.`);
  return MCP_PROBE_TIMEOUT_MS_DEFAULT;
}

// Candidate ports probed at once. A port's paths stay one after another, in priority order, so the first path that
// answers still ends that port's probe; only the ports overlap (1.6.0, board (bh)). README's sentence on what 070's
// budget covers is derived from this number by tests/mcp_scanner_budget.test.mjs.
export const MCP_PORT_CONCURRENCY = 10;

// Standard HTTPS-conventional ports — try TLS first on these
const HTTPS_CONVENTIONAL = new Set([443, 8443]);

// Latest stable MCP protocol version at time of writing. Anything older
// than this in a server's initialize response → HIGH finding (deprecated).
// Update this constant when MCP spec advances.
const CURRENT_PROTOCOL_VERSION = '2025-03-26';

// JSON-RPC body templates (built once; both calls are safe + read-only)
const INITIALIZE_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'nsauditor-mcp-probe', version: '1.0' },
  },
});

const TOOLS_LIST_BODY = JSON.stringify({
  jsonrpc: '2.0', id: 2, method: 'tools/list', params: {},
});

const DEBUG = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_MODE || process.env.MCP_SCANNER_DEBUG || ''));
function dlog(...a) { if (DEBUG) console.log('[mcp-scanner]', ...a); }

/* ------------------------------ helpers ------------------------------ */

/**
 * Single HTTP/HTTPS request. Always-resolves Promise (never rejects).
 * Returns { ok, status, headers, body, error } where ok=false means the
 * connection failed entirely.
 */
// The most of one answer 070 reads (a memory guard against a server that streams forever). Through 1.5.0 an answer over it
// was DISCARDED whole (board (bw)): the call was destroyed, the response then errored ("aborted"), and the call settled
// with no body, so an unauthenticated tools/list over 32 KB read as zero tools and its Critical finding was never raised.
// From 1.6.0 the call settles with the part read and `truncated: true`, and each reader says what it could read of it.
const MAX_BODY_BYTES = 32 * 1024;
const MAX_BODY_KB = MAX_BODY_BYTES / 1024;

function httpRequest({ host, port, path, method, body, headers, timeoutMs, isHttps, allowInsecure }) {
  return new Promise((resolve) => {
    const mod = isHttps ? https : http;
    const agent = isHttps ? new https.Agent({ rejectUnauthorized: !allowInsecure }) : undefined;
    const reqHeaders = {
      'User-Agent': 'nsauditor-mcp-probe/0.1',
      Accept: 'application/json, text/event-stream',
      ...(body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {}),
      ...(headers || {}),
    };
    // TWO TIMERS, both armed from the call's start (1.6.0, board (bh)). Through 1.5.0 this was req.setTimeout, which Node
    // arms only once the socket CONNECTS: a dropped connection waited for the operating system's connect timeout (more
    // than 20 s, measured), and a server that sent a byte now and then held the call as long as it liked.
    //   · QUIET: no progress for `timeoutMs` ends the call. Progress is the connection, the TLS handshake, the response
    //     head and each chunk of its body — so a slow server that keeps answering is read to the end, as before.
    //   · CAP: MCP_PROBE_CAP_FACTOR × `timeoutMs` after the start ends it, whatever arrives.
    // The first of a timer, an error or the response's end settles the promise; the later ones are no-ops.
    let settled = false;
    let quiet = null;
    let cap = null;
    const finish = (v) => { if (settled) return; settled = true; clearTimeout(quiet); clearTimeout(cap); resolve(v); };
    const cut = () => {
      finish({ ok: false, status: 0, headers: {}, body: '', error: 'timeout' });
      req.destroy();
    };
    const progress = () => { if (settled) return; clearTimeout(quiet); quiet = setTimeout(cut, timeoutMs); };
    const req = mod.request({ host, port, method, path, headers: reqHeaders, agent }, (res) => {
      progress();
      // The body is kept as BYTES and decoded once (board (bw), second reader): the limit is in bytes, and a UTF-8
      // character split across two chunks is not garbled, as decoding each chunk on its own did.
      const chunks = [];
      let bytes = 0;
      let cancelled = false;
      // Cap the body (MAX_BODY_BYTES): settle with the part read BEFORE destroying, so the "aborted" error that follows
      // the destroy is a no-op and the part read is kept (board (bw)).
      res.on('data', (chunk) => {
        progress();
        if (cancelled) return;
        const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
        chunks.push(b);
        bytes += b.length;
        if (bytes > MAX_BODY_BYTES) {
          cancelled = true;
          const part = Buffer.concat(chunks).subarray(0, MAX_BODY_BYTES).toString('utf8');
          finish({ ok: true, status: res.statusCode, headers: res.headers, body: part, truncated: true, error: null });
          req.destroy();
        }
      });
      res.on('end', () => {
        finish({ ok: true, status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8'), truncated: false, error: null });
      });
      res.on('error', (err) => finish({ ok: false, status: 0, headers: {}, body: '', error: err.message }));
    });
    req.on('error', (err) => finish({ ok: false, status: 0, headers: {}, body: '', error: err.message }));
    // Only a socket still CONNECTING gets the listeners: a kept-alive socket handed back for reuse is already connected,
    // fires neither event again, and would collect one listener per probe (MaxListenersExceededWarning at 11).
    req.on('socket', (socket) => {
      if (!socket.connecting) return;
      socket.once('connect', progress);
      socket.once('secureConnect', progress);
    });
    // Armed once `req` exists, so a call that throws while being built leaves no timer behind.
    progress();
    cap = setTimeout(cut, timeoutMs * MCP_PROBE_CAP_FACTOR);
    if (body) req.write(body);
    req.end();
  });
}

/**
 * Try to extract a parsed JSON-RPC response from an arbitrary HTTP response body.
 * Returns null if it doesn't look like a JSON-RPC payload.
 */
function tryParseJsonRpc(body) {
  if (!body || typeof body !== 'string') return null;
  const trimmed = body.trim();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null;
  try {
    const parsed = JSON.parse(trimmed);
    if (parsed?.jsonrpc === '2.0') return parsed;
    return null;
  } catch { return null; }
}

/**
 * Determine if an HTTP response looks like a valid MCP `initialize` reply.
 * Returns { mcp: true, protocolVersion, serverInfo, capabilities } or null.
 */
function detectMcpInitialize(parsed) {
  if (!parsed?.result) return null;
  const r = parsed.result;
  if (typeof r.protocolVersion !== 'string') return null;
  return {
    mcp: true,
    protocolVersion: r.protocolVersion,
    serverInfo: r.serverInfo || null,
    capabilities: r.capabilities || {},
  };
}

/**
 * Try to extract tool list (names) from a JSON-RPC `tools/list` reply.
 */
function extractToolNames(parsed) {
  const tools = parsed?.result?.tools;
  if (!Array.isArray(tools)) return [];
  return tools.map((t) => t?.name).filter((n) => typeof n === 'string').slice(0, 50);
}

/**
 * The tool list in the FIRST PART of a `tools/list` answer cut at the read limit (board (bw)), where JSON.parse cannot
 * read the whole. Walks the JSON text and returns `{ names, found, closed }`: the `name` of each COMPLETE element of the
 * array at `result.tools` (a top-level object's `result` key, then that object's `tools` key), in order, at most 50 as
 * extractToolNames caps a whole answer; whether that array was opened in the part read (`found`); and whether it also
 * closed there (`closed`: the list was read whole, though the answer went on). An element cut by the limit is not read;
 * a `name` nested deeper (a schema property, a const) is not a tool's. A top-level `jsonrpc` that is anything but the
 * string "2.0" reads nothing. One absent from the part read does not: key order is the server's, and the server was
 * confirmed by its `initialize` answer before tools/list was asked. A leading byte-order mark is skipped. Not a JSON
 * validator: text after the list is not checked, and a repeated `tools` key is read once (the first).
 */
function readToolListPrefix(text) {
  const names = [];
  const none = { names: [], found: false, closed: false };
  if (typeof text !== 'string') return none;
  const stack = []; // { t: 'o' | 'a', key: string|null, expectKey: boolean }
  let elemStart = -1;
  let found = false;
  const jsonrpcValue = () => stack.length === 1 && !stack[0].expectKey && stack[0].key === 'jsonrpc';
  const inTools = () => stack.length === 3 && stack[0].t === 'o' && stack[0].key === 'result'
    && stack[1].t === 'o' && stack[1].key === 'tools' && stack[2].t === 'a';
  const n = text.length;
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === ' ' || c === '\n' || c === '\r' || c === '\t' || (i === 0 && c === '\uFEFF')) { i++; continue; }
    if (stack.length === 0 && c !== '{') return none; // not one JSON object (an HTML page, a batch, a bare value)
    const top = stack[stack.length - 1];
    if (c === '{' || c === '[') {
      if (jsonrpcValue()) return none; // `jsonrpc` is an object or an array
      if (c === '{' && inTools()) elemStart = i;
      stack.push({ t: c === '{' ? 'o' : 'a', key: null, expectKey: c === '{' });
      if (inTools()) found = true;
      i++; continue;
    }
    if (c === '}' || c === ']') {
      if (c === ']' && inTools()) return { names, found: true, closed: true }; // the list ended inside the part read
      stack.pop();
      if (stack.length === 0) return { names, found, closed: false };
      if (c === '}' && elemStart >= 0 && inTools()) {
        try {
          const el = JSON.parse(text.slice(elemStart, i + 1));
          if (typeof el?.name === 'string') names.push(el.name);
        } catch { /* not readable as an object: no name */ }
        elemStart = -1;
        if (names.length >= 50) return { names, found: true, closed: false };
      }
      i++; continue;
    }
    if (c === ',') { if (top?.t === 'o') top.expectKey = true; i++; continue; }
    if (c === ':') { i++; continue; }
    if (c === '"') {
      let j = i + 1; let s = '';
      while (j < n && text[j] !== '"') {
        if (text[j] === '\\') { if (j + 1 >= n) return { names, found, closed: false }; s += text[j] + text[j + 1]; j += 2; } else { s += text[j]; j++; }
      }
      if (j >= n) return { names, found, closed: false }; // a string cut by the limit
      let str;
      try { str = JSON.parse(`"${s}"`); } catch { return { names, found, closed: false }; }
      if (top?.t === 'o' && top.expectKey) { top.key = str; top.expectKey = false; }
      else if (jsonrpcValue() && str !== '2.0') return none;
      i = j + 1; continue;
    }
    // a number, true, false or null: skip to the next delimiter
    if (jsonrpcValue()) return none; // `jsonrpc` is not a string
    while (i < n && !',}] \n\r\t'.includes(text[i])) i++;
  }
  return { names, found, closed: false };
}

/** The names alone (the tests' and a caller's view of readToolListPrefix). */
function toolNamesFromPrefix(text) { return readToolListPrefix(text).names; }

/**
 * Compare two YYYY-MM-DD MCP protocol date strings. Returns true if `version`
 * is older (lexically less than) `current`.
 */
function isProtocolOlderThan(version, current) {
  // MCP protocol versions are dated strings. Lexical compare works for ISO-ish dates.
  // We require version to look like YYYY-MM-DD; otherwise treat as not-older
  // (don't penalize unknown-format responses).
  if (typeof version !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(version)) return false;
  return version < current;
}

/**
 * Check if a host is a loopback address (per RFC 5735 / RFC 4291).
 * Used to gate the "MCP bound to non-loopback" finding — we only flag if the
 * scan target is NOT loopback.
 */
function isLoopback(host) {
  const h = String(host || '').toLowerCase();
  if (h === 'localhost' || h === '::1') return true;
  // 127.0.0.0/8
  if (/^127\./.test(h)) return true;
  return false;
}

/* ------------------------------ probe ------------------------------ */

/**
 * Probe one (host, port, isHttps) combination for MCP. Returns a detection
 * record or null if not MCP.
 */
// Detections whose tools/list answer was over the read limit with no complete tool entry in the part read: the per-port
// row says the list was not read, so its `tools: 0` is not read as an empty list (board (bw)). A WeakSet, so the
// detection record's shape does not change.
const TOOLS_LIST_NOT_READ = new WeakSet();

async function probePort({ host, port, isHttps, timeoutMs, allowInsecure, sseCheckMaxMs = MCP_SSE_CHECK_MAX_MS }) {
  const evidence = [];
  const scheme = isHttps ? 'https' : 'http';

  // Try each candidate path with the JSON-RPC initialize call
  for (const path of MCP_PROBE_PATHS) {
    const initResp = await httpRequest({
      host, port, path, method: 'POST', body: INITIALIZE_BODY,
      timeoutMs, isHttps, allowInsecure,
    });

    if (!initResp.ok) {
      evidence.push({ path, status: 0, info: 'connection failed', error: initResp.error });
      continue;
    }

    // 401/403 with hint of auth → MCP server probable, auth required (good)
    if ((initResp.status === 401 || initResp.status === 403) && initResp.truncated) {
      // A 401/403 page over the read limit is not read as an MCP server's refusal (board (bw), second reader): through
      // 1.5.0 it never reached this check, and its loose body test would take any large "Forbidden" page for MCP.
      evidence.push({ path, status: initResp.status, info: `HTTP ${initResp.status} answer over the ${MAX_BODY_KB} KB read limit: not read as MCP` });
      continue;
    }
    if (initResp.status === 401 || initResp.status === 403) {
      const wwwAuth = initResp.headers['www-authenticate'];
      const looksAuth = !!wwwAuth || /unauthorized|forbidden|bearer/i.test(initResp.body || '');
      if (looksAuth) {
        evidence.push({
          path, status: initResp.status,
          info: `auth required (${initResp.status})`,
          wwwAuthenticate: Array.isArray(wwwAuth) ? wwwAuth.join('; ') : (wwwAuth || null),
        });
        return {
          mcp: true,
          path,
          scheme,
          authRequired: true,
          status: initResp.status,
          protocolVersion: null,
          serverInfo: null,
          capabilities: null,
          tools: [],
          ssePresent: false,
          evidence,
        };
      }
    }

    // 200 with parseable JSON-RPC `initialize` response → MCP confirmed
    if (initResp.status === 200 && initResp.truncated) {
      // A part of an initialize answer cannot confirm an MCP server (board (bw)); the evidence says why, not "connection failed".
      evidence.push({ path, status: 200, info: `HTTP 200 answer over the ${MAX_BODY_KB} KB read limit: not read as MCP` });
      continue;
    }
    if (initResp.status === 200) {
      const parsed = tryParseJsonRpc(initResp.body);
      const mcpInfo = detectMcpInitialize(parsed);
      if (mcpInfo) {
        evidence.push({
          path, status: 200,
          info: `MCP initialize succeeded (protocolVersion=${mcpInfo.protocolVersion})`,
          serverInfo: mcpInfo.serverInfo,
        });

        // Probe SSE: GET with Accept: text/event-stream — check if Content-Type is SSE
        const sseResp = await httpRequest({
          host, port, path, method: 'GET',
          headers: { Accept: 'text/event-stream' },
          timeoutMs: Math.min(timeoutMs, sseCheckMaxMs),
          isHttps, allowInsecure,
        });
        const contentType = sseResp.headers?.['content-type'] || '';
        const ssePresent = /text\/event-stream/i.test(String(contentType));

        // Probe tools/list (anonymous tool enumeration — only if initialize
        // succeeded without auth, which it did here since status was 200)
        const toolsResp = await httpRequest({
          host, port, path, method: 'POST', body: TOOLS_LIST_BODY,
          timeoutMs, isHttps, allowInsecure,
        });
        // An answer over the read limit is read from its first part (board (bw)): through 1.5.0 it read as no tools.
        let toolNames;
        let toolsInfo = null;
        let listNotRead = false;
        if (toolsResp.truncated) {
          const read = readToolListPrefix(toolsResp.body);
          toolNames = read.names;
          if (read.closed) {
            // The list ended inside the part read (the answer went on: a cursor, metadata): it was read whole.
            if (toolNames.length > 0) toolsInfo = `tools/list returned ${toolNames.length} tool(s)`;
          } else if (toolNames.length > 0) {
            toolsInfo = `tools/list answer is over the ${MAX_BODY_KB} KB read limit: at least ${toolNames.length} tool(s), named from the part read`;
          } else {
            listNotRead = true;
            toolsInfo = read.found
              ? `tools/list answer is over the ${MAX_BODY_KB} KB read limit and no complete tool entry fits in it: tool list not read`
              : `tools/list answer is over the ${MAX_BODY_KB} KB read limit and the part read holds no tool list: not read`;
          }
        } else {
          toolNames = extractToolNames(tryParseJsonRpc(toolsResp.body));
          if (toolNames.length > 0) toolsInfo = `tools/list returned ${toolNames.length} tool(s)`;
        }
        if (toolsInfo) evidence.push({ path, status: toolsResp.status, info: toolsInfo, tools: toolNames });

        const detected = {
          mcp: true,
          path,
          scheme,
          authRequired: false,
          status: 200,
          protocolVersion: mcpInfo.protocolVersion,
          serverInfo: mcpInfo.serverInfo,
          capabilities: mcpInfo.capabilities,
          tools: toolNames,
          ssePresent,
          evidence,
        };
        if (listNotRead) TOOLS_LIST_NOT_READ.add(detected);
        return detected;
      }
      evidence.push({ path, status: 200, info: 'HTTP 200 but no MCP-shaped response' });
    } else {
      evidence.push({ path, status: initResp.status, info: `unexpected status ${initResp.status}` });
    }
  }

  return null;
}

/* ------------------------------ findings ------------------------------ */

/**
 * Build per-port security flags from a detection record. Maps to research
 * §5 audit checklist + populates cwe/owasp/mitre fields per FindingSchema.
 */
function buildFindings({ host, port, detection }) {
  const flags = {};
  const cwe = [];
  const owasp = [];
  const mitre = [];

  // CRITICAL: MCP bound to non-loopback without auth (research §2.3, §3.3)
  if (!detection.authRequired && !isLoopback(host)) {
    flags.mcpAnonymousAccess = true;
    cwe.push('CWE-306'); // Missing Authentication
    owasp.push('A01:2021-Broken Access Control');
    mitre.push('T1190'); // Exploit Public-Facing Application
  }

  // CRITICAL: tools/list returned tools without auth (anonymous capability disclosure)
  if (!detection.authRequired && Array.isArray(detection.tools) && detection.tools.length > 0) {
    flags.mcpAnonymousToolList = detection.tools.slice(0, 20);
    if (!cwe.includes('CWE-306')) cwe.push('CWE-306');
    if (!mitre.includes('T1190')) mitre.push('T1190');
    mitre.push('T1059'); // Command and Scripting Interpreter (tools may execute)
  }

  // HIGH: HTTP not HTTPS — bearer tokens in cleartext (research §3.3)
  if (detection.scheme === 'http') {
    flags.mcpCleartextTransport = true;
    cwe.push('CWE-319'); // Cleartext Transmission
    owasp.push('A02:2021-Cryptographic Failures');
    mitre.push('T1040'); // Network Sniffing
  }

  // HIGH: deprecated protocol version
  if (detection.protocolVersion && isProtocolOlderThan(detection.protocolVersion, CURRENT_PROTOCOL_VERSION)) {
    flags.mcpDeprecatedProtocol = detection.protocolVersion;
    cwe.push('CWE-1395'); // Use of Outdated/Deprecated Component
  }

  // MEDIUM: MCP Inspector exposed on a non-loopback address
  if (MCP_INSPECTOR_PORTS.has(port) && !isLoopback(host)) {
    flags.mcpInspectorExposed = true;
    cwe.push('CWE-200'); // Information Exposure
    owasp.push('A05:2021-Security Misconfiguration');
  }

  return { flags, cwe: [...new Set(cwe)], owasp: [...new Set(owasp)], mitre: [...new Set(mitre)] };
}

/* ------------------------------ runner ------------------------------ */

export default {
  id: '070',
  // ── O1(b) DECLARED BUDGET (CE 0.2.55, EE 1.1.0 build 6) — the STRUCTURAL bound ───────────────
  // Measured maximum 44 512 ms at Gate 2 build 5 (pack 192.168.1.1_20260923_182912), and a timeout at
  // the 30 s default on every other network scan in the evidence since EE 0.44.0. The cost is
  // STRUCTURAL and linear: candidate ports are probed one after another — MCP_CANDIDATE_PORTS plus
  // every open TCP port in 3000–9000 — and each port tries every MCP_PROBE_PATHS entry in turn, each
  // bounded by the probe timeout (MCP_PROBE_TIMEOUT_MS, 2 s by default): 10 s a port with no MCP
  // server, up to 3 s more on the port that finds one (the SSE check ≤ 1 s, tools/list ≤ 2 s). The test
  // gateway offered 10 candidate ports → 100 s, above 1.5 × the measured maximum (66 768 ms), so the
  // structural bound wins (architect ruling, build 6): a declaration a known worst case exceeds fails
  // closed on a foreseeable input. A target with more candidate ports exceeds any fixed budget and
  // reads not-measured — a budget buys TIME, never a pass — and a caller wall still binds.
  // ── RAISED 100 000 → 120 000 ms (ruled 2026-10-19 from measurement) — the MEASURED bound now wins ──────────────────
  // Three independent first scans of the same real router, one per live-notification series (EE 2.0.0 · CE 1.0.0):
  // 63 831 ms, 55 644 ms and 73 286 ms (pack 192.168.1.1_20261019_011338). 1.5 × 73 286 = 109 929 ms, above the 100 s
  // structural figure; even the one uncontended figure (63 831 ms) leaves 100 s a margin of about 4 s at 1.5×, so the
  // budget was thin on its own evidence. The other two runs were CONTENDED: a concurrent 82-agent review was active on
  // the same machine during each (its agents' own timestamped transcripts carry entries inside both runs, none inside
  // the first) — and the environment witness could not see it, because the witness measures network latency, not
  // CPU. 120 000 ms is the ceiling. No `budgetBasisSince`: the code did not change, the measurement did, so the older
  // rows still bind.
  // ── 1.6.0: THE COST WAS MADE BOUNDED, so the older rows measure code that no longer ships (board (bh)) ──────────────
  // A calm 83 975 ms on the test router (Community 1.5.0, 2026-12-10) put 120 000 ms under 1.5 × its measured maximum,
  // and the ceiling left no number to raise to. Two defects made the cost unbounded. (i) The ports ran one after another,
  // five probes a port, each up to the probe timeout: the router's 84 s is 50 probes over ten ports, 1.68 s a probe on
  // average — the POOL bounds that. (ii) The probe timeout was armed only once a connection was made, so a dropped
  // connection waited for the operating system's connect timeout (one port had not finished after 20 s against an
  // unroutable address, measured), and a server that sent a byte now and then was never cut — the QUIET timer and the
  // CAP in httpRequest bound that. A host's cost is therefore set by how many candidate ports it offers, not by the test
  // estate: README's sentence on what this budget covers is DERIVED by tests/mcp_scanner_budget.test.mjs, and
  // Enterprise's budget census keeps the declaration on that documented basis. `budgetBasisSince` makes only rows
  // produced by Community 1.6.0 or later bind it.
  timeoutMs: 120_000,
  budgetBasisSince: '1.6.0',
  name: 'MCP Scanner',
  description: 'Detects HTTP/SSE-transport MCP (Model Context Protocol) servers and audits them for cleartext transport, missing authentication, deprecated protocol versions, and Inspector exposure.',
  priority: 70,
  protocols: ['tcp'],
  ports: [],
  runStrategy: 'single',
  requirements: { host: 'up' },

  // run(host, _portIgnored, opts)
  async run(host, _port = 0, opts = {}) {
    const timeoutMs = mcpProbeTimeoutMs(opts);
    // Test injection / programmatic override, like opts.candidatePorts: the SSE check's own limit.
    const sseCheckMaxMs = Number.isFinite(opts.sseCheckMaxMs) && opts.sseCheckMaxMs > 0 ? opts.sseCheckMaxMs : MCP_SSE_CHECK_MAX_MS;
    const allowInsecure = !!(opts.insecureHttps ?? /^(1|true|yes|on)$/i.test(String(process.env.INSECURE_HTTPS || '')));

    // Build the candidate port list:
    //  - opts.candidatePorts (test injection / programmatic override) takes full precedence
    //  - Otherwise: static MCP_CANDIDATE_PORTS (research §2.2)
    //              + any open TCP ports from prior plugins' context that fall in
    //                the 3000-9000 MCP-likely range (also from research §2.2)
    let candidatePorts;
    if (Array.isArray(opts.candidatePorts) && opts.candidatePorts.length > 0) {
      candidatePorts = [...new Set(opts.candidatePorts.filter(Number.isInteger))];
    } else {
      const ctxOpen = (opts.context?.tcpOpen instanceof Set) ? [...opts.context.tcpOpen] : [];
      const dynamicPorts = ctxOpen.filter(p => p >= MCP_DYNAMIC_PORT_MIN && p <= MCP_DYNAMIC_PORT_MAX);
      candidatePorts = [...new Set([...MCP_CANDIDATE_PORTS, ...dynamicPorts])];
    }

    dlog(`probing ${candidatePorts.length} candidate ports on ${host}: ${candidatePorts.join(',')}`);

    const detections = [];
    const data = [];

    // The ports run through a bounded pool (MCP_PORT_CONCURRENCY); the rows below are built in candidate-port order,
    // whatever finished first. Try HTTPS first on conventional HTTPS ports, otherwise HTTP.
    const probes = await mapLimit(candidatePorts, MCP_PORT_CONCURRENCY, (port) =>
      probePort({ host, port, isHttps: HTTPS_CONVENTIONAL.has(port), timeoutMs, allowInsecure, sseCheckMaxMs }));

    for (const [i, port] of candidatePorts.entries()) {
      const detection = probes[i];

      // Always-record probe attempt evidence (even when no MCP found) to aid debugging
      data.push({
        probe_protocol: 'tcp',
        probe_port: port,
        probe_info: !detection ? 'no MCP response'
          : `MCP server detected via ${detection.scheme} ${detection.path}`
            + (TOOLS_LIST_NOT_READ.has(detection) ? `; tools/list not read (answer over the ${MAX_BODY_KB} KB read limit)` : ''),
        response_banner: detection ? JSON.stringify({
          protocolVersion: detection.protocolVersion,
          authRequired: detection.authRequired,
          serverInfo: detection.serverInfo,
          tools: detection.tools.length,
          sse: detection.ssePresent,
        }) : null,
      });

      if (detection) {
        const { flags, cwe, owasp, mitre } = buildFindings({ host, port, detection });
        detections.push({ port, detection, flags, cwe, owasp, mitre });
      }
    }

    return {
      up: detections.length > 0,
      type: 'mcp-scan',
      program: detections.length > 0 ? 'MCP Server' : 'Unknown',
      version: detections[0]?.detection?.protocolVersion || 'Unknown',
      os: null,
      mcpDetections: detections,
      data,
    };
  },
};

/**
 * Concluder adapter — convert per-detection records into ServiceRecord
 * entries keyed by (protocol, port). Merges security flags into each
 * service record so downstream consumers (AI prompt, Markdown report,
 * SARIF, CSV) can surface them via the existing per-service flag pattern.
 *
 * Exported as a NAMED export (not on the default object) so that the
 * result_concluder's `mod.conclude` lookup at result_concluder.mjs:189
 * resolves correctly. Convention matches webapp_detector.mjs and other
 * plugins that ship a conclude adapter.
 */
export function conclude({ result }) {
  if (!Array.isArray(result?.mcpDetections) || result.mcpDetections.length === 0) return [];
  return result.mcpDetections.map(({ port, detection, flags, cwe, owasp, mitre }) => ({
    port,
    protocol: 'tcp',
    service: 'mcp',
    program: 'MCP Server',
    version: detection.protocolVersion || 'Unknown',
    status: 'open',
    banner: [
      `MCP/${detection.scheme}`,
      detection.serverInfo?.name ? `server=${detection.serverInfo.name}` : null,
      detection.serverInfo?.version ? `v${detection.serverInfo.version}` : null,
      `path=${detection.path}`,
      detection.authRequired ? 'auth=required' : 'auth=NONE',
      detection.ssePresent ? 'transport=sse' : 'transport=http',
      detection.tools.length ? `tools=${detection.tools.length}` : null,
    ].filter(Boolean).join(' '),
    authoritative: true,
    // The producer's own name for its records — the shared service-flag table keys the MCP rows on it (1.3.0 (s1) B).
    source: 'mcp',
    // Security flags, graded by MCP_FLAG_SEVERITY through the shared service-flag table — the Markdown report, SARIF,
    // the CSV and --fail-on all read them there (1.3.0 (s1)).
    ...flags,
    // Evidence fields per N.5 FindingSchema
    evidence: { cwe, owasp, mitre },
  }));
}

// Internal helpers exported for testing
export const _internals = {
  tryParseJsonRpc,
  detectMcpInitialize,
  extractToolNames,
  toolNamesFromPrefix,
  readToolListPrefix,
  MAX_BODY_BYTES,
  isProtocolOlderThan,
  isLoopback,
  buildFindings,
  CURRENT_PROTOCOL_VERSION,
};
