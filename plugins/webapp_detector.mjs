// plugins/webapp_detector.mjs
// New plugin: Webapp Detector
// Uses the in-house zero-dep fingerprinter (utils/tech_fingerprint.mjs) to identify
// web applications present on a host.
// Tries https:443, then http:80, then each TCP port --ports adds (both schemes), and stops at the first that answers.
// THE REACH, stated: 010 runs only when TCP 80 or 443 is open; an added port is tried after https:443 and http:80 and
// only if neither answers (1.3.0 item 12 — the CLI's --ports string never reached this plugin before).
// THE TRANSPORT (EE Z-1 item 5, C-4): every request goes through the target HTTP waist (utils/target_http.mjs), never the
// global fetch. The waist verifies certificates and accepts no TLS override, so a self-signed HTTPS service fails and the
// plugin falls back to HTTP, as it did under fetch. A reply whose body the waist does not read (a coded body, a body over
// 1 MiB, one that timed out or failed) is a COVERAGE GAP: apps named from its headers are kept, nothing body-derived is
// decided, and no text says the detection completed.
//
// Example use (plugin manager):
//   webappDetector.run("192.168.1.1")
//
// Result shape example:
// {
//   up: true,
//   program: "WordPress + Nginx",
//   version: "Unknown",
//   os: null,
//   type: "webapp",
//   data: [
//     {
//       probe_protocol: "https",
//       probe_port: 443,
//       probe_info: "Detected web apps: WordPress, Nginx",
//       response_banner: "200 OK\r\nserver: nginx\r\nx-powered-by: PHP/8.2"
//     }
//   ],
//   apps: [ { name, categories, confidence, version?, slug, ... }, ... ],
//   details: { notRead: [] },               // always present; one entry when the final reply's body was not read
//   findings: { coverage: [ <gap row> ] }   // only when details.notRead is not empty (050's shape)
// }

import { fingerprint } from '../utils/tech_fingerprint.mjs';
import { canonicalIp, classifyAddress, resolveAndValidateAll, allowAllHosts } from '../utils/net_validation.mjs';
import { runPinned } from '../utils/scan_pin.mjs';
import { parsePortsSpec } from '../utils/ports_spec.mjs';
import { redactSetCookie, redactLocation } from '../utils/cookie_redaction.mjs';
import { requestTarget, WAIST_OWNED_HEADERS, MAX_TIMEOUT_MS, safeCode } from '../utils/target_http.mjs';

const DEBUG =
  String(process.env.DEBUG_MODE || '').toLowerCase() === '1' ||
  String(process.env.DEBUG_MODE || '').toLowerCase() === 'true';

function log(...args) {
  if (DEBUG) console.log('[webapp-detector]', ...args);
}

const USER_AGENT = 'Mozilla/5.0 (compatible; NetworkSecurityAuditor/1.18.0; +https://example.invalid)';
const DEFAULT_TIMEOUT_MS = 15000;

// WAPPALYZER_TIMEOUT_MS, read by 050's rule (S-4, v388 7): unset or "" is the default; digits (spaces trimmed) from 1 to
// the waist's ceiling are read; anything else is a TypeError naming the variable, a FIXED text that never echoes the value,
// thrown before any request — never a host-down or "timeout" reading. (`Number()` read "1e3" and "0x10" as other numbers.)
function readTimeoutMs() {
  const raw = process.env.WAPPALYZER_TIMEOUT_MS;
  if (raw === undefined || raw === '') return DEFAULT_TIMEOUT_MS;
  const n = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : NaN;
  if (!Number.isInteger(n) || n < 1 || n > MAX_TIMEOUT_MS) {
    throw new TypeError(`WAPPALYZER_TIMEOUT_MS must be an integer number of milliseconds from 1 to ${MAX_TIMEOUT_MS}`);
  }
  return n;
}

function parseExtraHeaders() {
  try {
    if (!process.env.HTTP_EXTRA_HEADERS) return {};
    const h = JSON.parse(process.env.HTTP_EXTRA_HEADERS);
    return h && typeof h === 'object' ? h : {};
  } catch {
    return {};
  }
}

// The operator's HTTP_EXTRA_HEADERS as the waist takes them (EE VERDICT-v474 Q1): every name the waist owns is dropped —
// the set is READ from the waist, never listed here — so the Host is always the scanned name and the coding asked for is
// always identity; each value is String()ed (as fetch did) and HTTP whitespace (space, tab, CR, LF) is stripped at both
// ends (fetch stripped it; node:http throws on CR or LF). A CR or LF INSIDE a value, or a character beyond Latin-1, is
// node:http's TypeError at the first request, before any byte is sent; its message names the header, never the value.
const WAIST_OWNED = new Set(WAIST_OWNED_HEADERS);
function operatorHeaders() {
  const out = {};
  for (const [name, value] of Object.entries(parseExtraHeaders())) {
    if (WAIST_OWNED.has(name.toLowerCase())) continue;
    out[name] = String(value).replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
  }
  return out;
}

// W5 (C-6): the waist hands every Set-Cookie line, in order; 010 keeps the LAST one, which is what fetch's Headers.forEach
// left in the header map before the move. One function reduces it, before the headers leave fetchChain.
function lastSetCookie(lines) {
  return Array.isArray(lines) && lines.length > 0 ? lines[lines.length - 1] : undefined;
}

function buildBanner(statusCode, headers) {
  const lines = [];
  const statusLine = `${statusCode || 0}`;
  lines.push(statusLine + (headers['status-message'] ? ' ' + headers['status-message'] : ''));
  // Each value kept here reaches the record, the artifacts and the MCP result, so none may be the target's secret (the
  // HTTP probe's rule, 1.3.0): a Set-Cookie value is a session token — its NAME is kept, its value redacted; a Location
  // query can carry an SSO ticket or an OAuth code — the URL is kept without it.
  const redact = { 'set-cookie': redactSetCookie, location: redactLocation };
  const pick = ['server', 'x-powered-by', 'www-authenticate', 'content-type', 'location', 'set-cookie'];
  for (const k of pick) {
    const v = headers[k];
    if (!v) continue;
    const shown = (x) => (redact[k] ? redact[k](x) : x);
    if (Array.isArray(v)) {
      for (const vv of v) lines.push(`${k}: ${shown(vv)}`);
    } else {
      lines.push(`${k}: ${shown(v)}`);
    }
  }
  return lines.join('\\r\\n');
}

function normalizeTarget(target) {
  if (!target) return null;
  if (typeof target === 'string') return target.replace(/^https?:\/\//i, '').split('/')[0];
  return (target.host || target.hostname || target.name || '').replace(/^https?:\/\//i, '').split('/')[0];
}

// 1.3.0 lane 2 (R2): redirects are followed HERE, one hop at a time, never by the transport. The target chooses
// a hop, not the operator, and the scan-entry guard ran once, on the host the operator named — so a transport that
// followed redirects could send the scanner to loopback or cloud metadata and have the answer's headers reflected into
// the result. A hop to the host the operator named (any port, http or https) was admitted at entry and is followed; any
// other host goes through the MCP guard's policy: loopback, link-local, metadata and unspecified refused in every
// configuration, private ranges only under NSA_ALLOW_ALL_HOSTS, a name refused if ANY of its answers is. PINNED SINCE EE
// 2.0.0 (R1b): the hop's request connects to the answers its check resolved (utils/scan_pin.mjs), as the entry host's do —
// until 2.0.0 the checked name was resolved again by the request, so a hop name could rebind between its check and its
// request.
const MAX_REDIRECT_HOPS = 5;

// A redirect 010 does not follow. Its message is one of the FIXED texts below — never a Location, a host or a URL (A4) —
// and it is recorded as that text, with the code EREDIRECT.
class RedirectRefused extends Error {
  constructor(text) { super(text); this.name = 'RedirectRefused'; this.code = 'EREDIRECT'; }
}

/** Refuse a hop the guard does not admit; return the checked answers to pin for it, or null (the entry host — pinned by
 *  the scan — or an address literal, which has nothing to pin). */
async function assertHopAllowed(next, entryHost) {
  if (next.protocol !== 'http:' && next.protocol !== 'https:') {
    throw new RedirectRefused('redirect refused: only http and https hops are followed');
  }
  if (next.username || next.password) throw new RedirectRefused('redirect refused: a Location carrying credentials is not followed');
  const host = next.hostname.replace(/^\[|\]$/g, '');
  if (host.toLowerCase() === String(entryHost).replace(/^\[|\]$/g, '').toLowerCase()) return null;
  const allowPrivate = allowAllHosts();
  if (canonicalIp(host)) {
    const cls = classifyAddress(host);
    if (cls === 'always' || (cls === 'private' && !allowPrivate)) throw new RedirectRefused('redirect refused by the SSRF guard');
    return null;
  }
  try {
    return await resolveAndValidateAll(host, { allowPrivate });
  } catch {
    throw new RedirectRefused('redirect refused by the SSRF guard');
  }
}

function deadlineReached() {
  return Object.assign(new Error('deadline reached'), { name: 'AbortError', code: 'ETIMEDOUT' });
}

// One candidate URL, its redirects followed here. The whole chain keeps ONE deadline (W1): each hop's request gets what is
// left of it. A 3xx carrying a Location is a hop whatever its body (its body is never a reading); the reply that is not a
// hop is the final one, and `notRead` says whether its body was read. `hop` is how many redirects led to it.
async function fetchChain(url, deadlineAt, extra) {
  const base = { 'User-Agent': USER_AGENT, DNT: '1' };
  const entry = new URL(url);
  const entryHost = entry.hostname;
  // The operator's HTTP_EXTRA_HEADERS (where an Authorization or an API key goes) are for the origin the
  // operator named. Once a hop leaves that origin — another host, scheme or port — none of them is sent
  // again, even if the chain comes back.
  let leftOrigin = false;
  let current = url;
  let hopPins = null;   // a hop to another host: its checked answers (the entry host is pinned by the scan itself)
  for (let hop = 0; ; hop++) {
    const headers = leftOrigin ? base : { ...base, ...extra };
    const left = deadlineAt - Date.now();
    if (left < 1) throw deadlineReached();
    const res = await runPinned(hopPins, () => requestTarget(current, { method: 'GET', headers, timeoutMs: Math.min(left, MAX_TIMEOUT_MS) }));
    const location = res.status >= 300 && res.status < 400 ? res.headers.location : undefined;
    if (location) {
      if (hop >= MAX_REDIRECT_HOPS) throw new RedirectRefused(`redirect limit (${MAX_REDIRECT_HOPS} hops) reached`);
      let next;
      try { next = new URL(location, current); } catch { throw new RedirectRefused('redirect refused: the Location is not a URL'); }
      const answers = await assertHopAllowed(next, entryHost);
      hopPins = answers ? { [next.hostname]: answers } : null;
      if (next.origin !== entry.origin) leftOrigin = true;
      current = next.href;
      continue;
    }
    const headersOut = { ...res.headers };
    delete headersOut['set-cookie'];
    const cookie = lastSetCookie(res.setCookie);
    if (cookie !== undefined) headersOut['set-cookie'] = cookie;
    return { url: current, statusCode: res.status, headers: headersOut, html: res.notRead ? '' : res.text, notRead: res.notRead, hop };
  }
}

/**
 * The TCP ports --ports adds, in every form a caller passes: the CLI's string ('8443,9090/udp'), an array, or
 * { tcp, udp }. One grammar with the port scanner (utils/ports_spec.mjs); a /udp entry adds no URL.
 */
export function addedTcpPorts(spec) {
  if (typeof spec === 'string') return parsePortsSpec(spec).tcp;
  if (Array.isArray(spec)) return parsePortsSpec(spec.join(',')).tcp;
  if (spec && typeof spec === 'object' && Array.isArray(spec.tcp)) return parsePortsSpec(spec.tcp.join(',')).tcp;
  return [];
}

// A TypeError is not a reading of the host (a bad operator header, a bug): it propagates, as 050's does.
async function tryDetectAt(url, timeoutMs, extra) {
  try {
    log('request start —', url);
    const { url: finalUrl, html, statusCode, headers, notRead, hop } = await fetchChain(url, Date.now() + timeoutMs, extra);
    log('request end —', statusCode, notRead ? `not read (${notRead.reason})` : `html=${html.length}`);
    const apps = await detectFromHtml(finalUrl, html, statusCode, headers);
    return { ok: true, finalUrl, statusCode, headers, apps, notRead, hop };
  } catch (e) {
    if (e instanceof TypeError) throw e;
    log('request error —', url, safeCode(e?.code));
    return { ok: false, error: e };
  }
}

/** Run in-house fingerprinter on provided HTML/headers. */
async function detectFromHtml(url, html, statusCode, headers) {
  try {
    const result = fingerprint({ url, html, statusCode, headers });
    if (Array.isArray(result) && result.length) {
      log('fingerprint apps=', result.map(a => a.name).join(', '));
    } else {
      log('fingerprint apps=∅');
    }
    return result || [];
  } catch (e) {
    log('fingerprint error:', e?.message || e);
    return [];
  }
}

function summarizeApps(apps) {
  if (!Array.isArray(apps) || !apps.length) return { program: null, version: 'Unknown', list: [] };
  // Sort by confidence descending then name
  const sorted = [...apps].sort((a, b) => (Number(b.confidence||0) - Number(a.confidence||0)) || String(a.name).localeCompare(String(b.name)));
  const names = sorted.map(a => a.name).filter(Boolean);
  const program = names.slice(0, 3).join(' + ') || null;
  // If exactly 1 app and it has a version, expose it
  const version = (sorted.length === 1 && sorted[0]?.version) ? String(sorted[0].version) : 'Unknown';
  return { program, version, list: names };
}

// The not-read entry: the plugin's own path constant ('/' for the candidate URL, 'redirect-hop' for a reply a redirect led
// to — never the target's path), the method, the waist's reason and its mapped coding tokens. Nothing of the target's.
function notReadEntry(hop, notRead) {
  return {
    path: hop === 0 ? '/' : 'redirect-hop',
    method: 'GET',
    reason: notRead.reason,
    ...(Array.isArray(notRead.encoding) ? { encoding: notRead.encoding } : {}),
  };
}

// The coverage gap (050's tribeCoverageGap shape): INFO, `details.evidenceGap`, DECLARED gap-only — it states no posture,
// so the reports list it and leave it out of their counts. Its port is the port PROBED.
function webappCoverageGap(notRead, port) {
  return {
    severity: 'info',
    check: 'webapp_reply_not_read',
    title: `[COVERAGE GAP] Webapp detection: the body of the reply on port ${port} was not read`,
    detail:
      'A response began and its body was not read (a coded reply, a body over the 1 MiB cap, or a body that timed out ' +
      'or failed): the detections that decide from the body did not run. Apps named from the reply headers are reported. ' +
      'This is not a pass.',
    port,
    details: { evidenceGap: true, gapOnly: true, notRead },
  };
}

// An error row's text and code (W6; item 4's rule): built from the CODE or a FIXED text, never from an error's message.
function errorRow(err) {
  if (err?.name === 'AbortError') return { info: 'timeout', code: 'ETIMEDOUT' };
  if (err instanceof RedirectRefused) return { info: err.message, code: err.code };
  const code = safeCode(err?.code);
  return { info: `target request failed (${code})`, code };
}

export default {
  id: '010',
  name: 'Webapp Detector',
  description: 'Identifies web applications and frameworks using the in-house fingerprinter (tries HTTPS then HTTP).',
  priority: 55, // run near HTTP probe
  requirements: { host: 'up', tcp_open: [80, 443] }, // heuristic gate; still attempts both
  protocols: ['tcp'],
  ports: [80, 443],

  /**
   * @param {string} host - target hostname or IP
   * @param {number} port - the port the manager dispatched (ignored: each run walks the whole candidate list — the double
   *   fetch when 80 and 443 are both open is boarded with the per-port dispatch)
   * @param {object} opts - options: { ports?: string | number[] | { tcp, udp } } — the CLI passes its --ports string
   */
  async run(host, port = 0, opts = {}) {
    const timeoutMs = readTimeoutMs();
    const extra = operatorHeaders();
    const result = {
      up: false,
      program: null,
      version: 'Unknown',
      os: null,
      type: 'webapp',
      data: [],
      apps: [], // raw fingerprinter results
      details: { notRead: [] },
    };

    let target = normalizeTarget(host);
    if (!target) return result;

    // Build candidate URLs
    const set = new Set();
    const addUrl = (proto, p) => {
      const defaultPort = (proto === 'https' ? 443 : 80);
      const portPart = (p && p !== defaultPort) ? `:${p}` : '';
      set.add(`${proto}://${target}${portPart}/`);
    };

    // https:443 and http:80 first, then each TCP port --ports ADDS (both schemes) — never in place of the defaults.
    const ports = [443, 80, ...addedTcpPorts(opts.ports).filter((p) => p !== 443 && p !== 80)];
    for (const p of ports) {
      if (p === 443) addUrl('https', 443);
      else if (p === 80) addUrl('http', 80);
      else { addUrl('https', p); addUrl('http', p); }
    }

    // Try in order added (prefers https:443, then http:80, then customs)
    for (const url of set) {
      const r = await tryDetectAt(url, timeoutMs, extra);
      const proto = url.startsWith('https:') ? 'https' : 'http';
      const portFromUrl = (() => {
        try { const u = new URL(url); return Number(u.port || (u.protocol === 'https:' ? 443 : 80)); } catch { return proto === 'https' ? 443 : 80; }
      })();
      if (r.ok) {
        result.up = true;
        result.apps = r.apps || [];
        const { program, version, list } = summarizeApps(result.apps);
        if (program) result.program = program;
        if (version) result.version = version;

        let info = list.length ? `Detected web apps: ${list.join(', ')}` : `HTTP service detected (status ${r.statusCode})`;
        if (r.notRead) {
          const entry = notReadEntry(r.hop, r.notRead);
          result.details.notRead.push(entry);
          result.findings = { coverage: [webappCoverageGap(result.details.notRead, portFromUrl)] };
          info = list.length
            ? `Detected web apps from headers only: ${list.join(', ')}; the body was not read (${entry.reason})`
            : `HTTP service detected (status ${r.statusCode}); no web app named from the headers; the body was not read (${entry.reason})`;
        }

        result.data.push({
          probe_protocol: proto,
          probe_port: portFromUrl,
          probe_info: info,
          response_banner: buildBanner(r.statusCode, r.headers),
        });

        // Stop after first successful detection
        break;
      } else {
        // Log error row for visibility
        const { info, code } = errorRow(r.error);
        result.data.push({
          probe_protocol: proto,
          probe_port: portFromUrl,
          probe_info: `Webapp detect error: ${info}`,
          error_code: code,
          response_banner: null,
        });
      }
    }

    return result;
  },
};

// Concluder adapter: emits detected apps as service records for result fusion. When the reply's body was not read, each
// record says the detection is incomplete: the apps it names came from the headers alone.
export async function conclude({ host, result }) {
  if (!result?.up || !Array.isArray(result.apps) || result.apps.length === 0) return [];

  // Extract port from the first successful probe record
  const probeRecord = result.data?.find(d => d.probe_port && d.probe_port > 0);
  const port = probeRecord?.probe_port ?? 80;
  const protocol = probeRecord?.probe_protocol ?? 'tcp';
  const notRead = Array.isArray(result.details?.notRead) ? result.details.notRead : [];
  const incomplete = notRead.length > 0 ? `; detection incomplete: the body was not read (${notRead[0].reason})` : '';

  // Emit one service record per detected app
  return result.apps.map(app => ({
    protocol,
    port,
    service: app.name ?? 'webapp',
    version: app.version ?? null,
    info: (Array.isArray(app.categories) ? app.categories.join(', ') : 'webapp') + incomplete,
    authoritative: false,
  }));
}

export { detectFromHtml, summarizeApps };
