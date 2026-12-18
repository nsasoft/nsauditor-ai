// plugins/http_probe.mjs
// Robust HTTP/HTTPS probe with tolerant parsing and vendor/model/firmware hints.
// Reads INSECURE_HTTPS=true to allow self-signed certs on router/printer UIs.

import http from 'node:http';
import https from 'node:https';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import net from 'node:net';
import { pinnedAddressFor, canonicalHost } from '../utils/scan_pin.mjs';
import { canonicalIp } from '../utils/net_validation.mjs';
import { redactSetCookie, redactLocation } from '../utils/cookie_redaction.mjs';
import { CPE_MAP } from '../utils/cpe.mjs';

const execFileP = promisify(execFile);

const DEBUG = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_MODE || process.env.HTTP_DEBUG || ""));
function dlog(...a) { if (DEBUG) console.log("[http-probe]", ...a); }

/**
 * The response headers 006 keeps on its record — ONE (1.3.0 item 1, ruled): Strict-Transport-Security, for Enterprise's
 * Missing-HSTS check. A header map is a channel into every consumer of the record (artifacts, AI payloads, the webhook,
 * GRC), so the set is held by a census over the real concluder's output (tests/service_flag_table.test.mjs), never
 * widened silently.
 */
export const RECORD_HEADERS = Object.freeze(['strict-transport-security']);
const recordHeaders = (h) => Object.fromEntries(RECORD_HEADERS.filter((k) => h?.[k] != null).map((k) => [k, String(h[k])]));

function buildBanner(status, headers) {
  const lines = [];
  lines.push(`${status.code} ${status.message}`);
  // Capture the most useful fingerprinting headers. Each VALUE kept here reaches the record, the artifacts and the AI
  // prompt, so none may be a secret (1.3.0, the audit seat's ruling): a Set-Cookie value is the target's session token —
  // its NAME is kept, its value redacted; a Location query can carry an SSO ticket or an OAuth code — the URL is kept
  // without it. The rest describe the product or its configuration: an auth scheme and realm, a server string, a framing
  // policy, a media type.
  const redact = { 'set-cookie': redactSetCookie, location: redactLocation };
  const pick = [
    'www-authenticate',
    'server',
    'x-frame-options',
    'content-type',
    'set-cookie',
    'location', // include redirect target if any
  ];
  for (const k of pick) {
    const v = headers[k];
    if (!v) continue;
    const shown = redact[k] ?? String;
    if (Array.isArray(v)) {
      for (const vv of v) lines.push(`${k}: ${shown(vv)}`);
    } else {
      lines.push(`${k}: ${shown(v)}`);
    }
  }
  return lines.join('\r\n').slice(0, 512); // Limit banner size
}

// A Server header's first product, "name/version" (RFC 9110 §10.2.4), split ONLY when the name is a CPE_MAP key and a
// WHOLE version follows the slash: dotted numbers only (parts of 1 to 9 digits, at most 8), ending at whitespace or the
// end, with at least three parts — or two for a name whose own scheme is two parts (IIS: "10.0" is its whole version). A
// shortened version (Apache `ServerTokens Minor` "Apache/2.4", `Major` "Apache/2") is not split: matched against a CVE's
// range, "2.4" both lists CVEs a 2.4.57 host is not exposed to and misses ones it is. A suffix ("1.18.0-1ubuntu1") is not
// split: parseVersion would file it as the CPE update, a name NVD files nothing under, and a stated gap would become a
// silent zero. Anything else returns null and the header stays the program, whole, with its coverage gap.
const SERVER_NAME_VERSION = /^([A-Za-z][A-Za-z0-9-]*)\/(\d{1,9}(?:\.\d{1,9}){0,7})(?=\s|$)/;
const TWO_PART_VERSION_SCHEME = new Set(['microsoft-iis']);
export function splitServerHeader(server) {
  const m = SERVER_NAME_VERSION.exec(String(server));
  if (!m) return null;
  const key = m[1].toLowerCase();
  if (!Object.hasOwn(CPE_MAP, key)) return null;
  if (m[2].split('.').length < (TWO_PART_VERSION_SCHEME.has(key) ? 2 : 3)) return null;
  return { name: m[1], version: m[2] };
}

function parseNetgear(headers) {
  const wa = headers['www-authenticate'];
  if (!wa) return null;
  const s = Array.isArray(wa) ? wa.join(' ') : wa;
  // Examples: Basic realm="NETGEAR R8000"  OR Basic realm="NETGEAR"
  const m = /NETGEAR\s*([A-Za-z0-9\-]+)?/i.exec(s);
  if (!m) return null;
  const model = m[1] ? m[1].toUpperCase() : undefined;
  return { vendor: 'NETGEAR', model };
}

function parseEpson(headers) {
  const server = headers['server'];
  const wa = headers['www-authenticate'];
  const s = [server, wa].flat().filter(Boolean).join(' ');
  if (!s) return null;
  if (/epson/i.test(s)) {
    // We don't usually get the model via HTTP alone; SNMP will fill that.
    return { vendor: 'EPSON' };
  }
  return null;
}

async function probeOptions(host, port, isHttps, allowInsecure, timeoutMs) {
  const mod = isHttps ? https : http;
  const agent = isHttps ? new https.Agent({ rejectUnauthorized: !allowInsecure }) : undefined;

  return new Promise((resolve) => {
    const req = mod.request({
      host, port,
      method: 'OPTIONS',
      path: '/',
      headers: { 'User-Agent': 'nsauditor/0.1 (+http)' },
      agent,
    }, (res) => {
      const allow = res.headers['allow'] || '';
      res.resume();
      resolve({ allow, status: res.statusCode });
    });

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error('timeout'));
    });
    req.on('error', () => resolve(null));
    req.end();
  });
}

// Exported for tests/scan_pin_subprocess.test.mjs (R1b): its curl must carry the pinned address.
export async function probeFirmware(host, vendor) {
  if (!vendor || !vendor.toLowerCase().includes('netgear')) return null;
  const cmd = "curl";
  // R1b (EE 2.0.0): a subprocess resolves through the OS, never through the pinned node:dns, so the command is handed the address
  // the scan's host check resolved (utils/scan_pin.mjs) — or the name, when nothing is pinned. curl's --resolve keeps the
  // name as the Host header while connecting to the pinned address.
  // N1 (architect verdict on Community 7b91fea): an IP literal is handed over as its CANONICAL form — the reading the entries
  // admitted it on (they skip the lookup and the pin for a literal) — bracketed when IPv6, with no zone id. The typed string
  // is not the same host to curl: `0x08080808.` and `8.8.8.8.` read as 8.8.8.8 to canonicalIp but as host NAMES to curl, which
  // would resolve them through the OS outside the check; a CLI-typed edge NBSP or U+3000 is trimmed by canonicalIp and not
  // by curl; and an unbracketed IPv6 literal makes the URL malformed (rc=3), so the probe never ran for an IPv6 target.
  const literal = canonicalIp(host);
  const pinned = literal ? null : pinnedAddressFor(host, { prefer: 4 });
  // Pinned, curl gets the name the pin keys on (its ASCII form) in BOTH --resolve and the URL: an IDN-built curl converts the
  // URL host before it reads --resolve, and one without IDN matches raw bytes, so only the one form in both holds on both.
  // A link-local literal keeps its zone (N2); in a URL its delimiter is `%25` (RFC 6874).
  const name = literal ? (net.isIP(literal) === 6 ? `[${literal.replace('%', '%25')}]` : literal) : pinned ? canonicalHost(host) : host;
  const resolveArgs = pinned ? ['--resolve', `${name}:80:${net.isIP(pinned) === 6 ? `[${pinned}]` : pinned}`] : [];
  // Pinned, curl takes no proxy and no config file: it reads http_proxy / ALL_PROXY from the environment and a .curlrc
  // (proxy, connect-to) from its config directory, and any of them would route the name around the pin — the proxy
  // resolving it itself, or connect-to overriding --resolve. -q (only effective as the FIRST argument) skips every
  // config file; --noproxy '*' refuses every proxy. NODE_USE_ENV_PROXY still governs Node's own clients, as stated.
  const pinArgs = pinned ? ['-q', '--noproxy', '*'] : [];
  // B216: -g (--globoff), pinned or not. Without it curl expands `{}` and `[]` in the URL into several names and resolves
  // each through the OS — --resolve pins only the name it was given, so the expanded names skip the pin. The entry check
  // (utils/net_validation.mjs isHostnameSyntax) refuses such a host before a scan; this holds at the argv too. After pinArgs:
  // -q is only effective as curl's FIRST argument.
  const args = [
    ...pinArgs,
    "-g",
    "-s", "-m", "5",
    `--connect-timeout`, "3",
    ...resolveArgs,
    `http://${name}/currentsetting.htm`
  ];
  try {
    const { stdout } = await execFileP(cmd, args, { windowsHide: true, timeout: 6000 });
    // Match formats like Firmware=V1.0.5.88_10.1.88 or Firmware Version=V1.0.5.88
    const firmwareMatch = stdout.match(/Firmware(?:\s*Version)?=V?([\d._]+)/i);
    if (firmwareMatch) {
      dlog(`Firmware detected for ${host}: ${firmwareMatch[1]}`);
      return firmwareMatch[1];
    }
    return null;
  } catch (e) {
    dlog(`Firmware probe error for ${host}: ${e.message}`);
    return null;
  }
}

export default {
  id: '006',
  name: 'HTTP Probe',
  description: 'Probes HTTP/HTTPS (80,443) and extracts headers to fingerprint devices (e.g., routers/printers) with firmware detection.',
  priority: 60,
  requirements: { host: "up", tcp_open: [80, 443] },
  protocols: ['tcp'],
  ports: [80, 443],

  async run(host, port = 80, opts = {}) {
    const isHttps = Number(port) === 443;
    const allowInsecure =
      String(opts.insecureHttps ?? process.env.INSECURE_HTTPS ?? '').toLowerCase() === 'true';
    const timeoutMs = Number(process.env.HTTP_TIMEOUT_MS || 6000);

    const agent = isHttps ? new https.Agent({ rejectUnauthorized: !allowInsecure }) : undefined;
    const mod = isHttps ? https : http;

    const reqOpts = {
      host,
      port,
      method: 'GET', // GET for maximal compatibility; we’ll ignore the body
      path: '/',
      headers: {
        'User-Agent': 'nsauditor/0.1 (+http)',
        Accept: '*/*',
        Connection: 'close',
      },
      agent,
    };

    const result = {
      up: false,
      program: null,   // e.g., 'NETGEAR R8000 HTTP Server'
      version: null,   // e.g., 'V1.0.5.88'
      os: null,        // e.g., 'NETGEAR Router OS (Embedded Linux, Firmware V1.0.5.88)'
      type: null,      // e.g., 'router', 'printer'
      data: []
    };

    // Perform the HTTP/HTTPS probe
    const status = await new Promise((resolve) => {
      const req = mod.request(reqOpts, async (res) => {
        const headers = res.headers;
        const status = { code: res.statusCode, message: res.statusMessage };
        // 1.3.0 item 1: the allowlisted headers, on an HTTPS response only — a user agent ignores Strict-Transport-Security
        // over plain HTTP (RFC 6797 §8.1). Set here, where a response ARRIVED: no response, no `headers` key at all, since an
        // empty map would read as "the header is missing".
        if (isHttps) result.headers = recordHeaders(headers);

        // Initial "up" via response
        result.up = true;

        // Vendor/model detection
        const ngear = parseNetgear(headers);
        const epson = parseEpson(headers);

        if (ngear) {
          result.program = `NETGEAR ${ngear.model || ''} HTTP Server`.trim();
          result.type = 'router';
          result.os = 'NETGEAR Router OS (Embedded Linux)';
        } else if (epson) {
          result.program = 'EPSON HTTP Server';
          result.type = 'printer';
          result.os = 'EPSON Printer OS (Embedded)';
        }

        // Probe for firmware if router detected
        if (result.type === 'router' && ngear) {
          const vendor = opts.context?.lookupVendor ? opts.context.lookupVendor(opts.context.arpMac) : ngear.vendor;
          const firmware = await probeFirmware(host, vendor);
          if (firmware) {
            result.version = firmware;
            result.os = `${result.os}, Firmware ${firmware}`;
            result.data.push({
              probe_protocol: isHttps ? 'https' : 'http',
              probe_port: port,
              probe_info: `Firmware detected: ${firmware}`,
              response_banner: null
            });
          }
        }

        // Fallback to Server header if program still unknown. A "name/version" header whose name is in the CPE alias
        // table is recorded as that name and that version, so the service reaches CVE matching; any other header stays
        // the program, whole. The raw header stays on the row either way: `info` ("Server: …") and `banner`
        // (tests/http_server_header_name_version.test.mjs).
        const server = headers['server'];
        if (!result.program && server) {
          const nv = splitServerHeader(server);
          if (nv) {
            result.program = nv.name;
            result.version = nv.version;
          } else {
            result.program = String(server);
          }
        }

        // If Epson is detected via headers, hint "printer" and stable program label
        if (epson) {
          result.type = 'printer';
          if (!result.program || /unknown/i.test(result.program)) {
            result.program = 'EPSON HTTP Server';
          }
        }

        // Push a condensed "banner" capture for the probe
        result.data.push({
          probe_protocol: isHttps ? 'https' : 'http',
          probe_port: port,
          probe_info: ngear
            ? `Detected router: ${result.program}`
            : epson
            ? `Detected printer: ${result.program}`
            : server
            ? `Server: ${server}`
            : 'HTTP service detected',
          response_banner: buildBanner(status, headers),
        });

        // Drain and finish
        res.resume();
        resolve(status);
      });

      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error('timeout'));
      });

      req.on('error', (err) => {
        // Tolerate parse/TLS quirks by marking as up when we can infer service presence
        const msg = String(err.message).toLowerCase();
        const looksLikeUp =
          msg.includes('certificate') ||
          msg.includes('self-signed') ||
          msg.includes('parse error') ||
          msg.includes('write epipe') ||
          msg.includes('unexpected server response'); // common TLS handshake noise

        result.up = looksLikeUp || result.up;

        // Record a minimal banner/error line so the operator sees context
        result.data.push({
          probe_protocol: isHttps ? 'https' : 'http',
          probe_port: port,
          probe_info: looksLikeUp
            ? 'HTTP(S) reachable with TLS/parse issues (likely admin UI present)'
            : `HTTP(S) error: ${err.message}`,
          response_banner: null,
        });

        resolve({ code: 0, message: err.message });
      });

      req.end();
    });

    // Final heuristics if type is still unknown
    if (!result.type && result.program) {
      const p = result.program.toLowerCase();
      if (p.includes('netgear')) result.type = 'router';
      else if (p.includes('epson')) result.type = 'printer';
    }

    // Keep OS null unless we have a trustworthy hint; HTTP headers rarely reveal OS reliably.

    // HTTP method testing via OPTIONS. `methodsTested` means AN ALLOW HEADER WAS READ — the probe has no other way to see
    // the method list, so an OPTIONS answer without Allow (a 405, a 200) and no answer at all are both NOT TESTED:
    // methodsTested false and null arrays, never [] (1.3.0, the audit seat's ruling; all three read [] before, so "not
    // tested" read as "none dangerous"). Do not widen "tested" to "answered": a per-method probe is a different capability.
    let optResult = null;
    try {
      optResult = await probeOptions(host, port, isHttps, allowInsecure, timeoutMs);
    } catch {
      optResult = null;
    }
    if (!optResult || !String(optResult.allow || '').trim()) {
      result.methodsTested = false;
      result.allowedMethods = null;
      result.dangerousMethods = null;
      result.data.push({
        probe_protocol: isHttps ? 'https' : 'http',
        probe_port: port,
        probe_info: optResult
          ? `OPTIONS answered ${optResult.status} with no Allow header — HTTP methods not tested`
          : 'OPTIONS was not answered — HTTP methods not tested',
        response_banner: null
      });
    } else {
      const methods = String(optResult.allow || '').split(',').map(m => m.trim().toUpperCase()).filter(Boolean);
      const dangerous = methods.filter(m => ['PUT', 'DELETE', 'TRACE', 'CONNECT'].includes(m));
      result.methodsTested = true;
      result.allowedMethods = methods;
      result.dangerousMethods = dangerous;
      if (dangerous.length > 0) {
        result.data.push({
          probe_protocol: isHttps ? 'https' : 'http',
          probe_port: port,
          probe_info: `WARNING: Dangerous HTTP methods enabled: ${dangerous.join(', ')}`,
          response_banner: `Allow: ${optResult.allow}`
        });
      }
    }

    return result;
  },
};
/**
 * Concluder adapter (1.3.0 lane 3 (a4), the audit seat's Option A). The HTTP probe had no adapter, so its methods result
 * never reached a service record. Its record lands EXACTLY where the concluder's fallback put it — the http / https key,
 * the same program, version, status and source — so no service identity, CPE or Services-detected count moves across
 * 1.2.0 -> 1.3.0; it adds only the methods result. `methodsTested` is true only when an Allow header was READ; otherwise
 * both arrays are null (NOT TESTED, never "none"). Merging into the tcp key is a separate, boarded decision.
 */
export function conclude({ result }) {
  const rows = Array.isArray(result?.data) ? result.data : [];
  const row = rows.find(Boolean) || {};
  let status = result?.up ? 'open' : 'unknown';
  if (row?.probe_info && /refused|ECONNREFUSED/i.test(String(row.probe_info))) status = 'closed';
  return [{
    port: Number(row?.probe_port ?? result?.port ?? 0),
    protocol: row?.probe_protocol || result?.protocol || 'tcp',
    service: 'http',
    program: result?.program || 'Unknown',
    version: result?.version || 'Unknown',
    status,
    info: row?.probe_info || null,
    banner: row?.response_banner || null,
    source: 'http',
    evidence: rows,
    // 1.3.0 item 1: the allowlisted response headers, on the HTTPS record only and only when a response arrived (run()
    // sets `headers` there and nowhere else) — filtered again here, so the record can never carry a header outside
    // RECORD_HEADERS whatever the result holds.
    ...(row?.probe_protocol === 'https' && result?.headers && typeof result.headers === 'object'
      ? { headers: recordHeaders(result.headers) } : {}),
    ...('methodsTested' in (result || {}) ? {
      methodsTested: result.methodsTested === true,
      allowedMethods: result.methodsTested === true ? result.allowedMethods : null,
      dangerousMethods: result.methodsTested === true ? result.dangerousMethods : null,
    } : {}),
  }];
}
