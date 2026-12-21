
// plugins/opensearch_scanner.mjs
// OpenSearch Scanner — probes OpenSearch HTTP API ports and extracts version,
// plus (heuristically) Linux kernel and Node.js versions if present in banners.
//
// CHANGE: Default ports now only include 9200 (API) and 5601 (Dashboards).
// Previously 80/443 were included, which produced noisy entries in reports.
// You can still add 80/443 (or any others) via OPENSEARCH_SCANNER_PORTS.
//
// Env vars:
//   OPENSEARCH_SCANNER_TIMEOUT_MS    default 6000
//   OPENSEARCH_SCANNER_PORTS         CSV of port[:service] (default "9200:opensearch,5601:opensearch-dashboards")
//   OPENSEARCH_SCANNER_SCHEMES       CSV of schemes to try per HTTP port (default "http,https")
//   OPENSEARCH_SCANNER_INSECURE_TLS  1/true to skip TLS verification for HTTPS
//   OPENSEARCH_SCANNER_DEBUG         1/true to include extra debug info in banner
//   OPENSEARCH_SCANNER_INCLUDE_TRANSPORT 1/true to also probe 9300 (transport, not HTTP)
//
// Notes:
// - We attempt HTTP(S) GET / on HTTP ports. 9300 (transport) is not HTTP —
//   it's optional and only recorded as "transport port (not HTTP)" if enabled.
// - Version is read from JSON.version.number when available.
// - OS + Node.js versions are parsed from any banner/header that contains the
//   opensearch-js UA format.
// - We record response headers and body (truncated) for Evidence.

const DEFAULT_PORTS = {
  9200: 'opensearch',
  5601: 'opensearch-dashboards',
};

function parseCsvEnv(name, fallback) {
  const v = process.env[name];
  if (!v) return fallback;
  const arr = String(v).split(',').map(s => s.trim()).filter(Boolean);
  return arr.length ? arr : fallback;
}

function parsePortsEnv(name, fallback) {
  const v = process.env[name];
  if (!v) return fallback;
  const out = {};
  for (const tok of String(v).split(',').map(s => s.trim()).filter(Boolean)) {
    const [p, svc] = tok.split(':').map(s => s.trim());
    const n = Number(p);
    if (Number.isFinite(n)) out[n] = svc || (DEFAULT_PORTS[n] || `tcp-${n}`);
  }
  return Object.keys(out).length ? out : fallback;
}

// Use global fetch (Node 18+). If not present, dynamic import of node-fetch (only when needed).
async function getFetch() {
  if (typeof fetch === 'function') return fetch;
  const mod = await import('node-fetch');
  return mod.default || mod;
}

// Best effort: build a simple https.Agent that can ignore certs if requested.
// We avoid importing 'https' unless we need it.
async function buildAgentIfNeeded(scheme, insecure) {
  if (!insecure || scheme !== 'https') return undefined;
  const https = await import('node:https');
  return new https.Agent({ rejectUnauthorized: false });
}

function firstDefined(...xs) {
  for (const x of xs) if (x !== undefined && x !== null) return x;
  return undefined;
}

function normalizeUaBanner(str = '') {
  // Return { osKernel, nodeVersion, ua } if matches the opensearch-js UA shape
  const out = { osKernel: null, nodeVersion: null, ua: null };
  const s = String(str);
  const m = s.match(/opensearch-js\/[\d.]+\s*\(([^)]+)\)/i);
  if (!m) return out;
  out.ua = s;
  const inside = m[1]; // e.g., 'linux 6.19.14-linuxkit-x64; Node.js v20.10.0'
  const node = inside.match(/node\.js\s*v([\d.]+)/i);
  if (node) out.nodeVersion = node[1];
  const linux = inside.match(/linux\s*([^;]+)/i);
  if (linux) out.osKernel = linux[1].trim();
  return out;
}

function trunc(s, n = 1200) {
  const str = String(s || '');
  return str.length > n ? str.slice(0, n) + '…' : str;
}

export default {
  id: "012",
  name: "OpenSearch Scanner",
  description: "Detects OpenSearch and extracts version; heuristically parses Linux/Node.js versions from banners.",
  priority: 360,
  requirements: {},
  // Community 1.8.2 (board (qg)): the attempts run at once, so a row measured by the sequential code (up to ports x
  // schemes x the per-attempt timeout) measures code that no longer ships. Enterprise's budget census binds only rows
  // produced by Community 1.8.2 or later; it runs under the default budget, with no declaration.
  budgetBasisSince: '1.8.2',

  async run(host, _port, opts = {}) {
    const timeoutMs = Number(process.env.OPENSEARCH_SCANNER_TIMEOUT_MS || 6000);
    const portsMap = parsePortsEnv('OPENSEARCH_SCANNER_PORTS', { ...DEFAULT_PORTS });
    const includeTransport = /^(1|true|yes|on)$/i.test(String(process.env.OPENSEARCH_SCANNER_INCLUDE_TRANSPORT || ''));
    if (includeTransport && !('9300' in portsMap && portsMap[9300])) {
      portsMap[9300] = 'opensearch-transport';
    }
    const schemes = parseCsvEnv('OPENSEARCH_SCANNER_SCHEMES', ['http', 'https']);
    const insecure = /^(1|true|yes|on)$/i.test(String(process.env.OPENSEARCH_SCANNER_INSECURE_TLS || ''));
    const debug = /^(1|true|yes|on)$/i.test(String(process.env.OPENSEARCH_SCANNER_DEBUG || ''));
    const doFetch = await getFetch();

    // ── Community 1.8.2 (board (qg)): THE ATTEMPTS RUN AT ONCE ───────────────────────────────────────────────────────
    // Each port's schemes were asked one after another, each up to timeoutMs, so a host that drops every packet held the
    // plugin for ports x schemes x timeoutMs (2 x 2 x 6000 = 24 s, measured 24 050 ms on an all-DROP drive). Every
    // attempt now starts at once and the run waits for all of them, so the cost is one attempt's timeout. Kept from the
    // sequential loop: EVERY attempt is made (an https attempt is never skipped after an http timeout — an abort cannot
    // tell a dropped SYN from a slow answer); each port keeps the FIRST scheme in the configured order that answered;
    // a port where none answered reports the last scheme's error; the rows keep their order. The per-attempt timeout
    // now also covers the body read (it was cleared once the headers arrived, so a server that sent headers and then
    // stalled held the run past any budget); the headers that arrived are kept.
    const attempt = async (port, scheme) => {
      const url = `${scheme}://${host}:${port}/`;
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), timeoutMs);
      try {
        const agent = await buildAgentIfNeeded(scheme, insecure);
        // 1.3.0 lane 2 (R2): never follow a redirect. The banner and version are read at `/`; a 3xx is
        // the target's answer. Followed, a target could send the scanner to any host — loopback and
        // cloud metadata included — with no SSRF check at the hop.
        const res = await doFetch(url, {
          method: 'GET',
          redirect: 'manual',
          headers: {
            'User-Agent': 'opensearch-js/3.4.0 (opensearch-scanner)'
          },
          signal: ctrl.signal,
          agent
        });

        const statusText = `${res.status}`;
        // Record headers into a plain object
        const headersRecord = {};
        try {
          for (const [k, v] of res.headers) headersRecord[k.toLowerCase()] = String(v);
        } catch {}

        // Try JSON first
        let parsed = null;
        let bodyStr = null;
        try {
          const ct = headersRecord['content-type'] || '';
          if (/json/i.test(ct)) {
            parsed = await res.json();
            bodyStr = trunc(JSON.stringify(parsed));
          } else {
            // fallback to text (may include hint)
            const t = await res.text();
            bodyStr = trunc(t);
            try { parsed = JSON.parse(t); } catch {}
          }
        } catch {
          // ignore parse errors — and a body the per-attempt timeout cut: the headers are the answer
        }

        const version = firstDefined(parsed?.version?.number, parsed?.version?.distribution === 'opensearch' ? parsed?.version?.number : null, null);

        // Heuristic UA extraction: look for opensearch-js UA within *any* bannerish header
        const bannerish = headersRecord['server'] || headersRecord['x-powered-by'] || headersRecord['user-agent'] || '';
        const uaBits = normalizeUaBanner(bannerish);
        let osKernel = uaBits.osKernel || null;
        let nodeVersion = uaBits.nodeVersion || null;

        // Some proxies echo request headers back; try to read from body if present
        if (!osKernel && bodyStr && /opensearch-js\//i.test(bodyStr)) {
          const uaBody = normalizeUaBanner(bodyStr);
          osKernel = uaBody.osKernel || osKernel;
          nodeVersion = uaBody.nodeVersion || nodeVersion;
        }

        const success = !!(version || bodyStr || Object.keys(headersRecord).length);
        return { answered: true, scheme, success, version, osKernel, nodeVersion, headersRecord, bodyStr, statusText };
      } catch (e) {
        return { answered: false, scheme, errMsg: e && e.message ? String(e.message) : 'fetch error' };
      } finally {
        clearTimeout(to);
      }
    };

    const ports = Object.entries(portsMap).map(([pStr, svc]) => [Number(pStr), svc]);
    const settled = await Promise.all(ports.map(([port]) =>
      port === 9300 ? null : Promise.all(schemes.map((scheme) => attempt(port, scheme)))));

    const perPort = [];
    ports.forEach(([port, svc], i) => {
      if (port === 9300) {
        // Not HTTP; we just note transport port present if opted in
        perPort.push({
          port, service: svc, success: false, status: 'unknown', version: null,
          osKernel: null, nodeVersion: null, headers: {}, body: null, error: 'transport port (not HTTP)'
        });
        return;
      }
      // The sequential loop's choice, over results that all arrived: the first scheme in order that answered; the
      // error of each scheme that failed before it (the last one stands).
      let errMsg = null;
      let picked = null;
      for (const r of settled[i]) {
        if (r.answered) { picked = r; break; }
        errMsg = r.errMsg;
      }
      const success = picked ? picked.success : false;
      perPort.push({
        port,
        service: svc,
        scheme: picked ? picked.scheme : null,
        success,
        status: success ? 'open' : 'unknown',
        version: picked?.version || null,
        osKernel: picked?.osKernel ?? null,
        nodeVersion: picked?.nodeVersion ?? null,
        headers: picked ? picked.headersRecord : {},
        body: picked ? picked.bodyStr : null,
        error: success ? null : (errMsg || picked?.statusText || null)
      });
    });

    // Build data rows for evidence
    const data = perPort.map(r => {
      const bits = [];
      if (r.version) bits.push(`OpenSearch: ${r.version}`);
      if (r.osKernel) bits.push(`Linux: ${r.osKernel}`);
      if (r.nodeVersion) bits.push(`Node.js: v${r.nodeVersion}`);
      const probe_info = bits.join(' | ') || (r.error ? `No banner (${r.error})` : 'No banner');
      // (ep) census, architect ruling v558: the banner is what the peer answered (headers, body, scheme), and only when it
      // answered. With no answer it is null, never the plugin's `{"headers":{},"body":null,...}` placeholder, which
      // attachUnidentified carried onto a program-Unknown service as if the peer had sent it (conclusion_utils: a non-empty
      // banner is bytes the port sent). The debug error is the plugin's words: its own field, `debug`.
      return {
        probe_protocol: 'tcp',
        probe_port: r.port,
        probe_service: r.service,
        probe_info,
        response_banner: r.success ? JSON.stringify({ headers: r.headers, body: r.body, scheme: r.scheme }) : null,
        ...(debug ? { debug: { error: r.error } } : {})
      };
    });

    const up = perPort.some(r => r.success);

    // Prefer the clearest program/version at the root API port (9200) if present
    const root = perPort.find(r => r.port === 9200 && r.version);
    const program = root ? 'OpenSearch' : (up ? 'OpenSearch (suspected)' : 'Unknown');
    const version = root ? root.version : null;

    return {
      up,
      program,
      version,
      os: null,           // not authoritative; let concluder infer from other sources
      osVersion: null,
      data
    };
  }
};

// ---------------- Plug-and-Play concluder adapter ----------------
import { statusFrom } from '../utils/conclusion_utils.mjs';

export async function conclude({ host, result }) {
  const rows = Array.isArray(result?.data) ? result.data : [];
  const items = [];
  for (const r of rows) {
    const port = Number(r?.probe_port);
    if (!Number.isFinite(port)) continue;
    // Prefer the probe_service we set in run()
    const svc = r?.probe_service || (port === 9200 ? 'opensearch' : (port === 5601 ? 'opensearch-dashboards' : 'opensearch'));
    const info = r?.probe_info || null;
    const banner = r?.response_banner || null;
    const status = /OpenSearch:\s*\d+/.test(String(info||'')) ? 'open' : 'unknown';
    items.push({
      port,
      protocol: 'tcp',
      service: svc,
      program: 'OpenSearch',
      version: null, // per-port version is often same; leave null unless per-port differs
      status,
      info,
      banner,
      source: 'opensearch-scanner',
      evidence: rows,
      authoritative: true
    });
  }
  return items;
}

// Authoritative for standard HTTP API / dashboards ports
export const authoritativePorts = new Set(['tcp:9200','tcp:5601']);
