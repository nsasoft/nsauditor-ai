// plugin_manager.mjs
// Backward-compatible PluginManager with:
// - static create(dir) for CLI compatibility
// - runStrategy "single" (run once)
// - robust Result Concluder invocation (supports both signatures)
// - duplicate result coalescing by plugin id
// - optional verbose logs via NSA_VERBOSE=1|true|yes
// - Orchestrated execution with priority + requirements gating,
//   shared context (hostUp, tcpOpen, udpOpen), per-port runs,
//   and support for requirements.host === 'up' | 'down' | omitted.
// - Injects shared OUI helpers (lookupVendor, probableOsFromVendor) from utils/oui.mjs
//   into every plugin's opts.context so plugins can use vendor/OS heuristics without
//   importing the OUI DB themselves.
// - **FIX**: OS Detector (id "013") is invoked with prior plugin `outputs` via opts.results.

import fs from "fs";
import fsp from "fs/promises";
import path from "path";
import { pathToFileURL, fileURLToPath } from "url";
import { discoverPlugins } from './utils/plugin_discovery.mjs';
import { getTierFromEnv } from './utils/license.mjs';
import { resolveCapabilities } from './utils/capabilities.mjs';
import { scopeSelectionForHost, scopeSelectionForProviders, excludeMismatchedCloudPlugins, isCloudSentinelHost } from './utils/sentinel_scope.mjs';
import { mapLimit } from './utils/concurrency.mjs';
// EE 2.2.0, I3: a plugin's return value and its throw are scrubbed of proxy credentials at the two receipt points below
// (callPlugin and _runOne) — every shipped path that runs a plugin goes through one of them, and every artifact built
// from a plugin's result is written downstream. A plugin's own console output and its writes into the shared context
// do not pass here. See utils/plugin_output_scrub.mjs for what is walked and the stated limits.
import { scrubPluginOutput, scrubThrown } from './utils/plugin_output_scrub.mjs';
import { pickOs } from './plugins/result_concluder.mjs';

const __filename = fileURLToPath(import.meta.url);

// ── WHICH CODE PRODUCED A PLUGIN-STATUS ROW (EE 2.0.0, the architect seat's ask) ──
// A pluginStatus row's duration is a measurement of one implementation. When a plugin's timing basis changes (plugin 1020
// went from one bucket at a time to a bounded pool), every older row describes code that no longer ships, and nothing in
// the row said so — so a census of the evidence tree could not tell a measurement of the old loop from one of the new.
// Each row from a plugin loaded from a file now names the package that SHIPPED it, `<name>@<version>` from the nearest
// package.json above the file, so a superseded measurement is told apart by its bytes, never by where it is filed. A
// plugin injected in code (tests) has no package and its rows carry none.
const PRODUCED_BY = new WeakMap();
const _producedByDir = new Map();
function producedByOf(file) {
  const start = path.dirname(file);
  if (_producedByDir.has(start)) return _producedByDir.get(start);
  let found = null;
  for (let dir = start, i = 0; i < 8; i++) {
    const pj = path.join(dir, "package.json");
    if (fs.existsSync(pj)) {
      try {
        const j = JSON.parse(fs.readFileSync(pj, "utf8"));
        if (j && typeof j.name === "string" && typeof j.version === "string") { found = `${j.name}@${j.version}`; break; }
      } catch { /* an unreadable package.json names nothing; keep walking */ }
    }
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  _producedByDir.set(start, found);
  return found;
}

const VERBOSE = /^(1|true|yes|on)$/i.test(String(process.env.NSA_VERBOSE || ''));
// Exported so a caller that must bind every plugin to the operator's own budget (MCP `scan_host`,
// `probe_service`) passes THIS value as its wall — never a re-read of the environment or a retyped number.
export const PLUGIN_TIMEOUT_MS = Number(process.env.PLUGIN_TIMEOUT_MS || 30000);

// ── A CALLER'S WALL TRAVELS ON ITS OWN KEY, AND NO PLUGIN EVER RECEIVES IT (EE 1.1.0 build 6) ─────
// `opts.timeoutMs` belongs to the PLUGINS: twelve network plugins read it as their own discovery
// window or per-probe timeout (port_scanner, ping_checker, 028, 070 …), and the caller's opts are
// forwarded into every run. Through CE 0.2.54 the manager ALSO read that key as the caller's wall, so
// one name meant two things — the cloud path injected its 25 s wall there, harmless only because no
// cloud plugin reads it, and a wall carried that way on the network path would have become
// port_scanner's per-probe timeout. The wall is `pluginWallMs` now: the manager reads it here and
// STRIPS it before any plugin's opts are built. `opts.timeoutMs` is forwarded untouched and is no
// longer a wall for anyone.
export const PLUGIN_WALL_KEY = 'pluginWallMs';

// ── A CALL'S DEADLINE, FOR THE ONE TOOL THAT RUNS PLUGINS ONE AFTER ANOTHER (scan_host, 2.1.0) ─────────────────────
// An absolute time (ms since the epoch) by which the orchestrated run must have stopped starting and running plugins.
// Like the wall, a manager-only carrier: read in run() and _runOrchestrated, never forwarded to a plugin.
export const CALL_DEADLINE_KEY = 'callDeadlineMs';
/** The manifest reason of a plugin the deadline reached before it started. */
export const SCAN_HOST_NOT_STARTED_REASON =
  'not started: the scan_host call reached its total time limit (SCAN_HOST_WALL_MS)';
function splitWall(opts) {
  if (!opts || typeof opts !== 'object') return { wallMs: undefined, forwarded: {} };
  const { [PLUGIN_WALL_KEY]: wallMs, ...forwarded } = opts;
  return { wallMs, forwarded };
}

// ── O1(b): A PLUGIN MAY DECLARE ITS OWN TIME BUDGET, BOUNDED BY THIS CEILING ────────────────
// A plugin whose cost is LINEAR in what the account holds cannot be budgeted by a single global
// constant: plugin 1020 audits every S3 bucket serially at roughly 3 s each, so it ran in ~18 s
// on a six-bucket account and hit `status=timeout duration_ms=30001 findings=0` once a few more
// buckets existed. The producer is the only party that knows its own cost, so it declares it —
// and the ceiling is what stops a declaration from hanging a scan. An exceeded DECLARED budget
// still fails closed to not-measured; a budget buys TIME, never a pass.
export const PLUGIN_TIMEOUT_CEILING_MS = Number(process.env.PLUGIN_TIMEOUT_CEILING_MS || 120000);

/**
 * The ONE place the budget is decided. Both enforcement sites call it, because a policy with
 * two call sites is how one of them silently keeps the old behaviour.
 *
 * PRECEDENCE: a plugin-declared budget outranks the GLOBAL DEFAULT ONLY. A caller budget is a
 * WALL and always binds: `min(declared, ceiling, callerWall)`.
 *
 * ⚠️ DO NOT RE-INVERT THIS — a declaration outranking the caller reads reasonable from the
 * PLUGIN's frame and is wrong in the CONSUMER's. The callers that name a wall are the three MCP
 * tools that run plugins, all on the `pluginWallMs` carrier: `scan_cloud` (via
 * `_runCloudPluginsParallel`, `CLOUD_PLUGIN_TIMEOUT_MS || 25000`), and `scan_host` / `probe_service`
 * (the effective `PLUGIN_TIMEOUT_MS`, so on those two a declaration never reaches Desktop and every
 * plugin gets exactly the budget it had before declarations existed) — and CLAUDE DESKTOP HARD-KILLS
 * AN MCP TOOL CALL AT ABOUT 60 s. Measured live 2026-06-01: a 45,000 ms budget returned 15 of 20 plugins with an
 * honest "5 incomplete"; 90,000 ms returned NOTHING AT ALL. So letting a 90 s declaration
 * override a 25 s wall does not buy that plugin more time — it converts a DISCLOSED PARTIAL
 * into a killed call with no result, which is strictly worse than the timeout it was meant to
 * fix. The wall is the operator's, and it binds.
 *
 * CONSEQUENCE, STATED: on the Desktop path a large-estate S3 audit still reads not-measured
 * unless the operator raises `CLOUD_PLUGIN_TIMEOUT_MS` toward 45-55 s. The CLI — which is the
 * compliance path, and the one that writes evidence — names no caller budget and therefore gets
 * the full declared budget. `PLUGIN_TIMEOUT_CEILING_MS` bounds a declaration on every path.
 */
export function resolvePluginTimeoutMs(mod, callerTimeoutMs, globalMs = PLUGIN_TIMEOUT_MS) {
  const caller = Number(callerTimeoutMs);
  const hasWall = Number.isFinite(caller) && caller > 0;
  const base = hasWall ? caller : globalMs;
  const declared = Number(mod && mod.timeoutMs);
  if (!Number.isFinite(declared) || declared <= 0) return base;
  const bounded = Math.min(declared, PLUGIN_TIMEOUT_CEILING_MS);
  return hasWall ? Math.min(bounded, caller) : bounded;
}
const PREFIX = '[nsauditor]';
const vlog   = VERBOSE ? (...a) => console.log(PREFIX, ...a) : () => {};
const vwarn  = VERBOSE ? (...a) => console.warn(PREFIX, ...a) : () => {};
const verror = (...a) => console.error(PREFIX, ...a); // never silenced

vlog(`PluginManager module loaded, __filename: ${__filename}`);

// ---- OUI helpers (shared to all plugins via context) ----
let BASE_CTX = {};
try {
  const oui = await import("./utils/oui.mjs");
  await oui.initOui(); // Explicitly initialize
  const lookupVendor = typeof oui.lookupVendor === "function" ? oui.lookupVendor : null;
  const probableOsFromVendor = typeof oui.probableOsFromVendor === "function" ? oui.probableOsFromVendor : null;
  BASE_CTX = {
    ...(lookupVendor ? { lookupVendor } : {}),
    ...(probableOsFromVendor ? { probableOsFromVendor } : {}),
  };
  const size = Object.keys(BASE_CTX).length;
  if (size) {
    vlog("OUI helpers available in plugin context:", Object.keys(BASE_CTX));
  } else {
    vlog("OUI helpers not available (utils/oui.mjs missing or partial).");
  }
} catch (e) {
  vlog("Could not load utils/oui.mjs:", e?.message || e);
}

function isConcluder(p) {
  return p?.id === "008" || /result\s*concluder/i.test(p?.name || "");
}
function jclone(x) { return JSON.parse(JSON.stringify(x ?? {})); }

// Merge multiple wrapped results (same plugin) into one
function mergeResultObjects(plugin, arr) {
  const merged = {
    id: plugin.id,
    name: plugin.name,
    result: {
      up: arr.some((r) => r?.result?.up === true),
      program: arr.find((r) => r?.result?.program)?.result?.program || "Unknown",
      version: arr.find((r) => r?.result?.version)?.result?.version || "Unknown",
      os: arr.find((r) => r?.result?.os)?.result?.os || null,
      type: arr.find((r) => r?.result?.type)?.result?.type || null,
      data: [],
    },
  };
  for (const r of arr) {
    if (Array.isArray(r?.result?.data)) merged.result.data.push(...r.result.data);
  }
  return merged;
}

/* ----------------------------- helpers ----------------------------- */

function getPriority(p) {
  const n = Number(p?.priority);
  return Number.isFinite(n) ? n : 100;
}
function safeLower(x) { return String(x || "").toLowerCase(); }
function arrayify(x) { return Array.isArray(x) ? x : x != null ? [x] : []; }

// requirements gating
function shouldRunPlugin(mod, ctx) {
  const req = mod?.requirements || {};

  // host requirement
  if (req.host === "up" && !ctx.hostUp) return false;
  if (req.host === "down" && ctx.hostUp === true) return false;

  // tcp_open gating
  if (Array.isArray(req.tcp_open) && req.tcp_open.length) {
    const any = req.tcp_open.some((p) => ctx.tcpOpen.has(p));
    if (!any) return false;
  }

  // udp_open gating
  if (Array.isArray(req.udp_open) && req.udp_open.length) {
    const any = req.udp_open.some((p) => ctx.udpOpen.has(p));
    if (!any) return false;
  }

  // Optional: only_if_os_unknown gating (e.g., ARP Scanner)
  if (req.only_if_os_unknown) {
    const known = !!ctx.os || !!ctx.guessedOs || !!ctx.pingOs || !!ctx.arpOs;
    if (known) return false;
  }

  return true;
}

// Merge the manager's orchestration context with the shared OUI helpers
function withBaseContext(ctxLike) {
  const base = BASE_CTX;
  const live = ctxLike || {};
  return { ...base, ...live };
}

// `onTimeout` (manager-only, never forwarded to a plugin): called when THIS call's timer fires, before it rejects. B213: the
// orchestrated path passes it when the timer IS what is left of the call's deadline, so the next start gate reads the clock
// that fired, not Date.now().
async function callPlugin(mod, host, ctx, priorOutputs = null, cliOpts = {}, { onTimeout } = {}) {
  // Decide if we run once per matching open port, or once total.
  const req = mod?.requirements || {};
  const runs = [];

  const perTcp = Array.isArray(req.tcp_open) && req.tcp_open.length
    ? req.tcp_open.filter((p) => ctx.tcpOpen.has(p))
    : [];

  const perUdp = Array.isArray(req.udp_open) && req.udp_open.length
    ? req.udp_open.filter((p) => ctx.udpOpen.has(p))
    : [];

  // Special-case OS Detector: pass prior plugin outputs so it can reason over them
  const isOsDetector = (mod?.id === "013") || /os\s*detector/i.test(String(mod?.name || ""));

  // Hoisted: the resolved budget does not depend on the port, and the failure branch below
  // reports it OUTSIDE runWithCtx's scope — printing the global constant there was false the
  // moment any plugin declared its own.
  const { wallMs, forwarded: pluginOpts } = splitWall(cliOpts);
  const resolvedTimeoutMs = resolvePluginTimeoutMs(mod, wallMs);

  const runWithCtx = (port) => {
    const extra = isOsDetector && Array.isArray(priorOutputs) ? { results: priorOutputs } : {};
    // Forward CLI-derived opts (ports, etc.) so plugins can honor flags like --ports.
    // CLI opts come last so they don't override critical orchestration fields like
    // `context` if the CLI ever accidentally collides on those names.
    // Promise.resolve().then(...) so a plugin that throws SYNCHRONOUSLY (before its
    // first await) becomes a rejected promise the race below catches, instead of
    // propagating out of callPlugin and aborting the whole (sequential or parallel) batch.
    // `effectiveTimeoutMs` IS the number raced below — the plugin reads its budget, it does not re-derive
    // one. EE 1.1.0 build 7's Gate 2: plugin 1040 declared 60 s and capped itself at 0.8 × the 30 s
    // environment default, because nothing told it what the manager actually allowed.
    const pluginPromise = Promise.resolve().then(() => mod.run(host, port, {
      ...pluginOpts, context: { ...withBaseContext(ctx), effectiveTimeoutMs: resolvedTimeoutMs }, ...extra,
    }));

    // A caller's wall (the MCP tools) binds; with none (the CLI) a declared budget outranks
    // PLUGIN_TIMEOUT_MS, and a plugin that declares nothing gets PLUGIN_TIMEOUT_MS.
    const timeoutMs = resolvedTimeoutMs;
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => { onTimeout?.(); reject(new Error(`Plugin "${mod.name}" timed out after ${timeoutMs}ms`)); }, timeoutMs);
    });

    return Promise.race([pluginPromise, timeoutPromise]).finally(() => clearTimeout(timer));
  };

  // If plugin explicitly asked to run once per required port, do so
  for (const port of perTcp) runs.push(runWithCtx(port));
  for (const port of perUdp) runs.push(runWithCtx(port));

  // Otherwise, use legacy semantics: run across plugin.ports unless "single"
  if (!runs.length) {
    const ports =
      mod.runStrategy === "single"
        ? [0]
        : mod.ports?.length
        ? mod.ports
        : [0];

    for (const port of ports) runs.push(runWithCtx(port));
  }

  const arr = await Promise.allSettled(runs);
  const results = arr.map((pr) => pr.status === "fulfilled"
    ? { ok: true, value: pr.value }
    : { ok: false, error: pr.reason });

  return results.map((r) => {
    if (!r.ok) {
      const error = scrubThrown(r.error);   // RECEIPT POINT 1 of 2 (I3): the throw
      const isTimeout = error?.message?.includes('timed out') || false;
      if (isTimeout) {
        vlog(`Plugin "${mod.name}" timed out after ${resolvedTimeoutMs}ms — skipping`);
      }
      return {
        id: String(mod.id || ""),
        name: mod.name || "Plugin",
        result: { up: false, error: String(error?.message || error), data: [], timedOut: isTimeout },
      };
    }
    const raw = scrubPluginOutput(r.value).value;   // RECEIPT POINT 1 of 2 (I3): the return
    // Normalize to wrapped envelope if needed
    if (raw && raw.id && raw.result) return raw;
    return { id: String(mod.id || ""), name: mod.name || "Plugin", result: jclone(raw) || { up: false, data: [] } };
  });
}

// A UDP row opens its port only when it ANSWERED (1.3.0, B6-4c). The row's own `status` decides when it carries one (the
// port scanner's 'open' / 'no-response'); otherwise only POSITIVE text counts, never a negative that CONTAINS a positive
// phrase: "No UDP response" matched `udp response` and "No SNMP response for community …" matched `snmp response`, so a
// plugin gated on `udp_open` read 'ran' over a silent port.
const UDP_NEGATIVE = /^no\b|no response|\berror\b/;
function udpRowAnswered(d, info) {
  if (d?.status != null) return String(d.status).toLowerCase() === "open";
  return !UDP_NEGATIVE.test(info) && /udp response|snmp response|sysdescr|pdu/.test(info);
}

// Heuristics to update context from any plugin's result
// `source` is the wrapped result's `String(id || name)`, the string the concluder passes to pickOs for the same result.
function updateContextFromResult(mod, result, ctx, source) {
  try {
    const id = String(mod?.id || "");
    const name = safeLower(mod?.name);

    // If plugin itself says up => trust
    if (result?.up === true) ctx.hostUp = true;

    // Capture OS hints for gating (so ARP can skip)
    if (result?.os) {
      const label = String(result.os || "").trim();
      if (label && label.toLowerCase() !== "unknown") {
        // N248: ctx.os is the label the concluder would keep from the labels returned so far (its own pickOs, given the
        // raw value and the source it reads), not the first one. The filter above is unchanged, so every reader that
        // tests ctx.os for truthiness decides as before.
        const picked = pickOs(ctx.os, null, result.os, null, source, ctx.osSource);
        ctx.os = picked.os;
        ctx.osSource = picked.source;
        if (/ping/i.test(name)) ctx.pingOs = label;
        if (/arp/i.test(name)) ctx.arpOs = label;
        ctx.guessedOs = ctx.guessedOs || label;
      }
    }

    // Scan data rows for signals
    const rows = Array.isArray(result?.data) ? result.data : [];
    for (const d of rows) {
      const info = safeLower(d?.probe_info);
      const proto = (d?.probe_protocol || "").toLowerCase();
      const port = Number.isFinite(d?.probe_port) ? Number(d.probe_port) : null;

      if (/host .*up|ping .*success|success/.test(info)) {
        ctx.hostUp = true;
      }

      // --- NEW: extract target MAC from ARP (or any row that exposes a MAC) ---
      try {
        // prefer explicit d.mac, otherwise parse any MAC from response_banner or probe_info
        const macCandidate =
          (typeof d.mac === "string" && d.mac) ||
          (typeof d.response_banner === "string" && d.response_banner.match(/([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}/)?.[0]) ||
          (typeof d.probe_info === "string" && d.probe_info.match(/([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}/)?.[0]) ||
          null;

        if (macCandidate && !ctx.arpMac) {
          // normalize to AA:BB:CC:DD:EE:FF
          const flat = macCandidate.replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
          if (flat.length === 12) {
            ctx.arpMac = flat.match(/.{2}/g).join(":");
            // optional: log when verbose
            vlog("Captured target MAC from results:", ctx.arpMac);
          }
        }
      } catch {}

      // TCP open/closed hints
      if (proto === "tcp" && Number.isFinite(port)) {
        if (/connect success|connection successful|banner received|http\/1|ssh-2\.0|^220 |smb2 negotiate successful/.test(safeLower(d?.probe_info || "") + " " + safeLower(d?.response_banner || ""))) {
          ctx.tcpOpen.add(port);
        } else if (/refused/.test(info)) {
          // explicitly closed; don't add to open set
        } else if (/timeout|filtered|unreachable/.test(info)) {
          // filtered/unknown; do nothing
        }
      }

      // UDP hints (rare) — only a row that ANSWERED opens its port (B6-4c, `udpRowAnswered`).
      if (proto === "udp" && Number.isFinite(port)) {
        if (udpRowAnswered(d, info)) {
          ctx.udpOpen.add(port);
        }
      }
    }

    // Port Scanner result has explicit fields
    if (id === "003" || name.includes("port scanner")) {
      for (const p of arrayify(result?.tcpOpen)) ctx.tcpOpen.add(Number(p));
      for (const p of arrayify(result?.udpOpen)) ctx.udpOpen.add(Number(p));
      // Which TCP ports 003 PROBED (G-71 F-040): its open ∪ closed ∪ filtered, so 040 can tell a port the scanner never
      // probed from one it recorded closed or filtered. Set here only, and only from 003's three lists — never initialised
      // in withBaseContext: ABSENCE IS A STATE, read by 040 as "no such evidence" (today's output).
      if (Array.isArray(result?.tcpOpen) && Array.isArray(result?.tcpClosed) && Array.isArray(result?.tcpFiltered)) {
        const probed = ctx.tcpProbed instanceof Set ? ctx.tcpProbed : new Set();
        for (const p of [...result.tcpOpen, ...result.tcpClosed, ...result.tcpFiltered]) {
          if (Number.isInteger(Number(p)) && Number(p) > 0) probed.add(Number(p));
        }
        ctx.tcpProbed = probed;
        // (ca), 1.6.0: which of them REFUSED the connection (003's `tcpClosed`: a reset came back, from the host or a
        // firewall in front of it). With tcpProbed, a late plugin with no open port can tell a host whose every probed port
        // refused (measured) from one where some probe got no answer (003's `filtered`: not measured). Set here only, from
        // 003's three lists; absence is a state, an empty Set is "none refused". 003 runs once: its own list, not a union.
        ctx.tcpClosed = new Set(result.tcpClosed.map(Number).filter((p) => Number.isInteger(p) && p > 0));
      }
    }

    // Service-specific implicit opens
    if (id === "006" || name.includes("http probe")) {
      const first = rows[0];
      const proto = first?.probe_protocol;
      const port = first?.probe_port;
      if ((proto === "http" || proto === "https") && result?.up === true && Number.isFinite(port)) {
        ctx.tcpOpen.add(Number(port));
      }
    }
    if (id === "004" || name.includes("ftp")) {
      const first = rows[0];
      if (result?.up === true && Number.isFinite(first?.probe_port)) {
        if (first?.response_banner) ctx.tcpOpen.add(Number(first.probe_port));
      }
    }
    if (id === "002" || name.includes("ssh")) {
      const first = rows[0];
      if (first?.response_banner && Number.isFinite(first?.probe_port)) {
        ctx.tcpOpen.add(Number(first.probe_port));
      }
    }
    if (id === "007" || name.includes("snmp")) {
      const first = rows[0];
      const firstInfo = safeLower(first?.probe_info || "");
      if (udpRowAnswered(first, firstInfo) && /snmp response/.test(firstInfo) && Number.isFinite(first?.probe_port)) {
        ctx.udpOpen.add(Number(first.probe_port));
      }
    }
  } catch (e) {
    vlog("Context update failed:", e?.message || e);
  }
}

/* ----------------------------- PLUGIN MANAGER ----------------------------- */

/**
 * Describe why a plugin was skipped given its requirements and the current context.
 * Exported for direct testing.
 */
export function describeSkipReason(mod, ctx) {
  const req = mod?.requirements || {};
  // No probe answered, which is no evidence either way — never "down" (1.3.0 lane 1 F).
  if (req.host === 'up' && !ctx.hostUp) return 'no evidence the host is up';
  if (req.host === 'down' && ctx.hostUp) return 'host is up (requires down)';
  if (Array.isArray(req.tcp_open) && req.tcp_open.length) {
    const missing = req.tcp_open.filter(p => !ctx.tcpOpen.has(p));
    if (missing.length) return `tcp ports not open: ${missing.join(',')}`;
  }
  if (Array.isArray(req.udp_open) && req.udp_open.length) {
    const missing = req.udp_open.filter(p => !ctx.udpOpen.has(p));
    if (missing.length) return `udp ports not open: ${missing.join(',')}`;
  }
  if (req.only_if_os_unknown) {
    const known = !!ctx?.os || !!ctx?.guessedOs || !!ctx?.pingOs || !!ctx?.arpOs;
    if (known) return 'OS already determined';
  }
  return 'unknown';
}

export class PluginManager {
  constructor(directory = "./plugins") {
    this.directory = directory;
    this.plugins = [];
    this._resolvedCapabilities = resolveCapabilities(getTierFromEnv());
  }

  // ---- Backward-compatible factory ----
  // Accepts:
  //   - a directory string (legacy CLI path)
  //   - an options object { plugins: [...] }  ← test injection (Task 2.3)
  //   - an options object { baseDir: '...' }  ← explicit base dir for discovery
  //   - no args → the package root (never the working directory: discovery imports every plugin it finds)
  static async create(dirOrOpts = {}) {
    // Test injection path: pass plugins array directly, skip discovery
    if (dirOrOpts && typeof dirOrOpts === 'object' && !Array.isArray(dirOrOpts) && dirOrOpts.plugins) {
      const mgr = new PluginManager('/nonexistent');
      mgr.plugins = dirOrOpts.plugins;
      // Allow callers to explicitly set tier for isolation; default to env tier.
      const tier = dirOrOpts.tier ?? getTierFromEnv();
      mgr._resolvedCapabilities = resolveCapabilities(tier);
      vlog("PluginManager initialized with injected plugins");
      return mgr;
    }

    // Resolve baseDir from string arg or options object
    const baseDir = typeof dirOrOpts === 'string'
      ? path.resolve(dirOrOpts, '..')   // legacy: dir was './plugins', baseDir is parent
      : (dirOrOpts?.baseDir ?? path.dirname(fileURLToPath(import.meta.url)));

    vlog(`Initializing PluginManager via discoverPlugins, baseDir: ${baseDir}`);
    const rawPlugins = await discoverPlugins(baseDir);

    // Normalize plugin fields (same as loadPlugins() did inline)
    for (const plugin of rawPlugins) {
      if (plugin && plugin._file) PRODUCED_BY.set(plugin, producedByOf(plugin._file));
      plugin.protocols = Array.isArray(plugin.protocols) ? plugin.protocols : [];
      plugin.ports = Array.isArray(plugin.ports) ? plugin.ports : [];
      if (plugin.runStrategy && String(plugin.runStrategy).toLowerCase() !== 'single') {
        plugin.runStrategy = undefined;
      }
      if (String(plugin.runStrategy).toLowerCase() === 'single') {
        plugin.runStrategy = 'single';
      }
      if (!Array.isArray(plugin.dependencies)) {
        plugin.dependencies = plugin.dependencies != null
          ? [plugin.dependencies].filter(Boolean)
          : [];
      }
    }

    const mgr = new PluginManager(baseDir);
    mgr.plugins = rawPlugins;
    // Resolve capabilities from env tier at load time — prevents permissive fallback.
    // TODO: replace getTierFromEnv() with loadLicense() result here.
    mgr._resolvedCapabilities = resolveCapabilities(getTierFromEnv());
    vlog("PluginManager initialized successfully");
    return mgr;
  }

  // Optional new-style init() if you prefer ctor + init
  async init() {
    vlog(`Initializing PluginManager with directory: ${this.directory}`);
    await this.loadPlugins();
    vlog("PluginManager initialized successfully");
  }

  async loadPlugins() {
    vlog(`Loading plugins from directory: ${this.directory}`);
    const resolvedDir = this.directory;

    // Access check
    try {
      await fsp.access(resolvedDir, fs.constants.R_OK | fs.constants.W_OK);
      vlog(`Plugin directory is accessible (read/write): ${resolvedDir}`);
    } catch (e) {
      throw new Error(`Plugin directory not accessible: ${resolvedDir} -> ${e.message}`);
    }

    vlog(`Checking directory contents for ${resolvedDir}`);
    const entries = await fsp.readdir(resolvedDir);
    const files = entries.filter((f) => f.endsWith(".mjs"));
    vlog(`Found files in plugin directory: ${files.join(", ")}`);

    const loaded = [];
    for (const file of files) {
      const full = path.join(resolvedDir, file);
      vlog(`Processing file: ${full}`);
      try {
        await fsp.access(full, fs.constants.R_OK);
        const preview = (await fsp.readFile(full, "utf8")).slice(0, 50).replace(/\r?\n/g, " ");
        vlog(`File is accessible: ${full}\nFile content preview (first 50 chars): ${preview}`);
      } catch (e) {
        console.warn(`Cannot read file ${full}: ${e.message}`);
        continue;
      }

      try {
        const url = pathToFileURL(full).href;
        vlog(`Attempting to load plugin: ${full} (${url})`);
        const mod = await import(url);
        const plugin = mod.default || mod;
        if (plugin && typeof plugin === "object") PRODUCED_BY.set(plugin, producedByOf(full));
        const keys = Object.keys(plugin || {});
        vlog(`Plugin module loaded: ${file}, keys: ${keys.join(", ")}`);

        if (!plugin || typeof plugin.run !== "function" || !plugin.id || !plugin.name) {
          console.warn(`Skipping ${file}: missing id/name/run`);
          continue;
        }

        // normalize optional fields
        plugin.protocols = Array.isArray(plugin.protocols) ? plugin.protocols : [];
        plugin.ports = Array.isArray(plugin.ports) ? plugin.ports : [];
        if (plugin.runStrategy && String(plugin.runStrategy).toLowerCase() !== "single") {
          plugin.runStrategy = undefined;
        }
        if (String(plugin.runStrategy).toLowerCase() === "single") {
          plugin.runStrategy = "single";
        }
        if (!Array.isArray(plugin.dependencies)) {
          if (plugin.dependencies != null) {
            plugin.dependencies = [plugin.dependencies].filter(Boolean);
          } else {
            plugin.dependencies = [];
          }
        }
        loaded.push(plugin);
        vlog(`Loaded plugin: ${plugin.name} (${plugin.id})`);
      } catch (e) {
        console.error(`Failed to load ${file}: ${e.stack || e}`);
      }
    }

    this.plugins = loaded;
    const meta = this.describePlugins(false);
    vlog("All Plugins Metadata:", JSON.stringify(meta, null, 2));
  }

  // legacy name used by CLI/output; keep it
  describePlugins(logOut = true) {
    const meta = this.plugins.map((p) => {
      const out = {
        id: p.id,
        name: p.name,
        description: p.description,
        protocols: p.protocols || [],
        ports: p.ports || [],
      };
      if (p.runStrategy) out.runStrategy = p.runStrategy;
      if (p.dependencies?.length) out.dependencies = p.dependencies;
      if (p.priority != null) out.priority = p.priority;
      if (p.requirements != null) out.requirements = p.requirements;
      return out;
    });
    if (logOut) vlog("All Plugins Metadata:", JSON.stringify(meta, null, 2));
    return meta;
  }

  getAllPluginsMetadata() { return this.describePlugins(false); }

  findPlugin(nameOrId) {
    if (!nameOrId) return null;
    const needle = String(nameOrId).toLowerCase();
    return (
      this.plugins.find((p) => String(p.id).toLowerCase() === needle) ||
      this.plugins.find((p) => String(p.name).toLowerCase() === needle) ||
      null
    );
  }

  async _runOne(plugin, host, port, opts = {}) {
    // Same resolver as callPlugin — the env read stays the GLOBAL floor, not the whole answer.
    const { wallMs, forwarded } = splitWall(opts);
    const timeoutMs = resolvePluginTimeoutMs(
      plugin, wallMs,
      parseInt(process.env.PLUGIN_TIMEOUT_MS, 10) || PLUGIN_TIMEOUT_MS,
    );
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`Plugin ${plugin.name || plugin.id} timed out after ${timeoutMs}ms`)), timeoutMs);
    });
    try {
      vlog(`Running ${plugin.name} on ${host}:${port}`);
      // Ensure every run gets the BASE_CTX helpers merged into opts.context — and the budget raced below,
      // LAST, so a caller's context cannot name a budget the manager is not enforcing.
      const mergedOpts = { ...forwarded, context: { ...withBaseContext(forwarded.context || {}), effectiveTimeoutMs: timeoutMs } };
      const raw = scrubPluginOutput(await Promise.race([   // RECEIPT POINT 2 of 2 (I3): the return
        plugin.run(host, port, mergedOpts),
        timeoutPromise,
      ])).value;
      clearTimeout(timer);

      // If plugin returned wrapped shape already, keep it
      if (raw && raw.id && raw.result) {
        vlog(`${plugin.name} Result:`, JSON.stringify(raw, null, 2));
        return raw;
      }

      // Otherwise wrap to a normalized envelope
      const wrapped = { id: plugin.id, name: plugin.name, result: jclone(raw) };
      if (!wrapped.result) wrapped.result = {};
      if (!Array.isArray(wrapped.result.data)) wrapped.result.data = [];
      vlog(`${plugin.name} Result:`, JSON.stringify(wrapped, null, 2));
      return wrapped;
    } catch (thrown) {
      clearTimeout(timer);
      const err = scrubThrown(thrown);   // RECEIPT POINT 2 of 2 (I3): the throw — before verror prints it
      const isTimeout = err?.message?.includes('timed out') || false;
      if (isTimeout) {
        vlog(`Plugin "${plugin.name}" timed out after ${timeoutMs}ms — skipping`);
      }
      verror(`Error running ${plugin.name} on ${host}:${port}`, err?.message || err);
      return {
        id: plugin.id,
        name: plugin.name,
        result: { up: false, error: String(err?.message || err), data: [], timedOut: isTimeout },
      };
    }
  }

  async _runAcrossPorts(plugin, host, opts = {}) {
    const ports =
      plugin.runStrategy === "single"
        ? [0]
        : plugin.ports?.length
        ? plugin.ports
        : [0];

    const out = [];
    for (const port of ports) {
      const r = await this._runOne(plugin, host, port, opts);
      out.push(r);
    }
    return out;
  }

  async runByName(nameOrId, host, opts = {}) {
    vlog(`Running plugin by name: ${nameOrId}`);
    const plugin = this.findPlugin(nameOrId);
    if (!plugin) {
      const msg = `Plugin not found: ${nameOrId}`;
      console.error(msg);
      return { error: msg };
    }

    if (isConcluder(plugin)) {
      // Accept results from multiple places to avoid "undefined" issues
      const resultsArg =
        (Array.isArray(opts?.results) && opts.results) ||
        (Array.isArray(host?.results) && host.results) ||
        (Array.isArray(host) && host) ||
        null;

      if (!resultsArg) {
        console.warn("Result Concluder called without a results array; ignoring.");
        return { id: plugin.id, name: plugin.name, error: "Result Concluder requires plugin results array" };
      }
      return await this.runConcluder(resultsArg, typeof host === 'string' ? host : undefined);
    }

    // BUG2(b): runByName (a public PluginManager entry) honors the same
    // cloud-intent contract as run() — a cloud auditor runs ONLY on its own
    // sentinel host — and threads opts.hostKind. Defense-in-depth for direct
    // library consumers; the LIVE MCP single-plugin route (probe_service →
    // _runOne) is guarded at its own call site in mcp_server.handleProbeService.
    const rb = excludeMismatchedCloudPlugins([plugin], host);
    if (rb.skipped.length) {
      const need = plugin.cloudProvider;
      console.error(
        `Plugin ${plugin.id} (${plugin.name}) is a ${need} cloud auditor — it runs only on --host ${need} ` +
        `(host '${host}' is ${rb.sentinel ? `the '${rb.sentinel}' cloud` : 'a network target'}). Skipping.`,
      );
      return { id: plugin.id, name: plugin.name, result: { up: false, skipped: true, data: [] } };
    }
    const rbOpts = {
      ...opts,
      hostKind: isCloudSentinelHost(host) ? `cloud:${String(host).trim().toLowerCase()}` : 'network',
    };
    const arr = await this._runAcrossPorts(plugin, host, rbOpts);
    const filtered = arr.filter(Boolean);
    if (filtered.length === 0) return { id: plugin.id, name: plugin.name, result: { up: false, data: [] } };
    if (filtered.length === 1) return filtered[0];
    return mergeResultObjects(plugin, filtered);
  }

  /**
   * The adapter registry handed to the concluder, by plugin ID (1.3.0): every loaded plugin's `conclude` — named or on
   * its default object, as discovery attaches it — with its authoritativePorts and cloudProvider. Ids are a
   * correctness key here, so a built-in wins: CE over EE over a custom NSAUDITOR_PLUGIN_PATH plugin that reuses an id
   * (which would otherwise capture that plugin's records).
   */
  _concluderAdapters() {
    const RANK = { ce: 0, ee: 1, custom: 2 };
    const map = new Map();
    for (const p of this.plugins || []) {
      if (isConcluder(p) || typeof p?.conclude !== 'function') continue;
      const id = String(p.id);
      const rank = RANK[p._source] ?? 1;
      const prev = map.get(id);
      if (prev && prev.rank <= rank) {
        if (prev.rank < rank) vlog(`plugin id ${id} from ${p._source} ignored for the concluder: a ${prev.source} plugin owns it`);
        continue;
      }
      map.set(id, { rank, source: p._source ?? null, name: p.name ?? null, conclude: p.conclude.bind(p),
        authoritativePorts: p.authoritativePorts ?? null, cloudProvider: p.cloudProvider ?? null });
    }
    return map;
  }

  async runConcluder(resultsArray, host) {
    const concluder =
      this.plugins.find((p) => p.id === "008") ||
      this.plugins.find((p) => /result\s*concluder/i.test(p.name || ""));

    if (!concluder) return null;
    if (!Array.isArray(resultsArray)) {
      console.warn("runConcluder called without an array; returning error object.");
      return { id: concluder.id, name: concluder.name, error: "Expected an array of plugin results" };
    }

    try {
      const adapters = this._concluderAdapters();
      // Support both signatures:
      //  1) run(pluginResults, { adapters })
      //  2) run(host, port, { results, adapters })
      let conclusion;
      if (concluder.run.length >= 3) {
        vlog("Running Result Concluder with plugin results (opts.results signature):", JSON.stringify(resultsArray, null, 2));
        conclusion = await concluder.run(null, 0, { results: resultsArray, context: withBaseContext({}), adapters, host });
      } else {
        vlog("Running Result Concluder with plugin results (single-arg signature):", JSON.stringify(resultsArray, null, 2));
        conclusion = await concluder.run(resultsArray, { adapters, host });
      }

      vlog("Result Concluder raw output:", JSON.stringify(conclusion, null, 2));

      // Wrap conclusion if plugin returned a bare result object
      let wrapped;
      if (conclusion && conclusion.id && conclusion.result) {
        wrapped = { id: concluder.id, name: concluder.name, ...conclusion };
      } else {
        wrapped = { id: concluder.id, name: concluder.name, result: conclusion };
      }

      vlog("Result Concluder Result:", JSON.stringify(wrapped, null, 2));
      return wrapped;
    } catch (err) {
      console.error("Error running Result Concluder:", err?.stack || err);
      return { id: concluder.id, name: concluder.name, error: String(err?.message || err) };
    }
  }

  _resolveSelection(spec) {
    if (!spec || spec === "all") return this.plugins.slice();
    if (Array.isArray(spec)) {
      const out = [];
      for (const x of spec) {
        const p = this.findPlugin(x);
        if (p) out.push(p);
      }
      return out;
    }
    const parts = String(spec).split(",").map((s) => s.trim()).filter(Boolean);
    return this._resolveSelection(parts);
  }

  _hasCapabilities(plugin, capabilities) {
    if (!plugin.requiredCapabilities?.length) return true;
    // Fall back to capabilities resolved at load time — never "allow all".
    // Capabilities resolved at load time — updated when license validation lands.
    const caps = capabilities ?? this._resolvedCapabilities ?? {};
    return plugin.requiredCapabilities.every(cap => Boolean(caps[cap]));
  }

  /* -------------------- Orchestrated execution path -------------------- */
  async _runOrchestrated(host, selection, optsIn = {}) {
    // The call's deadline (scan_host): taken off the opts every plugin is handed, and read here alone. A plugin reached
    // after it is NOT STARTED and reads `timeout` — requested and not measured, which is the truth, where `skipped`
    // would read as never requested; a running plugin's own wall shrinks to what is left, and if that is what stops it,
    // it is CUT SHORT. Both lists keep the order the plugins would have run in.
    const { [CALL_DEADLINE_KEY]: deadline, ...opts } = optsIn || {};
    const hasDeadline = Number.isFinite(deadline);
    // B213: ONE CLOCK DECIDES. A running plugin's wall is a timer on libuv's loop clock,
    // and it can fire while Date.now() still reads a millisecond before the deadline; the gate below then started the next
    // plugin, which the wall cut at once. Set when the DEADLINE's own timer fires (not a plugin's shorter budget, not a
    // plugin reporting its own timeout); the gate reads it beside the clock.
    let deadlineFired = false;
    const notStarted = [];
    const cutShort = [];
    // Shared context flows through all plugins (+ OUI helpers injected)
    const ctx = withBaseContext({
      host,
      hostUp: false,
      tcpOpen: new Set(),
      udpOpen: new Set(),
      // guessedOs / pingOs / arpOs will be filled as plugins run
      // ⚠️ WHAT EACH UPSTREAM ACTUALLY DID, so a LATE plugin can tell "scanned, nothing open"
      // from "never scanned". Emptiness of `tcpOpen` is NOT that signal — it is the same value
      // for both, which is why a consumer computing posture from `openPorts.length` emitted
      // `Good segmentation` over a port scanner that had TIMED OUT, and the cross-run delta then
      // reported a real exposure as RESOLVED.
      //
      // THREE STATES, and the third is ABSENCE: an entry reading `ran` means the surface was
      // measured (an empty result is then genuinely empty); an entry reading `timeout` / `error`
      // / `skipped` means requested and NOT measured, which is an evidence gap; NO ENTRY means
      // the plugin was never requested in this run, which is not a gap at all — the surface was
      // never in scope here, and the cross-run case is already `plugin-not-run` in the delta.
      pluginRunStatus: new Map(),
    });

    // Sort by priority (stable)
    const toRun = selection
      .filter((p) => !isConcluder(p))
      .sort((a, b) => getPriority(a) - getPriority(b));

    const outputs = [];
    const manifest = [];

    for (const mod of toRun) {
      if (!shouldRunPlugin(mod, ctx)) {
        vlog(`Skipping ${mod.name} (priority ${getPriority(mod)}) due to unmet requirements.`);
        manifest.push({
          id: String(mod.id || ''),
          name: mod.name || 'Plugin',
          status: 'skipped',
          reason: describeSkipReason(mod, ctx),
          duration_ms: 0,
        });
        // Requested and NOT measured: the same three-state map the run path writes below, so a
        // late consumer cannot read a gated-out upstream as one nobody requested (D26-3).
        ctx.pluginRunStatus.set(String(mod.id || ''), 'skipped');
        continue;
      }

      if (!this._hasCapabilities(mod, opts?.capabilities)) {
        vlog(`Skipping ${mod.name} (priority ${getPriority(mod)}) due to missing capabilities: ${mod.requiredCapabilities?.join(',')}`);
        manifest.push({
          id: String(mod.id || ''),
          name: mod.name || 'Plugin',
          status: 'skipped',
          reason: `missing capabilities: ${(mod.requiredCapabilities || []).join(',')}`,
          duration_ms: 0,
        });
        ctx.pluginRunStatus.set(String(mod.id || ''), 'skipped');
        continue;
      }

      // The deadline, checked where a plugin would START: one gated out above would not have run regardless.
      let runOpts = opts;
      let shortened = false;
      let callHooks = {};
      if (hasDeadline) {
        const remaining = deadline - Date.now();
        if (deadlineFired || remaining <= 0) {
          manifest.push({ id: String(mod.id || ''), name: mod.name || 'Plugin', status: 'timeout',
            reason: SCAN_HOST_NOT_STARTED_REASON, duration_ms: 0 });
          ctx.pluginRunStatus.set(String(mod.id || ''), 'timeout');
          notStarted.push(String(mod.id || ''));
          continue;
        }
        const own = Number(opts[PLUGIN_WALL_KEY]);
        const wall = Number.isFinite(own) && own > 0 ? Math.min(own, remaining) : remaining;
        const timerMs = resolvePluginTimeoutMs(mod, wall);   // the number callPlugin races
        shortened = timerMs < resolvePluginTimeoutMs(mod, opts[PLUGIN_WALL_KEY]);
        runOpts = { ...opts, [PLUGIN_WALL_KEY]: wall };
        // The raced timer is min(declared budget, caller's wall, remaining): it is the deadline's own timer only when it
        // EQUALS what is left — a shorter budget or a shorter caller wall firing leaves the deadline unreached.
        if (timerMs === remaining) callHooks = { onTimeout: () => { deadlineFired = true; } };
      }

      vlog(`Running ${mod.name} (priority ${getPriority(mod)}) on ${host}`);
      // **FIX**: pass prior outputs into OS Detector via callPlugin(..., priorOutputs)
      // **N.27 FIX**: forward CLI-derived opts (ports, etc.) so plugins can honor CLI flags
      const startMs = Date.now();
      const wrappedRuns = await callPlugin(mod, host, ctx, outputs, runOpts, callHooks);
      const duration_ms = Date.now() - startMs;

      // Determine manifest status from the plugin results. A gate-skip envelope
      // ({ up:false, skipped:true, ... }) carries neither `timedOut` nor `error`,
      // so classify it as 'skipped' (not 'ran') iff nothing actually ran and there
      // was no timeout/error — otherwise a self-skipped plugin would be miscounted
      // as audited. Timeout/error still win over a skip; a skip+real-run mix is 'ran'.
      let status = 'ran';
      let reason = null;
      let sawRealRun = false;
      let skipReason = null;
      for (const wrapped of wrappedRuns) {
        if (wrapped.result?.timedOut) {
          status = 'timeout';
          reason = wrapped.result.error || `timed out after ${resolvePluginTimeoutMs(mod, runOpts && runOpts[PLUGIN_WALL_KEY])}ms`;
        } else if (wrapped.result?.error && status !== 'timeout') {
          status = 'error';
          reason = wrapped.result.error;
        } else if (wrapped.result?.skipped === true) {
          skipReason = wrapped.result.reason || wrapped.result.skipReason || 'skipped by plugin gate';
        } else {
          sawRealRun = true;
        }
      }
      if (status === 'ran' && skipReason != null && !sawRealRun) {
        status = 'skipped';
        reason = skipReason;
      }

      manifest.push({
        id: String(mod.id || ''),
        name: mod.name || 'Plugin',
        status,
        reason,
        duration_ms,
      });
      if (shortened && status === 'timeout') cutShort.push(String(mod.id || ''));
      // Recorded from the SAME `status` the manifest reports, so the context and the run record
      // cannot disagree about what an upstream did — a second derivation is a second thing to rot.
      ctx.pluginRunStatus.set(String(mod.id || ''), status);

      for (const wrapped of wrappedRuns) {
        vlog(`${mod.name} Result:`, JSON.stringify(wrapped, null, 2));
        outputs.push(wrapped);
        try {
          updateContextFromResult(mod, wrapped.result, ctx, String(wrapped?.id || wrapped?.name));
        } catch (e) {
          vlog(`Context update failed for ${mod.name}:`, e?.message || e);
        }
      }
    }

    return { ctx, results: outputs, manifest, ...(hasDeadline ? { callWall: { notStarted, cutShort } } : {}) };
  }

  /**
   * Backward-compat run signatures:
   *  A) run(host, spec='all', opts={})
   *  B) run(host, { plugins:'all', orchestrate?, ...opts })
   *
   * Default: if any selected plugin exports priority/requirements,
   * we use the orchestrated path unless opts.orchestrate === false.
   */
  async run(host, specOrOptions = "all", maybeOpts = {}) {
    let selection;
    let opts;

    let rawSpec;
    if (specOrOptions && typeof specOrOptions === "object" && !Array.isArray(specOrOptions)) {
      const { plugins = "all", ...rest } = specOrOptions;
      rawSpec = plugins;
      selection = this._resolveSelection(plugins);
      opts = rest;
    } else {
      rawSpec = specOrOptions;
      selection = this._resolveSelection(specOrOptions);
      opts = maybeOpts || {};
    }

    // BUG2(b): tag the host kind so plugins + the EE cloud gate can honor the
    // "--host is the sole cloud-intent signal" contract as defense-in-depth
    // (alongside the network-host exclusion below). Cloned so the caller's opts
    // object — shared across concurrent hosts in the CLI multi-host path — is
    // never mutated; hostKind stays a scalar string so the shallow opts spread
    // in callPlugin (:152) / _runOne (:517) forwards it verbatim to every plugin.
    opts = {
      ...opts,
      hostKind: isCloudSentinelHost(host) ? `cloud:${String(host).trim().toLowerCase()}` : 'network',
    };
    // The call's deadline is the manager's alone: taken off `opts` here, so no path below forwards it to a plugin, and
    // handed only to the orchestrated runner, the path scan_host takes. (The legacy path — no plugin declares a priority
    // or requirements — runs without it.)
    const { [CALL_DEADLINE_KEY]: callDeadline, ...withoutDeadline } = opts;
    opts = withoutDeadline;

    // Sentinel-host scoping: on --host aws|gcp|azure with the implicit `all`,
    // run only that cloud's plugins; skip other clouds + non-cloud plugins.
    const scope = scopeSelectionForHost(selection, host, rawSpec);
    if (scope.scoped) {
      selection = scope.selected;
      if (scope.selected.length === 0) {
        console.error(
          `WARNING: --host '${scope.provider}' matched 0 ${scope.provider.toUpperCase()} plugins — ` +
          `NOTHING was audited. Ensure the ${scope.provider.toUpperCase()} plugins are installed and ` +
          `licensed (an empty result is NOT a clean pass).`,
        );
      } else if (scope.skipped.length) {
        console.error(
          `Cloud host '${scope.provider}' → running ${scope.selected.length} ` +
          `${scope.provider.toUpperCase()} plugin(s); skipping ${scope.skipped.length} ` +
          `non-${scope.provider} plugin(s) not applicable to this host ` +
          `(other-cloud plugins run on their own --host pass; non-cloud plugins need a network host/CIDR).`,
        );
      }
    }

    // BUG2(b): a cloud auditor (any plugin with a `cloudProvider` tag) runs IFF
    // the host is ITS sentinel — the symmetric inverse of the sentinel scoping
    // above. Fires for the implicit `all` AND an explicit `--plugins 1020`
    // selection: a network scan must NEVER audit a cloud estate (even with cloud
    // creds in the env), and a `--host gcp` scan must not run an explicitly-listed
    // AWS auditor. '--host' is the sole cloud-intent signal — no escape hatch.
    const netScope = excludeMismatchedCloudPlugins(selection, host);
    // review fold R-5: excluded cloud plugins are removed from `selection` before
    // dispatch, so without a manifest entry they leave no machine-readable trace
    // in pm.run()'s result. (The requirements/capability skip classes DO push a
    // manifest entry; the sentinel-scope skip at :812 does not — a separate
    // pre-existing gap, not addressed here.) A `skipped` entry surfaces the
    // exclusion to MCP scan_host responses + pm.run() library consumers (the CLI
    // does not currently render the manifest). One entry per excluded plugin.
    const cloudSkipManifest = netScope.skipped.map((p) => ({
      id: String(p?.id || ''),
      name: p?.name || 'Plugin',
      status: 'skipped',
      reason: `${p?.cloudProvider || 'cloud'} cloud auditor requires --host ${p?.cloudProvider || 'aws|gcp|azure'} ` +
        `(host '${host}' is ${netScope.sentinel ? `the '${netScope.sentinel}' cloud` : 'a network target'})`,
      duration_ms: 0,
    }));
    if (netScope.excludedCloud && netScope.skipped.length) {
      selection = netScope.selected;
      const ids = netScope.skipped.map((p) => p?.id ?? '?').join(', ');
      if (netScope.sentinel) {
        // foreign-cloud plugin explicitly selected on a mismatched sentinel host
        const foreign = [...new Set(netScope.skipped.map((p) => p?.cloudProvider).filter(Boolean))].join('/');
        console.error(
          `Host '${host}' is the '${netScope.sentinel}' cloud → skipping ${netScope.skipped.length} ` +
          `non-${netScope.sentinel} cloud auditor(s) [${ids}] (${foreign} auditors require --host ${foreign}). ` +
          `A cloud auditor runs only on its own sentinel host — '--host' is the sole cloud-scan trigger.`,
        );
      } else {
        console.error(
          `Host '${host}' is a network target → skipping ${netScope.skipped.length} cloud auditor(s) ` +
          `[${ids}]: cloud plugins require a cloud sentinel host (--host aws|gcp|azure). ` +
          `Credentials in the environment are a capability, not an intent signal — '--host' is the ` +
          `sole cloud-scan trigger. (To audit a cloud, run e.g. \`--host aws\`.)`,
        );
      }
      // review fold 4: if the exclusion emptied the selection, say so loudly — an
      // empty result is NOT a clean pass (mirrors the sentinel zero-match warning).
      if (selection.length === 0) {
        console.error(
          `WARNING: after excluding cloud auditors for host '${host}', ZERO plugins remain — ` +
          `NOTHING was audited (an empty result is NOT a clean pass). To audit a cloud, use --host aws|gcp|azure.`,
        );
      }
    }

    // Decide execution mode
    const anyOrchestratedSignals = selection.some((p) => p?.priority != null || p?.requirements != null);
    const orchestrate = opts.orchestrate !== false && anyOrchestratedSignals;

    let results = [];
    let manifest = [];
    // R-5: surface excluded cloud auditors as skipped manifest entries (before
    // the dispatched plugins), so the exclusion is machine-visible, not stderr-only.
    if (cloudSkipManifest.length) manifest.push(...cloudSkipManifest);
    let callWall;
    if (orchestrate) {
      const orch = await this._runOrchestrated(host, selection,
        Number.isFinite(callDeadline) ? { ...opts, [CALL_DEADLINE_KEY]: callDeadline } : opts);
      results = orch.results;
      manifest = manifest.concat(orch.manifest);
      callWall = orch.callWall;
    } else {
      // Legacy path: simple run across ports for each plugin (except concluder)
      const toRun = selection.filter((p) => !isConcluder(p));
      for (const plugin of toRun) {
        const startMs = Date.now();
        // Ensure legacy path also gets OUI helpers
        const arr = await this._runAcrossPorts(plugin, host, { ...opts, context: withBaseContext(opts?.context || {}) });
        const duration_ms = Date.now() - startMs;
        let status = 'ran';
        let reason = null;
        for (const r of arr) {
          results.push(r);
          if (r.result?.timedOut) {
            status = 'timeout';
            reason = r.result.error || 'timed out';
          } else if (r.result?.error && status !== 'timeout') {
            status = 'error';
            reason = r.result.error;
          }
        }
        manifest.push({
          id: String(plugin.id || ''),
          name: plugin.name || 'Plugin',
          status,
          reason,
          duration_ms,
        });
      }
    }

    const coalesceSamePlugin = false;
    let resultsForConcluder = results;

    if (coalesceSamePlugin) {
      const byId = new Map();
      for (const r of results) {
        const key = r.id;
        if (!byId.has(key)) byId.set(key, []);
        byId.get(key).push(r);
      }
      resultsForConcluder = [...byId.values()].map((arr) => {
        return arr.length === 1
          ? arr[0]
          : mergeResultObjects({ id: arr[0].id, name: arr[0].name }, arr);
      });
    }

    const conclusion = await this.runConcluder(resultsForConcluder, host);

    return {
      host,
      results,
      conclusion,
      manifest: this._stampProducedBy(manifest),
      // Only when the caller set a deadline (scan_host); every other caller's result keeps its shape.
      ...(callWall ? { callWall } : {}),
      ai: null,
      ai_meta: null,
      ai_error: null,
      ai_out_path: null,
    };
  }

  /**
   * Concurrent executor for cloud plugins. Mirrors _runOrchestrated's per-plugin
   * logic (requirements + capability skip checks, callPlugin, manifest status)
   * but runs with bounded parallelism and a per-run timeout — cloud plugins are
   * independent (no sequential context chain), so each gets its OWN base ctx and
   * there is no shared-mutation race. Returns { results, manifest } in plugin order.
   */
  async _runCloudPluginsParallel(selected, host, opts = {}) {
    const concurrency = Number(process.env.CLOUD_SCAN_CONCURRENCY) || 20;
    const rawTimeout = Number(process.env.CLOUD_PLUGIN_TIMEOUT_MS);
    const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? rawTimeout : 25000;
    const toRun = selected.filter((p) => !isConcluder(p));

    const entries = await mapLimit(toRun, concurrency, async (mod) => {
      try {
        const ctx = withBaseContext({ host, hostUp: false, tcpOpen: new Set(), udpOpen: new Set() });
        if (!shouldRunPlugin(mod, ctx)) {
          return { manifest: { id: String(mod.id || ''), name: mod.name || 'Plugin', status: 'skipped', reason: describeSkipReason(mod, ctx), duration_ms: 0 }, outputs: [] };
        }
        if (!this._hasCapabilities(mod, opts?.capabilities)) {
          return { manifest: { id: String(mod.id || ''), name: mod.name || 'Plugin', status: 'skipped', reason: `missing capabilities: ${(mod.requiredCapabilities || []).join(',')}`, duration_ms: 0 }, outputs: [] };
        }
        const startMs = Date.now();
        // BUG2(b) fold B: thread hostKind on the MCP/cloud-parallel path too, so
        // the defense-in-depth signal is present on EVERY cloud dispatch route
        // (selection here is already scoped to each plugin's cloudProvider).
        const cloudHostKind = mod.cloudProvider ? `cloud:${mod.cloudProvider}` : opts.hostKind;
        const wrappedRuns = await callPlugin(mod, host, ctx, [], { ...opts, [PLUGIN_WALL_KEY]: timeoutMs, hostKind: cloudHostKind });
        const duration_ms = Date.now() - startMs;
        // Same classifier as _runOrchestrated: a gate-skip envelope
        // ({ up:false, skipped:true, ... }) → 'skipped' (not 'ran') iff nothing ran
        // and there was no timeout/error, so a self-skipped cloud is not counted as
        // audited (auditedProviders derives from status==='ran' at :1034).
        // NB: the `!sawRealRun` term is defensive-only on this path — cloud plugins
        // are runStrategy:'single' (one wrappedRun), so a skip+real-run MIX cannot
        // arise here (unlike the multi-port network path in _runOrchestrated, which
        // has the mutation-pinned mix test). Kept for uniformity with that classifier.
        let status = 'ran';
        let reason = null;
        let sawRealRun = false;
        let skipReason = null;
        for (const w of wrappedRuns) {
          if (w.result?.timedOut) { status = 'timeout'; reason = w.result.error || `timed out after ${resolvePluginTimeoutMs(mod, timeoutMs)}ms`; }
          else if (w.result?.error && status !== 'timeout') { status = 'error'; reason = w.result.error; }
          else if (w.result?.skipped === true) { skipReason = w.result.reason || w.result.skipReason || 'skipped by plugin gate'; }
          else { sawRealRun = true; }
        }
        if (status === 'ran' && skipReason != null && !sawRealRun) { status = 'skipped'; reason = skipReason; }
        return { manifest: { id: String(mod.id || ''), name: mod.name || 'Plugin', status, reason, duration_ms }, outputs: wrappedRuns };
      } catch (err) {
        return { manifest: { id: String(mod.id || ''), name: mod.name || 'Plugin', status: 'error', reason: String(err?.message || err), duration_ms: 0 }, outputs: [] };
      }
    });

    return { results: entries.flatMap((e) => e.outputs), manifest: entries.map((e) => e.manifest) };
  }

  /**
   * Cloud-account audit: scope the plugin run to the union of the given cloud
   * providers (by each plugin's `cloudProvider` field), with no network host.
   * Sibling of run() that scopes by provider-set instead of by sentinel host,
   * then reuses the same orchestrate + conclude path. Returns the run()-shaped
   * output. The cloud plugins ignore `host`; the synthetic label just identifies
   * the report. An empty selection returns an empty result (surfaced as a note
   * by the caller) rather than a silent clean.
   *
   * @param {string[]} providers  e.g. ['aws'] or ['aws','azure']
   * @param {object} [opts]
   */
  /** Each row of a plugin loaded from a file gains `producedBy` (see PRODUCED_BY); a row with no known package is unchanged. */
  _stampProducedBy(manifest) {
    const byId = new Map((this.plugins || []).map((p) => [String(p.id), PRODUCED_BY.get(p) ?? null]));
    return (manifest || []).map((row) => {
      const by = byId.get(String(row?.id));
      return by ? { ...row, producedBy: by } : row;
    });
  }

  async runCloud(providers, opts = {}) {
    const reqProviders = (providers || []).map((p) => String(p).trim().toLowerCase());
    const host = `cloud:${reqProviders.join('+') || 'none'}`;
    const all = this.plugins.slice();
    const { selected } = scopeSelectionForProviders(all, reqProviders);

    // Seed per-provider accounting for EVERY requested provider, so a provider
    // with zero plugins is visible (available:0), not just silently absent.
    const providerStatus = {};
    for (const p of reqProviders) providerStatus[p] = { available: 0, ran: 0, skipped: 0, errored: 0 };

    if (selected.length === 0) {
      // Parity with the sentinel-host path in run(): an empty scope is NOT a clean pass.
      console.error(
        `WARNING: scan_cloud scope [${reqProviders.join(', ') || '(none)'}] matched 0 cloud plugins — ` +
        `NOTHING was audited (an empty result is NOT a clean pass).`,
      );
      return { host, results: [], conclusion: null, manifest: [], providerStatus, auditedProviders: [],
               ai: null, ai_meta: null, ai_error: null, ai_out_path: null };
    }

    const orch = await this._runCloudPluginsParallel(selected, host, opts);
    const conclusion = await this.runConcluder(orch.results);

    // Per-provider effectiveness from the manifest (ids match the selected set).
    const manifestById = new Map((orch.manifest || []).map((m) => [String(m.id), m]));
    for (const p of selected) {
      const prov = p.cloudProvider;
      if (!providerStatus[prov]) providerStatus[prov] = { available: 0, ran: 0, skipped: 0, errored: 0 };
      providerStatus[prov].available++;
      const m = manifestById.get(String(p.id));
      if (m && m.status === 'ran') providerStatus[prov].ran++;
      else if (m && m.status === 'skipped') providerStatus[prov].skipped++;
      else providerStatus[prov].errored++;
    }
    const auditedProviders = Object.keys(providerStatus).filter((p) => providerStatus[p].ran > 0);

    return { host, results: orch.results, conclusion, manifest: this._stampProducedBy(orch.manifest), providerStatus, auditedProviders,
             ai: null, ai_meta: null, ai_error: null, ai_out_path: null };
  }
}

export default PluginManager;
