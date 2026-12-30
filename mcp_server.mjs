#!/usr/bin/env node
// mcp_server.mjs
// MCP (Model Context Protocol) server for nsauditor plugin manager.
// Exposes scan, probe, vulnerability lookup, and plugin listing tools.
//
// Usage:
//   node mcp_server.mjs          — starts stdio transport
//   import { createServer, toolHandlers } from './mcp_server.mjs'  — for testing

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { responseDigest, requestDigest, RECEIPT_MARKER } from './utils/mcp_call_digest.mjs';
import { appendFile, mkdir, chmod } from 'node:fs/promises';

const __dirname = dirname(fileURLToPath(import.meta.url));
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { resolveAndValidateAll, classifyAddress, canonicalIp, allowAllHosts } from './utils/net_validation.mjs';
import { runPinned } from './utils/scan_pin.mjs';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { buildRegionIntent } from './utils/region_intent.mjs';
import { excludeMismatchedCloudPlugins, isCloudSentinelHost } from './utils/sentinel_scope.mjs';
import { getTierFromEnv, loadLicense } from './utils/license.mjs';
import { resolveCapabilities } from './utils/capabilities.mjs';
import { buildMarkdownReport, SCAN_HOST_WALL_NOTE } from './utils/report_md.mjs';
import { summarizeCloudFindings, renderCloudFindingsMarkdown, describeFinding, RESOURCE_KEYS } from './utils/cloud_finding_summary.mjs';
import { authorizeMcpServerStartup, getMcpAuthKeyAge, getRotationWarningDays, reportMcpAuthSource } from './utils/mcp_auth.mjs';
import _nodeFs from 'node:fs';
import _nodePath from 'node:path';

const _require = createRequire(import.meta.url);
const { version: TOOL_VERSION } = _require('./package.json');

// ---------------------------------------------------------------------------
// License tier & capability resolution (module-level, overridable for tests)
// ---------------------------------------------------------------------------

// Module-level: prefix-based tier for immediate use. loadLicense() runs async
// at server startup (below) and upgrades _tier to the cryptographically verified value.
let _tier = getTierFromEnv();
let _capabilities = resolveCapabilities(_tier);

/**
 * @internal Test-only. Override tier without touching env vars.
 */
export function _setTier(tier) {
  if (process.env.NODE_ENV === 'production') throw new Error('_setTier is test-only and disabled in production');
  _tier = tier ?? getTierFromEnv();
  _capabilities = resolveCapabilities(_tier);
}

/** @internal Test-only. Returns the Pro-gate denial object (or null if allowed). `opts.resolveEE` replaces the resolver. */
export function _requireProCapability(toolName, opts) {
  if (process.env.NODE_ENV === 'production') throw new Error('_requireProCapability is test-only and disabled in production');
  return requireProCapability(toolName, opts);
}

/** @internal Test-only. Returns the Enterprise-gate denial object (or null if allowed). `opts.resolveEE` replaces the resolver. */
export function _requireEnterpriseCapability(toolName, opts) {
  if (process.env.NODE_ENV === 'production') throw new Error('_requireEnterpriseCapability is test-only and disabled in production');
  return requireEnterpriseCapability(toolName, opts);
}

/**
 * The tools this caller can use now, for a denial to name (B97, B98). DERIVED from the same gates the dispatcher applies
 * — Pro adds probe_service and get_vulnerabilities — and from whether Enterprise resolves, since compliance_matrix reads
 * the framework maps Enterprise ships and throws without them. It used to be one constant, "CE tools available:
 * scan_host, list_plugins, compliance_matrix", so a Pro caller denied an Enterprise tool never learned it held the Pro
 * tools, and a Community-only install was told compliance_matrix was available where it throws.
 */
function toolsAvailableLine({ resolveEE = _defaultResolveEE } = {}) {
  const tools = ['scan_host', 'list_plugins'];
  if (_capabilities.proMCP) tools.push('probe_service', 'get_vulnerabilities');
  try { resolveEE(); tools.push('compliance_matrix'); } catch { /* Enterprise not installed: the matrix is not available */ }
  return `**Tools available to you now:** ${tools.join(', ')}`;
}

function requireProCapability(toolName, opts) {
  if (_capabilities.proMCP) return null; // Pro/Enterprise: allow
  return {
    content: [{
      type: 'text',
      text: `🔒 **${toolName}** requires a Pro license.\n\nView Pro/Enterprise pricing at https://www.nsauditor.com/ai/pricing/\n\n${toolsAvailableLine(opts)}`,
    }],
    isError: true,
  };
}

export function requireEnterpriseCapability(toolName, opts) {
  if (_capabilities.enterpriseMCP) return null; // Enterprise: allow
  return {
    content: [{
      type: 'text',
      text: `🔒 **${toolName}** (cloud account auditing) requires an Enterprise license.\n\nView Enterprise pricing at https://www.nsauditor.com/ai/pricing/\n\n${toolsAvailableLine(opts)}`,
    }],
    isError: true,
  };
}

// ---------------------------------------------------------------------------
// Per-provider cloud-scan cache (Stage 2b). One slot per provider, last-writer-wins.
// Populated ONLY by handleScanCloud, which runs behind the Enterprise dispatch gate.
// ---------------------------------------------------------------------------

const _cloudScanCache = new Map();   // provider -> { scanId, ts, args, results }
let _scanIdCounter = 0;
export function _nextScanId() { return `scan-${++_scanIdCounter}`; }
export function _putCloudScan(provider, slot) { _cloudScanCache.set(provider, slot); }
export function _getCloudScan(provider) { return _cloudScanCache.get(provider) || null; }
export function _resetCloudScanCache() { _cloudScanCache.clear(); _scanIdCounter = 0; }

// ---------------------------------------------------------------------------
// Lazy singletons — initialised on first use, overridable for tests
// ---------------------------------------------------------------------------

let _pluginManager = null;
let _nvdClient = null;

async function getPluginManager() {
  if (_pluginManager) return _pluginManager;
  const { default: PluginManager } = await import('./plugin_manager.mjs');
  _pluginManager = await PluginManager.create(`${__dirname}/plugins`);
  return _pluginManager;
}

async function getNvdClient() {
  if (_nvdClient) return _nvdClient;
  const { createNvdClient } = await import('./utils/nvd_client.mjs');
  _nvdClient = createNvdClient();
  return _nvdClient;
}

/** Allow tests to inject mocks without touching the real modules. */
export function _setPluginManager(pm) {
  if (process.env.NODE_ENV === 'production') throw new Error('_setPluginManager is test-only and disabled in production');
  _pluginManager = pm;
}
export function _setNvdClient(client) {
  if (process.env.NODE_ENV === 'production') throw new Error('_setNvdClient is test-only and disabled in production');
  _nvdClient = client;
}

let _validateHostFn = validateHostPinned;
export function _setValidateHost(fn) {
  if (process.env.NODE_ENV === 'production') throw new Error('_setValidateHost is test-only and disabled in production');
  _validateHostFn = fn ?? validateHostPinned;
}

/** A seam may return the bare NAME (older tests) or `{ name, answers }`; a bare name scans unpinned. */
async function checkedTarget(raw) {
  const v = await _validateHostFn(raw);
  return typeof v === 'string' ? { name: v, answers: null } : { name: v.name, answers: v.answers ?? null };
}

/**
 * Build a RegionIntent for the MCP scan_cloud `regions` argument.
 *
 * DEFAULT: omitting `regions` (undefined/null) returns null — no region intent,
 * the same state as the CLI with no --aws-region. The plugins that take their
 * region from the client fall back to the server-configured AWS_REGION
 * (single-region or env-driven); the auditors that enumerate their own region
 * list (1040's trail discovery, 1200, 1210) still attempt every enabled region.
 * A list or ["all"] is followed by every region-scoped check except 1040's
 * CloudWatch-alarm and AWS Config checks and 1110's KMS reads. ["all"] is never
 * implied — fanning every check out could blow Claude Desktop's tool timeout.
 *
 * @param {string[]|undefined|null} regions  Tool arg value
 * @returns {{ kind: 'all'|'list', explicit: true }|null}
 */
export function buildScanCloudRegionIntent(regions) {
  if (regions === undefined || regions === null) return null; // no intent (see above)
  if (!Array.isArray(regions)) throw new Error('regions must be an array of region codes or ["all"]');
  if (regions.length === 1 && String(regions[0]).trim().toLowerCase() === 'all') return buildRegionIntent('all');
  return buildRegionIntent(regions.join(','));
}

// ---------------------------------------------------------------------------
// Per-call cryptographic sentinel (CE 0.1.36 — Thread L Phase 2)
// ---------------------------------------------------------------------------
//
// Why this exists: even after CE 0.1.34 embedded the resolved tier and CE 0.1.35
// added a CLI provenance footer, Claude Desktop was empirically observed
// (operator session, 2026-05-09) fabricating list_plugins responses
// WITHOUT routing to this server (per-server log: 0 tools/call entries
// while other configured MCP servers received 50+ in the same session).
// A fabricated response can copy any text it has seen — including version
// numbers from the CLI footer. The only thing it cannot copy is a
// random UUID generated server-side AT THE MOMENT of the call.
//
// Each tool invocation gets a fresh UUID. The UUID is:
//   1. Embedded in the response text (Claude cannot omit; it's the payload)
//   2. Persisted to ~/.nsauditor/mcp-calls.log (append-only, mode 0600)
//
// Customer verification: save the response (footer included) and run
//   nsauditor-ai mcp verify-call <uuid> --response <file>
// The id alone proves only that this server issued it once — an AI client that has seen an earlier response can paste
// a real id under a fabricated one. So the server also logs a digest of each response BODY (utils/mcp_call_digest.mjs),
// and verify-call recomputes it from the saved text (1.3.0 (s6)). See cli.mjs `verify-call`.
const MCP_CALL_LOG_PATH = join(homedir(), '.nsauditor', 'mcp-calls.log');

async function recordToolCall(toolName) {
  const callId = randomUUID();
  const ts = new Date().toISOString();
  // Best-effort: a log-write failure must not break the customer's tool
  // call. Verification will simply fail-closed (UUID-not-found → treat as
  // unverifiable rather than as proof-of-fake).
  try {
    await mkdir(dirname(MCP_CALL_LOG_PATH), { recursive: true });
    const line = JSON.stringify({ call_id: callId, tool: toolName, ts }) + '\n';
    await appendFile(MCP_CALL_LOG_PATH, line, { encoding: 'utf8' });
    // Tighten on first write; chmod is idempotent so cheap to repeat.
    try { await chmod(MCP_CALL_LOG_PATH, 0o600); } catch { /* non-fatal on Windows */ }
  } catch (err) {
    process.stderr.write(`[nsauditor-mcp] call-log write failed: ${err.message}\n`);
  }
  return callId;
}

// ── An opt-in local copy of each response (NSA_MCP_RESPONSE_DIR) ─────────────────────────────────────────────────────
// verify-call needs the WHOLE response, and a client may show a long one truncated (Claude Desktop does, in the app and
// in the browser view), while the call log holds a digest, never the bytes. With NSA_MCP_RESPONSE_DIR set to an absolute
// directory, each response is written there as `<call_id>.txt`, exactly as returned. OFF unless set: the files hold scan
// results, and nothing here removes them. The footer says a copy was saved only when it was — the line is composed into
// the text BEFORE the write, so the file and the returned text are the same bytes — and it names no path, because the
// response goes to the AI client and a path carries the user's home directory name. The digest covers the body only,
// so verify-call reads a saved copy as it reads any other.

/** The footer line, present exactly when the file exists. */
export const MCP_RESPONSE_SAVED_LINE = (callId) =>
  `A copy of this response was saved as ${callId}.txt, and its request as ${callId}.request.json, in the directory NSA_MCP_RESPONSE_DIR names.`;

/** The directory responses are saved to, or null when saving is off. A relative path is refused: the server's working
 *  directory under a desktop client is not one the operator chose. Read on every call, so a test can toggle it. */
function _responseDir() {
  const v = process.env.NSA_MCP_RESPONSE_DIR;
  if (v == null || String(v).trim() === '') return null;
  const d = String(v).trim();
  if (!_nodePath.isAbsolute(d)) {
    process.stderr.write('[nsauditor-mcp] NSA_MCP_RESPONSE_DIR is not an absolute path; this response was not saved.\n');
    return null;
  }
  return d;
}

/**
 * Write one response to `<dir>/<callId>.txt`. A missing directory is created 0700; an existing one — a symlinked one
 * included, which is the operator's choice — is used as it is. The file is created 0600 with O_EXCL ('wx'), so an
 * existing file is never overwritten and a link planted at that name is never followed. A write that fails after the
 * open removes what it wrote, so no partial copy stands beside a footer that does not mention it. Never throws.
 */
export function _persistResponse(dir, callId, text) {
  const file = _nodePath.join(dir, `${callId}.txt`);
  let fd = null;
  try {
    if (!_nodeFs.existsSync(dir)) _nodeFs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = _nodeFs.openSync(file, 'wx', 0o600);
    _nodeFs.writeSync(fd, text);
    _nodeFs.closeSync(fd);
    return { saved: true };
  } catch (err) {
    if (fd != null) {
      try { _nodeFs.closeSync(fd); } catch { /* already closed */ }
      try { _nodeFs.unlinkSync(file); } catch { /* nothing to remove */ }
    }
    process.stderr.write(`[nsauditor-mcp] this response was not saved to NSA_MCP_RESPONSE_DIR (${(err && (err.code || err.message)) || 'error'}).\n`);
    return { saved: false };
  }
}

// A response is half a record: a client may show no request for a call (Claude Desktop 3.x shows none for scan_cloud)
// and no log holds the arguments. So the request is saved beside the response, as `<call_id>.request.json` — the
// call's tool and arguments exactly as received — under the same rules, and BOTH OR NEITHER: the request is written
// first, the response second, and if either fails both are removed, so the footer line is present exactly when both
// files exist. The digest the call log keeps is of the request file's bytes READ BACK after the write, never of the
// text meant to be written: the record is the file.
let _requestBytes = (t) => t;
/** Test seam: transform the request text at the write, to prove the digest follows the file. null restores. */
export function _setRequestBytesSeam(fn) { _requestBytes = typeof fn === 'function' ? fn : ((t) => t); }

function _requestText(callId, request) {
  return JSON.stringify({ call_id: callId, tool: request?.tool ?? null, arguments: request?.arguments ?? {} }, null, 2) + '\n';
}

/** Write `<callId>.request.json` then `<callId>.txt`, both or neither. Returns { saved, requestDigest }. Never throws. */
export function _persistCall(dir, callId, responseText, requestText) {
  const reqFile = _nodePath.join(dir, `${callId}.request.json`);
  let fd = null;
  let wrote = false;
  try {
    if (!_nodeFs.existsSync(dir)) _nodeFs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fd = _nodeFs.openSync(reqFile, 'wx', 0o600);
    wrote = true;
    _nodeFs.writeSync(fd, typeof requestText === 'string' ? _requestBytes(requestText) : requestText);
    _nodeFs.closeSync(fd); fd = null;
    const digest = requestDigest(_nodeFs.readFileSync(reqFile));
    if (!_persistResponse(dir, callId, responseText).saved) throw new Error('the response was not saved');
    return { saved: true, requestDigest: digest };
  } catch (err) {
    if (fd != null) { try { _nodeFs.closeSync(fd); } catch { /* already closed */ } }
    if (wrote) { try { _nodeFs.unlinkSync(reqFile); } catch { /* nothing to remove */ } }
    process.stderr.write(`[nsauditor-mcp] this call was not saved to NSA_MCP_RESPONSE_DIR (${(err && (err.code || err.message)) || 'error'}).\n`);
    return { saved: false };
  }
}

function _receiptText(text, callId, savedLine) {
  return (
    `${text}\n\n${RECEIPT_MARKER}\n` +
    `call_id: ${callId}\n` +
    (savedLine ? `${savedLine}\n` : '') +
    `To check that this exact response came from this server, save the whole response (footer included)\n` +
    `to a file and run:\n` +
    `  nsauditor-ai mcp verify-call ${callId} --response <file>`
  );
}

function appendCallSentinel(text, callId, request = null) {
  // The digest of the BODY — the text the receipt is appended to — is what binds this response to its id. It is
  // logged, never printed: a digest in the footer would replay together with the id. Best-effort like the id line: a
  // failed write leaves the call verifiable only as "issued", never as a false ✓. The request digest joins it only
  // when the request file was saved: both-or-neither governs the files and the footer, never the response digest.
  const dir = _responseDir();
  let out = null;
  let reqDigest = null;
  if (dir) {
    const saved = _receiptText(text, callId, MCP_RESPONSE_SAVED_LINE(callId));
    const r = _persistCall(dir, callId, saved, _requestText(callId, request));
    if (r.saved) { out = saved; reqDigest = r.requestDigest; }
  }
  try {
    _nodeFs.appendFileSync(MCP_CALL_LOG_PATH, JSON.stringify({ call_id: callId, digest: responseDigest(text),
      ...(reqDigest ? { request_digest: reqDigest } : {}) }) + '\n', { encoding: 'utf8' });
  } catch (err) {
    process.stderr.write(`[nsauditor-mcp] call-log digest write failed: ${err.message}\n`);
  }
  return out ?? _receiptText(text, callId, null);
}

// ---------------------------------------------------------------------------
// Tool definitions (JSON Schema for input validation)
// ---------------------------------------------------------------------------

// Max findings per page — also referenced in the TOOLS inputSchema description below.
const GET_FINDINGS_MAX_LIMIT = 20;   // ~500 chars/finding -> ~10KB page (Desktop 60s budget)

// A category filter that matches nothing: the response lists what the scan holds instead. No plugin declares its
// categories, so whether a release CAN emit a name is not answerable here — the note says exactly that, and no more.
export const GET_FINDINGS_NO_MATCH_NOTE =
  'No finding in this scan matches these filters. categoriesInScan lists every category this scan holds for this '
  + 'provider. A category missing from it had no finding in this scan; that does not tell you whether this release can '
  + 'emit it.';
export const GET_FINDINGS_CATEGORIES_CAP = 100;
export const GET_FINDINGS_CATEGORIES_TRUNCATED_CLAUSE =
  `The scan holds more categories than that: categoriesInScan lists the first ${GET_FINDINGS_CATEGORIES_CAP} by name.`;

// ---------------------------------------------------------------------------
// FRAMEWORK_STEMS — the ONE CE-side name for the shipped compliance framework set.
//
// ⚠️ WHY A CE-SIDE CONSTANT AND NOT AN EE IMPORT. EE owns this set
// (`@nsasoft/nsauditor-ai-ee/utils/framework_ids.mjs` → FRAMEWORK_STEMS) and that specifier IS
// exported and resolvable — but EE is not a CE dependency at all: CE must load and serve its
// tool registry with EE absent. `TOOLS` below is built at MODULE LOAD, so importing EE here
// would make the tool REGISTRY itself conditional on an optional package, which is a strictly
// worse failure than a stale list (no tools at all, on the customers who never buy EE).
// The equality is therefore enforced where a hard EE dependency is allowed — at test time, by
// tests/framework_stem_parity.test.mjs, which holds this array in TWO-WAY equality with both
// EE's declaration and the on-disk `data/compliance/*.json` census, and which FAILS (never
// skips) when EE is unresolvable.
//
// It is declared HERE, above TOOLS, because the set had drifted into FOUR transcriptions: the
// compliance_matrix enum, the handler's validation list, this suite's own copy — and the tool
// DESCRIPTION, which is the load-bearing one. A schema enum that goes stale REJECTS a token; a
// description that goes stale silently steers an assistant's tool selection and errors nowhere.
// Everything below DERIVES from this array. Do not re-type it.
export const FRAMEWORK_STEMS = Object.freeze([
  'soc2', 'hipaa', 'nist-csf', 'pci-dss', 'iso-27001', 'cis-v8', 'gdpr', 'nist-800-171',
]);

// Exported for direct testing (the scan_cloud description is a routing surface —
// tests pin its service-coverage enumeration + contract clauses).
export const TOOLS = [
  {
    name: 'scan_host',
    description:
      'Run a full plugin scan on a host: service detection, OS fingerprinting, and'
      + ' the flags the checks leave on service records: weak SSH algorithms, SNMP default community, weak '
      + 'TLS protocols / ciphers and a self-signed certificate, the MCP server checks, and anonymous FTP login and DNS '
      + 'zone transfer only when the server\'s environment enables them (FTP_CHECK_ANON; DNS_CHECK_AXFR with '
      + 'DNS_AXFR_DOMAIN; 060\'s: DNS_AUDIT_AXFR_CHECK — all off by default). Also the HTTP probe\'s methods (006, dangerousMethods; '
      + 'methodsTested false is not tested, never "none"), TLS key-exchange / certificate facts (011, tlsInventory; '
      + 'null: not read), the NetBIOS/SMB null-session check (014, nullSessionAllowed; '
      + 'opt-in, SMB_NULL_SESSION) and the TLS-certificate (040, certAudit) and debug-endpoint (050, tribeHealth) audits. For a domain-name target the DNS-security audit (060, dnsSecurity) lands '
      + 'on a 53/udp record if found, else in the conclusion\'s evidence; an IP-address target is DECLINED '
      + '(manifest: skipped, with the reason; markdown: NOT TESTED), so DNS posture is unknown, not clean. A 040 that did not '
      + 'complete or was skipped: NOT TESTED, never clean. Opt-in checks carry '
      + 'axfrTested / anonymousLoginTested / nullSessionTested; a null result is NOT TESTED, never "refused". Enterprise\'s '
      + 'zero-trust assessment (1023) reaches the conclusion only as one score line in its evidence, not its '
      + 'per-dimension findings. It does NOT look up '
      + 'CVEs and does NOT run the Enterprise analysis agents or exploit intelligence — so zero findings here is NOT a '
      + 'statement that the host has no known vulnerabilities. For CVEs, call get_vulnerabilities (Pro) with each '
      + 'service\'s cpe where it names a concrete version; a service whose cpe is null gets no lookup, so its CVE coverage'
      + ' is unknown, not clean. The CLI scan (Enterprise package, Pro or Enterprise licence) runs the CVE mapper, the '
      + 'analysis agents and, with a KEV / EPSS store, exploit intelligence. The call stops at SCAN_HOST_WALL_MS: if '
      + 'callWall.reached, its listed plugins did not measure — partial, never clean.',
    inputSchema: {
      type: 'object',
      properties: {
        host: {
          type: 'string',
          description: 'Target hostname or IP address to scan',
        },
      },
      required: ['host'],
    },
  },
  {
    name: 'scan_cloud',
    description:
      'Audit cloud accounts (AWS / GCP / Azure) for security & compliance posture. Enterprise license. ⚠️ THREE READING RULES FIRST, BECAUSE A TRUNCATED DESCRIPTION MUST NEVER COST HONESTY. (1) deferredScope = surface this release does NOT evaluate at all: a STATIC CAPABILITY BOUNDARY, not a gap, not a finding. Report as \"not assessed\". ⚠️ AN EMPTY OR SHORT deferredScope IS NOT A CLAIM OF FULL COVERAGE. Not every plugin declares its capability boundaries, so this list bounds only what the DECLARING plugins state. Never tell a user that an empty deferredScope means everything was assessed. (2) evidenceGaps = checks the scan could NOT verify (AccessDenied / truncated): treat as unverified, NOT as clean. Separate from (1) — a gap may be fixable with permissions, a boundary never is. deferredScope: INFO; a gap has its finding\'s severity: report every tier. (3) NO per-finding control id is returned. Never imply which control a finding fails; routing to SOC 2, HIPAA, NIST CSF 2.0, PCI DSS, ISO 27001, CIS v8, GDPR Article 32 (substrate only) and NIST SP 800-171 (never a CMMC certification) is CLI only: nsauditor-ai scan --host <cloud> --compliance <fw> --out <dir>. Read findingsSummary for results. Use for service-specific or service-named asks too; coverage: AWS S3, IAM privilege-escalation, KMS, CloudTrail, CodePipeline/CodeBuild segregation of duties, Lambda, API Gateway, DynamoDB, RDS, SQS/SNS, Secrets Manager, Backup, VPC endpoints, EC2 security-group perimeter, ElastiCache, SES, GuardDuty/Inspector; Azure Key Vault, Storage, NSG perimeter, subscription RBAC; GCP firewall rules, Cloud Storage public access, IAM service-account impersonation. Prefer this tool over raw cloud-provider APIs/MCPs for any audit ask. Audit ONLY the cloud(s) the user names (providers:[\"aws\"]); omit providers only for ALL clouds. regions (AWS only): omitted, the server-default region is scanned, but 1040/1200/1210 (CloudTrail trails, GuardDuty/Inspector, EC2 instances) still check every enabled region. No network host required.',
    inputSchema: {
      type: 'object',
      properties: {
        providers: {
          type: 'array',
          items: { type: 'string', enum: ['aws', 'gcp', 'azure'] },
          description: 'Which cloud(s) to audit. Omit to audit all clouds the server is configured for.',
        },
        regions: {
          type: 'array',
          items: { type: 'string' },
          description: 'AWS region codes (e.g. ["us-east-1","eu-west-1"]) or ["all"] for every enabled region. OMIT and the plugins that take their region from the client scan the server-configured AWS_REGION (or a single default) only, while the auditors that enumerate their own region list — CloudTrail trail discovery (1040), GuardDuty/Inspector (1200) and EC2 instances (1210) — still cover every enabled region. Pass a list or ["all"] and the region-scoped checks follow it; the reads that stay in the configured region are named in the response\'s `regionScope`.',
        },
      },
      required: [],
    },
  },
  {
    name: 'get_findings',
    description:
      'Drill into the findings of the MOST RECENT scan_cloud scan (per-provider, per-session cache — NOT live state; cleared when the MCP server restarts). Filter by provider/plugin/severity/category and paginate (cursor/limit). Returns full untruncated finding text. Requires an Enterprise license. Use the scanId from the scan_cloud summary footer; if you get a "re-run scan_cloud" error the cache was cleared or superseded. When a category filter matches nothing, the response lists every category this scan holds (categoriesInScan, with totals and the plugins that emitted them): a category missing from it had no finding in this scan, which does not tell you whether the release can emit it. A scan_cloud title ending "(+N more via get_findings)" shows one of that finding\'s N+1 entries: filter here by its plugin and severity, and the row whose resource begins the title holds them all. Entries include evidence statements, not only defects; read them before counting.',
    inputSchema: { type: 'object', properties: {
      scanId: { type: 'string', description: 'scanId from the scan_cloud summary footer (optional; staleness guard).' },
      provider: { type: 'string', enum: ['aws', 'gcp', 'azure'], description: 'Which provider slot to drill (required when multiple are cached).' },
      plugin: { type: 'string', description: 'Filter to one plugin id, e.g. "1150".' },
      severity: { type: 'string', description: 'Filter: CRITICAL|HIGH|MEDIUM|LOW|INFO.' },
      category: { type: 'string', description: 'Filter to one details.category, e.g. "sqs-age-alarm-missing".' },
      cursor: { type: 'string', description: 'Pagination cursor from a previous nextCursor.' },
      limit: { type: 'number', description: `Page size (server-capped at ${GET_FINDINGS_MAX_LIMIT}).` },
    } },
  },
  {
    name: 'compliance_matrix',
    // ⚠️ THE FRAMEWORK LIST IN THIS DESCRIPTION IS DERIVED, NOT TYPED. It is the surface a model
    // reads to CHOOSE a `framework` token, so a stale list here is worse than a stale enum: the
    // enum rejects a bad token loudly, the description mis-steers tool selection silently. The
    // GDPR scoping doctrine is kept as its OWN sentence rather than a parenthetical inside the
    // list, so it survives any reordering of the stems (and so the list stays machine-readable
    // for tests/framework_stem_parity.test.mjs, which compares it to the shipped JSON census).
    description:
      'Return the SHIPPED compliance coverage matrix for a framework — how many controls are Covered, Partial and Out of Scope, with the control ids and the per-group out-of-scope reasons. ' +
      `Frameworks: ${FRAMEWORK_STEMS.join(', ')}, or "all" for the counts across every framework. ` +
      'The gdpr map is GDPR Article 32 security-of-processing substrate ONLY, never "GDPR compliance". ' +
      'ALWAYS call this tool before stating or tabulating any coverage matrix, and quote the numbers it returns verbatim. Do NOT derive a matrix from the plugin inventory, from a scan result, or from documentation — coverage is a property of the shipped framework maps, not of the plugin list, and a derived matrix will disagree with the customer\'s own report. Note that outOfScope is the FLATTENED sub-criterion count; the out-of-scope groups can be fewer than the controls they contain — count ids, not groups.',
    inputSchema: {
      type: 'object',
      properties: {
        framework: {
          type: 'string',
          enum: [...FRAMEWORK_STEMS, 'all'],
          // The count is DERIVED too. "across all seven" was a transcribed count standing beside
          // a transcribed list — two things to forget on the next framework cycle instead of none.
          description: `Which framework matrix to return. Omit or pass "all" for the counts across all ${FRAMEWORK_STEMS.length} shipped frameworks.`,
        },
      },
      required: [],
    },
  },
  {
    name: 'probe_service',
    description:
      'Run a specific plugin against a host:port combination to probe a single service. A plugin with its own port '
      + 'set does not use `port`: the TLS scanner (011) probes 443, 465, 563, 993 and 995 (or TLS_SCANNER_PORTS) '
      + 'whatever port is given. The response\'s `probe` names the ports actually probed, and says when the one '
      + 'asked for was not among them.',
    inputSchema: {
      type: 'object',
      properties: {
        host: {
          type: 'string',
          description: 'Target hostname or IP address',
        },
        port: {
          type: 'number',
          description: 'Target port number',
        },
        pluginName: {
          type: 'string',
          description: 'Plugin ID (e.g. "002") or its full name as list_plugins returns it, in any case (e.g. "SSH Scanner")',
        },
      },
      required: ['host', 'port', 'pluginName'],
    },
  },
  {
    name: 'get_vulnerabilities',
    description:
      'Look up known CVEs for a given CPE (Common Platform Enumeration) string using the NVD API. Matched by CPE name: ' +
      'NVD lists many CVEs without product data (CPE), and this lookup cannot return them, so zero results is not a ' +
      'statement that the product has no known vulnerabilities. Report the answer\'s lookup.note with it. ' +
      'Refused, with no request sent, when the server runs with NSAUDITOR_OFFLINE_ONLY=1.',
    inputSchema: {
      type: 'object',
      properties: {
        cpe: {
          type: 'string',
          description:
            'CPE 2.3 string, e.g. "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"',
        },
        maxResults: {
          type: 'number',
          description: 'Maximum number of CVE results to return (default: all)',
        },
      },
      required: ['cpe'],
    },
  },
  {
    name: 'list_plugins',
    description:
      'Return the list of available audit plugins with their IDs, names, priorities, and requirements.',
    inputSchema: {
      type: 'object',
      properties: {},
      required: [],
    },
  },
];

// ---------------------------------------------------------------------------
// Input validation (trust boundary — MCP clients are external)
// ---------------------------------------------------------------------------

/**
 * Validate host to prevent SSRF via loopback, link-local, or cloud metadata.
 *
 * A literal is classified by VALUE in any spelling (net_validation.classifyAddress); a name is
 * resolved and EVERY answer is classified — in both arms of NSA_ALLOW_ALL_HOSTS. Allow-all admits
 * private ranges only: loopback, unspecified, link-local and metadata stay refused, by literal or
 * by answer. A name that does not resolve is refused in both arms.
 *
 * PINNED SINCE EE 2.0.0 (R1b): `validateHostPinned` returns the checked answer set with the name, and the scan handlers run
 * their plugins inside `runPinned` (utils/scan_pin.mjs), so a scan connects to the addresses this check resolved — the name
 * still rides as the Host header and the TLS server name. Until 2.0.0 this returned the NAME and each plugin resolved it
 * again (DNS rebinding between the check and the scan was not caught); before 1.3.0 this comment said the resolution
 * "defeats rebinding", which it never did. `validateHost` keeps returning the name for callers that need only that.
 * @param {string} host
 * @returns {Promise<string>} normalised hostname
 */
export async function validateHost(host) {
  return (await validateHostPinned(host)).name;
}

/**
 * The check, returning what it resolved: `{ name, answers }` — `answers` the whole checked answer set in resolver order, or
 * null for a literal or a cloud sentinel (nothing to pin).
 * @param {string} host
 * @returns {Promise<{ name: string, answers: Array<{ address: string, family: 4|6 }> | null }>}
 */
export async function validateHostPinned(host) {
  const h = String(host).trim().toLowerCase();
  if (!h) throw new Error('Empty host');
  const notAllowed = () => new Error('Scanning loopback, link-local, or metadata addresses is not allowed via MCP');
  // Cheap pre-check, without a lookup, for a decimal loopback and the exact names that are loopback or metadata by
  // definition: `localhost` and its subdomains (RFC 6761) and the GCP metadata name. Every IP literal, in any spelling,
  // is the classifier's below; a NAME that merely starts like a blocked literal (0.pool.ntp.org, 127.example.test) is
  // resolved and each answer classified, as the CLI does — a prefix match on the string refused those with no lookup.
  const _isAllDigits = /^\d+$/.test(h);
  const _n = _isAllDigits && h.length <= 10 ? Number(h) : -1;
  const isDecimalLoopback = _n >= 0x7F000000 && _n <= 0x7FFFFFFF;
  const bare = h.replace(/\.$/, '');
  if (isDecimalLoopback || bare === 'localhost' || bare.endsWith('.localhost') || bare === 'metadata.google.internal') {
    throw notAllowed();
  }

  // Cloud-sentinel hosts (aws/gcp/azure) are scoping tokens, NOT DNS names — they
  // route to the cloud-scanner plugins (probe_service enforces the cloud-intent
  // gate downstream; the CLI whitelists them the same way in scanSingleHost).
  // They are never resolved (dns.lookup('aws') would be ENOTFOUND).
  if (isCloudSentinelHost(h)) return { name: h, answers: null };

  // NSA_ALLOW_ALL_HOSTS (1/true/yes/on only) admits PRIVATE ranges for local-network auditing.
  const allowPrivate = allowAllHosts();
  const cls = classifyAddress(h);
  if (cls === 'always' || (cls === 'private' && !allowPrivate)) throw notAllowed();
  // A permitted literal — nothing to resolve or pin. N2 (2.2.0): the scan is handed the canonical literal the check
  // classified, never the typed spelling, which a plugin would hand to the OS resolver to read again.
  const literal = canonicalIp(h);
  if (literal) return { name: literal, answers: null };

  let answers;
  try {
    answers = await resolveAndValidateAll(h, { allowPrivate });
  } catch (err) {
    // B216: refused BEFORE the lookup — not one host name (curl would expand `{}` / `[]` in it into names outside the pin).
    if (err?.code === 'EHOSTSYNTAX') throw new Error(`Host is not a valid host name via MCP: ${JSON.stringify(h)} — ${err.message}`);
    if (/blocked/.test(String(err && err.message))) throw notAllowed();
    throw new Error(`Host could not be resolved via MCP: ${h}`);
  }
  return { name: h, answers };
}

/** Validate port is an integer in 1-65535 range. */
function validatePort(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('port must be an integer between 1 and 65535');
  }
  return port;
}

// ---------------------------------------------------------------------------
// Tool handler implementations (exported for direct testing)
// ---------------------------------------------------------------------------

// ── scan_host's TOTAL time limit (2.1.0) ──────────────────────────────────────────────────────────────────────────
// scan_host runs a host's plugins one after another, each bounded only by its own budget, so the call takes about the
// sum of their times — 54–122 s measured on one home router. A client that ends a tool call at a fixed limit (Claude
// Desktop 3.x at about 60 s, whatever MCP_TIMEOUT says) then returns NOTHING: the server finishes and the result is
// lost. SCAN_HOST_WALL_MS bounds the CALL instead, so the client gets a DISCLOSED PARTIAL — the principle
// plugin_manager.mjs states for every wall. On by default because the default client is the one that cuts; 0 turns it
// off. The reserve is kept for the concluder, the markdown and the response.
export const SCAN_HOST_WALL_DEFAULT_MS = 50000;
export const SCAN_HOST_CALL_RESERVE_MS = 3000;
function _scanHostWallMs() {
  const v = process.env.SCAN_HOST_WALL_MS;
  if (v == null || String(v).trim() === '') return SCAN_HOST_WALL_DEFAULT_MS;
  const n = Number(v);
  if (Number.isFinite(n) && n >= 0) return n;
  process.stderr.write(`[nsauditor-mcp] SCAN_HOST_WALL_MS is not a number of milliseconds; using ${SCAN_HOST_WALL_DEFAULT_MS}.\n`);
  return SCAN_HOST_WALL_DEFAULT_MS;
}

export async function handleScanHost(args) {
  // The deadline starts HERE, before the host check and the pin, so everything this call does counts against it.
  const callStart = Date.now();
  const limitMs = _scanHostWallMs();
  if (!args?.host || typeof args.host !== 'string') {
    throw new Error('Missing required parameter: host');
  }
  const { name: host, answers } = await checkedTarget(args.host);

  const pm = await getPluginManager();
  // ⚠️ EVERY PLUGIN GETS THE OPERATOR'S OWN BUDGET HERE, DECLARED OR NOT (EE 1.1.0 build 6). The wall
  // is the effective PLUGIN_TIMEOUT_MS, passed on the manager's `pluginWallMs` carrier, which no plugin
  // ever receives. Without it a plugin's declared budget (60 s, 100 s) outranks PLUGIN_TIMEOUT_MS, so
  // an operator who set it to keep this call inside Claude Desktop's ~60 s limit would lose the
  // disclosed partial to a killed call. With it this tool's budgets are exactly what they were before
  // declarations existed; the CLI, which names no wall, gets the declarations. A plugin over the wall
  // reads `timeout` in `manifest`. (This tool used to advertise a `timeout` input it never read; it was
  // removed rather than wired, because a per-call override would have to travel on this same carrier.)
  const { PLUGIN_TIMEOUT_MS, PLUGIN_WALL_KEY, CALL_DEADLINE_KEY } = await import('./plugin_manager.mjs');
  const runOpts = { [PLUGIN_WALL_KEY]: PLUGIN_TIMEOUT_MS,
    ...(limitMs > 0 ? { [CALL_DEADLINE_KEY]: callStart + limitMs - SCAN_HOST_CALL_RESERVE_MS } : {}) };
  // R1b: the plugins connect to the addresses the check resolved (utils/scan_pin.mjs), never to a second answer.
  const output = await runPinned(answers ? { [host]: answers } : null, () => pm.run(host, 'all', runOpts));
  // On EVERY call, so its absence never needs interpreting: which plugins the limit stopped, in priority order.
  const notStarted = output.callWall?.notStarted ?? [];
  const cutShort = output.callWall?.cutShort ?? [];
  const callWall = { limitMs, reached: notStarted.length + cutShort.length > 0, notStarted, cutShort };

  // Render a Markdown summary of the scan so AI assistants get a ready-to-quote
  // report alongside the structured fields. Failure to render must not break the
  // scan response (defensive: any conclusion-shape surprise should degrade to
  // markdown=null, not error out the whole tool call).
  let markdown = null;
  try {
    if (output.conclusion) {
      markdown = buildMarkdownReport({
        host: output.host,
        conclusion: output.conclusion,
        toolVersion: TOOL_VERSION,
        // Build 4 (Gate 3-A F-1): the manifest, so an audit that did not run — 060's decline of an IP address — is said.
        manifest: output.manifest ?? [],
        callWall,
        // G-72: the plugin results, so the markdown lists the coverage gaps (without them it says they were not evaluated).
        results: output.results,
      });
    }
  } catch { /* swallow — markdown is best-effort */ }

  return {
    host: output.host,
    conclusion: output.conclusion ?? null,
    manifest: output.manifest ?? [],
    // Plugins that RAN, from the manifest — not output.results, which holds one wrapped run per port plus
    // error / timeout / gate-skip envelopes. Same count scan_cloud reports.
    pluginsRan: (output.manifest || []).filter((m) => m.status === 'ran').length,
    markdown,
    callWall,
    ...(callWall.reached ? { note: SCAN_HOST_WALL_NOTE } : {}),
  };
}

const VALID_PROVIDERS = ['aws', 'gcp', 'azure'];

/**
 * What a passed region list does NOT reach: every read each AWS plugin that RAN declares it makes in the configured
 * region anyway (`readsOutsideRegionList` — `exception`: a region-scoped read that ignores the list; `fail-open`: a
 * per-object read done there because the object's own region was unread), named by plugin. Read generically: Community
 * knows no Enterprise plugin by name. A plugin that ran with no declaration, or a malformed one, is `undeclared` — whether
 * its reads stayed in the configured region is not known, and an empty list beside it would read as if they all followed.
 */
const REGION_READ_CLASSES = new Set(['exception', 'fail-open']);
const wellFormedRead = (e) => e && typeof e === 'object' && REGION_READ_CLASSES.has(e.class)
  && ['id', 'service', 'reads', 'reason'].every((k) => typeof e[k] === 'string' && e[k].trim() !== '');
export function regionScopeOf(plugins, manifest) {
  const ran = new Set((manifest || []).filter((m) => m && m.status === 'ran').map((m) => String(m.id)));
  const readsOutsideList = [];
  const undeclared = [];
  for (const p of plugins || []) {
    if (!p || p.cloudProvider !== 'aws' || !ran.has(String(p.id))) continue;
    const list = p.readsOutsideRegionList;
    if (!Array.isArray(list) || !list.every(wellFormedRead)) { undeclared.push(String(p.id)); continue; }
    for (const e of list) {
      readsOutsideList.push({ plugin: String(p.id), id: e.id, class: e.class, service: e.service, reads: e.reads, reason: e.reason });
    }
  }
  return {
    readsOutsideList,
    undeclared,
    ...(undeclared.length ? { note: 'These AWS plugins ran but declare nothing about the regions they read (an earlier '
      + 'Enterprise release): whether any of their reads stayed in the configured region is not known.' } : {}),
  };
}

export async function handleScanCloud(args) {
  // Validate providers; default → all three.
  let providers = VALID_PROVIDERS.slice();
  if (args && args.providers != null) {
    if (!Array.isArray(args.providers)) {
      throw new Error('providers must be an array of "aws" | "gcp" | "azure"');
    }
    const requested = args.providers.map((p) => String(p).trim().toLowerCase());
    for (const p of requested) {
      if (!VALID_PROVIDERS.includes(p)) {
        throw new Error(`unknown provider '${p}' (valid: ${VALID_PROVIDERS.join(', ')})`);
      }
    }
    if (requested.length > 0) providers = requested;
  }

  // Validate regions BEFORE the scan runs so a bad region rejects cleanly.
  // buildScanCloudRegionIntent throws on unknown regions; returns null when
  // omitted (no intent: the self-enumerating auditors still attempt every region;
  // an explicit ["all"] extends the region-scoped checks).
  const awsRegionIntent = buildScanCloudRegionIntent(args && args.regions);

  const pm = await getPluginManager();

  // Save/set/restore CLOUD_PROVIDER so the per-plugin .includes() gates pass and
  // the cross-cloud bleed gate is satisfied — restored in finally so the tool
  // never leaves the long-lived server's env mutated for the next call.
  const savedProvider = process.env.CLOUD_PROVIDER;
  let output;
  try {
    process.env.CLOUD_PROVIDER = providers.join(',');
    output = await pm.runCloud(providers, awsRegionIntent ? { awsRegionIntent } : {});
  } finally {
    if (savedProvider === undefined) delete process.env.CLOUD_PROVIDER;
    else process.env.CLOUD_PROVIDER = savedProvider;
  }

  // Build the caller-visible findings surface DIRECTLY from the raw results — the
  // network-host concluder (result_concluder.mjs) doesn't understand cloud
  // compliance findings and silently drops them (the false-clean this fixes).
  const providerOf = (id) => (pm.plugins || []).find((p) => String(p.id) === String(id))?.cloudProvider || null;
  // A title that shows one of several entries says so, naming get_findings — only when this server
  // offers it (the same condition as the markdown's pointers below).
  const findingsSummary = summarizeCloudFindings(output.results || [], providerOf, undefined,
    typeof toolHandlers.get_findings === 'function' ? { moreVia: 'get_findings' } : {});

  // Render Markdown FROM the findings summary (NOT the host renderer, which is
  // empty for a cloud conclusion). Best-effort.
  let markdown = null;
  try {
    markdown = renderCloudFindingsMarkdown(findingsSummary, providers,
      { getFindingsAvailable: typeof toolHandlers.get_findings === 'function' });
  } catch { /* swallow — markdown is best-effort */ }

  // Anti-false-clean: a requested cloud is "audited" ONLY if >=1 of its plugins
  // actually completed (manifest status 'ran'). Surface every NOT-effectively-
  // audited provider with a specific reason — never a silent empty "clean".
  const providerStatus = output.providerStatus || {};
  const auditedProviders = output.auditedProviders || [];
  const notes = [];
  for (const p of providers) {
    const s = providerStatus[p] || { available: 0, ran: 0, skipped: 0, errored: 0 };
    if (s.ran > 0) continue; // effectively audited (clean or not)
    if (s.available === 0) {
      notes.push(`${p}: no cloud plugins available — Enterprise EE plugins not installed (an empty result is NOT a clean pass)`);
    } else if (s.errored > 0) {
      notes.push(`${p}: ${s.errored} plugin(s) ran but errored (e.g. credentials not configured) — NOT audited (an empty result is NOT a clean pass)`);
    } else {
      notes.push(`${p}: ${s.skipped} plugin(s) present but skipped (requirements/capability not met) — NOT audited`);
    }
  }

  // Honest count: completed audits, NOT error/skip envelopes.
  const pluginsRan = (output.manifest || []).filter((m) => m.status === 'ran').length;

  // Mint ONE scanId for the whole call and write every scanned provider's slot so
  // a follow-up get_findings call can drill into any individual provider from this
  // scan (one-to-many: same scanId on every slot populated by this call).
  const scanId = _nextScanId();
  const ts = Date.now();
  const byProvider = new Map();
  for (const r of (output.results || [])) {
    const prov = providerOf(r?.id ?? r?.result?.id);
    if (!prov) continue;
    if (!byProvider.has(prov)) byProvider.set(prov, []);
    byProvider.get(prov).push(r);
  }
  for (const prov of providers) {
    _putCloudScan(prov, { scanId, ts, args, results: byProvider.get(prov) || [] });
  }

  if (markdown != null && typeof toolHandlers.get_findings === 'function') {
    markdown += `\n\n> _scanId: ${scanId} — drill any category via get_findings (provider="${providers[0]}")._`;
  }

  return {
    providers,
    audited: auditedProviders.length > 0,
    auditedProviders,
    findingsSummary,
    manifest: output.manifest ?? [],
    pluginsRan,
    markdown,
    scanId,
    ...(notes.length ? { notes } : {}),
    ...(awsRegionIntent ? { regionScope: regionScopeOf(pm.plugins, output.manifest) } : {}),
  };
}

/** A finding's category as get_findings reports it: its own, else `uncategorized(<plugin id>)`. One rule for the row
 *  filter and for the census below, so the two cannot disagree about what a category is. */
function _findingCategory(f, r) {
  return (f?.details && f.details.category) ? String(f.details.category) : `uncategorized(${String(r?.id ?? '')})`;
}

/** Every category a cached scan holds, with its total and the plugins that emitted it — NO filter applied: under the
 *  caller's plugin or severity filter, a category that exists in the scan would read absent. Sorted by name; the first
 *  GET_FINDINGS_CATEGORIES_CAP are listed, and a longer list says it was cut. */
function _categoriesInScan(slot) {
  const by = new Map();
  for (const r of (slot.results || [])) for (const f of (r?.result?.findings ?? r?.findings ?? [])) {
    const category = _findingCategory(f, r);
    const e = by.get(category) || { category, total: 0, plugins: new Set() };
    e.total += 1; e.plugins.add(String(r?.id ?? '')); by.set(category, e);
  }
  const all = [...by.values()].sort((a, b) => (a.category < b.category ? -1 : a.category > b.category ? 1 : 0))
    .map((e) => ({ category: e.category, total: e.total, plugins: [...e.plugins].sort() }));
  const cut = all.length > GET_FINDINGS_CATEGORIES_CAP;
  return {
    categoriesInScan: all.slice(0, GET_FINDINGS_CATEGORIES_CAP),
    ...(cut ? { categoriesInScanTruncated: true } : {}),
    note: cut ? `${GET_FINDINGS_NO_MATCH_NOTE} ${GET_FINDINGS_CATEGORIES_TRUNCATED_CLAUSE}` : GET_FINDINGS_NO_MATCH_NOTE,
  };
}

export async function handleGetFindings(args = {}) {
  const slots = ['aws', 'gcp', 'azure'].filter((p) => _getCloudScan(p));
  let provider = args.provider && String(args.provider).toLowerCase();
  if (!provider) {
    if (slots.length === 1) provider = slots[0];
    else if (slots.length === 0) return { error: 'No cloud scan is cached for this session — run scan_cloud first. (The cache is per-session and is cleared when the MCP server restarts.)' };
    else return { error: `Multiple cached scans — pass provider (one of: ${slots.map((p) => `${p}:${_getCloudScan(p).scanId}`).join(', ')}).` };
  }
  const slot = _getCloudScan(provider);
  if (!slot) return { error: `No cached scan for provider '${provider}' — run scan_cloud first (per-session cache, cleared on server restart).` };
  if (args.scanId && args.scanId !== slot.scanId) return { error: `scanId '${args.scanId}' is no longer cached (displaced by ${slot.scanId}) — re-run scan_cloud.` };
  let rows = [];
  for (const r of (slot.results || [])) for (const f of (r?.result?.findings ?? r?.findings ?? [])) {
    const sev = String(f?.severity || 'INFO').toUpperCase();
    const cat = _findingCategory(f, r);
    if (args.severity && sev !== String(args.severity).toUpperCase()) continue;
    if (args.category && cat !== String(args.category)) continue;
    if (args.plugin && String(r?.id) !== String(args.plugin)) continue;
    // Extract the resource identifier directly from the finding object using the SAME
    // key priority as describeFinding (the shared RESOURCE_KEYS imported from
    // cloud_finding_summary.mjs) — avoids split-after-truncation ambiguity when
    // describeFinding truncates into the ' — ' separator, and can never drift from it.
    let res = '';
    for (const k of RESOURCE_KEYS) { if (f && f[k]) { res = String(f[k]); break; } }
    rows.push({ plugin: String(r?.id ?? ''), severity: sev, category: cat,
      resource: res, region: f?.region || f?.details?.region || '',
      text: Array.isArray(f?.issues) ? f.issues.join(' · ') : String(f?.title || f?.classification || '') });
  }
  const start = Number(args.cursor) || 0;
  const limit = Math.min(Number(args.limit) || GET_FINDINGS_MAX_LIMIT, GET_FINDINGS_MAX_LIMIT);
  const page = rows.slice(start, start + limit);
  const out = { provider, scanId: slot.scanId, total: rows.length, findings: page };
  if (Number(args.limit) > GET_FINDINGS_MAX_LIMIT) out.note = `limit capped server-side at ${GET_FINDINGS_MAX_LIMIT} (≈10KB/page).`;
  if (start + limit < rows.length) out.nextCursor = String(start + limit);
  // A category filter that matched nothing: say what this scan holds, so "no rows here" cannot be read as "no such
  // category" or the reverse. Only for a category question — every other call keeps its shape.
  if (args.category && rows.length === 0) {
    const census = _categoriesInScan(slot);
    Object.assign(out, census, { note: out.note ? `${out.note} ${census.note}` : census.note });
  }
  return out;
}

export async function handleProbeService(args) {
  if (!args?.host || typeof args.host !== 'string') {
    throw new Error('Missing required parameter: host');
  }
  if (args.port == null || typeof args.port !== 'number') {
    throw new Error('Missing required parameter: port');
  }
  if (!args?.pluginName || typeof args.pluginName !== 'string') {
    throw new Error('Missing required parameter: pluginName');
  }
  const { name: host, answers } = await checkedTarget(args.host);
  validatePort(args.port);

  const pm = await getPluginManager();
  const plugin = pm.findPlugin(args.pluginName);
  if (!plugin) {
    throw new Error(`Unknown plugin: ${args.pluginName}`);
  }

  // M-1 (BUG2b): probe_service is the LIVE MCP single-plugin route (dispatches
  // via _runOne). It must honor the same cloud-intent contract as run()/runByName
  // — a cloud auditor runs IFF the host is ITS sentinel; a network host (or the
  // wrong cloud) must NEVER trigger it, even with cloud creds in the env.
  const gate = excludeMismatchedCloudPlugins([plugin], host);
  if (gate.skipped.length) {
    const need = plugin.cloudProvider;
    throw new Error(
      `Plugin ${plugin.id} (${plugin.name}) is a ${need} cloud auditor — it does not run against ` +
      `${gate.sentinel ? `the '${gate.sentinel}' cloud` : `network host '${host}'`}. ` +
      `For a cloud audit use the scan_cloud tool (providers: ["${need}"]), or call probe_service ` +
      `with host: "${need}". Cloud auditors run only on their own cloud; credentials in the ` +
      `environment are a capability, not an intent signal.`,
    );
  }
  // M1-SSRF (fold): validateHost whitelists the cloud-sentinel literals past the
  // SSRF DNS check. That is safe ONLY because a sentinel host must reach a CLOUD
  // plugin (which ignores `host`). A NETWORK plugin (no cloudProvider) routed a
  // sentinel host would socket.connect(port, 'aws') without SSRF re-validation —
  // a bypass if the literal resolves internally. Reject it, restoring the
  // invariant that scopeSelectionForHost enforces on the pm.run() path.
  if (isCloudSentinelHost(host) && !plugin.cloudProvider) {
    const s = String(host).trim().toLowerCase();
    throw new Error(
      `Plugin ${plugin.id} (${plugin.name}) is a network plugin — it does not run against the ` +
      `'${s}' cloud sentinel. Use a network host or IP address, or a cloud auditor with host: "${s}".`,
    );
  }
  const hostKind = isCloudSentinelHost(host) ? `cloud:${String(host).trim().toLowerCase()}` : 'network';
  // The same wall as scan_host, for the same reason: this is a Desktop tool, and a declared budget
  // must not outrun the operator's PLUGIN_TIMEOUT_MS here.
  const { PLUGIN_TIMEOUT_MS, PLUGIN_WALL_KEY } = await import('./plugin_manager.mjs');
  const result = await runPinned(answers ? { [host]: answers } : null,
    () => pm._runOne(plugin, host, args.port, { hostKind, [PLUGIN_WALL_KEY]: PLUGIN_TIMEOUT_MS }));
  // What was probed, read off the plugin's own rows: a plugin with its own port set (the TLS scanner, 011) does not use
  // `port`, and a client that asked for 8443 must be able to see that 443/465/563/993/995 came back instead.
  const rows = Array.isArray(result?.result?.data) ? result.result.data : [];
  const ports = [...new Set(rows.map((r) => Number(r?.probe_port)).filter((p) => Number.isInteger(p) && p > 0))].sort((a, b) => a - b);
  const probedPorts = ports.length ? ports : null;
  const requestedPortProbed = probedPorts ? probedPorts.includes(args.port) : null;
  return { ...result, probe: { requestedPort: args.port, probedPorts, requestedPortProbed,
    ...(requestedPortProbed === false ? { note: `this plugin probes its own port set — port ${args.port} was not probed` } : {}) } };
}

export async function handleGetVulnerabilities(args) {
  if (!args?.cpe || typeof args.cpe !== 'string') {
    throw new Error('Missing required parameter: cpe');
  }
  if (!/^cpe:2\.3:[aho]:/.test(args.cpe)) {
    throw new Error('Invalid CPE 2.3 format. Expected: cpe:2.3:{a|h|o}:vendor:product:...');
  }
  if (args.cpe.length > 500) {
    throw new Error('CPE string too long (max 500 characters)');
  }

  // The offline posture covers this tool too (exact equality, as on the scan path). Refuse
  // rather than return an empty list: "0 CVEs" would read as "no known vulnerabilities".
  if (process.env.NSAUDITOR_OFFLINE_ONLY === '1') {
    throw new Error(
      'get_vulnerabilities sent nothing: NSAUDITOR_OFFLINE_ONLY=1 is set for this MCP server, so it makes no ' +
      'request to services.nvd.nist.gov. To look this CPE up, remove NSAUDITOR_OFFLINE_ONLY from the ' +
      "server's environment (the env block of your MCP client's config, or the file that block names with " +
      'NSA_ENV_FILE) and restart the server.',
    );
  }

  const client = await getNvdClient();
  const { cves: matched, answeredAt, fromCache } = typeof client.lookupCvesByCpe === 'function'
    ? await client.lookupCvesByCpe(args.cpe)
    : { cves: await client.queryCvesByCpe(args.cpe), answeredAt: null, fromCache: null };
  let cves = matched;

  if (args.maxResults && typeof args.maxResults === 'number' && args.maxResults > 0) {
    cves = cves.slice(0, args.maxResults);
  }

  // `lookup` says what the answer is, before the list: a bare `cves: []` reads as "no known vulnerabilities".
  return { cpe: args.cpe, totalResults: cves.length,
    lookup: { matchedBy: 'CPE name', source: 'NVD API (services.nvd.nist.gov)', answeredAt, fromCache,
      matched: matched.length, cutShort: matched.length >= NVD_PAGE_SIZE, note: _lookupNote(matched.length, cves.length, fromCache) },
    cves };
}

// NVD answers at most this many records per request, and the lookup reads one request.
const NVD_PAGE_SIZE = 2000;

function _lookupNote(matched, listed, fromCache) {
  const full = matched >= NVD_PAGE_SIZE;
  const head = matched === 0 ? 'No CVE matched this CPE name.'
    : `${full ? 'At least ' : ''}${matched} CVE${matched === 1 ? '' : 's'} matched this CPE name`
      + (listed < matched ? `; ${listed} ${listed === 1 ? 'is' : 'are'} listed here.` : '.')
      + (full ? ' NVD answers 2,000 per request and this lookup reads one request, so CVEs past the first 2,000 are not in this answer.' : '');
  return `${head} NVD lists many CVEs without product data (CPE), and a lookup by CPE name cannot return them. `
    + (matched === 0 ? 'This is not a statement that the product has no known vulnerabilities.'
      : 'The product may have CVEs that are not in this answer.')
    + (fromCache ? ' This is a saved answer: `answeredAt` is when NVD gave it.' : '');
}

export async function handleListPlugins() {
  const pm = await getPluginManager();
  const meta = pm.getAllPluginsMetadata();
  return meta.map((p) => ({
    id: p.id,
    name: p.name,
    priority: p.priority ?? null,
    requirements: p.requirements ?? {},
  }));
}

/** Map tool name to handler. Exported for testing. */
// ---------------------------------------------------------------------------
// compliance_matrix — the SHIPPED coverage matrix, derived at call time.
//
// Gate-3 prompt 5 published a wrong SOC 2 matrix (5/18/38 = 61 against a shipped
// 10/4/37 = 51) and its own note gave the reason: "No MCP tool returns the coverage
// matrix." With no authoritative surface, an assistant asked for an exact matrix will
// derive one from whatever it CAN see — here, the plugin inventory. This tool does not
// supply knowledge; it removes the option to synthesise.
//
// TWO RULES, both load-bearing:
//   1. DERIVE, never transcribe. The numbers are read out of the shipped framework JSON on
//      every call. A constant here would rot exactly like the transcribed matrices this repo
//      keeps catching — inside the instrument built to stop them.
//   2. FAIL CLOSED. `plugin_discovery.mjs` swallows an unresolvable EE into `catch {}` so CE
//      runs standalone, and copying that here would answer "no matrix" — which is precisely
//      the void an assistant fills with a synthesised one.
//
// The framework set this handler validates against is the module-level FRAMEWORK_STEMS declared
// above TOOLS — the SAME array the enum and the tool description are built from. It used to be
// a second copy right here, which is how rule 1 was being obeyed for the NUMBERS and quietly
// broken for the framework LIST inside the very tool built to stop transcription rot.

function _defaultResolveEE() {
  // `@nsasoft/nsauditor-ai-ee/data/compliance/*.json` is NOT importable — EE's `exports` map
  // publishes ./plugins/*, ./utils/*, ./agents/*, ./mcp/* and no ./data/*, so a direct
  // specifier throws ERR_PACKAGE_PATH_NOT_EXPORTED even though `files[]` ships the directory.
  // Resolve the manifest and path-join, the same way plugin_discovery.mjs finds ./plugins.
  return _nodePath.dirname(_require.resolve('@nsasoft/nsauditor-ai-ee/package.json'));
}

function _readFrameworkSummary(eeRoot, stem) {
  const file = _nodePath.join(eeRoot, 'data', 'compliance', `${stem}.json`);
  const raw = JSON.parse(_nodeFs.readFileSync(file, 'utf8'));
  const cs = raw.coverageSummary || {};
  const covered = Array.isArray(cs.covered) ? cs.covered : [];
  const partial = Array.isArray(cs.partial) ? cs.partial : [];
  const groups = Array.isArray(cs.outOfScope) ? cs.outOfScope : [];
  // ⚠️ `outOfScope` is an array of GROUPS ({ids, title, reason}), not of ids. soc2's 11
  // groups flatten to 37 ids; publishing `groups.length` yields a plausible-looking 10/4/11.
  const oosIds = groups.reduce((n, g) => n + (Array.isArray(g.ids) ? g.ids.length : 0), 0);
  // FAIL CLOSED ON EMPTY DATA, not just on a missing package (added at review). Every default
  // above degrades to [], so a file that parses but carries no usable coverageSummary produced
  // `0 covered / 0 partial / 0 out-of-scope` — published with the same authority as a real
  // matrix, over a framework whose file was simply unreadable. A tool built to stop an
  // assistant synthesising a matrix must not hand it a zero to synthesise around.
  if (covered.length + partial.length + oosIds === 0) {
    throw new Error(
      `the shipped coverage matrix for '${stem}' could not be read: ${file} has no usable ` +
      'coverageSummary (covered / partial / outOfScope are all empty). This is a broken or ' +
      'incompatible Enterprise install, NOT a framework with zero coverage. Reinstall ' +
      '@nsasoft/nsauditor-ai-ee and restart the MCP server. Do NOT reconstruct the matrix from ' +
      'the plugin inventory or from documentation.',
    );
  }
  return {
    framework: stem,
    label: raw.frameworkLabel || raw.framework || stem,
    version: raw.version || null,
    covered: covered.length,
    partial: partial.length,
    outOfScope: oosIds,
    total: covered.length + partial.length + oosIds,
    coveredIds: covered,
    partialIds: partial,
    outOfScopeGroups: groups.map((g) => ({ ids: g.ids || [], title: g.title || null, reason: g.reason || null })),
  };
}

export async function handleComplianceMatrix(args = {}) {
  const which = args.framework == null ? 'all' : String(args.framework);
  if (which !== 'all' && !FRAMEWORK_STEMS.includes(which)) {
    throw new Error(`unknown framework '${which}' (valid: ${FRAMEWORK_STEMS.join(', ')}, all)`);
  }
  const resolveEE = typeof args._resolveEE === 'function' ? args._resolveEE : _defaultResolveEE;
  let eeRoot;
  try {
    eeRoot = resolveEE();
  } catch {
    // B98: the package is RESTRICTED on npm, so an install command is one a non-buyer cannot run; name the licence it
    // needs and where a buyer finds the command (the licence email), and where anyone else goes.
    throw new Error(
      'The compliance coverage matrix is shipped with the Enterprise plugin pack (@nsasoft/nsauditor-ai-ee), ' +
      'which is not installed / not resolvable from this server. That package needs a Pro or Enterprise license: ' +
      'with one, install it with the command in your license email and restart the MCP server; without one, see ' +
      'https://www.nsauditor.com/ai/pricing/. ' +
      'Do NOT reconstruct the matrix from the plugin inventory or from documentation — ' +
      'coverage is a property of the shipped framework maps, not of the plugin list.',
    );
  }

  if (which !== 'all') return _readFrameworkSummary(eeRoot, which);

  // The all-frameworks view drops the per-group `reason` prose: keeping it for all seven is
  // ~52 KB against a ~10 KB per-response norm here, and a response an assistant truncates is
  // a response an assistant partially synthesises.
  const frameworks = {};
  const unavailable = [];
  for (const stem of FRAMEWORK_STEMS) {
    try {
      const { coveredIds, partialIds, outOfScopeGroups, ...counts } = _readFrameworkSummary(eeRoot, stem);
      frameworks[stem] = counts;
    } catch (err) {
      // Partial-tolerant, but never silent: a framework that could not be read is NAMED, so a
      // caller can tell "this framework has no coverage" from "this framework was not readable".
      unavailable.push({ framework: stem, reason: err && err.message ? err.message : String(err) });
    }
  }
  if (!Object.keys(frameworks).length) {
    throw new Error('no shipped coverage matrix could be read from the Enterprise pack at ' +
      `${eeRoot}: ${unavailable.map((u) => u.framework).join(', ')}. Do NOT reconstruct the matrix.`);
  }
  return {
    frameworks,
    ...(unavailable.length ? { unavailable } : {}),
    note: 'Counts are derived from the shipped data/compliance/<framework>.json coverageSummary at call time. ' +
      'outOfScope is the FLATTENED sub-criterion count, not the number of out-of-scope groups. ' +
      'Call this tool with a single framework to get the control ids and the per-group out-of-scope reasons.',
  };
}

export const toolHandlers = {
  scan_host: handleScanHost,
  scan_cloud: handleScanCloud,
  get_findings: handleGetFindings,
  probe_service: handleProbeService,
  get_vulnerabilities: handleGetVulnerabilities,
  list_plugins: handleListPlugins,
  compliance_matrix: handleComplianceMatrix,
};

// ---------------------------------------------------------------------------
// Server factory (exported for testing without starting transport)
// ---------------------------------------------------------------------------

export function createServer() {
  const server = new Server(
    {
      name: 'nsauditor-mcp',
      version: TOOL_VERSION,
    },
    {
      capabilities: {
        tools: {},
      },
    },
  );

  // --- List tools ---
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: TOOLS,
  }));

  // --- Call tool ---
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    const handler = toolHandlers[name];
    if (!handler) {
      return {
        content: [{ type: 'text', text: JSON.stringify({ error: `Unknown tool: ${name}` }) }],
        isError: true,
      };
    }

    // CE 0.1.36 (Thread L Phase 2): mint a per-call UUID and log it BEFORE the Pro-gate, so even a denial shows the
    // call hit the server. The id alone does NOT authenticate a response — a fabricated response can carry a real id
    // copied from an earlier one — so the receipt also logs a digest of the body (appendCallSentinel, 1.3.0 (s6)).
    const callId = await recordToolCall(name);
    // What this call asked for, saved beside its response when NSA_MCP_RESPONSE_DIR is set (verbatim; {} when absent).
    const callRequest = { tool: name, arguments: args ?? {} };

    // Gate Pro-tier tools at the MCP dispatch layer
    if (name === 'probe_service' || name === 'get_vulnerabilities') {
      const denied = requireProCapability(name);
      if (denied) {
        return {
          ...denied,
          content: denied.content.map((c) =>
            c.type === 'text' ? { ...c, text: appendCallSentinel(c.text, callId, callRequest) } : c,
          ),
        };
      }
    }

    // Gate Enterprise cloud-audit tools at the MCP dispatch layer (gate-before-cache-read).
    if (['scan_cloud', 'get_findings'].includes(name)) {
      const denied = requireEnterpriseCapability(name);
      if (denied) {
        return {
          ...denied,
          content: denied.content.map((c) =>
            c.type === 'text' ? { ...c, text: appendCallSentinel(c.text, callId, callRequest) } : c,
          ),
        };
      }
    }

    try {
      const result = await handler(args ?? {});

      // Append tier info + version provenance to list_plugins response.
      //
      // CE 0.1.34 (Thread L MITIGATION): the response now embeds the
      // ACTUAL versions of CE + EE (when EE is loaded) so customers
      // can detect Claude Desktop hallucinations. Background: Claude
      // Desktop has been observed (2026-05-10) silently fabricating
      // list_plugins responses without invoking the MCP server (per-
      // server log shows zero `tools/call` while Claude reports
      // detailed plugin lists). With version numbers in the response,
      // a hallucinated answer will either omit the version line OR
      // include a stale/wrong version pulled from training data.
      // Customer verification (5 seconds, no log archeology):
      //   nsauditor-ai --version
      //   npm list -g @nsasoft/nsauditor-ai-ee
      // If the versions in Claude Desktop's output don't match these
      // commands, the response was AI-generated, not a real tool call.
      if (name === 'list_plugins') {
        const tierLabel = { ce: 'Community Edition (CE)', pro: 'Pro', enterprise: 'Enterprise' };

        // Detect EE version (best-effort; absent on CE-only installs).
        let eeVersion = 'not installed';
        try {
          const eeManifest = _require('@nsasoft/nsauditor-ai-ee/package.json');
          eeVersion = eeManifest && eeManifest.version
            ? `${eeManifest.version} (loaded)`
            : 'unknown (loaded)';
        } catch {
          // EE package not installed or not resolvable — common for CE-only customers.
          eeVersion = 'not installed';
        }

        const versionLines =
          `\n\n── Installation provenance (verify against your shell) ──\n` +
          `nsauditor-ai (CE):              ${TOOL_VERSION}\n` +
          `@nsasoft/nsauditor-ai-ee (EE):  ${eeVersion}\n` +
          `Verify: nsauditor-ai --version  &&  npm list -g @nsasoft/nsauditor-ai-ee\n` +
          `If versions in this response don't match your shell, the response was\n` +
          `AI-generated rather than retrieved from the MCP server (see CE 0.1.33 advisory).`;

        const tierSuffix = `\n\nCurrent tier: ${tierLabel[_tier] ?? _tier}. ${_capabilities.proMCP ? '' : 'Upgrade to Pro for probe_service and get_vulnerabilities.'}`;

        return {
          content: [{ type: 'text', text: appendCallSentinel(JSON.stringify(result, null, 2) + tierSuffix + versionLines, callId, callRequest) }],
        };
      }

      return {
        content: [{ type: 'text', text: appendCallSentinel(JSON.stringify(result, null, 2), callId, callRequest) }],
      };
    } catch (err) {
      return {
        content: [{ type: 'text', text: appendCallSentinel(JSON.stringify({ error: err.message }), callId, callRequest) }],
        isError: true,
      };
    }
  });

  return server;
}

// ---------------------------------------------------------------------------
// Stdio entry point — used by bin/nsauditor-ai-mcp.mjs AND `node mcp_server.mjs`
// ---------------------------------------------------------------------------
//
// CE 0.1.37 (SECURITY): this used to be guarded by a brittle
// `process.argv[1].endsWith('mcp_server.mjs')` check. The bin shim
// (which Claude Desktop spawns) sets argv[1] to `nsauditor-ai-mcp.mjs`,
// so the guard was false and the entire startup block — auth check,
// license verification, rotation warnings — was SKIPPED. Result: Claude
// Desktop's MCP child ran unauthenticated, with _tier stuck at the CE
// default, regardless of the operator's installed license. Customers
// paying for Pro/Enterprise saw "Current tier: CE" responses and lost
// MCP access to gated tools entirely.
//
// Fix: extract the startup into an exported function. The bin shim now
// calls it explicitly, so the auth + license path runs every time.
export async function startStdioServer() {
  // EE-SEC.1: enforce MCP server authentication BEFORE accepting any
  // tool calls. Pre-fold any process running as the operator could
  // spawn the server and call Pro/Enterprise tools — including the
  // AWS-talking shadow-admin path detectors that ship in EE 0.3.4.
  // Now: refuse to start unless the env-provided NSA_MCP_AUTH_KEY
  // matches the operator's configured key (set via
  // `nsauditor-ai mcp install-key`). Constant-time compare; honors
  // NSA_MCP_AUTH_DISABLE=1 escape hatch with stderr warning.
  //
  // Stdio-MCP: stdout is reserved for JSON-RPC frames, so all
  // operator-facing diagnostic text MUST go to stderr.
  const authResult = await authorizeMcpServerStartup();
  if (!authResult.ok) {
    process.stderr.write(`✗ ${authResult.error}\n`);
    process.exit(1);
  }
  if (authResult.bypassed) {
    if (authResult.bypassedReason === 'unconfigured') {
      // CRITICAL #2 fold (Reviewer 1): louder signal when DISABLE=1
      // is set but no key was ever installed — this is almost always
      // an operator who set DISABLE in their shell rc and forgot.
      process.stderr.write(
        `⚠  MCP authentication disabled via NSA_MCP_AUTH_DISABLE=1, ` +
        `AND no key has ever been installed. This is almost certainly ` +
        `unintentional. Either run \`nsauditor-ai mcp install-key\` to set up ` +
        `auth properly, or remove the DISABLE env var if you didn't mean to set it. ` +
        `Anyone with code-execution as $USER can call MCP tools right now.\n`,
      );
    } else {
      process.stderr.write(
        `⚠  MCP authentication disabled via NSA_MCP_AUTH_DISABLE=1. ` +
        `Anyone with code-execution as $USER can call MCP tools.\n`,
      );
    }
  }

  // EE-SEC.1.1 (Thread I): rotation-cadence soft warning. SOC 2 CC6.1 /
  // CC6.7 reviewers expect a credential-rotation cadence; an unrotated
  // shared secret is treated the same way as an unrotated IAM access
  // key.
  //
  // Design note (LOW #1 from Reviewer 2): soft warning, not hard
  // refusal. Hard-refuse would break Claude Desktop integration mid-
  // session for operators who haven't seen 30 days of warnings (Claude
  // Desktop buries MCP server stderr in a log file most operators
  // never check). Soft warning + `mcp status` operator-runnable
  // evidence path is the right SOC 2 posture — auditor sees the warning
  // fires AND that the operator chose to defer rotation.
  //
  // Reviewer 2 CRITICAL #1 fold: when a key is configured but the
  // NSA_MCP_AUTH_KEY_CREATED companion is missing (operator upgraded
  // from CE 0.1.31 without re-installing), we surface a DIFFERENT
  // stderr message pointing at `mcp install-key <existing-key>` to
  // backfill the timestamp. Without this hint, EE-SEC.1.1 ships dark
  // for the entire installed base of CE 0.1.31 deployments.
  try {
    const status = await reportMcpAuthSource();
    const threshold = getRotationWarningDays();
    if (status.legacyTimestampMissing) {
      process.stderr.write(
        `⚠  MCP auth key is configured but the rotation-cadence timestamp ` +
        `is missing (likely a pre-0.1.32 install). Rotation warnings will ` +
        `not fire until you backfill the timestamp. Either:\n` +
        `   (1) re-run \`nsauditor-ai mcp install-key <KEY>\` with your existing key ` +
        `(use \`mcp print-key --confirm\` to retrieve it), OR\n` +
        `   (2) rotate to a fresh key with \`nsauditor-ai mcp rotate-key --confirm\` ` +
        `and update Claude Desktop config.\n`,
      );
    } else if (typeof status.ageDays === 'number' && status.ageDays > threshold) {
      process.stderr.write(
        `⚠  MCP auth key is ${status.ageDays} days old (> ${threshold}d threshold). ` +
        `Consider \`nsauditor-ai mcp rotate-key --confirm\` and update Claude Desktop config. ` +
        `SOC 2 CC6.1 / CC6.7 reviewers flag unrotated shared secrets.\n`,
      );
    }
  } catch { /* age check is non-fatal — never block startup on it */ }

  // Verify license JWT before accepting MCP requests — upgrades _tier from
  // prefix-based to cryptographically verified.
  await loadLicense();
  _tier = getTierFromEnv();
  _capabilities = resolveCapabilities(_tier);

  // NSA_ENV_FILE: load the per-environment env file AFTER auth + license
  // (so it carries scan-target vars only and can alter neither) and BEFORE
  // createServer()/connect. plugin_manager.mjs captures PLUGIN_TIMEOUT_MS in a
  // module-level const at import (first tool call), so the file MUST be applied
  // before any tool call can import it. Fail-fast: a missing / INI file refuses
  // startup rather than silently scanning ambient credentials (wrong-account →
  // a false "clean"). stdout is JSON-RPC, so diagnostics go to stderr.
  try {
    const fsm = await import('node:fs');
    const { applyScanEnvFile } = await import('./utils/mcp_env_file.mjs');
    applyScanEnvFile({
      env: process.env,
      fileExists: (p) => fsm.existsSync(p),
      readFile: (p) => fsm.readFileSync(p, 'utf8'),
      log: (m) => process.stderr.write(`[nsauditor-mcp] ${m}\n`),
    });
  } catch (err) {
    process.stderr.write(`✗ NSA_ENV_FILE: ${err.message}\n`);
    process.exit(1);
  }

  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  return server;
}

// Backward-compat: still callable as `node mcp_server.mjs` directly.
const isMainModule =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  (process.argv[1].endsWith('mcp_server.mjs') ||
    process.argv[1].endsWith('mcp_server'));

if (isMainModule) {
  await startStdioServer();
}
