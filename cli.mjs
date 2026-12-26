#!/usr/bin/env node
import PluginManager from './plugin_manager.mjs';
import { buildHtmlReport } from './utils/report_html.mjs';
import fsp from 'node:fs/promises';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { realpathSync, lstatSync } from 'node:fs';
import { createRequire } from 'node:module';

const __dirname = dirname(fileURLToPath(import.meta.url));
const _require = createRequire(import.meta.url);
import path from 'node:path';
import { platform, homedir } from 'node:os';
import { openaiSimplePrompt, openaiPrompt as openaiProPrompt, openaiPromptOptimized } from './utils/prompts.mjs';
import { parseHostArg, parseHostFile } from './utils/host_iterator.mjs';
import { buildSarifLog } from './utils/sarif.mjs';
import { buildCsv } from './utils/export_csv.mjs';
import { buildMarkdownReport } from './utils/report_md.mjs';
import { conclusionFindings, maxRank, severityRank as flagSeverityRank, OPEN_SERVICE_SEVERITY } from './utils/service_flags.mjs';
import { recordScan, getLastScan, computeDiff, formatDiffReport, pruneForCE, HISTORY_FILE, historyServiceEntries, historyHostEntry } from './utils/scan_history.mjs';
import { aiBailMessage, computeAiTimeoutMs, aiFailureStubText, aiSummaryLine, aiInputCoverage, aiTruncationCaveat, aiProviderFetch, classifyAiFailure, fetchErrorCodes } from './utils/ai_stage.mjs';
import { checkAiCveIds, scanCveIds } from './utils/ai_cve_check.mjs';
import { getTierFromEnv, loadLicense } from './utils/license.mjs';
import { resolveCapabilities, hasCapability, inferRequiredTier, CAPABILITIES } from './utils/capabilities.mjs';
import { createScheduler } from './utils/scheduler.mjs';
import { watchCycle } from './utils/watch_cycle.mjs';
import { redactSetCookieLines } from './utils/cookie_redaction.mjs';
import { sendWebhook, buildAlertPayload, isSafeWebhookUrl, ALERT_PAYLOADS, NOTIFY_FORMATS, NOTIFY_PAYLOADS, NOTIFY_SEVERITIES } from './utils/webhook.mjs';
import { scrubByKey } from './utils/redact.mjs';
import { isBlockedIp, resolveAndValidateAll, allowAllHosts, canonicalIp, describeBlockedAddress } from './utils/net_validation.mjs';
import { runPinned } from './utils/scan_pin.mjs';
import { getAllTechniques } from './utils/attack_map.mjs';
import { TOOL_VERSION } from './utils/tool_version.mjs';
import { resolveBaseOutDir, createHostOutDir, safeHost } from './utils/output_dir.mjs';
import { loadEnterprise } from './utils/ee_load.mjs';
import { deriveFindingsCount } from './utils/report_inputs.mjs';
import { toCleanPath } from './utils/path_helpers.mjs';
import { newRunId, writeRunStart, appendHostWritten, finalizeRunRecord, pruneRunRecordsForCE, aggregateNvdCache, abortReasonOf } from './utils/run_record.mjs';
import { buildSinceView } from './utils/scan_delta_view.mjs';
import { rewordedTextOf } from './utils/finding_identity.mjs';
import { loadRun } from './utils/report_inputs.mjs';
import { loadBrand } from './utils/brand.mjs';
import { renderExecutiveReport } from './utils/executive_report.mjs';
import { renderJiraCsv } from './utils/jira_export.mjs';
import { importExtrasLines, syncExploitLines } from './utils/feed_output.mjs';

/* ------------------------- helpers & utilities ------------------------- */

const parseBool = (val, def = false) => {
  const s = String(val ?? '').trim().replace(/^['"]+|['"]+$/g, '').toLowerCase();
  if (!s && def != null) return !!def;
  return ['true', '1', 'yes', 'on', 'y'].includes(s);
};
// `nowStamp` and `safeHost` live in utils/output_dir.mjs beside `createHostOutDir`, so the directory name has one definition.
// toCleanPath imported from ./utils/path_helpers.mjs (consolidated in v0.1.20)

/**
 * ONE address rule for the whole AI payload, with our own identifiers carved out.
 *
 * ⚠️ SHARED BECAUSE IT WAS DUPLICATED AND ONE COPY WAS WRONG. `-` is a non-word character, so a
 * bare `\b(?:(?:\d{1,3}\.){3}\d{1,3})\b` matches the tail of `EE-0.3.2.4` and rewrites a
 * four-component identifier as an address. That shipped: two AI payloads carry
 * `plugin 1020 (EE-[IP] fold)`. The identical rule was applied a second time to
 * `payloadForAI.summary` — the same defect one field over, not live only because a network-scan
 * summary happens to carry no identifier. Two copies of a rule, one of which was just found
 * wrong, is how the next instance arrives; the POLICY differs between call sites (one keeps
 * private addresses, the other scrubs every address) so the policy is the parameter and the rule
 * is not.
 *
 * ⚠️ ONE ALTERNATION, NEVER TWO PASSES. Scrubbing addresses first destroys the identifier, and
 * restoring identifiers afterwards cannot tell a real address from one that was always an id.
 * With a single pass each construct consumes its own extent, so an address standing NEXT TO an
 * identifier is still scrubbed.
 *
 * ⚠️ DECLARED RESIDUAL: an address wearing our own prefix — `EE-203.0.113.5` — is preserved
 * verbatim, where the old rule scrubbed it. No value test can separate it from a real
 * `EE-RT.11.1.2.5`, because the two are the same shape. Pinned in
 * `tests/redact_product_ids.test.mjs` so the limit is stated rather than silent.
 */
const PRODUCT_ID_OR_IPV4 = /(\bEE-(?:RT\.)?\d+(?:\.\d+)*\b)|(\b(?:\d{1,3}\.){3}\d{1,3}\b)/g;
export function scrubIPv4KeepingProductIds(str, replaceAddress) {
  return String(str).replace(PRODUCT_ID_OR_IPV4,
    (m, productId, ip) => (productId !== undefined ? productId : replaceAddress(ip)));
}

/**
 * Minimal redactor used if nothing external is provided.
 *
 * ⚠️ EXPORTED SO IT CAN BE DRIVEN. A redactor's FALSE POSITIVE is invisible from the redacted
 * artifact alone — `EE-[IP]` reads like a redaction that worked — so the only way to see one is
 * to compare a raw against its payload, which needs the real function rather than a re-spelling
 * of its rules. `tests/redact_product_ids.test.mjs` is that census.
 */
// ── AWS ACCOUNT IDs AND BARE 12-DIGIT IDS (EE 2.0.0) ──────────────────────────────────────────────────────────────────
// Marketing task #204's real AWS run measured the account ID 20 times in one payload — bare, in bucket names, an SQS URL,
// six SNS ARNs and an IAM user ARN — and the operator ruled "State it now, fix in 2.0.0". TWO PASSES, as the architect
// seat ruled: (1) an ID found in a CERTAIN context — an ARN's account field in any partition, the account segment of an
// `amazonaws.com/<12 digits>` URL — is an account, and every literal occurrence of it is masked as [ACCOUNT_ID], inside
// resource names too (the names stay: remediation text that cannot name the bucket is useless to the customer); (2) any
// OTHER bare 12-digit run is masked with a NEUTRAL label, [REDACTED_ID] — a 12-digit number in a router banner is not an AWS
// account, so masking it is the safe direction and naming it would mislead the model and the auditor reading the payload.
// tests/redact_aws_account_ids.test.mjs; the false-positive census is tests/redact_product_ids.test.mjs.
export const ACCOUNT_ID_MASK = '[ACCOUNT_ID]';
export const BARE_ID_MASK = '[REDACTED_ID]';
const ARN_ACCOUNT_RE = /\barn:aws(?:-[a-z]+)*:[a-z0-9-]*:[a-z0-9-]*:(\d{12})(?=:)/gi;
const URL_ACCOUNT_RE = /\bamazonaws\.com(?:\.cn)?\/(\d{12})(?!\d)/gi;
const BARE_12_DIGIT_RE = /\b\d{12}\b/g;
/** The AWS account IDs a payload carries in a CERTAIN context — ARN account fields and AWS URL segments, anywhere in it. */
export function awsAccountIdsIn(input) {
  const ids = new Set();
  const visit = (v) => {
    if (typeof v === 'string') {
      for (const m of v.matchAll(ARN_ACCOUNT_RE)) ids.add(m[1]);
      for (const m of v.matchAll(URL_ACCOUNT_RE)) ids.add(m[1]);
    } else if (Array.isArray(v)) v.forEach(visit);
    else if (v && typeof v === 'object') Object.values(v).forEach(visit);
  };
  visit(input);
  return ids;
}

export function redactSensitiveForAI(input, targetHost) {
  const DROP_KEYS = new Set([
    'ip6', 'deviceWebPage', 'deviceWebPageInstruction',
    'hardwareVersion', 'firmwareVersion'
  ]);
  const SERIAL_KEY_RE = /^(serial(number)?|sn)$/i;
  const isPrivateV4 = (ip) =>
    /^10\./.test(ip) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip) ||
    /^192\.168\./.test(ip);

  const accountIds = [...awsAccountIdsIn(input)];

  const scrubString = (str) => {
    let s = String(str);
    for (const id of accountIds) s = s.split(id).join(ACCOUNT_ID_MASK);
    s = s.replace(/\bSerial\s*[:=]\s*[A-Za-z0-9._-]+/gi, 'Serial=[REDACTED_HIDDEN]');
    // (cz), Community 1.6.0 (operator ruling 2026-12-12 "Measure now, fix if claim false"): a serial key INSIDE TEXT —
    // SERIAL_KEY_RE's three names — is masked as the object key is. Measured before: 028's banner is a JSON object kept as
    // a STRING and carries the device description XML, so a UPnP serial reached the payload three times with redaction on.
    // JSON text: a quoted value read escape-aware up to its closing quote, or to the end of a string cut before it (the
    // evidence banner is cut at 800 characters); a key whose quotes are escaped once more or deeper (\2: depth k is 2^k - 1
    // backslashes, at most 31 = depth 5 — a constant bound keeps the scan linear; security review on 29a2817) runs to the next quote with that same escape that is not itself escaped, or to the end — a value
    // ending in a backslash is masked past its end, more and never less; or a bare value. XML: an element with any
    // namespace prefix and attributes, up to ITS closing tag (a CDATA section or a comment inside is masked with it), or
    // to the end of a cut string. A key that only starts like one (snmp, serialPort) is not matched: the name must end
    // at the quote, the `>` or the attributes. LINEAR on text the scanned device chooses (security review on 0a92663,
    // measured quadratic before: a run of backslashes, many `<sn a` with no `>`): every repeat is bounded or stops at
    // a character the next match starts after. NOT covered, and published as not masked (architect [675432] C5, measured):
    // a serial under another label or key name (`Serial Number:`, `S/N:`, `serial_number`), a key in plain text (`sn=`),
    // a serial key whose JSON value is a list or an object (architect [f756bb] C6), single-quoted JSON, an XML attribute,
    // entity-escaped XML, an escape deeper than five levels; docs/openai.md lists every form measured — board (dd).
    s = s.replace(/("(?:serial(?:number)?|sn)"\s*:\s*")(?:[^"\\]|\\[\s\S])*/gi, '$1[REDACTED_HIDDEN]');
    s = s.replace(/((\\{1,31})"(?:serial(?:number)?|sn)\2"\s*:\s*\2")[\s\S]*?(?=(?<!\\)\2"|$)/gi, '$1[REDACTED_HIDDEN]');
    s = s.replace(/((\\{0,31})"(?:serial(?:number)?|sn)\2"\s*:\s*)(?=[-0-9A-Za-z])[^\s,}\]"\\]+/gi, '$1[REDACTED_HIDDEN]');
    // An empty self-closing element (`<serialNumber />`) has no body: the `(?<!\/)` keeps it from masking the text after
    // it to the end of the string (architect [675432] nit on f4c54dd).
    s = s.replace(/(<((?:[A-Za-z_][\w.-]*:)?(?:serial(?:number)?|sn))(?:\s[^<>]*)?(?<!\/)>)[\s\S]*?(?=<\/\2\s*>|$)/gi, '$1[REDACTED_HIDDEN]');
    s = s.replace(/\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b/gi, '[MAC]'); // MAC
    s = s.replace(/\bfe80::[0-9a-f:]+\b/gi, '[FE80::/64]');         // IPv6 link-local
    s = s.replace(/\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b/gi, '[IPv6]');
    // The shared rule; this call site's POLICY keeps private addresses and masks public ones.
    s = scrubIPv4KeepingProductIds(s, (ip) => (isPrivateV4(ip) ? ip : '[IP]'));
    // A scanned service's Set-Cookie VALUE is its session token: redacted here whatever a producer kept (1.3.0, both
    // seams ruled — the webapp detector still reflects its headers into the result).
    s = redactSetCookieLines(s);
    // LAST, so every rule above sees the input it always saw (a `Serial: <12 digits>` stays the serial rule's).
    s = s.replace(BARE_12_DIGIT_RE, BARE_ID_MASK);
    return s;
  };

  const walk = (val, key = '') => {
    if (Array.isArray(val)) return val.map((v) => walk(v));
    if (val && typeof val === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(val)) {
        if (DROP_KEYS.has(k)) continue;
        if (SERIAL_KEY_RE.test(k)) { out[k] = '[REDACTED_HIDDEN]'; continue; }
        out[k] = walk(v, k);
      }
      return out;
    }
    if (typeof val === 'string') return scrubString(val);
    return val;
  };

  return walk(input);
}

/**
 * The payload the AI stage writes to scan_response_ai_payload.json and sends: every redaction step, in order, in ONE function
 * that maybeSendToOpenAI calls, so the file IS this function's output and docs/openai.md's list is driven through the real
 * pipeline (EE 2.0.0, the architect seat's S1 — a test that composed the rules with a policy spelled in the TEST proved the
 * rules, never the call site).
 */
export function buildAIPayload({ host, hostOsHint = null, summary, results, conclusion, detectedSerial = null, redact = true, env = process.env }) {
  let payloadForAI = {
    host,
    host_os_hint: hostOsHint,
    summary, // include full; redactor will mask
    services: conclusion?.result?.services ?? [],
    evidence: conclusion?.result?.evidence ?? [],
    _meta: {
      resultsCount: Array.isArray(results) ? results.length : (results ? 1 : 0),
      serialFound: !!detectedSerial
    }
  };

  if (redact) {
    // `_meta.redactor` names what ran: 'builtin', Community's redactor, the same at every tier. Until EE 2.0.0 a Pro-tier
    // branch here deferred to a `globalThis.redactSensitiveForAI` hook that neither package installs, and the record started
    // as 'fallback' and stayed there, so every normal run said "fallback" (marketing task #204, finding 3). The branch is
    // deleted (the architect seat's ruling), and so is its retry: the redactor builds a new object and never modifies its
    // input, so a second call on the same input throws again. A throw propagates to maybeSendToOpenAI, which has then written
    // and sent nothing.
    const used = 'builtin';
    payloadForAI = redactSensitiveForAI(payloadForAI, host);

    // additional key-based scrubbing (CONFIDENTIAL_KEYWORDS=serial,password,token)
    const keywords = String(env.CONFIDENTIAL_KEYWORDS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (keywords.length) payloadForAI = scrubByKey(payloadForAI, keywords, '[REDACTED_HIDDEN]');

    // Redact top-level host field (private IPs survive scrubString)
    if (typeof payloadForAI.host === 'string') {
      payloadForAI.host = '[REDACTED_HOST]';
    }

    // Redact any remaining IP addresses in the summary field
    if (typeof payloadForAI.summary === 'string') {
      // ⚠️ THE SAME RULE, A DIFFERENT POLICY: every address goes, private ones included. It
      // carried its own copy of the address regex — the copy that was NOT fixed when the
      // identifier defect was found in the redactor, which is exactly how the second instance
      // of a class arrives. Measured at the time: neither live payload's summary carries an
      // `EE-` token, so this was a latent duplicate rather than a live defect.
      payloadForAI.summary = scrubIPv4KeepingProductIds(payloadForAI.summary, () => '[REDACTED_HOST]');
    }

    // Also redact private IPs in nested service/evidence strings
    const privateIpRe = /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g;
    function scrubPrivateIps(obj) {
      if (typeof obj === 'string') return obj.replace(privateIpRe, '[REDACTED_IP]');
      if (Array.isArray(obj)) return obj.map(scrubPrivateIps);
      if (obj && typeof obj === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(obj)) out[k] = scrubPrivateIps(v);
        return out;
      }
      return obj;
    }
    payloadForAI.services = scrubPrivateIps(payloadForAI.services);
    payloadForAI.evidence = scrubPrivateIps(payloadForAI.evidence);

    payloadForAI = { ...payloadForAI, _meta: { ...(payloadForAI?._meta || {}), wasRedacted: true, redactor: used } };
  } else {
    payloadForAI = { ...payloadForAI, _meta: { ...(payloadForAI?._meta || {}), wasRedacted: false } };
  }

  // Ensure placeholder only if a serial was detected
  if (payloadForAI?._meta?.serialFound && detectedSerial) {
    const s = String(payloadForAI.summary ?? '').trim();
    if (!/\bSerial\s*[:=]/i.test(s)) {
      payloadForAI.summary = `${s}  Serial: [REDACTED_HIDDEN]`;
    } else {
      payloadForAI.summary = s.replace(/\bSerial\s*[:=]\s*([A-Za-z0-9._-]+)/i, 'Serial: [REDACTED_HIDDEN]');
    }
  }

  return payloadForAI;
}

/* ------------------------- OpenAI & reporting -------------------------- */

/**
 * The OpenAI model used when OPENAI_MODEL is unset (EE 2.0.0, marketing task #203 — the small model it named until then was a generation stale). Chosen on
 * 2026-10-11 against OpenAI's own pages, read raw: https://developers.openai.com/api/docs/models lists `gpt-6-luna` as
 * "Our most efficient model for focused, high-volume tasks" ($0.10 / $0.50 per MTok, 128K max output, 1.05M context), and
 * https://developers.openai.com/api/docs/deprecations maps the previous small model (`gpt-5.4-nano`) to it. The request
 * sends only `model` and `input`, so no parameter a newer model refuses rides with it.
 */
export const DEFAULT_OPENAI_MODEL = 'gpt-6-luna';

/** The model the AI step asks for: the provider's own variable, or its default. */
export function aiModelFor(env = process.env) {
  const aiProvider = (env.AI_PROVIDER || 'openai').toLowerCase().trim();
  return aiProvider === 'claude'
    ? toCleanPath(env.ANTHROPIC_MODEL || 'claude-sonnet-4-6')
    : aiProvider === 'ollama'
    ? toCleanPath(env.OLLAMA_MODEL || 'llama3')
    : toCleanPath(env.OPENAI_MODEL || DEFAULT_OPENAI_MODEL);
}

async function maybeSendToOpenAI({ host, results, conclusion, promptMode = 'basic', outDir: presetOutDir = null, runId = null, pluginStatus = [] }) {
  // --- env & opts -----------------------------------------------------------
  const sendEnabled   = parseBool(process.env.AI_ENABLED);
  const redactEnabled = parseBool(process.env.OPENAI_REDACT, true);
  const aiProvider    = (process.env.AI_PROVIDER || 'openai').toLowerCase().trim();
  const model         = aiModelFor(process.env);
  const { resolveSecret } = await import('./utils/keychain.mjs');
  const keyRaw        = aiProvider === 'claude'
    ? await resolveSecret(process.env.ANTHROPIC_API_KEY)
    : aiProvider === 'ollama'
    ? 'ollama'   // Ollama needs no real key; OpenAI SDK requires a non-empty string
    : await resolveSecret(process.env.OPENAI_API_KEY);
  const key           = keyRaw ? String(keyRaw).trim() : null;

  // Per-scan folder — REQUIRED. Its only caller, scanSingleHost, creates it exclusively (createHostOutDir) so that EE
  // enrichment, compliance artifacts and the AI outputs share one folder. ⚠️ The fallback that used to compose a
  // directory here (`${safeHost(host)}_${nowStamp()}`, recursive mkdir) had no caller and was the same-second
  // collision's shape kept warm (1.1.1, audit seat's fold); it is gone, and a missing outDir is an error.
  if (!presetOutDir) throw new Error('maybeSendToOpenAI: outDir is required — scanSingleHost creates it with createHostOutDir');
  const outDir = presetOutDir;
  await fsp.mkdir(outDir, { recursive: true });

  // Paths (fixed names inside per-scan folder)
  const adminRawPath   = path.join(outDir, 'scan_conclusion_raw.json');
  const adminHtmlPath  = path.join(outDir, 'scan_conclusion_raw.html');
  const aiPayloadPath  = path.join(outDir, 'scan_response_ai_payload.json');
  const aiSystemPromptPath = path.join(outDir, 'scan_response_ai_system_prompt.txt');
  const aiResponsePath = path.join(outDir, 'scan_response_ai.json');
  const aiTxtPath      = path.join(outDir, 'scan_response_ai.txt');
  const aiHtmlPath     = path.join(outDir, 'scan_response_ai.html');
  const aiErrPath      = path.join(outDir, 'scan_response_ai_error.json');

  // Ensure “Serial: …” appears in summary only if present
  const ensureSerialInSummary = (srcSummary, serialText) => {
    const s = String(srcSummary ?? '').trim();
    if (!s) return `Serial: ${serialText}`;
    if (/\bSerial\s*[:=]/i.test(s)) return s;
    return `${s}  Serial: ${serialText}`;
  };

  // Extract serial from conclusion/results/evidence
  const findSerial = () => {
    const direct = conclusion?.result?.serialNumber;
    if (typeof direct === 'string' && direct.trim()) return direct.trim();

    if (Array.isArray(results)) {
      for (const r of results) {
        const s = r?.result?.serialNumber;
        if (typeof s === 'string' && s.trim()) return s.trim();
      }
    }

    const scanText = (t) => {
      if (!t) return null;
      const m = String(t).match(/\bSerial\s*[:=]\s*([A-Za-z0-9._-]+)/i);
      return m?.[1] ? m[1].trim() : null;
    };
    const ev = conclusion?.result?.evidence;
    if (Array.isArray(ev)) {
      for (const e of ev) {
        const s1 = scanText(e?.banner);
        if (s1) return s1;
        const s2 = scanText(e?.info);
        if (s2) return s2;
      }
    }

    const svcs = conclusion?.result?.services;
    if (Array.isArray(svcs)) {
      for (const s of svcs) {
        const m = String(s?.banner ?? '').match(/\bSerial\s*[:=]\s*([A-Za-z0-9._-]+)/i);
        if (m?.[1]) return m[1].trim();
      }
    }
    return null;
  };

  // Basic pieces
  const baseSummary = conclusion?.result?.summary ?? conclusion?.summary ?? null;
  if (!baseSummary) {
    console.warn('[OpenAI] No conclusion.summary available; skipping.');
    return {
      file_paths: { folder: outDir, plain: null, ai_json: null, raw_json: null, html: null, admin_html: null },
      ai_conclusion: null,
      ai_status: 'no_summary',
    };
  }

  // Host OS hint for AI (if present)
  const hostOsHint = conclusion?.result?.host?.os || conclusion?.host?.os || null;

  // Compose summaries
  const detectedSerial = findSerial();
  const summaryWithFullSerial = detectedSerial ? ensureSerialInSummary(baseSummary, detectedSerial) : baseSummary;

  // --- Admin RAW (unsanitized) JSON + Admin HTML ----------------------------
  try {
    // `runId` ties this per-host raw to the run record written at scan start
    // (utils/run_record.mjs); `pluginStatus` is the manifest classifying every selected
    // plugin as ran|skipped|timeout|error — both additive, no existing consumer reads
    // either name (verified with `grep -rn "adminRaw\." cli.mjs`).
    const adminRaw = { host, summary: summaryWithFullSerial, results, conclusion, runId, pluginStatus };
    await fsp.writeFile(adminRawPath, JSON.stringify(adminRaw, null, 2), 'utf8');
    console.log('[OpenAI] Wrote admin RAW:', adminRawPath);

    try {
      const { buildAdminRawHtmlReport } = await import('./utils/raw_report_html.mjs');
      const adminHtml = await buildAdminRawHtmlReport({
        host,
        whenIso: new Date().toISOString(),
        summary: (conclusion?.result?.summary ?? summaryWithFullSerial) || '',
        services: Array.isArray(conclusion?.result?.services) ? conclusion.result.services : [],
        evidence: Array.isArray(conclusion?.result?.evidence) ? conclusion.result.evidence : []
      });
      await fsp.writeFile(adminHtmlPath, adminHtml, 'utf8');
      console.log('[AdminHTML] Wrote Admin RAW HTML:', adminHtmlPath);
    } catch (e) {
      console.warn('[AdminHTML] Failed to write Admin RAW HTML:', e?.message || e);
    }
  } catch (e) {
    console.warn('[OpenAI] Failed to write admin RAW:', e?.message || e);
  }

  // --- Build sanitized payload for AI ---------------------------------------
  const payloadForAI = buildAIPayload({ host, hostOsHint, summary: summaryWithFullSerial, results, conclusion, detectedSerial,
    redact: redactEnabled });

  // --- Bail out early if sending disabled -----------------------------------
  const providerLabel = aiProvider === 'claude' ? 'Claude' : aiProvider === 'ollama' ? 'Ollama' : 'OpenAI';
  if (!sendEnabled || !key) {
    // BUG2(a): distinguish "AI disabled" from "AI enabled but key unresolved" —
    // the old single message misdiagnosed a keychain/env key miss as AI_ENABLED=false.
    console.log(aiBailMessage({ sendEnabled, key, aiProvider, model }));
    return {
      file_paths: { folder: outDir, plain: null, ai_json: null, raw_json: adminRawPath, html: null, admin_html: adminHtmlPath },
      ai_conclusion: null,
      ai_status: sendEnabled ? 'key_unresolved' : 'skipped',
    };
  }

  // --- Write the payload we plan to send ------------------------------------
  try {
    await fsp.writeFile(aiPayloadPath, JSON.stringify(payloadForAI, null, 2), 'utf8');
    console.log(`[${providerLabel}] Wrote AI payload:`, aiPayloadPath);
  } catch (e) {
    console.warn(`[${providerLabel}] Failed to write AI payload:`, e?.message || e);
  }

  // --- Select prompt ---------------------------------------------------------
  let promptText = openaiSimplePrompt;
  if (String(promptMode).toLowerCase() === 'pro') {
    promptText = openaiProPrompt;
  } else if (String(promptMode).toLowerCase() === 'optimized') {
    promptText = openaiPromptOptimized;
  }

  // Prepend EE intelligence enrichment block if present (Pro/Enterprise tier)
  const eeBlock = conclusion?.result?.eeEnrichment?.enrichedPrompt;
  if (eeBlock) promptText = eeBlock + '\n\n---\n\n' + promptText;

  // --- Write the SYSTEM PROMPT we plan to send, beside the payload (EE 2.0.0, marketing task #204 finding 2) ---
  // On Pro and Enterprise the intelligence block above travels here, not in the payload, so the payload file alone was not
  // the record of what left the machine. Written BEFORE the request, as the payload is: the two files together are the
  // request's content (the model name and the key are the rest).
  try {
    await fsp.writeFile(aiSystemPromptPath, promptText, 'utf8');
    console.log(`[${providerLabel}] Wrote AI system prompt:`, aiSystemPromptPath);
  } catch (e) {
    console.warn(`[${providerLabel}] Failed to write AI system prompt:`, e?.message || e);
  }

  // --- Send to AI provider ---------------------------------------------------
  let aiConclusionText = null;
  // review fold 8: contain the serialization — hoisting userContent above the
  // try (so the catch can name the timeout) must not let a JSON.stringify throw
  // (e.g. a circular payload) escape maybeSendToOpenAI uncaught. (payloadForAI is
  // already serialized once at the aiPayloadPath write above, so this is
  // defensive; the fallback keeps the timeout math + stub path alive.)
  let userContent;
  try {
    userContent = `Scan payload:\n${JSON.stringify(payloadForAI, null, 2)}`;
  } catch (e) {
    console.warn(`[${providerLabel}] Failed to serialize AI payload:`, e?.message || e);
    userContent = `Scan payload:\n${String(payloadForAI?.summary ?? '(unserializable payload)')}`;
  }
  // AbortController timeout — prevents the pipeline hanging on a stalled AI provider.
  // BUG1: scale with payload size (cloud-scale 28-40KB payloads exceeded the old
  // flat 120s default and aborted); an explicit NSA_AI_TIMEOUT_MS still wins.
  // Hoisted above the try so the catch's fail-visible stub can name the timeout.
  const AI_TIMEOUT_MS = computeAiTimeoutMs({
    payloadBytes: Buffer.byteLength(userContent, 'utf8'), // optional fold: UTF-8 bytes, not UTF-16 units
    host,
    envOverride: process.env.NSA_AI_TIMEOUT_MS,
  });
  // (ad) Hoisted with the timeout so the catch can tell the three failures apart by what was OBSERVED: whether this
  // AbortController fired (the AI timeout ran out), how long the call took, and the fetch rejections the SDK was
  // handed (providerFetch records them — the SDK drops the cause — and re-sends once when nothing reached the provider).
  const ac = new AbortController();
  let aiStartMs = null;
  const providerFetch = aiProviderFetch({
    onRetry: (_e, codes) => console.warn(`[${providerLabel}] Could not connect (${codes.join(', ')}); retrying once.`),
  });
  try {
    console.log(`[${providerLabel}] Sending summary, model:`, model);

    let resp;

    aiStartMs = Date.now();
    const aiTimer = setTimeout(() => ac.abort(), AI_TIMEOUT_MS);

    try {
      if (aiProvider === 'claude') {
        // --- Claude (Anthropic) ---
        const { default: Anthropic } = await import('@anthropic-ai/sdk');
        // R-3: maxRetries:0 so the outer AbortController/timeout can't race the
        // SDK's own internal retry loop (which would multiply the wall-clock).
        const client = new Anthropic({ apiKey: key, maxRetries: 0, fetch: providerFetch.send });

        resp = await client.messages.create({
          model,
          max_tokens: 16384,
          system: promptText,
          messages: [
            { role: 'user', content: userContent }
          ]
        }, { signal: ac.signal, timeout: AI_TIMEOUT_MS });

        console.log(`[${providerLabel}] Response id:`, resp?.id ?? '(unknown)');

        // Extract text from Claude response
        aiConclusionText = (resp?.content ?? [])
          .filter(b => b.type === 'text')
          .map(b => b.text)
          .join('\n')
          .trim() || null;
      } else if (aiProvider === 'ollama') {
        // --- Ollama (OpenAI-compatible API) ---
        const { default: OpenAI } = await import('openai');
        const ollamaBase = process.env.OLLAMA_BASE_URL || 'http://localhost:11434/v1';
        const client = new OpenAI({ baseURL: ollamaBase, apiKey: key, maxRetries: 0, fetch: providerFetch.send }); // R-3

        resp = await client.chat.completions.create({
          model,
          messages: [
            { role: 'system', content: promptText },
            { role: 'user', content: userContent }
          ]
        }, { signal: ac.signal, timeout: AI_TIMEOUT_MS });

        console.log(`[${providerLabel}] Response id:`, resp?.id ?? '(unknown)');

        aiConclusionText = resp?.choices?.[0]?.message?.content?.trim() || null;
      } else {
        // --- OpenAI ---
        const { default: OpenAI } = await import('openai');
        const client = new OpenAI({ apiKey: key, maxRetries: 0, fetch: providerFetch.send }); // R-3

        if (client.responses?.create) {
          resp = await client.responses.create({
            model,
            input: [
              { role: 'system', content: promptText },
              { role: 'user', content: userContent }
            ]
          }, { signal: ac.signal, timeout: AI_TIMEOUT_MS });
        } else if (client.chat?.completions?.create) {
          resp = await client.chat.completions.create({
            model,
            messages: [
              { role: 'system', content: promptText },
              { role: 'user', content: userContent }
            ]
          }, { signal: ac.signal, timeout: AI_TIMEOUT_MS });
        } else {
          throw new Error('OpenAI SDK: neither responses.create nor chat.completions.create is available.');
        }

      console.log(`[${providerLabel}] Response id:`, resp?.id ?? resp?.choices?.[0]?.id ?? '(unknown)');

      // Extract assistant text (robust)
      const extractAssistantText = (r) => {
        try {
          if (typeof r?.output_text === 'string' && r.output_text.trim()) return r.output_text.trim();
          const msg = r?.choices?.[0]?.message?.content;
          if (typeof msg === 'string' && msg.trim()) return msg.trim();
          const texts = [];
          const walk = (v) => {
            if (!v) return;
            if (Array.isArray(v)) return v.forEach(walk);
            if (typeof v === 'object') {
              if (typeof v.text === 'string') texts.push(v.text);
              if (typeof v.content === 'string') texts.push(v.content);
              for (const k of Object.keys(v)) walk(v[k]);
            }
          };
          walk(r?.output);
          const combined = texts.join('\n').trim();
          return combined || null;
        } catch {
          return null;
        }
      };

      aiConclusionText = extractAssistantText(resp);
    }
    } finally {
      clearTimeout(aiTimer);
    }

    // (eo) The text may name only the scan's CVE findings. Checked HERE, after every provider branch has set the text and
    // before any file is written, so the TXT, the HTML and the printed `ai_conclusion` all carry the same text. The
    // findings are the ids the engine ATTRIBUTED (Enterprise's finding queue, a service's CVE field), read from its
    // records, never from the response or from any text. The raw response in scan_response_ai.json stays the record of
    // what the model said; its `nsauditorMeta.cveCheck` names what was marked. A response that names no CVE id, and
    // carries none of NSAuditor's marks or notice wording, is left exactly as it was.
    const scanIds = scanCveIds({ payload: payloadForAI, queue: conclusion?.result?.eeEnrichment?.queue });
    const cveCheck = checkAiCveIds({ text: aiConclusionText, engineIds: scanIds.findings, listedIds: scanIds.listed });
    aiConclusionText = cveCheck.notice ? `> ${cveCheck.notice}\n\n${cveCheck.text}` : cveCheck.text;
    if (cveCheck.notice) {
      const { notScanFindings: n, listedNotAttributed: l } = cveCheck.record;
      console.warn(`[${providerLabel}] CVE ids in the AI text: ${n.length} not among this scan's CVE findings${n.length ? ` (${n.join(', ')})` : ''}, ` +
        `${l.length} listed by the scan without attribution${l.length ? ` (${l.join(', ')})` : ''}; marked`);
    }

    // B113a: what share of the input the provider says it read. Written BESIDE the raw response, never into it.
    const inputCoverage = aiInputCoverage({ resp, promptText, userContent });
    const truncationCaveat = inputCoverage?.inputTruncated ? aiTruncationCaveat(inputCoverage) : null;

    // Write full AI response
    try {
      const meta = {
        ...(inputCoverage ? { inputCoverage } : {}),
        ...(cveCheck.record.responseCveIds.length || cveCheck.record.modelMarksRemoved ? { cveCheck: cveCheck.record } : {}),
      };
      const recorded = Object.keys(meta).length ? { ...JSON.parse(JSON.stringify(resp)), nsauditorMeta: meta } : resp;
      await fsp.writeFile(aiResponsePath, JSON.stringify(recorded, null, 2), 'utf8');
      console.log(`[${providerLabel}] Wrote AI response:`, aiResponsePath);
    } catch (e) {
      console.warn(`[${providerLabel}] Failed to write AI response:`, e?.message || e);
    }

    // Write TXT & HTML
    try {
      const lines = [
        ...(truncationCaveat ? [truncationCaveat, ``] : []),
        `Model: ${model}`,
        `Provider: ${providerLabel}`,
        `When: ${new Date().toISOString()}`,
        `Host: ${host}`,
        ``,
        // RELATIVE to this TXT's own directory (B111): the TXT is a shareable artifact, and an absolute path names the
        // operator's machine. All four AI files are written into outDir, so the name is the file name.
        `Payload path: ${path.relative(path.dirname(aiTxtPath), aiPayloadPath)}`,
        `Response path: ${path.relative(path.dirname(aiTxtPath), aiResponsePath)}`,
        ``,
        `==== ${providerLabel} Conclusion ====`,
        aiConclusionText ? aiConclusionText : '(no text content returned)'
      ];
      await fsp.writeFile(aiTxtPath, lines.join('\n'), 'utf8');
      console.log(`[${providerLabel}] Wrote AI TXT:`, aiTxtPath);

      if (typeof aiConclusionText === 'string' && aiConclusionText.trim()) {
        const html = await buildHtmlReport({
          host,
          whenIso: new Date().toISOString(),
          model,
          md: `${truncationCaveat ? `> ${truncationCaveat}\n\n` : ''}${aiConclusionText.trim()}`,
          // (eo) The verdict on each CVE id travels as data: the HTML never reads it from text (D1).
          cveMarks: cveCheck.record,
        });
        await fsp.writeFile(aiHtmlPath, html, 'utf8');
        console.log(`[${providerLabel}] Wrote AI HTML:`, aiHtmlPath);
      }
    } catch (e) {
      console.warn(`[${providerLabel}] Failed to write AI TXT/HTML:`, e?.message || e);
    }

    return {
      file_paths: {
        folder: outDir,
        plain: aiTxtPath,
        ai_json: aiResponsePath,
        raw_json: adminRawPath,
        html: aiHtmlPath,
        admin_html: adminHtmlPath
      },
      ai_conclusion: aiConclusionText,
      // review fold D: a 200 with no extractable text is NOT "ok" — the
      // end-of-scan summary must not read "OK" when there is no conclusion.
      ai_status: (typeof aiConclusionText === 'string' && aiConclusionText.trim()) ? 'ok' : 'empty',
      ai_input_coverage: inputCoverage,
    };
  } catch (err) {
    const errMsg = String(err?.message || err);
    console.error(`[${providerLabel}] Send failed:`, err?.stack || errMsg);
    const failure = classifyAiFailure({
      err, fetchErrors: providerFetch.record.errors, lastOk: providerFetch.record.lastOk, windowFired: ac.signal.aborted,
      elapsedMs: aiStartMs == null ? null : Date.now() - aiStartMs, timeoutMs: AI_TIMEOUT_MS,
      attempts: providerFetch.record.attempts,
    });
    try {
      await fsp.writeFile(aiErrPath, JSON.stringify({
        error: errMsg,
        stack: err?.stack || null,
        provider: aiProvider,
        model,
        // (ad) Additive keys: the observed class and the fetch rejections behind it (one per attempt; null when none).
        failureKind: failure.kind,
        windowFired: failure.windowFired,
        elapsedMs: failure.elapsedMs,
        timeoutMs: failure.timeoutMs,
        attempts: failure.attempts,
        cause: providerFetch.record.errors.length ? providerFetch.record.errors.map((e) => ({
          message: String(e?.message ?? e),
          causeMessage: e?.cause?.message != null ? String(e.cause.message) : null,
          codes: fetchErrorCodes(e),
        })) : null,
      }, null, 2), 'utf8');
      console.log(`[${providerLabel}] Wrote AI error:`, aiErrPath);
    } catch (e) {
      console.warn(`[${providerLabel}] Also failed to write error file:`, e?.message || e);
    }

    // BUG1 (fail-VISIBLE): also write a human-readable scan_response_ai.txt stub
    // so the operator sees WHY there is no AI conclusion (the JSON error file +
    // the console.error above both scroll away in a 3-cloud run). Names the error
    // and what to do: the NSA_AI_TIMEOUT_MS remedy only when this run's timeout fired (ad).
    let aiFailureStubPath = null;
    try {
      await fsp.writeFile(aiTxtPath, aiFailureStubText({
        host, model, providerLabel, errorMessage: errMsg,
        timeoutMs: AI_TIMEOUT_MS, whenIso: new Date().toISOString(), failure,
      }), 'utf8');
      aiFailureStubPath = aiTxtPath;
      console.log(`[${providerLabel}] Wrote AI failure stub:`, aiTxtPath);
    } catch (e) {
      console.warn(`[${providerLabel}] Also failed to write AI failure stub:`, e?.message || e);
    }

    return {
      file_paths: {
        folder: outDir,
        // review fold 16: keep `plain` NULL on failure — a downstream consumer
        // uses `plain != null` as an AI-success proxy. The visible stub is
        // surfaced on its own `ai_failure_stub` key + via ai_status/ai_error.
        plain: null,
        ai_json: null,
        ai_failure_stub: aiFailureStubPath,
        raw_json: adminRawPath,
        html: null,
        admin_html: adminHtmlPath
      },
      ai_conclusion: null,
      ai_status: 'failed',
      ai_error: errMsg,
      ai_failure: failure, // (ad) the observed class, for the end-of-scan line (architect C2)
    };
  }
}

/* ------------------------------- CLI ----------------------------------- */

/**
 * Why a webhook URL flag's value is refused before any address is looked at, or null: it is not a URL, or its scheme is
 * not one the flag takes. The value itself is never repeated — a Slack or Teams webhook URL carries its own credential.
 * @param {string} flag @param {unknown} value @param {string[]} schemes e.g. ['https:'] or ['http:', 'https:']
 */
function webhookSchemeRefusal(flag, value, schemes) {
  const wanted = schemes.length === 1 ? `an ${schemes[0].replace(':', '')} URL` : `an ${schemes.map((x) => x.replace(':', '')).join(' or ')} URL`;
  let protocol;
  try { protocol = new URL(String(value)).protocol; } catch { return `${flag} must be ${wanted}; the value given is not a URL`; }
  return schemes.includes(protocol) ? null : `${flag} must be ${wanted}; got ${protocol}`;
}

// (cx), security review on eb0991a (S3): a stray setting is named with its VALUE only when the value is a boolean word or
// a number of at most three digits — `OPENAI_API_KEY=sk-…` written after the command is printed `OPENAI_API_KEY=<value>`,
// so a refusal never copies a secret into a log.
function strayShown(t) {
  const i = t.indexOf('=');
  return /^(?:\d{1,3}|true|false|yes|no|on|off)$/i.test(t.slice(i + 1)) ? t : `${t.slice(0, i)}=<value>`;
}

export async function parseArgs(argv) {
  const args = { cmd: 'scan', host: undefined, plugins: 'all', insecureHttps: false };
  const a = argv.slice(2);
  // Help: bare `--help`/`-h`/`help` or completely empty invocation.
  // Recognized before the scan-default so it doesn't crash with
  // "--host or --host-file is required" on a help request.
  //
  // CE-0.1.30.1 reviewer M1: short flag `-h` only matches at `a[0]`. The
  // long-flag `--help` matches anywhere in argv (typing `nsauditor-ai
  // scan --help` should still print help). Pre-fix the parser had
  // `a.includes('-h')` which would match `-h` as a value of another
  // flag (e.g., `--alert-severity -h` would silently fire help instead
  // of failing argv validation). Same fix mirrored in the version branch
  // below.
  if (a.length === 0 || a[0] === '--help' || a[0] === '-h' || a[0] === 'help' ||
      a.includes('--help')) {
    args.cmd = 'help';
    return args;
  }
  // Version: bare `--version`/`-v`/`version`. CE-0.1.30.1 — same pre-license
  // dispatch as help so a discovery flag never errors with
  // "--host or --host-file is required" or with a missing-key fatal.
  if (a[0] === '--version' || a[0] === '-v' || a[0] === 'version' ||
      a.includes('--version')) {
    args.cmd = 'version';
    return args;
  }
  if (a.length && !a[0].startsWith('--')) args.cmd = a[0];

  // ⚠️ REFUSE `--flag=value` LOUDLY RATHER THAN IGNORING IT SILENTLY.
  //
  // `get()` below is an exact-token `indexOf('--' + name)`, so `--plugins=port_scanner` is a
  // DIFFERENT token and returns undefined. The consequences were not uniformly loud, which is
  // what made this worth a refusal rather than a note: `--host=1.2.3.4` yields undefined and the
  // CLI refuses because a missing host is checked, but `--plugins=port_scanner` fell through to
  // the `all` default and ran EVERY plugin against whatever the operator was scanning — a
  // materially different scan than they asked for, and one they cannot see.
  //
  // Measured before adding this: ZERO documented `=` usages anywhere in either repo. The shape
  // never worked, so nothing can depend on it, and refusing costs no working invocation.
  //
  // ⚠️ THIS IS A REFUSAL, NOT SUPPORT. Full `=` parsing touches every flag and every test that
  // depends on current parsing; it is its own lane. A loud refusal is strictly better than silent
  // divergence for every operator typing `=` today, and it leaves that lane a clean starting state.
  {
    const eqFlag = a.find((t) => typeof t === 'string' && /^--[a-z0-9][a-z0-9-]*=/i.test(t));
    if (eqFlag) {
      const [name, ...rest] = eqFlag.slice(2).split('=');
      // ⚠️ THROW, DO NOT `process.exit()` — and this was learned the hard way ONE HOUR AFTER
      // finding the same shape elsewhere. The first version called `process.exit(2)` here,
      // matching the webhook-rejection precedent a few lines below. `parseArgs` is EXPORTED and
      // called in-process by the test suite, so that exit killed the runner mid-file:
      // `cli_approval_surface.test.mjs` reported `tests 1 · pass 0` — a count of the FILE, with
      // every other case in it silently not running. An exported function that can kill its
      // caller's process is untestable by construction. The entry point below maps this code to
      // exit 2, so the operator-facing contract is unchanged.
      const err = new Error(`${eqFlag}: the --flag=value form is not supported. `
        + `Use a space: --${name} ${rest.join('=') || '<value>'}`);
      err.code = 'EFLAGSHAPE';
      throw err;
    }
  }
  // (cx), Community 1.6.0 (the operator's first run): `nsauditor-ai --host 192.168.1.1 … NSA_ALLOW_ALL_HOSTS=1` read the
  // setting as an ARGUMENT and ignored it without a word (and `--watch NAME=value` takes it as the flag's value). A token
  // shaped like an environment assignment — an upper-case name, `=` — is refused, as `--flag=value` is: the scan that
  // would run is not the one asked for. The entry point prints the command with the setting moved before it
  // (refusalHint). A lower-case `name=value` and a `./NAME=value` path are not this shape.
  {
    const stray = a.filter((t) => typeof t === 'string' && /^[A-Z_][A-Z0-9_]*=/.test(t));
    if (stray.length) {
      const one = stray.length === 1;
      const shown = stray.map(strayShown);
      const names = one ? shown[0] : `${shown.slice(0, -1).join(', ')} and ${shown[shown.length - 1]}`;
      const afterEnv = stray.some((s) => a[a.indexOf(s) - 1] === '--env');
      const err = new Error(`${names} ${one ? 'was read as an argument, not as a setting' : 'were read as arguments, not as settings'}`
        + ': an environment variable goes before the command'
        + (afterEnv ? '; after --env it names a file to read, not a setting' : ''));
      throw Object.assign(err, { code: 'EFLAGSHAPE', strayAssignments: stray });
    }
  }

  const get = (name) => {
    const i = a.indexOf(`--${name}`);
    if (i === -1) return undefined;
    const v = a[i + 1];
    if (!v || v.startsWith('--')) return true;
    return v;
  };

  args.host = get('host') || get('ip') || get('target');
  const p = get('plugins');
  if (p && p !== true && p.toLowerCase() !== 'all') {
    args.plugins = p.split(',').map((s) => s.trim()).filter(Boolean);
  } else if (p && p !== true && p.toLowerCase() === 'all') {
    args.plugins = 'all';
  }
  args.insecureHttps = !!(get('insecure-https') || get('insecure_https'));
  const hostFileVal = get('host-file') || get('host_file');
  args.hostFile = (hostFileVal && hostFileVal !== true) ? hostFileVal : undefined;
  const outVal = get('out');
  if (outVal && outVal !== true) process.env.SCAN_OUT_PATH = outVal;
  const portsVal = get('ports');
  args.ports = (portsVal && portsVal !== true) ? portsVal : null;
  const parallelVal = get('parallel');
  args.parallel = (parallelVal && parallelVal !== true) ? Math.max(1, parseInt(parallelVal, 10) || 1) : 1;
  args.failOn = get('fail-on') || get('fail_on') || null;
  if (args.failOn === true) args.failOn = null; // bare flag without value
  const ofVal = get('output-format') || get('output_format') || null;
  args.outputFormat = (ofVal && ofVal !== true) ? ofVal : null;

  // CTEM: continuous watch mode flags
  args.watch = !!(get('watch'));
  const intervalVal = get('interval');
  args.intervalMinutes = (intervalVal && intervalVal !== true) ? Math.max(1, parseInt(intervalVal, 10) || 60) : 60;
  // Every refusal from here on THROWS with code EFLAGVALUE (mapped to exit 2 at the entry point), never `process.exit`:
  // parseArgs is exported and driven in-process by the suite, and an exit here kills the runner mid-file (the EFLAGSHAPE
  // lesson — `--webhook-url` exited here until the next Community release after 1.0.0).
  const flagValue = (msg) => Object.assign(new Error(msg), { code: 'EFLAGVALUE' });
  const whUrl = get('webhook-url') || get('webhook_url') || null;
  if (whUrl && whUrl !== true) {
    // Not a URL, or a scheme other than http(s), is named as that — never as an internal address.
    const schemeRefusal = webhookSchemeRefusal('--webhook-url', whUrl, ['http:', 'https:']);
    if (schemeRefusal) throw flagValue(schemeRefusal);
    if (!(await isSafeWebhookUrl(whUrl))) {
      throw flagValue('Webhook URL rejected: private/loopback/metadata addresses are not allowed.');
    }
    // A plain-http alert URL is accepted (documented; whether to refuse it is a MAJOR-shaped decision, boarded), and the
    // operator is told once what it costs. The URL itself is never printed — it carries its own credential.
    if (new URL(whUrl).protocol === 'http:') {
      console.warn('[WARN] --webhook-url is a plain http URL: findings leave in the clear over plaintext HTTP on every '
        + 'watch alert sent to it — use an https URL');
    }
    args.webhookUrl = whUrl;
  } else {
    args.webhookUrl = null;
  }
  // The accepted values are the alert path's own rank table (SEVERITY_RANK), in any case. An unrecognised one used to
  // become `high` in silence — the rank fallback — while the alert echoed the typo; it is refused like every value flag.
  const alertSev = get('alert-severity') ?? get('alert_severity');
  const ALERT_SEVERITIES = Object.keys(SEVERITY_RANK);
  if (alertSev === undefined || alertSev === null) args.alertSeverity = 'high';
  else if (alertSev === true || !ALERT_SEVERITIES.includes(String(alertSev).toLowerCase())) {
    throw flagValue(`--alert-severity must be one of ${ALERT_SEVERITIES.join(' | ')}`);
  } else args.alertSeverity = String(alertSev).toLowerCase();
  // R4: by default a watch cycle alerts only hosts whose scan CHANGED; this restores an alert on every cycle.
  args.alertEveryCycle = !!(get('alert-every-cycle') || get('alert_every_cycle'));

  // ── EE 2.0.0 (cargo 3, D3/D5): the drift notification and the watch alert's payload mode ─────────────────────────
  const oneOf = (flag, allowed, dflt) => {
    const v = get(flag);
    if (v === undefined) return dflt;
    if (v === true || !allowed.includes(String(v).toLowerCase())) throw flagValue(`--${flag} must be one of ${allowed.join(' | ')}`);
    return String(v).toLowerCase();
  };
  const notifyUrl = get('notify-webhook');
  if (notifyUrl === true) throw flagValue('--notify-webhook requires a URL');
  args.notifyFormat = oneOf('notify-format', NOTIFY_FORMATS, null);
  args.notifySeverity = oneOf('notify-severity', NOTIFY_SEVERITIES, null);
  args.notifyPayload = oneOf('notify-payload', NOTIFY_PAYLOADS, null);
  if (notifyUrl === undefined) {
    const stray = [['notify-format', args.notifyFormat], ['notify-severity', args.notifySeverity], ['notify-payload', args.notifyPayload]]
      .filter(([, v]) => v !== null).map(([f]) => `--${f}`);
    if (stray.length) throw flagValue(`${stray.join(', ')} configure the drift notification and need --notify-webhook <url>`);
    args.notifyWebhook = null;
  } else {
    if (args.watch) {
      throw flagValue('--notify-webhook sends the drift file of a ONE-SHOT scan, and --watch writes none; '
        + 'watch-mode alerts use --webhook-url');
    }
    // https ONLY (the architect seat's read, F3): the URL is a credential and the body is scan content, so neither
    // crosses the network in the clear. --webhook-url is unchanged.
    let notifyProtocol = null;
    try { notifyProtocol = new URL(notifyUrl).protocol; } catch { /* not a URL — named just below */ }
    if (notifyProtocol === 'http:') {
      throw flagValue('--notify-webhook must be an https URL: it carries its own credential, and the drift it sends is scan content');
    }
    const notifySchemeRefusal = webhookSchemeRefusal('--notify-webhook', notifyUrl, ['https:']);
    if (notifySchemeRefusal) throw flagValue(notifySchemeRefusal);
    // The SAME boundary check --webhook-url gets: public destinations only, DNS-resolved.
    if (!(await isSafeWebhookUrl(notifyUrl))) {
      throw flagValue('--notify-webhook rejected: private/loopback/metadata addresses are not allowed');
    }
    args.notifyWebhook = notifyUrl;
  }
  args.alertPayload = oneOf('alert-payload', ALERT_PAYLOADS, 'full');
  if (get('alert-payload') !== undefined && !args.webhookUrl) {
    throw flagValue('--alert-payload shapes the --watch webhook alert and needs --webhook-url <url>');
  }

  // Compliance: framework selector + scope file. Forwarded to EE's
  // runCompliancePhase via enrichScan(). No-op without an EE Enterprise license.
  const complianceVal = get('compliance');
  args.compliance = (complianceVal && complianceVal !== true) ? complianceVal : null;
  const complianceScopeVal = get('compliance-scope') || get('compliance_scope');
  args.complianceScope = (complianceScopeVal && complianceScopeVal !== true) ? complianceScopeVal : null;

  // Per-scan account selection (EE 0.16.x). `--env <path>` loads a KEY=value env file
  // (override-on) for this scan; `--aws-profile <name>` selects a named profile
  // from ~/.aws/credentials. Both are wired into main() via resolveScanEnv().
  // get() returns undefined (absent), true (value-less flag), or the string value.
  // EE 0.33.0 (N2): longitudinal compliance evidence. Both are forwarded verbatim to
  // EE, which owns every default and every validation — CE never parses or defaults
  // them. Tri-state like `--env` and NOT the `--compliance-scope` collapse-to-null
  // form: a value-less `--sla-policy` must be an error in main(), because silently
  // nulling it is precisely the quiet skip this feature exists to remove.
  // `--history` is the spelling the `compliance attest` subcommand documents and the one
  // an operator types there; `--compliance-history` is the scan-path spelling. Both
  // resolve to the same value because they name the same directory. Accepting only one
  // is how a DOCUMENTED flag becomes a flag that does nothing — and that is exactly what
  // shipped in the first draft here, caught by RUNNING the command rather than reading
  // it. The EE guard that catches this class is scoped to /--compliance[A-Za-z-]*/, and
  // `--history` does not match it.
  const complianceHistoryVal = get('compliance-history') || get('compliance_history') || get('history');
  args.complianceHistory = complianceHistoryVal === undefined ? undefined : complianceHistoryVal;
  const slaPolicyVal = get('sla-policy') || get('sla_policy');
  args.slaPolicy = slaPolicyVal === undefined ? undefined : slaPolicyVal;
  const attestWindowVal = get('window');
  args.attestWindow = (attestWindowVal && attestWindowVal !== true) ? attestWindowVal : null;

  // ── the approval surface (EE 0.35.0) ────────────────────────────────────────
  // Parsed HERE with every other flag rather than read from `process.argv` in the
  // subcommand, so ONE parser owns the flag shapes. `attest` taught this: a second parser is a
  // second set of edge cases.
  //
  // ⚠️ CORRECTED 2026-08-15 — THIS COMMENT USED TO CLAIM THE PARSER OWNS THE `--flag=value` SHAPE.
  // It does not, and never has: `get()` is an exact-token `indexOf('--' + name)`, so `--flag=value`
  // is a DIFFERENT token and returns undefined. Measured: `--suppressions=/tmp/s.json` -> null,
  // while `--suppressions /tmp/s.json` -> "/tmp/s.json". The documented intent was right and the
  // code did the other thing, with nothing comparing them.
  // Consequences differ per flag and are NOT uniformly loud: `--host=1.2.3.4` yields undefined and
  // the CLI refuses ("Fatal: --host or --host-file is required"), but `--plugins=port_scanner`
  // falls through to the `all` default and SILENTLY runs every plugin instead of the one asked for.
  // Adding `=` support is a CLI-wide change touching every flag and belongs in its own measured
  // commit, not smuggled in beside a feature — boarded rather than done here.
  const str = (name) => { const v = get(name); return (v && v !== true) ? v : null; };
  // F1 air-gapped delivery: the hand-carry feed pipeline's flags. Parsed HERE for the same
  // reason `approvalArgs` is — a second parser is a second set of edge cases, and the approval
  // surface already paid for that with a ReferenceError on its first real invocation.
  args.feedArgs = {
    from: str('from'),
    out: str('out'),
    file: str('file'),
    cacheDir: str('cache-dir') ?? str('cache_dir'),
    // Boolean: present means true. NOT defaulted to true — an accumulating default means a
    // re-import never REPLACES, so a store the operator believes they refreshed silently keeps
    // every stale record it ever held.
    append: get('append') === true || str('append') === 'true',
    // D-95.3: the operator's OWN exploit-intelligence downloads ride the archive. The product
    // ships no KEV/EPSS data of its own; in an air-gapped enclave there is no other way to get it
    // across. `--extras-dir` is where import PLACES them, and the env lines are printed after.
    kev: str('kev'),
    epss: str('epss'),
    extrasDir: str('extras-dir') ?? str('extras_dir'),
    // `feed bundle --out-dir` (Enterprise, N241 session 3): a CARRIER directory of whole files instead of one merged
    // file; `--deltas-only` carries only `feed sync`'s deltas (the daily carry). Boolean, false when absent.
    outDir: str('out-dir'),
    deltasOnly: get('deltas-only') === true,
    // `feed sync` (Enterprise, N241): skip the KEV and EPSS downloads. Boolean, false when absent.
    noExploitIntel: get('no-exploit-intel') === true,
  };
  args.approvalArgs = {
    suppressions: str('suppressions'),
    keyPath: str('key'),
    source: str('source'),
    titlePattern: str('title-pattern') ?? str('title_pattern'),
    status: str('status'),
    rationale: str('rationale'),
    approver: str('approver'),
    email: str('email'),
    role: str('role'),
    team: str('team'),
    suppressionId: str('id'),
    expiresInDays: str('expires-in-days'),
    attestationLevel: str('attestation-level'),
    // Pack signing (EE 0.38.0). `--manifest` names ONE chain-of-custody envelope, because a
    // signature is scoped to one framework's envelope and the framework is read from the file
    // being signed — not guessed from a directory that holds seven of them.
    manifest: str('manifest'),
    publicKey: str('public-key') ?? str('public_key'),
    registry: str('registry'),
    compensatingControl: str('compensating-control'),
    force: !!get('force'),
  };
  const frameworkVal = get('framework');
  args.framework = (frameworkVal && frameworkVal !== true) ? frameworkVal : null;

  const envVal = get('env');
  args.env = envVal === undefined ? undefined : envVal; // string path, or true if value-less
  const awsProfileVal = get('aws-profile');
  args.awsProfile = awsProfileVal === undefined ? undefined : awsProfileVal;
  // Per-scan AWS region scoping (EE region cycle). `--aws-region <one|csv|all>`.
  // get() returns undefined (absent), true (value-less flag → error in main()),
  // or the raw string ('us-east-1' | 'us-east-1,eu-west-1' | 'all').
  const awsRegionVal = get('aws-region');
  args.awsRegion = awsRegionVal === undefined ? undefined : awsRegionVal;

  // ── the Pro `report` subcommand (Task 8) ────────────────────────────────────────────────────
  // ⚠️ CC-4: `--brand`/`--run`/`--out`/`--from` do NOT go through `str()` — `str()` collapses a
  // value-less flag to the SAME `null` an absent flag produces, and for these four that erases a
  // real distinction. `--brand` absent is a legitimate default (unbranded); `--brand` typed with
  // its value swallowed by a shell glob is an operator MISTAKE that must not silently produce the
  // exact same unbranded report while exiting 0 — "a flag that quietly does nothing is how an
  // operator concludes a subject was resolved" (runReport's own header). Same reasoning as the
  // existing `--sla-policy`/`--compliance-history` tri-state below: keep `get()`'s raw tri-state
  // (undefined absent / `true` value-less / string present) and let `runReport` refuse the `true`
  // case by name. `--format` is deliberately NOT included here — it has no valid "absent" default
  // (both absent and value-less already fail its enum check with a clear message), so collapsing
  // it via `str()` costs nothing.
  // `grc push` (CE 1.5.0 / EE 2.5.0): push a SAVED scan output folder to Vanta, Drata or Secureframe from a
  // connected machine. Parsed HERE, by the one parser, for the reason `feedArgs` is. The token is deliberately NOT a
  // flag: it stays COMPLIANCE_GRC_TOKEN in the environment, where the scan-time push reads it (a flag would put it in
  // shell history and the process table). Absent --frameworks = every scan_compliance_<fw>.json in the folder.
  const grcFrameworks = str('frameworks');
  args.grcArgs = {
    provider: str('provider'),
    from: str('from'),
    out: str('out'),
    frameworks: grcFrameworks ? grcFrameworks.split(',').map((f) => f.trim()).filter(Boolean) : null,
    // A SIGNED folder's trust anchor — the two arms of `compliance verify-pack`, as paths. Enterprise reads them only
    // after its licence, posture and argument gates, and refuses both together.
    registry: str('registry'),
    publicKey: str('public-key') ?? str('public_key'),
    // Community 1.6.0 / Enterprise 2.6.0: push an UNSIGNED folder with no key (refused by default). A bare flag reads true;
    // a value is passed on raw and Enterprise refuses it, so Community decides nothing about it.
    allowUnsigned: get('allow-unsigned') ?? null,
  };
  const fromVal = get('from');
  args.from = fromVal === undefined ? undefined : fromVal;
  args.format = str('format');
  const runVal = get('run');
  args.run = runVal === undefined ? undefined : runVal;
  const sinceVal = get('since');
  args.since = sinceVal === undefined ? undefined : sinceVal;
  const brandVal = get('brand');
  args.brand = brandVal === undefined ? undefined : brandVal;
  const reportOutVal = get('out');
  args.out = reportOutVal === undefined ? undefined : reportOutVal;
  args.allowPartial = a.includes('--allow-partial');

  return args;
}

/**
 * The LAST refusal main() makes before it resolves hosts, as a value: an unknown command, then a `scan` with
 * neither --host nor --host-file. The earlier flag, env, posture, GRC and region refusals are not modelled here. `null` means the command gets past both. main() prints `message` and exits
 * with `code`; the documented-command census (EE) drives the same function over every `nsauditor-ai scan` the
 * product teaches, so a documented command is judged by the code that would refuse it rather than by a copy
 * of its condition. A positional target is not a target (parseArgs reads the host only from a flag).
 * ⚠️ A value-less `--host` parses to `true` and passes here; main() then fails in parseHostArg (boarded).
 * @param {{ cmd?: string, host?: string|true, hostFile?: string }} args  parseArgs' result
 * @returns {{ message: string, code: number }|null}
 */
/**
 * EE 2.0.0: --notify-webhook sends the drift of a COMPLIANCE scan, so a run with no framework — from --compliance or
 * from COMPLIANCE_FRAMEWORKS, which --env may have loaded — would accept the flag and send nothing, ever. Refused.
 */
export function notifyRefusal({ notifyWebhook, compliance, envCompliance } = {}) {
  if (!notifyWebhook || compliance || envCompliance) return null;
  return { code: 2, message: 'Fatal: --notify-webhook sends the drift file of a compliance scan; name a framework '
    + 'with --compliance (or COMPLIANCE_FRAMEWORKS)' };
}

export const GRC_PUSH_USAGE = 'Usage: nsauditor-ai grc push --provider <vanta|drata|secureframe> --from <saved folder> '
  + '[--out <dir>] [--frameworks <fw,fw>] [--registry <path> | --public-key <pem> | --allow-unsigned]   (token: COMPLIANCE_GRC_TOKEN in the environment)';

/**
 * `grc push` — THIN FORWARD to Enterprise's grcPushFromFolderCommand (EE 2.5.0). Enterprise owns the licence check,
 * the NSAUDITOR_OFFLINE_ONLY refusal, the folder verification, the push and the exit code (0 every selected framework
 * delivered · 1 a violation or not delivered · 2 refused or could not measure); Community passes the capabilities it
 * resolved, exactly as `report` and `compliance attest` do, and translates nothing. `importEe` is the test seam.
 * @returns {Promise<{ lines: string[], exitCode: number }>}
 */
export async function runGrcCommand({ sub, grcArgs = {}, capabilities, env = process.env,
  importEe = () => import('@nsasoft/nsauditor-ai-ee') } = {}) {
  if (sub !== 'push') return { lines: [GRC_PUSH_USAGE], exitCode: 2 };
  let ee;
  try {
    ee = await importEe();
  } catch {
    return { lines: ['grc push requires the Enterprise package (@nsasoft/nsauditor-ai-ee).'], exitCode: 2 };
  }
  if (typeof ee?.grcPushFromFolderCommand !== 'function') {
    return { lines: [`grc push requires Enterprise 2.5.0 or newer (installed: ${ee?.version ?? 'unknown'}).`], exitCode: 2 };
  }
  const { provider = null, from = null, out = null, frameworks = null, registry = null, publicKey = null, allowUnsigned = null } = grcArgs ?? {};
  return ee.grcPushFromFolderCommand({ provider, from, out, frameworks, registryPath: registry, publicKeyPath: publicKey, allowUnsigned,
    capabilities, env });
}

export function scanTargetRefusal({ cmd, host, hostFile } = {}) {
  if (cmd !== 'scan') return { message: `Unknown command: ${cmd}`, code: 2 };
  if (!hostFile && !host) return { message: 'Fatal: --host or --host-file is required', code: 2 };
  return null;
}

// EE-0.3.2.5 (CE side): cloud-provider sentinel hosts ('aws' / 'gcp' /
// 'azure', case-insensitive) are NOT real DNS names — they're scoping
// tokens that EE cloud-scanner plugins (020/021/022/023/030) interpret
// as "this run targets the cloud provider via its API, not a network
// address." resolveAndValidate() returns ENOTFOUND for these, so pre-
// 0.3.2.5 customers had to set NSA_ALLOW_ALL_HOSTS=1 to bypass — which
// is undocumented AND disables the guard for legitimate RFC 1918 / IP
// targets in the same scan. Whitelist the sentinels in scanSingleHost
// so cloud scans Just Work and the env-var bypass remains scoped to
// its documented use case (local-network auditing).
//
// Hoisted to module scope so the Set is built once at module load
// rather than per scanSingleHost() call (reviewer L1 fold).
const CLOUD_SENTINEL_HOSTS = new Set(['aws', 'gcp', 'azure']);

/**
 * The CLI's scan-target SSRF guard (exported so tests drive the REAL code — 1.3.0 lane 1 E).
 * Cloud sentinels (aws/gcp/azure) skip it. NSA_ALLOW_ALL_HOSTS (1/true/yes/on only) lifts the WHOLE
 * guard on the CLI, loopback and metadata included — documented, and the local-network smoke tests
 * scan loopback that way. Otherwise a literal is classified by value in any spelling, and anything
 * that is not a literal is resolved with EVERY answer checked. Before 1.3.0 a digits-and-dots string
 * skipped resolution (/^[\\d.:[\\]]+$/), so '6425673729' — which the OS reads as 127.0.0.1 — was
 * scanned unchecked.
 *
 * PINNED SINCE EE 2.0.0 (R1b — the operator's ruling "CLI pins too"): it RETURNS the answer set it resolved, and
 * scanSingleHost runs the plugins inside `runPinned` with it, so the scan connects to the addresses this check looked at.
 * NSA_ALLOW_ALL_HOSTS relaxes WHICH answers are admitted, never whether one may change between the check and the connect:
 * under it the name is resolved WITHOUT a refusal and still pinned; a name that does not resolve is refused
 * (ETARGETUNRESOLVED) under it as without it — until the Community release after 1.0.0 it scanned unpinned.
 * @param {string} host
 * @param {Record<string,string|undefined>} [env]
 * @returns {Promise<Array<{ address: string, family: 4|6 }> | null>} the answers to pin; null for a literal or a sentinel
 */
export async function assertScanTargetAllowed(host, env = process.env) {
  // A refusal is an operator error, coded so the entry point names it and exits 2 rather than printing a stack.
  const refuse = (msg) => Object.assign(new Error(msg), { code: 'ETARGETREFUSED' });
  // A name that does not resolve was not refused by the guard — it cannot be scanned at all, because a scan connects only
  // to the addresses its check resolved. Its own code and its own sentence, with or without NSA_ALLOW_ALL_HOSTS (which
  // admits every address range, never an unresolved name). MCP refuses it the same way.
  const unresolved = (err) => Object.assign(new Error(`Host could not be resolved: ${host} (${err?.code ?? 'no answer'}) — `
    + 'a scan connects only to the addresses its host check resolved, so a target that does not resolve is not scanned'),
  { code: 'ETARGETUNRESOLVED' });
  const BLOCKED_ANSWER = 'Host resolves to blocked IP range';
  // B216: the shared resolver refuses a host that is not one host name (curl would expand `{}` / `[]` in it into names
  // outside the pin) BEFORE its lookup — a refusal, in both arms: NSA_ALLOW_ALL_HOSTS admits address ranges, not such a string.
  const notAName = (err) => err?.code === 'EHOSTSYNTAX'
    && refuse(`Host rejected before any lookup: ${JSON.stringify(host)} is not a valid host name — ${err.message}`);
  const isCloudSentinel = typeof host === 'string' && CLOUD_SENTINEL_HOSTS.has(host.toLowerCase());
  if (isCloudSentinel) return null;
  if (allowAllHosts(env)) {
    if (canonicalIp(host)) return null;
    try { return await resolveAndValidateAll(host, { checkAnswers: false }); } catch (err) { throw notAName(err) || unresolved(err); }
  }
  // (cx): the refused address rides on the error, so the entry point can say what it is and how to admit it
  // (refusalHint). The MESSAGE is unchanged: the run record's abortReason and the [ERROR] line quote it.
  if (isBlockedIp(host)) {
    throw Object.assign(refuse(`Scanning blocked address range is not allowed: ${host}`), { refusedAddress: host, refusedAddresses: [host] });
  }
  if (!canonicalIp(host)) {
    try {
      return await resolveAndValidateAll(host);
    } catch (err) {
      if (err?.message === BLOCKED_ANSWER) {
        throw Object.assign(refuse(`Host rejected by SSRF guard: ${err.message}`),
          { refusedAddress: err.address, refusedAddresses: err.addresses, refusedName: host });
      }
      throw notAName(err) || unresolved(err);
    }
  }
  return null;
}

export async function scanSingleHost(pm, host, plugins, opts, promptMode) {
  // SSRF guard — block loopback, private ranges, cloud metadata endpoints.
  // NSA_ALLOW_ALL_HOSTS=1 lifts this whole guard for local network auditing — loopback and metadata included (the MCP
  // server's guard admits private ranges only).
  // Cloud-sentinel hosts (see CLOUD_SENTINEL_HOSTS above) skip the guard.
  const answers = await assertScanTargetAllowed(host);
  // N2 (2.2.0): an IP literal is scanned as the canonical literal the check classified — never the typed spelling, which a
  // plugin's socket or command would hand to the OS resolver to read again (`8.8.8.8.`, `0x08080808`, `[2001:db8::1]`).
  host = canonicalIp(host) ?? host;

  // `manifest` classifies every selected plugin as ran|skipped|timeout|error with a reason.
  // Discarding it is what makes "no findings" ambiguous between a clean estate and one whose
  // plugins never loaded — see utils/run_record.mjs.
  // R1b: the plugins connect to the addresses the check resolved (utils/scan_pin.mjs), never to a second answer.
  const { results, conclusion, manifest: pluginStatus = [] } = await runPinned(answers ? { [host]: answers } : null,
    () => pm.run(host, plugins || 'all', opts));

  // Enrich conclusion with MITRE ATT&CK technique mapping
  const techniques = getAllTechniques(conclusion);
  if (techniques.length > 0) {
    conclusion.result = conclusion.result || {};
    conclusion.result.techniques = techniques;
  }

  // Pre-compute the per-scan output folder so EE enrichment, compliance
  // artifacts, and AI outputs all land in the same directory. maybeSendToOpenAI
  // will reuse this presetOutDir below.
  //
  // ⚠️ AN EXCLUSIVE CREATE (1.1.1 board): two scans of one host reaching this line in the same second used to share
  // one directory and the later one overwrote the earlier one's evidence — see createHostOutDir. `opts.nowStamp` is
  // a test seam (testHooks.nowStamp), absent in every real invocation.
  const outDir = await createHostOutDir(resolveBaseOutDir(), host, opts?.nowStamp ? { stamp: opts.nowStamp } : {});

  // EE enrichment hook — no-op if @nsasoft/nsauditor-ai-ee is not installed
  // or the license tier doesn't grant intelligenceEngine. Compliance + outDir
  // are forwarded so EE can write scan_finding_queue.json and SOC 2 artifacts.
  //
  // CE-0.1.30.5: forward the per-plugin `results` array. This is the hard
  // dependency that makes EE-0.3.2.1's cloud-finding harvester actually
  // work in production — pre-CE-0.1.30, EE only saw the concluder object
  // (single plugin output) and could not harvest findings from cloud
  // plugins (020/030/etc.) that live in pm.run().results[]. Without this
  // line, EE 0.3.2 emits a runtime warning ("CE 0.1.30+ … running with
  // older CE") AND continues to produce false-clean SOC 2 reports against
  // AWS accounts. EE 0.3.2 + CE 0.1.30 ship as a paired release; mixing
  // versions is supported but the EE-side cloud-harvest behavior requires
  // CE-0.1.30+ to take effect.
  // ⚠️ THE IMPORT AND THE CALL GET SEPARATE CATCHES, AND THE SPLIT IS THE POINT.
  // A single bare `catch {}` around both made "EE is not installed" — a legitimate,
  // expected, silent skip for every Community user — indistinguishable from "EE ran and
  // THREW", which silently deletes the deliverable: the scan exits 0, writes no compliance
  // report, and prints nothing. That is the false-clean shape, and it is the channel a
  // whole class of defects has reached production through (a malformed env var did exactly
  // this until 0.33.0 moved the parse). Absence stays silent; failure is named and the run
  // is marked, because an operator who asked for `--compliance` and got no report must not
  // have to diff directories to discover it.
  let ee = null;
  // The KEV/EPSS store's OWN `dataAsOf`, read from the same enrichment result CE already
  // receives — set (or left null) inside the try below, and hoisted here so it survives
  // past that block's scope. `null` means "not loaded for this host" — either EE is absent,
  // enrichment threw before reaching exploit intel, or the tier/store genuinely has none;
  // all three collapse to the same honest "not evaluated" reading for THIS host, and the
  // top-level scan loop aggregates across hosts (utils/run_record.mjs's `kevLoaded` is a
  // claim about the whole run, not a single host).
  let kevDataAsOf = null;
  let epssDataAsOf = null;
  // Enterprise's report of WHERE the NVD store/cache it read lives (board item 23) — null without EE.
  let nvdCache = null;
  // ⚠️ "NOT INSTALLED" AND "INSTALLED BUT BROKEN" ARE TWO EVENTS (1.1.1, the audit seat's T1-c ruling). This used to be
  // a bare `catch {}` read as "EE not installed — the ONLY silent case", and every import failure landed in it — measured
  // at EE 174212f: Enterprise imported names this Community did not export, so below the floor the whole EE stage
  // vanished without a word and the Pro delta read its rows RESOLVED. The package is RESOLVED first (utils/ee_load.mjs):
  // absence stays silent; a failed load is named on stderr and recorded on the conclusion, beside `eeEnrichmentError`.
  // `opts.importEE` / `opts.resolveEE`: test-only seams — absent in every real invocation.
  const eeLoad = await loadEnterprise({ importEE: opts?.importEE ?? null, resolveEE: opts?.resolveEE ?? null });
  ee = eeLoad.ee;
  if (eeLoad.loadError) {
    console.error(`[EE] Enterprise is installed but FAILED TO LOAD — this scan has no compliance report, no `
      + `intelligence enrichment and no analysis-agent findings: ${eeLoad.loadError}`);
    conclusion.result = conclusion.result || {};
    conclusion.result.eeLoadError = eeLoad.loadError;
  }
  // ⚠️ HOISTED DELIBERATELY, and only this value. `eeEnrichment` is `const` INSIDE the try below,
  // so reading it at the `appendHostWritten` call ~100 lines on is a ReferenceError — which the
  // suite caught as 16 failures rather than one, because every history comparison swallowed it as
  // "Failed to record/compare scan". Widening `eeEnrichment` itself would put the whole EE
  // envelope in a scope that does not need it; one holder is the smaller contract.
  let hostScopeScanned = null;
  try {
    const eeEnrichment = ee ? await ee.enrichScan(conclusion, {
      host,
      outDir,
      compliance:      opts.compliance ?? process.env.COMPLIANCE_FRAMEWORKS ?? null,
      complianceScope: opts.complianceScope ?? null,
      // EE 0.33.0 (N2). Forwarded verbatim; EE owns the defaults, the validation and
      // the path-or-object handling for the policy.
      complianceTrackSla:    opts.complianceTrackSla,
      complianceHistoryRoot: opts.complianceHistoryRoot,
      slaPolicy:             opts.slaPolicy,
      results,
      // ⚠️ WHAT EACH UPSTREAM DID, forwarded so EE can tell "nothing to map" from "my inputs
      // never ran". Without it the CPE mapper returns a silently empty result when discovery
      // times out, and the DISAPPEARANCE of its own coverage-gap records reads to the cross-run
      // delta as findings RESOLVED — measured on a live run, three such rows.
      pluginStatus,
      onWarn: (msg) => console.warn(`[EE] ${msg}`),
      // EE 2.0.0 (the drift file). The run id and the root the run records are written under (the SAME resolver
      // `appendHostWritten` below uses), so EE compares with the run `report --since prior` names; and `watch`, true
      // only from the watch loop, where EE writes no drift file. Pinned by tests/ee_drift_forwarding.test.mjs.
      runId: opts?.runId ?? null,
      runRecordRoot: resolveBaseOutDir(),
      watch: opts?.watch === true,
      // EE 2.0.0 (cargo 3, D3/D4): the opt-in drift notification, forwarded verbatim; EE validates every value again
      // and sends only on a compared drift that crossed a trigger. Pinned by tests/cli_notify_flags.test.mjs.
      notifyWebhook: opts?.notifyWebhook ?? null,
      notifyFormat: opts?.notifyFormat ?? null,
      notifySeverity: opts?.notifySeverity ?? null,
      notifyPayload: opts?.notifyPayload ?? null,
    }) : null;
    hostScopeScanned = eeEnrichment?.scopeScanned ?? null;
    // ⚠️ Read from `exploitIntel.stores`, NOT a top-level `exploit` key — measured against
    // EE's actual `enrichScan` return shape (`index.mjs`'s final `return { ... exploitIntel:
    // ctx.exploitIntel, ... }`), which nests the per-store `dataAsOf` at
    // `exploitIntel.stores.{kev,epss}.dataAsOf`. EE's own comment there says this object is
    // "ALWAYS PRESENT on a Pro scan, including when no store is configured" — so `null` here
    // means the store genuinely was not loaded, not that we asked the wrong field and got
    // `undefined` by accident. Independent of `enrichedPrompt` below: that governs whether the
    // AI prompt gets the enrichment envelope, not whether a store was loaded for this host.
    const stores = eeEnrichment?.exploitIntel?.stores;
    kevDataAsOf = stores?.kev?.dataAsOf ?? null;
    epssDataAsOf = stores?.epss?.dataAsOf ?? null;
    const nvd = eeEnrichment?.nvdStore;
    nvdCache = (nvd && typeof nvd.path === 'string')
      // Enterprise's N241 (e) posture rides along: whether this run could ask the live NVD API, and whether offline-only
      // was set. null from an Enterprise that did not report them (the reader then keeps that record's words).
      ? { path: nvd.path, source: nvd.source ?? null, state: nvd.state ?? null, responseCache: nvd.responseCache ?? null,
        onlineLookup: typeof nvd.onlineLookup === 'boolean' ? nvd.onlineLookup : null,
        offlineOnly: typeof nvd.offlineOnly === 'boolean' ? nvd.offlineOnly : null }
      : null;
    if (eeEnrichment?.enrichedPrompt) {
      conclusion.result = conclusion.result || {};
      conclusion.result.eeEnrichment = eeEnrichment;
    }
  } catch (err) {
    // EE IS PRESENT AND FAILED. Never silent: name the stage that was lost, and mark the
    // conclusion so a downstream reader can tell "no findings" from "the stage that finds
    // them did not run". Still non-fatal — a scan that completed its CE work is worth
    // keeping — but it is now a visible degradation rather than an invisible one.
    console.error(`[EE] enrichment FAILED — this scan has no compliance report, no `
      + `intelligence enrichment and no analysis-agent findings: ${err?.message ?? err}`);
    conclusion.result = conclusion.result || {};
    conclusion.result.eeEnrichmentError = String(err?.message ?? err);
  }

  const { file_paths: ai_file_paths, ai_conclusion, ai_status, ai_error, ai_input_coverage = null, ai_failure = null } = await maybeSendToOpenAI({
    host, results, conclusion, promptMode, outDir, runId: opts?.runId ?? null, pluginStatus,
  });
  // BUG1 (fail-VISIBLE): a one-line end-of-scan AI status so a failed/aborted AI
  // conclusion is not silently swallowed under the per-stage logs.
  console.log(aiSummaryLine({ host, ai_status, ai_error, ai_input_coverage, ai_failure }));

  // --- Scan history: record & compare ---
  let scanDiff = null;
  // The per-host summary [ScanHistory] records — also what a --watch cycle compares (1.3.0 items 4 + 11). Null when the
  // history step failed before building it; the watch delta reads null as NOT COMPARED, never as an empty scan.
  let scanSummary = null;
  // Whether THIS host actually landed in the run record's `hostsWritten` — distinct from
  // whether the scan itself succeeded. `appendHostWritten` can fail independently (a
  // malformed argument, a disk fault) while the rest of the scan completes cleanly, and the
  // top-level KEV/EPSS aggregation must count only hosts the record actually NAMES — a host
  // whose directory the record never mentions cannot be claimed to have been "evaluated"
  // through it, whatever its own enrichment found.
  let hostAppended = false;
  try {
    // ⚠️ `resolveBaseOutDir()`, NOT THE INLINE STRIP THAT USED TO BE HERE (board C3). The old
    // expression was `toCleanPath(...).replace(/\.[^/.]+$/, '')` — remove everything after the
    // last dot — so `--out …/ee-1.1.0` wrote the scan into `ee-1.1.0/` and its HISTORY into a
    // SIBLING `ee-1.1/`, created silently beside it. Both `ee-1.1/` and `ee-1.0/` are live
    // strays in this project's own evidence tree, which is how it was found: by looking at the
    // directory, not at the code.
    //
    // It is the EE 0.32.8 evidence-misplacement bug — "has a dot" read as "is a file" — surviving
    // in the one call site that never adopted the fixed resolver. A repair applied to a helper
    // does not reach a caller that does not use it, and the version-named directory convention
    // this project uses for its own evidence is exactly the shape that breaks.
    const outRoot = resolveBaseOutDir();

    // ⚠️ AND THE MOVE IS ANNOUNCED RATHER THAN SILENT. A user whose previous scans wrote history
    // to the stray sibling would otherwise find this scan reporting no prior run — a correct
    // statement about the new location that reads as "nothing changed since last time". Name the
    // file instead; it is not read any more and it is not deleted either. Same discipline as the
    // report command's stale-artifact notice: never let an old file pass for a current one.
    const legacyHistoryRoot = toCleanPath(
      process.env.SCAN_OUT_PATH || process.env.OPENAI_OUT_PATH || 'out'
    ).replace(/\.[^/.]+$/, '') || 'out';
    if (legacyHistoryRoot !== outRoot) {
      const here = await fsp.access(path.join(outRoot, HISTORY_FILE)).then(() => true, () => false);
      const there = await fsp.access(path.join(legacyHistoryRoot, HISTORY_FILE)).then(() => true, () => false);
      if (!here && there) {
        console.warn(`[scan] scan history now lives in ${outRoot}. An earlier build wrote it to `
          + `${legacyHistoryRoot}, which is NOT read any more — this scan starts a new history there. `
          + 'The old file is left on disk; nothing was deleted.');
      }
    }

    // Append this host to the run record now that its directory has landed — inside the
    // SAME try/catch as the rest of scan-history recording. utils/run_record.mjs documents
    // that a caller-side throw (e.g. a `dir`/`host` that fails to coerce) rejects straight to
    // its caller, unlike an fs fault, which `appendHostWritten` always wraps — so this call
    // must sit inside an existing try/catch or a malformed argument could fail an otherwise
    // fine scan. `opts.runId` is unset under CTEM watch mode (no single run record there);
    // skipping in that case is a scope decision, not an error.
    //
    // ⚠️ DELIBERATELY NOT `outRoot` ABOVE. The record NAMES this host's directory
    // (`dir: path.basename(outDir)`), so it must resolve the SAME root `outDir` was created
    // under — resolveBaseOutDir(), the resolver `baseOutDir` above (and maybeSendToOpenAI's
    // own fallback) already use. `outRoot` above is the OLDER inline expression
    // (`toCleanPath(...).replace(/\.[^/.]+$/, '')`), kept as-is here because it also locates
    // `scan_history.jsonl` — a different artifact with no directory references, so moving it
    // would relocate an existing file and is out of scope. The two resolvers agree only when
    // `--out` has no dot in it; resolveBaseOutDir()'s own header comment documents the
    // divergence as a fixed silent evidence-misplacement bug (`--out .../ee-0.32.8` read as a
    // file extension under the inline regex and scattered artifacts into the parent directory,
    // EE 0.32.8 pre-publish smoke gate). Do NOT "tidy" this back to match `outRoot` above —
    // that reintroduces the same bug for the run record.
    const runRecordRoot = resolveBaseOutDir();
    if (opts?.runId) {
      // ⚠️ THE EFFECTIVE SCOPE THIS HOST'S SCAN COVERED, never the flag — EE's resolver reports
      // what it actually resolved and CE records it per host, which is per PROVIDER on a cloud
      // scan. `null` on a network host or a CE-only install, and `null` means UNKNOWN rather than
      // "covered nothing": the delta stays silent when BOTH records lack it and fails closed when
      // only one carries it.
      hostAppended = await appendHostWritten(runRecordRoot, opts.runId, {
        host, dir: path.basename(outDir),
        scopeScanned: hostScopeScanned,
        aiInputCoverage: ai_input_coverage,   // B113a: per host, beside the scope
      });
    }

    const services = conclusion?.result?.services ?? [];
    // The legacy fallback's service share, graded by the shared service-flag table (1.3.0 (s1)) like every other reader.
    const serviceFindingsCount = conclusionFindings(conclusion, host).length;
    // review fold R-1: cloud plugins emit findings on `results[].result.findings`,
    // NOT as service-level attrs — so a cloud (--host aws) scan recorded
    // findingsCount:0 in scan_history over a 201-finding scan (a false-clean
    // history channel). Roll cloud findings into findingsCount + surface the split.
    const cloudFindingsCount = (results || []).reduce((n, r) => {
      const f = r?.result?.findings;
      return n + (Array.isArray(f) ? f.length : 0);
    }, 0);
    // ⚠️ DERIVED FROM THE REPORT LOADER, NOT SUMMED HERE (board C10). The two sums above are
    // KEPT because `cloudFindingsCount` still ships as its own field, but they no longer decide
    // `findingsCount`: they could not see the finding QUEUE, so a network host whose findings are
    // all CVE matches recorded ZERO — measured on the real 192.168.1.1 run, 0 against 37 queue
    // entries of which 21 carried CVEs. `scan_history` is a COMPARISON channel, so that zero
    // became "no change" on every subsequent scan, forever.
    //
    // The previous repair of this same channel added `cloudFindingsCount` when cloud plugins
    // recorded 0 over a 201-finding scan. That was per-producer, and a per-producer repair closes
    // only the producers it enumerates — which is how this channel came to be wrong twice. Using
    // the shaping `report --since` already uses means a producer the loader learns to read is
    // counted by BOTH channels on the same day, with nobody remembering to update this line.
    //
    // Read from DISK, not from memory: these are the exact bytes `report --since` will read, so
    // the two channels count the same artifacts and not two views of them. Both are written by
    // now — the envelope at the output stage, the queue by the enrichment hook.
    // ⚠️ ONE CALL FOR BOTH THE NUMBER AND ITS BASIS. They were two statements here, and a mutant
    // that reverted the count to the legacy sum kept the basis stamp — a line claiming to have
    // been counted the new way while holding an old-way number, which the end-to-end leg could
    // not see. Only the thing that produces the number may assert how it was produced.
    const derived = await deriveFindingsCount(outDir, host);
    const findingsCount = derived ? derived.count : (serviceFindingsCount + cloudFindingsCount);
    const findingsCountBasis = derived ? derived.basis : null;
    if (!derived) {
      // Falls back to the legacy sum WITHOUT claiming the new basis, so `computeDiff` treats the
      // line as pre-1.1.0 and refuses to subtract it against a properly-counted one rather than
      // silently comparing two different definitions of a finding.
      console.warn('[scan] could not derive findingsCount from the written artifacts; recording the '
        + 'legacy sum and marking the line as un-based, so no comparison is made across it.');
    }

    scanSummary = {
      timestamp: new Date().toISOString(),
      host,
      servicesCount: services.length,
      openPorts: services.filter((s) => s.status === 'open').map((s) => s.port),
      os: conclusion?.result?.host?.os ?? null,
      findingsCount,
      findingsCountBasis,
      // ⚠️ THE TIER THAT PRODUCED THE COUNT (board E9), read from the SAME resolver this file
      // already branches on twelve lines below, never re-derived. The tiers do not count the
      // same things — Enterprise writes a finding queue that Community never produces — so
      // `computeDiff` refuses to subtract across a tier boundary, and it can only do that if the
      // line says which tier counted. Without this field every leg of that refusal is
      // unreachable in production while its unit tests stay green.
      tier: getTierFromEnv(),
      cloudFindingsCount,
      // (co) with 011's results: a port where it offered no TLS version reads its 011 rows not measured, as --since does.
      services: historyServiceEntries(services, results),
      // 1.3.0 (s1) B: the basis stamp and the host-level service checks (a domain's DNS posture, wherever it landed).
      ...historyHostEntry(conclusion),
    };

    // Retrieve previous scan for this host before recording the new one
    const previous = await getLastScan(outRoot, host);
    await recordScan(outRoot, scanSummary);
    // CE: enforce 7-day JSONL retention (Pro/Enterprise: unlimited).
    // Note: concurrent parallel scans on the same outRoot can race here (TOCTOU);
    // acceptable for CE — production deployments should use a single scan process per directory.
    if (getTierFromEnv() === 'ce') {
      await pruneForCE(path.join(outRoot, HISTORY_FILE));
    }

    scanDiff = computeDiff(scanSummary, previous);
    if (previous) {
      console.log(`[ScanHistory] ${host}: ${scanDiff.summary}`);
    } else {
      console.log(`[ScanHistory] ${host}: First scan recorded.`);
    }
  } catch (err) {
    console.warn('[ScanHistory] Failed to record/compare scan:', err?.message || err);
  }

  return {
    host, results, conclusion, ai_file_paths, ai_conclusion, ai_status, ai_error, scanDiff,
    // Additive, consumed only by main()'s top-level KEV/EPSS aggregation for the run record.
    hostAppended, kevDataAsOf, epssDataAsOf, nvdCache,
    // Additive (1.3.0 items 4 + 11): what a --watch cycle compares, host by host.
    scanSummary,
    // Additive (1.3.0 build 4, Gate 3-A F-1): the plugin manifest, so the Markdown report says an audit that did not run
    // — 060's decline of an IP address — the same way scan_host's does. The run record already carries it.
    pluginStatus,
  };
}

// The run record's `kevLoaded`/`kevSnapshot` (and the same pair for epss) are a claim about
// the WHOLE run, read by Task 4's consumer as one sentence covering every finding on the
// page ("Known-exploited status evaluated against the CISA KEV snapshot dated <date>") — so
// the aggregate across hosts must be ALL-OR-NOTHING, never "first non-null" and never "last
// host wins":
//   - loaded:true  only if EVERY WRITTEN host reported a non-null `dataAsOf` for this store.
//   - any written host lacking one -> loaded:false (a warning names how many DID have it) —
//     a run where the store was present for host 1 and absent for host 2 must not print
//     "evaluated" over host 2's findings; that is the same false clean this whole fix exists
//     to remove, with the sign flipped.
//   - all loaded but disagreeing on the date -> loaded:true, snapshot:null, plus a warning —
//     a snapshot date true for some hosts and wrong for others is worse than no date at all.
// Scoped to hosts with `hostAppended === true` — a host the record does not NAME in
// `hostsWritten` cannot be the subject of a claim the record makes, whatever its own
// enrichment found (see `hostAppended`'s own comment in scanSingleHost).
function aggregateStoreLoad(writtenOutputs, field, label) {
  if (writtenOutputs.length === 0) return { loaded: false, snapshot: null };
  const values = writtenOutputs.map((o) => o[field] ?? null);
  const present = values.filter((v) => v != null);
  if (present.length < values.length) {
    console.warn(`[RunRecord] ${label} store was loaded for only ${present.length} of `
      + `${values.length} written host(s) — recording ${label} as NOT loaded for this run.`);
    return { loaded: false, snapshot: null };
  }
  const unique = [...new Set(present)];
  if (unique.length > 1) {
    console.warn(`[RunRecord] ${label} store dataAsOf disagreed across written hosts `
      + `(${unique.join(', ')}) — recording loaded with no snapshot date.`);
    return { loaded: true, snapshot: null };
  }
  return { loaded: true, snapshot: unique[0] };
}

/* -------------------- CI/CD severity threshold helpers ------------------- */

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

async function readSecretFromStdin(keyName) {
  if (!process.stdin.isTTY) {
    // Piped input
    return new Promise((resolve) => {
      let data = '';
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (chunk) => { data += chunk; });
      process.stdin.on('end', () => resolve(data.trim() || null));
    });
  }
  // Interactive prompt
  const { createInterface } = await import('node:readline');
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => {
    rl.question(`Enter value for ${keyName}: `, (answer) => {
      rl.close();
      resolve(answer.trim() || null);
    });
  });
}

/**
 * The highest severity rank (0-4) among the findings a conclusion carries — the `--fail-on` gate.
 * @param {object} conclusion
 * @returns {number} highest severity rank found (0-4); any concluded scan is at least info (0)
 */
export function maxSeverityInConclusion(conclusion) {
  // Every grade comes from the shared service-flag table (utils/service_flags.mjs, 1.3.0 (s1)) — the gate reads what the
  // Markdown report, SARIF and the CSV read, including a payload that landed in the conclusion's evidence. An open service
  // is graded OPEN_SERVICE_SEVERITY, the grade SARIF gives it ((s2)); any concluded scan is at least info.
  const open = (conclusion?.result?.services || []).some((s) => s.status === 'open');
  return Math.max(SEVERITY_RANK.info, open ? flagSeverityRank(OPEN_SERVICE_SEVERITY) : -1,
    maxRank(conclusionFindings(conclusion, '')));
}

/**
 * CLI GRC-push startup preflight. Gates on the SAME condition the push itself runs
 * under — a `scan` that requests a compliance framework — so a framework-less recon
 * scan or a non-scan command with a globally-set `COMPLIANCE_GRC_PROVIDER` is NEVER
 * hard-failed at startup (the push is gated by `runCompliancePhase` returning null
 * with no frameworks — `nsauditor-ai-ee/utils/compliance_phase.mjs`). When a push IS
 * configured, validate the config now via EE's `preflightGrcConfig` so a bad token /
 * control-map / provider / redaction mode fails IMMEDIATELY instead of after a full
 * scan (a real per-org UX gap for an MSP). GRC push is an EE feature, so:
 *   - not a scan / no framework / GRC not requested → no-op (never imports EE);
 *   - EE unavailable → skip silently (no EE ⇒ no push ⇒ nothing to preflight;
 *     mirrors the enrichScan EE-optional pattern);
 *   - EE too old to export the fn → skip;
 *   - a `GrcConfigError` from preflightGrcConfig PROPAGATES so main() can
 *     fail-fast (exit 1) with the module's token-free message.
 * @param {object} env - process.env (or a test env)
 * @param {object} [opts] - { cmd, frameworks, importEE(test seam) }
 * @returns {Promise<{ran:boolean, reason?:string}>}
 */
/**
 * STARTUP POSTURE VETO — `NSAUDITOR_OFFLINE_ONLY=1` against a configured egress path.
 *
 * EE raises this as an `NsauditorConfigError` from `resolveComplianceEnvOpts`, and exports
 * that function specifically so CE can fail fast at startup with the SAME definition of
 * "offline". Until now nothing called it, and the veto's only route into CE was through
 * `enrichScan` — which at the time meant a bare `catch {}` on the scan path that did not
 * abort the scan: it silently dropped the ENTIRE EE stage (intelligence, agents, the
 * compliance report). A quiet skip wearing a fail-fast's name, one repo over from the test
 * that forbids exactly that.
 *
 * ⚠️ THAT CATCH IS NO LONGER BARE — the tense above is deliberate and was wrong until now.
 * The import and the call carry SEPARATE catches (see the scan path below): absence stays
 * silent, because a Community user legitimately has no EE, while FAILURE is named and
 * `conclusion.result.eeEnrichmentError` is set. This docblock argued from its own file's
 * corrected defect, in the present tense, forty lines from the code that fixes it — and it
 * was the FOURTH site of one dead premise, the other three being EE's §16.1 row, the
 * `nsauditor_env` docblock and that test's assertion message. The preflight's REASON is
 * unaffected: a contradiction between two operator settings should stop the run at startup
 * regardless of how loudly a later failure would report itself.
 *
 * Deliberately NOT gated on the command and NOT gated on a licence tier — a contradiction
 * between two operator settings is a configuration error under every command, and
 * `enrichScan` never even evaluated it below Pro tier. `tests/cli_posture_preflight.test.mjs`
 * pins both of those as decisions rather than accidents, and explains why this exits 2 while
 * the GRC preflight below exits 1.
 *
 * EE stays optional: an unresolvable EE means no EE egress paths to veto, and that is a
 * reason, not a failure.
 *
 * @param {Record<string,string|undefined>} env
 * @param {{importEE?: Function}} [opts]  `importEE` is the test seam — these cases must not
 *   require EE to be installed, the same convention `preflightGrcIfRequested` uses.
 * @returns {Promise<{ran: boolean, reason?: string}>}
 * @throws the EE `NsauditorConfigError` verbatim, so main() can print it and exit 2
 */
export async function preflightNsauditorPosture(env, opts = {}) {
  const { importEE } = opts;
  let ee;
  try {
    ee = importEE ? await importEE() : await import('@nsasoft/nsauditor-ai-ee');
  } catch {
    return { ran: false, reason: 'ee-unavailable' };
  }
  if (typeof ee?.resolveComplianceEnvOpts !== 'function') return { ran: false, reason: 'ee-too-old' };
  ee.resolveComplianceEnvOpts(env);
  return { ran: true };
}

export async function preflightGrcIfRequested(env, opts = {}) {
  const { cmd, frameworks, importEE } = opts;
  if (cmd !== 'scan') return { ran: false, reason: 'not-scan' };
  if (!String(frameworks ?? '').trim()) return { ran: false, reason: 'no-frameworks' };
  if (!String(env?.COMPLIANCE_GRC_PROVIDER ?? '').trim()) return { ran: false, reason: 'not-requested' };
  let ee;
  try {
    ee = importEE ? await importEE() : await import('@nsasoft/nsauditor-ai-ee');
  } catch {
    return { ran: false, reason: 'ee-unavailable' };
  }
  if (typeof ee?.preflightGrcConfig !== 'function') return { ran: false, reason: 'ee-too-old' };
  // Config fail-fast. The zero-map guard runs UNSCOPED (frameworks not threaded) —
  // safe (no false-fails); a per-framework-empty map still warns+no_ops at push time.
  await ee.preflightGrcConfig(env);
  return { ran: true };
}

// `testHooks` is additive and test-only — every real invocation (the auto-run at the bottom
// of this file, and the published `bin`) calls `main()` with no argument, so `testHooks`
// defaults to `{}` and changes nothing about production behaviour. `testHooks.importEE`
// mirrors `preflightNsauditorPosture`'s `importEE` option elsewhere in this file: it lets a
// test drive the real scan pipeline (including this function's own run-record wiring) against
// a controlled, injected EE module — e.g. one whose `enrichScan` reports a specific KEV/EPSS
// `dataAsOf` — without depending on the real `@nsasoft/nsauditor-ai-ee` package, a real store
// file, or the machine's own license/tier state being any particular thing. An injected `importEE` counts as an
// INSTALLED package (utils/ee_load.mjs): to describe one that is NOT installed, pass `testHooks.resolveEE` throwing —
// a throwing `importEE` alone is now a package that is installed and FAILED to load, which the scan reports.
// Reconstructs a single tier word ('ce' | 'pro' | 'enterprise') from the resolved capability
// map — never from getTierFromEnv()'s own global cache. `runReport` below deliberately never
// reads that cache: `caps` is passed in as an argument specifically so Pro is reachable from the
// test suite via `resolveCapabilities('pro')` with no env override (see runReport's header), and
// a refusal message built from a DIFFERENT source than the one that gated the request would be
// able to name a tier inconsistent with the caps that were actually checked. resolveCapabilities()
// is monotonic (ce ⊆ pro ⊆ enterprise), so checking one sentinel capability per tier, from the
// top down, exactly recovers the tier it was resolved from.
function tierLabelFromCaps(caps) {
  if (hasCapability(caps, 'cloudScanners')) return 'enterprise';
  if (hasCapability(caps, 'intelligenceEngine')) return 'pro';
  return 'ce';
}

/**
 * `report` subcommand handler.
 *
 * Consumes Tasks 4-7: `loadRun` (utils/report_inputs.mjs), `loadBrand` (utils/brand.mjs),
 * `renderExecutiveReport` (utils/executive_report.mjs), `renderJiraCsv` (utils/jira_export.mjs).
 *
 * `caps` is an ARGUMENT, never resolved inside this function — that is what makes the Pro path
 * testable via `resolveCapabilities('pro')` with no env override; an env override here would be
 * a licence bypass in product code. The real CLI dispatch (in `main()`, below) is the only
 * caller that resolves it from the environment, via `resolveCapabilities(getTierFromEnv())`.
 *
 * Never calls `console.log`/`console.error` directly: every line is accumulated into `stdout`/
 * `stderr` strings and returned, so the CLI dispatch can write them to the real streams and a
 * handler-level test can assert on exactly what would have been printed without spawning a
 * process.
 *
 * Exit codes (constraint 5 — an EXHAUSTIVE switch below, not an if/else, so an eleventh
 * `loadRun` reason can never fall through unclassified): **2** = the request itself is malformed
 * or refused (bad/missing flags, a flag mismatch, a tier refusal, `no-run`, `record-unreadable`,
 * a write failure) — fix the request or the environment. **1** = `loadRun` refused for any other
 * reason — fix the run by re-scanning. **0** = rendered (a caveated or zero-finding render is
 * still 0 — the exit code must never encode whether findings exist, and with `--since` it must
 * never encode WHETHER ANYTHING CHANGED either: a no-change delta and a twelve-new-exposure
 * delta both exit 0, and only could-not-measure is non-zero).
 *
 * `importEE` / `resolveEE` are test seams (utils/ee_load.mjs), absent in every real invocation.
 *
 * @returns {Promise<{ code: number, stdout: string, stderr: string }>}
 */
export async function runReport(args, caps, { importEE = null, resolveEE = null } = {}) {
  const outLines = [];
  const errLines = [];
  const log = (s) => outLines.push(s);
  const logErr = (s) => errLines.push(s);
  const finish = (code) => ({
    code,
    stdout: outLines.length ? `${outLines.join('\n')}\n` : '',
    stderr: errLines.length ? `${errLines.join('\n')}\n` : '',
  });

  // ⚠️ FLAGS VALIDATE BEFORE THE CAPABILITY GATE (constraint 4). Otherwise every flag error on
  // CE is reported as a tier problem and no flag validation is testable from the CLI at all.
  //
  // CC-4: a value-less `--brand`/`--run`/`--out`/`--from` must be FATAL, not silently absorbed
  // into the same behaviour as the flag never having been typed. `parseArgs` preserves the raw
  // tri-state for these four (see its own comment) precisely so this check can tell "the operator
  // never asked" (undefined — fine, defaults apply) apart from "the operator asked and the shell
  // ate the value" (`true` — a shell glob that matched nothing, a trailing flag with nothing
  // after it). `--brand` is the sharpest case: an absent brand and a swallowed brand path both
  // produce the identical unbranded default report at exit 0, so nothing downstream can ever
  // catch this after the fact — it must be caught here or never. Same precedent already applied
  // to `--sla-policy`/`--compliance-history` in the scan path, below.
  for (const [flag, val] of [['--from', args.from], ['--brand', args.brand],
    ['--run', args.run], ['--out', args.out], ['--since', args.since]]) {
    if (val === true) {
      logErr(`\`report\` needs a value for ${flag}. A flag that quietly does nothing is how an `
        + 'operator concludes a subject was resolved.');
      return finish(2);
    }
  }
  if (!args.from || typeof args.from !== 'string') {
    logErr('`report` needs `--from <out-dir>`.');
    return finish(2);
  }
  const format = String(args.format ?? '');
  if (!['executive', 'jira'].includes(format)) {
    logErr('`report` needs `--format executive` or `--format jira`.');
    return finish(2);
  }
  if (args.brand && format === 'jira') {
    logErr('`--brand` applies to `--format executive` only; the jira format is a CSV with no '
      + 'branded surface. Refusing rather than ignoring the flag.');
    return finish(2);
  }

  if (!hasCapability(caps, 'clientReporting')) {
    logErr('`report` is a Pro capability. Your licence resolves to tier '
      + `"${tierLabelFromCaps(caps)}". No file has been written.`);
    return finish(2);
  }

  // A comparison needs the messages Enterprise corrected, which only the installed Enterprise holds. None installed, or one
  // that does not load, is stated as a limit of the comparison (scan_delta_view.mjs), never an error: the report still holds.
  const ee = typeof args.since === 'string' && args.since !== '' ? (await loadEnterprise({ importEE, resolveEE })).ee : null;
  const loaded = await loadRun(args.from, { runId: args.run ?? null, allowPartial: !!args.allowPartial },
    { tier: tierLabelFromCaps(caps), reworded: rewordedTextOf(ee) });
  if (!loaded.ok) {
    logErr(loaded.message);
    // MAP BY REASON, not by "loadRun said no" — an EXHAUSTIVE switch over the eleven documented
    // reasons, with a loud default. `no-run` and `record-unreadable` are COMMAND/environment
    // problems (fix the invocation or the filesystem); every other reason is a RUN problem the
    // operator fixes by re-scanning.
    switch (loaded.reason) {
      case 'no-run':
      case 'record-unreadable':
        return finish(2);
      case 'aborted-run':
      case 'ambiguous-run':
      case 'binding-mismatch':
      case 'incomplete-run':
      case 'older-format':
      case 'partial-hosts':
      case 'record-absent-inside-window':
      case 'record-absent-outside-window':
      case 'unknown-schema':
        return finish(1);
      default:
        logErr(`report: internal error — loadRun returned an unrecognised refusal reason `
          + `"${loaded.reason}". Refusing rather than guessing whether this is a command or a `
          + 'run problem.');
        return finish(2);
    }
  }

  const { model } = loaded;
  log(`[report] runId ${model.runId} · started ${model.startedAt}`);
  // The container census ran inside loadRun. A container holding finding-like objects that
  // no reader opens is announced to the OPERATOR here and disclosed to the READER in the
  // report itself — two audiences, two surfaces, because a warning nobody reads is not a
  // guard, and the artifact is what reaches the customer.
  for (const u of (model.unreadContainers ?? [])) {
    for (const [container, n] of Object.entries(u.unread)) {
      logErr(`[report] WARNING: ${n} finding-like object(s) on host ${u.host} live in `
        + `\`${container}\`, which this report does not read. They are NOT in the output.`);
    }
  }
  // Both caveats are independent facts about the SAME run and either can hold without the
  // other — a run can be missing hosts AND never have recorded completion at once. Two separate
  // `if`s, deliberately, not `if`/`else if`: the latter would silently drop whichever caveat it
  // checked second, which is exactly the "operator concludes the wrong thing from what they see"
  // failure this feature exists to prevent.
  if (model.coverage.partial) {
    // ⚠️ `model.coverage.missing` names only the NAMED-missing hosts — an unparseable `--host`
    // input is counted but can never be named (report_inputs.mjs's own computeMissing split), so
    // `missing.length` alone would read a run with only an unparseable deficit as "0 missing"
    // while `coverage.partial` is true. `requested - written` is the authoritative count
    // regardless of whether the deficit can be named.
    const gap = Math.max(0, model.coverage.requested - model.coverage.written);
    log(`[report] coverage: partial — ${gap} of ${model.coverage.requested} not scanned`);
  }
  if (model.coverage.incomplete) {
    log('[report] coverage: incomplete — the run did not record completion');
  }

  // ── `--since`: the cross-run delta. Placed AFTER the coverage caveats so a partial or
  // incomplete CURRENT run is already disclosed before any delta verdict is read.
  let sinceDelta = null;
  // A refused COMPARISON still renders and still exits 2: the artifact says the comparison was
  // refused, and could-not-measure stays loud.
  let sinceRefusalCode = 0;
  if (typeof args.since === 'string' && args.since !== '') {
    const view = await buildSinceView({ outRoot: args.from, model, since: args.since,
      allowPartial: !!args.allowPartial, tier: tierLabelFromCaps(caps), ee });
    view.out.forEach(log);
    view.err.forEach(logErr);
    // ⚠️ TWO KINDS OF EXIT 2, AND THE ARTIFACT IS WHAT DISTINGUISHES THEM (board C9). This line
    // used to `return finish(view.code)` for BOTH, so a refused comparison wrote no file at all
    // — and `executive_report.mjs`'s `delta-refused` block, which renders exactly the honest
    // artifact, was unreachable through every shipped path. The consultant's deliverable is
    // `--out client.html`; a refusal that leaves a STALE client.html there is worse than the
    // refusal, because the file they hand a client is from an earlier run and says nothing of it.
    // ⚠️ AND THE ARTIFACT MUST BE ABLE TO CARRY THE REFUSAL, OR IT MUST NOT BE WRITTEN. Only the
    // executive report renders the delta; `renderJiraCsv` never receives it. Writing a CSV that
    // says nothing while exiting 2 would make "exit 2 WITH an artifact" mean one thing for HTML
    // and the opposite for CSV — a contract that depends on the format is not a contract. Any
    // format that cannot state the refusal falls back to the request/run behaviour: write
    // nothing, name any stale file, exit 2.
    if (view.code !== 0 && (!view.delta || format !== 'executive')) {
      // The REQUEST or the RUN ITSELF was refused: nothing honest to render. Say so about any
      // file already on disk, so it cannot pass as this run's output.
      // ⚠️ `fsp`, NOT `fs` — this module imports only `node:fs/promises`. The first draft wrote
      // `fs.existsSync` and threw ReferenceError on the refusal path. It surfaced immediately
      // here; the same slip in `report_inputs.mjs` earlier this cycle sat under a bare `catch`
      // and read CLEAN. Same bug, opposite visibility, and the difference was the catch.
      const stale = args.out ? await fsp.access(args.out).then(() => true, () => false) : false;
      if (stale) {
        logErr(`[report] ${args.out} was NOT rewritten; it is from an earlier run.`);
      }
      return finish(view.code);
    }
    // ⚠️ CARRIED INTO THE ARTIFACT, not only printed. stdout reaches the OPERATOR, who knows what
    // the tool does; the HTML reaches the CLIENT being billed.
    sinceDelta = view.delta ?? null;
    sinceRefusalCode = view.code !== 0 ? view.code : 0;
  }

  let body;
  let ext;
  if (format === 'executive') {
    const brandResult = await loadBrand(args.brand ?? null);
    if (!brandResult.ok) {
      logErr(brandResult.message);
      return finish(2);
    }
    body = renderExecutiveReport(model, brandResult.brand, { renderedAt: new Date(), delta: sinceDelta });
    ext = 'html';
  } else {
    body = renderJiraCsv(model);
    ext = 'csv';
  }

  // Beside the run record, named for the run — deterministic across re-renders (a re-render of
  // the SAME run overwrites the same file rather than accumulating one file per render, which
  // would leave no way to tell which copy is current).
  const outPath = (args.out && typeof args.out === 'string')
    ? args.out
    : path.join(args.from, `report_${model.runId}.${ext}`);

  try {
    await fsp.writeFile(outPath, body, 'utf8');
  } catch (e) {
    // A WRITE FAILURE (an unwritable --out, a directory in its place, a missing parent, a full
    // disk) is an ENVIRONMENT problem, not a run problem: name the path and refuse loudly rather
    // than falling through as a silent 0.
    logErr(`report: could not write ${outPath}: ${e?.message || e}`);
    return finish(2);
  }
  log(`[report] wrote ${outPath}`);
  // ⚠️ THE ARTIFACT IS WRITTEN AND THE EXIT IS STILL 2 when the COMPARISON was refused. The
  // report rendered — that is what the 0 would be claiming — but the thing the operator ASKED
  // for could not be measured, and could-not-measure stays loud everywhere in this repo. The
  // artifact itself says which happened, so the pair is unambiguous: exit 2 WITH a file means
  // the comparison was refused and the file says so; exit 2 WITHOUT one means the request or the
  // run itself was refused.
  if (sinceRefusalCode !== 0) {
    logErr(`[report] the report was written, but the requested comparison was REFUSED — `
      + `${outPath} states that and contains no resolved, new or changed rows.`);
    return finish(sinceRefusalCode);
  }
  return finish(0);
}

/**
 * The one stderr line for a working-directory `.env` (never read; only --env names a file), or null. Community 1.1.2.
 * Existence by lstat ONLY: the file is never opened or parsed and no key name is printed. No line when the user passed
 * that same file with --env (realpath compare), because then the hint's own instruction has been followed.
 * @param {string|undefined} envPath  the --env value, as typed
 * @param {string} [cwd]
 */
export function workingDirEnvHint(envPath, cwd = process.cwd()) {
  const candidate = path.join(cwd, '.env');
  try { lstatSync(candidate); } catch { return null; }
  if (envPath) {
    const named = envPath === '~' ? homedir() : envPath.startsWith('~/') ? path.join(homedir(), envPath.slice(2)) : path.resolve(cwd, envPath);
    try { if (realpathSync(named) === realpathSync(candidate)) return null; } catch { /* the --env error path reports a missing file */ }
  }
  // one source line on purpose: tests/env_file_sources_census.test.mjs reads lines, and this one names --env
  return 'nsauditor-ai: ./.env was not loaded: a working-directory file is no longer read automatically. To use it pass --env ./.env, only for a file you wrote or trust.';
}

export async function main(testHooks = {}) {
  const args = await parseArgs(process.argv);
  const { cmd, host, plugins, insecureHttps, hostFile, parallel, failOn, outputFormat, watch, intervalMinutes, webhookUrl, alertSeverity, alertEveryCycle, alertPayload, notifyWebhook, notifyFormat, notifySeverity, notifyPayload, ports, compliance, complianceScope, complianceHistory, slaPolicy, attestWindow, framework, awsRegion, approvalArgs, feedArgs } = args;

  // Version: handled before license verification so it works without a key.
  // CE-0.1.30.1 — closes the discovery-flag UX gap where pre-fix
  // `nsauditor-ai --version` errored with "Fatal: --host or --host-file
  // is required". Output format mirrors GNU `--version` convention:
  // "<tool> <version>" on a single line, then exit 0.
  if (cmd === 'version') {
    console.log(`nsauditor-ai ${TOOL_VERSION}`);
    process.exit(0);
  }

  // Help: handled before license verification so it works without a key.
  if (cmd === 'help') {
    console.log(`nsauditor-ai — Modular AI-assisted network security audit platform

Usage:
  nsauditor-ai [scan] --host <ip|cidr|hostname> [options]
  nsauditor-ai [scan] --host-file <path> [options]
  nsauditor-ai report --from <dir> --format executive|jira [options]   (Pro/Enterprise)
  nsauditor-ai grc push --provider <vanta|drata|secureframe> --from <dir>
  nsauditor-ai license <subcommand>
  nsauditor-ai security <subcommand>
  nsauditor-ai validate
  nsauditor-ai version          (or --version / -v)
  nsauditor-ai help             (or --help / -h)

Scan options:
  --host, --ip, --target <h>   Target host, IP, or CIDR
  --host-file <path>           File with one host per line (cloud sentinels in the
                               file reconcile CLOUD_PROVIDER the same as --host)
  --env <path>                 Load a KEY=value env file before any subcommand runs (per-account
                               credentials). Override-on; missing file = hard error. The CLI
                               reads no other env file (a working-directory .env needs --env ./.env).
                               A file passed here is trusted like code.
  --aws-profile <name>         Use a named profile from the OS-default ~/.aws/credentials.
                               Implies CLOUD_PROVIDER=aws; overrides explicit AWS_* keys.
  --aws-region <r>             AWS region scope: one (us-east-1), CSV (us-east-1,eu-west-1),
                               or 'all' (every account-enabled region). Default: no intent —
                               region-scoped checks use AWS_REGION, else one region (with an
                               incomplete-coverage notice); CloudTrail trail discovery,
                               GuardDuty/Inspector and EC2 instances attempt every region.
  --plugins <list|all>         Plugins to run (e.g. 001,003,011 or "all"; default: all)
  --ports <list>               Ports ADDED to the default set (e.g. 22,80,443 or 161/udp;
                               a range such as 1-1000 is not parsed and adds nothing)
  --out <dir>                  Output directory for scan artifacts
  --parallel <n>               Parallel host concurrency (default 1)
  --fail-on <severity>         Exit 1 if a finding ≥ severity — the findings the md /
                               SARIF / CSV reports count, graded by one shared table:
                               SNMP default community, weak SSH / TLS, MCP checks, SMB
                               null session, self-signed / expired certificates, the
                               040 / 050 / 060 audits (060: the domain's SPF / DMARC /
                               NS), and Dangerous HTTP methods (medium) only where an
                               Allow header was read. Anonymous FTP / zone transfer /
                               null session only with FTP_CHECK_ANON / DNS_CHECK_AXFR
                               or DNS_AUDIT_AXFR_CHECK (060) / SMB_NULL_SESSION set;
                               not tested never trips it; any concluded scan is info.
                               Not CVEs or agent findings — exit 0 is not a clean host.
                               Exit 2: unknown severity or no conclusion.
  --output-format <fmt>        Additional report format: sarif | csv | md
  --insecure-https             Skip TLS validation on probed HTTPS targets
  --watch                      CTEM continuous ALERTING mode: re-scan on --interval and
                               compare each host with the previous cycle. --webhook-url
                               alerts a host whose scan changed (a service, its finding
                               count or a service check, or a comparison that could not be
                               made) and that has a finding at or above --alert-severity.
                               The first cycle sets the baseline and alerts nobody; a host
                               whose scan failed is reported on stdout and does not alert in
                               this release. NOT an evidence cadence —
                               it adds no retention or cross-run aggregation, skips SARIF/
                               CSV/Markdown output and --fail-on, and dies with this process.
                               Each tick is an ordinary scan, so with --compliance it writes
                               that tick's artifacts; nothing relates them across ticks. For
                               SOC 2 Type II history use a scheduler (cron/systemd/CI).
                               Watch mode scans each distinct host once per cycle; a
                               one-shot --host X,X scans X twice.
  --interval <minutes>         Watch interval (default 60)
  --webhook-url <url>          Send --watch alerts (must be public; private/loopback blocked)
  --alert-severity <sev>       Min severity to alert on: critical|high|medium|low|info (default: high)
  --alert-every-cycle          Alert every host with a finding at or above --alert-severity
                               on every --watch cycle, the first included (default: only
                               hosts whose scan changed)
  --alert-payload <mode>       full (default) | minimal — minimal drops the host, service and
                               description from each --watch alert
  --notify-webhook <url>       Enterprise, one-shot scans with --compliance only (never --watch):
                               POST the scan's drift (scan_drift_<fw>.json) when a control goes
                               to fail, a control loses measurement, or a new violation is at or
                               above --notify-severity. Public https URLs only; off by default
  --notify-format <fmt>        generic (default) | slack | teams (a Teams Workflows webhook)
  --notify-severity <sev>      critical | high (default) | medium | low | info — for new
                               violations only
  --notify-payload <mode>      minimal (default: no hostnames, resources, account ids or
                               finding text) | full
  --compliance <framework>     Map findings to controls. 'all' = all 8 frameworks, or a CSV of
                               soc2,hipaa,nist-csf,pci-dss,iso-27001,cis-v8,gdpr,nist-800-171
                               (aliases nist/pci/iso/cis, and 800-171 or cmmc for nist-800-171 --
                               nist stays NIST CSF). Unknown tokens fail fast. Enterprise only.
  --compliance-scope <path>    JSON file describing the assessment scope
  --compliance-history <dir>   Directory of prior scans (one subdirectory per scan). Turns on
                               SLA/MTTR longitudinal tracking against that history. Enterprise.
  --sla-policy <path>          JSON file of SLA thresholds per severity; defaults to the
                               shipped data/compliance/sla.json. Turns SLA tracking on by
                               itself. Relative paths resolve against the current
                               directory. Enterprise.

Compliance subcommands:
  nsauditor-ai compliance attest --history <dir> [--framework <fw>] [--window 6m|12m|90d]
                                 Aggregate the per-scan attestation records in <dir> into a
                                 multi-period (Type II) recurring-scan attestation. Reads
                                 scan_attestation_<fw>.json from each subdirectory, so a history
                                 you already have is aggregatable. Discovery is ONE level deep
                                 and the report says so. Exits 3 when no evidence is found — an
                                 empty history is a finding, not a pass. Enterprise.
  nsauditor-ai grc push --provider <vanta|drata|secureframe> --from <saved folder>
                       [--out <dir>] [--frameworks <fw,fw>]
                       [--registry <path> | --public-key <pem> | --allow-unsigned]
        Push a saved scan output folder from a connected machine (the scan can run on an
        isolated one). Verifies each scan_compliance_<fw>.json against its .sha256 sidecar and
        its chain-of-custody envelope first, and sends nothing if one fails. A framework signed
        with compliance sign-pack is pushed only if its signature verifies: give --registry or
        --public-key, as for compliance verify-pack, never from inside the folder (without one,
        exit 2). Given either, every selected framework must be signed (exit 2 otherwise).
        From Enterprise 2.6.0 an unsigned folder is refused (exit 2): its sidecars show
        corruption, not authorship. --allow-unsigned pushes it on its sidecars alone, and the
        push record says so. Reads COMPLIANCE_GRC_TOKEN and
        the other COMPLIANCE_GRC_* settings from the environment. Writes the push audit log to
        --out (default: <folder>-grc-push beside it), never into the folder. Exits 0 only when
        every framework was delivered. Refused under NSAUDITOR_OFFLINE_ONLY=1. Enterprise.
  nsauditor-ai feed bundle --from <dir-of-downloaded-NVD-feeds> --out <bundle.json.gz>
                           [--kev <known_exploited_vulnerabilities.json>]
                           [--epss <epss_scores.csv.gz>]
        --kev / --epss carry YOUR OWN downloads from CISA and FIRST inside the archive. No
        exploit data ships with this product; in an air-gapped enclave the archive is the only
        way across. Both are validated here, on the connected host, where a bad file can still
        be re-downloaded.
  nsauditor-ai feed bundle --from <dir-of-downloaded-NVD-feeds> --out-dir <carrier-dir> [--deltas-only]
                           [--kev <file>] [--epss <file>]
        Writes a CARRIER directory: every NVD year file and every \`feed sync\` change file
        (delta) whole, under its own name, with a manifest of their SHA-256s. Use it to carry
        a synced store (--from <store>/downloads); one merged file cannot hold all the years.
        --deltas-only carries the change files alone, for a store already built from a carrier.
  nsauditor-ai feed import --file <feed-or-bundle.json.gz> [--cache-dir <dir>] [--append]
                           [--extras-dir <dir>]
        --file <carrier-dir> imports a carrier: every file is checked against its manifest
        before the store is touched, then each is imported in order; a carrier of change
        files alone needs --append.
        A carrier's KEV/EPSS go to <store>/exploit/, where a scan reads them by default (from
        the Enterprise release after 2.7.0); --extras-dir <dir> places them there instead and
        prints the env lines to set.
  nsauditor-ai feed sync [--cache-dir <dir>] [--no-exploit-intel]
        Builds the offline NVD store from NVD's year files, then brings it up to date from
        the NVD API's changes, and downloads CISA KEV and FIRST EPSS into <store>/exploit/,
        where a scan reads them by default (from the Enterprise release after 2.7.0). Run it yourself or from a scheduler; a scan never fetches. Sends year
        numbers and date windows only (NVD_API_KEY, if set, to NIST only). Exits 2 when any
        part did not complete. Refused under NSAUDITOR_OFFLINE_ONLY=1. Enterprise.
  nsauditor-ai compliance keygen --key <path> [--approver <name>] [--email <e>] [--role <r>]
                                 [--team <t>] [--force]
                                 Generate an Ed25519 approval keypair (private 0600) and print
                                 the identity-registry member to paste. Refuses to overwrite an
                                 existing key without --force: regenerating makes every
                                 signature that key ever made unverifiable. Enterprise.
  nsauditor-ai compliance suppress --suppressions <file> --source <s> --title-pattern <p>
                                 --status <accepted_risk|false_positive> --rationale <text>
                                 --approver <name> [--expires-in-days <n>]
                                 [--attestation-level <approver|deployment>]
                                 [--compensating-control <text>]
                                 Records an approval. SIGNS it when NSAUDITOR_SIGNING_KEY names
                                 a local Ed25519 PEM; records it unsigned otherwise, and the
                                 report labels which. A malformed key fails HERE, never on a
                                 scan. Enterprise.
  nsauditor-ai compliance review --history <dir>
                                 Expiry review across a scan-history root. Enterprise.
  nsauditor-ai compliance renew --suppressions <file> --id <id> --rationale <text>
                                 --approver <name> [--expires-in-days <n>]
                                 Extends an approval and records the renewal chain. Enterprise.
  nsauditor-ai compliance sign-pack --manifest <scan_chain_of_custody_<fw>.json>
                                 Signs ONE framework's chain-of-custody envelope with the
                                 operator-held Ed25519 key named by NSAUDITOR_SIGNING_KEY, at an
                                 approval station (the scan fleet stays keyless). Writes a
                                 detached signature record plus the exact signed payload bytes.
                                 Scope: that envelope and the artifacts it enumerates -- not the
                                 directory, not the pack. Enterprise.
  nsauditor-ai compliance verify-pack --manifest <scan_chain_of_custody_<fw>.json>
                                 (--registry <path> | --public-key <pem>)
                                 Establishes authorship AND recomputes every artifacts[].sha256
                                 against disk -- a signature-only check would authenticate
                                 artifact claims nothing had verified. --registry resolves the
                                 approver and checks revocation/validity AS AT SIGNING TIME;
                                 --public-key verifies against a key you supply and discloses in
                                 its own output that those checks did not run. Supplying both is
                                 refused. Exit 0 verified / 1 a violation / 2 could not measure.
                                 Enterprise.

License subcommands:
  nsauditor-ai license install <KEY>    Verify and persist a license key (Keychain
                                        on macOS, ~/.nsauditor/.env on Linux/Windows
                                        with mode 0600). Rejects invalid/expired keys.
  nsauditor-ai license --status         Show active tier, org, seats, expiry
  nsauditor-ai license --capabilities   List active capabilities for current tier
  nsauditor-ai license --plugins        List discovered plugins grouped by source
                                        (CE / EE / custom) with active-or-required-tier

  Bought on AWS Marketplace? Your license key is delivered by registration, not npm:
  register at https://www.nsauditor.com/ai/marketplace/register/ with your AWS account
  ID + Agreement ID (agmt-..., from AWS Console -> AWS Marketplace -> Manage subscriptions),
  then install the emailed key with 'license install <key>' or NSAUDITOR_LICENSE_KEY.

MCP server-auth subcommands (EE-SEC.1):
  nsauditor-ai mcp install-key          Generate a new MCP auth key, persist (Keychain
                                        on macOS, ~/.nsauditor/.env elsewhere), print
                                        Claude Desktop config snippet. Run ONCE per
                                        machine; without this the MCP server refuses
                                        to start (anti-spoofing for Pro/Enterprise tools).
  nsauditor-ai mcp install-key <KEY>    Persist a caller-supplied key (e.g., enterprise-
                                        managed secret). Validates shape before storing.
  nsauditor-ai mcp print-key --confirm  Reveal the stored key (use with care)
  nsauditor-ai mcp rotate-key           Replace the stored key with a fresh one
  nsauditor-ai mcp status               Show storage source without revealing the key
  nsauditor-ai mcp tier                 Print actual MCP server tier (ground truth — bypasses
                                        Claude AI synthesis when "list_plugins" reports
                                        unexpected CE despite verified Pro/Enterprise license)

Security subcommands (macOS Keychain):
  nsauditor-ai security set <KEY>       Store a secret (read from stdin)
  nsauditor-ai security delete <KEY>    Remove a secret
  nsauditor-ai security list            List stored secrets (masked)
  nsauditor-ai security get <KEY>       Echo a secret (avoid in shared shells)

Environment:
  NSAUDITOR_LICENSE_KEY          Pro/Enterprise license JWT (env var; takes precedence)
  NSA_MCP_AUTH_KEY               MCP server auth key — read by mcp_server at startup;
                                 client supplies via Claude Desktop config env block
  NSA_MCP_AUTH_DISABLE=1         Skip MCP auth check (CI/dev escape hatch — emits warn)
  NSA_ALLOW_ALL_HOSTS=1          Local-network auditing. CLI: lifts the whole scan-entry
                                 guard, loopback and metadata included. MCP server:
                                 admits RFC 1918 / CGNAT / fc00::/7 only
  CLOUD_PROVIDER=aws|gcp|azure   Required for cloud scanner plugins (020/021/022/023/030)
  AI_PROVIDER=openai|claude|ollama   AI provider for report generation
  NSAUDITOR_TSA_URL              RFC 3161 timestamp authority for compliance attestation.
                                 No default, ever — unset means the feature is absent.
                                 Refused at startup together with NSAUDITOR_OFFLINE_ONLY=1.

Cloud-scan hosts:
  --host aws[,gcp,azure]         One or more cloud sentinel literals, comma-separated
                                 (case-insensitive): use 'aws' for one cloud, or
                                 'aws,gcp,azure' to audit all three in one run (each cloud
                                 is scanned in turn). Do NOT write aws|gcp|azure with pipe
                                 characters — your shell treats | as a pipe. Sentinels are
                                 not DNS-resolved; they route the scan to the matching
                                 cloud-scanner plugins via the provider's control-plane
                                 API, and imply CLOUD_PROVIDER to the cloud leg(s) when
                                 unset ('aws,gcp,azure' → CLOUD_PROVIDER=aws,gcp,azure).
                                 A CLOUD_PROVIDER already pinned to a cloud that does NOT
                                 cover every requested leg is a hard error (fail-fast),
                                 not a silent skip of the uncovered legs. With
                                 --plugins all the scan AUTO-SCOPES to only that cloud's
                                 plugins (plugins not applicable to this host are skipped +
                                 logged — other-cloud plugins run on their OWN --host pass,
                                 non-cloud plugins need a network host) — so --plugins all
                                 is safe here.
                                 Note: the composite zero-trust checker (1023) has no
                                 single cloud and is therefore skipped under this
                                 auto-scope. It runs on a NETWORK host/CIDR scan with
                                 the full plugin set; selecting it by id on its own
                                 does not work, because it needs a discovery plugin to
                                 confirm the host is up first.
                                 INVERSE (cloud scope integrity): a cloud auditor runs
                                 ONLY on its own sentinel host. On a NETWORK host (IP /
                                 CIDR / hostname) the cloud-scanner plugins NEVER run —
                                 not via --plugins all, not via an explicit --plugins
                                 1020, and not because cloud credentials are present in
                                 the environment. '--host' is the sole cloud-scan
                                 trigger; credentials are a capability, not intent.

Examples:
  nsauditor-ai scan --host 10.0.0.1 --plugins all
  CLOUD_PROVIDER=aws AWS_PROFILE=default \\
    nsauditor-ai scan --host aws --plugins all --compliance all   # full AWS audit, all 8 frameworks
  nsauditor-ai scan --host aws,gcp,azure --plugins all --compliance all   # all 3 clouds in one run
  nsauditor-ai scan --host 10.0.0.0/24 --plugins all --compliance soc2
  nsauditor-ai license install enterprise_eyJhbGciOiJFUzI1NiIs...
  nsauditor-ai license --status

Report subcommand (Pro/Enterprise):
  nsauditor-ai report --from <dir> --format executive|jira [--run <id>]
                       [--brand <brand.json>] [--out <path>] [--allow-partial]
        Renders a client-facing deliverable from a completed scan run under --from.
        --from <dir>          The scan --out directory that holds the run's record
                               and per-host evidence. Required.
        --format executive    A self-contained, print-ready HTML report with a no-egress
                               invariant (no live network reference other than an
                               http(s)/mailto <a href>).
        --format jira         A Jira-importer CSV (Summary/Description/Priority/Labels/
                               External ID); the import mapping is done in Jira and has
                               not been verified against a live Jira instance.
        --run <id>             Report a specific run id instead of the newest one under
                               --from.
        --brand <brand.json>  Cover-page branding (company name, prepared-by, contact,
                               logo) for --format executive only.
        --out <path>           Write to this path instead of the default
                               report_<runId>.<ext> beside the run record.
        --allow-partial        Render even if some requested hosts were never written, or
                               the run never recorded completion. The report states this
                               on its cover; it never hides it.
        A value-less --from/--brand/--run/--out (nothing after the flag, or a shell glob
        that swallowed the argument) is a fatal error, not a silent default.

Docs: https://www.nsauditor.com/ai/   |   Pricing: https://www.nsauditor.com/ai/pricing/`);
    process.exit(0);
  }

  // Per-scan environment selection (--env / --aws-profile) + sentinel-host
  // implied CLOUD_PROVIDER. The env a run sees comes from two places only: the
  // exported environment, and the file the user names with --env, applied here
  // ON TOP (override-on) before license + dispatch. A working-directory `.env` is never read unless passed with --env
  // (Community 1.1.2); when one exists the user is told, once, on stderr.
  const cwdEnvHint = workingDirEnvHint(typeof args.env === 'string' ? args.env : undefined);
  if (cwdEnvHint) console.error(cwdEnvHint);
  if (args.env === true) {
    console.error('Error: --env requires a file path (e.g. --env ~/envs/prod.env)');
    process.exit(2);
  }
  if (args.awsProfile === true) {
    console.error('Error: --aws-profile requires a profile name (e.g. --aws-profile prod)');
    process.exit(2);
  }
  // Resolve the scan host list up-front (scan command only) so the CLOUD_PROVIDER
  // reconcile below (resolveScanEnv) sees --host-file cloud-sentinel legs too. With
  // --host-file the `host` arg is undefined, so without this a host-file of cloud
  // sentinels would bypass the fail-fast/imply reconcile entirely. Reused as the
  // scan target below (no double-parse); a parse failure is left to the scan-time
  // resolution so the existing error path + exit code are unchanged.
  let resolvedHosts = null;
  if (cmd === 'scan' && hostFile) {
    try { resolvedHosts = await parseHostFile(hostFile); } catch { /* defer to scan-time resolution */ }
  }
  try {
    const { resolveScanEnv } = await import('./utils/env_loader.mjs');
    const fsm = await import('node:fs');
    const patch = resolveScanEnv({
      envPath: typeof args.env === 'string' ? args.env : undefined,
      awsProfile: typeof args.awsProfile === 'string' ? args.awsProfile : undefined,
      host,
      hosts: resolvedHosts ?? undefined,
      env: process.env,
      fileExists: (p) => fsm.existsSync(p),
      readFile: (p) => fsm.readFileSync(p, 'utf8'),
    });
    Object.assign(process.env, patch.set);          // override-on
    for (const k of patch.unset) delete process.env[k];
    // (cy), Community 1.6.0 (operator ruling 2026-12-12: "if in command line client is specified output it just go there"):
    // an --out on a scan's command line is where its output goes, whatever the --env file or the exported environment says.
    // parseArgs stored it as SCAN_OUT_PATH, and the file applied above used to replace it. With no --out, the file's
    // SCAN_OUT_PATH, then the exported one, apply as before. Scan only: `report --out` names a report file, not a folder.
    if (cmd === 'scan' && typeof args.out === 'string' && args.out !== '') process.env.SCAN_OUT_PATH = args.out;
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  }

  // GRC-push startup preflight (EE 0.32.x): if this scan would push (a `scan` with a
  // compliance framework + COMPLIANCE_GRC_PROVIDER set), validate the config NOW (after
  // --env load) so a bad token / control-map / provider fails fast instead of after a
  // full scan. The helper gates on the exact push condition (so a framework-less recon
  // scan / non-scan command is never hard-failed) + silently skips if EE isn't installed.
  // Posture veto FIRST — before the GRC preflight and before any scan work. An operator who
  // has forbidden outbound connections and also configured one must hear about it here, not
  // from an EE stage that a bare catch would drop on the floor. Exit 2 matches
  // `compliance attest`, the other door into the same veto.
  try {
    await preflightNsauditorPosture(process.env);
  } catch (err) {
    console.error(`Fatal: ${err.message}`);
    process.exit(2);
  }

  try {
    await preflightGrcIfRequested(process.env, { cmd, frameworks: args.compliance ?? process.env.COMPLIANCE_FRAMEWORKS });
  } catch (err) {
    // GrcConfigError (bad token/map/provider/redaction). The module's message is
    // token-free by construction; surface it and fail-fast.
    console.error(`Error: GRC push config invalid — ${err.message}`);
    process.exit(1);
  }

  // Build the AWS region intent AFTER env load so AWS_REGION (--env file / shell) is visible.
  // Explicit --aws-region fail-fasts on an unknown region.
  let awsRegionIntent = null;
  try {
    const { buildRegionIntent } = await import('./utils/region_intent.mjs');
    awsRegionIntent = buildRegionIntent(awsRegion);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }

  // Verify license JWT at startup (~5ms for ES256). Populates _verifiedTier
  // so all subsequent getTierFromEnv() calls return the cryptographically
  // validated tier instead of relying on prefix detection alone.
  await loadLicense();

  if (cmd === 'license') {
    const { resolveCapabilities } = await import('./utils/capabilities.mjs');
    const key = process.env.NSAUDITOR_LICENSE_KEY;
    const rawArgs = process.argv.slice(2);

    if (rawArgs.includes('--status')) {
      const result = await loadLicense(key);
      const tierLabel = { ce: 'Community Edition (CE)', pro: 'Pro', enterprise: 'Enterprise' };
      if (result.valid) {
        console.log(`✓ ${tierLabel[result.tier]} license active`);
        console.log(`  Org: ${result.org}`);
        console.log(`  Seats: ${result.seats}`);
        console.log(`  License ID: ${result.licenseId}`);
        console.log(`  Expires: ${result.expiresAt}`);
      } else {
        console.log(`✗ ${tierLabel[result.tier] ?? 'Community Edition (CE)'}`);
        console.log(`  Reason: ${result.reason}`);
        if (!key) {
          console.log('\n→ Bought on AWS Marketplace? Register to receive your license key:');
          console.log('    https://www.nsauditor.com/ai/marketplace/register/');
          console.log('    (you need your AWS account ID + Agreement ID — see the listing Usage Instructions)');
          console.log('→ View Pro/Enterprise pricing: https://www.nsauditor.com/ai/pricing/');
        }
      }
      // CE 0.1.35 (Thread L mitigation v2): version provenance footer
      // matches the MCP server's list_plugins suffix exactly. Customer
      // verification flow: read versions in Claude Desktop's MCP
      // response → compare against `license --status` output here.
      // Mismatch ⇒ Claude hallucinated.
      let _eeVersion = 'not installed';
      try {
        const ee = _require('@nsasoft/nsauditor-ai-ee/package.json');
        _eeVersion = ee && ee.version ? `${ee.version} (loaded)` : 'unknown (loaded)';
      } catch { /* CE-only — fine */ }
      console.log('');
      console.log('── Installation provenance ──');
      console.log(`  nsauditor-ai (CE):              ${TOOL_VERSION}`);
      console.log(`  @nsasoft/nsauditor-ai-ee (EE):  ${_eeVersion}`);
    } else if (rawArgs.includes('--capabilities')) {
      const { CAPABILITIES } = await import('./utils/capabilities.mjs');
      const tier = getTierFromEnv();
      const caps = resolveCapabilities(tier);
      console.log(`Active capabilities for tier: ${tier}\n`);
      // ⚠️ PRINT THE DESCRIPTION, NOT JUST THE NAME. This list is read back by assistants,
      // and a bare identifier is a claim with no text behind it: `✓ airGapped` was expanded
      // into "air-gapped deployment" — a withdrawn phrase — and `✓ pdfExport` into "the
      // output is auditor-consumable via pdfExport", for a function that throws. A reader
      // given reviewed text quotes it; a reader given an identifier invents one.
      for (const [name, enabled] of Object.entries(caps)) {
        const desc = CAPABILITIES[name] && CAPABILITIES[name].desc;
        console.log(`  ${enabled ? '✓' : '✗'} ${name}`);
        if (desc) console.log(`      ${desc}`);
      }
      console.log('\nEach line above states what the capability DOES. Quote these descriptions '
        + 'rather than expanding the flag name — the name is an identifier, not a claim.');
    } else if (rawArgs.includes('--plugins')) {
      // CE-0.1.30.3 — real enumeration of discovered plugins, grouped by
      // source (CE / EE / custom NSAUDITOR_PLUGIN_PATH). Pre-fix this
      // branch crashed with `TypeError: p.toLowerCase is not a function`
      // (since hotfixed in 0.1.28 to a Usage fallback). Now: discover
      // plugins, group by `_source`, format with active/required-tier
      // status. Output format matches the EE README "Quick Start" example.
      const tier = getTierFromEnv();
      const caps = resolveCapabilities(tier);
      const pm = await PluginManager.create(`${__dirname}/plugins`);

      const groups = { ce: [], ee: [], custom: [] };
      for (const plugin of pm.plugins) {
        const source = plugin._source ?? 'ce';
        if (!groups[source]) groups[source] = [];
        groups[source].push(plugin);
      }

      const sourceLabels = {
        ce: 'CE plugins (from nsauditor-ai)',
        ee: 'EE plugins (from @nsasoft/nsauditor-ai-ee)',
        custom: 'Custom plugins (from NSAUDITOR_PLUGIN_PATH)',
      };

      // Render in fixed order: ce → ee → custom (then any unknown sources alphabetical).
      const renderOrder = ['ce', 'ee', 'custom', ...Object.keys(groups).filter((k) => !['ce','ee','custom'].includes(k)).sort()];
      let totalRendered = 0;
      for (const source of renderOrder) {
        const plugins = groups[source];
        if (!plugins || plugins.length === 0) continue;
        if (totalRendered > 0) console.log('');
        console.log(`${sourceLabels[source] ?? `${source} plugins`}:`);

        // Sort by id (string-compare keeps zero-padded ids in numeric order).
        const sorted = [...plugins].sort((a, b) =>
          String(a.id ?? '').localeCompare(String(b.id ?? ''))
        );
        for (const plugin of sorted) {
          const required = Array.isArray(plugin.requiredCapabilities) ? plugin.requiredCapabilities : [];
          const allMet = required.length === 0 || required.every((c) => Boolean(caps[c]));
          // The label is the tier the GATE enforces, derived from `requiredCapabilities` alone — the
          // list the plugin manager checks before it runs a plugin. A manifest's `tier` word is NOT
          // read: until 0.2.55 it outranked the derivation, and EE 1020 / 1030 declared `tier: "pro"`
          // over `cloudScanners`, so at Community tier this list said Pro unlocks two plugins Pro does
          // not. (Before that, EE 1021 / 1022 / 1023 declared no capabilities at all and this line
          // showed them `✓ active` at every tier.) A capability the registry does not define is
          // granted by no licence — the plugin never loads — so it is NAMED rather than labelled
          // with a tier; `inferRequiredTier` skips unknown names and would print "requires: ce".
          // Reachable only when allMet is false, i.e. `required` is non-empty.
          const unknown = required.filter((c) => !Object.hasOwn(CAPABILITIES, c));
          const status = allMet ? '✓ active'
            : unknown.length > 0 ? `✗ requires a capability no licence grants: ${unknown.join(', ')}`
            : `✗ requires: ${inferRequiredTier(required)}`;
          // Layout matches the EE README example:
          //   "  003 SSH Scanner            ✓ active"
          const idStr = String(plugin.id ?? '?').padEnd(3);
          const nameStr = String(plugin.name ?? '<unnamed>').padEnd(28);
          console.log(`  ${idStr} ${nameStr} ${status}`);
        }
        totalRendered += sorted.length;
      }

      if (totalRendered === 0) {
        console.log('No plugins discovered. Re-install nsauditor-ai or check NSAUDITOR_PLUGIN_PATH.');
      } else {
        console.log('');
        console.log(`  ${totalRendered} plugin${totalRendered === 1 ? '' : 's'} total · current tier: ${tier}`);
      }

      // CE 0.1.35 (Thread L mitigation v2): emit installation provenance
      // identical in shape to the MCP server's list_plugins suffix.
      // Customers comparing Claude Desktop's MCP response against the
      // CLI baseline now see the SAME version block in both places.
      // Mismatch → Claude hallucinated. Match → real tool call.
      const ceVersion = TOOL_VERSION;
      let eeVersion = 'not installed';
      try {
        const eeManifest = _require('@nsasoft/nsauditor-ai-ee/package.json');
        eeVersion = eeManifest && eeManifest.version
          ? `${eeManifest.version} (loaded)`
          : 'unknown (loaded)';
      } catch { /* CE-only install — fine */ }
      console.log('');
      console.log('── Installation provenance ──');
      console.log(`  nsauditor-ai (CE):              ${ceVersion}`);
      console.log(`  @nsasoft/nsauditor-ai-ee (EE):  ${eeVersion}`);
    } else if (rawArgs.includes('--reset')) {
      // CE-0.1.73 — atomic dual-channel license-state reset for macOS
      // license-rotation flow. Discovered EE 0.11.0 first-install
      // rehearsal (2026-05-23): customer rotates EE license, gets
      // `license_id_mismatch` because the persisted licenseId binding
      // (from a prior install) doesn't match the new JWT's licenseId.
      //
      // Single-surface clearing ("rm ~/.nsauditor/license-state.json")
      // is a HALF-fix on macOS — _readLicenseState (license.mjs:402-434)
      // ALSO reads from Keychain NSAUDITOR_LICENSE_ID, and Keychain wins
      // on read (license.mjs:429: `state.licenseId = kcId; // Keychain
      // wins`). Customer must additionally run
      // `security delete-generic-password -s nsauditor-ai -a
      // NSAUDITOR_LICENSE_ID` for the replay-defense check
      // (license.mjs:664-670) to pass. This subcommand does both
      // atomically so customers don't have to run cryptic `security`
      // commands blind from a support email.
      //
      // Default: preserves NSAUDITOR_LICENSE_KEY (the JWT itself) for
      // immediate re-activation on next license check. --purge also
      // removes the JWT (forces full re-install with `license install`).
      const purge = rawArgs.includes('--purge');
      const { _getLicenseStateFilePath } = await import('./utils/license.mjs');
      const { keychainDelete } = await import('./utils/keychain.mjs');
      const fsp = await import('fs/promises');

      const cleared = { stateFile: false, keychainId: false, jwtPurged: false };

      // 1. Delete license-state.json (cross-platform path resolver).
      const statePath = _getLicenseStateFilePath();
      try {
        await fsp.unlink(statePath);
        cleared.stateFile = true;
      } catch (e) {
        if (e && e.code !== 'ENOENT') {
          console.warn(`⚠  Could not delete ${statePath}: ${e.message}`);
        }
      }

      // 2. Delete macOS Keychain NSAUDITOR_LICENSE_ID entry. Linux /
      //    Windows have no Keychain side-channel — file delete is
      //    sufficient there.
      if (process.platform === 'darwin') {
        try {
          cleared.keychainId = await keychainDelete('NSAUDITOR_LICENSE_ID');
        } catch { /* not fatal — file delete is the primary surface */ }
      }

      // 3. Optionally purge the JWT itself (forces full re-install).
      //    Darwin-only for now; file-based JWT purge on Linux/Windows
      //    requires editing ~/.nsauditor/.env which we leave to the
      //    operator (deleting the file would also remove unrelated env
      //    vars the operator may have placed there).
      if (purge && process.platform === 'darwin') {
        try {
          cleared.jwtPurged = await keychainDelete('NSAUDITOR_LICENSE_KEY');
        } catch { /* not fatal */ }
      }

      console.log('✓ License state reset');
      console.log(`  License state file: ${cleared.stateFile ? 'deleted (' + statePath + ')' : 'not found (already clean)'}`);
      if (process.platform === 'darwin') {
        console.log(`  Keychain NSAUDITOR_LICENSE_ID: ${cleared.keychainId ? 'deleted' : 'not found (already clean)'}`);
      }
      if (purge) {
        if (process.platform === 'darwin') {
          console.log(`  Keychain NSAUDITOR_LICENSE_KEY (JWT): ${cleared.jwtPurged ? 'purged' : 'not found (already clean)'}`);
        } else {
          console.log('  JWT (NSAUDITOR_LICENSE_KEY): file-based JWT not purged on this platform — remove the NSAUDITOR_LICENSE_KEY line manually from ~/.nsauditor/.env if needed.');
        }
        console.log('');
        console.log('  Re-install with: nsauditor-ai license install <KEY>');
      } else {
        console.log('  JWT (NSAUDITOR_LICENSE_KEY): preserved (default) — next license check will re-bind.');
        console.log('');
        console.log('  Verify with: nsauditor-ai license --status');
        console.log('  (Add --purge to additionally clear the JWT for full uninstall.)');
      }
    } else if (rawArgs.includes('install')) {
      // CE-0.1.30.4 — install command. Verify the JWT FIRST, then persist
      // to a platform-appropriate location (macOS Keychain / file).
      // Closes the customer-onboarding gap where new customers had no
      // friendly way to register a license without manually editing
      // shell-rc / env files.
      const installIdx = rawArgs.indexOf('install');
      const rawKey = rawArgs[installIdx + 1];
      const installKey = typeof rawKey === 'string' ? rawKey.trim() : '';

      if (!installKey || installKey.startsWith('-')) {
        console.error('Usage: nsauditor-ai license install <KEY>');
        console.error('  KEY is the JWT from your purchase confirmation (starts with `pro_` or `enterprise_`).');
        console.error('  Verifies the signature before persisting; invalid keys are rejected.');
        console.error('');
        console.error('Storage locations (chosen by platform):');
        console.error('  macOS:    Keychain — service "nsauditor-ai", account "NSAUDITOR_LICENSE_KEY"');
        console.error('  Linux:    $XDG_CONFIG_HOME/nsauditor/.env (or ~/.nsauditor/.env), mode 0600');
        console.error('  Windows:  %USERPROFILE%\\.nsauditor\\.env (DPAPI integration on roadmap)');
        process.exit(2);
      }

      // 1. Verify the key BEFORE persisting. Bypasses the resolver chain
      //    by passing the key explicitly to loadLicense().
      const verified = await loadLicense(installKey);
      if (!verified.valid) {
        console.error(`✗ License key rejected: ${verified.reason}`);
        console.error('  No changes made. Confirm the key matches your purchase email exactly.');
        process.exit(1);
      }

      // 2. Persist (Keychain on macOS / file elsewhere). Lazy import to
      //    avoid loading the persistor unless install is actually invoked.
      const { persistLicenseKey } = await import('./utils/license.mjs');
      const persisted = await persistLicenseKey(installKey);
      if (!persisted.ok) {
        console.error(`✗ Verification succeeded but storage failed: ${persisted.error}`);
        console.error('  Fall-back: set NSAUDITOR_LICENSE_KEY env var manually:');
        console.error('    export NSAUDITOR_LICENSE_KEY="<your-key>"');
        process.exit(1);
      }

      // 3. Confirm. Same shape as `license --status` so customers see
      //    the persisted key reflected back. NEVER print the key value
      //    itself — it's a secret. Reviewer M1 fold: surface the
      //    Keychain-fallback warning if the persistor returned one
      //    (silent fallback would leave macOS users believing they
      //    have Keychain protection when they don't).
      const tierLabel = { ce: 'Community Edition (CE)', pro: 'Pro', enterprise: 'Enterprise' };
      if (persisted.warning) {
        console.warn(`⚠  ${persisted.warning}`);
      }
      console.log(`✓ ${tierLabel[verified.tier]} license installed`);
      console.log(`  Stored at: ${persisted.location}`);
      console.log(`  Org: ${verified.org}`);
      console.log(`  Seats: ${verified.seats}`);
      console.log(`  License ID: ${verified.licenseId}`);
      console.log(`  Expires: ${verified.expiresAt}`);
      console.log('');
      console.log('  Verify with: nsauditor-ai license --status');
    } else {
      const usage = 'Usage: nsauditor-ai license --status | --capabilities | --plugins | install <KEY> | --reset [--purge]';
      // B99: anything that reached here — no subcommand at all, a typo, or one a later release adds — is a call that
      // FAILED: the usage goes to stderr and the exit code is 2, as `feed` and `compliance` with no verb do, so a script
      // or an AI agent never reads it as a success. The explicit ask for the usage is `license --help`, which the global
      // help answers with exit 0.
      console.error(rawArgs.length <= 1 ? 'missing license subcommand' : `unknown license subcommand: ${rawArgs[1]}`);
      console.error(usage);
      process.exit(2);
    }
    process.exit(0);
  }

  // EE-SEC.1: MCP server authentication management. Generates, stores,
  // and inspects the shared secret that authorizes Claude Desktop (or
  // any MCP client) to call the local MCP server. Without this, any
  // process running as the operator could spawn the server and call
  // the Pro/Enterprise tools — including the AWS-talking shadow-admin
  // path detectors in EE 0.3.4. See utils/mcp_auth.mjs for the full
  // threat model.
  if (cmd === 'mcp') {
    const {
      generateMcpAuthKey,
      validateMcpAuthKeyShape,
      persistMcpAuthKey,
      reportMcpAuthSource,
      MCP_AUTH_ENV_VAR,
      MCP_AUTH_DISABLE_ENV_VAR,
    } = await import('./utils/mcp_auth.mjs');

    const rawArgs = process.argv.slice(2);
    const subCmd = rawArgs[1]; // install-key | print-key | rotate-key | status

    async function printConfigSnippet(key, persistedLocation) {
      // Thread K (CE 0.1.32): generate a MACHINE-SPECIFIC config snippet
      // so customers don't have to figure out:
      //   - which Node binary Claude Desktop should call (system /
      //     homebrew / nvm / fnm — Claude Desktop's launchd PATH does
      //     NOT include nvm/fnm bin dirs reliably)
      //   - which absolute path to the .mjs script
      //   - whether to use `keychain:` indirection (macOS only) or
      //     literal value (Linux/Windows)
      //   - whether to also include the license env line (only if
      //     license is configured AND we can avoid baking the JWT
      //     into the world-readable config file)
      //
      // This eliminates the install-type matrix that was the #1
      // source of customer-onboarding friction.
      const isDarwin = platform() === 'darwin';

      // process.execPath is the actual Node binary executing this CLI.
      // For nvm: /Users/<u>/.nvm/versions/node/vX.Y.Z/bin/node
      // For homebrew: /opt/homebrew/bin/node
      // For system: /usr/local/bin/node or /usr/bin/node
      // Always absolute; always the right binary that loaded our code.
      const nodeBin = process.execPath;

      // The script path: derive from where THIS cli.mjs file lives,
      // then walk to the bin/ directory. cli.mjs is at the package
      // root; bin/nsauditor-ai-mcp.mjs is its sibling.
      // import.meta.url gives the file:// URL of THIS cli.mjs.
      const cliUrl = new URL(import.meta.url);
      const cliPath = fileURLToPath(cliUrl);
      const pkgRoot = path.dirname(cliPath);
      const mcpScriptPath = path.join(pkgRoot, 'bin', 'nsauditor-ai-mcp.mjs');

      // MCP auth: keychain: indirection on macOS (no plaintext in
      // config file). Literal value on Linux/Windows where there's
      // no system secret store equivalent.
      const onKeychain = typeof persistedLocation === 'string' && persistedLocation.includes('Keychain');
      const authEnvValue = onKeychain ? `keychain:${MCP_AUTH_ENV_VAR}` : key;

      // License: detect whether configured and where it lives. On
      // macOS, prefer the keychain: indirection — same no-plaintext
      // pattern as auth. If license is in file (~/.nsauditor/.env)
      // but NOT in Keychain, we'll prompt the operator to migrate
      // (handled by the caller; this fn just emits the snippet).
      const { loadLicense } = await import('./utils/license.mjs');
      const licenseStatus = await loadLicense();
      const licenseConfigured = licenseStatus.valid;

      // Build the env block as a JSON-serializable object so the
      // snippet output is valid JSON the operator can paste verbatim.
      const envBlock = {};
      envBlock[MCP_AUTH_ENV_VAR] = authEnvValue;
      if (licenseConfigured) {
        if (isDarwin) {
          // Indirection — secret stays in Keychain. Requires that
          // the license actually IS in Keychain (or in a place
          // resolveSecret can reach). Caller is responsible for
          // ensuring this is true before printing the snippet.
          envBlock['NSAUDITOR_LICENSE_KEY'] = 'keychain:NSAUDITOR_LICENSE_KEY';
        }
        // On Linux/Windows we deliberately OMIT NSAUDITOR_LICENSE_KEY
        // from the env block — the MCP server will fall through to
        // the file fallback (~/.nsauditor/.env). Including a literal
        // JWT would expose it in the world-readable config file.
      }

      const snippet = {
        mcpServers: {
          'nsauditor-ai': {
            command: nodeBin,
            args: [mcpScriptPath],
            env: envBlock,
          },
        },
      };

      console.log('');
      console.log('═'.repeat(70));
      console.log('Claude Desktop config — paste this into:');
      if (isDarwin) {
        console.log('  ~/Library/Application Support/Claude/claude_desktop_config.json');
      } else if (platform() === 'win32') {
        console.log('  %APPDATA%\\Claude\\claude_desktop_config.json');
      } else {
        console.log('  ~/.config/Claude/claude_desktop_config.json');
      }
      console.log('═'.repeat(70));
      // Pretty-print with 2-space indent. If the operator already has
      // mcpServers, they merge the inner "nsauditor-ai" block.
      console.log(JSON.stringify(snippet, null, 2));
      console.log('═'.repeat(70));
      console.log('');

      if (onKeychain) {
        // macOS + Keychain reachable: the snippet uses indirection
        // for both auth and license. Secret never lands in the
        // world-readable Claude Desktop config file.
        console.log('Security notes:');
        console.log(`  • Auth key uses "keychain:${MCP_AUTH_ENV_VAR}" indirection — the actual`);
        console.log('    secret stays in macOS Keychain. The config file contains only the');
        console.log('    placeholder string, NOT the secret.');
        if (licenseConfigured) {
          console.log('  • License key uses the same indirection — JWT never lands in the config.');
        } else {
          console.log('  • No license configured. To activate Pro/Enterprise features:');
          console.log('      nsauditor-ai license install <YOUR-KEY>');
          console.log('    Then re-run `nsauditor-ai mcp install-key` to get a snippet that');
          console.log('    includes the license line.');
        }
        console.log('');
        console.log('  • On a HEADLESS macOS / SSH-only CI runner where Keychain GUI prompts');
        console.log("    won't reach you, replace the placeholder values with the literal");
        console.log('    secrets (run `nsauditor-ai mcp print-key --confirm` for the auth');
        console.log('    key). Move the config file to mode 0600 in that case.');
      } else {
        // Linux/Windows OR macOS-with-Keychain-unavailable: snippet
        // contains literal secret. chmod warning required.
        console.log('Security notes:');
        console.log(`  • Auth key value is the LITERAL secret in the config file.`);
        console.log('    chmod 600 your Claude Desktop config file to keep other local users');
        console.log('    from reading it:');
        if (platform() === 'win32') {
          console.log('      icacls "%APPDATA%\\Claude\\claude_desktop_config.json" /inheritance:r /grant:r "%USERNAME%:F"');
        } else if (isDarwin) {
          console.log('      chmod 600 ~/Library/Application\\ Support/Claude/claude_desktop_config.json');
        } else {
          console.log('      chmod 600 ~/.config/Claude/claude_desktop_config.json');
        }
        if (licenseConfigured) {
          console.log('  • License key is NOT in the env block — the MCP server reads it from');
          console.log('    ~/.nsauditor/.env (mode 0600) at startup. No JWT in the config.');
        } else {
          console.log('  • No license configured. To activate Pro/Enterprise features:');
          console.log('      nsauditor-ai license install <YOUR-KEY>');
        }
      }

      console.log('');
      console.log('After pasting:');
      console.log('  1. Save the config file');
      console.log('  2. Cmd+Q Claude Desktop (full quit) and re-launch');
      if (isDarwin) {
        console.log('  3. macOS will prompt for Keychain access on first launch — click "Always Allow"');
        console.log('     for both NSA_MCP_AUTH_KEY and NSAUDITOR_LICENSE_KEY entries.');
      }
      console.log('  4. Verify in Claude: ask "list nsauditor plugins"');
      console.log(`     Tier should report as "${licenseConfigured ? licenseStatus.tier : 'ce'}"`);
      console.log('');
      console.log('Diagnostic if it doesn\'t work:');
      console.log('  nsauditor-ai mcp status     # confirm storage source');
      if (licenseConfigured) {
        console.log('  nsauditor-ai license --status   # confirm license still verified');
      }
    }

    if (subCmd === 'install-key') {
      // Accept either a caller-supplied key (for restoring from backup
      // or aligning with an enterprise-managed secret) or generate a
      // fresh one. Both paths persist via the same multi-source storage
      // chain used for license keys.
      let key = rawArgs[2];
      let generated = false;
      if (!key || key.startsWith('-')) {
        key = generateMcpAuthKey();
        generated = true;
      } else {
        const validation = validateMcpAuthKeyShape(key);
        if (!validation.ok) {
          console.error(`✗ Key rejected: ${validation.reason}`);
          console.error(`  Expected format: nsa_mcp_<43-char-base64url>`);
          console.error(`  Generate a fresh key with: nsauditor-ai mcp install-key`);
          process.exit(1);
        }
      }

      const persisted = await persistMcpAuthKey(key);
      if (!persisted.ok) {
        console.error(`✗ Failed to persist MCP auth key: ${persisted.error}`);
        console.error(`  Fall-back: set ${MCP_AUTH_ENV_VAR} env var manually:`);
        console.error(`    export ${MCP_AUTH_ENV_VAR}="${key}"`);
        process.exit(1);
      }

      if (persisted.warning) {
        console.warn(`⚠  ${persisted.warning}`);
      }
      console.log(`✓ MCP auth key ${generated ? 'generated and ' : ''}installed`);
      console.log(`  Stored at: ${persisted.location}`);

      // Thread K: if license is configured but NOT in Keychain (e.g.,
      // operator has it in ~/.nsauditor/.env from a pre-0.1.30 install
      // or from manual editing), back-fill to Keychain on macOS so the
      // `keychain:NSAUDITOR_LICENSE_KEY` indirection in the printed
      // snippet actually resolves. Without this, the snippet would
      // include the indirection but the MCP server would fail to find
      // the license and report CE — exactly the customer-onboarding
      // friction Thread K eliminates.
      if (platform() === 'darwin') {
        try {
          const { resolveLicenseKey } = await import('./utils/license.mjs');
          const { keychainGetDetailed, keychainSet } = await import('./utils/keychain.mjs');
          const licenseKey = await resolveLicenseKey();
          if (licenseKey) {
            const keychainState = await keychainGetDetailed('NSAUDITOR_LICENSE_KEY');
            if (keychainState.state !== 'ok') {
              // License is reachable via env or file but not Keychain.
              // Mirror it into Keychain so the indirection works.
              await keychainSet('NSAUDITOR_LICENSE_KEY', licenseKey);
              console.log('');
              console.log('  ✓ License key mirrored from file/env to macOS Keychain');
              console.log('    so the snippet below can use keychain: indirection.');
              console.log('    Original storage location is preserved unchanged.');
            }
          }
        } catch (err) {
          // Best-effort: if the mirror fails, the snippet's keychain:
          // indirection won't resolve, but the operator can fall back
          // to literal-key configuration. Don't block install-key.
          console.warn(`  ⚠ Could not mirror license to Keychain (${err.message}).`);
          console.warn(`    The snippet below uses keychain: indirection — if Claude Desktop`);
          console.warn(`    reports CE tier, replace the indirection with the literal license JWT.`);
        }
      }

      await printConfigSnippet(key, persisted.location);
    } else if (subCmd === 'rotate-key') {
      // Generate a fresh key and persist over the old one. Old key is
      // immediately invalid — operator must update Claude Desktop
      // config to match. Reviewer 1 MEDIUM #3 fold: gate behind
      // --confirm to prevent accidental Claude-disconnect when an
      // operator typos `r` instead of `i` (rotate-key is keyboard-
      // adjacent to install-key). For SOC 2 audit windows where
      // availability matters, the extra keystroke is the right trade.
      const confirmed = rawArgs.includes('--confirm');
      if (!confirmed) {
        console.error(`✗ \`mcp rotate-key\` immediately invalidates the existing key.`);
        console.error(`  Any running Claude Desktop session will fail until you update`);
        console.error(`  the config with the new key value. Re-run with --confirm:`);
        console.error(`    nsauditor-ai mcp rotate-key --confirm`);
        process.exit(2);
      }
      const key = generateMcpAuthKey();
      const persisted = await persistMcpAuthKey(key);
      if (!persisted.ok) {
        console.error(`✗ Failed to persist rotated MCP auth key: ${persisted.error}`);
        process.exit(1);
      }
      if (persisted.warning) {
        console.warn(`⚠  ${persisted.warning}`);
      }
      console.log(`✓ MCP auth key rotated`);
      console.log(`  Stored at: ${persisted.location}`);
      console.log('');
      console.log('  ⚠ The OLD key is now invalid. Update your Claude Desktop config NOW.');
      await printConfigSnippet(key, persisted.location);
    } else if (subCmd === 'print-key') {
      // Reveal the stored key — gated behind --confirm to defend
      // against accidental shell-history capture. Reviewer 2 CRITICAL #1
      // fold: write the key to STDERR (not stdout) so accidental output
      // redirection (`> command.log`) doesn't slurp the secret into a
      // log file. Also refuse when stdout is non-TTY (pipe) unless
      // --force is added — guards against silent capture by command-
      // substitution (e.g., `KEY=$(nsauditor-ai mcp print-key --confirm)`
      // where the key is then echo'd into a script's history).
      const confirmed = rawArgs.includes('--confirm');
      const forced = rawArgs.includes('--force');
      if (!confirmed) {
        console.error(`✗ \`mcp print-key\` reveals a secret to your terminal.`);
        console.error(`  Re-run with --confirm if that's what you intended:`);
        console.error(`    nsauditor-ai mcp print-key --confirm`);
        console.error(`  Note that the key will be captured in shell history and any`);
        console.error(`  active screen-share / tmux scrollback. Prefer copying directly`);
        console.error(`  from the install-key output, or use \`keychain:\` indirection`);
        console.error(`  in your Claude Desktop config (see \`mcp install-key\` output).`);
        process.exit(2);
      }
      if (!process.stderr.isTTY && !forced) {
        console.error(`✗ \`mcp print-key --confirm\` refuses non-TTY output (likely a pipe`);
        console.error(`  or redirection). Add --force to override; this almost certainly`);
        console.error(`  means the key would land in a script/log file unintentionally.`);
        process.exit(2);
      }
      const { resolveMcpAuthKey } = await import('./utils/mcp_auth.mjs');
      const key = await resolveMcpAuthKey();
      if (!key) {
        console.error(`✗ No MCP auth key configured.`);
        console.error(`  Generate one with: nsauditor-ai mcp install-key`);
        process.exit(1);
      }
      // Write to STDERR (not stdout) so `> file.log` redirections don't
      // capture the secret. The TTY-check above ensures stderr IS a
      // visible terminal (otherwise we'd refuse). Operators copy from
      // the visible terminal output, not from a redirected stdout.
      process.stderr.write(`${key}\n`);
    } else if (subCmd === 'tier') {
      // Thread K (CE 0.1.32): customer-side ground-truth check for the
      // tier the MCP server WOULD resolve to at startup. Customers
      // (including the maintainer 2026-05-10) reported "Claude Desktop
      // shows tier=CE" — but on investigation, Claude (the AI) was
      // synthesizing the tier text from training data + context
      // without actually calling list_plugins via MCP. The real MCP
      // server's _tier was correct (enterprise), only Claude's
      // narration was wrong. `mcp tier` runs the same loadLicense()
      // path the MCP server uses and prints the unambiguous result —
      // customers can paste this output into a support ticket and
      // distinguish "MCP genuinely broken" from "Claude misreading".
      const { loadLicense, getTierFromEnv } = await import('./utils/license.mjs');
      const result = await loadLicense();
      const tier = getTierFromEnv();
      const tierLabels = {
        ce: 'Community Edition (CE)',
        pro: 'Pro',
        enterprise: 'Enterprise',
      };
      const symbol = tier === 'ce' ? '✗' : '✓';
      console.log(`${symbol} MCP server tier: ${tier} — ${tierLabels[tier] ?? tier}`);
      if (result.valid) {
        console.log(`  Org:        ${result.org}`);
        console.log(`  Seats:      ${result.seats}`);
        console.log(`  License ID: ${result.licenseId}`);
        console.log(`  Expires:    ${result.expiresAt}`);
        if (result.daysUntilExpiry !== undefined) {
          console.log(`  Renews in:  ${result.daysUntilExpiry} days`);
        }
        if (result.expiryWarning) {
          console.log(`  ⚠ ${result.expiryWarning}`);
        }
      } else {
        console.log(`  Reason: ${result.reason}`);
        console.log('');
        console.log('  Diagnose with: nsauditor-ai license --status');
        console.log('  Install with:  nsauditor-ai license install <KEY>');
      }
      console.log('');
      console.log('This is the EXACT tier the spawned MCP server resolves to. If Claude');
      console.log("Desktop reports a different tier, Claude isn't calling list_plugins —");
      console.log('it\'s synthesizing from context. Force a real call by asking:');
      console.log('  "Use the list_plugins MCP tool right now and show the raw response."');
      // Exit 0 if any tier resolved (success), 1 if CE/no key (operator action needed).
      process.exit(tier === 'ce' ? 1 : 0);
    } else if (subCmd === 'status') {
      // Report which storage source the resolver currently honors,
      // WITHOUT printing the key value. Safe to run in screen-share,
      // logs, etc. EE-SEC.1.1 (Thread I): also surfaces key age + the
      // keychain-locked state distinction (so headless macOS / SSH
      // sessions get an actionable error rather than a generic
      // "unconfigured" fallthrough). MEDIUM #4 fold: rotation
      // threshold respects NSA_MCP_AUTH_KEY_ROTATION_DAYS env override.
      const { getRotationWarningDays: _grwd } = await import('./utils/mcp_auth.mjs');
      const _rwd = _grwd();
      const result = await reportMcpAuthSource();
      if (result.source === 'unconfigured') {
        console.log(`✗ MCP authentication is not configured.`);
        console.log(`  Generate a key with: nsauditor-ai mcp install-key`);
        if (process.env[MCP_AUTH_DISABLE_ENV_VAR] === '1') {
          console.log('');
          console.log(`  ⚠ ${MCP_AUTH_DISABLE_ENV_VAR}=1 is set — server will start without auth.`);
        }
        process.exit(1);
      } else if (result.source === 'keychain-locked') {
        // EE-SEC.1.1 (Reviewer 2 MEDIUM #3 from EE-SEC.1): Keychain
        // entry exists but the security daemon refused to unlock —
        // GUI prompt unavailable. Common on SSH sessions, headless
        // CI runners, and login-keychain-not-unlocked-yet scenarios.
        // MEDIUM #3 fold (post-EE-SEC.1.1): operators triggering this
        // branch are by construction in a no-GUI context. Reorder
        // workarounds to put the GUI-FREE options first; "approve
        // GUI prompt" demoted to the fallback for operators who DO
        // have GUI access (rare given they hit this branch).
        console.log(`⚠ MCP auth key is configured in macOS Keychain, but Keychain access`);
        console.log(`  is currently locked (security daemon refused without GUI prompt).`);
        console.log(`  This is normal on SSH sessions and headless CI runners.`);
        console.log('');
        console.log(`  Detail: ${result.detail}`);
        console.log('');
        console.log(`  Workarounds (GUI-free paths first):`);
        console.log(`    1. Replace the keychain: indirection in Claude Desktop config`);
        console.log(`       with the literal key value (run \`mcp print-key --confirm\`).`);
        console.log(`    2. Move auth to the file fallback by setting NSA_MCP_AUTH_KEY`);
        console.log(`       in ~/.nsauditor/.env directly (mode 0600).`);
        console.log(`    3. If you have GUI access: approve a Keychain prompt in the`);
        console.log(`       macOS GUI session.`);
        process.exit(1);
      } else {
        console.log(`✓ MCP auth key configured`);
        console.log(`  Source: ${result.source}${result.detail ? ` (${result.detail})` : ''}`);
        // EE-SEC.1.1: surface key age when known. Older installs
        // (predating the timestamp companion) get null and the
        // CRITICAL #1 hint below instead.
        if (typeof result.ageDays === 'number') {
          const ageStr = result.ageDays === 0 ? 'today' : `${result.ageDays} day${result.ageDays === 1 ? '' : 's'} ago`;
          if (result.ageDays > _rwd) {
            console.log(`  ⚠ Created: ${result.createdAt} (${ageStr}) — > ${_rwd}d threshold`);
            console.log(`     Consider: nsauditor-ai mcp rotate-key --confirm`);
            console.log(`     SOC 2 CC6.1 / CC6.7 reviewers flag unrotated shared secrets.`);
          } else {
            console.log(`  Created: ${result.createdAt} (${ageStr})`);
          }
        } else if (result.legacyTimestampMissing) {
          // CRITICAL #1 fold (post-review): existing CE 0.1.31
          // operators upgrading have a key but no timestamp →
          // ageDays is null → silent. Distinct hint pointing at
          // backfill so SOC 2 evidence isn't dark for the installed base.
          console.log(`  ⚠ Created: unknown (pre-0.1.32 install — no rotation timestamp)`);
          console.log(`     Backfill the timestamp without invalidating the key:`);
          console.log(`       nsauditor-ai mcp print-key --confirm   # retrieve current key`);
          console.log(`       nsauditor-ai mcp install-key <KEY>      # re-install with timestamp`);
          console.log(`     Or rotate to a fresh key:`);
          console.log(`       nsauditor-ai mcp rotate-key --confirm`);
        }
        if (process.env[MCP_AUTH_DISABLE_ENV_VAR] === '1') {
          console.log('');
          console.log(`  ⚠ ${MCP_AUTH_DISABLE_ENV_VAR}=1 is set — server will start without auth.`);
        }
      }
    } else if (subCmd === 'verify-call') {
      // 1.3.0 (s6): BIND THE RESPONSE TEXT, not only the id. The server logs each call's id and a digest of the response
      // body (utils/mcp_call_digest.mjs); this recomputes the digest from the text the user saved. The id alone proves
      // only that the server issued it once — an AI client that has seen an earlier response can paste a real id under
      // a fabricated one — so an id with no text is INDETERMINATE, never "verified".
      // Exit: 0 verified · 1 refuted (never issued, or the text does not match) · 2 usage · 3 indeterminate.
      const { readFile, stat } = await import('node:fs/promises');
      const { join: _join } = await import('node:path');
      const { homedir: _homedir } = await import('node:os');
      const { responseDigest, requestDigest, bodyOf } = await import('./utils/mcp_call_digest.mjs');
      const logPath = _join(_homedir(), '.nsauditor', 'mcp-calls.log');
      const uuid = rawArgs[2];
      const respAt = rawArgs.indexOf('--response');
      const respPath = respAt > 0 ? rawArgs[respAt + 1] : null;
      // B63 (2.1.0): the request saved beside the response (<call_id>.request.json), checked against the digest the
      // server logged of that file's bytes. Optional; absent, every output below is what it was.
      const reqAt = rawArgs.indexOf('--request');
      const reqPath = reqAt > 0 ? rawArgs[reqAt + 1] : null;
      if (reqAt > 0 && !reqPath) {
        console.error('Usage: nsauditor-ai mcp verify-call <uuid> --response <file|-> --request <file>');
        process.exit(2);
      }
      if (!uuid || (respAt > 0 && !respPath)) {
        console.error('Usage: nsauditor-ai mcp verify-call <uuid> --response <file|->');
        console.error('  Save the whole tool response (footer included) to a file, or pipe it in with --response -.');
        process.exit(2);
      }
      // Conservative UUID v4 shape check — avoid grepping the log with arbitrary user input.
      if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(uuid)) {
        console.error(`✗ Not a valid UUID: ${uuid}`);
        console.error('  Expected format: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx');
        process.exit(2);
      }
      let responseText = null;
      if (respPath) {
        try {
          if (respPath === '-') {
            const chunks = [];
            for await (const c of process.stdin) chunks.push(c);
            responseText = Buffer.concat(chunks).toString('utf8');
          } else {
            responseText = await readFile(respPath, 'utf8');
          }
        } catch (err) {
          console.error(`✗ Could not read the response from ${respPath}: ${err.message}`);
          process.exit(2);
        }
      }
      let reqBytes = null;
      if (reqPath) {
        try { reqBytes = await readFile(reqPath); } catch (err) {
          console.error(`✗ Could not read the request from ${reqPath}: ${err.message}`);
          process.exit(2);
        }
      }
      let logExists = false;
      try { await stat(logPath); logExists = true; } catch { /* missing */ }
      if (!logExists) {
        console.log(`✗ No MCP call log at ${logPath}`);
        console.log('  Either: (a) MCP server has never been invoked from this account, or');
        console.log('          (b) the log was deleted/rotated.');
        console.log('  Trigger one real call (e.g., ask Claude "use list_plugins") then retry.');
        process.exit(1);
      }
      const raw = await readFile(logPath, 'utf8');
      // Look for an exact JSON-string match on call_id to avoid prefix collisions.
      const needle = `"call_id":"${uuid.toLowerCase()}"`;
      const entries = raw.split('\n').filter((l) => l.includes(needle))
        .map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
      if (entries.length === 0) {
        console.log(`✗ call_id not found in ${logPath}`);
        console.log('');
        console.log(`  ${uuid}`);
        console.log('');
        console.log('  This UUID was NOT issued by this MCP server. Most likely cause:');
        console.log('  the AI client fabricated the response without invoking the server.');
        console.log('  (See docs/mcp-verification.md.)');
        process.exit(1);
      }
      const issued = entries.find((e) => e.tool) ?? entries[0];
      const ago = (() => {
        const ms = Date.now() - Date.parse(issued.ts ?? '');
        if (!Number.isFinite(ms)) return 'at an unrecorded time';
        const units = [['day', 86400000], ['hour', 3600000], ['minute', 60000]];
        for (const [u, n] of units) if (ms >= n) { const k = Math.floor(ms / n); return `${k} ${u}${k === 1 ? '' : 's'} ago`; }
        return 'less than a minute ago';
      })();
      const issuedLine = `${issued.tool ?? 'an unrecorded tool'}, issued ${ago} (${issued.ts ?? 'no timestamp'})`;
      const digests = entries.map((e) => e.digest).filter((d) => typeof d === 'string');
      // With --request, the request is checked after the response and the exit is the worse of the two: any refutation
      // is 1, otherwise anything indeterminate is 3. Without it, each exit below is exactly what it was.
      const finish = (code) => {
        if (reqBytes == null) process.exit(code);
        const recorded = entries.map((e) => e.request_digest).filter((d) => typeof d === 'string');
        let reqCode;
        if (recorded.length === 0) {
          console.log(`? The request is not bound: this server recorded no request digest for call_id ${uuid}.`);
          console.log('  The call was not saved with NSA_MCP_RESPONSE_DIR set, or it predates request binding.');
          reqCode = 3;
        } else if (recorded.includes(requestDigest(reqBytes))) {
          console.log(`✓ This request is the one the server recorded for that call — ${issuedLine}.`);
          reqCode = 0;
        } else {
          console.log(`✗ The request does not match what this server recorded for that call (${issuedLine}).`);
          console.log('  It was changed after the server wrote it, or it belongs to another call.');
          reqCode = 1;
        }
        process.exit(code === 1 || reqCode === 1 ? 1 : (code === 3 || reqCode === 3 ? 3 : 0));
      };
      if (digests.length === 0) {
        console.log(`? call_id ${uuid} was issued by this server for ${issued.tool ?? 'an unrecorded tool'} ${ago} (${issued.ts ?? 'no timestamp'}).`);
        console.log('  This call predates response binding: no digest of its response was recorded, so the text');
        console.log('  cannot be bound to it. The id alone does not verify a response.');
        finish(3);
      }
      if (responseText == null) {
        console.log(`? call_id ${uuid} was issued by this server for ${issued.tool ?? 'an unrecorded tool'} ${ago} (${issued.ts ?? 'no timestamp'}).`);
        console.log('  That alone does not verify the text you are reading: an id from an earlier response can be');
        console.log('  pasted under a fabricated one. Save the raw tool response and run:');
        console.log(`    nsauditor-ai mcp verify-call ${uuid} --response <file>`);
        finish(3);
      }
      if (digests.includes(responseDigest(bodyOf(responseText)))) {
        console.log(`✓ This response text was produced by this server for that call — ${issuedLine}.`);
        console.log(`  log: ${logPath}`);
        finish(0);
      }
      console.log(`✗ The text does not match what this server sent for that call (${issuedLine}).`);
      console.log('  Either it was altered after copying (rendering, re-wrapping) or it was not produced by this');
      console.log('  call — re-copy the RAW tool output and verify again.');
      finish(1);
    } else {
      console.log('Usage:');
      console.log('  nsauditor-ai mcp install-key            Generate a new key, persist, print Claude config');
      console.log('  nsauditor-ai mcp install-key <KEY>      Persist a caller-supplied key (e.g., from backup)');
      console.log('  nsauditor-ai mcp print-key --confirm    Reveal the stored key (use with care)');
      console.log('  nsauditor-ai mcp rotate-key             Replace the stored key with a fresh one');
      console.log('  nsauditor-ai mcp status                 Show storage source without revealing the key');
      console.log('  nsauditor-ai mcp tier                   Print actual MCP server tier (ground truth, bypasses Claude AI synthesis)');
      console.log('  nsauditor-ai mcp verify-call <uuid> --response <file|->   Check that a saved tool response is the text this server produced for that call');
      console.log('      [--request <file>]   …and that a saved request (<call_id>.request.json) is the one it recorded');
      console.log('');
      console.log('Environment variables:');
      console.log(`  ${MCP_AUTH_ENV_VAR}        Read by mcp_server.mjs at startup; client supplies via Claude config`);
      console.log(`  ${MCP_AUTH_DISABLE_ENV_VAR}=1   Skip auth check (CI/dev escape hatch — emits stderr warning)`);
    }
    process.exit(0);
  }

  if (cmd === 'security') {
    const { keychainSet, keychainDelete, keychainList, keychainGet } = await import('./utils/keychain.mjs');
    const rawArgs = process.argv.slice(2);
    const subCmd = rawArgs[1]; // set | delete | list | get
    const keyName = rawArgs[2];

    if (subCmd === 'set' && keyName) {
      // Read secret from stdin (piped) or prompt
      const secret = await readSecretFromStdin(keyName);
      if (!secret) { console.error('No secret provided.'); process.exit(1); }
      await keychainSet(keyName, secret);
      console.log(`Stored "${keyName}" in macOS Keychain (service: nsauditor-ai)`);
    } else if (subCmd === 'delete' && keyName) {
      const ok = await keychainDelete(keyName);
      console.log(ok ? `Deleted "${keyName}" from Keychain` : `"${keyName}" not found in Keychain`);
    } else if (subCmd === 'list') {
      const entries = await keychainList();
      if (entries.length === 0) {
        console.log('No nsauditor-ai keys stored in Keychain.');
      } else {
        console.log('Stored keys (service: nsauditor-ai):\n');
        for (const name of entries) {
          const val = await keychainGet(name);
          const masked = val ? `${val.slice(0, 8)}...(${val.length} chars)` : '(empty)';
          console.log(`  ${name} = ${masked}`);
        }
      }
    } else {
      console.log(`Usage:
  nsauditor-ai security set <KEY_NAME>     Store a secret in macOS Keychain
  nsauditor-ai security delete <KEY_NAME>  Remove a secret from Keychain
  nsauditor-ai security list               List stored secrets (masked)`);
    }
    process.exit(0);
  }

  if (cmd === 'validate') {
    const { runValidation } = await import('./utils/validate.mjs');
    const rawArgs = process.argv.slice(2);
    const wantJson = rawArgs.includes('--json');

    const { overall, checks, exitCode } = await runValidation();

    if (wantJson) {
      console.log(JSON.stringify({ overall, exitCode, checks }, null, 2));
    } else {
      const glyph = { ok: '✓', warn: '⚠', error: '✗', skip: '·' };
      console.log(`NSAuditor AI environment validation:\n`);
      for (const c of checks) {
        console.log(`  ${glyph[c.status] ?? '?'} [${c.status}] ${c.name}: ${c.message}`);
      }
      console.log(`\nOverall: ${overall.toUpperCase()} (exit ${exitCode})`);
    }
    process.exit(exitCode);
  }

  // ── `compliance attest` (EE 0.33.0, N2) ───────────────────────────────────
  // Placed BEFORE the unknown-command guard, or it would be dead code that exits 2.
  // Deliberately a THIN forward: EE owns framework validation, the offline posture
  // veto, framework-alias resolution and every default. CE contributes the flag
  // surface and the exit code — nothing here can drift out of sync with the engine
  // because nothing here decides anything.
  if (cmd === 'feed') {
    const sub = process.argv[3];

    // ── THE AIR-GAP HAND-CARRY PIPELINE (EE F1) ────────────────────────────
    // `bundle` merges the NVD feeds an operator downloaded on a CONNECTED host into one portable
    // archive; `import` consumes it on the ISOLATED host through EE's `importFeed()`. Same
    // THIN-FORWARD discipline as `compliance`: EE owns validation, the refusals and every
    // decision; CE contributes a flag surface and an exit code.
    //
    // ⚠️ `feed bundle` BUNDLES THE FEEDS YOU DOWNLOADED — never "your database". The offline
    // store is a lossy derivation of an NVD feed (configurations flattened to matches, references
    // dropped, rejected and zero-CPE CVEs discarded at import), so it cannot be turned back into
    // one. Bundling the SOURCE keeps `importFeed()` the single ingest path across the air-gap
    // trust boundary — its gzip-bomb cap covers the bundle for free — and mints no file format
    // we would then own as a frozen compatibility surface.
    //
    // ⚠️ NOTHING HERE FLIPS A CLAIM. `feed-import-cli`, `offline-install-tarball`,
    // `install-script` and `airgap-deployment` stay withdrawn until the trio publishes AND the
    // NIC-down gate passes on the BUILT artifacts. Publishing a surface is not proving it.
    if (sub === 'bundle' || sub === 'import') {
      let ee;
      try {
        ee = await import('@nsasoft/nsauditor-ai-ee');
      } catch {
        console.error(`feed ${sub} requires the Enterprise package (@nsasoft/nsauditor-ai-ee).`);
        process.exit(2);
      }
      const F = feedArgs ?? {};
      try {
        if (sub === 'bundle') {
          const out = await ee.bundleFeedCommand({
            from: F.from, out: F.out || undefined, kev: F.kev, epss: F.epss,
            outDir: F.outDir || undefined, deltasOnly: F.deltasOnly === true,
          });
          if (out.carrier) {
            // A carrier: each file crossed whole; Enterprise's import checks each against the manifest first.
            const y = out.yearsDeclared ?? [];
            console.log(`carried ${out.sourceFiles} feed file(s) whole, ${out.vulnerabilities} CVE record(s) -> `
              + `${out.out} (${(out.bytes / 1048576).toFixed(1)} MB; manifest ${out.manifest})`);
            console.log(`  NVD year files: ${y.length ? `${y.length} (${y[0]}-${y[y.length - 1]})` : 'none'}; `
              + `NVD change files (deltas): ${out.deltas?.length ?? 0}`);
            if (out.filesSkipped?.length) {
              console.log(`  not NVD feeds, not carried: ${out.filesSkipped.map((f) => f.name).join(', ')}`);
            }
            if (out.filesLeftOut?.length) console.log(`  left out by --deltas-only: ${out.filesLeftOut.length} file(s)`);
          } else {
            console.log(`bundled ${out.vulnerabilities} CVE(s) from ${out.sourceFiles} feed file(s)`
              + `${out.duplicatesDropped ? ` (${out.duplicatesDropped} duplicate(s) dropped)` : ''}`
              + ` -> ${out.out} (${(out.bytes / 1048576).toFixed(1)} MB)`);
          }
          // ⚠️ ABSENCE IS STATED, NEVER OMITTED. An operator who is not told the bundle carries no
          // KEV discovers it from empty scan output on the isolated side, where `kev: null` on
          // every finding is indistinguishable from a host with nothing exploited.
          if (out.carriedNote) console.log(`  exploit intel: ${out.carriedNote}`);
        } else {
          const out = await ee.importFeedCommand({
            file: F.file, cacheDir: F.cacheDir || undefined, append: F.append === true,
            extrasDir: F.extrasDir || undefined,
          });
          console.log(`imported ${out.imported} CVE(s), skipped ${out.skipped}, errors ${out.errors}`);
          // WHERE it went — the same location every scan reads, from any directory (Enterprise 1.1.0).
          // Printed because an import into a place the operator did not expect is an import nobody uses.
          if (out.store?.path) console.log(`  store: ${out.store.path} (${out.store.source})`);
          // A carrier (Enterprise N241 session 3): the files imported, the date the store reached, and what it could not.
          if (out.carrier) {
            console.log(`  carrier: ${out.files?.length ?? 0} file(s) imported in order; NVD data as of: `
              + `${out.dataAsOf ?? 'undated'}`);
          }
          // ⚠️ THE SKIP SPLIT PRINTS HERE BECAUSE THE DATA-LOSS TICKET ORIGINATES HERE.
          // On a real NVD year file ~24% of records are skipped (measured on the 2024 feed:
          // 39,219 in, 29,866 imported, 9,353 skipped). An operator reading a bare "skipped 9353"
          // files that as data loss, and a docs-only note is read AFTER the ticket, not before.
          // So the reasons are named at the terminal, in one line, with what they mean.
          if (out.skipped > 0) {
            const parts = [];
            if (out.skippedRejected) parts.push(`${out.skippedRejected} withdrawn by NVD (Rejected)`);
            if (out.skippedNoCpe) parts.push(`${out.skippedNoCpe} with no CPE match data`);
            if (out.skippedMalformed) parts.push(`${out.skippedMalformed} malformed (no CVE id)`);
            if (parts.length) {
              console.log(`  skipped breakdown: ${parts.join(', ')}`);
              console.log('  Skips are expected — NVD publishes withdrawn CVEs and entries with no '
                + 'CPE data, and neither can ever match a scan. This is not data loss.'
                + (out.skippedMalformed
                  ? ' ⚠️ Malformed records are NOT expected: re-download the feed and check its checksum.'
                  : ''));
            }
          }
          // ⚠️ D-95.3: a file placed where no scan reads it is unusable unless the operator is told
          // the env lines to set (--extras-dir). With no --extras-dir, Enterprise places carried
          // KEV/EPSS in <store>/exploit/, which a scan reads by default, and returns a note instead.
          for (const line of importExtrasLines(out)) console.log(line);
          if (out.problems?.length) {
            console.error(`\nfeed import did not bring the store up to date (${out.problems.length}):`);
            for (const p of out.problems) console.error(`  - ${p}`);
            process.exit(2);
          }
        }
        process.exit(0);
      } catch (err) {
        // Refusals stay loud: an empty source set, a file that is not an NVD feed, a gzip over
        // the bomb cap, a missing path. Every one of them is the operator learning something
        // true on the host that can still fix it.
        console.error(`Fatal: ${err.message}`);
        process.exit(2);
      }
    }

    // ── `feed sync` (Enterprise, N241 decision 31 (a)) ─────────────────────
    // Builds and updates the offline NVD store from NIST (the year files, then the API's changes by last-modified date)
    // and fetches CISA KEV and FIRST EPSS. A scan never runs it. Same thin forward: EE decides everything, including the
    // NSAUDITOR_OFFLINE_ONLY refusal; this prints what it did and exits 2 when any part did not complete.
    if (sub === 'sync') {
      let ee;
      try {
        ee = await import('@nsasoft/nsauditor-ai-ee');
      } catch {
        console.error('feed sync requires the Enterprise package (@nsasoft/nsauditor-ai-ee).');
        process.exit(2);
      }
      if (typeof ee.syncFeedCommand !== 'function') {
        console.error('feed sync needs a newer Enterprise package (@nsasoft/nsauditor-ai-ee), one that has it.');
        process.exit(2);
      }
      const F = feedArgs ?? {};
      try {
        const out = await ee.syncFeedCommand({
          cacheDir: F.cacheDir || undefined, noExploitIntel: F.noExploitIntel === true,
        }, { onProgress: (line) => console.log(`  ${line}`) });
        console.log(`store: ${out.store.path} (${out.store.source})`);
        console.log(`  NVD year files downloaded: ${out.years.downloaded.length ? out.years.downloaded.join(', ') : 'none needed'}`);
        console.log(`  NVD changes: ${out.delta.records} record(s) in ${out.delta.windows.length} window(s)`);
        if (out.delta.note) console.log(`  ${out.delta.note}`);
        console.log(`  NVD data as of: ${out.dataAsOf ?? 'undated'}${out.missingYears?.length ? `; years missing: ${out.missingYears.join(', ')}` : ''}`);
        // Enterprise N241 (ks): KEV/EPSS are written where a scan reads them by default; its note says so.
        for (const line of syncExploitLines(out)) console.log(line);
        if (out.problems.length) {
          console.error(`\nfeed sync did not complete (${out.problems.length}):`);
          for (const p of out.problems) console.error(`  - ${p}`);
          process.exit(2);
        }
        process.exit(0);
      } catch (err) {
        console.error(`Fatal: ${err.message}`);
        process.exit(2);
      }
    }

    console.error('Usage: nsauditor-ai feed <bundle|import|sync> …');
    process.exit(2);
  }

  if (cmd === 'compliance') {
    const sub = process.argv[3];

    // ── THE APPROVAL SURFACE (EE 0.35.0) ───────────────────────────────────
    // `suppress` / `review` / `renew` / `keygen`. Same THIN-FORWARD discipline as
    // `attest` below: EE owns validation, defaults, the signing decision and every
    // refusal; CE contributes a flag surface and an exit code and decides nothing.
    //
    // ⚠️ CLI-ONLY BY RATIFIED SCOPE (D4 condition 1). These are NOT exposed as MCP
    // tools — the GRC-push precedent — because an approval surface reachable from a
    // chat client is its own decision and nobody has made it.
    //
    // ⚠️ NOTHING HERE FLIPS A CLAIM. Publishing the surface is not proving it: per D6
    // the three-part gate runs against the published registry bytes and the hedges
    // flip at N+1. If you are reading this while editing marketing copy, the answer
    // is still "not yet".
    if (sub === 'suppress' || sub === 'review' || sub === 'renew' || sub === 'keygen'
      || sub === 'sign-pack' || sub === 'verify-pack') {
      let ee;
      try {
        ee = await import('@nsasoft/nsauditor-ai-ee');
      } catch {
        console.error(`compliance ${sub} requires the Enterprise package (@nsasoft/nsauditor-ai-ee).`);
        process.exit(2);
      }
      const A = approvalArgs ?? {};
      const suppressionsPath = A.suppressions;
      try {
        if (sub === 'keygen') {
          const out = await ee.keygenCommand({
            privateKeyPath: A.keyPath,
            approver: A.approver || undefined,
            email: A.email || undefined,
            role: A.role || undefined,
            team: A.team || undefined,
            force: A.force,
          });
          console.log(`wrote ${out.privateKeyPath} (0600) and ${out.publicKeyPath} (0644)`);
          console.log('\nAdd this member to your identity registry:\n');
          console.log(JSON.stringify(out.registryMember, null, 2));
          console.log('\nThe private key never leaves this machine. Scanners do not need it — '
            + 'signing happens here, at approval time.');
          process.exit(0);
        }
        if (sub === 'sign-pack' || sub === 'verify-pack') {
          // ⚠️ THIN FORWARD, LIKE EVERY VERB ABOVE IT. EE decides what a manifest is, whether the
          // key may be used, what gets written and what every verdict means. This block builds an
          // options object, prints what EE returns, and exits.
          if (!A.manifest) {
            console.error(`compliance ${sub} requires --manifest <scan_chain_of_custody_<framework>.json>`);
            process.exit(2);
          }
          if (sub === 'sign-pack') {
            const out = await ee.signPackCommand({ manifestPath: A.manifest }, {
              // Same provenance discipline as `suppress`: only THIS line knows the reference came
              // from an environment variable, so only this line can make a refusal name it.
              signingKeyRaw: process.env.NSAUDITOR_SIGNING_KEY || undefined,
              signingKeyFrom: 'environment',
              attestationLevel: A.attestationLevel || undefined,
            });
            console.log(`signed ${path.basename(A.manifest)} — ${out.record.subject.framework} / ${out.record.subject.scanId}`);
            console.log(`  wrote ${out.recordPath}`);
            console.log(`  wrote ${out.payloadPath}  (the exact bytes signed — an auditor verifies THIS file)`);
            console.log('  this signature covers THIS framework\'s envelope and the four artifacts it '
              + 'enumerates — not the directory, and not the pack.');
            process.exit(0);
          }
          let publicKeyPem;
          if (A.publicKey) {
            try {
              publicKeyPem = await fsp.readFile(A.publicKey, 'utf8');
            } catch (e) {
              console.error(`cannot read --public-key ${A.publicKey}: ${e.code ?? e.message}`);
              process.exit(2);
            }
          }
          // Two arms, and EE refuses both-at-once rather than applying a silent precedence — an
          // operator must be able to tell which trust anchor was actually consulted.
          const out = await ee.verifyPackCommand({
            manifestPath: A.manifest, publicKeyPem, registryPath: A.registry || undefined,
          });
          for (const line of out.lines) console.log(line);
          // ⚠️ EE OWNS THE EXIT CODE. 0 verified · 1 a violation · 2 could not measure — and the
          // third is NOT a failure. Collapsing it here would tell an auditor their evidence failed
          // verification when the truth is that nothing was checked.
          process.exit(out.exitCode);
        }
        if (sub === 'review') {
          const { rows, summary } = await ee.reviewCommand({ rootDir: complianceHistory });
          console.log(`Suppressions: ${summary.total} total · ${summary.active} active · `
            + `${summary.approaching} approaching expiry · ${summary.expired} expired · `
            + `${summary.no_expiry} without expiry`);
          for (const r of rows) {
            // ⚠️ READ THE FIELDS EE ACTUALLY EMITS. `reviewCommand` returns rows shaped
            // { scanId, file, suppression, status, daysRemaining } — the expiry class is `status`
            // (NOT `expiryStatus`) and the id/approver live INSIDE `suppression`. Reading the wrong
            // names printed `[undefined] (no-id) — (no approver)` for EVERY row, including records
            // `compliance suppress` had just written itself. The SUMMARY line above was correct
            // throughout, and that is what hid it: a correct aggregate over broken rows.
            const sup = r.suppression ?? {};
            const who = typeof sup.approver === 'string' ? sup.approver : sup.approver?.name;
            console.log(`  [${r.status ?? 'unknown'}] ${sup.id ?? '(no-id)'} — ${who ?? '(no approver)'}`
              + (sup.status ? ` · ${sup.status}` : ''));
          }
          process.exit(0);
        }
        // `suppress` and `renew` both write, and both may SIGN — EE decides, from the
        // signing reference this forwards. A malformed reference fails HERE, at the
        // command, and never on a scan (D4).
        const signingKeyRaw = process.env.NSAUDITOR_SIGNING_KEY || undefined;
        if (sub === 'suppress') {
          const out = await ee.suppressCommand({
            suppressionsPath,
            match: { source: A.source, titlePattern: A.titlePattern },
            status: A.status,
            rationale: A.rationale,
            approver: A.approver,
            expiresInDays: A.expiresInDays ? Number(A.expiresInDays) : undefined,
            compensating_control: A.compensatingControl || undefined,
            // ⚠️ PROVENANCE, BECAUSE ONLY THIS LINE KNOWS IT. EE cannot tell an env-sourced
            // reference from a hand-passed one — it receives an argument either way — so a
            // malformed key used to tell the operator who set NSAUDITOR_SIGNING_KEY about "the
            // supplied signing key", naming no setting on the one path where naming it is the
            // point. The token is what sends them back to the variable they actually typed.
          }, {
            signingKeyRaw,
            signingKeyFrom: 'environment',
            attestationLevel: A.attestationLevel || undefined,
          });
          const sig = out.suppression.signature;
          console.log(`wrote ${out.file} — ${out.suppression.id} (${out.suppression.status})`);
          console.log(sig
            ? `  signed: ${sig.algorithm}/${sig.backend}`
              + `${sig.attestationLevel ? ` at level ${sig.attestationLevel}` : ', identity model not declared'}`
            : '  unsigned — set NSAUDITOR_SIGNING_KEY to a local Ed25519 PEM to sign approvals');
          process.exit(0);
        }
        const out = await ee.renewCommand({
          suppressionsPath,
          suppressionId: A.suppressionId,
          rationale: A.rationale,
          approver: A.approver,
          expiresInDays: A.expiresInDays ? Number(A.expiresInDays) : undefined,
        });
        console.log(`renewed ${out.suppression?.id ?? A.suppressionId} in ${out.file ?? suppressionsPath}`);
        process.exit(0);
      } catch (err) {
        // Refusals arrive here and must stay loud: a malformed signing key, an
        // `awskms:` reference this release does not sign with, an existing key file
        // keygen will not overwrite. Every one of them is the operator learning
        // something true before an artifact exists.
        console.error(`Fatal: ${err.message}`);
        process.exit(2);
      }
    }

    if (sub !== 'attest') {
      console.error('Usage: nsauditor-ai compliance <attest|suppress|review|renew|keygen|sign-pack|verify-pack> …');
      process.exit(2);
    }
    if (typeof complianceHistory !== 'string' || complianceHistory.length === 0) {
      console.error('Fatal: compliance attest requires --history <dir>');
      process.exit(2);
    }
    let runAttestCommand;
    try {
      ({ runAttestCommand } = await import('@nsasoft/nsauditor-ai-ee'));
    } catch {
      console.error('compliance attest requires the Enterprise package (@nsasoft/nsauditor-ai-ee).');
      process.exit(2);
    }
    try {
      const { report, files, exitCode } = await runAttestCommand({
        // EE gates on this, exactly as it does for a compliance scan. CE resolves the
        // tier it already resolved for `--compliance`; presenting it here rather than
        // letting EE default keeps ONE definition of "Enterprise" across both paths.
        capabilities: resolveCapabilities(getTierFromEnv()),
        rootDir: complianceHistory,
        outDir: resolveBaseOutDir(),
        framework: framework || compliance || 'soc2',
        window: attestWindow || '6m',
        onWarn: (msg) => console.warn(`[EE] ${msg}`),
      });
      console.log(`Recurring attestation (${report.framework}): ${report.summary.scanCount} scans in window, status ${report.summary.complianceStatus}`);
      if (report.summary.invalidForAudit > 0) {
        console.warn(`  ${report.summary.invalidForAudit} of them are marked REPORT INVALID FOR AUDIT by their own attestation — see scansWithWarnings`);
      }
      for (const f of files) console.log(`  wrote ${f.path ?? f}`);
      process.exit(exitCode);
    } catch (err) {
      // A posture contradiction or an unknown framework arrives here. It must NOT be
      // swallowed: the whole point of the veto is that it stops the run loudly.
      console.error(`Fatal: ${err.message}`);
      process.exit(2);
    }
  }

  if (cmd === 'grc') {
    // Same capability resolution as `report` below; Enterprise refuses without the compliance engine.
    const out = await runGrcCommand({ sub: process.argv[3], grcArgs: args.grcArgs,
      capabilities: resolveCapabilities(getTierFromEnv()), env: process.env });
    for (const line of out.lines) (out.exitCode === 0 ? console.log : console.error)(line);
    process.exit(out.exitCode);
  }

  if (cmd === 'report') {
    // The CLI resolves capabilities from the verified licence and hands them to the handler;
    // the handler never resolves them itself (see runReport()'s own header for why — an env
    // override there would be a licence bypass in product code, and it is what makes the Pro
    // path testable via resolveCapabilities('pro') with no env override at all).
    const { code, stdout, stderr } = await runReport(args, resolveCapabilities(getTierFromEnv()));
    if (stdout) process.stdout.write(stdout);
    if (stderr) process.stderr.write(stderr);
    process.exit(code);
  }

  const targetRefusal = scanTargetRefusal({ cmd, host, hostFile });
  if (targetRefusal) {
    console.error(targetRefusal.message);
    process.exit(targetRefusal.code);
  }

  // Resolve host list — scanTargetRefusal has established that hostFile or host is set.
  let hosts;
  if (hostFile) {
    // Reuse the up-front resolution done for the CLOUD_PROVIDER reconcile (avoids a
    // second parse + duplicate suspicious-line warnings); re-parse only if that was
    // skipped/failed so a genuine host-file error still surfaces here as before.
    hosts = resolvedHosts ?? await parseHostFile(hostFile);
  } else {
    hosts = await parseHostArg(host);
  }

  if (!hosts || hosts.length === 0) {
    console.error('Fatal: no hosts resolved');
    process.exit(2);
  }

  const opts = { insecureHttps };
  if (testHooks.importEE) opts.importEE = testHooks.importEE;
  if (testHooks.resolveEE) opts.resolveEE = testHooks.resolveEE;
  // `testHooks.nowStamp`: a test seam, absent in every real invocation — it pins the per-host directory's second so a
  // leg can drive the same-second collision through the shipped scan path.
  if (testHooks.nowStamp) opts.nowStamp = testHooks.nowStamp;
  if (ports) opts.ports = ports;
  if (compliance) opts.compliance = compliance;
  if (complianceScope) opts.complianceScope = complianceScope;
  // A value-less flag is a mistake worth stopping for: `--sla-policy` with no path
  // would otherwise scan on and produce a report indistinguishable from one where the
  // operator never asked for SLA tracking at all.
  for (const [flag, val] of [['--compliance-history', complianceHistory], ['--sla-policy', slaPolicy]]) {
    if (val === true) {
      console.error(`Fatal: ${flag} requires a value`);
      process.exit(2);
    }
  }
  if (typeof complianceHistory === 'string' && complianceHistory.length > 0) {
    opts.complianceHistoryRoot = complianceHistory;
    // The history root IS the request: asking for a history and not tracking against
    // it would be a flag that reads as doing something and does nothing.
    opts.complianceTrackSla = true;
  }
  if (typeof slaPolicy === 'string' && slaPolicy.length > 0) {
    opts.slaPolicy = slaPolicy;
    // …and it TURNS TRACKING ON. Setting the policy alone was a byte-identical no-op:
    // the whole SLA block is gated on complianceTrackSla, so an operator who passed
    // --sla-policy and nothing else got a report indistinguishable from passing nothing,
    // with no warning in either channel. A flag that reads as configuring a feature must
    // not silently require a second flag to have any effect.
    opts.complianceTrackSla = true;
  }
  if (awsRegionIntent) opts.awsRegionIntent = awsRegionIntent;
  // EE 2.0.0: the drift notification needs a framework to drift — refused here, where --env has already loaded.
  const notifyRefused = notifyRefusal({ notifyWebhook, compliance, envCompliance: process.env.COMPLIANCE_FRAMEWORKS });
  if (notifyRefused) {
    console.error(notifyRefused.message);
    process.exit(notifyRefused.code);
  }
  if (notifyWebhook) Object.assign(opts, { notifyWebhook, notifyFormat, notifySeverity, notifyPayload });
  const pm = await PluginManager.create(`${__dirname}/plugins`);
  // Before the watch loop, the run record or any host: a --plugins list that names no plugin is refused by name.
  const selectionRefused = pluginSelectionRefusal(plugins, pm);
  if (selectionRefused) throw selectionRefused;
  const promptMode = String(process.env.OPENAI_PROMPT_MODE || 'basic').toLowerCase().trim();

  // --- CTEM: continuous watch mode ---
  if (watch) {
    const intervalMs = intervalMinutes * 60 * 1000;
    let previousCycleResults = null;
    // EE 2.0.0: every scan in this loop tells Enterprise it is a watch cycle, so no drift file is written per cycle (the
    // drift file is the one-shot path's; the operator's ruling). `opts.runId` is already unset here.
    opts.watch = true;

    // `testHooks._createScheduler`: a test seam, absent in every real invocation — it lets a leg run one watch cycle.
    const cycleRefusals = [];
    let watchHintShown = false;
    const scheduler = (testHooks?._createScheduler ?? createScheduler)({
      intervalMs,
      hosts,
      parallel,
      // Architect [f756bb] C9 on 83f609b (measured): the scheduler turns a thrown scan into { error }, and this printed
      // "[CTEM] Scan complete" and "Scanned N host(s)" for a REFUSED host, stderr empty. A failed scan is said to have
      // failed, the cycle line counts it, and the first cycle prints the refusal hint once over its refusals.
      scanFn: async (h) => {
        try {
          return await scanSingleHost(pm, h, plugins, opts, promptMode);
        } catch (err) {
          if (err?.code === 'ETARGETREFUSED') cycleRefusals.push(err);
          throw err;
        }
      },
      onScanComplete: (h, result) => {
        if (result?.error) console.error(`[CTEM] Scan FAILED: ${h}: ${result.error}`);
        else console.log(`[CTEM] Scan complete: ${h}`);
      },
      onCycleComplete: async (results) => {
        const failed = [...results.values()].filter((r) => r?.error).length;
        console.log(`[CTEM] Cycle complete. Scanned ${results.size - failed} host(s)${failed ? `, failed ${failed}` : ''}.`);
        if (!watchHintShown) {
          watchHintShown = true;
          for (const l of refusalHint(cycleRefusals)) console.error(l);
        }
        cycleRefusals.length = 0;

        // What stdout says and whom the webhook alerts, both from ONE predicate (utils/watch_cycle.mjs, 1.3.0 items 4 + 11).
        const { text, alerts } = watchCycle(results, previousCycleResults,
          { alertRank: SEVERITY_RANK[alertSeverity] ?? SEVERITY_RANK.high, everyCycle: alertEveryCycle });
        console.log(text ?? (failed === results.size && results.size > 0
          ? '[CTEM] First cycle complete — no host was scanned (every scan failed).'
          : '[CTEM] First cycle complete — it establishes the baseline. Delta reporting begins on the next cycle.'));
        if (webhookUrl) {
          for (const { host: h, findings } of alerts) {
            const payload = buildAlertPayload(h, findings, alertSeverity, { payload: alertPayload });
            // `testHooks._sendWebhook`: a test seam, absent in every real invocation.
            const webhookResult = await (testHooks?._sendWebhook ?? sendWebhook)(webhookUrl, payload, { retries: 2, retryDelayMs: 1000 });
            if (webhookResult.success) {
              console.log(`[CTEM] Webhook alert sent for ${h}`);
            } else {
              console.warn(`[CTEM] Webhook alert failed for ${h}: ${webhookResult.error}`);
            }
          }
        }

        previousCycleResults = results;
      },
    });

    // Graceful shutdown on SIGINT/SIGTERM
    const shutdown = async () => {
      console.log('\n[CTEM] Shutting down...');
      await scheduler.stop();
      console.log('[CTEM] Stopped.');
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);

    // The banner reads the scheduler's own distinct list: a cycle scans each host once (1.3.0 lane 4, item 10).
    const dropped = scheduler.duplicatesDropped
      ? ` (${scheduler.duplicatesDropped} duplicate host(s) dropped — watch mode scans each host once per cycle)` : '';
    console.log(`[CTEM] Watch mode enabled. Interval: ${intervalMinutes}m, Concurrency: ${parallel}, Hosts: ${scheduler.hosts.length}${dropped}`);
    // The HOST only: a Slack or Teams webhook URL carries its own credential in the path or the query (EE 2.0.0).
    if (webhookUrl) console.log(`[CTEM] Webhook: ${new URL(webhookUrl).host}, Alert severity: ${alertSeverity}, alerting `
      + (alertEveryCycle ? 'every host with such a finding, every cycle' : 'hosts whose scan changed (the first cycle sets the baseline)'));

    scheduler.start();
    return; // keep process alive via setInterval
  }

  // ── Run record: START, before any host runs ────────────────────────────────
  // Scoped to this (non-watch) path: CTEM watch mode returns above and has its own
  // indefinite-cycle lifecycle with no single "end" to finalize against — opts.runId
  // stays unset there, which scanSingleHost's per-host append guard reads.
  // Written at START so an interrupted scan leaves a record with NO finishedAt — the case
  // `requested − written` arithmetic cannot see when the crash preceded any host directory.
  // Wrapped: utils/run_record.mjs documents that a caller-side throw building the record
  // (never an fs fault, which writeRunStart already wraps) rejects to ITS caller — this
  // must not be able to fail an otherwise-fine scan.
  //
  // ⚠️ resolveBaseOutDir(), NOT the inline `toCleanPath(...).replace(/\.[^/.]+$/, '')`
  // expression scan-history uses elsewhere in this file. The record NAMES every host
  // directory it references (`hostsWritten[].dir`), and those directories are created under
  // resolveBaseOutDir() (scanSingleHost's `baseOutDir`) — the two resolvers diverge for a
  // dotted `--out` (resolveBaseOutDir()'s own header comment documents this exact shape as a
  // fixed silent evidence-misplacement bug: `--out .../ee-0.32.8` read as a file extension
  // under the inline regex). Using the inline expression here would write the record to one
  // directory while every directory it names lives in another — a coverage lie. Do NOT
  // "tidy" this back to match the neighbouring inline calls (scan-history intentionally keeps
  // using the inline expression; it locates `scan_history.jsonl`, a different artifact with
  // no directory references, so moving IT is out of scope).
  const outRoot = resolveBaseOutDir();
  const runId = newRunId();
  try {
    // AFTER `all` expansion: the word `all` alone says nothing about what actually ran.
    // Mirrors PluginManager._resolveSelection()'s own logic using only its public surface
    // (pm.plugins / pm.findPlugin), rather than reaching into a private method.
    const pluginSpecForRecord = plugins || 'all';
    const pluginNamesForRecord = (!pluginSpecForRecord || pluginSpecForRecord === 'all')
      ? null
      : (Array.isArray(pluginSpecForRecord) ? pluginSpecForRecord
          : String(pluginSpecForRecord).split(',').map((s) => s.trim()).filter(Boolean));
    const pluginsRequested = pluginNamesForRecord
      ? pluginNamesForRecord.map((n) => pm.findPlugin(n)).filter(Boolean).map((p) => String(p.id ?? ''))
      : pm.plugins.map((p) => String(p.id ?? ''));
    let eeVersionForRecord = null;
    try {
      const eeManifest = _require('@nsasoft/nsauditor-ai-ee/package.json');
      eeVersionForRecord = eeManifest?.version ?? null;
    } catch { /* CE-only install — fine, the record just says so */ }
    await writeRunStart(outRoot, {
      runId, startedAt: new Date().toISOString(),
      hostsRequested: hosts,               // the RESOLVED host list, never the --host-file path
      pluginsRequested,
      portsRequested: ports ?? null,
      tier: getTierFromEnv(),
      ceVersion: TOOL_VERSION, eeVersion: eeVersionForRecord,
      // kevLoaded/kevSnapshot/epssLoaded/epssSnapshot are DELIBERATELY omitted here.
      // writeRunStart's own defaults (false/null) are the correct STARTING state — before any
      // host has run, nothing has been evaluated yet — and an interrupted scan that never
      // reaches finalizeRunRecord() below is honestly left at that pessimistic default. The
      // REAL values, aggregated across every host this run actually wrote, are set at
      // finalize time (see below): this code path serves EE too (`ee.enrichScan` above), and
      // EE, when a KEV/EPSS store is configured, reports the store's own `dataAsOf`.
    });
  } catch (err) {
    console.warn('[RunRecord] Failed to write run start:', err?.message || err);
  }
  opts.runId = runId;

  // Collect all scan outputs for post-processing
  const scanOutputs = [];

  // ⚠️ AN ABORT MUST STILL FINALISE THE RUN RECORD (board item 2). A host that throws — the SSRF guard
  // refusing a private address is the measured case — used to escape straight past the finalize block
  // below, leaving an open, unsealed record that every later report called `chain-unreadable`. The
  // error is held, the record is finalised and sealed as `aborted` with its reason, and the error is
  // then re-thrown so the scan's exit is exactly what it was.
  let scanAbort = null;
  // (dg), 1.7.0: a multi-host run (a host file, a --host list or range) where every host was refused by the guard or did
  // not resolve scanned nothing; it exits as one such host does (2), after the output and the sealed run record, never 0.
  let noHostScanned = null;
  try {
  // Single host — preserve original behaviour (flat output)
  if (hosts.length === 1) {
    const out = await scanSingleHost(pm, hosts[0], plugins, opts, promptMode);
    scanOutputs.push(out);
    console.log(JSON.stringify(out, null, 2));
  } else {
    // Multi-host with concurrency semaphore
    const concurrency = parallel;
    const refusals = [];
    const unresolved = [];
    const allResults = [];
    let running = 0;
    let idx = 0;

    await new Promise((resolve, reject) => {
      const tryNext = () => {
        while (running < concurrency && idx < hosts.length) {
          const h = hosts[idx++];
          running++;
          scanSingleHost(pm, h, plugins, opts, promptMode)
            .then((result) => {
              allResults.push(result);
              running--;
              if (allResults.length === hosts.length) return resolve();
              tryNext();
            })
            .catch((err) => {
              allResults.push({ host: h, error: err?.message || String(err) });
              // (cx): a refused host stays an entry; the hint is built over EVERY refusal once the run ends (below).
              if (err?.code === 'ETARGETREFUSED') refusals.push(err);
              if (err?.code === 'ETARGETUNRESOLVED') unresolved.push(err);
              running--;
              if (allResults.length === hosts.length) return resolve();
              tryNext();
            });
        }
      };
      tryNext();
    });

    // (cx), security review on eb0991a (S2): one hint over every refused host — the command it prints admits the whole
    // file, so it is printed only when no refused host is in a class that gets none.
    const hint = refusalHint(refusals);
    if (hint.length) {
      console.error(`[scan] ${refusals.length} of ${hosts.length} host(s) refused by the address guard (each is an entry in the output)`);
      for (const l of hint) console.error(l);
    }

    scanOutputs.push(...allResults);
    if (refusals.length + unresolved.length === hosts.length) noHostScanned = { refused: refusals.length, unresolved: unresolved.length };

    const out = {
      totalHosts: hosts.length,
      concurrency,
      results: allResults
    };
    console.log(JSON.stringify(out, null, 2));
  }
  } catch (err) {
    scanAbort = err;
  }

  // ── Run record: FINALIZE, after every host has completed (or failed) ───────
  // Wrapped for the same reason the START block is: a malformed argument here must
  // never fail a scan that otherwise completed successfully.
  try {
    const writtenOutputs = scanOutputs.filter((o) => o && o.hostAppended === true);
    const kevAgg = aggregateStoreLoad(writtenOutputs, 'kevDataAsOf', 'KEV');
    const epssAgg = aggregateStoreLoad(writtenOutputs, 'epssDataAsOf', 'EPSS');
    const nvdAgg = aggregateNvdCache(writtenOutputs.map((o) => o.nvdCache ?? null));
    if (nvdAgg.warning) console.warn(`[RunRecord] ${nvdAgg.warning}`);
    // `testHooks._finalizeRunRecord`: a test seam, absent in every real invocation — it lets a leg prove
    // that a finalize which itself fails never replaces the scan's own error.
    await (testHooks?._finalizeRunRecord ?? finalizeRunRecord)(outRoot, runId, {
      finishedAt: new Date().toISOString(),
      kevLoaded: kevAgg.loaded, kevSnapshot: kevAgg.snapshot,
      epssLoaded: epssAgg.loaded, epssSnapshot: epssAgg.snapshot,
      nvdCache: nvdAgg.value,
      status: scanAbort ? 'aborted' : 'finished',
      // A CODE plus the error's MESSAGE (first line), never a stack: a stack carries local paths.
      abortReason: scanAbort ? abortReasonOf(scanAbort) : null,
    });
    if (getTierFromEnv() === 'ce') await pruneRunRecordsForCE(outRoot);
  } catch (err) {
    console.warn('[RunRecord] Failed to finalize/prune run record:', err?.message || err);
  }
  // (cy), Community 1.6.0: say where the scan wrote — the folder appeared only inside the JSON dump above. stderr, after it,
  // as absolute paths: the output folder (run record, scan history), then each host's folder.
  console.error(`[scan] output folder: ${path.resolve(outRoot)}`);
  for (const o of scanOutputs) {
    const folder = o?.ai_file_paths?.folder;
    if (o?.host && typeof folder === 'string' && folder) console.error(`[scan] ${o.host}: ${path.resolve(folder)}`);
  }
  // The record is sealed; now the abort takes its original course.
  if (scanAbort) throw scanAbort;
  if (noHostScanned) {
    const { refused, unresolved: u } = noHostScanned;
    throw Object.assign(new Error(`no host was scanned: ${refused} refused by the address guard, ${u} did not resolve`),
      { code: refused ? 'ETARGETREFUSED' : 'ETARGETUNRESOLVED' });
  }

  // --- SARIF output ---
  const wantSarif = outputFormat && String(outputFormat).toLowerCase().includes('sarif');
  if (wantSarif) {
    const outDir = resolveBaseOutDir();
    await fsp.mkdir(outDir, { recursive: true });

    for (const scanOut of scanOutputs) {
      if (!scanOut?.conclusion) continue;
      const sarif = buildSarifLog({
        host: scanOut.host,
        conclusion: scanOut.conclusion,
        results: scanOut.results
      });
      const sarifFileName = scanOutputs.length > 1
        ? `scan_${safeHost(scanOut.host)}.sarif.json`
        : 'scan_results.sarif.json';
      const sarifPath = path.join(outDir, sarifFileName);
      await fsp.writeFile(sarifPath, JSON.stringify(sarif, null, 2), 'utf8');
      console.log(`[SARIF] Wrote SARIF output: ${sarifPath}`);
    }
  }

  // --- CSV output ---
  const wantCsv = outputFormat && String(outputFormat).toLowerCase().includes('csv');
  if (wantCsv) {
    const outDir = resolveBaseOutDir();
    await fsp.mkdir(outDir, { recursive: true });

    for (const scanOut of scanOutputs) {
      if (!scanOut?.conclusion) continue;
      const csv = buildCsv({
        host: scanOut.host,
        conclusion: scanOut.conclusion
      });
      const csvFileName = scanOutputs.length > 1
        ? `scan_${safeHost(scanOut.host)}.csv`
        : 'scan_results.csv';
      const csvPath = path.join(outDir, csvFileName);
      await fsp.writeFile(csvPath, csv, 'utf8');
      console.log(`[CSV] Wrote CSV output: ${csvPath}`);
    }
  }

  // --- Markdown output ---
  // Accept "md" or "markdown" in --output-format. Word-boundary match avoids matching
  // "md" inside other tokens (e.g. a hypothetical future format with "md" as a substring).
  const wantMd = outputFormat && /\b(md|markdown)\b/i.test(String(outputFormat));
  if (wantMd) {
    const outDir = resolveBaseOutDir();
    await fsp.mkdir(outDir, { recursive: true });

    for (const scanOut of scanOutputs) {
      if (!scanOut?.conclusion) continue;
      const md = buildMarkdownReport({
        host: scanOut.host,
        conclusion: scanOut.conclusion,
        toolVersion: TOOL_VERSION,
        manifest: scanOut.pluginStatus ?? [],
        // G-72: the plugin results, so the report lists the coverage gaps (without them it says they were not evaluated).
        results: scanOut.results,
      });
      const mdFileName = scanOutputs.length > 1
        ? `scan_${safeHost(scanOut.host)}.md`
        : 'scan_report.md';
      const mdPath = path.join(outDir, mdFileName);
      await fsp.writeFile(mdPath, md, 'utf8');
      console.log(`[MD] Wrote Markdown report: ${mdPath}`);
    }
  }

  // --- Fail-on severity threshold ---
  if (failOn) {
    const threshold = SEVERITY_RANK[String(failOn).toLowerCase()];
    if (threshold == null) {
      console.error(`[fail-on] Unknown severity level: ${failOn}. Valid: critical, high, medium, low, info`);
      process.exit(2);
    }

    let highestFound = -1;
    for (const scanOut of scanOutputs) {
      if (!scanOut?.conclusion) continue;
      highestFound = Math.max(highestFound, maxSeverityInConclusion(scanOut.conclusion));
    }

    if (highestFound === -1) {
      console.error('[nsauditor] --fail-on set but no scan produced conclusions — exiting with code 2');
      process.exit(2);
    } else if (highestFound >= threshold) {
      console.error(`[fail-on] Findings at or above "${failOn}" threshold detected (max severity rank: ${highestFound}). Exiting with code 1.`);
      process.exit(1);
    } else {
      console.log(`[fail-on] No findings at or above "${failOn}" threshold. Exiting with code 0.`);
      process.exit(0);
    }
  }
}

/**
 * An explicit --plugins list, resolved against the loaded plugins before anything is scanned or written: a token that names
 * no plugin is refused BY NAME, and so is a list that names none. Until 1.0.0 both were dropped without a word, and a list
 * that resolved to nothing ran ZERO plugins — exit 0, "Security findings: 0", and with --compliance every in-scope control
 * PASS at zero evidence. `all` must stand alone: inside a list it was dropped too, silently running only the rest.
 * Returns an EFLAGVALUE error (exit 2 through exitOnMainRejection), or null when the selection stands.
 * @param {string[]|string|undefined} plugins  parseArgs' `plugins`: 'all', or the list's trimmed tokens
 * @param {{ findPlugin(name: string): object|null }} pm
 */
export function pluginSelectionRefusal(plugins, pm) {
  if (!Array.isArray(plugins)) return null;
  const refuse = (msg) => Object.assign(new Error(msg), { code: 'EFLAGVALUE' });
  if (plugins.length === 0) return refuse('--plugins named no plugin — give plugin ids or names, or all');
  const quote = (t) => JSON.stringify(t);
  const withAll = plugins.some((t) => t.toLowerCase() === 'all');
  const unknown = plugins.filter((t) => t.toLowerCase() !== 'all' && !pm.findPlugin(t));
  if (unknown.length) {
    return refuse(`--plugins: no plugin matches ${unknown.map(quote).join(', ')}${withAll ? '; "all" must be given alone' : ''}`
      + ' — name each plugin by its id or name (nsauditor-ai license --plugins lists them)');
  }
  if (withAll) return refuse('--plugins: "all" must be given alone — it already selects every plugin');
  return null;
}

// (cx), Community 1.6.0 (the operator's request: "just be some intuitive and tell what is wrong"). The lines the entry
// point prints AFTER a refusal's [ERROR] line: what the refused address is, why it is refused, and the command that works
// — the user's own arguments, `nsauditor-ai` for the command, the setting first. A webhook URL is not echoed (it can carry
// a secret). The POSIX prefix form is printed off Windows only; the `--env` file route (driven: the line in the file lifts
// the guard) everywhere. A link-local address, a cloud metadata endpoint or an unspecified address is NAMED and given no
// fix (hazard (a): an AI caller that reads the hint could set the variable itself). An error with no address: no lines.
const HINT_HIDDEN_VALUE_FLAGS = new Set(['--webhook-url', '--webhook_url', '--notify-webhook']);
const SQ = "'";   // POSIX single-quoting: ' becomes '\'' (split/join, so no quote sits inside a regex literal)
const shellWord = (s) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : SQ + String(s).split(SQ).join(SQ + '\\' + SQ + SQ) + SQ);
// Architect [f756bb] C8 on 83f609b (measured): the command word is the one that runs where the user ran it — `npx
// nsauditor-ai` under npx (npm sets npm_command=exec; a bare `nsauditor-ai` is not on PATH without a global install),
// `node [node flags] <path>/cli.mjs` from source, else `nsauditor-ai`.
function hintCommandWord(argv, { env = process.env, execArgv = process.execArgv, cwd = process.cwd() } = {}) {
  if (env?.npm_command === 'exec') return ['npx', 'nsauditor-ai'];
  const script = String(argv[1] ?? '');
  if (path.basename(script) === 'cli.mjs') return ['node', ...execArgv, path.relative(cwd, script) || script];
  return ['nsauditor-ai'];
}
function hintCommand(argv, drop = [], seams = {}) {
  const a = argv.slice(2);
  const out = [];
  for (let i = 0; i < a.length; i += 1) {
    if (drop.includes(a[i])) { if (out[out.length - 1] === '--env') out.pop(); continue; }
    out.push(a[i]);
    if (HINT_HIDDEN_VALUE_FLAGS.has(a[i]) && i + 1 < a.length) { out.push('<webhook URL>'); i += 1; }
  }
  return [...hintCommandWord(argv, seams), ...out].map(shellWord).join(' ');
}
function hintEnvFile(argv, drop = []) {
  const a = argv.slice(2);
  const i = a.indexOf('--env');
  const f = i >= 0 ? a[i + 1] : undefined;
  return f && !f.startsWith('--') && !drop.includes(f) ? f : null;
}
// Security review on eb0991a: the command is offered only when EVERY refused address — every blocked answer of a name
// (S1), every refused host of a host file (S2: its command admits the whole file) — is in a class that gets it; else the
// addresses that get none are named and no command is printed. Takes one refusal or a run's refusals.
export function refusalHint(errOrErrs, { argv = process.argv, platform = process.platform, env, execArgv, cwd } = {}) {
  const posix = platform !== 'win32';
  const seams = { env, execArgv, cwd };
  for (const k of Object.keys(seams)) if (seams[k] === undefined) delete seams[k];
  const errs = (Array.isArray(errOrErrs) ? errOrErrs : [errOrErrs]).filter(Boolean);
  const err = errs[0];
  if (err?.code === 'EFLAGSHAPE' && Array.isArray(err.strayAssignments) && err.strayAssignments.length) {
    const stray = err.strayAssignments;
    const shown = stray.map(strayShown);
    const file = hintEnvFile(argv, stray);
    const lines = posix
      ? ['Run it with the setting before the command:', `  ${shown.join(' ')} ${hintCommand(argv, stray, seams)}`]
      : [file ? `Add the line${stray.length > 1 ? 's' : ''} ${shown.join(', ')} to the file you pass with --env (${file}).`
        : `Put the line${stray.length > 1 ? 's' : ''} ${shown.join(', ')} in a file and add --env <file> to the command.`];
    lines.push(`If you meant a file or folder name of that shape: write it as ./${shown[0]}.`);
    return lines;
  }
  const entries = errs.filter((e) => e?.code === 'ETARGETREFUSED' && e.refusedAddress).map((e) => {
    const addrs = Array.isArray(e.refusedAddresses) && e.refusedAddresses.length ? e.refusedAddresses : [e.refusedAddress];
    return { e, parts: addrs.map((a) => ({ a, d: describeBlockedAddress(a) })).filter((p) => p.d) };
  }).filter((x) => x.parts.length);
  if (!entries.length) return [];
  const say = ({ e, parts }) => (e.refusedName
    ? `${e.refusedName} resolves to ${parts.map((p) => `${p.a}, ${p.d.phrase}`).join('; ')}.` : `${parts[0].a} is ${parts[0].d.phrase}.`);
  const named = entries.filter((x) => x.parts.some((p) => !p.d.fix));
  if (named.length) return named.map(say);
  const what = say(entries[0]);
  const file = hintEnvFile(argv);
  const fileRoute = file ? `add the line NSA_ALLOW_ALL_HOSTS=1 to the file you pass with --env (${file}).`
    : 'put the line NSA_ALLOW_ALL_HOSTS=1 in a file and add --env <file> to the command.';
  const why = `${what} A scan of an address on a private network or of this machine is refused unless NSA_ALLOW_ALL_HOSTS=1 is set,`
    + ' so that no scan reaches an internal network by accident.';
  return posix
    ? [why, 'To scan a host on your own network, set it before the command:', `  NSA_ALLOW_ALL_HOSTS=1 ${hintCommand(argv, [], seams)}`, `or ${fileRoute}`]
    : [why, `To scan a host on your own network, ${fileRoute}`];
}

/**
 * What a rejected main() exits with — the ONE copy of this mapping. Both entry points call it: the block below when
 * cli.mjs is run directly, and bin/nsauditor-ai.mjs, the command npm installs (which imports main(), so cli.mjs is never
 * the entry point for an installed user). A flag refusal is an operator error, not a crash: name it and exit 2, this
 * CLI's "could not do what you asked" code. Everything else keeps the stack and exit 1. `error` and `exit` are seams for
 * the suite (tests/cli_bin_entrypoint.test.mjs).
 */
export function exitOnMainRejection(err, { error = console.error, exit = process.exit, argv = process.argv, platform = process.platform } = {}) {
  // A refused scan target (ETARGETREFUSED) is the same class: the operator asked for something the guard does not allow —
  // and so is one that does not resolve (ETARGETUNRESOLVED): nothing can be scanned at a name with no address.
  if (err?.code === 'EFLAGSHAPE' || err?.code === 'EFLAGVALUE' || err?.code === 'ETARGETREFUSED' || err?.code === 'ETARGETUNRESOLVED') {
    error(`[ERROR] ${err.message}`);
    for (const line of refusalHint(err, { argv, platform })) error(line);   // (cx): what, why, and the command that works
    return exit(2);
  }
  error(err?.stack || err);
  return exit(1);
}

// Only auto-run main() when this file is the process entrypoint. Importing
// cli.mjs (e.g. unit tests pulling in `parseArgs`) must NOT trigger a scan.
const _isEntrypoint = (() => {
  try {
    return !!process.argv[1] && realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    return false;
  }
})();
if (_isEntrypoint) {
  main().catch((err) => exitOnMainRejection(err));
}
