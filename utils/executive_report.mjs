// utils/executive_report.mjs — the Pro `report --format executive` HTML deliverable.
//
// Renders Task 4's normalised run model and Task 5's brand into ONE self-contained HTML
// document. This file is the LAST UNGATED LAYER in the product: every gate upstream of it
// checks source and published pages; nothing opens the file a consultant sends to their
// customer. What it says here is what the customer believes.
//
// ⚠️ THE INVARIANT (copied verbatim from the design — do not paraphrase):
// "The only external reference the file may carry is an HTML <a href> whose scheme is http,
// https or mailto. Every other attribute or CSS value containing a URL scheme must begin with
// data: or #. No <script> element and no on* attribute exists anywhere in the file."
//
// Stated as a rule rather than a deny-list: an enumerated list misses <iframe src>,
// <object data>, srcset, <base href>, <meta http-equiv="refresh">, <form action>,
// <video poster>. A hyperlink is not egress — <a href> fetches nothing until a human clicks
// it — so a CVE citation to nvd.nist.gov is permitted; a test that grepped output for
// http(s):// would fire on every legitimate citation and be switched off in its first week.
// `egressViolations` below is that rule made executable, and is the single implementation
// this module's own render, its own test file, and any later gate all share.
//
// Everything reaching this renderer is untrusted text: operator brand fields (Task 5 loads
// them unescaped, by design, and documents that Task 6 must escape at render time), and the
// scan model itself — a finding's title/detail/remediation, a host name, a plugin name or
// error reason can all originate from a scanned target's banner text or from a hostile
// `--host-file`. Every one of those is escaped at the point it is interpolated, whether into
// a text node or into an HTML attribute — never assumed to already be one of a fixed
// vocabulary, even where the producer (report_inputs.mjs) is expected to constrain it.

import { escapeHtml } from './brand.mjs';
import { isCoverageGap, isGapOnly, coverageGapText } from './report_inputs.mjs';
import { hostAuditsNotCompleted } from './service_flags.mjs';
// The two evaluability SENTINELS, imported so the per-row basis is keyed on identity rather
// than on prose. `scan_delta.mjs` imports nothing from here, so there is no cycle.
import { SCOPE_NOT_EVALUATED, FRAMEWORK_MOVEMENT_NOT_EVALUATED, RUN_NAMES, NOT_REQUESTED_RECORD_SINCE_EE, cmpVersion,
  isScopeStatement } from './scan_delta.mjs';

/* ------------------------------------------------------------------------------------------
 * egressViolations — deny-by-default. Two levels: every TAG, then EVERY attribute of it
 * (double-, single- and UNQUOTED). Entities are decoded and tab/newline/NUL stripped BEFORE
 * testing, because the browser decodes them before acting on a value. Values are refused
 * unless they begin with `data:` or `#`; the sole exemption is an <a href> whose scheme is
 * http, https or mailto. Some elements are refused BY NAME — no value of theirs is ever
 * acceptable here.
 *
 * ⚠️ STATED LIMIT, restored here because this function is EXPORTED and Task 9 reuses it as the
 * shared predicate over the REAL rendered output: this is a regex over SERIALISED HTML, not a
 * parser. A renderer that emitted an unbalanced quote could still hide an attribute from
 * TAG_RE — the quoted-run fix below closes one such gap, found in this task's own adversarial
 * pass, but it does not make this a tokenizer with a real parse tree. The renderer in this file
 * is ours, and every interpolated value passes `escapeHtml` before it ever reaches here; Task 9
 * Step 1 drives the actual rendered document through this predicate, and THAT leg — not this
 * function's own cleverness — is what covers a renderer bug this regex cannot see. Do not read
 * an empty result from this function as "this HTML is safe" in general; read it as "this
 * document did not match any of the shapes this predicate looks for."
 * ------------------------------------------------------------------------------------------ */
const ENT = { lt: '<', gt: '>', amp: '&', quot: '"', colon: ':', tab: '\t', newline: '\n' };
const decode = (s) => s
  .replace(/&#x([0-9a-f]+);?/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
  .replace(/&#(\d+);?/g, (_, d) => String.fromCodePoint(Number(d)))
  .replace(/&(lt|gt|amp|quot|colon|tab|newline);/gi, (_, e) => ENT[e.toLowerCase()])
  .replace(/[\t\n\r\0]/g, '');
const FORBIDDEN_TAGS = /^(?:script|iframe|frame|object|embed|base|form|link|applet|template)$/i;
// ⚠️ FOUND IN THIS IMPLEMENTER'S OWN ADVERSARIAL PASS, NOT IN THE BRIEF'S BATTERY.
// The brief's own TAG_RE was `/<([a-zA-Z][\w:-]*)\b([^>]*)>/g` — `[^>]*` stops at the FIRST
// `>` no matter where it sits, including inside a QUOTED attribute value. A real HTML
// tokenizer does not treat `<`/`>` specially while inside a quoted attribute value — only the
// matching closing quote ends it — so `<a href="data:text/html,<b>x</b>">c</a>` is one real
// `<a>` tag whose href is the whole `data:text/html,<b>x</b>` string, but the brief's regex
// truncates the match at the first `>` (inside the nested `<b>`), leaving the actual href
// value NEVER examined and the fixture the brief's own step 4b lists for this exact shape
// (`'data:text/html document'`) silently GREEN. Measured directly: `egressViolations` on
// that fixture returned `[]` before this fix. The repair makes the tag-attrs capture
// consume a fully-quoted run (either quote style) as one unit before a bare `>` is allowed to
// close the tag, matching how attribute-value tokenizing actually works.
const TAG_RE = /<([a-zA-Z][\w:-]*)\b((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
const ATTR_RE = /([^\s"'<>\/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
// ⚠️ TWO TIERS, AND THE SECOND TIER IS AN EXEMPTION THAT WAS ITSELF A WALK-THROUGH.
// A bare `[a-z][a-z0-9+.-]*:` would read ordinary attribute prose as a scheme —
// alt="Note: the logo", title="SSL: weak cipher suite" — and a finding title routinely
// carries a colon, so a naive rule would fire on nearly every real report and get switched
// off in its first week. The obvious repair, `:(?!\s)` ("a scheme is never followed by
// whitespace"), is FALSE for the schemes that matter: `javascript` is not a special scheme,
// so everything after its colon is the script body, and `href="javascript: alert(1)"`
// EXECUTES — leading space included. So: known-dangerous schemes are URL-ish REGARDLESS of
// what follows; only an UNKNOWN `word:` gets the prose exemption (and only when not followed
// by whitespace).
const URLISH = /^\s*(?:(?:javascript|vbscript|data|blob|file|ftp|https?|wss?|about):|[a-z][a-z0-9+.-]*:(?!\s)|\/\/)/i;
const CSS_BAD = /@import|expression\s*\(|url\s*\(\s*(?:["']\s*)?(?!data:|#)/i;

export function egressViolations(html) {
  const out = [];
  let t;
  TAG_RE.lastIndex = 0;
  while ((t = TAG_RE.exec(html))) {
    const tag = t[1].toLowerCase();
    if (FORBIDDEN_TAGS.test(tag)) { out.push(`<${tag}> is not permitted`); continue; }
    if (tag === 'meta' && !/^\s*(?:charset|name)\s*=/i.test(t[2])) {
      out.push('<meta> other than charset/name is not permitted'); continue;
    }
    let a;
    ATTR_RE.lastIndex = 0;
    while ((a = ATTR_RE.exec(t[2]))) {
      const attr = a[1].toLowerCase();
      const val = decode(a[2] ?? a[3] ?? a[4] ?? '');
      if (attr.startsWith('on')) { out.push(`${tag} carries an event attribute ${attr}`); continue; }
      if (attr === 'srcdoc') { out.push(`${tag}[srcdoc] embeds a document`); continue; }
      if (attr === 'style') { if (CSS_BAD.test(val)) out.push(`${tag}[style] carries a CSS reference`); continue; }
      if (attr === 'srcset') { if (/[a-z]+:|\/\//i.test(val) && !/^\s*data:/i.test(val)) out.push(`${tag}[srcset] names an external URL`); continue; }
      if (!URLISH.test(val)) continue;
      // ⚠️ NARROWED TO THE SHAPE WE ACTUALLY EMIT. A blanket `data:` exemption also clears
      // `<a href="data:text/html,<script>…">`, a document that can run script. The only
      // data: URI this renderer produces is the brand logo, so the exemption is exactly
      // that.
      if (/^\s*(?:data:image\/(?:png|jpeg);base64,|#)/i.test(val)) continue;
      if (tag === 'a' && attr === 'href' && /^\s*(?:https?:|mailto:)/i.test(val)) continue;
      out.push(`${tag}[${attr}] names an external URL: ${val.slice(0, 60)}`);
    }
  }
  for (const s of html.match(/<style\b[^>]*>[\s\S]*?<\/style>/gi) ?? []) {
    if (CSS_BAD.test(decode(s))) out.push('a <style> block carries a CSS reference');
  }
  return out;
}

/* ------------------------------------------------------------------------------------------
 * Rendering helpers
 * ------------------------------------------------------------------------------------------ */

// PASS is LAST and is its own tier. Without an entry here (and in SEV_COLORS) `chartSev`
// collapses it to the literal 'OTHER', so a client-facing report labelled every passing
// check "OTHER" — measured at 18 records on a real AWS run.
const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'PASS'];
const SEV_COLORS = {
  CRITICAL: '#7a1220',
  HIGH: '#b3261e',
  MEDIUM: '#b3690a',
  LOW: '#8a7500',
  INFO: '#3b5568',
  PASS: '#2f6f4f',
  OTHER: '#5a5a5a',
};
const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4, PASS: 5 };
const TOP_RISKS_LIMIT = 10;
const CVE_RE = /^CVE-\d{4}-\d{4,7}$/i;

// A finding's severity reaches this renderer as free text from report_inputs.mjs, which
// itself only uppercases whatever a plugin supplied — it is not a closed vocabulary this
// module can rely on. `chartSev` collapses ANY value outside the five known severities to a
// fixed literal 'OTHER' so (a) no raw value is ever placed in a data-row-severity attribute
// without going through escapeHtml first regardless, keeping this a belt-and-braces measure
// rather than the only defense, and (b) an out-of-vocabulary severity still counts toward the
// chart total instead of silently vanishing from it — the same "a count must not silently
// drop members" discipline this project applies to its compliance matrices.
function chartSev(sev) {
  return SEV_COLORS[sev] ? sev : 'OTHER';
}

function sevRank(sev) {
  return SEV_RANK[sev] ?? 99;
}

function sevClass(sev) {
  return SEV_COLORS[sev] ? `sev-${sev.toLowerCase()}` : 'sev-other';
}

// TOP RISKS ordering, stated verbatim on the page: known-exploited first, then EPSS
// probability (descending; a finding with no EPSS score ranks behind one that has any score
// at all), then severity.
function compareRisk(a, b) {
  if (Boolean(a.kev) !== Boolean(b.kev)) return a.kev ? -1 : 1;
  const ae = typeof a.epss === 'number' ? a.epss : -1;
  const be = typeof b.epss === 'number' ? b.epss : -1;
  if (ae !== be) return be - ae;
  return sevRank(a.severity) - sevRank(b.severity);
}

// "(untitled finding)" is the ALARM for a non-pass finding whose producer emitted no
// content — it must stay reserved for that, or a real producer defect reads as normal
// output. A PASS record legitimately has nothing to report.
function untitledLabel(f) {
  return chartSev(f?.severity) === 'PASS' ? 'clean — no issues recorded' : '(untitled finding)';
}

function comparePresentation(a, b) {
  const r = sevRank(a.severity) - sevRank(b.severity);
  if (r !== 0) return r;
  return (a.port ?? -1) - (b.port ?? -1);
}

function fmtDate(value) {
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return 'unknown';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} `
    + `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

function fmtPct(epss) {
  return typeof epss === 'number' && Number.isFinite(epss) ? `${(epss * 100).toFixed(1)}%` : '—';
}

// A CVE id is validated by SHAPE before it is ever used to build a link — the model's own
// data reaches this function, and a malformed or hostile "CVE" string (a compromised target's
// banner text, say) must never be trusted enough to become a URL. Anything that does not match
// renders as escaped plain text instead, same as any other untrusted string.
function renderCves(cves) {
  if (!Array.isArray(cves) || cves.length === 0) return '—';
  return cves.map((c) => {
    const s = String(c);
    if (!CVE_RE.test(s)) return escapeHtml(s);
    const safe = s.toUpperCase();
    return `<a href="https://nvd.nist.gov/vuln/detail/${escapeHtml(safe)}" `
      + `rel="noopener noreferrer">${escapeHtml(safe)}</a>`;
  }).join(', ');
}

// `p.ran`/`p.skipped`/`p.errored`/`p.timedOut` interpolate WITHOUT escapeHtml, deliberately —
// they are computed integers (report_inputs.mjs's own plugin-status tally), never a string a
// scanned target or an operator's --host-file could shape. Escaping an integer would be a rule
// with no defect behind it (the standard this cycle held Task 5 to for a parallel non-issue);
// the file's escaping discipline is universal for STRINGS reaching this renderer, not for
// values that were never strings to begin with.
function pluginSummary(plugins) {
  const p = plugins ?? { ran: 0, skipped: 0, errored: 0, timedOut: 0 };
  const parts = [`${p.ran} plugin${p.ran === 1 ? '' : 's'} ran`];
  if (p.skipped) parts.push(`${p.skipped} skipped`);
  if (p.errored) parts.push(`${p.errored} errored`);
  if (p.timedOut) parts.push(`${p.timedOut} timed out`);
  const sentence = parts.length === 1
    ? `${parts[0]}.`
    : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}.`;
  return `${sentence} Reasons per host in the appendix.`;
}

// The named-missing list (`coverage.missing`) and the arithmetic gap (`requested - written`)
// can disagree — report_inputs.mjs's model carries only NAMED misses; a host whose `--host`
// input could not even be parsed into a name is counted upstream but never named here. This
// renders what the model actually provides rather than assuming the two always match.
function partialCaveat(coverage) {
  const gap = coverage.requested - coverage.written;
  if (gap <= 0) return null;
  const named = coverage.missing ?? [];
  const list = named.map((h) => escapeHtml(String(h))).join(', ');
  if (named.length && named.length === gap) {
    return `${gap} of ${coverage.requested} requested hosts were not scanned: ${list}.`;
  }
  if (named.length) {
    return `${gap} of ${coverage.requested} requested hosts were not scanned, including: ${list}.`;
  }
  return `${gap} of ${coverage.requested} requested hosts were not scanned.`;
}

// CC-1: `model.kev.loaded`/`model.epss.loaded` are WHOLE-RUN, all-or-nothing aggregates
// (aggregateStoreLoad in cli.mjs: true only if EVERY written host reported a snapshot date).
// A per-finding `f.kev`/`f.epss` is set independently, per host, by EE's enrichment — and the
// two can disagree for two real reasons, neither exotic: (1) an interrupted run reported with
// `--allow-partial`, where finalize never ran so `kevLoaded` still holds `writeRunStart`'s
// pessimistic `false` default while individual findings carry real enrichment from before the
// interruption; (2) a completed multi-host run where the aggregate is honestly `false` because
// ONE host's enrichment failed to report a snapshot date, while every OTHER host's findings were
// genuinely evaluated. Denying the check outright ("NOT evaluated") on this page is FALSE the
// moment any finding below it shows a real result — and Top Risks' own ordering rule ("ordered
// by known-exploited first…") would then be citing a signal this same cover just denied.
//
// The safe direction is never to deny a check whose results are ON THE PAGE. So the cover looks
// at the model's own findings before it is allowed to say NOT evaluated: if the aggregate says
// no but at least one finding carries a real result anyway, the cover states the truth — partial,
// uncertain coverage — rather than a flat denial that the page immediately contradicts. Only
// `kev === true` is a legible per-finding SIGNAL here — `shapeFinding()` collapses "evaluated
// clear" and "never evaluated" to the same `false`, so a false/null value proves nothing and is
// not used to override the aggregate; only an unambiguous `true` (or a real EPSS number) can.
function kevEvaluatedSomewhere(findings) {
  return findings.some((f) => f.kev === true);
}
function epssEvaluatedSomewhere(findings) {
  return findings.some((f) => typeof f.epss === 'number' && Number.isFinite(f.epss));
}

// ⚠️ THE FULL LIST, coverage gaps included (G-72, v394 Q4 d): a gap row carries neither a KEV mark nor an EPSS score, so it
// cannot move either line, and handing this the counted list would make "evaluated somewhere" depend on the partition.
function renderKevEpss(model) {
  const findings = model.findings ?? [];
  const kevSeen = kevEvaluatedSomewhere(findings);
  const epssSeen = epssEvaluatedSomewhere(findings);
  const kevLine = model.kev?.loaded
    ? `Known-exploited status evaluated against the CISA KEV snapshot dated `
      + `${escapeHtml(String(model.kev.snapshot ?? 'unknown'))}.`
    : kevSeen
      ? 'Known-exploited status evaluated for some but not all hosts in this scan — the CISA '
        + 'KEV feed was not confirmed loaded for the whole run. A finding marked "Yes" below was '
        + 'matched against KEV; one not marked "Yes" may be genuinely clear, or simply '
        + 'unconfirmed.'
      : 'Known-exploited status NOT evaluated — no CISA KEV feed was loaded for this scan.';
  const epssLine = model.epss?.loaded
    ? `Exploitation probability from the FIRST EPSS snapshot dated `
      + `${escapeHtml(String(model.epss.snapshot ?? 'unknown'))}.`
    : epssSeen
      ? 'Exploitation probability available for some but not all hosts in this scan — the FIRST '
        + 'EPSS feed was not confirmed loaded for the whole run. A percentage shown below is a '
        + 'real score; a missing one may be genuinely absent, or simply unconfirmed.'
      : 'Exploitation probability NOT evaluated — no FIRST EPSS feed was loaded for this scan.';
  return `<p>${kevLine}</p>\n<p>${epssLine}</p>`;
}

function renderBrandBlock(brand) {
  const parts = [];
  if (brand.companyName) parts.push(`<p class="brand-company">Prepared for ${escapeHtml(brand.companyName)}</p>`);
  // brand.contact renders as TEXT ONLY, never as an href — a `mailto:`/`javascript:` value in
  // this field must never become a live link (Task 5's own module header carries this
  // constraint; this is where it is enforced).
  if (brand.contact) parts.push(`<p class="brand-contact">Contact: ${escapeHtml(brand.contact)}</p>`);
  if (brand.logoDataUri) {
    // brand.mjs only ever produces a data:image/png|jpeg;base64,... URI (magic-byte sniffed,
    // size-capped) — the sole data: shape egressViolations' own exemption is narrowed to.
    // Escaped anyway: a security property that holds only because an upstream module happens
    // to guarantee it is not a property this file should assume without also enforcing it.
    parts.push(`<img class="brand-logo" src="${escapeHtml(brand.logoDataUri)}" `
      + `alt="${escapeHtml(brand.companyName || 'Company logo')}">`);
  }
  return parts.join('\n');
}

const plural = (n, one, many) => (n === 1 ? one : many);

// G-72 (VERDICT-v395 §4 (3), RULINGS-v396 C1): the ONE partition, used by renderExecutiveReport (the flattened list: cover,
// Top Risks, chart) and by renderAppendix (each host's list). Every gap-flagged row is LISTED; a row leaves the COUNT only
// when its producer declared it gap-only. An undeclared gap row (an Enterprise cloud row whose marker is additive) is
// counted and listed. The lists are each taken by a filter, so no number on the page is a subtraction.
// G-73 (C2 of the N247 fix series): a SCOPE STATEMENT is a producer's record of a check it did not run or a surface it
// does not examine. It is not a finding: it leaves every severity bar and total and is listed apart, at the severity its
// producer wrote. The test is scan_delta.mjs's own isScopeStatement, imported, so this page and the delta set aside the same
// rows; a row carrying both flags is a gap and stays where it was counted before. Reconciliation an operator can check on
// the page: the bars' total + the statements listed + the declared gap-only rows = the rows the report received.
function partitionRows(rows) {
  return {
    counted: rows.filter((f) => !isGapOnly(f) && !isScopeStatement(f)),
    listed: rows.filter(isCoverageGap),
    statements: rows.filter(isScopeStatement),
  };
}

// A1 c: the reconciliation an operator can check on the page, printed beside the statements (so a page without one is
// byte-identical to the page before G-73). Each part is taken by its own filter; the three are disjoint by construction
// (a gap-only row carries the gap marker, a statement must not), so they add up to the rows received.
function receivedSentence(model, findings, listed, statements) {
  const r = (model.findings ?? []).length;
  const c = findings.length;
  const k = statements.length;
  const g = listed.filter(isGapOnly).length;
  return `The report received ${r} ${plural(r, 'row', 'rows')}: ${c} ${plural(c, 'is', 'are')} drawn in the severity chart, `
    + `${k} ${plural(k, 'is a scope statement', 'are scope statements')} listed per host, and `
    + `${g} ${plural(g, 'is a coverage-gap row', 'are coverage-gap rows')} listed per host and not counted.`;
}

// Verdict R-1 (G-1): a statement its producer rated CRITICAL, HIGH, MEDIUM or LOW is drawn in no bar and is not in Top Risks,
// so the cover says how many there are and the highest rating, and points at the table where they are listed first. '' when
// every statement is INFO (or carries a severity outside the four), so that paragraph is byte-equal to the one before R-1.
// `highest` is the lowest rank over ALL the rated statements, never the first one's. It sits BEFORE the received sentence: after
// it, "K of them" would read as K of the rows received, findings included.
// Verdict R-8 (G-5): the loader uppercases a severity and does not trim it, so a statement's severity is TRIMMED for this
// sentence and for the table's order ("HIGH " is HIGH), and a word outside the six ranks after LOW and before INFO and is
// counted by a second sentence. A statement is drawn in no bar, so a word the report does not rank would otherwise be named
// nowhere (before G-73 it was in the OTHER bar). The Severity cell still prints the producer's text as written.
const statementSev = (f) => (typeof f.severity === 'string' ? f.severity.trim() : f.severity);
const UNRANKED = SEV_RANK.LOW + 0.5;   // after LOW, before INFO
const statementRank = (f) => (Object.hasOwn(SEV_RANK, statementSev(f)) ? SEV_RANK[statementSev(f)] : UNRANKED);
function ratedStatementsSentence(statements) {
  const rated = statements.filter((f) => statementRank(f) <= SEV_RANK.LOW);
  const unranked = statements.filter((f) => statementRank(f) === UNRANKED);
  let out = '';
  if (rated.length) {
    const k = rated.length;
    const highest = SEV_ORDER[Math.min(...rated.map(statementRank))];
    out += ` ${k} of them ${plural(k, 'is', 'are')} rated above INFO by ${plural(k, 'its', 'their')} producer (highest: ${highest}): `
      + `read ${plural(k, 'it', 'them')} under Scope statements before relying on the chart.`;
  }
  if (unranked.length) {
    const u = unranked.length;
    out += ` ${u} of them ${plural(u, 'carries', 'carry')} a severity this report does not rank: read ${plural(u, 'it', 'them')} `
      + 'under Scope statements before relying on the chart.';
  }
  return out;
}

// "N scope statement(s) … listed <where>". Every number counts ROWS.
function statementRowsText(statements, where) {
  const n = statements.length;
  return `${n} scope ${plural(n, 'statement is', 'statements are')} listed ${where}`;
}

// "N coverage-gap row(s) … listed <where>: this is not a clean result." Printed only when nothing was counted, and then every
// listed row is declared (an undeclared one would have been counted). The could-not-read clause is printed only over
// declared rows, so it is kept conditional rather than assumed. Every number counts ROWS.
function gapRowsText(listed, where) {
  const n = listed.length;
  const scoped = listed.filter(isGapOnly).length === n
    ? `, ${plural(n, '', 'each ')}declared by ${plural(n, 'its', 'their')} producer to record a surface the scanner could not read`
    : '';
  return `${n} coverage-gap ${plural(n, 'row is', 'rows are')} listed ${where}${scoped}`;
}

// B34 (EE VERDICT-v435 G1, ADDENDUM-1): a host-level audit that did not complete — hostAuditsNotCompleted, the ONE rule
// the md Findings paragraph reads too (any status but `skipped`) — makes a zero-findings sentence "not a clean result",
// as a gap row does. A skipped audit (060 declining an IP-address target, 040 behind its host-up gate) is not named: its
// plugin-table row is its only disclosure, a stated limit. A conclusion file with no pluginStatus loads as an empty list,
// so nothing is inferred from absence. The reason is never repeated here (it is manifest text; B33): the sentence points
// at the plugin table.
const listJoin = (xs) => (xs.length === 1 ? xs[0] : `${xs.slice(0, -1).join(', ')} and ${xs[xs.length - 1]}`);
/** The RUN's clause: each audit that did not complete on any written host, with the number of hosts — DERIVED from the
 *  same per-host sets the host sentences read. Null when there is none. */
function runAuditClause(model) {
  const statuses = (model.plugins?.byHost ?? []).map((h) => h.status ?? []);
  const perHost = statuses.map((st) => hostAuditsNotCompleted(st));
  const parts = hostAuditsNotCompleted(statuses.flat()).map((a, i) => {
    const n = perHost.filter((list) => list.some((x) => x.id === a.id)).length;
    return `the ${escapeHtml(a.check)}${i === 0 ? ' did not complete' : ''} on ${n} ${plural(n, 'host', 'hosts')}`;
  });
  return parts.length ? `${listJoin(parts)} (see the plugin table for each host in the appendix)` : null;
}
/** One host's clause, pointing at its plugin table directly above. Null when there is none. */
function hostAuditClause(audits) {
  return audits.length ? `${listJoin(audits.map((a) => `the ${escapeHtml(a.check)}`))} did not complete `
    + `(see ${plural(audits.length, 'its row', 'their rows')} in the plugin table above)` : null;
}
/** A zero-findings sentence: `lead`, then the gap rows, the scope statements and/or the audits, and ": this is not a clean
 *  result." said ONCE. With none, null — the caller prints its bare sentence, byte-equal to before. G-73: a scope statement
 *  takes its row out of every count, so beside one "no findings" would read as a clean result over a check that did not
 *  run; it is named here as a gap is. */
function notCleanSentence(lead, listed, where, audits, statements = []) {
  const clauses = [listed.length ? gapRowsText(listed, where) : null,
    statements.length ? statementRowsText(statements, where) : null, audits].filter(Boolean);
  if (!clauses.length) return null;
  // One clause: ", and A"; two: ", A, and B" (both as before G-73). Three arise only beside a scope statement, and a gap clause
  // carries a comma of its own, so they are kept apart by semicolons: ", A; B; and C".
  const joined = clauses.length === 1 ? `, and ${clauses[0]}`
    : clauses.length === 2 ? `, ${clauses[0]}, and ${clauses[1]}`
      : `, ${clauses.slice(0, -1).join('; ')}; and ${clauses[clauses.length - 1]}`;
  return `${lead}${joined}: this is not a clean result.`;
}

function renderCoverageSummary(model, findings, listed, statements = []) {
  const c = model.coverage;
  // CC-3: derived from WRITTEN, never REQUESTED. "Not reachable" is an AFFIRMATIVE negative
  // result — it tells the client a probe actually ran against that host and failed. A host that
  // was requested but never even WRITTEN (report_inputs.mjs deliberately keeps `requested` /
  // `written` / `reachable` apart — see its own "coverage separates unreachable from
  // not-written" test) was never probed at all; the data does not support calling it "not
  // reachable". That gap is already disclosed, honestly, by partialCaveat() below ("N of M
  // requested hosts were not scanned") — collapsing it into this line as well double-counts the
  // SAME hosts under two incompatible statuses on the same page.
  const notReachable = Math.max(0, c.written - c.reachable);
  const lines = [];
  // c.requested/c.reachable/notReachable are computed integers (report_inputs.mjs's own
  // coverage arithmetic), not scanner- or operator-supplied strings — deliberately unescaped,
  // same reasoning as pluginSummary() above.
  lines.push(`<p>${c.requested} hosts requested · ${c.reachable} reachable · `
    + `${notReachable} not reachable.</p>`);
  lines.push(`<p>${pluginSummary(model.plugins)}</p>`);
  if (c.partial) {
    const caveat = partialCaveat(c);
    if (caveat) lines.push(`<p class="caveat">${caveat}</p>`);
  }
  if (c.incomplete) {
    lines.push('<p class="caveat">This run did not record completion; it may be missing '
      + 'results the scan had not yet written.</p>');
  }
  // ⚠️ THE REPORT DISCLOSES ITS OWN BLIND SPOT. If the container census found finding-like
  // objects in a place no reader opens, the reader is told so HERE rather than receiving a
  // report that silently omits them — which is exactly what a client received before this
  // existed: "No findings were recorded in this run" over sixteen CVEs.
  // When there is nothing unread this emits NOTHING, and the document is byte-identical.
  const unread = Array.isArray(model.unreadContainers) ? model.unreadContainers : [];
  if (unread.length) {
    const parts = unread.map((u) => {
      const names = Object.entries(u.unread).map(([k, n]) => `${escapeHtml(k)} (${n})`).join(', ');
      return `${escapeHtml(String(u.host))}: ${names}`;
    });
    const total = unread.reduce((a, u) => a + Object.values(u.unread).reduce((x, y) => x + y, 0), 0);
    // ⚠️ TWO REASONS, TWO SENTENCES — and conflating them put a FALSE QUANTITY in front of a
    // client. A container nobody reads is genuinely absent from this document. A carve-out whose
    // PREMISE BROKE is different: its objects ARE rendered above except for the break, so saying
    // they "are NOT included above" contradicts the body of the same report. Plugin 1150 emits
    // `data: findings`, so one orphan among sixteen mirrors used to announce that seventeen
    // objects were missing from a report containing sixteen of them.
    const broken = unread.some((u) => Object.keys(u.premiseFailures ?? {}).length);
    if (broken) {
      const why = unread.flatMap((u) => Object.values(u.premiseFailures ?? {}));
      lines.push(`<p class="caveat">⚠️ ${total} recorded finding-like object(s) are NOT accounted `
        + `for by this report — ${parts.join(' · ')}. Some containers are not read at all; others `
        + 'are summaries whose link to a rendered finding could not be re-derived on this run, so '
        + 'their objects may appear above under a different heading. '
        + `${escapeHtml(why.join(' · '))}</p>`);
    } else {
      lines.push(`<p class="caveat">⚠️ ${total} recorded finding-like object(s) live in containers `
        + `this report does not read, and are NOT included above — ${parts.join(' · ')}. `
        + 'Treat this report as incomplete for those surfaces.</p>');
    }
  }
  // G-72 (v394 Q6, VERDICT-v395 §4 (4)): the coverage-gap rows are COUNTED here and LISTED per host in the appendix. No rows
  // on the cover: a real cloud run carries ten, and a network sweep one per host. Each number is a count of ROWS taken by a
  // filter (one 040 row can name two ports), and each sentence speaks only of the rows it counts: "could not read" and "not
  // counted" of the declared rows, "also counted" of the undeclared ones, and WHERE (VERDICT-v398 R4): "counted as a finding"
  // contradicted Top Risks' "No findings were recorded" on a page whose one row is PASS. Nothing is printed when no row is listed.
  if (listed.length) {
    const declared = listed.filter(isGapOnly);
    const undeclared = listed.filter((f) => !isGapOnly(f));
    let p = `<p>${listed.length} coverage-gap ${plural(listed.length, 'row', 'rows')} recorded, listed per host under `
      + 'Coverage gaps in the appendix.';
    if (declared.length) {
      p += ` ${declared.length} ${plural(declared.length, 'row is', 'rows are')} declared by `
        + `${plural(declared.length, 'its', 'their')} producer to record only a surface the scanner could not read, and `
        + `${plural(declared.length, 'is', 'are')} not counted in the severity chart or in Top Risks.`;
    }
    if (undeclared.length) {
      // VERDICT-v400 R5: "with no gap-only declaration", never "without that declaration" — on a page with no declared row
      // (every Enterprise cloud page today) nothing before this sentence names a declaration.
      p += ` ${undeclared.length} ${plural(undeclared.length, 'row carries', 'rows carry')} the gap marker with no gap-only `
        + `declaration and ${plural(undeclared.length, 'is', 'are')} also counted in the severity chart and the findings `
        + `table at ${plural(undeclared.length, 'its', 'their')} producer's severity.`;
    }
    lines.push(`${p}</p>`);
  }
  // G-73: the scope statements are COUNTED here (a count of ROWS, taken by the filter) and LISTED per host in the appendix.
  // Nothing is printed when there is none, so a page without one is byte-identical to the page before G-73.
  if (statements.length) {
    const k = statements.length;
    lines.push(`<p>${k} scope ${plural(k, 'statement', 'statements')} recorded, listed per host under Scope statements in the `
      + `appendix at the severity ${plural(k, 'its producer', 'each producer')} wrote. A scope statement records a check its `
      + 'producer did not run or a surface it does not examine: it is not a finding, and it is not counted in the severity '
      + `chart or in Top Risks.${ratedStatementsSentence(statements)} ${receivedSentence(model, findings, listed, statements)}</p>`);
  }
  // v394 Q5: beside a gap, "no findings" is never the bare sentence — it would read as a clean result. G-73: nor beside a
  // scope statement.
  if (!findings.length) {
    const lead = `No findings were recorded for the ${c.written} hosts scanned in this run`;
    lines.push(`<p>${notCleanSentence(lead, listed, 'in the appendix', runAuditClause(model), statements) ?? `${lead}.`}</p>`);
  }
  return lines.join('\n');
}

function renderCover(model, brand, renderedAt, findings, listed, statements = []) {
  const preparedClause = brand.preparedBy ? `Prepared by ${escapeHtml(brand.preparedBy)} · ` : '';
  const intro = 'This report lists the findings recorded by NSAuditor AI for the hosts and '
    + 'plugins named below. It is a print-ready HTML report.';
  return `<section id="cover">
<h1>${escapeHtml(brand.title || 'Network Scan Report')}</h1>
${renderBrandBlock(brand)}
<p class="run-dates">${preparedClause}Scan of ${model.coverage.requested} hosts started `
    + `${fmtDate(model.startedAt)} · Report rendered ${fmtDate(renderedAt)}.</p>
<p>${intro}</p>
${renderCoverageSummary(model, findings, listed, statements)}
${renderKevEpss(model)}
</section>`;
}

function renderTopRisks(findings, listed, runAudits = null, statements = []) {
  // A passing check is not a risk. PASS only stayed out of this section by ranking below
  // 105 real findings; on a CLEAN scan the section titled "Top Risks" would have listed
  // the passing checks themselves.
  const sorted = findings.filter((f) => chartSev(f.severity) !== 'PASS')
    .slice().sort(compareRisk).slice(0, TOP_RISKS_LIMIT);
  const rule = 'Findings below are ordered by known-exploited first, then EPSS probability, '
    + 'then severity.';
  if (!sorted.length) {
    return `<section id="top-risks">
<h2>Top Risks</h2>
<p>${rule}</p>
<p>${notCleanSentence('No findings were recorded in this run', listed, 'in the appendix', runAudits, statements)
    ?? 'No findings were recorded in this run.'}</p>
</section>`;
  }
  // ⚠️ Deliberately NO data-row-severity attribute here. The chart/table agreement invariant
  // is proven by having exactly ONE place in the document that carries that attribute per
  // finding (the appendix, which lists every finding exactly once) — a second place that also
  // carried it, over an overlapping subset, would inflate the count the invariant checks.
  const rows = sorted.map((f) => `<tr>
<td class="${sevClass(f.severity)}">${escapeHtml(f.severity)}</td>
<td>${escapeHtml(f.host)}${f.port != null ? `:${escapeHtml(String(f.port))}` : ''}</td>
<td>${escapeHtml(f.title ?? untitledLabel(f))}</td>
<td>${f.kev ? 'Yes' : 'No'}</td>
<td>${escapeHtml(fmtPct(f.epss))}</td>
</tr>`).join('\n');
  return `<section id="top-risks">
<h2>Top Risks</h2>
<p>${rule}</p>
<table>
<thead><tr><th>Severity</th><th>Host</th><th>Finding</th><th>Known-exploited</th><th>EPSS</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>
</section>`;
}

function renderChart(findings) {
  const buckets = [...SEV_ORDER, 'OTHER'];
  const counts = buckets.map((sev) => [sev, findings.filter((f) => chartSev(f.severity) === sev).length]);
  const max = Math.max(1, ...counts.map(([, n]) => n));
  const barHeight = 22;
  const gap = 8;
  const chartWidth = 320;
  const leftPad = 90;
  const rowsSvg = counts.map(([sev, n], i) => {
    const y = i * (barHeight + gap);
    const w = Math.max(1, Math.round((n / max) * chartWidth));
    return `<g>
<text x="0" y="${y + barHeight - 6}" font-size="12" fill="#111111">${sev}</text>
<rect x="${leftPad}" y="${y}" width="${w}" height="${barHeight}" fill="${SEV_COLORS[sev]}" `
      + `data-severity="${sev}" data-count="${n}"></rect>
<text x="${leftPad + w + 6}" y="${y + barHeight - 6}" font-size="12" fill="#111111">${n}</text>
</g>`;
  }).join('\n');
  const totalHeight = counts.length * (barHeight + gap);
  return `<svg viewBox="0 0 ${leftPad + chartWidth + 40} ${totalHeight}" width="100%" `
    + `height="${totalHeight}" role="img" aria-label="Severity distribution">
${rowsSvg}
</svg>`;
}

function renderPluginStatus(statusList) {
  if (!Array.isArray(statusList) || !statusList.length) {
    return '<p>No plugin status was recorded for this host.</p>';
  }
  const rows = statusList.map((s) => `<tr>
<td>${escapeHtml(s?.name ?? s?.id ?? 'unknown plugin')}</td>
<td>${escapeHtml(s?.status ?? 'unknown')}</td>
<td>${escapeHtml(s?.reason ?? '')}</td>
</tr>`).join('\n');
  return `<table class="plugin-status">
<thead><tr><th>Plugin</th><th>Status</th><th>Reason</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>`;
}

function renderFindingsTable(findings, listed = [], audits = null, statements = []) {
  if (!findings.length) {
    const s = notCleanSentence('No findings were recorded for this host', listed, 'below', audits, statements);
    return s ? `<p>${s}</p>` : '<p>No findings recorded for this host.</p>';
  }
  const rows = findings.slice().sort(comparePresentation).map((f) => `<tr data-row-severity="${chartSev(f.severity)}">
<td class="${sevClass(f.severity)}">${escapeHtml(f.severity)}</td>
<td>${f.port != null ? escapeHtml(String(f.port)) : '—'}</td>
<td>${escapeHtml(f.title ?? untitledLabel(f))}</td>
<td>${renderCves(f.cves)}</td>
<td>${f.kev ? 'Yes' : 'No'}</td>
<td>${escapeHtml(fmtPct(f.epss))}</td>
<td>${escapeHtml(f.detail ?? '')}</td>
<td>${escapeHtml(f.remediation ?? '')}</td>
</tr>`).join('\n');
  return `<table class="findings">
<thead><tr><th>Severity</th><th>Port</th><th>Finding</th><th>CVE</th><th>Known-exploited</th>`
    + `<th>EPSS</th><th>Detail</th><th>Remediation</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>`;
}

// G-72 (v394 Q6, VERDICT-v395 §4 (3)-(4)): a host's coverage-gap rows, in their own table. Each row is countable by its own
// attribute and carries NO data-row-severity and no sev- class: the chart/table invariant counts data-row-severity rows, and
// an undeclared row is already counted once, in the findings table above. "Counted in the chart" says which. The producer's
// severity is plain text (a cloud gap can be MEDIUM). '' when the host has none, so a host without one renders byte-identical
// to the page before G-72.
function renderCoverageGaps(gaps) {
  if (!gaps.length) return '';
  const declared = gaps.filter(isGapOnly).length;
  const undeclared = gaps.filter((f) => !isGapOnly(f)).length;
  const rows = gaps.map((f) => `<tr data-coverage-gap="true">
<td>${escapeHtml(f.host)}</td>
<td>${f.port != null ? escapeHtml(String(f.port)) : ''}</td>
<td>${escapeHtml(f.severity)}</td>
<td>${isGapOnly(f) ? 'No' : 'Yes'}</td>
<td>${escapeHtml(coverageGapText(f))}</td>
</tr>`).join('\n');
  let intro = `${gaps.length} ${plural(gaps.length, 'row', 'rows')} on this host ${plural(gaps.length, 'carries', 'carry')} a `
    + 'coverage-gap marker.';
  if (declared) {
    intro += ` ${declared} ${plural(declared, 'row is', 'rows are')} declared by ${plural(declared, 'its', 'their')} producer `
      + `to record only a surface the scanner could not read: ${plural(declared, 'it is', 'they are')} not `
      + `${plural(declared, 'a finding', 'findings')}, ${plural(declared, 'is', 'are')} not counted in the severity chart or `
      + 'in Top Risks, and a check that could not read a surface did not pass there.';
  }
  if (undeclared) {
    intro += ` ${undeclared} ${plural(undeclared, 'row carries', 'rows carry')} the marker with no gap-only declaration: `
      + `${plural(undeclared, 'it is', 'they are')} also counted in the findings table above and may state a defect as well `
      + 'as a gap.';
  }
  return `
<h4>Coverage gaps</h4>
<p>${intro}</p>
<table class="coverage-gaps">
<thead><tr><th>Host</th><th>Port</th><th>Severity</th><th>Counted in the chart</th><th>Text</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>`;
}

// CC-2: `model.hosts` is one entry per scan DIRECTORY (each carrying its own already-scoped
// `findings` array — see report_inputs.mjs's buildModel), and two directories can share a host
// NAME (`--host 10.0.0.7,10.0.0.7`, a repeated --host-file line, an overlapping range — none of
// which utils/host_iterator.mjs de-duplicates). The previous version rebuilt a `byHost` map
// keyed by NAME from the flattened `model.findings`, so every same-named directory's section
// rendered ALL of that name's findings (doubling them across sections), and `pluginByHost`
// — also name-keyed — was last-write-wins, silently dropping every same-named host's plugin
// table but the final one's. The fix uses `h.findings` directly (already correctly scoped per
// directory, never re-derived) and keys the plugin-status lookup by `dir`, which is unique per
// scan attempt by construction (`path.basename(outDir)`, timestamped — cli.mjs).
// G-73 (C2 of the N247 fix series): a host's scope statements, in their own table. Each row is countable by its own
// attribute and carries NO data-row-severity and no sev- class (the chart/table invariant counts data-row-severity rows, and
// a statement is in neither). The severity is the producer's, as written, in plain text: a statement rated above INFO is
// listed with that rating and drawn in no bar. '' when the host has none, so a host without one renders byte-identical to
// the page before G-73.
// Verdict R-1: the rows are ordered by SEVERITY ONLY, so a rated statement leads its table; within one severity they keep the
// order they were given (Array.prototype.sort is stable). Not comparePresentation: its port key would reorder an all-INFO
// table (tcp/22 before tcp/111), and an all-INFO table stays byte-equal to the one before R-1. R-8: the rank is the trimmed
// severity's, and a word outside the six sorts after LOW and before INFO (statementRank).
function renderScopeStatements(statements) {
  if (!statements.length) return '';
  const k = statements.length;
  const rows = statements.slice().sort((a, b) => statementRank(a) - statementRank(b)).map((f) => `<tr data-scope-statement="true">
<td>${escapeHtml(f.host)}</td>
<td>${f.port != null ? escapeHtml(String(f.port)) : ''}</td>
<td>${escapeHtml(f.severity)}</td>
<td>${escapeHtml(f.title ?? untitledLabel(f))}</td>
<td>${escapeHtml(f.detail ?? '')}</td>
</tr>`).join('\n');
  const intro = `${k} ${plural(k, 'row', 'rows')} on this host ${plural(k, 'is a scope statement', 'are scope statements')}: `
    + `${plural(k, 'it records', 'each records')} a check its producer did not run or a surface it does not examine. `
    + `${plural(k, 'It is', 'They are')} not ${plural(k, 'a finding', 'findings')}, ${plural(k, 'is', 'are')} not counted in the `
    + `severity chart or in Top Risks, and ${plural(k, 'is', 'are')} listed at the severity ${plural(k, 'its producer', 'each producer')} wrote.`;
  return `
<h4>Scope statements</h4>
<p>${intro}</p>
<table class="scope-statements">
<thead><tr><th>Host</th><th>Port</th><th>Severity</th><th>Statement</th><th>Detail</th></tr></thead>
<tbody>
${rows}
</tbody>
</table>`;
}

function renderAppendix(model) {
  const pluginByDir = new Map((model.plugins?.byHost ?? []).map((h) => [h.dir, h.status]));
  // B34: each host's own set, keyed by DIRECTORY as its plugin table is (CC-2) — never the run's.
  const auditsByDir = new Map((model.plugins?.byHost ?? []).map((h) => [h.dir, hostAuditsNotCompleted(h.status)]));

  const sections = (model.hosts ?? []).map((h) => {
    // G-72 (v394 Q4 b): the SECOND array. The cover, Top Risks and the chart read the flattened model.findings; this section
    // reads each host's own list, so it goes through the same partitionRows.
    const { counted: findings, listed: gaps, statements } = partitionRows(h.findings ?? []);
    const reach = h.up ? 'reachable' : 'not reachable';
    return `<section class="host">
<h3>${escapeHtml(h.host)} — ${reach}</h3>
<p class="dir">Evidence directory: ${escapeHtml(h.dir ?? '')}</p>
${renderPluginStatus(pluginByDir.get(h.dir))}
${renderFindingsTable(findings, gaps, hostAuditClause(auditsByDir.get(h.dir) ?? []), statements)}${renderCoverageGaps(gaps)}${renderScopeStatements(statements)}
</section>`;
  }).join('\n');

  return `<section id="appendix">
<h2>Appendix — per-host detail</h2>
${sections}
</section>`;
}

const CSS = `
:root { color-scheme: light; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  color: #111111; background: #ffffff; margin: 0; padding: 24px 32px 48px; }
h1 { font-size: 26px; margin: 0 0 12px; }
h2 { font-size: 20px; margin: 32px 0 12px; border-bottom: 2px solid #333333; padding-bottom: 6px; }
h3 { font-size: 16px; margin: 24px 0 6px; }
p { line-height: 1.5; margin: 6px 0; }
.caveat { color: #7a1220; font-weight: bold; }
.brand-logo { max-height: 64px; margin: 8px 0; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 16px; font-size: 13px; }
th, td { border: 1px solid #cccccc; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f0f0f0; }
.sev-critical { color: #7a1220; font-weight: bold; }
.sev-high { color: #b3261e; font-weight: bold; }
.sev-medium { color: #b3690a; font-weight: bold; }
.sev-low { color: #8a7500; }
.sev-info { color: #3b5568; }
.sev-other { color: #5a5a5a; }
footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid #cccccc; font-size: 12px; color: #555555; }
@media print { body { padding: 0; } }
`;

/**
 * Render one self-contained executive HTML report.
 * @param {object} model  Task 4's normalised run model (loadRun()'s .model).
 * @param {object} brand  Task 5's brand ({title, companyName, preparedBy, contact, logoDataUri}).
 * @param {{renderedAt?: Date}} [opts]
 * @returns {string} one complete HTML document.
 */
// The footer names the CE version ALWAYS — CE rendered this document, regardless of tier — and
// APPENDS the EE version when the record carries one, because EE's enrichment (KEV/EPSS) shaped
// the findings above. Both come from the RECORD (`ceVersion` / `eeVersion`), never from the
// renderer's own environment, and never from `model.tier`: a version claim derived from a tier
// is derived from a proxy (the same ruling that put KEV/EPSS coverage on `.loaded`, never on
// tier, in R32/R33 of this cycle) — the record is the fact, the tier is not.
function renderFooter(model) {
  const tier = model.tier ?? 'ce';
  const ceVersion = model.ceVersion ?? '0.0.0';
  const eeSuffix = model.eeVersion ? ` + EE ${escapeHtml(String(model.eeVersion))}` : '';
  return `<footer>Generated by NSAuditor AI ${escapeHtml(tier)} ${escapeHtml(String(ceVersion))}${eeSuffix}</footer>`;
}

// Names what `brand` actually was, for the refusal below — never called on a plain object.
// Same voice and job as brand.mjs's own `describeLogoPathType`: a caller told only "must be an
// object" over a value it cannot see has to open this module to learn what it did wrong.
function describeBrand(v) {
  if (v === null) return 'null';
  if (v === undefined) return 'undefined';
  if (Array.isArray(v)) return 'an array';
  return `a ${typeof v}`;
}

// ⚠️ REFUSES rather than defaulting, and the choice is the opposite of what "make it total"
// usually means: this renders a CLIENT-FACING deliverable, so silently normalising an absent
// brand into an unbranded report is the WORSE failure — it hands the caller a complete,
// plausible document at exit 0 with the consultant's identity missing, and that is the copy
// that reaches the client.
//
// That is the CC-4 ruling one layer down. `tests/report_command.test.mjs` already pins "a
// value-less --brand is FATAL, not a silent unbranded default", recorded there because a shell
// glob that swallowed the path "produced the IDENTICAL unbranded default report, at exit 0, as
// never asking for a brand at all — silently". An absent argument here is indistinguishable
// from a lost one for exactly the same reason, and refusing costs the honest caller nothing:
// "no branding wanted" stays expressible as `{}`, which renders precisely what it rendered
// before (measured: byte-identical to loadBrand(null)'s defaults, 4579 bytes on the fixture).
//
// WHAT WAS MEASURED, over eight brand shapes, before this guard existed: null / undefined / an
// omitted second argument all threw `TypeError: Cannot read properties of null (reading
// 'title')` — the loud half. A string, a number, a boolean and an array all RENDERED, 4579
// bytes, titled "Network Scan Report", with no company line — the quiet half, and the one a
// caller passing its company NAME where the brand OBJECT belongs would have shipped.
//
// A DEFAULTED PARAMETER (`brand = {}`) was rejected: it fires only on `undefined`, so it fixes
// the omitted-argument call and leaves an explicit `null` — the shape a caller that lost its
// brand actually produces — crashing exactly as before. The guard is a normalisation check at
// the single public entry point instead. `renderCover` and `renderBrandBlock` dereference
// `brand` freely — DERIVED, not counted by hand: 11 dereferences in this module, 7 in
// renderBrandBlock + 3 in renderCover + this one — and are reachable ONLY through here; that
// premise is not
// left to a reading — `tests/executive_report_brand_absent.test.mjs` pins this module's export
// surface, so exporting either helper fails the build rather than silently opening an
// unguarded path.

// ── The cross-run delta, rendered for the CLIENT rather than the operator. ───────────────────
//
// ⚠️ A `resolved` ROW HERE IS AN ASSERTION OF REMEDIATION TO THAT CLIENT'S AUDITOR, so the basis
// travels PER ROW and never as a footnote. A footnote is precisely the shape a compression pass
// keeps while emptying it of force, and this lane has already watched a bare COUNT survive a
// mutation battery on the easier stdout surface. The reader of this document does not know what
// the tool does; the operator did.
// ⚠️ DERIVED FROM THE LIMITS IN FORCE, NEVER WRITTEN AS A CONSTANT. This returned a fixed
// sentence — "host, plugin, scope and framework enumeration present in both runs" — beside every
// resolved / new / changed row, on a page whose own limits block said framework movement was NOT
// EVALUATED and (before scope was threaded) that scope never was either. The page contradicted
// itself, and of the two the ROW is the one that has to be true: the limit is what a compression
// pass deletes, and the row is what a reader sees beside the word `resolved`.
//
// ⚠️ KEYED ON THE EXPORTED SENTINELS, NEVER ON PROSE. Matching the limit text would rot the first
// time somebody copy-edits a sentence, and it would rot SILENTLY in the direction that overstates.
//
// ⚠️ PER ROW (1.3.0, lane 6 — deltaBasis). The sentence used to be ONE for the whole table, so an analysis agent's or the
// CVE mapper's row read "host, plugin, scope … present in both runs" although an agent is not a requested plugin and its
// "plugin" leg was never checked. Now:
//   - a plugin's row keeps the legs above;
//   - an agent's row (`producerKind: 'agent'`) names the run that LACKS it — the baseline for a NEW row, this run for a
//     RESOLVED one — as having recorded no evidence gap from its producer covering the row. TRUE BY CONSTRUCTION: the
//     delta refuses a row when that run recorded such a gap, and reads it in that run only (a gap explains what a run is
//     missing, never what it holds), so "either run" would be false;
//   - where that lacking run predates EE 1.3.0 it could not record an input plugin LEFT OUT of the scan, so the row is
//     not refused, and the cell says so; a run that records no EE version says that instead — never assumed either way.
//     Keyed through `cmpVersion`, the delta's one comparator, on the version each run's own record carries.
function deltaBasis(delta, f = null, bucket = null) {
  const limits = delta.limits ?? [];
  const scopeEvaluated = !limits.includes(SCOPE_NOT_EVALUATED);
  const fwEvaluated = !limits.includes(FRAMEWORK_MOVEMENT_NOT_EVALUATED);
  const agent = f?.producerKind === 'agent';
  const legs = ['host', agent ? null : 'plugin', scopeEvaluated ? 'scope' : null].filter(Boolean).join(', ');
  const fw = fwEvaluated ? 'present in both runs' : 'not evaluated';
  // BOTH sides' integrity: the run being REPORTED is as alterable as the one compared against.
  const integrity = `baseline ${delta.baselineIntegrity} · current ${delta.currentIntegrity ?? 'not recorded'}`;
  const lacking = bucket === 'new' ? { name: RUN_NAMES.baseline, ee: delta.baselineEeVersion }
    : bucket === 'resolved' ? { name: RUN_NAMES.current, ee: delta.currentEeVersion } : null;
  const producer = !agent ? ''
    : lacking ? `; producer: ${f.plugin} — ${lacking.name} recorded no evidence gap from it covering this row`
      : `; producer: ${f.plugin} — the row is in both runs`;
  let limit = '';
  if (agent && lacking && lacking.ee !== undefined) {
    if (lacking.ee === null) {
      limit = `; limit: ${lacking.name} records no EE version, so whether an input plugin was left out of it is not known`;
    } else if (cmpVersion(lacking.ee, NOT_REQUESTED_RECORD_SINCE_EE) < 0) {
      limit = `; limit: ${lacking.name} predates EE ${NOT_REQUESTED_RECORD_SINCE_EE}, so it could not record an input plugin left `
        + 'out of the scan: an agent row it lacks is not refused';
    }
  }
  return `comparable: ${legs} present in both runs${producer}; framework enumeration: ${fw}; ${integrity}${limit}`;
}

// What a not-comparable row's direction means, in the words a client reads.
const NC_DIRECTION_WORDS = Object.freeze({
  appeared: 'appeared in this run — not counted as NEW',
  disappeared: 'absent from this run — not counted as RESOLVED',
});

function deltaRow(bucket, f, basis) {
  // ⚠️ THE REGION RIDES THE RESOURCE CELL (board E1(b)). Until E1 the region reached this table
  // only as a ` [<region>]` suffix that EE's region stamper had written INTO `resource` — which
  // is also why the delta keyed identity on a decorated value. E1 removes the decoration and
  // makes `region` a field, and the delta's key separates the regions correctly; but a reader
  // sees this table, and six `backup:account` rows from six regions would render IDENTICALLY.
  // Six indistinguishable rows in a change table is worse than a collapse — it reads as a
  // rendering fault and a reader can act on none of them.
  //
  // It is appended to the cell rather than given a column of its own because most producers
  // carry no region at all: a sixth column would be em-dashes on every network finding, which
  // trains a reader to ignore the cell that matters. Absent region → the cell is exactly what
  // it was before.
  const resourceCell = f.region
    ? `${escapeHtml(f.resource ?? '—')} <span class="delta-region">[${escapeHtml(f.region)}]</span>`
    : escapeHtml(f.resource ?? '—');
  return `<tr class="delta-${bucket}"><td>${escapeHtml(bucket)}</td>`
    + `<td>${escapeHtml(f.title ?? '')}</td>`
    + `<td>${resourceCell}</td>`
    + `<td>${escapeHtml(String(f.severity ?? '—'))}</td>`
    + `<td>${escapeHtml(basis)}</td></tr>`;
}

// C2 of the N247 fix series: the os-family-read statements of the two runs, as two labelled lists. Each line opens with the
// row's host and port (verdict R-2: on a multi-host --since two hosts' statements were otherwise the same line), then the
// row's own title and description: `<host> · port <N> — <title> — <description>`, or `· no port recorded` when the decision's
// port token is 'none', and `host not recorded` for a row with no host. Present only when either run carries one; a static
// scope marker is not listed here.
const OS_FAMILY_STATEMENTS_HEADING = 'Checks not run on an operating-system reading (unverified)';
const OS_FAMILY_STATEMENTS_SENTENCE = 'A producer recorded that it did not run these checks because the scan read the host\'s '
  + 'operating system as a family the check is not written for. The reading is not verified. A finding such a check writes '
  + 'is not compared between the two scans.';
function osFamilyLinePrefix(r) {
  const host = r.host != null && String(r.host).trim() !== '' ? escapeHtml(String(r.host)) : 'host not recorded';
  const port = typeof r.portToken === 'string' && /^[0-9]+$/.test(r.portToken) ? `port ${r.portToken}` : 'no port recorded';
  return `${host} · ${port}`;
}
function renderOsFamilyStatements(delta) {
  const b = delta.coverage?.osFamilyStatementsInBaseline ?? [];
  const c = delta.coverage?.osFamilyStatementsInCurrent ?? [];
  if (b.length + c.length === 0) return '';
  const list = (label, rows) => `<p class="delta-os-list"><strong>${escapeHtml(`${label} (${rows.length})`)}</strong></p>\n`
    + (rows.length === 0 ? '<p>none</p>\n'
      : `<ul>\n${rows.map((r) => `<li>${osFamilyLinePrefix(r)} — ${escapeHtml(r.title)}`
        + `${r.detail ? ` — ${escapeHtml(r.detail)}` : ''}</li>`).join('\n')}\n</ul>\n`);
  return `<h3>${escapeHtml(OS_FAMILY_STATEMENTS_HEADING)}</h3>\n<p>${escapeHtml(OS_FAMILY_STATEMENTS_SENTENCE)}</p>\n`
    + list('In the baseline run', b) + list('In this run', c);
}

function renderDelta(delta) {
  if (!delta) return '';   // no `--since` was asked for: no section, never an empty or invented one.

  if (!delta.comparable) {
    // ⚠️ A REFUSED COMPARISON NAMES NO FINDING. Listing them beside a refusal invites the reader
    // to draw the verdict the refusal exists to withhold.
    return `<section id="delta">
<h2>Since Last Scan</h2>
<p class="delta-refused"><strong>No comparison was made.</strong> ${escapeHtml(delta.refusal.reason)} —
${escapeHtml(delta.refusal.detail)}</p>
<p>Nothing in this report is stated as fixed, new or unchanged relative to an earlier scan.</p>
</section>`;
  }

  const rows = [
    // A UDP row carries WHY its port counts as measured (1.1.1 — `basisNote`, e.g. "53/udp answered in the other run
    // (dns open · dnsmasq 2.79)"), so a resolved UDP row shows its work on the row, never in a footer.
    ...delta.resolved.map((f) => deltaRow('resolved', f, `${deltaBasis(delta, f, 'resolved')}${f.basisNote ? `; ${f.basisNote}` : ''}`)),
    ...delta.newFindings.map((f) => deltaRow('new', f, `${deltaBasis(delta, f, 'new')}${f.basisNote ? `; ${f.basisNote}` : ''}`)),
    ...delta.changed.map((f) => deltaRow('changed', f, `${deltaBasis(delta, f, 'changed')}; severity ${escapeHtml(String(f.from))} → ${escapeHtml(String(f.to))}`)),
    // The reason rides the row, not a legend.
    // ⚠️ THE CODE IS PRINTED VERBATIM, AND THAT IS THE DESIGN. A render-time label map was tried
    // here and reverted: it moved this seam and left the terminal's, so one outcome carried two
    // names. The noun that made a code wrong in front of a human was removed from the CODE
    // instead, which fixes every seam at once. See `NOT_COMPARABLE_REASONS` in scan_delta.mjs.
    // ⚠️ THE DIRECTION RIDES THE ROW (1.1.1, the audit seat's fold). Every detail sentence is direction-neutral by
    // construction ("open in the run that HOLDS this finding"), so without this a client could not tell a finding that
    // APPEARED — a new-exposure candidate the run could not confirm — from one that VANISHED. The terminal view has
    // always printed it; this page had not.
    ...delta.notComparable.map((f) => deltaRow('not-comparable', f,
      `${NC_DIRECTION_WORDS[f.direction] ?? 'direction not recorded'}; ${f.reason}: ${f.detail}`)),
  ].join('\n');

  const counts = `${delta.newFindings.length} new · ${delta.resolved.length} resolved · `
    + `${delta.changed.length} changed · ${delta.notComparable.length} not comparable · `
    + `${delta.unchanged.length} unchanged`;

  return `<section id="delta">
<h2>Since Last Scan</h2>
<p class="delta-counts">${escapeHtml(counts)}</p>
${delta.notComparable.length ? `<p class="delta-nc-note">${escapeHtml(String(delta.notComparable.length))} finding(s) could NOT be compared between the two scans. They are listed below with the reason. A finding that could not be compared is <strong>not</strong> a finding that was fixed.</p>` : ''}
<table class="delta"><thead><tr><th>Change</th><th>Finding</th><th>Resource</th><th>Severity</th><th>Basis</th></tr></thead>
<tbody>
${rows}
</tbody></table>
${renderOsFamilyStatements(delta)}<div class="delta-limits">
${delta.limits.map((l) => `<p class="limit">${escapeHtml(l)}</p>`).join('\n')}
</div>
</section>`;
}

export function renderExecutiveReport(model, brand, { renderedAt = new Date(), delta = null } = {}) {
  if (brand === null || typeof brand !== 'object' || Array.isArray(brand)) {
    throw new TypeError(
      'renderExecutiveReport: `brand` must be an object — pass the `brand` field of '
      + "loadBrand()'s result, or `{}` for a deliberately unbranded report. It is "
      + `${describeBrand(brand)}. Refusing rather than rendering a client-facing report with `
      + 'the branding silently missing.');
  }
  const title = escapeHtml(brand.title || 'Network Scan Report');
  // G-72 (VERDICT-v395 §4): every gap row is SHOWN; only a declared gap-only row is left out of the COUNT. model.findings
  // keeps every row — the delta view (scan_delta_view.mjs) needs the gap rows and the Jira export keeps them on purpose — so
  // the partition is here, in the one renderer, over BOTH arrays: the flattened list below (cover, Top Risks, chart) and each
  // host's list (renderAppendix).
  const { counted: findings, listed, statements } = partitionRows(model.findings ?? []);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>${CSS}</style>
</head>
<body>
${renderCover(model, brand, renderedAt, findings, listed, statements)}
${renderTopRisks(findings, listed, runAuditClause(model), statements)}
${renderDelta(delta)}
<section id="chart">
<h2>Severity Distribution</h2>
${renderChart(findings)}
</section>
${renderAppendix(model)}
${renderFooter(model)}
</body>
</html>`;
}
