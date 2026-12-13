// utils/ai_cve_check.mjs
// (eo) The AI text may name only the CVE ids the scan found. The prompt asks the model for that; this module CHECKS it,
// deterministically, after the text is received and before any file is written: every CVE id in the text that is not
// one of the scan's CVE findings is marked where it stands, counted, and named in one notice above the text.
// The scan's CVE findings are read from the engine's own records (scanCveIds below), never from the response, and never
// from text: a banner, a header or a target name quoted in the intelligence block is the target's text, not a finding.
// The output is a function of the id sets alone: marks and notice wording the text ARRIVES with are removed first, so a
// model (or a banner line it was shown) cannot write NSAuditor's verdict for it.

/** The mark written after an id that is not one of the scan's CVE findings. utils/report_html.mjs renders it. */
export const NOT_IN_SCAN_MARK = '[not a scan finding]';
/** The mark written after an id the scan listed without attributing it to a service (a listed-without-version note). */
export const LISTED_MARK = '[listed by the scan, not attributed]';
/** The words that open NSAuditor's notice. A line in the arriving text that carries them anywhere is removed. */
export const NOTICE_PREFIX = 'NSAuditor check (not written by the model):';

// Enterprise's coverage-gap class for a CVE NVD files against the product with no version: the engine names the id in a
// note (`evidence.raw.cveId`) and attributes nothing (`evidence.cve: []`).
const LISTED_GAP_CLASS = 'cve_listed_without_version';

// A hyphen as models write it: ASCII, U+2010 HYPHEN, U+2011 NON-BREAKING HYPHEN, U+2012 FIGURE DASH, U+2013 EN DASH,
// U+2014 EM DASH. Other separators (U+2212 MINUS, a space, markup inside the id) are not read: a stated limit.
const H = '[-\\u2010-\\u2014]';
// One id, or the slash shorthand "CVE-2019-12107/12108/12109" (each later part shares the first part's year).
const ID_GROUP_SRC = `CVE${H}(\\d{4})${H}(\\d{4,})((?:/\\d{4,})*)`;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** One id with the left boundary the check uses; the HTML report reads marks only after an id it matches. */
export const ID_BOUNDED_SRC = `(?<![A-Za-z0-9])CVE${H}\\d{4}${H}\\d{4,}`;
/**
 * A mark in any form that DISPLAYS as the mark: plain, markdown-escaped (\\[ \\]) or with the brackets as HTML character
 * references, in any case, with any run of spaces between its words. Shared with utils/report_html.mjs.
 */
export function markPatternSource(mark) {
  const open = '(?:\\\\?\\[|&#0*91;|&#x0*5b;|&lsqb;|&lbrack;)';
  const close = '(?:\\\\?\\]|&#0*93;|&#x0*5d;|&rsqb;|&rbrack;)';
  return `${open}${mark.slice(1, -1).split(' ').map(esc).join('\\s+')}${close}`;
}
// A mark the text arrived with, WHEREVER it stands (after an id or not): only the check writes marks.
const ARRIVED_MARK_RE = new RegExp(`[ \\t]?(?:${markPatternSource(NOT_IN_SCAN_MARK)}|${markPatternSource(LISTED_MARK)})`, 'gi');
// The notice words, with any case, spacing or markdown emphasis between them. A line that BEGINS with them (after `>`,
// spaces and emphasis: the shape of NSAuditor's own notice) is removed, with one blank line after it; anywhere else only
// the words are removed, so a table row or a sentence that carries them keeps everything else, its CVE ids included.
// Either way the notice then says that text written in NSAuditor's name was removed.
const SEP = '[\\s*_`~]';
const NOTICE_WORDS_SRC = `${['NSAuditor', 'check', '\\(', 'not', 'written', 'by', 'the', 'model', '\\)'].join(`${SEP}*`)}${SEP}*:?`;
const NOTICE_LINE_START_RE = new RegExp(`^[ \\t]*(?:>[ \\t]*)*${SEP}*${NOTICE_WORDS_SRC}`, 'i');
const NOTICE_WORDS_RE = new RegExp(NOTICE_WORDS_SRC, 'gi');

const normalise = (year, seq) => `CVE-${year}-${seq}`;

function* groups(text) {
  const re = new RegExp(`(?<![A-Za-z0-9])${ID_GROUP_SRC}`, 'gi');
  for (const m of text.matchAll(re)) {
    const ids = [normalise(m[1], m[2]), ...(m[3] ? m[3].split('/').filter(Boolean).map((s) => normalise(m[1], s)) : [])];
    yield { index: m.index, raw: m[0], ids, tail: m[3] ?? '' };
  }
}

/** The CVE ids in a text: upper-cased, deduplicated, in order of first appearance. A non-string gives []. */
export function cveIdsIn(text) {
  if (typeof text !== 'string' || !text) return [];
  const seen = new Set();
  for (const g of groups(text)) for (const id of g.ids) seen.add(id);
  return [...seen];
}

const idsOf = (value) => {
  const raw = typeof value === 'string' ? value : (value?.id ?? value?.cveId ?? '');
  return cveIdsIn(String(raw));
};

/** The finding queue's entries, whatever form it arrives in: Enterprise's live queue, its JSON, or a wrapped file. */
function queueEntries(queue) {
  let list = queue;
  try { if (queue && typeof queue.toJSON === 'function') list = queue.toJSON(); } catch { list = []; }
  if (!Array.isArray(list)) list = list?.queue ?? list?.findings ?? [];
  return Array.isArray(list) ? list.filter((f) => f && typeof f === 'object' && f.status !== 'FALSE_POSITIVE') : [];
}

/**
 * The scan's CVE ids, read from the engine's records:
 * - `findings`: the ids the engine ATTRIBUTED. The union of `evidence.cve` over the finding queue (Enterprise's
 *   `eeEnrichment.queue`), with the false positives left out as the intelligence block leaves them out; and a CVE field
 *   on a payload service (`cves` or `cve`: string ids or `{ id | cveId }`, the shape utils/service_flags.mjs reads).
 * - `listed`: the ids of listed-without-version notes that are not also findings. The scan names them, and says it
 *   cannot tell whether they apply to the service.
 * Text is never read: not the block, not a banner, not a title.
 */
export function scanCveIds({ payload = null, queue = null } = {}) {
  const findings = new Set();
  const listed = new Set();
  const services = Array.isArray(payload?.services) ? payload.services : [];
  for (const svc of services) {
    const list = svc?.cves ?? svc?.cve;
    for (const c of Array.isArray(list) ? list : (list != null ? [list] : [])) for (const id of idsOf(c)) findings.add(id);
  }
  for (const f of queueEntries(queue)) {
    for (const c of Array.isArray(f.evidence?.cve) ? f.evidence.cve : []) for (const id of idsOf(c)) findings.add(id);
    const raw = f.evidence?.raw;
    if (raw?.gapClass === LISTED_GAP_CLASS) for (const id of idsOf(raw.cveId)) listed.add(id);
  }
  for (const id of findings) listed.delete(id);
  return { findings, listed };
}

// The id is part of a link target when the token it ends is a URL: it is left as written (a mark would break the link),
// and it is still counted and named in the notice.
const insideUrl = (before) => /:\/\/|^www\./i.test(before.match(/[^\s()<>[\]"'`|]*$/)[0]);

const plural = (n, one, many) => (n === 1 ? one : many);

function notice(notInScan, listed, findingCount, removed) {
  const parts = [];
  const nN = notInScan.length;
  const nL = listed.length;
  if (nN) {
    parts.push(`this response names ${nN} CVE ${plural(nN, 'id that is', 'ids that are')} not among this scan's CVE findings: ` +
      `${notInScan.map((id) => `${id} ${NOT_IN_SCAN_MARK}`).join(', ')}. The scan did not match ${plural(nN, 'it', 'them')} to ` +
      'this host: treat each such row, with its severity and score, as unverified.');
  }
  if (nL) {
    parts.push(`${nN ? 'It also names' : 'this response names'} ${nL} CVE ${plural(nL, 'id', 'ids')} the scan listed without ` +
      `attributing ${plural(nL, 'it', 'them')} to a service: ${listed.map((id) => `${id} ${LISTED_MARK}`).join(', ')}. NVD files ` +
      `${plural(nL, 'it', 'each')} against the product with no version, so the scan could not tell whether ` +
      `${plural(nL, 'it applies', 'one applies')} here: treat ${plural(nL, 'it', 'each')} as a lead to verify, not a confirmed ` +
      'vulnerability.');
  }
  // Each id in the notice carries its mark: a renderer that links bare ids must not style these.
  if (nN || nL) parts.push('Each such id is marked the same way below.');
  if ((nN || nL) && findingCount === 0) {
    parts.push('This scan has no CVE findings: its CVE lookup matched none, did not run, or could not read a version to ' +
      'look up.');
  }
  if (removed) {
    parts.push(`${parts.length ? 'The' : 'the'} response carried ${removed} ${plural(removed, 'piece', 'pieces')} of text written in ` +
      'NSAuditor\'s name (a CVE mark or this notice\'s wording), and NSAuditor removed ' +
      `${plural(removed, 'it', 'them')}. The model may have copied text the ` +
      'target wrote: read the findings from the scan\'s own report.');
  }
  return `${NOTICE_PREFIX} ${parts.join(' ')}`;
}

/**
 * Check the AI text against the scan's CVE ids.
 * @param {{ text: string|null|undefined, engineIds: Iterable<string>, listedIds?: Iterable<string> }} args
 *   `engineIds` are the scan's findings, `listedIds` its listed-without-version ids (scanCveIds gives both).
 * @returns {{ text: string|null|undefined, notice: string|null, record: { engineCveIds: number, responseCveIds: string[],
 *   notScanFindings: string[], listedNotAttributed: string[], modelMarksRemoved: number } }}
 *   `text` has every mark and notice line it arrived with removed, then every id that is not a finding marked; it is
 *   the input itself when it held no id and none of that wording. `notice` is null when nothing was marked. `record` is
 *   what scan_response_ai.json keeps.
 */
export function checkAiCveIds({ text, engineIds, listedIds = [] }) {
  const findings = new Set();
  for (const id of engineIds ?? []) for (const n of cveIdsIn(String(id))) findings.add(n);
  const listedSet = new Set();
  for (const id of listedIds ?? []) for (const n of cveIdsIn(String(id))) if (!findings.has(n)) listedSet.add(n);
  const record = { engineCveIds: findings.size, responseCveIds: [], notScanFindings: [], listedNotAttributed: [],
    modelMarksRemoved: 0 };
  if (typeof text !== 'string' || !text) return { text, notice: null, record };

  // Remove what the text arrived with in NSAuditor's name, then decide from the sets alone.
  let removed = 0;
  const strip = (t) => {
    const lines = t.replace(ARRIVED_MARK_RE, () => { removed += 1; return ''; }).split(/(?<=\n)/);
    const kept = [];
    for (let i = 0; i < lines.length; i++) {
      if (NOTICE_LINE_START_RE.test(lines[i])) {
        removed += 1;
        if (i + 1 < lines.length && /^[ \t]*\r?\n$/.test(lines[i + 1])) i += 1;
        continue;
      }
      kept.push(lines[i].replace(NOTICE_WORDS_RE, () => { removed += 1; return ''; }));
    }
    return kept.join('');
  };
  // Until nothing changes: a removal can join the pieces of another mark or notice line.
  let clean = text;
  for (let prev = null; clean !== prev;) { prev = clean; clean = strip(clean); }
  record.modelMarksRemoved = removed;

  record.responseCveIds = cveIdsIn(clean);
  record.notScanFindings = record.responseCveIds.filter((id) => !findings.has(id) && !listedSet.has(id));
  record.listedNotAttributed = record.responseCveIds.filter((id) => listedSet.has(id));
  const anyMarked = record.notScanFindings.length > 0 || record.listedNotAttributed.length > 0;
  if (!anyMarked && !removed) return { text, notice: null, record };
  if (!anyMarked) return { text: clean, notice: notice([], [], findings.size, removed), record };

  const markFor = (id) => (findings.has(id) ? '' : listedSet.has(id) ? ` ${LISTED_MARK}` : ` ${NOT_IN_SCAN_MARK}`);
  let out = '';
  let last = 0;
  for (const g of groups(clean)) {
    if (g.ids.every((id) => findings.has(id)) || insideUrl(clean.slice(0, g.index))) continue;
    let replacement;
    if (g.ids.length === 1) {
      replacement = `${g.raw}${markFor(g.ids[0])}`;
    } else {
      // Write the shorthand out, so each part carries its own mark (the first part keeps the text as written).
      const firstRaw = g.raw.slice(0, g.raw.length - g.tail.length);
      replacement = g.ids.map((id, i) => `${i === 0 ? firstRaw : id}${markFor(id)}`).join('/');
    }
    out += clean.slice(last, g.index) + replacement;
    last = g.index + g.raw.length;
  }
  out += clean.slice(last);
  return { text: out, notice: notice(record.notScanFindings, record.listedNotAttributed, findings.size, removed), record };
}
