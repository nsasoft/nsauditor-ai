// utils/ai_cve_check.mjs
// (eo) The AI text may name only the CVE ids the scan found. The prompt asks the model for that; this module CHECKS it,
// deterministically, after the text is received and before any file is written: every CVE id in the text that is not
// one of the scan's CVE findings is marked where it stands, counted, and named in one notice above the text.
// The scan's CVE findings are read from what the ENGINE sent the model (engineCveIds below), never from the response.

/** The mark written after an id that is not one of the scan's CVE findings. utils/report_html.mjs renders it. */
export const NOT_IN_SCAN_MARK = '[not a scan finding]';

// A hyphen as models write it: ASCII, U+2010 HYPHEN, U+2011 NON-BREAKING HYPHEN, U+2012 FIGURE DASH, U+2013 EN DASH,
// U+2014 EM DASH.
const H = '[-\\u2010-\\u2014]';
// One id, or the slash shorthand "CVE-2019-12107/12108/12109" (each later part shares the first part's year).
const ID_GROUP_SRC = `CVE${H}(\\d{4})${H}(\\d{4,})((?:/\\d{4,})*)`;

const normalise = (year, seq) => `CVE-${year}-${seq}`;

function* groups(text) {
  const re = new RegExp(`(?<![A-Za-z0-9])${ID_GROUP_SRC}`, 'gi');
  for (const m of text.matchAll(re)) {
    const ids = [normalise(m[1], m[2]), ...(m[3] ? m[3].split('/').filter(Boolean).map((s) => normalise(m[1], s)) : [])];
    yield { index: m.index, raw: m[0], year: m[1], first: m[2], ids };
  }
}

/** The CVE ids in a text: upper-cased, deduplicated, in order of first appearance. A non-string gives []. */
export function cveIdsIn(text) {
  if (typeof text !== 'string' || !text) return [];
  const seen = new Set();
  for (const g of groups(text)) for (const id of g.ids) seen.add(id);
  return [...seen];
}

/**
 * The scan's CVE findings, as the engine sent them to the model:
 * - every id in the engine's intelligence block (Enterprise `eeEnrichment.enrichedPrompt`, which travels in the SYSTEM
 *   prompt: it is where the CVE matches, their KEV/EPSS lines and the coverage-gap rows that name an id reach the model);
 * - a CVE field on a payload service (`cves` or `cve`: string ids or `{ id | cveId }`), the shape utils/service_flags.mjs
 *   reads. No producer sets it today; read so that one added later is not marked.
 * Free text in the payload is NOT read: a banner or header is the target's own text, and an id quoted there is not a
 * finding.
 */
export function engineCveIds({ payload = null, enrichedPrompt = null } = {}) {
  const ids = new Set();
  const services = Array.isArray(payload?.services) ? payload.services : [];
  for (const svc of services) {
    const list = svc?.cves ?? svc?.cve;
    for (const c of Array.isArray(list) ? list : (list != null ? [list] : [])) {
      const raw = typeof c === 'string' ? c : (c?.id ?? c?.cveId ?? '');
      for (const id of cveIdsIn(String(raw))) ids.add(id);
    }
  }
  for (const id of cveIdsIn(typeof enrichedPrompt === 'string' ? enrichedPrompt : '')) ids.add(id);
  return ids;
}

// The id is part of a link target when the token it ends is a URL: it is left as written (a mark would break the link),
// and it is still counted and named in the notice.
const insideUrl = (before) => /:\/\/|^www\./i.test(before.match(/[^\s()<>[\]"'`|]*$/)[0]);

function notice(notInScan, engineCount) {
  const n = notInScan.length;
  const one = n === 1;
  let text = `NSAuditor check (not written by the model): this response names ${n} CVE id${one ? '' : 's'} that ${one ? 'is' : 'are'} ` +
    // Each id carries its mark here too: a renderer that links bare ids (the HTML report does) must not style these.
    `not among this scan's CVE findings: ${notInScan.map((id) => `${id} ${NOT_IN_SCAN_MARK}`).join(', ')}. Each such id is ` +
    `marked the same way below. The scan did not ` +
    `match ${one ? 'it' : 'them'} to this host: treat each such row, with its severity and score, as unverified.`;
  if (engineCount === 0) {
    text += ' This scan has no CVE findings: its CVE lookup matched none, did not run, or could not read a version to look ' +
      'up. No CVE id in this response came from the scan.';
  }
  return text;
}

/**
 * Check the AI text against the scan's CVE ids.
 * @param {{ text: string|null|undefined, engineIds: Set<string>|string[] }} args
 * @returns {{ text: string|null|undefined, notice: string|null,
 *   record: { engineCveIds: number, responseCveIds: string[], notScanFindings: string[] } }}
 *   `text` is the input with every id the scan does not hold marked (the input itself when there is none);
 *   `notice` is null when nothing was marked; `record` is what scan_response_ai.json keeps.
 */
export function checkAiCveIds({ text, engineIds }) {
  const allowed = new Set();
  for (const id of engineIds ?? []) for (const n of cveIdsIn(String(id))) allowed.add(n);
  const record = { engineCveIds: allowed.size, responseCveIds: [], notScanFindings: [] };
  if (typeof text !== 'string' || !text) return { text, notice: null, record };

  record.responseCveIds = cveIdsIn(text);
  record.notScanFindings = record.responseCveIds.filter((id) => !allowed.has(id));
  if (record.notScanFindings.length === 0) return { text, notice: null, record };

  let out = '';
  let last = 0;
  for (const g of groups(text)) {
    const end = g.index + g.raw.length;
    const before = text.slice(0, g.index);
    const alreadyMarked = text.startsWith(` ${NOT_IN_SCAN_MARK}`, end);
    const missing = g.ids.filter((id) => !allowed.has(id));
    if (missing.length === 0 || alreadyMarked || insideUrl(before)) continue;
    let replacement;
    if (g.ids.length === 1) {
      replacement = `${g.raw} ${NOT_IN_SCAN_MARK}`;
    } else {
      // Write the shorthand out, so each part carries its own mark (the first part keeps the text as written).
      const firstRaw = g.raw.slice(0, g.raw.length - g.raw.match(/((?:\/\d{4,})*)$/)[1].length);
      replacement = g.ids.map((id, i) => {
        const shown = i === 0 ? firstRaw : id;
        return allowed.has(id) ? shown : `${shown} ${NOT_IN_SCAN_MARK}`;
      }).join('/');
    }
    out += text.slice(last, g.index) + replacement;
    last = end;
  }
  out += text.slice(last);
  return { text: out, notice: notice(record.notScanFindings, allowed.size), record };
}
