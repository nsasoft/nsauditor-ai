// utils/conclusion_utils.mjs
// Shared helpers for normalizing plugin findings into service records.

import { generateCpe } from './cpe.mjs';
import { isUdpTransport } from './transport_labels.mjs'; // G1: the ONE transport table (scan_delta and udpServicesOf read the same)

export const keyOf = (svc) => `${(svc.protocol || 'tcp').toLowerCase()}:${Number(svc.port)}`;

export const firstDataRow = (res) =>
  Array.isArray(res?.data) ? res.data.find(Boolean) : null;

// ⚠️ TEXT THE SCANNED HOST WROTE NEVER DECIDES A NEGATIVE (G2, architect ruling v495). This matched /connection
// refused|closed/ and /filtered|no route|host unreachable/ over info AND BANNER with no word boundary, so an FTP banner
// "… Closed to the public." (or "enclosed") made a live, identified service `closed`: the concluder dropped its identity
// and Enterprise's CVE mapper wrote nothing (driven, Z/v495/dev-g2-drive/; the same code shipped in 1.3.0). Now:
//  - a non-empty BANNER is bytes the port sent → `open`, before any text is read; it is never an input to `closed` or
//    `filtered`. A caller whose banner field can hold its own error text passes no banner (dns_scanner's AXFR row);
//  - `closed` / `filtered` come from `info` only, word-bounded, from the tokens the plugins themselves write for a refusal
//    ("Connection refused - host up, … port closed": ftp_banner_check, ssh_scanner) or a filter. A bare "closed" is not a
//    refusal ("connection closed" means the port accepted). `fallbackUp` stays what it was: the last resort.
//  - There is deliberately NO "the plugin got an answer" flag: 004 sets `up: true` on ECONNREFUSED ("host up, port
//    closed"), so no caller's `up` means that. The banner is the answer.
// tests/status_from_banner_is_never_a_negative.test.mjs.
const REFUSAL_TOKEN = /\bconnection refused\b/i;
const FILTER_TOKEN = /\bfiltered\b|\bno route\b|\bhost unreachable\b/i;
export function statusFrom({ info, banner, fallbackUp }) {
  if (banner != null && String(banner).trim() !== '') return 'open';
  const s = String(info ?? '');
  if (REFUSAL_TOKEN.test(s)) return 'closed';
  if (FILTER_TOKEN.test(s)) return 'filtered';
  if (/\bopen\b|\bready\b|^220(?:-| )/im.test(s)) return 'open';
  if (typeof fallbackUp === 'boolean') return fallbackUp ? 'open' : 'unknown';
  return 'unknown';
}

export function normalizeService(svc) {
  // Preserve every field on the input record. Plugin authors attach security
  // flags (anonymousLogin, weakAlgorithms, axfrAllowed, mcpCleartextTransport,
  // etc.) directly to the service record so downstream consumers (sarif,
  // export_csv, report_md, AI prompt) can read them. Stripping unknown fields
  // here would silently kill all those readers — verified bug surfaced during
  // Task N.30 implementation.
  //
  // Standard fields are explicitly normalized (type coercion, defaults). Any
  // other field on the input is passed through verbatim via the spread.
  return {
    ...svc,
    port: Number(svc.port),
    protocol: (svc.protocol || 'tcp').toLowerCase(),
    service: String(svc.service || 'unknown').toLowerCase(),
    program: svc.program ?? null,
    version: svc.version ?? null,
    cpe: svc.program ? generateCpe(svc.program, svc.version) : null,
    // ⚠️ A UDP RECORD NEVER READS `closed` (G1, architect verdict v494 on N346). The delta and Enterprise's MTTR read a UDP
    // `closed` as a MEASUREMENT until G1-b (`udpPortMeasurement`, now NOT measured). No producer in this release writes one from a
    // socket code: the concluder's fallback wrote it from /refused/ in a row's text, and `statusFrom` from "connection
    // refused" or "closed" in a row's info OR BANNER — text a scanned host can write (a WS-Discovery device's own scopes
    // reached it, driven). Every service record passes here, so a UDP-transport record (Community's ONE table) reads
    // `unknown`: not measured. tests/concluder_udp_closed_needs_a_real_negative.test.mjs.
    status: (svc.status === 'closed' && isUdpTransport(svc.protocol)) ? 'unknown' : (svc.status || 'unknown'),
    info: svc.info ?? null,
    banner: svc.banner ?? null,
    source: svc.source || 'unknown',
    // Evidence: accept either an array (legacy — list of probe rows)
    // OR an object (FindingSchema-style { cwe, owasp, mitre } — see N.5/N.14).
    // Both shapes are valid; downstream readers must handle both.
    evidence: (Array.isArray(svc.evidence) || (svc.evidence && typeof svc.evidence === 'object'))
      ? svc.evidence
      : []
  };
}

/**
 * Liveness resolution for a merge. Authority governs IDENTITY (what the service
 * IS — service/program/version/banner/contract fields); it must never govern
 * LIVENESS (whether the port is open).
 *
 * A successful TCP connect is a direct observation: something is listening. A
 * protocol probe that then fails to speak that protocol has learned about the
 * SERVICE, not about the port — so its `closed`/`unknown` must not erase the
 * observation. Measured before this guard existed: a real listener on 6379 that
 * does not speak Redis was found `open` by port_scanner, overwritten to
 * `unknown` by db_scanner's failed probe (authoritative:true), and the EE
 * exposure_agent's HIGH "Database port 6379 open" finding went 1 -> 0. The same
 * shape was confirmed on tls_scanner ('closed'), ssh_scanner (whose
 * 'Connection closed before banner' matches statusFrom's /closed/ regex) and
 * opensearch_scanner — a live, reachable port rendering as closed with zero
 * findings, which in a compliance-evidence product is a false clean.
 *
 * Only DOWNGRADES are blocked: an affirmative `open` from either record wins,
 * and otherwise the caller's own default (the `base` record) is preserved, so
 * this changes nothing else about the existing precedence.
 *
 * @param {object} base  - the record whose status would have won before
 * @param {object} other - the record it is merging with
 * @returns {string} the resolved status
 */
function resolveLiveness(base, other) {
  if (base?.status === 'open' || other?.status === 'open') return 'open';
  return base?.status || 'unknown';
}

// What a service IS (or how it was merged) — the fields authority governs. Everything else on a record is an adapter's
// finding or flag, and a merge must not drop it.
export const IDENTITY_FIELDS = new Set(['port', 'protocol', 'service', 'program', 'version', 'cpe', 'status', 'info', 'banner',
  'source', 'evidence', 'authoritative', '__authoritative']);

/**
 * Merge an authoritative row that did NOT identify its service (status other than 'open') onto the service that already
 * holds its port (EE 2.0.0 / Community 1.0.0, 4(b)). It may add evidence, fill a blank info or banner, and carry the
 * adapter's non-identity fields — never program, service, version, cpe, status or source. Neither `upsertService` branch
 * is safe for it: same-authority merges are last-write-wins, and the authoritative-current branch fills a blank program
 * from the incoming row, so an OpenSearch row that identified nothing would hand "OpenSearch" to an open 9200 that had no
 * program — a phantom identity by blank-fill.
 *
 * @param {object[]} services
 * @param {object} next - the unidentified row; a service with its key must already exist
 * @returns {boolean} false when no service holds the key (nothing merged)
 */
export function attachUnidentified(services, next) {
  const i = services.findIndex((s) => keyOf(s) === keyOf(next));
  if (i === -1) return false;
  const cur = services[i];
  const carried = {};
  for (const [k, v] of Object.entries(next)) {
    if (!IDENTITY_FIELDS.has(k) && v !== undefined && cur[k] === undefined) carried[k] = v;
  }
  const evidence = Array.isArray(cur.evidence) && Array.isArray(next.evidence) ? cur.evidence.concat(next.evidence)
    : (cur.evidence ?? next.evidence ?? []);
  services[i] = { ...cur, ...carried, info: cur.info || next.info || null, banner: cur.banner || next.banner || null, evidence };
  return true;
}

// Merge by protocol:port with basic authority precedence.
// If 'authoritative' flag is true on a record, it wins over non-authoritative —
// for identity. See resolveLiveness above for why status is handled separately.
export function upsertService(services, next, { authoritative = false } = {}) {
  const key = keyOf(next);
  const i = services.findIndex(s => keyOf(s) === key);
  if (i === -1) {
    services.push({ ...next, __authoritative: !!authoritative });
    return;
  }
  const cur = services[i];
  // Authority precedence
  if (authoritative && !cur.__authoritative) {
    services[i] = {
      ...cur,
      ...next,
      status: resolveLiveness(next, cur),
      // This branch alone used to drop the prior record's evidence, so the very
      // probe that established the port was open left no trace on the merged
      // record. The other two branches always concatenated.
      evidence: (cur.evidence || []).concat(next.evidence || []),
      __authoritative: true,
    };
    return;
  }
  if (!authoritative && cur.__authoritative) {
    // keep current authoritative, but allow filling blanks — and carry every NON-identity field the authoritative
    // record lacks (1.3.0): this branch kept only identity, so a non-authoritative adapter that reached an
    // authoritative record (040's certificate audit on 011's 443) landed nothing.
    const carried = {};
    for (const [k, v] of Object.entries(next)) {
      if (!IDENTITY_FIELDS.has(k) && v !== undefined && cur[k] === undefined) carried[k] = v;
    }
    services[i] = {
      ...cur,
      ...carried,
      program: cur.program || next.program || null,
      version: cur.version || next.version || null,
      info: cur.info || next.info || null,
      banner: cur.banner || next.banner || null,
      status: resolveLiveness(cur, next),
      evidence: (cur.evidence || []).concat(next.evidence || [])
    };
    return;
  }
  // Same authority level: last-write-wins while preserving non-null fields
  services[i] = {
    ...cur,
    ...next,
    status: resolveLiveness(next, cur),
    evidence: (cur.evidence || []).concat(next.evidence || []),
    __authoritative: cur.__authoritative || authoritative
  };
}
