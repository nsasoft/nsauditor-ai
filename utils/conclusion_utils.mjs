// utils/conclusion_utils.mjs
// Shared helpers for normalizing plugin findings into service records.

import { generateCpe } from './cpe.mjs';
import { isUdpTransport } from './scan_delta.mjs'; // G1: the ONE transport table udpServicesOf reads

export const keyOf = (svc) => `${(svc.protocol || 'tcp').toLowerCase()}:${Number(svc.port)}`;

export const firstDataRow = (res) =>
  Array.isArray(res?.data) ? res.data.find(Boolean) : null;

export function statusFrom({ info, banner, fallbackUp }) {
  const s = `${info || ''} ${banner || ''}`.toLowerCase();
  if (/connection refused|closed/.test(s)) return 'closed';
  if (/filtered|no route|host unreachable/.test(s)) return 'filtered';
  if (/\bopen\b|\bready\b|^220(?:-| )/m.test(s)) return 'open';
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
