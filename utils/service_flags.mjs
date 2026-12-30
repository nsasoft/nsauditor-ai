// utils/service_flags.mjs
// THE SERVICE-FLAG TABLE (1.3.0 (s1)) — the ONLY place a flag a service check leaves on a record is graded.
//
// Six readers used to keep their own lists — the Markdown report, SARIF, the CSV, `--fail-on`, the scan-history fallback
// count and the `--watch` webhook filter — and the lists disagreed: the CSV printed any SNMP community, `--fail-on` read
// neither weak TLS nor SNMP, and none of them read the MCP flags, a certificate flag, an SMB null session or the
// 040 / 050 / 060 audits the concluder carries since 1.3.0. A producer added a flag and no reader followed. Every reader
// now asks this table, `tests/service_flag_table.test.mjs` holds every reader to it, and its census drives every adapter
// so a key an adapter lands is either graded here or declared not-a-finding below, with the reason.
//
// Pure: no I/O. `now` is injectable for the one clock-dependent row (an expired certificate).

import { DEFAULT_COMMUNITIES } from '../plugins/snmp_scanner.mjs';
import { MCP_FLAG_SEVERITY } from '../plugins/mcp_scanner.mjs';
import { WEAK_TLS_PROTOCOL_SEVERITY } from '../plugins/tls_scanner.mjs';
import { ADAPTER_PAYLOAD_KEYS } from '../plugins/result_concluder.mjs';
import { CHECK_IDS_BY_CATEGORY } from '../plugins/060_dns_sec_auditor.mjs';

export const SEVERITY_ORDER = Object.freeze(['Critical', 'High', 'Medium', 'Low', 'Info']);
/** 'critical' | 'CRIT' | 'High' … → 'Critical' | 'High' | 'Medium' | 'Low' | 'Info'. */
export function normalizeSeverity(sev) {
  const s = String(sev ?? '').trim().toLowerCase();
  if (s.startsWith('crit')) return 'Critical';
  if (s.startsWith('hi')) return 'High';
  if (s.startsWith('med')) return 'Medium';
  if (s.startsWith('lo')) return 'Low';
  return 'Info';
}
/** Info 0 … Critical 4 — the scale `--fail-on` and the webhook compare on. */
export const severityRank = (sev) => SEVERITY_ORDER.length - 1 - SEVERITY_ORDER.indexOf(normalizeSeverity(sev));

/**
 * The grade of an OPEN SERVICE that carries no finding (1.3.0 (s2)): an open port is inventory, not a finding. SARIF's
 * "service detected" result and --fail-on's open-service baseline both read this — SARIF graded every open service
 * Medium, a code-scanning warning per open port, while --fail-on graded the same service info.
 */
export const OPEN_SERVICE_SEVERITY = 'Info';

/** The payloads the concluder carries under a namespace — on a service record, or on an evidence entry when no port. */
export const PAYLOAD_KEYS = Object.freeze([...ADAPTER_PAYLOAD_KEYS]);

const list = (v) => (Array.isArray(v) ? v : []);
const nameOf = (a) => (typeof a === 'string' ? a : (a?.algorithm || a?.name || String(a)));
const ruleSafe = (s) => String(s).replace(/[^a-zA-Z0-9._-]/g, '-');
const finding = (severity, title, ruleId, evidence = null, item = null) => ({ item, severity, title, ruleId, evidence });
const once = (cond, f) => (cond ? [f()] : []);
// An entry a payload carries is a finding unless its producer graded it PASS or INFO (the adapters drop those already).
const actionable = (e) => e && !/^(pass|info)$/i.test(String(e.severity ?? ''));
const fired = (v) => v === true || (Array.isArray(v) && v.length > 0) || (typeof v === 'string' && v.trim() !== '');

const MCP_TITLES = {
  mcpAnonymousAccess: 'MCP server reachable without authentication',
  mcpAnonymousToolList: 'MCP server lists its tools without authentication',
  mcpCleartextTransport: 'MCP server served over cleartext HTTP',
  mcpDeprecatedProtocol: 'MCP server speaks a deprecated protocol version',
  mcpInspectorExposed: 'MCP Inspector exposed on a non-loopback address',
};

/**
 * One row per key. `label` names the check in the Markdown Scope line, `token` is its CSV token, and `grade(record, ctx)`
 * returns that key's findings — ONE PER ITEM where the key holds a list (a method, an algorithm, a protocol, a cipher, an
 * audit entry), so every reader counts the same units.
 */
const GRADED = [
  { key: 'anonymousLogin', label: 'anonymous FTP login (tested only when FTP_CHECK_ANON is set)', token: 'anonymous_login',
    grade: (s, { target }) => once(s.anonymousLogin === true, () => finding('Critical', 'FTP anonymous login enabled', 'ftp-anonymous-login',
      `${s.service || 'ftp'} on ${target} accepts anonymous authentication.`)) },
  { key: 'axfrAllowed', label: 'a DNS zone transfer — whether this host serves the DNS_AXFR_DOMAIN zone to anyone who asks (tested only when DNS_CHECK_AXFR and DNS_AXFR_DOMAIN are set)', token: 'axfr_allowed',
    grade: (s, { target }) => once(s.axfrAllowed === true, () => finding('Critical', 'DNS zone transfer (AXFR) allowed', 'dns-zone-transfer',
      `Zone transfer permitted on ${target}; the entire zone may be enumerated.`)) },
  { key: 'community', label: 'an SNMP default community', token: 'default_community',
    grade: (s, { target }) => once(DEFAULT_COMMUNITIES.includes(s.community), () => finding('High',
      `SNMP default community string: ${s.community}`, 'snmp-default-community', `SNMP responds to community "${s.community}" on ${target}.`, s.community)) },
  { key: 'weakAlgorithms', label: 'weak SSH algorithms', token: 'weak_algorithms',
    grade: (s) => list(s.weakAlgorithms).map(nameOf).filter(Boolean).map((a) => finding('Medium', `Weak SSH algorithm supported: ${a}`,
      `weak-algorithm-${ruleSafe(a)}`, null, a)) },
  { key: 'weakProtocols', label: 'weak TLS protocols', token: 'weak_protocols',
    // The scanner's own grade per name (SSLv2/SSLv3 High), read as an OWN key; a name 011 never writes keeps Medium.
    grade: (s) => list(s.weakProtocols).map(String).map((p) => finding(Object.hasOwn(WEAK_TLS_PROTOCOL_SEVERITY, p)
      ? WEAK_TLS_PROTOCOL_SEVERITY[p] : 'Medium', `Weak TLS protocol enabled: ${p}`,
      `tls-weak-protocol-${ruleSafe(p)}`, null, p)) },
  { key: 'weakCiphers', label: 'weak TLS ciphers (the cipher each version negotiated)', token: 'weak_ciphers',
    grade: (s) => list(s.weakCiphers).map(String).map((c) => finding('Medium', `Weak TLS cipher negotiated: ${c}`,
      `tls-weak-cipher-${ruleSafe(c)}`, null, c)) },
  { key: 'dangerousMethods', label: 'dangerous HTTP methods (only where an Allow header was read)', token: 'dangerous_methods',
    grade: (s) => list(s.dangerousMethods).map(String).map((m) => finding('Medium', `Dangerous HTTP method allowed: ${m}`,
      `http-dangerous-method-${m.toLowerCase()}`, null, m)) },
  // 011's two certificate flags are graded only where NO 040 audit landed on the record: 040 is the certificate's
  // authority on that port and grades the same certificate itself (cert_expired, self_signed), so grading both would count
  // one certificate twice. The severities derive from Enterprise's crypto_agent grading of these same two flags.
  { key: 'certSelfSigned', label: 'a self-signed certificate', token: 'cert_self_signed',
    grade: (s) => once(s.certSelfSigned === true && s.certAudit == null, () => finding('Medium', 'Self-signed TLS certificate',
      'tls-self-signed-certificate')) },
  { key: 'certExpiry', label: 'an expired certificate', token: 'cert_expired', clockDependent: true,
    grade: (s, { now }) => once(Boolean(s.certExpiry) && s.certAudit == null && new Date(s.certExpiry) < now,
      () => finding('High', 'Expired TLS certificate', 'tls-expired-certificate', `The certificate expired ${s.certExpiry}.`)) },
  // provisional — operator ruling pending: High is this product's rung for anonymous ENUMERATION, one below anonymous access.
  { key: 'nullSessionAllowed', label: 'an SMB null session (tested only when SMB_NULL_SESSION is set)', token: 'null_session',
    grade: (s, { target }) => once(s.nullSessionAllowed === true, () => finding('High', 'SMB null session allowed', 'smb-null-session',
      `An anonymous (null) session was accepted on ${target}${list(s.shares).length ? `; ${list(s.shares).length} share(s) listed` : ''}.`)) },
  ...Object.entries(MCP_FLAG_SEVERITY).map(([key, severity]) => ({
    key, label: 'the MCP server checks', token: key.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`),
    grade: (s) => once(fired(s[key]), () => finding(severity,
      typeof s[key] === 'string' ? `${MCP_TITLES[key] ?? key}: ${s[key]}` : (MCP_TITLES[key] ?? key),
      key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`), Array.isArray(s[key]) ? `Tools: ${s[key].join(', ')}` : null,
      typeof s[key] === 'string' ? s[key] : null)),
  })),
  // No shipped producer fills a record's CVEs (Enterprise's CVE mapper writes the finding queue); a conclusion built by
  // another tool may, so the row stays — declared in UNEMITTED_FLAG_KEYS, which the census holds to "still unemitted".
  { key: 'cves', label: null, token: 'cves',
    grade: (s) => list(s.cves ?? s.cve).map((c) => {
      const id = typeof c === 'string' ? c : (c?.id || c?.cveId || '');
      if (!id) return null;
      return finding(normalizeSeverity(typeof c === 'object' && c?.severity ? c.severity : 'High'),
        `${id} — ${s.program || s.service || 'service'}${s.version && s.version !== 'Unknown' ? ` ${s.version}` : ''}`, id,
        `See https://nvd.nist.gov/vuln/detail/${id}`, id);
    }).filter(Boolean) },
  { key: 'certAudit', label: 'the TLS-certificate audit (040)', token: 'tls_certificate_issues',
    grade: (s) => list(s.certAudit?.issues).filter(actionable).map((i) => finding(normalizeSeverity(i.severity),
      `TLS certificate: ${i.detail || i.check}`, `tls-cert-${ruleSafe(i.check)}`, null, String(i.check))) },
  { key: 'tribeHealth', label: 'the debug-endpoint audit (050)', token: 'debug_endpoint_findings',
    grade: (s) => list(s.tribeHealth?.findings).filter(actionable).map((f) => finding(normalizeSeverity(f.severity),
      `Debug endpoint: ${f.detail || f.check}`, `debug-endpoint-${ruleSafe(f.category)}-${ruleSafe(f.check)}`, null, `${f.category}/${f.check}`)) },
  { key: 'dnsSecurity', label: 'the DNS-security audit of the domain (060; its zone-transfer attempt — whether each of the domain\'s nameservers serves the zone to anyone — only when DNS_AUDIT_AXFR_CHECK is set)', token: 'dns_security_findings',
    // A check that fires once per object (060's CHECK_OBJECT_FIELD) is identified by its object as well (basis v2).
    grade: (s) => list(s.dnsSecurity?.findings).filter(actionable).map((f) => finding(normalizeSeverity(f.severity),
      `DNS security: ${f.detail || f.check}`, `dns-security-${ruleSafe(f.check)}`, null,
      f.object != null && f.object !== '' ? `${f.check}@${f.object}` : String(f.check))) },
];

// ── (s1) B — WHAT THE COMPARISON CHANNEL COMPARES ──────────────────────────────────────────────────────────────────
// Each row also declares how a scan-to-scan comparison reads it:
//   producer — the plugin that writes the row's fields: its record `source`, and a `marker` field its adapter always
//              writes (so a payload merged onto another producer's record is still recognised). `applies` keys on this,
//              never on a service LABEL.
//   cid      — the comparison identity of one item. One declared form per row; two rows that see the SAME fact share a
//              cid (011's and 040's expired certificate are both `certificate:expired`), so the dedupe that decides
//              which producer GRADES it can never make the identity switch between runs.
//   owns     — which cids the row can produce.
//   measured — read from RECORD STATE only, never from configuration: true, a reason code from NOT_COMPARED_REASONS,
//              or `{ tried: [...] }` where measurement is per item (an SNMP default community is measured only if tried).
//   scope    — 'host' for a fact about the host's domain, compared at host level wherever the concluder put it.
// A row whose absence proves nothing (`absenceProves: false`) is never CLEARED.
const fromState = (state) => (state in NOT_TESTED_CODES ? state : 'not-recorded');
const NOT_TESTED_CODES = { 'opt-in-off': 1, 'no-domain': 1, 'no-answer': 1 };
const optInMeasured = (key, stateKey) => (s) => (s[key] === true || s[key] === false ? true : fromState(s[stateKey]));
const sameAs = (c) => (cid) => cid === c;
const prefixed = (p) => (cid) => cid.startsWith(`${p}:`);
/**
 * Which of 060's findings this run could compare: `true` when every check was measured, else the finding ids of the checks
 * that WERE (`tried`), with the reason the rest were not. A record written before 060 reported `axfrTested` leaves the
 * zone-transfer check as it always was.
 */
// The check a DNS-security comparison item names — `ns_lame_delegation@ns1.example.test` → `ns_lame_delegation`. A check
// id carries no '@', so everything after the first one is the object.
const checkOfItem = (item) => { const s = String(item); const at = s.indexOf('@'); return at < 0 ? s : s.slice(0, at); };
function dnsChecksMeasured(s) {
  const unmeasured = new Set(list(s.dnsSecurity?.notMeasured).map((e) => e?.check));
  if (s.dnsSecurity?.axfrTested !== undefined && s.dnsSecurity.axfrTested !== true) unmeasured.add('axfr');
  if (unmeasured.size === 0) return true;
  const tried = Object.entries(CHECK_IDS_BY_CATEGORY).filter(([check]) => !unmeasured.has(check)).flatMap(([, ids]) => ids);
  return { tried, notTried: 'check-not-measured' };
}
const tlsMeasured = (s) => (s.tls === true ? true : 'no-handshake');
// (co), Community 1.6.0 (operator ruling 2026-12-12 "Fix now in 1.6.0"): a weak protocol is measured PER VERSION — only a
// version 011 offered this run (`tlsVersionsOffered`) was measured, so a version a narrowed or misspelt
// TLS_SCANNER_VERSIONS left out is NOT COMPARED, never resolved, cleared or new. (cp), same release and ruling: an
// offered version whose probe got no answer (`tlsVersionsUnanswered`: a timeout, a connect that failed) is not compared
// either, with its own reason (`notTriedBy`); a version the server refused (an alert, a reset) was answered and compares.
// A record without `tlsVersionsOffered` (saved by Community 1.5.0 or earlier) reads per row, as it did; one without
// `tlsVersionsUnanswered` compares every offered version.
// F1, same release (operator ruling 2026-12-12 "Fix now in 1.6.0 / 2.6.0"): a record where the port answered every offered
// version IN TLS and completed no handshake (`tlsNoHandshake`, 011) reads every row a handshake decides (the certificate,
// the ciphers) `no-handshake` (tlsMeasured: no `tls: true`). C1 (architect [09c0ff] on 1aa2541, measured): on that record a
// weak version was measured only where the server refused it BY NAMING THE VERSION (`tlsVersionsRefused`: refused, so not
// accepted); every other offered version reads `version-not-named` — a handshake_failure alert or a reset says nothing
// about the version. A no-handshake record without the field measured no version (the hold direction).
const tlsVersionsMeasured = (s) => {
  if (s.tls !== true && s.tlsNoHandshake !== true) return 'no-handshake';
  if (!Array.isArray(s.tlsVersionsOffered)) return s.tls === true ? true : 'no-handshake';
  const offered = s.tlsVersionsOffered.map(String);
  const unanswered = new Set(list(s.tlsVersionsUnanswered).map(String));
  const named = s.tls === true ? null : new Set(list(s.tlsVersionsRefused).map(String));
  const why = (v) => (unanswered.has(v) ? 'version-unanswered' : named && !named.has(v) ? 'version-not-named' : null);
  const missed = offered.filter(why);
  if (missed.length === 0) return { tried: offered, notTried: 'not-offered' };
  return { tried: offered.filter((v) => !why(v)), notTried: 'not-offered',
    notTriedBy: Object.fromEntries(missed.map((v) => [v, why(v)])) };
};
const TLS_011 = { id: '011', source: 'tls-scanner', marker: 'tls' };
const CERT_CID = { cert_expired: 'certificate:expired', self_signed: 'certificate:self_signed' };
// 050 (EE Z-1 C-4, v388 3): an up probe that left a reply's body unread — `tribeHealth.notRead`, listed where a check would
// have decided from that body — or got no reply to a probe a check decides from — `tribeHealth.noReply` (G-71 F-050) —
// measured its payload only in part. It compares exactly as 'payload-down' (no vanished
// finding is cleared; new ones still appear) and differs only in its sentence.
const tribeMeasured = (s) => {
  if (s.tribeHealth?.state !== 'up') return 'payload-down';
  const listed = (k) => Array.isArray(s.tribeHealth[k]) && s.tribeHealth[k].length > 0;
  return listed('notRead') || listed('noReply') ? 'payload-partial' : true;
};

const COMPARISON = {
  anonymousLogin: { producer: { id: '004', source: 'ftp', marker: 'anonymousLogin' }, cid: () => 'anonymousLogin',
    owns: sameAs('anonymousLogin'), measured: optInMeasured('anonymousLogin', 'anonymousLoginTested') },
  axfrAllowed: { producer: { id: '009', source: 'dns', marker: 'axfrAllowed' }, cid: () => 'axfrAllowed',
    owns: sameAs('axfrAllowed'), measured: optInMeasured('axfrAllowed', 'axfrTested') },
  community: { producer: { id: '007', source: 'snmp', marker: 'community' }, cid: (i) => `community:${i}`, owns: prefixed('community'),
    measured: (s) => (Array.isArray(s.communitiesTried) ? { tried: [...s.communitiesTried] } : 'not-recorded') },
  weakAlgorithms: { producer: { id: '002', source: 'ssh', marker: 'weakAlgorithms' }, cid: (i) => `weakAlgorithms:${i}`,
    owns: prefixed('weakAlgorithms'), measured: (s) => (s.algorithms != null ? true : 'no-algorithms') },
  weakProtocols: { producer: TLS_011, cid: (i) => `weakProtocols:${i}`, owns: prefixed('weakProtocols'), measured: tlsVersionsMeasured },
  weakCiphers: { producer: TLS_011, cid: (i) => `weakCiphers:${i}`, owns: prefixed('weakCiphers'), measured: tlsMeasured,
    absenceProves: false },
  dangerousMethods: { producer: { id: '006', source: 'http', marker: 'methodsTested' }, cid: (i) => `dangerousMethods:${i}`,
    owns: prefixed('dangerousMethods'), measured: (s) => (s.methodsTested === true ? true : 'no-allow-header') },
  certSelfSigned: { producer: TLS_011, cid: () => CERT_CID.self_signed, owns: sameAs(CERT_CID.self_signed), measured: tlsMeasured },
  certExpiry: { producer: TLS_011, cid: () => CERT_CID.cert_expired, owns: sameAs(CERT_CID.cert_expired), measured: tlsMeasured },
  nullSessionAllowed: { producer: { id: '014', source: 'netbios', marker: 'nullSessionAllowed' }, cid: () => 'nullSessionAllowed',
    owns: sameAs('nullSessionAllowed'), measured: optInMeasured('nullSessionAllowed', 'nullSessionTested') },
  // A CVE on a record is a LOOKUP outcome, not an estate fact: an empty list after a lookup that failed, or after the
  // vulnerability data moved, is not a fix. Until a producer records the lookup's outcome (F1's scope — it must flip this
  // rule to read it), an absence is NOT COMPARED and an appearance is FIRST OBSERVED.
  cves: { producer: { id: null, source: null, marker: 'cves' }, cid: (i) => `cve:${i}`, owns: prefixed('cve'),
    measured: () => 'lookup-not-recorded' },
  certAudit: { producer: { id: '040', source: 'tls-cert-auditor', marker: 'certAudit' }, cid: (i) => CERT_CID[i] ?? `certificate:${i}`,
    owns: prefixed('certificate'), measured: (s) => (s.certAudit != null ? true : 'producer-not-run') },
  tribeHealth: { producer: { id: '050', source: 'tribe-health', marker: 'tribeHealth' }, cid: (i) => `tribeHealth:${i}`,
    owns: prefixed('tribeHealth'), measured: tribeMeasured },
  // PER CHECK: a finding is compared only when the check that produces it was measured this run. A check whose DNS lookup
  // failed (060's `notMeasured`), or the zone-transfer check when it did not run (`axfrTested` not true), measured nothing,
  // so its previous findings are not compared — never cleared — while every other check's still are.
  dnsSecurity: { producer: { id: '060', source: 'dns-sec-auditor', marker: 'dnsSecurity' }, cid: (i) => `dnsSecurity:${i}`,
    owns: prefixed('dnsSecurity'), measured: dnsChecksMeasured, scope: 'host', triedKey: checkOfItem },
};
const MCP_COMPARISON = (key) => ({ producer: { id: '070', source: 'mcp', marker: null }, cid: () => `mcp:${key}`,
  owns: sameAs(`mcp:${key}`), measured: () => true });

export const SERVICE_FLAGS = Object.freeze(GRADED.map((row) => {
  const cmp = COMPARISON[row.key] ?? (row.key in MCP_FLAG_SEVERITY ? MCP_COMPARISON(row.key) : null);
  if (!cmp) return Object.freeze({ ...row });
  const { producer } = cmp;
  return Object.freeze({ scope: 'service', absenceProves: true, ...row, ...cmp,
    applies: (rec) => Boolean(rec) && ((producer.marker != null && producer.marker in rec)
      || (producer.source != null && rec.source === producer.source)) });
}));
export const FLAG_KEYS = Object.freeze(SERVICE_FLAGS.map((r) => r.key));
export const rowOf = (key) => SERVICE_FLAGS.find((r) => r.key === key);
/** The rows that can produce a comparison identity. */
export const rowsOwning = (cid) => SERVICE_FLAGS.filter((r) => typeof r.owns === 'function' && r.owns(cid));

/** Why an item, or a row, was NOT COMPARED — a closed vocabulary, each with the sentence a reader sees. */
export const NOT_COMPARED_REASONS = Object.freeze({
  'service-not-answering': () => 'the service did not answer this run',
  'producer-not-run': () => 'the check did not run on this service this run',
  'opt-in-off': () => 'the check was off this run',
  'no-domain': () => 'no domain was given this run',
  'no-answer': () => 'the exchange did not complete this run',
  'not-recorded': () => 'the scan did not record whether the check ran',
  'no-allow-header': () => 'no Allow header was read this run',
  'no-algorithms': () => 'the SSH algorithms were not collected this run',
  'no-handshake': () => 'no TLS handshake was observed this run',
  'not-offered': (item) => `the TLS scanner did not offer ${item} this run`,
  'version-unanswered': (item) => `the TLS scanner tried ${item} and got no answer this run`,
  'version-not-named': (item) => `the TLS scanner offered ${item}, got no handshake, and the answer did not name the version this run`,
  'no-version-offered': () => 'the TLS scanner offered no TLS version on this port this run',
  'negotiated-only': () => 'the cipher each TLS version negotiated — an empty list is not proof that no weak cipher is accepted',
  'not-tried': (item) => `${item} was not tried this run`,
  'payload-down': () => 'the debug-endpoint probe did not complete this run',
  'payload-partial': () => 'the API probe did not get, or did not read the body of, every reply this run',
  'lookup-not-recorded': () => 'the scan did not record whether the CVE lookup ran',
  'service-not-in-scan': () => 'the service is not in this scan',
  // One code for one cause, the code Enterprise's comparison uses as well; the sentence names DNS because 060 is the one
  // producer that records it today.
  'check-not-measured': () => 'the DNS check that produces it was not measured this run — its DNS lookup failed (a timeout, SERVFAIL or a refused resolver), or the check was off',
});
/**
 * (co) A port where 011 offered NO version (every name on its list refused; its result's `failedPorts`, written since
 * Community 1.6.0). 011 writes no TLS record there, so without this `report --since` read the port's earlier 011
 * findings as fixed. Both comparisons read it through these two: the loader's service-check states (report_inputs.mjs
 * serviceFlagStatesOf) and the CLI's history line. Every 011 row there is `no-version-offered`, a state another
 * producer's record already holds for that row is kept.
 */
export function noTlsVersionOfferedPorts(results) {
  const r = (Array.isArray(results) ? results : []).find((e) => String(e?.id) === TLS_011.id)?.result;
  const ports = (Array.isArray(r?.failedPorts) ? r.failedPorts : []).map((f) => Number(f?.port));
  return [...new Set(ports.filter((p) => Number.isInteger(p) && p > 0))];
}
export function withNoTlsVersionOffered(checks) {
  const none = Object.fromEntries(SERVICE_FLAGS.filter((r) => r.producer?.id === TLS_011.id).map((r) => [r.key, 'no-version-offered']));
  return { ...none, ...(checks ?? {}) };
}
/** The version of what a history line records about service checks. Absent on a line written before 1.3.0. v2 keys a
 *  DNS-security finding that fires once per object on that object as well: `dnsSecurity:<check>@<object>`. */
export const FLAGS_BASIS = 'service-flags-v2';
/** Earlier bases this build still READS. A v1 line recorded no object, so a comparison with EITHER side on v1 reads both
 *  at check granularity (`perCheckCid`) and says so; a basis outside this list and FLAGS_BASIS is refused. */
export const FLAGS_BASIS_READ_PER_CHECK = Object.freeze(['service-flags-v1']);
/** A comparison id at check granularity: the object dropped from an id whose row keys one (dnsSecurity); others as is. */
export function perCheckCid(cid) {
  const row = rowsOwning(cid).find((r) => typeof r.triedKey === 'function');
  if (!row) return cid;
  const at = cid.indexOf(':');
  return `${cid.slice(0, at + 1)}${row.triedKey(cid.slice(at + 1))}`;
}

// ── (s3) NOT TESTED ──────────────────────────────────────────────────────────────────────────────────────────────
// A check that did not run, or ran and could not complete, is said to be NOT TESTED with its reason — never "none", never
// "refused". The producer records the state beside the result (`axfrTested`, `anonymousLoginTested`, `nullSessionTested`:
// `true` when measured, else the reason code); the HTTP probe's is `methodsTested`. A record that carries the result as
// null and no state was written before 1.3.0, so whether the check ran was not recorded.
const REASONS = {
  'opt-in-off': (sw) => `the check is off (${sw} is unset)`,
  'no-domain': () => 'no domain was given (DNS_AXFR_DOMAIN is unset)',
  'no-answer': () => 'the exchange did not complete, so nothing was measured',
  'no-allow-header': () => 'no Allow header was read, so dangerous methods were not checked there (not "none")',
  'not-recorded': () => 'the scan that wrote this record did not record whether the check ran',
};
const optIn = (key, stateKey, check, sw) => ({ key, check, notTested: (s) => {
  if (!(key in s) || s[key] === true || s[key] === false) return null;
  const code = s[stateKey] in REASONS ? s[stateKey] : 'not-recorded';
  return REASONS[code](sw);
} });
export const NOT_TESTED_CHECKS = Object.freeze([
  optIn('axfrAllowed', 'axfrTested', 'DNS zone transfer', 'DNS_CHECK_AXFR'),
  optIn('anonymousLogin', 'anonymousLoginTested', 'Anonymous FTP login', 'FTP_CHECK_ANON'),
  optIn('nullSessionAllowed', 'nullSessionTested', 'SMB null session', 'SMB_NULL_SESSION'),
  { key: 'dangerousMethods', check: 'HTTP methods', notTested: (s) => (s.methodsTested === false ? REASONS['no-allow-header']() : null) },
]);

/** The checks a record's service did not test, each with its reason. Only an OPEN service is listed: a service that did
 * not answer had nothing for the check to run against, and the services table already says so. */
export function notTestedChecks(record) {
  if (!record || typeof record !== 'object' || record.status !== 'open') return [];
  return NOT_TESTED_CHECKS.map((c) => ({ key: c.key, check: c.check, reason: c.notTested(record) })).filter((c) => c.reason);
}

/** Every NOT TESTED check across a conclusion's services, each with the service it was not tested on. */
export function conclusionNotTested(conclusion) {
  const r = conclusion?.result ?? conclusion ?? {};
  return list(r.services).flatMap((s) => notTestedChecks(s).map((c) => ({ ...c, target: `${s.port}/${s.protocol || 'tcp'}` })));
}

// ⚠️ A HOST-LEVEL AUDIT THAT DID NOT RUN IS READ FROM ITS PLUGIN STATUS, NEVER FROM ITS PAYLOAD'S ABSENCE (1.3.0 build 4,
// Gate 3-A F-1). The DNS-security audit (060) declines an IP-address target and says why on its manifest entry; its
// payload (`dnsSecurity`) is then simply absent — and an absence where a reader expects a result reads as "no DNS
// issues". So the status decides: `ran` adds nothing (its findings are graded by the table above); `skipped`, `timeout`
// or `error` adds the audit as NOT TESTED with the manifest's own reason; and an audit ABSENT from the manifest adds
// nothing, because it was not requested, which is not a decline.
// G-76 (EE VERDICT-v432 R8): the TLS-certificate audit (040) joins, under the same rule. Its run can time out under the
// manager's timer, and the markdown then said "Security findings: 0" with nothing about 040 (v433 G1). A 040 the
// scan_host deadline never started prints the manifest's reason for it, SCAN_HOST_NOT_STARTED_REASON — never a plugin
// timeout. The line prints the MANIFEST's reason for every entry: for `error` that is the thrown message after
// scrubThrown, through escapeCell, while 040's JSON row prints a code (EOTHER, or the message when the whole of it is
// code-shaped). The debug-endpoint audit (050) is NOT here, though the Scope line names it (B30, boarded beside B23): the
// manifest's `error` status is also a plugin's own {up:false, error} return, and no census of 050's own returns exists.
export const HOST_AUDITS = Object.freeze([
  { id: '040', key: 'certAudit', check: 'TLS-certificate audit (040)' },
  { id: '060', key: 'dnsSecurity', check: 'DNS-security audit (060)' },
]);

/** The host-level audits a run's manifest says did not run, each with the host as its target, the manifest's reason and
 *  its status — the md Findings paragraph reads the status from here (B32), so it and the Summary line share one reader. */
export function manifestNotTested(manifest, host) {
  return list(manifest).flatMap((m) => {
    const audit = HOST_AUDITS.find((a) => a.id === String(m?.id ?? ''));
    if (!audit || !m.status || m.status === 'ran') return [];
    return [{ key: audit.key, check: audit.check, target: String(host ?? ''), status: m.status,
      reason: m.reason || `the plugin's status is ${m.status}, and it recorded no reason` }];
  });
}

/** The host-level audits a manifest says did NOT COMPLETE, in HOST_AUDITS order: every entry manifestNotTested reports
 *  except a `skipped` one (R1, EE VERDICT-v435 G2: "not skipped", never a list of statuses, so a status the manager does
 *  not write today is named — the Summary line lists it). ONE rule in ONE place (B34, VERDICT-v435 ADDENDUM-1 S1): the md
 *  Findings paragraph and the `report` page's three sentences both read it, so the two faces cannot disagree. A skipped
 *  audit (060 declining an IP-address target, 040 behind its host-up gate) is not here: its not-tested line is its only
 *  disclosure, a stated limit. */
export function hostAuditsNotCompleted(manifest) {
  const notTested = manifestNotTested(manifest, '');
  return HOST_AUDITS.filter((a) => notTested.some((n) => n.key === a.key && n.status !== 'skipped'));
}

/** Keys an adapter lands that are NOT findings — each with the reason, so the census cannot be satisfied silently. */
export const DECLARED_NON_FINDING_KEYS = Object.freeze({
  algorithms: 'the SSH algorithm inventory the server offered; weakAlgorithms is its graded subset',
  allowedMethods: 'the methods the Allow header listed; dangerousMethods is its graded subset',
  methodsTested: 'whether an Allow header was read — the tested state of dangerousMethods, not a finding',
  axfrTested: 'whether the zone-transfer check ran and measured — true, or the reason it did not (NOT TESTED, never "denied")',
  anonymousLoginTested: 'whether the anonymous-FTP check ran and measured — true, or the reason it did not (NOT TESTED)',
  nullSessionTested: 'whether the SMB null-session check ran and measured — true, or the reason it did not (NOT TESTED)',
  tlsInventory: 'the TLS facts each connection agreed (cipher, key exchange, certificate key and signature) — an inventory, never graded',
  tls: 'a TLS handshake was observed on the port — the condition under which the TLS rows are measured',
  shares: 'the shares an SMB null session enumerated — evidence for nullSessionAllowed, never a separate finding',
  users: 'the users an SMB null session enumerated — evidence for nullSessionAllowed, never a separate finding',
  communityCustom: 'a custom (operator-supplied) SNMP community answered — not a finding, and the string is never recorded',
  communitiesTried: 'the SNMP communities tried, as labels (a custom string reads "custom") — what makes a default community measurable',
  headers: 'the HTTP probe\'s allowlisted response headers (strict-transport-security only), present only when an HTTPS response arrived — read by Enterprise\'s crypto agent for its Missing-HSTS check; no Community reader grades it',
});
/** Graded keys no shipped adapter lands, with the reason the row stays. */
export const UNEMITTED_FLAG_KEYS = Object.freeze({
  cves: 'no shipped producer fills a service record\'s CVEs; the row grades a conclusion another tool supplies',
});

/** The findings one record (a service record, or an evidence entry carrying a payload) carries. */
export function flagFindings(record, { target = '', now = new Date() } = {}) {
  if (!record || typeof record !== 'object') return [];
  return SERVICE_FLAGS.flatMap((row) => row.grade(record, { target, now })
    .map((f) => ({ key: row.key, ...f, cid: row.cid ? row.cid(f.item) : null })));
}

/**
 * Every finding a conclusion carries: each service record's, plus each EVIDENCE entry that carries an adapter payload —
 * a domain's DNS posture (060) lands in evidence when the scan found no 53/udp service, and its grade must not depend on
 * whether an unrelated port answered. Evidence findings target the host, with no port.
 */
export function conclusionFindings(conclusion, host, { now } = {}) {
  const r = conclusion?.result ?? conclusion ?? {};
  const out = [];
  for (const s of list(r.services)) {
    const target = `${host}:${s.port}/${s.protocol || 'tcp'}`;
    for (const f of flagFindings(s, { target, now })) out.push({ ...f, target, port: s.port, protocol: s.protocol || 'tcp', service: s.service ?? null });
  }
  for (const e of list(r.evidence)) {
    if (!PAYLOAD_KEYS.some((k) => e?.[k] != null)) continue;
    const payloadOnly = Object.fromEntries(PAYLOAD_KEYS.filter((k) => e[k] != null).map((k) => [k, e[k]]));
    for (const f of flagFindings(payloadOnly, { target: String(host), now })) {
      out.push({ ...f, target: String(host), port: null, protocol: null, service: e.from ?? null });
    }
  }
  return out;
}

/** The CSV tokens for a record: one per key that fired, its items joined by ';'. */
export function csvTokens(record, opts) {
  const byKey = new Map();
  for (const f of flagFindings(record, opts)) {
    if (!byKey.has(f.key)) byKey.set(f.key, []);
    if (f.item != null) byKey.get(f.key).push(f.item);
  }
  return [...byKey].map(([key, items]) => {
    const { token } = SERVICE_FLAGS.find((r) => r.key === key);
    return items.length ? `${token}:${items.join(';')}` : token;
  });
}

/** The highest rank among findings, or -1 when there are none. */
export const maxRank = (findings) => findings.reduce((m, f) => Math.max(m, severityRank(f.severity)), -1);

// ── (s1) B — WHAT A HISTORY LINE RECORDS ─────────────────────────────────────────────────────────────────────────
/**
 * One service's comparison state: the cids of the findings it carries, and for each row that APPLIES to it, whether that
 * row was measured. A service that did not answer measured nothing. Host-scope rows are left to hostFlagState.
 */
export function serviceFlagState(record, opts) {
  const answered = record?.status === 'open';
  const checks = {};
  for (const row of SERVICE_FLAGS) {
    if (row.scope !== 'service' || !row.applies(record)) continue;
    checks[row.key] = answered ? row.measured(record) : 'service-not-answering';
  }
  const flags = new Set(flagFindings(record, opts).filter((f) => rowOf(f.key).scope === 'service').map((f) => f.cid));
  return { flags: [...flags].sort(), checks };
}

/** The host-level comparison state: host-scope rows (a domain's DNS posture), wherever the concluder put the payload. */
export function hostFlagState(conclusion, opts) {
  const r = conclusion?.result ?? conclusion ?? {};
  const hostRows = SERVICE_FLAGS.filter((row) => row.scope === 'host');
  const flags = new Set();
  const checks = {};
  for (const rec of [...list(r.services), ...list(r.evidence)]) {
    for (const row of hostRows) {
      if (rec?.[row.producer.marker] == null) continue;
      const only = { [row.producer.marker]: rec[row.producer.marker] };
      if (checks[row.key] !== true) checks[row.key] = row.measured(only);
      for (const f of flagFindings(only, opts)) if (f.key === row.key) flags.add(f.cid);
    }
  }
  return { hostFlags: [...flags].sort(), hostChecks: checks };
}

// ── (s1b) THE ROWS A REPORT READS ─────────────────────────────────────────────────────────────────────────────────
// The executive report, `report --since` and the history count read the loader's shaped rows (report_inputs.mjs
// shapeHostFindings), and until Community 1.6.0 those rows held no flag: the MCP Critical `mcpAnonymousToolList` read
// CRITICAL 0 in the executive report over a host `--fail-on critical` failed (Enterprise Z/v541/bw-since). Every row of
// this table is now SHAPED there at the grade every other reader prints, except the rows below, whose producer writes the
// same findings into a container the loader already reads. A declared row is shaped after all on a host where its
// producer's rows are fewer than the findings the flag grades (the premise checked per host: noise, never silence).
export const FLAGS_REPORTED_BY_PRODUCER = Object.freeze({
  certAudit: '040 writes each issue to result.portResults[].issues[], which the loader reads; its adapter copies the same issues to the record\'s certAudit.issues',
  tribeHealth: '050 writes each finding to result.findings, a dict of categories the loader reads; its adapter copies the same findings to the record\'s tribeHealth.findings',
  dnsSecurity: '060 writes each finding to result.findings, a dict of categories the loader reads; its adapter filters that same dict into the record\'s dnsSecurity',
});

/**
 * The queue entries an analysis agent writes FROM a flag this table grades: `${evidence.source}|${key of evidence.raw}` →
 * the table's row. Pro and Enterprise run the agents (auth_agent, config_agent, crypto_agent), each over the concluder's service records,
 * at its own grade and its own unit (one weak-cipher entry per port, where the table grades one per cipher); a default
 * SNMP community is restated by two agents. The rows
 * carry the table's finding; the agent's entry for the same flag on the same port is set aside so one finding is one row
 * at one grade, the grade `--fail-on` and SARIF read. Its remediation rides the flag's row. DECLARED HERE, DERIVED THERE:
 * Enterprise's tests/agent_flag_restatements.test.mjs drives every agent over records carrying every flag and holds this
 * table in two-way equality with the entries the agents write.
 */
export const AGENT_FLAG_RESTATEMENTS = Object.freeze({
  'auth_agent|anonymousLogin': 'anonymousLogin',
  'auth_agent|community': 'community',
  'config_agent|community': 'community',
  'crypto_agent|weakProtocol': 'weakProtocols',
  'crypto_agent|weakCiphers': 'weakCiphers',
  'crypto_agent|weakAlgorithms': 'weakAlgorithms',
  'crypto_agent|certExpiry': 'certExpiry',
  'crypto_agent|selfSigned': 'certSelfSigned',
});
/** The table row an agent's queue entry restates, with the item when the entry names one (a protocol, a community), or null. */
export function agentRestatement(q) {
  const source = q?.evidence?.source;
  const raw = q?.evidence?.raw;
  if (typeof source !== 'string' || !raw || typeof raw !== 'object') return null;
  for (const [k, v] of Object.entries(raw)) {
    const key = AGENT_FLAG_RESTATEMENTS[`${source}|${k}`];
    if (key) return { key, item: typeof v === 'string' ? v : null };
  }
  return null;
}

// ── ONE COMPARABILITY RULE for both comparisons: the history line's (scan_history.mjs computeDiff) and the report rows'
// (scan_delta.mjs). Moved here from scan_history.mjs so the two cannot decide differently.
export const notComparedText = (code, item) => (NOT_COMPARED_REASONS[code] ?? NOT_COMPARED_REASONS['not-recorded'])(item);
const itemOfCid = (cid) => cid.slice(cid.indexOf(':') + 1);
/** Was this cid measured on that side? True through ANY row that can produce it (011 or 040 for an expired certificate);
 *  otherwise the first owning row's reason, as a sentence. */
export function measuredFor(checks, cid) {
  let reason = null;
  for (const row of rowsOwning(cid)) {
    const st = checks?.[row.key];
    if (st === true) return { ok: true, row };
    if (st != null && typeof st === 'object' && Array.isArray(st.tried)) {
      // `tried` names checks; an item that also names its object (dnsSecurity, basis v2) is looked up by its check.
      const key = row.triedKey ? row.triedKey(itemOfCid(cid)) : itemOfCid(cid);
      if (st.tried.includes(key)) return { ok: true, row };
      // A state can name why its untried items were not tried (060: the check's DNS lookup failed), and why one item was
      // (`notTriedBy`, 011: a version tried that got no answer); the default stays.
      const own = st.notTriedBy != null && typeof st.notTriedBy === 'object' && Object.hasOwn(st.notTriedBy, key) ? st.notTriedBy[key] : null;
      reason ??= notComparedText(own ?? st.notTried ?? 'not-tried', itemOfCid(cid));
      continue;
    }
    reason ??= notComparedText(st === undefined ? 'producer-not-run' : st);
  }
  return { ok: false, reason: reason ?? notComparedText('producer-not-run') };
}
