// plugins/tls_scanner.mjs
// TLS Scanner — detects which TLS protocol versions a host supports on common TLS ports.
// Plug-and-play: includes conclude() so the Result Concluder auto-consumes it.
//
// Env vars:
//   TLS_SCANNER_TIMEOUT_MS   default 8000
//   TLS_SCANNER_VERSIONS     CSV (e.g., "TLSv1,TLSv1.1,TLSv1.2,TLSv1.3")
//   TLS_SCANNER_PORTS        CSV of ports to scan (defaults to common TLS ports below)
//   TLS_SCANNER_DEBUG        "1"/"true" to include per-version errors in data rows
//   TLS_SCANNER_SNI          optional explicit SNI/hostname for handshake
//
// Notes:
// - We do not rejectUnauthorized to allow protocol negotiation without CA trust.
// - We set minVersion==maxVersion to force a specific handshake version.
// - We capture the agreed protocol (e.g., "TLSv1.2") and a representative cipher name.

import dns from 'node:dns/promises';
import nodeTls from 'node:tls';
import net from 'node:net';

// The TLS API is node:tls, imported statically. No environment variable chooses it: a scan's --env file reaches
// process.env before the plugins load, so a variable here would let a credentials file choose code to run (EE board
// B217). A test injects a stub through __setTlsModuleForTests, which takes a module OBJECT, never a specifier.
let __tlsOverride = null;
export function __setTlsModuleForTests(mod) {
  if (mod === null) { __tlsOverride = null; return; }
  if (typeof mod !== 'object' || typeof mod.connect !== 'function') {
    throw new TypeError('__setTlsModuleForTests takes a module object with a connect() function, or null for node:tls');
  }
  __tlsOverride = mod;
}

const DEFAULT_PORTS = {
  443: 'https',
  465: 'smtps',
  563: 'nntps',
  993: 'imaps',
  995: 'pop3s'
};

// ── crypto_agent producer contract ──────────────────────────────────────────
// The EE crypto_agent (agents/crypto_agent.mjs) grades TLS quality off structured
// fields on each service record. Before this producer leg no CE plugin set them,
// so a real scan read clean over deprecated protocols / weak ciphers / expired /
// self-signed certs. We emit only public handshake facts (versions, cipher names,
// cert validity dates) — ZDE-safe, and only where a handshake was observed.
// The grade of each legacy protocol this scanner writes into weakProtocols, declared beside the code that writes it. The
// shared service-flag table (utils/service_flags.mjs) reads this, so --fail-on, SARIF, the CSV and the report grade a
// name the moment it is added here. SSLv2 and SSLv3 are High, TLSv1 and TLSv1.1 Medium (operator ruling R13/F2,
// 2026-12-12). Node's TLS refuses SSLv2 and SSLv3 as a protocol version, so a live probe cannot negotiate either; a
// record carries them only from elsewhere (pinned in tests/service_flag_table.test.mjs).
export const WEAK_TLS_PROTOCOL_SEVERITY = Object.freeze({
  SSLv2: 'High',
  SSLv3: 'High',
  TLSv1: 'Medium',
  'TLSv1.1': 'Medium',
});
const WEAK_TLS_PROTOCOLS = new Set(Object.keys(WEAK_TLS_PROTOCOL_SEVERITY));

// Weak cipher name fragments — mirrors plugins/040_tls_cert_auditor.mjs.
const WEAK_CIPHER_FRAGMENTS = ['RC4', '3DES', 'DES', 'NULL', 'EXPORT', 'ADH', 'AECDH', 'ANON', 'SEED', 'IDEA', 'CAMELLIA128'];

// Cipher policy for the PROBE socket only (rationale at its use site in check()).
// `eNULL` (no-encryption suites) is NOT part of OpenSSL's `ALL` by convention, so it must
// be named explicitly or a server accepting NULL-SHA is undetectable. `aNULL` (anonymous,
// ADH/AECDH) IS inside `ALL` at SECLEVEL=0 — we deliberately allow it so the suite can be
// GRADED, then re-probe without it to recover certificate evidence, because an anonymous
// handshake presents no certificate.
const PROBE_CIPHERS = 'ALL:eNULL:@SECLEVEL=0';
const PROBE_CIPHERS_AUTHENTICATED = 'ALL:eNULL:!aNULL:@SECLEVEL=0';

function isWeakCipherName(name) {
  const u = String(name || '').toUpperCase();
  if (!u || u === 'UNKNOWN') return false;
  return WEAK_CIPHER_FRAGMENTS.some((f) => u.includes(f));
}

// Self-signed iff the issuer DN equals the subject DN. A real self-signed leaf also
// self-loops its issuerCertificate under getPeerCertificate(true); the DN-equality
// check is the robust, stub-friendly signal (040 remains the deep cert auditor).
// Keyed on CN|O|OU (Node omits absent DN fields) so an O-only / OU-only self-signed
// cert — appliances, IoT, internal CAs, `openssl req -subj "/O=..."` — is caught,
// not only CN-bearing DNs. Requires a non-empty DN so two empty DNs don't match.
function isSelfSignedCert(cert) {
  if (!cert || !cert.subject || !cert.issuer) return false;
  const dnKey = (x) => `${x.CN || ''}|${x.O || ''}|${x.OU || ''}`;
  const subjectDn = dnKey(cert.subject);
  return subjectDn !== '||' && subjectDn === dnKey(cert.issuer);
}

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

async function reverseHostname(ip) {
  try {
    const names = await dns.reverse(ip);
    return Array.isArray(names) && names.length ? names[0] : null;
  } catch {
    return null;
  }
}

// A probe that never completed a handshake either got an ANSWER (a measurement: the server spoke something other
// than TLS — node:tls surfaces that as ERR_SSL_*, e.g. a plaintext reply as ERR_SSL_PACKET_LENGTH_TOO_LONG) or failed
// in TRANSPORT (no measurement at all). These are the transport classes: when EVERY attempt on a port failed with one
// of them, the data row leads with the class, so a reader — and the Enterprise input-gap check, which matches these
// same codes — can tell "not measured" from "not TLS". The probe's own timeout is reported as ETIMEDOUT. Any other
// failure, including one that carries no code, leaves the row as it was. ERR_SSL_NO_PROTOCOLS_AVAILABLE is refused by
// the client before a byte is sent, so it is neither an answer nor a transport failure.
// ECONNRESET is both a transport class here and an answer in answeredByServer below (board (cp)), and both hold: when
// EVERY attempt on the port failed in transport, nothing says the port speaks TLS at all, so the port is not measured;
// when one version is reset beside versions that answered, the reset is that server's refusal of that version.
// Exported so a consumer that reads these rows can pin that it recognises every class written here.
export const TRANSPORT_FAILURE_CODES = Object.freeze([
  'ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED', 'EPIPE', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN',
]);
const TRANSPORT_FAILURE_SET = new Set(TRANSPORT_FAILURE_CODES);
const CLIENT_SIDE_CODES = new Set(['ERR_SSL_NO_PROTOCOLS_AVAILABLE']);

/** The transport class for a port where NO attempt completed a handshake (the only caller's condition), or null
 *  when any attempt that reached the wire was answered. */
/** "not probed: SSLv3, TLSv1.0 (ERR_TLS_INVALID_PROTOCOL_VERSION: this runtime's TLS cannot offer them)", or '' for none. */
function notProbedText(list) {
  if (!list?.length) return '';
  const codes = [...new Set(list.map((n) => n.code ?? 'error'))].join(', ');
  return `not probed: ${list.map((n) => n.version).join(', ')} (${codes}: this runtime's TLS cannot offer ${list.length > 1 ? 'them' : 'it'})`;
}

// (cp), Community 1.6.0 (operator ruling 2026-12-12 "Fix now in 1.6.0"): did a failed probe get an ANSWER from the
// server? A refusal is an answer — a TLS alert or other TLS error the server's bytes produced (ERR_SSL_*), a reset or a
// close (ECONNRESET, EPIPE). Measured on Node 24 / OpenSSL 3.5 (board (cp)): a server that does not accept the version
// sends an alert (ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION); one that resets or closes on the ClientHello surfaces as
// ECONNRESET. Anything else got no answer — the probe's own timeout (ETIMEDOUT), a connect that failed (ECONNREFUSED,
// EHOSTUNREACH, ENETUNREACH, ENETDOWN), a local abort, a client-side refusal (nothing was sent) — and so does a failure
// this build does not name: the direction that reads NOT COMPARABLE, never RESOLVED.
const ANSWER_RESET_CODES = new Set(['ECONNRESET', 'EPIPE']);
export function answeredByServer(code) {
  if (typeof code !== 'string' || code === '') return false;
  if (ANSWER_RESET_CODES.has(code)) return true;
  return code.startsWith('ERR_SSL_') && !CLIENT_SIDE_CODES.has(code);
}

// F1, Community 1.6.0 (operator ruling 2026-12-12 "Fix now in 1.6.0 / 2.6.0"): did a failed probe get an answer IN TLS?
// A TLS server that accepts none of the versions offered refuses in TLS — an alert (ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION) or
// a ServerHello naming a version outside the offer (ERR_SSL_UNSUPPORTED_PROTOCOL) — and that says the port speaks TLS though
// no handshake completed. A port that speaks something else answers bytes that are not a TLS record:
// ERR_SSL_WRONG_VERSION_NUMBER (measured on Node 24.24.0 / OpenSSL 3.5.10 against plain HTTP and an SSH banner). Any other
// answer in the ERR_SSL_ family IDENTIFIES the port as TLS: its certificate and cipher rows are held (no handshake), the
// direction that holds, never one that clears. Identifying the port measures no version: see refusedByVersion below.
// A reset or a close (ECONNRESET, EPIPE) is an answer but not one in TLS: a port reset on every version is a transport
// class, as before.
const NOT_TLS_ANSWER_CODES = new Set(['ERR_SSL_WRONG_VERSION_NUMBER']);
export function answeredInTls(code) {
  return answeredByServer(code) && code.startsWith('ERR_SSL_') && !NOT_TLS_ANSWER_CODES.has(code);
}

// C1 (architect [09c0ff] on 1aa2541, measured): did a failed probe's answer NAME the version as the reason it was refused?
// Only these two codes do (measured on Node 24.24.0 / OpenSSL 3.5.10): a protocol_version alert, and a ServerHello naming
// a version outside the offer. A handshake_failure alert (ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE), a reset or any code
// this build does not name says no such thing — a front end refuses so for a name it does not serve, or no shared cipher,
// while the server behind it may still accept TLS 1.0. On a port where NO version completed a handshake, a version is
// measured only where its own attempt's code is one of these (`versionsRefused`, written as `tlsVersionsRefused`); on a
// handshake port the completed version anchors (cp)'s "answered = measured", as before.
const VERSION_REFUSAL_CODES = new Set(['ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION', 'ERR_SSL_UNSUPPORTED_PROTOCOL']);
export const refusedByVersion = (code) => VERSION_REFUSAL_CODES.has(code);

// ── TLS facts for an inventory (`tlsInventory` on the service record) ─────────────────────────────────────────────────
// What each connection agreed: protocol, cipher, key exchange, and the certificate's key and signature. Facts only: no
// finding, grade or comparison reads them. A field the runtime did not give is null ("not read"), never a guess.
//
// Up to two extra TLS 1.3 connections per TLS port ask what the ordinary one leaves open. One offers only the common hybrid
// group, where the ordinary connection (which offers it beside the classical groups) agreed on something else. The other
// offers the three groups that are not in a default client's offer: a server that accepts only one of them completes no
// ordinary handshake. The server picks one of the three, so the answer names one.
export const COMMON_HYBRID_GROUP = 'X25519MLKEM768';
export const EXTRA_KEY_EXCHANGE_GROUPS = Object.freeze(['SecP384r1MLKEM1024', 'SecP256r1MLKEM768', 'MLKEM768']);
const EXTRA_TIMEOUT_MS = 3000;
const CONCURRENT_PORTS = 16;
const FINISH_RESERVE_MS = 1500;
// The extra connections are made after every port was measured, and only while this much of the plugin's budget would
// remain after one that hangs: an exceeded budget loses the whole plugin's result.
const EXTRA_RESERVE_MS = 2000;

/** { type, name, bits } of the key exchange a connection used, or null when the runtime does not say. */
function keyExchangeOf(socket, cipher) {
  let k = null;
  try { k = socket.getEphemeralKeyInfo?.() ?? null; } catch { k = null; }
  if (k && k.type) return { type: String(k.type), name: String(k.name || k.type), bits: Number.isFinite(k.size) ? k.size : null };
  // Static RSA key transport has no ephemeral key: Node returns {}, and the suite's standard name says so.
  if (k && /^TLS_RSA_(WITH|EXPORT)/.test(String(cipher?.standardName || ''))) return { type: 'RSA', name: 'RSA', bits: null };
  return null;
}

/** The certificate's key type, size or curve, and signature algorithm, or null when the connection showed none. */
function certificateFactsOf(socket) {
  try {
    const x = socket.getPeerX509Certificate?.();
    if (!x) return null;
    const facts = { keyType: null, keyBits: null, keyCurve: null, signatureAlgorithm: x.signatureAlgorithm ?? null };
    try {
      const key = x.publicKey;
      facts.keyType = key?.asymmetricKeyType ?? null;
      facts.keyBits = key?.asymmetricKeyDetails?.modulusLength ?? null;
      facts.keyCurve = key?.asymmetricKeyDetails?.namedCurve ?? null;
    } catch { /* a key this runtime cannot decode: the type stays null */ }
    return facts;
  } catch { return null; }
}

function transportClassOf(attempts) {
  const informative = attempts.filter((a) => !CLIENT_SIDE_CODES.has(a.code));
  if (informative.length === 0) return null;
  if (informative.some((a) => !TRANSPORT_FAILURE_SET.has(a.code))) return null;
  return [...new Set(informative.map((a) => a.code))].join(', ');
}

export default {
  id: "011",
  // ── DECLARED BUDGET 45 000 ms ───────────────────────────────────────────────────────────────────────────────────────
  // A port that accepts TCP and never answers costs 4 versions x 8 s = 32 s by construction (TLS_SCANNER_TIMEOUT_MS). Ports
  // are checked side by side, CONCURRENT_PORTS at once, so silent ports cost the answering ones nothing. No attempt runs past
  // the budget the manager enforces less FINISH_RESERVE_MS: the plugin always ends by itself and keeps what it measured,
  // under a caller's shorter wall too. An attempt there was no time for reads ETIMEDOUT, the class of a port that was not
  // measured, never "no TLS". Driven in tests/tls_scanner_declared_budget.test.mjs.
  timeoutMs: 45_000,
  name: "TLS Scanner",
  description: "Detects supported TLS protocol versions and ciphers on common TLS ports.",
  priority: 350,
  requirements: {},

  async run(host, _port, opts = {}) {
    const startedAt = Date.now();
    const budgetMs = Number(opts?.context?.effectiveTimeoutMs) > 0 ? Number(opts.context.effectiveTimeoutMs) : this?.timeoutMs ?? 45_000;
    const timeoutMs = Number(process.env.TLS_SCANNER_TIMEOUT_MS || 8000);
    const versions = parseCsvEnv('TLS_SCANNER_VERSIONS', ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);
    const portsMap = parsePortsEnv('TLS_SCANNER_PORTS', { ...DEFAULT_PORTS });
    const debug = /^(1|true|yes|on)$/i.test(String(process.env.TLS_SCANNER_DEBUG || ''));
    const sni = process.env.TLS_SCANNER_SNI || null;
    const deadlineAt = startedAt + budgetMs - Math.min(FINISH_RESERVE_MS, budgetMs / 10);
    const hostname = sni || (await reverseHostname(host)) || host;
    const tlsApi = __tlsOverride ?? nodeTls;

    const connectOnce = (port, version, { cipherPolicy = PROBE_CIPHERS, groups = null, limitMs = timeoutMs } = {}) => new Promise((resolve_) => {
      let settled = false;
      const waitMs = Math.min(limitMs, deadlineAt - Date.now());
      if (waitMs <= 0) {
        resolve_({ success: false, error: 'no time left in the TLS check', code: 'ETIMEDOUT' });
        return;
      }
      // The socket's own timeout counts silence only; this timer bounds the attempt whatever the server sends.
      let wall = null;
      const resolve = (r) => { clearTimeout(wall); resolve_(r); };
      const options = {
        host,
        port,
        // RFC 6066 §3: a server name is never an IP literal. Node 24 warns (DEP0123) and Node 26 throws
        // ERR_INVALID_ARG_VALUE, which read every TLS port of a host scanned by IP as NOT MEASURED. An IP — the target's
        // own, or a TLS_SCANNER_SNI that is one — is not sent; a hostname is (tests/tls_scanner_servername_ip_literal).
        ...(net.isIP(hostname) ? {} : { servername: hostname }),
        rejectUnauthorized: false,
        minVersion: version,
        maxVersion: version,
        // A scanner must be able to PROPOSE legacy suites, or it cannot discover them.
        // Node 20+/OpenSSL 3 refuse to offer TLSv1/TLSv1.1 at the default security level
        // and fail client-side before any packet: ERR_SSL_NO_PROTOCOLS_AVAILABLE
        // (error:0A0000BF SSL routines:tls_setup_handshake). Without this, weakProtocols
        // could NEVER populate against a real legacy server — the branch was dead in
        // production while a stubbed unit test stayed green. @SECLEVEL=0 lowers only this
        // probe's client policy (standard scanner practice — sslscan / testssl.sh do the
        // same); it sends no data and does not weaken anything the operator runs.
        // Guarded by tests/tls_scanner_real_tls_integration.test.mjs against a real server.
        ciphers: cipherPolicy,
        ...(groups ? { ecdhCurve: groups.join(':') } : {})
      };
      // (cm), Community 1.6.0: Node's TLS refuses a version name it cannot offer (SSLv2, SSLv3, a misspelt name) with a
      // SYNCHRONOUS throw. Inside this executor that rejected the Promise, and the port's whole result was dropped.
      // The name is now NOT PROBED, with Node's code; the other names on the list are still probed.
      let socket;
      try {
        socket = tlsApi.connect(options, () => {
          if (settled) return;
          settled = true;
          const protocol = socket.getProtocol?.();
          const cipher = socket.getCipher?.();
          let cert = null;
          try { cert = socket.getPeerCertificate?.(true) || null; } catch { cert = null; }
          const facts = { tlsVersion: protocol ?? null, cipher: cipher?.name ?? null, keyExchange: keyExchangeOf(socket, cipher), certificate: certificateFactsOf(socket) };
          try { socket.end?.(); } catch {}
          resolve({ success: true, protocol, cipher: cipher ? cipher.name : 'Unknown', cert, facts });
        });
      } catch (err) {
        settled = true;
        resolve({ success: false, notProbed: true, error: err?.message ?? 'error', code: err?.code ?? null });
        return;
      }
      const onTimeout = () => {
        if (settled) return;
        settled = true;
        try { socket.destroy?.(); } catch {}
        resolve({ success: false, error: 'timeout', code: 'ETIMEDOUT' });
      };
      if (!settled) wall = setTimeout(onTimeout, waitMs);
      socket.setTimeout?.(waitMs);
      socket.on?.('timeout', onTimeout);
      socket.on?.('error', (err) => {
        if (settled) return;
        settled = true;
        resolve({ success: false, error: err && err.message ? err.message : 'error', code: err && err.code ? err.code : null });
      });
    });

    async function checkOnePort(port, service) {
      const result = {
        ip: host,
        port,
        service,
        supportedVersions: [],
        ciphers: {},
        errors: [],
        isTLSService: false,
        supportsOld: false,
        notProbed: [],
        versionsOffered: [],
        versionsUnanswered: [],
        connections: [],
        askExtra: false,
        tls13Refused: false,
        hostname: hostname || null
      };

      let leafCert = null;
      const attempts = [];
      const answered = new Set();
      // C1: the versions an attempt was refused by naming the version — the server's own statement that it does not accept
      // it (a name listed twice: either attempt, as (cp) reads "answered").
      const namedRefusal = new Set();
      for (const v of versions) {
        const res = await connectOnce(port, v);
        if (res.notProbed) {
          // Not an attempt: nothing reached the wire, so it is no evidence about the port (transportClassOf reads attempts).
          result.notProbed.push({ version: v, code: res.code });
          if (debug) result.errors.push({ version: v, success: false, error: `not probed: ${res.error}` });
          continue;
        }
        attempts.push({ success: !!res.success, code: res.success ? null : (res.code ?? null) });
        // (co), Community 1.6.0: the versions OFFERED — a name Node's TLS accepted and this scan TRIED, whether the server
        // answered, refused the connection or did not answer in time — so a weak-protocol finding is compared only where
        // both runs offered its version (utils/service_flags.mjs). (cp): an offered version none of whose probes got an
        // answer (answeredByServer) is also listed as unanswered, below, and is not compared either.
        if (!result.versionsOffered.includes(v)) result.versionsOffered.push(v);
        if (res.success || answeredByServer(res.code)) answered.add(v);
        if (!res.success && refusedByVersion(res.code)) namedRefusal.add(v);
        // The groups exist in TLS 1.3 only: worth asking where 1.3 completed, or was answered without naming the version.
        if (v === 'TLSv1.3' && (res.success || (answeredByServer(res.code) && !refusedByVersion(res.code)))) result.askExtra = true;
        if (v === 'TLSv1.3' && !res.success && refusedByVersion(res.code)) result.tls13Refused = true;
        if (res.success) {
          const proto = res.protocol || v;
          result.connections.push(res.facts);
          result.supportedVersions.push(proto);
          result.ciphers[proto] = res.cipher;
          // Keep the first observed leaf cert (all versions serve the same cert).
          if (!leafCert && res.cert && res.cert.subject) leafCert = res.cert;
        }
        if (debug) {
          result.errors.push({ version: v, success: !!res.success, error: res.success ? 'none' : res.error });
        }
      }

      result.versionsUnanswered = result.versionsOffered.filter((v) => !answered.has(v));
      result.isTLSService = result.supportedVersions.length > 0;
      // Every listed name refused by the runtime: no handshake was offered, so the port is NOT MEASURED (never "No TLS").
      result.measured = attempts.length > 0;
      result.transportClass = result.isTLSService ? null : transportClassOf(attempts);
      // F1: no handshake, but the port answered in TLS — the versions offered were refused, so the port is identified as TLS
      // and nothing a handshake decides (the certificate, the ciphers) was measured.
      result.tlsAnsweredNoHandshake = !result.isTLSService && attempts.some((a) => answeredInTls(a.code));
      // C1: of those, the versions refused BY NAME — the only ones a no-handshake port measured.
      result.versionsRefused = result.versionsOffered.filter((v) => namedRefusal.has(v));
      result.supportsOld = result.supportedVersions.some(v => v === 'TLSv1' || v === 'TLSv1.1');

      // An anonymous (aNULL) suite presents NO certificate, so if the probe negotiated one
      // the cert axes would go silent on exactly the worst-configured hosts — a false-clean
      // on the two axes this producer exists to close. Re-probe ONCE excluding aNULL, purely
      // to recover cert evidence; the weak-cipher grading from the first pass is retained.
      // Costs an extra handshake only on the rare anonymous-capable server.
      if (result.isTLSService && !leafCert) {
        const known = result.supportedVersions[result.supportedVersions.length - 1];
        const again = await connectOnce(port, known, { cipherPolicy: PROBE_CIPHERS_AUTHENTICATED });
        if (again.success) result.connections.push(again.facts);
        if (again.success && again.cert && again.cert.subject) leafCert = again.cert;
      }
      // Public cert facts only — the full cert stays in-process (ZDE).
      result.certExpiry = leafCert?.valid_to || null;
      result.certSelfSigned = isSelfSignedCert(leafCert);

      return result;
    }

    // Results keep the list's order, whatever order the ports finish in.
    const entries = Object.entries(portsMap);
    const slots = new Array(entries.length).fill(null);
    let next = 0;
    const worker = async () => {
      while (next < entries.length) {
        const i = next++;
        const [p, svc] = [Number(entries[i][0]), entries[i][1]];
        try {
          slots[i] = await checkOnePort(p, svc);
        } catch (e) {
          if (debug) slots[i] = { ip: host, port: p, service: svc, supportedVersions: [], ciphers: {}, errors: [{ error: String(e.message || e) }] };
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENT_PORTS, entries.length) }, worker));
    const perPort = slots.filter(Boolean);

    const limitMs = Math.min(timeoutMs, EXTRA_TIMEOUT_MS);
    const askGroups = async (r, offered) => {
      const x = { offered: [...offered], outcome: 'not-asked', chosen: null, connection: null };
      if (!r.askExtra) return { ...x, reason: r.tls13Refused ? 'no-tls13' : 'tls13-not-read' };
      if (Date.now() - startedAt + limitMs + EXTRA_RESERVE_MS >= budgetMs) return { ...x, reason: 'no-time-left' };
      const res = await connectOnce(r.port, 'TLSv1.3', { groups: offered, limitMs });
      if (res.success) return { ...x, outcome: 'chosen', chosen: res.facts.keyExchange?.name ?? null, connection: res.facts };
      if (res.notProbed) return { ...x, reason: 'runtime' };
      return { ...x, outcome: answeredInTls(res.code) ? 'refused' : 'no-answer' }; // a reset is not a refusal in TLS
    };
    await Promise.all(perPort.filter((r) => r.isTLSService || r.tlsAnsweredNoHandshake).map(async (r) => {
      const extra = [];
      if (!r.connections.some((c) => c.keyExchange?.name === COMMON_HYBRID_GROUP)) extra.push(await askGroups(r, [COMMON_HYBRID_GROUP]));
      extra.push(await askGroups(r, EXTRA_KEY_EXCHANGE_GROUPS));
      r.inventory = { connections: r.connections, extra };
    }));

    // Build raw result.data rows for Evidence + Concluder
    const data = perPort.map(r => {
      const notProbed = notProbedText(r.notProbed);
      if (r.measured === false) {
        return { probe_protocol: 'tcp', probe_port: r.port, probe_service: r.service, probe_info: `NOT MEASURED — ${notProbed}`,
          // (ep) census, architect ruling v558: nothing was received, so there is no banner. It was the plugin's own
          // `{"ciphers":{}}`, which attachUnidentified carried onto a program-Unknown service as if the peer had sent it.
          response_banner: null,
          ...(debug ? { debug: r.errors } : {}),
          tlsEvidence: { tls: false, measured: false, supportedVersions: [], ciphers: {}, certExpiry: null, certSelfSigned: false,
            notProbed: r.notProbed.map((n) => n.version), versionsOffered: [], versionsUnanswered: [] } };
      }
      const infoBits = [];
      if (r.transportClass) infoBits.push(r.transportClass);
      // F1: never the "TLS: " form (011's concluder reads that as a handshake). C1: "refused" only for the versions whose
      // refusal named the version; the other answered ones read "no version named"; the unanswered ones follow in their
      // own clause below.
      if (r.tlsAnsweredNoHandshake) {
        const refused = r.versionsRefused ?? [];
        const notNamed = r.versionsOffered.filter((v) => !r.versionsUnanswered.includes(v) && !refused.includes(v));
        const said = [...(refused.length ? [`${refused.join(', ')} refused`] : []),
          ...(notNamed.length ? [`no version named for ${notNamed.join(', ')}`] : [])];
        infoBits.push(`TLS answered, no handshake: ${said.join('; ')}`);
      }
      if (r.supportedVersions.length) infoBits.push(`TLS: ${r.supportedVersions.join(', ')}`);
      if (r.supportsOld) infoBits.push('OLD: yes');
      // Only a server name that was SENT: an IP literal never is (the connect options above).
      if (r.hostname && r.hostname !== r.ip && !net.isIP(r.hostname)) infoBits.push(`SNI: ${r.hostname}`);
      // (cp), architect [95530b] G1: the versions none of whose probes got an answer are named on the row, so the scan's own
      // reading of the port is not clean over them. Only where the row has no transport class (that class already says
      // every attempt failed). No error code and no "timed out" in it: Enterprise's input-gap check matches those words in
      // a row's text (service_set_input_gap.mjs TRANSPORT_FAILURE_FORMS), and the unanswered versions are not a port gap.
      const unanswered = !r.transportClass && r.versionsUnanswered?.length ? ` | no answer, not measured: ${r.versionsUnanswered.join(', ')}` : '';
      const probe_info = (infoBits.join(' | ') || 'No TLS supported') + unanswered + (notProbed ? ` | ${notProbed}` : '');
      // (ep) census, architect ruling v558: the banner is what the peer negotiated, the ciphers per version, and only when
      // it negotiated one. With none it is null, never the plugin's `{"ciphers":{}}` placeholder (conclusion_utils: a
      // non-empty banner is bytes the port sent). The debug errors are the plugin's words: their own field, `debug`.
      const negotiated = r.ciphers && Object.keys(r.ciphers).length > 0;
      return {
        probe_protocol: 'tcp',
        probe_port: r.port,
        probe_service: r.service,
        probe_info,
        response_banner: negotiated ? JSON.stringify({ ciphers: r.ciphers }) : null,
        ...(debug ? { debug: r.errors } : {}),
        // Structured evidence for the crypto_agent producer contract (see conclude()).
        tlsEvidence: {
          tls: r.isTLSService,
          supportedVersions: r.supportedVersions,
          ciphers: r.ciphers,
          certExpiry: r.certExpiry || null,
          certSelfSigned: r.certSelfSigned === true,
          ...(r.inventory ? { inventory: r.inventory } : {}),
          // Absent on the debug row of a port whose probe threw (it offered nothing this code can name).
          ...(Array.isArray(r.versionsOffered) ? { versionsOffered: [...r.versionsOffered] } : {}),
          ...(Array.isArray(r.versionsUnanswered) ? { versionsUnanswered: [...r.versionsUnanswered] } : {}),
          ...(r.notProbed?.length ? { notProbed: r.notProbed.map((n) => n.version) } : {}),
          ...(r.tlsAnsweredNoHandshake ? { tlsAnsweredNoHandshake: true, versionsRefused: [...(r.versionsRefused ?? [])] } : {})
        }
      };
    });

    const up = perPort.some(r => r.isTLSService);
    // A port where every listed name was refused is a FAILED port in 040's shape ({ port, error }), the shape Enterprise's
    // not-measured-port gap reads; present only when one exists.
    const failedPorts = perPort.filter((r) => r.measured === false).map((r) => ({ port: r.port, error: notProbedText(r.notProbed) }));

    return {
      up,
      program: 'TLS',
      version: null,
      data,
      ...(failedPorts.length ? { failedPorts } : {})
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
    const svc = r?.probe_service || ({ 443:'https', 465:'smtps', 563:'nntps', 993:'imaps', 995:'pop3s' }[port]) || 'tls';
    const info = r?.probe_info || null;
    const banner = r?.response_banner || null;
    const ev = r?.tlsEvidence || {};
    const handshake = /TLS: /.test(String(info||''));
    // F1: a port that refused every offered version IN TLS is identified (a protocol-specific response: open), with no
    // handshake. A port where every listed version name was refused by the runtime was NOT MEASURED: unknown, never closed.
    const noHandshake = !handshake && ev.tlsAnsweredNoHandshake === true;
    const status = handshake || noHandshake ? 'open' : (ev.measured === false ? 'unknown' : 'closed');

    // crypto_agent producer contract — attach the TLS-quality fields ONLY where a
    // handshake was observed, so the consumer's "encrypted wherever this fires" premise
    // stays code-true. Where the port answered in TLS and no handshake completed, write
    // only what was measured: that, and the versions offered (never `tls`).
    let contract = {};
    if (noHandshake) {
      contract = {
        tlsNoHandshake: true,
        ...(Array.isArray(ev.versionsOffered) ? { tlsVersionsOffered: ev.versionsOffered.map(String) } : {}),
        // C1: the versions refused BY NAME, always written here (an empty list is a measurement: none was).
        tlsVersionsRefused: Array.isArray(ev.versionsRefused) ? ev.versionsRefused.map(String) : [],
        ...(Array.isArray(ev.versionsUnanswered) && ev.versionsUnanswered.length
          ? { tlsVersionsUnanswered: ev.versionsUnanswered.map(String) } : {}),
      };
    }
    if (handshake) {
      const supportedVersions = Array.isArray(ev.supportedVersions) ? ev.supportedVersions : [];
      const weakProtocols = supportedVersions.filter((v) => WEAK_TLS_PROTOCOLS.has(v));
      // weakCiphers reports the NEGOTIATED cipher per version (run() connects with
      // node's default, strong client cipher list), so a non-empty value is a true
      // positive but an empty value is NOT proof "no weak cipher is accepted" — the
      // server may accept RC4/3DES that a default client never proposes. A forced
      // per-cipher enumeration (like the per-version handshake) is the follow-up; the
      // consumer only raises a finding on a non-empty value, so it never over-reads [].
      const weakCiphers = [...new Set(Object.values(ev.ciphers || {}).filter(isWeakCipherName))];
      contract = {
        tls: true, // status === 'open' ⇒ a handshake was observed
        weakProtocols,
        // (co): the versions this run offered, read by the weak-protocol comparison; absent on evidence written before
        // Community 1.6.0, where that comparison reads the row as a whole, as it did.
        ...(Array.isArray(ev.versionsOffered) ? { tlsVersionsOffered: ev.versionsOffered.map(String) } : {}),
        // (cp): the offered versions that got no answer, written only where one did — a record without it (every version
        // answered, or saved before Community 1.6.0) compares every offered version.
        ...(Array.isArray(ev.versionsUnanswered) && ev.versionsUnanswered.length
          ? { tlsVersionsUnanswered: ev.versionsUnanswered.map(String) } : {}),
        weakCiphers,
        certSelfSigned: ev.certSelfSigned === true,
        ...(ev.certExpiry ? { certExpiry: ev.certExpiry } : {})
      };
    }

    if ((handshake || noHandshake) && ev.inventory) contract.tlsInventory = ev.inventory;

    items.push({
      port,
      protocol: 'tcp',
      service: svc,
      program: 'TLS',
      version: null,
      status,
      info,
      banner,
      source: 'tls-scanner',
      evidence: [r],
      authoritative: true,
      ...contract
    });
  }
  return items;
}

export const authoritativePorts = new Set(['tcp:443','tcp:465','tcp:563','tcp:993','tcp:995']);
