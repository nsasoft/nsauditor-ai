// plugins/040_tls_cert_auditor.mjs
// ─────────────────────────────────────────────────────────────────────────────
// NSAuditor AI – TLS Certificate & Cipher Auditor
// Tier: Community (no credentials needed — just a hostname)
// Protocol: tcp
// ZDE: Probes the target's public TLS handshake only. No cert data exfiltrated.
// ─────────────────────────────────────────────────────────────────────────────
//
// What this catches:
//   - Expired / expiring-soon certificates
//   - Self-signed certificates
//   - Hostname mismatch (CN/SAN vs target host)
//   - Weak signature algorithms (SHA-1, MD5, MD2)
//   - Weak / deprecated ciphers (RC4, 3DES, DES, NULL, EXPORT, ADH)
//   - Insecure protocol versions (SSLv3, TLSv1.0, TLSv1.1)
//   - Insufficient key sizes (RSA < 2048, EC < 256)
//   - Chain issues (expired intermediates, excessive depth)
//   - Missing OCSP stapling
//   - Certificate transparency (SCT) absence
//   - Wildcard certificate sprawl
//
// ─────────────────────────────────────────────────────────────────────────────

import tls from "node:tls";
import { isIP } from "node:net";
import { X509Certificate } from "node:crypto";
import { safeCode } from "../utils/target_http.mjs";
import { UNPROBED_PORT_GAP_CLASS } from "../utils/scan_delta.mjs";

// ── Severity ─────────────────────────────────────────────────────────────────

const SEVERITY = Object.freeze({
  CRITICAL: "critical",
  HIGH:     "high",
  MEDIUM:   "medium",
  LOW:      "low",
  INFO:     "info",
  PASS:     "pass",
});

const SEVERITY_RANK = { pass: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };

// ── Configuration ────────────────────────────────────────────────────────────
//
//  Optional environment (exported, or in a file passed with --env):
//    TLS_AUDIT_TIMEOUT_MS=8000
//    TLS_AUDIT_EXPIRY_WARN_DAYS=30
//    TLS_AUDIT_EXPIRY_CRITICAL_DAYS=7
//    TLS_AUDIT_MIN_RSA_BITS=2048
//    TLS_AUDIT_MIN_EC_BITS=256
//

// ── THE TIMER VALUE: ONE RULE FOR EVERY SOURCE (B38, EE RULINGS-v438 ADDENDUM-1) ──────────────────────────────────────
// CE 1.2.0 read parseInt(opts.timeoutMs || TLS_AUDIT_TIMEOUT_MS || "8000"). Driven on d95faaf, which carried the same line:
// `abc` gave NaN, socket.setTimeout threw after tls.connect and before the 'error' listener, and the first refused port ended
// the PROCESS (the CLI exited 1 with no report; the MCP server, driven with SCAN_HOST_WALL_MS=0, exited mid-call). `-5` and a
// 400-digit value threw inside tls.connect, and the port was listed as failed with ERR_OUT_OF_RANGE though it was never
// probed. `1.5`, `5e3` and `8s` silently became 1, 5 and 8 ms. The legs: tests/tls_cert_timeout_value.test.mjs.
// The rule: a whole number of milliseconds written in digits only, that a JavaScript number holds exactly → that number
// (`0` keeps the timer off). Anything else → the default, said once per audit on stderr, naming the variable and never
// echoing the value (stdout is scan_host's protocol). Which source wins is unchanged: the option when set, then the env.
// A value above 2147483647 is still taken, and Node truncates it with a TimeoutOverflowWarning: B29, on the board.
//
// ── THE FOUR THRESHOLDS: THE SAME RULE (B39, EE RULINGS-v439 ADDENDUM-1) ──────────────────────────────────────────────
// CE 1.2.0 read TLS_AUDIT_EXPIRY_WARN_DAYS / _EXPIRY_CRITICAL_DAYS / _MIN_RSA_BITS / _MIN_EC_BITS (and their options) as
// parseInt(option || env || default). NaN makes every comparison false. Driven on 4ae5d78, which carried the same four lines,
// with `abc`: WARN_DAYS → no cert_expiring_soon; MIN_RSA_BITS → no weak_rsa_key; CRITICAL_DAYS → a certificate inside the
// critical window read MEDIUM cert_expiring_soon, not CRITICAL cert_expiring_critical; MIN_EC_BITS → no weak_ec_key (driven at
// analyzeKeyStrength, not over TLS: node:tls completes no handshake on a P-224 certificate). Nothing on stderr. For WARN_DAYS and
// MIN_RSA_BITS, `-5`, `1.5` and `2k` (parseInt read them as -5, 1 and 2) gave the same misses. Each now takes the timer's rule,
// with its own default, so a value parseInt took by its prefix (` 4096`, `3072bits`) now gives the default and the line; `0`
// keeps today's meaning (the check that value governs is off). The legs: tests/tls_threshold_values.test.mjs.
const stderrLine = (line) => process.stderr.write(line + "\n");
function wholeNumberSetting(optName, optValue, envName, envValue, unit, fallback, warn) {
  const raw = optValue || envValue;
  if (!raw) return fallback;
  const s = String(raw);                       // ONE coercion: the string tested is the string converted
  const n = /^[0-9]+$/.test(s) ? Number(s) : NaN;
  if (Number.isSafeInteger(n)) return n;
  warn(`[040] ${optValue ? `the ${optName} option` : envName} is not a whole number of ${unit}; using ${fallback}.`);
  return fallback;
}

export const TLS_AUDIT_TIMEOUT_DEFAULT_MS = 8000;
export function tlsAuditTimeoutMs(opts = {}, env = process.env, warn = stderrLine) {
  return wholeNumberSetting("timeoutMs", opts.timeoutMs, "TLS_AUDIT_TIMEOUT_MS", env.TLS_AUDIT_TIMEOUT_MS, "milliseconds", TLS_AUDIT_TIMEOUT_DEFAULT_MS, warn);
}

// Called once per run(), so a replaced value is said once per audit, never once per port or once per process.
export function loadConfig(opts = {}, env = process.env, warn = stderrLine) {
  const read = (optName, envName, unit, fallback) => wholeNumberSetting(optName, opts[optName], envName, env[envName], unit, fallback, warn);
  return {
    timeoutMs:          tlsAuditTimeoutMs(opts, env, warn),
    expiryWarnDays:     read("expiryWarnDays",     "TLS_AUDIT_EXPIRY_WARN_DAYS",     "days", 30),
    expiryCriticalDays: read("expiryCriticalDays", "TLS_AUDIT_EXPIRY_CRITICAL_DAYS", "days", 7),
    minRsaBits:         read("minRsaBits",         "TLS_AUDIT_MIN_RSA_BITS",         "bits", 2048),
    minEcBits:          read("minEcBits",          "TLS_AUDIT_MIN_EC_BITS",          "bits", 256),
    // The second look's cipher string (see trustAtLevelZero). `opts._trustCheckCiphers` is a TEST SEAM, absent in every real
    // invocation: it stands in for a runtime that refuses the level-0 handshake, with a string no runtime accepts.
    trustCheckCiphers:  opts._trustCheckCiphers || TRUST_CHECK_CIPHERS,
    // A second TEST SEAM, also absent in every real invocation: the level-0 handshake's RESULT, injected
    // ({ authorized, authError } or { throws }), so the legs can drive the one verdict no measured runtime produces.
    trustCheckResult:   opts._trustCheckResult || null,
  };
}

// ── Port-to-Service Mapping ──────────────────────────────────────────────────

const PORT_SERVICE_MAP = {
  443:  "https",
  465:  "smtps",
  587:  "smtp-submission",
  636:  "ldaps",
  853:  "dns-over-tls",
  993:  "imaps",
  995:  "pop3s",
  8443: "https-alt",
  8883: "mqtt-tls",
  9443: "https-alt",
};

function serviceForPort(port) {
  return PORT_SERVICE_MAP[port] || "tls";
}

// ── Weak Cipher & Protocol Sets ──────────────────────────────────────────────

const WEAK_CIPHER_FRAGMENTS = [
  "RC4", "3DES", "DES", "NULL", "EXPORT", "ADH", "AECDH",
  "anon", "SEED", "IDEA", "CAMELLIA128",
];

const DEPRECATED_PROTOCOLS = new Set(["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]);
const WEAK_SIG_ALGORITHMS  = /sha1WithRSA|md5WithRSA|md2WithRSA|sha1-with-rsa|dsaWithSHA1|ecdsa-with-SHA1/i;

// ⚠️ THE SIGNATURE ALGORITHM IS NOT ON getPeerCertificate() (1.3.0 build 5, Gate 3-A F-3b). Node's peer certificate
// carries subject, issuer, modulus, bits, raw … and no signature algorithm (measured on Node 24.12), so the leaf and
// chain checks below read "unknown" and could not fire from e96c8f9 (2026-04-08) on. It is in the DER: X509Certificate
// reads it on Node 24 (measured v24.12.0), and the getter does NOT EXIST on Node 22 (v22.23.3, the newest 22.x on
// 2026-10-09) nor on Node 20 (v20.19.6) — one reason CE 1.0.0's engines floor is >=24, where every supported runtime
// grades signatures. On a runtime below the floor the algorithm is NOT ASSESSED — fail-closed, never "unknown" read as
// a pass — and the sentence names the RUNNING version rather than a version list, so it stays true when the floor moves.
export function signatureAlgorithmOf(peerCert) {
  if (!peerCert?.raw) return null;
  try {
    const alg = new X509Certificate(peerCert.raw).signatureAlgorithm;
    return typeof alg === "string" && alg ? alg : null;
  } catch {
    return null;
  }
}
// The reason is a claim, so it names the cause it measured: the runtime sentence only when the getter does not EXIST
// (checked when the strength is decided, not at load); any other null — no DER on the peer object, a parse failure —
// says the algorithm could not be read, so an operator is not sent to upgrade Node for a certificate it cannot parse.
export function signatureStrengthOf(sigAlg) {
  if (sigAlg) return "assessed";
  return "signatureAlgorithm" in X509Certificate.prototype
    ? "not assessed — the certificate's signature algorithm could not be read"
    : `not assessed — this Node runtime (${process.version}) does not report certificate signature algorithms; Node 24.12 does`;
}
// A certificate that issued itself: its own signature is verified by no client (an anchor, or a leaf that is its own).
const selfIssued = (c) => !!c?.issuerCertificate && c.issuerCertificate.fingerprint256 === c.fingerprint256;

// ── Hostname Validation ──────────────────────────────────────────────────────
// Checks CN and SANs against the target hostname, handling wildcards.

function validateHostname(cert, hostname) {
  if (isIP(hostname)) {
    // For IP connections, check IP SANs — as ADDRESSES, never as strings: Node prints an IPv6 SAN expanded
    // ("0:0:0:0:0:0:0:1") where the target may be written compressed ("::1").
    const target = canonicalAddress(hostname);
    return extractSANs(cert, "IP").some((san) => canonicalAddress(san) === target);
  }

  const names = getAllNames(cert);
  return names.some((name) => matchesHostname(name, hostname));
}

// The canonical text of an IP literal (IPv6 compressed, lower-case), or null for anything that is not one.
function canonicalAddress(addr) {
  const family = isIP(String(addr));
  if (!family) return null;
  try {
    return new URL(`http://${family === 6 ? `[${addr}]` : addr}/`).hostname;
  } catch {
    return null;
  }
}

function getAllNames(cert) {
  const names = [];

  // Subject CN
  if (cert.subject?.CN) {
    names.push(cert.subject.CN.toLowerCase());
  }

  // Subject Alternative Names
  const dnsSans = extractSANs(cert, "DNS");
  names.push(...dnsSans.map((s) => s.toLowerCase()));

  return [...new Set(names)];
}

function extractSANs(cert, type) {
  if (!cert.subjectaltname) return [];
  // 0.2.57: Node prints an IP SAN as "IP Address:<addr>" (measured — "DNS:a.example, IP Address:127.0.0.1"), so an
  // "IP:" filter alone never found one and every IP target read as a mismatch. Both spellings are read.
  const prefixes = type === "IP" ? ["IP Address:", "IP:"] : [`${type}:`];
  return cert.subjectaltname
    .split(",")
    .map((s) => s.trim())
    .flatMap((s) => {
      const p = prefixes.find((x) => s.startsWith(x));
      return p ? [s.slice(p.length)] : [];
    });
}

function matchesHostname(pattern, hostname) {
  pattern = pattern.toLowerCase();
  hostname = hostname.toLowerCase();

  if (pattern === hostname) return true;

  // Wildcard: *.example.com matches sub.example.com but NOT sub.sub.example.com
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    const hostParts = hostname.split(".");
    if (hostParts.length < 2) return false;
    const hostSuffix = hostParts.slice(1).join(".");
    return hostSuffix === suffix;
  }

  return false;
}

// ── Chain Analysis ───────────────────────────────────────────────────────────

function analyzeChain(cert, now) {
  const chain = [];
  const issues = [];
  let current = cert;
  let depth = 0;
  const MAX_DEPTH = 10; // Guard against circular refs in getPeerCertificate(true)
  const seen = new Set();

  while (current && depth < MAX_DEPTH) {
    const fp = current.fingerprint256 || current.fingerprint || `depth-${depth}`;

    // Circular reference guard (node's getPeerCertificate can loop on self-signed)
    if (seen.has(fp)) break;
    seen.add(fp);

    const validTo = new Date(current.valid_to);
    const validFrom = new Date(current.valid_from);

    const entry = {
      depth,
      subject: current.subject?.CN || current.subject?.O || "unknown",
      issuer: current.issuer?.CN || current.issuer?.O || "unknown",
      validFrom: current.valid_from,
      validTo: current.valid_to,
      expired: now > validTo,
      notYetValid: now < validFrom,
      signatureAlgorithm: signatureAlgorithmOf(current) ?? "not reported",
    };

    chain.push(entry);

    if (depth > 0 && entry.expired) {
      issues.push({
        severity: SEVERITY.CRITICAL,
        check: "chain_intermediate_expired",
        detail: `Intermediate certificate expired: "${entry.subject}" (expired ${entry.validTo})`,
        depth,
      });
    }

    if (entry.notYetValid) {
      issues.push({
        severity: SEVERITY.HIGH,
        check: "chain_not_yet_valid",
        detail: `Certificate not yet valid: "${entry.subject}" (valid from ${entry.validFrom})`,
        depth,
      });
    }

    // Weak sig in chain — on an ISSUED certificate only. A self-signed terminal entry is the trust anchor, whose own
    // signature no client verifies (the architect seat's ruling, F-3b), so a SHA-1 root above SHA-256 certificates is
    // recorded and not graded.
    if (depth > 0 && !selfIssued(current) && WEAK_SIG_ALGORITHMS.test(entry.signatureAlgorithm)) {
      issues.push({
        severity: SEVERITY.MEDIUM,
        check: "chain_weak_signature",
        detail: `Intermediate "${entry.subject}" uses weak signature: ${entry.signatureAlgorithm}`,
        depth,
      });
    }

    current = current.issuerCertificate || null;
    depth++;
  }

  if (depth >= MAX_DEPTH) {
    issues.push({
      severity: SEVERITY.MEDIUM,
      check: "chain_excessive_depth",
      detail: `Certificate chain depth exceeds ${MAX_DEPTH} — possible misconfiguration`,
    });
  }

  return { chain, issues, depth: chain.length };
}

// ── Key Strength Analysis ────────────────────────────────────────────────────

// ⚠️ THE TYPE COMES FROM THE FIELDS NODE ACTUALLY SETS (1.3.0 build 5, Gate 3-A F-3). Node's getPeerCertificate() gives
// `pubkey` as a raw Buffer with no `.type`; an RSA key carries `modulus` and `exponent`, an EC key a named curve
// (`asn1Curve` / `nistCurve`), and both carry `bits` (measured on Node 24.12). Until build 5 this read `cert.pubkey?.type`,
// so the type was always "unknown" and neither branch below could run on a real server — a 1024-bit RSA key raised
// nothing. A key of neither type (Ed25519 carries none of these fields) is NOT ASSESSED, said on certAudit, never silent.
export function analyzeKeyStrength(cert, config) {
  const issues = [];
  const keyType = cert.modulus ? "RSA" : (cert.asn1Curve || cert.nistCurve) ? "EC" : "unknown";
  const keyBits = Number.isFinite(cert.bits) && cert.bits > 0 ? cert.bits : null;

  const result = {
    type: keyType,
    bits: keyBits,
    strength: keyType === "unknown"
      ? "not assessed — the key is neither RSA (no modulus) nor EC (no named curve), so its size is not graded"
      : keyBits === null
        ? `not assessed — the ${keyType} key reported no size`
        : "assessed",
  };

  if (keyType === "RSA") {
    if (keyBits && keyBits < config.minRsaBits) {
      issues.push({
        severity: keyBits < 1024 ? SEVERITY.CRITICAL : SEVERITY.HIGH,
        check: "weak_rsa_key",
        detail: `RSA key is ${keyBits} bits (minimum recommended: ${config.minRsaBits})`,
      });
    }
  } else if (keyType === "EC") {
    if (keyBits && keyBits < config.minEcBits) {
      issues.push({
        severity: SEVERITY.HIGH,
        check: "weak_ec_key",
        detail: `EC key is ${keyBits} bits (minimum recommended: ${config.minEcBits})`,
      });
    }
  }

  return { keyInfo: result, issues };
}

// ── TLS Handshake Probe ──────────────────────────────────────────────────────

function probeTLS(host, port, config, { ciphers = null } = {}) {
  return new Promise((resolve) => {
    const startTime = Date.now();

    const options = {
      host,
      port,
      rejectUnauthorized: false,   // We WANT to see bad certs
      servername: isIP(host) ? undefined : host,  // SNI (only for hostnames, not IPs)
      timeout: config.timeoutMs,
      ...(ciphers ? { ciphers } : {}),
    };

    const socket = tls.connect(options, () => {
      const latencyMs = Date.now() - startTime;
      const cert = socket.getPeerCertificate(true);  // true = full chain
      const cipher = socket.getCipher();
      const protocol = socket.getProtocol();
      const authorized = socket.authorized;
      const authError = socket.authorizationError || null;

      socket.end();

      if (!cert || !cert.subject) {
        resolve({
          up: true,
          handshake: true,
          noCert: true,
          latencyMs,
          protocol,
        });
        return;
      }

      resolve({
        up: true,
        handshake: true,
        noCert: false,
        cert,
        cipher,
        protocol,
        authorized,
        authError,
        latencyMs,
      });
    });

    socket.setTimeout(config.timeoutMs, () => {
      socket.destroy();
      resolve({ up: false, error: TLS_HANDSHAKE_TIMEOUT, latencyMs: Date.now() - startTime });
    });

    socket.on("error", (err) => {
      resolve({ up: false, error: tlsErrorCode(err), latencyMs: Date.now() - startTime });
    });
  });
}

// ── The second look at a refusal with no named reason (EE 2.0.0 / Community 1.0.0, 4(c); the architect seat's Q4) ────
// Node reports UNSPECIFIED for a verify error outside its named table. MEASURED on Node 24.12 over ten certificate shapes:
// it appears exactly when the chain is otherwise trusted and the only failure is the verifier's SECURITY-LEVEL policy — a
// 1024-bit leaf key, a SHA-1-signed leaf, a SHA-1-signed intermediate — and each of those is authorized by a second
// handshake at OpenSSL security level 0. A chain with a NAMED problem (an untrusted root, a missing issuer, an expired
// certificate) reports that name already at the default level, weak key or not, so this look never runs there.
// So when the first refusal is UNSPECIFIED and a weak key or signature is graded on the certificate, ONE more handshake
// to the same target, with the same CA store and `DEFAULT@SECLEVEL=0`, decides it:
//   · authorized there (or refused only on the name, which 040 reports itself) → the refusal WAS the weak crypto: no
//     ca_not_trusted, and the graded weak-key / weak-signature finding is the finding;
//   · refused there with a NAMED code → ca_not_trusted with that code;
//   · anything else — the handshake failed, or a runtime refused level 0 (a FIPS build, for one), or level 0 still gave no
//     name → NOT ASSESSED, and ca_not_trusted keeps today's wording. Only an authorization removes the finding.
// It runs inside the scan like every other connect here, so the scan-target pin (utils/scan_pin.mjs) reaches it: no new
// destination, no new egress path. The outcome rides `certAudit.details.trustCheck`.
// THE CA STORE IS THE PROCESS'S: the system store plus NODE_EXTRA_CA_CERTS, fixed at process start — probeTLS passes no `ca`
// option. If it ever gains one, thread it to the second look as well, or the two handshakes verify against different stores.
// THE REFUSED-AT-LEVEL-0 VERDICT IS REACHED BY NO RUNTIME MEASURED (Node 24.12, fourteen certificate shapes, 2026-10-12): a
// named chain problem was always named at the default level already. It is kept because a runtime that names a refusal at
// level 0 has given the verifier's reason, and folding that into NOT ASSESSED would discard it in the direction that hides a
// refusal; the injected-result seam (`opts._trustCheckResult`) is what drives it in the legs.
const TRUST_CHECK_CIPHERS = "DEFAULT@SECLEVEL=0";
export const TRUST_CHECK = Object.freeze({
  TRUSTED_AT_LEVEL_0: "chain-trusted-at-level-0",
  REFUSED_AT_LEVEL_0: "refused-at-level-0",
  NOT_ASSESSED: "not-assessed",
});
async function trustAtLevelZero(host, port, config) {
  let p;
  try {
    const injected = config.trustCheckResult;
    if (injected?.throws) throw new Error(String(injected.throws));
    p = injected
      ? { up: injected.up ?? true, noCert: false, authorized: injected.authorized === true, authError: injected.authError ?? null, error: injected.error }
      : await probeTLS(host, port, config, { ciphers: config.trustCheckCiphers });
  } catch (e) {
    return { verdict: TRUST_CHECK.NOT_ASSESSED, reason: tlsErrorCode(e) };
  }
  if (!p.up) return { verdict: TRUST_CHECK.NOT_ASSESSED, reason: String(p.error || "the second handshake did not complete") };
  if (p.noCert) return { verdict: TRUST_CHECK.NOT_ASSESSED, reason: "no certificate on the second handshake" };
  if (p.authorized || p.authError === "ERR_TLS_CERT_ALTNAME_INVALID") return { verdict: TRUST_CHECK.TRUSTED_AT_LEVEL_0 };
  if (p.authError && p.authError !== "UNSPECIFIED") return { verdict: TRUST_CHECK.REFUSED_AT_LEVEL_0, authError: p.authError };
  return { verdict: TRUST_CHECK.NOT_ASSESSED, reason: "refused at security level 0 too, with no named reason" };
}

// ── Full Audit for One Port ──────────────────────────────────────────────────

async function auditPort(host, port, config) {
  const probe = await probeTLS(host, port, config);
  const now = new Date();
  const issues = [];

  if (!probe.up) {
    return {
      port,
      service: serviceForPort(port),
      up: false,
      error: probe.error,
      latencyMs: probe.latencyMs,
      severity: SEVERITY.INFO,
      issues: [],
    };
  }

  if (probe.noCert) {
    return {
      port,
      service: serviceForPort(port),
      up: true,
      error: "TLS handshake succeeded but no certificate presented",
      latencyMs: probe.latencyMs,
      severity: SEVERITY.HIGH,
      issues: [{
        severity: SEVERITY.HIGH,
        check: "no_certificate",
        detail: "Server completed TLS handshake without presenting a certificate",
      }],
    };
  }

  const cert = probe.cert;
  const cipher = probe.cipher;
  const protocol = probe.protocol;

  // ── Certificate Expiry ──────────────────────────────────────────────────
  const validTo = new Date(cert.valid_to);
  const validFrom = new Date(cert.valid_from);
  const daysToExpiry = Math.ceil((validTo - now) / 86_400_000);
  const expired = now > validTo;
  const notYetValid = now < validFrom;

  if (expired) {
    issues.push({
      severity: SEVERITY.CRITICAL,
      check: "cert_expired",
      detail: `Certificate expired ${Math.abs(daysToExpiry)} days ago (${cert.valid_to})`,
    });
  } else if (daysToExpiry <= config.expiryCriticalDays) {
    issues.push({
      severity: SEVERITY.CRITICAL,
      check: "cert_expiring_critical",
      detail: `Certificate expires in ${daysToExpiry} days (${cert.valid_to})`,
    });
  } else if (daysToExpiry <= config.expiryWarnDays) {
    issues.push({
      severity: SEVERITY.MEDIUM,
      check: "cert_expiring_soon",
      detail: `Certificate expires in ${daysToExpiry} days (${cert.valid_to})`,
    });
  }

  if (notYetValid) {
    issues.push({
      severity: SEVERITY.HIGH,
      check: "cert_not_yet_valid",
      detail: `Certificate not valid until ${cert.valid_from}`,
    });
  }

  // ── Self-Signed Detection ──────────────────────────────────────────────
  const isSelfSigned =
    cert.subject?.CN === cert.issuer?.CN &&
    cert.subject?.O === cert.issuer?.O &&
    cert.fingerprint256 === cert.issuerCertificate?.fingerprint256;

  const selfSignedIssue = isSelfSigned
    ? { severity: SEVERITY.HIGH, check: "self_signed", detail: "Certificate is self-signed — not trusted by clients" }
    : null;
  if (selfSignedIssue) issues.push(selfSignedIssue);

  // ── Hostname Mismatch ──────────────────────────────────────────────────
  const hostnameValid = validateHostname(cert, host);
  if (!hostnameValid) {
    const certNames = getAllNames(cert).join(", ");
    // 0.2.57: graded by the target's form. Scanned by ADDRESS, a certificate that names DNS names only cannot match —
    // a true finding (a client connecting by address sees the mismatch), kept, but LOW: it is expected wherever the
    // service is reached by name. LOW, never INFO — the grading table drops `info`, which would hide it from every
    // reader. HIGH stays HIGH for a DNS-name target the certificate does not name, a certificate naming a DIFFERENT
    // address, and one naming no SAN at all.
    const dnsSans = extractSANs(cert, "DNS");
    const ipSans = extractSANs(cert, "IP");
    const byAddress = isIP(host) !== 0 && dnsSans.length > 0 && ipSans.length === 0;
    // A certificate with NO subjectAltName names no host a modern (RFC 6125) client checks — the CN is ignored — so
    // "does not match certificate names: <CN>" told the reader a usable name was present and merely differed. HIGH,
    // with that said (0.2.57, before this text had any prior identity in a delta).
    const noSan = dnsSans.length === 0 && ipSans.length === 0;
    issues.push(noSan
      ? {
        severity: SEVERITY.HIGH,
        check: "hostname_mismatch",
        detail: `Hostname "${host}": the certificate carries no subjectAltName — modern clients reject it for any name `
          + (cert.subject?.CN ? `(CN ${cert.subject.CN} is not checked)` : "(and it carries no CN either)"),
      }
      : byAddress
      ? {
        severity: SEVERITY.LOW,
        check: "hostname_mismatch",
        detail: `Hostname "${host}" does not match certificate names: ${certNames} — the certificate names DNS names only `
          + `(${dnsSans.join(", ")}); a client connecting by address sees a name mismatch, expected where the service is `
          + "reached by name",
      }
      : {
        severity: SEVERITY.HIGH,
        check: "hostname_mismatch",
        detail: `Hostname "${host}" does not match certificate names: ${certNames}`,
      });
  }

  // ── Wildcard Sprawl ────────────────────────────────────────────────────
  const allNames = getAllNames(cert);
  const wildcardNames = allNames.filter((n) => n.startsWith("*."));
  if (wildcardNames.length > 0) {
    issues.push({
      severity: SEVERITY.LOW,
      check: "wildcard_cert",
      detail: `Wildcard certificate in use: ${wildcardNames.join(", ")}`,
    });
  }

  // ── Signature Algorithm ────────────────────────────────────────────────
  // Read from the DER (signatureAlgorithmOf, above). A weak algorithm on a SELF-SIGNED leaf is not graded — the leaf is
  // its own anchor, so no client verifies that signature (option B, ruled) — and the self_signed finding says which
  // algorithm and why, so the skip is visible; the algorithm is recorded either way.
  const sigAlg = signatureAlgorithmOf(cert);
  const sigStrength = signatureStrengthOf(sigAlg);
  if (sigAlg && WEAK_SIG_ALGORITHMS.test(sigAlg)) {
    if (selfSignedIssue) {
      selfSignedIssue.detail += `; signed with ${sigAlg} — not graded on a self-signed certificate, whose signature no `
        + "client verifies (pin it by fingerprint)";
    } else {
      issues.push({
        severity: SEVERITY.HIGH,
        check: "weak_signature",
        detail: `Weak signature algorithm: ${sigAlg}`,
      });
    }
  }

  // ── Key Strength ───────────────────────────────────────────────────────
  const keyAnalysis = analyzeKeyStrength(cert, config);
  issues.push(...keyAnalysis.issues);

  // ── Negotiated Cipher ──────────────────────────────────────────────────
  const isWeakCipher = WEAK_CIPHER_FRAGMENTS.some((w) =>
    cipher.name.toUpperCase().includes(w.toUpperCase())
  );

  if (isWeakCipher) {
    issues.push({
      severity: SEVERITY.HIGH,
      check: "weak_cipher",
      detail: `Weak cipher negotiated: ${cipher.name}`,
    });
  }

  // Forward secrecy check. 0.2.57: TLS 1.3 by the PROTOCOL — every TLS 1.3 suite is ephemeral by construction, and
  // its name (TLS_AES_256_GCM_SHA384) carries neither ECDHE nor DHE, so the name test called every TLS 1.3 server
  // "no forward secrecy". Below TLS 1.3, the cipher name as before.
  const hasForwardSecrecy = protocol === "TLSv1.3" || /ECDHE|DHE/i.test(cipher.name);
  if (!hasForwardSecrecy) {
    issues.push({
      severity: SEVERITY.MEDIUM,
      check: "no_forward_secrecy",
      detail: `Cipher ${cipher.name} does not provide forward secrecy (no ECDHE/DHE)`,
    });
  }

  // ── Protocol Version ───────────────────────────────────────────────────
  if (DEPRECATED_PROTOCOLS.has(protocol)) {
    issues.push({
      severity: protocol === "SSLv2" || protocol === "SSLv3" ? SEVERITY.CRITICAL : SEVERITY.HIGH,
      check: "deprecated_protocol",
      detail: `Insecure protocol negotiated: ${protocol}`,
    });
  }

  if (protocol !== "TLSv1.3") {
    issues.push({
      severity: SEVERITY.INFO,
      check: "not_tls13",
      detail: `Negotiated ${protocol} — TLSv1.3 preferred for best security`,
    });
  }

  // ── Chain Analysis ─────────────────────────────────────────────────────
  const chainAnalysis = analyzeChain(cert, now);
  issues.push(...chainAnalysis.issues);

  // ── Node.js authorization check (CA trust store validation) ────────────
  // 0.2.57: NOT on a name mismatch alone. With a chain the CA store VERIFIED and only the name wrong, Node reports
  // authorized=false with authorizationError ERR_TLS_CERT_ALTNAME_INVALID (measured: the same CA-signed certificate
  // reads authorized=true once its IP SAN matches the target), and this said the store distrusted a chain it trusted.
  // hostname_mismatch carries that fact. Keyed on the EXACT code: a chain that fails reports its own code, so an
  // untrusted chain with a wrong name keeps this finding beside the mismatch.
  //
  // 1.3.0 build 5 (the architect seat's ruling): Node reports UNSPECIFIED for a verify error outside its named table —
  // measured for a 1024-bit leaf key and for a SHA-1 signature under a CA the store DOES hold, both refused by the
  // verifier's policy. "Not trusted by system CA store" would name a cause that is false there, so UNSPECIFIED states the
  // fact and no cause; where this certificate carries a graded weak key or signature, it points at that grade (a pointer,
  // not a causal claim — the refusal's cause is not measured here). Named codes keep their wording.
  let trustCheck = null;
  if (!probe.authorized && !isSelfSigned && probe.authError !== "ERR_TLS_CERT_ALTNAME_INVALID") {
    const weakGrade = issues.some((i) => ["weak_rsa_key", "weak_ec_key", "weak_signature", "chain_weak_signature"].includes(i.check));
    // EE 2.0.0 / Community 1.0.0, 4(c): the second look (trustAtLevelZero, above) — only for a refusal with no named reason
    // on a certificate that carries a graded weak key or signature.
    if (probe.authError === "UNSPECIFIED" && weakGrade) trustCheck = await trustAtLevelZero(host, port, config);
    if (trustCheck?.verdict !== TRUST_CHECK.TRUSTED_AT_LEVEL_0) {
      issues.push({
        severity: SEVERITY.MEDIUM,
        check: "ca_not_trusted",
        detail: trustCheck?.verdict === TRUST_CHECK.REFUSED_AT_LEVEL_0
          ? `Certificate not trusted by system CA store: ${trustCheck.authError} (named by a second handshake at OpenSSL `
            + "security level 0, after this runtime's verifier refused the chain with no named reason)"
          : probe.authError === "UNSPECIFIED"
            ? "Certificate chain refused by this runtime's verifier — Node reports no named reason (UNSPECIFIED)"
              + (weakGrade ? "; the graded weak key / signature on this certificate is the actionable finding" : "")
            : `Certificate not trusted by system CA store: ${probe.authError || "unknown reason"}`,
      });
    }
  }

  // ── Compute Overall Severity ───────────────────────────────────────────
  let severity = SEVERITY.PASS;
  for (const issue of issues) {
    if (SEVERITY_RANK[issue.severity] > SEVERITY_RANK[severity]) {
      severity = issue.severity;
    }
  }

  return {
    port,
    service: serviceForPort(port),
    up: true,
    latencyMs: probe.latencyMs,
    severity,
    certificate: {
      subject: cert.subject,
      issuer: cert.issuer,
      validFrom: cert.valid_from,
      validTo: cert.valid_to,
      daysToExpiry,
      expired,
      notYetValid,
      selfSigned: isSelfSigned,
      hostnameValid,
      names: allNames,
      signatureAlgorithm: sigAlg ?? "not reported",
      signatureStrength: sigStrength,
      keyType: keyAnalysis.keyInfo.type,
      keyBits: keyAnalysis.keyInfo.bits,
      keyStrength: keyAnalysis.keyInfo.strength,
      fingerprint256: cert.fingerprint256,
      serialNumber: cert.serialNumber,
    },
    chain: {
      depth: chainAnalysis.depth,
      entries: chainAnalysis.chain,
    },
    negotiation: {
      protocol,
      cipher: cipher.name,
      cipherVersion: cipher.version,
      forwardSecrecy: hasForwardSecrecy,
      isWeakCipher,
    },
    authorized: probe.authorized,
    authError: probe.authError,
    ...(trustCheck ? { trustCheck } : {}),
    issues,
  };
}

// ── EVERY PORT AT ONCE (G-76; EE VERDICT-v432 Q1 (a), R2) ────
// Through CE 1.2.0 run() audited its ports one after another, so each port that accepted nothing cost one handshake timer:
// on a host that drops four of the ten, 32 s, and the manager's 30 s plugin timer took the whole result — the certificate
// rows of the port that DID answer with it (measured, Z/g76-measure-v365). Audited at once, the run costs about its slowest
// port: one handshake timer (TLS_AUDIT_TIMEOUT_MS, 8 s by default), two when the level-0 second look runs. That bound was
// MEASURED AGAINST A PEER THAT ACCEPTS THE CONNECTION AT ONCE (a silent peer and three dripping ones all ended at 8.0 s,
// Z/g76-g3-drip-v365); a peer that answers the SYN late and then stalls is not measured.
// Results come back in PORT order (Promise.all's order, never the order the audits finish), and one port's throw becomes that
// port's failed record with a CODE (safeCode, utils/target_http.mjs) — never the error's text, and never another port's loss.
export function auditPorts(host, ports, config, audit = auditPort) {
  return Promise.all(ports.map((port) => Promise.resolve()
    .then(() => audit(host, port, config))
    .catch((err) => ({ port, up: false, error: safeCode(err?.code) }))));
}

// ── A handshake error is a CODE at its source (EE VERDICT-v467 R2; B8 / v408 C5) ────
// Through Community 1.2.0 a failed port's `error` was err.code, else err.message: TEXT FROM OUTSIDE THE PROCESS (OpenSSL's
// own text carries its source paths), which then rode failedPorts, today's gap-row title, the info row and
// trustCheck.reason into what an MCP client reads. Now it is the code when it has 040's shape, else EOTHER. The shape is
// 040's own, not the waist's (`safeCode`): OpenSSL names 11 of the 39 codes measured on Node 24.22.3 with a "/"
// (ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE), and collapsing them would take the alert's name out of a shipped row. At most
// 64 characters (1 + 63), by arithmetic; the longest measured is 45. Measured on Node 24.22.3: over 271 target behaviours no socket error
// lacked a code, so the EOTHER arm is defence against another runtime, not a reading of this one; a target selects among
// the codes and supplies none of their bytes. The code a runtime gives is its OpenSSL's spelling, so a Node/OpenSSL
// change can change a gap row's code with no scanner change.
const TLS_CODE_SHAPE = /^[A-Z][A-Z0-9_/]{0,63}$/;
export const tlsErrorCode = (e) => (typeof e?.code === "string" && TLS_CODE_SHAPE.test(e.code) ? e.code : "EOTHER");

// ── The one spelling 040 resolves its own handshake timer with, and the code a gap row prints for it ────
// A failed port's `error` is a code in 040's shape (tlsErrorCode), EOTHER, a per-port throw's safeCode (auditPorts), or
// this fixed string — never a code by construction. A row built for a port the port scanner did not probe (below) prints a
// CODE ONLY: this string is the one declared case, read as the code the HTTP waist gives its own timer, ETIMEDOUT
// (architect VERDICT-v408 Q4); every value the source writes passes through as written (VERDICT-v467 R2, so the row and
// the info row name one failure the same way); anything else — a message, an array, an object — reads EOTHER.
export const TLS_HANDSHAKE_TIMEOUT = "TLS handshake timeout";
export function tlsFailureCode(error) {
  if (error === TLS_HANDSHAKE_TIMEOUT) return "ETIMEDOUT";
  return typeof error === "string" && TLS_CODE_SHAPE.test(error) ? error : "EOTHER";
}

// ── A certificate audit that did not happen is SAID, where the reader looks ────
// Through CE 0.2.55 a failed handshake reached only the INFO `tls-not-responding` service row,
// which the report loader never shapes. EE 1.1.0 build 6's Gate-2 run had 443 OPEN per the port
// scanner, and 040's handshake there was RESET (`ECONNRESET`): `totalIssues 0`, `overallSeverity:
// "pass"`. The executive report said nothing about a certificate audit that never happened.
//
// ⚠️ KEYED ON WHAT THE PORT SCANNER SAW, NOT ON THE ERROR. The test estate's router answers
// ENETDOWN on 993/995 in every run since 0.34.0, and the port scanner reads the same, so those ports
// were never open. A rule keyed on "any error but ECONNREFUSED" would have put a gap on every scan
// (measured over the evidence tree before this was written).
//   · WITH port-scanner evidence (`context.tcpOpen` is a Set AND 003 ran): a failed port is a gap iff
//     003 saw it open — with ANY error, a refusal included, since it was open moments earlier.
//   · WITHOUT it (a direct call, or 003 not measured): every failure except ECONNREFUSED is a gap,
//     restricted to the NAMED port when the call names one. It is stated as `openness: 'unknown'`.
// The gap is a FINDING in `result.findings`, the container the loader reads, flagged
// `details.evidenceGap`: it is shown AS a gap and excluded from the finding count. The INFO row stays.
export function tlsCoverageGap(failedPorts, context, namedPort) {
  const failed = Array.isArray(failedPorts) ? failedPorts : [];
  const tcpOpen = context?.tcpOpen instanceof Set ? context.tcpOpen : null;
  const scannerRan = context?.pluginRunStatus instanceof Map && context.pluginRunStatus.get("003") === "ran";
  const evidence = tcpOpen !== null && scannerRan;
  const named = Number(namedPort) > 0 ? Number(namedPort) : null;
  const gaps = evidence
    ? failed.filter((f) => tcpOpen.has(Number(f.port)))
    : failed.filter((f) => f.error !== "ECONNREFUSED" && (named === null || Number(f.port) === named));
  if (gaps.length === 0) return null;
  const list = gaps.map((f) => `${f.port} (${f.error})`).join(", ");
  return {
    severity: SEVERITY.INFO,
    check: "tls_audit_incomplete",
    title: `[COVERAGE GAP] TLS certificate audit could not complete on ${list}`,
    detail: evidence
      ? `The port scanner saw ${gaps.length === 1 ? "this port" : "these ports"} open, and the TLS handshake failed: ` +
        "the certificate, chain, cipher and protocol checks did not run there. This is not a pass."
      : "The TLS handshake failed, and this run holds no port-scanner evidence of whether the port was open: " +
        "the certificate, chain, cipher and protocol checks did not run there. This is not a pass.",
    port: gaps.length === 1 ? Number(gaps[0].port) : null,
    details: {
      evidenceGap: true,
      // G-72 (RULINGS-v396 C1): DECLARED gap-only. This row states the ports whose handshake failed and the error each
      // gave, so the reports list it and leave it out of their counts; a gap marker alone would leave it counted. Stated
      // limit (v396 §3): an error code a reader takes as posture (a protocol refusal) is listed here, not counted.
      gapOnly: true,
      openness: evidence ? "open-per-port-scanner" : "unknown",
      failedPorts: gaps,
    },
  };
}

// ── A TLS PORT THE PORT SCANNER DID NOT PROBE has no port-scanner evidence (G-71 F-040; RULINGS-v402 §4 (b)/(c),
// VERDICT-v408 §4) ────
// 040 probes 636, 853, 8883 and 9443, which the default sweep never does. With 003 ran, tlsCoverageGap asks only whether
// the port was in ctx.tcpOpen, so a reset or a timeout on such a port wrote nothing and `report --since` read the port's
// baseline rows as RESOLVED (measured: a real iptables drop on 8883, 3 RESOLVED). The rule, in C1's order:
//   1. the port is in ctx.tcpOpen                        -> tlsCoverageGap's rule and row, unchanged (any producer may
//                                                           have put it there, so tcpOpen is asked FIRST);
//   2. else not in ctx.tcpProbed, 003 ran, not REFUSED   -> ONE row for that port (this function);
//   3. else                                              -> no gap (a port 003 probed and recorded closed or filtered —
//                                                           the estate's ENETDOWN 993/995 — is not one).
// ctx.tcpProbed is 003's open ∪ closed ∪ filtered, set by the manager where it takes 003's lists. ABSENCE IS A STATE: no
// Set (or 003 not "ran", or no tcpOpen Set) returns no row, and run() writes today's output. A refusal is 040's own
// measurement that nothing listens (RULINGS-v402 Q2), so it stays RESOLVED. Each row is PORT-SCOPED by its class
// (`isPortScopedGap` in scan_delta.mjs holds rows on that port only) and prints the port and a code — never err.message.
// Stated limit (VERDICT-v408 Q3): the port key holds every producer's rows on that port, either transport.
export function tlsUnprobedPortGaps(failedPorts, context) {
  const failed = Array.isArray(failedPorts) ? failedPorts : [];
  const tcpOpen = context?.tcpOpen instanceof Set ? context.tcpOpen : null;
  const tcpProbed = context?.tcpProbed instanceof Set ? context.tcpProbed : null;
  const scannerRan = context?.pluginRunStatus instanceof Map && context.pluginRunStatus.get("003") === "ran";
  if (!scannerRan || tcpOpen === null || tcpProbed === null) return [];
  return failed
    .filter((f) => Number.isInteger(Number(f?.port)) && Number(f.port) > 0)
    .filter((f) => !tcpOpen.has(Number(f.port)) && !tcpProbed.has(Number(f.port)) && f.error !== "ECONNREFUSED")
    .map((f) => {
      const port = Number(f.port);
      const code = tlsFailureCode(f.error);
      return {
        severity: SEVERITY.INFO,
        check: "tls_audit_incomplete",
        title: `[COVERAGE GAP] TLS certificate audit could not complete on ${port} (${code})`,
        detail: "The port scanner did not probe this port, and the TLS handshake did not complete there: the certificate, " +
          "chain, cipher and protocol checks did not run. This is not a pass.",
        port,
        details: {
          evidenceGap: true,
          gapOnly: true,
          gapClass: UNPROBED_PORT_GAP_CLASS,
          openness: "not-probed-by-port-scanner",
          code,
        },
      };
    });
}

// ── Why a run that did not return was not tested (G-76; EE VERDICT-v432 Q2) ────
// The manager's envelope, in the manager's order (a timeout wins over an error, an error over a gate skip):
//   · timedOut   -> the manager's own words, "timed out after N ms", rebuilt from its template; text outside it is dropped;
//   · error      -> safeCode over the envelope's message: printed only when the whole of it is code-shaped, else EOTHER;
//   · skipped    -> the manager's own default for a gate skip (its envelope carries no reason);
//   · otherwise  -> nothing came back.
function notTestedReason(result) {
  if (result?.timedOut === true) {
    const m = /\btimed out after (\d+)ms$/.exec(String(result.error ?? ""));
    return m ? `timed out after ${m[1]}ms` : "timed out";
  }
  if (result?.error != null && result.error !== "") return `the audit failed (${safeCode(result.error)})`;
  if (result?.skipped === true) return "skipped by plugin gate";
  return "no result was returned";
}

// ── Plugin Export ─────────────────────────────────────────────────────────────

export default {
  id: "040",
  name: "TLS Certificate & Cipher Auditor",
  description:
    "Audits TLS certificates for expiry, chain integrity, self-signed status, " +
    "hostname mismatch, weak ciphers, deprecated protocols, key strength, and " +
    "forward secrecy. Scans all common TLS ports.",
  priority: 450,
  tier: "community",
  protocols: ["tcp"],
  ports: [443, 465, 587, 636, 853, 993, 995, 8443, 8883, 9443],
  // single invocation: run() audits this.ports itself, all at once (auditPorts), so failed
  // ports can be rolled up into one INFO instead of N per-port empty placeholders.
  runStrategy: "single",

  requirements: {
    host: "up",
  },

  // ── Pre-flight ──────────────────────────────────────────────────────────
  preflight() {
    return { ready: true };
  },

  // ── Main Execution ──────────────────────────────────────────────────────
  async run(host, port, opts = {}) {
    const config = loadConfig(opts);
    const startTime = Date.now();

    // Determine which ports to scan
    // If a specific port was passed, use it. Otherwise scan all known TLS ports.
    const portsToScan = port
      ? [port]
      : this.ports;

    const results = await auditPorts(host, portsToScan, config);

    // Filter to only ports that responded
    const activeResults = results.filter((r) => r.up);
    const failedPorts = results.filter((r) => !r.up).map((r) => ({
      port: r.port,
      error: r.error,
    }));

    // Overall severity across all ports
    let overallSeverity = SEVERITY.PASS;
    for (const r of activeResults) {
      if (SEVERITY_RANK[r.severity] > SEVERITY_RANK[overallSeverity]) {
        overallSeverity = r.severity;
      }
    }

    // Summary
    const allIssues = activeResults.flatMap((r) => r.issues);
    const summary = {
      portsScanned: portsToScan.length,
      portsActive: activeResults.length,
      totalIssues: allIssues.length,
      critical: allIssues.filter((i) => i.severity === SEVERITY.CRITICAL).length,
      high:     allIssues.filter((i) => i.severity === SEVERITY.HIGH).length,
      medium:   allIssues.filter((i) => i.severity === SEVERITY.MEDIUM).length,
      low:      allIssues.filter((i) => i.severity === SEVERITY.LOW).length,
      info:     allIssues.filter((i) => i.severity === SEVERITY.INFO).length,
    };

    const coverageGap = tlsCoverageGap(failedPorts, opts.context, port);
    const gapRows = [...(coverageGap ? [coverageGap] : []), ...tlsUnprobedPortGaps(failedPorts, opts.context)];

    return {
      up: activeResults.length > 0,
      audit_type: "tls_certificate",
      host,
      overallSeverity,
      duration_ms: Date.now() - startTime,
      summary,
      portResults: activeResults,
      failedPorts,
      ...(gapRows.length > 0 ? { findings: gapRows } : {}),
    };
  },

  // ── Conclude ────────────────────────────────────────────────────────────
  conclude({ result, host }) {
    const portResults = Array.isArray(result?.portResults) ? result.portResults : [];
    const failedPorts = Array.isArray(result?.failedPorts) ? result.failedPorts : [];

    // G-76 (EE VERDICT-v432 Q2, R5): run() returns one record per port it scanned, so neither array means run() did NOT
    // return. Through CE 1.2.0 this branch stated that no TLS service was found — a sentence with no true case, written over
    // a live certificate (Z/g76-measure-v365). It is a NOT TESTED row now, and like the row it replaces it names no port.
    if (portResults.length === 0 && failedPorts.length === 0) {
      return [{
        protocol: "tcp",
        service: "tls",
        status: "not-tested",
        severity: SEVERITY.INFO,
        info: `TLS certificate audit (040) not tested: ${notTestedReason(result)}`,
        source: "tls-cert-auditor",
      }];
    }

    const items = [];

    for (const pr of portResults) {
      // Compute status label
      let status;
      if (pr.certificate.expired) {
        status = "expired";
      } else if (pr.certificate.daysToExpiry <= 7) {
        status = "expiring-critical";
      } else if (pr.certificate.daysToExpiry <= 30) {
        status = "expiring-soon";
      } else {
        status = "valid";
      }

      // Actionable issues (skip PASS and INFO), each with its OWN severity and check — 1.3.0 (s1): the shared
      // service-flag table grades one finding per issue, and a detail string alone left only the port's roll-up.
      const actionableIssues = pr.issues
        .filter((i) => i.severity !== SEVERITY.PASS && i.severity !== SEVERITY.INFO)
        .map((i) => ({ severity: i.severity, check: i.check, detail: i.detail }));
      // The roll-up is DERIVED from the issues carried here, never copied from the port result: a second copy of a datum
      // is a copy that can disagree. Null when nothing is actionable.
      const rollUp = [SEVERITY.CRITICAL, SEVERITY.HIGH, SEVERITY.MEDIUM, SEVERITY.LOW]
        .find((sev) => actionableIssues.some((i) => i.severity === sev)) ?? null;

      // 1.3.0: the audit travels under `certAudit`, never in identity. This record wrote program "TLS" and the
      // NEGOTIATED protocol as the service version, and once the concluder reached it, that version would have
      // filled the blank on the TLS scanner's authoritative record.
      items.push({
        port: pr.port,
        protocol: "tcp",
        service: pr.service,
        status: "open",
        info: [
          status,
          `${pr.certificate.daysToExpiry}d remaining`,
          pr.negotiation.cipher,
          pr.negotiation.forwardSecrecy ? "FS" : "no-FS",
          pr.certificate.selfSigned ? "self-signed" : null,
          pr.certificate.hostnameValid ? null : "hostname-mismatch",
        ].filter(Boolean).join(" | "),
        certAudit: {
          severity: rollUp,
          certStatus: status,
          negotiatedProtocol: pr.negotiation.protocol,
          issues: actionableIssues,
          details: {
            subject: pr.certificate.subject,
            issuer: pr.certificate.issuer,
            names: pr.certificate.names,
            validFrom: pr.certificate.validFrom,
            validTo: pr.certificate.validTo,
            signatureAlgorithm: pr.certificate.signatureAlgorithm,
            signatureStrength: pr.certificate.signatureStrength,
            keyType: pr.certificate.keyType,
            keyBits: pr.certificate.keyBits,
            keyStrength: pr.certificate.keyStrength,
            chainDepth: pr.chain.depth,
            authorized: pr.authorized,
            ...(pr.trustCheck ? { trustCheck: pr.trustCheck } : {}),
          },
        },
        // ZDE: fingerprints and serial numbers stay in-process.
        // Conclude emits only classifications and metadata.
        source: "tls-cert-auditor",
        authoritative: false,  // Defer to built-in TLS scanner for port authority
      });
    }

    if (failedPorts.length > 0) {
      const probedTotal = portResults.length + failedPorts.length;
      items.push({
        port: 0,
        protocol: "tcp",
        service: "tls",
        status: "tls-not-responding",
        severity: SEVERITY.INFO,
        info: `${failedPorts.length}/${probedTotal} TLS ports did not respond (${failedPorts.map((f) => `${f.port}: ${f.error}`).join(", ")})`,
        issues: [],
        details: {
          failedPorts,
          activePorts: portResults.map((pr) => pr.port),
        },
        source: "tls-cert-auditor",
        authoritative: false,
      });
    }

    return items;
  },

  // Empty = don't steal authority from built-in scanner
  authoritativePorts: new Set(),
};
