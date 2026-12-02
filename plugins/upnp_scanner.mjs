// plugins/upnp_scanner.mjs
// Enhanced UPnP Scanner — discovers UPnP devices/services in the subnet with comprehensive SSDP analysis
// Performs active M-SEARCH queries, detailed header analysis, and improved error handling
// Filters results to include only devices matching the target host IP by default.
// Set UPNP_INCLUDE_NON_MATCHED=1 to keep all discovered devices.

import upnp from 'node-upnp-utils';
import dgram from 'node:dgram';
import net from 'node:net';
import xml2js from 'xml2js';
import { isPrivateLike, canonicalIp } from '../utils/net_validation.mjs';
import { targetAddressFor, notLocalReason } from '../utils/scan_pin.mjs';
import { redactLocation } from '../utils/cookie_redaction.mjs';
import { requestTarget, safeCode } from '../utils/target_http.mjs';

const DEBUG = /^(1|true|yes|on)$/i.test(String(process.env.DEBUG_MODE || process.env.UPNP_DEBUG || ""));
function dlog(...a) { if (DEBUG) console.log("[upnp-scanner]", ...a); }
// A device's LOCATION as 028 WRITES it — row, banner, analysis, debug line — never as it fetches it: its userinfo is a
// credential and its query can carry one (1.2.1, VERDICT-v480 G71; the same redactor as 006's banner).
const shownLocation = (location) => (location ? redactLocation(location) : location);

// Active M-SEARCH targets for comprehensive discovery
const SEARCH_TARGETS = [
  'ssdp:all',
  'upnp:rootdevice',
  'urn:schemas-upnp-org:device:MediaRenderer:1',
  'urn:schemas-upnp-org:device:MediaServer:1',
  'urn:schemas-upnp-org:service:ContentDirectory:1',
  'urn:schemas-upnp-org:service:ConnectionManager:1',
  'urn:schemas-wifialliance-org:device:WFADevice:1'
];

// ⚠️ node-upnp-utils' discover() takes its window as `wait`, in WHOLE SECONDS from 1 to 120 (default 5),
// and reads no other key for it (lib/upnp-utils.js, discover: `const sec = params.wait || 5`). Through
// CE 0.2.54 this passed `timeout` in milliseconds, which the library never read: every one of the seven
// searches waited the 5 s default whatever NSA_UPNP_TIMEOUT_MS said, a scan cost ~39 s — over the 30 s
// plugin default on every network scan in the evidence — and the pack recorded a `timeout` window that
// was never applied. The fake the unit tests used accepted any key, which is how it survived.
// A window that is not a positive number falls back to the 15 s default rather than reaching the
// library as NaN, which it rejects — and a rejected search is swallowed below as zero devices.
export const DEFAULT_UPNP_WINDOW_MS = 15000;
export function perTargetWaitSec(windowMs) {
  const ms = Number.isFinite(windowMs) && windowMs > 0 ? windowMs : DEFAULT_UPNP_WINDOW_MS;
  return Math.min(120, Math.max(1, Math.round(ms / SEARCH_TARGETS.length / 1000)));
}
// The M-SEARCH MX header tells devices how long they may take to answer; the library's default is 3 s.
// An MX longer than the wait loses every device that answers after the window closes, so it sits
// INSIDE the window, leaving a second for the description fetch each answer starts.
export function perTargetMx(waitSec) {
  return Math.max(1, waitSec - 1);
}

// ⚠️ THE LIBRARY'S PACKET HANDLER CAN REJECT, AND NOTHING CATCHES IT (EE 1.1.0 build 6, Gate 2).
// node-upnp-utils 1.0.3 — the latest published — calls its async `_receivePacket` from the socket handler
// without a catch, so any rejection is unhandled and ends the WHOLE process. Two ways, both measured on the
// real library: (1) an answer whose description fetch is still in flight when the NEXT search's
// `startDiscovery()` resets the device table reads an entry that no longer exists
// (`SyntaxError: "undefined" is not valid JSON`) — the shorter per-search wait made that likely; (2) an
// answer with no LOCATION, or one that is not a URL (`TypeError: Invalid URL`) — one misbehaving device on
// the LAN, in every release. The guard catches the rejection on the module's single instance, once, and
// COUNTS it by error, and the plugin reports the count and warns. MEASURED, not assumed: the library lists a
// device the moment its answer arrives, BEFORE it fetches the description, so a caught answer is still in
// its search's result — what fails is the library's own description, which 028 does not depend on: it
// fetches the description of every device it reports itself. The original is called SYNCHRONOUSLY, so the
// device is listed exactly when it would have been; only its promise is caught.
//
// 1.3.0 lane 2 (R2): the same wrapper also refuses a NOTIFY whose LOCATION names a host other than the
// device that sent it. The library fetches the LOCATION of every NOTIFY it keeps with NO host check (its
// M-SEARCH-answer path does check), so any device on the segment could point it at loopback, cloud
// metadata or a third host. Such a NOTIFY is dropped before the library sees it, and COUNTED
// (refusedAnnouncements), never silently. The decision is taken on the LIBRARY'S OWN PARSE of the packet
// (`_parseSdpResponseHeader`, the same start-line test) — a parser of our own disagreed with it on a
// repeated LOCATION (it keeps the last), a space before the colon and a `NOTIFYX` start line. Should that
// parser ever be missing, every NOTIFY is refused: the check fails closed.
const RECEIVE_GUARD = Symbol.for('nsauditor.upnp.receivePacketGuard');
const DROPPED = Symbol.for('nsauditor.upnp.droppedResponses');
const REFUSED = Symbol.for('nsauditor.upnp.refusedAnnouncements');
export function guardReceivePacket(upnp) {
  if (!upnp || typeof upnp._receivePacket !== 'function' || upnp[RECEIVE_GUARD]) return upnp;
  const original = upnp._receivePacket;
  upnp[DROPPED] = {};
  upnp[REFUSED] = 0;
  const count = (err) => {
    const name = err?.name || 'Error';
    upnp[DROPPED][name] = (upnp[DROPPED][name] ?? 0) + 1;
  };
  upnp._receivePacket = function guardedReceivePacket(...args) {
    const [buffer, rinfo] = args;
    if (refuseAnnouncement(upnp, buffer, rinfo)) {
      upnp[REFUSED] += 1;
      return Promise.resolve();
    }
    let p;
    try { p = original.apply(this, args); } catch (err) { count(err); return Promise.resolve(); }
    return Promise.resolve(p).catch(count);
  };
  upnp[RECEIVE_GUARD] = true;
  return upnp;
}
/** Whether the library would fetch this packet's LOCATION as a NOTIFY, from a host other than the sender. */
function refuseAnnouncement(upnp, buffer, rinfo) {
  const text = Buffer.isBuffer(buffer) ? buffer.toString('utf8') : String(buffer ?? '');
  if (/^M-SEARCH/.test(text)) return false; // the library ignores these
  if (typeof upnp._parseSdpResponseHeader !== 'function') return /^NOTIFY/.test(text);
  let headers;
  try { headers = upnp._parseSdpResponseHeader(text); } catch { return /^NOTIFY/.test(text); }
  if (!headers || !headers.USN || !/^NOTIFY/.test(String(headers['$']))) return false;
  const loc = headers.LOCATION;
  // The HOST-ONLY predicate (EE RULINGS-v495 2): what the library fetches is decided on the host alone, so a same-host
  // announcement whose LOCATION carries credentials still passes here, and the library fetches it itself (G-20).
  return loc !== undefined && !descriptionHostAllowed(loc, rinfo?.address);
}

/** Library errors caught so far on this instance, by error name. */
export function droppedResponses(upnp) {
  return { ...(upnp?.[DROPPED] ?? {}) };
}
/** NOTIFY announcements refused so far on this instance: their LOCATION named a host other than the sender. */
export function refusedAnnouncements(upnp) {
  return upnp?.[REFUSED] ?? 0;
}

/** The answering address in the form descriptionHostAllowed compares: canonical, an IPv4-mapped address dotted. */
function canonicalAnswering(answeringAddress) {
  const from = canonicalIp(answeringAddress);
  return from ? from.replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1') : null;
}

/**
 * Whether a description URL a UPnP device advertised names the device that answered: http or https, on the address of
 * the device that answered — never another host, a name, or another scheme. The device chooses this URL, not the
 * operator, so a LOCATION aimed at loopback, cloud metadata or a third host is not followed (1.3.0 lane 2, R2). This is
 * the HOST-ONLY check; the announcement guard uses it as it is (EE RULINGS-v495 2).
 * @param {string} location the advertised LOCATION
 * @param {string} answeringAddress the source address of the SSDP answer
 */
export function descriptionHostAllowed(location, answeringAddress) {
  let url;
  try { url = new URL(String(location ?? '')); } catch { return false; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  const host = canonicalIp(url.hostname);
  const from = canonicalAnswering(answeringAddress);
  if (!host || !from) return false;
  return host.toLowerCase() === from.toLowerCase();
}

/**
 * Whether 028 may request a description URL: descriptionHostAllowed, AND none of the shapes the waist's own check throws
 * on (EE RULINGS-v472 U1). The URL is the DEVICE's text, so a TypeError from requestTarget would let one device end the
 * run; each such shape is refused here, before the waist. tests/upnp_scanner_waist.test.mjs derives the list by feeding
 * each shape to both: a scheme other than http or https, an unparsable URL (a port out of range among them), and a URL
 * carrying credentials. Of those, descriptionHostAllowed admits only the last.
 */
export function descriptionUrlAllowed(location, answeringAddress) {
  return descriptionHostAllowed(location, answeringAddress) && !urlShapeRefused(location);
}
function urlShapeRefused(location) {
  let url;
  try { url = new URL(String(location ?? '')); } catch { return true; }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return true;
  return Boolean(url.username || url.password);
}
const droppedBetween = (before, after) => {
  const out = {};
  for (const [k, v] of Object.entries(after)) if (v - (before[k] ?? 0) > 0) out[k] = v - (before[k] ?? 0);
  return out;
};

function ipMatches(target, address) {
  const t = String(target || "").trim();
  const a = String(address || "").trim();
  return t === a;
}

function extractOsFromServer(server) {
  if (!server) return { os: null, version: null };
  const s = String(server).toLowerCase();

  // Check for POSIX
  if (/posix/i.test(s)) {
    return { os: "POSIX", version: null };
  }

  // Check for Linux with version
  const linuxMatch = s.match(/linux\s*\/?\s*([\d.]+)\b/i);
  if (linuxMatch && linuxMatch[1]) {
    return { os: "Linux", version: linuxMatch[1] };
  }

  // Check for Windows
  const windowsMatch = s.match(/windows\s*\/?\s*([\d.]+)\b/i);
  if (windowsMatch && windowsMatch[1]) {
    return { os: "Windows", version: windowsMatch[1] };
  }

  // Check for other OS patterns
  if (/android/i.test(s)) {
    const androidMatch = s.match(/android\s*([\d.]+)/i);
    return { os: "Android", version: androidMatch?.[1] || null };
  }

  if (/darwin|macos|mac\s*os/i.test(s)) {
    const macMatch = s.match(/darwin\s*([\d.]+)|mac\s*os\s*([\d.]+)/i);
    return { os: "macOS", version: macMatch?.[1] || macMatch?.[2] || null };
  }

  return { os: null, version: null };
}

function analyzeSsdpHeaders(headers, rinfo) {
  const analysis = {
    timestamp: new Date().toISOString(),
    sourceIP: rinfo?.address,
    sourcePort: rinfo?.port,
    searchTarget: headers.ST,
    notificationType: headers.NT,
    uniqueServiceName: headers.USN,
    server: headers.SERVER,
    location: shownLocation(headers.LOCATION),
    cacheControl: headers['CACHE-CONTROL'],
    maxAge: null,
    bootId: headers['BOOTID.UPNP.ORG'],
    configId: headers['CONFIGID.UPNP.ORG'],
    date: headers.DATE,
    ext: headers.EXT,
    opt: headers.OPT
  };

  // Extract max-age from cache-control
  if (analysis.cacheControl) {
    const maxAgeMatch = analysis.cacheControl.match(/max-age\s*=\s*(\d+)/i);
    if (maxAgeMatch) {
      analysis.maxAge = parseInt(maxAgeMatch[1], 10);
    }
  }

  return analysis;
}

function extractDeviceInfo(device, deviceXml) {
  const info = {
    friendlyName: null,
    manufacturer: null,
    manufacturerURL: null,
    modelName: null,
    modelNumber: null,
    modelDescription: null,
    serialNumber: null,
    UDN: null,
    deviceType: null,
    services: []
  };

  // Extract from device object if available. Every field is the DEVICE's text, parsed by the library (xml2js,
  // explicitArray:false), so each is taken through deviceText: string or null, never an object (G89, EE RULINGS-v498 S1).
  if (device?.description?.device) {
    const desc = device.description.device;
    info.friendlyName = deviceText(desc.friendlyName);
    info.manufacturer = deviceText(desc.manufacturer);
    info.manufacturerURL = deviceText(desc.manufacturerURL);
    info.modelName = deviceText(desc.modelName);
    info.modelNumber = deviceText(desc.modelNumber);
    info.modelDescription = deviceText(desc.modelDescription);
    info.serialNumber = deviceText(desc.serialNumber);
    info.UDN = deviceText(desc.UDN);
    info.deviceType = deviceText(desc.deviceType);

    // Extract services
    if (desc.serviceList?.service) {
      const services = Array.isArray(desc.serviceList.service) ?
        desc.serviceList.service : [desc.serviceList.service];
      info.services = services.map(svc => ({
        serviceType: deviceText(svc?.serviceType),
        serviceId: deviceText(svc?.serviceId),
        controlURL: deviceText(svc?.controlURL),
        eventSubURL: deviceText(svc?.eventSubURL),
        SCPDURL: deviceText(svc?.SCPDURL)
      }));
    }
  }

  return info;
}

// A device-chosen description value as text (G89, EE RULINGS-v498 S1): the value when it is a string; else, for an object,
// its OWN `_` when that is a string (xml2js's text node for an element that also carries attributes or child elements);
// else null. Measured (EE Z/v402/measure C8, C10): an element holding a child named <toString> parses to an object whose
// own toString is a string, and the template that wrote it into the row threw a TypeError. Nothing but a string or null
// leaves extractDeviceInfo, so nothing device-chosen reaches a later serialiser as an object. A child element NAMED `_`
// reads as text too: xml2js puts it in the same key.
function deviceText(value) {
  if (typeof value === 'string') return value;
  if (value !== null && typeof value === 'object' && Object.prototype.hasOwnProperty.call(value, '_') && typeof value._ === 'string') return value._;
  return null;
}

// 028'S OWN DESCRIPTION REQUEST (EE Z-1 item 5, C-4; RULINGS-v472 U1-U3, RULINGS-v495). It is made only to the
// answering device's own address (descriptionUrlAllowed), through the target HTTP waist (utils/target_http.mjs):
// node:http/https, one request on its own connection, a redirect returned and never followed, `accept-encoding:
// identity` with no reply decoded, a 1 MiB body cap, and ONE deadline of DESCRIPTION_TIMEOUT_MS for the connect, the
// headers and the body. (Under the platform fetch it replaced, the timer was cleared when the headers arrived, so a body
// that stalled was waited on until the device closed the connection.) What this request reads is the description XML 028
// keeps in its banner. The device's friendlyName, manufacturer and model come from node-upnp-utils' OWN description
// fetch, which is NOT on the waist (G-20): the library fetches the LOCATION of an M-SEARCH answer whose host is the
// sender, and of every ssdp:alive announcement the guard above lets through.
//
// THE OUTCOMES. null: no LOCATION, a non-2xx reply, a failed connection, or no headers within the deadline — never a
// gap. DESCRIPTION_REFUSED / DESCRIPTION_SHAPE_REFUSED: no request was made (the LOCATION is on another host; or it is a
// shape the waist refuses). { text }: a 2xx read. { notRead }: a 2xx whose body was not read, the waist's reason —
// a coverage gap. A TypeError from the waist after the check above is 028's own and is not caught here.
export const DESCRIPTION_REFUSED = Symbol('description refused');
export const DESCRIPTION_SHAPE_REFUSED = Symbol('description refused: URL shape');
const DESCRIPTION_TIMEOUT_MS = 3000;
const DESCRIPTION_HEADERS = Object.freeze({ 'user-agent': 'UPnP-Scanner/1.0' });
async function fetchDeviceDescription(location, answeringAddress) {
  if (!location) return null;
  if (!descriptionHostAllowed(location, answeringAddress)) {
    dlog(`Refused device description URL ${shownLocation(location)}: not on the answering device ${answeringAddress}`);
    return DESCRIPTION_REFUSED;
  }
  if (!descriptionUrlAllowed(location, answeringAddress)) {
    dlog(`Refused device description URL ${shownLocation(location)}: not an http or https URL without credentials`);
    return DESCRIPTION_SHAPE_REFUSED;
  }

  let res;
  try {
    res = await requestTarget(location, { method: 'GET', headers: { ...DESCRIPTION_HEADERS }, timeoutMs: DESCRIPTION_TIMEOUT_MS });
  } catch (e) {
    if (e instanceof TypeError) throw e;
    // A code or a fixed text, never an error's message (item 4's rule).
    dlog(e?.name === 'AbortError' ? 'Device description request timed out' : `Device description request failed (${safeCode(e?.code)})`);
    return null;
  }
  if (res.status < 200 || res.status > 299) {
    dlog(`HTTP ${res.status} when fetching ${shownLocation(location)}`);
    return null;
  }
  if (res.notRead) {
    dlog(`Device description reply not read (${res.notRead.reason})`);
    return { notRead: res.notRead };
  }
  return { text: res.text };
}

// The not-read entry (RULINGS-v472 U2, A6; RULINGS-v495 1, 4b): the device by its answering address in the form
// descriptionHostAllowed compared (never the LOCATION's host text), the description's port as an integer (80 or 443 when
// the LOCATION names none), a CONSTANT path label, the method, the waist's reason and its mapped coding tokens.
function notReadEntry(answeringAddress, location, notRead) {
  const url = new URL(String(location));
  return {
    address: canonicalAnswering(answeringAddress),
    port: url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80),
    path: 'device-description',
    method: 'GET',
    reason: notRead.reason,
    ...(Array.isArray(notRead.encoding) ? { encoding: [...notRead.encoding] } : {}),
  };
}
const sameEntry = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// The coverage gap (050's and 010's shape): INFO, `details.evidenceGap`, DECLARED gap-only — it states no posture, so the
// reports list it and leave it out of their counts. ONE row per result, at 1900: with UPNP_INCLUDE_NON_MATCHED a kept
// device can be another host, so no description port is attributed to the scanned host here; each entry names its device.
const GAP_TITLE = '[COVERAGE GAP] UPnP: the body of a device description reply was not read';
const GAP_DETAIL =
  'A device answered a description request with a 2xx reply whose body was not read (a coded reply, a body over the 1 MiB ' +
  'cap, or a body that timed out or failed): its description XML is not in the device row. Devices are still listed from ' +
  'their SSDP answers. This is not a pass.';
function upnpCoverageGap(notRead) {
  return {
    severity: 'info',
    check: 'upnp_description_not_read',
    title: GAP_TITLE,
    detail: GAP_DETAIL,
    port: 1900,
    details: { evidenceGap: true, gapOnly: true, notRead },
  };
}

/** A device's USN base: the part of its USN before `::`. */
const usnBaseOf = (device) => ((device?.headers || {}).USN || '').split('::')[0];
/** A device's identity for de-duplication: its USN base (before ::) and the address it answered from. */
function deviceSignature(device) {
  return `${usnBaseOf(device)}|${device?.address || ''}`;
}

// N200 — WHICH of a device's answers 028 keeps (EE VERDICT-v529 T1 as ruled by VERDICT-v530 R1-R7; the row order O1 and R8
// by VERDICT-v532; the three questions of the design notes by VERDICT-v571 Q1-Q3). A device answers one search with several
// datagrams, one per search target (ST), sharing its USN base. Through CE 1.2.1 the answer that ARRIVED FIRST was kept and
// rows were listed in arrival order, so two scans of an unchanged device could write different rows (EE Z/v412/diag D2).
// Every comparison below is CODE-UNIT order (never localeCompare, never a numeric address), and arrival never decides.
const codeUnit = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
/** The ST a row prints and ranks: the answer's own, or upnp:rootdevice when it carries none (as 1.2.1 wrote it). */
const rowSt = (headers) => headers.ST || 'upnp:rootdevice';
// The rank of an ST, lower first: a device type, a service type, upnp:rootdevice (this exact text), any other form, then the
// non-types (an ST starting `uuid:` or equal to `ssdp:all`, any case). A URN component holding whitespace is malformed and
// ranks as another form, never as a type (VERDICT-v571 Q1). [^:\s] cannot match ':', so each test is linear in the ST's
// length (K14).
const DEVICE_TYPE_RE = /^urn:[^:\s]+:device:[^:\s]+:[^:\s]+$/i;
const SERVICE_TYPE_RE = /^urn:[^:\s]+:service:[^:\s]+:[^:\s]+$/i;
const NON_TYPE_RANK = 4;
function stRank(st) {
  if (DEVICE_TYPE_RE.test(st)) return 0;
  if (SERVICE_TYPE_RE.test(st)) return 1;
  if (st === 'upnp:rootdevice') return 2;
  if (/^uuid:/i.test(st) || st.toLowerCase() === 'ssdp:all') return NON_TYPE_RANK;
  return 3;
}
/** What type= prints: the kept ST, or `unknown` when only non-types were heard (headers.ST and USN keep the answer's text). */
const typeShown = (st) => (stRank(st) === NON_TYPE_RANK ? 'unknown' : st);
const isDateKey = (k) => /^date$/i.test(k);
/** Header lines `K: V`, keys in code-unit order, joined CRLF: the whole text, the block (DATE left out), or DATE alone. */
const headerLines = (headers, pick) => Object.keys(headers).filter(pick).sort(codeUnit).map((k) => `${k}: ${headers[k]}`).join('\r\n');
const wholeHeaderText = (headers) => headerLines(headers, () => true);
const headerBlock = (headers) => headerLines(headers, (k) => !isDateKey(k));
const dateText = (headers) => headerLines(headers, isDateKey);
// The keeping order, first kept: the ST's rank; then the ST in code-unit order; then the header block (every header but
// DATE); then DATE, last (VERDICT-v571 Q2): the lower DATE TEXT in code-unit order, an answer with no DATE before one with
// a DATE. That is an order, not "the earlier time": HTTP dates do not sort by time as text. The header texts are read only
// when the STs tie, so a header that cannot be read on a device that sent one answer reaches zone A, as before (K7).
function compareAnswers(a, b) {
  const ha = a.headers || {};
  const hb = b.headers || {};
  const sa = rowSt(ha);
  const sb = rowSt(hb);
  return (stRank(sa) - stRank(sb)) || codeUnit(sa, sb) || codeUnit(headerBlock(ha), headerBlock(hb)) || codeUnit(dateText(ha), dateText(hb));
}
// The row order (O1): answers from the target first, then by USN base, then by address, both in code-unit order. The
// devices are looped in this order, so the description requests, the not-read entries and the rows follow it, never arrival.
function compareRowOrder(targetHost, a, b) {
  const ma = ipMatches(targetHost, a.address);
  const mb = ipMatches(targetHost, b.address);
  if (ma !== mb) return ma ? -1 : 1;
  return codeUnit(usnBaseOf(a), usnBaseOf(b)) || codeUnit(String(a.address || ''), String(b.address || ''));
}

function deduplicateDevices(devices, targetHost) {
  // The answers of one device: one USN base from one address.
  const groups = new Map();
  for (const device of devices) {
    const headers = device.headers || {};
    const signature = deviceSignature(device);
    const group = groups.get(signature);
    if (group) {
      group.push(device);
      dlog(`Deduplicated device: ${signature} (ST: ${headers.ST})`);
    } else {
      groups.set(signature, [device]);
    }
  }
  const kept = [];
  for (const group of groups.values()) {
    const ranked = group.length > 1 ? [...group].sort(compareAnswers) : group;
    // A COPY of the kept answer: the description below is written into it, and the device object is the library's, read
    // by every host sharing the discovery (G91, EE RULINGS-v502 D7, RULINGS-v504 3). Its description is its own, else the
    // first in keeping order that carries one (K8): the device's, whichever of its answers carried it.
    const device = { ...ranked[0] };
    if (!device.description) {
      const described = ranked.find((d) => d.description);
      if (described) device.description = described.description;
    }
    kept.push(device);
  }
  return kept.sort((a, b) => compareRowOrder(targetHost, a, b));
}

// G89 (EE RULINGS-v498): what an incomplete run says. Fixed text and closed-set tokens only — never an error's message or
// name (dlog under UPNP_DEBUG excepted).
const NOT_MEASURED_INFO = 'UPnP/SSDP discovery did not complete: not measured, never a reading of no devices';
// G96 (EE VERDICT-v509 P6): the no-device row, chosen by what was SENT. "Can go unheard" is measured, not hedged: on one
// router a multicast-only responder (Wi-Fi Simple Configuration) answered no unicast search at all (EE Z/v406 arm D).
const NO_DEVICE_INFO_UNICAST = 'No UPnP/SSDP answer from the target address within the window (multicast search of the segment, unicast search of the target); a device that is present can go unheard';
const NO_DEVICE_INFO_MULTICAST_ONLY = 'No UPnP/SSDP answer from the target address within the window (multicast search of the segment; no unicast search was sent); a device that is present can go unheard';
const NO_DEVICE_REASON = 'No answer from the target address';
// EE VERDICT-v511 R4: the target ANSWERED the unicast search and no answer was a device answer (an HTTP 200 OK carrying a
// USN: a 200 without one, another start line, or every answer when the library's own parser is gone, since the classifier
// fails closed). "No answer" would then be false by the run's own counter; an answer from the target address is never
// recorded as no device (zone A's rule). Counts stay in details.unicast.
const ANSWERED_NO_DEVICE_INFO = 'The target address answered the unicast UPnP/SSDP search with no device answer (HTTP 200 OK carrying a USN); not read as a device, never a reading of no devices';
const ANSWERED_NO_DEVICE_REASON = 'Answers from the target address were not device answers';
function throwClass(err) {
  if (err instanceof TypeError) return 'TypeError';
  if (err instanceof RangeError) return 'RangeError';
  return 'Error';
}
// One device whose row could not be built (S2): its address as the SOCKET reported it (the library's rinfo, never the
// device's text), whether it answered from the target, the stage, the class and the code.
function rowNotBuilt(address, matchedTarget, stage, err) {
  const shown = typeof address === 'string' ? address : null;
  const cls = throwClass(err);
  const code = safeCode(err?.code);
  return {
    probe_protocol: "upnp",
    probe_port: 1900,
    probe_info: `${matchedTarget ? 'Matched host — ' : 'Discovered — '}device row not built (${stage}, ${cls}) address=${shown ?? 'unknown'}`,
    response_banner: JSON.stringify({ address: shown, rowNotBuilt: true, stage, class: cls, code })
  };
}
function incompleteError(inc) {
  return `UPnP/SSDP discovery did not complete (search targets failed: ${inc.searchTargetsFailed.length ? inc.searchTargetsFailed.join(', ') : 'none'}; ` +
    `device rows not built: ${inc.deviceRowsNotBuilt}; device loop failed: ${inc.deviceLoopFailed ? 'yes' : 'no'}; ` +
    `${inc.classes.join(', ')}; ${inc.codes.join(', ')})`;
}

// ONE SHARED DISCOVERY (G91, EE RULINGS-v502 D1-D9 as amended by RULINGS-v504). The library is a single instance and
// refuses a second discovery while one is in flight ('The discovery process is running.'), so with --parallel every
// overlapping host but one read `error` (EE Z/v402/k1, Z/v403/g91, and the real CLI on 2c18f27, Z/v404/cond2-neg). A
// search carries no target address — it is of the segment, and the target enters only at matching — so the result of the
// seven searches is SHARED by every run that arrives while it is in flight; everything after it (dedup, zones A / W / B,
// S1, the description request, matching) runs per host over that result, and no host's pass writes into it (D7).
// D2: a run that arrives after the discovery settled starts a new one; a settled result is never handed on. D5: only a
// run with the same parameters (wait, mx, SEARCH_TARGETS) joins; any other waits for the in-flight one to settle, then
// starts its own, and never overlaps it. D6: the discovery belongs to this module, not to the run that started it — a
// starter the manager abandons does not end it for its joiners. The library's error and refusal counters are read at the
// discovery's start and at its settle, so every sharer carries the same counts and a later discovery's events never
// enter an earlier host's record (RULINGS-v504 2).
const DISCOVERIES = new WeakMap();   // library instance -> { current: the in-flight discovery or null }
const DROPPED_WAITER = "UPnP/SSDP discovery not started: this run's budget ended while a discovery with other parameters was in flight";
function startSharedDiscovery(upnp, slot, key, wait, mx) {
  // B3 (EE VERDICT-v508 H3): the counters are read FIRST and the slot is assigned LAST, so a throw while the discovery is
  // being started leaves the slot as it was, never holding a record without a promise. The body waits one microtask
  // before its first search, so even a discovery whose every search throws synchronously settles AFTER the assignment
  // below and clears the slot (D2); without that wait it would settle first and stay in the slot for every later run.
  const droppedBefore = droppedResponses(upnp);
  const refusedBefore = refusedAnnouncements(upnp);
  const record = { key, startedAtMs: Date.now(), startedPerf: performance.now(), joined: false, promise: null };
  record.startedAt = new Date(record.startedAtMs).toISOString();
  record.promise = (async () => {
    await null;
    const searches = [];
    try {
      for (const st of SEARCH_TARGETS) {
        try {
          dlog(`Searching for ${st}`);
          const devices = await upnp.discover({ wait, mx, st });
          searches.push({ st, devices: [...devices] });
          dlog(`Found ${devices.length} devices for ${st}`);
        } catch (e) {
          dlog(`Error searching for ${st}:`, e?.message || e);
          searches.push({ st, failed: true, error: e });
        }
      }
    } finally {
      if (slot.current === record) slot.current = null;   // D2: settled
    }
    return {
      searches,
      startedAt: record.startedAt,
      dropped: droppedBetween(droppedBefore, droppedResponses(upnp)),
      refused: refusedAnnouncements(upnp) - refusedBefore
    };
  })();
  slot.current = record;
  return record;
}
/** The discovery this run reads: the in-flight one when its key matches (a joiner), else a new one (the starter). A run
 *  with another key waits; past `deadline` (the manager's raced budget, absent outside the manager) it starts nothing. */
async function joinSharedDiscovery(upnp, wait, mx, deadline) {
  let slot = DISCOVERIES.get(upnp);
  if (!slot) { slot = { current: null }; DISCOVERIES.set(upnp, slot); }
  const key = JSON.stringify([wait, mx, SEARCH_TARGETS]);
  for (;;) {
    const cur = slot.current;
    if (!cur) return { record: startSharedDiscovery(upnp, slot, key, wait, mx), joinedAfterMs: 0 };
    if (cur.key === key) {
      cur.joined = true;
      // A ceiling in whole milliseconds on the monotonic clock, at least 1: a joiner arrived after the start, so it never
      // reads 0, which names the starter (ceil alone reads 0 when the two clock reads are equal; RULINGS-v505 2).
      return { record: cur, joinedAfterMs: Math.max(1, Math.ceil(performance.now() - cur.startedPerf)) };
    }
    await cur.promise;
    if (deadline !== null && performance.now() >= deadline) throw new Error(DROPPED_WAITER);
  }
}

// THE UNICAST SEARCH OF THE TARGET (G96, EE VERDICT-v509 P4-P6 as changed by VERDICT-v510 K1). Measured (EE Z/v406): the
// router at 192.168.1.1 left whole MULTICAST searches unanswered for seconds to minutes at a time, alone as well as under a
// scan, while a unicast M-SEARCH to its own address was answered 141 of 141 times — 29 of 29 in the cycles where multicast
// heard nothing from it. That router runs two responders: the port-mapping IGD answers unicast; its WFADevice (WPS) root
// answers multicast only (unicast 0 of 20), so a multicast-only responder CAN STILL GO UNHEARD after this leg.
// The request is the measured one (Z/v406/g96/scripts/probeD.mjs): HOST <address>:1900, ST ssdp:all alone (upnp:rootdevice
// added nothing, K1), MAN, MX 1, three sends 100 ms apart from an ephemeral port, a listen to 1500 ms after the first send,
// cut to the run's budget on the monotonic clock. The leg is ADDITIVE and per host: it never writes the shared discovery
// record (D7); it takes an answer only from the pinned address (an ephemeral UDP port hears anyone on the segment, so a
// datagram from any other address is counted and never rowed); a taken answer is parsed by the library's own parser (the
// receive guard's rule) and then built into a row by exactly the code a multicast answer goes through. A send or socket
// error is recorded as a code and never thrown; the socket is closed on every exit.
const UNICAST_PORT = 1900;
const UNICAST_SENDS = 3;
const UNICAST_GAP_MS = 100;
const UNICAST_LISTEN_MS = 1500;
// THE PORT SEAM (VERDICT-v509 P7): honoured only under the existing double key (UPNP_TEST_FAKE and
// globalThis.__upnpFakeFactory); under the key without it the leg is not attempted, so a test never sends to a port it
// does not own. No environment variable reads it.
const UNICAST_TEST_PORT_KEY = 'upnpUnicastTestPort';
const UNICAST_NOT_IPV4 = 'the target address is not an IPv4 unicast address';
const UNICAST_NO_TEST_PORT = 'test library without a unicast port';
const UNICAST_NO_BUDGET = "the run's budget ended before the unicast search";
const unicastRequest = (address) =>
  Buffer.from(`M-SEARCH * HTTP/1.1\r\nHOST: ${address}:1900\r\nST: ssdp:all\r\nMAN: "ssdp:discover"\r\nMX: 1\r\n\r\n`);
const unicastNotAttempted = (reason) => ({
  record: { attempted: false, reason, sent: 0, answered: 0, usnBases: 0, ignored: 0, error: null }, devices: []
});

/** P4(b): an IPv4 unicast address — dotted IPv4, and not 0.0.0.0/8, link-local 169.254/16, multicast 224/4 or 240/4. */
function ipv4Unicast(address) {
  if (!net.isIPv4(String(address ?? ''))) return false;
  const [a, b] = String(address).split('.').map(Number);
  return a !== 0 && !(a === 169 && b === 254) && a < 224;
}

/**
 * One datagram on the unicast socket: from another address ({ from: 'other' }: counted, never rowed), or from the target,
 * with the device the library would list for it — { address, headers } from the library's OWN header parse, only for an
 * `HTTP/x 200 OK` carrying a USN (its M-SEARCH-answer rule, upnp-utils.js :343-364) — or null. A missing parser takes
 * nothing: the check fails closed, as the receive guard's does.
 */
export function classifyUnicastDatagram(buffer, rinfo, pinnedAddress) {
  if (rinfo?.address !== pinnedAddress) return { from: 'other' };
  const none = { from: 'target', device: null };
  const text = Buffer.isBuffer(buffer) ? buffer.toString('utf8') : String(buffer ?? '');
  if (/^M-SEARCH/.test(text) || typeof upnp?._parseSdpResponseHeader !== 'function') return none;
  let headers;
  try { headers = upnp._parseSdpResponseHeader(text); } catch { return none; }
  if (!headers || !headers.USN || !/^HTTP\/[\d.]+\s+200\s+OK/.test(String(headers['$']))) return none;
  return { from: 'target', device: { address: rinfo.address, headers } };
}

async function unicastSearch(address, port, deadline) {
  const rec = { attempted: true, reason: null, sent: 0, answered: 0, usnBases: 0, ignored: 0, error: null };
  // By the WHOLE header text, DATE included (VERDICT-v571 Q2): an identical repeat collapses, and every answer that differs
  // in any header reaches the keeping function (deduplicateDevices), which decides; never the first to arrive (VERDICT-v530 R4).
  const taken = new Map();
  let socket = null;
  let ended = false;
  let wake = null;
  const fail = (e) => { if (rec.error === null) rec.error = safeCode(e?.code); ended = true; wake?.(); };
  const waitUntil = (at) => new Promise((ok) => {
    if (ended) { ok(); return; }
    const timer = setTimeout(done, Math.max(0, at - performance.now()));
    function done() { clearTimeout(timer); wake = null; ok(); }
    wake = done;
  });
  try {
    socket = dgram.createSocket({ type: 'udp4' });
    socket.on('error', fail);
    socket.on('message', (buf, rinfo) => {
      try {
        const c = classifyUnicastDatagram(buf, rinfo, address);
        if (c.from === 'other') { rec.ignored += 1; return; }
        rec.answered += 1;
        if (c.device) {
          const key = wholeHeaderText(c.device.headers);
          if (!taken.has(key)) taken.set(key, c.device);
        }
      } catch { /* a datagram that cannot be classified is not taken */ }
    });
    const bound = await new Promise((ok) => {
      const onError = () => ok(false);
      socket.once('error', onError);
      socket.bind({ port: 0 }, () => { socket.removeListener('error', onError); ok(true); });
    });
    const t0 = performance.now();
    const end = Math.min(t0 + UNICAST_LISTEN_MS, deadline ?? Infinity);
    const msg = unicastRequest(address);
    for (let i = 0; bound && i < UNICAST_SENDS && !ended && performance.now() < end; i++) {
      if (i > 0) {
        await waitUntil(Math.min(performance.now() + UNICAST_GAP_MS, end));
        if (ended || performance.now() >= end) break;
      }
      const err = await new Promise((ok) => {
        try { socket.send(msg, port, address, (e) => ok(e ?? null)); } catch (e) { ok(e); }
      });
      if (err) { fail(err); break; }
      rec.sent += 1;
    }
    if (rec.sent > 0 && !ended) await waitUntil(end);
  } catch (e) {
    fail(e);
  } finally {
    if (socket) await new Promise((ok) => { try { socket.close(() => ok()); } catch { ok(); } });
  }
  const devices = [...taken.values()];
  rec.usnBases = new Set(devices.map((d) => String(d.headers.USN).split('::')[0])).size;
  return { record: rec, devices };
}

/** Whether, where and how the unicast search runs for this host; it never throws. */
function unicastLeg(address, opts, deadline, testKey) {
  if (!ipv4Unicast(address)) return unicastNotAttempted(UNICAST_NOT_IPV4);
  let port = UNICAST_PORT;
  if (testKey) {
    if (opts?.[UNICAST_TEST_PORT_KEY] === undefined) return unicastNotAttempted(UNICAST_NO_TEST_PORT);
    port = opts[UNICAST_TEST_PORT_KEY];
  }
  if (deadline !== null && performance.now() >= deadline) return unicastNotAttempted(UNICAST_NO_BUDGET);
  return unicastSearch(address, port, deadline);
}

/** A unicast-only device's description, from 028's OWN fetch, parsed as the library parses its own (upnp-utils-dd.js
 *  :174): name, manufacturer and model parse the same on either path (T8c); type= follows which answer was kept. */
async function parseDescription(xml) {
  try { return await xml2js.parseStringPromise(xml, { explicitRoot: false, explicitArray: false }); } catch { return null; }
}

async function runWithUpnp(targetHost, timeoutMs, opts, deadline = null) {
  let upnp;
  let testKey = false;
  if (process.env.UPNP_TEST_FAKE && globalThis.__upnpFakeFactory) {
    upnp = globalThis.__upnpFakeFactory();
    testKey = true;
  } else {
    const { default: upnpModule } = await import('node-upnp-utils');
    upnp = guardReceivePacket(upnpModule);
  }
  const wait = perTargetWaitSec(timeoutMs);
  const { record, joinedAfterMs } = await joinSharedDiscovery(upnp, wait, perTargetMx(wait), deadline);
  const sharedResult = await record.promise;   // never rejects: a failed search is recorded in it by name
  // D4: the sharing facts, in details only. The starter's `shared` is final here: no run joins a settled discovery.
  const discovery = { shared: joinedAfterMs > 0 || record.joined, startedAt: sharedResult.startedAt, joinedAfterMs };
  // G96: this host's unicast search, after its share of the discovery (the measured order: multicast, then unicast). Its
  // devices join THIS host's list only, after the shared searches' devices, so a device both heard keeps its multicast form.
  const unicast = await unicastLeg(targetHost, opts, deadline, testKey);
  // true, false or null (EE VERDICT-v512 S4): null until the pass over the searches has read them.
  let multicastHeardTarget = null;

  const allDevices = [];
  const notRead = [];
  // Declared before the try (G89, RULINGS-v498 S3): what was built is returned on every path.
  // Each device's entry, in the loop's order (O1): its row, whether it answered from the target (a FIELD, never read back
  // from the row text: VERDICT-v530 R5) and the type it prints. A row not built prints no type: `unknown` in the summary.
  const built = [];
  const notBuilt = [];
  const searchTargetsFailed = [];
  const thrown = [];
  let deviceLoopFailed = false;
  let matched = false;
  const includeNonMatched = /^(1|true|yes|on)$/i.test(String(process.env.UPNP_INCLUDE_NON_MATCHED || ""));
  const finish = () => {
    const incomplete = searchTargetsFailed.length > 0 || notBuilt.length > 0 || deviceLoopFailed
      ? {
          searchTargetsFailed: SEARCH_TARGETS.filter((t) => searchTargetsFailed.includes(t)),
          deviceRowsNotBuilt: notBuilt.length,
          deviceLoopFailed,
          classes: [...new Set(thrown.map(throwClass))].sort(),
          codes: [...new Set(thrown.map((e) => safeCode(e?.code)))].sort()
        }
      : null;
    return { rows: built.map((e) => e.row), failedRows: notBuilt.map((e) => e.row), built, notBuilt, matched, notRead, incomplete, dropped: sharedResult.dropped, refused: sharedResult.refused, discovery,
      unicast: unicast.record, multicastHeardTarget };
  };

  try {
    // This host's pass over the shared searches. A target whose search threw is recorded by its SEARCH_TARGETS name and
    // the others are still read (G89, RULINGS-v498 3): measured, a library throw out of discover() (EE Z/v402/measure C16)
    // was swallowed here and the run wrote "No responses received". Every host sharing a failed discovery carries the
    // same failure (G91 D3).
    for (const s of sharedResult.searches) {
      if (s.failed) {
        searchTargetsFailed.push(s.st);
        thrown.push(s.error);
      } else {
        allDevices.push(...s.devices);
      }
    }
    // VERDICT-v509 C6: whether the multicast searches heard the target at all. Unicast answered and multicast silent is
    // in-run evidence that a multicast-only responder may be missing; details only, never a row sentence. VERDICT-v512 S4:
    // a failed search that leaves the target unheard is NOT MEASURED (null), never false. A run incomplete only because a
    // device row was not built read every search, and keeps true or false.
    const heard = allDevices.some((d) => ipMatches(targetHost, d?.address));
    multicastHeardTarget = heard ? true : (searchTargetsFailed.length > 0 ? null : false);
    allDevices.push(...unicast.devices);

    // Deduplicate devices
    const uniqueDevices = deduplicateDevices(allDevices, targetHost);
    dlog(`Total unique devices discovered: ${uniqueDevices.length}`);

    // PER-DEVICE CONTAINMENT (G89, RULINGS-v498 S2). Zone A (the headers) and zone B (the row) each run inside the
    // device's own try: a throw of ANY class there makes that device a fixed-text row and the loop goes on. Zone W, 028's
    // description request, is OUTSIDE both: a TypeError from it is the waist's, and it reaches the outer catch as one.
    for (const device of uniqueDevices) {
      let address = null;
      let ipHit = false;
      let headers, usn, location, server, st, shown, os, version, ssdpAnalysis;
      try {   // zone A
        address = device.address;
        ipHit = ipMatches(targetHost, address);
        const keepRow = ipHit || includeNonMatched;

        if (!keepRow) continue;

        headers = device.headers || {};
        usn = headers.USN || 'unknown';
        location = headers.LOCATION || '';
        server = headers.SERVER || '';
        st = rowSt(headers);
        shown = typeShown(st);

        // Enhanced OS detection
        ({ os, version } = extractOsFromServer(server));

        // Enhanced SSDP analysis
        ssdpAnalysis = analyzeSsdpHeaders(headers, { address, port: 1900 });
      } catch (e) {
        notBuilt.push({ row: rowNotBuilt(address, ipHit, 'headers', e), matched: ipHit, type: 'unknown' });
        thrown.push(e);
        if (ipHit) matched = true;   // an answer from the target address is never recorded as no device
        continue;
      }

      // zone W: fetch the device description if available
      const d = location ? await fetchDeviceDescription(location, address) : null;

      try {   // zone B
        let deviceXml = null;
        let refusal = null;          // the fixed text of a refusal: no request was made
        let descriptionNotRead = null;
        if (d === DESCRIPTION_REFUSED) refusal = 'description refused (LOCATION is not on the answering device)';
        else if (d === DESCRIPTION_SHAPE_REFUSED) refusal = 'description refused (LOCATION is not an http or https URL without credentials)';
        else if (d?.notRead) {
          descriptionNotRead = { reason: d.notRead.reason, ...(Array.isArray(d.notRead.encoding) ? { encoding: [...d.notRead.encoding] } : {}) };
          const entry = notReadEntry(address, location, d.notRead);
          if (!notRead.some((e) => sameEntry(e, entry))) notRead.push(entry);
        } else if (d) deviceXml = d.text;

        // Extract detailed device information. A device with no library description — heard by the unicast search only,
        // or heard by a multicast search whose description fetch the library lost (its table reset under the fetch,
        // upnp_receive_guard case 1) — takes its description from 028's own fetch, parsed as the library parses its own
        // (C7, EE VERDICT-v511 R3, narrowed by VERDICT-v525: name, manufacturer and model parse the same on either path, T8c).
        const described = deviceXml && !device.description
          ? { ...device, description: await parseDescription(deviceXml) }
          : device;
        const deviceInfo = extractDeviceInfo(described, deviceXml);

        // Build comprehensive info string
        const infoParts = [];
        infoParts.push(`type=${shown}`);

        if (deviceInfo.friendlyName) {
          infoParts.push(`name="${deviceInfo.friendlyName}"`);
        }
        if (deviceInfo.manufacturer) {
          infoParts.push(`manufacturer="${deviceInfo.manufacturer}"`);
        }
        if (deviceInfo.modelName) {
          infoParts.push(`model="${deviceInfo.modelName}"`);
        }
        if (deviceInfo.modelNumber) {
          infoParts.push(`modelNumber="${deviceInfo.modelNumber}"`);
        }
        if (os) {
          infoParts.push(`os="${os}${version ? ` ${version}` : ''}"`);
        }
        if (ssdpAnalysis.maxAge) {
          infoParts.push(`maxAge=${ssdpAnalysis.maxAge}s`);
        }

        infoParts.push(`address=${address}`);
        if (location) {
          infoParts.push(`location=${shownLocation(location)}`);
        }
        if (refusal) infoParts.push(refusal);
        // A 2xx not read must not read like a non-2xx (v388 item 1d): a fixed text naming the waist's reason code.
        if (descriptionNotRead) infoParts.push(`description not read (${descriptionNotRead.reason})`);

        // Enhanced banner with comprehensive data
        const bannerObj = {
          address,
          headers: {
            USN: usn,
            SERVER: server,
            ST: st,
            LOCATION: shownLocation(location),
            'CACHE-CONTROL': headers['CACHE-CONTROL'],
            DATE: headers.DATE,
            EXT: headers.EXT
          },
          ssdpAnalysis,
          deviceInfo,
          descriptionXML: deviceXml ? deviceXml.substring(0, 2000) : null, // Limit XML size
          xmlTruncated: deviceXml && deviceXml.length > 2000,
          ...(refusal ? { descriptionRefused: true } : {}),
          ...(descriptionNotRead ? { descriptionNotRead } : {})
        };

        const row = {
          probe_protocol: "upnp",
          probe_port: 1900,
          probe_info: (ipHit ? "Matched host — " : "Discovered — ") + infoParts.join(" "),
          response_banner: JSON.stringify(bannerObj),
          os,
          osVersion: version,
          ssdpHeaders: ssdpAnalysis,
          deviceDetails: deviceInfo
        };

        built.push({ row, matched: ipHit, type: shown });
      } catch (e) {
        notBuilt.push({ row: rowNotBuilt(address, ipHit, 'row', e), matched: ipHit, type: 'unknown' });
        thrown.push(e);
      }

      if (ipHit) {
        matched = true;
        dlog(`Match detected for host ${targetHost} with device ${address}`);
      }
    }

    return finish();

  } catch (e) {
    // S3 (RULINGS-v496 (c), RULINGS-v498): a TypeError here is this product's own — the waist's out of zone W, or a bug —
    // and propagates (S-4). Any other throw keeps every row and notRead entry already built and marks the run incomplete;
    // it is never written as "No responses received".
    if (e instanceof TypeError) throw e;
    dlog("UPnP discovery error:", e?.message || e);
    deviceLoopFailed = true;
    thrown.push(e);
    return finish();
  }
}

export default {
  id: "028",
  // ── O1(b) DECLARED BUDGET (CE 0.2.55, EE 1.1.0 build 6) ──────────────────────────────────────
  // Two bases, both named. PRE-FIX: 39 320 ms measured at Gate 2 build 5 (pack
  // 192.168.1.1_20260923_182912), and a timeout at the 30 s default on every network scan in the
  // evidence since EE 0.44.0 — seven searches at the library's 5 s default, the `wait` defect above.
  // POST-FIX: seven searches at `perTargetWaitSec` (2 s at the default window) plus ~0.6 s of send
  // overhead each, ~18 s with no device to describe, and up to 3 s more per matching device's
  // description fetch; Gate 2 build 6 records the measured figure. G96 (EE VERDICT-v511 R8) adds the
  // unicast search of the target after the multicast searches: up to ~1.5 s more per host (its listen,
  // cut to the run's budget), and a description fetch per device only it heard. Rule of record (architect ruling,
  // build 6): ≥ 1.5 × the measured maximum, ≤ the 120 000 ceiling — 60 000 (1.53× the pre-fix
  // maximum). A budget buys TIME, never a pass: an exceeded declared budget still fails closed to
  // not-measured, and a caller wall still binds.
  timeoutMs: 60_000,
  name: "Enhanced UPnP Scanner",
  description: "Comprehensive UPnP/SSDP discovery with active M-SEARCH probing, detailed header analysis, and enhanced device fingerprinting. Returns only instances matching the target host IP by default.",
  priority: 346,
  requirements: {},
  protocols: ["upnp", "ssdp"],
  ports: [1900],
  runStrategy: "single",

  async run(host, _port = 1900, opts = {}) {
    // The manager's raced budget (callPlugin and _runOne set context.effectiveTimeoutMs): a run waiting under G91 D5 starts
    // nothing once it has passed. With no manager nothing races the run and it has no deadline. The deadline is on the
    // monotonic clock, as joinedAfterMs is: a wall-clock step must not drop a waiter that still has budget (VERDICT-v506 A4).
    const budgetMs = Number(opts?.context?.effectiveTimeoutMs);
    const deadline = Number.isFinite(budgetMs) && budgetMs > 0 ? performance.now() + budgetMs : null;
    const timeoutMs = Number(opts.timeoutMs ?? process.env.NSA_UPNP_TIMEOUT_MS ?? DEFAULT_UPNP_WINDOW_MS);
    const data = [];
    // "Local" is decided on the address the scan resolved the target to, and devices are matched against it: a NAME pinned
    // to a LAN address is local, and an answering device's address can equal it where it never equals a name.
    const address = targetAddressFor(host);

    if (!address || !isPrivateLike(address)) {
      data.push({
        probe_protocol: "upnp",
        probe_port: 1900,
        probe_info: "Non-local target — UPnP/SSDP not attempted (requires local network)",
        response_banner: null
      });
      return {
        up: false,
        skipped: true,
        reason: notLocalReason("UPnP/SSDP", host, address),
        program: "UPnP/SSDP",
        version: "Unknown",
        os: null,
        type: "upnp",
        data,
        details: { notRead: [] }
      };
    }

    const { rows, failedRows = [], built = [], notBuilt = [], matched, notRead = [], dropped, refused = 0, incomplete = null, discovery, unicast, multicastHeardTarget } =
      await runWithUpnp(address, timeoutMs, opts, deadline);
    if (refused > 0) {
      console.warn(`[upnp-scanner] ${refused} ssdp:alive announcement(s) named a description URL on a host other than the announcing device and were dropped before the UPnP library could fetch it`);
    }
    dlog(`Discovery complete: matched=${matched}, rows.length=${rows.length}`);
    const upnpLibraryErrors = Object.values(dropped).reduce((a, b) => a + b, 0);
    if (upnpLibraryErrors > 0) {
      console.warn(`[upnp-scanner] ${upnpLibraryErrors} UPnP answer(s) failed inside the UPnP library and were caught (${Object.entries(dropped).map(([k, v]) => `${k} ×${v}`).join(', ')}); each device is still listed from its answer, and this scanner fetches the description of every device it reports itself`);
    }

    // The no-device row only when no search target threw, the loop finished and every device row was built (G89, EE
    // RULINGS-v498 5). An incomplete run writes the not-measured row instead — after the rows when there are any.
    // G96 (VERDICT-v509 P6, C3): the row speaks of the TARGET ADDRESS — other hosts on the segment may well have answered —
    // and says which searches were SENT, so it never names a unicast search that did not leave. Counts stay in details.
    // A target that answered with no device answer is the third sentence (R4), never a no-device sentence.
    if (!incomplete && rows.length === 0) {
      const answeredNoDevice = unicast?.answered > 0;
      data.push({
        probe_protocol: "upnp",
        probe_port: 1900,
        probe_info: answeredNoDevice ? ANSWERED_NO_DEVICE_INFO : unicast?.sent > 0 ? NO_DEVICE_INFO_UNICAST : NO_DEVICE_INFO_MULTICAST_ONLY,
        response_banner: JSON.stringify({
          searchTargets: SEARCH_TARGETS,
          timeout: timeoutMs,
          waitPerTargetSec: perTargetWaitSec(timeoutMs),
          reason: answeredNoDevice ? ANSWERED_NO_DEVICE_REASON : NO_DEVICE_REASON
        })
      });
    } else {
      // Already in the row order (O1): the devices were looped in it (deduplicateDevices). Rows not built follow every
      // built row; the not-measured row is last (K7).
      data.push(...rows, ...failedRows);
    }

    if (incomplete) {
      data.push({
        probe_protocol: "upnp",
        probe_port: 1900,
        probe_info: NOT_MEASURED_INFO,
        response_banner: JSON.stringify({
          searchTargets: SEARCH_TARGETS,
          timeout: timeoutMs,
          waitPerTargetSec: perTargetWaitSec(timeoutMs),
          reason: "Discovery did not complete",
          incomplete
        })
      });
    }

    // Add summary row for matched devices
    if (matched) {
      // The matched entries, by their field: the count, and the kept types deduped in code-unit order (never the row text).
      const matchedRows = [...built, ...notBuilt].filter((e) => e.matched);
      const uniqueDeviceTypes = [...new Set(matchedRows.map((e) => e.type))].sort(codeUnit);
      
      const summaryRow = {
        probe_protocol: "upnp",
        probe_port: 1900,
        probe_info: `Host ${host} confirmed via UPnP/SSDP - ${matchedRows.length} device(s) found: ${uniqueDeviceTypes.join(', ')}`,
        response_banner: JSON.stringify({
          summary: true,
          matchedDevices: matchedRows.length,
          deviceTypes: uniqueDeviceTypes,
          discoveredAt: new Date().toISOString()
        })
      };
      
      data.unshift(summaryRow); // Add at beginning
      dlog(`Added summary row for ${matchedRows.length} matched devices`);
    }

    const osRow = matched ? built.find((e) => e.matched && e.row.os)?.row : undefined;
    return {
      up: matched,
      program: "UPnP/SSDP",
      version: "1.1-Enhanced",
      // ONE row's pair (VERDICT-v532 R8): the first matched built row, in the row order, that carries an OS; never another
      // address's row, and never one row's OS beside another row's version.
      os: osRow ? osRow.os : null,
      osVersion: osRow ? osRow.osVersion || null : null,
      type: "upnp",
      deviceCount: rows.length,
      searchTargets: SEARCH_TARGETS,
      waitPerTargetSec: perTargetWaitSec(timeoutMs),
      upnpLibraryErrors,
      upnpLibraryErrorsByName: dropped,
      upnpRefusedAnnouncements: refused,
      data,
      // An incomplete run (G89): manifest status 'error' with this fixed text as its reason; the result still reaches the
      // outputs with its rows, notRead and findings (plugin_manager.mjs). Absent on a complete run.
      ...(incomplete ? { error: incompleteError(incomplete) } : {}),
      // Always present; one entry per (device address, description port, reason) whose 2xx reply was not read.
      // `incomplete` (fixed vocabulary) only on an incomplete run. `discovery` (G91 D4) on every run that started or joined
      // a discovery: { shared, startedAt (the discovery's own start), joinedAfterMs }. joinedAfterMs is 0 for the starter;
      // for a joiner it is a CEILING in whole milliseconds on the monotonic clock from the discovery's start, at least 1.
      // `unicast` and `multicastHeardTarget` (G96, VERDICT-v509 P5) on the same runs: the unicast search's record
      // { attempted, reason (why not attempted, a fixed text), sent, answered (datagrams from the target), usnBases,
      // ignored (datagrams from any other address), error (a code) }, and whether the multicast searches heard the target:
      // true, false, or null when a multicast search failed and none of the others heard it (not measured; VERDICT-v512 S4).
      details: { notRead, ...(incomplete ? { incomplete } : {}), discovery, unicast, multicastHeardTarget },
      ...(notRead.length > 0 ? { findings: { coverage: [upnpCoverageGap(notRead)] } } : {})
    };
  }
};