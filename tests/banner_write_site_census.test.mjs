// tests/banner_write_site_census.test.mjs
// THE BANNER WRITE-SITE CENSUS, DECLARED (board (ep), architect ruling v558, condition C3). Enterprise's
// `banner_not_identified` class reads a non-empty `banner` on a program-Unknown service as "the service answered and no
// product was identified in what was collected" (utils/conclusion_utils.mjs states the invariant: a non-empty banner is
// bytes the port sent). A plugin that writes its OWN text into a banner breaks that. Every line in plugins/ that can write
// a `banner` / `response_banner` is declared below with its class, so a NEW write site fails here until someone classifies
// it. The universe is derived by three line patterns (an object key, a property assignment, a shorthand property); a
// matched line that writes nothing (debug text, a statusFrom argument, an internal return) is declared NOT-A-WRITE with
// its reason. Keyed on (file, trimmed line text, count), not line numbers, so an unrelated edit above a site does not move it.
//
// Classes: PEER (bytes the peer sent) · PEER-DERIVED (a value built only from what the peer returned) · PLUGIN (the plugin's
// own text) · MIXED (either, by path) · CARRIER (copies an earlier row's or record's banner; the class is the source's) ·
// NULL · NOT-A-WRITE. Every PLUGIN and MIXED row says why it cannot reach a program-Unknown service, or that it is kept by
// ruling. First drawn by a census over 99b2f17 (v558); the PLUGIN and MIXED rows were checked against the adapters.
// LIMIT: line-based. A write spread over lines with the key on a line of its own matches; a key built at run time
// (obj[k] = …) or a write in a module outside plugins/ does not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PLUGINS = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'plugins');
const PATTERNS = [/(?:^|[\s{,(])(?:response_banner|banner)\s*:(?!:)/, /\.(?:response_banner|banner)\s*=(?![=>])/,
  /(?:^|[{,])\s*(?:response_banner|banner)\s*(?=,|\}|$)/];
const CLASSES = new Set(['PEER', 'PEER-DERIVED', 'PLUGIN', 'MIXED', 'CARRIER', 'NULL', 'NOT-A-WRITE']);

// [file, trimmed line text, occurrences, class, reason]
const DECLARED = [
  ["arp_scanner.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["arp_scanner.mjs", "response_banner: null,", 1, "NULL", "writes null"],
  ["arp_scanner.mjs", "response_banner: mac,", 1, "PEER-DERIVED", "the MAC from the OS ARP table; protocol arp, evidence only"],
  ["db_scanner.mjs", "return { type: 'mysql', product, version: m ? m[0] : '', banner: `MySQL greeting: ${verStr}` };", 1, "PEER-DERIVED", "the version string from the MySQL greeting"],
  ["db_scanner.mjs", "return { type: 'mysql', product: 'MySQL', version: '', banner: 'MySQL (no greeting parsed)' };", 1, "PLUGIN", "program is set (product) whenever a banner is: cannot reach program Unknown"],
  ["db_scanner.mjs", "return { type: 'mssql', product: 'Microsoft SQL Server', version: '', banner: 'TDS (no response)' };", 1, "PLUGIN", "program is set (product) whenever a banner is: cannot reach program Unknown"],
  ["db_scanner.mjs", "banner: version ? `MSSQL PRELOGIN: ${version}${edition ? ' ('+edition+')' : ''}` : 'MSSQL (no version parsed)'", 1, "MIXED", "program is set (product) whenever a banner is"],
  ["db_scanner.mjs", "return { type: 'postgresql', product: 'PostgreSQL', version, banner: version ? `PostgreSQL ${version}` : 'PostgreSQL (version not disclosed)' };", 1, "MIXED", "program is set (product) whenever a banner is"],
  ["db_scanner.mjs", "return { type: 'oracle', product: 'Oracle Database', version: m ? m[1] : '', banner: b || 'TNS (no banner)' };", 1, "MIXED", "program is set (product) whenever a banner is"],
  ["db_scanner.mjs", "return { type: 'mongodb', product: 'MongoDB', version, banner: version ? `MongoDB buildInfo: ${version}` : 'MongoDB (version not disclosed)' };", 1, "MIXED", "program is set (product) whenever a banner is"],
  ["db_scanner.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["db_scanner.mjs", "response_banner: r.banner || null", 1, "CARRIER", "carries the probe banner above"],
  ["db_scanner.mjs", "status: result?.up ? 'open' : statusFrom({ info, banner: null }),", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["db_scanner.mjs", "info, banner, source: 'db-scanner', evidence: rows, authoritative: true", 1, "CARRIER", "carries the row banner; program = result.program, set whenever a banner is"],
  ["dns_scanner.mjs", "response_banner: null", 3, "NULL", "writes null"],
  ["dns_scanner.mjs", "entry.response_banner = txt;", 1, "PEER", "the version.bind TXT answer"],
  ["dns_scanner.mjs", "if (ips.length){ entry.response_banner = `A ${testQname} -> ${ips.join(', ')}`; up = true; }", 1, "PEER-DERIVED", "the A answer's addresses"],
  ["dns_scanner.mjs", "if (mxs.length){ entry.response_banner = `MX ${testQname} -> ${mxs.join(', ')}`; up = true; }", 1, "PEER-DERIVED", "the MX answer's exchanges"],
  ["dns_scanner.mjs", "response_banner: axfrRes.info", 1, "PLUGIN", "the AXFR outcome text; since (ep) v558 the record carries no banner when this row is picked"],
  ["dns_scanner.mjs", "const status = result?.up ? 'open' : statusFrom({ info, banner: null });", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["dns_scanner.mjs", "status, info, banner,", 1, "CARRIER", "the picked row's banner, null for the AXFR row (ep, v558)"],
  ["dnssd-scanner.mjs", "response_banner: JSON.stringify({", 3, "MIXED", "two rows are service JSON (PEER-DERIVED), one is the summary (PLUGIN); program is \"DNS-SD/mDNS\""],
  ["dnssd-scanner.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["ftp_banner_check.mjs", "dlog(`Parsed banner: program=${program}, version=${version}`);", 1, "NOT-A-WRITE", "debug log text that names the word \"banner\""],
  ["ftp_banner_check.mjs", "dlog(`Parsed banner: program=${program}, version=Unknown`);", 1, "NOT-A-WRITE", "debug log text that names the word \"banner\""],
  ["ftp_banner_check.mjs", "response_banner: parsed.bannerTrimmed || null", 2, "PEER", "the 220 greeting"],
  ["ftp_banner_check.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["ftp_banner_check.mjs", "let status = statusFrom({ info, banner });", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["ftp_banner_check.mjs", "banner,", 1, "CARRIER", "carries the greeting"],
  ["host_up_check.mjs", "return { up: false, os: null, router_info: null, data: [{ probe_protocol: 'icmp', probe_port: null, probe_info: 'Invalid host', response_banner: null }] };", 1, "NULL", "writes null"],
  ["host_up_check.mjs", "response_banner: null", 5, "NULL", "writes null"],
  ["host_up_check.mjs", "dlog(`TCP probe port ${port}: Detected ${newOs} from banner: ${banner.trim()}`);", 2, "NOT-A-WRITE", "debug log text that names the word \"banner\""],
  ["host_up_check.mjs", "dlog(`TCP probe port ${port}: Detected router ${newRouterInfo.name} ${newRouterInfo.version} from banner: ${banner.trim()}`);", 1, "NOT-A-WRITE", "debug log text that names the word \"banner\""],
  ["host_up_check.mjs", "dlog(`TCP probe port ${port}: Detected generic Netgear router from banner: ${banner.trim()}`);", 1, "NOT-A-WRITE", "debug log text that names the word \"banner\""],
  ["host_up_check.mjs", "response_banner: banner.trim() || null", 1, "PEER", "bytes a TCP probe received; its first row is icmp, so evidence only"],
  ["host_up_check.mjs", "data.push({ probe_protocol: 'udp', probe_port: udpPort, probe_info, response_banner: null });", 1, "NULL", "writes null"],
  ["http_probe.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["http_probe.mjs", "response_banner: buildBanner(status, headers),", 1, "PEER-DERIVED", "status line and selected response headers, cookie values redacted"],
  ["http_probe.mjs", "response_banner: null,", 1, "NULL", "writes null"],
  ["http_probe.mjs", "response_banner: `Allow: ${optResult.allow}`", 1, "PEER-DERIVED", "the OPTIONS Allow header; never the first row, evidence only"],
  ["http_probe.mjs", "banner: row?.response_banner || null,", 1, "CARRIER", "carries the first row"],
  ["llmnr_scanner.mjs", "response_banner: JSON.stringify(rec)", 1, "PEER-DERIVED", "the responder address"],
  ["llmnr_scanner.mjs", "response_banner: null", 1, "NULL", "writes null"],
  ["mcp_scanner.mjs", "response_banner: detection ? JSON.stringify({", 1, "MIXED", "evidence only: conclude reads mcpDetections"],
  ["mcp_scanner.mjs", "banner: [", 1, "MIXED", "program is \"MCP Server\": cannot reach program Unknown"],
  ["mdns_scanner.mjs", "if (!obj || typeof obj !== 'object') return { banner: null, obj: null };", 1, "NOT-A-WRITE", "compactTxt return; callers read only `obj`"],
  ["mdns_scanner.mjs", "return { banner, obj: keep };", 1, "NOT-A-WRITE", "compactTxt return; callers read only `obj`"],
  ["mdns_scanner.mjs", "response_banner: JSON.stringify({", 2, "PEER-DERIVED", "responder addresses and TXT records"],
  ["mdns_scanner.mjs", "response_banner: JSON.stringify({ addresses: addrs })", 1, "PEER-DERIVED", "responder addresses and TXT records"],
  ["mdns_scanner.mjs", "return compactTxt(obj); // {banner, obj}", 1, "NOT-A-WRITE", "a call whose trailing comment names the fields"],
  ["mdns_scanner.mjs", "response_banner: null", 4, "NULL", "writes null"],
  ["mdns_scanner.mjs", "response_banner: tr069Response.trim().slice(0, 512) // Limit banner size", 1, "PEER", "the TR-069 response bytes, capped"],
  ["netbios_scanner.mjs", "response_banner: nb.mac ? `MAC ${nb.mac}` : null", 1, "PEER-DERIVED", "the unit ID from the NBSTAT reply"],
  ["netbios_scanner.mjs", "response_banner: null", 6, "NULL", "writes null"],
  ["netbios_scanner.mjs", "data.push({ probe_protocol:'udp', probe_port:137, probe_info:'Error NBSTAT probe', response_banner:null });", 1, "NULL", "writes null"],
  ["netbios_scanner.mjs", "data.push({ probe_protocol:'tcp', probe_port:445, probe_info:'Error SMB2 probe', response_banner:null });", 1, "NULL", "writes null"],
  ["netbios_scanner.mjs", "response_banner: md.toString('hex').slice(0, 120) + (md.length > 60 ? '…' : '')", 1, "PEER", "the scanned host's mDNS reply, hex; evidence only"],
  ["netbios_scanner.mjs", "response_banner: `Null session allowed. Shares: ${shares.length}, Users: ${users.length}`", 1, "PLUGIN", "evidence only: the udp/137 row is always picked first"],
  ["netbios_scanner.mjs", "const status = result?.up && !mdnsOnly ? 'open' : statusFrom({ info, banner: null });", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["netbios_scanner.mjs", "status, info, banner,", 1, "CARRIER", "carries the NBSTAT row (MAC)"],
  ["netbios_scanner.mjs", "banner: `Shares: ${(result.shares||[]).join(', ') || 'none'}, Users: ${(result.users||[]).join(', ') || 'none'}`,", 1, "MIXED", "KEPT, ruled peer-derived (v558): the null session succeeded, so the peer answered SMB; program Unknown only when NBSTAT and SMB2 failed"],
  ["opensearch_scanner.mjs", "response_banner: r.success ? JSON.stringify({ headers: r.headers, body: r.body, scheme: r.scheme }) : null,", 1, "PEER-DERIVED", "the HTTP answer's headers, body and scheme; null with no answer (ep, v558)"],
  ["opensearch_scanner.mjs", "banner,", 1, "CARRIER", "carries the row"],
  ["os_detector.mjs", "response_banner: banner", 1, "CARRIER", "copies an mdns/dns/upnp row banner"],
  ["ping_checker.mjs", "return { up: false, os: null, probeMethod: \"none\", data: [{ probe_protocol: \"icmp\", probe_port: 0, probe_info: \"Invalid host\", response_banner: null }] };", 1, "NULL", "writes null"],
  ["ping_checker.mjs", "response_banner: ttl ? `ttl=${ttl}` : null", 1, "PEER-DERIVED", "the reply TTL; icmp, evidence only"],
  ["ping_checker.mjs", "data.push({ probe_protocol: \"icmp\", probe_port: 0, probe_info: \"Ping failed\", response_banner: null });", 1, "NULL", "writes null"],
  ["ping_checker.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["ping_checker.mjs", "data.push({ probe_protocol: \"arp\", probe_port: 0, probe_info: info, response_banner: mac });", 1, "PEER-DERIVED", "the MAC from the OS ARP table; evidence only"],
  ["port_scanner.mjs", "response_banner: banner.length ? banner.toString(\"utf8\", 0, Math.min(maxBannerBytes, banner.length)).trim() : null,", 1, "PEER", "bytes the port sent, capped"],
  ["port_scanner.mjs", "response_banner: null,", 1, "NULL", "writes null"],
  ["port_scanner.mjs", "banner: row?.response_banner || null,", 1, "CARRIER", "carries the row"],
  ["result_concluder.mjs", "info: row?.probe_info || null, banner: row?.response_banner || null,", 1, "CARRIER", "the concluder copies a row or record banner; the class is the producer's"],
  ["result_concluder.mjs", "piece.banner = s.length > 800 ? s.slice(0, 800) + '…' : s;", 1, "CARRIER", "the concluder copies a row or record banner; the class is the producer's"],
  ["result_concluder.mjs", "...(m.banner ? { banner: m.banner } : {}),", 1, "CARRIER", "the concluder copies a row or record banner; the class is the producer's"],
  ["snmp_scanner.mjs", "response_banner: val || null", 1, "PEER", "sysDescr"],
  ["snmp_scanner.mjs", "data[0].response_banner = `${val}\\nAdditional Info: ${bannerExtras.join(', ')}`;", 1, "PEER-DERIVED", "sysDescr plus the plugin's list of further OIDs read"],
  ["snmp_scanner.mjs", "data[0].response_banner = val;", 1, "PEER", "sysDescr"],
  ["snmp_scanner.mjs", "response_banner: null", 2, "NULL", "writes null"],
  ["snmp_scanner.mjs", "banner: row?.response_banner ? `${row.response_banner}${communityInfo}` : null,", 1, "PEER-DERIVED", "the row banner plus the community the plugin used, only when the row has one"],
  ["ssh_scanner.mjs", "response_banner: banner", 1, "PEER", "the SSH identification line"],
  ["ssh_scanner.mjs", "status = statusFrom({ info, banner, fallbackUp: result?.up });", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["ssh_scanner.mjs", "status, info: info || null, banner: banner || null,", 1, "CARRIER", "carries the identification line"],
  ["ssh_scanner.mjs", "info: null, banner: null,", 1, "NULL", "writes null"],
  ["sunrpc_scanner.mjs", "banner: `Program ${prog.num} Version ${ver} on port ${detectedPort} via ${protocol.toUpperCase()}`,", 1, "PLUGIN", "a row field the concluder never reads"],
  ["sunrpc_scanner.mjs", "response_banner: `Program ${prog.num} Version ${ver} on port ${detectedPort} via ${protocol.toUpperCase()}`", 1, "PLUGIN", "program is \"SUN RPC\": cannot reach program Unknown"],
  ["sunrpc_scanner.mjs", "banner: null,", 1, "NULL", "writes null"],
  ["sunrpc_scanner.mjs", "response_banner: null", 1, "NULL", "writes null"],
  ["syn_scanner.mjs", "response_banner: p.version || null,", 1, "PLUGIN", "nmap's identification; null while buildNmapArgs asks for no version detection (tests/syn_scanner_no_version_detection.test.mjs)"],
  ["syn_scanner.mjs", "else status = statusFrom({ info: r?.probe_info, banner: r?.response_banner, fallbackUp: result?.up });", 1, "NOT-A-WRITE", "an argument to statusFrom, not a record field"],
  ["syn_scanner.mjs", "banner: r?.response_banner || null,", 1, "CARRIER", "carries the row (null today, see above)"],
  ["tls_scanner.mjs", "response_banner: null,", 1, "NULL", "writes null"],
  ["tls_scanner.mjs", "response_banner: negotiated ? JSON.stringify({ ciphers: r.ciphers }) : null,", 1, "PEER-DERIVED", "the ciphers the peer negotiated; null with none (ep, v558)"],
  ["tls_scanner.mjs", "banner,", 1, "CARRIER", "carries the row"],
  ["upnp_scanner.mjs", "response_banner: JSON.stringify({ address: shown, rowNotBuilt: true, stage, class: cls, code })", 1, "PLUGIN", "program is \"UPnP/SSDP\": cannot reach program Unknown"],
  ["upnp_scanner.mjs", "response_banner: JSON.stringify(bannerObj),", 1, "PEER-DERIVED", "SSDP headers and the device description"],
  ["upnp_scanner.mjs", "response_banner: null", 1, "NULL", "writes null"],
  ["upnp_scanner.mjs", "response_banner: JSON.stringify({", 3, "PLUGIN", "no-device / not-measured / summary JSON; program is \"UPnP/SSDP\""],
  ["webapp_detector.mjs", "response_banner: buildBanner(r.statusCode, r.headers),", 1, "PEER-DERIVED", "status and headers; evidence only (its conclude sets no banner)"],
  ["webapp_detector.mjs", "response_banner: null,", 1, "NULL", "writes null"],
  ["wsd_scanner.mjs", "response_banner: null", 1, "NULL", "writes null"],
  ["wsd_scanner.mjs", "response_banner: JSON.stringify(bannerObj),", 1, "PEER-DERIVED", "the device answer"],
  ["wsd_scanner.mjs", "response_banner: JSON.stringify({", 3, "PLUGIN", "summary / timeout / error JSON; program is \"WS-Discovery\""]
];

function universe() {
  const m = new Map();
  for (const f of fs.readdirSync(PLUGINS).filter((x) => x.endsWith('.mjs')).sort()) {
    for (const l of fs.readFileSync(path.join(PLUGINS, f), 'utf8').split('\n')) {
      const t = l.trim();
      if (/^(\/\/|\*|\/\*)/.test(t)) continue;
      if (PATTERNS.some((p) => p.test(l))) { const k = JSON.stringify([f, t]); m.set(k, (m.get(k) ?? 0) + 1); }
    }
  }
  return m;
}

test('the universe: every banner write line in plugins/ is declared, with its count, and nothing declared is gone', () => {
  const found = universe();
  const declared = new Map(DECLARED.map(([f, t, n]) => [JSON.stringify([f, t]), n]));
  const undeclared = [...found].filter(([k, n]) => declared.get(k) !== n).map(([k, n]) => `${k} ×${n} (declared ×${declared.get(k) ?? 0})`);
  const gone = [...declared].filter(([k]) => !found.has(k)).map(([k]) => k);
  assert.deepEqual(undeclared, [], 'a write site no row classifies: classify it (and, if it can carry plugin text onto a program-Unknown service, fix it at the producer)');
  assert.deepEqual(gone, [], 'a declared site no longer exists: remove or re-key its row');
  assert.ok(found.size > 90, `non-vacuity: the patterns found ${found.size} distinct lines`);
});

test('every row has a known class; every PLUGIN and MIXED row carries its written reason', () => {
  for (const [f, t, n, cls, why] of DECLARED) {
    assert.ok(CLASSES.has(cls), `${f}: ${t} → ${cls}`);
    assert.ok(Number.isInteger(n) && n >= 1, `${f}: ${t}`);
    if (cls === 'PLUGIN' || cls === 'MIXED') assert.ok(typeof why === 'string' && why.length > 10, `${f}: ${t} needs its reason`);
  }
  const by = {};
  for (const [, , n, cls] of DECLARED) by[cls] = (by[cls] ?? 0) + n;
  assert.deepEqual(by, { 'PEER': 10, 'PEER-DERIVED': 20, 'PLUGIN': 14, 'MIXED': 10, 'CARRIER': 15, 'NULL': 49, 'NOT-A-WRITE': 15 }, 'the class totals (lines), as declared at v558');
});

test('the detector: each pattern matches its form, and a comment or a read does not', () => {
  const hit = (l) => PATTERNS.some((p) => p.test(l));
  for (const l of ['  response_banner: x,', 'banner: y', 'entry.response_banner = z;', '    status, info, banner,', '  banner', '{ banner }']) assert.equal(hit(l), true, l);
  for (const l of ['const banner = row.response_banner;', 'if (banner === x)', 'x.banner == y', 'const f = (banner) => banner']) assert.equal(hit(l), false, l);
});
