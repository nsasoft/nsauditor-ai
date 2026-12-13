// FIRST (upnp_unicast_egress_census C3): this file runs 028, so the send-time egress helper is its first statement.
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';       // before cli.mjs: this file imports it
// tests/ai_payload_serial_in_text.test.mjs
// (cz), operator ruling 2026-12-12 "Measure now, fix if claim false". docs/openai.md says "serial numbers — a `Serial: …`
// string or a `serial` / `serialNumber` / `sn` field — become `[REDACTED_HIDDEN]`, always", and the README says the AI
// payload masks serial numbers. MEASURED on Community 1.6.0's tree before this fix (v548, the real CLI, plugin 028, a local
// UPnP responder serving a MADE-UP serial; record /Volumes/T9/dev/v548/cz/): with redaction on, the serial reached
// scan_response_ai_payload.json THREE times — twice as `"serialNumber":"…"` inside 028's response_banner (a JSON object
// kept as a STRING, so the object-key rule never saw it) and once as `<serialNumber>…</serialNumber>` in the device
// description XML that banner carries. Only 028's `deviceDetails.serialNumber` (an object key) was masked.
// The fix masks a serial key INSIDE TEXT as the object key is masked — the same three names — in a JSON object kept as a
// string (quoted or bare value, escaped once more, or cut off before its closing quote: the evidence banner is cut at 800
// characters) and in an XML element (any namespace prefix, any attributes, or cut before its closing tag).
// FOURTH QUADRANT, FIRST: a key that only starts like one (`snmp`, `serialPort`, `isn`) is untouched, and with redaction
// off (OPENAI_REDACT=false) the serial is sent, as documented.
// PINNED, NOT ENDORSED (board (db)): the device's UUID (UDN/USN) and its friendly, manufacturer and model names reach the
// payload; no published sentence says they are masked, and the docs now list them as not masked.
// REAL 028 (its SSDP library replaced by the seam the plugin's own tests use; the description is fetched from a real local
// HTTP server through 028's waist), the REAL concluder, and buildAIPayload — the function maybeSendToOpenAI calls, whose
// output IS the payload file.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildAIPayload } from '../cli.mjs';
import upnpPlugin from '../plugins/upnp_scanner.mjs';
import concluder from '../plugins/result_concluder.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const ADDRESS = '127.0.0.1';
// MADE-UP identifiers — never a real device's.
const SERIAL = 'CZSERIAL9Q7X42';
const UUID = 'uuid:cz000000-1111-2222-3333-czmadeup0042';
const NAME = 'CZ Test Gateway';
const XML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<friendlyName>${NAME}</friendlyName><manufacturer>CzMadeUp Inc</manufacturer>
<modelName>CZ-1000</modelName><modelNumber>CZM-77</modelNumber>
<serialNumber>${SERIAL}</serialNumber>
<UDN>${UUID}</UDN></device></root>`;
const count = (hay, needle) => hay.split(needle).length - 1;

let srv; let port;
before(async () => {
  srv = http.createServer((q, r) => { r.writeHead(200, { 'content-type': 'text/xml' }); r.end(XML); });
  await new Promise((r) => srv.listen(0, ADDRESS, r));
  port = srv.address().port;
});
after(async () => { if (srv) await new Promise((r) => srv.close(() => r())); });

/** One real 028 run against the local device, then the concluder: what the CLI hands maybeSendToOpenAI. */
async function scanDevice(t) {
  const prev = { fake: process.env.UPNP_TEST_FAKE, factory: globalThis.__upnpFakeFactory };
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({
    discover: async () => [{ address: ADDRESS, headers: { '$': 'HTTP/1.1 200 OK', 'CACHE-CONTROL': 'max-age=600',
      LOCATION: `http://${ADDRESS}:${port}/desc.xml`, SERVER: 'Linux/5.10 UPnP/1.0 CzTest/1.0', ST: 'upnp:rootdevice',
      USN: `${UUID}::upnp:rootdevice` } }],
  });
  t.after(() => {
    if (prev.fake === undefined) delete process.env.UPNP_TEST_FAKE; else process.env.UPNP_TEST_FAKE = prev.fake;
    globalThis.__upnpFakeFactory = prev.factory;
  });
  const result = await upnpPlugin.run(ADDRESS, 1900, { timeoutMs: 200 });
  const results = [{ id: '028', name: 'UPnP Scanner', result }];
  const c = await concluder.run(results);
  return { results, conclusion: c.result ? c : { result: c } };
}
const payloadOf = ({ results, conclusion }, redact) => JSON.stringify(buildAIPayload({ host: ADDRESS,
  summary: conclusion.result.summary ?? '', results, conclusion, env: {}, redact }));

test('(cz) the real 028 → concluder → buildAIPayload: the made-up serial never reaches the payload with redaction on', async (t) => {
  const s = await scanDevice(t);
  const raw = JSON.stringify(s.conclusion);
  assert.ok(count(raw, SERIAL) >= 3, `positive control: the serial is in the conclusion more than once (banner JSON, description XML): ${count(raw, SERIAL)}`);
  assert.ok(raw.includes(`"serialNumber\\":\\"${SERIAL}`), 'premise: a copy sits inside a JSON object kept as a string (the banner)');
  assert.ok(raw.includes(`<serialNumber>${SERIAL}</serialNumber>`), 'premise: a copy sits inside the description XML');
  const sent = payloadOf(s, true);
  assert.equal(count(sent, SERIAL), 0, 'the serial reached the AI payload (it did three times before this fix)');
  assert.ok(count(sent, '[REDACTED_HIDDEN]') >= 3, 'each copy is replaced, not dropped');
  // PINNED, NOT ENDORSED (board (db)): the UUID and the names are sent; the docs list them as not masked.
  assert.ok(sent.includes(UUID.slice(5)) && sent.includes(NAME), 'the UUID and the friendly name still reach the payload');
});

test('(cz, fourth quadrant, first) OPENAI_REDACT=false: the serial is sent, as documented', async (t) => {
  const s = await scanDevice(t);
  assert.ok(count(payloadOf(s, false), SERIAL) >= 3);
});

// ── THE RULE, CASE BY CASE (through buildAIPayload, a service's evidence text) ─────────────────────────────────────────
const sentText = (info) => JSON.parse(JSON.stringify(buildAIPayload({ host: '203.0.113.9', summary: '', results: [],
  conclusion: { result: { services: [], evidence: [{ info }] } }, env: {}, redact: true }))).evidence[0].info;
const V = 'ZQ12XY99';
test('(cz) a serial key inside text is masked: a JSON object kept as a string, and an XML element — each form', () => {
  const masked = [
    ['JSON text, quoted value', `{"deviceInfo":{"serialNumber":"${V}","UDN":"uuid:x"}}`, '{"deviceInfo":{"serialNumber":"[REDACTED_HIDDEN]","UDN":"uuid:x"}}'],
    ['JSON text, a space after the colon', `{"serial": "${V}"}`, '{"serial": "[REDACTED_HIDDEN]"}'],
    ['JSON text, upper-case key', `{"SN":"${V}"}`, '{"SN":"[REDACTED_HIDDEN]"}'],
    ['JSON text cut before the closing quote (an 800-character banner)', `{"deviceInfo":{"serialNumber":"${V.slice(0, 6)}`, '{"deviceInfo":{"serialNumber":"[REDACTED_HIDDEN]'],
    ['JSON text, a bare number', '{"sn": 4471209938, "x": 1}', '{"sn": [REDACTED_HIDDEN], "x": 1}'],
    ['JSON text escaped once more', `{\\"serialNumber\\":\\"${V}\\"}`, '{\\"serialNumber\\":\\"[REDACTED_HIDDEN]\\"}'],
    ['an XML element', `<serialNumber>${V}</serialNumber>`, '<serialNumber>[REDACTED_HIDDEN]</serialNumber>'],
    ['an XML element with a namespace prefix and an attribute', `<dev:SerialNumber type="hw">${V}</dev:SerialNumber>`, '<dev:SerialNumber type="hw">[REDACTED_HIDDEN]</dev:SerialNumber>'],
    ['an XML element cut before its closing tag', `<serialNumber>${V.slice(0, 6)}`, '<serialNumber>[REDACTED_HIDDEN]'],
    // Security review on 0a92663 (measured leaks): the value is read escape-aware, and an element to its closing tag.
    ['JSON text, an escaped quote inside the value', `{"serialNumber":"AB\\"${V}","x":1}`, '{"serialNumber":"[REDACTED_HIDDEN]","x":1}'],
    ['JSON text escaped once more, an escaped quote inside the value', `{\\"sn\\":\\"AB\\\\\\"${V}\\",\\"x\\":1}`, '{\\"sn\\":\\"[REDACTED_HIDDEN]\\",\\"x\\":1}'],
    ['an XML element whose body is a CDATA section', `<serialNumber><![CDATA[${V}]]></serialNumber>`, '<serialNumber>[REDACTED_HIDDEN]</serialNumber>'],
    ['an XML element whose body starts with a comment', `<serialNumber><!-- hw -->${V}</serialNumber><UDN>u</UDN>`, '<serialNumber>[REDACTED_HIDDEN]</serialNumber><UDN>u</UDN>'],
  ];
  for (const [label, input, want] of masked) assert.equal(sentText(input), want, label);
});

// Security review on 0a92663 (measured): a run of backslashes, and many `<sn a` openings with no `>`, each cost time
// QUADRATIC in the text's length (80 000 backslashes: 6 s; 100 000 characters of `<sn a`: 0.76 s). Banner text is the
// scanned device's to choose. Each of these is linear now: 200 000 characters well under the bound.
test('(cz) the rule is linear on text a scanned device chooses: a backslash run, unclosed openings, unclosed elements', () => {
  for (const [label, str] of [['a run of backslashes', `${'\\'.repeat(200000)}"x`], ['many "<sn a" with no ">"', '<sn a'.repeat(40000)],
    ['many "<sn>" with no closing tag', '<sn>x'.repeat(40000)], ['many "\\\"sn\\\"" with no value end', '\\"sn\\":\\"'.repeat(20000)],
    // The C5 nit's lookbehind (`(?<!\/)>`): many self-closing openings, and long attribute runs each ending in `/>`.
    ['many "<sn />"', '<sn />'.repeat(40000)], ['long attributes ending in "/>"', `<sn ${' '.repeat(994)}/>`.repeat(200)]]) {
    const t0 = performance.now();
    sentText(str);
    const ms = performance.now() - t0;
    assert.ok(ms < 1500, `${label}: ${Math.round(ms)} ms for ${str.length} characters`);
  }
});

// Security review on 29a2817: escape depth k puts 2^k - 1 backslashes before each quote; the {1,4} bound reached depth 2
// only, so a key escaped three deep (7 backslashes) was not masked. Depths 1 to 5, built by stringifying again — the
// expected text is the same construction over the masked object, never typed.
test('(cz) a serial key escaped 1 to 5 levels deep is masked, a value and a bare number', () => {
  const deepen = (text, k) => { let t = text; for (let i = 0; i < k; i += 1) t = JSON.stringify(t).slice(1, -1); return t; };
  for (let k = 1; k <= 5; k += 1) {
    assert.equal(sentText(deepen(`{"sn":"${V}","x":1}`, k)), deepen('{"sn":"[REDACTED_HIDDEN]","x":1}', k), `depth ${k}, quoted`);
    assert.equal(sentText(deepen('{"serial": 4471209938, "x": 1}', k)), deepen('{"serial": [REDACTED_HIDDEN], "x": 1}', k), `depth ${k}, bare`);
  }
});

test('(cz, fourth quadrant, first) a key that only starts like a serial key is untouched', () => {
  for (const input of [`{"snmp":"${V}"}`, `{"serialPort":"${V}"}`, `{"isn":"${V}"}`, `<snmpCommunity>${V}</snmpCommunity>`,
    `<serialPortName>${V}</serialPortName>`, `<isn>${V}</isn>`, `the sn of ${V}`]) {
    assert.equal(sentText(input), input, input);
  }
});

// Architect [675432] C5 on f4c54dd (MEASURED, /Volumes/T9/dev/v548/architect/probe_serial.mjs): the published words were
// wider than the rule — "serial numbers" (README), "serial numbers (in banner text too)" (the capability text, which
// Enterprise's README holds verbatim), "a serial number inside text is masked" (the CHANGELOG headline) — while a serial
// under another label or key, or in another form, is SENT with redaction on. Fold (A), the words: every surface names the
// forms the rule masks, and both not-masked lists name every form below that is sent. EVERY ROW IS PINNED: a SENT row is
// pinned, not endorsed (widening the rule is board (dd)); when the rule widens, the row flips here and its words go.
const S = 'ZQ7MADEUP991';
const sentObject = (svc) => JSON.stringify(buildAIPayload({ host: '203.0.113.9', summary: '', results: [],
  conclusion: { result: { services: [{ port: 1900, ...svc }], evidence: [] } }, env: {}, redact: true }));
const deepen = (text, k) => { let t = text; for (let i = 0; i < k; i += 1) t = JSON.stringify(t).slice(1, -1); return t; };
// [label, input as a service's evidence text, 'masked' | 'sent', the words docs/openai.md's not-masked list carries for a
// sent row]. Architect [f756bb] C6 on 2fea618 (MEASURED, /Volumes/T9/dev/v549/architect/probe_c5.mjs): a serial key in
// JSON text whose value is a list or an object is sent, inside the masked claim — rows added, and the forms its probe
// found sent besides. The README and the CHANGELOG carry the CLASS ("a serial in any form other than those … is sent")
// with examples and point at docs/openai.md, which lists every row: an unmeasured form cannot make the class false.
const TEXT_FORMS = [
  ['a Serial: label', `Serial: ${S}`, 'masked'],
  ['a Serial= label', `Serial=${S}`, 'masked'],
  ['a lower-case serial: label', `serial: ${S}`, 'masked'],
  ['a serialNumber key in JSON text', `{"serialNumber":"${S}"}`, 'masked'],
  ['a serial key in JSON text, a value with spaces', `{"serial":"${S} REV B"}`, 'masked'],
  ['a Device Serial: label (Serial: after a word)', `Device Serial: ${S}`, 'masked'],
  ['an XML element with a child element', `<serialNumber><v>${S}</v></serialNumber>`, 'masked'],
  ['an XML element whose quoted attribute value ends in /', `<serialNumber xmlns="urn:a/">${S}</serialNumber>`, 'masked'],
  ['a self-closing serial element, then a real one', `<serialNumber /><serialNumber>${S}</serialNumber>`, 'masked'],
  ['an sn element in XML text', `<sn>${S}</sn>`, 'masked'],
  ['a Serial Number: label', `Serial Number: ${S}`, 'sent', '`Serial Number:`'],
  ['a Serial No. label', `Serial No. ${S}`, 'sent', '`Serial No.`'],
  ['an S/N: label', `S/N: ${S}`, 'sent', '`S/N:`'],
  ['an SN: label', `SN: ${S}`, 'sent', '`SN:`'],
  ['sn= in plain text (a TXT record)', `model=MFC sn=${S} ty=Printer`, 'sent', '`sn=…`'],
  ['serialNumber= in plain text', `serialNumber=${S}`, 'sent', '`serialNumber=…`'],
  ['serialNumber: in plain text', `serialNumber: ${S}`, 'sent', '`serialNumber: …`'],
  ['a serial_number key in JSON text', `{"serial_number":"${S}"}`, 'sent', '`serial_number`'],
  ['a SerialNo key in JSON text', `{"SerialNo":"${S}"}`, 'sent', '`SerialNo`'],
  ['a serial key in JSON text, a list value', `{"serial":["${S}"]}`, 'sent', 'a serial key in JSON text whose value is a list or an object'],
  ['a serial key in JSON text, an object value', `{"serialNumber":{"value":"${S}"}}`, 'sent', 'a serial key in JSON text whose value is a list or an object'],
  ['a serial key in JSON text escaped once, a list value', `{\\"serial\\":[\\"${S}\\"]}`, 'sent', 'a serial key in JSON text whose value is a list or an object'],
  ['JSON text whose quotes are written \\u0022', `{\\u0022serial\\u0022:\\u0022${S}\\u0022}`, 'sent', 'whose quotes are written `\\u0022` or percent-encoded'],
  ['percent-encoded JSON text', `%22serial%22%3A%22${S}%22`, 'sent', 'whose quotes are written `\\u0022` or percent-encoded'],
  ['a Serial: value in double quotes', `Serial: "${S}"`, 'sent', 'a `Serial:` value in quotes, in brackets or after `#` (sent whole)'],
  ["a Serial: value in single quotes", `Serial: '${S}'`, 'sent', 'a `Serial:` value in quotes, in brackets or after `#` (sent whole)'],
  ['a Serial: value in brackets', `Serial: [${S}]`, 'sent', 'a `Serial:` value in quotes, in brackets or after `#` (sent whole)'],
  ['a Serial: value after #', `Serial: #${S}`, 'sent', 'a `Serial:` value in quotes, in brackets or after `#` (sent whole)'],
  ['a Serial label without a colon', `Serial ${S}`, 'sent', '`Serial X`'],
  ['a Serial - label', `Serial - ${S}`, 'sent', '`Serial - X`'],
  ['a Serial# label', `Serial# ${S}`, 'sent', '`Serial#`'],
  ['a Serial#: label', `Serial#: ${S}`, 'sent', '`Serial#`'],
  ['a device_serial: label', `device_serial: ${S}`, 'sent', '`device_serial:`'],
  ['a Seriennummer: label', `Seriennummer: ${S}`, 'sent', '`Seriennummer:`'],
  ['an HTML table cell', `<td>Serial Number</td><td>${S}</td>`, 'sent', 'an HTML table cell'],
  ['an XML opening tag whose unquoted attribute value ends in /', `<serialNumber a=b/>${S}</serialNumber>`, 'sent', 'an XML opening tag whose unquoted attribute value ends in `/`'],
  ['single-quoted JSON', `{'serialNumber': '${S}'}`, 'sent', 'single-quoted JSON'],
  ['an XML attribute', `<device serialNumber="${S}"/>`, 'sent', 'an XML attribute'],
  ['entity-escaped XML', `&lt;serialNumber&gt;${S}&lt;/serialNumber&gt;`, 'sent', 'entity-escaped XML'],
  ['a key escaped six levels deep', deepen(`{"sn":"${S}"}`, 6), 'sent', 'more than five levels deep'],
  ['a Serial: value past a space', `Serial: AB12 ${S}`, 'sent', 'the part of a `Serial:` value after a space'],
  ['the MAC address a version-1 UPnP UUID ends in', 'uuid:2f402f80-da50-11e1-9b23-0017885a6b7c', 'sent', 'the MAC address a UPnP UUID can end in'],
];
const OBJECT_FORMS = [
  ['the key serial', { serial: S }, 'masked'], ['the key serialNumber', { serialNumber: S }, 'masked'],
  ['the key SN', { SN: S }, 'masked'], ['a nested sn key (an mDNS TXT record)', { txt: { sn: S } }, 'masked'],
  ['the key serial_number', { serial_number: S }, 'sent', '`serial_number`'],
  ['the key SerialNo', { SerialNo: S }, 'sent', '`SerialNo`'],
  ['the key deviceSerial', { deviceSerial: S }, 'sent', '`deviceSerial`'],
  ['the key serial-number', { 'serial-number': S }, 'sent', '`serial-number`'],
  ['the key "serial " (a trailing space)', { 'serial ': S }, 'sent', 'a key name with a trailing space'],
];
const leaked = (out, input) => (input.startsWith('uuid:') ? out.includes('0017885a6b7c') : out.includes(S));

test('(C5) every serial form measured: pinned masked or SENT (a SENT row is pinned, not endorsed: board (dd))', () => {
  for (const [label, input, want] of TEXT_FORMS) {
    assert.equal(leaked(sentText(input), input) ? 'sent' : 'masked', want, `${label}: ${JSON.stringify(sentText(input))}`);
  }
  for (const [label, svc, want] of OBJECT_FORMS) assert.equal(sentObject(svc).includes(S) ? 'sent' : 'masked', want, label);
});

test('(C5 nit) an empty self-closing serial element masks nothing: the text after it is sent as it was', () => {
  for (const input of ['<serialNumber /><UDN>uuid:u</UDN>', '<sn a="b"/><modelName>M</modelName>', '<serialNumber/><x>y</x>']) {
    assert.equal(sentText(input), input, input);
  }
  assert.equal(sentText(`<serialNumber />x<serialNumber>${S}</serialNumber>`), '<serialNumber />x<serialNumber>[REDACTED_HIDDEN]</serialNumber>');
});

const notMasked = (text, open, close) => {
  const i = text.indexOf(open);
  assert.ok(i >= 0, `the not-masked list opens with ${open}`);
  const j = text.indexOf(close, i + open.length);
  assert.ok(j > i, `the not-masked list closes with ${close}`);
  return text.slice(i, j);
};
test('(C5) the words: every surface names the forms the rule masks, and both not-masked lists name every SENT form', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'openai.md'), 'utf8');
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const caps = fs.readFileSync(path.join(ROOT, 'utils', 'capabilities.mjs'), 'utf8');
  const log = fs.readFileSync(path.join(ROOT, 'CHANGELOG.md'), 'utf8');
  // What is masked, scoped to the rule.
  assert.match(doc, /a serial number under a `Serial:` \(or `Serial=`\) label or a `serial` \/ `serialNumber` \/ `sn` key — a field, or the same key inside text \(a JSON object kept as a string, the key's value a string, a number or a bare word and its quotes escaped up to five levels deep, or an XML element such as a UPnP device description's `<serialNumber>`\) — becomes `\[REDACTED_HIDDEN\]`/);
  assert.doesNotMatch(doc, /become `\[REDACTED_HIDDEN\]`, always/, 'docs/openai.md: "always" is wider than the rule');
  assert.match(readme, /full-form IPv6 addresses, serial numbers under a `Serial:` label or a `serial` \/ `serialNumber` \/ `sn` key \(in JSON and XML text too\), a scanned service's/);
  assert.match(caps, /serial numbers under a Serial: label or a serial, serialNumber or sn key \(in JSON and XML text too\)/);
  assert.doesNotMatch(caps, /in banner text too/);
  assert.ok(caps.includes('— not hostnames, e-mail addresses, resource names, a serial in any other form, or a UPnP device'), 'the capability text names the class it does not mask');
  assert.match(log, /\*\*AI payload: a serial key inside text is masked, so a UPnP device's serial no longer reaches the AI provider/);
  assert.doesNotMatch(log, /a serial number inside text is masked/);
  // docs/openai.md's not-masked list, read against EVERY sent row.
  const docList = notMasked(doc, '**Not masked**', '**Inspect the payload file');
  const sent = [...TEXT_FORMS, ...OBJECT_FORMS].filter((r) => r[2] === 'sent');
  assert.ok(sent.length >= 30, `premise: the sent rows are read (${sent.length})`);
  for (const [label, , , words] of sent) assert.ok(docList.includes(words), `docs/openai.md's not-masked list names ${words} (${label})`);
  // The README (frozen at publish) and the CHANGELOG entry carry the CLASS, examples, and docs/openai.md as the full list.
  const entry = notMasked(log, "**AI payload: a serial key inside text is masked", '\n- **');
  for (const [name, text] of [['docs/openai.md', docList], ['README.md', notMasked(readme, '**It does not mask**', 'inspect `scan_response_ai_payload.json`')], ['the CHANGELOG entry', entry]]) {
    assert.match(text, /UUID \(UDN, USN\)/, name);
    assert.ok(text.includes('the MAC address a UPnP UUID can end in'), `${name}: the UUID's MAC`);
    assert.ok(text.includes('a serial in any form other than those masked'), `${name}: the class sentence`);
    // Architect [f756bb] nit on 6c22a99: an example that sits UNDER a `Serial:` label and is still sent.
    for (const words of ['`Serial Number:`', '`S/N:`', '`sn=', '`serial_number`', 'an XML attribute', 'a `Serial:` value in quotes', 'a serial key in JSON text whose value is a list or an object']) {
      assert.ok(text.includes(words), `${name} names ${words}`);
    }
  }
  for (const [name, text] of [['README.md', readme], ['the CHANGELOG entry', entry]]) {
    assert.ok(text.includes('docs/openai.md lists every form measured'), `${name} points at the full list`);
  }
  assert.ok(log.includes('docs/openai.md said, through 1.5.0, that serial numbers become'), 'the CHANGELOG quotes the old claim in the past tense');
});
