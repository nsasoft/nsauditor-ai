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
    ['many "<sn>" with no closing tag', '<sn>x'.repeat(40000)], ['many "\\\"sn\\\"" with no value end', '\\"sn\\":\\"'.repeat(20000)]]) {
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

test('(cz) the docs say it: the serial sentence names text, and both "not masked" lists name the UPnP UUID and names', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'docs', 'openai.md'), 'utf8');
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.match(doc, /a `serial` \/ `serialNumber` \/ `sn` field, or the same key inside text \(a JSON object kept as a string, an XML element such as a UPnP device description's `<serialNumber>`\)/);
  for (const [name, text] of [['docs/openai.md', doc], ['README.md', readme]]) {
    assert.match(text, /a UPnP device's UUID \(UDN, USN\) and its friendly, manufacturer and model names/, name);
  }
});
