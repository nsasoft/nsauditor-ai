// tests/concluder_udp_closed_needs_a_real_negative.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// A UDP `closed` RECORD IS NEVER WRITTEN FROM TEXT (G1, architect verdict v494 on N346).
//
// A UDP service record's `closed` WAS read as a MEASUREMENT: `udpPortMeasurement` (the delta and Enterprise's MTTR, since
// 1.1.1) and the port-basis leg (N346) counted the port measured in that run. Since G1-b (architect verdict v494 option
// A) no reader does, so a raw written before G1 cannot either (the last test below); N346 is withdrawn. The
// concluder's fallback — the record a plugin with no adapter gets — set `closed` whenever its first row's `probe_info`
// matched /refused|ECONNREFUSED/i, whatever the plugin's `up` said. DRIVEN: a WS-Discovery device whose own scopes read
// "…/name/refused-cam" (wsd_scanner puts the device's types and scopes into probe_info verbatim) made its 3702/udp read
// `closed` with the plugin up — so text the audited host controls turned a held row into RESOLVED. The census then found a
// second text writer: `statusFrom` (utils/conclusion_utils.mjs) returns `closed` for "connection refused" or "closed"
// anywhere in a row's info or banner, and the DNS (009) and NetBIOS (014) adapters call it on UDP rows when their plugin
// read itself down — so a plugin's own "socket closed" was a UDP closed record too. No producer in this release writes a
// UDP `closed` from a socket code. So the ONE place every service record passes, `normalizeService`, never lets a
// UDP-transport record (Community's ONE table, `isUdpTransport`, which `udpServicesOf` also reads) carry `closed`: it
// reads `unknown` — not measured. And the fallback relabels a refused connection only when the plugin did not read the
// port up.
//
// FOURTH QUADRANT FIRST: the fallback's TCP relabel of a refused connection still stands for a plugin that read itself
// down, and a UDP row still lists — open or unknown, as the plugin's `up` says.
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/no_operator_home.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import concluder from '../plugins/result_concluder.mjs';
import { udpServicesOf } from '../utils/report_inputs.mjs';
import { udpPortMeasurement, isUdpTransport, UDP_TRANSPORT_LABELS } from '../utils/scan_delta.mjs';
import { normalizeService } from '../utils/conclusion_utils.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const servicesOf = (c) => (c.result ?? c).services;
const recordsAt = (c, port) => servicesOf(c).filter((s) => Number(s.port) === port);
const DEVICE = 'Matched host — types="wsdp:Device" address=192.0.2.9 scopes="onvif://www.onvif.org/name/refused-cam"';

// The no-adapter UDP plugins the verdict names, each with the transport label its rows carry (read off its source).
const NO_ADAPTER_UDP = [
  { id: '016', name: 'Enhanced WS-Discovery Scanner', protocol: 'udp', port: 3702 },
  { id: '017', name: 'LLMNR Scanner', protocol: 'llmnr', port: 5355 },
  { id: '015', name: 'SUN RPC Scanner', protocol: 'udp', port: 111 },
  { id: '028', name: 'Enhanced UPnP Scanner', protocol: 'upnp', port: 1900 },
  { id: '005', name: 'Host Up Check', protocol: 'udp', port: 53 },
];
const resultOf = (p, up, info) => ({ id: p.id, name: p.name,
  result: { up, data: [{ probe_protocol: p.protocol, probe_port: p.port, probe_info: info, response_banner: null }] } });

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(first) a TCP fallback row whose plugin read itself DOWN with a refused connection is still `closed`', async () => {
  const c = await concluder.run([resultOf({ id: '015', name: 'SUN RPC Scanner', protocol: 'tcp', port: 111 }, false, 'connect ECONNREFUSED 192.0.2.9:111')]);
  assert.deepEqual(recordsAt(c, 111).map((s) => `${s.protocol}/${s.status}`), ['tcp/closed']);
});
test('(first) a UDP fallback row still lists: open when the plugin read itself up, unknown when not', async () => {
  for (const [up, want] of [[true, 'open'], [false, 'unknown']]) {
    const c = await concluder.run([resultOf(NO_ADAPTER_UDP[0], up, 'Discovered — types="wsdp:Device"')]);
    assert.deepEqual(recordsAt(c, 3702).map((s) => `${s.protocol}/${s.status}`), [`udp/${want}`], `up:${up}`);
  }
});

// ── G1 ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('G1: a WS-Discovery device whose own scopes say "refused" does not make its UDP port read closed — or measured', async () => {
  for (const [up, want] of [[true, 'open'], [false, 'unknown']]) {
    const c = await concluder.run([resultOf(NO_ADAPTER_UDP[0], up, DEVICE)]);
    assert.deepEqual(recordsAt(c, 3702).map((s) => s.status), [want], `up:${up}: the device answered; its text is not a negative`);
    const m = udpPortMeasurement(3702, '1023', udpServicesOf({ conclusion: { result: c.result ?? c } }), 'this run');
    assert.notEqual(m.basis?.includes('closed'), true, `up:${up}: ${JSON.stringify(m)}`);
  }
});

test('G1: no no-adapter UDP plugin\'s fallback row is ever `closed` — refused text, an ECONNREFUSED code, up or down', async () => {
  for (const p of NO_ADAPTER_UDP) {
    assert.ok(isUdpTransport(p.protocol), `${p.name}: "${p.protocol}" is a UDP transport in Community's table`);
    for (const up of [true, false]) {
      for (const info of ['refused', 'recv ECONNREFUSED 192.0.2.9:' + p.port, DEVICE]) {
        const c = await concluder.run([resultOf(p, up, info)]);
        const closed = recordsAt(c, p.port).filter((s) => s.status === 'closed');
        assert.deepEqual(closed, [], `${p.name} up:${up} "${info.slice(0, 30)}"`);
      }
    }
  }
});

test('G1: the DNS (009) and NetBIOS (014) adapters, their plugin down, write no UDP closed from "refused" or "closed" text', async () => {
  for (const [id, name, port] of [['009', 'dns_scanner', 53], ['014', 'NetBIOS/SMB Scanner', 137]]) {
    for (const info of ['connection refused', 'socket closed before reply', 'recv ECONNREFUSED']) {
      const c = await concluder.run([{ id, name, result: { up: false, data: [{ probe_protocol: 'udp', probe_port: port, probe_info: info, response_banner: null }] } }]);
      const udp = servicesOf(c).filter((s) => isUdpTransport(s.protocol));
      assert.ok(udp.length > 0, `positive control: ${name} lists a UDP record`);
      assert.deepEqual(udp.filter((s) => s.status === 'closed'), [], `${name} "${info}"`);
    }
  }
});

test('the sink: normalizeService never returns a UDP-transport record `closed` (every UDP label); a TCP or ICMP closed stays', () => {
  assert.ok(UDP_TRANSPORT_LABELS.length > 0);
  for (const protocol of UDP_TRANSPORT_LABELS) {
    for (const p of [protocol, protocol.toUpperCase()]) {
      assert.equal(normalizeService({ port: 53, protocol: p, service: 'x', status: 'closed' }).status, 'unknown', p);
    }
  }
  assert.equal(normalizeService({ port: 22, protocol: 'tcp', service: 'ssh', status: 'closed' }).status, 'closed');
  assert.equal(normalizeService({ port: 0, protocol: 'icmp', service: 'ping', status: 'closed' }).status, 'closed');
  assert.equal(normalizeService({ port: 53, protocol: 'udp', service: 'dns', status: 'open' }).status, 'open');
});

test('G1: a TCP fallback row whose plugin read itself UP is not relabelled closed by the text it carries', async () => {
  const c = await concluder.run([resultOf({ id: '015', name: 'SUN RPC Scanner', protocol: 'tcp', port: 111 }, true, 'banner: access refused by policy')]);
  assert.deepEqual(recordsAt(c, 111).map((s) => `${s.protocol}/${s.status}`), ['tcp/open']);
});

// ── G1-b: THE READER ──────────────────────────────────────────────────────────────────────────────────────────────────
// G1 stops new conclusions carrying a UDP `closed`; a raw written before it still can, and the loader reads the stored
// raw as written (`udpServicesOf` does not pass `normalizeService`). So the ONE decision reads such a record as NOT
// measured — its existing not-answered shape, no new kind — for every producer, and says why.
test('G1-b: a STORED raw carrying a UDP `closed` record (written before G1) is not a measurement, for any producer', () => {
  const raw = { conclusion: { result: { services: [
    { port: 3702, protocol: 'udp', service: 'ws-discovery', status: 'closed', program: null, version: null },
    { port: 53, protocol: 'dns', service: 'dns', status: 'closed', program: 'dnsmasq', version: '2.78' },
  ] } } };
  const services = udpServicesOf(raw);
  assert.deepEqual(services.map((s) => `${s.port}/${s.status}`), ['53/closed', '3702/closed'], 'positive control: the loader keeps the stored status (sorted by port)');
  for (const [port, producer] of [[3702, '1023'], [3702, 'config_agent'], [53, 'intelligence_engine'], [53, 'service_agent'], [53, null]]) {
    const m = udpPortMeasurement(port, producer, services, 'the baseline run');
    assert.equal(m.measured, false, `${port} ${producer}: ${JSON.stringify(m)}`);
    assert.equal(m.kind, 'not-answered', `${port} ${producer}`);
    assert.match(m.why, /^the baseline run's service set records no UDP service open on that port \(/, `${port} ${producer}`);
    assert.match(m.why, /a UDP `closed` record is not read as a measurement.*so it does not show whether a service answered$/, `${port} ${producer}`);
    assert.doesNotMatch(m.why, /no UDP service answered/, `${port} ${producer}: C2 — the record cannot show that`);
  }
});

// ── THE CENSUS OF `closed` WRITERS ────────────────────────────────────────────────────────────────────────────────────
// Every place in plugins/ and utils/ that writes the literal status `closed` (assigned, or returned), with what it is. A
// new writer reds here until it is read and declared. Whatever a writer does, a UDP-transport record cannot keep `closed`
// past the sink above. STATED LIMIT: a status copied from a value (ssh_scanner's CONCLUDER_SSH_TIMEOUT_AS policy, on its
// TCP port) is not a literal write and is not listed; the sink covers it on UDP.
const DECLARED_CLOSED_WRITERS = Object.freeze({
  'plugins/result_concluder.mjs': 'the fallback: a refused connection, only when the plugin did not read the port up',
  'plugins/port_scanner.mjs': 'the TCP connect probe, from the socket error CODE (ECONNREFUSED); its UDP probe writes no-response, never closed',
  'plugins/syn_scanner.mjs': 'the TCP SYN probe state (RST), a TCP record',
  'plugins/http_probe.mjs': 'the HTTP probe adapter, a TCP record',
  'utils/conclusion_utils.mjs': 'statusFrom: text ("connection refused", "closed") — read by TCP and UDP adapters; the sink demotes it on UDP',
  'utils/raw_report_html.mjs': 'display only: the raw HTML report guesses an evidence row\'s Status column from its text; writes no service record',
});
test('(census) every writer of a `closed` status in plugins/ and utils/ is declared', () => {
  const found = new Set();
  for (const dir of ['plugins', 'utils']) {
    for (const f of fs.readdirSync(path.join(ROOT, dir)).filter((x) => x.endsWith('.mjs'))) {
      const src = fs.readFileSync(path.join(ROOT, dir, f), 'utf8');
      if (/(?:status\s*[:=]\s*|return\s+)["']closed["']/.test(src)) found.add(`${dir}/${f}`);
    }
  }
  assert.ok(found.has('plugins/result_concluder.mjs'), 'positive control: the census reads the fallback\'s write');
  assert.deepEqual([...found].sort(), Object.keys(DECLARED_CLOSED_WRITERS).sort(), 'a new or removed writer of `closed`: read it and declare it here');
});
