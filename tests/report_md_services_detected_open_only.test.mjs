// (dy) The markdown report's "Services detected" counts the rows a probe identified (status `open`), not every row the
// concluder lists. A scan of one host with one open port (vsFTPd on 21/tcp, the GIF run of 2026-12-13, Docker `--internal`)
// read "Services detected: 5": four probes that got no answer (DNS 53/udp, NetBIOS 137/udp, UPnP 1900, LLMNR 5355, each
// status `unknown`) were counted as services. The HTML report already lists only `open` rows under "Open Services", and the
// concluder's own summary line reads "Open: ftp/21"; this pins the markdown count to the same rule.
//
// The oracle is DECLARED: the rows below are the recorded conclusion rows of that run (ports, protocols, statuses), and the
// expected numbers are written by hand, never computed from the fixture.
import test from 'node:test';
import assert from 'node:assert/strict';

import { buildMarkdownReport } from '../utils/report_md.mjs';

const summaryLine = (md) => md.split('\n').find((l) => l.startsWith('- **Services detected:**'));

// The five service rows of the GIF run (172.28.0.20, scan_conclusion_raw.json), as the concluder wrote them.
const gifRunServices = [
  { port: 21, protocol: 'tcp', service: 'ftp', program: 'vsFTPd', version: '3.0.5', status: 'open' },
  { port: 53, protocol: 'udp', service: 'dns', status: 'unknown', info: 'No DNS response' },
  { port: 137, protocol: 'udp', service: 'netbios/smb', status: 'unknown', info: 'No NBSTAT response' },
  { port: 1900, protocol: 'upnp', service: 'enhanced', program: 'UPnP/SSDP', version: '1.1-Enhanced', status: 'unknown' },
  { port: 5355, protocol: 'llmnr', service: 'llmnr', program: 'LLMNR', version: 'RFC4795', status: 'unknown' },
];

test('(dy) the GIF run: one open port reads "Services detected: 1 open", and the four no-answer rows are named as not counted', () => {
  const md = buildMarkdownReport({ host: '172.28.0.20', conclusion: { result: { services: gifRunServices } } });
  assert.equal(summaryLine(md),
    '- **Services detected:** 1 open (the Services table below also lists 4 probed ports whose status is not open; '
    + 'they are not counted here)');
});

test('(dy) the Services table still lists every row with its status: the count changes, the table does not', () => {
  const md = buildMarkdownReport({ host: '172.28.0.20', conclusion: { result: { services: gifRunServices } } });
  assert.match(md, /^\| 21 \| tcp \| ftp \| vsFTPd \| 3\.0\.5 \| open \|$/m);
  assert.match(md, /^\| 53 \| udp \| dns \|  \|  \| unknown \|$/m);
  assert.match(md, /^\| 137 \| udp \| netbios\/smb \|  \|  \| unknown \|$/m);
  assert.match(md, /^\| 1900 \| upnp \| enhanced \| UPnP\/SSDP \| 1\.1-Enhanced \| unknown \|$/m);
  assert.match(md, /^\| 5355 \| llmnr \| llmnr \| LLMNR \| RFC4795 \| unknown \|$/m);
});

test('(dy) every row open: the line reads as before, the bare number with no note', () => {
  const services = [
    { port: 22, protocol: 'tcp', service: 'ssh', status: 'open' },
    { port: 443, protocol: 'tcp', service: 'https', status: 'open' },
    { port: 53, protocol: 'udp', service: 'dns', status: 'open' },
  ];
  const md = buildMarkdownReport({ host: 'h', conclusion: { result: { services } } });
  assert.equal(summaryLine(md), '- **Services detected:** 3');
});

test('(dy) no row at all: "Services detected: 0", as before', () => {
  const md = buildMarkdownReport({ host: 'h', conclusion: { result: { services: [] } } });
  assert.equal(summaryLine(md), '- **Services detected:** 0');
});

test('(dy) no row open: "0 open", and the one not-open row is named in the singular', () => {
  const services = [{ port: 161, protocol: 'udp', service: 'snmp', status: 'unknown' }];
  const md = buildMarkdownReport({ host: 'h', conclusion: { result: { services } } });
  assert.equal(summaryLine(md),
    '- **Services detected:** 0 open (the Services table below also lists 1 probed port whose status is not open; '
    + 'it is not counted here)');
});

test('(dy) every status other than `open` is not counted: closed, filtered, a producer word, and a row with no status', () => {
  const services = [
    { port: 80, protocol: 'tcp', service: 'http', status: 'open' },
    { port: 8443, protocol: 'tcp', service: 'https', status: 'closed' },
    { port: 111, protocol: 'tcp', service: 'sunrpc', status: 'filtered' },
    { port: 993, protocol: 'tcp', service: 'imaps', status: 'tls-not-responding' },
    { port: 5601, protocol: 'tcp', service: 'kibana' },
    // `open|filtered` is a UDP non-answer, which the protocol cannot tell from open: it is NOT counted as detected.
    { port: 500, protocol: 'udp', service: 'isakmp', status: 'open|filtered' },
  ];
  const md = buildMarkdownReport({ host: 'h', conclusion: { result: { services } } });
  assert.equal(summaryLine(md),
    '- **Services detected:** 1 open (the Services table below also lists 5 probed ports whose status is not open; '
    + 'they are not counted here)');
});
