// tests/http_server_header_name_version.test.mjs
// A web server identified only by its Server header ("nginx/1.18.0") reached no CVE lookup: the HTTP probe recorded the
// WHOLE header as the program, which is no key of the CPE alias table, so the service row carried no CPE and the scan
// reported a cpe_map_miss coverage gap (long-standing; measured in Community 1.7.1 and 1.8.0). The probe now records the
// name and the version separately, but only in the Server-header fallback, only when the name IS a CPE_MAP key, and only
// when a version token follows the slash. Every other header keeps the row it had, byte for byte, and the raw header
// stays on the row's `info` and `banner` (and the evidence row's probe_info) verbatim.
//
// The expected rows are DECLARED, not computed. Rows marked `today` are the 1.8.0 rows, unchanged, except that a bare
// mapped name ("nginx", version never read) now carries NO CPE: generateCpe gives none for an unread version
// (tests/cpe_unread_version_placeholder.test.mjs); in 1.8.0 it built cpe:2.3:a:f5:nginx:Unknown, a version-wildcard name.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import httpProbe, { conclude } from '../plugins/http_probe.mjs';
import { normalizeService } from '../utils/conclusion_utils.mjs';

const LONG_VERSION = `nginx/${'1.'.repeat(2000)}0`;
const FIXTURES = [
  // split: a CPE_MAP name, a slash, a version token
  { header: 'nginx/1.18.0', program: 'nginx', version: '1.18.0', cpe: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*' },
  { header: 'nginx/1.18.0 (Ubuntu)', program: 'nginx', version: '1.18.0', cpe: 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*' },
  { header: 'Apache/2.4.57 (Ubuntu)', program: 'Apache', version: '2.4.57',
    cpe: 'cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*' },
  { header: 'Microsoft-IIS/10.0', program: 'Microsoft-IIS', version: '10.0',
    cpe: 'cpe:2.3:a:microsoft:internet_information_services:10.0:*:*:*:*:*:*:*' },
  // today's row: a bare mapped name (no version read; no CPE now, see the header comment)
  { header: 'nginx', program: 'nginx', version: 'Unknown', cpe: null, today: true },
  // today's row: a name not in the table
  { header: 'Caddy/2.7.6', program: 'Caddy/2.7.6', version: 'Unknown', cpe: null, today: true },
  // today's row: a mapped name, a slash, no version token
  { header: 'nginx/', program: 'nginx/', version: 'Unknown', cpe: null, today: true },
  // today's row: hostile — CPE-special characters after the version, a second CPE glued on, a very long version
  { header: 'nginx/1.18.0:*?\\', program: 'nginx/1.18.0:*?\\', version: 'Unknown', cpe: null, today: true },
  { header: 'nginx/1.18.0;cpe:2.3:a:evil:x:1:*:*:*:*:*:*:*', program: 'nginx/1.18.0;cpe:2.3:a:evil:x:1:*:*:*:*:*:*:*',
    version: 'Unknown', cpe: null, today: true },
  { header: LONG_VERSION, program: LONG_VERSION, version: 'Unknown', cpe: null, today: true },
  // today's row: a version with a suffix ("update spill": parseVersion would file "1ubuntu1" as the CPE update, a name
  // NVD files nothing under, and the stated gap would become a silent zero), and a version part over 9 digits
  { header: 'nginx/1.18.0-1ubuntu1', program: 'nginx/1.18.0-1ubuntu1', version: 'Unknown', cpe: null, today: true },
  { header: 'Apache/2.4.57a', program: 'Apache/2.4.57a', version: 'Unknown', cpe: null, today: true },
  { header: `nginx/1.18.${'0'.repeat(40)}`, program: `nginx/1.18.${'0'.repeat(40)}`, version: 'Unknown', cpe: null, today: true },
  // today's row: a SHORTENED version (Apache `ServerTokens Minor` / `Major`, nginx's two parts): the header did not give
  // the whole version, and matching "2.4" against a CVE's range both lists CVEs a 2.4.57 host is not exposed to and
  // misses ones it is (architect [a6719a] G1, measured on Enterprise's _matchVersion)
  { header: 'Apache/2', program: 'Apache/2', version: 'Unknown', cpe: null, today: true },
  { header: 'Apache/2.4', program: 'Apache/2.4', version: 'Unknown', cpe: null, today: true },
  { header: 'Apache/2.4 (Ubuntu)', program: 'Apache/2.4 (Ubuntu)', version: 'Unknown', cpe: null, today: true },
  { header: 'nginx/1.18', program: 'nginx/1.18', version: 'Unknown', cpe: null, today: true },
  // today's row: IIS's own scheme is two parts, so one part is short for it too
  { header: 'Microsoft-IIS/10', program: 'Microsoft-IIS/10', version: 'Unknown', cpe: null, today: true },
  // today's row: a name that is an Object.prototype key, not a CPE_MAP key (no split through the prototype)
  { header: 'constructor/1.0.0', program: 'constructor/1.0.0', version: 'Unknown', cpe: null, today: true },
];

function serve(serverHeader) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.statusCode = 200;
      res.setHeader('Server', serverHeader);
      res.setHeader('Content-Type', 'text/html');
      res.end('<html>ok</html>');
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({ server, port: server.address().port }));
  });
}

async function rowFor(serverHeader) {
  const { server, port } = await serve(serverHeader);
  try {
    const result = await httpProbe.run('127.0.0.1', port);
    const rows = conclude({ result });
    assert.equal(rows.length, 1);
    return { row: normalizeService(rows[0]), port };
  } finally {
    server.close();
  }
}

for (const f of FIXTURES) {
  const label = f.header.length > 60 ? `${f.header.slice(0, 40)}… (${f.header.length} chars)` : f.header;
  test(`Server: ${label} -> program ${JSON.stringify(f.program.slice(0, 40))}, version ${f.version}, cpe ${f.cpe}`, async () => {
    const { row, port } = await rowFor(f.header);
    // identity: the http row, where it always was
    assert.equal(row.port, port);
    assert.equal(row.protocol, 'http');
    assert.equal(row.service, 'http');
    assert.equal(row.source, 'http');
    assert.equal(row.status, 'open');
    // the parse
    assert.equal(row.program, f.program);
    assert.equal(row.version, f.version);
    assert.equal(row.cpe, f.cpe);
    // the raw header stays in evidence, verbatim: info, banner, and the evidence row
    assert.equal(row.info, `Server: ${f.header}`);
    // the banner is the probe's own capture: status line, picked headers in order, CRLF-joined, cut at 512 characters
    assert.equal(row.banner, `200 OK\r\nserver: ${f.header}\r\ncontent-type: text/html`.slice(0, 512));
    assert.equal(row.evidence[0].probe_info, `Server: ${f.header}`);
  });
}

test('the fixture table holds split rows AND today rows (neither half is empty)', () => {
  assert.ok(FIXTURES.filter((f) => !f.today).length >= 4);
  assert.ok(FIXTURES.filter((f) => f.today).length >= 6);
});

test('a NETGEAR realm keeps the NETGEAR program whatever the Server header says (the fallback never runs)', async () => {
  const server = http.createServer((req, res) => {
    res.statusCode = 401;
    res.setHeader('WWW-Authenticate', 'Basic realm="NETGEAR R8000"');
    res.setHeader('Server', 'lighttpd/1.4.59');
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const result = await httpProbe.run('127.0.0.1', server.address().port);
    assert.match(String(result.program), /^NETGEAR R8000 HTTP Server$/);
    assert.equal(result.type, 'router');
  } finally {
    server.close();
  }
});
