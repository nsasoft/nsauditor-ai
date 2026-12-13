// tests/syn_scanner_no_version_detection.test.mjs
// A CHECKED PREMISE (board (ep), census site syn_scanner:246 carried at :318; architect ruling v558). conclude() writes
// nmap's product/version attribute (`p.version`) as the service record's `banner`, on a record whose program is always
// "Unknown". That is the TOOL's identification, not bytes the port sent, and Enterprise's `banner_not_identified` class
// would read it as a banner no product was identified in. It is null today only because the arguments ask nmap for no
// service detection: nmap writes product/version only with -sV (or -A, which includes it). If someone adds either, this
// test fails, and the banner must move off that field first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildNmapArgs } from '../plugins/syn_scanner.mjs';

// Any short-flag cluster that carries V after -s (-sV, -sSV), -A, or a --version-* option.
const VERSION_DETECTION = (a) => /^-s[A-Za-z]*V/.test(a) || a === '-A' || /^--version-/.test(a);

test('buildNmapArgs asks nmap for no service/version detection (no -sV, no -A, no --version-*)', () => {
  const saved = process.env.SYN_SCAN_PORTS;
  try {
    for (const ports of [undefined, '1-1024', 'T:22,80,U:53']) {
      if (ports === undefined) delete process.env.SYN_SCAN_PORTS; else process.env.SYN_SCAN_PORTS = ports;
      const args = buildNmapArgs('192.0.2.7');
      assert.ok(args.includes('-sS'), `positive control: the SYN scan flag is there (${args.join(' ')})`);
      assert.deepEqual(args.filter(VERSION_DETECTION), [], `ports ${ports}: ${args.join(' ')}`);
    }
  } finally { if (saved === undefined) delete process.env.SYN_SCAN_PORTS; else process.env.SYN_SCAN_PORTS = saved; }
});

test('the detector itself sees each version-detection form (so the assertion above can fail)', () => {
  for (const a of ['-sV', '-sSV', '-A', '--version-intensity', '--version-all']) assert.equal(VERSION_DETECTION(a), true, a);
  for (const a of ['-sS', '-Pn', '-T4', '-oX', '-p', '-v']) assert.equal(VERSION_DETECTION(a), false, a);
});
