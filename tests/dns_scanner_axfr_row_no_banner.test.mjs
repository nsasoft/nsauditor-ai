// tests/dns_scanner_axfr_row_no_banner.test.mjs
// Board (ep), producer half (architect ruling v558, census site dns_scanner:348 carried at :373). The DNS Scanner's
// adapter picks the first row whose info names `version.bind` or `example.com`. When version.bind, A and MX all failed,
// that is the AXFR row (`AXFR example.com …`, the default test domain), and the record took that row's `response_banner`,
// which is the plugin's own text (`axfrRes.info`: "AXFR timeout", "AXFR refused (rcode=5)", "AXFR success: N records"),
// on a record whose program is Unknown. G2 (v495) already kept it out of `statusFrom`, "kept for display".
//
// Now the record's banner is null when the picked row is the AXFR row. Its text stays in `info` and in the evidence row.
// C1: the conclusion before (Community 1.6.0's adapter, test./helpers/dns_scanner_conclude_v1_6_0.mjs, copied by
// script) and after differs in `banner` alone. C2: `report --since` from the 1.6.0-shaped run reads no change.
// The plugin's result rows below are DECLARED from plugins/dns_scanner.mjs run(): a failed query's row carries the
// failure as `probe_info` and `response_banner: null`; the AXFR row is `tcp` with `response_banner: axfrRes.info`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import concluder from '../plugins/result_concluder.mjs';
import { conclude } from '../plugins/dns_scanner.mjs';
import { conclude as conclude160 } from './helpers/dns_scanner_conclude_v1_6_0.mjs';
import { assertSinceReadsNoChange } from './helpers/since_drive.mjs';

const HOST = '192.0.2.53';
const failed = (info) => ({ probe_protocol: 'udp', probe_port: 53, probe_service: 'dns', probe_info: info, response_banner: null });
const axfr = (info, banner) => ({ probe_protocol: 'tcp', probe_port: 53, probe_service: 'dns', probe_info: info, response_banner: banner });
const result = (rows, over = {}) => ({ up: false, type: 'dns', program: 'Unknown', version: 'Unknown', axfrAllowed: null,
  axfrTested: 'no-answer', data: rows, ...over });
// [case, rows, result overrides] — the AXFR row is picked in each: version.bind, A and MX failed.
const AXFR_PICKED = [
  ['AXFR timed out', [failed('Timeout'), failed('Timeout'), failed('Timeout'), axfr('AXFR example.com not measured — AXFR timeout', 'AXFR timeout')], {}],
  ['AXFR refused', [failed('ECONNREFUSED'), failed('ECONNREFUSED'), failed('ECONNREFUSED'), axfr('AXFR example.com denied', 'AXFR refused (rcode=5)')], { axfrAllowed: false, axfrTested: true }],
  ['AXFR allowed', [failed('Timeout'), failed('Timeout'), failed('Timeout'), axfr('AXFR example.com allowed', 'AXFR success: 12 records')], { axfrAllowed: true, axfrTested: true }],
];
const one = async (fn, r) => { const recs = await fn({ host: HOST, result: r }); assert.equal(recs.length, 1); return recs[0]; };

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(fourth quadrant, first) the peer\'s bytes are still the banner: a version.bind TXT, an A answer', async () => {
  const vb = { probe_protocol: 'udp', probe_port: 53, probe_service: 'dns', probe_info: 'version.bind reply', response_banner: '9.18.24-1-Debian' };
  assert.equal((await one(conclude, result([vb], { up: true, program: 'BIND', version: '9.18.24' }))).banner, '9.18.24-1-Debian');
  const a = { probe_protocol: 'udp', probe_port: 53, probe_service: 'dns', probe_info: 'A example.com reply', response_banner: 'A example.com -> 93.184.215.14' };
  assert.equal((await one(conclude, result([failed('Timeout'), a], { up: true }))).banner, 'A example.com -> 93.184.215.14');
});

// ── THE DEFECT ────────────────────────────────────────────────────────────────────────────────────────────────────────
for (const [name, rows, over] of AXFR_PICKED) {
  test(`${name}: the AXFR row is picked, and the record's banner is null; its text stays in info and in the evidence`, async () => {
    const before = await one(conclude160, result(rows, over));
    assert.equal(before.banner, rows[3].response_banner, 'premise: 1.6.0 carried the plugin\'s AXFR text as the banner');
    assert.equal(before.program, 'Unknown');
    const rec = await one(conclude, result(rows, over));
    assert.equal(rec.banner, null);
    assert.equal(rec.info, rows[3].probe_info);
    assert.equal(rec.evidence.at(-1).response_banner, rows[3].response_banner, 'the evidence row is untouched');
  });
}

// ── C1 / C2 ───────────────────────────────────────────────────────────────────────────────────────────────────────────
const withoutBanner = (svc) => ({ ...svc, banner: '<x>' });
const svcs = (c) => (c.result ?? c).services;
test('C1: through the REAL concluder, 1.6.0\'s adapter and this one give conclusions that differ in `banner` alone', async () => {
  for (const [name, rows, over] of AXFR_PICKED) {
    const results = [{ id: '009', name: 'DNS Scanner', result: result(rows, over) }];
    const before = svcs(await concluder.run(results, { adapters: new Map([['009', { conclude: conclude160 }]]) }));
    const after = svcs(await concluder.run(results));
    assert.equal(before.length, 1, name); assert.equal(after.length, 1, name);
    assert.equal(before[0].banner, rows[3].response_banner, `${name}: premise`);
    assert.equal(after[0].banner, null, name);
    assert.deepEqual(withoutBanner(after[0]), withoutBanner(before[0]), `${name}: status, service, program, version and evidence unchanged`);
  }
});

test('C2: `report --since` from the 1.6.0-shaped run to the 1.7.0 run reads exactly what the same run against itself reads', async () => {
  for (const [, rows, over] of AXFR_PICKED) {
    const results = [{ id: '009', name: 'DNS Scanner', result: result(rows, over) }];
    const before = svcs(await concluder.run(results, { adapters: new Map([['009', { conclude: conclude160 }]]) }));
    const after = svcs(await concluder.run(results));
    await assertSinceReadsNoChange(HOST, [before, results], [after, results]);
  }
});
