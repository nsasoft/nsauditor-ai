// tests/cpe_vendor_matches_nvd.test.mjs
// The CPE map must name the vendor NVD files a product's CVEs under TODAY. A CPE built with a vendor NVD has
// stopped using matches almost nothing, online (`cpeName`) or in an offline store, and an empty answer reads as
// "no known CVEs": a false clean on every host that runs the product.
//
// The rows are DECLARED, not computed (no network in a test). They were measured on 2026-12-16 UTC against the
// NVD CVE JSON 2.0 year files 2002-2025 (vulnerable rows only; record
// audit-evidence-samples/ee-2.2.1/z1/v585/n241-measure/README.md, section 4) and, for nginx, against the NVD API:
//   nginx   nginx:nginx 2 records (both also filed under f5)  · f5:nginx 41, 2009-2025.
//           cpe nginx:nginx:1.18.0 → 0 CVEs online; f5:nginx:1.18.0 → 6 (5 HIGH, CVE-2021-23017 among them).
//   vsftpd  beasts:vsftpd 2 records, both 2004              · vsftpd_project:vsftpd 5, 2011-2021
//           (CVE-2011-2523, the 2.3.4 backdoor; CVE-2021-30047, 3.0.3).
//   bftpd   bftpd:bftpd 2 records, 2007                     · bftpd_project:bftpd 3, 2017-2020
//           (CVE-2017-16892 < 4.7.0 and CVE-2020-6835 < 5.4 both cover the 1.6.6 a test router runs).
// What changes this table: NVD moving a product to another vendor again. Re-measure with the record's
// cpemap_audit.mjs over a fresh store before editing a row.
import assert from 'node:assert/strict';
import test from 'node:test';
import { generateCpe, CPE_MAP } from '../utils/cpe.mjs';

const NVD_VENDOR = [
  // [program as a plugin reports it, version, the CPE NVD answers for]
  ['nginx', '1.18.0', 'cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*'],
  ['vsftpd', '2.3.4', 'cpe:2.3:a:vsftpd_project:vsftpd:2.3.4:*:*:*:*:*:*:*'],
  ['bftpd', '1.6.6', 'cpe:2.3:a:bftpd_project:bftpd:1.6.6:*:*:*:*:*:*:*'],
];

for (const [program, version, cpe] of NVD_VENDOR) {
  test(`generateCpe(${program}, ${version}) names the vendor NVD files ${program} under`, () => {
    assert.equal(generateCpe(program, version), cpe);
  });
}

// The vendors NVD left: no entry of the map may name one again (a second alias spelling of the same program
// would otherwise reintroduce the false clean through a different key).
const ABANDONED = ['nginx:nginx', 'beasts:vsftpd', 'bftpd:bftpd'];

test('no CPE_MAP entry names a vendor:product NVD has moved away from', () => {
  const named = Object.entries(CPE_MAP).map(([alias, e]) => [alias, `${e.vendor}:${e.product}`]);
  const stale = named.filter(([, vp]) => ABANDONED.includes(vp));
  assert.deepEqual(stale, [], `entries still on an abandoned vendor: ${JSON.stringify(stale)}`);
});

test('the abandoned list is live: each product it names is still in the map under another vendor', () => {
  // Guards the guard: if a product leaves the map, the row above would pass vacuously for it.
  for (const vp of ABANDONED) {
    const product = vp.split(':')[1];
    assert.ok(Object.values(CPE_MAP).some((e) => e.product === product), `${product} is no longer in CPE_MAP`);
  }
});
