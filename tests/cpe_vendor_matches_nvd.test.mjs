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

test('no CPE_MAP entry has a vendor:product NVD moved away from as its PRIMARY name', () => {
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

// ── The other names NVD files the SAME software under (`alsoFiledAs`) ─────────────────────────────────────────────
// A product's CVEs are not all under one vendor:product. NVD renamed products (oracle:mysql → oracle:mysql_server,
// f5:nginx → f5:nginx_open_source for 2024 on), and older records keep a former vendor (beasts:vsftpd, bftpd:bftpd).
// Measured online 2026-12-16: nginx 1.24.0 returns 2 CVEs under f5:nginx and 28 more under f5:nginx_open_source;
// MySQL 8.0.33 returns 111 under oracle:mysql and 125 more under oracle:mysql_server. The lookup queries every name.
//
// The table is DECLARED for EVERY key of the map (the universe is pinned below), from a census of the NVD year files
// 2002-2025 by product stem (architect seat, stem_census.mjs/.out in the record z1/v585/n241-measure/), each kept
// name checked against its records' descriptions. Counts are vulnerable-row records in that census.
// NOT names of the same software, so not listed (each read in the record): oracle:http_server, ibm:http_server and
// the other *:http_server products; apache:apache_http_server (one record, a third-party module); every other F5
// product (nginx_plus, nginx_controller, nginx_ingress_controller, nginx_unit, ...); kubernetes:ingress-nginx;
// mysql_project:mysql and mysqljs:mysql (Node.js libraries); communityserver.org:community_server (forum software);
// apache_tomcat:apache_tomcat (JavaMail as Tomcat bundles it); samba:samba_server (Apple's OS X Samba); redis.js:redis;
// distro packages (redhat:openssl, redhat:vsftpd, fedoraproject:unbound, debian:apache, novell:*, sgi:samba);
// anynines:* (a service broker); jenkins:mongodb (a plugin). Watch: open-xchange:dovecot (3, all 2025) is listed
// though its records are also under dovecot:dovecot today.
const ALSO_FILED_AS = {
  'nginx':         ['f5:nginx_open_source', 'nginx:nginx'],            // 8 (2024-2025) · 2 (2009, former)
  'openssh':       [],
  'apache':        [],
  'proftpd':       ['proftpd_project:proftpd'],                        // 19 (1999-2009)
  'pure-ftpd':     ['pureftpd:pureftpd'],                              // 1 (2004)
  'bftpd':         ['bftpd:bftpd', 'max-wilhelm_bruker:bftpd', 'jesse_smith:bftpd'], // 2 · 2 · 1 (former)
  'isc bind':      [],
  'bind':          [],
  'microsoft-iis': ['microsoft:internet_information_server'],          // 107 (1999-2010)
  'iis':           ['microsoft:internet_information_server'],
  'lighttpd':      [],
  'tomcat':        [],
  'mysql':         ['oracle:mysql_server', 'mysql:mysql', 'mysql:community_server', 'mysql:mysql_server',
                    'mysql:mysql_community_server', 'mysql:mysql_enterprise_server'], // 242 · 92 · 4 · 2 · 2 · 1
  'postgresql':    [],
  'mongodb':       [],
  'redis':         ['redislabs:redis'],                                // 22 (2013-2021), none also under redis:redis
  'opensearch':    [],
  'elasticsearch': ['elasticsearch:elasticsearch'],                    // 4 (2014-2015)
  'vsftpd':        ['beasts:vsftpd'],                                  // 2 (2004, former)
  'dropbear':      [],
  'exim':          ['university_of_cambridge:exim'],                   // 10 (1999-2005)
  'postfix':       ['wietse_venema:postfix'],                          // 4 (2001-2005)
  'dovecot':       ['timo_sirainen:dovecot', 'open-xchange:dovecot'],  // 3 (2006) · 3 (2025)
  'openssl':       [],
  'dnsmasq':       ['dnsmasq:dnsmasq', 'the_kelleys:dnsmasq'],         // 2 (2005-2006) · 1 (2008)
  'unbound':       ['unbound:unbound'],                                // 3 (2011-2012)
  'net-snmp':      [],
  'samba':         [],
};

const namesOf = (e) => (e.alsoFiledAs ?? []).map((n) => `${n.vendor}:${n.product}`);

test('the declared table covers exactly the keys of CPE_MAP (the universe is pinned)', () => {
  assert.deepEqual(Object.keys(CPE_MAP).sort(), Object.keys(ALSO_FILED_AS).sort());
});

for (const [key, names] of Object.entries(ALSO_FILED_AS)) {
  test(`CPE_MAP['${key}'].alsoFiledAs is the declared list`, () => {
    assert.deepEqual(namesOf(CPE_MAP[key]), names);
  });
}

test('alsoFiledAs entries are { vendor, product } strings, never the primary name, never repeated', () => {
  for (const [key, e] of Object.entries(CPE_MAP)) {
    for (const n of e.alsoFiledAs ?? []) {
      assert.deepEqual(Object.keys(n).sort(), ['product', 'vendor'], key);
      assert.ok(typeof n.vendor === 'string' && /^[a-z0-9_.-]+$/.test(n.vendor), `${key}: vendor ${n.vendor}`);
      assert.ok(typeof n.product === 'string' && /^[a-z0-9_.-]+$/.test(n.product), `${key}: product ${n.product}`);
    }
    const names = namesOf(e);
    assert.ok(!names.includes(`${e.vendor}:${e.product}`), `${key}: the primary name is listed as an alias`);
    assert.equal(new Set(names).size, names.length, `${key}: a name is repeated`);
  }
});

test('keys that share a primary name share the same alias list', () => {
  const byPrimary = new Map();
  for (const [key, e] of Object.entries(CPE_MAP)) {
    const p = `${e.vendor}:${e.product}`;
    if (!byPrimary.has(p)) byPrimary.set(p, [key, namesOf(e)]);
    else assert.deepEqual(namesOf(e), byPrimary.get(p)[1], `${key} vs ${byPrimary.get(p)[0]}`);
  }
});

test('every abandoned primary name is still queried, as an alias of the product that left it', () => {
  // The vendor fix moved these off the primary; nothing filed under them may stop being matched (a CVE that leaves a
  // row set reads as RESOLVED in the cross-run delta: architect [1b275d] C1).
  for (const vp of ABANDONED) {
    assert.ok(Object.values(CPE_MAP).some((e) => namesOf(e).includes(vp)), `${vp} is queried by no entry`);
  }
});
