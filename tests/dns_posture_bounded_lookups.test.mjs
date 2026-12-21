// tests/dns_posture_bounded_lookups.test.mjs
//
// Community 1.8.2 (board (nw), route (a); K2e). 060's record lookups went to Node's default resolver, which no setting of
// this plugin bounds: against a resolver that never answers (Docker's embedded DNS for a container name, measured v615)
// each lookup waited c-ares's own timeout and retries, and the 18 DKIM selectors were asked one after another, so the
// plugin ran 10-11 s there and hit the 30 s plugin budget against a silent upstream. Now every lookup of a run goes to ONE
// resolver bounded by DNS_AUDIT_TIMEOUT_MS: each lookup waits at most that long, the whole run's lookups share a deadline
// of twice that, and the DKIM selectors are asked together under it.
//
// THE ACCEPTANCE (the architect's): a lookup that hits the bound is recorded as NOT ANSWERED — an evidence gap — and never
// as "no record exists"; the silent run ends inside the budget; a domain with a real DMARC record still yields its finding.
//
// Nothing in the lookup path is stubbed: 060 asks a REAL resolver (c-ares), pointed at a REAL DNS server on loopback
// (fake_dns_server.mjs) through dns.setServers, so these legs drive the shipped resolver, its timeouts and its servers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { startFakeDns, T, encodeName } from './helpers/fake_dns_server.mjs';

const require = createRequire(import.meta.url);
const dnsP = require('node:dns').promises;

const ZONE = 'bounded.example';
const txt = (s) => Buffer.concat([Buffer.from([s.length]), Buffer.from(s, 'latin1')]);
const TYPE = Object.fromEntries(Object.entries(T).map(([k, v]) => [v, k]));

let HANDLER = () => null;
const server = await startFakeDns({ unref: true, handler: (q, info) => HANDLER(q, info) });
// The default resolver AND every resolver the plugin builds from dns.getServers() reach this server only: no leg sends
// a query off the machine, whichever resolver the code under test uses.
dnsP.setServers([server.entry]);

const { default: dnsSec } = await import('../plugins/060_dns_sec_auditor.mjs');

const ABSENCE_IDS = ['missing_spf', 'missing_dmarc', 'dkim_none_found', 'no_ns_records', 'no_mx', 'no_mx_a_fallback', 'no_caa', 'no_dnssec'];
const absenceFindings = (r) => Object.values(r.findings).flat().filter((i) => ABSENCE_IDS.includes(i.check)).map((i) => i.check);

async function run(timeoutMs, opts = {}) {
  process.env.DNS_AUDIT_TIMEOUT_MS = String(timeoutMs);
  const t0 = Date.now();
  const result = await Promise.race([
    dnsSec.run(ZONE, 0, opts),
    new Promise((r) => setTimeout(() => r('HUNG'), 20 * timeoutMs).unref()),
  ]);
  return { result, ms: Date.now() - t0 };
}

test('(first) ANSWERING — through the bounded resolver a real DMARC record still yields its finding, and the lookups go to the configured server', async () => {
  const seen = [];
  HANDLER = (q) => {
    const name = q.name.toLowerCase();
    seen.push(`${TYPE[q.type] ?? q.type} ${name}`);
    if (q.type === T.TXT && name === `_dmarc.${ZONE}`) return { answers: [{ type: 'TXT', data: txt('v=DMARC1; p=none; rua=mailto:d@bounded.example') }] };
    if (q.type === T.TXT && name === ZONE) return { answers: [{ type: 'TXT', data: txt('v=spf1 -all') }] };
    return { answers: [] }; // NOERROR, no record: a measured absence
  };
  const { result, ms } = await run(1000, { dkimSelectors: 'google,default' });
  assert.notEqual(result, 'HUNG');
  assert.ok(ms < 2500, `took ${ms} ms`);
  assert.ok(seen.includes(`TXT _dmarc.${ZONE}`), 'the DMARC question reached the configured server');
  assert.match(result.details.dmarcRecord, /^v=DMARC1; p=none/);
  assert.ok(result.findings.dmarc.some((i) => i.check === 'dmarc_policy_none'), 'the real record\'s finding');
  assert.deepEqual(result.details.notMeasured.filter((e) => e.check === 'dmarc' || e.check === 'spf'), []);
  assert.ok(result.findings.dkim.some((i) => i.check === 'dkim_none_found'), 'every selector answered NODATA: a measured absence');
});

test('SILENT — a resolver that never answers: the run ends at about twice DNS_AUDIT_TIMEOUT_MS, every check is NOT ANSWERED, and no absence is reported', async () => {
  HANDLER = () => null;
  const { result, ms } = await run(400);
  assert.notEqual(result, 'HUNG', 'the run must end inside its bound');
  assert.ok(ms < 1500, `two 400 ms rounds and the DNSSEC deadline end near 800 ms (took ${ms} ms)`);
  assert.equal(result.up, false, 'a run that measured nothing is not up');
  assert.deepEqual(absenceFindings(result), [], 'a lookup that hit the bound never reads as "no record exists"');
  const checks = new Set(result.details.notMeasured.map((e) => e.check));
  for (const c of ['spf', 'dmarc', 'dkim', 'ns', 'dnssec', 'mx', 'caa', 'wildcard']) assert.ok(checks.has(c), `${c} is recorded not measured`);
  for (const e of result.details.notMeasured) assert.match(e.code, /^E(TIMEOUT|CANCELLED)$/, `${e.check} ${e.name}: ${e.code}`);
  assert.match(result.reason, /^resolver failure on .*: those \d+ checks are not measured; no check was measured$/);
});

test('DOCKER SHAPE (v615) — A answers, TXT for one DKIM selector and the record types the embedded DNS drops never answer: those are gaps, the rest is measured', async () => {
  HANDLER = (q) => {
    const name = q.name.toLowerCase();
    if (q.type === T.A && name === ZONE) return { answers: [{ type: 'A' }] };
    if (q.type === T.TXT && name === `google._domainkey.${ZONE}`) return null; // silent
    if (q.type === T.TXT && name.endsWith(`._domainkey.${ZONE}`)) return { rcode: 3 }; // NXDOMAIN: measured
    if (q.type === T.A || q.type === T.AAAA) return { rcode: 3 };
    return null; // CNAME, NS, SOA, TXT, CAA, MX, DNSKEY, DS: silent
  };
  const { result, ms } = await run(400, { dkimSelectors: 'google,default,mail' });
  assert.notEqual(result, 'HUNG');
  assert.ok(ms < 1500, `took ${ms} ms`);
  const dkim = result.details.notMeasured.filter((e) => e.check === 'dkim');
  assert.deepEqual(dkim.map((e) => [e.name, e.code]), [[`google._domainkey.${ZONE}`, 'ETIMEOUT']], 'only the silent selector is a gap');
  assert.deepEqual(absenceFindings(result), [], 'no "none found", no missing DMARC/SPF from a lookup that did not answer');
  assert.deepEqual(result.records.A, ['192.0.2.1'], 'what answered is measured');
});

test('DKIM — the selectors are asked together under the shared deadline: 18 slow answers all land, in selector order', async () => {
  const KEY = 'v=DKIM1; k=rsa; p=' + 'A'.repeat(200);
  HANDLER = (q) => {
    const name = q.name.toLowerCase();
    if (q.type === T.TXT && name.endsWith(`._domainkey.${ZONE}`)) {
      const sel = name.split('.')[0];
      // `s1` answers LAST and `k3` FIRST; both carry a key; everything else NODATA, each after 300 ms.
      if (sel === 's1') return { answers: [{ type: 'TXT', data: txt(KEY) }], delayMs: 450 };
      if (sel === 'k3') return { answers: [{ type: 'TXT', data: txt(KEY) }] };
      return { answers: [], delayMs: 300 };
    }
    return { answers: [] };
  };
  const { result, ms } = await run(2000); // a first attempt of 666 ms hears every reply below on its first try
  assert.notEqual(result, 'HUNG');
  assert.ok(ms < 1500, `18 selectors x 300 ms one after another is 5.4 s; together, about 450 ms (took ${ms} ms)`);
  assert.deepEqual(result.details.notMeasured.filter((e) => e.check === 'dkim'), [], 'every selector answered inside the deadline');
  assert.deepEqual(result.details.dkimSelectors.map((s) => s.selector), ['s1', 'k3'], 'found selectors keep the configured order');
});

test('DEADLINE — the run\'s lookups share ONE deadline of twice the bound: four nameservers whose A lookups never answer end near 2T, each a gap, none lame', async () => {
  const NS = ['ns1', 'ns2', 'ns3', 'ns4'].map((l) => `${l}.${ZONE}`);
  HANDLER = (q) => {
    const name = q.name.toLowerCase();
    if (q.type === T.NS && name === ZONE) return { answers: NS.map((n) => ({ type: 'NS', data: encodeName(n) })) };
    if ((q.type === T.A || q.type === T.AAAA) && NS.includes(name)) return null; // silent
    return { answers: [] };
  };
  const { result, ms } = await run(400, { dkimSelectors: 'google' });
  assert.notEqual(result, 'HUNG');
  assert.ok(ms < 1300, `the nameservers are asked one after another: 4 x 400 ms with no shared deadline; about 800 with it (took ${ms} ms)`);
  const ns = result.details.notMeasured.filter((e) => e.check === 'ns');
  assert.deepEqual(ns.map((e) => [e.name, e.code]), NS.map((n) => [n, 'ETIMEOUT']), 'every nameserver is a gap — asked and cut, or left unasked by the deadline');
  assert.ok(!result.findings.ns.some((i) => i.check === 'ns_lame_delegation'), 'a nameserver that was not answered is never "lame"');
});

test('BUDGET BASIS — 060 declares the release its timing basis changed at; it runs under the default budget', () => {
  assert.equal(dnsSec.budgetBasisSince, '1.8.2');
  assert.equal(dnsSec.timeoutMs, undefined);
});
