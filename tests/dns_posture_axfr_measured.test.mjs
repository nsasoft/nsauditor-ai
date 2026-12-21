// tests/dns_posture_axfr_measured.test.mjs
// ─────────────────────────────────────────────────────────────────────────────
// THE ZONE-TRANSFER ATTEMPT IS MEASURED: WHAT EACH NAMESERVER ANSWERED, AND WHY A NAMESERVER WAS NOT ASKED.
//
// With the opt-in zone-transfer check on, plugin 060 used to read "open" from the first TCP chunk alone — RCODE 0 and more
// than 50 bytes — so a nameserver that answered an AXFR query with any record at all (an A record, a lone SOA) was graded
// `axfr_open` CRITICAL; and every other outcome — refused, NOTAUTH, a timeout, a refused connection, a reply cut short, a
// nameserver with no IPv4 address — left NOTHING, byte-identical to "the check was off".
//
// Now each nameserver carries a record: `{ attempted: true, address, outcome, … }` — `transferred` (RCODE 0, the answer
// opens with the zone's SOA and carries more records; `complete` when the closing SOA arrived), `answered-not-transferred`
// (RCODE 0 with anything else: no zone came back), `refused` (an error RCODE, or TCP/53 refused) or `no-answer` (a timeout,
// a transport error, a reply cut short — the AXFR check is then NOT MEASURED for that nameserver) — or
// `{ attempted: false, reason }` for one that was not asked. Only `transferred` is `axfr_open` (CRITICAL);
// `answered-not-transferred` is `axfr_answered_not_transferred` (LOW): the server answers AXFR queries instead of refusing
// them, and no zone left it.
//
// DRIVEN, OFFLINE: DNS answers from a per-test table; `net.createConnection` is a fake TCP/53 that replays crafted DNS
// messages per address — nothing leaves the process.
//
// FOURTH QUADRANT FIRST: a real transfer is still `axfr_open` and nothing else — or the narrowing could pass by never
// grading one.
// ─────────────────────────────────────────────────────────────────────────────
import './helpers/resolver_follows_dns_stubs.mjs'; // 060 asks a Resolver of its own (Community 1.8.2): the dns.promises stubs below still answer it
import './helpers/no_operator_home.mjs';
import './helpers/no_operator_dotenv.mjs';   // the C3 leg below imports cli.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { serveTable } from './helpers/table_dns_server.mjs';

const require = createRequire(import.meta.url);
const dnsP = require('node:dns').promises;
const net = require('node:net');

const ZONE = 'example.test';
let TABLE = {};
const answer = (type, name) => {
  const key = name.startsWith('nsauditor-wildcard-probe-') ? `A *.${ZONE}` : `${type} ${name}`;
  const v = key in TABLE ? TABLE[key] : 'ENODATA';
  if (typeof v === 'string') throw Object.assign(new Error(`query ${v} ${key}`), { code: v });
  return v;
};
for (const [k, t] of Object.entries({ resolve4: 'A', resolve6: 'AAAA', resolveCname: 'CNAME', resolveMx: 'MX', resolveNs: 'NS',
  resolveSoa: 'SOA', resolveTxt: 'TXT', resolveCaa: 'CAA', resolveAny: 'ANY' })) dnsP[k] = async (n) => answer(t, n);
dnsP.resolve = async (n, t = 'A') => answer(t, n);

// ── A fake TCP/53: per address, the bytes it sends back (or how it fails) ────────────────────────────────────────────
const TYPE = { A: 1, NS: 2, CNAME: 5, SOA: 6, TXT: 16 };
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const qname = (d) => Buffer.concat([...d.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)])), Buffer.from([0])]);
/** One TCP-framed DNS response: an RCODE and the answer records' types, in order. */
function message({ rcode = 0, types = [] }) {
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(0x1234, 0); hdr.writeUInt16BE(0x8400 | rcode, 2); hdr.writeUInt16BE(1, 4); hdr.writeUInt16BE(types.length, 6);
  const rrs = types.map((t) => Buffer.concat([Buffer.from([0xc0, 0x0c]), u16(TYPE[t]), u16(1), Buffer.from([0, 0, 1, 44]), u16(4),
    Buffer.from([192, 0, 2, 1])]));
  const body = Buffer.concat([hdr, qname(ZONE), u16(252), u16(1), ...rrs]);
  return Buffer.concat([u16(body.length), body]);
}
let SERVERS = {};
// How many connections were open at once: every attempt ends in destroy(), so open minus destroyed is in flight.
let OPEN = 0;
let MAX_OPEN = 0;
net.createConnection = (opts, onConnect) => {
  const s = new EventEmitter();
  const plan = SERVERS[opts.host] ?? { error: 'ECONNREFUSED' };
  if (plan.throwSync) throw Object.assign(new Error(plan.throwSync), { code: plan.throwSync });
  let destroyed = false;
  MAX_OPEN = Math.max(MAX_OPEN, ++OPEN);
  s.write = () => {
    if (plan.chunks) {
      const reply = () => {
        for (const c of plan.chunks) if (!destroyed) s.emit('data', c);
        if (plan.close !== false && !destroyed) s.emit('close');
      };
      if (plan.delayMs) setTimeout(reply, plan.delayMs); else setImmediate(reply);
    }
    return true;
  };
  s.destroy = () => { if (!destroyed) OPEN -= 1; destroyed = true; };
  setImmediate(() => {
    if (plan.error) return s.emit('error', Object.assign(new Error(plan.error), { code: plan.error }));
    if (plan.silent) return;
    onConnect?.();
  });
  return s;
};

// G-75 (b): 060 asks SOA, DNSKEY and DS by raw DNS to dns.getServers(). Point it at a localhost server answering from
// the same table, or this file sends real UDP to the machine's resolver.
await serveTable(answer);
// Every zone has an SOA at its apex. Since G-75 (b) the DNSSEC check walks up to it by raw DNS; a table with NS records
// and no SOA reads ENOAPEX (DNSSEC not measured), which is not this file's subject — so each table carries one.
const APEX_SOA = { [`SOA ${ZONE}`]: { nsname: `ns1.${ZONE}`, hostmaster: `hostmaster.${ZONE}`, serial: 1 } };
const { default: dnsSec } = await import('../plugins/060_dns_sec_auditor.mjs');

const NS1 = `ns1.${ZONE}`;
async function axfr(plan, { nsExtra = {}, opts = {} } = {}) {
  TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: [NS1, ...Object.keys(nsExtra)], [`A ${NS1}`]: ['192.0.2.53'], ...Object.fromEntries(
    Object.entries(nsExtra).flatMap(([n, v]) => Object.entries(v).map(([t, a]) => [`${t} ${n}`, a]))) };
  SERVERS = { '192.0.2.53': plan };
  const result = await dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 80, ...opts });
  const record = dnsSec.conclude({ result, host: ZONE })[0];
  const checks = result.findings.axfr.map((i) => `${i.check}:${i.severity}`);
  const ns = (name) => result.details.nameservers.find((n) => n.nameserver === name)?.axfr;
  return { result, record, checks, ns };
}
const full = (...msgs) => ({ chunks: [Buffer.concat(msgs.map(message))] });

// ── FOURTH QUADRANT FIRST ─────────────────────────────────────────────────────────────────────────────────────────────
test('(first) a real transfer — SOA, records, closing SOA — is axfr_open CRITICAL and nothing else', async () => {
  const { checks, ns, result } = await axfr(full({ types: ['SOA', 'NS', 'A', 'SOA'] }));
  assert.deepEqual(checks, ['axfr_open:critical']);
  assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'transferred', records: 4, firstType: 'SOA', complete: true });
  assert.deepEqual(result.details.notMeasured, []);
  assert.equal(result.details.axfrTested, true);
});
test('(first) a transfer across several messages and TCP chunks is still read whole', async () => {
  const bytes = Buffer.concat([message({ types: ['SOA', 'A'] }), message({ types: ['A', 'SOA'] })]);
  const { checks, ns } = await axfr({ chunks: [bytes.subarray(0, 7), bytes.subarray(7, 40), bytes.subarray(40)] });
  assert.deepEqual(checks, ['axfr_open:critical']);
  assert.equal(ns(NS1).records, 4);
});

test('a transfer the server ends WITHOUT its closing SOA is still transferred — complete:false, axfr_open with the cut on the finding', async () => {
  const { checks, ns, result } = await axfr(full({ types: ['SOA', 'NS', 'A'] }));
  assert.deepEqual(checks, ['axfr_open:critical'], 'graded by what left the server, never LOW');
  assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'transferred', records: 3, firstType: 'SOA', complete: false });
  assert.deepEqual([result.findings.axfr[0].records, result.findings.axfr[0].complete], [3, false], 'the cut is named on the finding');
});

// ── A REPLY WHOSE POINTER DOES NOT POINT BACKWARDS IS UNPARSEABLE (G-75 (b); EE VERDICT-v417 T2) ──────────────────────
// RFC 1035 4.1.4: a compression pointer names a PRIOR occurrence. Community 1.2.0 never checked where one points, so it read
// the record types behind a pointer to itself, forward, or into the header, and graded such a reply a complete transfer —
// axfr_open CRITICAL — from bytes no conforming server sends (measured on the 1.2.0 tarball: EE
// audit-evidence-samples/ee-2.2.1/z1/g75-t2-v355). Now the reply is unparseable: no finding, outcome no-answer EBADRESP,
// the AXFR check recorded not measured. The well-formed reply (pointer to the question name, offset 12) is the (first) leg.
/** One TCP-framed RCODE-0 reply, answers SOA A SOA, each owner name a pointer to `target(offset of that pointer)`. */
function pointerReply(target) {
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(0x1234, 0); hdr.writeUInt16BE(0x8400, 2); hdr.writeUInt16BE(1, 4); hdr.writeUInt16BE(3, 6);
  const parts = [hdr, qname(ZONE), u16(252), u16(1)];
  let o = 12 + qname(ZONE).length + 4;
  for (const t of ['SOA', 'A', 'SOA']) {
    const to = target(o);
    parts.push(Buffer.from([0xc0 | (to >> 8), to & 0xff]), u16(TYPE[t]), u16(1), Buffer.from([0, 0, 1, 44]), u16(4), Buffer.from([192, 0, 2, 1]));
    o += 16;
  }
  const body = Buffer.concat(parts);
  return Buffer.concat([u16(body.length), body]);
}
for (const [label, target] of [
  ['points at itself', (o) => o],
  ['points forward', (o) => o + 2],
  ['points into the header', () => 4],
]) {
  test(`a transfer whose owner-name pointer ${label} is unparseable: no finding, no-answer EBADRESP, the AXFR check not measured`, async () => {
    const { checks, ns, result } = await axfr({ chunks: [pointerReply(target)] });
    assert.deepEqual(checks, [], 'never axfr_open from a malformed reply');
    assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'no-answer', code: 'EBADRESP' });
    assert.deepEqual(result.details.notMeasured.map((e) => `${e.check}:${e.rrtype}:${e.name}:${e.code}`), [`axfr:AXFR:${NS1}:EBADRESP`]);
  });
}
test('(accept) the same builder with every pointer at offset 12 is the complete transfer — the builder is not what refuses', async () => {
  const { checks, ns } = await axfr({ chunks: [pointerReply(() => 12)] });
  assert.deepEqual(checks, ['axfr_open:critical']);
  assert.equal(ns(NS1).outcome, 'transferred');
});
// EE VERDICT-v418 C2: the bound is the START OF THE NAME the pointer ends, not the pointer. `01 61 C0 <start of this name>`
// points "strictly backwards" from the pointer and is a loop; CE 6934439 still graded such a reply transferred → axfr_open
// CRITICAL, the T2 defect with one more label in front (measured on the parser: EE
// audit-evidence-samples/ee-2.2.1/z1/architect-v418/drive_r2_pointer.out).
/** One TCP-framed RCODE-0 reply, answers SOA A SOA, each owner name the bytes `owner(offset of that owner)`. */
function ownerReply(owner) {
  const hdr = Buffer.alloc(12);
  hdr.writeUInt16BE(0x1234, 0); hdr.writeUInt16BE(0x8400, 2); hdr.writeUInt16BE(1, 4); hdr.writeUInt16BE(3, 6);
  const parts = [hdr, qname(ZONE), u16(252), u16(1)];
  let o = 12 + qname(ZONE).length + 4;
  for (const t of ['SOA', 'A', 'SOA']) {
    const name = Buffer.from(owner(o));
    parts.push(name, u16(TYPE[t]), u16(1), Buffer.from([0, 0, 1, 44]), u16(4), Buffer.from([192, 0, 2, 1]));
    o += name.length + 14;
  }
  const body = Buffer.concat(parts);
  return Buffer.concat([u16(body.length), body]);
}
test('(accept, first) owners written as a label, then a pointer to the question name at offset 12, are still the complete transfer', async () => {
  const { checks, ns } = await axfr({ chunks: [ownerReply(() => [3, 0x77, 0x77, 0x77, 0xc0, 0x0c])] });
  assert.deepEqual(checks, ['axfr_open:critical'], 'the commonest compressed owner a real server sends must parse');
  assert.equal(ns(NS1).outcome, 'transferred');
});
test('a transfer whose owners are a label, then a pointer to the start of the same name, is unparseable: no finding, no-answer EBADRESP, not measured', async () => {
  const { checks, ns, result } = await axfr({ chunks: [ownerReply((o) => [1, 0x61, 0xc0 | (o >> 8), o & 0xff])] });
  assert.deepEqual(checks, [], 'never axfr_open from a pointer loop');
  assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'no-answer', code: 'EBADRESP' });
  assert.deepEqual(result.details.notMeasured.map((e) => `${e.check}:${e.rrtype}:${e.name}:${e.code}`), [`axfr:AXFR:${NS1}:EBADRESP`]);
});

// ── ANSWERED, NOT TRANSFERRED ──────────────────────────────────────────────────────────────────────────────────────────
test('an SOA alone is answered-not-transferred — LOW, never axfr_open', async () => {
  const { checks, ns, result } = await axfr(full({ types: ['SOA'] }));
  assert.deepEqual(checks, ['axfr_answered_not_transferred:low']);
  assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'answered-not-transferred', records: 1, firstType: 'SOA' });
  assert.deepEqual([result.findings.axfr[0].records, result.findings.axfr[0].firstType], [1, 'SOA'], 'what came back is on the finding');
});
test('an answer whose first record is not the SOA (CNAME, A) is answered-not-transferred', async () => {
  const { checks, ns } = await axfr(full({ types: ['CNAME', 'A'] }));
  assert.deepEqual(checks, ['axfr_answered_not_transferred:low']);
  assert.equal(ns(NS1).firstType, 'CNAME');
  assert.equal(ns(NS1).records, 2);
});

// ── THE DETAIL IS THE FINDING'S IDENTITY: what the transfer carried is evidence ON the finding, never in its words ──────
// The cross-run delta keys a host finding on its title and a digest of its detail (utils/report_inputs.mjs), and Enterprise
// keys the same text. A record count in the detail made one open transfer a different finding each time the zone gained a
// record — read "resolved" beside a "new" one — and moved the 1.0.0 wording, so every open transfer would read resolved
// across the upgrade. The count, the cut and the first record's type stay on the finding and on the nameserver's record.
const V1_AXFR_OPEN = 'Zone transfer (AXFR) allowed on ns1.example.test (192.0.2.53) — entire zone is exposed';
async function identityOf(issue) {
  const { shapeFinding } = await import('../utils/report_inputs.mjs');
  const s = shapeFinding(ZONE, issue, '060', 'DNS Security Auditor');
  return [s.title, s.contentDigest];
}
test('(first) the detail still names its nameserver — two open nameservers are two findings, never one', async () => {
  TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: [NS1, `ns2.${ZONE}`], [`A ${NS1}`]: ['192.0.2.53'], [`A ns2.${ZONE}`]: ['192.0.2.54'] };
  SERVERS = { '192.0.2.53': full({ types: ['SOA', 'A', 'SOA'] }), '192.0.2.54': full({ types: ['SOA', 'A', 'SOA'] }) };
  const result = await dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 80 });
  const open = result.findings.axfr.filter((i) => i.check === 'axfr_open');
  assert.equal(open.length, 2);
  assert.notDeepEqual(await identityOf(open[0]), await identityOf(open[1]));
});
test('axfr_open keeps its 1.0.0 wording verbatim, and a zone of another size is the SAME finding', async () => {
  const small = (await axfr(full({ types: ['SOA', 'A', 'SOA'] }))).result.findings.axfr[0];
  const large = (await axfr(full({ types: ['SOA', 'NS', 'A', 'A', 'TXT', 'SOA'] }))).result.findings.axfr[0];
  assert.equal(small.detail, V1_AXFR_OPEN);
  assert.deepEqual([small.records, large.records], [3, 6], 'the count is still measured, on the finding');
  assert.deepEqual(await identityOf(large), await identityOf(small));
});
test('a transfer cut before its closing SOA is the same finding as a whole one — the cut is on the finding', async () => {
  const whole = (await axfr(full({ types: ['SOA', 'A', 'SOA'] }))).result.findings.axfr[0];
  const cut = (await axfr(full({ types: ['SOA', 'A'] }))).result.findings.axfr[0];
  assert.deepEqual([whole.complete, cut.complete], [true, false]);
  assert.deepEqual(await identityOf(cut), await identityOf(whole));
});
test('axfr_answered_not_transferred: what came back is on the finding, and its words do not move with it', async () => {
  const soa = (await axfr(full({ types: ['SOA'] }))).result.findings.axfr[0];
  const cname = (await axfr(full({ types: ['CNAME', 'A'] }))).result.findings.axfr[0];
  assert.deepEqual([soa.check, cname.check], ['axfr_answered_not_transferred', 'axfr_answered_not_transferred']);
  assert.deepEqual([[soa.records, soa.firstType], [cname.records, cname.firstType]], [[1, 'SOA'], [2, 'CNAME']]);
  assert.deepEqual(await identityOf(cname), await identityOf(soa));
});

// ── THE ATTEMPTS RUN TOGETHER: six silent nameservers cost one timeout, not six ─────────────────────────────────────────
// One attempt after another, a nameserver that never answers costs the full timeout (5 s by default) each, so six of them
// spent the plugin's whole time budget on this one check. Each nameserver keeps its own record whatever order the answers
// arrive in.
test('(first) answers that arrive out of order are each attributed to their own nameserver, findings in nameserver order', async () => {
  const [NS2, NS3] = [`ns2.${ZONE}`, `ns3.${ZONE}`];
  TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: [NS1, NS2, NS3], [`A ${NS1}`]: ['192.0.2.53'], [`A ${NS2}`]: ['192.0.2.54'], [`A ${NS3}`]: ['192.0.2.55'] };
  SERVERS = { '192.0.2.53': { ...full({ types: ['SOA', 'A', 'SOA'] }), delayMs: 40 }, '192.0.2.54': full({ rcode: 5, types: [] }),
    '192.0.2.55': { ...full({ types: ['SOA'] }), delayMs: 15 } };
  const result = await dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 400 });
  const outcome = (n) => result.details.nameservers.find((x) => x.nameserver === n).axfr;
  assert.deepEqual([outcome(NS1), outcome(NS2), outcome(NS3)].map((a) => `${a.address}:${a.outcome}`),
    ['192.0.2.53:transferred', '192.0.2.54:refused', '192.0.2.55:answered-not-transferred']);
  assert.deepEqual(result.findings.axfr.map((i) => `${i.check}:${i.nameserver}`),
    [`axfr_open:${NS1}`, `axfr_answered_not_transferred:${NS3}`]);
});
test('six silent nameservers are six attempts in flight at once — each its own no-answer, in nameserver order', async () => {
  const names = [1, 2, 3, 4, 5, 6].map((i) => `ns${i}.${ZONE}`);
  TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: names, ...Object.fromEntries(names.map((n, i) => [`A ${n}`, [`192.0.2.${60 + i}`]])) };
  SERVERS = Object.fromEntries(names.map((_, i) => [`192.0.2.${60 + i}`, { silent: true }]));
  MAX_OPEN = 0;
  const result = await dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 80 });
  assert.equal(MAX_OPEN, 6);
  assert.equal(OPEN, 0, 'every attempt ended its connection');
  assert.deepEqual(result.details.nameservers.map((n) => n.axfr.outcome), Array(6).fill('no-answer'));
  assert.deepEqual(result.details.notMeasured.filter((e) => e.check === 'axfr').map((e) => e.name), names);
});

test('an attempt that throws while an earlier one is still waiting fails the run as before — never an unhandled rejection', async () => {
  const NS2 = `ns2.${ZONE}`;
  TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: [NS1, NS2], [`A ${NS1}`]: ['192.0.2.53'], [`A ${NS2}`]: ['192.0.2.54'] };
  SERVERS = { '192.0.2.53': { ...full({ types: ['SOA', 'A', 'SOA'] }), delayMs: 40 }, '192.0.2.54': { throwSync: 'EINVAL' } };
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  const listeners = process.listeners('unhandledRejection');
  process.removeAllListeners('unhandledRejection');
  process.on('unhandledRejection', onUnhandled);
  try {
    await assert.rejects(dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 400 }), /EINVAL/);
    await new Promise((r) => setTimeout(r, 60));
  } finally {
    process.removeListener('unhandledRejection', onUnhandled);
    for (const l of listeners) process.on('unhandledRejection', l);
  }
  assert.deepEqual(unhandled, []);
});

// ── TWO MEASUREMENTS, TWO SUBJECTS: plugin 009 asks the scanned host; 060 asks each of the domain's nameservers ─────────
test('(w) the two zone-transfer checks are named by their own subjects, and the README says when they measure one fact', async () => {
  const { rowOf } = await import('../utils/service_flags.mjs');
  assert.match(rowOf('axfrAllowed').label, /this host serves the DNS_AXFR_DOMAIN zone to anyone who asks/);
  assert.match(rowOf('dnsSecurity').label, /whether each of the domain's nameservers serves the zone to anyone/);
  const readme = (await import('node:fs')).readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.ok(readme.includes('two measurements of one exposure, not two exposures'), 'the coincidence is stated');
  assert.ok(!readme.includes('records only an open transfer'), 'the sentence c1a3b79 made false is gone');
});

// ── REFUSED: MEASURED, NOT GRADED ──────────────────────────────────────────────────────────────────────────────────────
for (const [label, rcode] of [['REFUSED', 5], ['NOTAUTH', 9], ['SERVFAIL', 2]]) {
  test(`${label} is a measured refusal: no finding, the record says so`, async () => {
    const { checks, ns, result } = await axfr(full({ rcode, types: [] }));
    assert.deepEqual(checks, []);
    assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'refused', rcode });
    assert.deepEqual(result.details.notMeasured, []);
  });
}
test('TCP/53 refusing the connection is a measured refusal too', async () => {
  const { checks, ns } = await axfr({ error: 'ECONNREFUSED' });
  assert.deepEqual(checks, []);
  assert.deepEqual(ns(NS1), { attempted: true, address: '192.0.2.53', outcome: 'refused', code: 'ECONNREFUSED' });
});

// ── NO ANSWER: THE AXFR CHECK IS NOT MEASURED FOR THAT NAMESERVER ──────────────────────────────────────────────────────
for (const [label, plan, code] of [
  ['a timeout', { silent: true }, 'ETIMEOUT'],
  ['a transport error', { error: 'EHOSTUNREACH' }, 'EHOSTUNREACH'],
  ['a reply cut short before its message ends', { chunks: [message({ types: ['SOA', 'A'] }).subarray(0, 20)] }, 'ECLOSED'],
]) {
  test(`${label}: no finding, outcome no-answer, and the AXFR check is recorded not measured`, async () => {
    const { checks, ns, result } = await axfr(plan);
    assert.deepEqual(checks, []);
    assert.equal(ns(NS1).outcome, 'no-answer');
    assert.equal(ns(NS1).code, code);
    assert.deepEqual(result.details.notMeasured.map((e) => `${e.check}:${e.rrtype}:${e.name}:${e.code}`), [`axfr:AXFR:${NS1}:${code}`]);
    assert.equal(result.up, false);
    assert.match(result.reason, /AXFR \(/);
  });
}

// ── NOT ATTEMPTED, WITH THE REASON ─────────────────────────────────────────────────────────────────────────────────────
test('a nameserver with only an IPv6 address is not attempted — reason no-ipv4-address', async () => {
  const { ns, record } = await axfr(full({ rcode: 5, types: [] }), { nsExtra: { [`ns6.${ZONE}`]: { AAAA: ['2001:db8::53'] } } });
  assert.deepEqual(ns(`ns6.${ZONE}`), { attempted: false, reason: 'no-ipv4-address' });
  assert.ok(record.dnsSecurity.axfrNotAttempted.some((n) => n.nameserver === `ns6.${ZONE}` && n.reason === 'no-ipv4-address'));
});
test('a nameserver that does not resolve is not attempted — reason does-not-resolve', async () => {
  const { ns } = await axfr(full({ rcode: 5, types: [] }), { nsExtra: { [`gone.${ZONE}`]: { A: 'ENOTFOUND' } } });
  assert.deepEqual(ns(`gone.${ZONE}`), { attempted: false, reason: 'does-not-resolve' });
});
test('a nameserver whose address lookup failed is not attempted — reason address-unknown', async () => {
  const { ns } = await axfr(full({ rcode: 5, types: [] }), { nsExtra: { [`ns3.${ZONE}`]: { A: 'ETIMEOUT' } } });
  assert.deepEqual(ns(`ns3.${ZONE}`), { attempted: false, reason: 'address-unknown' });
});
test('with the check off, no nameserver is asked and none carries a record — axfrTested says why', async () => {
  const { result, checks } = await axfr(full({ types: ['SOA', 'A', 'SOA'] }), { opts: { checkAxfr: false } });
  assert.deepEqual(checks, []);
  assert.equal(result.details.axfrTested, 'opt-in-off');
  assert.ok(result.details.nameservers.every((n) => n.axfr === undefined));
});

// ── THE HISTORY DELTA: an open transfer, then a run with the check off, is not compared — never "fixed" ─────────────────
test('(delta) axfr_open, then a run with the zone-transfer check OFF: not compared with why, never cleared', async () => {
  const [{ default: concluder }, { historyServiceEntry, historyHostEntry, computeDiff }, { FINDINGS_COUNT_BASIS }] = await Promise.all([
    import('../plugins/result_concluder.mjs'), import('../utils/scan_history.mjs'), import('../utils/report_inputs.mjs')]);
  const line = async (opts) => {
    const { result } = await axfr(full({ types: ['SOA', 'A', 'SOA'] }), { opts });
    const c = await concluder.run([{ id: '060', name: 'DNS Security Auditor', result }]);
    return { findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'pro',
      services: c.services.map(historyServiceEntry), ...historyHostEntry({ result: c }) };
  };
  const on = await line({});
  const d = computeDiff(await line({ checkAxfr: false }), on);
  const h = d.changedFlags.find((c) => c.port == null) ?? { cleared: [], notCompared: [] };
  // Identified by its nameserver (basis v2): the exact id, so a negative check cannot pass on a spelling nobody writes.
  assert.ok(!h.cleared.includes(`dnsSecurity:axfr_open@${NS1}`), JSON.stringify(h));
  assert.ok(h.notCompared.some((n) => n.id === `dnsSecurity:axfr_open@${NS1}`), JSON.stringify(h));
  // And with the check ON in both runs, a transfer that stops IS compared — it reads cleared.
  const refusedNow = await (async () => {
    const { result } = await axfr(full({ rcode: 5, types: [] }));
    const c = await concluder.run([{ id: '060', name: 'DNS Security Auditor', result }]);
    return { findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'pro',
      services: c.services.map(historyServiceEntry), ...historyHostEntry({ result: c }) };
  })();
  const fixed = computeDiff(refusedNow, on).changedFlags.find((c) => c.port == null) ?? { cleared: [] };
  assert.ok(fixed.cleared.includes(`dnsSecurity:axfr_open@${NS1}`), JSON.stringify(fixed));
});
test('(delta) the transfer moves from ns1 to ns2 between two runs: cleared on ns1 AND appeared on ns2 — never "no change"', async () => {
  const [{ default: concluder }, { historyServiceEntry, historyHostEntry, computeDiff }, { FINDINGS_COUNT_BASIS }] = await Promise.all([
    import('../plugins/result_concluder.mjs'), import('../utils/scan_history.mjs'), import('../utils/report_inputs.mjs')]);
  const NS2 = `ns2.${ZONE}`;
  const line = async (one, two) => {
    TABLE = { ...APEX_SOA, [`NS ${ZONE}`]: [NS1, NS2], [`A ${NS1}`]: ['192.0.2.53'], [`A ${NS2}`]: ['198.51.100.53'] };
    SERVERS = { '192.0.2.53': one, '198.51.100.53': two };
    const result = await dnsSec.run(ZONE, 0, { checkAxfr: true, timeoutMs: 200 });
    const c = await concluder.run([{ id: '060', name: 'DNS Security Auditor', result }]);
    return { findingsCount: 0, findingsCountBasis: FINDINGS_COUNT_BASIS, tier: 'pro',
      services: c.services.map(historyServiceEntry), ...historyHostEntry({ result: c }) };
  };
  const open = full({ types: ['SOA', 'A', 'SOA'] });
  const refused = full({ rcode: 5, types: [] });
  const h = computeDiff(await line(refused, open), await line(open, refused)).changedFlags.find((c) => c.port == null);
  assert.ok(h, 'the swap is a change');
  assert.deepEqual(h.appeared.filter((id) => id.startsWith('dnsSecurity:axfr')), [`dnsSecurity:axfr_open@${NS2}`]);
  assert.deepEqual(h.cleared.filter((id) => id.startsWith('dnsSecurity:axfr')), [`dnsSecurity:axfr_open@${NS1}`]);
});

// ── G-75 (f) C3-LEG (EE VERDICT-v418 §4): axfr_open → AXFR not measured is NEVER a fix ───────────────────────────────────
// Run 1: the nameserver transfers the zone (axfr_open CRITICAL). Run 2: its transfer is unparseable (EBADRESP), so the
// AXFR check is not measured. `report --since` must not list axfr_open as resolved: the row is held NOT COMPARABLE by run
// 2's gap. Each run is the REAL 060 result above, written by the REAL scanSingleHost and run-record writers and read by the
// REAL runReport (the shape of the F-060 legs in dns_posture_resolver_failure_not_absence.test.mjs). The accept, FIRST:
// a nameserver that now REFUSES the transfer is a measured refusal, so the same row DOES read resolved.
async function sinceAxfr(planA, planB) {
  const { scanSingleHost, runReport } = await import('../cli.mjs');
  const { default: PluginManager } = await import('../plugin_manager.mjs');
  const { default: concluder } = await import('../plugins/result_concluder.mjs');
  const { resolveCapabilities } = await import('../utils/capabilities.mjs');
  const { newRunId, writeRunStart, finalizeRunRecord } = await import('../utils/run_record.mjs');
  const { sealRunRecord } = await import('../utils/run_chain.mjs');
  const outRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-axfr-since-'));
  const results = [];
  const mk = async (startedAt, plan) => {
    const { result } = await axfr(plan);
    results.push(result);
    const runId = newRunId();
    await writeRunStart(outRoot, { runId, startedAt, hostsRequested: ['192.0.2.10'], pluginsRequested: ['060'], portsRequested: '',
      tier: 'pro', ceVersion: '0.2.54', eeVersion: null, prevDigest: null });
    const keep = { out: process.env.SCAN_OUT_PATH, lic: process.env.NSAUDITOR_LICENSE_KEY };
    process.env.SCAN_OUT_PATH = outRoot; process.env.NSAUDITOR_LICENSE_KEY = 'not-a-licence';
    try {
      const pm = await PluginManager.create({ plugins: [{ ...dnsSec, requirements: {}, runStrategy: 'single', run: async () => result }, concluder] });
      const absent = () => { throw Object.assign(new Error('not installed'), { code: 'MODULE_NOT_FOUND' }); };
      await scanSingleHost(pm, '192.0.2.10', 'all', { resolveEE: absent, runId }, 'basic');
    } finally {
      for (const [k, v] of [['SCAN_OUT_PATH', keep.out], ['NSAUDITOR_LICENSE_KEY', keep.lic]]) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
    await finalizeRunRecord(outRoot, runId, { finishedAt: startedAt });
    await sealRunRecord(outRoot, runId);
    return runId;
  };
  const a = await mk('2026-09-01T10:00:00.000Z', planA); const b = await mk('2026-09-08T10:00:00.000Z', planB);
  const rep = await runReport({ from: outRoot, format: 'executive', run: b, since: a, out: path.join(outRoot, 'exec.html') }, resolveCapabilities('pro'));
  assert.equal(rep.code, 0, rep.stderr);
  // Every row of the delta is on the written page ("Since Last Scan"); the stdout prints only the held ones.
  const page = fs.readFileSync(path.join(outRoot, 'exec.html'), 'utf8');
  fs.rmSync(outRoot, { recursive: true, force: true });
  const at = page.indexOf('Since Last Scan');
  const sect = at < 0 ? '' : page.slice(at, page.indexOf('</table>', at));
  const strip = (x) => x.replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
  const rows = (sect.match(/<tr[\s\S]*?<\/tr>/g) ?? []).slice(1).map((tr) => (tr.match(/<td[\s\S]*?<\/td>/g) ?? []).map(strip));
  const m = rep.stdout.match(/(\d+) new · (\d+) resolved · (\d+) changed · (\d+) not-comparable · (\d+) unchanged/);
  assert.ok(m, `the delta line: ${rep.stdout.slice(0, 300)}`);
  const open = results[0].findings.axfr.find((i) => i.check === 'axfr_open');
  assert.ok(open, 'premise: run 1 graded axfr_open');
  const held = rep.stdout.split('\n').filter((l) => l.includes('  NOT COMPARABLE') && l.includes(open.detail.slice(0, 40)));
  const change = rows.filter((r) => (r[1] ?? '').startsWith(open.detail.slice(0, 40))).map((r) => r[0]);
  return { stdout: rep.stdout, results, n: { new: +m[1], resolved: +m[2], notComparable: +m[4] }, held, change };
}
const TRANSFER = full({ types: ['SOA', 'NS', 'A', 'SOA'] });
test('C3 (accept, first): axfr_open → the nameserver REFUSES the transfer (measured) — axfr_open reads RESOLVED', async () => {
  const d = await sinceAxfr(TRANSFER, { chunks: [message({ rcode: 5 })] });
  assert.deepEqual(d.results[1].details.notMeasured, [], 'premise: run 2 measured the refusal');
  assert.deepEqual(d.change, ['resolved'], d.stdout);
  assert.deepEqual([d.n.new, d.n.resolved, d.n.notComparable], [0, 1, 0], d.stdout);
});
test('C3: axfr_open → AXFR not measured (an unparseable transfer, EBADRESP) — axfr_open is NOT resolved: held NOT COMPARABLE by the gap', async () => {
  const d = await sinceAxfr(TRANSFER, { chunks: [pointerReply((o) => o)] });
  assert.deepEqual(d.results[1].details.notMeasured.map((e) => `${e.check}:${e.rrtype}:${e.name}:${e.code}`), [`axfr:AXFR:${NS1}:EBADRESP`],
    'premise: run 2 recorded the AXFR check not measured');
  assert.deepEqual([d.n.new, d.n.resolved], [0, 0], d.stdout);
  assert.deepEqual(d.change, ['not-comparable'], d.stdout);
  assert.equal(d.held.length, 1, d.stdout);
  assert.match(d.held[0], /NOT COMPARABLE \(disappeared\) .* — evidence-gap: .*: Evidence gap: the AXFR check was not measured/);
});
