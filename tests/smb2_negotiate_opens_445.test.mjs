/**
 * A COMPLETED SMB2 NEGOTIATE OPENS tcp/445 IN THE SCAN'S OPEN SET (N248 W1; fix series PREREG §1 C3 as amended by
 * AMENDMENT-7, Z/v472/fix-prereg-amendment-7/AMENDMENT-7.txt da3c1677…afcf; architect ruling
 * Z/v472/architect-amendment-7-ruling.txt 86dfbb39…3714; operator ruling Z/v471/w1-operator-ruling.txt 6b11970a…2157).
 *
 * The plugin manager's TCP open-hint rule (plugin_manager.mjs, the `ctx.tcpOpen.add(port)` branch) did not match the
 * NetBIOS scanner's "SMB2 negotiate successful" row, so on a host the port scanner found silent and NetBIOS then reached
 * on tcp/445, ctx.tcpOpen stayed empty while the concluder recorded 445 open. Enterprise's Zero Trust check (1023), which
 * reads ctx.tcpOpen, then printed "no management or SMB/RPC ports exposed" in the same report that listed tcp/445 open.
 * The rule now carries the literal `smb2 negotiate successful` and nothing else.
 *
 * Every tcp/445 row shape netbios_scanner.mjs emits is driven through the REAL PluginManager (a stub emitter returns the
 * row, a probe plugin after it records the sets). The row texts are DECLARED here and checked against netbios's source,
 * both ways: a declared text the source no longer emits, or a tcp/445 row the table does not declare, fails the run.
 * The expected effect of each row is DECLARED, never computed.
 *
 * Stated residual (N290, READ, not driven): with SMB_NULL_SESSION on, a slow or split SMB answer can give 'No SMB2 response'
 * plus 'WARNING: SMB null session authentication succeeded' — an anonymous session on 445 with 445 not in ctx.tcpOpen.
 * Adding that row needs its own operator ruling; the leg below asserts it adds nothing, so it goes RED the day it is added.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PluginManager } from '../plugin_manager.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const NETBIOS = path.join(ROOT, 'plugins', 'netbios_scanner.mjs');
const SRC = fs.readFileSync(NETBIOS, 'utf8');

// DECLARED: every tcp/445 row netbios emits, with the effect the manager must give it. `banner` stands in for a
// template the source composes (the null-session counts).
const ROWS = [
  { info: 'SMB2 negotiate successful', banner: null, adds445: true },
  { info: 'No SMB2 response', banner: null, adds445: false },
  { info: 'Error SMB2 probe', banner: null, adds445: false },
  { info: 'WARNING: SMB null session authentication succeeded', banner: 'Null session allowed. Shares: 0, Users: 0', adds445: false,
    why: 'N290: the null-session success row is NOT added in C3 (operator ruling "nothing more"); adding it needs its own ruling' },
  { info: 'SMB null session denied (good)', banner: null, adds445: false },
  { info: 'SMB null session not measured — the exchange did not complete', banner: null, adds445: false },
  { info: 'SMB null session probe error', banner: null, adds445: false },
];

// The tcp/445 rows in netbios's source: each `probe_port: 445`, its enclosing object, the probe_info literal in it.
function sourceRows() {
  const out = [];
  const re = /probe_port\s*:\s*445\b/g; let m;
  while ((m = re.exec(SRC))) {
    let d = 0; let s = m.index;
    for (; s >= 0; s--) { if (SRC[s] === '}') d++; else if (SRC[s] === '{') { if (d === 0) break; d--; } }
    d = 0; let e = m.index;
    for (; e < SRC.length; e++) { if (SRC[e] === '{') d++; else if (SRC[e] === '}') { if (d === 0) break; d--; } }
    const obj = SRC.slice(s, e + 1);
    if (!/probe_protocol\s*:\s*['"]tcp['"]/.test(obj)) continue;
    const info = /probe_info\s*:\s*'([^']*)'/.exec(obj)?.[1] ?? null;
    const line = SRC.slice(0, SRC.indexOf('probe_info', s)).split('\n').length;
    out.push({ info, line });
  }
  return out;
}

async function rowEffect(row) {
  let seen = null;
  const emit = { id: 'w1-emit', name: 'W1 Row Emitter', priority: 100, runStrategy: 'single', requirements: {},
    run: async () => ({ up: false, data: [row] }) };
  const probe = { id: 'w1-probe', name: 'W1 Probe', priority: 101, runStrategy: 'single', requirements: {},
    run: async (_h, _p, opts) => { const c = opts.context; seen = { tcp: [...c.tcpOpen], udp: [...c.udpOpen], up: c.hostUp === true }; return { up: false, data: [] }; } };
  const pm = await PluginManager.create({ plugins: [emit, probe] });
  await pm.run('10.0.0.1', 'all', {});
  return seen;
}
const tcp445 = (r) => ({ probe_protocol: 'tcp', probe_port: 445, probe_info: r.info, response_banner: r.banner });

test('the declared tcp/445 rows are exactly the ones netbios_scanner.mjs emits (both directions)', (t) => {
  const found = sourceRows();
  for (const f of found) t.diagnostic(`netbios_scanner.mjs:${f.line} tcp/445 '${f.info}'`);
  assert.equal(found.length, ROWS.length, `netbios emits ${found.length} tcp/445 rows; the table declares ${ROWS.length}`);
  assert.deepEqual(found.map((f) => f.info).sort(), ROWS.map((r) => r.info).sort(), 'the row texts moved: re-declare and re-adjudicate');
});

test('controls: a "connect success" row adds its port through the real manager, and a silent row adds nothing', async () => {
  const on = await rowEffect({ probe_protocol: 'tcp', probe_port: 40404, probe_info: 'connect success', response_banner: null });
  assert.deepEqual(on.tcp, [40404], 'positive control: the manager adds an answered port');
  const off = await rowEffect({ probe_protocol: 'tcp', probe_port: 40404, probe_info: 'No response', response_banner: null });
  assert.deepEqual([off.tcp, off.up], [[], false], 'negative control: a silent row adds no port and marks nothing up');
});

for (const r of ROWS) {
  test(`tcp/445 '${r.info}' → ${r.adds445 ? 'tcp/445 in ctx.tcpOpen' : 'no port'}`, async (t) => {
    const e = await rowEffect(tcp445(r));
    t.diagnostic(`tcpOpen [${e.tcp}] · udpOpen [${e.udp}] · hostUp ${e.up}`);
    assert.deepEqual(e.tcp, r.adds445 ? [445] : [], r.why ?? `'${r.info}' ${r.adds445 ? 'must' : 'must not'} add tcp/445`);
    assert.deepEqual(e.udp, [], 'a tcp row adds no UDP port');
  });
}
