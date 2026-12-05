/**
 * ONE OS ANSWER PER RUN — the OS label a plugin reads during a scan is the concluder's choice (N248; fix series PREREG
 * §1 C3, Community half).
 *
 * plugin_manager kept the FIRST OS label any plugin returned (`ctx.os = ctx.os || label`), while the concluder keeps the
 * HIGHEST-scoring one (result_concluder.mjs pickOs). A plugin reading ctx.os during the run could therefore act on a label
 * the report then overruled: a network-card vendor guess of "Windows" written at priority 10 beat "Ubuntu …" written at
 * 50, and the same report's host.os said Ubuntu. The manager now writes ctx.os through pickOs, exported from the
 * concluder (no second copy), and ctx carries the source pickOs's tie-break reads (ctx.osSource, the same
 * `String(id || name)` the concluder passes), so at every point of the run ctx.os is the label the concluder would pick
 * from the labels returned so far.
 *
 * Driven through the REAL PluginManager and the REAL concluder, with stub label plugins and no network. A probe plugin
 * records the context it was handed. Every expected value is DECLARED in the fixture table, never computed: the concluder
 * calls the same pickOs, so a defect inside pickOs moves ctx.os and host.os together, and an equality alone stays green.
 *
 * What does NOT change, and its one cost. The manager's filter (a label that is empty after trimming, or "unknown" in
 * any case, is not written) runs BEFORE pickOs, unchanged, so every reader that tests ctx.os for truthiness decides
 * exactly as under the first-writer rule. The truthiness leg below drives that for every fixture. The cost: when a
 * lower-case "unknown" is the ONLY label, the concluder keeps it as host.os while ctx.os stays empty. That divergence is
 * PRINTED with its fixture, not closed: closing it would move the concluder's host.os, a second output.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PluginManager } from '../plugin_manager.mjs';
import * as concluderModule from '../plugins/result_concluder.mjs';
import synScanner from '../plugins/syn_scanner.mjs';

const concluder = concluderModule.default;

const label = (id, priority, osLabel) => ({ id, name: `Label ${id}`, priority, runStrategy: 'single', requirements: {},
  run: async () => ({ up: true, os: osLabel, data: [] }) });

async function drive(writers, { probeAt = 99999, gated = false } = {}) {
  const seen = [];
  const probe = { id: '999', name: 'Context Probe', priority: probeAt, runStrategy: 'single',
    requirements: gated ? { only_if_os_unknown: true } : {},
    run: async (_h, _p, opts) => { seen.push({ os: opts?.context?.os, osSource: opts?.context?.osSource }); return { up: true, data: [] }; } };
  const pm = await PluginManager.create({ plugins: [...writers, probe, concluder] });
  const out = await pm.run('10.0.0.1', 'all', {});
  const probeStatus = out.manifest.find((e) => String(e.id) === '999')?.status;
  return { seen: seen[0] ?? null, probeStatus, hostOs: out.conclusion?.result?.host?.os, out };
}

// firstWriter: what ctx.os held under the first-writer rule (declared). ctxOs / ctxSource: what the probe, run after
// every writer, must read now. hostOs: the concluder's host.os.
const FIXTURES = [
  { id: 'R4-i (a vendor "Windows" first, "Ubuntu …" later)', writers: () => [label('001', 10, 'Windows'), label('002', 50, 'Ubuntu 3ubuntu13.20')],
    firstWriter: 'Windows', ctxOs: 'Ubuntu 3ubuntu13.20', ctxSource: '002', hostOs: 'Ubuntu 3ubuntu13.20' },
  { id: 'R4-ii (a genuine Windows label first and highest)', writers: () => [label('001', 10, 'Windows Server 2019'), label('002', 50, 'Linux 5.15')],
    firstWriter: 'Windows Server 2019', ctxOs: 'Windows Server 2019', ctxSource: '001', hostOs: 'Windows Server 2019' },
  { id: 'R4-iii (no label)', writers: () => [label('001', 10, null)],
    firstWriter: undefined, ctxOs: undefined, ctxSource: undefined, hostOs: null },
  { id: 'iv (a late writer at 365 changes the family)', writers: () => [label('001', 10, 'Windows'), label('013', 365, 'Ubuntu 22.04')],
    firstWriter: 'Windows', ctxOs: 'Ubuntu 22.04', ctxSource: '013', hostOs: 'Ubuntu 22.04' },
  { id: 'equal score, equal length (the first stays)', writers: () => [label('001', 10, 'Ubuntu'), label('002', 50, 'Debian')],
    firstWriter: 'Ubuntu', ctxOs: 'Ubuntu', ctxSource: '001', hostOs: 'Ubuntu' },
  { id: 'equal score, equal length, the later one from the OS detector 013 (it displaces the first)', writers: () => [label('001', 10, 'Ubuntu'), label('013', 50, 'Debian')],
    firstWriter: 'Ubuntu', ctxOs: 'Debian', ctxSource: '013', hostOs: 'Debian' },
  // pickOs lets a detector-sourced candidate displace an equal one only when the CURRENT label is not detector-sourced.
  // Without ctx.osSource the current source reads as absent and "Debian" would win here.
  { id: 'the tie-break reads the source ctx carries (a detector label is not displaced by a second detector-named writer)',
    writers: () => [label('013', 30, 'Ubuntu'), label('osdetector-b', 50, 'Debian')],
    firstWriter: 'Ubuntu', ctxOs: 'Ubuntu', ctxSource: '013', hostOs: 'Ubuntu' },
  { id: 'a lower-case "unknown" first (the label after it is the answer)', writers: () => [label('001', 10, 'unknown'), label('002', 50, 'Ubuntu 22.04')],
    firstWriter: 'Ubuntu 22.04', ctxOs: 'Ubuntu 22.04', ctxSource: '002', hostOs: 'Ubuntu 22.04' },
  { id: 'a lone lower-case "unknown" (DIVERGENCE, printed)', writers: () => [label('001', 10, 'unknown')],
    firstWriter: undefined, ctxOs: undefined, ctxSource: undefined, hostOs: 'unknown', divergence: true },
];

test('pickOs is exported from the concluder (one copy: the manager and syn_scanner import the function the concluder uses)', () => {
  const { pickOs } = concluderModule;
  assert.equal(typeof pickOs, 'function', 'result_concluder.mjs exports no pickOs');
  assert.equal(pickOs('Windows', null, 'Ubuntu 22.04', null, '002', '001').os, 'Ubuntu 22.04');
});

for (const f of FIXTURES) {
  test(`${f.id}: ctx.os after every writer is the declared label, with its source, and the report's host.os is declared too`, async () => {
    const d = await drive(f.writers());
    assert.ok(d.seen, 'positive control: the probe ran');
    assert.equal(d.seen.os, f.ctxOs);
    assert.equal(d.seen.osSource, f.ctxSource);
    assert.equal(d.hostOs, f.hostOs);
    if (f.divergence) {
      console.log(`# DIVERGENCE (printed, not closed): ${f.id} → ctx.os ${JSON.stringify(d.seen.os)}, host.os ${JSON.stringify(d.hostOs)}; neither names a family`);
    } else {
      assert.equal(d.seen.os ?? null, d.hostOs ?? null, 'equivalence: the label a reader sees is the label the report keeps');
    }
  });
}

test('truthiness is unchanged: for every fixture !!ctx.os equals what the first-writer rule gave (the gating readers decide as before)', async () => {
  const mismatches = [];
  for (const f of FIXTURES) {
    const d = await drive(f.writers());
    if (!!d.seen?.os !== !!f.firstWriter) mismatches.push(`${f.id}: now ${JSON.stringify(d.seen?.os)}, first-writer ${JSON.stringify(f.firstWriter)}`);
  }
  assert.deepEqual(mismatches, []);
});

test('the only_if_os_unknown gate: skipped after an accepted label, run after none and after a lone "unknown"', async () => {
  assert.equal((await drive([label('001', 10, 'Windows'), label('002', 50, 'Ubuntu 22.04')], { gated: true })).probeStatus, 'skipped');
  assert.equal((await drive([label('001', 10, null)], { gated: true })).probeStatus, 'ran');
  assert.equal((await drive([label('001', 10, 'unknown')], { gated: true })).probeStatus, 'ran');
});

test('STATED LIMIT, printed: a reader that runs BEFORE a later writer saw the best label so far, and the later one can still change the answer', async () => {
  const d = await drive([label('001', 10, 'Windows'), label('013', 365, 'Ubuntu 22.04')], { probeAt: 88 });
  assert.equal(d.seen.os, 'Windows');
  assert.equal(d.hostOs, 'Ubuntu 22.04');
  console.log('# LIMIT: a reader at 88 read "Windows"; the writer at 365 made host.os "Ubuntu 22.04". One answer per run needs the reader after every OS-label writer.');
});

// syn_scanner (024) also writes ctx.os, through pickOs, but onto the per-call copy of the context the manager hands it
// (plugin_manager runPlugin spreads the context), so no reader sees that write. What reaches ctx is the os it RETURNS,
// through the manager's writer. This leg asserts that returned value, driven with a fake `nmap` first on PATH: it
// prints a fixed scan, and no packet leaves the machine.
test('syn_scanner\'s returned os reaches ctx.os through the manager\'s writer: a later, better scan label replaces a vendor "Windows" guess', { skip: process.platform === 'win32' }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fake-nmap-'));
  const xml = '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>'
    + '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports>'
    + '<os><osmatch name="Ubuntu 22.04" accuracy="96"/></os></host></nmaprun>';
  fs.writeFileSync(path.join(dir, 'nmap'), `#!/bin/sh\ncat <<'XML'\n${xml}\nXML\n`, { mode: 0o755 });
  const saved = { PATH: process.env.PATH, ENABLE_SYN_SCAN: process.env.ENABLE_SYN_SCAN };
  process.env.PATH = `${dir}${path.delimiter}${process.env.PATH}`;
  process.env.ENABLE_SYN_SCAN = '1';
  try {
    const d = await drive([label('001', 10, 'Windows'), synScanner]);
    const syn = d.out.results.find((r) => String(r.id) === '024')?.result;
    assert.ok(!/nmap not found/.test(JSON.stringify(syn?.data)), 'NOT MEASURED: the fake nmap was not found on PATH');
    assert.equal(syn?.os, 'Ubuntu 22.04', 'positive control: syn_scanner returned the fake scan\'s label');
    assert.equal(d.seen.os, 'Ubuntu 22.04', 'the first-writer rule would keep "Windows"');
    assert.equal(d.seen.osSource, '024');
    assert.equal(d.hostOs, 'Ubuntu 22.04');
  } finally {
    process.env.PATH = saved.PATH;
    if (saved.ENABLE_SYN_SCAN === undefined) delete process.env.ENABLE_SYN_SCAN; else process.env.ENABLE_SYN_SCAN = saved.ENABLE_SYN_SCAN;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
