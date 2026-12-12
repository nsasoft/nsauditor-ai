// tests/mcp_scanner_budget.test.mjs
//
// The MCP Scanner's (070) cost, and what its declared budget covers (board (bh), Enterprise 2.6.0 cycle).
//
// Through 1.5.0 two defects left the cost unbounded. The ports ran one after another, five probes a port, each up to the
// probe timeout: 83 975 ms on the test router (50 probes over ten ports, 1.68 s a probe on average), over the 120 s
// ceiling at the census's 1.5 × margin. And the probe timeout was Node's request timeout, armed only once the socket
// CONNECTS: a dropped connection waited for the operating system's connect timeout (one port had not finished after
// 20 s against an unroutable address, measured 2026-12-11), and a server that kept sending was never cut. From 1.6.0:
//   · a probe ends when it makes no progress for the probe timeout — connecting included; a connection, a TLS
//     handshake, the response's head and each byte of its body are progress, so a slow server that keeps answering
//     is still read to the end;
//   · and MCP_PROBE_CAP_FACTOR × the probe timeout after it started, however the server keeps it going;
//   · candidate ports run through a bounded pool, MCP_PORT_CONCURRENCY at a time; a port's paths stay in order, so the
//     first path that answers still ends that port's probe; the rows keep candidate-port order.
// The last describe() is the DOCUMENTED BASIS leg named by Enterprise's tests/plugin_declared_budget_census.test.mjs:
// it derives, by driving the plugin, the README sentence that says what the declared budget covers.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// A namespace import, so a constant that is missing reads undefined and fails its assertion, not the whole file.
import mcpScanner, * as mcp from '../plugins/mcp_scanner.mjs';

const {
  MCP_CANDIDATE_PORTS,
  MCP_PROBE_PATHS,
  MCP_PORT_CONCURRENCY,
  MCP_PROBE_TIMEOUT_MS_DEFAULT,
  MCP_PROBE_CAP_FACTOR,
  MCP_SSE_CHECK_MAX_MS,
  MCP_DYNAMIC_PORT_MIN,
  MCP_DYNAMIC_PORT_MAX,
} = mcp;

const HERE = path.dirname(fileURLToPath(import.meta.url));

// The wall `scan_host` and `probe_service` pass every plugin is the effective PLUGIN_TIMEOUT_MS (mcp_server.mjs). Its
// SHIPPED default is read from the source, not from the export, which reads this process's environment.
const WALL_DEFAULT_MS = (() => {
  const src = fs.readFileSync(path.join(HERE, '..', 'plugin_manager.mjs'), 'utf8');
  const m = /const PLUGIN_TIMEOUT_MS = Number\(process\.env\.PLUGIN_TIMEOUT_MS \|\| (\d+)\)/.exec(src);
  assert.ok(m, 'could not read the shipped PLUGIN_TIMEOUT_MS default from plugin_manager.mjs');
  return Number(m[1]);
})();

// Timers never fire early, so a lower bound is tight; an upper bound allows for a loaded machine, and stays under the
// next whole step a defect would add (a cap factor one higher, a cap that is the timeout).
const LOW_SLACK_MS = 40;
const within = (ms, bound, what) => {
  assert.ok(ms >= bound - LOW_SLACK_MS, `${what}: ${ms} ms, under its ${bound} ms bound — it was cut early`);
  assert.ok(ms <= bound * 1.15 + 60, `${what}: ${ms} ms, over its ${bound} ms bound`);
};

/**
 * A local HTTP server whose answer to each request is decided by `decide(req, body, rpc)`:
 *   'hang'    — never answer (the client must end it);
 *   'trickle' — send the head, then one byte every 20 ms, forever;
 *   a function — called with (req, res) to answer.
 * Every arrival is logged as { port, method, path, rpc, at, closedAt } in `log`, in arrival order: `at` is when the
 * request's body was in, `closedAt` when its connection closed.
 */
function startServer(decide, log) {
  return new Promise((resolve, reject) => {
    const timers = new Set();
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        let rpc = null;
        try { rpc = JSON.parse(body)?.method ?? null; } catch { /* not JSON */ }
        const entry = { port: server.address().port, method: req.method, path: req.url, rpc, at: Date.now(), closedAt: null };
        log.push(entry);
        res.on('close', () => { entry.closedAt = Date.now(); });
        const how = decide(req, body, rpc);
        if (how === 'hang') return;
        if (how === 'trickle') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          const t = setInterval(() => res.write(' '), 20);
          timers.add(t);
          res.on('close', () => { clearInterval(t); timers.delete(t); });
          return;
        }
        how(req, res);
      });
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => resolve({
      port: server.address().port,
      openConnections: () => new Promise((r) => server.getConnections((e, n) => r(e ? -1 : n))),
      close: () => new Promise((r) => {
        for (const t of timers) clearInterval(t);
        server.closeAllConnections();
        server.close(() => r());
      }),
    }));
  });
}

const INIT_RESULT = JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'fixture', version: '1' }, capabilities: {} } });
const answerInitialize = (res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(INIT_RESULT);
};
const answerTools = (res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: [] } }));
};
const durations = (entries) => entries.map((e) => e.closedAt - e.at);
const settle = () => new Promise((r) => setTimeout(r, 50));

/** Resolve with the run's result, or with 'HUNG' if it has not finished within `wallMs`. */
function runWithin(wallMs, opts) {
  let timer;
  const wall = new Promise((r) => { timer = setTimeout(() => r('HUNG'), wallMs); });
  return Promise.race([mcpScanner.run('127.0.0.1', 0, opts), wall]).finally(() => clearTimeout(timer));
}

/**
 * Patch net.Socket#connect for ONE port: 'never' leaves the connection forever connecting (a dropped SYN), a number
 * delays the real connect by that many milliseconds. Every connect to that port is counted. Restored by the returned
 * function.
 */
function patchConnect(port, mode) {
  const orig = net.Socket.prototype.connect;
  const calls = [];
  net.Socket.prototype.connect = function patched(...args) {
    const a0 = Array.isArray(args[0]) ? args[0][0] : args[0];
    const p = (a0 && typeof a0 === 'object') ? a0.port : a0;
    if (Number(p) !== port) return orig.apply(this, args);
    calls.push(Date.now());
    this.connecting = true;
    if (mode === 'never') return this;
    setTimeout(() => { this.connecting = false; orig.apply(this, args); }, mode);
    return this;
  };
  return { calls, restore: () => { net.Socket.prototype.connect = orig; } };
}

/** A port nothing listens on. */
const freePort = () => new Promise((r) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => r(port)); }); });

test('a probe whose connection is never established ends at the probe timeout (through 1.5.0 the OS connect timeout bound it)', async () => {
  const port = await freePort();
  const p = patchConnect(port, 'never');
  try {
    const T = 150;
    const t0 = Date.now();
    const out = await runWithin(5000, { timeoutMs: T, candidatePorts: [port] });
    const ms = Date.now() - t0;
    assert.notEqual(out, 'HUNG', 'a connection that never completes held the probe: the timeout is not armed while connecting');
    assert.equal(p.calls.length, MCP_PROBE_PATHS.length, 'one connection a path');
    within(ms, MCP_PROBE_PATHS.length * T, 'five dropped connections');
    assert.equal(out.data[0].probe_info, 'no MCP response');
  } finally {
    p.restore();
  }
});

test(`a probe that keeps receiving ends ${'MCP_PROBE_CAP_FACTOR'} × the timeout after it started, and its connection is closed`, async () => {
  assert.ok(Number.isInteger(MCP_PROBE_CAP_FACTOR) && MCP_PROBE_CAP_FACTOR >= 2, 'MCP_PROBE_CAP_FACTOR is not exported');
  const log = [];
  const s = await startServer(() => 'trickle', log);
  try {
    const T = 200;
    const out = await runWithin(10000, { timeoutMs: T, candidatePorts: [s.port] });
    assert.notEqual(out, 'HUNG', 'a server that keeps sending held the probe: there is no cap');
    await settle();
    assert.deepEqual(log.map((r) => r.path), MCP_PROBE_PATHS, 'every path is still tried, in order');
    for (const [i, ms] of durations(log).entries()) within(ms, MCP_PROBE_CAP_FACTOR * T, `probe ${MCP_PROBE_PATHS[i]}`);
    assert.equal(out.mcpDetections.length, 0);
    let open = await s.openConnections();
    for (let i = 0; i < 50 && open !== 0; i++) { await new Promise((r) => setTimeout(r, 20)); open = await s.openConnections(); }
    assert.equal(open, 0, 'a probe cut at its cap left its connection open');
  } finally {
    await s.close();
  }
});

test('a slow server that keeps answering is still found: the head after 0.6 × the timeout, the body 0.6 × later', async () => {
  const T = 300;
  const log = [];
  const s = await startServer(() => (req, res) => {
    setTimeout(() => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.flushHeaders();   // the head goes out now, not with the body
      setTimeout(() => res.end(INIT_RESULT), 0.6 * T);
    }, 0.6 * T);
  }, log);
  try {
    const out = await runWithin(8000, { timeoutMs: T, candidatePorts: [s.port] });
    assert.notEqual(out, 'HUNG');
    assert.equal(out.mcpDetections.length, 1, 'a server whose answer takes longer than the timeout in all, but never pauses that long, is found');
  } finally {
    await s.close();
  }
});

test('a slow connection is not cut while it progresses: connected after 0.6 × the timeout, answered 0.6 × later', async () => {
  const T = 300;
  const log = [];
  const s = await startServer(() => (req, res) => setTimeout(() => answerInitialize(res), 0.6 * T), log);
  const p = patchConnect(s.port, 0.6 * T);
  try {
    const out = await runWithin(8000, { timeoutMs: T, candidatePorts: [s.port] });
    assert.notEqual(out, 'HUNG');
    assert.ok(p.calls.length >= 1, 'the patch saw no connect — it measured nothing');
    assert.equal(out.mcpDetections.length, 1, 'the connection completing is progress: the probe waits a timeout for the answer from there');
  } finally {
    p.restore();
    await s.close();
  }
});

test(`candidate ports run ${'MCP_PORT_CONCURRENCY'} at a time, each port's paths one after another and in order`, async () => {
  assert.equal(typeof MCP_PORT_CONCURRENCY, 'number', 'MCP_PORT_CONCURRENCY is not exported');
  assert.ok(MCP_PORT_CONCURRENCY >= 2, 'a pool of one is the sequential loop');
  const K = MCP_PORT_CONCURRENCY;
  const log = [];
  const servers = [];
  try {
    for (let i = 0; i < K + 2; i++) servers.push(await startServer(() => 'hang', log));
    const ports = servers.map((s) => s.port);
    const T = 150;
    const out = await runWithin(20000, { timeoutMs: T, candidatePorts: ports });
    assert.notEqual(out, 'HUNG');

    // The first K arrivals are the first path of the first K candidate ports: the pool started them together.
    const firstK = log.slice(0, K);
    assert.deepEqual(firstK.map((r) => r.path), Array(K).fill(MCP_PROBE_PATHS[0]), 'the first K arrivals are each a port\'s first path');
    assert.deepEqual(new Set(firstK.map((r) => r.port)), new Set(ports.slice(0, K)), 'and they are the first K candidate ports');

    // No port beyond the K-th starts before some port has received its last path.
    const firstDone = log.findIndex((r) => r.path === MCP_PROBE_PATHS.at(-1));
    for (const p of ports.slice(K)) {
      assert.ok(log.findIndex((r) => r.port === p) > firstDone, `port ${p} started while all K slots were busy`);
    }

    // Each port received every path, in order.
    for (const p of ports) {
      assert.deepEqual(log.filter((r) => r.port === p).map((r) => r.path), MCP_PROBE_PATHS, `port ${p}'s paths`);
    }
    assert.deepEqual(out.data.map((d) => d.probe_port), ports, 'the rows keep candidate-port order');
  } finally {
    for (const s of servers) await s.close();
  }
});

test('the rows and the detections keep candidate-port order when a later port finishes first', async () => {
  const log = [];
  const slow = await startServer(() => 'hang', log);
  const found = await startServer(() => (req, res) => answerInitialize(res), log);
  try {
    const out = await runWithin(8000, { timeoutMs: 150, candidatePorts: [slow.port, found.port] });
    assert.notEqual(out, 'HUNG');
    assert.deepEqual(out.data.map((d) => d.probe_port), [slow.port, found.port]);
    assert.deepEqual(out.mcpDetections.map((d) => d.port), [found.port]);
    assert.match(out.data[1].probe_info, /MCP server detected/);
    assert.equal(out.data[0].probe_info, 'no MCP response');
  } finally {
    await slow.close();
    await found.close();
  }
});

// ── THE DOCUMENTED BASIS (Enterprise's budget census names this leg by its title) ────────────────────────────────────
// The census cannot see 070's cost on the test router's calm days (2.7 s on 2026-12-11), so its 120 s rests on a
// per-port derivation: drive the plugin to COUNT the probes a port sends in its two worst cases and to MEASURE the bound
// each probe has, then build the README sentence from those and the plugin's own declaration.
describe('README\'s MCP Scanner budget numbers are DERIVED by driving the plugin, never typed', () => {
  test('the sentence in README.md is the one the counts, the bounds and the declaration produce', async () => {
    const plugin = mcpScanner;
    const T = 200;
    const SSE = 80;   // the SSE check's own limit, lowered through opts.sseCheckMaxMs so that it binds below T
    const log = [];
    const of = (port) => log.filter((r) => r.port === port);

    // COUNT, with no server: a port whose connections are dropped sends one probe a path.
    const dropped = await freePort();
    const p = patchConnect(dropped, 'never');
    try {
      assert.notEqual(await runWithin(5000, { timeoutMs: T, candidatePorts: [dropped] }), 'HUNG');
    } finally {
      p.restore();
    }
    const droppedProbes = p.calls.length;
    assert.equal(droppedProbes, MCP_PROBE_PATHS.length, 'a dropped port costs one probe a path');

    // COUNT, the most a port sends: every path but the last hangs, the last answers initialize, then the SSE check and
    // tools/list. MEASURE the SSE check's two bounds on the same kind of port: it hangs (the smaller of T and its limit),
    // and it trickles (the cap, on that same base).
    const lastPath = MCP_PROBE_PATHS.at(-1);
    const late = await startServer((req, body, rpc) => (req.method === 'POST' && rpc === 'initialize' && req.url === lastPath
      ? (rq, res) => answerInitialize(res) : 'hang'), log);
    const sseHang = await startServer((req, body, rpc) => (req.method === 'GET' ? 'hang'
      : rpc === 'initialize' ? (rq, res) => answerInitialize(res) : (rq, res) => answerTools(res)), log);
    const sseTrickle = await startServer((req, body, rpc) => (req.method === 'GET' ? 'trickle'
      : rpc === 'initialize' ? (rq, res) => answerInitialize(res) : (rq, res) => answerTools(res)), log);
    try {
      const out = await runWithin(15000, { timeoutMs: T, sseCheckMaxMs: SSE, candidatePorts: [late.port, sseHang.port, sseTrickle.port] });
      assert.notEqual(out, 'HUNG');
      assert.deepEqual(out.mcpDetections.map((d) => d.port), [late.port, sseHang.port, sseTrickle.port], 'each fixture port is found');
      await settle();
    } finally {
      await late.close();
      await sseHang.close();
      await sseTrickle.close();
    }
    const posts = of(late.port).filter((r) => r.method === 'POST').length;
    const gets = of(late.port).filter((r) => r.method === 'GET').length;
    assert.deepEqual([posts, gets], [MCP_PROBE_PATHS.length + 1, 1], 'a found port adds the SSE GET and tools/list');
    const sseBase = Math.min(T, SSE);
    within(durations(of(sseHang.port).filter((r) => r.method === 'GET'))[0], sseBase, 'the SSE check, silent');
    within(durations(of(sseTrickle.port).filter((r) => r.method === 'GET'))[0], MCP_PROBE_CAP_FACTOR * sseBase, 'the SSE check, trickling');
    // The POST bounds — the timeout silent, the cap however it is kept going — are measured by the two tests above.

    // AT THE DEFAULTS. A ROUND is one probe slot's worth of ports; the budget covers the rounds that end BEFORE it does.
    const D = MCP_PROBE_TIMEOUT_MS_DEFAULT;
    const cap = (ms) => MCP_PROBE_CAP_FACTOR * ms;
    const sseD = Math.min(D, MCP_SSE_CHECK_MAX_MS);
    const droppedCost = droppedProbes * D;
    const heldCost = posts * cap(D) + gets * cap(sseD);
    const K = MCP_PORT_CONCURRENCY;
    const ports = (budget, cost) => (Math.ceil(budget / cost) - 1) * K;
    const s = (ms) => `${ms / 1000} s`;
    const sentence = `What the plugin's ${s(plugin.timeoutMs)} budget covers: at the default probe timeout of ${s(D)} `
      + `(\`MCP_PROBE_TIMEOUT_MS\`), a probe ends when its connection or the answer makes no progress for ${s(D)}, and `
      + `${s(cap(D))} after it started at the latest (the SSE check: ${s(sseD)} and ${s(cap(sseD))}). A candidate port sends at most `
      + `${posts + gets} probes (${MCP_PROBE_PATHS.length} paths, then the SSE check and tools/list on the path that answers), so it costs `
      + `at most ${s(droppedCost)} when its connections are refused or dropped and ${s(heldCost)} when a server holds every `
      + `probe to the limit. Ports are probed ${K} at a time, so the budget covers ${ports(plugin.timeoutMs, droppedCost)} candidate `
      + `ports that refuse or drop the connection, and ${ports(plugin.timeoutMs, heldCost)} whose servers hold every probe to the limit. `
      + `The candidates are the ${MCP_CANDIDATE_PORTS.length} ports in 070's row of the plugin table plus every open TCP port from `
      + `${MCP_DYNAMIC_PORT_MIN} to ${MCP_DYNAMIC_PORT_MAX} that the port scan found. A longer probe timeout covers fewer ports. `
      + `That is the CLI's budget: through \`scan_host\` and \`probe_service\`, \`PLUGIN_TIMEOUT_MS\` binds the plugin instead, `
      + `within the call limit \`SCAN_HOST_WALL_MS\` sets, and its ${s(WALL_DEFAULT_MS)} default covers `
      + `${ports(WALL_DEFAULT_MS, droppedCost)} candidate ports that refuse or drop the connection.`;
    const readme = fs.readFileSync(path.join(HERE, '..', 'README.md'), 'utf8');
    assert.ok(readme.includes(sentence), `README.md must carry, verbatim:\n${sentence}`);

    // "the N ports in 070's row": the row lists exactly the exported candidates.
    const row = readme.split('\n').find((l) => l.startsWith('| 070 | MCP Scanner |'));
    assert.ok(row, 'README has no plugin-table row for 070');
    const listed = (/candidate ports \(([\d, ]+)\)/.exec(row)?.[1] ?? '').split(',').map((x) => Number(x.trim()));
    assert.deepEqual(listed, MCP_CANDIDATE_PORTS, '070\'s table row lists its candidate ports as the plugin exports them');
  });
});
