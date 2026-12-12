// tests/mcp_probe_timeout_value.test.mjs
//
// THE MCP SCANNER'S (070) PROBE TIMEOUT VALUE — one rule for every source (1.6.0, the architect seat's G1 on 77a6941).
//
// Through 1.5.0 the value was parseInt(opts.timeoutMs ?? MCP_PROBE_TIMEOUT_MS ?? 2000): `0` meant no timer (Node reads 0 as
// none), `abc` and `-5` made the plugin THROW ERR_OUT_OF_RANGE, `1.5` became 1 ms. With 77a6941's two timers, `0`, `abc` and
// `-5` each became a 1 ms probe: every port read "no MCP response", status ran, over a live server — a silent false clean.
// A value whose cap does not fit a timer (over 2147483647 ms) is the same class: Node sets such a delay to 1 ms.
// The rule (040's, tests/tls_cert_timeout_value.test.mjs): a positive whole number of milliseconds, digits only, whose cap
// a timer holds → that number. Anything else — `0` included: an unbounded probe would void README's derived budget
// sentence — → the default, said ONCE per run on stderr, naming the source and never echoing the value.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import mcpScanner, * as mcp from '../plugins/mcp_scanner.mjs';

const { MCP_PROBE_TIMEOUT_MS_DEFAULT, MCP_PROBE_CAP_FACTOR } = mcp;
const TIMER_MAX_MS = 2147483647;

/** A server that answers initialize after `delayMs` — a real delay, longer than 1 ms. */
function slowMcp(delayMs) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      req.resume();
      req.on('end', () => setTimeout(() => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-03-26', serverInfo: { name: 'f', version: '1' }, capabilities: {} } }));
      }, delayMs));
    });
    server.listen(0, '127.0.0.1', () => resolve({
      port: server.address().port,
      close: () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); }),
    }));
  });
}

/** Run with stderr captured; restores it whatever happens. */
async function runCapturing(opts, env) {
  const saved = process.env.MCP_PROBE_TIMEOUT_MS;
  if (env === undefined) delete process.env.MCP_PROBE_TIMEOUT_MS; else process.env.MCP_PROBE_TIMEOUT_MS = env;
  const write = process.stderr.write;
  const lines = [];
  process.stderr.write = (chunk, ...rest) => { lines.push(String(chunk)); return true; };
  try {
    return { out: await mcpScanner.run('127.0.0.1', 0, opts), lines: lines.join('').split('\n').filter(Boolean) };
  } finally {
    process.stderr.write = write;
    if (saved === undefined) delete process.env.MCP_PROBE_TIMEOUT_MS; else process.env.MCP_PROBE_TIMEOUT_MS = saved;
  }
}

const tooBig = String(Math.floor(TIMER_MAX_MS / 1) + 1);   // over a timer outright
const capTooBig = String(Math.floor(TIMER_MAX_MS / 3) + 1);  // fits a timer; three times it does not

for (const bad of ['0', 'abc', '-5', '1.5', '5e3', '8000abc', ' 100', tooBig, capTooBig]) {
  test(`MCP_PROBE_TIMEOUT_MS=${JSON.stringify(bad.length > 12 ? `${bad.slice(0, 6)}…` : bad)}: the default, said once, the value never echoed — and the server is found`, async () => {
    assert.equal(MCP_PROBE_CAP_FACTOR, 3, 'the capTooBig case is computed for a cap factor of 3');
    const s = await slowMcp(50);
    try {
      const { out, lines } = await runCapturing({ candidatePorts: [s.port] }, bad);
      assert.equal(out.mcpDetections.length, 1, `a live server read "${out.data[0].probe_info}" under a replaced timeout`);
      const said = lines.filter((l) => l.includes('MCP_PROBE_TIMEOUT_MS'));
      assert.equal(said.length, 1, `said once per run; stderr: ${JSON.stringify(lines)}`);
      // The whole line, by equality: it names the variable and the default, and carries no trace of the value.
      assert.equal(said[0], `[070] MCP_PROBE_TIMEOUT_MS is not a positive whole number of milliseconds a timer can hold; using ${MCP_PROBE_TIMEOUT_MS_DEFAULT}.`);
    } finally {
      await s.close();
    }
  });
}

test('the timeoutMs OPTION follows the same rule, and the line names the option, not the variable', async () => {
  const s = await slowMcp(50);
  try {
    for (const bad of [0, -5, 1.5, 'abc', Number.NaN]) {
      const { out, lines } = await runCapturing({ timeoutMs: bad, candidatePorts: [s.port] }, undefined);
      assert.equal(out.mcpDetections.length, 1, `timeoutMs ${String(bad)}: the live server was not found`);
      assert.deepEqual(lines, [`[070] the timeoutMs option is not a positive whole number of milliseconds a timer can hold; using ${MCP_PROBE_TIMEOUT_MS_DEFAULT}.`]);
    }
  } finally {
    await s.close();
  }
});

test('a valid value is taken as written and nothing is said; the option wins over the variable', async () => {
  const s = await slowMcp(50);
  try {
    const a = await runCapturing({ candidatePorts: [s.port] }, '2500');
    assert.equal(a.out.mcpDetections.length, 1);
    assert.deepEqual(a.lines, []);
    // The option (valid) wins: the variable's bad value is never read, so nothing is said.
    const b = await runCapturing({ timeoutMs: 400, candidatePorts: [s.port] }, 'abc');
    assert.equal(b.out.mcpDetections.length, 1);
    assert.deepEqual(b.lines, []);
    // A valid value is the timeout: 20 ms is shorter than the server's 50 ms answer, so the port reads no response.
    const c = await runCapturing({ timeoutMs: 20, candidatePorts: [s.port] }, undefined);
    assert.equal(c.out.mcpDetections.length, 0, 'a short valid timeout is honoured, not replaced');
    assert.deepEqual(c.lines, []);
  } finally {
    await s.close();
  }
});

test('an unset or empty variable is the default, silently', async () => {
  const s = await slowMcp(50);
  try {
    for (const env of [undefined, '']) {
      const { out, lines } = await runCapturing({ candidatePorts: [s.port] }, env);
      assert.equal(out.mcpDetections.length, 1);
      assert.deepEqual(lines, []);
    }
  } finally {
    await s.close();
  }
});

test('probes over one kept-alive connection add no listeners to it: no MaxListenersExceededWarning across many probes', async () => {
  // A server that answers every path 404 at once, keeping the connection alive: the global agent reuses one socket.
  const server = http.createServer((req, res) => { req.resume(); req.on('end', () => { res.writeHead(404); res.end('no'); }); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const warnings = [];
  const onWarning = (w) => { if (w?.name === 'MaxListenersExceededWarning') warnings.push(w.message); };
  process.on('warning', onWarning);
  try {
    for (let i = 0; i < 4; i++) await mcpScanner.run('127.0.0.1', 0, { timeoutMs: 1000, candidatePorts: [server.address().port] });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(warnings, [], 'a listener added per probe to a reused socket');
  } finally {
    process.off('warning', onWarning);
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
});
