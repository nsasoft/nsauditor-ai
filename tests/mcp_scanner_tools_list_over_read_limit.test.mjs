// tests/mcp_scanner_tools_list_over_read_limit.test.mjs
// Board (bw), ruled 2026-12-11 to ride Community 1.6.0: a SHIPPED false clean in 1.5.0. 070 reads at most 32 KB of an
// answer (a memory guard against a server that streams forever). Past that it destroyed the request and kept NOTHING: the
// response then errors ("aborted"), the call settled `ok: false` with an empty body, and an unauthenticated tools/list
// answer over 32 KB read as zero tools — so `mcpAnonymousToolList` (Critical) was never raised. A server with many
// tools, or a few with large input schemas, answers over 32 KB.
//
// The fix keeps what was read: an answer over the limit settles with the part read and `truncated: true`; tools/list
// takes the names of every COMPLETE tool entry in that part, and says the list is longer than what was read. When no
// complete entry fits, the evidence says the list was not read — never "0 tools".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import mcpScanner, { _internals } from '../plugins/mcp_scanner.mjs';

const { toolNamesFromPrefix, MAX_BODY_BYTES } = _internals;

function startMockServer(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({ port: server.address().port, close: () => new Promise((r) => server.close(() => r())) });
    });
  });
}

/** An anonymous MCP server whose tools/list answer is `toolsJson` (a string, sent as one body). */
function anonymousMcp(toolsListBody) {
  return startMockServer((req, res) => {
    if (req.method !== 'POST') { res.writeHead(404); res.end(); return; }
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const msg = JSON.parse(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (msg.method === 'initialize') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id,
          result: { protocolVersion: '2025-06-18', serverInfo: { name: 'big-mcp', version: '1' }, capabilities: { tools: {} } } }));
      } else if (msg.method === 'tools/list') {
        res.end(toolsListBody(msg.id));
      } else res.end('{}');
    });
  });
}

const tool = (i, pad) => ({ name: `tool_${i}`, description: 'd'.repeat(pad), inputSchema: { type: 'object', properties: { name: { type: 'string' } } } });
const listOf = (n, pad) => (id) => JSON.stringify({ jsonrpc: '2.0', id, result: { tools: Array.from({ length: n }, (_, i) => tool(i, pad)) } });

const run = (port) => mcpScanner.run('127.0.0.1', 0, { timeoutMs: 1500, candidatePorts: [port] });

test('(bw) the read limit is the 32 KB it was (the guard stays; only the discarding goes)', () => {
  assert.equal(MAX_BODY_BYTES, 32 * 1024);
});

test('(bw) a tools/list answer of 400 tools (~67 KB, over the limit) raises mcpAnonymousToolList from the part read', async () => {
  const body = listOf(400, 100)(2);
  assert.ok(Buffer.byteLength(body) > 2 * MAX_BODY_BYTES, 'the fixture is over the limit, at a size where it binds');
  const srv = await anonymousMcp(listOf(400, 100));
  try {
    const out = await run(srv.port);
    const det = out.mcpDetections[0];
    assert.ok(det, 'the MCP server is detected');
    assert.ok(det.detection.tools.length >= 20, `names read from the first 32 KB: ${det.detection.tools.length}`);
    assert.deepEqual(det.detection.tools.slice(0, 3), ['tool_0', 'tool_1', 'tool_2'], 'in answer order');
    assert.ok(Array.isArray(det.flags.mcpAnonymousToolList) && det.flags.mcpAnonymousToolList.length === 20,
      'the Critical finding is raised (its list holds the first 20 names, as for any answer)');
    const ev = det.detection.evidence.find((e) => /tools\/list/.test(e.info));
    assert.match(ev.info, /over the 32 KB read limit/);
    assert.match(ev.info, /at least \d+ tool/);
  } finally { await srv.close(); }
});

test('(bw) an answer under the limit reads as before: exact count, no "at least"', async () => {
  const srv = await anonymousMcp(listOf(3, 10));
  try {
    const det = (await run(srv.port)).mcpDetections[0];
    assert.deepEqual(det.detection.tools, ['tool_0', 'tool_1', 'tool_2']);
    const ev = det.detection.evidence.find((e) => /tools\/list/.test(e.info));
    assert.equal(ev.info, 'tools/list returned 3 tool(s)');
  } finally { await srv.close(); }
});

test('(bw) a first tool larger than the limit: no name is read, and the evidence says the list was NOT read (never "0 tools")', async () => {
  const srv = await anonymousMcp(listOf(2, 40 * 1024));
  try {
    const out = await run(srv.port);
    const det = out.mcpDetections[0];
    assert.equal(det.detection.tools.length, 0);
    assert.equal(det.flags.mcpAnonymousToolList, undefined, 'no name, no list finding: nothing is invented');
    const ev = det.detection.evidence.find((e) => /tools\/list/.test(e.info));
    assert.ok(ev, 'the evidence names the tools/list answer even though no name was read');
    assert.match(ev.info, /over the 32 KB read limit/);
    assert.match(ev.info, /not read/);
    const row = out.data.find((d) => d.probe_port === srv.port);
    assert.match(row.probe_info, /tools\/list not read/, 'the per-port row says so too');
  } finally { await srv.close(); }
});

test('(bw) an initialize answer over the limit is not claimed as MCP: a part of it cannot confirm one (its evidence is not kept for a port with no MCP: board (by))', async () => {
  const srv = await startMockServer((req, res) => {
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-06-18', instructions: 'i'.repeat(40 * 1024) } }));
    });
  });
  try {
    const out = await run(srv.port);
    assert.equal(out.mcpDetections.length, 0, 'an initialize answer that cannot be read whole is not claimed as MCP');
  } finally { await srv.close(); }
});

test('(bw) an initialize answer over the limit on one path, a whole one on the next: MCP is detected on the next, and the first path\'s evidence names the read limit, not "connection failed"', async () => {
  const srv = await startMockServer((req, res) => {
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
      const msg = b ? JSON.parse(b) : {};
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url === '/') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', instructions: 'i'.repeat(40 * 1024) } }));
      } else if (msg.method === 'initialize') {
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: {} } }));
      } else res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }));
    });
  });
  try {
    const det = (await run(srv.port)).mcpDetections[0];
    assert.equal(det.detection.path, '/mcp');
    const first = det.detection.evidence.find((e) => e.path === '/');
    assert.equal(first.info, 'HTTP 200 answer over the 32 KB read limit: not read as MCP');
  } finally { await srv.close(); }
});

test('(bw) the SSE check: a stream that sends over 32 KB at once keeps its headers, so ssePresent reads true (they were lost with the body)', async () => {
  const srv = await startMockServer((req, res) => {
    if (req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write(`data: ${'e'.repeat(40 * 1024)}\n\n`);
      return; // the stream stays open; the read limit ends the call
    }
    let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => {
      const msg = JSON.parse(b);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (msg.method === 'initialize') res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: {} } }));
      else res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { tools: [] } }));
    });
  });
  try {
    const det = (await run(srv.port)).mcpDetections[0];
    assert.equal(det.detection.ssePresent, true);
  } finally { srv.close(); }
});

// ---- the prefix reader, pure ----

test('(bw) toolNamesFromPrefix: complete entries only, in order; a cut entry is not read', () => {
  const full = JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: [{ name: 'a' }, { name: 'b', inputSchema: { properties: { name: { const: 'x' } } } }, { name: 'c' }] } });
  for (let cut = 0; cut <= full.length; cut++) {
    const got = toolNamesFromPrefix(full.slice(0, cut));
    const ends = [full.indexOf('}', full.indexOf('"a"')) + 1, full.indexOf('}}}}', full.indexOf('"b"')) + 4, full.indexOf('}', full.indexOf('"c"')) + 1];
    const want = ['a', 'b', 'c'].filter((_, i) => cut >= ends[i]);
    assert.deepEqual(got, want, `cut at ${cut}: ${full.slice(0, cut)}`);
  }
});

test('(bw) toolNamesFromPrefix: a nested "name" (a schema property, a const) is never read as a tool name', () => {
  const s = '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"inputSchema":{"properties":{"name":{"type":"string"}}},"x":{"name":"decoy"},"name":"real"},{"name":"two","description":"has \\"name\\": \\"fake\\" and ] } { inside"}';
  assert.deepEqual(toolNamesFromPrefix(s), ['real', 'two']);
});

test('(bw) toolNamesFromPrefix: not a JSON-RPC 2.0 result, or "tools" not under "result", reads nothing', () => {
  assert.deepEqual(toolNamesFromPrefix('{"jsonrpc":"1.0","result":{"tools":[{"name":"a"}'), []);
  assert.deepEqual(toolNamesFromPrefix('{"jsonrpc":"2.0","error":{"tools":[{"name":"a"}'), []);
  assert.deepEqual(toolNamesFromPrefix('{"jsonrpc":"2.0","result":{"x":{"tools":[{"name":"a"}]}'), []);
  assert.deepEqual(toolNamesFromPrefix('[{"jsonrpc":"2.0","result":{"tools":[{"name":"a"}'), [], 'a batch is not a tools/list answer to one call');
  assert.deepEqual(toolNamesFromPrefix('<html>'), []);
  assert.deepEqual(toolNamesFromPrefix('5 {"jsonrpc":"2.0","result":{"tools":[{"name":"a"}'), [], 'the answer must START as one JSON object');
  assert.deepEqual(toolNamesFromPrefix(' \n {"jsonrpc":"2.0","result":{"tools":[{"name":"a"}'), ['a'], 'leading whitespace is not text');
  assert.deepEqual(toolNamesFromPrefix(''), []);
});

test('(bw) toolNamesFromPrefix: "result" before "jsonrpc" (key order is the server\'s) still reads; the server was confirmed by initialize', () => {
  assert.deepEqual(toolNamesFromPrefix('{"result":{"tools":[{"name":"a"},{"name":"b"},{"na'), ['a', 'b']);
});

test('(bw) toolNamesFromPrefix: at most 50 names, as extractToolNames caps a whole answer', () => {
  const s = JSON.stringify({ jsonrpc: '2.0', id: 2, result: { tools: Array.from({ length: 80 }, (_, i) => ({ name: `t${i}` })) } }).slice(0, -3);
  assert.equal(toolNamesFromPrefix(s).length, 50);
});
