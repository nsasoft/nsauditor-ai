// tests/opensearch_scanner_concurrent_attempts.test.mjs
//
// Community 1.8.2 (board (qg), K2e): on a host that drops every packet, 012 asked its 2 ports x 2 schemes ONE AFTER
// ANOTHER, each up to OPENSEARCH_SCANNER_TIMEOUT_MS (6000 ms): 24 s, measured 24 050 ms on the all-DROP drive. The four
// attempts now run at once. What must NOT change with that:
//   · all four attempts are made — an https attempt is never skipped after an http timeout (an abort cannot tell a
//     dropped SYN from a slow answer, so a skip is a false-negative risk);
//   · each attempt keeps its own per-attempt timeout, and that timeout now covers the BODY read too (it was cleared
//     once the headers arrived, so a server that sent headers and then stalled held the plugin past any budget);
//   · the rows come out in the order the sequential loop gave them (ascending port number: the ports are integer keys of
//     one object), and each port keeps the FIRST scheme in the configured order that answered — whichever attempt
//     finishes first;
//   · a port where no scheme answered reports the error of the LAST scheme asked, as before.
// Hermetic: global fetch is stubbed; nothing goes to the network.
import { test } from 'node:test';
import assert from 'node:assert/strict';

class H {
  constructor(o) { this._o = o || {}; }
  *[Symbol.iterator]() { for (const e of Object.entries(this._o)) yield e; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** A fetch that never answers: it rejects only when its signal aborts, as undici does. */
const dropped = (opts) => new Promise((_, reject) => {
  opts.signal.addEventListener('abort', () => reject(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' })), { once: true });
});
const json = (obj, delay = 0) => async () => {
  await sleep(delay);
  return { status: 200, headers: new H({ 'content-type': 'application/json' }), async json() { return obj; }, async text() { return JSON.stringify(obj); } };
};

let ROUTE = () => null;
let CALLS = [];
globalThis.fetch = async (url, opts) => {
  const u = new URL(String(url));
  const key = `${u.protocol.replace(':', '')}:${u.port}`;
  CALLS.push({ key, at: Date.now() });
  const r = ROUTE(key, opts);
  if (r === 'drop') return dropped(opts);
  if (typeof r === 'function') return r(opts);
  throw Object.assign(new Error(`connect ECONNREFUSED ${key}`), { code: 'ECONNREFUSED' });
};
const { default: plugin } = await import('../plugins/opensearch_scanner.mjs');

function env(timeoutMs) {
  process.env.OPENSEARCH_SCANNER_PORTS = '9200:opensearch,5601:opensearch-dashboards';
  process.env.OPENSEARCH_SCANNER_SCHEMES = 'http,https';
  process.env.OPENSEARCH_SCANNER_TIMEOUT_MS = String(timeoutMs);
  process.env.OPENSEARCH_SCANNER_DEBUG = '1';
  CALLS = [];
}

test('(first) ALL-DROP — the four attempts run at once: the run ends near ONE per-attempt timeout, not four, and all four are made', async () => {
  env(400);
  ROUTE = () => 'drop';
  const t0 = Date.now();
  const r = await plugin.run('192.0.2.10');
  const ms = Date.now() - t0;
  assert.deepEqual(CALLS.map((c) => c.key).sort(), ['http:5601', 'http:9200', 'https:5601', 'https:9200'], 'every port x scheme attempt is made');
  assert.ok(ms < 700, `four 400 ms attempts in sequence take 1600 ms, two per port 800; at once they take about 400 (took ${ms} ms)`);
  assert.ok(ms >= 380, `the per-attempt timeout is kept: nothing ends before it (took ${ms} ms)`);
  assert.equal(r.up, false);
  assert.deepEqual(r.data.map((d) => d.probe_port), [5601, 9200], 'rows in ascending port order, as before');
  for (const d of r.data) {
    assert.equal(d.response_banner, null, 'no answer, no banner');
    assert.match(d.debug.error, /aborted/);
  }
});

test('NO HTTPS SKIP — https is asked even when http times out, and its answer is the row', async () => {
  env(300);
  ROUTE = (key) => (key.startsWith('http:') ? 'drop' : key === 'https:9200' ? json({ version: { number: '2.13.0' } }, 50) : 'drop');
  const r = await plugin.run('192.0.2.10');
  assert.ok(CALLS.some((c) => c.key === 'https:9200'));
  const row = r.data.find((d) => d.probe_port === 9200);
  assert.match(row.probe_info, /OpenSearch: 2\.13\.0/);
  assert.equal(JSON.parse(row.response_banner).scheme, 'https');
  assert.equal(r.program, 'OpenSearch');
  assert.equal(r.version, '2.13.0');
});

test('ORDER — each port keeps the FIRST scheme in the configured order that answered, even when a later scheme answers first', async () => {
  env(1000);
  ROUTE = (key) => ({
    'http:9200': json({ version: { number: '2.11.0' } }, 150),   // answers LAST
    'https:9200': json({ version: { number: '9.9.9' } }, 0),     // answers FIRST
    'http:5601': json({ ok: true }, 100),
    'https:5601': json({ ok: true }, 0),
  })[key];
  const r = await plugin.run('192.0.2.10');
  assert.deepEqual(r.data.map((d) => d.probe_port), [5601, 9200], 'the port order does not follow finishing order');
  assert.equal(JSON.parse(r.data[1].response_banner).scheme, 'http', 'http is first in OPENSEARCH_SCANNER_SCHEMES');
  assert.match(r.data[1].probe_info, /OpenSearch: 2\.11\.0/);
  assert.equal(r.version, '2.11.0');
  assert.equal(JSON.parse(r.data[0].response_banner).scheme, 'http');
});

test('ERROR — with no scheme answering, the row reports the LAST scheme\'s error, as the sequential loop did', async () => {
  env(300);
  ROUTE = (key) => (key.startsWith('http:') ? undefined : 'drop'); // http refused at once, https dropped
  const r = await plugin.run('192.0.2.10');
  for (const d of r.data) assert.match(d.debug.error, /aborted/, 'https was asked last, so its error is the row\'s');
  env(300);
  ROUTE = (key) => (key.startsWith('https:') ? undefined : 'drop'); // http dropped, https refused
  const r2 = await plugin.run('192.0.2.10');
  for (const d of r2.data) assert.match(d.debug.error, /ECONNREFUSED/);
});

test('BODY — the per-attempt timeout covers the body read: a server that sends headers and stalls ends at the timeout with its headers kept', async () => {
  env(300);
  const stalled = (opts) => Promise.resolve({
    status: 200,
    headers: new H({ 'content-type': 'text/plain', server: 'stall' }),
    async json() { throw new Error('not json'); },
    text: () => dropped(opts),
  });
  ROUTE = (key) => (key === 'http:9200' ? stalled : undefined);
  const t0 = Date.now();
  const r = await Promise.race([plugin.run('192.0.2.10'), sleep(3000).then(() => 'HUNG')]);
  assert.notEqual(r, 'HUNG', 'a stalled body held the run past any budget');
  assert.ok(Date.now() - t0 < 1500);
  const row = r.data.find((d) => d.probe_port === 9200);
  assert.equal(JSON.parse(row.response_banner).headers.server, 'stall', 'the headers that arrived are the answer');
  assert.equal(r.up, true);
});

test('BUDGET BASIS — 012 declares the release its timing basis changed at, so rows of the sequential code bind nothing', () => {
  assert.equal(plugin.budgetBasisSince, '1.8.2');
  assert.equal(plugin.timeoutMs, undefined, 'it runs under the default budget: no declaration');
});
