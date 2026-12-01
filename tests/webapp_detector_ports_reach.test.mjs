// tests/webapp_detector_ports_reach.test.mjs
// 1.3.0 lane 4, item 12 — how far an added --ports port reaches the webapp detector (010), DRIVEN on loopback.
//
// THE REACH (ruled): 010 runs only when TCP 80 or 443 is open; an added port is tried after https:443 and http:80 and
// only if neither answers — the detector stops at the first URL that answers. So both edges are pinned here, through the
// real PluginManager (its requirement gate included) and the real 010 module, with a REAL HTTP server on loopback standing
// for the added port: (i) when port 80 answers, the added port is never fetched — the limit, measured on the server's own
// connection count; (ii) when both defaults fail, the added port IS fetched, over the wire — the real-but-rare path.
//
// EE Z-1 item 5: 010 sends through the target HTTP waist (utils/target_http.mjs), never the global fetch. No leg depends on
// the machine's own :443 or :80 (EE VERDICT-v475 ADDENDUM-1 D-5): the suite's one destination double (tests/helpers/
// destination_double.mjs) connects 127.0.0.1:443 and :80 to ports the test owns — a port it opened and closed for a
// refusal (edge ii), or a second real loopback listener where http:80 must ANSWER (edge i). It changes the destination and
// nothing else, and records every (address, port) 010 asked for, asserted by value. Nothing leaves 127.0.0.1.
import './helpers/no_operator_dotenv.mjs';
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { installDestinationDouble, closedPort } from './helpers/destination_double.mjs';
import PluginManager from '../plugin_manager.mjs';
import webapp from '../plugins/webapp_detector.mjs';
import { requestTarget } from '../utils/target_http.mjs';

const HOST = '127.0.0.1';
const page = '<!doctype html><html><head><meta name="generator" content="WordPress 6.5.2"/></head><body>ok</body></html>';
const ENV = ['WAPPALYZER_TIMEOUT_MS', 'HTTP_EXTRA_HEADERS', 'NSA_ALLOW_ALL_HOSTS'];
const saved = {};
before(() => { for (const k of ENV) { saved[k] = process.env[k]; delete process.env[k]; } });
after(() => { for (const k of ENV) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; } });

async function loopbackSite() {
  const counts = { connections: 0, requests: 0 };
  const srv = http.createServer((req, res) => { counts.requests++; res.writeHead(200, { 'content-type': 'text/html' }); res.end(page); });
  srv.on('connection', () => { counts.connections++; });
  await new Promise((r) => srv.listen(0, HOST, r));
  return { counts, port: srv.address().port, close: () => new Promise((r) => { srv.closeAllConnections?.(); srv.close(r); }) };
}

/** Drive one scan: a port scanner reporting `open`, the real 010, --ports in the CLI's string form. */
async function drive({ open, ports }) {
  const scanner = { id: '003', name: 'Port Scanner', priority: 30, runStrategy: 'single', requirements: {},
    run: async () => ({ up: true, tcpOpen: open, data: [] }) };
  const pm = await PluginManager.create({ plugins: [scanner, webapp] });
  const out = await pm.run(HOST, 'all', { ports });
  const r = out.results.find((x) => String(x.id) === '010');
  return { manifest: out.manifest, result: r?.result ?? r };
}
/** The URLs a run TRIED, in order: 010 writes one data row per candidate URL it tried. */
const tried = (result) => result.data.map((d) => [d.probe_protocol, d.probe_port]);

test('(i) THE LIMIT: when http:80 answers, an added --ports port is NEVER fetched — the site counts no connection', { timeout: 20000 }, async () => {
  const site = await loopbackSite();
  const port80 = await loopbackSite();
  const dbl = installDestinationDouble({ routes: { '127.0.0.1:443': await closedPort(), '127.0.0.1:80': port80.port, [`127.0.0.1:${site.port}`]: site.port } });
  try {
    let d;
    try { d = await drive({ open: [80], ports: String(site.port) }); } finally { dbl.restore(); }
    assert.ok(d.manifest.some((m) => m.id === '010' && m.status === 'ran'), 'positive control: the gate let 010 run');
    assert.deepEqual(dbl.asked, [{ host: HOST, port: 443 }, { host: HOST, port: 80 }], 'https:443 refused, http:80 answered, and nothing after');
    assert.equal(port80.counts.requests, 1, 'http:80 answered');
    assert.equal(d.result?.up, true);
    assert.equal(site.counts.connections, 0, 'the added port was never touched');
    const live = await requestTarget(`http://${HOST}:${site.port}/`, { timeoutMs: 5000 });
    assert.equal(live.status, 200, 'positive control: the site was there to be fetched');
  } finally { dbl.restore(); await site.close(); await port80.close(); }
});

test('(ii) THE REACH: when both defaults fail, the added --ports port IS fetched over the wire and its app detected', { timeout: 20000 }, async () => {
  const site = await loopbackSite();
  const dbl = installDestinationDouble({ routes: { '127.0.0.1:443': await closedPort(), '127.0.0.1:80': await closedPort(), [`127.0.0.1:${site.port}`]: site.port } });
  try {
    let d;
    try { d = await drive({ open: [80], ports: `${site.port},9090/udp` }); } finally { dbl.restore(); }
    assert.deepEqual(dbl.asked, [{ host: HOST, port: 443 }, { host: HOST, port: 80 }, { host: HOST, port: site.port }, { host: HOST, port: site.port }],
      'what 010 asked for, by value: the defaults, then https and http on the added port, and never 9090');
    assert.deepEqual(tried(d.result).slice(0, 2), [['https', 443], ['http', 80]], 'the defaults first');
    assert.deepEqual(d.result.data.slice(0, 2).map((x) => x.error_code), ['ECONNREFUSED', 'ECONNREFUSED'], 'both refused on the wire');
    assert.ok(tried(d.result).some(([p, n]) => p === 'http' && n === site.port), `the added port was tried: ${JSON.stringify(tried(d.result))}`);
    assert.equal(tried(d.result).some(([, n]) => n === 9090), false, 'a /udp port adds no URL');
    assert.equal(site.counts.requests, 1, 'one HTTP request reached the site');
    assert.equal(d.result?.up, true);
    assert.equal(d.result.data.at(-1).probe_port, site.port);
    assert.ok(d.result.apps.some((a) => /WordPress/i.test(a.name)), JSON.stringify(d.result.apps));
  } finally { dbl.restore(); await site.close(); }
});
