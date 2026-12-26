/**
 * What a `get_vulnerabilities` answer says about itself. The lookup asks the NVD API by CPE name, and NVD lists many CVEs
 * with no CPE data, which no such lookup can return: a bare `cves: []` reads as "no known vulnerabilities". Every answer
 * now says how it was matched, from which source, when that source answered (a cached answer keeps its own time), and
 * what it cannot return.
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { handleGetVulnerabilities, TOOLS, _setNvdClient } from '../mcp_server.mjs';
import { createNvdClient } from '../utils/nvd_client.mjs';

const CPE = 'cpe:2.3:a:vsftpd_project:vsftpd:3.0.5:*:*:*:*:*:*:*';
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; _setNvdClient(null); delete process.env.NVD_CACHE_TTL_DAYS; });

const vuln = (id) => ({ cve: { id, published: '2024-01-01', lastModified: '2024-01-02', descriptions: [{ lang: 'en', value: id }], metrics: {} } });
async function clientAnswering(vulnerabilities) {
  const cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nvdc-'));
  const calls = [];
  globalThis.fetch = async (url) => { calls.push(url); return { ok: true, status: 200, json: async () => ({ vulnerabilities }) }; };
  _setNvdClient(createNvdClient({ cacheDir }));
  return { calls, cacheDir };
}

test('a zero answer: matched by CPE name, the source, the time, and what it cannot return', async () => {
  await clientAnswering([]);
  const before = Date.now();
  const r = await handleGetVulnerabilities({ cpe: CPE });
  assert.deepEqual([r.cpe, r.totalResults, r.cves], [CPE, 0, []], 'the three keys of the older answer are unchanged');
  assert.equal(r.lookup.matchedBy, 'CPE name');
  assert.match(r.lookup.source, /NVD API \(services\.nvd\.nist\.gov\)/);
  assert.equal(r.lookup.fromCache, false);
  const at = Date.parse(r.lookup.answeredAt);
  assert.ok(at >= before && at <= Date.now(), r.lookup.answeredAt);
  assert.match(r.lookup.note, /^No CVE matched this CPE name/);
  assert.match(r.lookup.note, /without product data \(CPE\)/);
  assert.match(r.lookup.note, /not a statement that the product has no known vulnerabilities/);
  assert.ok(Object.keys(r).indexOf('lookup') < Object.keys(r).indexOf('cves'), 'read before a long list, not after it');
});

test('an answer with CVEs says the same limit, and never "No CVE matched"', async () => {
  await clientAnswering([vuln('CVE-2024-1'), vuln('CVE-2024-2'), vuln('CVE-2024-3')]);
  const r = await handleGetVulnerabilities({ cpe: CPE });
  assert.equal(r.totalResults, 3);
  assert.match(r.lookup.note, /^3 CVEs matched this CPE name/);
  assert.match(r.lookup.note, /without product data \(CPE\)/);
  assert.doesNotMatch(r.lookup.note, /No CVE matched/);
});

test('maxResults: the note says how many matched and how many are listed', async () => {
  await clientAnswering([vuln('CVE-2024-1'), vuln('CVE-2024-2'), vuln('CVE-2024-3')]);
  const r = await handleGetVulnerabilities({ cpe: CPE, maxResults: 1 });
  assert.equal(r.cves.length, 1);
  assert.equal(r.lookup.matched, 3);
  assert.match(r.lookup.note, /^3 CVEs matched this CPE name; 1 is listed here/);
});

test('a full NVD page: at least that many matched, and the note says the list can be cut short', async () => {
  // NVD answers 2,000 records per request and the lookup reads one request (measured: linux_kernel 5.4 has 6,655).
  await clientAnswering(Array.from({ length: 2000 }, (_, i) => vuln(`CVE-2024-${i}`)));
  const full = await handleGetVulnerabilities({ cpe: CPE, maxResults: 5 });
  assert.equal(full.lookup.cutShort, true);
  assert.match(full.lookup.note, /^At least 2000 CVEs matched this CPE name; 5 are listed here\. NVD answers 2,000 per request and this lookup reads one request, so CVEs past the first 2,000 are not in this answer\./);
  await clientAnswering(Array.from({ length: 1999 }, (_, i) => vuln(`CVE-2024-${i}`)));
  const under = await handleGetVulnerabilities({ cpe: CPE });
  assert.equal(under.lookup.cutShort, false);
  assert.match(under.lookup.note, /^1999 CVEs matched this CPE name\. NVD lists/);
});

test('a cached answer carries the time NVD answered, not the time of this call', async () => {
  const { calls, cacheDir } = await clientAnswering([]);
  await handleGetVulnerabilities({ cpe: CPE });
  const file = path.join(cacheDir, 'nvd_cache.json');
  const saved = JSON.parse(await fs.readFile(file, 'utf8'));
  const old = Date.now() - 3 * 86400000;
  for (const k of Object.keys(saved)) saved[k].timestamp = old;
  await fs.writeFile(file, JSON.stringify(saved));
  _setNvdClient(createNvdClient({ cacheDir }));
  const r = await handleGetVulnerabilities({ cpe: CPE });
  assert.equal(calls.length, 1, 'the second call is served from the cache');
  assert.equal(r.lookup.fromCache, true);
  assert.equal(r.lookup.answeredAt, new Date(old).toISOString());
  assert.match(r.lookup.note, /saved answer/);
});

test('queryCvesByCpe still returns the bare list its other callers read', async () => {
  const cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nvdc-'));
  globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ vulnerabilities: [vuln('CVE-2024-1')] }) });
  const client = createNvdClient({ cacheDir });
  for (let i = 0; i < 2; i += 1) {
    const list = await client.queryCvesByCpe(CPE);
    assert.ok(Array.isArray(list));
    assert.equal(list[0].cveId, 'CVE-2024-1');
  }
});

test('the tool description says that the lookup is by CPE name and what it cannot return', () => {
  const tool = TOOLS.find((t) => t.name === 'get_vulnerabilities');
  assert.match(tool.description, /matched by CPE name/i);
  assert.match(tool.description, /zero results is not a statement/i);
});
