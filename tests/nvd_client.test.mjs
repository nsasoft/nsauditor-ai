import { describe, it, mock, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

// --- Fixtures ---

const NVD_RESPONSE_2_CVES = {
  resultsPerPage: 2,
  startIndex: 0,
  totalResults: 2,
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2021-44228',
        descriptions: [{ lang: 'en', value: 'Apache Log4j2 allows RCE via JNDI.' }],
        published: '2021-12-10T10:15:00.000',
        lastModified: '2023-11-07T03:39:00.000',
        metrics: {
          cvssMetricV31: [{
            cvssData: {
              version: '3.1',
              vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
              baseScore: 10.0,
              baseSeverity: 'CRITICAL',
            },
          }],
        },
      },
    },
    {
      cve: {
        id: 'CVE-2021-45046',
        descriptions: [{ lang: 'en', value: 'Log4j2 Thread Context bypass.' }],
        published: '2021-12-14T19:15:00.000',
        lastModified: '2023-11-07T03:39:00.000',
        metrics: {
          cvssMetricV30: [{
            cvssData: {
              version: '3.0',
              vectorString: 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H',
              baseScore: 9.0,
              baseSeverity: 'CRITICAL',
            },
          }],
        },
      },
    },
  ],
};

const NVD_RESPONSE_SINGLE = {
  resultsPerPage: 1,
  startIndex: 0,
  totalResults: 1,
  vulnerabilities: [NVD_RESPONSE_2_CVES.vulnerabilities[0]],
};

const NVD_RESPONSE_EMPTY = {
  resultsPerPage: 0,
  startIndex: 0,
  totalResults: 0,
  vulnerabilities: [],
};

// --- Helpers ---

let tmpDir;

async function makeTmpDir() {
  tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'nvd-test-'));
  return tmpDir;
}

async function cleanTmpDir() {
  if (tmpDir) await fsp.rm(tmpDir, { recursive: true, force: true });
}

// Fresh import with isolated cache dir. We need dynamic import to avoid
// module-level caching of the global `fetch` reference.
async function freshClient(opts = {}) {
  const { createNvdClient } = await import('../utils/nvd_client.mjs');
  return createNvdClient({ cacheDir: tmpDir, ...opts });
}

// --- Tests ---

describe('NVD Client', () => {
  let fetchMock;

  beforeEach(async () => {
    await makeTmpDir();
    fetchMock = mock.fn(() =>
      Promise.resolve({
        ok: true,
        json: () => Promise.resolve(NVD_RESPONSE_2_CVES),
        text: () => Promise.resolve(''),
      }),
    );
    mock.method(globalThis, 'fetch', fetchMock);
  });

  afterEach(async () => {
    mock.restoreAll();
    await cleanTmpDir();
  });

  // 1. queryCvesByCpe — parsed output shape
  it('queryCvesByCpe parses NVD response with 2 CVEs', async () => {
    const client = await freshClient();
    const results = await client.queryCvesByCpe('cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*');

    assert.equal(results.length, 2);

    // First CVE — CVSS v3.1
    assert.equal(results[0].cveId, 'CVE-2021-44228');
    assert.equal(results[0].cvssScore, 10.0);
    assert.equal(results[0].severity, 'CRITICAL');
    assert.ok(results[0].vectorString.startsWith('CVSS:3.1'));
    assert.equal(results[0].description, 'Apache Log4j2 allows RCE via JNDI.');
    assert.equal(results[0].published, '2021-12-10T10:15:00.000');

    // Second CVE — CVSS v3.0 fallback
    assert.equal(results[1].cveId, 'CVE-2021-45046');
    assert.equal(results[1].cvssScore, 9.0);
    assert.ok(results[1].vectorString.startsWith('CVSS:3.0'));
  });

  // 2. queryCvesByCpe — cache hit
  it('queryCvesByCpe returns cached data without fetching again', async () => {
    const client = await freshClient();
    const cpe = 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*';

    await client.queryCvesByCpe(cpe);
    assert.equal(fetchMock.mock.callCount(), 1);

    const results = await client.queryCvesByCpe(cpe);
    assert.equal(fetchMock.mock.callCount(), 1); // no additional fetch
    assert.equal(results.length, 2);
  });

  // 3. validateCveId — existing CVE
  it('validateCveId returns exists:true for known CVE', async () => {
    fetchMock.mock.mockImplementation(() =>
      Promise.resolve({
        ok: true,
        json: () => Promise.resolve(NVD_RESPONSE_SINGLE),
        text: () => Promise.resolve(''),
      }),
    );

    const client = await freshClient();
    const result = await client.validateCveId('CVE-2021-44228');

    assert.equal(result.exists, true);
    assert.equal(result.cveId, 'CVE-2021-44228');
    assert.equal(result.cvssScore, 10.0);
    assert.equal(result.severity, 'CRITICAL');
    assert.ok(result.description.includes('Log4j2'));
  });

  // 4. validateCveId — non-existent CVE (empty response)
  it('validateCveId returns exists:false for unknown CVE', async () => {
    fetchMock.mock.mockImplementation(() =>
      Promise.resolve({
        ok: true,
        json: () => Promise.resolve(NVD_RESPONSE_EMPTY),
        text: () => Promise.resolve(''),
      }),
    );

    const client = await freshClient();
    const result = await client.validateCveId('CVE-9999-99999');

    assert.equal(result.exists, false);
    assert.equal(result.cveId, 'CVE-9999-99999');
  });

  // 5. API key header is set when provided
  it('sets apiKey header when key is provided', async () => {
    const client = await freshClient({ apiKey: 'test-key-123' });
    await client.queryCvesByCpe('cpe:2.3:a:test:test:1.0:*:*:*:*:*:*:*');

    assert.equal(fetchMock.mock.callCount(), 1);
    const callArgs = fetchMock.mock.calls[0].arguments;
    assert.equal(callArgs[1].headers.apiKey, 'test-key-123');
  });
});

describe('RateLimiter', () => {
  // 6. Rate limiter delays when limit is exceeded
  it('delays requests that exceed the rate limit', async () => {
    const { RateLimiter } = await import('../utils/nvd_client.mjs');
    const limiter = new RateLimiter(2, 200); // 2 requests per 200ms

    const start = Date.now();
    await limiter.wait(); // 1st — instant
    await limiter.wait(); // 2nd — instant
    await limiter.wait(); // 3rd — must wait
    const elapsed = Date.now() - start;

    // Should have waited roughly 200ms for the window to slide
    assert.ok(elapsed >= 150, `Expected >= 150ms delay, got ${elapsed}ms`);
  });

  // EE board (architect C4, the multi-name lookup): every waiter that found the window full slept ONCE and then took a
  // slot without looking again, so all the waiters a window held back woke together and went out together. Twelve
  // waiters on the no-key limit (5 per 30 s) sent 5 at once and then 7 in the same instant: 7 requests inside one 30 s
  // window, which the NVD API refuses. Now a waiter takes a slot only when the window has one, and in arrival order.
  describe('under concurrent waiters (mock timers: setTimeout and Date)', () => {
    beforeEach(() => mock.timers.enable({ apis: ['setTimeout', 'Date'], now: 0 }));
    afterEach(() => mock.timers.reset());
    const flush = () => new Promise((r) => setImmediate(r));

    async function grantsOf(limiter, n) {
      const grants = [];
      const all = Promise.all(Array.from({ length: n }, (_, i) => limiter.wait().then(() => grants.push({ i, at: Date.now() }))));
      let done = false;
      all.then(() => { done = true; });
      for (let t = 0; !done && t <= 600_000; t += 1000) {
        await flush();
        await flush();
        if (!done) mock.timers.tick(1000);
      }
      await flush();
      return grants;
    }

    it('twelve waiters on 5 per 30 s: 5 at 0 s, 5 at 30 s, 2 at 60 s; no 30 s window holds more than 5', async () => {
      const { RateLimiter } = await import('../utils/nvd_client.mjs');
      const grants = await grantsOf(new RateLimiter(5, 30_000), 12);
      assert.equal(grants.length, 12, 'every waiter is granted');
      assert.deepEqual(grants.map((g) => g.at), [0, 0, 0, 0, 0, 30_000, 30_000, 30_000, 30_000, 30_000, 60_000, 60_000]);
      const at = grants.map((g) => g.at).sort((a, b) => a - b);
      for (let k = 5; k < at.length; k++) {
        assert.ok(at[k] - at[k - 5] >= 30_000, `grants ${k - 5} and ${k} are ${at[k] - at[k - 5]} ms apart: 6 in one window`);
      }
    });

    it('slots are granted in the order the waiters asked', async () => {
      const { RateLimiter } = await import('../utils/nvd_client.mjs');
      const grants = await grantsOf(new RateLimiter(5, 30_000), 12);
      assert.deepEqual(grants.map((g) => g.i), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    });

    // A caller that arrives the instant a slot frees, before a waiter already asleep has woken, does not take the slot
    // ahead of it. Enterprise's lookup ceiling counts the requests queued ahead of a service, so it relies on this order.
    it('a late caller does not take a slot ahead of a waiter already asleep', async () => {
      const { RateLimiter } = await import('../utils/nvd_client.mjs');
      const limiter = new RateLimiter(2, 1000);
      const order = [];
      const ask = (who) => limiter.wait().then(() => order.push(`${who}@${Date.now()}`));
      ask('A');
      await flush();
      mock.timers.tick(500);
      ask('B'); // the window holds A@0 and B@500
      await flush();
      mock.timers.tick(100);
      setTimeout(() => ask('late'), 900); // created now (600 ms), due at 1500 ms: the instant B's slot frees
      ask('W1');
      ask('W2'); // both find the window full at 600 ms
      for (let t = 600; t < 4000; t += 100) { await flush(); await flush(); mock.timers.tick(100); }
      await flush();
      assert.deepEqual(order, ['A@0', 'B@500', 'W1@1000', 'W2@1500', 'late@2000']);
    });
  });
});

// EE board (architect [d282d6] C1): a COLD client (its cache file not yet read) started one file read PER concurrent
// lookup, so the lookups reached the rate limiter in the order their reads finished, not the order they were asked.
// The limiter serves in arrival order, and Enterprise's lookup ceiling counts on arrival order being ask order. Now
// one read serves every lookup that waits for it, and they continue in the order asked.
describe('a cold client reaches the rate limiter in the order the lookups were asked', () => {
  let dir;
  const realFetch = globalThis.fetch;
  beforeEach(async () => {
    dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'nvd-cold-order-'));
    const seed = {};
    for (let i = 0; i < 300; i++) {
      seed[`cpe:seed:${i}`] = { data: [{ cveId: `CVE-2099-${i}`, description: 'x'.repeat(600) }], timestamp: Date.now() };
    }
    await fsp.writeFile(path.join(dir, 'nvd_cache.json'), JSON.stringify(seed, null, 2));
  });
  afterEach(async () => {
    globalThis.fetch = realFetch;
    await fsp.rm(dir, { recursive: true, force: true });
  });

  it('20 lookups asked at once on a cache file of 300 other entries: fetched in ask order, on every one of 20 cold clients', async () => {
    const { createNvdClient } = await import('../utils/nvd_client.mjs');
    let order;
    globalThis.fetch = async (url) => {
      order.push(Number(new URL(String(url)).searchParams.get('cpeName').split(':')[1]));
      return { ok: true, status: 200, headers: new Map(), json: async () => ({ vulnerabilities: [] }) };
    };
    const asked = Array.from({ length: 20 }, (_, i) => i);
    const reordered = [];
    for (let trial = 0; trial < 20; trial++) {
      order = [];
      const client = createNvdClient({ apiKey: 'test-key-never-sent', cacheDir: dir }); // 50 per window: no waiting
      client.cache.set = async () => {}; // keep the seeded file as it is for the next cold client
      await Promise.all(asked.map((i) => client.queryCvesByCpe(`q:${i}`)));
      if (order.join() !== asked.join()) reordered.push(order.join(' '));
    }
    assert.deepEqual(reordered, [], `cold clients whose lookups reached the limiter out of ask order:\n${reordered.join('\n')}`);
  });
});
