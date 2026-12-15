/**
 * get_vulnerabilities UNDER NSAUDITOR_OFFLINE_ONLY=1 — the MCP lookup tool sends nothing.
 *
 * The offline posture (`NSAUDITOR_OFFLINE_ONLY=1`, exact equality, the same reading as the
 * scan path) stops the scan-time NVD lookups. The MCP vulnerability-lookup tool used to ignore
 * it and query services.nvd.nist.gov on every call, so "lookups to the NVD can be switched off
 * with NSAUDITOR_OFFLINE_ONLY=1" was false for it. With the posture set the tool now refuses,
 * with a message that names the setting and how to lift it, and the NVD client is never asked.
 * A refusal, not an empty result: "0 CVEs" would read as "no known vulnerabilities".
 */
import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { handleGetVulnerabilities, toolHandlers, TOOLS, _setNvdClient } from '../mcp_server.mjs';

const CPE = 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*';

function recordingClient() {
  const calls = [];
  return {
    calls,
    async queryCvesByCpe(cpe) { calls.push(cpe); return [{ cveId: 'CVE-2021-44228' }]; },
  };
}

describe('get_vulnerabilities and NSAUDITOR_OFFLINE_ONLY', () => {
  let client;
  let saved;
  beforeEach(() => {
    saved = process.env.NSAUDITOR_OFFLINE_ONLY;
    client = recordingClient();
    _setNvdClient(client);
  });
  afterEach(() => {
    if (saved === undefined) delete process.env.NSAUDITOR_OFFLINE_ONLY;
    else process.env.NSAUDITOR_OFFLINE_ONLY = saved;
    _setNvdClient(null);
  });

  it('with NSAUDITOR_OFFLINE_ONLY=1 the tool refuses, says how to lift it, and the NVD client is never called', async () => {
    process.env.NSAUDITOR_OFFLINE_ONLY = '1';
    await assert.rejects(() => handleGetVulnerabilities({ cpe: CPE }), (err) => {
      assert.match(err.message, /NSAUDITOR_OFFLINE_ONLY=1/);
      assert.match(err.message, /services\.nvd\.nist\.gov/);
      assert.match(err.message, /remove NSAUDITOR_OFFLINE_ONLY/i, 'the refusal says the fix');
      assert.match(err.message, /NSA_ENV_FILE/, 'and names the second route into the server environment: the file NSA_ENV_FILE names');
      return true;
    });
    assert.deepEqual(client.calls, []);
  });

  it('the refusal holds through the MCP dispatch table too', async () => {
    process.env.NSAUDITOR_OFFLINE_ONLY = '1';
    const handler = toolHandlers.get_vulnerabilities ?? toolHandlers.get?.('get_vulnerabilities');
    assert.equal(typeof handler, 'function', 'get_vulnerabilities is dispatched by name');
    await assert.rejects(() => handler({ cpe: CPE }), /NSAUDITOR_OFFLINE_ONLY=1/);
    assert.deepEqual(client.calls, []);
  });

  it('exact equality, like the scan path: unset, "true" or "0" still look the CPE up (once)', async () => {
    for (const value of [undefined, 'true', '0', ' 1']) {
      if (value === undefined) delete process.env.NSAUDITOR_OFFLINE_ONLY;
      else process.env.NSAUDITOR_OFFLINE_ONLY = value;
      const before = client.calls.length;
      const result = await handleGetVulnerabilities({ cpe: CPE });
      assert.equal(client.calls.length, before + 1, `value ${JSON.stringify(value)} must look up`);
      assert.equal(result.totalResults, 1);
    }
  });

  it('the tool description tells the MCP client about the refusal', () => {
    const tool = TOOLS.find((t) => t.name === 'get_vulnerabilities');
    assert.match(tool.description, /NSAUDITOR_OFFLINE_ONLY=1/);
  });
});
