/*
 * NSAuditor AI — Community Edition
 */
/**
 * `grc push --provider <vanta|drata|secureframe> --from <saved folder>` — Community's half.
 *
 * Today the GRC push runs only at scan time, inside Enterprise's compliance phase, so a scan made on an air-gapped
 * machine cannot push. This command pushes a SAVED scan output folder from a connected machine: the isolated machine
 * scans, the folder travels, the connected machine pushes it. Enterprise owns every decision (the licence check, the
 * offline-only refusal, the folder verification, the push and the exit code: 0 delivered, 1 a violation or not
 * delivered, 2 refused or could not measure); Community contributes the flag surface, the capabilities it already
 * resolved for `report`, and a refusal when Enterprise is absent or older than the export.
 *
 * The token never becomes a flag: it stays COMPLIANCE_GRC_TOKEN in the environment, where the scan-time push reads it.
 */
import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { parseArgs, runGrcCommand } from '../cli.mjs';

void withNoDotenv;
const parse = async (...argv) => (await parseArgs(['node', 'cli.mjs', ...argv]));

describe('grc push: the flag surface, parsed by the one parser', () => {
  test('the flags parse in the `--flag value` shape', async () => {
    const a = await parse('grc', 'push', '--provider', 'vanta', '--from', '/media/usb/scan1', '--out', '/tmp/push-out',
      '--frameworks', 'soc2,hipaa');
    assert.equal(a.cmd, 'grc');
    assert.deepEqual(a.grcArgs, { provider: 'vanta', from: '/media/usb/scan1', out: '/tmp/push-out', frameworks: ['soc2', 'hipaa'],
      registry: null, publicKey: null, allowUnsigned: null });
  });

  test('--registry and --public-key (a signed folder\'s trust anchor, the two arms of `compliance verify-pack`) parse as paths', async () => {
    const r = await parse('grc', 'push', '--provider', 'vanta', '--from', '/x', '--registry', '/keys/registry.json');
    assert.equal(r.grcArgs.registry, '/keys/registry.json');
    assert.equal(r.grcArgs.publicKey, null);
    const k = await parse('grc', 'push', '--provider', 'vanta', '--from', '/x', '--public-key', '/keys/approver.pub.pem');
    assert.equal(k.grcArgs.publicKey, '/keys/approver.pub.pem');
    assert.equal(k.grcArgs.registry, null);
  });

  test('absent flags are null, not defaulted; --frameworks absent means every framework in the folder', async () => {
    const a = await parse('grc', 'push', '--provider', 'drata', '--from', '/x');
    assert.deepEqual(a.grcArgs, { provider: 'drata', from: '/x', out: null, frameworks: null, registry: null, publicKey: null,
      allowUnsigned: null });
  });

  test('--allow-unsigned (Community 1.6.0) is a bare flag: true when given, null when absent; a value is passed on raw for Enterprise to refuse', async () => {
    assert.equal((await parse('grc', 'push', '--provider', 'vanta', '--from', '/x', '--allow-unsigned')).grcArgs.allowUnsigned, true);
    assert.equal((await parse('grc', 'push', '--allow-unsigned', '--provider', 'vanta', '--from', '/x')).grcArgs.allowUnsigned, true,
      'followed by another flag it is still bare');
    assert.equal((await parse('grc', 'push', '--provider', 'vanta', '--from', '/x')).grcArgs.allowUnsigned, null);
    assert.equal((await parse('grc', 'push', '--provider', 'vanta', '--from', '/x', '--allow-unsigned', 'yes')).grcArgs.allowUnsigned, 'yes',
      'Community decides nothing: Enterprise refuses a value ("--allow-unsigned takes no value")');
  });

  test('the token is never a flag: --token is not parsed into grcArgs', async () => {
    const a = await parse('grc', 'push', '--provider', 'vanta', '--from', '/x', '--token', 'secret-not-a-flag');
    assert.ok(!('token' in a.grcArgs), 'grcArgs must not carry a token');
    assert.ok(!JSON.stringify(a.grcArgs).includes('secret-not-a-flag'));
  });
});

describe('grc push: the thin forward to Enterprise', () => {
  const CAPS = { complianceEngine: true };

  test('forwards provider, from, out, frameworks, the key arms (as PATHS), capabilities and env; prints EE lines; EE owns the exit code', async () => {
    const seen = [];
    const ee = { grcPushFromFolderCommand: async (opts) => { seen.push(opts); return { lines: ['line one', 'line two'], exitCode: 1 }; } };
    const env = { COMPLIANCE_GRC_TOKEN: 't' };
    const out = await runGrcCommand({ sub: 'push', grcArgs: { provider: 'vanta', from: '/f', out: '/o', frameworks: ['soc2'],
      registry: '/r.json', publicKey: '/k.pem', allowUnsigned: true }, capabilities: CAPS, env, importEe: async () => ee });
    assert.equal(out.exitCode, 1, 'EE says 1: Community must not collapse or translate it');
    assert.deepEqual(out.lines, ['line one', 'line two']);
    assert.equal(seen.length, 1);
    // Paths, not key bytes: Enterprise reads the key file only after its licence, posture and argument gates (and refuses
    // both arms together) — Community reading it first would put a disk read ahead of the licence check.
    assert.deepEqual({ ...seen[0], env: undefined }, { provider: 'vanta', from: '/f', out: '/o', frameworks: ['soc2'],
      registryPath: '/r.json', publicKeyPath: '/k.pem', allowUnsigned: true, capabilities: CAPS, env: undefined });
    assert.equal(seen[0].env, env);
  });

  test('exit 2, as EE reports it ("could not measure"), passes through unchanged', async () => {
    const ee = { grcPushFromFolderCommand: async () => ({ lines: ['refused'], exitCode: 2 }) };
    const out = await runGrcCommand({ sub: 'push', grcArgs: { provider: 'vanta', from: '/f' }, capabilities: CAPS, env: {}, importEe: async () => ee });
    assert.equal(out.exitCode, 2);
  });

  test('Enterprise not installed: exit 2 with a message naming the package', async () => {
    const out = await runGrcCommand({ sub: 'push', grcArgs: { provider: 'vanta', from: '/f' }, capabilities: CAPS, env: {},
      importEe: async () => { throw new Error('Cannot find package'); } });
    assert.equal(out.exitCode, 2);
    assert.match(out.lines.join('\n'), /requires the Enterprise package \(@nsasoft\/nsauditor-ai-ee\)/);
  });

  test('Enterprise older than the export: exit 2 naming the version that adds it', async () => {
    const out = await runGrcCommand({ sub: 'push', grcArgs: { provider: 'vanta', from: '/f' }, capabilities: CAPS, env: {},
      importEe: async () => ({ version: '2.4.0' }) });
    assert.equal(out.exitCode, 2);
    assert.match(out.lines.join('\n'), /Enterprise 2\.5\.0 or newer/);
  });

  test('an unknown or missing subcommand: exit 2 with the usage line, and Enterprise is not imported', async () => {
    for (const sub of [undefined, 'pull', 'verify']) {
      let imported = false;
      const out = await runGrcCommand({ sub, grcArgs: {}, capabilities: CAPS, env: {}, importEe: async () => { imported = true; return {}; } });
      assert.equal(out.exitCode, 2, String(sub));
      assert.match(out.lines.join('\n'), /grc push --provider <vanta\|drata\|secureframe> --from <saved folder>/);
      assert.equal(imported, false);
    }
  });
});
