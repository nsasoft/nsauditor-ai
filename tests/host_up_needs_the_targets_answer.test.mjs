// "Host is UP" needs an answer from the scanned host. Two plugins said it without one, so an address where nothing exists
// read UP in a default scan: the NetBIOS scanner took any machine's multicast answer as the target's, and the OS detector,
// which sends nothing, returned up on every host.
import './helpers/no_operator_dotenv.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { PluginManager } from '../plugin_manager.mjs';
import concluder from '../plugins/result_concluder.mjs';
import osDetector from '../plugins/os_detector.mjs';
import { probeMdnsSmb, conclude } from '../plugins/netbios_scanner.mjs';

/** A real responder on loopback, standing in for the multicast group: it answers every query from 127.0.0.1. */
async function responder(t) {
  const s = dgram.createSocket('udp4');
  let asked = 0;
  s.on('message', (_m, r) => { asked += 1; s.send(Buffer.from('answer'), r.port, r.address); });
  await new Promise((ok) => s.bind(0, '127.0.0.1', ok));
  t.after(() => s.close());
  return { group: '127.0.0.1', port: s.address().port, timeoutMs: 300, asked: () => asked };
}

test('014: an mDNS answer counts only when the scanned host sent it', async (t) => {
  const r = await responder(t);
  assert.equal(await probeMdnsSmb('192.0.2.1', r), null, 'another machine answered');
  assert.equal(r.asked(), 1, 'the query was sent and answered: the null is a refusal, not silence');
  assert.equal(String(await probeMdnsSmb('127.0.0.1', r)), 'answer');
  assert.equal(String(await probeMdnsSmb('localhost', r)), 'answer', 'a name is compared by its address');
  assert.equal(await probeMdnsSmb('no-such-host.invalid', r), null);
});

const silent = [{ probe_protocol: 'udp', probe_port: 137, probe_info: 'No NBSTAT response' }, { probe_protocol: 'tcp', probe_port: 445, probe_info: 'No SMB2 response' }];
const seen = { probe_protocol: 'udp', probe_port: 5353, probe_info: 'mDNS: _smb._tcp.local seen', response_banner: '00' };

test('014: the target\'s own mDNS answer shows the host is up, and opens neither 137 nor 445', async () => {
  const items = await conclude({ host: '192.0.2.1', result: { up: true, data: [...silent, seen] } });
  assert.deepEqual(items.map((i) => i.status === 'open'), [false]);
  const answered = [{ ...silent[0], probe_info: 'NBSTAT names: A<00:U>' }, silent[1], seen];
  assert.equal((await conclude({ host: '192.0.2.1', result: { up: true, data: answered } }))[0].status, 'open', 'contrast');
});

const PRIOR = {
  nothing: [],
  'an OS label from another plugin': [{ id: '001', name: 'Ping Checker', result: { up: false, os: 'Linux', data: [] } }],
};
for (const [what, prior] of Object.entries(PRIOR)) {
  test(`013: it sends nothing, so it never says a host is up (${what})`, async () => {
    const r = await osDetector.run('192.0.2.1', 0, { results: prior });
    assert.equal('up' in r, false);
    assert.equal(r.os, prior.length ? 'Linux' : 'Unknown');
  });
}

test('013 in a real run: "No evidence the host is up" is reachable; a plugin that got an answer still makes it UP', async () => {
  const ping = (up) => ({ id: '901', name: 'Stub Probe', priority: 10, runStrategy: 'single', requirements: {}, run: async () => ({ up, data: [] }) });
  const summary = async (up) => {
    const pm = await PluginManager.create({ plugins: [ping(up), osDetector, concluder] });
    return (await pm.run('192.0.2.1', 'all', {})).conclusion?.result;
  };
  const down = await summary(false);
  assert.equal(down.host.up, false);
  assert.match(down.summary, /No evidence the host is up/);
  assert.equal((await summary(true)).host.up, true);
});
