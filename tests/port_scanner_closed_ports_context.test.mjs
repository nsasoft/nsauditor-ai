// (ca), Community 1.6.0: a late plugin can tell a host whose ports REFUSED the connection from one whose ports did not
// answer at all.
//
// The Port Scanner (003) records a refused connection as `closed` (a reset came back, from the host or a firewall in front
// of it) and a timeout, an unreachable or any other socket error as `filtered` (no answer read). Before this, a later
// plugin saw only `ctx.tcpOpen` and `ctx.tcpProbed` (open ∪ closed ∪ filtered), so with no open port it could not tell a
// host whose every probed port refused (measured) from one where some probe got no answer (not measured). Enterprise's
// Zero Trust assessment (1023) reads the two differently.
//
// `ctx.tcpClosed` is 003's own `tcpClosed` list, set where the manager takes 003's three lists and only there. ABSENCE
// IS A STATE: an older 003 result, a result without the three lists, or no 003 at all leaves it unset, and a consumer
// reads that as "no such evidence". An EMPTY Set is the other state: 003 reported, and no port refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import PluginManager from '../plugin_manager.mjs';
import portScanner from '../plugins/port_scanner.mjs';

const mk = (id, name, run, over = {}) => ({ id, name, run, runStrategy: 'single', requirements: {}, ...over });
// Asserted in the consumer's frame: a late plugin reading its own opts.context.
const spy = (seen) => mk('999', 'Late Consumer', async (_h, _p, opts) => {
  const c = opts?.context ?? {};
  seen.has = Object.prototype.hasOwnProperty.call(c, 'tcpClosed');
  seen.closed = c.tcpClosed instanceof Set ? [...c.tcpClosed].sort((a, b) => a - b) : c.tcpClosed;
  seen.isSet = c.tcpClosed instanceof Set;
  seen.probed = c.tcpProbed instanceof Set ? [...c.tcpProbed].sort((a, b) => a - b) : c.tcpProbed;
  seen.open = c.tcpOpen instanceof Set ? [...c.tcpOpen].sort((a, b) => a - b) : c.tcpOpen;
  return { up: true, data: [] };
}, { priority: 9999 });
const lists = (tcpOpen, tcpClosed, tcpFiltered) => async () => ({ up: tcpOpen.length + tcpClosed.length > 0, tcpOpen, tcpClosed, tcpFiltered, udpOpen: [], data: [] });
async function drive(plugins) {
  const seen = {};
  const pm = await PluginManager.create({ plugins: [...plugins, spy(seen)] });
  await pm.run('10.0.0.1', 'all', {});
  return seen;
}

test('003 reports refused ports: ctx.tcpClosed is a Set of exactly those ports (tcpOpen and tcpProbed as before)', async () => {
  const s = await drive([mk('003', 'Port Scanner', lists([443], [80, 8080], [22]), { priority: 30 })]);
  assert.equal(s.isSet, true);
  assert.deepEqual(s.closed, [80, 8080], 'the refused ports, and not the filtered one');
  assert.deepEqual(s.open, [443]);
  assert.deepEqual(s.probed, [22, 80, 443, 8080], 'tcpProbed unchanged: open ∪ closed ∪ filtered');
});

test('003 reports and NO port refused (every probe filtered): ctx.tcpClosed is PRESENT and EMPTY', async () => {
  const s = await drive([mk('003', 'Port Scanner', lists([], [], [22, 80, 443]), { priority: 30 })]);
  assert.equal(s.isSet, true, 'an empty Set, not absence: 003 reported, and nothing answered');
  assert.deepEqual(s.closed, []);
  assert.deepEqual(s.probed, [22, 80, 443]);
});

test('ABSENCE IS A STATE: a 003 result without the three lists, or no 003 at all, leaves ctx.tcpClosed unset', async () => {
  const noLists = await drive([mk('003', 'Port Scanner', async () => ({ up: true, data: [] }), { priority: 30 })]);
  assert.equal(noLists.has, false, 'a 003 result without its lists: no such evidence');
  const partial = await drive([mk('003', 'Port Scanner', async () => ({ up: true, tcpOpen: [], tcpClosed: [80], data: [] }), { priority: 30 })]);
  assert.equal(partial.has, false, 'two of the three lists: not taken, as tcpProbed is not');
  const none = await drive([]);
  assert.equal(none.has, false, 'no 003: no such evidence');
});

test('only whole port numbers above zero enter it, as for tcpProbed: a 0, a negative, a fraction or a non-number does not', async () => {
  const s = await drive([mk('003', 'Port Scanner', lists([], [0, -1, 1.5, 'x', null, '443', 80], [22]), { priority: 30 })]);
  assert.deepEqual(s.closed, [80, 443], 'a junk entry would read as a refused port, and a host as measured');
});

test('only 003 sets it: another plugin returning a tcpClosed list does not', async () => {
  const s = await drive([mk('777', 'Other', lists([], [80], [22]), { priority: 30 })]);
  assert.equal(s.has, false);
});

test('the real Port Scanner: a port that refuses on 127.0.0.1 reaches ctx.tcpClosed', async () => {
  const srv = net.createServer(); await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port; await new Promise((r) => srv.close(r)); // now nothing listens: a connect is refused
  const real = { ...portScanner, priority: 30, run: (h, p, o) => portScanner.run(h, p, { ...o, tcpPorts: [port], udpPorts: [] }) };
  const seen = {};
  const pm = await PluginManager.create({ plugins: [real, spy(seen)] });
  await pm.run('127.0.0.1', 'all', {});
  assert.equal(seen.isSet, true);
  assert.deepEqual(seen.closed, [port], 'the refused port, read by the real scanner');
  assert.deepEqual(seen.open, []);
});
