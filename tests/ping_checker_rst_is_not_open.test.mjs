// tests/ping_checker_rst_is_not_open.test.mjs
// N298 (Q2 of the order after 2.5.0; ruled 2026-12-11 to ride Community 1.6.0): when echo fails, ping_checker's TCP
// fallback connects to 80, then 443. A REFUSED connect (the target answered with a reset) proves the HOST is up and the
// PORT is closed; only a COMPLETED connect proves the port open. The plugin added the port to `ctx.tcpOpen` on either,
// so a closed port entered the open set: tcp_open-gated plugins ran against it and Enterprise's Zero Trust posture
// counted it (measured v478: class Moderate -> Strong, confidence low -> high, on one closed port 80).
//
// Echo is made to fail for real (192.0.2.1, TEST-NET-1, answers nothing); the TCP fallback's sockets are stubbed per port,
// so the reset and the completed connect are both driven, never hoped for.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import ping from "../plugins/ping_checker.mjs";
import PluginManager from "../plugin_manager.mjs";

const SILENT = "192.0.2.1";
const FAST = { timeoutMs: 300, fallback: true, fallbackTimeout: 300 };

/** Every new socket answers per port: 'rst' -> ECONNREFUSED, 'open' -> connect; any other port is SILENT, as a real one is:
 *  its socket emits `timeout` (the socket.setTimeout path), not an error (second reader, v539). */
function stubSockets(byPort) {
  const original = net.Socket.prototype.connect;
  const asked = [];
  net.Socket.prototype.connect = function (port) {
    asked.push(Number(port));
    process.nextTick(() => {
      const how = byPort[Number(port)];
      if (how === "open") { this.emit("connect"); return; }
      if (how !== "rst") { this.emit("timeout"); return; }
      const err = new Error("connect ECONNREFUSED");
      err.code = "ECONNREFUSED";
      this.emit("error", err);
    });
    return this;
  };
  return { asked, restore: () => { net.Socket.prototype.connect = original; } };
}

async function runPing(byPort) {
  const stub = stubSockets(byPort);
  const context = { tcpOpen: new Set() };
  try {
    const res = await ping.run(SILENT, null, { ...FAST, context });
    return { res, context, asked: stub.asked };
  } finally { stub.restore(); }
}

test("N298 (plugin) a reset on 80 reads the host up and leaves tcpOpen EMPTY: the port is closed, not open", async () => {
  const { res, context, asked } = await runPing({ 80: "rst" });
  assert.deepEqual(asked, [80], "the fallback stops at the first port that proves the host up");
  assert.equal(res.up, true, "a reset is an answer: the host is up");
  assert.equal(res.probeMethod, "tcp-ack");
  assert.equal(context.tcpOpen.has(80), false, "a refused connect must not put port 80 in the open set");
  assert.equal(context.tcpOpen.size, 0);
  const row = res.data.find((d) => d.probe_protocol === "tcp-ack" && d.probe_port === 80);
  assert.match(row.probe_info, /RST/);
  assert.match(row.probe_info, /host up/, "the row still says why the host reads up");
  assert.match(row.probe_info, /closed/, "the row says the port is closed, so no reader takes it for an open one");
});

test("N298 (plugin) a completed connect on 80 still adds 80 to tcpOpen (the true positive is kept)", async () => {
  const { res, context } = await runPing({ 80: "open" });
  assert.equal(res.up, true);
  assert.equal(res.probeMethod, "tcp-ack");
  assert.deepEqual([...context.tcpOpen], [80]);
});

test("N298 (plugin) 80 silent, 443 connects: only 443 enters tcpOpen", async () => {
  const { res, context, asked } = await runPing({ 443: "open" });
  assert.deepEqual(asked, [80, 443]);
  assert.equal(res.up, true);
  assert.deepEqual([...context.tcpOpen], [443]);
});

test("N298 (plugin) 80 silent, 443 resets: the host is up and tcpOpen stays EMPTY", async () => {
  const { res, context } = await runPing({ 443: "rst" });
  assert.equal(res.up, true);
  assert.equal(context.tcpOpen.size, 0);
});

test("N298 (plugin) both ports silent: the host does not read up, and tcpOpen stays EMPTY", async () => {
  const { res, context, asked } = await runPing({});
  assert.deepEqual(asked, [80, 443]);
  assert.equal(res.up, false, "a silent port is no answer");
  assert.equal(res.probeMethod, "none");
  assert.equal(context.tcpOpen.size, 0);
  assert.equal(res.data.filter((d) => d.probe_protocol === "tcp-ack" && /timeout/.test(d.probe_info)).length, 2);
});

// ---- through the plugin manager: what a later plugin sees, in four quadrants (ping reset|connect x scanner closed|open) ----

/** The real ping_checker (short timeouts), a fake port scanner (003) reading 80 `scan80`, a plugin gated on tcp_open 80,
 *  and a last plugin that snapshots the shared open set. Returns the gated plugin's manifest status and the snapshot. */
async function orchestrate(pingPort80, scan80) {
  const stub = stubSockets({ 80: pingPort80 });
  try {
    const mgr = new PluginManager("/nonexistent");
    let seen = null;
    mgr.plugins = [
      { ...ping, run: (h, p, o) => ping.run(h, p, { ...o, ...FAST }) },
      ...(scan80 === undefined ? [] : [{
        id: "003", name: "Port Scanner", priority: 20, requirements: {}, ports: [0], runStrategy: "single",
        run: async () => ({ up: true, tcpOpen: scan80 === "open" ? [80] : [], tcpClosed: scan80 === "closed" ? [80] : [],
          tcpFiltered: [], data: [] }),
      }]),
      { id: "901", name: "Needs Port 80", priority: 30, requirements: { tcp_open: [80] }, ports: [80], runStrategy: "single",
        run: async () => ({ up: true, data: [] }) },
      { id: "902", name: "Snapshot", priority: 40, requirements: {}, ports: [0], runStrategy: "single",
        run: async (_h, _p, o) => { seen = [...(o?.context?.tcpOpen ?? [])]; return { up: true, data: [] }; } },
    ];
    const { manifest } = await mgr._runOrchestrated(SILENT, mgr.plugins);
    // The fallback ran and stopped at 80 in every quadrant: without this a run with no fallback at all passes three of them.
    assert.deepEqual(stub.asked, [80], "ping's TCP fallback asked port 80, and only 80");
    return { gated: manifest.find((m) => m.id === "901")?.status, open: seen };
  } finally { stub.restore(); }
}

test("N298 (manager) ping resets on 80, the port scanner reads 80 closed: 80 is not open and the tcp_open-gated plugin does NOT run", async () => {
  const { gated, open } = await orchestrate("rst", "closed");
  assert.deepEqual(open, [], "the shared open set a later plugin reads");
  assert.equal(gated, "skipped");
});

test("N298 (manager) ping resets on 80, the port scanner reads 80 OPEN: the later scanner's open port still enters (the fourth quadrant)", async () => {
  const { gated, open } = await orchestrate("rst", "open");
  assert.deepEqual(open, [80]);
  assert.equal(gated, "ran");
});

test("N298 (manager) ping connects on 80 and no port scanner ran: 80 is open from ping alone, and the gated plugin runs", async () => {
  const { gated, open } = await orchestrate("open", undefined);
  assert.deepEqual(open, [80]);
  assert.equal(gated, "ran");
});

test("N298 (manager) ping connects on 80, the port scanner reads 80 open: one open port, the gated plugin runs", async () => {
  const { gated, open } = await orchestrate("open", "open");
  assert.deepEqual(open, [80]);
  assert.equal(gated, "ran");
});
