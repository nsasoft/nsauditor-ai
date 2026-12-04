// tests/host_up_check.test.mjs
// Run with: node --test
import { test } from "node:test";
import assert from "node:assert/strict";

import hostUpCheck from "../plugins/host_up_check.mjs";

test("host_up_check: localhost is reachable; includes ICMP/TCP/UDP probes", { timeout: 20_000 }, async () => {
  const res = await hostUpCheck.run("127.0.0.1");

  // Basic shape
  assert.equal(typeof res.up, "boolean");
  assert.ok(Array.isArray(res.data));

  // ICMP probe should be recorded
  const icmp = res.data.find(d => d.probe_protocol === "icmp");
  assert.ok(icmp, "expected an ICMP probe entry");

  // TCP common ports the plugin probes
  const expectedTcp = [21, 22, 80, 443, 3389];
  for (const p of expectedTcp) {
    assert.ok(
      res.data.some(d => d.probe_protocol === "tcp" && d.probe_port === p),
      `missing TCP probe for port ${p}`
    );
  }

  // UDP high port heuristic
  assert.ok(
    res.data.some(d => d.probe_protocol === "udp" && d.probe_port === 54321),
    "missing UDP probe 54321"
  );

  // Generally should be true for localhost
  assert.equal(res.up, true);
});

test("host_up_check: result object fields are stable", { timeout: 20_000 }, async () => {
  const res = await hostUpCheck.run("127.0.0.1");

  if (res.router_info) {
    assert.equal(typeof res.router_info, "object");
    assert.ok("name" in res.router_info);
    assert.ok("version" in res.router_info);
  }

  for (const d of res.data) {
    assert.ok(["icmp", "tcp", "udp"].includes(d.probe_protocol));
    if (d.probe_protocol === "icmp") {
      assert.equal(d.probe_port, null);
    } else {
      assert.equal(typeof d.probe_port, "number");
    }
    assert.equal(typeof d.probe_info, "string");
  }
});

// ── C1b (N247(a), second site; AMENDMENT-2, architect verdict e9c835f7…d0 R-L1) ─────────────────────────────────────
// Plugin 005 built `-W 1` on every non-win32 platform (1 ms on darwin) and read a reply only from "1 received", while
// macOS prints "1 packets received": on a Mac its echo could never succeed.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { execFile as execFileCb } from "node:child_process";

const CE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const loadBuilder = () => import("../utils/ping_args.mjs").catch(() => null);
const T5 = "192.0.2.20";

test("C1b (a) one builder (fourth quadrant first): at 005's 1000 ms, linux and win32 equal 005's old literals; darwin and freebsd wait in milliseconds; ping_checker re-exports the same function", async () => {
  const mod = await loadBuilder();
  assert.ok(mod && typeof mod.pingArgs === "function", "utils/ping_args.mjs exports pingArgs");
  assert.deepEqual(mod.pingArgs("linux", 1000, T5), ["-c", "1", "-W", "1", T5], "linux: 005's literal, unchanged");
  assert.deepEqual(mod.pingArgs("win32", 1000, T5), ["-n", "1", "-w", "1000", T5], "win32: 005's literal, unchanged");
  assert.deepEqual(mod.pingArgs("darwin", 1000, T5), ["-c", "1", "-W", "1000", T5]);
  assert.deepEqual(mod.pingArgs("freebsd", 1000, T5), ["-c", "1", "-W", "1000", T5]);
  const pc = await import("../plugins/ping_checker.mjs");
  assert.equal(pc.pingArgs, mod.pingArgs, "ONE builder: ping_checker's pingArgs is the utils function, not a copy");
});

test("C1b (a) census (architect verdict bcc86377…c7ae394 (b)): the files that hand ping to a child process are exactly ping_checker.mjs and host_up_check.mjs; a -W or -w literal occurs only in utils/ping_args.mjs and in keychain.mjs (the `security` print-password flag)", (t) => {
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
  const files = ["plugins", "utils"].flatMap((d) => walk(path.join(CE_ROOT, d))).filter((f) => /\.(mjs|js|cjs)$/.test(f))
    .map((f) => ({ rel: path.relative(CE_ROOT, f).split(path.sep).join("/"), src: fs.readFileSync(f, "utf8") }));
  assert.ok(files.length > 50, `premise: plugins/ and utils/ were walked (${files.length})`);
  // A file hands ping to a child process when it imports child_process and holds the quoted token "ping".
  const pingChild = files.filter((f) => /['"](?:node:)?child_process['"]/.test(f.src) && /['"]ping['"]/.test(f.src)).map((f) => f.rel).sort();
  const flagHolders = files.filter((f) => /['"]-[Ww]['"]/.test(f.src)).map((f) => f.rel).sort();
  t.diagnostic(`files handing ping to a child process: ${pingChild.join(", ")}`);
  t.diagnostic(`files holding a -W / -w literal: ${flagHolders.join(", ")}`);
  assert.deepEqual(pingChild, ["plugins/host_up_check.mjs", "plugins/ping_checker.mjs"], "a third file runs ping — build its arguments with pingArgs from utils/ping_args.mjs and add it here");
  assert.deepEqual(flagHolders, ["utils/keychain.mjs", "utils/ping_args.mjs"], "a -W / -w literal outside the one builder (keychain.mjs holds `security`'s print-password -w): a file that runs ping writes its own wait flag — build it with pingArgs(process.platform, ms, target)");
});

test("C1b (b) the non-win32 reply test: the Linux and macOS summary lines are replies; zero received is not", async () => {
  const mod = await loadBuilder();
  assert.ok(mod && typeof mod.echoReplied === "function", "utils/ping_args.mjs exports echoReplied");
  for (const yes of ["1 packets transmitted, 1 received, 0% packet loss, time 0ms", "1 packets transmitted, 1 packets received, 0.0% packet loss"])
    assert.equal(mod.echoReplied(yes, "linux"), true, yes);
  for (const no of ["1 packets transmitted, 0 received, 100% packet loss", "1 packets transmitted, 0 packets received, 100.0% packet loss", "11 received"])
    assert.equal(mod.echoReplied(no, "darwin"), false, no);
  assert.equal(mod.echoReplied("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128", "win32"), true, "win32 unchanged");
});

test("C1b (c) the real ping on this machine: 005.run('127.0.0.1') records 'Ping successful'", async (t) => {
  if (!["darwin", "freebsd"].includes(process.platform)) { t.skip(`NOT MEASURABLE on ${process.platform}: the darwin defect is not reachable here; (a) and (b) stand alone`); return; }
  const control = await new Promise((resolve) => execFileCb("ping", ["-c", "1", "127.0.0.1"], { timeout: 5000 }, (err, stdout) => resolve(/ttl=/i.test(String(stdout ?? "")))));
  if (!control) { t.skip("NOT MEASURABLE: the control ping to 127.0.0.1 got no reply; (a) and (b) stand alone"); return; }
  const res = await hostUpCheck.run("127.0.0.1");
  const icmp = res.data.find((r) => r.probe_protocol === "icmp");
  t.diagnostic(`005.run("127.0.0.1") icmp: ${icmp?.probe_info}`);
  assert.ok(icmp && /^Ping successful/.test(icmp.probe_info), `005's echo row: ${icmp?.probe_info}`);
});
