// tests/ping_call_site_argv.test.mjs
// Q1 of the C1b verdict (Enterprise Z/v453/architect-c1b-verdict.txt 49a24674…a1e371d, R-Q1 a), and M1 of the C1 verdict:
// what plugins 005 (host_up_check) and 001 (ping_checker) actually hand to `ping`, read at the call site. Before this leg
// nothing read the arguments either run() passes: 005's call changed to `pingArgs(process.platform, 1, pingTarget)` passed
// every leg (on darwin that is the original 1 ms wait), and where 001's real-binary leg (ii) skips, a run() that does not
// call the builder passed.
//
// How: node:child_process's execFile is replaced on the module object and the ESM named exports are synced
// (syncBuiltinESMExports), the plugin is imported FRESH (a query string), so its module-level promisify(execFile) captures
// the fake, and process.platform is set to each platform in turn, so the wait is measured on every host, not only on the
// one the suite runs on. The fake answers every call with a reply; no real process starts. A run that reaches no fake
// call fails (the capture is its own positive control).
import { test } from "node:test";
import assert from "node:assert/strict";
import cp from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { promisify } from "node:util";
import { pingArgs } from "../utils/ping_args.mjs";

const TARGET = "127.0.0.1";
const PLATFORMS = ["darwin", "freebsd", "linux", "win32"];
const REPLY = {
  win32: "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128\r\nPackets: Sent = 1, Received = 1, Lost = 0 (0% loss)\r\n",
  other: "64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.050 ms\n1 packets transmitted, 1 packets received, 0.0% packet loss\n",
};
/** The wait each plugin must ask for, as the flag and its value, per platform (the unit is the platform's own). */
const WAIT = {
  "005 at 1000 ms": { darwin: ["-W", "1000"], freebsd: ["-W", "1000"], linux: ["-W", "1"], win32: ["-w", "1000"] },
  "001 at its 5000 ms default": { darwin: ["-W", "5000"], freebsd: ["-W", "5000"], linux: ["-W", "5"], win32: ["-w", "5000"] },
  "001 at opts.timeoutMs 1500": { darwin: ["-W", "1500"], freebsd: ["-W", "1500"], linux: ["-W", "2"], win32: ["-w", "1500"] },
};

let seq = 0;
/** Runs `drive(plugin)` on a fresh import of plugins/<file> with execFile faked and process.platform = platform; returns
 *  the argument lists of every `ping` call, and the names of every command called. */
async function capture(file, platform, drive) {
  const calls = [];
  const reply = platform === "win32" ? REPLY.win32 : REPLY.other;
  const fake = function execFile(cmd, args, opts, cb) {
    calls.push([cmd, [...(args ?? [])]]);
    const done = typeof opts === "function" ? opts : cb;
    if (done) process.nextTick(done, null, reply, "");
  };
  fake[promisify.custom] = async (cmd, args) => { calls.push([cmd, [...(args ?? [])]]); return { stdout: reply, stderr: "" }; };
  const original = cp.execFile;
  const platformDesc = Object.getOwnPropertyDescriptor(process, "platform");
  const savedEnv = process.env.NSA_PING_TIMEOUT_MS;
  delete process.env.NSA_PING_TIMEOUT_MS;
  cp.execFile = fake;
  syncBuiltinESMExports();
  Object.defineProperty(process, "platform", { ...platformDesc, value: platform });
  try {
    const plugin = (await import(`../plugins/${file}?argv=${(seq += 1)}`)).default;
    await drive(plugin);
  } finally {
    Object.defineProperty(process, "platform", platformDesc);
    cp.execFile = original;
    syncBuiltinESMExports();
    if (savedEnv !== undefined) process.env.NSA_PING_TIMEOUT_MS = savedEnv;
  }
  return { pings: calls.filter(([c]) => c === "ping").map(([, a]) => a), commands: calls.map(([c]) => c) };
}

function check(label, platform, pings, timeoutMs) {
  assert.equal(pings.length, 1, `${label} on ${platform}: exactly one ping call reached the fake (read ${pings.length}) — a run the fake never saw measures nothing`);
  const [flag, want] = WAIT[label][platform];
  const argv = pings[0];
  const at = argv.indexOf(flag);
  const got = at >= 0 ? argv[at + 1] : `(no ${flag})`;
  assert.equal(got, want, `${label} on ${platform}: ping must be asked to wait ${timeoutMs} ms (${flag} ${want}); the call passed ${flag} ${got} — argv ${JSON.stringify(argv)}`);
  assert.deepEqual(argv, pingArgs(platform, timeoutMs, TARGET), `${label} on ${platform}: the call passes exactly the builder's arguments`);
}

test("Q1 / M1 premise: the fake replaces execFile for a fresh import and is gone afterwards; process.platform is restored", async () => {
  const before = cp.execFile;
  const { pings, commands } = await capture("host_up_check.mjs", "darwin", (p) => p.run(TARGET));
  assert.ok(commands.length >= 1, "the fresh import's run() reached the fake");
  assert.equal(pings.length, 1);
  assert.equal(cp.execFile, before, "execFile restored");
  assert.equal((await import("node:child_process")).execFile, before, "the ESM named export restored");
  assert.equal(process.platform, Object.getOwnPropertyDescriptor(process, "platform").value);
});

test("Q1 005's call site: on darwin, freebsd, linux and win32 it asks ping to wait 1000 ms in the platform's unit", { timeout: 60_000 }, async (t) => {
  for (const platform of PLATFORMS) {
    const { pings } = await capture("host_up_check.mjs", platform, (p) => p.run(TARGET));
    check("005 at 1000 ms", platform, pings, 1000);
    t.diagnostic(`005 ${platform}: ping ${pings[0].join(" ")}`);
  }
});

test("M1 001's call site: at its 5000 ms default and at opts.timeoutMs 1500, on every platform, it asks ping to wait that long in the platform's unit", { timeout: 60_000 }, async (t) => {
  for (const platform of PLATFORMS) {
    const d = await capture("ping_checker.mjs", platform, (p) => p.run(TARGET, null, { fallback: false }));
    check("001 at its 5000 ms default", platform, d.pings, 5000);
    const e = await capture("ping_checker.mjs", platform, (p) => p.run(TARGET, null, { fallback: false, timeoutMs: 1500 }));
    check("001 at opts.timeoutMs 1500", platform, e.pings, 1500);
    t.diagnostic(`001 ${platform}: ping ${d.pings[0].join(" ")} · ping ${e.pings[0].join(" ")}`);
  }
});
