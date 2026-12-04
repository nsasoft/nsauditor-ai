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
//
// W1 + W2 of the S1-S5 / Q1 + Q2a verdict (Enterprise Z/v454/architect-s1s5-q1q2a-verdict.txt 51c6dd06...6bbc). W1: the
// premise leg's restore check compared process.platform with its own descriptor, so it could not fail, and it faked the
// host's own platform; it now fakes a platform that is NOT the host's, checks the fake was live inside the capture, and
// compares the value after with the one read before. W2: the fake ignored execFile's options, so the kill timer was unread
// (001 with a 100 ms kill timer passed every leg); each call's opts.timeout must now be a number greater than the wait the
// platform's ping is asked for, in ms. Each platform is its own subtest, so a mutant shows red on every platform it breaks.
// R-X1 (Enterprise Z/v455/architect-w1w2-verdict.txt 99e40d0a...dad): 001 is also driven at opts.timeoutMs 1001, the residue
// at which Linux's whole-second wait exceeds the request by the most (-W 2 = 2000 ms for 1001 ms asked). At 1500 alone any
// kill-timer margin from 501 to 999 ms passed on Linux; at 1001 a margin below 1000 ms is red there.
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
  "001 at opts.timeoutMs 1001": { darwin: ["-W", "1001"], freebsd: ["-W", "1001"], linux: ["-W", "2"], win32: ["-w", "1001"] },
};
/** Milliseconds per unit of the wait flag's value, per platform (declared: Linux ping's -W is in seconds, the rest in ms). */
const UNIT_MS = { darwin: 1, freebsd: 1, linux: 1000, win32: 1 };

let seq = 0;
/** Runs `drive(plugin)` on a fresh import of plugins/<file> with execFile faked and process.platform = platform; returns
 *  the argument lists and the options of every `ping` call, and the names of every command called. */
async function capture(file, platform, drive) {
  const calls = [];
  const reply = platform === "win32" ? REPLY.win32 : REPLY.other;
  const fake = function execFile(cmd, args, opts, cb) {
    calls.push([cmd, [...(args ?? [])], typeof opts === "function" ? undefined : opts]);
    const done = typeof opts === "function" ? opts : cb;
    if (done) process.nextTick(done, null, reply, "");
  };
  fake[promisify.custom] = async (cmd, args, opts) => { calls.push([cmd, [...(args ?? [])], opts]); return { stdout: reply, stderr: "" }; };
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
  const pingCalls = calls.filter(([c]) => c === "ping");
  return { pings: pingCalls.map(([, a]) => a), pingOpts: pingCalls.map(([, , o]) => o), commands: calls.map(([c]) => c) };
}

function check(label, platform, { pings, pingOpts }, timeoutMs) {
  assert.equal(pings.length, 1, `${label} on ${platform}: exactly one ping call reached the fake (read ${pings.length}) — a run the fake never saw measures nothing`);
  const [flag, want] = WAIT[label][platform];
  const argv = pings[0];
  const at = argv.indexOf(flag);
  const got = at >= 0 ? argv[at + 1] : `(no ${flag})`;
  assert.equal(got, want, `${label} on ${platform}: ping must be asked to wait ${timeoutMs} ms (${flag} ${want}); the call passed ${flag} ${got} — argv ${JSON.stringify(argv)}`);
  assert.deepEqual(argv, pingArgs(platform, timeoutMs, TARGET), `${label} on ${platform}: the call passes exactly the builder's arguments`);
  const waitMs = Number(want) * UNIT_MS[platform];
  const killMs = pingOpts[0]?.timeout;
  assert.equal(typeof killMs, "number", `${label} on ${platform}: the call must hand execFile a kill timer (opts.timeout); it handed ${JSON.stringify(pingOpts[0])}`);
  assert.ok(killMs > waitMs, `${label} on ${platform}: execFile's kill timer (opts.timeout ${killMs} ms) must outlast the wait ping is asked for (${flag} ${want}, ${waitMs} ms), or a host that answers late is killed before it replies and is missed`);
}

test("Q1 / M1 premise: the fake replaces execFile for a fresh import and is gone afterwards; process.platform is faked inside the capture and restored after it", async () => {
  const before = cp.execFile;
  const real = process.platform;
  const realDesc = Object.getOwnPropertyDescriptor(process, "platform");
  const faked = real === "win32" ? "linux" : "win32";
  let seen;
  const { pings, pingOpts, commands } = await capture("host_up_check.mjs", faked, (p) => { seen = process.platform; return p.run(TARGET); });
  assert.equal(seen, faked, `inside the capture process.platform reads the faked ${faked} (the host is ${real}); a fake that never applied would leave the restore check below nothing to detect`);
  assert.ok(commands.length >= 1, "the fresh import's run() reached the fake");
  assert.equal(pings.length, 1);
  assert.equal(typeof pingOpts[0]?.timeout, "number", "the fake reads the options execFile is handed (W2's positive control)");
  assert.equal(cp.execFile, before, "execFile restored");
  assert.equal((await import("node:child_process")).execFile, before, "the ESM named export restored");
  assert.equal(process.platform, real, `process.platform restored after the capture: it reads ${process.platform}, the host's is ${real} (faked to ${faked} inside)`);
  assert.deepEqual(Object.getOwnPropertyDescriptor(process, "platform"), realDesc, "process.platform's descriptor restored whole");
});

test("Q1 005's call site: on darwin, freebsd, linux and win32 it asks ping to wait 1000 ms in the platform's unit, and gives execFile a kill timer that outlasts the wait", { timeout: 60_000 }, async (t) => {
  for (const platform of PLATFORMS) {
    await t.test(platform, async (st) => {
      const c = await capture("host_up_check.mjs", platform, (p) => p.run(TARGET));
      check("005 at 1000 ms", platform, c, 1000);
      st.diagnostic(`005 ${platform}: ping ${c.pings[0].join(" ")} · kill timer ${c.pingOpts[0].timeout} ms`);
    });
  }
});

test("M1 001's call site: at its 5000 ms default and at opts.timeoutMs 1500 and 1001, on every platform, it asks ping to wait that long in the platform's unit, and gives execFile a kill timer that outlasts the wait", { timeout: 60_000 }, async (t) => {
  for (const platform of PLATFORMS) {
    await t.test(platform, async (st) => {
      const d = await capture("ping_checker.mjs", platform, (p) => p.run(TARGET, null, { fallback: false }));
      check("001 at its 5000 ms default", platform, d, 5000);
      const e = await capture("ping_checker.mjs", platform, (p) => p.run(TARGET, null, { fallback: false, timeoutMs: 1500 }));
      check("001 at opts.timeoutMs 1500", platform, e, 1500);
      const r = await capture("ping_checker.mjs", platform, (p) => p.run(TARGET, null, { fallback: false, timeoutMs: 1001 }));
      check("001 at opts.timeoutMs 1001", platform, r, 1001);
      st.diagnostic(`001 ${platform}: ping ${d.pings[0].join(" ")} (kill ${d.pingOpts[0].timeout} ms) · ping ${e.pings[0].join(" ")} (kill ${e.pingOpts[0].timeout} ms) · ping ${r.pings[0].join(" ")} (kill ${r.pingOpts[0].timeout} ms)`);
    });
  }
});
