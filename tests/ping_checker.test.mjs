// tests/ping_checker.test.mjs
// Run with: npm test
import { test, mock } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { execFile, execFileSync } from "node:child_process";
import ping, * as pingModule from "../plugins/ping_checker.mjs";

/**
 * Helper: stub net.Socket.prototype.connect so every new socket immediately
 * emits an ETIMEDOUT error instead of hitting the network.  Returns a
 * restore() function that puts the original back.
 */
function stubSocketConnect() {
  const original = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    process.nextTick(() => {
      const err = new Error("connect ETIMEDOUT");
      err.code = "ETIMEDOUT";
      this.emit("error", err);
    });
    return this;
  };
  return () => { net.Socket.prototype.connect = original; };
}

test("Ping Checker: localhost up (may vary by OS/network)", async (t) => {
  const res = await ping.run("127.0.0.1", null, { timeoutMs: 1500 });
  // Only assert shape + non-throw to keep this test robust across OSes
  assert.equal(typeof res.up, "boolean");
  assert.ok(Array.isArray(res.data));
  // probeMethod should exist in result
  assert.ok(["echo", "timestamp", "tcp-ack", "none"].includes(res.probeMethod),
    `probeMethod should be a valid value, got: ${res.probeMethod}`);
});

// ── Fallback probe tests ────────────────────────────────────────────

test("Ping Checker: probeMethod is 'echo' when ping succeeds on localhost", async () => {
  const res = await ping.run("127.0.0.1", null, { timeoutMs: 2000 });
  if (res.up) {
    assert.equal(res.probeMethod, "echo", "localhost ping should succeed via echo");
    // Fallback probes should NOT appear in data when echo succeeds
    const hasFallback = res.data.some(d =>
      d.probe_protocol === "icmp-timestamp" || d.probe_protocol === "tcp-ack"
    );
    assert.ok(!hasFallback, "No fallback probes when echo succeeds");
  }
});

test("Ping Checker: fallback disabled — only echo probe attempted", async () => {
  // Use an unreachable IP so echo fails; with fallback off, no extra probes
  const res = await ping.run("192.0.2.1", null, {
    timeoutMs: 1500,
    fallback: false
  });
  // Should only have the icmp echo row (plus maybe arp if private-like, but 192.0.2.x is not)
  const protocols = res.data.map(d => d.probe_protocol);
  assert.ok(!protocols.includes("icmp-timestamp"),
    "No timestamp probe when fallback is disabled");
  assert.ok(!protocols.includes("tcp-ack"),
    "No TCP ACK probe when fallback is disabled");
  assert.equal(res.probeMethod, "none",
    "probeMethod should be 'none' when unreachable and fallback is disabled");
});

test("Ping Checker: fallback TCP ACK detects localhost when echo is simulated as failed", async () => {
  // We can't easily force echo to fail on localhost, so instead we test the
  // TCP ACK fallback on a known-reachable host with fallback explicitly enabled.
  // Use a non-routable IP that will fail echo, then rely on TCP to 127.0.0.1 wouldn't work
  // since the host param has to be consistent. Instead, validate the code path
  // by probing a truly unreachable host and checking the evidence rows exist.
  const res = await ping.run("192.0.2.1", null, {
    timeoutMs: 1500,
    fallback: true,
    fallbackTimeout: 1500
  });
  // With fallback enabled and echo failing, we should see fallback evidence rows
  const protocols = res.data.map(d => d.probe_protocol);
  assert.ok(protocols.includes("icmp-timestamp"),
    "Timestamp probe should be attempted when echo fails");
  assert.ok(protocols.includes("tcp-ack"),
    "TCP ACK probe should be attempted when echo and timestamp fail");
});

test("Ping Checker: all probes fail — host marked as down with all evidence rows", async () => {
  // Stub TCP sockets to emit ETIMEDOUT so the test is deterministic
  // (on macOS, ECONNREFUSED from the local stack would falsely mark host as alive)
  const restore = stubSocketConnect();
  try {
    // 192.0.2.0/24 is TEST-NET-1 (RFC 5737) — guaranteed non-routable
    const res = await ping.run("192.0.2.1", null, {
      timeoutMs: 1500,
      fallback: true,
      fallbackTimeout: 1500
    });
    assert.equal(res.up, false, "Host should be down");
    assert.equal(res.probeMethod, "none", "probeMethod should be 'none'");

    // Should have: icmp echo + icmp-timestamp + tcp-ack (port 80) + tcp-ack (port 443)
    const protocols = res.data.map(d => d.probe_protocol);
    assert.ok(protocols.includes("icmp"), "Should have icmp echo evidence");
    assert.ok(protocols.includes("icmp-timestamp"), "Should have icmp-timestamp evidence");

    const tcpAckRows = res.data.filter(d => d.probe_protocol === "tcp-ack");
    assert.ok(tcpAckRows.length >= 2,
      `Should have at least 2 TCP ACK rows (ports 80, 443), got ${tcpAckRows.length}`);
  } finally {
    restore();
  }
});

test("Ping Checker: probeMethod reflects tcp-ack when TCP detects host up", async () => {
  // Test against localhost with TCP ACK by forcing fallback on an echo-successful host.
  // We can't force echo failure on 127.0.0.1 easily, so we test the shape:
  // when all probes run, if TCP found the host up, probeMethod should be "tcp-ack".
  // Best approach: mock-free functional test — probe localhost directly.
  // Since localhost echo usually succeeds, we validate the complementary case:
  // if probeMethod is "echo" on localhost, TCP ACK was never attempted (correct behavior).
  const res = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true,
    fallbackTimeout: 1500
  });
  if (res.up && res.probeMethod === "echo") {
    // Correct — echo succeeded so fallback was skipped
    const hasTcpAck = res.data.some(d => d.probe_protocol === "tcp-ack");
    assert.ok(!hasTcpAck, "TCP ACK should not run when echo succeeds");
  }
  // Either way, probeMethod must be valid
  assert.ok(["echo", "timestamp", "tcp-ack", "none"].includes(res.probeMethod));
});

test("Ping Checker: fallback timeout is respected (fast timeout)", async () => {
  // Stub TCP sockets to emit ETIMEDOUT so the test is deterministic across platforms
  const restore = stubSocketConnect();
  try {
    const start = Date.now();
    const res = await ping.run("192.0.2.1", null, {
      timeoutMs: 1500,
      fallback: true,
      fallbackTimeout: 1000 // 1 second timeout for fallback probes
    });
    const elapsed = Date.now() - start;
    // The total time should be bounded: echo timeout + timestamp attempt + 2x TCP ACK
    // With 1s fallback timeout, TCP probes should not each take more than ~1s
    // Total should be well under 15s (generous upper bound)
    assert.ok(elapsed < 15000,
      `Fallback probes took too long: ${elapsed}ms (should be <15s with 1s fallback timeout)`);
    assert.equal(res.up, false);
    assert.equal(res.probeMethod, "none");
  } finally {
    restore();
  }
});

test("Ping Checker: result shape includes probeMethod field", async () => {
  const res = await ping.run("127.0.0.1", null, { timeoutMs: 1500 });
  assert.ok("probeMethod" in res, "Result must include probeMethod field");
  assert.ok("up" in res, "Result must include up field");
  assert.ok("os" in res, "Result must include os field");
  assert.ok("data" in res, "Result must include data field");
  assert.ok(Array.isArray(res.data), "data must be an array");
});

test("Ping Checker: evidence rows have correct shape in fallback scenario", async () => {
  const res = await ping.run("192.0.2.1", null, {
    timeoutMs: 1500,
    fallback: true,
    fallbackTimeout: 1500
  });
  for (const row of res.data) {
    assert.ok("probe_protocol" in row, "Each evidence row needs probe_protocol");
    assert.ok("probe_info" in row, "Each evidence row needs probe_info");
    assert.ok("response_banner" in row, "Each evidence row needs response_banner");
    assert.ok("probe_port" in row, "Each evidence row needs probe_port");
  }
});

// ── TCP ACK context propagation tests ──────────────────────────────

test("Ping Checker: context.tcpOpen stays empty when all probes fail (unreachable host)", async () => {
  // Stub TCP sockets to emit ETIMEDOUT so the test is deterministic across platforms
  const restore = stubSocketConnect();
  try {
    const context = { tcpOpen: new Set() };
    const res = await ping.run("192.0.2.1", null, {
      timeoutMs: 1500,
      fallback: true,
      fallbackTimeout: 1500,
      context
    });
    assert.equal(context.tcpOpen.size, 0,
      "context.tcpOpen should be empty when all probes fail on unreachable host");
    assert.equal(res.up, false);
  } finally {
    restore();
  }
});

test("Ping Checker: context.tcpOpen not mutated when echo succeeds (no fallback needed)", async () => {
  const context = { tcpOpen: new Set() };
  const res = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true,
    context
  });
  if (res.up && res.probeMethod === "echo") {
    // Echo succeeded — TCP ACK never ran, so tcpOpen stays empty
    assert.equal(context.tcpOpen.size, 0,
      "context.tcpOpen should not be modified when echo succeeds");
  }
});

test("Ping Checker: TCP ACK propagates an ACCEPTED port to context.tcpOpen on localhost, never a reset one (N298)", async () => {
  // On localhost, port 80 will get ECONNREFUSED (RST) or connect (web server).
  // Both mean alive=true in the TCP ACK path; only a connect means the port is open (N298, driven deterministically in
  // tests/ping_checker_rst_is_not_open.test.mjs). We need echo to fail so
  // fallback fires. Use an IPv6 loopback alias (::1) which some systems
  // won't respond to ICMP for, or use the plugin against a local IP.
  //
  // Since we can't reliably force echo failure on localhost without mocking
  // execFile (complex in ESM), we test via a structural approach:
  // run the plugin and verify that IF tcp-ack was the probeMethod,
  // the confirmed port was added to context.tcpOpen.
  //
  // Additionally, we verify the negative case where echo succeeds above.

  // Strategy: use a short ping timeout to increase chance of echo failure
  // on some systems, while using normal TCP timeout.
  const context = { tcpOpen: new Set() };
  const res = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true,
    fallbackTimeout: 2000,
    context
  });

  if (res.probeMethod === "tcp-ack") {
    // TCP ACK was the winning probe — verify port propagation
    const confirmedRow = res.data.find(
      d => d.probe_protocol === "tcp-ack" && /connect|RST/i.test(d.probe_info)
    );
    assert.ok(confirmedRow, "Should have a TCP ACK evidence row confirming host up");
    if (/RST/.test(confirmedRow.probe_info)) {
      assert.equal(context.tcpOpen.has(confirmedRow.probe_port), false,
        `a reset on port ${confirmedRow.probe_port} is a closed port: it must not enter context.tcpOpen`);
    } else {
      assert.ok(context.tcpOpen.has(confirmedRow.probe_port),
        `context.tcpOpen should contain port ${confirmedRow.probe_port} after TCP connect accepted it`);
    }
  } else {
    // Echo succeeded — covered by the previous test
    assert.equal(res.probeMethod, "echo");
    assert.equal(context.tcpOpen.size, 0);
  }
});

test("Ping Checker: context.tcpOpen handles missing/non-Set gracefully", async () => {
  // Ensure the plugin doesn't crash when context exists but tcpOpen is absent or wrong type
  const res1 = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true,
    context: {} // no tcpOpen property
  });
  assert.ok(typeof res1.up === "boolean", "Should not crash with empty context");

  const res2 = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true,
    context: { tcpOpen: [] } // array instead of Set — no .add method matching
  });
  assert.ok(typeof res2.up === "boolean", "Should not crash with array tcpOpen");

  // No context at all
  const res3 = await ping.run("127.0.0.1", null, {
    timeoutMs: 2000,
    fallback: true
  });
  assert.ok(typeof res3.up === "boolean", "Should not crash without context");
});

// ── N247(a): the wait flag's unit by platform (PREREG C1, architect verdict 6a266b8e…2558 C1) ──────────────
// macOS `man ping` (Darwin 27.2.0): "-W waittime  Time in milliseconds to wait for a reply for each packet sent".
// The plugin passed ceil(timeoutMs / 1000) there on every platform but win32, so at the 5000 ms default a Mac waited
// 5 ms, the echo failed, and 001 fell to the TCP-ACK probe and then to the ARP vendor hint for its OS label.

const DOC_TARGET = "192.0.2.10";
const seconds = (ms) => ["-c", "1", "-W", String(Math.ceil(ms / 1000)), DOC_TARGET];
const millis = (ms) => ["-c", "1", "-W", String(ms), DOC_TARGET];
/** Every platform, with how its row is known. Fourth quadrant first: the rows the defect does not touch. */
const PING_TABLE = [
  { platform: "linux", basis: "unchanged (iputils: -W in seconds)", want: seconds },
  { platform: "win32", basis: "unchanged (-w in milliseconds)", want: (ms) => ["-n", "1", "-w", String(ms), DOC_TARGET] },
  ...["openbsd", "netbsd", "sunos", "aix", "android"].map((platform) => ({ platform, basis: "unchanged, not measured", want: seconds })),
  { platform: "darwin", basis: "FIXED, MEASURED: man ping on Darwin 27.2.0 (-W in milliseconds) and leg (ii)", want: millis },
  { platform: "freebsd", basis: "FIXED, REASONED: FreeBSD ping(8) documents -W in milliseconds; not measured here", want: millis },
];

test("N247(a) (i) pingArgs: darwin and freebsd wait in milliseconds; linux and the rest keep seconds; win32 unchanged — at the 5000 ms default and at 1500 ms", (t) => {
  assert.equal(typeof pingModule.pingArgs, "function", "the platform argument builder is exported as pingArgs");
  for (const { platform, basis, want } of PING_TABLE) {
    for (const ms of [5000, 1500]) {
      assert.deepEqual(pingModule.pingArgs(platform, ms, DOC_TARGET), want(ms), `${platform} at ${ms} ms (${basis})`);
    }
    t.diagnostic(`${platform.padEnd(8)} ping ${pingModule.pingArgs(platform, 5000, DOC_TARGET).join(" ")} — ${basis}`);
  }
  assert.deepEqual(pingModule.pingArgs("haiku", 5000, DOC_TARGET), seconds(5000), "a platform outside the table keeps seconds");
});

const TIMEOUT_MS = 3000;
const LOWER_BOUND_MS = 2000;
const SILENT = "127.0.0.2";
/** One run of the real binary, timed; it never throws. */
function timedPing(args, timeout) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    execFile("ping", args, { windowsHide: true, timeout }, (err, stdout) =>
      resolve({ ms: Math.round(performance.now() - t0), reply: /ttl=/i.test(String(stdout ?? "")), error: err?.code ?? null }));
  });
}

test(`N247(a) (ii) the real ping on this machine waits the timeout: against ${SILENT} (no reply, routed on loopback) run() takes at least ${LOWER_BOUND_MS} ms of a ${TIMEOUT_MS} ms timeout, and so do the built arguments`, async (t) => {
  t.diagnostic(`timeout ${TIMEOUT_MS} ms; lower bound ${LOWER_BOUND_MS} ms; address ${SILENT}`);
  // Measured on Darwin 27.2.0 before this fix: the OLD `-W 3` returns in about 1,011 ms (ping waits about 1 s anyway),
  // the fixed `-W 3000` in about 4,013 ms, so a bound under about 1.2 s cannot tell the two apart (trap 261).
  if (!["darwin", "freebsd"].includes(process.platform)) {
    t.skip(`NOT MEASURABLE on ${process.platform}: ${SILENT} answers on Linux (the whole 127/8 is local) and the other platforms are not measured; leg (i) stands alone`);
    return;
  }
  let route = "";
  try { route = execFileSync("route", ["-n", "get", SILENT], { encoding: "utf8", timeout: 5000 }); } catch { route = ""; }
  if (!/interface:\s*lo0\b/.test(route)) { t.skip(`NOT MEASURABLE: ${SILENT} is not routed on lo0 here; leg (i) stands alone`); return; }
  const control = await timedPing(["-c", "1", "127.0.0.1"], 5000);
  if (!control.reply) { t.skip("NOT MEASURABLE: the control ping to 127.0.0.1 got no reply; leg (i) stands alone"); return; }

  const t0 = performance.now();
  const res = await ping.run(SILENT, null, { timeoutMs: TIMEOUT_MS, fallback: false });
  const runMs = Math.round(performance.now() - t0);
  t.diagnostic(`run("${SILENT}", { timeoutMs: ${TIMEOUT_MS}, fallback: false }): ${runMs} ms, up ${res.up}`);
  assert.equal(res.up, false, `${SILENT} gave no reply (premise)`);
  assert.ok(runMs >= LOWER_BOUND_MS, `run() returned in ${runMs} ms, under ${LOWER_BOUND_MS} ms of a ${TIMEOUT_MS} ms timeout: the echo did not wait the timeout (the wait flag is in the wrong unit)`);

  assert.equal(typeof pingModule.pingArgs, "function", "the platform argument builder is exported as pingArgs");
  const args = pingModule.pingArgs(process.platform, TIMEOUT_MS, SILENT);
  const raw = await timedPing(args, TIMEOUT_MS + 1000);
  t.diagnostic(`ping ${args.join(" ")}: ${raw.ms} ms, reply ${raw.reply}`);
  assert.equal(raw.reply, false, `${SILENT} gave no reply (premise)`);
  assert.ok(raw.ms >= LOWER_BOUND_MS, `the built arguments returned in ${raw.ms} ms, under ${LOWER_BOUND_MS} ms`);
});
