// utils/ping_args.mjs
// The ONE builder of `ping` arguments, shared by plugins 001 (ping_checker) and 005 (host_up_check), and 005's reply test.

/**
 * The `ping` arguments for ONE Echo Request to `target` on `platform`, waiting `timeoutMs` for the reply.
 * The wait flag's unit differs by platform: darwin and freebsd take `-W` in MILLISECONDS (macOS `man ping`: "Time in
 * milliseconds to wait for a reply for each packet sent"); linux (iputils) and every other non-win32 platform keep
 * `-W` in seconds (openbsd, netbsd, sunos, aix and android unchanged, not measured); win32 takes `-w` in milliseconds.
 * Until N247(a) every non-win32 platform got seconds, so at 001's 5000 ms default a Mac waited 5 ms, and 005 (1000 ms,
 * written as `-W 1`) waited 1 ms.
 */
export function pingArgs(platform, timeoutMs, target) {
  if (platform === "win32") return ["-n", "1", "-w", String(timeoutMs), target];
  if (platform === "darwin" || platform === "freebsd") return ["-c", "1", "-W", String(timeoutMs), target];
  return ["-c", "1", "-W", String(Math.ceil(timeoutMs / 1000)), target];
}

/**
 * Whether one Echo Request's `stdout` reports its reply. Non-win32: the summary line counts one received — Linux prints
 * "1 received", macOS "1 packets received". win32 unchanged ("Reply from"; board M2: a gateway's "Destination host
 * unreachable" also begins "Reply from").
 */
export function echoReplied(stdout, platform) {
  const out = String(stdout ?? "");
  return platform === "win32" ? out.includes("Reply from") : /\b1 (?:packets )?received\b/.test(out);
}
