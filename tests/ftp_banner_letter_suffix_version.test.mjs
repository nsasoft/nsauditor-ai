// tests/ftp_banner_letter_suffix_version.test.mjs
// Board (di): the single-line banner pattern took the version as digits and dots only, so a release with a
// letter suffix (ProFTPD 1.3.4b, the live router banner below) read "No recognizable FTP banner": program and
// version Unknown, no CPE, no CVE lookup. The rows below are DECLARED, not computed: each names the banner a
// server sends and what the plugin must report, and the CPE the consumer (utils/cpe.mjs generateCpe, which the
// Enterprise engine calls with the plugin's program and version) then builds: version and update split. That is
// the form NVD's CPE dictionary files for 1.3.4b and 1.3.6rc4, not for every letter release (see the 1.3.5e row).
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import ftp from "../plugins/ftp_banner_check.mjs";
import { generateCpe } from "../utils/cpe.mjs";

function startFakeFtp(banner) {
  return new Promise((resolve, reject) => {
    const server = net.createServer((sock) => { sock.write(banner); sock.end(); });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port }));
  });
}

async function runAgainst(banner) {
  const { server, port } = await startFakeFtp(banner);
  try { return await ftp.run("127.0.0.1", port); } finally { server.close(); }
}

// Recognised: [banner sent, program, version, probe_info, CPE the consumer builds]
const RECOGNISED = [
  // The live banner of the ProFTPD router (192.168.0.1), byte for byte but for the address.
  ["220 ProFTPD 1.3.4b Server (TP-Share) [192.0.2.1]\r\n", "ProFTPD", "1.3.4b",
    "Detected FTP server: ProFTPD 1.3.4b", "cpe:2.3:a:proftpd:proftpd:1.3.4:b:*:*:*:*:*:*"],
  ["220 ProFTPD 1.3.5a Server (Debian) [192.0.2.1]\r\n", "ProFTPD", "1.3.5a",
    "Detected FTP server: ProFTPD 1.3.5a", "cpe:2.3:a:proftpd:proftpd:1.3.5:a:*:*:*:*:*:*"],
  // NVD's CPE dictionary files this one as `proftpd:1.3.5e:*` (letter inside the version field); `1.3.5:e` is not in
  // it. Asked with the split form, NVD's CVE API returned every CVE it returned for the dictionary form (measured
  // 2026-12-13). The row pins what Community builds, not NVD's spelling.
  ["220 ProFTPD 1.3.5e Server (ProFTPD Default Installation) [192.0.2.1]\r\n", "ProFTPD", "1.3.5e",
    "Detected FTP server: ProFTPD 1.3.5e", "cpe:2.3:a:proftpd:proftpd:1.3.5:e:*:*:*:*:*:*"],
  // A release candidate: two letters and a number.
  ["220 ProFTPD 1.3.6rc4 Server (ProFTPD) [192.0.2.1]\r\n", "ProFTPD", "1.3.6rc4",
    "Detected FTP server: ProFTPD 1.3.6rc4", "cpe:2.3:a:proftpd:proftpd:1.3.6:rc4:*:*:*:*:*:*"],
  // A suffix at the end of the line, with nothing after it.
  ["220 ProFTPD 1.3.4b\r\n", "ProFTPD", "1.3.4b",
    "Detected FTP server: ProFTPD 1.3.4b", "cpe:2.3:a:proftpd:proftpd:1.3.4:b:*:*:*:*:*:*"],
  // Unchanged: a digits-and-dots version still parses as before (the other router's daemon). The vendor is the
  // one NVD files bftpd under today (tests/cpe_vendor_matches_nvd.test.mjs), not the 2007 `bftpd`.
  ["220 bftpd 1.6.6 at 192.0.2.1 ready.\r\n", "bftpd", "1.6.6",
    "Detected FTP server: bftpd 1.6.6", "cpe:2.3:a:bftpd_project:bftpd:1.6.6:*:*:*:*:*:*:*"],
];

for (const [banner, program, version, info, cpe] of RECOGNISED) {
  test(`FTP banner (di): ${JSON.stringify(banner.trim())} → ${program} ${version}`, async () => {
    const res = await runAgainst(banner);
    assert.equal(res.up, true);
    assert.equal(res.program, program);
    assert.equal(res.version, version);
    assert.equal(res.data[0].probe_info, info);
    assert.equal(res.data[0].response_banner, banner.trim());
    assert.equal(generateCpe(res.program, res.version), cpe);
  });
}

// The fourth quadrant: no version in the banner, or a token that is not a version, stays Unknown. The suffix
// must not turn a word into a version, nor take a version out of a longer token.
const UNRECOGNISED = [
  "220 ProFTPD Server (TP-Share) [192.0.2.1]\r\n",
  "220 ProFTPD Server ready.\r\n",
  "220 ProFTPD 1.3.4bServer ready\r\n",
  "220 ProFTPD 1.3.4-b ready\r\n",
  // A suffix longer than two letters is a word, not a release letter.
  "220 ProFTPD 1.3.4beta ready\r\n",
  "220 FTP 2.0beta ready\r\n",
];

for (const banner of UNRECOGNISED) {
  test(`FTP banner (di) fourth quadrant: ${JSON.stringify(banner.trim())} stays Unknown`, async () => {
    const res = await runAgainst(banner);
    assert.equal(res.up, true);
    assert.equal(res.program, "Unknown");
    assert.equal(res.version, "Unknown");
    assert.equal(res.data[0].probe_info, "No recognizable FTP banner");
    assert.equal(res.data[0].response_banner, banner.trim());
  });
}
