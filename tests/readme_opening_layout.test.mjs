// The README's opening, in the order the operator approved on 2026-12-13 (seven steps): the name and a
// two-sentence opening; a tagline, links and the badges; a GIF of a real run; Description (three sentences);
// Features (eight bullets); What's New (the release headline, three points, the install line, a CHANGELOG link);
// the rest. What's New keeps the headline only: the per-release detail lives in CHANGELOG.md.
// Limits that the old What's New runs carried, and that no other README section said, moved with the cut;
// this test holds them in their new sections so a later cut cannot drop them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const README = readFileSync(join(ROOT, 'README.md'), 'utf8');
const lines = README.split('\n');

function headingIndex(text) {
  const i = lines.findIndex((l) => l.trim() === text);
  assert.notEqual(i, -1, `heading missing: ${text}`);
  return i;
}
function section(heading) {
  const start = headingIndex(heading);
  let end = lines.findIndex((l, i) => i > start && /^## /.test(l));
  if (end === -1) end = lines.length;
  return lines.slice(start + 1, end).join('\n');
}
const sentences = (text) => text.replace(/\s+/g, ' ').trim().split(/(?<=[.!?])\s+(?=[A-Z*])/).filter(Boolean);

test('the opening comes in the approved order, before any second-level heading', () => {
  const firstH2 = lines.findIndex((l) => /^## /.test(l));
  const head = lines.slice(0, firstH2).join('\n');
  assert.match(lines[0], /^# NSAuditor AI$/);
  const at = (re) => { const m = head.search(re); assert.notEqual(m, -1, `missing in the opening: ${re}`); return m; };
  const opening = at(/\*\*NSAuditor AI\*\* /);
  const tagline = at(/\*\*Security Intelligence Without Data Exposure\.\*\*/);
  const links = at(/\]\(https:\/\/www\.npmjs\.com\/package\/nsauditor-ai\)/);
  const badges = at(/\[!\[npm\]/);
  const gif = at(/<img [^>]*src="docs\/img\/scan-demo\.gif"/);
  assert.ok(opening < tagline && tagline < links && links < badges && badges < gif, 'order: opening, tagline, links, badges, GIF');
  assert.equal(lines[firstH2], '## Description', 'Description is the first second-level heading');
});

test('the opening paragraph is two sentences and states Zero Data Exfiltration party-scoped', () => {
  const para = lines.find((l) => l.startsWith('**NSAuditor AI** '));
  assert.equal(sentences(para).length, 2, para);
  assert.match(para, /no scan data is sent to Nsasoft US LLC/);
  // Architect C2 (2026-12-13): with a cloud key the AI assessment is written at the provider, so the opening,
  // read alone, may not say analysis runs on this machine.
  assert.doesNotMatch(para, /analysis[^.;]*run[s]? on your machine/i);
  assert.doesNotMatch(README, /without ever requiring your data to leave your infrastructure/);
});

test('the GIF is in the repository and small enough for GitHub', () => {
  const st = statSync(join(ROOT, 'docs/img/scan-demo.gif'));
  assert.ok(st.size > 10_000 && st.size <= 5 * 1024 * 1024, `size ${st.size}`);
});

test('Description is three sentences; Features carries eight bullets', () => {
  const desc = section('## Description').split('\n\n').map((p) => p.trim()).filter(Boolean)[0];
  assert.equal(sentences(desc).length, 3, desc);
  const bullets = section('## Features').split('\n').filter((l) => /^- \*\*/.test(l));
  assert.equal(bullets.length, 8);
  assert.ok(headingIndex('## Features') < headingIndex("## What's New"), 'Features before What\'s New');
  assert.ok(headingIndex("## What's New") < headingIndex('## Editions'), "What's New before the rest");
});

/** Every "Node 26" mention with a support or test verb within 60 characters on either side (a version's dots do not
 * end the window, so "Node 26.15.1 is supported" is read). Returns the windows it flagged. */
export function node26SupportClaims(text) {
  const out = [];
  for (const m of text.matchAll(/Node(?:\.js)?\s+26\b/gi)) {
    const w = text.slice(Math.max(0, m.index - 60), m.index + m[0].length + 60);
    if (/\b(?:support(?:s|ed|ing)?|tested|tests|testing)\b/i.test(w)) out.push(w);
  }
  return out;
}

test('the Node 26 guard is not vacuous: each planted support or tested phrasing is caught, the measured one passes', () => {
  for (const planted of ['Node 26.15.1 is supported.', 'tested on Node 26.15.1.', 'It supports Node 26.', 'Node.js 26 is a supported runtime.', 'Node 26 support is tested.']) {
    assert.equal(node26SupportClaims(planted).length, 1, planted);
  }
  assert.deepEqual(node26SupportClaims('measured on Node 26.15.1 against a router scanned by IP, port 443 now reads TLS 1.2 and 1.3'), [], 'control');
});

test("What's New is the headline only: the release's points, the install line, a CHANGELOG link", () => {
  const wn = section("## What's New");
  assert.ok(wn.split('\n').length <= 30, `What's New runs ${wn.split('\n').length} lines`);
  // Community 1.8.1 is a Community-only patch; Enterprise 2.8.0 is on npm and its peer floor is Community 1.8.0.
  // The date is the operator's (v612: "2026-12-18 (Recommended)"), the Pacific day of the publish.
  assert.match(wn, /\*\*Latest: CE 1\.8\.1 \(2026-12-18\)\.\*\*/);
  assert.equal((wn.match(/^\d\. \*\*/gm) || []).length, 3, 'three numbered points');
  // Point 1, the "name/version" Server header, in the CHANGELOG's words: the CVEs were never matched before, not newly
  // published; `report --since` reads them not comparable (appeared), never new findings; statuses can move to fail
  // (architect a6719a on 61b16ba: the patch's own words for the identity drive).
  assert.match(wn, /^1\. \*\*A web server identified by a "name\/version" Server header now reaches CVE matching\.\*\*/m);
  assert.match(wn, /they were never matched before, not newly published/);
  assert.match(wn, /not comparable \(appeared\)/);
  assert.doesNotMatch(wn, /(?<!not as )new findings/, 'never "new findings" for them');
  assert.match(wn, /not as new findings/);
  assert.match(wn, /can move to fail/);
  assert.match(wn, /`Apache\/2\.4`[^.]*keeps its row and its coverage gap/);
  // Point 2, the unread version, with the measured figure from the CHANGELOG.
  assert.match(wn, /^2\. \*\*No CPE is built for a version the scan did not read\.\*\*/m);
  assert.match(wn, /170 CVE ids/);
  assert.match(wn, /one coverage gap with no CVE/);
  // C1 (architect c256b2 on 91db6e5): the other direction. On such a host a CVE-reading control can go FAIL -> PASS
  // while the service is a coverage gap routed to no control; the note says what that pass does not mean.
  assert.match(wn, /Enterprise controls that read CVE findings can move from fail to pass \(measured on that Apache server with Enterprise 2\.8\.0: SOC 2 CC6\.8 and CC7\.1, PCI DSS 6\.3\.1, 6\.3\.3 and 11\.3\.1\)/);
  assert.match(wn, /the pass means no CVE finding was produced, not that the server was checked/);
  assert.match(wn, /Its version was not read, and the coverage gap the scan reports for it is routed to no control/);
  // Point 3, the TLS server name. A fix measured on Node 26, never a support or tested claim (architect a6719a,
  // verdict-v612-close: "No README, press or post sentence may say Node 26 is supported or tested").
  assert.match(wn, /^3\. \*\*On Node 26 the TLS scanner reads a target scanned by IP again\.\*\*/m);
  assert.match(wn, /measured on Node 26\.15\.1/);
  assert.match(wn, /no reverse DNS name and no `TLS_SCANNER_SNI`/);
  assert.deepEqual(node26SupportClaims(wn), []);
  // The install line's runtime text is unchanged (operator, v612: the README Node text is not ruled).
  assert.match(wn, /\(Node\.js 24\.24\.0 or newer; Enterprise needs a licence\)/);
  // The peer range is a fact of the published Enterprise package; nothing here says more than that.
  assert.match(wn, /Enterprise 2\.8\.0 accepts Community 1\.8\.0 or newer/);
  assert.match(wn, /npm install -g nsauditor-ai@latest @nsasoft\/nsauditor-ai-ee@latest/);
  assert.match(wn, /\]\(\.\/CHANGELOG\.md\)/);
  // No account of who asked, and nothing internal.
  assert.doesNotMatch(wn, /partners asked|pitch PDF|isolated-network story/i);
  assert.doesNotMatch(README, /^\*\*Prior: CE /m, 'the Prior: runs live in CHANGELOG.md');
});

test('limits the old What\'s New runs carried stay in What\'s New or move to their own sections', () => {
  // Operator, 2026-12-13: the "Still in force" paragraph leaves What's New. Its two limits are held at the flag they
  // concern, the `--since` reference row, in plain words; a later cut of that row cannot drop them.
  const since = lines.filter((l) => l.startsWith('| `--since <runId'));
  assert.equal(since.length, 1, 'one --since reference row');
  assert.match(since[0], /made before Enterprise 1\.3\.0, keep `--plugins` identical between the two scans/);
  assert.match(since[0], /Nmap plugin \(024\) alone does not record which ports were measured/);
  assert.match(since[0], /can read RESOLVED and count as closed in MTTR, and the control it failed can read PASS — include the port scanner \(003\)\./);
  assert.doesNotMatch(section("## What's New"), /Still in force/);
  const act = section('## Pro & Enterprise Activation');
  assert.match(act, /one stderr line per process that carries `EE_CE_BELOW_FLOOR` and names the directory of the Community copy found/);
  const grc = section('## GRC Connectors (Vanta, Drata, Secureframe)');
  assert.match(grc, /Drata ignores the idempotency key/);
  assert.match(README, /set it to the final URL \(`OLLAMA_BASE_URL` for Ollama\)/);
  // Architect C1: the what-to-do from the 1.4.1 run exists nowhere else (not in the CHANGELOG entry).
  assert.match(section('## AI Analysis'), /Community 1\.4\.0 or earlier[^.]*rotate the provider key and treat the scan data of those runs as disclosed to that host/);
});

// 2026-12-13, review of the pushed README by the Desktop seat, each point measured by the developer seat:
// offline CVE matching is Pro and Enterprise (row 76, row 105, cli.mjs feed needs only the private package);
// the OpenSSL route proves the envelope was signed and never re-hashes the evidence (Enterprise
// docs/evidence-pack-verification.md), and needs OpenSSL 3.0+ (macOS /usr/bin/openssl, LibreSSL 3.3.6,
// cannot load an Ed25519 key: measured); the Marketplace image has no offline bundle.
test('claims the Desktop review measured false or unscoped stay scoped', () => {
  assert.doesNotMatch(README, /Enterprise adds offline CVE matching/);
  assert.match(README, /Pro and Enterprise add offline CVE matching from a local NVD store/);
  assert.doesNotMatch(README, /Verifiable offline with `openssl` alone/);
  assert.match(README, /OpenSSL 3\.0 or later \(the `openssl` that ships with macOS is LibreSSL and cannot load the Ed25519 key\)/);
  assert.match(README, /does not re-hash the evidence files, which `compliance verify-pack` does/);
  assert.match(section('### Prefer to buy through AWS Marketplace?'), /No offline image bundle ships/);
});

test('the 1.7.0 CHANGELOG heading scopes the banner change to three scanners (architect [5dd4c1], C1 on feaa568)', () => {
  const heading = readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8').split('\n').find((l) => l.startsWith('## 1.7.0 ('));
  assert.ok(heading, 'no 1.7.0 heading in CHANGELOG.md');
  assert.match(heading, /three scanners no longer put their own placeholder text in a banner/);
  assert.doesNotMatch(heading, /banners hold what the port sent/i);
});

test('the 1.7.0 CHANGELOG carries the WS-Discovery double-close fix as its own PATCH entry (field run 2026-12-14)', () => {
  const log = readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8');
  const sec = log.slice(log.indexOf('## 1.7.0 ('), log.indexOf('## 1.6.0'));
  assert.match(sec, /^- \*\*A scan no longer ends when the WS-Discovery probe cannot be sent \(PATCH /m);
  assert.match(sec, /ERR_SOCKET_DGRAM_NOT_RUNNING/);
  assert.match(sec, /tests\/wsd_send_error_no_crash\.test\.mjs/);
});
