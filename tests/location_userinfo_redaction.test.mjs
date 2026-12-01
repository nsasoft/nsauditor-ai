// tests/location_userinfo_redaction.test.mjs
// EE board B289 (VERDICT-v479 G65), B290 and VERDICT-v480 (F1, F2, G71, G72) — a redirect's USERINFO never reaches a
// record, an artifact or an AI prompt, in any spelling a WHATWG URL parser reads as credentials.
//
// THE DEFECT CLASS: a redirect's userinfo is a credential of the scanned host. 006 HTTP Probe copies a 30x Location into
// its banner; its redactor (utils/cookie_redaction.mjs redactLocation) cut only the query and the fragment, and the plugin
// manager's receipt scrub (credentialRedactor, utils/webhook.mjs) recognised only `scheme://user:pass@`. A network-path
// reference (`//user:pass@host/`) and the backslash spelling (`http:\\user:pass@host/`) are credentials to a WHATWG
// parser and matched neither, so they reached every artifact written from the result. 028 UPnP wrote a device's SSDP
// LOCATION into its row with no redaction at all.
//
// TWO LAYERS, each proven ALONE. The PRODUCERS (006 and 028, through redactLocation) parse the value against an http AND
// an https page — `http:user:pass@host/` is a path under the first and credentials under the second — replace the
// userinfo either parse finds with <credentials>, and write <unreadable location>, never the bytes, when either page
// cannot parse the value or the userinfo cannot be placed exactly. The SCRUB (credentialRedactor) is lexical: three rules over tokens,
// one pass, linear in the length of what a scanned host wrote. Its limit is stated and PINNED below: it stops at
// whitespace, which the producers do not.
//
// THE ORACLES. Node's own URL parser, under both pages, on every fixture BEFORE the subject: a credentials fixture must
// parse WITH a username or a password under at least one page, a keep fixture WITHOUT under both — so a fixture that
// stopped being what its row says fails as a fixture. And for the scrub, its three rules written as regexes: the tokenised
// scrub must give their output on every fixture and on 20,000 generated strings (they are quadratic, so only short ones).
import './helpers/no_ssdp_egress.mjs';
import './helpers/no_operator_dotenv.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
// A namespace import, so a missing export reads as a named red leg rather than a link error for the whole file.
import * as cookie from '../utils/cookie_redaction.mjs';
const { redactLocation } = cookie;
import { credentialRedactor } from '../utils/webhook.mjs';
import probe from '../plugins/http_probe.mjs';
import upnpPlugin from '../plugins/upnp_scanner.mjs';
import concluder from '../plugins/result_concluder.mjs';
import { PluginManager } from '../plugin_manager.mjs';
import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';

const { redactSensitiveForAI } = await import('../cli.mjs');
const PAGES = ['http://base.invalid/', 'https://base.invalid/'];
const USER = 'locuser31';
const PASS = 'locpass31';
const PATHC = 'locpath31';
const SECRET = (s) => s.includes(USER) || s.includes(PASS);
/** Under each page: `user:password` when the parser reads userinfo, null when it does not, 'throws' when it does not parse. */
const userinfoUnder = (v) => PAGES.map((b) => {
  let u;
  try { u = new URL(v, b); } catch { return 'throws'; }
  return u.username || u.password ? `${u.username}:${u.password}` : null;
});
const credentialsToSomePage = (v) => userinfoUnder(v).some((x) => x !== null && x !== 'throws');
const scrub = credentialRedactor({});

// Every row parses WITH credentials under at least one page (asserted below, before the subject runs). h.example is a
// reserved name (RFC 2606).
const CREDENTIALED = [
  ['absolute (the spelling Z/v394/leak drove)', `http://${USER}:${PASS}@h.example/${PATHC}`],
  ['network-path reference', `//${USER}:${PASS}@h.example/${PATHC}`],
  ['backslash after a special scheme', `http:\\\\${USER}:${PASS}@h.example/${PATHC}`],
  ['user only', `https://${USER}@h.example/${PATHC}`],
  ['three slashes', `http:///${USER}:${PASS}@h.example/${PATHC}`],
  ['two backslashes, no scheme', `\\\\${USER}:${PASS}@h.example/${PATHC}`],
  ['slash then backslash, no scheme', `/\\${USER}:${PASS}@h.example/${PATHC}`],
  ['https, no slashes (credentials from an http page)', `https:${USER}:${PASS}@h.example/${PATHC}`],
  ['http, no slashes (credentials from an https page)', `http:${USER}:${PASS}@h.example/${PATHC}`],
  ['http, one slash (credentials from an https page)', `http:/${USER}:${PASS}@h.example/${PATHC}`],
  ['http, one backslash (credentials from an https page)', `http:\\${USER}:${PASS}@h.example/${PATHC}`],
  ['an @ inside the password (the LAST @ ends the userinfo)', `http://${USER}:p@${PASS}@h.example/${PATHC}`],
  ['mixed slashes, upper-case scheme', `HTTP:\\/${USER}:${PASS}@h.example/${PATHC}`],
  ['with a query and a fragment', `//${USER}:${PASS}@h.example/${PATHC}?code=locsecret31#top`],
];
// The rows whose reading DEPENDS on the page (VERDICT-v480 F1): asserted as such, so the table cannot silently lose them.
const PAGE_DEPENDENT = CREDENTIALED.filter(([label]) => label.includes('(credentials from an'));
// Every row parses WITHOUT credentials under both pages: what the fix must leave as it was (the query rule apart).
const KEEP = [
  ['http, a path with no @ (VERDICT-v480 A, fourth quadrant)', `http:${PATHC}/x`, `http:${PATHC}/x`],
  ['https, a path with no @ (VERDICT-v480 A, fourth quadrant)', `https:${PATHC}`, `https:${PATHC}`],
  ['absolute, no userinfo', `https://sso.example/${PATHC}`, `https://sso.example/${PATHC}`],
  ['relative path', `/relative/${PATHC}`, `/relative/${PATHC}`],
  ['network-path, no userinfo', `//cdn.example/${PATHC}`, `//cdn.example/${PATHC}`],
  ['backslash spelling, no userinfo', `http:\\\\cdn.example\\${PATHC}`, `http:\\\\cdn.example\\${PATHC}`],
  ['an @ in the PATH is not userinfo', `https://h.example/${PATHC}@v2`, `https://h.example/${PATHC}@v2`],
  ['an @ in mailto is not userinfo', 'mailto:ops@corp.example', 'mailto:ops@corp.example'],
  ['the query rule, unchanged', `https://h.example/${PATHC}?ticket=x#top`, `https://h.example/${PATHC}?<redacted>`],
  ['the fragment rule, unchanged', `https://h.example/${PATHC}#top`, `https://h.example/${PATHC}`],
];
// Under ONE page the value does not parse; under the other it parses with no userinfo (VERDICT-v481 C1). The producer kept
// these bytes while the scrub calls them credentials, and 028's refusal debug line has no scrub. Every row begins `http:`
// or `https:`; so does every generated value of the class in the architect's probe.
const ONE_PAGE_THROWS = [
  ['https, an invalid host (throws under an http page)', `https:${USER}:${PASS}@[bad/${PATHC}`],
  ['http, a space in the host (throws under an https page)', `http:${USER}:${PASS}@h x/${PATHC}`],
  ['http, one slash, a port out of range (throws under an https page)', `http:/${USER}:${PASS}@h:99999/${PATHC}`],
  ['https, one backslash, a malformed percent host (throws under an http page)', `https:\\${USER}:${PASS}@%zz/${PATHC}`],
];
// Both pages parse, but the bytes place the userinfo where only one page reads it (VERDICT-v481 C4, mutant X3). The first
// row is the architect's probe-c example. Each begins with a space, which Node's http parser trims from a header, so these
// are fed to redactLocation directly.
const MISPLACED = [
  ['probe-c\'s example: a leading space, a soft hyphen in the password', ' https:x:K1142k[::1]­@K1143k'],
  ['a leading space before a same-scheme spelling', ` https:${USER}:${PASS}@h.example/${PATHC}`],
];
// Free text the scrub must leave alone (fourth quadrant).
const PROSE = ['see // a:b@c for the layout', 'mail ops@corp.example', `https://docs.example/${PATHC}@v2`,
  `location: //cdn.example/${PATHC}`, `location: http:\\\\cdn.example\\${PATHC}`, 'a//b@c', 'git@github.com:org/repo.git',
  'user@host.example', `/p/a@b/${PATHC}`];

// ── the ORACLE, before any subject ─────────────────────────────────────────────────────────────────────────────────
test('(oracle) every credentials fixture parses WITH userinfo under some page and every keep fixture WITHOUT under both', () => {
  for (const [label, v] of CREDENTIALED) assert.ok(credentialsToSomePage(v), `${label}: the fixture is not a credentials spelling: ${userinfoUnder(v)}`);
  for (const [label, v] of KEEP) assert.ok(!credentialsToSomePage(v), `${label}: the fixture carries userinfo: ${userinfoUnder(v)}`);
  assert.equal(PAGE_DEPENDENT.length, 4, 'the four page-dependent rows are in the table');
  for (const [label, v] of PAGE_DEPENDENT) {
    const [underHttp, underHttps] = userinfoUnder(v);
    assert.ok((underHttp === null) !== (underHttps === null), `${label}: the reading must depend on the page: ${underHttp} / ${underHttps}`);
  }
  for (const [label, v] of ONE_PAGE_THROWS) {
    const u = userinfoUnder(v);
    assert.ok(u.filter((x) => x === 'throws').length === 1 && u.includes(null), `${label}: one page must throw and the other read no userinfo: ${u}`);
  }
  for (const [label, v] of MISPLACED) assert.ok(credentialsToSomePage(v), `${label}: the fixture is not a credentials spelling: ${userinfoUnder(v)}`);
  // 028 also parses a LOCATION with NO base (descriptionUrlAllowed), a third reading (VERDICT-v481 G76): whatever that
  // reading calls credentials, some page must too, or the two pages would not cover it.
  const noBase = (v) => { try { const u = new URL(v); return u.username !== '' || u.password !== ''; } catch { return false; } };
  const all = [...CREDENTIALED, ...KEEP, ...ONE_PAGE_THROWS, ...MISPLACED];
  assert.ok(all.some(([, v]) => noBase(v)), 'positive control — some fixture is credentials to a no-base parse');
  for (const [label, v] of all) if (noBase(v)) assert.ok(credentialsToSomePage(v), `${label}: a no-base parse reads userinfo no page reads: ${v}`);
});

// ── PRODUCER: redactLocation ───────────────────────────────────────────────────────────────────────────────────────
test('(fourth quadrant, first) redactLocation keeps a Location with no userinfo exactly as it kept it before', () => {
  for (const [label, v, want] of KEEP) assert.equal(redactLocation(v), want, label);
});

test('redactLocation: no spelling\'s userinfo survives; the PATH (positive control) and <credentials>@ do', () => {
  for (const [label, v] of CREDENTIALED) {
    const out = redactLocation(v);
    assert.ok(out.includes(PATHC), `${label}: positive control — the path survives: ${out}`);
    assert.ok(!SECRET(out), `${label}: the userinfo survived: ${out}`);
    assert.ok(out.includes('<credentials>@'), `${label}: the placeholder marks where it was: ${out}`);
    const under = userinfoUnder(out);
    for (const x of under) assert.ok(x === null || x === '%3Ccredentials%3E:', `${label}: a page reads more than the placeholder: ${under} ${out}`);
    assert.ok(under.includes('%3Ccredentials%3E:'), `${label}: some page reads the placeholder: ${out}`);
    assert.equal(redactLocation(out), out, `${label}: redacting twice gives the same text`);
  }
});

test('redactLocation reads a Location against an http AND an https page: a same-scheme spelling with fewer than two slashes is credentials under the other (VERDICT-v480 F1)', () => {
  for (const [label, v] of PAGE_DEPENDENT) {
    const out = redactLocation(v);
    assert.ok(!SECRET(out), `${label}: the userinfo survived: ${out}`);
    assert.ok(out.includes(PATHC), `${label}: positive control — the path survives: ${out}`);
  }
});

test('redactLocation keeps the spelling the server sent: only the userinfo changes', () => {
  assert.equal(redactLocation(`//${USER}:${PASS}@h.example/${PATHC}`), `//<credentials>@h.example/${PATHC}`);
  assert.equal(redactLocation(`http:\\\\${USER}:${PASS}@h.example/${PATHC}`), `http:\\\\<credentials>@h.example/${PATHC}`);
  assert.equal(redactLocation(`http:${USER}:${PASS}@h.example/${PATHC}`), `http:<credentials>@h.example/${PATHC}`);
  assert.equal(redactLocation(`//${USER}:${PASS}@h.example/${PATHC}?code=locsecret31#top`), `//<credentials>@h.example/${PATHC}?<redacted>`);
});

test('redactLocation writes <unreadable location>, never the bytes, when no page can parse the value or its userinfo cannot be placed', () => {
  const cases = [
    ['does not parse', `http://${USER}:${PASS}@[bad/${PATHC}`],
    ['parses (the tab is removed) but the userinfo cannot be placed in the bytes', `ht\ttp://${USER}:${PASS}@h.example/${PATHC}`],
    // A non-special scheme: `\` does NOT end its userinfo, so a replacement placed by the bytes alone would leave
    // `${PASS}\x` behind. Only the re-parse after the replacement sees the disagreement.
    ['the bytes and the parse disagree about where the userinfo ends', `ssh://${USER}:p@${PASS}\\x@h.example/${PATHC}`],
    // The same disagreement with a malformed percent sequence in what the parser keeps: comparing must never DECODE it
    // (decodeURIComponent throws URIError on `%ZZ`), or a scanned host's header throws out of the banner build.
    ['the same, with a malformed percent sequence the host chose', `ssh://${USER}:p@${PASS}%ZZ\\x@h.example/${PATHC}`],
  ];
  for (const [label, v] of cases.slice(1)) assert.ok(credentialsToSomePage(v), `oracle: ${label} carries credentials to the parser`);
  assert.equal(cookie.UNREADABLE_LOCATION, '<unreadable location>', 'the fixed text is exported');
  for (const [label, v] of cases) {
    const out = redactLocation(v);
    assert.equal(out, cookie.UNREADABLE_LOCATION, label);
    assert.ok(!SECRET(out), `${label}: the bytes were written`);
  }
});

test('(fourth quadrant, first) a value BOTH pages parse with no userinfo stays as sent: the either-page rule touches only a value a page cannot parse (VERDICT-v481 C1)', () => {
  for (const v of ['http:path/x', 'https:x', '/login', '//h/p']) {
    assert.ok(userinfoUnder(v).every((x) => x === null), `oracle: ${v} parses with no userinfo under both pages: ${userinfoUnder(v)}`);
    assert.equal(redactLocation(v), v);
  }
});

test('redactLocation writes <unreadable location> when EITHER page cannot parse the value, as the scrub marks the same bytes (VERDICT-v481 C1)', () => {
  for (const [label, v] of ONE_PAGE_THROWS) {
    assert.equal(redactLocation(v), cookie.UNREADABLE_LOCATION, `${label}: ${redactLocation(v)}`);
    const s = scrub(`location: ${v}`);
    assert.ok(!SECRET(s) && s.includes('<credentials>@'), `${label}: the scrub alone marks it too: ${s}`);
  }
});

test('(DECLARED cost, VERDICT-v481 C1) a same-scheme reference whose other reading has an invalid host, and a bare scheme, become <unreadable location>', () => {
  for (const v of ['http:foo bar', 'https:', 'http:']) {
    const u = userinfoUnder(v);
    assert.ok(u.includes('throws') && !credentialsToSomePage(v), `oracle: ${v} — one page throws and no page reads userinfo: ${u}`);
    assert.equal(redactLocation(v), cookie.UNREADABLE_LOCATION, v);
  }
});

test('redactLocation keeps a rewrite only when it agrees under EACH page: bytes that place the userinfo where one page reads a path become <unreadable location> (VERDICT-v481 C4, X3)', () => {
  for (const [label, v] of MISPLACED) {
    const out = redactLocation(v);
    assert.equal(out, cookie.UNREADABLE_LOCATION, `${label}: ${JSON.stringify(out)}`);
  }
});

// ── SCRUB: credentialRedactor, the second layer, ALONE ─────────────────────────────────────────────────────────────
// The scrub's three rules written as regexes, applied in order — rule A is 1.2.0's own, B and C as first written for 1.2.1:
// the equality oracle for the tokenised scrub. Quadratic — short strings only.
const ORACLE_RULES = [
  [/([a-z][a-z0-9+.-]*:\/\/)[^\s/?#]*@/gi, '$1<credentials>@'],
  [/\b((?:https?|wss?|ftp|file):[\\/]*)[^\s/\\?#]*@/gi, '$1<credentials>@'],
  [/(?<![\w\\/])([\\/]{2,})[^\s/\\?#]*@/g, '$1<credentials>@'],
];
/** The regex oracle, in order; `skip` leaves one out (the generator's positive control). */
const ORACLE = (s, skip = -1) => (!s.includes('@') ? s
  : ORACLE_RULES.reduce((acc, [re, to], i) => (i === skip ? acc : acc.replace(re, to)), s));

test('(fourth quadrant, first) the scrub leaves prose and credential-free text alone', () => {
  for (const s of PROSE) assert.equal(scrub(s), s, s);
});

test('(DECLARED over-match, VERDICT-v480 Q3) `file:icon@2x.png` becomes `file:<credentials>@2x.png` — harmless, and kept: do not "fix" it into a miss', () => {
  assert.equal(scrub('file:icon@2x.png'), 'file:<credentials>@2x.png');
});

test('the scrub alone removes the userinfo of every spelling in the table from a 006-shaped banner; the path (positive control) stays', () => {
  for (const [label, v] of CREDENTIALED) {
    const banner = `302 Found\r\nserver: loopback\r\nlocation: ${v}`;
    const out = scrub(banner);
    assert.ok(out.includes(PATHC), `${label}: positive control — the path survives: ${out}`);
    assert.ok(!SECRET(out), `${label}: the scrub let the userinfo through: ${out}`);
    assert.equal(scrub(out), out, `${label}: scrubbing twice gives the same text`);
  }
});

// One leg per rule, each over spellings ONLY that rule reaches — so turning one rule off is red here by name.
test('scrub rule A — after `scheme://`, any scheme, the userinfo runs through a backslash (a non-special scheme\'s userinfo may hold one)', () => {
  const s = `location: ssh://${USER}:p@${PASS}\\x@h.example/${PATHC}`;
  assert.equal(scrub(s), `location: ssh://<credentials>@h.example/${PATHC}`);
});

test('scrub rule B — a special scheme followed by fewer than two slashes, or by one backslash', () => {
  for (const v of [`https:${USER}:${PASS}@h.example/${PATHC}`, `http:${USER}:${PASS}@h.example/${PATHC}`,
    `http:\\${USER}:${PASS}@h.example/${PATHC}`, `x.ftp:/${USER}:${PASS}@h.example/${PATHC}`]) {
    const out = scrub(`location: ${v}`);
    assert.ok(!SECRET(out) && out.includes(`<credentials>@h.example/${PATHC}`), `${v} → ${out}`);
  }
});

test('scrub rule C — a network-path reference: two or more `/` or `\\` that no word character precedes, with no scheme', () => {
  for (const v of [`//${USER}:${PASS}@h.example/${PATHC}`, `\\\\${USER}:${PASS}@h.example/${PATHC}`, `/\\${USER}:${PASS}@h.example/${PATHC}`]) {
    const out = scrub(`location: ${v}`);
    assert.ok(!SECRET(out) && out.includes(`<credentials>@h.example/${PATHC}`), `${v} → ${out}`);
  }
});

// G72: the limit, PINNED. Delete this leg if the scrub ever removes these — and say so in its comment and the texts.
test('(DECLARED LIMIT, VERDICT-v480 G72) the scrub is lexical and stops at whitespace — a userinfo with a space or a tab, or a slash run split by a tab, passes it; the producer removes them', () => {
  const host = '192.0.2.1:49152';
  for (const v of [`http://${USER}:pwd ${PASS}@${host}/${PATHC}`, `http://${USER}:pwd\t${PASS}@${host}/${PATHC}`,
    `http:/\t/${USER}:${PASS}@${host}/${PATHC}`]) {
    assert.ok(credentialsToSomePage(v), `oracle: ${JSON.stringify(v)} is credentials to a parser`);
    assert.equal(scrub(v), v, `the limit moved — the scrub now changes ${JSON.stringify(v)}: update the comment, the texts and this leg`);
    const out = redactLocation(v);
    assert.ok(!SECRET(out), `the producer let it through: ${out}`);
  }
});

// ── the tokenised scrub EQUALS the regex oracle, and is LINEAR ────────────────────────────────────────────────────────
function generated(count, seed) {
  // mulberry32: a fixed seed, so a difference names a string that reproduces.
  let a = seed >>> 0;
  const rand = () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const pieces = ['http', 'https', 'HTTP', 'ws', 'wss', 'ftp', 'file', 'ssh', 'x', 'a', '1', '_', '.', '-', '+', ':', '/', '\\',
    '//', '://', '@', '@', ' ', '\t', '?', '#', '<', '"', 'é', '\u00a0', 'credentials'];
  const pick = (xs) => xs[Math.floor(rand() * xs.length)];
  // Half free concatenations of the pieces above, half URL-shaped: prefix, scheme, slash run, userinfo, @, rest.
  const SLOTS = [['', ' ', 'x', 'a.', '1', '_', '"', 'location: ', '\t', '@', 'u@'],
    ['', 'http:', 'https:', 'HTTP:', 'ws:', 'wss:', 'ftp:', 'file:', 'ssh:', 'x1:', '1:', 'a+b:', 'xhttp:', '.http:'],
    ['', '/', '//', '///', '\\', '\\\\', '/\\', ' //', '/\t/', '\\/'],
    ['', 'u', 'u:p', 'u:p@q', 'u\\v', 'u v', 'http:u', '@', 'a.http:b', '://u', '//u', 'ftp:\\u'],
    ['@', '@', ''],
    ['h', 'h@g', 'h\\x@y', '', '?q@r', '#f@g', 'h/p@q', 'h:1/p', ' x@y', 'http:\\\\z@w']];
  const out = [];
  for (let i = 0; i < count; i++) {
    let s = '';
    if (rand() < 0.5) { const n = 1 + Math.floor(rand() * 12); for (let k = 0; k < n; k++) s += pick(pieces); }
    else { const n = 1 + Math.floor(rand() * 2); for (let k = 0; k < n; k++) for (const slot of SLOTS) s += pick(slot); }
    out.push(s);
  }
  return out;
}

test('the tokenised scrub gives the regex oracle\'s output on every fixture, every prose control and 20,000 generated strings', () => {
  const fixtures = [...CREDENTIALED.map(([, v]) => v), ...CREDENTIALED.map(([, v]) => `302 Found\r\nlocation: ${v}`),
    ...KEEP.map(([, v]) => v), ...PROSE, 'file:icon@2x.png', `ssh://${USER}:p@${PASS}\\x@h.example/${PATHC}`];
  const generatedStrings = generated(20000, 0x5eed1210);
  // Positive control: every one of the three rules is LOAD-BEARING on some generated strings (leaving it out of the
  // oracle changes their output), so equality below is evidence about each rule, not only about text no rule touches.
  for (const k of [0, 1, 2]) {
    const bearing = generatedStrings.filter((s) => ORACLE(s, k) !== ORACLE(s)).length;
    assert.ok(bearing >= 100, `positive control — oracle rule ${k} is load-bearing on only ${bearing} generated strings`);
  }
  const diffs = [];
  for (const s of [...fixtures, ...generatedStrings]) if (scrub(s) !== ORACLE(s)) diffs.push(s);
  assert.deepEqual(diffs.slice(0, 5).map((s) => ({ s, oracle: ORACLE(s), scrub: scrub(s) })), [], `${diffs.length} strings differ`);
});

// Each family, short, equals the oracle (so the shape is the one the rules read); at 200k characters it finishes within
// a second. A quadratic scrub takes seconds to minutes on these (B290: a letter run, 128k → 17.7 s at 1.2.0).
const FAMILIES = [
  ['a letter run, then x@y (B290)', (n) => `${'a'.repeat(n)} x@y`],
  ['a digit run before ://, then x@y', (n) => `${'1'.repeat(n)}://x@y`],
  ['@ then http: repeated', (n) => `@${'http:'.repeat(n / 5)}`],
  ['"http: repeated, then x@y', (n) => `${'"http:'.repeat(n / 6)} x@y`],
  ['a@ repeated', (n) => 'a@'.repeat(n / 2)],
  ['@ repeated', (n) => '@'.repeat(n)],
  ['/a repeated, then @', (n) => `${'/a'.repeat(n / 2)}@`],
  ['\\a repeated, then @', (n) => `${'\\a'.repeat(n / 2)}@`],
  ['a:// repeated, then @', (n) => `${'a://'.repeat(n / 4)}@`],
  ['a slash run', (n) => ` ${'/'.repeat(n)} x@y`],
  ['a backslash run', (n) => ` ${'\\'.repeat(n)} x@y`],
  ['a backslash run after http:', (n) => ` http:${'\\'.repeat(n)} x@y`],
  ['a mixed run', (n) => ` ${'/\\'.repeat(n / 2)} x@y`],
];
test('the scrub is LINEAR — every family a scanned host could write, at 200k characters, within a second', () => {
  for (const [label, make] of FAMILIES) {
    const small = make(60);
    assert.equal(scrub(small), ORACLE(small), `${label}: the short form differs from the oracle`);
    const s = make(200000);
    const t = process.hrtime.bigint();
    scrub(s);
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < 1000, `${label}: ${ms.toFixed(0)} ms for ${s.length} characters — the scrub backtracks`);
  }
});

// ── 006 at the PLUGIN, over a REAL listener (006 speaks plain HTTP to any port but 443, so it is asked for the listener's) ──
async function probeRun(location) {
  const requests = [];
  const srv = http.createServer((req, res) => { requests.push(req.method); res.writeHead(302, { location, server: 'loopback' }); res.end(); });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const result = await probe.run('127.0.0.1', srv.address().port, {});
    return { result, requests };
  } finally {
    srv.closeAllConnections?.();
    await new Promise((r) => srv.close(r));
  }
}
const SPELLINGS = CREDENTIALED.slice(0, 3);
for (const [label, v] of SPELLINGS) {
  test(`006 at the plugin (no scrub on this path): ${label} — the banner keeps the path and drops the userinfo`, { timeout: 20000 }, async () => {
    const { result, requests } = await probeRun(v);
    assert.ok(requests.length >= 1, 'positive control — the listener answered 006');
    const json = JSON.stringify(result);
    assert.ok(json.includes(PATHC), `positive control — the Location reached the result: ${json.slice(0, 400)}`);
    assert.ok(!SECRET(json), `the userinfo reached 006's result: ${json.slice(0, 400)}`);
  });
}

// ── 028 at the PLUGIN (VERDICT-v480 G71): a device's SSDP LOCATION, over the suite's fake library ──────────────────
// The LOCATION names `localhost`, never the answering address, so 028 refuses to fetch it: nothing leaves the machine.
async function upnpRun(t, location) {
  const address = '127.0.0.1';
  const prev = { fake: process.env.UPNP_TEST_FAKE, factory: globalThis.__upnpFakeFactory };
  process.env.UPNP_TEST_FAKE = '1';
  globalThis.__upnpFakeFactory = () => ({
    discover: async () => [{ address, headers: { '$': 'HTTP/1.1 200 OK', 'CACHE-CONTROL': 'max-age=600',
      LOCATION: location, SERVER: 'Linux/5.10 UPnP/1.0 Loop/1.0', ST: 'upnp:rootdevice', USN: 'uuid:loop-0001::upnp:rootdevice' } }],
  });
  t.after(() => {
    if (prev.fake === undefined) delete process.env.UPNP_TEST_FAKE; else process.env.UPNP_TEST_FAKE = prev.fake;
    globalThis.__upnpFakeFactory = prev.factory;
  });
  const out = await upnpPlugin.run(address, 1900, { timeoutMs: 200 });
  const row = out.data.find((d) => d.probe_protocol === 'upnp' && d.probe_info.includes(`address=${address}`));
  assert.ok(row, `positive control — 028 wrote a device row: ${JSON.stringify(out.data).slice(0, 300)}`);
  return { out, row, banner: JSON.parse(row.response_banner) };
}

test('(fourth quadrant, first) 028 writes an ordinary LOCATION exactly as the device sent it', async (t) => {
  const loc = 'http://192.0.2.1:49152/desc.xml';
  const { row, banner } = await upnpRun(t, loc);
  assert.ok(row.probe_info.includes(`location=${loc}`), row.probe_info);
  assert.equal(banner.headers.LOCATION, loc);
  assert.equal(banner.ssdpAnalysis.location, loc);
  assert.equal(row.ssdpHeaders.location, loc);
});

for (const [label, loc] of [['absolute', `http://${USER}:${PASS}@localhost:1/${PATHC}/desc.xml`],
  ['network-path reference', `//${USER}:${PASS}@localhost:1/${PATHC}/desc.xml`],
  ['a space in the password (past the scrub\'s limit)', `http://${USER}:pwd ${PASS}@localhost:1/${PATHC}/desc.xml`]]) {
  test(`028 at the plugin (no scrub on this path): ${label} — the row keeps the path and drops the userinfo`, async (t) => {
    const { out } = await upnpRun(t, loc);
    const json = JSON.stringify(out);
    assert.ok(json.includes(PATHC), `positive control — the LOCATION reached the row: ${json.slice(0, 400)}`);
    assert.ok(!SECRET(json), `the userinfo reached 028's row: ${json.slice(0, 600)}`);
  });
}

// 028's DEBUG lines go to stdout. A LOCATION on the answering device itself passes the host check; under fetch() a URL with
// credentials was refused in an error whose MESSAGE quoted the PARSED URL — `http:\\u:p@…` and `HTTP://u:p@…` came back as
// `http://u:p@…`, so swapping the bytes the device sent would have missed them. Since 028 sends through the waist
// (EE Z-1 item 5, RULINGS-v472 U1) such a LOCATION is refused BEFORE any request, in a debug line of 028's own that writes
// the shown form. DEBUG is read at load: a child process.
test('028 with UPNP_DEBUG on: no debug line writes the userinfo (each credentialed LOCATION is refused before a request, in the shown form)', async () => {
  const { spawnSync } = await import('node:child_process');
  const script = `
    const device = (n, loc) => ({ address: '127.0.0.1', headers: { 'CACHE-CONTROL': 'max-age=600', LOCATION: loc,
      ST: 'upnp:rootdevice', USN: 'uuid:loop-000' + n + '::upnp:rootdevice' } });
    globalThis.__upnpFakeFactory = () => ({ discover: async () => [
      device(2, 'http://${USER}:${PASS}@127.0.0.1:1/${PATHC}/desc.xml'),
      device(3, 'http:\\\\${USER}:${PASS}@127.0.0.1:1/${PATHC}/desc.xml'),
      device(4, 'HTTP://${USER}:${PASS}@127.0.0.1:1/${PATHC}/desc.xml'),
      device(5, 'https:${USER}:${PASS}@[bad/${PATHC}/desc.xml')] });
    const { default: p } = await import(${JSON.stringify(new URL('../plugins/upnp_scanner.mjs', import.meta.url).href)});
    await p.run('127.0.0.1', 1900, { timeoutMs: 200 });`;
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    env: withNoDotenv({ ...process.env, UPNP_DEBUG: '1', UPNP_TEST_FAKE: '1' }), encoding: 'utf8', timeout: 20000 });
  const out = `${r.stdout}${r.stderr}`;
  // Devices 2-4: on the answering device, carrying credentials — the shape cause, no request. Device 5's LOCATION no parse
  // with no base can read, so the host check refuses it (VERDICT-v481 C1).
  assert.equal(out.split('Refused device description URL').length - 1, 4, `positive control — 028 refused all four in a debug line each: ${out.slice(0, 900)}`);
  assert.equal(out.split(': not an http or https URL without credentials').length - 1, 3, `positive control — devices 2-4 name the shape cause: ${out.slice(0, 900)}`);
  assert.equal(out.split('Failed to fetch device description').length - 1, 0, 'no request was made, so no request failed');
  assert.ok(out.includes(PATHC), `positive control — the debug lines name the LOCATION's path: ${out.slice(0, 600)}`);
  assert.ok(out.includes('Refused device description URL <unreadable location>'), `device 5's refusal writes the fixed text: ${out.split('\n').filter((l) => l.includes('Refused')).join('\n')}`);
  assert.ok(!SECRET(out), `a debug line wrote the userinfo: ${out.split('\n').filter(SECRET).join('\n')}`);
});

// ── 006 THROUGH THE REAL MANAGER, into the conclusion and the AI redactor ──────────────────────────────────────────
// The manager asks 006 for port 80; http.request is redirected for that port alone (this suite's convention at 1.2.0,
// tests/set_cookie_redaction.test.mjs), and restored before any assertion.
const realHttpRequest = http.request;
for (const [label, v] of SPELLINGS) {
  test(`006 through the real manager: ${label} — the result, the conclusion and the AI text keep the path, never the userinfo`, { timeout: 20000 }, async () => {
    const srv = http.createServer((req, res) => { res.writeHead(302, { location: v, server: 'loopback' }); res.end(); });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    let routed = 0;
    http.request = (opts, cb) => {
      if (opts && typeof opts === 'object' && Number(opts.port) === 80 && opts.host === '127.0.0.1') { routed++; opts = { ...opts, port: srv.address().port }; }
      return realHttpRequest.call(http, opts, cb);
    };
    const d = { restore: () => { http.request = realHttpRequest; } };
    try {
      const scanner = { id: '003', name: 'Port Scanner', priority: 30, runStrategy: 'single', requirements: {},
        run: async () => ({ up: true, tcpOpen: [80], data: [] }) };
      const pm = await PluginManager.create({ plugins: [scanner, probe] });
      const out = await pm.run('127.0.0.1', 'all', {});
      d.restore();
      const results = out.results ?? out;
      const r006 = (Array.isArray(results) ? results : []).filter((r) => String(r.id) === '006');
      assert.ok(routed >= 1, 'positive control — the manager ran 006 and it asked 127.0.0.1:80');
      assert.equal(r006.length, 1, `006 ran once through the manager: ${JSON.stringify(results).slice(0, 300)}`);
      const conclusion = await concluder.run(r006.map((r) => ({ id: '006', name: 'HTTP Probe', result: r.result })));
      const ai = JSON.stringify(redactSensitiveForAI(conclusion, '127.0.0.1'));
      for (const [where, s] of [['manager output', JSON.stringify(out)], ['conclusion', JSON.stringify(conclusion)], ['AI text', ai]]) {
        assert.ok(s.includes(PATHC), `${where}: positive control — the path arrived`);
        assert.ok(!SECRET(s), `${where}: the userinfo arrived`);
      }
    } finally {
      d.restore();
      srv.closeAllConnections?.();
      await new Promise((r) => srv.close(r));
    }
  });
}
