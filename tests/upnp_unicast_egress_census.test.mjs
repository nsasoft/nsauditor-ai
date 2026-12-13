// WHICH TESTS CAN MAKE 028 SEND A UNICAST M-SEARCH, AND WHERE (G96; EE VERDICT-v511 R1, VERDICT-v512 S2). Since the
// unicast leg (CE 998babb) 028 sends three unicast M-SEARCH datagrams to the scan target's port 1900 on every run outside
// the test library: the target must be an IPv4 unicast address that is not 0/8, link-local 169.254/16, multicast or 240/4.
// Measured by the architect seat's UDP tap (EE Z/architect-v511/measure): `npm test` then sent three of them to
// 192.168.1.1:1900 on every machine, from tests/upnp_receive_guard.test.mjs, which ran 028 on the real library at that
// address with its discovery seams stubbed. Reading for the class missed it once (trap 73).
//
// DENY BY DEFAULT over ONE population: every file under tests/ whose text names upnp_scanner is in the table below with
// ONE class, and the table names no file that is gone (equality, both directions). The classes:
//   test-library          every run under the double key (UPNP_TEST_FAKE + globalThis.__upnpFakeFactory) and never the
//                         seam port: under the key without upnpUnicastTestPort the leg is not attempted (VERDICT-v511 Q1)
//   loopback-owned-port   the seam port, on loopback only: the leg sends to a responder the test owns
//   link-local-or-non-ipv4  the real library, and every literal run target link-local, loopback or not IPv4 (no leg)
//   no-run                never calls 028's run with an address (a source read, a concluder input, a comment)
// Each class has a static WITNESS below, a necessary condition and not a proof. Every class but no-run also has a
// SEND-TIME one: the file imports tests/helpers/no_ssdp_egress.mjs first, which does not pass on a send to port 1900
// outside 127.0.0.0/8 and fails the FILE on it (VERDICT-v512 S2; proven on its own shape by
// tests/no_ssdp_egress_helper.test.mjs). C3 reads that import.
// STATED LIMITS (VERDICT-v512 H1-H3, VERDICT-v513 J2), each a shape this file reads green:
//   (H3) a run target held in a variable is not read (lan_discovery_target_address's DEVICE, the T6 host list);
//   (H1) C2 skips the test-library class whole, and that class's witness is text holding both halves of the key, so a
//        test-library file that deletes the key and runs the real library at a routable address passes here;
//   (H2) the population is files that NAME upnp_scanner: a test that drives every plugin (the plugin manager, the CLI)
//        runs 028 without naming it and is in no row of the table;
//   (H4) a CHILD process: no witness here reads what a table file's child runs. Three table files spawn one today:
//        location_userinfo_redaction's UPNP_DEBUG test runs 028 in its child, report_coverage_gaps runs the CLI with 060
//        alone, and upnp_receive_guard's child never calls run.
// The send-time helper turns H1 and H3 red in the file's own process, and in a child that inherits the file's
// environment: it hands itself on through NODE_OPTIONS and the child's blocked sends fail the parent file
// (tests/no_ssdp_egress_helper.test.mjs E4, E5). A child given an environment without NODE_OPTIONS is outside it (E6).
// It cannot reach H2: H2's measurement is the suite under the UDP tap (EE Z/v408, Z/architect-v512/measure), which has
// no scheduled place yet.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TESTS = join(ROOT, 'tests');

const TABLE = {
  'tests/ai_payload_serial_in_text.test.mjs': ['test-library', '(cz): every 028 run under the key, without the seam port; target 127.0.0.1, the description from a local server'],
  'tests/banner_write_site_census.test.mjs': ['no-run', 'reads 028\'s source text (the banner write-site census, (ep) v558)'],
  'tests/concluder_reaches_every_adapter.test.mjs': ['no-run', 'imports 028 for its name; the concluder reads a crafted result'],
  'tests/concluder_upnp_name_target.test.mjs': ['test-library', 'N202: every 028 run under the key, without the seam port; the concluder reads the rows 028 built'],
  'tests/fetch_redirect_policy_census.test.mjs': ['no-run', 'reads 028\'s source text'],
  'tests/helpers/upnp_solo_discovery.mjs': ['no-run', 'a helper; names 028\'s tests in a comment'],
  'tests/lan_discovery_target_address.test.mjs': ['test-library', 'UPNP_TEST_FAKE set at load; the fake factory answers'],
  'tests/location_userinfo_redaction.test.mjs': ['test-library', 'every 028 run under the key'],
  'tests/network_plugin_declared_budget.test.mjs': ['no-run', 'reads 028\'s declared timeoutMs'],
  'tests/report_coverage_gaps.test.mjs': ['test-library', 'the 028 run is under the key; the concluder reads its result'],
  'tests/scan_pin_census.test.mjs': ['no-run', 'reads 028\'s source text'],
  'tests/target_http.test.mjs': ['no-run', 'names 028 as a waist caller'],
  'tests/upnp_location_guard.test.mjs': ['test-library', 'the run is under the key'],
  'tests/upnp_receive_guard.test.mjs': ['link-local-or-non-ipv4', 'the real library with its discovery seams stubbed; target 169.254.1.1'],
  'tests/upnp_scanner.test.mjs': ['test-library', 'the 192.168.1.24 run is under the key, without the seam port'],
  'tests/upnp_scanner_kept_answer.test.mjs': ['loopback-owned-port', 'N200: the seam port on 127.0.0.1 for the unicast legs; every run under the key'],
  'tests/upnp_scanner_loop_failure.test.mjs': ['test-library', 'every run under the key'],
  'tests/upnp_scanner_real_library.test.mjs': ['link-local-or-non-ipv4', 'the real library, seams stubbed; target 169.254.1.1'],
  'tests/upnp_scanner_shared_discovery.test.mjs': ['test-library', 'every run under the key'],
  'tests/upnp_scanner_unicast.test.mjs': ['loopback-owned-port', 'the seam port on 127.0.0.1; T1 (no key) sends to 127.0.0.1:1900'],
  'tests/upnp_scanner_waist.test.mjs': ['test-library', 'every run under the key'],
  'tests/upnp_unicast_egress_census.test.mjs': ['no-run', 'this file'],
};
const CLASSES = new Set(['test-library', 'loopback-owned-port', 'link-local-or-non-ipv4', 'no-run']);

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (/\.(mjs|cjs|js)$/.test(name)) out.push(p);
  }
  return out;
}

// DECLARED here, never imported from 028: the addresses 028 would send a unicast search to (P4(b)), minus loopback,
// which the verdict accepts (Q2). A dotted IPv4 that is not 0/8, 127/8, 169.254/16, 224/4 or 240/4.
function routableIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a !== 0 && a !== 127 && !(a === 169 && b === 254) && a < 224;
}
// The first argument of every `.run(` call when it is a string literal. A `[`, an identifier or a template is not read.
const literalRunTargets = (text) => [...text.matchAll(/\.run\(\s*(['"])([^'"\n]*)\1/g)].map((m) => m[2]);
// The first STATEMENT of a file, the line itself (VERDICT-v512 S2 (ii), VERDICT-v513 U3): the send-time helper must come
// before every other module, so nothing a later import evaluates can send before it is in place. Leading trivia is
// consumed left to right, one construct at a time (whitespace, a `//` line, a block comment), so each consumes its own
// extent: a comment opener inside a `//` line stays inside that line (VERDICT-v514 W2). The first line after it is read,
// trimmed: an import line inside a block comment or a template literal is not a statement and is not the witness.
const firstStatement = (text) => text.replace(/^(?:\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*/, '').split('\n')[0].trim() || null;
const EGRESS_IMPORT = "import './helpers/no_ssdp_egress.mjs';";

const NAMED = walk(TESTS).filter((p) => readFileSync(p, 'utf8').includes('upnp_scanner')).map((p) => relative(ROOT, p).split('\\').join('/')).sort();

test('(C1) the census is deny-by-default: every test file naming upnp_scanner is in the table, and the table names no other', () => {
  assert.ok(NAMED.length >= 10, `the walk found ${NAMED.length} files; a walk that found almost nothing is not a census`);
  assert.deepEqual(NAMED.filter((f) => !(f in TABLE)), [], 'a file not in the table: give it ONE class and its reason');
  assert.deepEqual(Object.keys(TABLE).filter((f) => !NAMED.includes(f)).sort(), [], 'a table entry for a file that no longer names 028');
  for (const [f, [cls]] of Object.entries(TABLE)) assert.ok(CLASSES.has(cls), `${f}: ${cls} is not a class`);
});

test('(C2) no literal run target outside the test library is an address 028 would send a unicast search to (the R1 shape)', () => {
  const hits = [];
  for (const [f, [cls]] of Object.entries(TABLE)) {
    if (cls === 'test-library') continue;
    for (const t of literalRunTargets(readFileSync(join(ROOT, f), 'utf8'))) if (routableIPv4(t)) hits.push(`${f}: run target ${t}`);
  }
  assert.deepEqual(hits, []);
});

test('(C3) each class carries its witness, and every class but no-run imports the send-time helper first', () => {
  for (const [f, [cls]] of Object.entries(TABLE)) {
    const text = readFileSync(join(ROOT, f), 'utf8');
    const targets = literalRunTargets(text);
    if (cls !== 'no-run') assert.equal(firstStatement(text), EGRESS_IMPORT, `${f}: the first import is not the send-time helper`);
    const keyed = text.includes('UPNP_TEST_FAKE') && text.includes('__upnpFakeFactory');
    if (cls === 'test-library') {
      assert.ok(keyed, `${f}: test-library without both halves of the key`);
      assert.ok(!text.includes('upnpUnicastTestPort'), `${f}: the seam port sends to the TARGET address; that is the loopback-owned-port class`);
    } else if (cls === 'loopback-owned-port') {
      assert.ok(keyed && text.includes('upnpUnicastTestPort'), `${f}: the seam port under the key`);
      assert.ok(targets.length > 0 && targets.every((t) => /^127\./.test(t)), `${f}: literal run targets ${JSON.stringify(targets)} are not all loopback`);
    } else if (cls === 'link-local-or-non-ipv4') {
      assert.ok(!keyed, `${f}: declared on the real library but carries the key`);
      assert.ok(targets.length > 0, `${f}: no literal run target to check`);
      assert.deepEqual(targets.filter(routableIPv4), [], f);
    } else {
      assert.deepEqual(targets, [], `${f}: declared no-run but calls run with a literal target`);
    }
  }
});

// The fourth quadrant: the witness and the R1 rule each fail on the shape they name, on a text that is not a repo file.
test('(C4) the R1 rule reads the shape it names: a real-library run at 192.168.1.1 is a hit; 169.254.1.1, 127.0.0.1, ::1 and a variable are not', () => {
  // Built from parts so this file's own text carries no literal run target (it is in the no-run class).
  const R = '.' + 'run(';
  assert.deepEqual(literalRunTargets(`await p${R}'192.168.1.1', 1900, {})`).filter(routableIPv4), ['192.168.1.1']);
  assert.deepEqual(literalRunTargets(`p${R}'169.254.1.1'); p${R}'127.0.0.1'); p${R}"::1"); p${R}H)`).filter(routableIPv4), []);
  assert.deepEqual(literalRunTargets(`p${R}'169.254.1.1'); p${R}'127.0.0.1')`), ['169.254.1.1', '127.0.0.1'], 'the reader sees both quote forms');
  assert.deepEqual(literalRunTargets(`concluder${R}[{ id: '028' }])`), []);
  assert.equal(routableIPv4('10.0.0.1'), true);
  assert.equal(routableIPv4('224.0.0.1'), false);
});

// The fourth quadrant of the import witness: it reads the FIRST statement, past comments, and a helper import that is
// not first is not the witness. Built from parts so this file carries no import line that is not its own.
test('(C5) the import witness reads the shape it names: the helper first passes; second, or absent, does not', () => {
  const I = 'im' + 'port ';
  const helper = `${I}'./helpers/no_ssdp_egress.mjs';`;
  assert.equal(firstStatement(`// a comment\n// ${I}'./x.mjs';\n${helper}\n${I}test from 'node:test';\n`), EGRESS_IMPORT, 'a commented-out import is not read');
  assert.notEqual(firstStatement(`${I}'./helpers/no_operator_dotenv.mjs';\n${helper}\n`), EGRESS_IMPORT);
  assert.notEqual(firstStatement(`const x = 1;\n`), EGRESS_IMPORT, 'a file whose first statement is not an import');
  assert.equal(firstStatement(`${helper}\n`), EGRESS_IMPORT);
  // VERDICT-v513 U3 (J3): text that is not a statement is not the witness, though its line begins with the import.
  const B = '/' + '*'; const E = '*' + '/'; const T = '`';
  assert.notEqual(firstStatement(`${B}\n${helper}\n${E}\n${I}test from 'node:test';\n`), EGRESS_IMPORT, 'a helper import inside a block comment is not the witness');
  assert.notEqual(firstStatement(`const src = ${T}\n${helper}\n${T};\n${I}test from 'node:test';\n`), EGRESS_IMPORT, 'a helper import inside a template literal is not the witness');
  assert.equal(firstStatement(`${B}* a header\n * comment ${E}\n// a line\n\n${helper}\n${I}test from 'node:test';\n`), EGRESS_IMPORT, 'past a block comment and line comments, the helper first is the witness');
  // VERDICT-v514 W2: a `//` line that holds a comment opener (a glob such as tests/*/*.mjs) is a line comment, not the
  // start of a block comment that runs to a later closer. (tests/**/*.mjs closes itself: its slash-star-star-slash reads as
  // an empty block comment, so it is not this shape.)
  assert.notEqual(firstStatement(`// run: node --test tests/*${'/'}*.mjs\n${I}test from 'node:test';\n// end ${E}\n${helper}\n`), EGRESS_IMPORT, 'a glob in a line comment does not open a block comment');
});
