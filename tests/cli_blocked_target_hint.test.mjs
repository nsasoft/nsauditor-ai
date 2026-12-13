import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';       // before cli.mjs: this file imports it
// tests/cli_blocked_target_hint.test.mjs
// (cx), the operator's request (2026-12-12): `nsauditor-ai --host 192.168.1.1 --out <dir> --env <file> NSA_ALLOW_ALL_HOSTS=1`
// printed `[ERROR] Scanning blocked address range is not allowed: 192.168.1.1` and nothing else — not what the address is,
// not why it is refused, not the variable that admits it, and not a word about the `NSA_ALLOW_ALL_HOSTS=1` written AFTER the
// command, which the CLI read as an argument and ignored. "they just uninstall and go."
// What this file holds, in the order the request asks for:
//   1. ACCEPT ARM FIRST: the variable before the command, and the same line in an `--env` file, each let the scan start
//      (the hint offers both, so both are driven here with the real CLI).
//   2. The refusal keeps its [ERROR] line VERBATIM (the run record's abortReason and four suites quote it) and is followed
//      by what the address is, why, and the command that works — the user's own arguments, the variable first — for a
//      private, shared, unique-local or loopback address. A link-local address or a cloud metadata endpoint is NAMED
//      only, never given the fix (hazard (a): an AI caller that reads the hint could set the variable itself). The
//      printed command RUNS as written (driven on loopback).
//   3. An argument shaped NAME=value is refused (exit 2), not ignored: it was read as an argument, and an environment
//      variable goes before the command. FOURTH QUADRANT FIRST: a lower-case `name=value`, a `./NAME=value` path and a URL
//      with `=` in its query are not refused.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseArgs, refusalHint, exitOnMainRejection, assertScanTargetAllowed, main } from '../cli.mjs';
import { describeBlockedAddress, classifyAddress } from '../utils/net_validation.mjs';

// The bin wrapper npm installs (it imports main()): the hint's command word is `nsauditor-ai` there (C8).
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'nsauditor-ai.mjs');
const base = () => { const e = { ...process.env }; delete e.NSA_ALLOW_ALL_HOSTS; delete e.SCAN_OUT_PATH; return e; };
const run = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { env: withNoDotenv({ ...base(), ...extra }), encoding: 'utf8', timeout: 120000 });
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-cx-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };

// ── 1. ACCEPT ARM FIRST ────────────────────────────────────────────────────────────────────────────────────────────────
test('(cx 1, accept arm first) NSA_ALLOW_ALL_HOSTS=1 before the command: a loopback scan starts and exits 0', (t) => {
  const r = run(['scan', '--host', '127.0.0.1', '--plugins', '001', '--out', tmp(t)], { NSA_ALLOW_ALL_HOSTS: '1' });
  assert.equal(r.status, 0, r.stderr.slice(-600));
  assert.doesNotMatch(r.stderr, /blocked address range/);
});
test('(cx 1, accept arm first) the line NSA_ALLOW_ALL_HOSTS=1 in the --env file: the scan starts and exits 0', (t) => {
  const d = tmp(t);
  fs.writeFileSync(path.join(d, 'allow.env'), 'NSA_ALLOW_ALL_HOSTS=1\n');
  const r = run(['scan', '--host', '127.0.0.1', '--plugins', '001', '--out', path.join(d, 'out'), '--env', path.join(d, 'allow.env')]);
  assert.equal(r.status, 0, r.stderr.slice(-600));
});

// ── 2. THE REFUSAL SAYS WHAT, WHY, AND THE COMMAND THAT WORKS ──────────────────────────────────────────────────────────
const SAMPLES = [
  ['192.168.1.1', 'private', true], ['10.0.0.5', 'private', true], ['172.16.0.9', 'private', true],
  ['100.64.0.1', 'shared', true], ['fd12:3456::1', 'unique-local', true], ['127.0.0.1', 'loopback', true], ['::1', 'loopback', true],
  ['169.254.169.254', 'metadata', false], ['100.100.100.200', 'metadata', false], ['fd00:ec2::254', 'metadata', false],
  ['169.254.1.1', 'link-local', false], ['fe80::1', 'link-local', false], ['0.0.0.0', 'unspecified', false], ['::', 'unspecified', false],
];
test('(cx 2) every blocked address is described, and only a blocked one: the description agrees with the guard', () => {
  for (const [ip, kind, fix] of SAMPLES) {
    assert.notEqual(classifyAddress(ip), null, `premise: the guard blocks ${ip}`);
    assert.deepEqual([describeBlockedAddress(ip)?.kind, describeBlockedAddress(ip)?.fix], [kind, fix], ip);
  }
  for (const ip of ['203.0.113.9', '8.8.8.8', '2001:db8::1', 'example.com']) assert.equal(describeBlockedAddress(ip), null, ip);
});

const argvOf = (...args) => ['node', '/usr/local/bin/nsauditor-ai', ...args];
const refused = (addr, extra = {}) => Object.assign(new Error(`Scanning blocked address range is not allowed: ${addr}`),
  { code: 'ETARGETREFUSED', refusedAddress: addr, ...extra });
test('(cx 2) a private address: what it is, why, and the command with the variable first and the user\'s own arguments', () => {
  const lines = refusalHint(refused('192.168.1.1'), { argv: argvOf('--host', '192.168.1.1', '--out', '/tmp/a b', '--env', 'my.env'), platform: 'darwin' });
  const text = lines.join('\n');
  assert.match(text, /^192\.168\.1\.1 is a private address \(RFC 1918\)\./);
  assert.match(text, /refused unless NSA_ALLOW_ALL_HOSTS=1 is set/);
  assert.ok(lines.includes("  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai --host 192.168.1.1 --out '/tmp/a b' --env my.env"), text);
  assert.match(text, /or add the line NSA_ALLOW_ALL_HOSTS=1 to the file you pass with --env \(my\.env\)/);
});
test('(cx 2) with no --env, the file route says to add one; on Windows only the file route is printed (the only one driven)', () => {
  const posix = refusalHint(refused('10.0.0.5'), { argv: argvOf('scan', '--host', '10.0.0.5'), platform: 'linux' }).join('\n');
  assert.match(posix, /\n {2}NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10\.0\.0\.5\n/);
  assert.match(posix, /or put the line NSA_ALLOW_ALL_HOSTS=1 in a file and add --env <file> to the command/);
  const win = refusalHint(refused('10.0.0.5'), { argv: argvOf('scan', '--host', '10.0.0.5'), platform: 'win32' }).join('\n');
  assert.doesNotMatch(win, /NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai/, 'no POSIX prefix form on Windows');
  assert.match(win, /put the line NSA_ALLOW_ALL_HOSTS=1 in a file and add --env <file> to the command/);
});
test('(cx 2, hazard a) a link-local address, a metadata endpoint or an unspecified address is NAMED only — no fix', () => {
  for (const [ip, kind, fix] of SAMPLES.filter((s) => !s[2])) {
    const text = refusalHint(refused(ip), { argv: argvOf('scan', '--host', ip), platform: 'darwin' }).join('\n');
    assert.ok(text.length > 0, `${ip}: the class is named`);
    assert.match(text, new RegExp(`^${ip.replace(/[.:]/g, '\\$&')} is (a|an) `), ip);
    assert.doesNotMatch(text, /NSA_ALLOW_ALL_HOSTS/, `${ip} (${kind}): no fix printed, fix=${fix}`);
  }
});
test('(cx 2) a name that resolves to a blocked address: the name, the address, its class', () => {
  const err = Object.assign(new Error('Host rejected by SSRF guard: Host resolves to blocked IP range'),
    { code: 'ETARGETREFUSED', refusedAddress: '192.168.1.1', refusedName: 'router.lan' });
  const text = refusalHint(err, { argv: argvOf('scan', '--host', 'router.lan'), platform: 'darwin' }).join('\n');
  assert.match(text, /^router\.lan resolves to 192\.168\.1\.1, a private address \(RFC 1918\)\./);
  assert.match(text, /\n {2}NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host router\.lan\n/);
});
test('(cx 2) the guard itself carries the address: a literal, and a name (localhost) with the answer it resolved to', async () => {
  const lit = await assertScanTargetAllowed('192.168.1.1', {}).catch((e) => e);
  assert.deepEqual([lit.code, lit.message, lit.refusedAddress], ['ETARGETREFUSED', 'Scanning blocked address range is not allowed: 192.168.1.1', '192.168.1.1']);
  const name = await assertScanTargetAllowed('localhost', {}).catch((e) => e);
  assert.equal(name.code, 'ETARGETREFUSED');
  assert.equal(name.message, 'Host rejected by SSRF guard: Host resolves to blocked IP range', 'the message is unchanged');
  assert.equal(name.refusedName, 'localhost');
  assert.equal(describeBlockedAddress(name.refusedAddress)?.kind, 'loopback', String(name.refusedAddress));
});
test('(cx 2) a webhook URL in the arguments is not echoed: it can carry a secret', () => {
  const text = refusalHint(refused('10.0.0.5'), { argv: argvOf('scan', '--host', '10.0.0.5', '--webhook-url', 'https://hooks.example/T1/B2/SECRETX',
    '--notify-webhook', 'https://hooks.example/SECRETY'), platform: 'darwin' }).join('\n');
  assert.doesNotMatch(text, /SECRETX|SECRETY/);
  assert.match(text, /--webhook-url '<webhook URL>' --notify-webhook '<webhook URL>'/);
});
test('(cx 2) the entry point prints the [ERROR] line VERBATIM, then the hint; an error with no address prints one line', () => {
  const lines = []; const exits = [];
  exitOnMainRejection(refused('192.168.1.1'), { error: (x) => lines.push(String(x)), exit: (c) => exits.push(c),
    argv: argvOf('--host', '192.168.1.1'), platform: 'darwin' });
  assert.equal(lines[0], '[ERROR] Scanning blocked address range is not allowed: 192.168.1.1');
  assert.ok(lines.length > 2 && lines.slice(1).every((l) => !l.startsWith('[ERROR]')), lines.join('\n'));
  assert.deepEqual(exits, [2]);
  const bare = []; exitOnMainRejection(Object.assign(new Error('x'), { code: 'ETARGETREFUSED' }), { error: (x) => bare.push(x), exit: () => {} });
  assert.deepEqual(bare, ['[ERROR] x']);
});
test('(cx 2) through the real CLI: the hint follows the refusal, and the command it prints RUNS as written', (t) => {
  const out = tmp(t);
  const r = run(['scan', '--host', '127.0.0.1', '--plugins', '001', '--out', out]);
  assert.equal(r.status, 2, r.stderr.slice(-600));
  assert.match(r.stderr, /^\[ERROR\] Scanning blocked address range is not allowed: 127\.0\.0\.1$/m);
  assert.match(r.stderr, /^127\.0\.0\.1 is a loopback address \(this machine\)\./m);
  const cmd = r.stderr.split('\n').find((l) => l.startsWith('  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai '));
  assert.ok(cmd, r.stderr);
  // Run the printed line: the variable, then the arguments after `nsauditor-ai` (none needs quoting here).
  const args = cmd.trim().split(' ').slice(2);
  assert.deepEqual(args, ['scan', '--host', '127.0.0.1', '--plugins', '001', '--out', out], 'the user\'s own arguments');
  const again = run(args, { NSA_ALLOW_ALL_HOSTS: '1' });
  assert.equal(again.status, 0, again.stderr.slice(-600));
});

// ── 3. A STRAY NAME=value ARGUMENT IS REFUSED, NOT IGNORED ─────────────────────────────────────────────────────────────
test('(cx 3, fourth quadrant first) a lower-case name=value, a ./NAME=value path and a URL query are not refused', async () => {
  for (const argv of [argvOf('scan', '--host', '203.0.113.9', '--out', 'run=1'), argvOf('scan', '--host', '203.0.113.9', '--out', './RUN=1'),
    argvOf('scan', '--host', '203.0.113.9', '--webhook-url', 'https://x.example/hook?A=1')]) {
    // Not THIS refusal: another check may refuse the argument (the webhook check refuses a URL whose host does not resolve).
    const err = await parseArgs(argv).then(() => null, (e) => e);
    assert.notEqual(err?.code, 'EFLAGSHAPE', `${argv.join(' ')}: ${err?.message}`);
  }
});
test('(cx 3) NAME=value anywhere in the arguments is refused with EFLAGSHAPE, named, and the rule said', async () => {
  for (const [argv, stray] of [[argvOf('--host', '192.168.1.1', '--out', 'o', 'NSA_ALLOW_ALL_HOSTS=1'), 'NSA_ALLOW_ALL_HOSTS=1'],
    [argvOf('NSA_ALLOW_ALL_HOSTS=1', 'scan', '--host', '10.0.0.5'), 'NSA_ALLOW_ALL_HOSTS=1'],
    [argvOf('scan', '--watch', 'AI_ENABLED=true', '--host', '203.0.113.9'), 'AI_ENABLED=true']]) {
    const err = await parseArgs(argv).then(() => null, (e) => e);
    assert.equal(err?.code, 'EFLAGSHAPE', argv.join(' '));
    assert.equal(err.message, `${stray} was read as an argument, not as a setting: an environment variable goes before the command`);
    assert.deepEqual(err.strayAssignments, [stray]);
  }
  const two = await parseArgs(argvOf('scan', '--host', 'h', 'A_B=1', 'C=2')).then(() => null, (e) => e);
  assert.equal(two.message, 'A_B=1 and C=2 were read as arguments, not as settings: an environment variable goes before the command');
  const afterEnv = await parseArgs(argvOf('scan', '--host', 'h', '--env', 'NSA_ALLOW_ALL_HOSTS=1')).then(() => null, (e) => e);
  assert.match(afterEnv.message, /; after --env it names a file to read, not a setting$/);
});
test('(cx 3) the hint prints the command with the setting moved before it; a path of that shape is told to write ./', async () => {
  const argv = argvOf('--host', '192.168.1.1', '--out', 'o', '--env', 'e.env', 'NSA_ALLOW_ALL_HOSTS=1');
  const err = await parseArgs(argv).then(() => null, (e) => e);
  const text = refusalHint(err, { argv, platform: 'darwin' }).join('\n');
  assert.match(text, /\n {2}NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai --host 192\.168\.1\.1 --out o --env e\.env\n/);
  assert.match(text, /a file or folder name of that shape: write it as \.\/NSA_ALLOW_ALL_HOSTS=1/);
  const win = refusalHint(err, { argv, platform: 'win32' }).join('\n');
  assert.doesNotMatch(win, /NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai/);
  assert.match(win, /add the line NSA_ALLOW_ALL_HOSTS=1 to the file you pass with --env \(e\.env\)/i);
});
test('(cx 3) through the real CLI: the operator\'s own command exits 2 with the stray argument named, nothing scanned', (t) => {
  const out = tmp(t);
  const r = run(['--host', '127.0.0.1', '--out', out, 'NSA_ALLOW_ALL_HOSTS=1']);
  assert.equal(r.status, 2, r.stderr.slice(-600));
  assert.match(r.stderr, /^\[ERROR\] NSA_ALLOW_ALL_HOSTS=1 was read as an argument, not as a setting: an environment variable goes before the command$/m);
  assert.ok(r.stderr.includes(`  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai --host 127.0.0.1 --out ${out}\n`), r.stderr);
  assert.doesNotMatch(r.stderr, /blocked address range/, 'refused at the arguments, before any host check');
});

test('(cx 2) a host file: a refused host stays an entry in the JSON, and the hint is printed ONCE, for the first one', (t) => {
  const d = tmp(t);
  fs.writeFileSync(path.join(d, 'hosts.txt'), '127.0.0.1\n10.255.255.1\n');
  const r = run(['scan', '--host-file', path.join(d, 'hosts.txt'), '--plugins', '001', '--out', path.join(d, 'out')]);
  assert.match(r.stdout, /Scanning blocked address range is not allowed: 127\.0\.0\.1/, 'the refusal is still in the output');
  assert.equal(r.stderr.split('To scan a host on your own network').length - 1, 1, r.stderr.slice(-800));
  assert.ok(r.stderr.includes(`  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host-file ${path.join(d, 'hosts.txt')} --plugins 001 --out ${path.join(d, 'out')}\n`), r.stderr.slice(-800));
});

// ── 4. EVERY README AND DOCS SAMPLE THAT SCANS A BLOCKED ADDRESS RUNS AS WRITTEN ──────────────────────────────────────────
// The operator's first copy of the quick start (`nsauditor-ai scan --host 192.168.1.1 --plugins all`) was refused. A
// CENSUS DERIVED FROM THE FILES, not a hand list: every logical line (a `\` continuation joined) in README.md and
// docs/**/*.md that runs the CLI with `--host <address>` — the base of a CIDR or range included — at an address the guard
// blocks, or `localhost`, sets NSA_ALLOW_ALL_HOSTS=1 before the command (or `-e NSA_ALLOW_ALL_HOSTS=1` for a container).
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
function blockedHostSamples(files) {
  const found = [];
  for (const f of files) {
    fs.readFileSync(f, 'utf8').replace(/\\\n/g, ' ').split('\n').forEach((line) => {
      const m = line.match(/\b(?:nsauditor-ai|cli\.mjs)\b[^`|]*?--host\s+([^\s`'"|\\)]+)/);
      if (!m) return;
      const host = m[1].replace(/[,.;:]$/, '').replace(/\/\d+$/, '').replace(/-\d+$/, '');
      if (classifyAddress(host) === null && host !== 'localhost') return;
      const set = /(?:^|\s)NSA_ALLOW_ALL_HOSTS=1\s+(?:[A-Z_][A-Z0-9_]*=\S*\s+)*(?:npx\s+)?(?:nsauditor-ai|node)\b/.test(line)
        || /\s-e\s+NSA_ALLOW_ALL_HOSTS=1\b/.test(line);
      found.push({ file: path.relative(ROOT, f), host, set, line: line.trim().slice(0, 140) });
    });
  }
  return found;
}
test('(cx 4) every README and docs sample that scans a blocked address sets NSA_ALLOW_ALL_HOSTS=1 before the command', () => {
  const docs = [];
  const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (e.name.endsWith('.md')) docs.push(p); } };
  walk(path.join(ROOT, 'docs'));
  const samples = blockedHostSamples([path.join(ROOT, 'README.md'), ...docs]);
  assert.ok(samples.length >= 10, `premise: the census reads the samples (${samples.length})`);
  assert.ok(samples.some((s) => s.host === '192.168.1.0'), 'premise: a CIDR sample is read at its base address');
  const unset = samples.filter((s) => !s.set);
  assert.deepEqual(unset, [], unset.map((s) => `${s.file}: ${s.line}`).join('\n'));
});
test('(cx 4, the census can fail) a sample without the variable, after it, or on a public address is classed as written', (t) => {
  const f = path.join(tmp(t), 's.md');
  fs.writeFileSync(f, ['nsauditor-ai scan --host 192.168.1.1', 'NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10.0.0.0/24',
    'nsauditor-ai scan --host 10.0.0.5 NSA_ALLOW_ALL_HOSTS=1', 'AI_ENABLED=true NSA_ALLOW_ALL_HOSTS=1 \\', '  nsauditor-ai scan --host localhost',
    'nsauditor-ai scan --host 203.0.113.9', 'docker run -e NSA_ALLOW_ALL_HOSTS=1 img nsauditor-ai scan --host 10.1.2.3'].join('\n'));
  assert.deepEqual(blockedHostSamples([f]).map((s) => [s.host, s.set]),
    [['192.168.1.1', false], ['10.0.0.0', true], ['10.0.0.5', false], ['localhost', true], ['10.1.2.3', true]]);
});

// ── SECURITY REVIEW on eb0991a (three findings, each folded) ───────────────────────────────────────────────────────────
// S1: a name with SEVERAL blocked answers was described by its FIRST; a private first answer offered the command, which
// would admit a metadata answer beside it. Every blocked answer rides on the error, and the command is offered only when
// every one is in a class that gets it.
// S2: a host file printed the hint for its FIRST refused host; its command (the whole file) would admit a metadata host
// later in the file. The hint is built over every refused host, after the run.
// S3: a stray `OPENAI_API_KEY=sk-…` was echoed to stderr (a CI log). A value is shown only when it is a boolean word or a
// number of at most three digits.
test('(S1) a name with a private AND a metadata answer: both named, no command', () => {
  const err = Object.assign(new Error('Host rejected by SSRF guard: Host resolves to blocked IP range'),
    { code: 'ETARGETREFUSED', refusedAddress: '192.168.1.1', refusedAddresses: ['192.168.1.1', '169.254.169.254'], refusedName: 'mixed.example' });
  const text = refusalHint(err, { argv: argvOf('scan', '--host', 'mixed.example'), platform: 'darwin' }).join('\n');
  assert.match(text, /^mixed\.example resolves to 192\.168\.1\.1, a private address \(RFC 1918\); 169\.254\.169\.254, a cloud metadata endpoint\./);
  assert.doesNotMatch(text, /NSA_ALLOW_ALL_HOSTS/);
});
test('(S1) the resolver\'s refusal carries EVERY blocked answer, not the first only', async () => {
  const dns = await import('node:dns/promises');
  const answers = (await dns.lookup('localhost', { all: true, verbatim: true })).map((a) => a.address);
  const err = await assertScanTargetAllowed('localhost', {}).catch((e) => e);
  assert.deepEqual([...err.refusedAddresses].sort(), [...answers].sort(), 'every answer localhost resolved to is carried');
  assert.equal(err.refusedAddress, err.refusedAddresses[0]);
});
test('(S2) a host file with a private and a metadata host: the metadata host is named, no command is printed', (t) => {
  const d = tmp(t);
  fs.writeFileSync(path.join(d, 'hosts.txt'), '10.255.255.1\n169.254.169.254\n');
  const r = run(['scan', '--host-file', path.join(d, 'hosts.txt'), '--plugins', '001', '--out', path.join(d, 'out')]);
  assert.match(r.stderr, /^169\.254\.169\.254 is a cloud metadata endpoint\.$/m, r.stderr.slice(-800));
  assert.doesNotMatch(r.stderr, /NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai|add the line NSA_ALLOW_ALL_HOSTS/, r.stderr.slice(-800));
});
test('(S3) a stray setting\'s value is not echoed unless it is a boolean word or a short number', async () => {
  const argv = argvOf('scan', '--host', '203.0.113.9', 'OPENAI_API_KEY=sk-SECRETVALUE', 'AI_ENABLED=true');
  const err = await parseArgs(argv).then(() => null, (e) => e);
  const text = [err.message, ...refusalHint(err, { argv, platform: 'darwin' })].join('\n');
  assert.doesNotMatch(text, /SECRETVALUE/);
  assert.match(err.message, /^OPENAI_API_KEY=<value> and AI_ENABLED=true were read as arguments/);
  assert.match(text, /\n {2}OPENAI_API_KEY=<value> AI_ENABLED=true nsauditor-ai scan --host 203\.0\.113\.9\n/);
  assert.match(text, /write it as \.\/OPENAI_API_KEY=<value>/);
});

// ── ARCHITECT [f756bb] C8 + C9 on 83f609b ─────────────────────────────────────────────────────────────────────────────
// C8 (measured): under npx the hint printed `nsauditor-ai …`, not on PATH with no global install. The command word is
// `npx nsauditor-ai` under npx (npm sets npm_command=exec), `node [node flags] <path>/cli.mjs` from source, else
// `nsauditor-ai`. C9 (measured): `--watch` printed "[CTEM] Scan complete" and "Scanned 1 host(s)" for a REFUSED host,
// stderr empty. A failed scan now prints "[CTEM] Scan FAILED: <host>: <reason>" on stderr, the cycle line counts it, and
// the first cycle prints the hint once over its refusals.
test('(C8) the command word: npx under npx, node <path>/cli.mjs from source (node flags kept), else nsauditor-ai', () => {
  const at = (argv, seams) => refusalHint(refused('10.0.0.5'), { argv, platform: 'darwin', ...seams }).find((l) => l.startsWith('  NSA_ALLOW_ALL_HOSTS=1 '));
  assert.equal(at(argvOf('scan', '--host', '10.0.0.5'), { env: { npm_command: 'exec' } }), '  NSA_ALLOW_ALL_HOSTS=1 npx nsauditor-ai scan --host 10.0.0.5');
  assert.equal(at(['node', '/repo/cli.mjs', 'scan', '--host', '10.0.0.5'], { env: {}, execArgv: ['--env-file=.env'], cwd: '/repo' }),
    '  NSA_ALLOW_ALL_HOSTS=1 node --env-file=.env cli.mjs scan --host 10.0.0.5');
  assert.equal(at(argvOf('scan', '--host', '10.0.0.5'), { env: {}, execArgv: [] }), '  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10.0.0.5');
  const err = Object.assign(new Error('x'), { code: 'EFLAGSHAPE', strayAssignments: ['NSA_ALLOW_ALL_HOSTS=1'] });
  assert.ok(refusalHint(err, { argv: argvOf('--host', 'h', 'NSA_ALLOW_ALL_HOSTS=1'), platform: 'darwin', env: { npm_command: 'exec' } })
    .includes('  NSA_ALLOW_ALL_HOSTS=1 npx nsauditor-ai --host h'), 'the stray hint too');
});

async function watchCycles(host, cycles) {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-cx-watch-'));
  const saved = { argv: process.argv, log: console.log, error: console.error, S: process.env.SCAN_OUT_PATH, N: process.env.NSA_ALLOW_ALL_HOSTS };
  const logs = []; const errs = [];
  const before = { int: process.listeners('SIGINT').slice(), term: process.listeners('SIGTERM').slice() };
  let done = Promise.resolve();
  // The scheduler's own catch (utils/scheduler.mjs): a thrown scan becomes { error: message } for both callbacks.
  const fake = (cfg) => ({ hosts: cfg.hosts, duplicatesDropped: 0, async stop() {}, start() {
    done = (async () => { for (let c = 0; c < cycles; c += 1) {
      const results = new Map();
      for (const h of cfg.hosts) {
        const r = await cfg.scanFn(h).then((x) => x, (e) => ({ error: e?.message || String(e) }));
        results.set(h, r); cfg.onScanComplete(h, r, null);
      }
      await cfg.onCycleComplete(results);
    } })();
  } });
  try {
    process.env.SCAN_OUT_PATH = out; delete process.env.NSA_ALLOW_ALL_HOSTS;
    process.argv = ['node', '/usr/local/bin/nsauditor-ai', 'scan', '--host', host, '--plugins', '001', '--watch', '--interval', '1'];
    console.log = (...a) => { logs.push(a.join(' ')); }; console.error = (...a) => { errs.push(a.join(' ')); };
    await main({ importEE: async () => { throw new Error('injected: EE not installed'); },
      resolveEE: () => { throw Object.assign(new Error("Cannot find package '@nsasoft/nsauditor-ai-ee'"), { code: 'ERR_MODULE_NOT_FOUND' }); },
      _createScheduler: fake });
    await done;
  } finally {
    process.argv = saved.argv; console.log = saved.log; console.error = saved.error;
    if (saved.S == null) delete process.env.SCAN_OUT_PATH; else process.env.SCAN_OUT_PATH = saved.S;
    if (saved.N != null) process.env.NSA_ALLOW_ALL_HOSTS = saved.N;
    for (const l of process.listeners('SIGINT')) if (!before.int.includes(l)) process.removeListener('SIGINT', l);
    for (const l of process.listeners('SIGTERM')) if (!before.term.includes(l)) process.removeListener('SIGTERM', l);
    fs.rmSync(out, { recursive: true, force: true });
  }
  return { logs, errs };
}
test('(C9) --watch with a refused host: "Scan FAILED" on stderr, never "Scan complete"; the cycle counts it; the hint once', async () => {
  const { logs, errs } = await watchCycles('192.168.1.1', 2);
  assert.ok(!logs.some((l) => /Scan complete: 192\.168\.1\.1/.test(l)), logs.join('\n'));
  assert.equal(errs.filter((l) => l === '[CTEM] Scan FAILED: 192.168.1.1: Scanning blocked address range is not allowed: 192.168.1.1').length, 2, errs.join('\n'));
  assert.equal(logs.filter((l) => l === '[CTEM] Cycle complete. Scanned 0 host(s), failed 1.').length, 2, logs.join('\n'));
  assert.ok(logs.includes('[CTEM] First cycle complete — no host was scanned (every scan failed).'), logs.join('\n'));
  assert.equal(errs.filter((l) => l.startsWith('192.168.1.1 is a private address (RFC 1918).')).length, 1, 'the hint is printed once, in the first cycle');
  assert.ok(errs.includes('  NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.1 --plugins 001 --watch --interval 1'), errs.join('\n'));
});
