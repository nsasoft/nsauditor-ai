import { withNoDotenv } from './helpers/no_operator_dotenv.mjs';
import './helpers/no_operator_keychain.mjs';       // before cli.mjs: this file imports it
/**
 * Boards (df) + (dg), Community 1.7.0 (ruled for the first Community release after 1.6.0, operator 2026-12-13).
 *
 * (df) `fd00:ec2::23` is the EKS Pod Identity Agent's IPv6 address, the twin of 169.254.170.23: AWS's documentation
 * (Amazon EKS user guide, "Set up the Amazon EKS Pod Identity Agent" and "Disable IPv6 in the EKS Pod Identity Agent",
 * read 2026-12-13) lists it beside the IPv4 address as where pods ask for credentials. It sits inside fc00::/7, so the guard
 * classed it 'private' and the refusal described it as a unique local address and printed the command that admits it.
 * AWS documents four instance-service addresses in fd00:ec2::/32 — ::254 (instance metadata), ::253 (DNS resolver),
 * ::123 (time sync), ::23 (Pod Identity credentials) — and its security bulletin AWS-2025-021 says these addresses are
 * reserved for EC2. The guard now refuses the /32 in every configuration (as it did ::254 alone), and the hint names it with
 * no command (kind 'metadata').
 *
 * (dg), measured by the architect: the guard did not block 192.0.0.192 (Oracle Cloud's metadata address in SSRF target
 * lists; in 192.0.0.0/24, which IANA's special-purpose registry marks not global) nor 64:ff9b::a9fe:a9fe, the NAT64
 * well-known-prefix (RFC 6052) spelling of 169.254.169.254; and a host file whose every host is refused exited 0.
 * Now 192.0.0.192 is a metadata endpoint; an address in 64:ff9b::/96 is classified as the IPv4 address it embeds (a public
 * one stays public); and a multi-host run whose every host was refused exits 2, as a single refused host does.
 *
 * DECLARED LIMITS, each driven below: 64:ff9b:1::/48 (RFC 8215 local-use NAT64) and operator-chosen NAT64 prefixes embed the
 * IPv4 address at a position set by their prefix length; they are not unwrapped. A host file where SOME hosts are refused
 * and the rest scan exits as before (the refusals are entries in the output) — not driven: it needs a scannable host.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { refusalHint, assertScanTargetAllowed } from '../cli.mjs';
import { classifyAddress, describeBlockedAddress } from '../utils/net_validation.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'nsauditor-ai.mjs');
const base = () => { const e = { ...process.env }; delete e.NSA_ALLOW_ALL_HOSTS; delete e.SCAN_OUT_PATH; return e; };
const run = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { env: withNoDotenv({ ...base(), ...extra }), encoding: 'utf8', timeout: 120000 });
const tmp = (t) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'nsa-dfdg-')); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };
const hintOf = (ip) => refusalHint(Object.assign(new Error(`Scanning blocked address range is not allowed: ${ip}`),
  { code: 'ETARGETREFUSED', refusedAddress: ip }), { argv: ['node', '/usr/local/bin/nsauditor-ai', 'scan', '--host', ip], platform: 'darwin' }).join('\n');
const desc = (ip) => { const d = describeBlockedAddress(ip); return d && [classifyAddress(ip), d.kind, d.fix]; };

// ── FOURTH QUADRANT FIRST: what must stay as it was ────────────────────────────────────────────────────────────────────
test('(fourth quadrant) public addresses stay public, NAT64 of a public IPv4 included; the neighbours of the new ranges keep their class', () => {
  for (const ip of ['8.8.8.8', '2001:db8::1', '64:ff9b::808:808', '64:ff9b::8.8.8.8', '64:ff9b::cb00:7109', '192.0.0.193', '192.0.0.191']) {
    assert.equal(classifyAddress(ip), null, ip);
  }
  assert.deepEqual(desc('fd00:ec3::23'), ['private', 'unique-local', true], 'just outside fd00:ec2::/32: still a unique local address');
  assert.deepEqual(desc('fd12:3456::1'), ['private', 'unique-local', true]);
  assert.deepEqual(desc('fd00:ec2::254'), ['always', 'metadata', false], 'IMDS keeps its class');
  assert.match(hintOf('fd00:ec2::254'), /^fd00:ec2::254 is a cloud metadata endpoint\./, 'and its words');
});

test('(declared limit) 64:ff9b:1::/48 (RFC 8215 local-use NAT64) is not unwrapped: classed as it was', () => {
  assert.equal(classifyAddress('64:ff9b:1::a9fe:a9fe'), null);
});

// ── (df) ──────────────────────────────────────────────────────────────────────────────────────────────────────────────
test('(df) every documented AWS instance-service address in fd00:ec2::/32 is refused in every configuration, named, no command', () => {
  for (const ip of ['fd00:ec2::23', 'fd00:ec2::123', 'fd00:ec2::253', 'fd00:ec2::254', 'fd00:0ec2:0000:0000:0000:0000:0000:0023',
    '[fd00:ec2::23]', 'FD00:EC2::23', 'fd00:ec2:ffff::1']) {
    assert.deepEqual(desc(ip), ['always', 'metadata', false], ip);
  }
  const text = hintOf('fd00:ec2::23');
  assert.match(text, /^fd00:ec2::23 is an AWS instance service endpoint \(fd00:ec2::\/32: instance metadata, Pod Identity credentials, DNS, time\)\./);
  assert.doesNotMatch(text, /NSA_ALLOW_ALL_HOSTS/, 'no command that admits it');
  assert.doesNotMatch(text, /unique local/);
});

// ── (dg), the addresses ───────────────────────────────────────────────────────────────────────────────────────────────
test('(dg) 192.0.0.192 is a cloud metadata endpoint: refused in every configuration, named, no command', () => {
  assert.deepEqual(desc('192.0.0.192'), ['always', 'metadata', false]);
  assert.match(hintOf('192.0.0.192'), /^192\.0\.0\.192 is a cloud metadata endpoint\./);
  assert.doesNotMatch(hintOf('192.0.0.192'), /NSA_ALLOW_ALL_HOSTS/);
});

test('(dg) an address in 64:ff9b::/96 is classified as the IPv4 address it embeds, in every spelling', () => {
  for (const ip of ['64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '64:ff9b:0:0:0:0:a9fe:a9fe', '[64:ff9b::a9fe:a9fe]', '0064:FF9B::A9FE:A9FE']) {
    assert.deepEqual(desc(ip), ['always', 'metadata', false], ip);
  }
  assert.match(hintOf('64:ff9b::a9fe:a9fe'), /^64:ff9b::a9fe:a9fe is the NAT64 address of 169\.254\.169\.254, a cloud metadata endpoint\./);
  assert.doesNotMatch(hintOf('64:ff9b::a9fe:a9fe'), /NSA_ALLOW_ALL_HOSTS/);
  assert.deepEqual(desc('64:ff9b::6464:64c8'), ['always', 'metadata', false], '100.100.100.200');
  assert.deepEqual(desc('64:ff9b::a9fe:101'), ['always', 'link-local', false], '169.254.1.1');
  assert.deepEqual(desc('64:ff9b::7f00:1'), ['always', 'loopback', true], '127.0.0.1');
  assert.deepEqual(desc('64:ff9b::a00:5'), ['private', 'private', true], '10.0.0.5');
  assert.deepEqual(desc('64:ff9b::6440:1'), ['private', 'shared', true], '100.64.0.1');
});

test('(dg) the scan entry refuses a NAT64 metadata literal before any connection', async () => {
  const err = await assertScanTargetAllowed('64:ff9b::a9fe:a9fe', {}).catch((e) => e);
  assert.equal(err?.code, 'ETARGETREFUSED');
  const ok = await assertScanTargetAllowed('64:ff9b::808:808', {}).then(() => 'admitted', (e) => e?.code);
  assert.equal(ok, 'admitted', 'the NAT64 address of a public IPv4 is admitted');
});

// ── (dg), the exit ────────────────────────────────────────────────────────────────────────────────────────────────────
test('(dg, fourth quadrant) a host file whose hosts are all admitted (NSA_ALLOW_ALL_HOSTS=1) exits 0', (t) => {
  const d = tmp(t);
  fs.writeFileSync(path.join(d, 'hosts.txt'), '127.0.0.1\n127.0.0.2\n');
  const r = run(['scan', '--host-file', path.join(d, 'hosts.txt'), '--plugins', '001', '--out', path.join(d, 'out')], { NSA_ALLOW_ALL_HOSTS: '1' });
  assert.equal(r.status, 0, r.stderr.slice(-600));
});

test('(dg) a host file whose EVERY host is refused exits 2 and says nothing was scanned; each refusal stays an entry', (t) => {
  const d = tmp(t);
  fs.writeFileSync(path.join(d, 'hosts.txt'), '127.0.0.1\n169.254.169.254\nfd00:ec2::23\n');
  const r = run(['scan', '--host-file', path.join(d, 'hosts.txt'), '--plugins', '001', '--out', path.join(d, 'out')]);
  assert.equal(r.status, 2, r.stderr.slice(-800));
  assert.match(r.stderr, /^\[ERROR\] every host in the host file \(3\) was refused by the address guard: nothing was scanned$/m, r.stderr.slice(-800));
  for (const h of ['127.0.0.1', '169.254.169.254', 'fd00:ec2::23']) assert.ok(r.stdout.includes(`Scanning blocked address range is not allowed: ${h}`), h);
});
