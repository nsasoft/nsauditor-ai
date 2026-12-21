// tests/helpers/resolver_follows_dns_stubs.mjs
// ─────────────────────────────────────────────────────────────────────────────
// Community 1.8.2 (board (nw), route (a)): plugin 060 asks a `dns.promises.Resolver` of its OWN for its record lookups,
// bounded by DNS_AUDIT_TIMEOUT_MS, instead of the module-level functions. The legs written before it answer 060's questions
// by replacing those module-level functions (`dnsP.resolveTxt = …`), and some swap them in the middle of a leg.
//
// Importing this file makes every Resolver's lookup methods call the module-level function of the same name AT CALL TIME,
// so each such stub keeps answering — whichever resolver asks, and whenever the leg swapped it. What it does NOT stand
// in for: the resolver's own c-ares timeout, tries, servers and cancel stay real but go unused here, and the bound that
// cuts a slow lookup is 060's own timer, which still runs. tests/dns_posture_bounded_lookups.test.mjs does NOT import this
// file: it drives the real resolver against a real DNS server on loopback.
//
// NOTHING LEAVES THE MACHINE: a lookup whose module-level function no leg replaced is REFUSED (code ENOSTUB, which 060
// records as not measured, a gap a leg sees), never passed to the machine's own resolver. Enterprise's copy of this
// bridge refuses the same way.
// ─────────────────────────────────────────────────────────────────────────────
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const dnsP = require('node:dns').promises;

const LOOKUPS = ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname', 'resolveMx', 'resolveNaptr',
  'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTlsa', 'resolveTxt', 'reverse'];

for (const k of LOOKUPS) {
  if (typeof dnsP.Resolver.prototype[k] !== 'function') continue; // a method this Node does not have
  const unstubbed = dnsP[k]; // the module's own function, bound to the machine's resolver
  dnsP.Resolver.prototype[k] = function bridgedToModuleFunction(...args) {
    if (dnsP[k] === unstubbed) {
      return Promise.reject(Object.assign(new Error(`resolver_follows_dns_stubs: ${k}(${args[0]}) has no stub`), { code: 'ENOSTUB' }));
    }
    return dnsP[k](...args);
  };
}
