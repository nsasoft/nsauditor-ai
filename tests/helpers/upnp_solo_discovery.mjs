// G91 (EE RULINGS-v504 1, RULINGS-v505 1): a SOLO 028 run's details.discovery, asserted PRESENT and deep-equal to
// { shared: false, joinedAfterMs: 0, startedAt } with startedAt ISO inside [t0, t1] taken around the call; then that one
// key is deleted, so the caller's original exact assertion runs on the rest as written. Four sites use it: G89's L0
// (tests/upnp_scanner_loop_failure.test.mjs) and tests/upnp_scanner_waist.test.mjs :200, :267, :362. A run that returned
// before any discovery (non-local) carries no key and is not passed here.
import assert from 'node:assert/strict';

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function dropSoloDiscovery(r, t0, t1) {
  assert.ok(r?.details && Object.hasOwn(r.details, 'discovery'), 'details.discovery is present');
  const { startedAt } = r.details.discovery;
  assert.match(String(startedAt), ISO, 'startedAt is ISO');
  assert.ok(Date.parse(startedAt) >= t0 && Date.parse(startedAt) <= t1, 'startedAt inside the call');
  assert.deepEqual(r.details.discovery, { shared: false, joinedAfterMs: 0, startedAt });
  delete r.details.discovery;
  return r;
}
