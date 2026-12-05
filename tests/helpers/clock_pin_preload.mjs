// A PRELOAD FOR A SPAWNED CLI (`node --import <this> --import … cli.mjs …`): the child's clock starts at NSA_TEST_CLOCK_AT.
// The offset to that instant is taken ONCE, at load, so the child's clock still advances from there. Only the no-argument
// reads move — `new Date()`, `Date()` and `Date.now()`; a Date built from a value, Date.parse and Date.UTC are the real ones,
// and every Date is still an instance of the real Date.prototype. Load it FIRST, before any other --import, so nothing reads
// the real clock before it. A missing or unparseable value throws at load: a pin that silently did nothing would run the
// leg on the real clock while claiming not to (tests/clock_pin_preload.test.mjs drives both).
// Used by tests/dns_posture_dnssec_cli.test.mjs L8 (board N285): the Community prune (cli.mjs:3729) deletes a run record
// 7 days after it started, so the committed baseline needs its after-scan at a fixed distance from it, not at "now".
// A `.mjs` under tests/helpers/, never `*.test.mjs`: the suite glob does not run it.
const raw = process.env.NSA_TEST_CLOCK_AT;
const at = Date.parse(raw ?? '');
if (!Number.isFinite(at)) {
  throw new Error(`clock_pin_preload: NSA_TEST_CLOCK_AT must be an ISO instant, got ${JSON.stringify(raw ?? null)}`);
}
const RealDate = globalThis.Date;
const offset = at - RealDate.now();
function PinnedDate(...args) {
  if (new.target === undefined) return new RealDate(RealDate.now() + offset).toString(); // Date() called as a function
  const d = args.length === 0 ? new RealDate(RealDate.now() + offset) : new RealDate(...args);
  if (new.target !== PinnedDate) Object.setPrototypeOf(d, new.target.prototype); // `class X extends Date`
  return d;
}
PinnedDate.prototype = RealDate.prototype;
Object.setPrototypeOf(PinnedDate, RealDate); // Date.parse, Date.UTC
PinnedDate.now = () => RealDate.now() + offset;
Object.defineProperty(RealDate.prototype, 'constructor', { value: PinnedDate, writable: true, configurable: true });
globalThis.Date = PinnedDate;
