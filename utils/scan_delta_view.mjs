// `report --since` — baseline SELECTION and the operator-facing delta view.
//
// ⚠️ THE BASELINE SELECTION IS ITSELF A CLAIM, which is why this module names it rather than
// silently diffing against it. If the selected run was narrow — a `--plugins` subset, one host,
// an interrupted run — the delta is practically a wall of NOT-COMPARABLE, and an operator who
// meets that twice stops reading the feature. So the baseline's id, timestamp and scope are
// printed BEFORE any verdict. An analysis agent's or the CVE mapper's row whose input plugin a
// `--plugins` subset dropped is refused too, from Enterprise 1.3.0 (the narrowed run records it);
// against a run made before EE 1.3.0 it reads resolved or new — see AGENT_SCOPE_FROM_TIER.
//
// ⚠️ AND REFUSING IS NOT STONEWALLING. When the selected baseline cannot support a verdict, this
// says which earlier records exist and which of them are chain-verified — but it NEVER
// auto-falls-back to one. Falling back silently changes the SUBJECT of the comparison, which is
// the single thing the delta engine exists not to do.
import { listRunRecords, readRunRecord } from './run_record.mjs';
import { verifyRunChain, predecessorOf, buildRunRecordDigestIndex } from './run_chain.mjs';
import { buildScanDelta, SCAN_DELTA_SCHEMA, CURRENT_UNCHAINED, CURRENT_CHAIN_LINK_BROKEN, CORRECTED_MESSAGES_NOT_READ, cmpVersion } from './scan_delta.mjs';
import { rewordedTextOf } from './finding_identity.mjs';
import { loadRun } from './report_inputs.mjs';

// ⚠️ WRITTEN, NOT REQUESTED — AND BOTH WHEN THEY DIFFER (board C5). This counted
// `hostsRequested`, while the bucketing in `scan_delta.mjs` counts `hostsWritten`: G4's rule is
// that scope is what a run WROTE, and it reached the verdicts without reaching the sentence that
// EXPLAINS them. An interrupted baseline therefore printed `scope 2 host(s)` directly above
// `host-not-scanned: host 10.0.0.9 was not scanned in the other run` — the line whose whole job
// is to make that row make sense was the line that made it look like a bug. Same shape as G8,
// where a per-row basis contradicted the limits block on the same page.
//
// Naming the gap rather than just correcting the number, because `1 of 2` is the fact an
// operator needs: the baseline did not finish, which is why rows below are not comparable.
const scopeOf = (rec) => {
  const written = (rec?.hostsWritten ?? []).length;
  const requested = (rec?.hostsRequested ?? []).length;
  const plugins = (rec?.pluginsRequested ?? []).join(', ') || 'none recorded';
  const hosts = (requested && requested !== written)
    ? `${written} of ${requested} host(s) written`
    : `${written} host(s)`;
  return `${hosts} · plugins ${plugins}`;
};

/** `prior` = the record immediately before the current one; otherwise an explicit runId. */
export async function resolveBaseline(outRoot, currentRunId, since, records = null) {
  // `records` lets a caller that already has the list share it; omitting it reads them, so no
  // caller is obliged to know. Same shape as `verifyRunChain`'s `linkIndex`.
  const all = records ?? await listRunRecords(outRoot);   // newest startedAt first
  if (since === 'prior') {
    // ⚠️ THE SAME ORDERING THE CHAIN USES, and previously it was not. `all[i + 1]` is a POSITION
    // in a list whose sort key is `startedAt` — and `localeCompare` returns 0 for two records
    // that share one, so ties fell through to `Array.prototype.sort`'s stability, i.e. to readdir
    // order, i.e. to the filename. The chain picked by filename too, but by a DIFFERENT filename
    // rule, so the two could name different records for the same run. One ordering now, keyed on
    // the record's contents, with ties broken deterministically.
    // ⚠️ AND IT DOES NOT REQUIRE THE PREDECESSOR TO BE SEALED, unlike the chain. Skipping an
    // unsealed record would compare against an OLDER run without saying so — the subject
    // substitution this command refuses — while comparing against an unsealed baseline merely
    // earns the disclosed `baseline-unchained` limit. Disclose, never substitute.
    const cur = all.find((r) => r?.runId === currentRunId);
    return predecessorOf(all, cur?.startedAt ?? all[0]?.startedAt) ?? null;
  }
  return all.find((r) => r?.runId === since) ?? null;
}

// ⚠️ TWO KINDS OF EXIT 2, AND THE ARTIFACT IS WHAT DISTINGUISHES THEM (board C9).
//   WITH a delta    — the requested COMPARISON was refused. The report still renders, and the
//                     client artifact carries the refusal and NO verdict rows.
//   WITHOUT a delta — the REQUEST or the RUN ITSELF was refused. There is nothing honest to
//                     render at all, so nothing is written and any pre-existing `--out` file is
//                     NAMED as stale by the caller rather than left to pass as this run's output.
// Could-not-measure stays loud either way: the exit is 2, never 0.
const refusedComparison = (out, err, reason, detail) => ({
  code: 2, out, err,
  delta: { schema: SCAN_DELTA_SCHEMA, comparable: false, refusal: { reason, detail },
    newFindings: [], resolved: [], unchanged: [], changed: [], notComparable: [],
    baselineIntegrity: null, currentIntegrity: null, limits: [detail] },
});

// True when the installed Enterprise lists every message corrected between two runs: it holds a list, and it is no older than
// either run (a run a newer Enterprise wrote can hold a correction this list does not know). Runs of one version, and runs
// with no Enterprise, have no corrected message between them.
const correctedMessagesRead = (ee, versions) => cmpVersion(...versions) === 0
  || (rewordedTextOf(ee) !== null && typeof ee.EE_VERSION === 'string' && versions.every((v) => cmpVersion(v, ee.EE_VERSION) <= 0));

/** `ee`: the installed Enterprise module, or null. `model` was loaded with the same `rewordedTextOf(ee)` list. */
export async function buildSinceView({ outRoot, model, since, allowPartial, tier, ee = null }) {
  const out = [];
  const err = [];
  // Hashed ONCE for this whole invocation and shared with every `verifyRunChain` below. Without
  // it each call rescans and rehashes every record in the out root, and the two alternatives
  // loops call it once per record — N passes over N files, on the refusal path.
  const linkIndex = await buildRunRecordDigestIndex(outRoot);
  // Read ONCE too. Three call sites each read every record in the out root — `resolveBaseline`
  // and both alternatives loops — so the record list was walked three times per invocation on
  // top of the per-call hashing.
  const records = await listRunRecords(outRoot);
  const baseRec = await resolveBaseline(outRoot, model.runId, since, records);
  if (!baseRec) {
    err.push(`[report] --since ${since}: no such run record in ${outRoot}. `
      + 'Refusing rather than comparing against an arbitrary run.');
    return { code: 2, out, err };
  }

  // Name it FIRST — before verifying it, before any verdict. A refusal about a named baseline is
  // actionable; a refusal about an unnamed one is not.
  out.push(`[report] baseline: runId ${baseRec.runId} · started ${baseRec.startedAt} · scope ${scopeOf(baseRec)}`);

  const chain = await verifyRunChain(outRoot, baseRec.runId, { linkIndex });
  if (chain.status === 'chain-broken' || chain.status === 'chain-unreadable') {
    // ⚠️ THE DECLARED CODE TRAVELS WITH THE PROSE. This refusal used to name only
    // `chain.status`, so the vocabulary an operator could grep for (`baseline-chain-broken`,
    // `baseline-integrity-unmeasurable`) appeared NOWHERE on any surface, while `buildScanDelta`
    // carried both codes in branches this refusal made unreachable. Two names for one event, and
    // the declared one was the unreachable one — found by the outcome census.
    err.push(`[report] REFUSED: ${chain.status === 'chain-broken' ? 'baseline-chain-broken' : 'baseline-integrity-unmeasurable'}`
      + ` — the baseline is ${chain.status}: ${chain.reason}. `
      + 'No finding can be called resolved against a baseline that may have been altered.');
    const others = records
      .filter((r) => r?.runId && r.runId !== baseRec.runId && r.runId !== model.runId);
    if (others.length) {
      err.push('[report] earlier records you can name explicitly with `--since <runId>`:');
      for (const r of others) {
        const v = await verifyRunChain(outRoot, r.runId, { linkIndex });
        err.push(`[report]   ${r.runId} · ${r.startedAt} · ${v.status}`);
      }
      err.push('[report] NOT falling back automatically: choosing a different baseline changes the '
        + 'subject of the comparison, and that is the operator\'s decision to make, not this command\'s.');
    }
    // The BASELINE is untrustworthy; this run is fine. That is a refused COMPARISON, so the
    // client still gets an artifact — one that names the refusal and no finding.
    return refusedComparison(out, err,
      chain.status === 'chain-broken' ? 'baseline-chain-broken' : 'baseline-integrity-unmeasurable',
      `the baseline is ${chain.status}: ${chain.reason}. No finding can be called resolved against `
      + 'a baseline that may have been altered.');
  }

  // ⚠️ THE CURRENT RECORD'S LINK, WHICH WAS COMPUTED AND NEVER READ. `verifyRunChain` works out
  // whether this run's `prevDigest` still names bytes that exist; this view read `status` alone.
  // Delete the middle of three chained records and `prior` quietly resolved to the survivor — the
  // silent substitution this module's own header says it never makes, and the verdict that
  // vanished with the deleted record is the one the operator was relying on.
  //
  // ⚠️ SCOPED TO `prior`, DELIBERATELY, AND NARROWER THAN THE PRESCRIPTION. Under `prior` a broken
  // link CHANGED THE SUBJECT: the command picked a baseline other than the one it names. Under an
  // explicit `--since <runId>` the operator chose the subject, so nothing was substituted, and
  // refusing there would turn ordinary housekeeping — deleting old records — into a blanket
  // refusal. That is the accuse-honest-evidence direction. Refuse the substitution; DISCLOSE the
  // integrity fact.
  const curChain = await verifyRunChain(outRoot, model.runId, { linkIndex });
  // ⚠️ THE CURRENT RUN IS JUST AS ALTERABLE AS THE BASELINE, and only the baseline was verified.
  // `report --run <older> --since <even-older>` is a legitimate invocation — both records are
  // historical — and an edited CURRENT findings file produced `new` and `resolved` rows with no
  // mention of it. The refusal NAMES the side, because "the run is chain-broken" sends an operator
  // to whichever file they assume, and the point of naming a subject is that they check the right
  // one. Same two fatal statuses as the baseline: an altered current run cannot support a `new`
  // row any more than an altered baseline supports a `resolved` one.
  if (curChain.status === 'chain-broken' || curChain.status === 'chain-unreadable') {
    err.push(`[report] REFUSED: the CURRENT run ${model.runId} is ${curChain.status} — ${curChain.reason}. `
      + 'No finding can be called new or resolved when the run being REPORTED may have been altered.');
    return { code: 2, out, err };
  }
  // ⚠️ COLLECTED, NOT PRINTED. These are facts about the RUNS that the engine cannot derive — it
  // is deliberately filesystem-free — so the view supplies them. Pushing them to `out` alone would
  // put them on STDOUT ONLY: read by the operator, who knows what the tool does, and absent from
  // the HTML read by the person being billed. That is the stdout-only shape this lane already
  // retired once, for the not-comparable count. They go into `delta.limits`, which renders into
  // the client artifact AND is echoed to stdout by the limits loop below.
  const viewLimits = [];
  if (curChain.status === 'chain-absent') {
    viewLimits.push(CURRENT_UNCHAINED);
  }
  if (curChain.linkBroken) {
    if (since === 'prior') {
      err.push('[report] REFUSED: this run\'s record names a predecessor whose bytes no longer exist, '
        + `so \`--since prior\` would compare against ${baseRec.runId}, which is NOT that predecessor. `
        + 'Silently changing the subject of the comparison is the one thing this command does not do.');
      const others = records
        .filter((r) => r?.runId && r.runId !== model.runId);
      if (others.length) {
        err.push('[report] records you can name explicitly with `--since <runId>`:');
        for (const r of others) {
          const v = await verifyRunChain(outRoot, r.runId, { linkIndex });
          err.push(`[report]   ${r.runId} · ${r.startedAt} · ${v.status}`);
        }
      }
      return { code: 2, out, err };
    }
    viewLimits.push(CURRENT_CHAIN_LINK_BROKEN);
  }

  const loadedBase = await loadRun(outRoot, { runId: baseRec.runId, allowPartial: !!allowPartial },
    { tier, reworded: rewordedTextOf(ee) });
  if (!loadedBase.ok) {
    err.push(`[report] REFUSED: baseline-unloadable — the baseline run could not be loaded: ${loadedBase.message}`);
    return refusedComparison(out, err, 'baseline-unloadable',
      `the baseline run ${baseRec.runId} could not be loaded: ${loadedBase.message}`);
  }

  const currentRec = await readRunRecord(outRoot, model.runId);
  if (!correctedMessagesRead(ee, [baseRec.eeVersion, currentRec?.eeVersion])) viewLimits.push(CORRECTED_MESSAGES_NOT_READ);
  // ⚠️ `pluginStatus` TRAVELS WITH EACH SIDE, and its ABSENCE is a different fact from an empty
  // one. The loader has always carried it (`model.plugins.byHost`); this view passed only
  // `findings`, so the engine could not tell a plugin that RAN from one that ERRORED on the host
  // and could not tell "no gaps" from "no oracle". Both read as clean, which is the fail-open
  // direction: a finding whose plugin crashed read as REMEDIATED in the client's report.
  const delta = buildScanDelta({
    baseline: { record: baseRec, findings: loadedBase.model.findings, integrity: chain.status,
      pluginStatus: loadedBase.model.plugins.byHost },
    current: { record: currentRec, findings: model.findings, pluginStatus: model.plugins.byHost,
      integrity: curChain.status },
  });

  if (!delta.comparable) {
    err.push(`[report] REFUSED: ${delta.refusal.reason} — ${delta.refusal.detail}`);
    // ⚠️ THE DELTA TRAVELS WITH THE REFUSAL. It was dropped here, which is what made
    // `executive_report.mjs`'s `delta-refused` block unreachable through every shipped path.
    return { code: 2, out, err, delta };
  }
  delta.limits.push(...viewLimits);

  out.push(`[report] delta vs ${baseRec.runId}: ${delta.newFindings.length} new · `
    + `${delta.resolved.length} resolved · ${delta.changed.length} changed · `
    + `${delta.notComparable.length} not-comparable · ${delta.unchanged.length} unchanged`);
  for (const f of delta.changed) out.push(`[report]   CHANGED  ${f.title}${f.resource ? ` (${f.resource})` : ''} — ${f.from} → ${f.to}`);
  // ⚠️ NOT-COMPARABLE IS PRINTED WITH ITS REASON, EVERY TIME. A count alone re-creates the defect
  // this engine exists to prevent: the reader assumes the rest were comparable.
  for (const f of delta.notComparable) {
    out.push(`[report]   NOT COMPARABLE (${f.direction})  ${f.title}${f.resource ? ` (${f.resource})` : ''} — ${f.reason}: ${f.detail}`);
  }
  // C2: ONE count line for the os-family-read statements, no rows (the page lists them).
  const osB = delta.coverage?.osFamilyStatementsInBaseline ?? [];
  const osC = delta.coverage?.osFamilyStatementsInCurrent ?? [];
  if (osB.length + osC.length > 0) {
    out.push(`[report]   CHECKS NOT RUN on an operating-system reading (unverified): ${osB.length} in the baseline run · ${osC.length} in this run`);
  }
  for (const l of delta.limits) out.push(`[report]   LIMIT: ${l}`);
  return { code: 0, out, err, delta };
}
