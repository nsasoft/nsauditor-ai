/**
 * What `feed import` and `feed sync` print about KEV/EPSS, from Enterprise's result (Enterprise N241, boards (kq), (ks)).
 *
 * D-95.3 holds where it applies: a file placed where no scan reads it is unusable unless the operator is told the env
 * lines to set, so `--extras-dir` still prints them. Since Enterprise reads `<store>/exploit/` by default, `feed sync`
 * and a carrier import with no `--extras-dir` place the files there and return a note instead of env lines; printing
 * "set these" over a `null` would tell the operator to set nothing. An Enterprise that predates the note returns its
 * env lines, which are printed as before.
 *
 * Each returns the lines to print (the first an empty spacer line), or none.
 */
export function importExtrasLines(out) {
  if (out?.extrasPlaced?.length && out.envLines) {
    return ['', `placed ${out.extrasPlaced.map((p) => p.kind).join(' + ')} — set these before scanning:`, out.envLines];
  }
  return out?.extrasNote ? ['', out.extrasNote] : [];
}

export function syncExploitLines(out) {
  if (out?.exploitNote) return ['', out.exploitNote];
  if (out?.envLines) return ['', 'KEV / EPSS placed — set these before scanning:', out.envLines];
  return [];
}
