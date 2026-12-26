/**
 * What `feed import` and `feed sync` print, from Enterprise's result.
 *
 * KEV/EPSS, from Enterprise's result (Enterprise N241, boards (kq), (ks)).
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

/** [name, n] pairs as "name: n, name: n". */
const counts = (pairs) => pairs.map(([k, n]) => `${k}: ${n}`).join(', ');

/**
 * What `feed import` prints about the records it left out. NVD lists many CVEs with no product data (CPE), and a lookup by
 * CPE can never return one, so the line says that a scan will not report them. Enterprise 2.12.0 and newer returns
 * `skippedNoCpeByYear` ({ <year published>: { <NVD status>: n } }); an older one returns the total alone.
 */
export function importSkipLines(out) {
  const parts = [];
  if (out?.skippedRejected) parts.push(`${out.skippedRejected} withdrawn by NVD (Rejected)`);
  if (out?.skippedNoCpe) parts.push(`${out.skippedNoCpe} with no CPE match data`);
  if (out?.skippedMalformed) parts.push(`${out.skippedMalformed} malformed (no CVE id)`);
  if (parts.length === 0) return [];
  const lines = [`  skipped breakdown: ${parts.join(', ')}`];
  if (out.skippedNoCpe) {
    const years = Object.entries(out.skippedNoCpeByYear ?? {});
    if (years.length) {
      const byStatus = {};
      for (const [, s] of years) for (const [k, n] of Object.entries(s)) byStatus[k] = (byStatus[k] ?? 0) + n;
      const total = (s) => Object.values(s).reduce((a, n) => a + n, 0);
      lines.push(`  no CPE match data, by year published: ${counts(years.map(([y, s]) => [y, total(s)]))}`);
      lines.push(`  no CPE match data, by NVD status: ${counts(Object.entries(byStatus).sort((a, b) => b[1] - a[1]))}`);
    }
    const one = out.skippedNoCpe === 1;
    lines.push(`  NVD lists ${out.skippedNoCpe} CVE record${one ? '' : 's'} without product data (CPE), so ${one ? 'it' : 'they'} `
      + `cannot be matched: a scan reports no CVE from ${one ? 'it' : 'them'}, even for a product ${one ? 'it affects' : 'they affect'}.`);
  }
  if (out.skippedMalformed) {
    lines.push('  ⚠️ Malformed records are NOT expected: re-download the feed and check its checksum.');
  }
  return lines;
}
