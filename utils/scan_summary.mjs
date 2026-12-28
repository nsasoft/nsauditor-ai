/**
 * What a one-shot scan prints on a terminal in place of its full JSON: counts, what was not covered, and file names, with no verdict.
 * The findings are read from the files the scan wrote, through the shaping `report` and the scan history use, so the
 * three read the same rows. A row its check graded PASS is in the history's total; it is not a finding, so it is given
 * apart here. A count that could not be made is said to be missing, never printed as 0; nor is the count of a host that
 * gave no answer, or of a run in which no plugin finished: nothing was tested there.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { isCloudProviderHost } from './cloud_providers.mjs';
import { isCoverageGap, isNotCounted, resolveFindingQueue, shapeHostFindings } from './report_inputs.mjs';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const PLUGIN_STATUSES = [['ran', 'ran'], ['skipped', 'skipped'], ['timeout', 'timed out'], ['error', 'failed']];
// A host name, a plugin's reason or an error can carry text from the network: no control character reaches the terminal.
const shown = (v) => String(v ?? '').replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').trim();

/** Full JSON on stdout: whenever it is not a terminal (piped, redirected, a CI log), or when --json asks for it. */
export const printsFullJson = ({ json = false, isTTY = false } = {}) => json === true || isTTY !== true;

/** Findings by severity, the rows that could not be checked and what the scan says of the host; or null when the result file cannot be read. */
export async function countFindings(dir, host) {
  try {
    const raw = JSON.parse(await fsp.readFile(path.join(dir, 'scan_conclusion_raw.json'), 'utf8'));
    const rows = shapeHostFindings(host, raw, resolveFindingQueue(dir, raw));
    const bySeverity = Object.fromEntries([...SEVERITIES, 'ungraded'].map((s) => [s, 0]));
    const isPass = (f) => String(f.severity ?? '').toLowerCase() === 'pass';
    const recorded = rows.filter((f) => !isNotCounted(f));
    const counted = recorded.filter((f) => !isPass(f));
    for (const f of counted) {
      const s = String(f.severity ?? '').toLowerCase();
      bySeverity[SEVERITIES.includes(s) ? s : 'ungraded'] += 1;
    }
    const { host: seen, summary, cloudFindingsSummary: cloud } = raw.conclusion?.result ?? {};
    return { total: counted.length, passRows: recorded.length - counted.length, bySeverity, notChecked: rows.filter(isCoverageGap).length,
      notAssessed: rows.filter((f) => isNotCounted(f) && !isCoverageGap(f)).length, hostUp: seen?.up === true, hostSummary: summary, cloud };
  } catch {
    return null;
  }
}

function pluginLines(manifest) {
  if (!Array.isArray(manifest) || manifest.length === 0) return ['  Plugins: no record of which plugins ran'];
  const n = (s) => manifest.filter((p) => p?.status === s).length;
  const lines = [`  Plugins: ${PLUGIN_STATUSES.map(([s, label]) => `${n(s)} ${label}`).join(', ')}`];
  for (const p of manifest.filter((x) => x?.status === 'timeout' || x?.status === 'error')) {
    lines.push(`    ${shown(p.id)} ${shown(p.name)}: ${p.status === 'timeout' ? 'timed out' : 'failed'}`);
  }
  return lines;
}

// The scan's own line about the host. For a cloud account that answered, that line holds a second total and a list of
// risks, so only what it says about regions that were not scanned is kept; the findings line below holds the one total.
function hostLines(c, host) {
  const line = (label, text) => (text ? [`  ${label}: ${shown(text)}`] : []);
  if (!isCloudProviderHost(host)) return line('Host', c?.hostSummary);
  return c?.hostUp && c.cloud ? line('Coverage', c.cloud._incompleteCoverage?.text) : line('Account', c?.hostSummary);
}

function findingLines(c, host, manifest) {
  if (!c) return ['  Findings: not counted (the result file could not be read)'];
  const cloud = isCloudProviderHost(host);
  const noAnswer = cloud ? 'No plugin got a result from the cloud account' : 'The scan saw no evidence the host is up';
  const subject = cloud ? 'it' : 'the host';
  const parts = SEVERITIES.map((s) => `${c.bySeverity[s]} ${s}`);
  if (c.bySeverity.ungraded) parts.push(`${c.bySeverity.ungraded} with no severity`);
  const lines = [`  Findings: ${c.total} (${parts.join(', ')})`];
  if (c.total === 0 && !manifest?.some?.((p) => p?.status === 'ran')) {
    lines[0] = `  Findings: not counted (${manifest?.length ? 'no plugin ran to completion' : 'no record of which plugins ran'})`;
  } else if (c.total === 0 && !c.hostUp) {
    lines[0] = `  Findings: none recorded. ${noAnswer}, so this is not a result for ${subject}.`;
  } else if (!c.hostUp) {
    lines.push(`  ${noAnswer}, so this is not a full result for ${subject}.`);
  }
  if (c.passRows) lines.push(`  Checks that passed: ${c.passRows} (not findings; the total in the scan history includes them)`);
  if (c.notChecked) lines.push(`  Could not be checked: ${c.notChecked} item(s), listed in the reports as coverage gaps`);
  if (c.notAssessed) lines.push(`  Not assessed by this release: ${c.notAssessed} item(s), listed in the reports`);
  return lines;
}

/** The summary's lines for the outputs of one run. */
export async function scanSummaryLines(outputs) {
  const counts = await Promise.all(outputs.map((o) => (!o?.error && o?.ai_file_paths?.folder ? countFindings(o.ai_file_paths.folder, o.host) : null)));
  const failed = outputs.filter((o) => o?.error).length;
  const quiet = counts.filter((c) => c && !c.hostUp).length;
  const lines = ['', '=== Scan summary ===',
    `Hosts: ${outputs.length - failed - quiet} scanned, ${quiet ? `${quiet} with no answer, ` : ''}${failed} not scanned`];
  for (const [i, o] of outputs.entries()) {
    lines.push('', shown(o?.host));
    if (o?.error) { lines.push(`  Not scanned: ${shown(o.error)}`); continue; }
    lines.push(...hostLines(counts[i], o?.host));
    lines.push(...pluginLines(o?.pluginStatus));
    const dir = o?.ai_file_paths?.folder;
    lines.push(...findingLines(counts[i], o?.host, o?.pluginStatus));
    let files = [];
    try { files = fs.readdirSync(dir).sort(); } catch { /* said below */ }
    lines.push(files.length ? `  Files in ${shown(path.basename(dir))}: ${files.map(shown).join(', ')}` : '  Files: none could be listed');
  }
  lines.push('', 'For the full result as JSON on the terminal, add --json. Piped or redirected output is always that JSON.');
  return lines;
}
