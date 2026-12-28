/**
 * What a one-shot scan prints on a terminal in place of its full JSON: counts and file names, with no verdict.
 * The findings are read from the files the scan wrote, through the shaping `report` and the scan history use, so the
 * three count alike. A count that could not be made is said to be missing, never printed as 0.
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { isCoverageGap, isNotCounted, resolveFindingQueue, shapeHostFindings } from './report_inputs.mjs';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const PLUGIN_STATUSES = [['ran', 'ran'], ['skipped', 'skipped'], ['timeout', 'timed out'], ['error', 'failed']];
// A host name, a plugin's reason or an error can carry text from the network: no control character reaches the terminal.
const shown = (v) => String(v ?? '').replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').trim();

/** Full JSON on stdout: whenever it is not a terminal (piped, redirected, a CI log), or when --json asks for it. */
export const printsFullJson = ({ json = false, isTTY = false } = {}) => json === true || isTTY !== true;

/** Findings by severity and the rows that could not be checked, or null when the result file cannot be read. */
export async function countFindings(dir, host) {
  try {
    const raw = JSON.parse(await fsp.readFile(path.join(dir, 'scan_conclusion_raw.json'), 'utf8'));
    const rows = shapeHostFindings(host, raw, resolveFindingQueue(dir, raw));
    const bySeverity = Object.fromEntries([...SEVERITIES, 'ungraded'].map((s) => [s, 0]));
    const counted = rows.filter((f) => !isNotCounted(f));
    for (const f of counted) {
      const s = String(f.severity ?? '').toLowerCase();
      bySeverity[SEVERITIES.includes(s) ? s : 'ungraded'] += 1;
    }
    return { total: counted.length, bySeverity, notChecked: rows.filter(isCoverageGap).length };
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

function findingLines(c) {
  if (!c) return ['  Findings: not counted (the result file could not be read)'];
  const parts = SEVERITIES.map((s) => `${c.bySeverity[s]} ${s}`);
  if (c.bySeverity.ungraded) parts.push(`${c.bySeverity.ungraded} with no severity`);
  const lines = [`  Findings: ${c.total} (${parts.join(', ')})`];
  if (c.notChecked) lines.push(`  Could not be checked: ${c.notChecked} item(s), listed in the reports as coverage gaps`);
  return lines;
}

/** The summary's lines for the outputs of one run. */
export async function scanSummaryLines(outputs) {
  const failed = outputs.filter((o) => o?.error);
  const lines = ['', '=== Scan summary ===', `Hosts: ${outputs.length - failed.length} scanned, ${failed.length} not scanned`];
  for (const o of outputs) {
    lines.push('', shown(o?.host));
    if (o?.error) { lines.push(`  Not scanned: ${shown(o.error)}`); continue; }
    lines.push(...pluginLines(o?.pluginStatus));
    const dir = o?.ai_file_paths?.folder;
    lines.push(...findingLines(dir ? await countFindings(dir, o.host) : null));
    let files = [];
    try { files = fs.readdirSync(dir).sort(); } catch { /* said below */ }
    lines.push(files.length ? `  Files in ${shown(path.basename(dir))}: ${files.map(shown).join(', ')}` : '  Files: none could be listed');
  }
  lines.push('', 'For the full result as JSON on the terminal, add --json. Piped or redirected output is always that JSON.');
  return lines;
}
