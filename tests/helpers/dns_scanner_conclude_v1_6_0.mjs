// tests/helpers/dns_scanner_conclude_v1_6_0.mjs — GENERATED, do not edit: the DNS Scanner's concluder adapter exactly as
// Community 1.6.0 shipped it, copied by script from `git show v1.6.0:plugins/dns_scanner.mjs` (its `conclude` function,
// byte for byte). The "before" of the (ep) C1 drive in tests/dns_scanner_axfr_row_no_banner.test.mjs.
import { statusFrom } from '../../utils/conclusion_utils.mjs';

export async function conclude({ host, result }){
  const rows = Array.isArray(result?.data) ? result.data : [];
  const pick = rows.find(r => /version\.bind|example\.com/i.test(String(r?.probe_info||''))) || rows[0] || null;
  const port = Number(pick?.probe_port ?? 53);
  const info = pick?.probe_info || (result?.up ? 'DNS reply' : 'No DNS response');
  const banner = pick?.response_banner || null;
  // G2 (architect ruling v495): with no answer, no row here carries bytes the port sent, and the AXFR row's banner is this
  // plugin's own text (`axfrRes.info`: "ECONNREFUSED", "AXFR refused (rcode=N)") — a banner would read `open`, a UDP
  // measurement. So statusFrom gets no banner; the record keeps it for display.
  const status = result?.up ? 'open' : statusFrom({ info, banner: null });
  return [{
    port, protocol:'udp', service:'dns',
    program: result?.program || 'Unknown',
    version: result?.version || 'Unknown',
    status, info, banner,
    axfrAllowed: result?.axfrAllowed ?? null,
    axfrTested: result?.axfrTested ?? null,
    source: 'dns',
    evidence: rows,
    authoritative: true
  }];
}
