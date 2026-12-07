// utils/transport_labels.mjs
// THE ONE TRANSPORT TABLE: which protocol labels are a UDP transport. Moved out of utils/scan_delta.mjs (nit (c), architect
// verdicts v494/v495) so the concluder's sink (`normalizeService`, conclusion_utils.mjs, G1) reads it without loading the
// delta module; scan_delta.mjs re-exports these same objects, so every name Enterprise imports from there is unchanged.
// What decides "UDP" is a finding's or record's `protocol`, which is an APPLICATION LABEL, not a transport (the concluder
// takes it from `probe_protocol || result.protocol || 'tcp'`), so the decision is this table.
//
// ⚠️ THE TABLE IS DERIVED, NOT HAND-LISTED: its keys are held in equality with every protocol label the shipped
// producers WRITE — CE's plugins and utils here (`tests/udp_transport_label_census.test.mjs`), and Enterprise's
// plugins, agents and engine on its side — so a label outside it is unreachable through the shipped path, and the
// runtime default for an unknown label (not UDP, today's verdict) is a default nothing exercises. `dns` is classed
// UDP because that is the SAFE direction, and its cost is STATED: a TCP-53 row labelled `dns` — a zone transfer (AXFR)
// finding, which is TCP — OVER-REFUSES (it reads not-comparable where a closed TCP/53 would have been a measured fix),
// while a UDP DNS row labelled TCP would read RESOLVED on a closed TCP/53. 060 writes port-53 rows under both `udp`
// and `dns`, so the choice is live, not theoretical. `other` is a label with no port-bearing transport (ICMP, ARP, the
// concluder's meta labels, which it filters out of the service set before any producer reads them).
export const TRANSPORT_OF_LABEL = Object.freeze({
  udp: 'udp', mdns: 'udp', dnssd: 'udp', llmnr: 'udp', upnp: 'udp', dns: 'udp',
  tcp: 'tcp', 'tcp-ack': 'tcp', http: 'tcp', https: 'tcp', tr069: 'tcp',
  icmp: 'other', 'icmp-timestamp': 'other', arp: 'other', 'os-detector': 'other', assessment: 'other', api: 'other',
});
export const UDP_TRANSPORT_LABELS = Object.freeze(Object.keys(TRANSPORT_OF_LABEL).filter((l) => TRANSPORT_OF_LABEL[l] === 'udp'));
/** Is this protocol label a UDP transport? Case-insensitive; anything not a string, or not in the table, is not. */
export const isUdpTransport = (label) => typeof label === 'string' && TRANSPORT_OF_LABEL[label.toLowerCase()] === 'udp';
