// utils/cpe.mjs
// CPE 2.3 string generator for known service programs.
// Each vendor is the one NVD files the product's CVEs under today, not the historical one: a CPE on a vendor NVD
// has left matches almost nothing, and an empty answer reads as no known CVEs (tests/cpe_vendor_matches_nvd.test.mjs).

// `alsoFiledAs`: the other names NVD files the SAME software under (a product rename, a former vendor, a split vendor).
// The lookup queries the primary name and every one of these and merges the answers by CVE id: nginx 1.24.0 returns
// 2 CVEs under f5:nginx and 28 more under f5:nginx_open_source (measured 2026-12-16). The lists, and what is NOT the
// same software, are declared in tests/cpe_vendor_matches_nvd.test.mjs.
const n = (vendor, product) => ({ vendor, product });
const IIS = { vendor: 'microsoft', product: 'internet_information_services', alsoFiledAs: [n('microsoft', 'internet_information_server')] };
const BIND = { vendor: 'isc', product: 'bind' };

export const CPE_MAP = {
  'nginx':        { vendor: 'f5',          product: 'nginx', alsoFiledAs: [n('f5', 'nginx_open_source'), n('nginx', 'nginx')] },
  'openssh':      { vendor: 'openbsd',     product: 'openssh' },
  'apache':       { vendor: 'apache',      product: 'http_server' },
  'proftpd':      { vendor: 'proftpd',     product: 'proftpd', alsoFiledAs: [n('proftpd_project', 'proftpd')] },
  'pure-ftpd':    { vendor: 'pureftpd',    product: 'pure-ftpd', alsoFiledAs: [n('pureftpd', 'pureftpd')] },
  'bftpd':        { vendor: 'bftpd_project', product: 'bftpd',
                    alsoFiledAs: [n('bftpd', 'bftpd'), n('max-wilhelm_bruker', 'bftpd'), n('jesse_smith', 'bftpd')] },
  'isc bind':     BIND,
  'bind':         BIND,
  'microsoft-iis': IIS,
  'iis':          IIS,
  'lighttpd':     { vendor: 'lighttpd',    product: 'lighttpd' },
  'tomcat':       { vendor: 'apache',      product: 'tomcat' },
  'mysql':        { vendor: 'oracle',      product: 'mysql',
                    alsoFiledAs: [n('oracle', 'mysql_server'), n('mysql', 'mysql'), n('mysql', 'community_server'),
                      n('mysql', 'mysql_server'), n('mysql', 'mysql_community_server'), n('mysql', 'mysql_enterprise_server')] },
  'postgresql':   { vendor: 'postgresql',  product: 'postgresql' },
  'mongodb':      { vendor: 'mongodb',     product: 'mongodb' },
  'redis':        { vendor: 'redis',       product: 'redis', alsoFiledAs: [n('redislabs', 'redis')] },
  'opensearch':   { vendor: 'amazon',      product: 'opensearch' },
  'elasticsearch':{ vendor: 'elastic',     product: 'elasticsearch', alsoFiledAs: [n('elasticsearch', 'elasticsearch')] },
  'vsftpd':       { vendor: 'vsftpd_project', product: 'vsftpd', alsoFiledAs: [n('beasts', 'vsftpd')] },
  'dropbear':     { vendor: 'dropbear_ssh_project', product: 'dropbear_ssh' },
  'exim':         { vendor: 'exim',        product: 'exim', alsoFiledAs: [n('university_of_cambridge', 'exim')] },
  'postfix':      { vendor: 'postfix',     product: 'postfix', alsoFiledAs: [n('wietse_venema', 'postfix')] },
  'dovecot':      { vendor: 'dovecot',     product: 'dovecot', alsoFiledAs: [n('timo_sirainen', 'dovecot'), n('open-xchange', 'dovecot')] },
  'openssl':      { vendor: 'openssl',     product: 'openssl' },
  'dnsmasq':      { vendor: 'thekelleys', product: 'dnsmasq', alsoFiledAs: [n('dnsmasq', 'dnsmasq'), n('the_kelleys', 'dnsmasq')] },
  'unbound':      { vendor: 'nlnetlabs',  product: 'unbound', alsoFiledAs: [n('unbound', 'unbound')] },
  'net-snmp':     { vendor: 'net-snmp',   product: 'net-snmp' },
  'samba':        { vendor: 'samba',       product: 'samba' },
};

/**
 * Escape special characters in a CPE 2.3 component value.
 * Colons, backslashes, asterisks, and question marks must be escaped.
 */
export function escapeCpeComponent(s) {
  return String(s).replace(/([:\\*?])/g, '\\$1');
}

/**
 * Split a version string like "8.2p1" into { version, update }.
 * Handles dash/underscore separators (e.g. "9.0-rc1", "2.4.57-2").
 * If no update suffix is found, update defaults to '*'.
 */
export function parseVersion(versionString) {
  if (!versionString) return { version: '*', update: '*' };

  // Match version (digits and dots) followed by optional separator and update suffix.
  // Supports: "8.2p1", "9.0-rc1", "2.4.57-2", "1.25.0_beta"
  const m = versionString.match(/^(\d[\d.]*)(?:[-_]([a-zA-Z0-9]\w*)|([a-zA-Z]\w*))?$/);
  if (!m) return { version: versionString, update: '*' };

  return {
    version: m[1],
    update: m[2] || m[3] || '*',
  };
}

// The probes' word for a version they did not read. A CPE built on it named no real version, and a local CVE store read
// it as EVERY version: a bare "Server: nginx" gave 42 CVE ids (Enterprise 2.8.0, measured 2026-12-17). The set is the
// one tests/cpe_unread_version_placeholder.test.mjs derives from the plugins' fallbacks; a null or empty version is not
// in it and keeps the `*` version below.
const UNREAD_VERSION = new Set(['Unknown']);

/**
 * Generate a CPE 2.3 formatted string for a known program/version.
 * Returns null when the program is not in CPE_MAP, or when the version is a probe's placeholder for an unread one.
 */
export function generateCpe(program, version) {
  if (!program) return null;
  if (UNREAD_VERSION.has(version)) return null;

  const key = String(program).toLowerCase();
  // An own key only: CPE_MAP['constructor'] is Object, and built cpe:2.3:a:undefined:undefined:… for that program name.
  if (!Object.hasOwn(CPE_MAP, key)) return null;
  const entry = CPE_MAP[key];

  const { version: ver, update } = parseVersion(version || null);

  const safeVer = ver === '*' ? '*' : escapeCpeComponent(ver);
  const safeUpd = update === '*' ? '*' : escapeCpeComponent(update);
  return `cpe:2.3:a:${entry.vendor}:${entry.product}:${safeVer}:${safeUpd}:*:*:*:*:*:*`;
}
