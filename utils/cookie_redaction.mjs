// utils/cookie_redaction.mjs
// A scanned service's Set-Cookie VALUE is that service's secret (a session token); its NAME fingerprints a framework
// (PHPSESSID, JSESSIONID). A Location header's query string can carry an SSO ticket or an OAuth code the same way.
// 1.3.0 (the audit seat's ruling (A), at BOTH seams): the HTTP probe redacts them when it builds its banner, and the AI
// redactor redacts any Set-Cookie value it meets, so the AI path holds even where a producer does not.

export const REDACTED = '<redacted>';

// One Set-Cookie header value may carry several cookies joined with ", " (fetch merges them) — split only where the next
// chunk starts a new `name=`, so a ", " inside an Expires date is not a boundary.
const COOKIES = /,\s*(?=[^=;,\s]+=)/;
// In free text a Set-Cookie line ends at CR, LF, or a literal backslash-r / backslash-n (the webapp detector joins its
// banner lines with those two-character sequences).
const SET_COOKIE_LINE = /(set-cookie:[ \t]*)((?:(?!\r|\n|\\r|\\n).)*)/gi;

/** One Set-Cookie header value: every cookie's VALUE redacted; its name and attributes (Path, HttpOnly, Expires) kept. */
export function redactSetCookie(value) {
  return String(value).split(COOKIES).map((c) => c.replace(/^(\s*[^=;\s]+)=[^;]*/, `$1=${REDACTED}`)).join(', ');
}

/** What a Location becomes when either page cannot parse it, or its userinfo cannot be placed in its bytes: never the bytes. */
export const UNREADABLE_LOCATION = '<unreadable location>';
const CREDENTIALS = '<credentials>';
// The placeholder as a parser stores it in `username` (percent-encoded), so the check below never DECODES what a scanned
// host wrote: decodeURIComponent throws on a malformed sequence such as `%ZZ`.
const PLACEHOLDER_USERNAME = new URL(`http://${CREDENTIALS}@h.invalid/`).username;
// A Location is resolved as a client resolves it, against the page it came from, so a network-path reference
// (`//user:pass@host/`) and the backslash spelling (`http:\\user:pass@host/`) are read as the credentials they are (1.2.1,
// EE board B289). That page is http or https, and the reading depends on which: `http:user:pass@host/` (or one slash, or
// one backslash) is a PATH under an http page and CREDENTIALS under an https one. So the value is read under both
// (VERDICT-v480 F1).
const PAGES = ['http://base.invalid/', 'https://base.invalid/'];
const parseUnder = (v) => PAGES.map((page) => { try { return new URL(v, page); } catch { return null; } });
const hasUserinfo = (u) => u.username !== '' || u.password !== '';
// Where a parser found the userinfo, in the bytes: an optional scheme, any run of `/` and `\`, then everything up to the
// LAST `@` before the authority ends at `/`, `\`, `?` or `#`.
const USERINFO = /^([A-Za-z][A-Za-z0-9+.-]*:)?([\\/]*)[^\\/?#]*@/;

/** The value with its userinfo replaced by <credentials>; null when either page cannot parse it or the replacement cannot be proven. */
function withoutUserinfo(v) {
  const before = parseUnder(v);
  // Either page, not both: `https:user:pass@[bad/` does not parse under an http page and is a path under an https one, so a
  // rule keyed on both pages kept those bytes while the receipt scrub calls them credentials (VERDICT-v481 C1). A value a
  // client cannot resolve under one of its two pages is not written at all.
  if (before.some((u) => u === null)) return null;
  if (!before.some(hasUserinfo)) return v;
  const m = USERINFO.exec(v);
  if (!m) return null;
  const out = `${m[1] ?? ''}${m[2]}${CREDENTIALS}@${v.slice(m[0].length)}`;
  const after = parseUnder(out);
  // Kept only when, under EACH page, the output parses where the value parsed, on the same host, and reads the placeholder
  // alone exactly where the value read userinfo: anything else means the bytes and a parse disagree about where the
  // userinfo was, and the value is not written at all. Of these clauses only `every` has a fixture that reaches it alone
  // (MISPLACED in the test); for the null compare, the host, the password and the no-userinfo page no such input is known
  // (VERDICT-v482 probe-e on this code: 2,000,000 generated values, 0 differences). Not finding one is not proof that none
  // exists, so they stay.
  const agrees = before.every((u, i) => {
    const o = after[i];
    if (o === null) return false;
    if (o.host !== u.host) return false;
    return hasUserinfo(u) ? o.username === PLACEHOLDER_USERNAME && o.password === '' : !hasUserinfo(o);
  });
  return agrees ? out : null;
}

/**
 * A Location header without its userinfo, its query string and its fragment — the userinfo is a credential and the query
 * can carry one. A value either page cannot parse, or whose userinfo cannot be placed exactly, becomes UNREADABLE_LOCATION.
 */
export function redactLocation(value) {
  const v = withoutUserinfo(String(value));
  if (v === null) return UNREADABLE_LOCATION;
  const i = v.search(/[?#]/);
  if (i < 0) return v;
  return v[i] === '?' ? `${v.slice(0, i)}?${REDACTED}` : v.slice(0, i);
}

/** Free text (a banner, an evidence row): every `set-cookie:` line's cookie values redacted. */
export function redactSetCookieLines(text) {
  return String(text).replace(SET_COOKIE_LINE, (_, head, value) => head + redactSetCookie(value));
}

/** Every UNREDACTED `name=value` a Set-Cookie line carries anywhere in a structure — the census helper. */
export function setCookieValues(x) {
  const found = [];
  const visit = (v) => {
    if (typeof v === 'string') {
      for (const m of v.matchAll(SET_COOKIE_LINE)) {
        for (const c of m[2].split(COOKIES)) {
          const kv = /^\s*([^=;\s]+)=([^;]*)/.exec(c);
          if (kv && kv[2].trim() !== REDACTED) found.push(`${kv[1]}=${kv[2].trim()}`);
        }
      }
    } else if (Array.isArray(v)) v.forEach(visit);
    else if (v && typeof v === 'object') Object.values(v).forEach(visit);
  };
  visit(x);
  return found;
}
