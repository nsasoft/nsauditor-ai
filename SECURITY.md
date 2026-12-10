# Security & Dependency Transparency — nsauditor-ai

NSAuditor AI Community Edition runs entirely on your infrastructure.

## A redirect from the AI provider's address — fixed in 1.4.1

Until 1.4.1 the Claude and OpenAI clients (Ollama included) followed a redirect from the address the scan sends the AI
request to. Driven on Node.js 24.24.0 with each client built as Community 1.4.0 builds it, against a redirect to another
origin: on a 307 or 308 the redirect target received the request itself, the scan data sent for the AI conclusion
included, from all three clients; on a 301, 302 or 303 it received a request without that data; the Claude provider's key
reached it in the `x-api-key` header on all five; the OpenAI and Ollama clients' key, sent in `Authorization`, did not.
Releases before 1.4.0 were not driven. From 1.4.1 every AI request is sent with `redirect: 'manual'`, so a redirect target
receives no request. If the address you point the AI provider at ever answered with a redirect to a host you do not
control, rotate the provider key and treat the scan data of those runs as disclosed to that host. Enterprise 2.4.0 accepts
Community 1.3.0, so an existing Enterprise install keeps its Community copy: upgrade Community yourself with
`npm i -g nsauditor-ai@1.4.1`. What was driven and what 1.4.1 does not cover are in the [CHANGELOG](./CHANGELOG.md).

## A redirect's user name and password in scan output — fixed in 1.2.1

Every Community release from 0.1.0 through 1.2.0 is affected. A scanned web server's redirect can carry a user name and
password in its `Location` header; those releases could write it to stdout, to the saved scan outputs the CHANGELOG
lists, to the request sent to your AI provider when AI analysis is on, and, measured on 1.2.0, to the result of the MCP
`scan_host` tool. Upgrade to 1.2.1, and rotate any credential a scanned host may have returned in a redirect, even if
only an AI assistant saw it. Enterprise 2.2.0 accepts Community 1.2.0, so an existing Enterprise install keeps it:
upgrade Community yourself with `npm i -g nsauditor-ai@1.2.1`. What was driven, where the userinfo went and what 1.2.1
does not cover are in the [CHANGELOG](./CHANGELOG.md).

## The Node.js runtime: 24.24.0 or newer

From Community 1.4.0 the supported runtime floor is **Node.js 24.24.0** (`engines.node >=24.24.0`), the security release
of 2026-12-09 (https://nodejs.org/en/blog/vulnerability/december-2026-security-releases). npm only warns on an older
runtime (`EBADENGINE`), so check `node --version`. For the 24.x line the advisory lists sixteen CVEs, the most severe
rated high:

- **CVE-2026-143941** (high): HTTP/2: use-after-free of an in-flight file read when a respondWithFD() stream is reset (remote crash)
- **CVE-2026-143942** (high): TLS clients who renegotiate to switch their client certificate leave authorized: true even if unauthorized
- **CVE-2026-143943** (high): Incomplete fix for CVE-2026-106072: a bracketed IPv6 literal skips IP SAN matching, so a DNS-name certificate authenticates an IPv6 endpoint
- **CVE-2026-143948** (high): crypto: PEM public key with Proc-Type/DEK-Info headers makes OpenSSL read a pass phrase from stdin/TTY, blocking the event loop
- **CVE-2026-143884** (medium): Http2Session::HasStreamsAbandonedByNghttp2 Session Hang & Error Bypasses
- **CVE-2026-143936** (medium): Http2Session OnStreamAfterWrite, Pull-Mode & ReadStart maxSessionMemory Bypasses
- **CVE-2026-144275** (medium): Potential Incomplete Remediation of CVE-2026-123871: Proxy Credential Disclosure in ERR_PROXY_INVALID_CONFIG
- **CVE-2026-143937** (medium): Node.js v26.13.1 PSK ticket crosses distinct per-TLSSocket authentication realms after CVE-2026-123872
- **CVE-2026-143938** (medium): ca: [] SNI context inherits the default mTLS CA
- **CVE-2026-143940** (medium): BindSessionsToServerName and CertCbDone mTLS Resumption & SNI CRL Revocation Bypasses
- **CVE-2026-144276** (medium): Incomplete fix for CVE-2026-58040: the per-request checkServerIdentity reuse exemption is skipped for http.request() with an https.Agent
- **CVE-2026-144277** (medium): TLS session wrap binds claimed servername after CSI failure; secure resume skips hostname verification
- **CVE-2026-143947** (medium): Node.js TLS external session cache resumes mTLS identities across SNI trust policies
- **CVE-2026-143949** (medium): net.Server blockList silently dropped on Worker transfer leads to inbound authorization bypass
- **CVE-2026-144283** (medium): An https or http2 server that refuses a client with socket.destroy() in a 'secureConnection' listener still runs that client's request handler
- **CVE-2026-123873** (low): Permission Model Bypass: v8.setHeapSnapshotNearHeapLimit() Writes Heap Snapshots Outside --allow-fs-write

What each of them reaches in NSAuditor code was not assessed for this release: the raise moves the floor to the release
the advisory names as fixed on the 24.x line. The assessment below was made against the November 2026 advisory and was
not repeated on 24.24.0.

The same advisory states that the release also updates llhttp, OpenSSL, undici and zstd on the 24.x line "to address
public vulnerabilities" and names no CVE for them; what those updates reach in NSAuditor code was not assessed for this
release either.

From Community 1.2.0 until 1.4.0 the supported runtime floor was **Node.js 24.22.3** (`engines.node >=24.22.3`), the security release
of 2026-11-10 (https://nodejs.org/en/blog/vulnerability/november-2026-security-releases); 24.22.2 (2026-10-27) was
not a security release. npm only warns on an older runtime (`EBADENGINE`), so check `node --version`. What we assessed
against that advisory, measured 2026-11-11:

- **Proxy credentials at startup.** With `NODE_USE_ENV_PROXY=1`, a malformed proxy URL stops Node.js before any NSAuditor
  code runs, and Node.js prints the URL, password included, on stderr. On 24.22.3 every malformed `HTTPS_PROXY` /
  `https_proxy` value we tried still prints it; for `HTTP_PROXY` / `http_proxy`, 24.22.3 redacts three of the four shapes we
  tried, where 24.22.1 redacted none. The raise does not close this: keep credentials out of proxy URLs, or keep that
  process's stderr out of shared logs. A well-formed proxy URL that fails when the request runs is printed without its
  credentials, and the webhook and drift-notification redactors strip them as well.
- **Proxy schemes.** `NODE_USE_ENV_PROXY` honours `http://` and `https://` proxy URLs. A `socks5://` URL is ignored and the
  request goes direct, with no error (measured on 24.22.1 and 24.22.3). Use an HTTP(S) proxy where egress must pass one.
- **Child processes.** Two shipped paths in this package keep a child process's stderr: the host check's `ping` error and
  the SYN scan's `nmap` error land in `scan_conclusion_raw.json`. Neither is a Node.js process; driven under
  `NODE_USE_ENV_PROXY=1` with a password in every proxy variable, their output carried none.
- **Servers.** No shipped code in the Enterprise, Community or agent-skill packages creates an HTTP/2 or TLS server (their
  own `.mjs`/`.js`/`.cjs` outside tests and `node_modules` were searched for `createServer`, `createSecureServer`, `http2`,
  `addContext` and `SNICallback`). Dependencies under `node_modules` were not searched, and the HTTP/2 client that the
  gRPC-based Google Cloud SDKs use was not assessed against the advisory's peer-frame issues: there we rely on the 24.22.3
  runtime itself.
- **TLS session reuse.** No `https.Agent` or TLS session is shared across certificate-verification policies in shipped
  Community code: each TLS probe opens its own connection.

From Community 1.1.0 until 1.2.0 the supported runtime floor was **Node.js 24.22.1** (`engines.node >=24.22.1`), the security release of 2026-10-21
(https://nodejs.org/en/blog/vulnerability/october-2026-security-releases): of the ten CVEs that advisory lists, eight
name the 24.x line, four of them high. One of them, CVE-2026-111497 (a Brotli decoder out-of-bounds write), is
reachable from a scanned host: the web-application detector, the UPnP device-description fetch and plugin 050 read
response bodies through Node's `fetch`, which decodes `content-encoding: br` itself. Reachable is not exploited; the
trigger conditions are the advisory's. npm only warns on an older runtime (`EBADENGINE`), so check `node --version`.

## Known `npm audit` notices

| Advisory | Where | Status |
|---|---|---|
| GHSA-p7fg-763f-g4gf (`@anthropic-ai/sdk` Filesystem Memory Tool permissions) | `@anthropic-ai/sdk` | **Resolved in 0.1.86** — bumped to ^0.100.0, above the affected 0.79.0–0.91.0 range. The Memory Tool is never used (we call `messages.create` only). |
| GHSA-mrhx-c7xc-m3w5 (`zod` < 4.6.6, memory exhaustion validating oversized constrained collections) | `openai` (optional peer) and the MCP SDK → `zod` | **Resolved for every install shape in 1.1.1.** Community 1.1.1 moves the OpenAI client to `openai` 7, whose optional `zod` peer is `^3.25 \|\| ^4.0`, so the direct `zod ^4.6.6` satisfies it everywhere. This package imports `zod` nowhere; of its two commands only `nsauditor-ai-mcp` imports the MCP SDK, the module here that loads `zod`.<br>- **What 1.1.0 left open (measured 2026-10-28).** It resolved `npm install -g`, a source checkout and the air-gap carrier, but a project that listed `nsauditor-ai@1.1.0` as a dependency, and `npx`, still got `zod` 3.25.76 (four copies) beside 4.6.7, because `openai@4`'s optional peer was `^3.23.8`.<br>- **What 1.1.1 holds.** The same project on 1.1.1 holds one `zod`, 4.6.7, and so does Enterprise installed beside it at one root with no `overrides`.<br>- **The `overrides.zod` is retired.** This package's lockfile is identical without it. |
| GHSA-27r3-jxmh-p828 (`body-parser` >= 2.0.0 < 2.4.0, denial of service on trailing bytes after compressed data) | the MCP SDK → `express` → `body-parser` (the lockfile, which the air-gap carrier installs) | **Resolved in 1.1.0** — the lockfile resolves `body-parser` 2.4.0. A fresh install already resolved 2.4.0. |
| `node-domexception@1.0.0` (deprecation notice, not a CVE) | `openai@4` → `formdata-node@4` → `node-domexception` | **Resolved in 1.1.1** — `openai` 7 does not depend on `formdata-node`, and a project depending on Community 1.1.1 holds no `node-domexception` (measured 2026-10-28). The Ollama and OpenAI paths were driven end to end on `openai` 7 against the live providers before the release. Enterprise's Google Cloud SDKs bring their own copy; Enterprise's `SECURITY.md` covers it. |

The abandoned `wappalyzer-core` (via `simple-wappalyzer`) was replaced by an in-house
zero-dependency fingerprinter in 0.1.86. The direct `uuid` dependency was dropped in
favor of the native `crypto.randomUUID()`.

Report security issues: security@nsasoft.us
