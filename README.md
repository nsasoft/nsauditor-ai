# NSAuditor AI

**Security Intelligence Without Data Exposure.**

A modular, AI-assisted network security audit platform that scans, understands, prioritizes, and tracks vulnerabilities — without ever requiring your data to leave your infrastructure.

[![npm](https://img.shields.io/npm/v/nsauditor-ai.svg)](https://www.npmjs.com/package/nsauditor-ai)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js 24.24.0+](https://img.shields.io/badge/node-24.24.0%2B-green.svg)](https://nodejs.org)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen.svg)](#tests)

---

NSAuditor AI is the open-source core of a privacy-first security intelligence platform built by [Nsasoft US LLC](https://www.nsauditor.com/ai/). It orchestrates 27 specialized scanning plugins against target hosts, fuses their results through an intelligent concluder, and optionally produces AI-powered vulnerability reports — all running entirely on your machine.

**Zero Data Exfiltration by design — and stated precisely.** We never see your scan data: no customer data is collected, transmitted, or stored by Nsasoft US LLC, and the product has no telemetry or phone-home endpoint. Scanning, analysis, license verification and report generation all run on your machine. Two clarifications that matter operationally: AI enrichment is **opt-in** and uses your own API keys (point it at a local Ollama and nothing leaves the host), while **CVE correlation queries NIST's public NVD API by default** — set `NSAUDITOR_OFFLINE_ONLY=1` with a local NVD store to make it fully local, which reports an explicit coverage gap in the scan instead of a silent clean (from Enterprise 1.3.0 that gap fails, as an evidence gap, the compliance controls the CVE rows map to).

## What's New

**Latest: CE 1.6.0 + Enterprise 2.6.0 — *the executive report and `report --since` read the findings a service check records on the service row; a `TLS_SCANNER_VERSIONS` name the runtime refuses no longer hides the host's TLS, and a weak TLS version is compared only where both scans measured it; the Port Scanner's refused ports passed to later plugins (`ctx.tcpClosed`) and `grc push --allow-unsigned`; an MCP tool list over 32 KB now raises its Critical finding, a port that refused Ping Checker's fallback no longer reads open, and the MCP Scanner is bounded in time; paired with Enterprise 2.6.0*.**
The executive report and `report --since` now list and count the findings a service check records as a flag on the
service row (an MCP finding, a dangerous HTTP method, anonymous FTP, an SMB null session, a DNS zone transfer, an SNMP
default community, weak SSH algorithms, weak TLS protocols or ciphers, a self-signed or expired certificate), at the grade
`--fail-on` and SARIF read; through 1.5.0 they were in neither, so the severity chart could read CRITICAL 0 over a Critical
MCP finding. SSLv2 and SSLv3 grade High, graded and not detected: Node's TLS cannot offer either. The TLS Scanner (011)
reports a `TLS_SCANNER_VERSIONS` name Node's TLS refuses (SSLv2, SSLv3, a misspelt name) as not probed and probes the
others, where through 1.5.0 one such name dropped its result for every TLS port; `report --since` compares a weak TLS
protocol finding only where both scans offered its version and got an answer, so a version a later scan left out, or got
no answer for, reads not comparable, never fixed, and on a port that refused in TLS every version offered (no handshake
completed) the certificate and cipher findings read not comparable too; between two runs saved by Community 1.5.0 or
earlier, which record no versions, a version left out still reads fixed. An MCP `tools/list` answer over 32 KB now raises the anonymous tool
list finding (Critical), a false clean through 1.5.0; the MCP Scanner (070) is bounded in time; a port that refused Ping
Checker's fallback connection no longer enters the open-port set; the Port Scanner's refused ports reach later plugins as
`ctx.tcpClosed`; and `grc push --allow-unsigned` pushes a folder with no pack signature, which Enterprise 2.6.0
otherwise refuses when neither `--public-key` nor `--registry` is given.
Install both: `npm install -g nsauditor-ai @nsasoft/nsauditor-ai-ee`. Enterprise 2.6.0 still accepts Community 1.3.0 or newer (`nsauditor-ai >= 1.3.0`), but
`--allow-unsigned`, the Zero Trust refused-port reading, the Ping Checker fix and Enterprise's hold on a weak TLS
version a later scan did not measure are Community 1.6.0's: with Community 1.5.0, an unsigned folder cannot be pushed,
and MTTR counts such a version closed, as Enterprise 2.5.0 did. The supported runtime is still Node.js 24.24.0 or newer.
Plugin count UNCHANGED at 27 Community + 29 Enterprise; every coverage matrix UNCHANGED. The [CHANGELOG](./CHANGELOG.md)
has this release's entries and what each does not cover.
Two limits from Enterprise 1.3.0 still hold in the Pro delta and Enterprise MTTR: a scan made before Enterprise 1.3.0
could not record a plugin left out of it, so in a comparison with one an agent's row that scan lacks is not refused;
and a scan that discovered ports with the Nmap plugin (024) alone records no port oracle, so an analysis agent's or the
CVE mapper's row on a port it did not measure can read RESOLVED and count as closed in MTTR, and the control it failed
can read PASS — include the port scanner (003).

**Prior: CE 1.5.0 + Enterprise 2.5.0 — *`grc push`: push a saved evidence folder from a connected machine; paired with Enterprise 2.5.0*.**
`nsauditor-ai grc push --provider <vanta|drata|secureframe> --from <saved folder> [--out <dir>] [--frameworks <fw,fw>]
[--registry <path> | --public-key <pem>]` forwards to Enterprise 2.5.0, which checks the folder before any request and
pushes it to Vanta, Drata or Secureframe, so a scan made on an isolated machine can reach a GRC platform from a connected
one. The token stays `COMPLIANCE_GRC_TOKEN` in the environment, never a flag. Community passes the flags and the
capabilities it resolved and reads no file itself; it exits 2 naming the package when Enterprise is absent or older than
2.5.0. With no key given, an unsigned folder is still pushed, on sidecars that show corruption, not authorship. Drata
ignores the idempotency key, so a second push from the same folder creates duplicate records in Drata. The connectors are
early access and not validated against live tenants. Install both: `npm install -g nsauditor-ai @nsasoft/nsauditor-ai-ee`.
Enterprise 2.5.0 still accepts Community 1.3.0 or newer (`nsauditor-ai >= 1.3.0`), but only Community 1.5.0 has the `grc`
command. The supported runtime is still Node.js 24.24.0 or newer. Plugin count UNCHANGED at 27 Community + 29 Enterprise;
every coverage matrix UNCHANGED. What the push checks, and what it does not cover, is in the Enterprise CHANGELOG; the
[CHANGELOG](./CHANGELOG.md) has this release's entry.

**Prior: CE 1.4.1 + Enterprise 2.4.0 — *security fix: a redirect from the AI provider's address is no longer followed, so the redirect target no longer receives the scan data sent for the AI conclusion or the Claude key; a failure to connect to the AI provider is reported as one, not as the AI timeout, and is retried once*.**
⚠️ **A Community-only release: Enterprise stays 2.4.0** and still accepts Community 1.3.0 or newer (`nsauditor-ai >= 1.3.0`),
so an existing Enterprise install keeps the Community copy it has. Upgrade Community yourself:
`npm install -g nsauditor-ai@1.4.1`. The supported runtime is still Node.js 24.24.0 or newer, as in 1.4.0.
⚠️ **The AI provider's redirects are no longer followed.** If the provider base URL redirects (for example, an Ollama
server that moves `http` to `https`), set it to the final URL (`OLLAMA_BASE_URL` for Ollama); the failure notice says so.
The Claude and OpenAI clients now send through the scan's own sender, which sets `redirect: 'manual'` on every request,
like every other `fetch` this package ships. Until now each client followed a redirect with its own `fetch`. Driven on
Node.js 24.24.0 with each client built as 1.4.0 builds it, against a redirect to another origin: on a 307 or 308 that
origin received the request itself, the scan data sent for the AI conclusion included, from the Claude, Ollama and OpenAI
clients, and the Claude key reached it on every redirect code; the OpenAI and Ollama key did not. Through 1.4.1 the redirect target receives no
request. If the address ever redirected to a host you do not control, rotate the provider key and treat the scan data of
those runs as disclosed to that host. When the scan could not connect to
the provider, the Anthropic SDK said "Request timed out.", and the failure notice said the AI timeout had run out and
advised a longer `NSA_AI_TIMEOUT_MS`, which could be the value already in force. The notice and the end-of-scan line now
follow what the scan observed: a failure to connect names the network error, the seconds it took and the attempts, says
that a longer timeout will not help, and is retried once (no request reached the provider, so a retry cannot send it
twice). Node's fetch waits at most 300 s for the provider to start its reply, so an `NSA_AI_TIMEOUT_MS` above 300000
does not lengthen that wait; the notice says so. `scan_response_ai_error.json` adds `failureKind`, `windowFired`,
`elapsedMs`, `timeoutMs`, `attempts` and `cause`. The connect-failure handling was driven with the Claude provider and
with Ollama through the OpenAI client; the OpenAI cloud provider was not driven for it. Plugin count UNCHANGED at 27 Community + 29 Enterprise; every coverage
matrix UNCHANGED. What else changed, and what each change does not cover, is in the [CHANGELOG](./CHANGELOG.md).
Two limits from Enterprise 1.3.0 still hold in the Pro delta and Enterprise MTTR: a scan made before Enterprise 1.3.0
could not record a plugin left out of it, so in a comparison with one an agent's row that scan lacks is not refused;
and a scan that discovered ports with the Nmap plugin (024) alone records no port oracle, so an analysis agent's or the
CVE mapper's row on a port it did not measure can read RESOLVED and count as closed in MTTR, and the control it failed
can read PASS — include the port scanner (003).

**Prior: CE 1.4.0 + Enterprise 2.4.0 — *a service whose banner contains "closed" keeps its program, version and CVE findings; a UDP `closed` record is not read as a measurement; a Zero Trust row that depends on a port the later scan could not read is not reported as fixed or as new*.**
⚠️ **Enterprise 2.4.0 still accepts Community 1.3.0, but three of its changes need Community 1.4.0.** The peer floor stays
`nsauditor-ai >= 1.3.0`, so an existing Enterprise install keeps 1.3.0. With 1.3.0, a Zero Trust finding whose deciding
port was not measured, a service whose banner contains "closed", and a UDP `closed` record read as before, without any
warning. Upgrade both in one command: `npm install -g nsauditor-ai @nsasoft/nsauditor-ai-ee`.
⚠️ **Install Node.js 24.24.0 or newer before upgrading.** The supported runtime is Node.js 24.24.0 or newer
(`engines.node >=24.24.0`, since 1.4.0: the December 2026 Node.js security release for the 24 line); npm only warns on
an older runtime, so check `node --version`.
A banner is never read as a negative: a port that sent one reads `open`, and a port reads `closed` or `filtered` only from
the probe's own error text when it got no answer, matched as whole words, or from nmap's own port state. Driven on an FTP
server that identified itself as ProFTPD 1.3.5 and whose banner read "220 ProFTPD 1.3.5 Server ready. Closed to the
public.": port 21 stayed open, but the service lost its name and version, and Enterprise's CVE check wrote no row for it.
A UDP service record never reads `closed`; it reads `unknown` (not measured). No probe in this release records a UDP port
closed from a real negative, so nothing measured is lost. `report --since` and Enterprise's MTTR no longer read a UDP
`closed` record as a measurement in any scan, earlier releases' included. `report --since` reads the ports Enterprise's
Zero Trust Assessment judged on each finding (`portBasis`), and holds such a finding NOT COMPARABLE (`port-not-measured`)
when a port that decides it was open in one scan and not measured in the other. `utils/scan_delta.mjs` exports
`portBasisOf`. When an earlier release's scan read such a service as Unknown and this release's scan identifies it, its
CVE findings read NOT COMPARABLE, not NEW. Plugin count UNCHANGED at 27 Community + 29 Enterprise; every coverage matrix
UNCHANGED. What else changed, and what each change does not cover, is in the [CHANGELOG](./CHANGELOG.md).

**Prior: CE 1.3.0 + Enterprise 2.3.0 — *the four names Enterprise 2.3.0 reads; plugins read the OS label the report keeps; DNSSEC measured; a check not run on the host's OS family is reported neither as fixed nor as new*.**
⚠️ **Enterprise 2.3.0 requires Community 1.3.0** (`nsauditor-ai >= 1.3.0`): Community's `utils/scan_delta.mjs` now exports
four names Enterprise 2.3.0 reads, and no earlier Community release exports them. npm does not enforce that floor, and
below it Enterprise refuses to load, with one stderr line per process that carries `EE_CE_BELOW_FLOOR` and names the directory of the
Community copy found and the fix (measured for Enterprise 2.3.0 beside Community 1.2.1 and 1.2.0). Upgrade both in one command: `npm install -g nsauditor-ai @nsasoft/nsauditor-ai-ee`.
Plugins that read the scan's operating-system label while the scan runs now read the label the report keeps, not the
first one returned. The DNS security audit (060) now measures DNSSEC. Reports list every coverage gap without counting a
gap-only row as a finding, and the executive report lists scope statements per host instead of counting them, so after
upgrading a lower INFO count is not a remediation: subtract those rows from the earlier report's INFO count before
comparing. `report --since` reports a check a plugin did not run, because the scan read the host's operating system as a
family the check is not written for, neither as fixed nor as new. Plugin count UNCHANGED at 27 Community + 29 Enterprise;
every coverage matrix UNCHANGED. What else changed, and what each change does not cover, is in the [CHANGELOG](./CHANGELOG.md).
Two limits from Enterprise 1.3.0 still hold in the Pro delta and Enterprise MTTR: a scan made before Enterprise 1.3.0
could not record a plugin left out of it, so in a comparison with one an agent's row that scan lacks is not refused;
and a scan that discovered ports with the Nmap plugin (024) alone records no port oracle, so an analysis agent's or the
CVE mapper's row on a port it did not measure can read RESOLVED and count as closed in MTTR, and the control it failed
can read PASS — include the port scanner (003).

For the full per-release history — every prior cycle, in detail — see [CHANGELOG.md](./CHANGELOG.md). This README keeps only the current release headline.

## What It Does

```
Scan → Analyze → Prioritize → Track → Act
```

- **27 scanner plugins** probe networks across ICMP, TCP, UDP, HTTP, TLS, SNMP, DNS, SMB, RPC, mDNS, UPnP, WS-Discovery, MCP (Model Context Protocol), and more
- **Smart result fusion** — the Result Concluder merges all plugin outputs into a normalized view with OS detection, service fingerprinting, and evidence linking
- **Structured finding format** — all findings use a common schema with category, severity, evidence, and remediation — enabling consistent SARIF export and MCP integration
- **AI-powered analysis** — send redacted scan results to OpenAI, Claude or a local Ollama model (your keys, your choice) for vulnerability assessments and remediation guidance
- **Risk-scored prioritization (Pro/Enterprise)** — findings carry a composite risk score: CVSS/10 × a status weight, plus a 15% uplift for findings carrying an initial-access MITRE technique, capped at 1.0. Every finding the scanner emits is `UNVERIFIED`, so the weight is 0.6 for all of them (CVSS 9.8 → 0.59; with T1190 → 0.68; no CVSS → 0.30). The `VERIFIED` (1.0) and `FALSE_POSITIVE` (0.0) weights are unreachable in the shipped product: those status values are reserved, no shipped code or registered MCP tool sets them, and the re-probe engine that would have is withdrawn and not planned. Enterprise adds an operator suppression workflow for compliance findings (accepted-risk / false-positive with expiry): the compliance report shows a suppressed finding as suppressed, naming its approver and rationale, and an expired suppression no longer applies
- **Continuous monitoring (CTEM)** — watch mode rescans on a schedule, compares each host with the previous cycle and alerts a host whose scan changed and that carries a finding at or above `--alert-severity`
- **MCP integration** — expose scanning tools to AI assistants like Claude Code via Model Context Protocol
- **CI/CD ready** — SARIF output with `--fail-on` severity gating for pipeline integration

## Editions

NSAuditor AI comes in three tiers. **Community** is free and open source (MIT): no licence key, no restrictions, no telemetry. **Pro** ($470/year) and **Enterprise** (from $2,000/year, up to 5 seats) unlock with a licence key from one private package. Pro adds CVE matching and exploit-first triage. Enterprise adds cloud auditors, compliance evidence for eight frameworks, and air-gapped delivery as a dependency-complete offline installation tarball, distributed restricted.

**→ [What Pro and Enterprise add](./docs/editions.md)** — the long-form comparison behind the table below.

### Feature comparison

| | Community (Free) | Pro ($470/yr) | Enterprise ($2k+/yr) |
|---|:---:|:---:|:---:|
| **Network scanning** | | | |
| 27 scanner plugins (SSH, HTTP, TLS, DNS, SMB, RPC, mDNS, etc.) | ✅ | ✅ | ✅ |
| AI analysis (OpenAI, Claude, Ollama — your keys) | ✅ basic | ✅ enriched | ✅ enriched |
| Structured findings + SARIF + CSV export | ✅ | ✅ | ✅ |
| CTEM watch mode | ✅ basic | ✅ advanced | ✅ advanced |
| MITRE ATT&CK technique mapping — every scan maps the detected services to technique ids, linked in the report | ✅ | ✅ | ✅ |
| **Pro features** | | | |
| CVE matching + per-finding MITRE ATT&CK annotations (`evidence.mitre`) | — | ✅ | ✅ |
| Risk scoring + prioritization | — | ✅ | ✅ |
| Exploit intelligence — **CISA KEV** + **FIRST EPSS** joined onto the CVE matches, exploit-first ordering (a KEV-listed MEDIUM outranks an unexploited CRITICAL); stores are operator-populated — no feed data ships | — | ✅ | ✅ |
| Parallel analysis agents | — | ✅ | ✅ |
| **Client reporting** — `report --format executive` renders a completed run as a self-contained, print-ready HTML report with optional cover-page branding (`--brand`); `--format jira` writes a Jira-importer CSV. ⚠️ The Jira import mapping is done in Jira and has **not been verified against a live Jira instance**. | — | ✅ | ✅ |
| **Enterprise — cloud scanning** | | | |
| 29 enterprise plugins — 28 cloud (AWS / Azure / GCP) + 1 network-scan zero-trust check | — | — | ✅ |
| Zero Trust assessment | — | — | ✅ |
| **Enterprise — compliance (8 frameworks)** | | | |
| SOC 2 (AICPA TSC 2017) — 10 covered + 4 partial controls | — | — | ✅ |
| HIPAA Security Rule §164.312 — no BAA with Nsasoft required | — | — | ✅ |
| NIST CSF 2.0 Core — Subcategory-level mapping (106 of 107 Subcategories) | — | — | ✅ |
| PCI DSS v4.0.1 — Sub-requirement-level mapping for QSA RoC | — | — | ✅ |
| ISO/IEC 27001:2022 — per-Annex-A-code mapping + SoA discipline (93 Annex A controls) | — | — | ✅ |
| CIS Critical Security Controls v8 — per-Safeguard mapping + IG-cumulative discipline (153 Safeguards / 18 Controls) | — | — | ✅ |
| **GDPR Article 32 (Security of Processing)** — Art. 32 infrastructure substrate (4 covered + 5 partial + 2 OOS / 11 sub-measure units); **not GDPR compliance** · Art. 83(4) lower fine tier | — | — | ✅ |
| **NIST SP 800-171 Rev 2** — evidence substrate for **CMMC Level 2 preparation**; all 110 Rev 2 requirements enumerated (2 covered + 49 partial + 59 OOS). **Not a certification, not a FedRAMP authorization, no MET/NOT MET verdict, no SPRS score** | — | — | ✅ |
| Multi-framework `--compliance soc2,hipaa,nist-csf,pci-dss,iso-27001,cis-v8,gdpr,nist-800-171` from one scan | — | — | ✅ |
| **Enterprise — auditor-grade evidence** | | | |
| Evidence packs with SHA-256 chain-of-custody (RFC 3161 timestamps opt-in via `NSAUDITOR_TSA_URL`, exercised against a live TSA on both the npm path and the `:0.33.0` container image; retained images `:0.32.11` and earlier carry no `openssl`) | — | — | ✅ |
| Suppression workflow with approver identity verification (Ed25519 SIGNING reachable 0.35.0, proven 0.36.0, verified per approver holding **key material**) | — | — | ✅ |
| **Ed25519 evidence-pack signing** — `compliance sign-pack` signs the chain-of-custody envelope at an approval station with an **operator-held** key, so the scanning fleet stays keyless and authorship is relative to your own key custody, never a vendor attestation. `compliance verify-pack` establishes authorship from that operator-held key and re-hashes every artifact the envelope names, covering one framework envelope and the artifacts it enumerates — not the pack, not the directory. Verifiable offline with `openssl` alone. | — | — | ✅ |
| Chain-of-custody manifests | — | — | ✅ |
| SLA / MTTR tracking + compensating controls | — | — | ✅ |
| Recurring-scan attestation (Type II operating-effectiveness) | — | — | ✅ |
| WORM POSTURE VALIDATION on your own buckets (S3 Object Lock — SEC 17a-4 / FINRA 4511 substrate). The engine WRITING into the immutable store is built, **not reachable** | — | — | ✅ |
| **Enterprise — integration + deployment** | | | |
| GRC connectors — Vanta + Drata + Secureframe push (scan-time, opt-in, early access; live-tenant validation not yet complete) | — | — | ✅ |
| Tabletop simulation + SIEM correlation — built, **not reachable** (no caller) | — | — | 🚧 |
| Air-gapped **operation** once installed — offline licence validation (local ES256, no callback, every tier) and offline CVE matching under `NSAUDITOR_OFFLINE_ONLY=1`, which is the **Pro** intelligence engine. The `feed bundle` / `feed import` hand-carry pipeline (EE 0.37.0) moves the NVD feeds **you downloaded**; it needs the Enterprise **package** installed but is not licence-gated, so a Pro licensee can run it. | — | ✅ | ✅ |
| Restricted air-gapped **DELIVERY** — the dependency-complete offline installation tarball, install script and checksums (EE 0.37.0), distributed **restricted**, amd64 only. No container image bundle ships and arm64 images remain WITHDRAWN. | — | — | ✅ |

**This repository is the Community Edition** — fully functional, MIT-licensed, no restrictions, no telemetry. Pro and Enterprise features ship via the [`@nsasoft/nsauditor-ai-ee`](https://www.nsauditor.com/ai/pricing) package and install alongside the CE binary once licensed.

→ **[Get Pro or Enterprise →](https://www.nsauditor.com/ai/pricing/)**

---

### Prefer to buy through AWS Marketplace?

Enterprise Edition is also available as an **[AWS Marketplace container listing](https://aws.amazon.com/marketplace/pp?sku=etar8knc8dx7bshizrrnnjbzi)** — same product, same local ES256 license key, billed through your AWS account (consolidated billing / EDP drawdown, procurement-friendly; custom Enterprise terms via AWS Private Offers). *The listing is public. If it doesn't resolve in your AWS region or account, [contact us](https://www.nsauditor.com/support.html) and we'll extend a Private Offer directly.*

How Marketplace fulfillment works (ZDE and air-gap preserved — no runtime AWS dependency at scan time):

1. **Subscribe** on the listing (tiers `base` / `growth` / `scale` mirror the 5 / 25 / unlimited-seat plans).
2. **Register** your email + AWS account ID at the URL shown in the listing's usage instructions — your **ES256 license key arrives by email**.
3. **Pull and run** the Docker image from the Marketplace registry (commands in the listing's usage instructions and your license email) with `NSAUDITOR_LICENSE_KEY=<your key>`. One tier-agnostic image — upgrades are just a new license key, never a new image. The container runs fully offline after that; billing lives in AWS, enforcement is your local key.

## Quick Start

```bash
# Install globally
npm install -g nsauditor-ai

# See all flags, subcommands, and worked examples
nsauditor-ai --help

# Configure (optional — scans work fully offline without AI). The CLI reads an env file
# only when you name it with --env; a .env in the working directory is not read.
mkdir -p ~/envs && cat > ~/envs/nsauditor.env << 'EOF'
AI_ENABLED=true
AI_PROVIDER=ollama              # openai | claude | ollama
OLLAMA_MODEL=llama3             # For local AI (no API key needed)
# OPENAI_API_KEY=sk-...         # Or use OpenAI
# ANTHROPIC_API_KEY=sk-ant-...  # Or use Claude
OPENAI_REDACT=true
EOF

# Scan a host with all plugins (add --env ~/envs/nsauditor.env to use the AI settings above)
# A private, shared or loopback address is refused unless NSA_ALLOW_ALL_HOSTS=1 is set before the command
# (or as a line in the --env file); a public address needs no setting.
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.1 --plugins all

# Scan a subnet in parallel
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.0/24 --plugins all --parallel 10

# Start the MCP server for AI assistants
nsauditor-ai-mcp
```

Or run without installing:

```bash
NSA_ALLOW_ALL_HOSTS=1 npx nsauditor-ai scan --host 192.168.1.1 --plugins all
```

Or clone and run from source:

```bash
git clone https://github.com/nsasoft/nsauditor-ai.git
cd nsauditor-ai
npm install
NSA_ALLOW_ALL_HOSTS=1 node --env-file=.env cli.mjs scan --host 192.168.1.1 --plugins all
```

Results land in `./out/<host>_<timestamp>/` (two scans of one host whose plugin runs finished in the same second get distinct directories):

| File | Contents |
|---|---|
| `scan_conclusion_raw.json` | Full unredacted conclusion (admin reference) |
| `scan_conclusion_raw.html` | Admin RAW HTML with filters and full detail |
| `scan_response_ai_payload.json` | Redacted payload sent to AI |
| `scan_response_ai_system_prompt.txt` | System prompt sent to AI, the Pro/Enterprise intelligence block included (from Community 1.0.0) |
| `scan_response_ai.json` | Raw AI API response |
| `scan_response_ai.txt` | AI conclusion (markdown) |
| `scan_response_ai.html` | Styled HTML report with CVE links and badges |
| `scan_results.sarif.json` | SARIF 2.1 — only with `--output-format sarif` (renamed `scan_<host>.sarif.json` for multi-host runs) |
| `scan_results.csv` | CSV — only with `--output-format csv` |
| `scan_report.md` | GitHub-flavored Markdown report — only with `--output-format md` (or `markdown`) |

> Requires Node.js 24.24.0 or newer (tested on Node 24.24.0). npm only warns on an older runtime, so check `node --version` yourself.

---

## MCP Server

> **Heads-up on AI-client fabrication.** Some MCP clients (notably Claude Desktop) can silently substitute AI-generated responses if a `tools/call` times out, instead of surfacing the failure. Every response from this server ends with an `── MCP call receipt ──` footer and a UUID. To check that a response is the text the server actually produced, save it (footer included) and run `nsauditor-ai mcp verify-call <id> --response <file>`: exit 0 means this exact text came from that call (the line also says how long ago it was issued), 1 means it did not (or the id was never issued), and 3 means the id was issued but nothing bound the text to it — the id alone never verifies a response, because a real id can be pasted under a fabricated one. Full background and workflow: [docs/mcp-verification.md](./docs/mcp-verification.md). When in doubt, generate compliance evidence via the CLI (`nsauditor-ai scan ...`), which has no MCP client in the path.

Expose scanning capabilities to AI assistants via [Model Context Protocol](https://modelcontextprotocol.io):

```bash
nsauditor-ai-mcp
```

Run the installed bin, never `npx nsauditor-ai-mcp`: `nsauditor-ai-mcp` is a bin inside the `nsauditor-ai` package, and when npx does not find that bin it looks the name up on the npm registry instead — which never starts this server. For Claude Desktop, paste the block
`nsauditor-ai mcp install-key` prints (Claude Desktop Setup, below).

The server registers **seven** tools and lists all seven to every client. The licence is
checked when a tool is CALLED, not when the list is served — so an unlicensed call returns
an explicit 🔒 refusal naming the tier it needs, never an empty result that reads as "nothing
found". A higher tier does not add tools; it unlocks the ones already in the list.

**Available on every tier:**

| Tool | Purpose |
|---|---|
| `scan_host` | Run a full plugin scan against a host — service detection, OS fingerprint and the flags the service checks leave on each service record (weak SSH algorithms, SNMP community, weak TLS protocols / ciphers and a self-signed certificate, the MCP server checks; anonymous FTP login and zone transfer only when `FTP_CHECK_ANON` / `DNS_CHECK_AXFR` are set — both off by default). Its records also carry the HTTP probe's dangerous methods (006; `methodsTested` false means no Allow header was read — not tested, never "none"), SMB null sessions (014; only with `SMB_NULL_SESSION` set) and the TLS-certificate / debug-endpoint / DNS-security auditors' findings (040 / 050 / 060 — the DNS-security audit tries a zone transfer against the domain's nameservers only with `DNS_AUDIT_AXFR_CHECK` set, also off by default, and records what each nameserver answered; for a domain-name target the DNS-security audit lands on the 53/udp record when the scan found a 53/udp service, otherwise in the conclusion's evidence; for an IP-address target it declines, with its reason on the manifest and a NOT TESTED line in the markdown). A TLS-certificate audit (040) that timed out, ended in an error, was skipped (no evidence the host is up) or was not started before the `SCAN_HOST_WALL_MS` time limit has its status (`timeout`, `error` or `skipped`) and reason on the manifest and a NOT TESTED line in the markdown — never a clean result. Each of the three record-level opt-in checks records whether it ran beside its result — `axfrTested` / `anonymousLoginTested` / `nullSessionTested` is `true` when measured, else the reason (`opt-in-off`, `no-domain`, `no-answer`) — and a null result is not tested, never "refused". It does NOT look up CVEs or run the analysis agents; with the Enterprise package the zero-trust assessment (1023) reaches it only as one score line in the evidence. So zero findings is not a clean verdict (use `get_vulnerabilities` per service CPE and `probe_service` for those plugins — both Pro — or the CLI scan with the Enterprise package and a Pro or Enterprise licence) |
| `list_plugins` | List available scanner plugins with their IDs, priorities and requirements |
| `compliance_matrix` | Return the shipped coverage matrix for a framework — Covered / Partial / Out of scope, with the per-group out-of-scope reasons. **Needs the Enterprise pack installed**: the matrices are its data, so on a Community-only install this fails closed with an install instruction rather than returning an empty matrix (an empty matrix is what gets filled in with a guess) |

**Unlocked by Pro** (licence key + `@nsasoft/nsauditor-ai-ee`):

| Tool | Purpose |
|---|---|
| `probe_service` | Run one specific plugin against a single `host:port` — a plugin with its own port set probes that set instead (the TLS scanner, 011: 443, 465, 563, 993 and 995), and the response's `probe` names the ports actually probed |
| `get_vulnerabilities` | Look up known CVEs for a CPE (Common Platform Enumeration) string via the NVD API |

**Unlocked by Enterprise:**

| Tool | Purpose |
|---|---|
| `scan_cloud` | Audit one or more cloud accounts (AWS / GCP / Azure) using server-configured credentials; no network host. "Audit my AWS account" / "Audit my AWS and Azure accounts". |
| `get_findings` | Drill into the findings of the most recent `scan_cloud` run (per-provider session cache — not live state) |

> `scan_cloud` runs the requested clouds' plugins **concurrently** (default up to 20 at once, 25s per-plugin
> timeout; a plugin that runs out is listed as `timeout` in the result's `manifest`, i.e. not measured). Tune with
> `CLOUD_SCAN_CONCURRENCY` (default 20) and `CLOUD_PLUGIN_TIMEOUT_MS` (default 25000) in the server env. The
> network `PLUGIN_TIMEOUT_MS` governs `scan_host` and `probe_service`, and binds every plugin there — including
> one that declares a longer budget of its own. Read the result's **`findingsSummary`**
> (per-provider severity counts + a CRITICAL/HIGH list) for the findings; `audited:false` / `notes` / `pluginsRan:0`
> still mean a cloud was NOT audited (never a clean pass). Pass `providers:["aws"]` to audit only the cloud named.

> **All-region AWS coverage.** The server does not split a `regions:["all"]` call into batches; the agent skill
> (`nsauditor-ai-agent-skill`) teaches the assistant to cover the enabled regions in batches of 3–5 region codes per
> call. `CLOUD_PLUGIN_TIMEOUT_MS` (default `25000`) bounds each plugin, not the call: raising it can give a slow
> plugin more time and lengthen the call. A call that times out in the client returned no result — never read it as
> a clean account. For unbounded multi-region scans use the **CLI** (`nsauditor-ai scan … --aws-region all`), which
> has no MCP client in the path — there you can raise `PLUGIN_TIMEOUT_MS` (e.g. `90000`) freely. On the CLI a
> plugin that declares its own budget already gets it; `PLUGIN_TIMEOUT_CEILING_MS` caps those.

Security: SSRF protection on every host the MCP server is handed — the address it resolves to is checked (every answer), loopback, link-local and cloud-metadata addresses are always refused, and RFC 1918, CGNAT and fc00::/7 are refused unless `NSA_ALLOW_ALL_HOSTS` is set; a redirect hop the scanned target names is checked the same way by the plugin that would follow it, and a UPnP device's description URL is fetched only when it names the very address that answered the discovery — so a device that answers from a link-local or loopback address (`169.254.x.x`, `127.0.0.1`) has its description fetched there. Since CE 1.0.0 a scan connects to the addresses its check resolved — the target's, and each redirect hop's — so a name that answers one address to the check and another when the scan connects (DNS rebinding) is not followed. Every answer is checked, and each connection the scan makes lands on one of the checked answers: an in-process connection may use any of them (Node tries them in turn), and the system tools a scan runs (`ping`, `nping`, `hping3`, `nmap`, `curl`, and `arp` for an address on a local network) are handed one — the first IPv4 answer when there is one. Limits: with `NODE_USE_ENV_PROXY` and a proxy configured, an HTTP request goes through the proxy by name and the proxy resolves it; and a request can reuse an idle connection the same process opened earlier to the same name, for as long as that connection stays idle in the pool — a few seconds by default; a server's Keep-Alive hint holds it longer. A `--webhook-url` alert does not share that pool: each alert opens its own connection to the address its check resolved, and closes it. And the address classifier does not recognise a NAT64 address (`64:ff9b::/96`) that embeds a blocked IPv4 address. One exception, off by default: with `DNS_AUDIT_AXFR_CHECK` set, the DNS-security audit (060) opens TCP/53 to each of the scanned domain's nameservers, at the first IPv4 address each nameserver's name resolves to — an address no host check resolved, so the audit classifies it itself before connecting: loopback, link-local, cloud-metadata and unspecified addresses are refused in every configuration, `NSA_ALLOW_ALL_HOSTS` included, and RFC 1918, CGNAT and fc00::/7 addresses unless `NSA_ALLOW_ALL_HOSTS` is set. It connects to the literal it classified, and a refused nameserver is recorded as not attempted, never graded. Port validation (1–65535), CPE format enforcement, dependency injection for test isolation. **Server-startup authentication is required** — see next section.

### Authentication (required)

The MCP server uses stdio transport, which means it runs as a child process of whatever client launches it. Without authentication, **any process running as your user could spawn the server and use its tools** — including the Pro/Enterprise tools that talk to AWS, generate compliance reports, and access your scan history. A per-operator shared-secret check at server startup closes this gap.

**One-time setup** (run once per machine after `npm install -g nsauditor-ai`):

```bash
nsauditor-ai mcp install-key
```

This generates a 256-bit auth key, stores it in the macOS Keychain (or `~/.nsauditor/.env` mode 0600 on Linux/Windows), and prints the Claude Desktop config snippet for you to paste. **The MCP server refuses to start unless the env-presented key matches the stored key** (constant-time compare; mismatch produces an actionable error pointing at this command).

**Inspect / verify**:

```bash
nsauditor-ai mcp status                  # shows storage source WITHOUT printing the key
nsauditor-ai mcp print-key --confirm     # reveals the key (use sparingly; refuses non-TTY output)
nsauditor-ai mcp rotate-key --confirm    # generates a new key (invalidates old one immediately)
```

**Why the Claude Desktop config snippet uses `keychain:` indirection on macOS**: the printed snippet looks like `"NSA_MCP_AUTH_KEY": "keychain:NSA_MCP_AUTH_KEY"` rather than the literal key value. The MCP server resolves the placeholder from your Keychain at startup. Net effect: **the secret never lands in `~/Library/Application Support/Claude/claude_desktop_config.json`** (which is mode 0644 by default — readable by other local users and any macOS app with Documents/Application Support entitlement). On Linux/Windows where there's no Keychain equivalent, the snippet uses the literal key with an explicit `chmod 600` warning.

**Threat model — what this defends, what it doesn't**:

| Threat | Defended? |
|---|---|
| Malicious npm post-install / browser extension running as you spawning the server | ✅ — attacker cannot read your Keychain without GUI prompt |
| Other users on a shared dev box / CI runner | ✅ — key is per-operator |
| Future HTTP/SSE transport network exposure | ✅ — key gates server startup, not network |
| Attacker with full operator code-exec AND can suppress macOS Keychain prompts | ⚠ partial — recent macOS versions log Keychain-access denial events |
| Debugger-attach memory snooping | ⚠ out of scope (any shared-secret auth has this limit) |
| Linux env-var visibility in `/proc/<pid>/environ` | ⚠ partial — see Linux note below |

**Linux note (`/proc/<pid>/environ`)**: on modern Linux, `/proc/<pid>/environ` is readable only by the process owner (the same user that spawned the MCP server). Other users on a multi-user system **cannot** read your MCP auth key from `/proc` under default kernel settings. The realistic remaining risks are:

- Container scenarios where multiple "users" share the same kernel UID (e.g., a Docker container running as root, with multiple processes inside) — the secret is visible to any process in the same UID namespace. Mitigation: run the MCP server in its own container / user.
- Audit/SIEM agents with broad read access (e.g., `auditd` configured to log child-process env). Mitigation: review your `auditd` rules; modern setups exclude env from logs by default.
- The legacy `ps eww` command on older POSIX systems (modern `ps` respects `/proc` permissions).

A shell-wrapper indirection script (read key from `~/.nsauditor/.env` at exec time, pass to child) was considered for v1 but does NOT solve the underlying issue: the spawned MCP server still needs the key in its env to perform the auth check, so it appears in `/proc/<server-pid>/environ` regardless of how the parent process obtained it. v2 may add libsecret integration on Linux to mirror the macOS Keychain indirection model.

**Rotation cadence**: keys older than 90 days emit a soft warning at every server startup AND in `nsauditor-ai mcp status` output. SOC 2 CC6.1 / CC6.7 reviewers expect a credential-rotation cadence; rotate with `nsauditor-ai mcp rotate-key --confirm` and update Claude Desktop config with the new key.

**Escape hatch for CI / dev** (operator-acknowledged risk; emits a stderr warning every startup):

```bash
NSA_MCP_AUTH_DISABLE=1 nsauditor-ai-mcp
```

### Claude Desktop Setup

First install the package globally:

```bash
npm install -g nsauditor-ai
nsauditor-ai mcp install-key   # required before MCP server will start
```

Then paste the `mcpServers` block that `install-key` prints into your `claude_desktop_config.json` (Settings →
Developer → Edit Config). It names node and the server script by absolute path, because Claude Desktop may not see
the directory your shell finds `nsauditor-ai-mcp` in. Add any other variables to its `env` block, for example:

```json
{
  "mcpServers": {
    "nsauditor-ai": {
      "command": "<from: nsauditor-ai mcp install-key — the absolute path to node>",
      "args": ["<from: nsauditor-ai mcp install-key — the absolute path to bin/nsauditor-ai-mcp.mjs>"],
      "env": {
        "NSA_MCP_AUTH_KEY": "keychain:NSA_MCP_AUTH_KEY",
        "NSA_ENV_FILE": "~/envs/prod-aws.env",
        "AI_PROVIDER": "claude",
        "ANTHROPIC_API_KEY": "keychain:ANTHROPIC_API_KEY"
      }
    }
  }
}
```

The exact `NSA_MCP_AUTH_KEY` value to paste is printed by `nsauditor-ai mcp install-key` — on macOS it's the `keychain:NSA_MCP_AUTH_KEY` placeholder shown above; on Linux/Windows it's the literal key value (and you should `chmod 600` your config file).

- `NSA_MCP_AUTH_KEY` — **required** (see Authentication section above)
- `NSA_ALLOW_ALL_HOSTS=1` — required to scan private/RFC 1918 addresses (e.g., `192.168.x.x`); only `1`, `true`, `yes`
  or `on` turn it on. It admits private ranges only: loopback, link-local and cloud-metadata addresses stay refused over
  MCP whether they are written as an address in any spelling or reached through what a host name resolves to — every
  answer is checked. Since CE 1.0.0 the scan connects to the answers the check resolved, so a name whose answer changes
  between the check and the scan (DNS rebinding) is not followed — the limits are in the Security note above
- `FTP_CHECK_ANON=true` — lets the FTP check try an anonymous login (off by default; without it `scan_host` never reports anonymous FTP). `DNS_CHECK_AXFR=true` with `DNS_AXFR_DOMAIN=<zone>` — lets the DNS check try a zone transfer of that zone (off by default). `DNS_AUDIT_AXFR_CHECK=true` (or `1`, `yes`, `on`) — lets the DNS-security audit (060) try a zone transfer of the scanned domain against each of its nameservers (off by default; it connects to each nameserver's own address, which it classifies first — see the Security note above). `SMB_NULL_SESSION=true` — lets the NetBIOS check try an SMB null session (off by default). The FTP, DNS and NetBIOS checks, when off or when they ran and could not complete (a timeout, a dropped connection), are recorded and reported as not tested with their reason — never as refused; the DNS-security audit records what each nameserver answered (transferred the zone, answered without transferring it, refused, or no answer) and why a nameserver it did not ask was not asked. The two zone-transfer checks ask different hosts: the DNS check asks the scanned host, the DNS-security audit asks each of the domain's nameservers. When the scanned host is itself one of the domain's nameservers and `DNS_AXFR_DOMAIN` names that domain, a report carries a finding from each — two measurements of one exposure, not two exposures. The same variables govern the CLI scan.
- `PLUGIN_TIMEOUT_MS=5000` — the per-plugin budget for `scan_host` and `probe_service` (default 30000), and it binds every plugin there, including one that declares a longer budget of its own. It bounds each PLUGIN, not the call: `scan_host` runs a host's plugins one after another, so the call takes roughly the sum of their times — on a real home gateway the plugins of one full scan took ~113 s between them at the default budget, and 54–122 s across five runs on another router. Without a call limit, on one router a `scan_host` call timed out in Claude Desktop on 2026-08-10 and one returned within 138 s on 2026-09-30. The call is bounded by `SCAN_HOST_WALL_MS` (below).
- `SCAN_HOST_WALL_MS` — the time limit for the whole `scan_host` CALL (default 50000; `0` turns it off). Three walls, side by side: `PLUGIN_TIMEOUT_MS` bounds each network plugin, `CLOUD_PLUGIN_TIMEOUT_MS` each cloud plugin, and `SCAN_HOST_WALL_MS` the `scan_host` call. It exists because the CLIENT may end a tool call at a limit of its own, and a call it ends returns nothing at all — never read that as a clean host: on 2026-10-21 Claude Desktop 3.x ended both of two measured `scan_host` calls at about 60 s, whatever `MCP_TIMEOUT` said. With the limit, the call ends first, keeping 3 s for the summary and the response: a plugin still running at the limit is stopped, and the plugins after it are not started. Each reads `timeout` in `manifest`; the response's `callWall` lists them in the order they would have run (`notStarted`, `cutShort`, beside `limitMs` and `reached`, present on every call); and the response's `note` and the head of `markdown` say the scan is partial — not a clean result. **What it costs, measured:** the MCP Scanner (070) runs early, at priority 70, and through Community 1.5.0, on one home router that did not answer its probes, it took 44.6 s. With `PLUGIN_TIMEOUT_MS` at 45 s or more, that ran into the limit and the plugins after it in priority order were not started — on an Enterprise install the Zero Trust Assessment (1023), then the DNS-security audit (060) through to the TLS Scanner (011) and the TLS Certificate & Cipher Auditor (040), so the TLS and certificate checks were the first lost. From 1.6.0, 070 probes several candidate ports at a time, and every probe is timed from its start, connecting included, with a cap, so what a host costs it is bounded by how many candidate ports the host offers (the bound is under `PLUGIN_TIMEOUT_CEILING_MS`, below). Any plugin still running at the limit loses the plugins after it in the same order, and at the 30 s default a plugin stops at its own 30 s and the seconds left go to the plugins after it. For a complete scan of such a host, run the CLI, or raise `SCAN_HOST_WALL_MS` in a client that does not cut the call.
- `PLUGIN_TIMEOUT_CEILING_MS` — the upper bound on any plugin's DECLARED budget (default 120000). A few plugins declare their own budget because their cost grows with what they scan (the UPnP and MCP scanners here; several cloud auditors in Enterprise). On the CLI a declaration outranks `PLUGIN_TIMEOUT_MS`, so this is the setting that caps every plugin there. The MCP tools already bind declarations with their own limits. **MCP Scanner (070).** What the plugin's 120 s budget covers: at the default probe timeout of 2 s (`MCP_PROBE_TIMEOUT_MS`), a probe ends when its connection or the answer makes no progress for 2 s, and 6 s after it started at the latest (the SSE check: 1 s and 3 s). A candidate port sends at most 7 probes (5 paths, then the SSE check and tools/list on the path that answers), so it costs at most 10 s when its connections are refused or dropped and 39 s when a server holds every probe to the limit. Ports are probed 10 at a time, so the budget covers 110 candidate ports that refuse or drop the connection, and 30 whose servers hold every probe to the limit. The candidates are the 8 ports in 070's row of the plugin table plus every open TCP port from 3000 to 9000 that the port scan found. A longer probe timeout covers fewer ports. That is the CLI's budget: through `scan_host` and `probe_service`, `PLUGIN_TIMEOUT_MS` binds the plugin instead, within the call limit `SCAN_HOST_WALL_MS` sets, and its 30 s default covers 20 candidate ports that refuse or drop the connection. `MCP_PROBE_TIMEOUT_MS` takes a positive whole number of milliseconds; any other value, `0` included, is replaced by the default, and 070 says so on stderr once per host it scans, naming the variable but not the value.
- `TLS_AUDIT_TIMEOUT_MS` — the handshake timer inside the TLS Certificate & Cipher Auditor (040), per port: a positive whole number of milliseconds (default 8000). It is not a fourth wall: 040 audits its ports at once, and `PLUGIN_TIMEOUT_MS` still bounds the whole audit. Measured with the CLI on a test host that drops four of 040's ports, with `PLUGIN_TIMEOUT_MS=10000`: at 5000 the audit ran in about 5 s and listed those four ports as coverage gaps; at 12000 it timed out, and the markdown report printed its NOT TESTED line and said it is not a clean result. `0` turns the timer off: on that host the plugin budget ended the audit the same way (NOT TESTED), and the CLI took about two minutes to exit. Any other value is replaced by the default 8000, and 040 says so on stderr once per host it audits, naming the variable but not the value: driven through 040 on a port that refuses with `abc`, `-5`, `1.5`, `5e3` and `8000abc`, and with the CLI for `abc`, which ran the scan, exited 0 and wrote its report.
- `CLOUD_SCAN_CONCURRENCY` — max cloud plugins run at once by `scan_cloud` (default 20).
- `CLOUD_PLUGIN_TIMEOUT_MS` — per-plugin timeout for `scan_cloud` (default 25000; independent of the network `PLUGIN_TIMEOUT_MS`). It bounds each plugin, not the call — see the all-region note above before raising it.
- `NSA_MCP_RESPONSE_DIR` — off unless set. An **absolute** directory where the server saves each tool response,
  exactly as it returned it, as `<call_id>.txt` (the directory is created `0700` if missing, each file `0600`, and an
  existing file is never overwritten). It exists for `nsauditor-ai mcp verify-call <call_id> --response <file>`, which
  needs the whole response: Claude Desktop shows long tool output truncated, and a truncated copy cannot be verified.
  Beside each response the server saves its request as `<call_id>.request.json`: the tool's name and the call's own
  arguments, verbatim (a `scan_host` host, `scan_cloud`'s providers and regions) — both files or neither, `0600`.
  `verify-call <call_id> --response <file> --request <file>` checks both: the server logs a digest of each.
  When the copies were saved, the response's receipt footer says so (it names the files, not the directory). The files
  hold scan results and the targets you asked about — keep the directory private, and clear it yourself; nothing
  removes them. It is a server setting, not a
  scan target: set it in this `env` block (not in an `NSA_ENV_FILE` file), then fully quit and reopen Claude Desktop.
- `AI_PROVIDER` and API key — optional, enables AI-powered analysis of scan results

#### `NSA_ENV_FILE` — point the MCP server at an environment file

Instead of inlining every scan variable in the config above, set **`NSA_ENV_FILE`** to a
dotenv file and keep the cloud credentials, `CLOUD_PROVIDER`, and scan tuning there. To scan
a different account or cloud, change the one path (or swap the file) and restart Claude Desktop —
no JSON editing.

```bash
# ~/envs/prod-aws.env   (chmod 600 — this holds credentials)
CLOUD_PROVIDER=aws
AWS_ACCESS_KEY_ID=AKIA...
AWS_SECRET_ACCESS_KEY=...
NSA_ALLOW_ALL_HOSTS=1
PLUGIN_TIMEOUT_MS=5000
```

- The file is loaded at server startup; values in it **override** the same keys in the config `env` block.
- **Fail-fast:** if the path is missing or points at an AWS credentials/INI file, the server refuses
  to start (it will not silently fall back to ambient credentials and scan the wrong account). The
  error is written to the MCP server's stderr log.
- **The file is the authoritative scan target:** ambient provider credentials (e.g. an old account's
  `AWS_*` keys still in the config `env` block), and the variables that select a cloud, a GCP project, an
  impersonated identity or an endpoint, that the file does **not** set are cleared, an empty value
  included, so a partial file can't silently scan a leftover account. Instance-role / ADC identity is untouched.
- `NSA_MCP_AUTH_KEY` and `NSAUDITOR_LICENSE_KEY` are resolved **before** the file and must stay
  inline (or in `~/.nsauditor/.env`); if present in `NSA_ENV_FILE` they are ignored.

### Claude Code Setup

```bash
nsauditor-ai mcp install-key   # required before MCP server will start
claude mcp add nsauditor-ai \
  --env NSA_MCP_AUTH_KEY=keychain:NSA_MCP_AUTH_KEY \
  -- nsauditor-ai-mcp
```

To target an environment via the file, add it as an env value:

```bash
claude mcp add nsauditor-ai \
  --env NSA_MCP_AUTH_KEY=keychain:NSA_MCP_AUTH_KEY \
  --env NSA_ENV_FILE=~/envs/prod-aws.env \
  -- nsauditor-ai-mcp
```

(On Linux/Windows, replace the `keychain:NSA_MCP_AUTH_KEY` placeholder with the literal key printed by `install-key`.)

### Troubleshooting MCP authentication

**"MCP authentication is not configured"** at server startup → run `nsauditor-ai mcp install-key`. If you set `NSA_MCP_AUTH_DISABLE=1` in CI by intent, that's fine — but check that you didn't forget it in your shell rc.

**"NSA_MCP_AUTH_KEY env var is not set, but a key is configured in storage"** → the server found a key in your Keychain (or `~/.nsauditor/.env`) but the spawning client didn't pass `NSA_MCP_AUTH_KEY` in the env block. Update your Claude Desktop / Claude Code config to include the env value (use `nsauditor-ai mcp install-key` output as a reference snippet).

**"NSA_MCP_AUTH_KEY env var does not match the key configured in storage"** → most often means you ran `nsauditor-ai mcp rotate-key --confirm` but didn't update Claude Desktop config with the new key. Run `nsauditor-ai mcp status` to confirm storage source, then either re-paste the new key or use `keychain:NSA_MCP_AUTH_KEY` indirection (macOS only) so future rotations don't require a config change.

**"MCP_AUTH uses keychain: indirection but the referenced Keychain entry could not be read"** → typically a headless macOS / SSH-only CI runner where there's no GUI session to approve Keychain access. Replace the `keychain:` placeholder with the literal key value (or move auth to `~/.nsauditor/.env` with mode 0600).

**`mcp status` reports `keychain-locked`** → distinct from `unconfigured`: the Keychain entry exists but the security daemon refused to unlock without a GUI prompt. Same workarounds as the previous error: approve a Keychain GUI prompt, replace `keychain:` indirection with the literal key, or move auth to `~/.nsauditor/.env`.

**`mcp status` shows `⚠ Created: ... — > 90d threshold`** → key is older than the 90-day rotation cadence. Run `nsauditor-ai mcp rotate-key --confirm` and update Claude Desktop config with the new key. Server emits the same warning to stderr at every startup.

**Claude Desktop reports "Current tier: CE" despite `nsauditor-ai license --status` showing Enterprise** → first run `nsauditor-ai mcp tier` to get the ground-truth tier the MCP server actually resolves at startup. If `mcp tier` reports `enterprise` but Claude Desktop's `list_plugins` says CE, the AI client is synthesizing the response without actually calling the tool — see [docs/mcp-verification.md](./docs/mcp-verification.md) and verify any suspicious response with `nsauditor-ai mcp verify-call <id> --response <file>`.

If `mcp tier` itself reports CE → genuine resolution failure. Inspect the license storage:

```bash
nsauditor-ai license --status
security find-generic-password -s nsauditor-ai -a NSAUDITOR_LICENSE_KEY -w 2>&1 | head -c 30
```

If license is in `~/.nsauditor/.env` but not in Keychain on macOS, re-run `nsauditor-ai mcp install-key` — the auto-mirror writes the license to Keychain so Claude Desktop's child process can read it via the `keychain:` indirection.

---

## Secure Credential Storage

Store API keys in the macOS Keychain instead of plaintext env files (`--env`):

```bash
# Store keys
nsauditor-ai security set ANTHROPIC_API_KEY
nsauditor-ai security set OPENAI_API_KEY

# List stored keys (masked)
nsauditor-ai security list

# Delete a key
nsauditor-ai security delete OPENAI_API_KEY
```

Then reference them with the `keychain:` prefix in a file passed with `--env`, or in Claude Desktop config:

```env
ANTHROPIC_API_KEY=keychain:ANTHROPIC_API_KEY
```

```json
"env": {
  "ANTHROPIC_API_KEY": "keychain:ANTHROPIC_API_KEY"
}
```

The `keychain:` prefix works anywhere an API key is read — CLI, MCP server, or programmatic API.

---

## CLI Reference

```
nsauditor-ai scan [options]
nsauditor-ai license install <KEY>
nsauditor-ai license <--status | --capabilities | --plugins>
nsauditor-ai security <set|delete|list|get> <KEY>
nsauditor-ai validate
nsauditor-ai feed bundle --from <dir-of-NVD-feeds> --out <bundle.json.gz> [--kev <f>] [--epss <f>]
nsauditor-ai feed import --file <feed-or-bundle> [--cache-dir <d>] [--extras-dir <d>] [--append]   # the feeds you downloaded
nsauditor-ai compliance <attest|suppress|review|renew|keygen|sign-pack|verify-pack>   (Enterprise)
nsauditor-ai report --from <dir> --format executive|jira [--run <id>] [--since <runId|prior>] [--brand <brand.json>] [--out <path>] [--allow-partial]   (Pro/Enterprise)
nsauditor-ai mcp
nsauditor-ai --help        (or -h, or `help`)
nsauditor-ai --version     (or -v, or `version`)
```

> Run `nsauditor-ai --help` (or `-h`, or just `nsauditor-ai help`) for a quick reference of subcommands, flags, env vars, and worked examples — works without a license key configured. `--version` / `-v` prints `nsauditor-ai <version>` and exits 0.

| Flag | Description | Default |
|---|---|---|
| `--host <target>` | Target: IP, hostname, CIDR, dash range. Aliases: `--ip`, `--target` | *required*\* |
| `--host-file <path>` | File with one host per line (`#` comments, blank lines OK) | — |
| `--plugins <list>` | Comma-separated plugin IDs or `all` | `all` |
| `--ports <list>` | **Additional** ports to scan, merged into the default config-derived list. Comma-separated. Optional `/tcp` or `/udp` suffix per entry (default: `tcp`). Examples: `8090` · `8090,9090` · `8090/tcp,5353/udp`. Use this to scan custom services on non-standard ports (e.g. MCP servers on `8090`). A range such as `1-1000` is not parsed and adds nothing | — |
| `--out <dir>` | Custom output directory — applies to the per-scan folder *and* to alternate-format files (SARIF/CSV/Markdown) | `out/` |
| `--parallel <n>` | Concurrent host scans | `1` |
| `--output-format <fmt>` | Additional output format: `sarif` (CI/CD) · `csv` (spreadsheet) · `md` or `markdown` (chat/PR/Slack quotable) | — |
| `--fail-on <sev>` | Exit code 1 if any finding is ≥ severity (`critical\|high\|medium\|low\|info`). A flag the CLI refuses, or a scan target its address guard refuses, exits 2 with one `[ERROR]` line, so exit 1 stays this verdict. It reads the same findings the Markdown, SARIF and CSV reports count — one shared table grades them, one finding per item: anonymous FTP login, DNS zone transfer and MCP unauthenticated access or tool listing are critical; an SNMP default community, an expired certificate, an SMB null session, MCP cleartext transport and a deprecated MCP protocol are high; weak SSH algorithms, weak TLS protocols and negotiated ciphers, dangerous HTTP methods, a self-signed certificate and an exposed MCP Inspector are medium; the TLS-certificate (040), debug-endpoint (050) and DNS-security (060) audits grade each finding at its own severity, and 060 grades the scanned domain's SPF / DMARC / NS posture (and, with `DNS_AUDIT_AXFR_CHECK` set, an open zone transfer) whether or not the host answered on 53/udp. **Since 1.3.0 it reads all of these — a pipeline that passed before may fail on findings that were always there.** Anonymous FTP login, zone transfer and the SMB null session are tested only when `FTP_CHECK_ANON=true` / `DNS_CHECK_AXFR=true` with `DNS_AXFR_DOMAIN` / `SMB_NULL_SESSION=true` are set (the DNS-security audit's own zone-transfer attempt only when `DNS_AUDIT_AXFR_CHECK` is set); dangerous HTTP methods are read only where the HTTP probe read an Allow header; where it read none they are not tested, and that never trips the gate. Any concluded scan counts as info — so `--fail-on info` fails every scan that concludes. It does not read Enterprise's CVE rows or agent findings, so exit 0 is not a clean host; exit 2 for an unknown severity or no conclusion | — |
| `--insecure-https` | Accept self-signed TLS certificates | `false` |
| `--watch` | CTEM continuous **alerting** loop — re-scan on `--interval`, compare each host with the previous cycle, webhook for a host whose scan changed and that carries a finding at or above `--alert-severity`; the first cycle sets the baseline and alerts nobody (see Continuous Monitoring). Not an evidence cadence: no retention, no cross-run aggregation, skips SARIF/CSV/Markdown + `--fail-on`, dies with the process. Scans each distinct host once per cycle (a one-shot `--host X,X` scans `X` twice). Use a scheduler for SOC 2 Type II history. | `false` |
| `--interval <min>` | Rescan interval in minutes (requires `--watch`) | `60` |
| `--webhook-url <url>` | Webhook URL for watch-mode alerts (see `--watch`) | — |
| `--alert-severity <sev>` | Minimum severity for webhook alerts: `critical`, `high`, `medium`, `low` or `info`, in any case — any other value is refused | `high` |
| `--alert-every-cycle` | Alert every host with a finding at or above `--alert-severity` on every watch cycle, the first included (default: only hosts whose scan changed since the previous cycle) | `false` |
| `--alert-payload <mode>` | `full` — the watch alert as it has always been · `minimal` — drops the host, the service and the description: a count, and each finding's port, protocol and severity | `full` |
| `--compliance <fw>` | Compliance framework to map findings into. Accepts CSV for multi-framework runs (e.g. `soc2`, `hipaa`, `nist-csf`, `pci-dss`, `iso-27001`, `cis-v8`, `gdpr`, `nist-800-171`, or any combination like `soc2,hipaa,nist-csf,pci-dss,iso-27001,cis-v8,gdpr,nist-800-171` — `all` expands to the same eight). **Enterprise license required.** Supported frameworks as of EE 0.40.0 — **eight**: `soc2` (AICPA TSC 2017) + `hipaa` (HIPAA Security Rule §164.312 Technical Safeguards) + `nist-csf` (NIST Cybersecurity Framework 2.0 Core, CSWP 29 Feb 2024) + `pci-dss` (PCI DSS v4.0.1, PCI SSC June 2024 errata) + `iso-27001` (ISO/IEC 27001:2022, ISO + IEC October 2022) + `cis-v8` (CIS Critical Security Controls v8, CIS May 2021 / v8.1 errata June 2024) + `gdpr` (GDPR Article 32 / Security of Processing, Regulation (EU) 2016/679 — Art. 32 infrastructure substrate, **not** GDPR compliance) + `nist-800-171` (NIST SP 800-171 Rev 2 — evidence substrate for **CMMC Level 2 preparation**, **not** a CMMC certification, **not** a FedRAMP authorization, and no MET/NOT MET determination or SPRS score). See `@nsasoft/nsauditor-ai-ee` README for per-framework coverage details. | — |
| `--compliance-scope <path>` | Optional JSON file describing the assessment scope (passed to the compliance engine for cover-page attestation) | — |
| `--notify-webhook <url>` | **Enterprise; one-shot scans with `--compliance` only, never `--watch`.** Posts the scan's drift (`scan_drift_<fw>.json`) when a control goes to fail or loses measurement, when a new violation is at or above `--notify-severity`, or when this run could not be compared with the previous one. Public `https` URLs only — anything else is refused with exit 2 | — |
| `--notify-format <fmt>` | `generic` · `slack` · `teams` (a Teams Workflows webhook, which takes an Adaptive Card) | `generic` |
| `--notify-severity <sev>` | Threshold for NEW violations only (`critical\|high\|medium\|low\|info`); a control going to fail or losing measurement always sends | `high` |
| `--notify-payload <mode>` | `minimal` — framework, counts, control ids, severities and scanner ids; no hostname, resource name, account id or finding text · `full` adds them | `minimal` |
| `--help`, `-h` | Print usage block (subcommands, flags, env vars, examples) and exit 0 | — |
| `--version`, `-v` | Print `nsauditor-ai <version>` and exit 0 | — |

\* Either `--host` or `--host-file` is required.

### Host Formats

| Format | Example | Description |
|---|---|---|
| Single IP | `192.168.1.1` | Scan one host |
| Hostname | `example.com` | Resolved via DNS |
| CIDR | `192.168.1.0/24` | All usable hosts (min prefix: /16) |
| Dash range (short) | `192.168.1.1-50` | Last-octet range |
| Dash range (full) | `10.0.0.1-10.0.1.254` | IP-to-IP range (max 65534) |
| Host file | `--host-file targets.txt` | One host/CIDR/range per line |

### Examples

```bash
# Full scan with self-signed cert tolerance
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.1 --plugins all --insecure-https

# Parallel subnet scan
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.0/24 --plugins all --parallel 10

# Targeted scan: TLS + HTTP + DNS + OS detection
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.8 --plugins 011,006,009,013,008

# SARIF output for CI/CD. --fail-on high exits 1 on any finding graded high or critical — an SNMP default community,
# an expired certificate, MCP exposure, a 040 / 050 / 060 audit finding … — see the --fail-on row; exit 0 is not a clean host
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10.0.0.5 --plugins all --output-format sarif --fail-on high

# Markdown report — paste straight into a GitHub issue, Slack thread, or chat
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10.0.0.5 --plugins all --output-format md

# Scan custom non-standard ports (e.g. an MCP server on 8090, dev service on 5000)
# Uses --ports to add to the default scan list — additive, not replacing
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.28 --plugins all --ports 8090,5000/tcp

# Continuous monitoring with webhook alerts
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.0/24 --plugins all \
  --watch --interval 30 \
  --webhook-url https://hooks.example.com/alerts \
  --alert-severity high

# Hosts from file with 4 parallel scans
nsauditor-ai scan --host-file targets.txt --plugins all --parallel 4
```

### Pre-flight `validate` command

`nsauditor-ai validate` runs a fast (<2s) environment check without scanning anything. Useful for CI/CD setups, Docker `HEALTHCHECK` probes, and first-time-user diagnosis. Each check returns a status; the overall exit code is 0 (all OK), 1 (warnings), or 2 (errors).

Checks: plugin discovery, license JWT validation (if key set), AI provider configuration, output-directory writability + free space, DNS resolution.

```bash
# Human-readable output
nsauditor-ai validate

# Machine-readable JSON for CI parsing
nsauditor-ai validate --json
```

Docker HEALTHCHECK example:

```dockerfile
HEALTHCHECK --interval=60s --timeout=5s --start-period=10s --retries=3 \
  CMD nsauditor-ai validate --json | grep -q '"overall": "ok"' || exit 1
```

### `report` command (Pro/Enterprise)

`nsauditor-ai report --from <dir> --format executive|jira` turns a completed scan run under `--from` into a client-facing deliverable — an HTML report a consultant sends to their customer, or a Jira-importer CSV.

**What it reads.** A scan record keeps findings in more than one place, and the report reads all of them: each plugin's `result.findings` (an array, or a dict of categories as the DNS auditor emits), zero-trust dimension findings, per-port TLS issues, and the **finding queue** (`scan_finding_queue.json`) that carries the CVE/KEV/EPSS-enriched entries. `result.data` is deliberately NOT read — on a network scan it holds probe telemetry, not findings. The container inventory is enforced by a census: a container holding findings that no reader opens fails the build rather than rendering as a clean report.

| Flag | Description | Default |
|---|---|---|
| `--from <dir>` | The scan `--out` directory holding the run's record and per-host evidence | *required* |
| `--format executive` | Self-contained, print-ready HTML report; no external network reference other than an `http(s)`/`mailto` `<a href>` | — |
| `--format jira` | Jira-importer CSV (`Summary`/`Description`/`Priority`/`Labels`/`External ID`); the import mapping is done in Jira and has not been verified against a live Jira instance. **`pass`-tier records are EXCLUDED** — a Jira issue is a work item and a passing check is not work; every other tier is kept, INFO included, because INFO carries the evidence gaps and scope boundaries. Passing checks appear in the `executive` report under their own **PASS** tier. | — |
| `--run <id>` | Report a specific run id instead of the newest one under `--from` | newest run |
| `--since <runId\|prior>` | Compare the reported run with a baseline run under `--from`: `prior` is the run that started immediately before it, or name a run id. The `executive` report lists each new, resolved and changed finding, and each finding that could NOT be compared with its reason; stdout prints the counts, the changed and not-comparable rows and the limits; the `jira` CSV carries none of it. Each new, resolved and changed row carries a **Basis** cell saying what made it comparable: for a plugin's row, the host, plugin and scope present in both runs; for an Enterprise analysis agent's or the CVE mapper's row, that the run lacking it recorded no evidence gap from that producer covering it, and — for a CVE or end-of-life row on a TCP port — the measurement itself (the service identified, or the port closed). When the TLS scanner (011) could not complete a handshake on a port the port scanner saw open, its row names the transport error (`ECONNRESET`, `ETIMEDOUT`, …) and Enterprise records the port as not measured, so an earlier TLS finding there is not comparable — except when another port of the same scan completed a TLS handshake: then the failed port is not read, and such a finding can read as resolved (a stated limit). Where the run lacking an agent row predates EE 1.3.0, the cell says that run could not record an input plugin left out of the scan, so the row is not refused. When the baseline was made before Enterprise 1.3.0, keep `--plugins` identical between the two scans (see What's New). Every refusal exits 2: if the baseline was found but cannot support a comparison, the `executive` report is still written, states the refusal and lists no new, resolved or changed finding; if no baseline is found, if the reported run's own record fails verification, or with `--format jira`, nothing is written | — |
| `--brand <brand.json>` | Cover-page branding (company name, prepared-by, contact, logo) — `--format executive` only | unbranded |
| `--out <path>` | Write to this path instead of `report_<runId>.<ext>` beside the run record | `report_<runId>.<ext>` |
| `--allow-partial` | Render even if some requested hosts were never written, or the run never recorded completion — the caveat is stated on the cover, never hidden | `false` |

A value-less `--from`/`--brand`/`--run`/`--out`/`--since` (nothing after the flag, or a shell glob that swallowed the argument) is a fatal error, not a silent default.

**Exit contract** — `0` a report was rendered · `1` fix the RUN (no run record under `--from`, or an
incomplete run without `--allow-partial`) · `2` fix the REQUEST or its environment (an unknown or
missing flag value, an unwritable `--out`, a `--brand` file that is refused, or a `--since` comparison
that could not be made — see `--since` above).

⚠️ `--brand` with `--format jira` is **refused**, not ignored: a Jira CSV has nowhere to put branding,
and silently dropping a flag the caller passed is how a report goes out unbranded without anyone
noticing.

```bash
nsauditor-ai report --from out/2026-08-26 --format executive --brand brand.json --out report.html
nsauditor-ai report --from out/2026-08-26 --format jira
```

#### The `brand.json` file

`--brand` takes a small JSON object. Every field is optional; omit the file entirely and the report
renders unbranded with the default title.

```json
{
  "title": "Q3 External Perimeter Review",
  "companyName": "Acme Manufacturing GmbH",
  "preparedBy": "J. Rivera, Security Consulting LLC",
  "contact": "security@example.com",
  "logoPath": "acme-logo.png"
}
```

| field | type | default | notes |
|---|---|---|---|
| `title` | string | `Network Scan Report` | Replaces the report's headline. |
| `companyName` | string | *(empty)* | The client the report is prepared **for**. |
| `preparedBy` | string | *(empty)* | The consultant or firm preparing it. |
| `contact` | string | *(empty)* | Free text — an address, an email, a phone number. |
| `logoPath` | string | *(none)* | A **local** PNG or JPEG, resolved relative to the brand file's own directory. Embedded into the HTML as a data URI. |

**`logoPath` is deliberately restrictive, and each refusal protects the report's core promise —
that it opens with no external network reference of any kind:**

- **A URL is refused and never fetched.** A remote logo is egress at render time and a tracking
  pixel every time your client opens the file.
- **A UNC share (`\\host\share\...`) is refused** for the same reason: it is a network reference.
- **SVG is refused.** SVG is markup and can carry a script, which would break the report's
  no-script guarantee from inside the image. Use PNG or JPEG.
- **The path must stay inside the brand file's own directory** — `../` escapes are refused, checked
  both as typed and again after symlinks are resolved.
- **2 MB maximum**, and the format is detected by **magic bytes, not by file extension** — renaming
  `logo.svg` to `logo.png` does not get it past the check.
- **An empty string is read as "no logo"**, the same as omitting the key, so a generated
  `brand.json` that emits `""` is not an error.

A brand file that cannot be read, is not valid JSON, is not a JSON object, or whose `logoPath` is
refused is a **fatal error** — the report is not written. A flag you passed is never silently
dropped, because that is how a report goes out unbranded without anyone noticing.

⚠️ `--brand` applies to `--format executive` only. Passing it with `--format jira` is **refused**,
not ignored: a CSV has nowhere to put a cover page.

---

## Pro & Enterprise Activation

After purchasing at [nsauditor.com/ai/pricing](https://www.nsauditor.com/ai/pricing), you'll receive an email with your license key and an npm install command. Two steps:

```bash
# 1. Install both packages (one-time, token included in email — the base package carries the CLI)
npm install -g nsauditor-ai
npm install -g @nsasoft/nsauditor-ai-ee --//registry.npmjs.org/:_authToken=npm_xxxxx

# 2. Install your license key — identical on macOS, Linux and Windows, no environment variable needed
nsauditor-ai license install "pro_eyJhbGci..."
```

Verify:

```bash
nsauditor-ai license --status
# ✓ Pro license active | Expires: 2027-04-04

nsauditor-ai license --capabilities
# ✓ intelligenceEngine  ✓ riskScoring  ✓ proAI  ✓ advancedCTEM ...
```

License keys are delivered automatically via Stripe webhook — no manual processing. Subscription renewals generate a fresh key and email it to you before the current one expires.

No license key? Everything in this repository works perfectly without one. The CE is not crippled — it's a complete, production-ready security scanner.

→ [Pricing](https://www.nsauditor.com/ai/pricing/) · [Enterprise contact](https://www.nsauditor.com/ai/enterprise)

---

## Plugins

### Core Scanners

| ID | Name | Protocols | Purpose |
|---|---|---|---|
| 001 | Ping Checker | ICMP/ARP | Reachability + TTL-based OS hints |
| 002 | SSH Scanner | TCP:22 | Banner, version fingerprinting, timeout policy |
| 003 | Port Scanner | TCP/UDP | Bulk open port detection (populates context for downstream plugins) |
| 004 | FTP Banner Check | TCP:21 | FTP daemon version detection |
| 005 | Host Up Check | TCP/UDP | Quick multi-probe reachability confirmation |
| 006 | HTTP Probe | TCP:80/443 | Headers, server token, vendor hints |
| 007 | SNMP Scanner | UDP:161 | sysDescr, OIDs, serial/hardware/firmware extraction |
| 008 | Result Concluder | Meta | Fuses all plugin outputs (always runs last) |
| 009 | DNS Scanner | TCP/UDP:53 | `version.bind` CHAOS/TXT + A record lookup |
| 010 | Webapp Detector | HTTP | Technology stack fingerprinting via wappalyzer |
| 011 | TLS Scanner | TCP:443+ | TLS version + cipher enumeration per port |
| 012 | OpenSearch Scanner | HTTP:9200+ | OpenSearch/Dashboards version + Linux/Node.js hints |
| 013 | OS Detector | Meta | Derives distro/OS from all prior banners with TTL fallback |
| 014 | NetBIOS Scanner | UDP:137/TCP:445 | NetBIOS/SMB enumeration + SMB2 null session probe |
| 015 | SUN RPC Scanner | TCP/UDP:111 | RPC portmapper service discovery (NFS, mountd) |
| 016 | WS-Discovery | UDP:3702 | Multicast device discovery with XML metadata |
| 024 | TCP SYN Scanner | TCP (Nmap) | SYN half-open scan via Nmap wrapper (optional) |
| 040 | TLS Certificate & Cipher Auditor | TCP:443+ | Cert expiry, chain integrity, hostname mismatch, weak ciphers, deprecated protocols, key strength |
| 050 | TRIBE v2 Neural API Security Probe | TCP/HTTP:8080 | Debug leak detection, stack traces in errors, header security, CORS misconfiguration, unauthenticated routes |
| 060 | DNS Security Auditor | DNS/UDP:53 | SPF/DKIM/DMARC, dangling CNAMEs, DNSSEC, NS delegation, zone transfer exposure (opt-in: `DNS_AUDIT_AXFR_CHECK`), MX security, CAA records |
| 070 | MCP Scanner | TCP/HTTP+SSE | Detects MCP (Model Context Protocol) servers on candidate ports (1967, 3000, 3005, 5173, 6274, 6277, 8000, 8090). Audits for cleartext transport (HTTP not HTTPS), missing/anonymous auth, anonymous tool enumeration, deprecated protocol versions, and Inspector exposure on non-loopback. Maps findings to CWE/OWASP/MITRE per the FindingSchema. STDIO-transport MCP servers are out of scope (no network port). |

### Discovery Plugins

| Name | Purpose |
|---|---|
| ARP Scanner | MAC resolution + OUI vendor lookup + OS hints |
| mDNS/Bonjour Scanner | Local service discovery + friendly names from TXT records |
| UPnP/SSDP Scanner | Device discovery + description XML parsing |
| DNS-SD Scanner | DNS Service Discovery announcements |
| LLMNR Scanner | Link-local multicast name resolution |
| DB Scanner | Database service detection (MySQL, PostgreSQL, Redis, etc.) |

### Pro/Enterprise Plugins

Enterprise adds 29 cloud and posture auditors on top of the Community scanners — AWS, Azure and GCP, mapped to eight compliance frameworks. They require `@nsasoft/nsauditor-ai-ee` and an Enterprise licence; a Pro licence does not unlock them.

**→ [Pro / Enterprise plugin catalog](./docs/enterprise-plugins.md)** — every plugin with its id, what it audits, and the AWS region-scoping rules for the regional auditors (`--aws-region <one|csv|all>`).

See [Pro & Enterprise Activation](#pro--enterprise-activation) to install a licence.

## GRC Connectors (Vanta, Drata, Secureframe)

*Enterprise feature. Requires `@nsasoft/nsauditor-ai-ee`.*

Every compliance scan already produces a GRC-ready JSON evidence artifact. The **GRC connectors** take the next step: they map each NSAuditor compliance finding to your GRC platform's own evidence/test records and **push them at scan time**, without a manual export/import round-trip. Each connector's status is in the table below; live validation against production tenants is not yet complete.

**Opt-in, and Zero-Data-Exfiltration by default.** The push is off unless you set the environment variables below. When it runs, finding text and target identifiers go to your platform as written unless you set `COMPLIANCE_GRC_REDACTION` to `hash` or `remove` (redaction is off by default); the persisted audit log stores a body **fingerprint** (never the raw payload), and your API token is never written to any artifact. The push sends only what you opted into, and nothing goes to Nsasoft.

```bash
# Enable the scan-time push (Enterprise)
COMPLIANCE_GRC_PROVIDER=vanta        # or: drata | secureframe
COMPLIANCE_GRC_TOKEN=<your API key>  # never serialized to artifacts; Secureframe: "<API key> <key secret>", one space between
# Optional:
# COMPLIANCE_GRC_REDACTION=hash      # off by default | hash | remove  (scrubs finding text and targets before egress)
# COMPLIANCE_GRC_CONTROL_MAP=/path/to/config.json  # provider config: Vanta control→test map, Drata connection ({connectionId, resourceId, schemaMap}), or Secureframe ({connectionId, schemaSlug, schemaMap}; Enterprise 2.4.0 refuses the old workspaceId / collectionId)
```

| Platform | Status | Model |
|---|---|---|
| **Vanta** | Connector + scan-time activation shipped | Maps findings to Vanta test results; suppression-aware outcome mapping (pass / fail / passed-with-compensating-control), framework-dimensioned idempotency keys, retry with rate-limit backoff, circuit breaker |
| **Drata** | Connector + scan-time activation shipped (early access) | Pushes structured records via Drata **Custom Connections**; your Drata **Test Builder** rules (Advanced/Enterprise plans) evaluate them — the connector delivers evidence, your rules do the evaluation |
| **Secureframe** | Connector + scan-time activation shipped (early access; rebuilt in Enterprise 2.4.0) | Sends one resource per in-scope control to a Secureframe custom connection (`POST /custom_connections/{connectionId}/data`); **your** Secureframe rules evaluate them — the connector carries the control `status` verbatim, it does not compute pass/fail, and marks a control with a row that was not measured `evidenceGap: true` (with `evidenceGapReason`): write the rule so such a resource does not pass. Built to the vendor's published API; not validated against a tenant; the endpoint is in the vendor's early-access programme, so a customer needs that access. Its 2xx answer (202) means accepted for processing, not processed, and the pre-flight cannot verify the connection (`COMPLIANCE_GRC_VERIFY=1` is refused for it) |

**Secureframe record identity (Enterprise 2.4.0).** Set each resource's `recordId` (`<framework>:<control>:<scopeKey>`) as the schema's primary ID. `scopeKey` is the first 16 hex characters of a SHA-256 digest of the scanned host and, when the scan recorded one, its tenancy (an AWS account, an Azure subscription, a GCP project), so a scan of another host or tenancy writes its own resources and never replaces these. Resources of a host no longer scanned stay in Secureframe with their last status until removed there. A cloud scan (`aws`, `azure` or `gcp`) that recorded no single account, subscription or project is refused, with nothing sent (allow `sts:GetCallerIdentity`, or scan one subscription or project per run), and so is a scan with no scanned host. The raw host is never sent, but the key is derived from the host name, so it is not anonymous to someone who can guess the host, and it is sent under every `COMPLIANCE_GRC_REDACTION` mode, `remove` included.

**Push a saved evidence folder from a connected machine** (`grc push`, Enterprise 2.5.0 with Community 1.5.0). The scan-time push needs the network while the scan runs. When the scan runs on an isolated machine, carry its saved output folder to a connected machine and push it from there, with the token in `COMPLIANCE_GRC_TOKEN` as for the scan-time push:

```bash
nsauditor-ai grc push --provider drata --from /media/usb/aws_20261206_203510 --registry identity_registry.json
```

Before any request, the command checks each `scan_compliance_<framework>.json` against its `.sha256` sidecar and the framework's chain-of-custody envelope; if one does not match, nothing is sent (exit 1), and if one cannot be checked, nothing is sent (exit 2). A framework signed with `compliance sign-pack` is pushed only if its pack signature verifies over that envelope: give `--registry <identity registry>` (resolves the approver and checks revocation and validity at signing time) or `--public-key <pem>` (checks against that key only), as for `compliance verify-pack`. Use the connected machine's own copy of the key or registry: one inside the saved folder is refused. Without either, a signed folder is refused (exit 2). Given either, every selected framework must carry a signature, so a folder whose signature files were removed is refused too (exit 2); push unsigned frameworks in a separate run without a key. From Enterprise 2.6.0, a folder that carries no signature, pushed with no key, is refused (exit 2): its sidecars and envelope travel with the folder, so they show corruption, not authorship, and a signed folder whose two signature files were both removed reads the same. `--allow-unsigned` (Community 1.6.0) pushes it on those alone, and the push record says so (`source.allowUnsigned`); Enterprise 2.5.0 pushed it with no flag. The push record, `scan_grc_push_<provider>.json` with its `.sha256`, is written to `--out` (default: `<folder>-grc-push` beside the folder), never into the folder; it records the folder, each pushed file's SHA-256 and, for a signed framework, the verifying key and the signing time. The requests are the ones the scan-time push would have sent for that scan, with one documented exception on Vanta when `COMPLIANCE_GRC_REDACTION` (default `off`) is `hash` (see the CHANGELOG). Drata ignores the idempotency key, so a second push from the same folder creates duplicate records in Drata. The command is refused under `NSAUDITOR_OFFLINE_ONLY=1`, and exits 0 only when every selected framework was delivered. The connectors are early access and not validated against live tenants.

**Reliability + audit-integrity built in:** idempotency keys sent on every retry (whether the platform de-duplicates on them is unverified until live validation), per-attempt + total-duration timeout caps, a consecutive-failure circuit breaker, token redaction across every log and error path, and a durable per-control push audit log written next to your scan artifacts.

> **Honest status.** The Vanta, Drata, and Secureframe connectors are shipped, opt-in, and covered by an extensive test suite. **Live validation against production Vanta / Drata / Secureframe tenants is not yet complete** — until it is, treat production use as early-access and validate against your own tenant first. This is a single-workspace, operator-configured connector; it is not a multi-tenant managed sync. (The Secureframe connector is built to the vendor's published API; not validated against a tenant; the endpoint is in the vendor's early-access programme, so a customer needs that access. Idempotency keys are SENT but vendor-side dedup is unverified; Secureframe's published API does not document the key, and that a later push replaces a resource with the same primary ID rather than duplicating it is per the vendor's published documentation, unverified.)

---

## How Results Are Fused

The Result Concluder (plugin 008) merges all plugin outputs into a normalized structure:

1. **Imports** each plugin's `conclude()` adapter to get normalized `ServiceRecord` objects
2. **Merges** services by `(protocol, port)`, preferring authoritative records
3. **Selects OS** — OS Detector result first, then high-signal hints (Windows services, HTTP tokens), finally TTL fallback
4. **Produces** a unified `{ summary, host, services, evidence }` output
5. **Enriches** host details with names from mDNS, UPnP, NetBIOS; MAC + vendor from ARP

---

## AI Analysis

NSAuditor AI supports three AI providers for vulnerability analysis. **All providers work in all tiers** — CE, Pro, and Enterprise. AI is optional; the platform is fully functional without it.

**Providers:** OpenAI (default model `gpt-6-luna` from Community 1.0.0; set `OPENAI_MODEL` for another), Anthropic Claude (Sonnet/Opus), Ollama (fully local). Setup, exactly what is sent and what is written: [docs/openai.md](./docs/openai.md).

**What changes by tier is the prompt content, not the provider:**

- **CE** — basic scan-summary prompts (services, ports, versions detected). Local MITRE ATT&CK mapping via `utils/attack_map.mjs`: service-context-aware CVE→technique mapping (`mapCveToAttack`, `mapServiceToAttack`), plus a CWE→technique fallback (`cweToMitre`, `cwesToMitre`) covering ~30 common CWEs (auth, crypto, injection, memory safety, info disclosure, privilege escalation, web). The CWE fallback fires only when CVE-derived mapping returns no techniques — useful for findings annotated with `evidence.cwe[]` (per FindingSchema v0.1.13+) but no CVE context, such as agent-detected misconfigurations and compliance-flagged weaknesses
- **Pro** — intelligence-enriched prompts (CVE matches, MITRE ATT&CK technique annotations, composite risk scores injected into the prompt). Same API call, better-grounded output
- **Enterprise** — Pro prompts + compliance context

**Redaction:** On by default (`OPENAI_REDACT=false` turns it off). Before the scan payload reaches an AI API it masks the scanned host, IPv4 addresses (private ones in service and evidence text), colon-separated MAC addresses, full-form IPv6 addresses, serial numbers under a `Serial:` label or a `serial` / `serialNumber` / `sn` key (in JSON and XML text too), a scanned service's Set-Cookie values, and any field named in `CONFIDENTIAL_KEYWORDS`. From Community 1.0.0 it also masks AWS account IDs found in ARNs and AWS URLs, everywhere they occur and inside resource names (the names are kept), and any other 12-digit number under a neutral label (0.2.57 and earlier send both). **It does not mask** cloud resource names, AWS access-key IDs, hostnames, e-mail addresses and certificate subjects in service text, compressed IPv6 addresses, dash- and dot-form MAC addresses (measured 2026-10-11), a UPnP device's UUID (UDN, USN) and its friendly, manufacturer and model names, the MAC address a UPnP UUID can end in (a version-1 UUID's last 12 hex digits), and a serial in any form other than those masked above, which is sent — for example one under another label or key (`Serial Number:`, `S/N:`, `sn=`, `serial_number`), in an XML attribute, a `Serial:` value in quotes or past a space, or under a serial key in JSON text whose value is a list or an object; docs/openai.md lists every form measured (2026-12-12) — inspect `scan_response_ai_payload.json` before using the AI step on production data. On Pro and Enterprise the intelligence block travels in the system prompt, which the redactor does not see and the payload file does not record; [docs/openai.md](./docs/openai.md) has the details. Admin RAW reports retain full detail for internal review.

```ini
# ~/envs/nsauditor.env — pass it with --env
AI_PROVIDER=claude
ANTHROPIC_API_KEY=sk-ant-...        # Your key — never sent to Nsasoft
ANTHROPIC_MODEL=claude-sonnet-4-6
OPENAI_PROMPT_MODE=optimized
OPENAI_REDACT=true
```

For fully local AI (no external API calls), use [Ollama](https://ollama.ai):

```ini
AI_PROVIDER=ollama
OLLAMA_MODEL=llama3
```

---

## Continuous Monitoring (CTEM)

Watch mode enables periodic rescanning with delta detection and webhook alerts:

```bash
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 192.168.1.0/24 --plugins all \
  --watch --interval 15 \
  --webhook-url https://hooks.example.com/security \
  --alert-severity high
```

- **Scheduling** with configurable intervals and concurrency control
- **Change detection** — each host's scan is compared with that host's previous line in `scan_history.jsonl` and printed as a `[ScanHistory]` line: new, removed and changed services, the findings delta, and — since 1.3.0 — each service-check finding that appeared, cleared or was first observed, and each one that could not be compared, with the reason (a check that did not run this time is never read as cleared). The first scan after upgrading says the service checks were not compared, because the earlier line did not record them
- **Webhook alerts** — a JSON POST, retried up to twice 1 s apart on a 5xx or network error, not on a 4xx. Each cycle is compared with the one before, host by host, and printed as an `=== Delta Report ===`. A host has CHANGED when a service appeared, went or changed, its finding count moved or could not be compared, a service check appeared, cleared or could not be compared, or the two cycles could not be compared at all. An alert is posted for each changed host carrying a finding at or above `--alert-severity` — one detail per finding with its own grade, from the table `--fail-on` reads (at `info`, every finding counts; a host with none gets no alert). The first cycle establishes the baseline and does not alert, whatever it finds; `--alert-every-cycle` alerts every host carrying such a finding on every cycle, the first included. A host whose scan failed is reported on stdout and does not alert in this release.
- **What watch alerts cover** — `--watch` alerts cover network-scan findings; cloud-plugin findings and compliance control status do not alert — use the drift file and its notification on a scheduled one-shot scan (Enterprise: `--notify-webhook`). `--alert-payload minimal` drops the host, the service and the description from each alert; `full` stays the default. The start-up line names the webhook's host and never its URL: a Slack or Teams webhook URL carries its own credential
- **SSRF protection** — private, loopback, and cloud metadata addresses blocked at the scan entry point and inside `sendWebhook()`, which connects to the address its own check resolved, so a webhook name that answers differently between the check and the connect is not followed (with `NODE_USE_ENV_PROXY` and a proxy configured, Node sends the webhook through that proxy by name and the proxy resolves it — the pin then covers only the hop to the proxy; since CE 1.0.0 a scanned host and each redirect hop are pinned the same way — see the MCP security note), and at every host a scanned target names: the webapp detector re-checks and pins each redirect hop (at most 5) and sends your `HTTP_EXTRA_HEADERS` only to the origin you named (of those, `accept-encoding`, `connection`, `content-length`, `transfer-encoding`, `host`, `te`, `trailer`, `upgrade`, `keep-alive`, `proxy-connection` and `expect` are never sent: the HTTP layer sets them itself, so the Host is always the name being scanned, or after a redirect the hop's own host), the UPnP scanner fetches a device description only from the device that answered, and the OpenSearch scanner does not follow redirects — the one exception is the DNS-security audit's zone-transfer attempt, off by default (see the MCP security note). `NSA_ALLOW_ALL_HOSTS=1` lifts the scan-entry guard for local network auditing — on the CLI the whole guard, loopback and metadata included; over MCP, the private-range check only, so loopback, link-local and metadata stay refused — and never the webhook guard
- **Scan history** stored in `scan_history.jsonl` in the output directory (`--out`, default `out/`; 7-day retention in CE)

---

## Configuration

Configuration is entirely environment-based — the variables your shell exports, or a file you pass with `--env <file>`. A `.env` in the working directory is not read (Community 1.1.2); when one exists the CLI says so on stderr. An env file passed with `--env` is trusted like code: it can set the custom plugin path and the cloud-SDK variables that run commands, so pass only a file you wrote or trust. No config is required for a default scan.

**→ [Configuration reference](./docs/configuration.md)** — every environment variable, its default and its effect.

The two that change behaviour most: `NSAUDITOR_OFFLINE_ONLY=1` forbids outbound CVE lookups and reads a local NVD store instead (reporting an explicit coverage gap in the scan rather than a silent clean; from Enterprise 1.3.0 that gap fails, as an evidence gap, the compliance controls the CVE rows map to), and `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / a local Ollama endpoint enable the opt-in AI analysis pass.

## Developing Plugins

NSAuditor AI uses a plug-and-play plugin system. Plugins are auto-discovered from `./plugins/` — no registration needed.

### Plugin Interface

```javascript
// plugins/0xx_my_scanner.mjs
export default {
  id: "0xx",
  name: "My Scanner",
  description: "What it probes",
  priority: 300,                    // Lower runs first; Concluder is 100000
  protocols: ["tcp"],
  ports: [1234],

  requirements: {                   // All optional
    host: "up",                     //   Skip if host unreachable
    tcp_open: [1234],               //   Skip if port not open
  },

  // requiredCapabilities: ["enterprise"],  // EE plugins only

  async run(host, port, opts = {}) {
    const { context } = opts;       // Shared state + OUI helpers
    return {
      up: true,
      program: "my-service",
      version: "1.0.0",
      data: [{
        probe_protocol: "tcp",
        probe_port: 1234,
        probe_info: "OK",
        response_banner: "my-service/1.0.0"
      }]
    };
  },

  // Adapter for Result Concluder
  conclude({ result, host }) {
    return [{
      port: 1234,
      protocol: "tcp",
      service: "my-service",
      program: result.program,
      version: result.version,
      status: "open",
      info: null,
      banner: result.data?.[0]?.response_banner || null,
      source: "my-scanner",
      evidence: result.data || [],
      authoritative: true
    }];
  },

  authoritativePorts: new Set(["tcp:1234"])
};
```

### Plugin Tips

- Use env-driven timeouts for all network calls
- Always close sockets on all code paths with a small post-banner linger
- Keep `probe_info` and `response_banner` concise — full detail goes in evidence
- Use `authoritativePorts` to take precedence over other plugins for the same port
- Plugins can also be loaded from external npm packages via `NSAUDITOR_PLUGIN_PATH`

---

## Tests

Run the full suite:

```bash
npm test
```

Run a specific suite:

```bash
node --test tests/tls_scanner.test.mjs
node --test tests/port_scanner.test.mjs
node --test tests/result_concluder.test.mjs
node --test tests/os_detector.test.mjs
node --test tests/mcp_server.test.mjs
node --test tests/attack_map.test.mjs
```

Tests use Node.js built-in `--test` runner with the `assert` module — no external test framework. Each test is self-contained with inline fixtures and lightweight network stubs.

---

## Troubleshooting

| Issue | Solution |
|---|---|
| No DNS banner | Provider may block CHAOS/TXT (`version.bind`) or UDP/53 |
| OpenSearch over self-signed TLS | Set `OPENSEARCH_SCANNER_INSECURE_TLS=true` |
| TLS shows "closed" | Service may require SNI — set `TLS_SCANNER_SNI=hostname` |
| RPC not detected | Ensure port 111 is accessible and RPC portmapper is running |
| WS-Discovery timeout | Check network config and firewall for multicast on UDP 3702 |
| SYN scan requires root | Run with `sudo` or use TCP connect scanner (plugin 003) instead |
| Webhook URL rejected | Private/loopback/cloud metadata blocked by SSRF guard. `NSA_ALLOW_ALL_HOSTS` does not lift this guard: use a public webhook URL |
| EE plugins not loading | Verify `@nsasoft/nsauditor-ai-ee` is installed and license key is set |
| An Enterprise package that fails to load (e.g. installed beside a Community older than its `peerDependencies` floor) | Since CE 0.2.56 it is named on stderr and recorded on the scan's conclusion; before that it left its plugins running while the scan skipped its intelligence, analysis-agent and compliance stages without a word. Install the Community version Enterprise requires |

---

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

**Quick version:**

1. Fork the repo and create a feature branch
2. Add a `Signed-off-by` line to your commits (`git commit -s`)
3. Include tests for any new or changed behavior
4. Submit a PR

**All contributions to this repository are under the MIT license.** For Enterprise Edition contributions, see the [nsauditor-ai-ee](https://www.nsauditor.com/ai/enterprise) repository which requires a signed IP Assignment Agreement.

**What we won't accept:** Code that phones home, transmits scan data externally, or weakens the Zero Data Exfiltration boundary.

### Requesting or Contributing Plugins

Check `./plugins/` first. If a plugin doesn't exist:

- **Request it:** Open an issue with scope, target ports, protocols, and example banners
- **Build it:** Follow the plugin interface above, include tests, and update this README

Commonly requested plugins: RDP, VNC, SMTP/POP3/IMAP, MySQL/PostgreSQL/MSSQL/MongoDB/Redis, LDAP, RabbitMQ/Kafka/MQTT, SIP, NTP, Modbus/S7/DNP3/BACnet, WordPress/Jenkins/GitLab detectors.

---

## Architecture

For the full technical architecture, see [ARCHITECTURE.md](docs/architecture.md).

**Tech stack:** Node.js 24.24.0+ · ES Modules (.mjs) · OpenAI + Anthropic SDKs · Node.js built-in test runner · MCP stdio transport

**Design patterns:** Factory (PluginManager.create) · Strategy (orchestrated/legacy execution) · Context (shared state) · Adapter (plugin conclude()) · Guard Clause (requirement gating) · Capability gating (CE/Pro/EE) · Semaphore (concurrency control) · Delta (scan history diff) · Boundary Guard (SSRF/injection protection) · Finding Queue (structured intermediate format) · Parallel Agents (concurrent specialized analysis)

---

## Privacy & Security

NSAuditor AI is built on a **Zero Data Exfiltration (ZDE)** architecture:

- **No telemetry.** No analytics. No usage tracking. No phone-home.
- **No data processing.** Nsasoft US LLC never sees, stores, or processes your scan results.
- **AI is opt-in.** External AI calls use your own API keys. Redaction runs locally first, on by default (`OPENAI_REDACT=false` turns it off).
- **License validation is offline.** JWT signature verified locally with an embedded public key.
- **Air-gappable, once configured for it.** Scanning, analysis, license verification and evidence-pack generation all run with no outbound network access; Enterprise adds offline CVE matching from a local NVD store under `NSAUDITOR_OFFLINE_ONLY=1`, which emits an explicit coverage gap in the scan rather than a silent clean when the store cannot answer (from Enterprise 1.3.0 that gap fails, as an evidence gap, the compliance controls the CVE rows map to). Stated precisely because it matters operationally: a **default** scan still attempts NVD egress unless that variable is set. The other outbound paths — AI enrichment, the GRC push, the continuous-monitoring webhook, the opt-in RFC 3161 timestamping path (`NSAUDITOR_TSA_URL`, no default ever), and the AWS KMS signing path that ships but is not yet wired — are opt-in and off by default; the paths that are *not* optional are the scan target itself, your own cloud provider's APIs during a cloud scan, and DNS resolution of the target. All of them are enumerated with their trigger and default state in the egress register (EE `docs/architecture.md` §14.1.1), which is generated from code and guarded in both directions — deliberately, so this sentence never again has to carry a completeness claim that prose alone cannot keep true. Populating the local NVD store is the operator's; no feed data is delivered with the product. The prior absolute form of this bullet — *"Fully air-gappable. Every feature works without internet access (Enterprise includes offline NVD feeds)"* — is **WITHDRAWN** (CE 0.2.33): quoted here so the withdrawal record stays on this page now that release history lives in the [CHANGELOG](./CHANGELOG.md).

Nsasoft US LLC is not a data processor, data controller, or business associate under any data protection regulation. You own and control all data produced by NSAuditor AI.

---

## License

**MIT** — see [LICENSE](LICENSE) for the full text.

© 2024-present Nsasoft US LLC. "NSAuditor" and "NSAuditor AI" are trademarks of Nsasoft US LLC.

The Pro and Enterprise features available via `@nsasoft/nsauditor-ai-ee` are licensed under a separate proprietary license. See [www.nsauditor.com/ai/pricing](https://www.nsauditor.com/ai/pricing) for details.
