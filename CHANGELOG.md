# Changelog

Release notes for **`nsauditor-ai`** (Community Edition). The main [README](./README.md) focuses on features and usage — this file is the per-release history, kept for upgrade triage and audit reference.

For Enterprise Edition release notes, see [`@nsasoft/nsauditor-ai-ee`](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee).

---

## 1.11.0 (2027-01-06) — the TLS check keeps its results when other ports never answer; each TLS connection's key exchange, certificate key and signature are recorded

MINOR under Enterprise's contract-v1 §9: one additive field in the JSON output; no flag, tool or key is removed or renamed. Released with Enterprise 2.14.0, which accepts Community 1.8.0 or newer.

- **The TLS check keeps its results when other ports never answer (PATCH: a bug fix).** The check has 45 seconds for a host. A port that accepts a connection and then stays silent takes 32 of them, so two such ports ended the whole check and the results of every other port were lost, a self-signed certificate among them. Up to 16 ports are now checked side by side, and the check ends inside its time. Only the silent ports read as not measured (`ETIMEDOUT`).
- **The TLS check records the key exchange, the certificate key and the signature of each connection (MINOR: one additive field, `tlsInventory`, on a TLS service in the JSON output).** To read which post-quantum key exchanges a service supports, it makes up to two more TLS 1.3 connections to each TLS port, after all ports were checked and only while time is left. One offers only X25519MLKEM768, where the first connection agreed on something else; one offers SecP384r1MLKEM1024, SecP256r1MLKEM768 and MLKEM768. They send no data. No finding, grade or comparison between scans reads the field, and it is left out of what the AI report receives. Enterprise 2.14.0 writes its inventory page from it. The description of the MCP tool `scan_host` names the field.
- The default ports of the check are unchanged: 443, 465, 563, 993 and 995.

## 1.10.0 (2026-12-28) — on a terminal, a scan ends with a short summary; a host that did not answer is no longer reported up; SMB on TCP 445 is reported on its own port; `validate` reads a stored licence and does not warn when AI is off

MINOR under Enterprise's contract-v1 §9: `validate` exits 0 where it exited 1 when AI is off, a scan on a terminal prints a summary in place of its JSON, and one flag, `--json`, is added; no flag, tool or key is removed or renamed. Released with Enterprise 2.13.0, which accepts Community 1.8.0 or newer.

- **`nsauditor-ai validate` reads a licence stored by `license install`.** It read only the `NSAUDITOR_LICENSE_KEY` environment variable, so on a host licensed with `license install` it printed "No license key set — running as Community Edition" while scans ran with the licence active. It now looks where every other command looks: the environment first, then the macOS Keychain or the licence file. Two results change on such a host: a stored key within 7 days of its expiry is a warning (exit 1), and one that has expired or cannot be verified is an error (exit 2). Scans were not affected.
- **`nsauditor-ai validate` no longer warns when AI is off (MINOR: an exit code changes).** AI is optional, yet an install with no AI provider ended `warn`, exit 1. With `AI_ENABLED` not on and no provider configured, the `ai_providers` check now reads `skip`, and `validate` exits 0 if nothing else is wrong. **If a script reads exit 1 as "no AI provider", read `checks[].details.providers` in `--json` instead: it is an empty list, as before.** With `AI_ENABLED` on and no provider, it is still a warning, exit 1. **It now also warns, exit 1 where it exited 0, when `AI_ENABLED` is on and only another provider's key is set:** a scan uses the one provider `AI_PROVIDER` names, OpenAI when it is unset, and would have skipped the AI step. The command reads configuration only; it does not call a provider.
- **On a terminal, a scan ends with a short summary instead of its full JSON (MINOR: terminal text and one new flag).** The summary gives, for each host, how many plugins ran, were skipped, timed out or failed, the findings by severity, how many items could not be checked, how many this release does not assess, and the files written. Checks that passed are given apart from the findings. Where the scan recorded no answer from a host, the summary counts that host apart and says so, and where no plugin ran the findings read "not counted": neither is printed as 0 findings. **Piped or redirected output is the same JSON as before; `--json` prints it on a terminal.** A CI runner that gives its jobs a terminal gets the summary: add `--json` there if a step reads the output.
- **A default scan no longer reports "Host is UP" for an address where nothing answers.** Two plugins said so without an answer from the host. The OS detector sends nothing itself and returned "up" on every host; it no longer says either way. The NetBIOS scanner asks every machine on the local network for file-sharing services and took any machine's answer as the scanned host's, which also listed UDP 137 as open; it now accepts only the scanned host's own answer, and that answer alone opens no port. For such an address the host now reads "No evidence the host is up", and a comparison with an earlier scan can show the host and its UDP 137 row as changed. With Enterprise, its Zero Trust check no longer runs on such an address, where it reported "Good segmentation"; no compliance control changes status there: measured with Community 1.9.0 and Enterprise 2.12.0, none passed before.
- **A host whose file sharing answers on TCP 445 is reported there, not on UDP 137 (PATCH: a bug fix).** Where the NetBIOS name service gave no answer and SMB did, a scan listed UDP 137 as open with the text "No NBSTAT response", and TCP 445 as an unknown service. It now lists TCP 445 as open with "SMB2 negotiate successful" and no open UDP 137. A comparison with an earlier scan shows both rows as changed. A host whose name service answers reads as before. With Enterprise 2.12.0, measured on one Samba host: a default scan keeps every control status. Where your own port list leaves out TCP 139 and 445, the scan now also reports "SMB/RPC services exposed" (HIGH), which it missed, and one control, ISO 27001 A.8.22, moved from pass to fail; where the list leaves out 445 alone, that finding's title names ports "139, 445" instead of "139", so a suppression written for the old title no longer matches. Where TCP 139 is closed or not scanned, "NetBIOS service open on Linux host" (MEDIUM), which rested on the UDP 137 row, is no longer reported by Enterprise 2.12.0; Enterprise 2.13.0 reports it on TCP 445. No control status moved with it on that host, where other findings held them.
- **With AI off, a scan's own lines name no AI provider and no model.** Lines that only report a local file were tagged `[OpenAI]`, and the line saying that AI is off named a provider and a model, although no request is made. They now read `[scan]` and `[AI]`. With AI on, the lines about the AI request are unchanged.
- **The README's Docker HEALTHCHECK example fails only on an error.** It asked for an overall `ok`, so a container with any warning was marked unhealthy, one with AI off included. If you copied the old line, replace it.
- **The document of outbound connections says when Enterprise's AWS SES auditor asks for DNS records, and for which domains (PATCH: documentation).** `docs/egress-register.md` said that the lookups happen for each verified domain identity that has DKIM tokens. The auditor asks for the DMARC record of every SES identity that has a domain, whatever its verification, DKIM or MailFrom state. For an email-address identity that is the address's domain, which may belong to a third party. Only the DKIM lookups need a DKIM status of SUCCESS, with tokens. Community itself makes none of these lookups.

## 1.9.0 (2026-12-26) — `get_vulnerabilities` says how its answer was matched and when; the NVD import command says what a scan cannot match; `report --since` keeps a corrected Enterprise message as one finding

MINOR under Enterprise's contract-v1 §9: one optional key is added to an MCP answer, and nothing is removed or renamed. Released with Enterprise 2.12.0, which accepts Community 1.8.0 or newer.

- **`get_vulnerabilities` says what its answer is (MINOR under Enterprise's contract-v1 §9: one optional key; the older keys are unchanged).** The tool asks NVD by CPE name, and NVD lists many CVEs with no product data, which such a lookup cannot return. A zero answer was a bare `cves: []`, easy to read as "no known vulnerabilities". Every answer now carries `lookup`: how it was matched, the source, when NVD answered (a saved answer keeps its own time), how many CVEs matched in NVD's first 2,000 (before `maxResults`), whether that page was full (`cutShort`), and a note with those limits.
- **Importing an NVD feed no longer says that records with no CPE data are not data loss (PATCH: terminal text).** The command says that NVD lists those CVEs without product data, so a scan reports none of them, even for a product they affect. With Enterprise 2.12.0 or newer it also prints their count by publication year and by NVD status; an older Enterprise returns the total alone.
- **`report --since` keeps a finding whose Enterprise message was corrected as one finding (PATCH under Enterprise's contract-v1 §9: a bug fix; the report keeps its shape).** The comparison identifies a plugin's finding by its message, and Enterprise 2.12.0 corrects eight messages in five AWS plugins (1040, 1060, 1070, 1130, 1140). Compared with a run saved by an older Enterprise, each such finding would read as resolved and as new. Community now reads the list of corrected messages from the installed Enterprise, so the finding reads as unchanged, and the report shows the words each run recorded. With no Enterprise installed, one older than 2.12.0, or one older than a compared run, a comparison of runs from two Enterprise versions says in one line that a corrected finding can show once as resolved and once as new, and what to install.

## 1.8.3 (2026-12-24) — documentation: the README and the edition pages state the Enterprise coverage matrices as shipped; the scanner's code is unchanged from 1.8.2

PATCH under Enterprise's contract-v1 §9: documentation only. In the npm package, only `README.md` and the version in `package.json` differ from 1.8.2.

- **The edition pages and the README state the Enterprise coverage matrices as Enterprise 2.11.0 ships them (documentation only).** SOC 2 reads
  9 covered and 5 partial, NIST CSF 12 and 11, PCI DSS 10 and 18, ISO/IEC 27001 16 and 15, and CIS Controls v8 12 and 28; each was stated
  with more controls covered. The pages name IG1 with CIS's own term, essential cyber hygiene, and no longer state what share of
  cyber-insurance policies require an IG1 attestation: no source is held for it.
- **The repository's `package-lock.json` moves hono from 4.13.21 to 4.13.26 (GHSA-fchq-xxfc-3c5m, low).** The lockfile is not in the npm
  package, so an install from npm resolves hono by its own range, as before.

## 1.8.2 (2026-12-21) — the DNS security audit bounds every record lookup, and a cut lookup is a gap, never a missing record; the OpenSearch scanner asks its ports and schemes at once

- **The OpenSearch scanner (plugin 012) asks its ports and schemes at once, so a host that drops every packet costs one attempt's timeout instead of four (PATCH under Enterprise's contract-v1 §9: a bug fix; the OpenSearch rows keep their shape and order).** It asked 9200 and 5601 over http and then https one after another, each up to `OPENSEARCH_SCANNER_TIMEOUT_MS` (6000 ms), so a firewalled host that answers nothing held it for 24 s (measured 24 050 ms). The four attempts now start together and the scan waits for all of them, so they cost one attempt's timeout. Every attempt is still made: https is asked even when http timed out, because a timeout cannot tell a dropped packet from a slow server. Each port still reports the first scheme in `OPENSEARCH_SCANNER_SCHEMES` that answered, and the error of the last scheme asked when none did. The per-attempt timeout now also covers reading the response body: a server that sent its headers and then stalled held the scan with no limit, and now ends at the timeout with the headers it sent kept as its answer. The plugin declares `budgetBasisSince: '1.8.2'`, so Enterprise's budget census no longer reads timings measured on the sequential code.
- **The DNS security audit (plugin 060) bounds every record lookup by `DNS_AUDIT_TIMEOUT_MS`, and a lookup the bound cuts is recorded as not answered, never as a missing record (PATCH under Enterprise's contract-v1 §9: a bug fix; the result keeps its shape, and the existing not-measured records carry the cut lookups).** Its SPF, DMARC, DKIM, NS, MX, CAA, CNAME and wildcard lookups went to Node's default resolver, which `DNS_AUDIT_TIMEOUT_MS` (5000 ms by default) did not bound, and its 18 DKIM selectors were asked one after another. Against a resolver that never answers (Docker's embedded DNS for a container name, or a silent upstream) the audit took 10-11 s, or ran into the 30 s plugin budget and ended with no result. A run now asks a resolver of its own, sent to the same configured servers (`dns.getServers()`). Each lookup waits at most `DNS_AUDIT_TIMEOUT_MS` and is asked again inside that time, all of a run's lookups share one deadline of twice that, and the DKIM selectors are asked together. A lookup that hits the bound fails with `ETIMEOUT`, so its check is listed under the result's not-measured records and in its reason as a gap, and no "missing" finding (no SPF, no DMARC, no DKIM selector found, no CAA) is drawn from it. An answer that arrives after `DNS_AUDIT_TIMEOUT_MS`, or a lookup the run's deadline (twice that, 10 s by default) leaves unasked, is recorded as not measured where 1.8.1 waited for it. An answer from a resolver that takes longer than about a third of the setting on every attempt can be recorded as not measured, and one that takes longer than about two thirds always is, because each retry starts its wait again. Raise `DNS_AUDIT_TIMEOUT_MS` for a slow resolver; the setting is now listed in `docs/configuration.md` and `.env.example`. The plugin declares `budgetBasisSince: '1.8.2'`, so Enterprise's budget census no longer reads timings measured on the unbounded code.

## 1.8.1 (2026-12-18) — a "name/version" Server header reaches CVE matching; no CPE is built for a version the scan did not read; on Node 26 the TLS scanner reads a target scanned by IP again; `docs/egress-register.md` is re-rendered from Enterprise 2.8.0's register

- **A web server identified by a "name/version" Server header now reaches CVE matching (PATCH under Enterprise's contract-v1 §9: a bug fix; the HTTP service row keeps its shape, and its `program`, `version` and `cpe` change value for such a header).** The HTTP probe recorded the whole Server header as the program, so `Server: nginx/1.18.0` gave the row program `nginx/1.18.0`, which is not a name in the CPE table: the row carried no CPE, Enterprise reported a `cpe_map_miss` coverage gap for it, and no CVE was matched for that server. This is long-standing (measured with Community 1.7.1 and 1.8.0). The probe now records the name and the version separately (`nginx`, `1.18.0`), but only when no other check named the device first, only when the name is in the CPE table (nginx, Apache, Microsoft-IIS, lighttpd and the rest) and only when the whole version follows the slash: dotted numbers, at least three parts (two for IIS, whose versions have two). A shortened version (`Apache/2.4` or `Apache/2`, from Apache's `ServerTokens Minor` or `Major`, or `nginx/1.18`) or one with a suffix (`nginx/1.18.0-1ubuntu1`) keeps its row and its coverage gap: matched against a CVE's version range, `2.4` would list CVEs a 2.4.57 server is not exposed to and miss ones it is. Any other header keeps the row it had, byte for byte. The raw header stays on the row, verbatim, in `info` (`Server: nginx/1.18.0`) and `banner`. **After the upgrade, an Enterprise scan of such a server reports the CVEs matched for the version in its header**, where the scan before reported none: they were never matched before, not newly published. Measured with Enterprise 2.8.0 and its local NVD store (data of 2026-12-18) on an nginx 1.18.0 server: 25 CVE findings, a coverage note for 6 more of medium or lower severity (Enterprise lists at most 25 CVE findings per service below high severity; critical and high are never capped), and an end-of-life finding for nginx, in place of the `cpe_map_miss` gap. `report --since` against a scan made before the upgrade lists those CVEs as not comparable (appeared), with the earlier scan's coverage gap as the reason, not as new findings; a `--watch` started on the new version prints that the service changed and takes its first cycle as the baseline. The compliance outputs for such a host change with them: on that server, controls that read CVE findings moved from pass or partial to fail (among them SOC 2 CC7.1, PCI DSS 6.3.1 and 11.3.1, ISO/IEC 27001 A.8.8, CIS Controls v8 2.2, NIST CSF ID.RA-01, NIST SP 800-171 3.14.1 and GDPR Article 32(1)(d)); HIPAA's control statuses did not change, and "Services detected" did not change. A suppression written against the `cpe_map_miss` gap on that row matched no finding before (a coverage gap is routed to no control) and matches none after; a CVE finding on the row is suppressed only by a suppression whose title pattern names it. The matching is by the version the header names, as for every other service: a distribution package can carry fixes without changing that version. Not changed: the Web App Detector's row for the same server (the server's name as its `service`, no `program`) still reaches no CVE lookup; where the HTTP probe read the same header on that port, its row carries the lookup.
- **No CPE is built for a version the scan did not read (PATCH under Enterprise's contract-v1 §9: a bug fix; `generateCpe` keeps its signature and returns `null` for the probes' placeholder `Unknown`).** A bare `Server: nginx` header (nginx with `server_tokens off`) gave the row version `Unknown` and the CPE `cpe:2.3:a:f5:nginx:Unknown:…`, and Enterprise 2.8.0's local NVD store listed 42 CVE ids for it (measured 2026-12-17): findings for a version the scan never read. It is not nginx's alone: every name in the CPE table builds such a CPE, and a bare `Server: Apache` (Apache httpd with `ServerTokens Prod`) gave 170 CVE ids under `apache:http_server` (measured 2026-12-18, the same store). `generateCpe` now gives no CPE for `Unknown`, the value the probes write when they read no version, so such a service ends as one coverage gap with no CVE (measured on that Apache server: 0 CVE ids, one gap). On such a host, Enterprise controls that read CVE findings can move from fail to pass (measured on that Apache server with Enterprise 2.8.0: SOC 2 CC6.8 and CC7.1, PCI DSS 6.3.1, 6.3.3 and 11.3.1): the pass means no CVE finding was produced, not that the server was checked. Its version was not read, and the coverage gap the scan reports for it is routed to no control. A null or empty version is unchanged. `generateCpe` also no longer builds `cpe:2.3:a:undefined:undefined:…` for a program named like a JavaScript object property (`constructor`); it gives no CPE. With Enterprise 2.8.0 the gap's reason reads that the program is not in the CPE alias table, which is wrong for nginx; Enterprise's next patch gives it the no-version reason. The Enterprise peer floor does not move.
- **On Node 26 the TLS scanner reads a target scanned by IP again (PATCH under Enterprise's contract-v1 §9: a bug fix; the TLS rows keep their shape).** For a target scanned by IP that has no reverse DNS name and no `TLS_SCANNER_SNI`, or with `TLS_SCANNER_SNI` set to an IP, the scanner handed the IP to Node's TLS as the server name, which RFC 6066 does not allow: Node 24 printed a deprecation warning (DEP0123) and went on, and Node 26 refuses it, so every TLS port of such a target read "NOT MEASURED — not probed: TLSv1, TLSv1.1, TLSv1.2, TLSv1.3 (ERR_INVALID_ARG_VALUE: this runtime's TLS cannot offer them)", a reason that names the runtime (measured with Community 1.8.0 on Node 26.15.1, against a router scanned by IP: five ports, 443 among them). The scanner no longer sends an IP as the server name, and the row no longer names a server name that was not sent ("SNI: <IP>" for a `TLS_SCANNER_SNI` IP); a hostname, a reverse DNS name and a `TLS_SCANNER_SNI` name are sent and named as before. On Node 26.15.1 that router now reads TLS 1.2 and 1.3 on port 443, the same rows as on Node 24.24.0; on Node 24 the rows did not change, and the deprecation warning is no longer printed. A target with a reverse DNS name was not affected, and neither was the certificate auditor, which never sent an IP as the server name.
- **`docs/egress-register.md` is re-rendered from Enterprise 2.8.0's egress register (documentation).** The feed-sync row (`nvd-feed-sync`) reads "Pro and Enterprise, from Enterprise 2.8.0" where 1.8.0's copy read "from the Enterprise release after 2.7.0", and the reading note above the table, which said a row notes where "the latest published Enterprise release, 2.7.0, lacks a connection or had another default", now says that a row for a connection that an earlier Enterprise release lacked names the release it starts in, and a row whose default was different in earlier releases gives that default and the last release that had it. No connection, destination, trigger, default, switch or class of data changed. The document is byte-equal to the copy in the published Enterprise 2.8.0 package.

## 1.8.0 (2026-12-16) — the MCP tool `get_vulnerabilities` sends nothing under `NSAUDITOR_OFFLINE_ONLY=1`; the CVE lookup asks NVD under the vendor names it files nginx, vsftpd and bftpd under today, and the CPE table lists the other names NVD files a product under; the NVD client keeps to the request limit when many requests wait; the run record keeps whether a scan could ask the live NVD API; the EULA is Version 2.1

- **WITHDRAWN: the README's "client-facing deliverable" wording (documentation).** The README called `report --format executive` "Client reporting" and "a client-facing deliverable — an HTML report a consultant sends to their customer". A Pro or Enterprise licence covers the buyer's own organisation, and client work goes through the partner program, so the README now describes the report as one for your own organisation (leadership, the board, the IT manager, the security team). The command, its formats and its output are unchanged. Earlier entries below that call it a client report or a client-facing deliverable are a historical record.
- **The README, `docs/architecture.md`, `docs/configuration.md` and `docs/editions.md` describe Enterprise's new CVE-lookup default (documentation).** From the Enterprise release after 2.7.0 a scan's CVE matching reads the local NVD store and asks NIST's NVD API only with `NSAUDITOR_NVD_ONLINE=1`; with Enterprise 2.7.0 and earlier it asks by default unless `NSAUDITOR_OFFLINE_ONLY=1`. The pages now say which, name `feed sync` and the `--out-dir` carrier, and the configuration page lists `NSAUDITOR_NVD_ONLINE` and the two KEV/EPSS paths with their default, `<store>/exploit/`.
- **The EULA is Version 2.1, and its §6 says more exactly what leaves the machine (documentation; the operator's word, 2026-12-16 UTC; its effective date set at this release).** This copy's §6 said that the Software operates entirely within your infrastructure and that scan data reaches an AI provider "after redaction", and had no §6.6. §6.1 now says the Software's outbound connections are limited to six categories, each listed with its trigger and default state in Enterprise's egress register: the targets you scan and the hosts a scanned target itself names (an HTTP redirect chain, a UPnP device's description URL); link-local multicast discovery (mDNS, LLMNR, SSDP, WS-Discovery); your own cloud provider's APIs; the DNS resolvers and, for DNS-posture checks, the authoritative name servers; the public vulnerability-data sources (NIST NVD, CISA KEV, EPSS); and the opt-in third-party services you configure (an AI provider, a GRC platform, an RFC 3161 time-stamp authority, a notification webhook). §6.4 says redaction is on by default and masks identifiers such as IPv4 addresses and AWS account IDs, while hostnames, email addresses, certificate subjects, cloud resource names and the text of findings can remain. The new §6.6 says how vulnerability data is looked up: a local NVD copy built with Enterprise's `feed sync` or imported; what `feed sync` downloads; a scan's NVD query only with `NSAUDITOR_NVD_ONLINE=1` (by default in the Pro and Enterprise Editions 2.7.0 and earlier); `get_vulnerabilities` sending the CPE its caller supplies to NIST, and honoring `NSAUDITOR_OFFLINE_ONLY=1` from this release; and that the egress register is distributed with the Pro and Enterprise Editions, not with this package. A document generated from the register, `docs/egress-register.md`, now ships in this package and in Enterprise's, and §6.6 cites it: every outbound connection with its editions, destination, trigger, default, switch and the class of data that leaves, and, where the latest published Enterprise release differs, that release's default. The Enterprise copy reads the same from the Enterprise release after 2.7.0; Enterprise 2.7.0 ships Version 2.0.
- **The run record keeps whether the scan could ask the live NVD API, and the delta no longer credits a lookup that did not run (MINOR under Enterprise's contract-v1 §9: two added optional fields, `onlineLookup` and `offlineOnly`, on the run record's `nvdCache`; null when the Enterprise package did not report them).** From the Enterprise release after 2.7.0 the scan's online NVD lookup is off unless `NSAUDITOR_NVD_ONLINE=1` is set. On the first scan after that upgrade, a host with no local NVD store gets coverage gaps where it had CVE rows, and the delta's "Vulnerability data" detail named "the NVD API, asked live", or the response cache, for that run, though neither was asked. Now a run whose lookup was off and whose store answered nothing reads "none: no local NVD store answered and the online lookup was off (not checked)", so a CVE row missing after the upgrade reads as not checked, never as fixed; an expired store that answered its matches is named as the store. A run record written before these fields keeps the words it was written under.
- **`nsauditor-ai feed bundle --out-dir <dir>` (Enterprise) writes a carrier directory, `--deltas-only` carries `feed sync`'s change files alone, and `feed import --file <dir>` takes that directory of NVD files you downloaded (MINOR under Enterprise's contract-v1 §9: new options).** Forwarded to the Enterprise package, which decides everything: the carrier holds every NVD year file and change file whole, under its own name, with a manifest of their SHA-256s, and the import checks every file against it before the store is touched. This CLI prints how many files and CVE records were carried, the year files and change files among them, and any file left out; for an import, the store's NVD data date, and each year the carrier could not bring up to date (or that the store holds no dated year), exiting 2 if any, and where the carried KEV and EPSS were placed: with no `--extras-dir`, in `<store>/exploit/`, which a scan reads by default (Enterprise's note is printed); with `--extras-dir <dir>`, there, with the env lines to set. `--out` (one merged file) is unchanged.
- **`nsauditor-ai feed sync` (Enterprise) builds and updates the offline NVD store from NIST and downloads CISA KEV and FIRST EPSS (MINOR under Enterprise's contract-v1 §9: a new command).** It forwards to the Enterprise package, which decides everything; this CLI prints what was downloaded, the store's NVD data date and any missing year, why no change was fetched when none was due, where KEV and EPSS were written (`<store>/exploit/`, which a scan reads by default, so there is no env line to set; a set `NSAUDITOR_EXPLOIT_KEV_STORE` or `_EPSS_STORE` naming another file is named, since it wins at scan time), and each part that did not complete, and then exits 2 if any part did not. `--cache-dir` names the store directory (default: the one every scan reads); `--no-exploit-intel` skips KEV and EPSS. A scan never fetches; the command sends year numbers and date windows, and `NVD_API_KEY`, when set, to NIST only. Refused under `NSAUDITOR_OFFLINE_ONLY=1`. An Enterprise package without the command is named as too old instead of failing.
- **The CVE lookup names the vendor NVD files nginx, vsftpd and bftpd under today (PATCH under Enterprise's contract-v1 §9: a bug fix; the service's `cpe` field keeps its shape and changes value for these three programs).** The CPE table named `nginx:nginx`, `beasts:vsftpd` and `bftpd:bftpd`. NVD files these products' CVEs under `f5:nginx`, `vsftpd_project:vsftpd` and `bftpd_project:bftpd`, so a lookup with the old names matched almost nothing, and the service read as having no known CVEs. Measured on 2026-12-16 against the NVD API, old name then new: nginx 1.18.0 0 and 6 CVEs (5 HIGH, CVE-2021-23017 among them); vsftpd 2.3.4 0 and 3 (CVE-2011-2523 CRITICAL among them); bftpd 1.6.6 1 and 2 (CVE-2017-16892 HIGH, CVE-2020-6835 CRITICAL). The former names stay in the table as other names of the product (the next entry), so from the Enterprise release after 2.7.0 a CVE NVD files only under one of them is still matched by Enterprise's lookup: bftpd 1.6.6 still returns CVE-2007-2010, filed under `bftpd:bftpd`. Enterprise 2.7.0 asks one name per product, which for these three is now the new one: with it, a CVE NVD files only under a former name is no longer reported, and while the same program and version still answer, the delta reads the missing row as a change in the vulnerability data, not as a fix. Measured on 2026-12-16 in a local NVD store of every year file (1999 to 2026, NVD data as of 2026-12-10): four CVEs are filed only under a former name, CVE-2004-0042 and CVE-2004-2259 (vsftpd) and CVE-2007-2010 and CVE-2007-2051 (bftpd); both CVEs under `nginx:nginx` are also filed under `f5:nginx`. Whether a service loses one depends on its version: bftpd 1.6.6 loses CVE-2007-2010. The `cpe` value in a scan's conclusion and in the CSV export changes for these three programs. With Enterprise, the first scan after the upgrade reports these CVEs as new findings: they were there before and went unreported.
- **The NVD client keeps to the request limit when many requests wait, and sends them in the order they were asked (PATCH under Enterprise's contract-v1 §9: a bug fix; `RateLimiter` keeps its constructor and `wait()`, `NvdCache` its methods).** A request that found the window full (5 per 30 s with no key, 50 with one) slept once and then went out without looking again, so every request the window held back went out in the same instant: twelve asked at once with no key sent 5, then 7 together, more than the NVD API allows in 30 s. Now a request goes out only when the window has room, and requests go out in the order they were asked: the response cache, read when a client first needs it, is now read once for every lookup waiting on it (each lookup used to start its own read, so lookups reached the limit in the order their reads finished; a late read could also replace an answer another lookup had just cached). The limit is per client, and each client keeps its own: two clients in one process (Enterprise builds one for each host it reads) can together exceed the NVD API's limit.
- **The CPE table lists the other names NVD files a product under (MINOR under Enterprise's contract-v1 §9: an added optional field, `alsoFiledAs`, on `CPE_MAP` entries; `generateCpe` is unchanged).** NVD renamed products and kept former vendors, so one product's CVEs sit under more than one vendor:product. Measured 2026-12-16 against the NVD API: nginx 1.24.0 returns 2 CVEs under `f5:nginx` and 28 more under `f5:nginx_open_source` (16 HIGH); MySQL 8.0.33 returns 111 under `oracle:mysql` and 125 more under `oracle:mysql_server`. Fifteen of the 28 entries now list their other names: nginx, MySQL (six), Redis (`redislabs`), IIS (`internet_information_server`), ProFTPD, Pure-FTPd, bftpd (three former vendors), vsftpd (`beasts`), Elasticsearch, Exim, Postfix, Dovecot, dnsmasq and Unbound. Each was chosen from a census of the NVD year files and checked against its records; names of other products that share a word (Oracle HTTP Server, F5's commercial NGINX products, Node.js MySQL libraries, distro packages) are not listed. Community's own scan does no CVE lookup; Enterprise's lookup reads the field from the Enterprise release after 2.7.0 (Enterprise 2.7.0 asks the primary name only).
- **The MCP tool `get_vulnerabilities` sends nothing under `NSAUDITOR_OFFLINE_ONLY=1` (MINOR under Enterprise's contract-v1 §9, documented, like the GRC push refused under the same setting in Enterprise 2.6.0).** The offline setting stopped the scan's NVD lookups, but this Pro MCP tool still queried services.nvd.nist.gov on every call. With `NSAUDITOR_OFFLINE_ONLY=1` (exactly `1`, as on the scan path) set for the MCP server, the tool now refuses before any request, and its message says how to lift the setting: remove it from the server's environment (the env block of the MCP client's config, or the file that block names with `NSA_ENV_FILE`) and restart the server. It refuses rather than return an empty list, because "0 CVEs" would read as "no known vulnerabilities". The tool's description says so. Without the setting, or with any other value, the tool looks the CPE up as before.

## 1.7.1 (2026-12-14) — the HTML AI report no longer loads an image the model wrote (a security fix), and removes a link the model wrote to any site whose address holds a marked CVE id

- **The HTML report no longer loads an image the model wrote (a security fix; PATCH under Enterprise's contract-v1 §9: a report fix, no file's data changes).** A markdown image in the AI text, such as `![x](https://example.com/p.png?d=…)`, rendered as an `<img>` in `scan_response_ai.html`, so opening the report fetched that address. Every published release from 0.1.0 through 1.7.0 is affected: 0.1.0's registry tarball already renders the AI text with markdown-it's default image rule, and no commit before this one changes that rule. Text from the scanned host reaches the prompt, so a hostile banner could steer the model to write an image address that carries scan data, and the report has no Content Security Policy. Every image in the AI text is now shown as text, its alt text and its address (`[image not loaded: x] https://…`), for an inline, reference-style, titled or linked image, an http or scheme-relative address and a `data:` image. Nothing is fetched when the report opens; the address can still become an ordinary link, as any address the model writes does, which fetches only when the reader follows it. The admin raw report and the executive report already escaped the same input (`tests/report_html_no_remote_image.test.mjs` drives all three). A report written by an earlier release is not corrected: it still loads the image when opened; write it again with 1.7.1, or do not open one from a scan of a host you do not trust. Not covered: an address holding `&` is shown as `&amp;amp;`, from the existing bare-URL linking, and its link opens that altered address.
- **The HTML report removes a link the model wrote to any site whose address holds a marked CVE id (PATCH under Enterprise's contract-v1 §9: a report-quality fix; no file's data changes).** The entry below removed such a link only on nvd.nist.gov, so a link to cve.org, MITRE, an advisory search or a vendor page that held a red or amber id kept working unless its whole text was the id. The address is now read percent-decoded on any site, and the link is removed with its text kept; a trailing dot on the host and a scheme-relative address are the same case. A link whose address holds no marked id stays, and an id is matched whole (`tests/report_html_marked_any_site_unlink.test.mjs`). Not covered: an id that appears only inside an encoded address is never marked, so its link stays and the notice does not name it.
- **The HTML report removes a link the model wrote to an nvd.nist.gov address that holds a marked CVE id (PATCH under Enterprise's contract-v1 §9: a report-quality fix; no file's data changes, and `nsauditorMeta.cveCheck` keeps its shape).** In 1.7.0 the HTML report removed such a link only when its whole text was the marked id. A link with other text, the id plus other words, a bare or `<…>` address, a reference-style link, an address with a query or a fragment, a port, an encoded id, NVD's older address form, an NVD search or the NVD API kept working, so a reader could follow it to NVD for an id the scan did not find. The address is now parsed, and each of these is removed with the link's text kept, for a red id (not a scan finding) and an amber one (listed by the scan, not attributed); a bare address stays as text and is not linked again. A model-written link for an id the scan found stays. (Widened to every site by the entry above.) `scan_response_ai.txt` and `scan_response_ai.json` are unchanged.

## 1.7.0 (2026-12-13) — the AI text may name only the scan's own CVE findings, and a check marks any other id and records it in `nsauditorMeta.cveCheck`; a scan on a network with no default route finishes, and a multi-host scan that scanned no host exits 2; three scanners no longer put their own placeholder text in a banner, the FTP check reads letter-suffix versions, and "Services detected" counts open services only; the address guard refuses AWS's IPv6 instance-service range, Oracle Compute Classic's metadata address and NAT64 spellings; the delta classifies the `banner_not_identified` gap class

- **The AI text may name only the scan's own CVE findings (MINOR under Enterprise's contract-v1 §9: `scan_response_ai.json` gains the field `nsauditorMeta.cveCheck`; the prompt rules and the marks in the text are text changes).** Until this release every prompt mode let the model name a CVE id whenever a product and version were in the payload, and nothing checked the response. So the "Confirmed Vulnerabilities" table could list CVE ids that no scan artifact held, taken from the model's memory, including ids whose published range does not cover the version shown. The HTML report showed every such id as a green NVD link. Two changes:
  - **The prompt.** Every prompt mode now tells the model to name a CVE id only when it is one of the scan's CVE findings, to put a coverage-gap note's id in the Leads table, and to recommend an update only where the payload shows the installed version, otherwise to recommend checking whether an update exists. These are instructions to the model, not a guarantee.
  - **The check.** A deterministic check runs after the response arrives and before any file is written. It first removes the check's own marks and notice wording wherever the text arrived with them, and says so when it did. It then marks every CVE id that is not one of the scan's CVE findings where it stands, opens the text with a notice naming those ids, and records them in `nsauditorMeta.cveCheck`. A listed id is marked `[listed by the scan, not attributed]` and any other `[not a scan finding]`. The HTML report takes that verdict from the check as data, never from the text: it shows the first in amber and the second in red, and links neither to NVD.

  The scan's CVE findings are the ids the engine attributed to a service: the Enterprise finding queue's `evidence.cve`, and any CVE field on a payload service. They are read from those records, never from text, so a banner or service name that quotes an id does not count. An id from a coverage-gap note for a CVE that NVD files without a version is the listed class. A response that names no CVE id and carries none of those marks is unchanged. The check reads ids in the standard form (an ASCII hyphen or the dashes U+2010 to U+2014, and the slash shorthand); an id written another way is not seen. It does not judge whether a CVE the scan found applies to the version shown. See docs/openai.md, "CVE ids in the AI text".
- **The delta classifies one more Enterprise gap class (MINOR under Enterprise's contract-v1 §9: an added row in `ENGINE_GAP_CLASS_KIND`).** `banner_not_identified` is a service that answered where the scan identified no product in what it collected. It is classified as a lookup failure, as `no_version_detected` is. Nothing in this release, and no released Enterprise, writes that class. The row is here so that this release's delta reads the record when an Enterprise that writes it is installed: the port's earlier CVE rows are set aside as an evidence gap instead of being read as resolved, and rows on other ports keep their verdict. Not covered: when a later scan collects no banner on that open port, nothing is recorded, and the earlier CVE rows still read as resolved (`tests/scan_delta_banner_not_identified.test.mjs`).
- **Three plugins no longer put their own placeholder text in a banner (MINOR under Enterprise's contract-v1 §9: a value change in `response_banner` and the service `banner`, and a new optional row field `debug`).** A service's banner is meant to be what the port sent (`utils/conclusion_utils.mjs`). Three plugins wrote their own text there, and when the port's own record had no banner the concluder copied it onto that record, whose program was Unknown. The TLS Scanner wrote `{"ciphers":{}}` on a port that negotiated no cipher, for example plain HTTP on 443. The OpenSearch Scanner wrote `{"headers":{},"body":null,"scheme":null}` on a port that returned no HTTP answer (9200 is in the default port list). The DNS Scanner's service took the AXFR test's outcome text ("AXFR timeout", "AXFR refused (rcode=5)") as its banner when that was the row it picked. Each now writes null there. A TLS banner is still the negotiated ciphers and an OpenSearch banner is still the HTTP answer, as before. The AXFR text stays in the service's `info` and in the evidence row. With `TLS_SCANNER_DEBUG` or `OPENSEARCH_SCANNER_DEBUG` on, the plugin's error messages are no longer inside the banner JSON: they are in the row's own `debug` field. Driven per plugin: the concluded service differs only in `banner`, its status never rested on the placeholder, and a `report --since` from a run with the old values reads no new, resolved or changed row (`tests/tls_scanner_no_cipher_banner_null.test.mjs`, `tests/opensearch_scanner_no_answer_banner_null.test.mjs`, `tests/dns_scanner_axfr_row_no_banner.test.mjs`). Every line in `plugins/` that writes a banner is now declared with its class in `tests/banner_write_site_census.test.mjs`, so a new one fails until it is classified. The SYN Scanner's `buildNmapArgs` is a named export, so that a test can check that it asks nmap for no version detection: nmap's version text would land in the banner.
- **The FTP banner check reads a version with a letter suffix (PATCH under Enterprise's contract-v1 §9: a bug fix; the plugin's result keeps its shape).** The single-line banner pattern took the version as digits and dots only, so a ProFTPD letter release (the banner `220 ProFTPD 1.3.4b Server (…) [address]`, measured on a LAN router 2026-12-13) read "No recognizable FTP banner": program and version Unknown, so no CPE was built and no CVE lookup ran for the port. The version may now end in one or two letters and optional digits glued to it (`1.3.4b`, `1.3.5e`, `1.3.6rc4`). It is kept as observed, and `utils/cpe.mjs` splits it into the CPE version and update fields (`cpe:2.3:a:proftpd:proftpd:1.3.4:b:*:*:*:*:*:*`). NVD's CPE dictionary files 1.3.4b in that form. It files some letter releases with the letter inside the version field (1.3.5e); asked with the split form for 1.3.5e, NVD's CVE API returned every CVE it returned for the dictionary form (measured 2026-12-13). A banner with no version still reads Unknown, and so does a suffix that does not end the token (`1.3.4bServer`), follows a separator (`1.3.4-b`) or is a longer word (`2.0beta`) (`tests/ftp_banner_letter_suffix_version.test.mjs`). Which CVEs then match is decided by Enterprise's CVE lookup; this release does not change it.
- **A scan no longer ends when mDNS cannot be sent (PATCH under Enterprise's contract-v1 §9: a bug fix; the DNS-SD plugin's result keeps its shape, and the failure row is the one its own error path already wrote).** On a network with no default route (a Docker `--internal` network, measured 2026-12-13), the DNS-SD Service Scanner's multicast query failed with `send ENETUNREACH 224.0.0.251:5353`. The dnssd library re-emits that as an `error` event, the plugin did not listen for it, and Node ended the whole scan with exit 1, leaving the run record's `finishedAt` empty. The plugin now records the failure as one row, `DNS-SD discovery failed: <message>`, returns the host as not seen by DNS-SD, and the scan continues. A second failed send still in flight after the first one stopped the library's shared network interface is caught too; that case was constructed in a test, not seen in the field (`tests/dnssd_send_error_no_crash.test.mjs`).
- **A scan no longer ends when the WS-Discovery probe cannot be sent (PATCH under Enterprise's contract-v1 §9: a bug fix; the plugin's result keeps its shape, and the failure row is the one its own error path already wrote).** On the same Docker `--internal` network, once the DNS-SD plugin no longer ended the scan, the WS-Discovery Scanner did (measured 2026-12-14 with this release packed): its multicast send failed with ENETUNREACH, the send callback closed the socket, and the discovery timer, never cleared, closed it a second time. Node threw `ERR_SOCKET_DGRAM_NOT_RUNNING` from the timer, and the scan exited 1 after its report and run record were written. The plugin now ends discovery once, on whichever of a failed send, a socket error or the timer comes first, and records the failure as its one `WS-Discovery scan failed` row. Measured on a Docker `--internal` network with this release packed: the scan exits 0, its run record's `finishedAt` is set, and the DNS-SD and WS-Discovery plugins each return one failure row. The socket-error path (here a failed bind) was constructed in a test, not seen in the field (`tests/wsd_send_error_no_crash.test.mjs`).
- **The address guard refuses AWS's IPv6 instance-service addresses, Oracle Compute Classic's metadata address and NAT64 spellings of blocked addresses, and a multi-host scan that scanned no host exits 2 (PATCH under Enterprise's contract-v1 §9: bug fixes).** `fd00:ec2::23`, the EKS Pod Identity Agent's IPv6 address (AWS documents it beside 169.254.170.23 as where pods ask for credentials), was classed as a unique local address, so it was refused only without `NSA_ALLOW_ALL_HOSTS` and the refusal printed the command that admits it. The guard now refuses all of `fd00:ec2::/32` in every configuration, as it did the metadata address `fd00:ec2::254` alone: AWS documents the instance metadata service, DNS resolver, time sync and Pod Identity addresses there. The refusal names the range and prints no command. `192.0.0.192`, Oracle Compute Classic's metadata address, is now refused as a cloud metadata endpoint. An address in the NAT64 well-known prefix `64:ff9b::/96` is now classified as the IPv4 address it embeds, so `64:ff9b::a9fe:a9fe` (169.254.169.254) is refused and the NAT64 address of a public IPv4 address is not. A NAT64 spelling of a loopback address is described as behind the NAT64 translator, not as this machine, and its refusal prints no command. Not covered: the local-use NAT64 prefix `64:ff9b:1::/48` and a network's own NAT64 prefix. A multi-host scan (a `--host-file`, or a `--host` list or range) in which every host was refused by the guard or did not resolve printed each failure and exited 0; it now exits 2 with `no host was scanned: R refused by the address guard, U did not resolve`, as a single refused or unresolved host does, after the output and the run record are written. A scan where at least one host was scanned exits as before. Not changed: `--watch`, whose cycles keep running when no host was scanned (`tests/net_guard_aws_nat64_all_refused.test.mjs`).
- **The markdown report's "Services detected" counts open services only (PATCH under Enterprise's contract-v1 §9: a bug fix in the report's text; no field changes).** `scan_report.md` counted every row of its Services table, so a host with one open port read "Services detected: 5": the other four were probes that got no answer (DNS on 53/udp, NetBIOS on 137/udp, UPnP on 1900 and LLMNR on 5355, each status `unknown`; measured 2026-12-13). The count now includes only rows with status `open`, the rule the HTML report's "Open Services" table and the summary's "Open:" list already use. Where the table also lists rows with another status, the line says how many and that they are not counted, for example `1 open (the Services table below also lists 4 probed ports whose status is not open; they are not counted here)`. The Services table still lists every row with its status. The scan history's `servicesCount` still counts every row, and its `openPorts` lists the open ones (`tests/report_md_services_detected_open_only.test.mjs`).
- **README corrections (no code change).** The restricted offline installation tarball was described as "amd64 only". It is not limited to one architecture: the install script in the restricted tarball is proven on native `aarch64` with the network interface down, and the amd64-only limit belongs to the Enterprise container image. Offline licence validation was said to run at "every tier"; it runs at every licensed tier, and Community has no licence. The AI output-file rows and the AI Analysis section now describe the CVE-id check above. A missing full stop in the `--since` row is restored (`tests/readme_airgap_tarball_not_amd64_only.test.mjs`, `tests/readme_licence_validation_every_licensed_tier.test.mjs`, `tests/readme_ai_cve_check_wording.test.mjs`).
- **The Enterprise plugin catalogue corrected (`docs/enterprise-plugins.md`; no code change; the file is not in the npm package).** Every plugin row was checked against what that plugin's code emits. Sixteen rows' SOC 2 cells now name exactly the controls Enterprise's `soc2.json` routes from that plugin's findings: eight named a control no rule reaches (1190 also named "Privacy", a category the engine does not map), and nine left out a control the data does route. Twenty rows' descriptions were rewritten from the findings each plugin emits. 1100 lists the checks it runs (disabled stage transitions, a production stage with no prior manual approval, the source provider, CodeBuild `privilegedMode`, and the service roles it passes to IAM review) in place of six it does not run (it delegates the IAM wildcard analysis to 1030). 1080's runtime end-of-life finding is HIGH, not CRITICAL, and 1080 reads no VPC or KMS setting. 1130's air-gap attestation covers six access-control mechanisms, not twelve. 1090 refuses five commands by exact name. The plumbing note no longer says that every plugin refuses `Get*` / `Retrieve*` / `Read*` calls: four plugins share a guard that refuses write verbs. No mapping changed, so the SOC 2 matrix stays 10 covered + 4 partial. An Enterprise test holds each SOC 2 cell to the data, and the guard names, the plugin counts and 1025's allowlist size to the code.

## 1.6.0 (2026-12-13) — the executive report and `report --since` read the findings a service check records on the service row; a `TLS_SCANNER_VERSIONS` name the runtime refuses no longer hides the host's TLS, and a weak TLS version is compared only where both scans measured it; the Port Scanner's refused ports passed to later plugins (`ctx.tcpClosed`) and `grc push --allow-unsigned`; an MCP tool list over 32 KB now raises its Critical finding, a port that refused Ping Checker's fallback no longer reads open, and the MCP Scanner is bounded in time; paired with Enterprise 2.6.0

- **The executive report, `report --since` and the history count read the findings a service check records on the service row (MINOR under Enterprise's contract-v1 §9: added optional fields on the report rows; the history count's basis moved).** A finding the concluder records as a flag on a service row (an MCP finding, a dangerous HTTP method, an anonymous FTP login, an SMB null session, a DNS zone transfer, an SNMP default community, weak SSH algorithms, weak TLS protocols or ciphers, a self-signed or expired certificate) was graded by `--fail-on`, SARIF, the Markdown report and the history line's service checks, and read by nothing that builds the executive report. On a host where `--fail-on critical` failed on the MCP anonymous tool list, the executive report's severity chart read CRITICAL 0 (a false clean in 1.5.0 and earlier). Each such finding is now a row of the executive report (severity chart, Top Risks, findings table), of `report --since` and of the history count, at the severity `--fail-on` and SARIF print.
  - The TLS-certificate audit (040), the debug-endpoint audit (050) and the DNS-security audit (060) already wrote these findings where the report reads them, so they are not listed twice. A finding of theirs that no row of that audit matches (the same severity and text, on the same port where the row names one) is listed from the flag.
  - At Pro and Enterprise, an analysis agent's finding that restates the same flag on the same port (anonymous FTP, an SNMP default community, weak TLS protocols or ciphers, weak SSH algorithms, a self-signed or expired certificate) is set aside, so the finding is one row, and the agent's remediation text stays on it. The row takes the flag's title and severity: anonymous FTP reads CRITICAL where the agent's row read MEDIUM, and a weak cipher or SSH algorithm is one row each where the agent wrote one row per port. SSLv2 and SSLv3 keep the HIGH the agent gave them (the next entry). A default SNMP community, which two agents each wrote, is one row. Driven at Pro over a self-signed certificate with TLS 1.0 and 1.1 enabled: the queue held three such agent entries, the page listed three MEDIUM rows with their remediation, and SARIF read `warning` for each. Enterprise's compliance packs, MTTR and GRC push read the finding queue, not these rows, and keep the agent's entries, so anonymous FTP reads MEDIUM there and CRITICAL in the report, in SARIF and at `--fail-on`.
  - `report --since` reads both runs' saved service checks. A finding present in both reads unchanged. It reads new only where the earlier run measured its check, and resolved only where this run did. Otherwise it is not comparable, with the reason: `service-check-not-measured`, or `service-checks-not-recorded` where the earlier run saved no service set for the host.
  - A certificate's expiry is judged at the run's recorded scan time, as that run's SARIF and history line judged it, so a saved run prints the same report whatever day it is rendered, and each side of `--since` is judged at its own scan time. A run that recorded no scan time is judged when the report is made, and the row says so.
  - The history count includes these findings, so its basis is now `loader-shaped-v3`. The first scan after the upgrade says the count is not comparable instead of printing a jump.
  - Known limits: on a port the TLS-certificate audit (040) also audited, a weak protocol or cipher is listed by 040 and by the TLS scanner (011), each at its own severity, as SARIF already lists it.
- **The weak TLS protocol finding grades SSLv2 and SSLv3 High (PATCH under Enterprise's contract-v1 §9: a grade change with no frozen-shape change; the release stays MINOR for the entry above).** The service-flag table graded every weak protocol Medium. SSLv2 and SSLv3 now grade High, and TLS 1.0 and 1.1 stay Medium. The grade is declared beside the code that records the protocol, in the TLS scanner (011), and every reader takes it from there: on a service record that carries SSLv2 or SSLv3, `--fail-on high` exits 1, the SARIF result reads `error` where it read `warning`, and the Markdown report, the executive report and its severity chart read HIGH. At Pro and Enterprise this is the grade the crypto agent already gave these two protocols.
  - What it reaches: 011 cannot record either protocol in a live scan. It negotiates each version with Node's TLS, and Node refuses SSLv2 and SSLv3 as a protocol version (`ERR_TLS_INVALID_PROTOCOL_VERSION`, measured on Node 24.24.0). A server that accepts SSLv3 is therefore not reported as accepting it, before or after this release. The new grade applies to a service record that carries the name.
  - `report --since` grades both runs with the table of the release that renders them, so a saved record that carries SSLv3 reads HIGH when rendered again, whichever release saved it, and the row reads unchanged across the upgrade, never new.
  - Naming SSLv2 or SSLv3 in `TLS_SCANNER_VERSIONS` does not make 011 probe them: the row says the name was not probed (the next entry).
- **TLS Scanner (011): a `TLS_SCANNER_VERSIONS` name that Node's TLS refuses no longer loses every TLS port (MINOR under Enterprise's contract-v1 §9: a bug fix, and added optional fields: `failedPorts` on 011's result, `notProbed`, `measured`, `versionsOffered` and `versionsUnanswered` in a row's `tlsEvidence`, `tlsVersionsOffered` and `tlsVersionsUnanswered` on its service record, `tlsAnsweredNoHandshake` in a row's `tlsEvidence` and `tlsNoHandshake` on its service record; a false clean in 1.5.0 and earlier).** `TLS_SCANNER_VERSIONS` names the versions 011 offers, one handshake each, and Node's TLS takes only `TLSv1`, `TLSv1.1`, `TLSv1.2` and `TLSv1.3`, spelt exactly. Any other name (SSLv2, SSLv3, `TLSv1.0`) made Node throw before anything was sent, and the throw dropped the port's whole result, on every TLS port of the host. Driven before this fix with two local servers, one accepting TLS 1.2 and later and one accepting TLS 1.0 and later: the default list read both ports and graded TLS 1.0 and 1.1 on the second; with `TLSv1.0` or `SSLv3` in the list, 011 wrote no row for either port, so the host read as having no weak TLS, and with `TLS_SCANNER_DEBUG` set it read both as "No TLS supported", closed.
  - A refused name is now not probed, and the row says so with Node's code, for example "not probed: SSLv3 (ERR_TLS_INVALID_PROTOCOL_VERSION: this runtime's TLS cannot offer it)". The other names are still probed, and the port's row and record read as they do with the default list: with `SSLv3` added, the second server still reads TLS 1.0 and 1.1 as weak protocols.
  - Where every name on the list is refused, the port reads "NOT MEASURED — not probed: …". Its record's status is `unknown`, not closed, and it carries no TLS quality field, so nothing about it reads clean; `failedPorts` lists the port with the same reason. With Enterprise, a port the Port Scanner saw open and 011 could not measure this way is read as a port a probe could not measure. With `TLS_SCANNER_DEBUG` set, the ports no longer read closed.
  - A misspelt name in place of a real one leaves that version unprobed: `TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3` does not offer TLS 1.0, so the second server reads TLS 1.1 as its only weak protocol, and the row names `TLSv1.0` as not probed.
  - A weak-protocol finding is now compared only where both runs offered its version. 011's record lists the versions it offered (`tlsVersionsOffered`: each listed name Node's TLS accepted and 011 tried, answered or not; one that got no answer is not compared either, as the next bullet says). Where an earlier run recorded TLS 1.0 as weak and a later run did not offer it (a misspelt name in its place, or a list narrowed on purpose, such as `TLSv1.2,TLSv1.3`), `report --since` reads the finding not comparable ("the TLS scanner did not offer TLSv1 in this run"), and the history line reads it not compared, with the same reason. Before this fix both read it resolved and cleared. The other way round, a version the earlier run did not offer never reads new: not comparable in `report --since`, first observed on the history line, where before this fix it read new and appeared. A version offered in both runs and gone still reads resolved and cleared.
  - A version whose probe got no answer is not compared either. 011's record lists the offered versions that got none (`tlsVersionsUnanswered`, and `versionsUnanswered` in the row's `tlsEvidence`): the probe timed out, or its connection could not be made (refused, or no route). The record carries the field only where a version went unanswered; a record without it compares every version it offered. Where an earlier run recorded TLS 1.0 as weak and a later run got no answer for it, `report --since` reads the finding not comparable ("the TLS scanner tried TLSv1 and got no answer in this run"), and the history line reads it not compared, with the same reason. Before this fix both read it resolved and cleared, as Community 1.5.0 and earlier did. The other way round, it never reads new. The port's row names such versions as well, so a single scan does not read the port as clean over them: "TLS: TLSv1.2, TLSv1.3 | SNI: localhost | no answer, not measured: TLSv1, TLSv1.1". A port where no attempt got an answer, and none failed in transport (each refused by Node's TLS before it was sent, or a failure with no code), read "No TLS supported" and now reads "No TLS supported | no answer, not measured: TLSv1, TLSv1.1, TLSv1.2, TLSv1.3". A server's refusal is an answer: a TLS alert, a reset or a close. So a version the server stopped accepting still reads resolved and cleared. 011 cannot tell a reset the server sent from one a device in the path sent. Measured on Node 24 with a front before a server that accepts TLS 1.0: a front that never answers a TLS 1.0 or 1.1 handshake leaves both findings not comparable; one that resets that handshake leaves both resolved and cleared; a server that does not accept TLS 1.0 answers with an alert, and the finding reads resolved. A failure this release does not recognise as an answer reads not comparable, never resolved. Community 1.5.0 reads a version a 1.6.0 history line records as unanswered as not compared too, with its own reason ("the scan did not record whether the check ran"), and never new.
  - Where every name on the list is refused, the TLS scanner writes no record for the port. In a scan without the Port Scanner, which leaves no other record there, `report --since` read the port's earlier TLS findings (weak protocols, a self-signed certificate) as resolved. With the Port Scanner, whose record stays on the port, it read them not comparable, saying the check did not run on the service. Both now read not comparable, "the TLS scanner offered no TLS version on this port in this run", and never new the other way. The history line gives the same reason where the scan holds a record on the port; otherwise it says the service is not in this scan, as before.
  - A server that accepts none of the versions offered no longer reads as a port without TLS. A server that accepts only TLS 1.0 and 1.1, scanned with `TLSv1.2,TLSv1.3`, completes no handshake: it refuses each version in TLS, with an alert or with a reply naming a version that was not offered. 011 wrote that port as closed with no TLS field, so in a scan without the Port Scanner `report --since` read the earlier run's TLS 1.0, TLS 1.1 and self-signed certificate findings there as resolved, and in a scan with it read them not comparable, saying the check did not run on the service. The port now reads open, "TLS answered, no handshake: TLSv1.2, TLSv1.3 refused", and its record carries `tlsNoHandshake` with the versions offered, never `tls`, which still means a handshake completed. `report --since` and the history line read a weak version the scan did not offer as not comparable ("the TLS scanner did not offer TLSv1 in this run"), and the certificate and cipher findings as not comparable ("no TLS handshake was observed"), with or without the Port Scanner. A weak version that the scan offered and the server refused by naming the version (a protocol_version alert, or a reply naming a version that was not offered) reads resolved, because the server does not accept it; the record lists those versions in `tlsVersionsRefused`. A refusal that names no version measures none: a handshake_failure alert, a refusal in the TLS error family that this release does not name, or a reset on one version beside another version's answer in TLS. A front end can refuse the scanner's hello with a handshake_failure alert on every version for another reason (a name it does not serve, no shared cipher) while the server behind it still accepts TLS 1.0. Such a refusal still identifies the port as TLS, so the certificate and cipher findings are held, and the row says "no version named for" the version. The weak version reads not comparable: "the TLS scanner offered TLSv1, got no handshake, and the answer did not name the version in this run". Measured on Node 24 against real servers, a server that answers every hello with a handshake_failure alert included: a port that answers with bytes that are not TLS (plain HTTP, an SSH banner) and a closed port read as before, with no TLS record. On such an open port the Port Scanner's record stays, and `report --since` reads the earlier TLS findings not comparable, with a reason that is wrong there: it says the check did not run on the service, but the TLS scanner ran and got an answer that is not TLS. That reason is a known limit, to be fixed in a later release; Enterprise's MTTR closes the same rows. On a closed port `report --since` reads them resolved. Known limit, measured the same way: a port that resets or closes every hello is not identified as TLS. With the Port Scanner on the port, `report --since` reads the earlier TLS findings there not comparable, with the same wrong reason. In a scan of the TLS scanner alone it reads them resolved, while the history line reads them not compared ("the service is not in this scan"). Enterprise's MTTR, with the Port Scanner, holds them as a port not measured.
  - A run saved by Community 1.5.0 or earlier records no versions offered, so its side is compared as a whole, as before: between two such runs a version left out still reads resolved and cleared. A run saved by 1.6.0 is compared per version against a run from either release. The history line's basis does not move: Community 1.5.0 reads a 1.6.0 line's per-version state. Measured: TLS 1.0 left out of a 1.6.0 run reads first observed, not new, in Community 1.5.0's next scan.
  - Known limit: a weak cipher is recorded by its name, not by the version that negotiated it, so it is not compared per version. A weak cipher gone from a later run reads not comparable, as before, because an empty list does not prove that no weak cipher is accepted. A weak cipher seen in a later run only on a version the earlier run did not offer reads new.
  - What still holds: 011 cannot probe SSLv2 or SSLv3, so a server that accepts them is not reported as accepting them (the previous entry).
- **MCP Scanner (070): a `tools/list` answer over 32 KB now raises the anonymous tool list finding (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change; a false clean in 1.5.0 and earlier).** 070 reads at most 32 KB of an answer, a guard against a server that never stops sending. Past that it cut the answer, and what it had read was either lost or kept but not readable, so an MCP server that listed its tools to anyone, with an answer over 32 KB (many tools, or a few with large input schemas), read as listing none, and `mcpAnonymousToolList` (Critical) was not raised.
  - An answer over 32 KB (counted in bytes) is now read from its first 32 KB. `tools/list` takes the name of every complete tool entry in that part, in order and at most 50 as before, and its evidence reads "tools/list answer is over the 32 KB read limit: at least N tool(s), named from the part read". A name nested inside a tool's schema is not taken for a tool's. When the tool list itself ends inside the first 32 KB and the answer goes on (a cursor, metadata), the list is read whole and counted exactly, and an empty list reads as empty.
  - When not one complete tool entry fits in 32 KB, no tool is reported and nothing is invented: the evidence reads "… no complete tool entry fits in it: tool list not read" (or "… the part read holds no tool list: not read", for an error answer), and the port's row adds "tools/list not read (answer over the 32 KB read limit)", so its `tools: 0` is not read as an empty list.
  - An `initialize` answer over 32 KB is still not read as MCP: part of it cannot confirm a server. Where another path on the same port answers as MCP, that port's evidence says so, where it said "connection failed" or "no MCP-shaped response". Where none does, the port still reads "no MCP response": such a server is not detected. A 401 or 403 page over 32 KB is not read as an MCP server asking for authentication, as before.
  - The SSE check reads the response headers of a stream that sends over 32 KB at once, where it lost them with the body, so `sse` can now read true for such a server.
  - A character split across two network reads (a tool name in a non-Latin script, say) is no longer garbled: the answer is decoded once, not piece by piece.
  - The shape of findings, flags and rows does not change. Which findings appear does: such a server now raises `mcpAnonymousToolList`, which it never did before.
  - The executive report and `report --since` now list and count this finding (the entry above, on service-row findings). Driven against one unchanged MCP server whose `tools/list` answer is over 32 KB, scanned with Community 1.5.0 and then with this release: `--fail-on critical` exited 0, then 1; the executive report's severity chart read CRITICAL 1 with the finding in Top Risks; and `report --since` listed it as new, comparable. The server was as exposed before the upgrade, because 1.5.0 did not raise the finding: read that new row as a detection the earlier release missed, not as a change on the server.

- **Ping Checker (001): a port that refused the fallback connection no longer enters the open-port set (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change).** When a host does not answer ping, Ping Checker tries a TCP connection to port 80, then 443, to tell whether the host is up. A refused connection (the host answered with a reset) shows the host is up and the port closed; only an accepted connection shows the port open. Until now the port went into the shared open-port set either way, so later plugins that read that set took a closed port for an open one.
  - What that changed: plugins that need port 80 or 443 open ran against the closed port, and Enterprise's Zero Trust assessment counted it as an open port, even when the Port Scanner had read that port closed. Driven through the plugin manager with a simulated host (no open port, port 80 refusing, the Port Scanner reading it closed), the assessment raised a HIGH finding, "Only unencrypted application ports open (HTTP without HTTPS)", recommended enforcing TLS, and read Strong with high confidence (score 85). With this fix that finding and recommendation are gone, and the host reads as any host with no open port does. With Enterprise 2.6.0 that is Strong, high confidence, score 100 where every TCP port the Port Scanner probed refused, as in the drive (its Port Scanner probed port 80 alone), and Moderate, low confidence, score 50 where any probed TCP port was neither read open nor refused (Enterprise reads the next entry). Through Enterprise 2.5.0 it is Moderate, low confidence, score 50.
  - The host still reads up on a refused connection, as before. A port that accepted the connection still enters the open-port set, and a port the Port Scanner later reads open still enters it too.
  - The evidence row for a refused connection now reads "TCP RST on port N — host up, port closed".
  - The shape of findings, flags and rows does not change. Which findings appear does: on a scan after the upgrade, a host like the one above no longer shows the HIGH finding. The finding was a false positive: nothing changed on the host, and its absence is the correction.

- **The plugin manager passes the Port Scanner's refused ports to later plugins (MINOR under Enterprise's contract-v1 §9: an added optional field in the plugin context).** A plugin that runs after the Port Scanner (003) can read `ctx.tcpClosed`, the TCP ports that refused its connection (a reset came back, from the host or a firewall in front of it), beside the open ports and the probed ports (`ctx.tcpProbed`) it could read before. It is taken from the Port Scanner's own lists only, whole port numbers above zero. It is absent when the Port Scanner did not run or returned no lists; an empty set means it reported and no port refused. A probed port in neither the open nor the refused set gave no answer, could not be reached or failed otherwise (the Port Scanner's `filtered`). Enterprise 2.6.0's Zero Trust assessment reads both to tell a host with no open port whose every probed TCP port refused from one where some TCP probe went unanswered.
  - Known limit, not changed in this release: the Port Scanner reads a TCP port that accepted the connection and then reset it as filtered, not open. Driven on 127.0.0.1 with a service that accepts and resets at once, that port read filtered. Such a listening service is missed as an open port, and it is not in `ctx.tcpClosed`.

- **MCP Scanner (070): candidate ports are probed ten at a time, every probe is timed from its start (connecting included), and a probe timeout that is not a positive whole number is replaced by the default (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change).** Two defects left 070's time unbounded.
  - The ports ran one after another, five probes a port, each up to the probe timeout (`MCP_PROBE_TIMEOUT_MS`, 2 s by default). On the test router (Community 1.5.0) that came to 84 s: 50 probes over ten candidate ports, 1.68 s a probe on average. 1.5 × that is past the 120 s ceiling, so no declared budget could cover it. The ports now run through a bounded pool of ten. Each port still tries its paths one after another, in the same order, and stops at the first that answers. The rows keep the candidate-port order.
  - The probe timeout started only once a connection was made. A probe whose connection a host dropped therefore waited for the operating system's connect timeout: against an unroutable address, one candidate port had not finished after 20 s (measured). A server that sent a byte now and then held a probe indefinitely. A probe now ends when its connection or the answer makes no progress for the probe timeout, connecting included, so a slow server that keeps answering is still read to the end. Every probe also ends three times the timeout after it started, whatever arrives.
  - `MCP_PROBE_TIMEOUT_MS`, and the plugin's `timeoutMs` option, take a positive whole number of milliseconds. Any other value is replaced by the default 2000, and 070 says so on stderr once per host, naming the variable but not the value. Until now `0` meant no timer, `abc` and `-5` made the plugin throw (`ERR_OUT_OF_RANGE`), and `1.5` became 1 ms.
  - README states, derived by `tests/mcp_scanner_budget.test.mjs`, how many candidate ports the 120 s budget covers. The plugin declares `budgetBasisSince: '1.6.0'`, so timings measured on earlier releases no longer bind its budget.
  - What a probe can now miss that it read before, all three:
    - an answer still arriving three times the probe timeout (6 s by default) after the probe started, from a server that never paused for the timeout;
    - a connection that takes longer than the probe timeout to be made, as when its first attempts are lost;
    - with `MCP_PROBE_TIMEOUT_MS=0`, any answer slower than the default, since `0` no longer turns the timer off.
  - No finding, flag or row shape changes.

- **`grc push --allow-unsigned` (MINOR under contract-v1 §9: an added flag).** From Enterprise 2.6.0, `grc push --from` refuses a folder that carries no pack signature when neither `--public-key` nor `--registry` is given (exit 2, nothing sent): its sidecars and chain-of-custody envelope travel with the folder, so they show corruption, not authorship. `--allow-unsigned` pushes such a folder on those alone, and the push record says so. Community passes the flag to Enterprise as given and decides nothing about it; Enterprise refuses a value given to it, or the flag beside a key. With Enterprise 2.5.0 the flag changes nothing: that release pushes an unsigned folder without it. The `grc push` help and usage line name the flag, and the help says an unsigned folder is refused from Enterprise 2.6.0.

- **A scan's `--out` is where it writes, whatever an `--env` file says, and the scan names the folder it wrote to (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change, and two added stderr lines).** `--out` was stored as `SCAN_OUT_PATH` while the arguments were read, and the `--env` file was applied over the environment afterwards, so a `SCAN_OUT_PATH` line in that file won: the host folder, the run record and the scan history went to the file's folder. Community's own `.env.example` carries `SCAN_OUT_PATH=out/`, so a copy of it passed with `--env` sent every scan to `out/` whatever `--out` said. The scan named that folder only as relative paths among its output and inside its JSON. Measured before this fix with an absolute and with a relative `--out` beside such a file: both lost to the file. An exported `SCAN_OUT_PATH` already lost to `--out`.
  - Now an `--out` on a scan's command line wins over the `--env` file and the exported environment. With no `--out`, the file's `SCAN_OUT_PATH`, then the exported one, apply as before. `report --out`, which names a report file, is unchanged.
  - After its JSON output the scan prints to stderr `[scan] output folder: <absolute path>` (where the run record and the scan history are) and one `[scan] <host>: <absolute path>` line for each host folder it wrote.
- **A refused scan target says what the address is, why it is refused and the command that works; a setting written after the command is refused, not ignored (MINOR under Enterprise's contract-v1 §9: a documented refusal of an argument shape the CLI ignored, and added stderr lines).** `nsauditor-ai --host 192.168.1.1 --out <dir> --env <file> NSA_ALLOW_ALL_HOSTS=1` printed `[ERROR] Scanning blocked address range is not allowed: 192.168.1.1` and nothing else. The setting, written after the command, was read as an argument and ignored without a word, and the README's quick start scanned a private address with no setting, so the first sample a new user copied was refused.
  - The `[ERROR]` line is unchanged (the run record's abort reason quotes it). After it the CLI says what the address is. For a private, shared (carrier-grade NAT), unique local or loopback address it also says why it is refused and prints the command that works: your own arguments with `NSA_ALLOW_ALL_HOSTS=1` before them, then the `--env` file route (the line `NSA_ALLOW_ALL_HOSTS=1` in that file). On Windows only the `--env` file route is printed. The command starts with `npx nsauditor-ai` when the CLI was run through npx, and with `node <path>/cli.mjs` (and the node options given) when it was run from source. A link-local address, a cloud metadata endpoint or an unspecified address is named with no command: the variable admits those too, and it is not suggested for them. A name that resolves to blocked addresses is named with each of them. A webhook URL among your arguments is printed as `<webhook URL>`. With a host file the lines are printed once, after the run, over every refused host. The command is printed only when no refused address (no host of the file, no answer of a name) is link-local, a metadata endpoint or unspecified: the command would admit it too.
  - An argument shaped like an environment setting (an upper-case name, then `=`) is refused with exit 2, as `--flag=value` is, and the CLI prints the command with the setting before it. Its value is printed only when it is a boolean word or a number of at most three digits, and as `<value>` otherwise, so a key written after the command is not copied into a log. A lower-case `name=value` and a `./NAME=value` path are not refused.
  - Every README sample that scans a private address sets `NSA_ALLOW_ALL_HOSTS=1` before the command, and the quick start says why.
  - With `--watch`, a scan that fails (a refused host among them) prints `[CTEM] Scan FAILED: <host>: <reason>` on stderr, the cycle line counts it (`Scanned 0 host(s), failed 1.`), a first cycle in which every scan failed says that no host was scanned, and the first cycle prints the lines above once. Before, a refused host read `[CTEM] Scan complete` and was counted as scanned, with nothing on stderr.
- **AI payload: a serial key inside text is masked, so a UPnP device's serial no longer reaches the AI provider (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change).** docs/openai.md said, through 1.5.0, that serial numbers become `[REDACTED_HIDDEN]`, always, and the README that the payload masks them. The redactor masked a `serial` / `serialNumber` / `sn` key only on the payload's own objects. The UPnP Scanner (028) keeps its banner as a JSON object in a string, and that banner carries the device's description XML. Measured with the CLI and a local UPnP responder serving a made-up serial, with redaction on: the serial reached `scan_response_ai_payload.json` three times. Community 1.5.0 and earlier have the same redactor and the same banner.
  - The same three keys are now masked inside text too. In a JSON object kept as a string, that covers a quoted value (an escaped quote inside it included), a bare value, quotes escaped once more, and a value cut before its closing quote (a service's evidence banner is cut at 800 characters). In an XML element, it covers any namespace prefix and attributes, the whole body up to its closing tag (a CDATA section or a comment inside it included), and an element cut before its closing tag. The rule runs in time linear in the text's length: banner text is the scanned device's to choose. On the same run, the serial no longer reaches the payload or the system prompt; only the local `scan_conclusion_raw` files keep it.
  - A key that only starts like one (`snmp`, `serialPort`) is untouched, and `OPENAI_REDACT=false` still sends everything.
  - Still sent: the device's UUID (UDN, USN), the MAC address a UPnP UUID can end in (a version-1 UUID's last 12 hex digits), and its friendly, manufacturer and model names; and a serial in any form other than those masked — for example one under another label or key (`Serial Number:`, `S/N:`, `sn=`, `serial_number`), in an XML attribute, a `Serial:` value in quotes or past a space, or under a serial key in JSON text whose value is a list or an object. docs/openai.md lists every form measured; the README lists these as not masked, and the capability text and both serial sentences name only the forms that are masked (a `Serial:` label, the three keys).
  - An empty self-closing serial element (`<serialNumber />`) has no body and masks nothing; the text after it is sent as it was.

## 1.5.0 (2026-12-10) — `grc push`: push a saved evidence folder from a connected machine; paired with Enterprise 2.5.0
Paired with Enterprise 2.5.0.

- **`grc push`: push a saved evidence folder from a connected machine (MINOR under contract-v1 §9: an added command).** `nsauditor-ai grc push --provider <vanta|drata|secureframe> --from <saved folder> [--out <dir>] [--frameworks <fw,fw>] [--registry <path> | --public-key <pem>]` forwards to Enterprise 2.5.0's `grcPushFromFolderCommand`, which owns the licence check, the folder verification (a signed folder's pack signature included), the push and the exit code. Community passes the flags and the capabilities it resolved, reads no file itself, and exits 2 naming the package when Enterprise is absent or older than 2.5.0. The token is never a flag: it stays `COMPLIANCE_GRC_TOKEN` in the environment. The behaviour is in the Enterprise CHANGELOG.

## 1.4.1 (2026-12-10) — security fix: a redirect from the AI provider's address is no longer followed, so the redirect target no longer receives the scan data sent for the AI conclusion or the Claude key; a failure to connect to the AI provider is reported as one, not as the AI timeout, and is retried once; paired with Enterprise 2.4.0

- **AI conclusion: a failure to connect to the AI provider is no longer reported as the AI timeout, and it is retried once (PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change; `scan_response_ai_error.json` is not a frozen surface, and it gains keys).** Until now, when the scan could not connect to Claude, the Anthropic SDK reported "Request timed out." (it says that for any connection error whose text mentions a timeout, Node's 10-second connect timeout included), and the failure notice in `scan_response_ai.txt` said the request was aborted after the full AI timeout, up to ~600 s on a cloud scan, and advised `NSA_AI_TIMEOUT_MS=600000`, which can be the value already in force. The notice now follows what the scan observed rather than the SDK's message:
  - When the scan's own AI timeout ran out, the notice says so and advises a longer `NSA_AI_TIMEOUT_MS`: twice the value that ran out, but from a value under 300 s no more than 300000, because Node's fetch waits at most 300 s for the provider to start its reply.
  - When the scan could not connect to the provider (a connect timeout, or a refusal, unresolved name, or unreachable host or network raised while connecting), the notice names the network error, the seconds it took and the number of attempts, and says that a longer timeout will not help. Such a failure is retried once, a second later, within the same timeout: no request reached the provider, so a retry cannot send it twice. A retry that the provider then answers with an error is reported as that error.
  - When the provider did not start its reply within 300 s, the notice says so: neither a longer `NSA_AI_TIMEOUT_MS` nor a plain re-run lifts that limit, and a smaller scan payload may. Any other connection failure that may have reached the provider (a reset, for example) is reported as such. Neither is sent again.
  - The end-of-scan line follows the same observation: "AI conclusion: FAILED (host) — could not connect to the AI provider (<error>) — not the AI timeout" for a failure to connect, and "the provider did not start its reply within 300 s" for that case, in place of the SDK's "Request timed out.".
  - `scan_response_ai_error.json` adds `failureKind` (`timeout`, `connect`, `connection` or `other`), `windowFired`, `elapsedMs`, `timeoutMs`, `attempts` and `cause` (the network error behind each attempt, or `null`).
  - Driven: the Claude provider and the OpenAI client (through Ollama) against a closed local port, and the connect-timeout and headers-timeout cases with errors of the shape Node's fetch produces. Measured once each on Node.js 24.24.0: against an unroutable address the Anthropic SDK said "Request timed out." after about 10.5 s per attempt, and the scan now classes that as `connect` after 2 attempts; against a server that never answered, with a 420 s timeout, the request failed at 301 s with the headers timeout. The OpenAI cloud provider was not driven.
- **AI conclusion: a redirect from the AI provider's address is no longer followed, so the redirect target receives neither the request (the scan data sent for the AI conclusion) nor the Claude key (PATCH: a security fix with no frozen-shape change).** The Anthropic and OpenAI clients now send through the scan's own sender, which sets `redirect: 'manual'` on every request, like every other `fetch` this package ships. Until now each client used its own `fetch`, which followed a redirect. Driven on Node.js 24.24.0 with each client built as 1.4.0 builds it, against a redirect to another origin: on a 307 or 308 the redirect target received the request itself, the scan data sent for the AI conclusion included, from the Claude, Ollama and OpenAI clients; on a 301, 302 or 303 it received a request without that data; the Claude client's `x-api-key` header reached it on all five; the Ollama and OpenAI clients' `Authorization` header did not. Built as 1.4.1 builds them, the target received no request on any of the five. Releases before 1.4.0, a same-origin redirect and other Node.js versions were not driven. A 3xx from the provider is now reported as the provider's answer, and the failure notice says that redirects are not followed and to set the provider base URL (for Ollama, `OLLAMA_BASE_URL`) to the final URL: an Ollama URL that the server redirects (for example from `http` to `https`) must now be given as the final URL.

## 1.4.0 (2026-12-09) — a service whose banner contains "closed" keeps its program, version and CVE findings; a UDP `closed` record is not read as a measurement; a Zero Trust row that depends on a port the later scan could not read is not reported as fixed or as new; paired with Enterprise 2.4.0

- **Node.js 24.24.0 or newer is the supported runtime (`engines.node >=24.24.0`), raised within Node.js 24 from `>=24.22.3` to the December 2026 Node.js security release (MINOR under Enterprise's contract-v1 §9 as amended 2026-10-23: a raise within the supported Node.js major, to a Node.js security release, the advisory cited here).** The advisory: https://nodejs.org/en/blog/vulnerability/december-2026-security-releases, published 2026-12-09; for the 24.x line that advisory lists sixteen CVEs, the most severe rated high — CVE-2026-143941 (high: HTTP/2: use-after-free of an in-flight file read when a respondWithFD() stream is reset (remote crash)), CVE-2026-143942 (high: TLS clients who renegotiate to switch their client certificate leave authorized: true even if unauthorized), CVE-2026-143943 (high: Incomplete fix for CVE-2026-106072: a bracketed IPv6 literal skips IP SAN matching, so a DNS-name certificate authenticates an IPv6 endpoint), CVE-2026-143948 (high: crypto: PEM public key with Proc-Type/DEK-Info headers makes OpenSSL read a pass phrase from stdin/TTY, blocking the event loop), CVE-2026-143884 (medium: Http2Session::HasStreamsAbandonedByNghttp2 Session Hang & Error Bypasses), CVE-2026-143936 (medium: Http2Session OnStreamAfterWrite, Pull-Mode & ReadStart maxSessionMemory Bypasses), CVE-2026-144275 (medium: Potential Incomplete Remediation of CVE-2026-123871: Proxy Credential Disclosure in ERR_PROXY_INVALID_CONFIG), CVE-2026-143937 (medium: Node.js v26.13.1 PSK ticket crosses distinct per-TLSSocket authentication realms after CVE-2026-123872), CVE-2026-143938 (medium: ca: [] SNI context inherits the default mTLS CA), CVE-2026-143940 (medium: BindSessionsToServerName and CertCbDone mTLS Resumption & SNI CRL Revocation Bypasses), CVE-2026-144276 (medium: Incomplete fix for CVE-2026-58040: the per-request checkServerIdentity reuse exemption is skipped for http.request() with an https.Agent), CVE-2026-144277 (medium: TLS session wrap binds claimed servername after CSI failure; secure resume skips hostname verification), CVE-2026-143947 (medium: Node.js TLS external session cache resumes mTLS identities across SNI trust policies), CVE-2026-143949 (medium: net.Server blockList silently dropped on Worker transfer leads to inbound authorization bypass), CVE-2026-144283 (medium: An https or http2 server that refuses a client with socket.destroy() in a 'secureConnection' listener still runs that client's request handler) and CVE-2026-123873 (low: Permission Model Bypass: v8.setHeapSnapshotNearHeapLimit() Writes Heap Snapshots Outside --allow-fs-write) — and names 24.24.0 as the release that fixes them on that line. Enterprise 2.4.0 declares the same floor. `SECURITY.md` lists the advisory's CVEs for the 24.x line; what each of them reaches in NSAuditor code was not assessed for this release. npm only warns on an older runtime (`EBADENGINE`), so check `node --version`.

- **A service whose banner contains "closed" no longer loses its program, version and CVE findings (G2; PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change).** The scanner decided a service's status partly by matching words in the text the port sent back. Any banner containing "closed", even inside another word such as "enclosed", made a live service read `closed`, and "filtered", "no route" or "host unreachable" made it read `filtered`. Driven on an FTP server that identified itself as ProFTPD 1.3.5 and whose banner read "220 ProFTPD 1.3.5 Server ready. Closed to the public." (or "… (enclosed network)"): port 21 stayed open, but the service lost its name and version, and Enterprise's CVE check wrote no row for it, where the same server with a plain banner got one. Nothing in the report said a check was missing. The same code shipped in 1.3.0. Now a banner is never read as a negative: a port that sent one reads `open`, and so does a probe that got an answer. A port reads `closed` or `filtered` only from the probe's own error text when it got no answer (for example "Connection refused"), matched as whole words, or, for the SYN scan, from nmap's own port state. "Connection closed" no longer reads `closed`: it means the port accepted the connection. Comparing a scan written before this release, where such a service read Unknown, with one written by it: the CVE findings on that port read NOT COMPARABLE (the earlier scan did not identify the service), not NEW.

- **A UDP `closed` record is no longer read as a measurement, and a UDP service no longer reads `closed` because of text in its probe row or banner (G1, G1-b; PATCH under Enterprise's contract-v1 §9: a bug fix with no frozen-shape change).** Until now `report --since` and Enterprise's MTTR read a UDP `closed` record as a measurement: the port was checked and nothing answered there. The concluder wrote `closed` from text. A probe with no adapter of its own got `closed` whenever its row mentioned "refused", even when the probe had its answer. The DNS and NetBIOS probes, when they got no answer, got `closed` from "connection refused" or "closed" anywhere in the row or its banner. Driven: a WS-Discovery device whose own name contained "refused" made its port 3702/udp read `closed` while it was answering. Now a UDP service record never reads `closed`: it reads `unknown` (not measured). No probe in this release records a UDP port closed from a real negative, so nothing measured is lost. A probe with no adapter has a refused connection read as `closed` only when it did not get an answer. A scan written by an earlier release can still carry a UDP `closed` record, and a stored one cannot be told apart from text the scanned host wrote. So `report --since` and Enterprise's MTTR no longer read a UDP `closed` record as a measurement in any scan, earlier releases' included. A finding on that port present in only one of the two scans is NOT COMPARABLE (`port-not-measured`), never RESOLVED or NEW, and its sentence says the closed record was not read as a measurement. `udpPortMeasurement` keeps its shape: a closed record now returns its existing not-measured result (`not-answered`).

- **`report --since`: a Zero Trust row that depends on a port the later scan could not read is no longer reported as fixed or as new (N342; MINOR under Enterprise's contract-v1 §9: an optional finding field, `portBasis`, read).** Some findings are worked out from a host's list of open ports and name no single port: "Management ports open (22) — restrict to management VLAN", "Good segmentation — minimal port exposure", "Open-port exposure — a high number of open ports weakens micro-segmentation". Until now, when a port was open in one scan and did not answer in the next (filtered, or not probed), those findings could read RESOLVED or NEW, while the same page held that port's own findings as not comparable. Measured on one Linux host with SSH running and tcp/22 not answering in the later scan: two findings naming port 22 read RESOLVED and two clean findings read NEW. Now Enterprise's Zero Trust Assessment records, on each finding, the ports it judged open and the ports that decide the finding (`portBasis`). The loader carries the field and `report --since` reads it. Such a finding is NOT COMPARABLE (`port-not-measured`) when a port that decides it was open in one scan and not measured in the other. A finding decided by the number of open ports is held only when the ports not measured could have pushed the count across the threshold; otherwise its verdict stands. A UDP port counts as measured in a scan only when the assessment judged it open there: not judged open means not measured, because UDP silence is never a measurement (and neither is a UDP `closed` record, see the entry above). So a UDP service that stopped leaves the finding held against a scan that judged that port open, and the held sentence says a rescan compares a UDP port only if both scans judge it open, so confirm the service directly. Comparing a scan that records `portBasis` with one that does not, the delta holds these findings, with a sentence saying the earlier scan does not record the ports judged. Between two scans that neither record it, the delta reads them as before. A scan in which the assessment judged nothing on the host (no port scan requested) holds these findings too, with a sentence saying so. `utils/scan_delta.mjs` exports `portBasisOf`.

Paired with Enterprise 2.4.0.

## 1.3.0 (2026-12-06) — the four names Enterprise 2.3.0 reads; plugins read the OS label the report keeps; DNSSEC measured; a check not run on the host's OS family is reported neither as fixed nor as new; paired with Enterprise 2.3.0

- **`utils/scan_delta.mjs` exports `OS_FAMILY_READ_SCOPE_BASIS`, `isScopeStatement`, `osFamilyScopeHolds` and `heldByOsFamilyScope`, which Enterprise 2.3.0 reads; Enterprise 2.3.0 declares Community 1.3.0 as its floor (MINOR: new exported names).** No release before 1.3.0 exports them.
- **Plugins that read the scan's operating-system label while the scan runs (`ctx.os`) now read the label the report keeps, not the first one returned.** Until now the plugin manager kept the first OS label any plugin returned, while the report's `host.os` keeps the highest-ranked one (the concluder's choice), so a plugin running later could act on a label the report then overruled: for example a network-card vendor guess of "Windows" returned before "Ubuntu …". The manager now writes `ctx.os` with the concluder's own choice among the labels returned so far (`pickOs`, now exported from `plugins/result_concluder.mjs`), and `ctx.osSource` names the plugin that returned it. Whether an operating system counts as known, which decides whether the ARP scanner runs, is unchanged. Limits, in plain words: a plugin that runs before a later OS label still reads the best label so far, and the later label can change the report's answer; when the only label returned is a lower-case "unknown", `host.os` reads "unknown" while `ctx.os` stays empty.
- **Plugin manager: tcp/445 counts as an open port when the NetBIOS/SMB scanner (014) reports 'SMB2 negotiate successful'.** Until now the manager's open-port set (`ctx.tcpOpen`) did not take that row, so on a host where the port scanner found nothing and the NetBIOS/SMB scanner then reached tcp/445, a plugin reading the set (Enterprise's Zero Trust check) saw no SMB port while the same report recorded tcp/445 open. The scanner's other tcp/445 rows still add no port, its null-session success row included.
- **Ping checker (001) and host-up check (005): on macOS the echo now waits in milliseconds, as macOS reads the flag.** On macOS the ping checker now waits the full timeout for an Echo Reply (5 seconds by default). Earlier releases passed the wait in seconds to a flag macOS reads in milliseconds, so a Mac waited 5 ms and missed any host that answered later. A host that answers is now found by its reply, and its operating-system label can differ from the one an earlier release reported from the same Mac. A host that does not answer now takes about 6 seconds at the default instead of about 1 second. FreeBSD gets the same flag from its manual page; it was not measured. Linux and Windows are unchanged. The host-up check (005) had the same flag (a 1 ms wait on macOS) and read a reply only from Linux's "1 received" line, so on a Mac its echo always recorded "Ping failed", even for a host that answered; it now waits 1 second and also reads macOS's "1 packets received". Its operating-system label for such a host now comes from the reply's TTL, so a host with TTL 64 is labelled Linux, as it is from a Linux scanner.
- **UPnP scanner (028): a failure during discovery is recorded as an error, never as "No responses received"; one device's description can no longer hide every other device.** Until now, any error while the scanner listed devices replaced the whole result with "No UPnP/SSDP devices relevant to target IP discovered within timeout window" and the reason "No responses received", and dropped the devices and the unread-description gaps already recorded. A malformed device description could cause it, and so did a second scan running at the same time in one process (for example `--parallel` with several hosts): the second scan's searches failed and it reported no devices. Now each device's text is read only as text (a value that is not text is left empty, so `model="[object Object]"` becomes `model="M"` for an element with attributes, and an element with no text is left out); a device whose row cannot be built is listed as `device row not built` with its address, and the other devices are still listed; a search that fails is named and the other searches still run. Any such run carries `error` (the plugin's status is `error`, with a fixed reason), keeps every device row and coverage gap already recorded, and adds the row "UPnP/SSDP discovery did not complete: not measured, never a reading of no devices". The no-device row is written only when nothing failed. **With `--parallel`, hosts whose UPnP scans overlap now share one discovery (in 1.2.1 the second host reported no devices): each host reads the devices at its own address from the same searches, and the searches are the ones a scan of that host alone sends; a scan with a different UPnP window waits for the running discovery to finish and then runs its own.** The result records `details.discovery`: whether the discovery was shared, when it started, and how many milliseconds after its start this host joined, rounded up and at least 1 (0 for the host that started it). A search that fails during a shared discovery is named in every host that shared it. Under Enterprise, a host whose UPnP scan ends in `error` is recorded as having an incomplete service set, as for any plugin that does not complete: its reports carry a coverage gap naming the UPnP scanner, and controls that read pass or partial for that host can read fail. An error from the scanner's own HTTP request still stops the run.
- **UPnP scanner (028): the target is also searched directly. After the multicast searches, each host is sent one unicast search (`M-SEARCH` with `ST: ssdp:all`, which asks for every device and service; three datagrams 100 ms apart to the target's port 1900), and its answers are read until 1.5 seconds after the first datagram, or until the run's time limit if that comes first; a UPnP scan takes about 1.5 seconds more per host, and up to 3 seconds more for each device only the unicast search heard, whose description the scanner then requests.** Measured before this change, on 2026-12-01 (dates UTC), on one router (a NETGEAR R8000) on one network segment: it left whole multicast searches unanswered for seconds to minutes at a time while it answered a unicast search to its own address 141 times out of 141, including the 29 cycles in which the multicast searches heard nothing from it. **A device that answers multicast searches only can still go unheard:** on the same router, a second responder (Wi-Fi Simple Configuration) answered the unicast search 0 times out of 20. **Measured after this change on 2026-12-01, interleaved with the release before it on one network segment:** an Archer BE230 router scanned 20 times by each release, a second device scanned beside it 10 times by each, and a third host scanned alone 10 times by each. This change sent the three unicast datagrams to each target on every scan; the release before it sent none. Multicast heard the router on every scan by both releases, so the router never showed a device that only the unicast search finds; it answered the unicast search on every scan. The second device answered the unicast search on none of its 10 scans. The router's UPnP rows were predicted to be the same in both releases with five time-valued fields left out (the scanner's receive time and the device's DATE header, chosen from one pair of scans read before the measurement); they differed on 7 of 20 scan pairs, each pair one scan by each release. Each difference was in the search target the scanner kept and the fields that carry it (the row's text, which carries `type=`; the ST and USN headers; the parsed search target and USN); the parsed description (name, manufacturer, model) did not differ on any of the 20 pairs. Counted after the result was known, not predicted: between consecutive scans of the same form by one release, one to five cycles apart, the router's rows differed on 9 of 18 pairs for the release before this change and on 2 of 18 for this change; of the router's 60 device rows per release (three rows on each of 20 scans), `type=` was the device's uuid on 50 before this change and 59 after. Whether this change alters which answer is kept was not established (20 scans per release). The 29 control rows this measurement tracked were the same in both releases on every scan pair read. On one scan pair the release before this change wrote no row for the second device while this change wrote one from the multicast search, not the unicast one; that pair was counted from rows alone, without regard to the test's listener, and the listener heard no datagram from the device on that scan either. On the third host, which multicast did not hear and which ran a responder written for this test (a test fixture, not a vendor device), the release before this change wrote no device row on 10 of 10 scans and this change wrote one on 10 of 10. No vendor device in this measurement showed the unicast search finding a device that multicast missed: that case was last seen live on the NETGEAR R8000 router above, before this change, and is covered by tests. Only an answer from the target's own address is read; it goes through the same parsing, row building and description rules as a multicast answer, and it is added to that host's devices only, never to another host's. The unicast search is sent only to an IPv4 address that is not in 0.0.0.0/8, link-local 169.254.0.0/16, multicast 224.0.0.0/4 or 240.0.0.0/4; an IPv6 target, including an IPv4-mapped one, is not sent one. Loopback is: a scan of 127.0.0.1 now sends the three datagrams to 127.0.0.1:1900. A private address on another subnet, which never hears the segment's multicast search, may now answer, so its UPnP rows can change at the upgrade from the no-device row to device rows. Such a target is then also sent the scanner's description request over HTTP. A device the UPnP library listed without its description (the library loses it when its next search resets its device table during the fetch) now takes its name, manufacturer and model from the scanner's own description request, so its row can gain `name=`, `manufacturer=` and `model=`, parsed the same way whichever search heard the device. A device row's `type=` is the search target of whichever of the device's answers the scanner kept, so it can differ between two scans of an unchanged device, by the same release or across this change (measured above). **The row written when nothing from the target was a device is new, so a scan of an unchanged host before and after the upgrade carries different UPnP rows.** When the target sent no answer it reads "No UPnP/SSDP answer from the target address within the window (multicast search of the segment, unicast search of the target); a device that is present can go unheard", or with "no unicast search was sent" in place of the unicast clause when none left, with the reason "No answer from the target address". When the target answered the unicast search and no answer was an HTTP 200 OK carrying a USN, it reads "The target address answered the unicast UPnP/SSDP search with no device answer (HTTP 200 OK carrying a USN); not read as a device, never a reading of no devices", with the reason "Answers from the target address were not device answers". `up` stays false on that run. The plugin's status is unchanged by the unicast search: a send or socket error is recorded as an error code in `details.unicast`, never thrown. The result records `details.unicast` (`attempted`; `reason`, why it was not attempted, one of three fixed texts or null; `sent`; `answered`, the datagrams from the target; `usnBases`; `ignored`, the datagrams from any other address; `error`) and `details.multicastHeardTarget`, whether the multicast searches heard the target. `details.multicastHeardTarget` is null when a multicast search failed and none of the others heard the target: not measured. The `up` field is true on a run where only the unicast search heard the target.
- **Webapp detector (010): requests are sent with Node.js's own HTTP client instead of `fetch`, so `HTTP_EXTRA_HEADERS` can no longer change how a request is framed, and a body the detector did not read is listed as a coverage gap.** Of the headers set in `HTTP_EXTRA_HEADERS`, `accept-encoding`, `connection`, `content-length`, `transfer-encoding`, `host`, `te`, `trailer`, `upgrade`, `keep-alive`, `proxy-connection` and `expect` are never sent: the HTTP client sets them itself, so the Host is always the name being scanned, or after a redirect the hop's own host. Before this change, `accept-encoding`, `te`, `trailer` and `proxy-connection` set there reached the target as written, and `content-length`, `transfer-encoding`, `upgrade`, `keep-alive` and `expect` made every request fail, so a live web server read as down with the row "Webapp detect error: fetch failed". Each request now closes its connection (`connection: close`; before, `keep-alive`). Two names that differ only in case send the last one's value (before, both values joined with a comma). A header name that is not a valid HTTP token now stops the detector with an error naming it, before any request is sent; before, it wrote a row naming it and read the host as down. A value that is not a JSON object, or is not JSON, is still ignored. The body is read up to 1 MiB. A body that is larger, encoded (such as gzip), ended by an error or not received in time is not read: the row says so, for example "the body was not read (body-cap)", web apps are named from the headers only, and a coverage-gap row declared gap-only is written. Before, the whole body was read, of any size. A request that fails is recorded with its error code, for example "Webapp detect error: target request failed (ECONNREFUSED)", and never with error text. The response banner, `www-authenticate` included, reads as before. Driven before this change on the development tree at commit 79f561a, whose webapp detector is the one in the 1.2.0 source, and after it on this release's tree, against the same local servers.
- **UPnP scanner (028): a device's description is requested with Node.js's own HTTP client instead of `fetch`, and a description reply the scanner did not read is listed as a coverage gap.** The request goes only to the device that answered, as before; it now asks for an uncompressed reply, reads at most 1 MiB, and holds the connect, the headers and the body to one 3-second deadline. Before this change a compressed reply was decompressed and read, a larger body was read whole, and a body that stalled after its headers was waited on until the device closed the connection. Now a successful (2xx) reply that is compressed, over 1 MiB, or that stalls or breaks before it ends is not read: the device row says `description not read (<reason>)`, and the result carries one coverage-gap row at port 1900, declared gap-only, naming each such device by its address, the description's port and the reason. A reply that is not successful, a refused connection, and no headers within the deadline are still recorded as no description and are not gaps. A description address that carries a user name or password is now refused before any request, and the device row says `description refused (LOCATION is not an http or https URL without credentials)`; until now the request failed and the row said nothing. The device's name, manufacturer and model are still read by the UPnP library's own request, which this change does not touch, and an announcement whose description address names the announcing device is still let through to the library with or without a user name.
- **DNS security audit (060): DNSSEC is measured. From 1.1.0 to 1.2.0 it was never measured, and 1.0.0 reported every domain as unsigned.** The audit now asks the resolvers this host is configured with, in the order `dns.getServers()` lists them and at port 53 unless an entry names another port, over UDP and then over TCP when a reply is truncated. It asks for the SOA record of the target and of each parent up to the zone apex, then for that zone's DNSKEY and DS records. From 1.1.0 to 1.2.0 the audit asked Node for DNSKEY and DS records, a request Node refuses. So each of 1.1.0, 1.1.1, 1.1.2 and 1.2.0 recorded DNSSEC as not measured (`ERR_INVALID_ARG_VALUE`) for every domain, signed or not, and wrote no DNSSEC row (each driven over a signed and an unsigned zone). 1.0.0 asked the same way, then fell back to an ANY query, whose answer Node returns without DNSKEY or DS records. So it wrote "No DNSSEC deployment detected" (MEDIUM) for every domain, a signed one included (driven over a signed zone and a real signed domain). Releases before 1.0.0 were not checked. Every domain's DNSSEC result can therefore move at this release. The four rows: `dnssec_active` (PASS): DNSKEY and DS records present. `no_dnssec`: neither present. `dnssec_partial`: a DNSKEY without a DS, so the chain of trust is not established. `dnssec_ds_without_dnskey` (new): a DS in the parent with no DNSKEY in the zone. The last three are MEDIUM. Signatures are not validated: every row says the records are as reported by the configured resolver and that signatures were not validated, and `dnssec_active` means the records are present, not that the zone validates. Each row names the zone it measured. For a name below the apex it names the zone that holds the name. For an alias (CNAME) it says that the zone the alias points into was not checked, and it never prints the alias target. When no configured resolver gives a reply the audit can read (a SERVFAIL, a refusal, a timeout or a reply it cannot parse), or the zone apex cannot be found, DNSSEC is recorded as not measured with that code and no row is written. At a name the resolver says does not exist (NXDOMAIN), DNSSEC is not measured (`ENOTFOUND`), while the audit's other checks still report an absence there, as before. After upgrading, `report --since` against a run from 1.1.0–1.2.0 shows the new DNSSEC row as not comparable, citing the earlier run's DNSSEC gap, and never as new. Against a run from 1.0.0 it shows 1.0.0's DNSSEC row as resolved and this release's row as new, for every domain this release writes a DNSSEC row for, one whose DNSSEC did not change included: 1.0.0's row was not a measurement. Timing: one resolver gets at most two attempts, each waiting min(1999, max(100, floor(timeoutMs / 4))) milliseconds. At the default timeout, two silent resolvers use the whole deadline and a third is never asked (`ETIMEOUT`). A reply that arrives after its attempt's window is not read. A SERVFAIL (rcode 2) the audit reads in a matched reply withholds the PASS: no `dnssec_active` row is written, and DNSSEC is recorded as not measured (`ESERVFAIL`). The three MEDIUM rows stand. A refusal or a timeout at one resolver withholds nothing when another resolver answers. Limits: a resolver later in the list is not asked once an earlier one decides, so its SERVFAIL is never seen. A SERVFAIL that does not repeat the question is not a matched reply: it is read as silence and does not withhold the PASS.
- **Zone-transfer check (060, opt-in): a transfer whose compression pointers cannot be followed is recorded as not measured, not graded `axfr_open` CRITICAL.** 1.2.0 graded a transfer whose owner-name pointer pointed at itself, forward, or into the message header as `axfr_open` CRITICAL. Such a transfer is now refused, and the AXFR check is recorded as not measured (`EBADRESP`) for that nameserver. So is a transfer whose owner name is a label followed by a pointer to the start of that same name. A pointer to an earlier name, the usual compressed owner, still parses. When the later run could not measure the transfer, `report --since` shows an `axfr_open` finding from the earlier run as not comparable, never as resolved.
- **Reports: every coverage gap is listed; a gap row its plugin declares gap-only is not counted as a finding.** A coverage gap is a surface the scanner could not read. The gap rows of these Community checks are declared gap-only, because those rows record nothing else: the webapp detector (010), for a reply whose body it did not read; the UPnP scanner (028), for a device description reply whose body it did not read; the TLS certificate audit (040), for a port the port scanner saw open whose handshake failed; the debug-endpoint audit (050), for replies whose body it did not read; and the DNS-security audit (060), a row the report builds from the checks the plugin recorded as not measured. The executive HTML report (`report --format executive`) counted the 040 and 060 rows as findings, in its severity chart and its findings tables, and Top Risks could rank one. It no longer does. The 010, 028 and 050 rows are new in this release. A row that carries the gap marker without that declaration is still counted at the severity its plugin gave it, and is now also listed: an Enterprise cloud plugin marks a finding that also has a part it could not read, such as a public bucket whose object sample was truncated, and that finding stays in the chart, where Top Risks can still rank it. Each host's appendix lists every gap row in a "Coverage gaps" table (host, port, the plugin's severity, whether the row is also counted in the chart, and its text), and the cover gives the number of rows listed and how many of them are declared gap-only. On a run where nothing is counted and at least one gap row is listed, the cover, Top Risks and the host's section say that this is not a clean result. The Markdown report (`--output-format md`, and the `markdown` field of MCP `scan_host`) listed no gaps at all. It now gives the number of gap rows beside "Security findings" and lists each one under "Coverage gaps" with the plugin's severity, marked "gap only" or "may also state a finding". Its "Security findings" count is unchanged: it counts service checks, and no gap row. It reads the gaps from the plugin results, so a Markdown report built without those results says the gaps were not evaluated. Gaps that the Enterprise analysis agents record in `scan_finding_queue.json` are listed in the executive report, not in the Markdown report. A row not declared gap-only is listed with its whole text, so the part that was not read is shown beside the finding. Each Markdown line gives the plugin's severity. Where a declared row's title was shortened and the report can tell which text it was shortened from, both reports show the whole text; otherwise they show the shortened title.
- **After upgrading, a lower INFO count in the executive report's severity chart is not a remediation.** The gap rows of the TLS certificate audit and the DNS-security audit are INFO, and they now leave the INFO bar and the findings tables with nothing fixed. Before comparing counts across the upgrade, subtract those rows from the earlier report's INFO count; the new report lists them in its appendix. No cloud finding leaves the count for this reason; scope statements leave it for another (the next two entries). `report --since` does not read the declaration, so its comparison is unchanged by this.
- **`report --since`: a check a plugin did not run because the scan read the host's operating system as a family the check is not written for is reported neither as fixed nor as new.** A plugin can now record, in one INFO row per service and check, that it did not run a check on this scan because the scan read the host's operating system as a family the check is not written for (`deferredScope` with `scopeBasis: 'os-family-read'`, naming in `scopeTitles` the titles of the findings that check writes). The scanner does not verify that reading. A finding of that plugin, on that host and port, whose title the row lists, is not compared between the two scans, in either direction. When the finding was in the baseline and the row is in this run, it is listed as not comparable (`scope-not-scanned`), not as resolved. When the row was in the baseline and the finding is in this run, it is listed as not comparable, not as new, and it is counted in this run's open totals. The sentence beside each says which run recorded the check as not run. When the finding is gone, it also names what decides it: a scan that reads the host as the family the check is written for, or one that finds the service closed. The `report --since` page lists these rows from both runs in a section of their own, "Checks not run on an operating-system reading (unverified)", each line opening with the row's host and port, and the command prints one count line for them. No plugin in this package writes such a row.
  - Limit, in plain words: a row with no port holds every earlier no-port finding of its listed titles from that plugin on that host. A port is a whole number from 1 to 65535, written as a number or as digits (spaces around them are ignored); anything else (`0`, `0x16`, `2e1`, `70000`) counts as no port. The conclusion keys each service by protocol and port, and the NetBIOS/SMB scanner records its service with a port, so a row with no port is not the usual case.
- **Executive report (`report`): scope statements are no longer counted in the severity chart, Top Risks or the findings tables; each is listed per host under "Scope statements", at the severity its plugin wrote.** A scope statement is a row in which a plugin records a check it did not run or a surface it does not examine (`deferredScope`). `report --since` and the scan history already set these rows aside; the executive report now does too, and all three read the same rows. The cover gives their number, and on a page whose only rows are scope statements the "No findings were recorded" sentence names them and says "this is not a clean result". The cover also prints the number of rows the report received and its three parts, so the page can be checked: the severity chart's total, plus the scope statements listed, plus the coverage-gap rows listed as not counted, equals that number. A row that also carries the coverage-gap marker is a coverage gap, as before. Limit: a scope statement written above INFO is listed with that severity and is drawn in no bar, and the cover says how many are rated above INFO, and how many carry a severity word it does not rank.
- **After upgrading, a lower INFO count in the executive report is not a remediation (scope statements).** Enterprise cloud scans write scope statements at INFO, and they now leave the INFO bar with nothing fixed: on the cloud scans we measured, the INFO bar fell by 12 for AWS, 4 for Azure and 3 for GCP, and every other bar was unchanged. Before comparing counts across the upgrade, subtract the scope statements the new report lists from the earlier report's INFO count.
- **DNS security audit (060): a DKIM selector whose query fails is recorded as not measured, even when another selector answers.** Until now only the first failed query was recorded, and only when no selector was found. So when a selector with a weak-key finding stopped answering (SERVFAIL, a timeout) while another selector still answered, `report --since` showed that finding as resolved. Every failed query is now recorded with its error code (a failure with no code is recorded as `ENOCODE`; no error text is kept). Beside a selector that answered it is marked partial, the audit's reason says DKIM is partly measured, and the coverage gap says the DKIM check was not fully measured; `report --since` then shows the finding as not comparable. A query answered with no such name or no data is still a measured removal and reads as resolved. For every check of this audit, a failed query with no error code is now recorded as `ENOCODE`, so neither the audit's reason nor a coverage gap carries error text. The coverage gaps list one line per check, naming each failed query with its code. Two limits: a gap from this audit holds every finding of the audit on that host that only the other run has, in both directions, so an SPF fix in the same run as a failed DKIM query is shown as not comparable rather than resolved, and a new SPF finding is shown as not comparable rather than new when the baseline had a failed DKIM query; and while the resolver is down, the DKIM coverage-gap line names every configured selector (18 by default).
- **Debug-endpoint audit (050): a probe that gets no reply is recorded, and `report --since` no longer shows its finding as resolved.** The audit first checks that the service answers on `/`. Until now, when a later probe got no reply (a timeout or a reset connection), the check that decides from that probe did not run, its finding was missing from the run, the record said "API probe complete", and `report --since` showed the finding as resolved. Each such probe is now recorded by its probe name, method, path and error code (no error text and nothing the service sent), in one coverage-gap row that is declared gap-only and is not counted. The record says "API probe incomplete" with the number of probes that got no reply, `report --since` shows a finding that only the earlier run has as not comparable, and the scan history does not clear it. A probe whose reply no check reads (DELETE, PUT and PATCH) is not listed. A path that now answers 404 is a measured removal and reads as resolved. When `/` itself gets no reply the audit is not measured, as before. Limit: the row holds the audit's findings on that host as a whole, so a fix made in the same run as a probe that got no reply is shown as not comparable rather than resolved.
- **TLS certificate audit (040): a failed handshake on a port the port scanner did not probe is recorded, and `report --since` no longer shows that port's findings as resolved.** The audit tries ten ports, and the port scanner's default list leaves out four of them (636, 853, 8883 and 9443). Until now, when the port scanner ran, a failed handshake was a coverage gap only on a port the scanner saw open, so a reset or a timeout on one of those four ports wrote nothing, and `report --since` showed that port's earlier certificate findings as resolved. Each such port now gets its own coverage-gap row, declared gap-only and not counted, naming the port and an error code: `ETIMEDOUT` for the audit's own handshake timeout, otherwise the handshake's own error code (for a TLS alert, the code Node.js gives it, such as `ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE`), and `EOTHER` for a failure with no code or a code that is not of the expected form; no error text is kept. `report --since` then shows a finding on that port as not comparable when only one run has it and the other run has the row, and a fix on any other port still reads as resolved. The cost in reports: on our test network those four ports refuse the connection, so no row is added there (measured over 74 runs); elsewhere a coverage-gap line is written for each such port whose handshake fails with anything but a refusal (a drop, a reset, an unreachable answer, or a service there that does not speak TLS), and such a host gets the line on every scan. Unchanged: a port the scanner saw open keeps the existing row; a port the scanner probed and recorded closed or filtered gets no row; and a refused connection is the audit's own measurement that nothing listens there, so its findings still read as resolved, and the comparison does not say that the port refused. Limits: the row holds every finding on that host and port, from any check and on TCP or UDP; a baseline taken without the port scanner, compared with a run that has it, still shows as resolved the findings of a port the scanner recorded filtered. A host that drops four or more of the audit's ten ports is the next entry.
- **TLS certificate audit (040): an audit that did not complete reads NOT TESTED and "not a clean result", never "No TLS services found"; the audit now tries its ports at once.** In 1.2.0, on a host that drops packets on four or more of the audit's ten ports, the audit tried one port after another, waiting up to 8 seconds on each, and ran out of its 30-second limit: its findings on 443 were lost, the Markdown report read "Security findings: 0" with no line saying the audit was not tested, and the scan's record said "No TLS services found on scanned ports" while 443 served a certificate (driven). **If you scanned hosts that drop packets with 0.1.41 to 1.2.0, scan them again.** The timeout and the lost 443 rows were also driven on 1.1.0, 1.1.1 and 1.1.2, and the timeout and that sentence on 0.2.57 and 1.0.0 (their record holds the time-out and the sentence, not 443's rows); the Markdown report was driven on 1.1.0 to 1.2.0 only. Of 0.1.41 to 0.2.56, six versions were driven (0.1.41, 0.2.2, 0.2.32, 0.2.47, 0.2.54 and 0.2.56): the audit timed out and the raw conclusion carried no such sentence, and on 0.1.41 443's rows were lost (for the other five the record holds the time-out and that the sentence was absent; it does not hold 443's rows); the others in that range were read from their shipped files, not run, and the Markdown and MCP output of that range was not driven. The audit now tries its ten ports at once, each within its own 8-second handshake timer, so drops on several ports no longer add up. When the audit still times out or ends in an error, the scan's record carries a NOT TESTED row with the reason in place of "No TLS services found on scanned ports"; one skipped or not started has its status and reason on the plugin manifest. When it does not complete, two pages say so:
  - The Markdown report (the CLI's `scan_report.md` and `scan_host`'s markdown) prints "**TLS-certificate audit (040) not tested:**" with the host and the reason under Summary when the audit timed out, ended in an error, or was not started before the `scan_host` time limit. When nothing was found, its Findings paragraph names the audit as not completed and says "This is not a clean result."
  - The `report` page (its cover, Top Risks and the host's own sentence) names the audit as not completed and says "this is not a clean result" when it timed out or ended in an error. That page is rendered from a CLI run, so "not started" does not arise there.
  - The Findings paragraph and the `report` page do the same for the DNS-security audit (060) when it does not complete.
  - Limits, in plain words: a skipped audit (the DNS-security audit on an IP-address target; this audit when there is no evidence the host is up) is named in neither sentence, only in its not-tested line or its row in the page's plugin table; a run recorded before plugin status was recorded gets those sentences without the not-completed clause; and `scan_results.csv` carries no NOT TESTED information for any check: read the Markdown report or the JSON.
  - Of the plugins whose run can end without returning a result, this release changes this audit only. When the SNMP Scanner (007), the DNS scanner (009), the NetBIOS/SMB Scanner (014) or the debug-endpoint audit (050) does not return, the Markdown report prints no NOT TESTED line for it and still reads "Security findings: 0", with a row of its own: 007 a 161/udp row "no response", 009 a 53/udp row "No DNS response", 014 two 445 rows "No response", and 050 an 8080/tcp row "unknown" carrying the plugin manager's text, though the Scope line names 050. These readings come from driving the Markdown writer with each plugin's run made not to return; the CLI's and `scan_host`'s own handling of these four was not driven.
  - The cost and the variation, measured: on a host whose firewall rejects connections (firewalld's default), the report lists four coverage-gap lines (636, 853, 8883 and 9443) on every scan. On a host that rejects with an ICMP rate limit, the error code printed for a port in the "did not respond" line can differ between two scans (995: a timeout in one, `EHOSTUNREACH` in the next), and `report --since` read 0 changed between them.
  - `TLS_AUDIT_TIMEOUT_MS` sets the 8-second handshake timer; the plugin's own time limit (`PLUGIN_TIMEOUT_MS`) still bounds the whole audit. Measured on a test host that drops four of the audit's ports, with `PLUGIN_TIMEOUT_MS=10000`: at 5000 the audit ran in about 5 seconds and listed those four ports as coverage gaps; at 12000 it timed out and read NOT TESTED; at 0 (the timer off) the plugin limit ended it the same way.
- **TLS certificate audit (040): `TLS_AUDIT_TIMEOUT_MS` is read as a whole number of milliseconds written in digits; any other value is replaced by the default 8000, and the audit says so on stderr.** Driven before this change on Node.js 24.22.3, on the development tree at commit d95faaf, whose line reading the value is the one in the 1.2.0 source: `abc` ended the process at the first refused port. The CLI exited 1 and wrote no report; through `scan_host` with the call limit off (`SCAN_HOST_WALL_MS=0`), the MCP server process ended mid-call; with the default limit the test host's call ended before the audit started, so that case was not measured. `-5` and a value too long for a JavaScript number listed a port the audit never probed as failed (`ERR_OUT_OF_RANGE`), and `1.5` became a 1-millisecond timer. Now any other value gives 8000 and one stderr line per host audited, naming the variable but not the value, and nothing goes to stdout. Driven after it: the CLI with `abc` exits 0 and writes its report, and `scan_host` with the call limit off answers and the server keeps running. **A change for values that used to work:** 1.2.0 read the value by its leading digits, so ` 5000`, `8000abc`, `5e3`, `1.5` and `8s` were taken as 5000, 8000, 5, 1 and 8 milliseconds; each now gives 8000 and the stderr line, so write the timer in digits only. Unchanged: a whole number above 2147483647 that a JavaScript number holds exactly is still taken, and Node shortens it to 2147483647 with its own warning.
- **TLS certificate audit (040): the four thresholds — `TLS_AUDIT_EXPIRY_WARN_DAYS`, `TLS_AUDIT_EXPIRY_CRITICAL_DAYS`, `TLS_AUDIT_MIN_RSA_BITS` and `TLS_AUDIT_MIN_EC_BITS` — are read by the same rule as the timer: a whole number written in digits; any other value is replaced by that value's default, and the audit says so on stderr.** With one of them set to a value that is not a whole number, the audit did not report the finding that value governs, and said nothing: the warning window dropped the expiring-certificate warning (`cert_expiring_soon`), the RSA bound the weak RSA key finding (`weak_rsa_key`) and the EC bound the weak EC key finding (`weak_ec_key`); the critical window lowered a certificate inside it from CRITICAL (`cert_expiring_critical`) to the MEDIUM warning. Driven before this change on Node.js 24.22.3, on the development tree at commit 4ae5d78, whose four lines reading these values are the ones in the 1.2.0 source: the audit against a local TLS server with `abc`, `-5`, `1.5` and `2k` for the warning window and the RSA bound (the last three were read as -5, 1 and 2, with the same result), and with `abc` for the critical window; the EC bound with `abc` at the audit's key check, given the certificate as Node.js parses it, not over TLS, because Node.js completes no TLS handshake on an EC key shorter than 256 bits; and the CLI with `TLS_AUDIT_MIN_RSA_BITS=abc` against a 1536-bit RSA certificate, which exited 0 and wrote a JSON conclusion (`scan_conclusion_raw.json`) with no weak-key finding. Driven after it, at commit 8cf71c8: each of those findings is reported; the CLI exits 0, its JSON conclusion carries the weak-key finding, and stderr carries one line per host audited for each value replaced, naming the variable and the default but not the value; nothing goes to stdout. The Markdown report (`--output-format md`) prints the finding too (driven after the change only); the HTML page the CLI writes beside the JSON (`scan_conclusion_raw.html`) printed no weak-key line in any of these runs, so read the JSON or the Markdown report. No published version was driven. **If you set any `TLS_AUDIT_*` value, check that it is written in digits only; if it was not, re-scan.** `0` is read as before: the window or bound it sets is empty, so the check it governs reports nothing. **A change for values that used to work:** 1.2.0 read these values by their leading digits, so ` 30`, ` 2048`, ` 4096` and `3072bits` were taken as 30, 2048, 4096 and 3072; each now gives the default and the stderr line. For a stricter RSA bound that costs a finding: driven, `TLS_AUDIT_MIN_RSA_BITS` set to ` 4096` or `3072bits` against a 2048-bit key reported the weak-key finding on 4ae5d78 and does not now.
- **TLS certificate audit (040) and debug-endpoint audit (050): a failed connection is recorded as an error code, never as error text.** Through 1.2.0 040 recorded a failed handshake by its error code or, when it had none, by the error's message: text from outside the process, which the failed-port list, the coverage-gap row, the `tls-not-responding` row and the trust check's reason carried as written. 040 now records the code at its source: the code when it is of the expected form (an upper-case letter followed by at most 63 upper-case letters, digits, `_` or `/`), otherwise `EOTHER`, and no error text is kept in any of those four places. The audit's own handshake timeout is not an error from outside the process, and keeps its fixed words, `TLS handshake timeout`, in the failed-port list, the coverage-gap row, the `tls-not-responding` row and the trust check's reason. Measured on Node.js 24.22.3 over 270 failed handshakes, every error carried a code of that form, so on that runtime those rows read as before. The code is the runtime's own word, spelled by its OpenSSL, so a Node.js or OpenSSL update can change a row's code with no scanner change. 050's text for a probe that gets no reply is built from the error code and reads as before. A scan port passed to 050 as `NaN` is now refused with the TypeError naming `TRIBE_API_PORT`, where it was read as 8080.
- **The lockfile moves `cross-spawn` from 7.0.6 to 7.1.2, outside GHSA-ghv9-86vm-4v8m (critical), GHSA-m6qr-m48x-3xhh (high) and GHSA-w3gc-668g-rf8f (high).** All three concern spawning a process on Windows. `cross-spawn` comes in through `@modelcontextprotocol/sdk`, whose `^7.0.5` range already resolves 7.1.2 on a fresh install; an install from this repository's lockfile (the air-gap carrier, or `npm ci` in a checkout) held 7.0.6; an earlier install that brought `cross-spawn` in before 7.1.0 was published on 2026-11-28 also holds an affected version, until it is reinstalled or updated. The npm package does not carry the lockfile, so `npm install` of this release is unchanged by it.

Paired with Enterprise 2.3.0.

## 1.2.1 (2026-11-30) — security fix: 006 HTTP Probe, 028 UPnP and 010 Webapp Detector's header line replace the user name and password in a `Location` a scanned host sent; the receipt scrub recognises more spellings and runs in one pass; paired with Enterprise 2.2.0

**Security fix. Every Community release from 0.1.0 through 1.2.0 is affected. Upgrade to 1.2.1.**

A scanned web server can answer with a redirect whose `Location` header carries a user name and password
(`http://user:pass@host/…`). That userinfo is a credential of the scanned host. 006 HTTP Probe copied the header into its
banner, and the banner reached the outputs listed below.

**What to do**
- Upgrade to 1.2.1.
- Enterprise customers: Enterprise 2.2.0 accepts Community 1.2.0, so an existing install keeps it. Upgrade Community
  yourself: `npm i -g nsauditor-ai@1.2.1`.
- If a host you scanned may have returned a credential in a redirect, rotate that credential. Rotate it even if only an
  AI assistant saw it: upgrading does not remove it from a saved scan, a CI log or a conversation history.
- Review CI logs and other places that kept the scanner's stdout, and the saved scan outputs listed below.

**Where the userinfo went**
- stdout, the conclusion JSON and HTML, and the AI payload file.
- With AI analysis on, the request sent to your AI provider.
- Through the MCP `scan_host` tool, the tool result returned to the MCP client (measured on 1.2.0, three spellings). When
  the client is an AI assistant, the userinfo entered that assistant's context. The other MCP tools were not tested.
- 028 UPnP wrote a device's SSDP `LOCATION`, userinfo included, into its row and its debug lines. This was tested at the
  plugin, not driven through the CLI.
- The markdown report and the `--since` report did not carry it in the runs driven. SARIF, CSV and webhook output were
  not tested.

**Which spellings, and what was driven**
- Until 1.2.0 the ordinary form `http://user:pass@host/` was written too. In 1.2.0 the plugin manager's receipt scrub
  removed that form and no other: a network-path reference (`//user:pass@host/`), the backslash form
  (`http:\\user:pass@host/`) and a special scheme with fewer than two slashes (`https:user:pass@host/`) were still written.
- Driven with the ordinary form: 0.1.0, 0.2.56, 0.2.57, 1.0.0, 1.1.0, 1.1.1 and 1.1.2 wrote it; 1.2.0 did not. Driven
  with the network-path and backslash forms: 0.1.0 and 1.2.0 wrote them. The `https:user:pass@` form was driven on 1.2.0
  through MCP `scan_host`. The other releases were not driven. In the source of each tagged release from 0.1.0, 006
  copies the `Location` header and nothing removes a userinfo from it.
- In 1.1.2, the one release where each row was traced to its plugin, 010 Webapp Detector's error text carried the
  ordinary form as well; in 0.1.0 it did not, and the other releases were not traced.

**What 1.2.1 changes**
- 006 HTTP Probe, 028 UPnP and 010 Webapp Detector's header line write a `Location` with its userinfo replaced by
  `<credentials>` wherever Node's URL parser reads credentials when it resolves the value against an http page or an
  https page, and keep that rewrite only when the result re-parses to the same host with the placeholder in the
  userinfo's place; otherwise the whole value is written as `<unreadable location>`. The rest of the value is written as
  the server sent it, without its query and fragment as before.
- A `Location` that either page cannot read is written as `<unreadable location>`, never as its bytes. This includes a
  value that begins `http:` or `https:` without `//` and that the other page cannot read as a host: a bare `http:`,
  `http:/`, `http:?q`, `http:foo bar`.
- The plugin manager's receipt scrub, the second layer, now also recognises the network-path and backslash forms and a
  special scheme with fewer than two slashes. 010's error text (the URL in a failed fetch or a redirect-limit line)
  passes through this scrub; it is that text's only layer.
- In 1.2.0 the receipt scrub's time grew much faster than the length of a long unbroken run of letters a host wrote:
  17.7 s for 128,000 characters, measured on the function. How long a string a plugin can hand the scrub was not
  measured. 1.2.1 replaces it with one pass; the tests fail if any of 13 input families takes 1 s or more at
  200,000 characters.

**Stated limits**
- The scanner writes a URL's path as the host sent it, and a path can hold a secret. From an http page,
  `http:user:pass@host/p` is a path: 010 follows it as one and writes the path of the followed redirect, while 006 writes
  `<credentials>` for the same bytes because it reads both pages. The same holds for `https:user:pass@host/p` from an
  https page.
- The receipt scrub is lexical and stops at whitespace, so a userinfo holding a space or a tab passes it. 006 and 028
  remove those.
- 028's device `manufacturerURL` and WSD's `XAddrs` are written through the receipt scrub alone; whether either reaches
  an output was not established.
- The MCP tools other than `scan_host` were not tested, and `scan_host` was driven with its authentication check
  disabled on the test process.

Paired with Enterprise 2.2.0.

## 1.2.0 (2026-11-24) — Node.js 24.22.3; a helper-printed proxy password removed from plugin results; a scan target is one address; no variable chooses the TLS scanner's module; the NVD lookup refuses a redirect and an answer with no vulnerabilities list; paired with Enterprise 2.2.0

- **Security: the 1.1.2 fix is in this release.** A `.env` in the working directory is not read, and `NSAUDITOR_PLUGIN_PATH` entries load only when they are absolute directories under the home directory: for the CLI the home it started with, for the MCP server the home in effect at its first tool call, after `NSA_ENV_FILE` is applied (the 1.1.2 limit, unchanged here). The change and its tests are carried onto this line unchanged from 1.1.2; the upgrade effect and the stated limits are the 1.1.2 entry below. `tests/changelog_deprecation_pointer.test.mjs` keeps that entry in this file, because the npm notice on every version below 1.1.2 points at it.
- **MCP `scan_host`: when the time limit's timer fires, the next plugin is reported not started, never started and cut at once (EE board B213).** `scan_host` stops at a time limit: a running plugin's wall shrinks to what is left of the call, and the next plugin starts only while time remains. The wall is a timer on Node's event-loop clock, and the start check read `Date.now()`. That timer can fire while `Date.now()` still reads a millisecond before the limit, so the next plugin was started with a wall of about 1 ms and cut at once (`callWall.cutShort`); it is now not started (`callWall.notStarted`). Both read `timeout`, so nothing read it as a clean result. Now the plugin manager records when the time limit's own timer fires, and the start check reads that beside the clock. A plugin that times out on its own shorter budget or the caller's shorter wall, or reports a timeout itself, does not count as the limit reached. Not covered: a plugin's own timer, or its own completion, landing at the same moment as the limit can still let the next plugin start with about 1 ms and be cut, and that run is reported in `callWall.cutShort`. `tests/plugin_manager_call_wall_clock.test.mjs` drives the fix and each case it leaves alone, with `Date.now()` held a millisecond before the limit.
- **Security: a proxy password that a customer-configured credential helper prints is removed from a plugin's return value and from its throw, where the plugin manager receives them (EE 2.2.0, I3).** The precondition: a proxy variable (`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` in either case, or `grpc_proxy`) carrying a user name and password, AND a customer-configured child process that prints it. Three cloud SDKs carry such a child's stderr into the error they throw: `@aws-sdk/credential-provider-process` (a `credential_process` in an AWS profile; measured), `@azure/identity`'s `AzureCliCredential` (`az`; read from its code, and driven here only with a stub script named `az` — the real Azure CLI was not measured) and `google-auth-library`'s pluggable-auth executable (read from its code). A plugin that writes a caught error's text into its result could carry the password into the raw conclusion, the MCP `scan_cloud` and `probe_service` responses and, with Enterprise, the compliance report, the drift file, a GRC push and the AI payload. Enterprise 2.2.0 declares this release as its floor and refuses to load beside an older Community (measured with an Enterprise tarball packed from its code before the version bump, installed beside Community 1.1.1, 1.0.0 and 0.2.57; see the Enterprise changelog's B224 entry).
  - `redactUrlCredentials` (`utils/webhook.mjs`) gains a third pass: each proxy variable's password, as written, percent-decoded, re-encoded (`encodeURIComponent`) and JSON-escaped, is replaced by `<credentials>` wherever it appears, each form when it is at least 8 characters long (`PROXY_SECRET_MIN_LENGTH`). A shorter password is removed only inside a URL, as before. A user name is never replaced on its own. Any URL's userinfo in a plugin's output is replaced whether or not a proxy is set. The variables are `PROXY_VARIABLES` (now exported), derived from what the packed closure reads: the six Node.js reads, plus `grpc_proxy`, which `@grpc/grpc-js` reads first; nothing in the closure reads `npm_config_proxy` or `npm_config_https_proxy`. Enterprise's `tests/proxy_variable_census.test.mjs` holds the list equal to that derivation.
  - The plugin manager passes every string of a plugin's result, and the plugin's throw, through it (`utils/plugin_output_scrub.mjs`) at its two receipt points, before any output reads them and before the error line it prints to stderr. A result with nothing to redact is passed on unchanged. A redacted object key that would land on a name already present takes a `#2` suffix, so no entry is overwritten. A result the scrub cannot read (a getter that throws, nesting deeper than the stack) is replaced by a failure envelope naming why, rather than passed on unchecked. That does not depend on a proxy being set: such a result is withheld for every user and its findings are dropped. For a plugin Enterprise's compliance engine has a source for, Enterprise holds the controls that source maps as evidence gaps. Driven for the KMS auditor's source in all eight frameworks, where no control read PASS, and for the TLS certificate auditor (040), where the held rows are present; not driven for the other cloud sources or for 050 and 060. A withheld result from a plugin that feeds the analysis agents (the port and SYN scanners, and the SSH, FTP, HTTP, SNMP and TLS scanners) makes those agents report an input gap in place of findings; driven for the TLS scanner, where no control read PASS that fails with the result readable. A withheld result from any other Community plugin is in the raw conclusion and the plugin status only: nothing in the compliance report records it.
  - Not covered: what a plugin prints itself, what it writes into the shared scan context, and a string inside a Map, a Set, a Buffer, a Date or another class instance; a token in the user-name position (`http://TOKEN@proxy`) outside a URL (inside one it is removed); a Base64 `Proxy-Authorization` value, and any encoding other than the four above; among them strict percent-encoding (`%21` for `!`, as Python's `quote` writes it), a lower-case hex re-encoding, a `\uXXXX` escape of a non-ASCII character (Python's `json.dumps` default), `\/`, and a string JSON-escaped twice. A drift file compares against the previous scan's pack on disk, which this change does not rewrite.
- **Node.js 24.22.3 or newer is the supported runtime (`engines.node >=24.22.3`), raised within Node.js 24 to the November 2026 Node.js security release.** The advisory: https://nodejs.org/en/blog/vulnerability/november-2026-security-releases. v24.22.3 is dated 2026-11-10 and marked a security release in https://nodejs.org/dist/index.json; v24.22.2 (2026-10-27) is not one. Enterprise 2.2.0 declares the same floor. `SECURITY.md` says what was assessed against the advisory, and what the raise does not close: with `NODE_USE_ENV_PROXY=1`, a malformed proxy URL makes Node.js print it, password included, at startup, before any NSAuditor code runs.
- **Security: a scan target is one address, and the plugins receive the address the host check classified (EE board B216; N1 and N2 of the 2.2.0 review).** Four changes to the scan-target check shared by the CLI and the MCP server:
  - A numeric host with a leading-zero part (`0127.0.0.1`, `010.0.0.01`, `169.0254.169.254`, `192.168.001.001`) is refused before any lookup, with or without `NSA_ALLOW_ALL_HOSTS`. Readers disagree on such a part: the check read `0127.0.0.1` as octal (87.0.0.1, public) while the macOS resolver reads it as decimal, so a scan was admitted and connected to 127.0.0.1, and `010.0.0.01` reached 10.0.0.1 without `NSA_ALLOW_ALL_HOSTS`. Write the address without the leading zero. A host written in other digit or dot characters (`０177.0.0.1`, with a fullwidth zero) is refused too: the resolver read it as 177.0.0.1 while a URL parser reads it as 127.0.0.1, so a plugin that builds a URL connected to loopback. Any host name that a URL parser reads as an IP address is now refused before any lookup.
  - An IP literal is handed to every plugin in its canonical form: `0x08080808`, `8.8.8.8.` and `[2001:db8::1]` are scanned as `8.8.8.8` and `2001:db8::1`. Until now each plugin's socket or command received the string as typed and could resolve it again through the OS, outside the check.
  - A host carrying `{}`, `[]` or another character that is not part of a host name is refused before any lookup, and the HTTP probe's `curl` runs with `-g`, so curl cannot expand such a host into names the check never saw.
  - An IPv6 zone id is kept only for a link-local address (`fe80::/10`), where it names the host; on any other address it is dropped. The HTTP probe hands an IPv6 literal to curl bracketed (it used to be malformed, so the firmware probe never ran for an IPv6 target).
- **Security: no environment variable chooses the module the TLS scanner imports (EE board B217).** `plugins/tls_scanner.mjs` imported the module `TLS_SCANNER_TLS_MODULE` named unless `NODE_ENV` was `production`. A scan's `--env` file reaches the environment before the plugins load, and the same file can set `NODE_ENV`, so a credentials file could choose code for the scan to run. The plugin now imports `node:tls` statically, and `TLS_SCANNER_TLS_MODULE` is no longer read. Tests inject a stub through `__setTlsModuleForTests`, which takes a module object and refuses a module name.
- **The editions page no longer lists adversarial-audit skills as part of Enterprise, and its sample-scan line names what the served sample holds (EE board B153).** `docs/editions.md` listed "14 adversarial-audit Claude Code skills" among Enterprise's features and described an internal review milestone ("Phase-4 Compliance/GRC chain 9-of-9 COMPLETE") as if it were assurance to the buyer. Those skills are no part of any package: measured with `npm pack --dry-run`, neither the Enterprise nor the Community tarball carries one, and the agent-skill package carries only its own `nsauditor-ai` skill — so no purchase delivers them, and the count was stale besides. The line is removed. Separately, the page's sample-scan link described the pack as run against a synthetic Acme Corp AWS account; the served pack is a fictional Acme Corp scanned on AWS, Azure and GCP, as the plugin catalog has said since this release's correction of its own sample-scan line, and the editions page now says so too.
- **An NVD answer without a vulnerabilities list is a failed lookup, never "no CVEs", and is not cached (EE board B160).** Both NVD lookups in `utils/nvd_client.mjs` read the answer's `vulnerabilities` with a fallback to an empty list, so a 200 whose body carried no such list — a malformed answer, a proxy's page, another host's answer — read as a CPE with no CVEs and was written to the cache as one, served for the cache's lifetime (7 days by default, `NVD_CACHE_TTL_DAYS`). Now an answer whose `vulnerabilities` is absent, null or not a list throws "NVD API answer carried no vulnerabilities list", and nothing is cached: an Enterprise scan reports the service under its NVD lookup-failure coverage gap instead of reading it clean, the MCP `get_vulnerabilities` tool returns an error instead of zero results, and a CVE check reads as a transient failure. An empty list is still an answer of zero CVEs, returned and cached as before. Stated limits: an empty list beside a `totalResults` above zero is read as zero; and an empty list an earlier release cached from such an answer is served until it expires — clear the NVD cache directory to drop it sooner. `tests/nvd_client_missing_vulnerabilities.test.mjs` drives both lookups over an answer with the key absent, null or not a list, and over a JSON array and a JSON string, the genuine empty answer first.
- **The NVD lookup goes only to the NVD API — a redirect is refused, never followed (EE board B158's Community site).** The NVD client's one request (`utils/nvd_client.mjs`) passed no `redirect` option, so it followed redirects, and on Node 24 `fetch` forwards a custom header such as `apiKey` wherever a cross-origin redirect points. Measured with `NVD_API_KEY` set: a 307 from the API sent the key, and the CPE being looked up, to another host; that host's empty answer was returned as "no CVEs" and written to the cache. Now the request is sent with `redirect: 'manual'`, and a 3xx is refused with an error naming the status and the host it pointed at — the host only, never its path or query, because the message reaches Enterprise's lookup-failure finding — and nothing is cached: a CPE lookup fails, and a CVE check reads as a transient failure. `tests/nvd_client_no_redirect.test.mjs` drives the real `fetch` (only the NVD host moved to a local listener): an answer from the API is still parsed, keyed and cached; every redirect status, same-origin and cross-origin, is refused, the second listener receives nothing — the key included — and the cache stays empty. Two censuses ship with it. `tests/fetch_redirect_policy_census.test.mjs` holds every `fetch` this package ships to the pin, deny-by-default and keyed on the call (it follows an options object named in the call and a function that returns `fetch`); the Anthropic SDK's own `fetch`, inside a dependency, is outside it and stated as a limit. `tests/status_class_vocabulary_census.test.mjs` holds that nothing in Community names the GRC push-audit row's status classes, the half of Enterprise 2.2.0's statement that the new `3xx` value breaks no reader.
- **MCP: an `NSA_ENV_FILE` is the scan target for GCP too — ambient GCP selectors it does not set are cleared, an empty one included (EE board B136).** The MCP server's `NSA_ENV_FILE` is the authoritative scan-target selector: an ambient provider variable the file does not set — say, an old account's keys still in the Claude Desktop config's `env` block — is cleared, so a partial file cannot scan a leftover account. The cleared set named the AWS, Azure and GCP credential variables and the four Azure cloud selectors, and no GCP selector. Measured against Enterprise's readers: an ambient `GCP_PROJECT_ID`, which Enterprise reads before `GOOGLE_CLOUD_PROJECT`, scanned the ambient project rather than the one the file selected and recorded it as the scope; an ambient `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` ran Enterprise's Cloud Storage and IAM auditors as another identity; an ambient `STORAGE_EMULATOR_HOST` or `GOOGLE_CLOUD_UNIVERSE_DOMAIN` survived the file (with Enterprise 2.1.1 the first lists buckets from the emulator unauthenticated and the second sends the credential to another universe; with Enterprise 2.2.0 each is refused); and an ambient `GCE_METADATA_HOST` or `GCE_METADATA_IP` chose the host that minted the token for a file with no key. The clear rule also kept an ambient EMPTY value, which those libraries count as set. Now those six are cleared when the file does not set them, and an ambient empty value is cleared too, for every key on the list; a value the file sets, an empty one included, is the file's. Each cleared key is named on stderr, never its value. The README's `NSA_ENV_FILE` notes say so. Not cleared, by decision: `METADATA_SERVER_DETECTION` (clearing an ambient `none` would turn the metadata-server probe back on); the lowercase `google_application_credentials`, which the Google auth library also reads (on Windows the environment is case-insensitive, so clearing it would clear the file's own `GOOGLE_APPLICATION_CREDENTIALS` — a residual that holds for every key on the list); and `GOOGLE_API_USE_CLIENT_CERTIFICATE` / `GOOGLE_API_USE_MTLS_ENDPOINT`, left to Enterprise 2.2.0's credential-source decision. With no `NSA_ENV_FILE` nothing is cleared at all. `tests/mcp_env_file_gcp_selectors.test.mjs` holds the six, the empty-value rule across the list, a file-set value honoured and the four left alone.
- **The plugin catalog's sample-scan line names what the served sample holds (EE board B132's measurement).** `docs/enterprise-plugins.md` sent the reader to the sample scan for a transitive security-group chain finding, a home-office router and a dnsmasq CVE detection; the served sample pack (regenerated at Enterprise 1.0.0) holds none of the three, and covers AWS, Azure and GCP rather than one AWS account. It now names the multi-region GuardDuty audit and the GCP IAM auditor's transitive service-account impersonation path, both in the pack. Documentation only; re-read when the sample pack is next regenerated.
- **The editions page and the plugin catalog name the product NSAuditor AI Enterprise, and say what an evidence pack is for (EE board B146).** The purchase links in `docs/editions.md` and `docs/enterprise-plugins.md` carried the name the product no longer uses. `docs/editions.md` also described the packs as already accepted, passing "institutional scrutiny"; acceptance is the auditor's to confer, so the page now says the packs are built for auditor review, each mapped to its framework with its limits stated, and that what the evidence is worth is the auditor's decision. Documentation only; the README's editions sentence has its own entry below.
- **`scan_response_ai.txt` names its payload and response files relative to its own directory, not by absolute path (board B111).** Every TXT report opened with `Payload path: /Users/…` and `Response path: /Users/…`, naming the operator's machine and folders in an artifact made to be shared. Six of six runs in a 2026-10-27 demo did so; the HTML report carried none. All four AI files are written into one output directory, so each line now carries the file name (`scan_response_ai_payload.json`, `scan_response_ai.json`), and the name resolves beside the TXT. Rides with Enterprise 2.2.0, whose AI prompt also stops carrying an NVD store's path. Tests: `tests/ai_txt_no_absolute_path.test.mjs`.
- **The README's editions sentence states each tier against the feature grid beneath it.** It now reads: Community is free and open source (MIT) with no licence key, no restrictions and no telemetry; Pro ($470/year) and Enterprise (from $2,000/year, up to 5 seats) unlock with a licence key from one private package; Pro adds CVE matching and exploit-first triage; Enterprise adds cloud auditors, compliance evidence for eight frameworks, and air-gapped delivery as a dependency-complete offline installation tarball, distributed restricted. The draft this replaced said Enterprise adds air-gapped operation; the grid says air-gapped operation once installed is every tier (offline licence validation, with offline CVE matching at Pro) and that the restricted offline installation tarball is the Enterprise-only row, so the sentence says delivery. The prices were read on the live pages (`/ai/pro/` and `/ai/pricing/`: "Billed as $470/yr · saves $118 vs monthly", the annual plan; `/ai/enterprise/`: "Base at $2,000/yr (up to 5 seats)"). Pro is stated at its annual price, as Enterprise is, so the two paid tiers compare directly — the sentence and the feature grid's Pro column header both read per year (the operator's word, 2026-11-03); Pro is also sold monthly at $49. Documentation only; it reaches the npm page with the next Community publish.
- **Product name WITHDRAWN:** "Enterprise Edition 2.0.0" and the like in earlier entries name the paired release by a name the product no longer uses. The product is NSAuditor AI Enterprise; an entry names it with its version, without "Edition".

## 1.1.2 (2026-11-17) — security fix: env files come only from the environment or `--env`; custom plugin directories must be absolute and under your home directory; paired with Enterprise 2.1.1

**Security fix. Upgrade effect — read this first.**
- **A `.env` in the working directory is no longer read.** The CLI takes its configuration from the variables your shell exports and from a file you pass with `--env <file>`, applied on top. If you kept settings in `./.env`, pass it explicitly — `nsauditor-ai scan … --env ./.env` — only for a file you wrote or trust. When a `./.env` exists and is not the file passed with `--env`, the CLI prints one line on stderr saying it was not loaded; the file is never opened to print it.
- **`NSAUDITOR_PLUGIN_PATH` entries must be absolute directories under your home directory.** An entry loads only when it is non-empty, absolute as written (`~/x` is not expanded and is refused as relative), an existing directory, and strictly under `$HOME` by real path. The home directory is the one the process started with: an `--env` file that sets `HOME` does not move it. Every directory loaded is named on stderr with its count, and every entry refused is named with its reason and what to do. The working directory is never a base for custom plugins.
- **`~/.nsauditor/.env` is unchanged:** the licence key and the MCP auth key are still read from it, one key each.
- **A working-directory `config/services.json` that replaces the port set is now named on stderr**, with its tcp and udp counts.

**What else changed**
- `PluginManager.create()` with no `baseDir` discovers from the package root.
- Shipped messages that told you to set a variable "in `.env`" now say to export it or put it in a file passed with `--env`.
- A comment example uses a documentation account id.

**Stated limits**
- `NSAUDITOR_PLUGIN_PATH` is split on `:` on every platform, so a Windows drive path cannot be named.
- A `HOME` that is itself behind a symbolic link refuses a correct directory (the comparison is by real path); the refusal is named.
- An env file passed with `--env` is trusted like code: it can set the plugin path and the variables the cloud SDKs read.
- The two entry points differ on which home is the base: the CLI uses the home it started with, before `--env` is applied; the MCP server uses the home in effect at its first tool call, which is after `NSA_ENV_FILE` is applied. Both match 1.1.1.
- The custom-plugin lines and the port-set line print once per process. Under the MCP server that is the first tool call, and the first scan, of a session.

## 1.1.1 (2026-11-01) — the OpenAI client on openai 7 and one zod; an AI assessment of part of the scan says so; a tier denial names the tools you can use; `license` exits 2 on an unknown subcommand; paired with Enterprise 2.1.1

- **The OpenAI client moves from `openai` 4 to `openai` 7.45.1 (board B87).** `openai` 7 accepts `zod` 3.25 or 4 as an optional peer and no longer depends on `formdata-node`, so the tree no longer holds the `node-domexception` polyfill. Nothing about how a scan talks to OpenAI or Ollama changed; the change is pinned by `tests/ai_stage_openai_responses_wire.test.mjs`, which drives the real SDK against a local server that stands in for the OpenAI API and holds the following on 4 and on 7:
  - one request to `/v1/responses`, carrying the model and the system and user input;
  - the assessment taken from the response's output text;
  - no retry on a server error;
  - the per-request timeout aborts a provider that does not answer.
  The Ollama path (chat completions) stays covered by the existing AI-stage tests.
- **The operator's end-to-end run on `openai` 7 against the live providers passed** (2026-10-28). It covered three network scans, an AWS scan with `--compliance soc2`, four failure cases, and a scan through a local Ollama model. With it:
  - **GHSA-mrhx-c7xc-m3w5 (`zod` < 4.6.6) is resolved for every install shape.** A project that depends on this package now holds one `zod`, 4.6.7, where 1.1.0 left four 3.25.76 copies at its root.
  - **The `node-domexception` polyfill is gone from this package's tree.**
  - **`overrides.zod` is retired.** The lockfile is identical without it. `tests/dependency_hygiene.test.mjs` now pins the condition that made it unnecessary: `openai`'s `zod` peer admits zod 4.
- **An AI assessment of part of the scan now says so (board B113a).** On the operator's end-to-end run, a scan sent through Ollama 0.40.11 and `llama3.2`, with Ollama's settings left at their defaults, read 2,050 tokens of an input estimated at 19,992, so the model assessed about a tenth of the scan; its assessment did not say so, and no artifact did. After every response the stage now compares the input tokens the provider reports with the input's own size estimate (characters / 4). When the provider read less than half of it:
  - `scan_response_ai.json` records `nsauditorMeta.inputCoverage` (`inputTruncated: true`, `providerInputTokens`, `estimatedInputTokens`) beside the raw response, which is kept unchanged;
  - `scan_response_ai.txt` and `.html` open with one line: *the provider reports reading N tokens of an input estimated at M; this assessment covers part of the scan*;
  - the console summary line says the same, and the run record carries `aiInputCoverage` for that host.
  The 0.5 threshold sits between what the run measured: every OpenAI run reported 1.12 to 1.26 times the estimate, the Ollama run 0.10. A response with no input count is recorded as unknown, never as whole. The Claude provider's `input_tokens` is read the same way; the threshold was not measured on it. Pinned by `tests/ai_input_coverage.test.mjs`, which drives the real SDK against a stand-in Ollama that reports either the honest count or a tenth of it. [openai.md](./docs/openai.md#when-the-provider-reads-part-of-the-input) says what to check when the line appears.
- **Documentation correction: the risk-score sentence, and the reserved status values.** The README's feature bullet said findings carry "CVSS weighted by verification status". The weight table is implemented (`VERIFIED` 1.0, `POTENTIAL` and `UNVERIFIED` 0.6, `FALSE_POSITIVE` 0.0, in Enterprise's `utils/risk_scoring.mjs`), but every finding the scanner emits is `UNVERIFIED`, so the weight is a constant 0.6 and the sentence read as if something were verified. The bullet now states the formula as implemented with a worked example (CVSS 9.8 → 0.59; with T1190 → 0.68; no CVSS → 0.30), and says that `VERIFIED`, `POTENTIAL` and `FALSE_POSITIVE` are reserved: no shipped code sets them and no registered MCP tool accepts one (`save_finding` exists in Enterprise source but is registered on no shipped server), and the re-probe engine that would have is withdrawn and not planned (operator ruling 2026-09-28). `docs/architecture.md` carries the same correction. `FindingQueue.markVerified` and `markFalsePositive` are marked `@deprecated` — their only callers are this package's own tests; removal is deferred to the next major. No shipped behaviour changes; the npm page shows the corrected README at the next publish.
- **A tier denial names the tools the caller can use now, derived from its licence and its install (boards B97, B98).** It named one constant list, "CE tools available: scan_host, list_plugins, compliance_matrix", whatever the caller held. So a Pro caller denied `scan_cloud` or `get_findings` was never told it holds `probe_service` and `get_vulnerabilities`, and a Community-only install was told `compliance_matrix` was available where it fails. The line now reads "Tools available to you now:", lists `probe_service` and `get_vulnerabilities` for a Pro or Enterprise licence, and lists `compliance_matrix` only when the Enterprise plugin pack resolves, since the matrix is read from the framework maps that pack ships.
- **`compliance_matrix` without the Enterprise plugin pack no longer tells the user to `npm i -g @nsasoft/nsauditor-ai-ee` (board B98).** That package is restricted on npm, so the command fails for anyone without a licence. The error now says the package needs a Pro or Enterprise license, that a licensee installs it with the command in the license email, and that anyone else can see https://www.nsauditor.com/ai/pricing/. It still tells the assistant not to reconstruct the matrix.
- **`nsauditor-ai license` with an unknown subcommand, or none, exits 2 (board B99).** It printed the usage and exited 0, so a script or an AI agent that mistyped a subcommand, called one this release does not have (`license status` for `license --status`), or gave none, read the call as a success. It now prints `unknown license subcommand: <name>` or `missing license subcommand`, and the usage, on stderr and exits 2, the usage exit code, as `feed` and `compliance` with no verb already do. `nsauditor-ai license --help` prints the help and exits 0.
- **`mcp verify-call` finds the receipt footer whitespace-insensitively.** Verification ignores whitespace by design, so a soft-wrapped copy of a response verifies, but the footer marker (`── MCP call receipt ──`) was found byte-exactly. A copy whose wrap fell inside the marker lost its footer, and the copy was refuted. The marker is now matched with any whitespace between its words, and the last one in the text is still the one that begins the footer.

## 1.1.0 (2026-10-26) — Node.js 24.22.1; scan_host stops at a time limit and names what it did not run; a saved response keeps its request beside it; a multi-entry cloud title says so; get_findings says what a scan holds; paired with Enterprise 2.1.0

- ⚠️ **The supported runtime floor rises to Node.js 24.22.1** (`engines.node` `>=24.0.0` → `>=24.22.1`). The supported runtime stays the Node.js 24 line; its floor moves to the security release Node.js published on 2026-10-21 (https://nodejs.org/en/blog/vulnerability/october-2026-security-releases): of the ten CVEs that advisory lists, eight name the 24.x line, four of them high — among them CVE-2026-111497, a Brotli decoder out-of-bounds write that can corrupt process memory and lead to remote code execution. **What to do:** install Node.js 24.22.1 or newer before upgrading. On an older runtime npm prints an `EBADENGINE` warning and installs anyway; it does not refuse. **It is a scanner-surface fix, not only hygiene:** the web-application detector, the UPnP device-description fetch and plugin 050 read a scanned host's HTTP response bodies through Node's `fetch`, which decodes a `content-encoding: br` body itself (measured on v24.22.1: a Brotli body came back as its plaintext), so on a runtime below 24.22.1 a scanned host that answers with crafted Brotli reaches the decoder CVE-2026-111497 names. Reachable is not exploited — the trigger conditions are the advisory's — but every install on an older 24.x sits in that position until it moves.
- ⚠️ **`zod` is now a direct dependency at `^4.6.6`, so `npm install -g`, a source checkout and the air-gap carrier each hold one `zod` 4.x instead of a 3.x.** Every `zod` 3.x is inside GHSA-mrhx-c7xc-m3w5 (memory exhaustion while validating oversized constrained collections; patched in 4.6.6). It reached this package through `openai@4`, which lists `zod` only as an optional peer at `^3.23.8`, and through the MCP SDK, which accepts `^3.25 || ^4.0`. Declaring `zod ^4.6.6` directly makes npm install one `zod` 4.x under `npm install -g`, where a package's own `overrides` are not applied. It does not reach every install: a project that lists `nsauditor-ai` as a dependency, and `npx`, still get `zod` 3.25.76 at that project's root for `openai@4`'s optional peer, beside the 4.6.7 this package declares. SECURITY.md gives the one-line override for such a project; the scheduled `openai@6` bump closes it everywhere. This package imports `zod` nowhere and uses none of `openai`'s `zod` helpers. Installing prints an npm `ERESOLVE` warning that `openai`'s optional `zod` peer is overridden; that warning is expected. An install rooted at this package (development, and the air-gap carrier's `npm ci`) would otherwise refuse that conflict, so `overrides.zod` points `openai`'s peer at the declared `zod`. The lockfile also moves `body-parser` from 2.3.0 to 2.4.0, outside GHSA-27r3-jxmh-p828 (`>=2.0.0 <2.4.0`), which the air-gap carrier installs from the lockfile.
- **A saved response now has its request beside it, and `verify-call` can check both.** With `NSA_MCP_RESPONSE_DIR`
  set, the server saved each response as `<call_id>.txt`, but not what the call asked for. Claude Desktop 3.x shows no
  request at all for a `scan_cloud` call, and no log kept the arguments, so a saved scan was a response to an unrecorded
  request: which regions it covered could only be inferred. The server now also writes `<call_id>.request.json`: the
  tool's name and the call's arguments, verbatim, mode `0600`, never over an existing file. It is written with the
  response, both or neither, and the footer names both files only when both exist. The call log keeps a digest of the
  request file's bytes, read back after the write, beside the response digest, and
  `nsauditor-ai mcp verify-call <call_id> --response <file> --request <file>` checks both. A request the server did
  not record reads "not bound" (exit 3), never as altered. Denials and error responses save and bind their request too.
  Without `--request`, verify-call's output is unchanged.
- **A `scan_cloud` title says when its finding holds more than the title shows.** A cloud finding carries one or
  more entries, and the summary titles it with one of them. Before this change, nothing said there were others. On a
  test subscription, a CRITICAL on a network security group held two entries, SSH open to the Internet and RDP open to
  `::/0`. Only the first reached the reader, and a summary built on the titles counted one exposed rule too few. A
  CRITICAL/HIGH or evidence-gap title in `scan_cloud`'s `findingsSummary` now ends ` (+N more via get_findings)` when
  its finding holds N more non-blank entries. The marker is reserved inside the same 160-character budget and is
  never cut. There is no noun on purpose: the entries include evidence statements as well as defects, so read the
  row's text before counting. The `get_findings` description says how to drill: filter by the line's plugin and
  severity and read the row whose resource begins the title. A single-entry finding, a PASS record, the deferred-scope
  channel, the report titles (which feed each finding's id and the delta's identity key) and the Enterprise CLI's
  cloud conclusion are unchanged.
- **`scan_host` stops at a total time limit and says so, instead of being cut by the client with nothing returned.**
  `scan_host` runs a host's plugins one after another, so the call takes about the sum of their times (54–122 s on one
  home router), and Claude Desktop 3.x ends a tool call at about 60 s, whatever `MCP_TIMEOUT` says: the server finished
  and the result was lost. `SCAN_HOST_WALL_MS` (default 50000; `0` turns it off) now bounds the call, counted from the
  moment it starts, with 3 s kept for the summary and the response. A plugin still running at the limit is stopped and
  the plugins after it are not started; each reads `timeout` in `manifest` (a plugin not started carries the reason
  "not started: the scan_host call reached its total time limit (SCAN_HOST_WALL_MS)"). Every response carries
  `callWall: { limitMs, reached, notStarted, cutShort }`, the lists in the order the plugins would have run; when the
  limit was reached, the response's `note` and the head of `markdown` say "This scan stopped at its total time limit
  (SCAN_HOST_WALL_MS), so it is a partial result, not a clean result: the plugins it did not start, or stopped at the
  limit, did not measure their surfaces. Raise SCAN_HOST_WALL_MS, or run the CLI, for a complete scan." and name those
  plugins. **What it costs, measured:** the MCP Scanner (070) runs early and took 44.6 s on a router that dropped its
  probes; with `PLUGIN_TIMEOUT_MS` at 45 s or more it runs into the limit, and every plugin after it in priority order is
  not started — the TLS Scanner (011) and the TLS Certificate & Cipher Auditor (040) among them. The CLI, `probe_service`
  and `scan_cloud` are unchanged.
- **The MCP server can save each tool response, so a response the client truncates can still be verified.** The
  receipt check, `nsauditor-ai mcp verify-call <call_id> --response <file>`, needs the whole response, and Claude
  Desktop shows long tool output truncated, in the app and in the browser view; the server's call log holds a digest of
  each response, never its text. With `NSA_MCP_RESPONSE_DIR` set to an absolute directory, the server writes each
  response, exactly as returned, to `<call_id>.txt` there — denials and error responses included — creating the
  directory `0700` if it is missing, each file `0600`, never over an existing file or through a link at that name. The
  receipt footer then gains the line "A copy of this response was saved as <call_id>.txt in the directory
  NSA_MCP_RESPONSE_DIR names.", only when the file was written; it names no path. Off unless set; a relative path is
  refused. The files hold scan results, and nothing removes them. A symlinked directory is used as it is.
- **`get_findings` says what a scan holds when a category filter matches nothing.** Filtered on a category, it answered
  `total: 0` both when the category had no finding in this scan and when the name matched nothing at all, so a client
  could not tell the two apart. A zero-row category call now also returns `categoriesInScan`: every category in the
  cached scan for that provider, sorted by name, each with its `total` and the `plugins` that emitted it. The list
  ignores the call's `plugin` and `severity` filters, so a category that exists at another severity, or from another
  plugin, is still listed, and the totals add up to every row the provider holds. Beside it is the note "No finding in
  this scan matches these filters. categoriesInScan lists every category this scan holds for this provider. A category
  missing from it had no finding in this scan; that does not tell you whether this release can emit it." The list holds
  at most 100 categories, the first by name; a longer one sets `categoriesInScanTruncated: true` and the note says so.
  Every other call returns exactly what it did.
- **A host scanned by name keeps its ARP lookup when its address is on a local network.** The ARP Scanner (026) and the
  ping checker's ARP step ran `arp` only when the host string was itself a private IP address, so a name — `router.lan`,
  pinned by the host check to `192.168.1.1` — got no MAC or vendor. Both now judge, and hand `arp`, the address the host
  check pinned the name to (IPv4), as the ping step already did; a literal is its own, and a name pinned to a public
  address, or not resolved at all, is still not attempted. The README's list of system tools handed the pinned address
  names `arp`, held to the pin census.
- **`report --since` no longer reads a retitled TLS-certificate row as fixed plus new across Community 0.2.57.** 0.2.57
  retitled the certificate auditor's (040) self-signed and no-subjectAltName rows, so a pair of scans either side of it
  reported the same certificate RESOLVED beside its new title NEW. The identity-basis declaration compared only the
  Enterprise version, which does not move across such a pair (and is absent from a Community-only run); a Community
  producer's change is now declared on the Community version, and the pair reads `identity-basis-changed` for one scan.
  Two scans both on 0.2.57 or later compare as before, and a 040 row whose title did not change stays unchanged.
- **`scan_cloud` names the AWS reads that stay in the configured region when you pass `regions`.** The `regions`
  description said a passed list is followed by every region-scoped check except three named reads; the Enterprise
  plugins make more (among them the CloudTrail auditor's trail and trail-bucket reads, the RDS and ElastiCache key
  lookups, and the S3 audits of a bucket whose location could not be read). Each Enterprise plugin now declares its own,
  and when a list (or `["all"]`) is passed the response carries `regionScope`: every declared read of every AWS plugin
  that ran, and `undeclared` — the plugins that ran without a declaration (an earlier Enterprise release), whose reads
  are not known. The `regions` description points at it instead of listing reads. No import changes between the two
  packages: Community reads the declaration from each plugin it loaded.
- **The delta keeps a producer's earlier identity change when it declares a later one.** A pair of runs that straddles
  a release in which a producer changed what identifies its findings is declared `identity-basis-changed` rather than
  reported as resolved plus new. Each producer's first change stays in `IDENTITY_BASIS_CHANGED_AT`, unmoved; a later
  one is listed in `LATER_IDENTITY_BASIS_CHANGES`, and `identityBasisChangesBetween` answers which of them a pair
  straddles, the detail naming each (`at EE 1.1.0 and 2.1.0`). Moving the first entry instead would drop every pair that
  straddles the earlier change with both runs before the later one — a 1.0.x baseline against a 1.1.0 to 2.0.x run,
  through `report --since` — and Enterprise 2.0.0 reads that entry as its label. The first later change is the S3
  auditor (1020) at Enterprise 2.1.0, where a bucket whose location could not be read stops carrying the scan's
  configured region. The cost: for one scan after upgrading from Enterprise 2.0.x, a 1020 finding that vanished is
  declared rather than called fixed.
- **`--alert-severity` refuses a value it does not know.** It lower-cased any value and applied an unrecognised one — a
  typo such as `critial` — as `high`, while the alert echoed the typo. It now takes `critical`, `high`, `medium`, `low` or
  `info` in any case and refuses anything else, or a bare flag, with `[ERROR] --alert-severity must be one of …` and exit
  2, as the other value flags do. Absent, it is `high`, as before.
- **`compliance_matrix`'s description no longer says the out-of-scope groups are always fewer than their controls.** It
  is false for GDPR, whose two out-of-scope groups hold one id each. The sentence now says the groups can be fewer —
  count ids, not groups — which holds for every shipped framework; a test derives the counter-example from the data.
- **`scan_cloud`'s tier lines say how much of their count is evidence gaps and declared scope.** The header and each
  MEDIUM / LOW / INFO line count every record at that severity, while the categories on the line leave out the evidence
  gaps and declared scope boundaries listed above them — so the categories could sum well below the count (measured on
  a live AWS run: INFO 52 over categories summing to 35). The counts stay complete; a line now reads
  `INFO (52 — of which 5 evidence gaps, 12 declared scope, listed above)`, a tier holding only such records still gets
  its line, and the summary carries the same numbers per tier (`channelCounts`). A result without them reads as before.
- **The webhook guard resolves a name before refusing it.** Its fast path refused, with no lookup, any webhook host whose
  NAME began like a private address — `10.`, `127.`, `192.168.`, `172.16–31.`, `169.254.`, `0.` — or with
  `metadata.google`, so a public name spelled that way (`10.example.com`, `metadata.googleapis.com`) was refused as
  "rejected by SSRF guard" whatever it answered. The fast path now refuses an IP literal in a blocked range (in any
  spelling — a bracketed link-local or IPv4-mapped IPv6 address used to reach the resolver first) and `localhost`, its
  subdomains and `metadata.google.internal`; every other name is resolved and its answers checked, as before.
- **`probe_service` says which ports it probed.** It is described as running a plugin against a `host:port`, but a plugin
  with its own port set does not use the port it is given: asked for 8443, the TLS scanner (011) probes 443, 465, 563, 993
  and 995 (or `TLS_SCANNER_PORTS`). The tool's description and the README say so, and every response carries `probe` —
  the requested port, the ports the plugin's own rows show it probed, whether the requested one was among them, and a
  note when it was not.
- **The README's Security note says what the pin is, and what the UPnP rule is.** It said the system tools a scan runs
  are "handed the address", singular: every answer the check resolves is checked, an in-process connection may use any
  of them, and a system tool is handed one — the first IPv4 answer. It said a UPnP device's description URL is "checked
  the same way" as a redirect hop: it is fetched only on the address that answered the discovery, so a device answering
  from a link-local or loopback address has its description fetched there. And the address classifier's NAT64 limit
  (`64:ff9b::/96`), stated in the code, is now among the README's limits.
- **A webhook alert travels on its own connection.** `sendWebhook` connects to the address its check resolved, but it
  requested through Node's default agent, which pools keep-alive sockets by host and port — so an idle socket another
  request had opened to the webhook's host and port could carry the alert, and the alert's socket was left for the next
  request to that host and port. Each alert now opens its own connection, configured like the default agent (proxy
  settings included), and closes it. The README's pool limit says the webhook does not share the pool.
- **A scan target that does not resolve is refused, with `NSA_ALLOW_ALL_HOSTS` set as without it.** Under
  `NSA_ALLOW_ALL_HOSTS` a name that did not resolve at the host check was scanned UNPINNED: each plugin resolved it on its
  own, so a name answering nothing to the check and something to a plugin was followed — the per-plugin divergence the
  pin exists to prevent. `NSA_ALLOW_ALL_HOSTS` admits every address range; it never made an unresolved name scannable.
  Such a target is now refused before any plugin runs — `[ERROR] Host could not be resolved: <name> (<code>) — …`, exit
  2 (`ETARGETUNRESOLVED`) — as the MCP server already refused it. Without the variable an unresolved name was already
  refused, but as "rejected by SSRF guard", which it was not; it now gets the same sentence. **The one case this changes
  for a working setup:** a name only mDNS resolves (`printer.local`) on a system whose resolver has no mDNS — scan it by
  its address.
- **The MCP server resolves a name before refusing it.** Its quick pre-check matched the START of the host string
  against blocked spellings (`127.`, `0.`, `localhost`, `metadata.google`, …), so a name such as `0.pool.ntp.org`,
  `127.example.test`, `localhost.example.test` or `metadata.googleapis.com` was refused with no lookup, whatever it
  answered — where the CLI resolves and admits it. The pre-check now refuses, without a lookup, only a decimal loopback
  and the names that are loopback or metadata by definition (`localhost` and its subdomains, `metadata.google.internal`);
  every IP literal is the address classifier's, and every other name is resolved and each answer classified, as before.
- **A plain-http `--webhook-url` says what it costs.** `--webhook-url` accepts an `http:` URL, as documented, and the
  watch alerts sent to it carry findings in the clear. The CLI now prints one line saying so when it is given one —
  `[WARN] --webhook-url is a plain http URL: findings leave in the clear over plaintext HTTP …` — without printing the
  URL, which carries its own credential. Nothing else changes; an https URL prints nothing.
- **The webapp detector no longer reflects a scanned service's cookie values or redirect query.** The webapp detector
  (010) copied the `Set-Cookie` and `Location` headers into its banner verbatim, so a target's session token — and an SSO
  ticket or OAuth code in a redirect's query — reached its raw result, the scan artifacts and the MCP tool result. Its
  banner now follows the HTTP probe's rule: each cookie's NAME and attributes are kept and its value is `<redacted>`;
  a `Location` URL is kept without its query and fragment. This closes the first stated limit of 0.2.57's entry (the AI
  path was already redacted). A raw result an earlier release wrote is not rewritten.
- **A webhook URL is refused for the reason that is true of it.** `--notify-webhook` and `--webhook-url` refused a value
  that is not a URL, or a URL with a scheme the flag does not take (`ftp:`, `file:`, `javascript:`), which is right, but
  told the operator "private/loopback/metadata addresses are not allowed" — the scheme check ran inside the address guard.
  Each now says what is wrong: `--notify-webhook must be an https URL; got ftp:`, `--webhook-url must be an http or https
  URL; the value given is not a URL`, and so on; the address refusal keeps its wording. The value is never repeated in a
  refusal, because a Slack or Teams webhook URL carries its own credential. `--webhook-url` now reports its refusals the
  way every other flag does (`[ERROR] …`, exit 2) — the output is unchanged for the address case.
- **A scan target the address guard refuses exits 2 with one line, not 1 with a stack.** `nsauditor-ai scan --host
  127.0.0.1` without `NSA_ALLOW_ALL_HOSTS` — or a name that resolves to a blocked address, or does not resolve — threw an
  uncoded error, so the command printed a stack trace and exited 1, which is also `--fail-on`'s "findings at or above the
  threshold" code: in CI a refused target read as a findings verdict. The refusal is now coded (`ETARGETREFUSED`) and
  handled like a flag refusal — `[ERROR] <the same message>` and exit 2. The run record's `abortReason` names the code
  (`ETARGETREFUSED: Scanning blocked address range is not allowed: …`), as it names any coded abort.
- **UPnP, mDNS and WS-Discovery decide "local network" on the address the scan resolved.** The three LAN-discovery
  probes (028, 027, 016) checked the target STRING against the private address ranges, so a by-name scan of a LAN device —
  a name the host check resolved to 192.168.1.1 — read "Non-local target — not attempted" and lost all three; they also
  matched the answering devices against that string, which an address never equals. Each now takes the address the scan
  resolved the target to (an IP literal is its own; a name, its resolved answer, IPv4 first) for both the decision and the
  match. A probe that is not attempted says why: its result is `skipped`, with a reason naming the target and its address
  (or that nothing resolved it), so the plugin status records it as skipped rather than ran; and the concluder puts a
  skipped result from a probe with no concluder adapter in `evidence` with that reason, never in the service list — the
  UPnP probe's not-attempted row no longer appears as a `1900/upnp` service (one recorded scan carried it). **Stated
  limit:** a UPnP probe that ran and found no device still lists `1900/upnp` with status `unknown` (four recorded scans) —
  a UDP row, which the rule for a port the port scanner measured closed does not cover.
- **A probe with no concluder adapter never lists a port the port scanner measured closed.** Such a probe reaches the
  conclusion through the concluder's fallback, as one non-authoritative row named after the plugin; on a TCP port the
  port scanner (003) measured closed that row now takes the path an authoritative row that did not identify its port
  takes — onto a service that exists it fills blanks other than identity, where none exists it goes to `evidence` with
  the reason "port measured closed by the port scanner (003)" — and on every other port it is a service, as before. This
  closes 1.0.0's second stated limit. Measured by re-concluding the 598 recorded scans with the concluder before and
  after: 65 rows leave the service list, every one the SUN RPC plugin's (015) `111/tcp sun` with status `unknown`, and
  each reappears in that scan's evidence with its reason; none joins, and no other service changes. **Across the
  upgrade:** a scan-history line written before this release lists that row, so the first comparison after the upgrade
  prints the port among removed services; the `report --since` delta reads open services only and is unchanged. UDP rows
  are unchanged, as before.
- **The DNS-security audit's zone-transfer attempt checks the address it would connect to.** With the opt-in
  `DNS_AUDIT_AXFR_CHECK` (or the `checkAxfr` option) set, the DNS Security Auditor (060) connects to TCP/53 at the first
  IPv4 address each of the zone's nameservers resolves to — an address that comes from the zone's own NS records, which
  no host check resolved. It now classifies that address first, with the classifier the MCP server and a redirect hop
  use: loopback, link-local, cloud-metadata and the unspecified address are refused in every configuration,
  `NSA_ALLOW_ALL_HOSTS` included; RFC 1918, carrier-grade NAT and unique-local addresses are refused unless
  `NSA_ALLOW_ALL_HOSTS` is set. A refused nameserver is never connected and never graded: its `details.nameservers[]`
  entry carries `axfr: { attempted: false, reason: 'address-refused', addressClass, address, answers }`, and the concluded
  `dnsSecurity` record lists the refused nameservers, in their own order, under `axfrNotAttempted`. The decision is about
  the first answer — the literal that would be connected — with no fall-through to another; `answers` says how many the
  name had. Every other nameserver now carries a record too (the next entry). The separate `ns_private_ip` finding now
  asks the same classifier (its own entry below).
- **The DNS-security audit's zone-transfer check is measured, nameserver by nameserver.** With the opt-in check on
  (`DNS_AUDIT_AXFR_CHECK` / `checkAxfr`), the DNS Security Auditor (060) read "open" from the first TCP chunk alone —
  RCODE 0 and more than 50 bytes — so a nameserver that answered an AXFR query with any record (a lone SOA, an A record)
  was graded `axfr_open` CRITICAL; and every other outcome (refused, NOTAUTH, a timeout, a refused connection, a reply cut
  short, a nameserver with no IPv4 address) left nothing, byte-identical to the check being off. Now each answer is read
  message by message, and each nameserver's `details.nameservers[].axfr` says what happened: `attempted: true` with
  `outcome` `transferred` (RCODE 0, the answer opens with the zone's SOA and carries more records; `complete` when the
  closing SOA arrived), `answered-not-transferred` (RCODE 0 with anything else — no zone came back), `refused` (an error
  RCODE, or TCP/53 refused the connection) or `no-answer` (a timeout, a transport error, a reply cut short or unparseable);
  or `attempted: false` with its reason (`address-refused`, `no-ipv4-address`, `does-not-resolve`, `address-unknown`).
  Only `transferred` is `axfr_open` (CRITICAL). `answered-not-transferred` is the new `axfr_answered_not_transferred`
  (LOW): the nameserver answers AXFR queries instead of refusing them. What an answer carried — the record count, the
  first record's type, whether the closing SOA arrived — is on the finding (`records`, `firstType`, `complete`), never in
  its detail: the detail is the finding's identity across runs, so a zone that gains a record is still the same finding,
  and `axfr_open` keeps the wording earlier releases wrote. A `no-answer` leaves the AXFR check not measured for that nameserver (`details.notMeasured`, so
  the run is `up: false` with its reason). `details.axfrTested` is `true`, or why the check did not run (`opt-in-off`,
  `no-nameservers`). **Stated limits:** the attempt connects over IPv4 only, and a transfer cut before its closing SOA
  is still `axfr_open` — the records it sent did leave the server.
- **The zone-transfer attempts run together.** With the opt-in check on, the DNS Security Auditor (060) asked each
  nameserver in turn, and one that never answered cost the full timeout (5 s by default) — six such nameservers spent the
  plugin's whole time budget on this one check. The attempts now run at the same time, so silent nameservers cost one
  timeout between them; each result is recorded against its own nameserver, in the zone's order, and an attempt that
  fails outright still fails the run as before.
- **The history delta and the `--watch` alert compare a DNS-security finding per object.** The DNS Security Auditor
  (060) reports some checks once per nameserver, address, CNAME target, DKIM selector, SPF range or mail host, and the
  comparison keyed each on its check alone — so with one nameserver's lame delegation fixed and another newly lame
  between two scans, both scans carried the same identity and the comparison reported no change: a new exposure that
  never read as appeared, and no `--watch` alert. Those checks are declared in `CHECK_OBJECT_FIELD`, the concluded
  record carries each such finding's `object`, and its comparison identity is `dnsSecurity:<check>@<object>`; every
  other check keeps `dnsSecurity:<check>`. The history line's comparison basis moves to `service-flags-v2`. **Upgrade
  rule:** when either of two compared scans was recorded on `service-flags-v1`, DNS-security findings are compared per
  check, as v1 recorded them, and the comparison says so (`flagsBasisNote: "dns-security-per-check"`) — nothing is
  reported cleared or appeared that did not change, and a finding that moved between objects is not visible across that
  one comparison.
- **The two zone-transfer checks say whose transfer they measured.** The DNS check (009) asks the scanned host whether
  it serves the `DNS_AXFR_DOMAIN` zone to anyone who asks; the DNS-security audit (060) asks each of the domain's
  nameservers. The report's scope line now names each by its subject, and the README says when they measure one
  exposure: when the scanned host is itself one of the domain's nameservers and `DNS_AXFR_DOMAIN` names that domain, a
  report carries one finding from each. Two README sentences that still said the DNS-security audit "records only an
  open transfer" — no longer true since its attempt is measured (above) — now say what it records.
- **A nameserver at a non-public address is graded whatever its spelling.** The DNS Security Auditor (060) graded
  `ns_private_ip` from a hand-kept prefix list, so a nameserver at `127.0.0.2` or in `100.64.0.0/10` (carrier-grade NAT)
  read as public, and one reachable over IPv6 only was never classified. It now asks the classifier every connect guard
  uses — loopback, RFC 1918, carrier-grade NAT, link-local, unspecified, cloud-metadata and unique-local addresses, IPv4
  and IPv6 — over every address the nameserver resolves to, one finding per address. The finding's wording is unchanged.
- **The DNS-security audit no longer reads a resolver failure as a missing record.** The DNS Security Auditor (060)
  graded every lookup that failed as an absence: with the resolver timing out, a domain read as missing SPF, DMARC and NS
  (HIGH), DKIM and DNSSEC (MEDIUM), CAA (LOW) and MX (INFO) — byte-identical to a domain that has none of them — and a
  present-but-weak record (`spf_plus_all`, `dmarc_policy_none`) was replaced by "missing". A timed-out DS beside a present
  DNSKEY read as a broken chain of trust, a timed-out nameserver address as a lame delegation (and the remaining
  nameservers as one /24), a timed-out MX beside an A record as an A fallback; a timed-out wildcard, MX-is-CNAME or
  dangling-CNAME probe read as "nothing found". Now only NODATA (`ENODATA`) and NXDOMAIN (`ENOTFOUND`) measure an absence.
  Any other failure leaves its check **not measured**: it grades nothing, it is listed with its record type, name and
  error code in `details.notMeasured` and on the concluded record as `dnsSecurity.notMeasured`, the concluded status
  reads `incomplete` (never `hardened`) when nothing measured is actionable, and the summary line says
  `SPF not measured (ETIMEOUT)` rather than `SPF missing`. A run with any check not measured returns `up: false` with a
  `reason` naming the checks it could not measure, with their codes, and the checks it did — the measured checks'
  findings stay in the result. `details.records.hasSOA` reads `null` when the SOA lookup failed. Neither cross-run
  comparison reads a previous run's DNS findings as fixed when this run could not measure the audit: the scan history and
  `--watch` delta list them as not compared, with the reason, and `report --since` lists them as not comparable, because
  the report now carries each unmeasured check as an evidence-gap row (`Evidence gap: the SPF check was not measured — the
  TXT lookup for <domain> failed (ETIMEOUT)`). The history delta decides PER CHECK: a finding is not compared only when
  the check that produces it was not measured this run (its lookup failed, or — for the zone-transfer check, which the
  concluded record now reports as `dnsSecurity.axfrTested` — the check did not run), so an SPF fix still reads cleared in
  a run whose CAA lookup timed out. `report --since` still decides for the whole audit: any unmeasured check makes every
  DNS row of the baseline not comparable. The plugin module exports `CHECK_IDS_BY_CATEGORY`, the finding ids each
  check can emit, held equal by test to each check's own code — so a reader can tell which findings a not-measured check
  would have produced. **Stated limit:**
  Enterprise Edition 2.0.0, paired with this release, reads `up: false` from this audit as an evidence gap on every
  control it maps from it (today SOC 2 CC6.1 and CIS Controls v8 9.5, through the DMARC checks), so a failure of one
  unrelated lookup — CAA, say — holds those controls as a gap: over-broad, never a pass.
- **The DNS-security audit's CAA check reads the record shape the resolver returns.** Node's `resolveCaa` keys each
  record by its tag (`{ critical: 0, type: 'CAA', issue: 'pki.goog' }`, `issuewild`, `iodef`); the check read `tag` and
  `value` fields that the resolver never returns. So on real answers it never reported an issuance restriction
  (`caa_present` could not fire) and reported a missing iodef tag (`caa_no_iodef`, INFO) on every domain that publishes
  CAA, whether it had one or not. It now names the `issue` and `issuewild` values and reports `caa_no_iodef` only when no
  record carries `iodef`; a domain with no CAA records still reads `no_caa`.
- **A nameserver that answers over IPv6 only is no longer a lame delegation.** The DNS-security audit called a
  nameserver lame (`ns_lame_delegation`, HIGH) when its A lookup came back empty, though a name with an AAAA record
  resolves; and since the /24 diversity check compares IPv4 addresses only, the remaining IPv4 nameserver was compared
  with itself and graded `ns_same_subnet`. An empty A answer is now followed by an AAAA lookup: an address of either
  family resolves the nameserver (`details.nameservers[].ips6`), an absence of both is still lame, and an AAAA lookup that
  failed for any other reason leaves the NS check not measured. The /24 check is graded over the nameservers that resolve
  to IPv4, when there are at least two: a lame nameserver is left out (the finding then says how many of the zone's
  nameservers it covers), and a nameserver whose address is unknown, or that answers over IPv6 only, means no /24 finding
  is graded. The zone-transfer attempt still connects over IPv4 only.
- **Two plugin time budgets, declared from measurement:** the MCP Scanner (070) now declares 120 s (was 100 s) — a first
  scan of a real router measured 55–73 s across three series, and the rule is 1.5 × the measured maximum. The TLS
  Scanner (011) declares 45 s (it ran under the 30 s default), so that a single port that accepts TCP and never answers
  — 32 s at its four versions × 8 s — no longer costs the other ports' results: the port is recorded as a transport
  failure and the rest are kept. Two such ports still exceed it, and the plugin then reads not-measured as a whole, as
  before. Neither budget was re-based; a plugin that exceeds its budget still reads not-measured, never passed.

## 1.0.0 (2026-10-15) — Node.js 24; a scan connects only to the addresses its host check resolved; the AI payload carries no AWS account ID; on TCP an authoritative probe's row must identify its service to be one; paired with Enterprise 2.0.0

**The release:** Community 1.0.0 is the Community half of Enterprise 2.0.0. A scan now connects only to the addresses its
host check resolved, so a name that answers one address to the check and another at connect (DNS rebinding) cannot
redirect it. The payload sent to AI no longer carries an AWS account ID, and the system prompt sent with it is written
beside it. A refused or unidentified TCP port is no longer listed as a service. Plugin 040 tells a weak certificate from
an untrusted chain. The plugin count is unchanged at 27.

⚠️ **SECURITY — ROTATE A WEBHOOK URL THAT A LOGGED `--watch` RUN PRINTED.** --watch printed the full --webhook-url to stdout; it now prints the host. If you ran --watch with a Slack or Teams URL where stdout is logged, rotate that URL.

⚠️ **THE SUPPORTED RUNTIME IS NODE.JS 24 (`engines.node` `>=24.0.0`).** Node.js 22 reaches end of life on 2027-04-30,
and on Node.js 22 plugin 040 cannot read certificate signature algorithms (it records them NOT ASSESSED). Plugin
040's runtime sentence names the version that is running.

### A scan connects where its host check looked

- **The resolved-address pin.** The host check resolves the target and checks every answer; the scan then connects only
  to those answers — on the CLI and through the MCP server, for the target and for each redirect hop. Every in-process
  connect to a name is pinned for the life of the scan (scoped to it, so two overlapping scans keep their own answers), and the name
  still rides as the Host header and the TLS server name. `ping`, `nping`, `hping3` and `nmap` are handed the checked IPv4
  answer; `curl` gets `--resolve`. The pin keys on the name a client looks up — its IDNA ASCII form — so a Unicode
  spelling (`bücher.example`) is pinned for every client, and the firmware probe hands `curl` that one form in both
  `--resolve` and the URL. **Stated limits:** under `NODE_USE_ENV_PROXY` a request goes through the proxy by NAME, so the
  proxy resolves it and the pin governs only the hop to the proxy; fetch and `http.Agent` pool keep-alive connections by
  name, so a request can reuse an idle connection opened earlier to the same name, for as long as that connection stays
  idle in the pool — a few seconds by default; a server's Keep-Alive hint holds it longer; and the DNS-security audit's
  zone-transfer attempt, when opted in (below), connects to each nameserver's own address, which no host check resolved.
- **The DNS-security audit's zone-transfer attempt is off by default.** Until 1.0.0, plugin 060 tried an AXFR of every
  scanned name against each of the zone's nameservers. That attempt opens TCP/53 to each nameserver's own address, taken
  from the zone's NS records and never from the scan's host check, so neither the pin nor the address-class check governs
  it; and it read a large referral as an open transfer. Opt in with `DNS_AUDIT_AXFR_CHECK` set to `1`, `true`, `yes` or
  `on` (before 1.0.0 only the exact string `true` counted, so `1` or `TRUE` turned it off); a library caller's
  `checkAxfr` option wins over it. `dns_scanner`'s own zone-transfer check (`DNS_CHECK_AXFR` with `DNS_AXFR_DOMAIN`) is
  unchanged and still off by default.
- **`sendWebhook` connects to the address its own SSRF check resolved**, and a failed proxy tunnel's error no longer
  carries the proxy's credentials (a password with a raw `@` or space included).
- **A plugin's `pluginStatus` row names the code that produced it:** `producedBy: "<package>@<version>"`, from the nearest
  `package.json` above the plugin file.

### The AI payload

- **No AWS account ID.** The redactor masks an account ID found in an ARN or an AWS URL as `[ACCOUNT_ID]` everywhere it
  occurs, and any other 12-digit run as `[REDACTED_ID]`; `_meta.redactor` names what ran (`builtin`). `docs/openai.md`
  states what the redactor masks and what it does not, measured against a real run.
- **The system prompt is written beside the payload** — `scan_response_ai_system_prompt.txt`, before the request — so the
  two files are what left the machine, including the Pro/Enterprise intelligence block that rides the system prompt.
- **One payload pipeline.** `buildAIPayload` is the single exported function the CLI sends and the docs are tested
  against; a scan whose redactor throws REJECTS with nothing written and nothing sent.
- **`enhancedRedaction` says what it is:** it gates no code of its own; the payload redactor is the same at every tier.
- **The OpenAI default is `gpt-6-luna`** (`gpt-4o-mini` before), declared once and tested against the CLI.

### What the concluder lists as a service

- **On TCP an authoritative adapter row must identify its service to be one.** A row whose adapter did not identify the
  service (any status other than `open`) is never listed as a service and never replaces an open port's identity: onto a
  service that exists it adds evidence and fills blanks other than identity; where none exists it goes to `evidence` with
  its reason. An identified row on a port the port scanner measured closed stays a service, with a `measurementConflict`
  note. Measured by re-concluding the results of 520 recorded scans, once with Community 0.2.57's concluder and once with
  this one: 501 rows leave the service list, across 112 of the scans — TLS 402 (465 / 563 / 993 / 995 × 85 each, 443 × 41,
  18443 × 16, 18444 × 3, 19443 × 2), OpenSearch 90 (5601 and 9200 × 45 each) and NetBIOS 9 (445) — none joins it, and no
  remaining service changes. That moves the CSV, SARIF, the Markdown table and the AI payload's services by exactly those
  rows. The delta reads the change across the upgrade as not measured, never as fixed or new. **Stated
  limit:** UDP rows are unchanged — a UDP non-answer is open|filtered, and the delta's UDP measurement reads those rows.
  **Second stated limit:** the rule decides authoritative adapter rows only. A probe with no concluder adapter reaches the
  service list through the concluder's fallback as a non-authoritative row named after the plugin, and its status can be
  other than `open` — measured on a router scan with this release: the SUN RPC plugin (015) lists port 111 as `sun`,
  status `unknown`, on a port the port scanner (003) measured closed.
- **A TLS probe that failed in transport records why.** When no TLS version completed a handshake on a port and every
  attempt failed in transport — reset, timed out, refused, unreachable — the TLS scanner (011) writes that error class
  into the port's row (`ECONNRESET`, `ETIMEDOUT`, …) instead of "No TLS supported", which it keeps for a server that
  answered in another protocol. Enterprise reads the class as a port it could not measure, so on a port the port scanner
  saw open an earlier TLS finding is not counted as fixed. **Stated limit:** the scanner's `up` is host-wide, so when
  another of its ports completed a handshake in the same scan, Enterprise does not read the failed port's row, and an
  earlier TLS finding there can still read as fixed.

### Plugin 040

- **A refusal with no named reason gets a second look.** When the runtime refuses a certificate chain with no named
  reason (`UNSPECIFIED`) and the certificate carries a graded weak key or signature, 040 makes one more handshake at
  OpenSSL security level 0: authorized there, the refusal was the weak crypto and `ca_not_trusted` is not raised (the
  weak-key or weak-signature finding is the finding); a named code there keeps `ca_not_trusted` with that code; anything
  else keeps today's wording. A weak certificate under an untrusted CA is named as untrusted at the default level and
  never takes the second look. The outcome rides `certAudit.details.trustCheck`.

### Watch mode and notifications

- **`--notify-webhook`, `--notify-format`, `--notify-severity`, `--notify-payload`** are parsed, checked at the boundary
  and forwarded to Enterprise's drift notification; `--notify-webhook` takes public `https` URLs only.
- **`--alert-payload minimal|full` on the watch alert, default `full` (unchanged).** `minimal` drops the host, the service
  and the description.
- **The README says what `--watch` alerts cover:** network-scan findings; cloud-plugin findings and compliance control
  status do not alert — use the drift file and its notification on a scheduled one-shot scan (Enterprise).

### The installed command

- **A refused flag exits 2 through the installed `nsauditor-ai`, with one `[ERROR]` line.** The `--flag=value` form
  (refused since 0.2.42) and this release's refused notification and alert-payload flags are mapped to exit 2 in
  `cli.mjs`, and the installed command never reached that mapping: it exited 1 with a stack trace. Exit 1 is also
  `--fail-on`'s findings code, so a CI job that read exit 1 from a flag typo as findings now sees 2. Any other error
  keeps its stack and exit 1.
- **A `--plugins` list that names no plugin is refused by name** (exit 2, one `[ERROR]` line), before anything is scanned
  or written. Until 1.0.0 a token that matched no plugin was dropped without a word — a typo, an exclusion spelling such
  as `!060` (there is no exclusion syntax), `all` inside a list, or the help text's own example `001,003,020` (020 is no
  plugin's id) — and a list that matched none ran zero plugins and reported a clean scan: exit 0 under `--fail-on`, and
  with `--compliance` every in-scope control read pass at zero evidence. `all`, the default and an empty value are
  unchanged.

### Claims and documentation

- **Zero Data Exfiltration is stated party-scoped** in the README and docs: no scan data is ever sent to Nsasoft, and no
  BAA with Nsasoft is required. The 0.9.0-era line that said otherwise carries its WITHDRAWN marker in the same sentence.
- **The three honest Docker-isolation denials carry WITHDRAWN in their own sentence.**
- **This repository is public:** two planning files left the tree, and a test fails on any tracked planning file, task
  ledger, assistant instruction file, session transcript or `.env`.

## 0.2.57 (2026-10-07) — every service check reaches every report, graded once; the delta refuses what the other scan could not identify; paired with Enterprise 1.3.0

**The release:** the Pro delta no longer reads an analysis agent's row as fixed or new because one scan left out the
plugin the agent reads — Enterprise 1.3.0 records the omission and the delta refuses the row — and a CVE or end-of-life
row on a TCP port whose service the other scan could not identify is refused too; the client report's Basis cell says,
row by row, what was checked. One table grades every finding a service check leaves on a record, and the Markdown
report, SARIF, the CSV, `--fail-on`, the history count and the `--watch` webhook all read it; the concluder reaches the
adapters it missed, and a check that did not run says NOT TESTED. The SSRF guard compares addresses by value in any
spelling, checks every address a name resolves to, and checks a host the scanned target names before following it.
**Two exit codes can move a pipeline:** `--fail-on` gates findings it never read, so a pipeline that passed may fail on
findings that were always there; and `nsauditor-ai mcp verify-call <id>` without `--response` exits 3, not 0.
**Enterprise 1.3.0 requires this release** (`nsauditor-ai >= 0.2.57`): it imports names that first ship here
(`tcpServiceMeasurement`, `IDENTIFYING_PRODUCERS`), and its MTTR reads this release's identity-basis declarations by
value. Plugin counts UNCHANGED at 27 Community + 29 Enterprise; every coverage matrix UNCHANGED. **This supersedes the
0.2.56 entry's "Not refused in this release" sentence** about scans run with different `--plugins`: from Enterprise
1.3.0 an analysis agent whose input plugin was left out of a scan records an input gap, so its rows are refused
(`evidence-gap`). **Still not refused:** a scan made before Enterprise 1.3.0 could not record a plugin left out of it,
so in a comparison with one, an agent's row that scan lacks is not refused — the report's Basis cell says so on the
row; and a scan that discovered ports with the Nmap plugin (024) alone records no port oracle, so an analysis agent's
or the CVE mapper's row on a port it did not measure can read RESOLVED and count as closed in MTTR, and the control it
failed can read PASS — include the port scanner (003). The items the 0.2.56 entry boards "for 1.2.1" ship with
Enterprise 1.3.0: that release raises this floor, which Enterprise's contract-v1 §9 classes as a minor.

- **The client report's Basis cell says, row by row, what the delta checked.** The *Since Last Scan* table printed one
  Basis sentence — host, plugin and scope present in both runs — beside every resolved, new and changed row, including
  an analysis agent's or the CVE mapper's, whose plugin leg is never checked. A plugin's row keeps it. An agent's row
  drops the plugin leg and names the run that LACKS the row — the baseline for a NEW row, this run for a RESOLVED one —
  as having recorded no evidence gap from its producer covering it (the delta refuses the row when that run recorded
  one, so the cell names one run, never "either"). A CVE or end-of-life row on a TCP port also carries the measurement:
  the TCP decision's own basis (the service identified by program and version) or the closed-port basis — derived,
  never typed. Where the run lacking an agent row predates Enterprise 1.3.0, the cell adds *"limit: … predates EE 1.3.0,
  so it could not record an input plugin left out of the scan: an agent row it lacks is not refused"*; a run that
  records no EE version says that instead. Versions compare numerically (`1.10.0` after `1.3.0`). **The delta result
  gains two fields,** append-only under `SCAN_DELTA_SCHEMA = 1`: `baselineEeVersion` and `currentEeVersion`, each from
  its own run record (`null` when it records none); README's `report --since` row documents the cell. New exports:
  `NOT_REQUESTED_RECORD_SINCE_EE` (`'1.3.0'`), `tcpPortClosedBasis`.
- **A CVE or end-of-life row on a TCP port whose service the other scan could not identify is NOT COMPARABLE.** The CVE
  mapper matches on a service's program AND version, and Enterprise's service agent judges end-of-life on them; neither
  writes anything for a service it cannot identify. With the SSH probe (002) left out, 22/tcp concludes `Unknown` /
  `Unknown`, and every baseline CVE and end-of-life row on it read RESOLVED. Such a row on a TCP port the other scan's
  port scanner saw open, where no open TCP record there carries a program and a version, now reads `port-not-measured`
  in both directions, the detail naming the unidentified program and version — never RESOLVED, never NEW. 0.2.56's UDP
  rule already held this for UDP. `tcpServiceMeasurement(port, producer, services, runName)` is exported beside
  `udpPortMeasurement`, with `IDENTIFYING_PRODUCERS` (the CVE mapper, the service agent), so Enterprise's MTTR applies
  the same decision. **Stated limits:** without the other scan's port scanner (003) or its service set the rule is
  silent; the service agent's rows are held on TCP only (every program its table lists is TCP-served);
  `vulnerability-data-changed`, the "newly attributed" note and the lookup-gap rule stay the CVE mapper's alone.
  `NOT_COMPARABLE_REASONS` is unchanged (eleven members).
- **Three Enterprise 1.3.0 title changes are declared, so a customer takes them as one straddle, once.** In the delta
  an agent's identity is its title (host · producer · port · title), and a corrected title changes a row's identity.
  Enterprise 1.3.0 makes the exposure agent's titles port-keyed (`Management port 22 (ssh) open` → `Management port 22
  open`), so a label move like `(ssh)` → `(unknown)` is no longer a different finding; drops the version from the
  service agent's end-of-life titles (`End-of-life OpenSSH 6.6p1 on port 22` → `End-of-life OpenSSH on port 22`), so a
  version move that stays end-of-life is no longer one row resolved and one new; and corrects plugin 1160's
  dimension-4 title, withdrawing a routing claim no rule matched. `IDENTITY_BASIS_CHANGED_AT` declares
  `exposure_agent`, `service_agent` and `1160` at `'1.3.0'` in one release block: across the upgrade each such row reads
  NOT COMPARABLE (`identity-basis-changed`), naming its producer; two scans on the same side of 1.3.0 compare as before.
- **A CVE-mapper coverage NOTE that ended is never read as a fix, and Enterprise's new `cve_listed_without_version`
  row is a note.** A note is the mapper's record of what it could not show on a service: a truncation (`[COVERAGE NOTE]
  … CVEs truncated for <protocol>/<service>`) or, from Enterprise 1.3.0, a CVE NVD lists for a product only at version
  NA (`-`), recorded as one `cve_listed_without_version` row instead of being attributed to every version. A note in the
  baseline and absent now is NOT COMPARABLE (`evidence-gap`), its detail naming the class and saying nothing was fixed —
  whether or not the service changed, since an upgrade also ends a note without remediating anything; a lookup-gap row
  on one side only is already refused this way. An appearing note stays NEW, then UNCHANGED. `cve_listed_without_version`
  is classified `note`, never `lookup-failed`: that kind refuses every CVE row on the port, and an NA-only CVE is on
  every scan of its product, so the product's other CVEs could never resolve. `isEngineNoteRow` is exported beside
  `isEngineLookupGap`. Supersedes the 0.2.56 limit "the mapper's coverage-note rows are outside the rule". **Stated
  limit (one-time):** a baseline from Enterprise 1.2.0 or earlier holds an NA-only CVE as an ordinary CVE row; against a
  scan whose service VERSION changed it reads RESOLVED (on an unchanged identity, `vulnerability-data-changed` refuses
  it).
- **The client executive report no longer carries the operator's directory layout from an Enterprise load error.** A
  not-comparable detail embedded the load or enrichment error verbatim, absolute paths included. Each absolute path —
  POSIX or Windows, `file://`, quoted (spaces included), unquoted ending in a module file, or with its closing quote cut
  off — is reduced to its tail after the last `node_modules`, else to its basename when that is a file name (with an
  extension) in a path of at least three components, else to `<local path>`, before the 200-character cap. The row
  still names the module by its package-relative tail; the raw JSON and stderr keep the full message. **Stated
  limits:** an unquoted path holding a space and no module extension is reduced only up to its first space
  (`C:\Program Files\nsauditor\state` → `<local path> Files\nsauditor\state`) — Node quotes such paths, a hand-composed
  message might not; a UNC path passes through; a short file path loses its name (`/etc/hosts` → `<local path>`).
- **One table grades every service-check finding, and every reader reads it.** The Markdown report, SARIF, the CSV,
  `--fail-on`, the history count and the webhook each kept their own list: `--fail-on` read neither weak TLS nor SNMP,
  and none read the MCP flags, a self-signed or expired certificate, an SMB null session, or the TLS-certificate (040),
  debug-endpoint (050) and DNS-security (060) audits. `utils/service_flags.mjs` grades each flag once, one finding PER
  ITEM (a method, an algorithm, a protocol, a cipher, an audit entry), with its title, SARIF rule id and CSV token.
  Grades: unchanged where one existed; an SNMP default community High; the MCP flags at the grades the MCP scanner
  declares; a self-signed certificate Medium and an expired one High (Enterprise's crypto agent's grades); an SMB null
  session High, provisionally, marked so on its row; each 040 / 050 / 060 entry at its own grade, and 060's SPF / DMARC
  / NS verdict for the domain whether or not an unrelated port answered. **Behaviour changes:** `--fail-on` gates all of
  these when those plugins run, so a pipeline that passes today may fail on findings that were always there; the
  Markdown report lists one row per item (*Weak TLS protocol enabled: TLSv1.0*, *…: TLSv1.1*) where it grouped them,
  and the CSV prints `weak_algorithms:<names>` where it printed a count; the four SARIF rule ids SARIF already graded are
  unchanged. An open port is inventory: SARIF's *service detected* result is `note` (it was a Medium `warning` per
  port), and `--fail-on` reads the same Info grade. Supersedes the 0.2.56 limits "SARIF and `--fail-on` read four flags
  only" and "SARIF grades an open service medium", and its sentence that a default scan never trips `--fail-on high`.
  **Stated limit:** one expired certificate can carry two grades — the TLS scanner (011) grades it High, the
  certificate auditor (040) grades its own `cert_expired` Critical, and it is graded once, by 040 where 040's audit
  landed — so it reads High when only 011 ran and Critical when 040 audited it. Re-grading 040 to match would make
  `report --since` report every expired or self-signed certificate as changed across the upgrade, with nothing changed.
- **What the concluder used to miss now reaches `scan_host`, the Markdown report and every reader.** It looked adapters
  up by the slug of the plugin's NAME and read only a named `conclude`, so the NetBIOS/SMB scanner (014), the Nmap SYN
  scanner (024) and the 040 / 050 / 060 auditors were never reached. It now resolves by plugin id — Community before
  Enterprise before a custom `NSAUDITOR_PLUGIN_PATH` plugin reusing an id — reads `conclude` named or on the default
  object, and lands what it reaches namespaced, never in a service's identity fields: 040's audit under `certAudit`
  (no longer the negotiated protocol as a version), 050's findings under `tribeHealth` in one record (its per-finding
  records, the CRITICAL among them, were dropped), 060's under `dnsSecurity` — for a domain-name target, on the 53/udp
  record when the scan found a 53/udp service, else in the conclusion's evidence (an IP address is declined; next
  entry) — and the SYN scanner's ports as program `Unknown`, not `nmap`;
  a record without a positive port is evidence, never a service row. The HTTP probe (006) gains an adapter that lands
  its record exactly where the fallback did and adds `methodsTested` / `allowedMethods` / `dangerousMethods`, so no key,
  CPE, service count or delta identity moves. With Enterprise, its zero-trust assessment (1023) arrives as one score line
  in the evidence; its per-dimension findings do not. UPnP and mDNS host names are read by plugin id (the UPnP lookup
  had been unreachable). The Markdown report has its OS, Hostname and summary rows on a real scan, and `scan_host`'s
  `pluginsRan` counts plugins that ran, from the manifest — not one per port plus error and skip envelopes. Supersedes
  the 0.2.56 limit "the six unreachable adapters and 006's missing one".
- **The DNS-posture audit (060) declines an IP-address target.** It audits a domain's SPF, DMARC, DKIM, NS, DNSSEC, CAA
  and wildcard records, and it runs on every default scan. Given an IP literal it queried the address as a name, and
  each NXDOMAIN answer became a finding: missing SPF, missing DMARC and no NS records (HIGH), no DKIM selector and no
  DNSSEC (MEDIUM), no CAA (LOW). Through 0.2.56 none of these reached `--fail-on`, and the concluder recorded an open
  53/tcp `dns` service on the address that no probe had touched. With the concluder change above, that port is no
  longer invented and the six findings reached the graded table, so `--fail-on high` exited 1 on every default scan of
  an IP address. 060 now returns a recorded decline instead — status `skipped`, reason "DNS posture needs a domain name
  — <host> is an IP address, which has no SPF, DMARC or NS records to audit" — and makes no DNS query. A hostname that
  resolves to an address, `localhost` included, is a domain and still runs. The history line's count already included
  these findings through 0.2.56 (it counts the audit's informational result too); for an IP target it now counts none.
  The decline is said where a reader looks: the Markdown report (`scan_host`'s `markdown`, and `--output-format md`)
  carries `DNS-security audit (060) not tested: <host> — <reason>`, read from the plugin's manifest status — never from
  the absence of `dnsSecurity`. To give the CLI's Markdown branch that manifest, each host's object in the CLI's stdout
  JSON gains a `pluginStatus` key (additive; the run record already carried it under that name, and `scan_host` returns
  the same datum as `manifest`). `scan_host`'s description and the README say the audit lands only for a
  domain-name target. Before this the description said it lands on the 53/udp record whenever the scan found one, and
  on a router scanned by address, with a 53/udp service, nothing landed and nothing said why.
- **The TLS certificate audit (040) grades an IP target's name mismatch by context, reads IP SANs, says when a
  certificate carries no subjectAltName, judges TLS 1.3 forward secrecy by the protocol, and no longer calls a name
  mismatch a CA-trust failure — and its key-size and signature checks fire on a real server for the first time.**
  Seven changes, each measured on a real TLS server. (1) Node prints an IP SAN as `IP
  Address:<addr>` and 040 read only `IP:`, so it never saw one: an IP-target service whose certificate correctly names
  its address was reported as a HIGH name mismatch. IP SANs are now read in both spellings and compared as addresses,
  so `::1` matches `0:0:0:0:0:0:0:1`. (2) Scanned by address, a certificate that names DNS names only cannot match. The
  finding is kept, because a client connecting by address does see the mismatch, and graded LOW, its detail saying the
  certificate names DNS names only and that the mismatch is expected where the service is reached by name. A DNS-name
  target the certificate does not name, a certificate naming a different address, and one with no subjectAltName stay
  HIGH. The case was found on the 1.3.0 release-gate scan of a router, where `Hostname "192.168.1.1" does not match
  certificate names: www.routerlogin.net` was HIGH and `--fail-on high` counted it. That router's certificate carries
  no subjectAltName at all (its name is in the CN only), so its mismatch stays HIGH under this rule, as does its
  `self_signed` finding: it still exits 1. The change reaches an IP target whose certificate carries DNS SANs. (4) A
  certificate with NO subjectAltName names no host a modern client checks (the CN is ignored), so "does not match
  certificate names: <CN>" told the reader a usable name was present and merely differed. It stays HIGH and now says
  `Hostname "<host>": the certificate carries no subjectAltName — modern clients reject it for any name (CN <cn> is not
  checked)`. (5) Forward secrecy was judged by the cipher NAME alone, and a TLS 1.3 suite name
  (`TLS_AES_256_GCM_SHA384`) carries neither ECDHE nor DHE, so every TLS 1.3 server got `no_forward_secrecy` (MEDIUM),
  though every TLS 1.3 suite is ephemeral. A TLS 1.3 connection now has forward secrecy by its protocol; below TLS 1.3
  the cipher name decides as before, so a TLS 1.2 RSA key exchange (that router's `AES256-GCM-SHA384`) keeps its
  MEDIUM. (3) With a chain the CA store verified and only the name wrong, Node reports `ERR_TLS_CERT_ALTNAME_INVALID`,
  and 040 added `ca_not_trusted` (MEDIUM, "not trusted by system CA store") for a chain the store had trusted. That
  exact code no longer raises it; a chain that fails reports its own code and keeps the finding. A CA-signed IP-target
  scan no longer carries a false CA-trust finding. (6) Key size had never been graded on a real server since the check
  was written (`e96c8f9`): it read the key type from `pubkey.type`, and Node's peer certificate gives `pubkey` as a raw
  Buffer, so the type was always "unknown" and a 1024-bit key read like a 2048-bit one. The type now comes from the
  fields Node sets (`modulus` for RSA, a named curve for EC) and the size from `bits`: RSA under 2048 bits is
  `weak_rsa_key` HIGH (CRITICAL under 1024), EC under 256 bits `weak_ec_key` HIGH, and a key of neither type (Ed25519)
  records `keyStrength: not assessed` on `certAudit`. That router serves a 1024-bit key, so it now also reads
  `weak_rsa_key` HIGH — four findings. (7) The signature checks (`weak_signature` on the leaf, `chain_weak_signature`
  on an issued intermediate) read a `signatureAlgorithm` field Node's peer certificate does not carry, so they had never
  fired either. The algorithm is now read from the certificate's DER (`X509Certificate`), which Node 24 provides and Node
  20 does not (measured; Node 22 not measured): where it cannot be read, `certAudit` records `signatureStrength: not
  assessed`, never a pass. `ecdsa-with-SHA1` joins the weak names. A self-signed certificate's own signature is not
  graded, because no client verifies it — a SHA-1 root above SHA-256 certificates raises nothing, and a self-signed SHA-1
  leaf raises `self_signed` alone, whose detail names the algorithm and why (that router's leaf is self-signed
  `sha1WithRSAEncryption`). Under a trusted CA, Node's verifier also refuses a 1024-bit key or a SHA-1 signature, so
  `ca_not_trusted` (MEDIUM) rides beside those grades. Node names no reason for that refusal (`UNSPECIFIED`), and the
  store does hold the CA, so the finding no longer says "not trusted by system CA store": it says the runtime's verifier
  refused the chain with no named reason, and points at the graded weak key or signature. A named code keeps its
  wording. These grades reach the records, the Markdown, `--fail-on` and
  `scan_host`; Enterprise does not yet route them to a compliance control.
- **A check that did not run, or could not complete, reads NOT TESTED — never "none", "denied" or "refused".** Dangerous
  HTTP methods read `[]` when OPTIONS failed or carried no Allow header; a zone-transfer timeout, TCP error, parse error
  or empty close read `axfrAllowed: false` with a row saying "denied"; an FTP server that never greeted with 220 or
  never answered read `anonymousLogin: false`; and an SMB null session read "refused" when the check was off, timed
  out, hit a socket error or had its negotiate rejected. Each result is now `null` unless measured, with its state
  beside it — `methodsTested` (true only where an Allow header was read), `axfrTested`, `anonymousLoginTested`,
  `nullSessionTested`: `true` when measured, else the reason (`opt-in-off`, `no-domain`, `no-answer`). A measurement is
  what the server said: records, an error RCODE, TCP/53 refusing the connection, a USER/PASS answer, a denied session
  setup. The zone-transfer row reads *not measured — <why>*; the NetBIOS adapter's default for a missing result is
  `null`, not `false`. The Markdown report prints one NOT TESTED line per check and reason with its targets (open
  services only), and a record an earlier release wrote reads *did not record whether the check ran*. NOT TESTED is
  never a finding: dangerous methods count (Medium) and trip `--fail-on` only where an Allow header was read.
- **The `[ScanHistory]` line sees a service-check finding appear, clear, or go unmeasured.** It compared names,
  versions and a net count, so a dangerous method appearing on a port was invisible. Each line written to
  `scan_history.jsonl` now carries, per service, the table's comparison identity for each finding and, per applicable
  check, whether it was measured, plus host-level checks (a domain's DNS posture) and a basis stamp. An item gone reads
  CLEARED only where its check was measured this run, else NOT COMPARED with the reason; an item new reads APPEARED only
  where its check was measured on the baseline, else FIRST OBSERVED; a check first measured now with nothing found is
  said, not counted as a change; a weak cipher's absence never proves it cleared; a service absent now has its checks
  said NOT COMPARED by port; one expired or self-signed certificate keeps one identity whether 011 or 040 graded it.
  The first scan after upgrading says once that the baseline predates the release that first recorded the checks.
  **Stated limit:** the history finding count and `report --since` read producers' findings and Enterprise's queue,
  never a service record's flags — at Pro and Enterprise the analysis agents turn anonymous FTP, an SNMP default
  community, weak TLS / SSH and the certificate flags into queue findings, which they do read; a dangerous method, a
  zone transfer, an SMB null session or an MCP flag is seen there at no tier, and at the Community tier no flag is.
- **`--watch` compares each host's real scan, and its webhook alerts a host that changed.** The loop compared each
  host's scan OUTPUT, which carries no services, finding count or tier, so stdout read *No significant changes
  detected.* over a real change and the webhook gate opened only when the host set changed. Now stdout names the change,
  and a host alerts when its scan changed (a service, its finding count, or a service check alone) AND it carries a
  finding at or above `--alert-severity`; the webhook posts one detail per FINDING with its own grade (it posted every
  SERVICE at info), and a host with no such finding gets no alert. The first cycle sets the baseline and alerts nobody;
  the new `--alert-every-cycle` alerts every host carrying such a finding on every cycle, the first included. A host
  whose scan failed, or whose summary is missing on either side, is reported not comparable on stdout — never "No
  changes", never "removed" — and does not alert in this release. A repeated host (`--host h,h`, or one also inside a
  listed CIDR) made watch mode go silent with no error; it now scans each distinct host once per cycle (exact string,
  first-occurrence order), the banner names the duplicates dropped, and a one-shot `--host X,X` still scans X twice.
  Supersedes the 0.2.56 note that the webhook does not fire on a service, version or finding change. **Stated limit:**
  the scheduler has no per-host timeout, so a scan that hangs stalls watch mode the same silent way.
- **The SSRF guard compares addresses by value in any spelling, and refuses a name if ANY address it resolves to is
  blocked.** `0:0:0:0:0:0:0:1`, `::ffff:7f00:1`, `::ffff:a9fe:a9fe`, `febf::1`, `0x7f000001`, `0177.0.0.1` and
  `2130706433` read as not blocked, and a name was judged by its first answer. Always refused now: loopback,
  unspecified, link-local, the metadata addresses (169.254.169.254, 100.100.100.200, fd00:ec2::254) and IPv4-compatible
  `::/96`; private: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7 — an IPv4 rule also matches the IPv4-mapped form.
  Every answer is checked and a name that does not resolve is refused, the webhook guard included. On the CLI a
  digits-only target (`6425673729`, which the OS truncates to 127.0.0.1) is resolved, not skipped. Over MCP the resolved
  address is checked whether or not `NSA_ALLOW_ALL_HOSTS` is set — which admits private ranges only, never loopback,
  link-local or metadata — and one host is taken: a CIDR or URL-shaped string is refused. `NSA_ALLOW_ALL_HOSTS` turns
  on only for `1`, `true`, `yes` or `on` (any case), on the CLI and over MCP (`0` and `false` used to lift both
  guards); on the CLI it still lifts the whole scan-entry guard, as documented. The LAN-only plugins (ARP, mDNS, UPnP,
  WSD, ping) recognise private addresses in every spelling. Supersedes the 0.2.56 description under which a name
  resolving to loopback or metadata got through over MCP with `NSA_ALLOW_ALL_HOSTS` set. **Stated limits:** the answer
  is not pinned, so DNS rebinding between the check and the scan is not caught; a NAT64 `64:ff9b::/96` address
  embedding a blocked IPv4 address is not classified.
- **A host the scanned target names is checked before anything is fetched from it.** The webapp detector (010) follows
  redirects itself, at most 5 hops: a hop to the host you named (any port, http or https) is followed; any other host
  goes through the MCP guard's policy; another scheme is refused; a refused hop is a data row and no request is made.
  `HTTP_EXTRA_HEADERS` go only to the origin you named — once a hop leaves it (host, scheme or port), none is sent
  again, even when the chain comes back. The UPnP scanner (028) fetches a device description only over http or https
  from the answering device's own address (`descriptionRefused` in the row and banner otherwise), and drops an
  `ssdp:alive` announcement whose LOCATION is not on its sender before the UPnP library acts on it — deciding on the
  library's own parse, refusing every announcement if that parser is missing, and counting the drops
  (`upnpRefusedAnnouncements`). The OpenSearch scanner no longer follows redirects. The README's SSRF sentences say what
  the guard covers. **Stated limit:** a checked name is resolved again by the request (no DNS pin).
- **A credential or session token a scan meets no longer reaches its artifacts.** With `SNMP_COMMUNITY` set, the
  operator's community string reached the raw result, the evidence row, the record, SARIF and every reader, and the
  CSV printed it as `default_community:<secret>`. A community is now recorded by name only when it is a default (a
  default answering IS the finding); any other string is recorded as `custom`, and one that answered sets
  `communityCustom: true`; the CSV prints `default_community` only for a default. The HTTP probe (006) kept
  `Set-Cookie` among its fingerprinting headers, so session tokens reached the raw results written to the artifacts:
  each cookie's VALUE is now `<redacted>` (name and attributes kept, every cookie, every occurrence) and a `Location`
  URL loses its query and fragment, at the producer — and the AI redactor redacts Set-Cookie values in every string it
  scrubs. **Stated limits:** the webapp detector (010) still reflects its response headers in its own results, so for
  it only the AI path is redacted; a raw result an earlier release wrote is not rewritten — the SNMP adapter masks the
  community field and carries that result's evidence rows as written.
- **A hostname, OS string or banner a network host chose renders as text in the Markdown report.** Those values — an
  mDNS or UPnP name, a `Server` header — reach the OS, Hostname and summary rows and the service cells, and the escaper
  covered only `|`, the backtick and newlines, so a hostile name rendered as a live link, a remote image or a script.
  Every cell now backslash-escapes `\`, the backtick, `*`, `_`, `[`, `]`, `<`, `>`, `!`, `|` and `~` (dots, slashes,
  hyphens and colons untouched); a finding's heading, which can carry a host-chosen program and version, is escaped as a
  whole; a value's own backslash cannot unescape the escape.
- **`nsauditor-ai mcp verify-call` checks the response TEXT, not only its id — an id alone now exits 3, not 0.** A hit
  in `~/.nsauditor/mcp-calls.log` used to verify, so a real logged id pasted under a fabricated response passed. The
  server now also logs a SHA-256 digest of each response body (never printed; the footer reads `── MCP call receipt ──`)
  and `verify-call <id> --response <file|->` recomputes it, ignoring whitespace and word-exact, cutting at the LAST
  receipt marker so a body that itself carries the marker still verifies. Exit **0** verified (with the tool and the
  call's age), **1** refuted (never issued, or different text — re-copy the raw output), **2** usage, **3** the id was
  issued but no text was supplied, or the call predates response binding. ⚠️ A script reading exit 0 from `verify-call
  <id>` now reads 3. **Stated limits:** a rendered copy refutes; whitespace-only differences inside code blocks are not
  seen; a verbatim replay of an OLD genuine response verifies, with its age shown.
- **Liveness is decided on an answer; silence reads "no evidence", never "down".** The host-up check's UDP leg counted
  a successful send as UP; it now settles on an ICMP port-unreachable, a reply, an error, or a 3-second timeout (*no
  evidence either way*). The port scan (003) now runs even when nothing earlier found the host up, and its `up` means a
  port answered, open or refused — timeouts, unreachables and other socket errors no longer count. Skips and the summary
  read *no evidence the host is up* where they read "host not up" / "Host appears DOWN". **Cost:** up to 3 s on each run
  of the host-up check (005) in which nothing answers on UDP; 005 runs only when nothing before it said up.
- **The HTTP probe keeps `Strict-Transport-Security` on its HTTPS record, and `--ports` reaches the webapp detector.**
  No plugin supplied an HTTP response header, so Enterprise's crypto agent's Missing-HSTS check never fired. The HTTP
  probe (006) now carries that one header on its port-443 HTTPS record, only where a response arrived (no response, no
  `headers` key — an empty map would fabricate "Missing HSTS"), never for port 80, with its service name unchanged. The
  CLI's `--ports` string now reaches the webapp detector (010): each added TCP port is tried after `https:443` and
  `http:80`, both schemes; a `/udp` entry adds no URL. **Stated limits:** the header is read on port 443 only, and only
  where the HTTPS response was received (a certificate the client rejects needs `--insecure-https`); 010 runs only when
  TCP 80 or 443 is open and stops at the first URL that answers, so an added port is tried only when neither answers.
- **Smaller corrections.** The output-directory collision warning says the other scan *finished its plugin runs* in the
  same second, not "started" — superseding the 0.2.56 note that it still said "started". A working-directory
  `config/services.json` that exists but yields no ports (unparseable, empty, or unknown keys) still falls back to the
  package's port set, now with one stderr warning naming it by its relative path — never the absolute working
  directory, and not when the scan is refused. A UDP row opens its port for a `udp_open`-gated plugin only when it
  answered: its own status decides (`open` only; `no-response` and `closed` do not), else positive text screened for
  negatives, so *No UDP response* and *No SNMP response for community …* no longer run a gated plugin over a silent port
  (an extra run, never a false clean). A plugin the manager skips on its requirements or a missing capability reads
  `skipped` in `pluginRunStatus`, where it had no entry — the state reserved for "never requested"; on the shipped
  plugin set the wrong reading was latent.

## 0.2.56 (2026-10-04) — the delta refuses five more ways a finding could read as fixed without being fixed; paired with Enterprise 1.2.0

**The release:** the Pro delta refuses five more ways a finding could read as fixed without being fixed: a UDP service
that stopped answering, a CVE lookup that failed, an analysis agent that did not run (Enterprise's new record), an
Enterprise package that failed to load — which this Community now names instead of treating as "not installed" — and a
CVE the vulnerability data stopped attributing while the same program and version still answered (a new reason). Every
not-comparable row names its run absolutely, and two scans of one host in one second no longer share a directory.
**Enterprise 1.2.0 requires this release** (`nsauditor-ai >= 0.2.56`): it imports names that first ship here.
**Not refused in this release:** when the two scans ran different `--plugins`, a row that an analysis agent or the CVE
mapper derived from the output of a plugin one scan did not request can read resolved (and in Enterprise, with SLA
tracking on, MTTR counts it closed and the control it failed can read PASS) or new — keep `--plugins` identical between
compared scans.

- **A UDP finding that disappeared is no longer reported RESOLVED unless the other scan measured its port.** 0.2.55's
  rule for a port that stopped answering reads the TCP ports the port scanner saw open, so an SNMP `161/udp` finding
  that vanished was filed resolved with no caveat anywhere in the report, and a `udp/53` DNS finding was judged by
  TCP/53's state (closed → resolved; filtered → the TCP-only sentence on a UDP row). A finding over a UDP transport
  that is present in only one of the two runs is now NOT COMPARABLE under the existing reason `port-not-measured` —
  in both directions — UNLESS the other run's service set recorded that UDP port as measured: `closed`, or `open`
  (and, for the CVE mapper's rows, with the service identified by program and a real version — the placeholder
  `Unknown` counts as none — because the mapper records nothing for an unidentified service). ⚠️ For the CVE mapper's
  rows this exemption is sound only together with the next entry's lookup-gap rule: an identified service whose CVE
  LOOKUP failed in the other run was not looked up. Where it was measured the verdict stands, and the resolved or new row says why
  on the row itself (e.g. *53/udp answered in the other run (dns open · dnsmasq 2.79)*); where it was not, the detail
  names which absence it was (no service set, no answer, or an unidentified service). The TCP rule no longer judges
  UDP rows. What counts as UDP is the finding's protocol label, read through a table derived from every label the
  shipped producers write (`udp`, `mdns`, `dnssd`, `llmnr`, `upnp`, `dns`). Measured on build 12's sealed router run
  loaded through the shipped loader, with its twin carrying the timeout-control run's real service set and no UDP rows:
  0.2.55 reported all 22 UDP rows resolved; this release reports 0 resolved and 22 not comparable. **Stated limits:** a
  UDP service that was really decommissioned reads not comparable rather than resolved unless the other scan recorded
  its port `closed`; a TCP port-53 zone-transfer finding labelled `dns` over-refuses the same way; a portless UDP row
  (`mdns` on port 0) is outside the rule, as a host-wide finding is; findings from plugin envelopes carry no transport.
  No new reason token: `NOT_COMPARABLE_REASONS` is unchanged.
- **A CVE row that vanished while the same program and version still answer is NOT COMPARABLE — `vulnerability-data-changed`,
  a new reason (build 2).** The CVE mapper attributes a CVE on a service's program and version alone, so a CVE row present
  in one run only while the SAME identified program AND version answer at that host, port and transport in both runs was
  not remediated: only the vulnerability data moved — NVD's answer, the age of a cached answer, an offline store. Measured
  on the 1.2.0 build-1 smoke: NVD stopped matching five "Awaiting Analysis" CVEs to dnsmasq 2.78 (they carry no
  configurations), and against the published 1.1.0 run — whose NVD answers came from a 30-day cache filled 2026-09-18 —
  this delta read "0 new · 5 resolved" while both runs identified `dns · dnsmasq · 2.78 · open` on 53/udp. Such a row now
  reads not comparable under `vulnerability-data-changed`, APPENDED to `NOT_COMPARABLE_REASONS` (eleven members), with a
  detail naming the unchanged service and each run's vulnerability-data source from its run record, never a local path.
  The identity is read from each run's service set — the set the mapper attributes from — so the loader now carries every
  transport's service identity (`servicesOf`), and a TCP row is judged like a UDP one. The decision is exported
  (`serviceIdentityAt`, `sameServiceIdentity`, `identityOf`) so Enterprise's MTTR applies the same one. A CVE row that
  APPEARED on an unchanged service stays NEW — it is new knowledge about an exposure that is real now — and carries a basis
  note: *"newly attributed — the same dnsmasq 2.78 answered on 53/udp in the baseline run; the service is unchanged, the
  vulnerability data is not"*. **Stated limits:** a port with two different identified services, or a run with no service
  set, keeps today's verdict; the mapper's coverage-note rows are outside the rule.
- **`scan_host`, the Markdown report and `--fail-on` say what they do NOT look at (build 3, found preparing Gate 3-A).**
  The MCP tool's description promised "service detection, OS fingerprinting, and security findings", and its Markdown
  printed "Security findings: 0" and "_No security findings._" over a router whose CLI scan carried 16 CVEs and 5
  analysis-agent findings: `scan_host` runs the plugins and the concluder only, never Enterprise's enrichment, and the
  renderer counts service-check flags. Measured in two review rounds, the conclusion carries less than the renderers read:
  the concluder imports `./<slug of the plugin's NAME>.mjs` and reads its named `conclude`, so six adapters are never
  reached — the NetBIOS/SMB scanner (014) and the SYN scanner (024) by name, the TLS-certificate (040), debug-endpoint
  (050) and DNS-security (060) auditors by name and because their `conclude` sits on the default object, and
  Enterprise's zero-trust assessment (1023) — and the HTTP probe (006) has no adapter, so its dangerous-methods result
  never reaches a service record. The anonymous-FTP and zone-transfer checks run only with `FTP_CHECK_ANON` /
  `DNS_CHECK_AXFR` + `DNS_AXFR_DOMAIN`, off by default. The description now names what the records carry, what it runs
  and drops (routing to `probe_service` (Pro)), that it looks up no CVEs and runs no agents, and that a service whose cpe
  is null gets no lookup. The Markdown gains a **Scope** line naming exactly what it counts and what it does not, and a
  placeholder that no longer reads as a clean verdict (the CLI's `--output-format md` uses the same renderer). The
  `--fail-on` README row and `--help` entry (which said "any finding") name what it gates on — anonymous FTP login and
  zone transfer (critical, opt-in), weak SSH algorithms (medium), any concluded scan as info, so `--fail-on info` fails
  every scan that concludes and a default scan never trips `--fail-on high` — and that it exits **1** over the threshold
  (the table said 2; 2 is an unknown severity or no conclusion). The README's MCP environment list documents the two
  opt-in variables, and its CI example no longer promises a "high+" gate. **Stated, not fixed here (boarded for
  1.2.1):** the six unreachable adapters and 006's missing one; SARIF and `--fail-on` read four flags only — not the SNMP
  community or weak TLS flags the Markdown counts, nor the self-signed certificate or MCP-scanner flags nothing counts;
  SARIF grades an open service medium where `--fail-on` grades it info. `tests/concluder_drops_honesty.test.mjs` pins
  the census and `tests/fail_on_scope_honesty.test.mjs` the gate, so either moving turns a test red beside this text.
- **The README, `--help` and the `probe_service` schema stop promising what the code does not do (build 5).** Watch
  mode's webhook does NOT fire on a service, version or finding change: `computeDiff` reads top-level `services`,
  `findingsCount` and `tier`, and the per-host results the watch loop hands it carry none of them, so the per-cycle
  comparison sees no change and the gate opens only after a cycle that scanned a different set of hosts from the one
  before. The README's feature list, `--watch` row and Continuous Monitoring section, and `--help`, said it fired on
  changes; they and the headline now say it does not in this release and point at the per-host `[ScanHistory]` lines,
  which do compare, and the `--webhook-url` rows no longer say "delta alerts". The same section's "exponential
  backoff" is up to two retries 1 s apart, and its `.scan_history/` is `scan_history.jsonl` in the output directory.
  `--help` called `--ports` an override with a `1-1000` example: the ports are ADDED to the default set and a range is
  not parsed. The README's Claude Desktop notes stated a ~60 s tool-call limit as fact and all-region `scan_cloud`
  coverage as automatic; they now say what `PLUGIN_TIMEOUT_MS` and `CLOUD_PLUGIN_TIMEOUT_MS` bound (each plugin, not
  the call), give the two dated observations (a `scan_host` timeout in Desktop on 2026-08-10, one returning within
  138 s on 2026-09-30), and say the server does not batch regions. `probe_service`'s `pluginName` example
  `"ssh_scanner"` matched no plugin (`Unknown plugin`); it now names `"002"` and `"SSH Scanner"`. **Stated, not fixed
  here (boarded for 1.2.1):** the watch-mode comparison itself.
- **A CVE row whose lookup failed in the other scan is no longer reported RESOLVED — TCP and UDP alike.** Enterprise's
  intelligence engine records a service it could not look up (the NVD lookup failed or returned a non-array, the
  offline store could not be read or held no entry for the CPE, the program has no CPE alias, or the banner carried no
  version) as a `[COVERAGE GAP] <class> — <protocol>/<service>` row with no evidence-gap flag, so since 0.2.55 a failed
  lookup made the baseline's CVE rows on that service read resolved, with one NEW gap row as the only trace. Those
  rows are now read as PORT-SCOPED gaps — keyed on host, port and transport, so a TCP-53 failure never reaches a UDP-53
  row — and the CVE mapper's rows on that port are NOT COMPARABLE (`evidence-gap`) in both directions, naming the
  class. The gap row itself is never new and never resolved: carried by both runs it pairs like any row, and on one
  side only it is refused with its reason (a gap that opened or cleared). Every gap class the engine declares is
  classified (Enterprise's test holds the table equal to the engine's list); a coverage NOTE is not a lookup failure.
  This completes the UDP rule's exemption for the CVE mapper, which is sound only where the lookup worked.
- **The client report shows a not-comparable row's direction on the row.** Every not-comparable detail sentence is
  direction-neutral by construction, and the executive HTML printed no direction, so a client could not tell a
  finding that APPEARED (a new-exposure candidate the scan could not confirm) from one that VANISHED. Each such row now
  says *appeared in this run — not counted as NEW* or *absent from this run — not counted as RESOLVED*, as the terminal
  view always has.
- **Two scans of one host in the same second no longer share an output directory.** The per-host directory is
  `<host>_<YYYYMMDD_HHMMSS>` — second granularity, local time — and it was created with a recursive `mkdir`, so a
  second scan reaching that line in the same second reused the first scan's directory and overwrote its
  `scan_conclusion_raw.json`, exiting 0 with no warning. Three ways reach the same second: back-to-back runs, one run
  naming a host twice (`--host X,X`), and the repeated hour when daylight saving ends. 0.2.55's per-host seal
  detected the overwrite and `report` refused the damaged run, but the first scan's evidence was already gone. The
  fix also closes a quieter shape: when the later scan's Enterprise finding queue was EMPTY, no
  `scan_finding_queue.json` was written, so the earlier scan's queue stayed in the shared directory and the later
  run's seal covered it as its own. The directory is now created exclusively; on a collision the scan takes the next
  free suffix (`_2`, `_3`, …) and prints a `[scan] WARNING:` line on stdout naming both directories. When the seconds
  differ, the name is byte-identical to before.
- **Every not-comparable reason now names its run absolutely.** The client report prefixes a not-comparable row with
  "absent from this run" or "appeared in this run" (this run = the current one), and each reason's detail named runs
  relative to the scan holding the row — "in the other run" — which for a row that disappeared is also this run, so
  the assembled line placed a current-run event in the baseline. Details now say "this run" and "the baseline run"
  (and a UDP row's basis note likewise) in both directions.
- **An Enterprise package that is installed but fails to load is no longer read as "not installed".** The scan
  imported Enterprise inside a catch that treated EVERY failure as absence, so a load failure — Enterprise importing a
  name this Community does not export, the shape of an Enterprise release run above a Community below its peer
  floor — ran the scan with no analysis agents, no CVE mapper and no compliance report, and said nothing; the Pro
  delta then read every agent and engine finding that host held before as RESOLVED. Presence is now decided by the
  package's MANIFEST (a truncated install, or an exports map that does not serve the entry, is installed and broken —
  not absent): not installed stays silent, and installed-but-failed prints `[EE] Enterprise is installed but FAILED TO
  LOAD …` on stderr and records `eeLoadError` on the scan's conclusion, beside the existing `eeEnrichmentError`
  (enrichment that threw). The delta reads both from each host's conclusion and reports an Enterprise producer's
  finding on a host where EITHER run recorded one as NOT COMPARABLE under `evidence-gap`, naming the stage and the
  error — never resolved, never new. Community's own plugins are unaffected: a plugin's status governs its findings.
  ⚠️ Not changed: the `feed`, `compliance` and `attest` subcommands still report a failed Enterprise load as "requires
  the Enterprise package" (exit 2 — loud, but it names the wrong cause).
- **The README is corrected where a reader acts on it (the release-doc fold, 2026-09-30; text only — no code, rule or
  data changed), each fix measured against the code.** `npx nsauditor-ai-mcp` is gone: the server is a bin inside this
  package, and when npx does not find the bin it asks the npm registry for a PACKAGE of that name, which this project
  did not hold. Claude Code runs the installed bin, Claude Desktop takes the block `nsauditor-ai mcp install-key`
  prints (absolute node and script paths), and the name is reserved with this release by an inert placeholder.
  `NSA_ALLOW_ALL_HOSTS` is described by what it opens: over MCP it turns off the check of what a host name resolves to,
  so a name resolving to a loopback or cloud-metadata address gets through (driven both ways), and it never lifts the
  webhook guard. Also: the below-floor symptom is the measured one (Enterprise's plugins load; its intelligence,
  analysis-agent and compliance stages are skipped); two scans get distinct directories when their plugin runs FINISH
  in the same second; `report --since` joins the CLI reference and the report exit contract; AI-prompt redaction is
  stated with the switch that turns it off and GRC redaction with its default, off; the suppression workflow's tier is
  corrected; and the README carries no test count. ⚠️ Not changed: the collision message in `utils/output_dir.mjs`
  still says "started in the same second" (code — 1.2.1).

---

## 0.2.55 (2026-09-28) — *what changed since the last scan*, and the three fields that made it honest

⚠️ **ENTERPRISE 1.1.0 RAISES ITS PEER FLOOR TO COMMUNITY `>= 0.2.55` BECAUSE IT CALLS THIS
RELEASE'S CODE.** Two surfaces added here are read by Enterprise, not merely shipped beside it:
the per-plugin run statuses on the scan context (`ctx.pluginRunStatus`), which EE plugin 1023
requires before it will assert a Zero Trust posture and which the CPE mapper uses to tell an empty
service set from one whose discovery never ran; and the run-record fields the cross-run delta
compares. Enterprise builds pinned below this version get NOT ASSESSED where they used to get a
posture — which is the honest answer, not a regression.

⚠️ **ONE HOST IS ONE HOST, WHATEVER CASE IT WAS TYPED IN.** `--host AWS` was accepted and recorded as
typed, and the cross-run delta compared hosts as exact strings, so a baseline scanned as `AWS` beside a
current scanned as `aws` — or a network host typed `MyHost.local` and later `myhost.local` — read every
finding as host-not-scanned. The three provider names (`aws`, `azure`, `gcp`) are now recorded in their
own spelling from `--host` and from a host file; a network host is recorded exactly as typed. Whether
two runs saw the same host is answered by one comparison key, `hostKey` in `utils/cloud_providers.mjs`
(case-insensitive — DNS names have no case), which the delta uses for its host set, its identity key and
its evidence-gap map, and which Enterprise's SLA / MTTR history uses too, so the two can no longer
disagree. Run records already on disk that say `AWS` are read as `aws`. Reports show each host as it
was recorded.

⚠️ **THE UPnP SCANNER (028) NEVER USED ITS OWN DISCOVERY WINDOW, AND TIMED OUT ON EVERY DEFAULT
NETWORK SCAN.** It passed its window to `node-upnp-utils` as `timeout`, in milliseconds; the library
reads `wait`, in whole seconds, and nothing else. So through 0.2.54 each of the seven M-SEARCH
discoveries waited the library's 5 s default whatever `NSA_UPNP_TIMEOUT_MS` said — that setting was
inert — a scan spent ~39 s in discovery alone, over the 30 s per-plugin default on every network scan
in the evidence, and the scanner read NOT MEASURED. Its record said a 15 s window had been applied; it
had not. The window now reaches the library as `wait` (15 s across seven targets is 2 s each, clamped to
the library's 1–120 s), and the result records the per-target wait it was actually given
(`waitPerTargetSec`) beside the requested window. The unit tests' stand-in for the library accepted any
key, which is how a call the library ignores survived; a new test drives the real library.

**028 and 070 now declare their own time budgets** (60 s and 100 s), the mechanism plugin 1020 already
uses. The MCP scanner (070) probes each candidate port on up to five paths with a 2 s timeout each, so its
cost is linear in the ports a target offers: ten ports on the test gateway is 100 s, and it too timed out
at the 30 s default on every network scan in the evidence. A declared budget buys time only where the
work needs it; exceeding it still reads not-measured, and a caller's own time limit still binds.

⚠️ **ONE MISBEHAVING UPnP DEVICE ON THE LAN COULD CRASH A NETWORK SCAN — IN EVERY RELEASE SINCE THE UPnP
SCANNER (028) SHIPPED.** The UPnP library it uses (`node-upnp-utils` 1.0.3, the latest published) handles each
answer in an async function it never catches, so a rejection there ends the whole process. Two ways, both
reproduced on the library itself:
- An answer with no `LOCATION`, or one that is not a URL, fails at `new URL(...)`. One device is enough, and
  no timing is involved.
- A second way appeared with the discovery-window fix above. An answer whose description is still being
  fetched when the next search starts reads a device table the library has just cleared. Measured on a
  gateway LAN: 30 such answers in one scan, and the release acceptance run died of it.

The scanner now catches the library's rejections, and counts them in its result as `upnpLibraryErrors` (and
by error name), with one warning. A caught answer is not a missing device: the library lists a device when
its answer arrives, before any of this can fail, and the scanner fetches the description of every device it
reports itself. The search also asks devices to answer within its own window (`MX`), where the library's
default gave them longer than the scanner waited.

⚠️ **THE TLS CERTIFICATE AUDITOR (040) SAID NOTHING WHEN ITS AUDIT DID NOT HAPPEN.** When the port scanner
saw a TLS port open but 040's handshake then failed (reset, timed out), the only record was an
informational service row that the report never shows. The certificate section of the report read clean,
by omission. Measured on a release acceptance run: 443 open, its handshake reset, and the plugin reported
`pass`. 040 now emits a `[COVERAGE GAP] TLS certificate audit could not complete on <port> (<error>)`
finding. The report shows it as a coverage gap and does not count it as a finding. The rule is keyed on
what the port scanner saw, not on the error:
- A port the scanner saw open is a gap whatever the error, including a refusal, since it was open moments
  earlier.
- A port it did not see open is not a gap. The test gateway answers `ENETDOWN` on 993 and 995 on every run,
  and a rule keyed on the error would have put a gap on every scan.
- With no port-scanner evidence (a single-plugin call, or a scanner that did not finish), any failure
  except a refusal is a gap, on the named port only when the call names one. The finding says
  `openness: 'unknown'`.

⚠️ **A DECLARED BUDGET NEVER REACHES CLAUDE DESKTOP'S `scan_host` OR `probe_service`.** Those two tools
now pass the operator's own `PLUGIN_TIMEOUT_MS` as a wall that binds every plugin, declared or not. On
Desktop, every budget is exactly what it was before declarations existed. Without the wall, an
operator who set `PLUGIN_TIMEOUT_MS=5000` to keep a scan inside Desktop's ~60 s limit would have
seen 028 run 18 s and 070 up to 100 s, and could have lost a disclosed partial result to a killed
call. The CLI, which writes the evidence, names no wall and gets the declarations.
`PLUGIN_TIMEOUT_CEILING_MS` bounds a declaration everywhere. `scan_host` also advertised a
per-call `timeout` input it never read, and it is removed. A test now holds every MCP tool to "an
advertised input is read by its handler".

⚠️ **"SINCE LAST SCAN" COULD CALL A FINDING FIXED WHEN THE SCAN SIMPLY COULD NOT REACH IT.** On a release
acceptance run, the port scanner saw the test gateway's port 443 open. The HTTPS check there was then cut off
mid-handshake, so the finding about 443 could not be produced this time, and the comparison with the previous
scan listed it as **resolved**. Nothing had been fixed; that port was not measured. Enterprise now records a
port it could not measure (a check that ran on an open port and could not complete its connection), and the
comparison reports a finding on that port as not comparable, `probe-not-measured`, with the port named: never
fixed, never new. A finding on a port that was measured still resolves exactly as before. Enterprise's time-to-
remediate (MTTR) figures apply the same rule.

**The `scan_cloud` tool description stopped giving two wrong instructions** (both also in 0.2.54). It told
assistants to produce an evidence pack with `nsauditor-ai scan --compliance <fw> --out <dir>`, which exits 2
before any scan (`Fatal: --host or --host-file is required`); it now reads
`nsauditor-ai scan --host <cloud> --compliance <fw> --out <dir>`. It also said that omitting `regions` "scans
the single server-default region and does NOT fan out". That is false for the three auditors that enumerate
their own region list: with no region intent, CloudTrail trail discovery (1040), GuardDuty/Inspector (1200) and
EC2 instances (1210) still attempt every enabled region, and with a list their region-scoped checks follow it.
The description, the `regions` parameter, the CLI's `--aws-region` help (the CLI default is the same no-intent
state) and the "incomplete region coverage" advisory now say so. Both wrong sentences reached a Claude Desktop
reply word for word. The last check the CLI makes before it resolves a target is now one exported function,
`scanTargetRefusal`; `main()` calls it in the same place, with the same messages and exit codes, so every
command the product documents can be checked against that refusal (unknown command, missing --host/--host-file)
by the code that makes it.

**The `scan_cloud` description no longer says evidence gaps live in the INFO tier.** Its second reading rule said
evidence gaps and deferred-scope boundaries "both live in the INFO tier". Deferred-scope boundaries are INFO; an
evidence gap carries its own finding's severity, which can be any tier up to HIGH. A Claude Desktop reply repeated
the old sentence. The rule now reads "deferredScope: INFO; a gap has its finding's severity: report every tier",
at the same byte length.

**The delta no longer calls a finding RESOLVED on a port that stopped answering.** In an acceptance run of this
release the gateway answered nothing on ports 21 and 80 for three minutes. The port scanner ran and recorded both
ports as neither open nor closed, and `report --since` called three findings on those ports RESOLVED. Five minutes
later both ports were open again. A new not-comparable reason, `port-not-measured`, now covers that case: the finding's
TCP port was open in the run that holds the finding, and the other run's port scanner recorded it neither open nor
closed (no answer inside its timeout, or not probed). Such a row is reported as neither fixed nor new. A port recorded
closed was measured, and a finding there still reads resolved. The report loader now carries each host's port-scanner
result so both runs can be compared. Enterprise plugin 1023 now attaches the port to findings it raises because one
port is open, and its open-port-exposure finding no longer carries a count in its title. Those two changes alter what
identifies 1023's findings, so a comparison across the 1.1.0 boundary reports 1023's rows as not comparable. Limit:
when the other run's port scanner did not run on the host, this rule does not apply and the existing rules decide.

**`license --plugins` names the licence the gate enforces.** At Community tier the plugin list told a user that a
Pro licence unlocks Enterprise plugins 1020 (AWS S3) and 1030 (AWS IAM); Pro does not, because both require the
Enterprise `cloudScanners` capability. The `✗ requires:` label read the plugin's own `tier` word first, and those
two declared "pro". The label now derives from the capabilities the plugin manager checks before it runs a plugin,
and the `tier` word is not read. A capability no licence defines is now printed by name rather than as
"requires: ce". The earlier test for this label listed ids that EE no longer uses, so it matched no line; it now
judges every Enterprise row against the gate. Enterprise 1.1.0 carries the matching manifest fix.
`license --capabilities` described the Enterprise compliance engine as mapping findings to seven frameworks; it
maps to eight, and the description now names NIST SP 800-171 Rev 2 as well.

**Every plugin is now told the time budget it actually has**, as `context.effectiveTimeoutMs`. It is the
same number the manager times the plugin out on: its declaration, bounded by the ceiling and by any
caller's wall, or the global default when it declares nothing. A plugin that paces its own work (stop
early, emit a partial-evidence row, finish cleanly) can now pace against its real budget, not a guess
read from the environment. The EE CloudTrail auditor (1040) had declared 60 s and still stopped itself
at 24 s (0.8 × the 30 s default), dropping to weaker evidence on a slow network with 36 s unused.

⚠️ **FOR CODE THAT DRIVES `PluginManager` DIRECTLY: `opts.timeoutMs` IS NO LONGER A WALL.** It
belongs to the plugins. Twelve network plugins read it as their own discovery window or per-probe
timeout, and the manager forwards the caller's opts into every run, so the same key could not also
be the manager's wall. A caller's wall is now `pluginWallMs` (exported as `PLUGIN_WALL_KEY`). The
manager reads it and strips it before any plugin sees it. `scan_cloud` moved to it too: it used to
inject its 25 s wall as `timeoutMs` into every cloud plugin's opts. No shipped caller passed
`timeoutMs` as a wall. An embedder that did should pass `pluginWallMs` instead.


### ⚠️ CORRECTION — `scan_history.jsonl`'s `findingsCount` KEEPS ITS NAME AND CHANGES ITS VALUE

**It was wrong for a whole class of host and it is a comparison channel, so the wrongness compounded.**
The count was a sum computed in the scanner — service-level attributes plus plugin
`result.findings` — and a network host's findings do not live in either: they ride the finding
queue. Measured on a real run: **`findingsCount: 0` recorded against 37 queue entries, 21 of them
carrying CVEs.** `computeDiff` derives `newFindings` and `findingsDelta` from that number and the
delta reporter gates its webhook on it, so such a host reported **no change on every scan, forever**.
It also meant the product's two comparison channels disagreed about what a finding is: `report
--since` counted queue entries and `scan_history` did not.

**What changed.** `findingsCount` is now DERIVED from the same shaping `report --since` uses, so
one definition serves both channels and a producer the report learns to read is counted by both on
the same day. **Evidence gaps are excluded** — a gap is a surface the scanner could not read, not a
finding; counting one would make an AccessDenied look like a vulnerability appearing.

**What you may see on upgrade, and why nothing is silently recomputed.** Lines written by earlier
versions counted the old way. Subtracting across that boundary would report a fabricated *"+N new
findings"* on your first scan after upgrading, on an estate where nothing changed. So each line now
carries **`findingsCountBasis`** (additive), and a comparison between lines of different bases is
**DECLARED not comparable** rather than computed: no delta number, an explicit reason in the
summary, and the delta reporter sends that declaration instead of a count. **Two older lines still
compare with each other** — they are commensurable — so an existing history keeps working until
your next scan. Old history is never rewritten or deleted.


**`nsauditor-ai report --from <dir> --format executive --since <runId|prior>`** (Pro/Enterprise) compares two scan runs
and reports what is new, what is resolved, what changed severity — and, above all, **what could not
be compared and why**. The delta renders into the client-facing HTML report, not only to stdout.

**"Resolved" is the dangerous verdict, not "new".** A finding that disappeared for any reason other
than being fixed reads as remediation to a buyer and to an assessor. A finding is called resolved
only when its host, plugin and scope were in scope in BOTH runs; otherwise it is reported as NOT
COMPARABLE **with its reason**, never silently dropped, and every row that claims remediation
carries the basis it rests on.

**EIGHT ways a finding can vanish without being fixed. SEVEN are evaluated; the eighth is DECLARED,
not evaluated, and the report says which.** ⚠️ **DERIVE THE LIST FROM `NOT_COMPARABLE_REASONS` IN
`utils/scan_delta.mjs`, NEVER FROM THIS SENTENCE** — it has shipped a count that disagreed with the
code before, which is why the constant exists and why `tests/scan_delta.test.mjs` holds it in
equality with the codes the module actually emits. The sentence is prose; the constant is the
authority. Named, in the order the engine evaluates them:

`host-not-scanned` — the other run never wrote this host · `producer-unknown` — the finding carries
no producer identity to adjudicate · `plugin-not-run` — the producing plugin was not requested in
the other run · `evidence-gap` — a producer DECLARED it could not read the surface (AccessDenied,
budget exceeded, incomplete region enumeration) · `plugin-not-measured` — it was attempted and
errored, timed out or was skipped · `framework-enumeration-changed` — the eighth, below ·
**`identity-basis-changed` — the producer changed WHAT IT NAMES between the two releases** ·
**`scope-not-scanned` — the two runs COVERED DIFFERENT SCOPES (a narrower `--aws-region`, a
different Azure subscription or GCP project), so the surface was not looked at rather than clean**.
*(Added after 1.2.1, see Unreleased: the same reason is also given when the other run's plugin recorded that the check writing the finding did not run, because that run read the host's operating system as a family the check is not written for. The scanner does not verify that reading.)*

⚠️ **A LIMIT ON `evidence-gap`, STATED HERE BECAUSE IT DECIDES WHAT A CLEAN ROW MEANS.** The gap
map is keyed on HOST × PRODUCER, not on the individual finding. So when a producer declares it
could not read a surface on a host, NO row from that producer on that host is called `resolved` in
that comparison — **including one that really was fixed**. That is deliberate and it fails in the
safe direction: a genuine remediation reported as not-comparable costs a re-scan, while the
alternative — trusting the other rows from a producer that just told you it was reading blind —
is the false-remediation class this whole engine exists to prevent. Per-finding precision needs the
producing plugin stamped on each service record, which this release does not do.

⚠️ **KNOWN LIMIT: TWO SCANS OF ONE HOST THAT FINISH IN THE SAME SECOND SHARE ONE EVIDENCE DIRECTORY.**
The per-host directory is named from the host and a timestamp at whole-second granularity (local
time), taken when the plugins finish. It is created without an existence check. So two scans of the
same host, into the same `--out`, that reach that point within one second write the SAME directory,
and the later run's files replace the earlier run's.

This release DETECTS it when you report on those runs, and refuses rather than misattributing:
- `report --since` rejects the overwritten run as a `chain-broken` baseline, because its sealed
  findings digest no longer matches the file on disk;
- `report --run <that run>` exits 1, because the directory names the other run.

**The scan that overwrote it exits 0 and prints no warning.** Scripted back-to-back scans and
concurrent jobs against one host are the realistic triggers. The earlier release (0.2.54) named
directories the same way and overwrote silently. The fix — an exclusive create with a suffix, plus a
warning naming the collision — is scheduled for the next release.

⚠️ **`identity-basis-changed` IS NEW THIS CYCLE AND IT IS THE ONE AN UPGRADING READER NEEDS.** Fourteen
producers in Enterprise 1.1.0 changed what identifies a finding — thirteen plugins: nine that
previously left `resource` empty or set it to the region, two (1120 and 1040) that recorded no
region this engine could read, and one (1110, the effective-decrypt auditor) whose HIGH finding's
TEXT was corrected, because it described a KMS cross-reference that no longer runs, and one (1023, the Zero
Trust checker) that now names the port a port-specific finding is about and keeps its open-port count
out of the title — and, for the first time, an analysis AGENT (`intelligence_engine`, whose queue rows are keyed on their TITLE
because a queue entry emits no resource at all). A straddling comparison refuses those rows rather than differencing them, so
one surface under two keys is not reported as a fix plus a fresh exposure. The declaration is the
`IDENTITY_BASIS_CHANGED_AT` table here in Community, one-directional — keyed on the baseline
PREDATING the change, never on the two versions merely differing, which would declare on every
upgrade for ever and quietly retire the feature.

**A producer's declared scope boundary is not a finding either.** Several Enterprise plugins emit
one informational row stating what they do NOT examine. It routes to no control and is not an
exposure, but the delta paired it like one, so rewording it read as one finding resolved and
another new. It is now set aside before pairing, like an evidence gap, and each run's
declared boundaries are listed under `coverage.scopeStatementsInBaseline` / `InCurrent`. A row
flagged as both a gap and a boundary is treated as a gap.

**The run record now says which NVD store and response cache the run read** (`nvdCache`: path, what
set it, whether an offline store was there, and the cache's contents as the run found them). With
Enterprise 1.1.0 the CVE set depends on a location you can see instead of the directory the scan was
started from; the value is recorded only when every written host reported the same location, and is
`null` otherwise (and always `null` without Enterprise). `feed import`, run on a bundle built from NVD feeds you downloaded, now prints where the store went.

**Every file in the published package is readable by the user who installs it, and a test now
checks it.** Earlier packages shipped `config/services.json` readable by its owner only, so after a
root-owned global install a non-root user's scanner could not read its own port list (fixed earlier in
this release; the new check reads the modes `npm pack` will publish and fails on any entry others cannot
read). For contributors: `npm test` now states its file pattern (`tests/**/*.test.mjs`) — the bare
command never ran one test file, whose single unique case now lives in the file that runs.

**A scan that stops partway now closes its run record honestly.** A scan refused after it began — a
private address without `NSA_ALLOW_ALL_HOSTS`, for example — used to leave its run record open and
unsealed, and every later report then called that run's link `chain-unreadable`, the same verdict a
record whose seal had been stripped receives. The record is now finalised and sealed with
`status: "aborted"` and the reason (an error code and message, never a stack), and the scan still fails
exactly as before; a completed scan is recorded as `finished`, and a record from an earlier version,
which has no status, is read as finished. `report` refuses an aborted run by name and names the nearest
finished run before it, so you can pass that one explicitly; `--since prior` still selects the aborted
run rather than silently comparing against an older one. A process killed outright still leaves its
record open — nothing can finish writing from a process that is no longer running.

**The port scanner refuses rather than reporting an empty host when it cannot build its port list.**
If neither a `config/services.json` beside you nor the package's own copy yields a port — an unreadable
file (every earlier tarball shipped it mode 0600), a missing one, an empty one — it used to return
"host down" over zero probes, which reads exactly like a host with nothing listening. It now stops with
an error naming both files, and the scan records the port scanner as not having measured anything.
Ports passed with `--ports` do not paper over this: they add to the default sweep, and the default
sweep was not possible. An explicit port list, or a `services.json` of your own that yields ports, is
used as before.

**`scan_history.jsonl`'s `findingsCount` leaves those boundaries out too, and its basis moves to
`loader-shaped-v2`.** The count is defined as what the delta pairs, and the delta no longer pairs
a boundary, so the history count drops by the number of boundary rows a run carried — measured
on the test estate: **12 on AWS (205 → 193), 4 on Azure, 3 on GCP, 0 on the network host**. (Enterprise's compliance report and its *Findings analyzed* figure are
a different consumer and do not move.) A line counted before this change carries `loader-shaped-v1` and is
declared not comparable with a newer line, exactly as the correction above describes; nothing is
recomputed.

A ninth case is not in this list because it is not a per-finding verdict: two runs at DIFFERENT
LICENCE TIERS have different producer sets, so a whole producer's findings would read as
remediation — that REFUSES the comparison outright rather than labelling rows.

**The eighth is framework-enumeration movement, and this edition cannot evaluate it:** a
run record carries no framework enumeration, so if a control stopped being enumerated between two
scans, findings mapped to it could appear as resolved. The report states that as a LIMIT on every
comparison and the per-row basis says `framework enumeration: not evaluated` rather than claiming a
leg that was never checked.

**Integrity, no keys — and the sentence names WHAT is sealed.** At finalize, the run record AND
each written host's findings files (`scan_conclusion_raw.json`, `scan_finding_queue.json`) are
digested over their exact persisted bytes; the per-file digests are sealed INSIDE the record, which
is itself digested and chained through `prevDigest`. So an altered **findings file** — which is
what the comparison actually reads — is detected and named, not merely an altered index. A file
that did not exist at seal time is sealed as an explicit absence, so ADDING one is detected too.
**BOTH runs are verified, not only the baseline**: the run being reported is as alterable as the one
it is compared against. A file that cannot be READ is reported as unmeasurable rather than as
tampering, and a record written before per-host sealing keeps its verdict while its reason says the
findings files were not covered. The
report states which of `chain-verified` / `chain-absent` / `chain-broken` applies **per row that
claims remediation**, and says plainly what the guarantee is NOT: tamper-EVIDENT against accidental
corruption, partial restore and unsophisticated edits — **not tamper-proof against an attacker with
host-level access, and not non-repudiation**. A tampered or unmeasurable baseline REFUSES the whole
comparison rather than producing verdicts from it, and the refusal lists which earlier records are
chain-verified without ever silently switching to one.

**Three fields were being dropped between the loader and the delta**, each invisible to the delta's
own tests because every fixture was hand-built with the field present. `resource` — twelve buckets
with one misconfiguration shared an identity, so fixing one and acquiring another reported
"unchanged" and **a new exposure appeared nowhere**. `plugin` — every comparison fell to
"plugin-not-run": never wrong, entirely useless. `control` — the framework-enumeration check could
not fire at all and fell through to **resolved**, the one failure direction that reaches a customer
as a false remediation claim. All three are fixed, and `tests/delta_boundary_contract.test.mjs` now
derives both sides of that seam so a fourth instance fails by name; it caught `target` on its first
run. Community carries no compliance data, so where a control id genuinely cannot exist the report
DECLARES that coverage-matrix movement was not evaluated rather than skipping the check silently.

**`config/services.json` now ships world-readable (0644).** Since the first published version,
0.1.0, the tarball carried it `0600`, a mode git does not track (every version sampled from the
registry, 0.1.0 through 0.2.54, carries it as the single owner-only entry). npm normalises modes on
install, so npm, Marketplace-image and air-gap installs were never affected. A manual `tar -x`
preserved it, and a scanner run by a user other than the extracting one got an unreadable default
port list, which `port_scanner` reads as an empty sweep and reports as `up:false` — the false-clean
shape its own comment records. Driven on the pre-fix tarball: floor unreadable → `up:false`, 0 ports
probed; floor readable → 50 probed. The reader still swallows an unreadable package floor; a refusal
is boarded for 1.1.1.

`utils/delta_reporter.mjs` — the free last-vs-current webhook alerting delta — is untouched, its
signatures unmoved and un-gated. This is a second engine beside it.

## 0.2.54 (2026-09-15) — a README-only release, paired with Enterprise 1.0.0

Paired with **Enterprise 1.0.0 / agent-skill 0.2.52**. **NOT a floor bump: Enterprise still requires
Community `>= 0.2.49`.** No scanner change, no plugin change — Community stays at 27 plugins and nothing in
`bin` or `plugins/` moved.

**This release exists because npm freezes a README at publish time.** The 0.2.53 package page carried, in
its CURRENT Plugin Catalog row, the superseded PCI DSS matrix — `19 covered + 9 partial + 39 OOS across 67`
under the retired `MVP-67` label — beside the correct `19/9/44 across 72` elsewhere on the same page: two
statuses for one framework, on the package every Enterprise install depends on. The row now states the
derived triple and names the withdrawn "per Appendix E / 15 Defined-only" doctrine as withdrawn. The
What's New section leads with the Enterprise 1.0.0 pairing: the evidence contract in Enterprise's
`docs/contract-v1.md` is binding from that release, and its cargo is corrective (`Findings analyzed`
counts findings rather than issues; an Azure RBAC assignment at the root scope is named as such; PCI DSS
`11.5.2` is critical-file change detection). Nothing here changes what this package does.

---

## 0.2.53 (2026-09-09) — a documentation release: the PCI DSS claims in this README were wrong

Paired with **Enterprise 0.46.0 / agent-skill 0.2.51**. **NOT a floor bump: Enterprise still
requires Community `>= 0.2.49`.** No scanner change, no plugin change — Community stays at 27
plugins and nothing in `bin` or `plugins/` moved.

**This release exists because npm freezes a README at publish time.** The corrections below
landed in git on 2026-09-09; without a publish the npm package page keeps serving the wrong text
indefinitely, which is why a doc-only cycle gets a version.

### What was wrong, all of it in README.md

- **`:171` was a CURRENT-state claim and carried two defects at once.** The PCI DSS triple read
  *"19 covered + 9 partial + 39 OOS sub-requirements across 67 of ~250 (MVP-67)"*; it is
  **19 / 9 / 44 across 72**, and `MVP-67` is a retired label naming a density programme the
  product no longer runs. The same sentence asserted *"Defined-vs-Customized Approach discipline
  per Appendix E (15 Defined-only sub-requirements enforced at schema layer)"* — wrong twice:
  PCI DSS v4.0.1 states ineligibility in **each requirement's own Customized Approach Objective
  cell**, never in an appendix (Appendix E is sample templates), and that enumeration was correct
  about three of its sixteen entries. **No sub-requirement the engine maps is ineligible.**
- **`:218`** capability row carried the retired label.
- **`:1015`** cited *"PCI Appendix E sampling"*. Sampling is **Section 6**, and the standard
  prescribes no sample size and no population threshold.
- **`:424`** is a dated EE 0.11.0 record: its **doctrine clause is corrected in place** and its
  dated figures are left as the record, with a note saying which is which — a wrong doctrine
  inside a history block still teaches the wrong thing.

The Enterprise CHANGELOG for 0.46.0 carries the full derivation and the guards that now hold it.

---

## 0.2.52 (2026-09-07) — the withdrawn-claim guard learns the words the product actually published

**Paired with Enterprise 0.45.0: the NTP clock attestation is WITHDRAWN there.**
Nothing in the Community scanner changes behaviourally this cycle; what changes is the guard that reads
Community's own customer-facing capability text.

`tests/capabilities.test.mjs` holds a hand-written twin of the Enterprise withdrawn-claim register, and
it guards the descriptions printed by `nsauditor-ai license --capabilities` — the only guard that reads
them. Its own comment carries the rule: *when a family is withdrawn THERE, port it HERE.*
The WITHDRAWN entry was three words nobody writes; measured against the two published SOC 2 pages it
would have seen **three of ten** live positions. It now reads every WITHDRAWN spelling the product
actually published — the status, synced, drift-status, staleness and attestation forms, plus the option
names.

**`NTP servers?` is deliberately absent, and that is the interesting half.** NTP is also a network
service this scanner audits — plugin 1221's UDP lane names NTP/123 among restricted ports — so a
capability description mentioning it can be ordinary honest copy. A guard that flagged that sense would
be a guard someone switches off. Proven both ways: planting a WITHDRAWN cover-page clock line into a
real capability description fails the build, and the network-service sense does not.

**Nothing else changed.** No scanner, no plugin, no CLI surface, no exit contract.

---

## 0.2.51 (2026-09-04) — the Pro `report` subcommand, over a run record that states its own coverage

**The headline: `nsauditor-ai report --from <dir> --format executive|jira`** (Pro capability
`clientReporting`) turns a completed scan run into a client-facing deliverable — a self-contained,
print-ready, branded HTML report, or a Jira-importer CSV. Exit contract: **0** rendered · **1** fix the
RUN · **2** fix the REQUEST. Full flag table in the [README](./README.md#report-command-pro).

**Beneath it, and the reason the report can be trusted: a per-run scan record.** `scan_run_<runId>.json`
is written at run start, appended per host under a per-run lock, and finalized at the end, so the
report's cover **states** coverage — hosts requested, hosts written, hosts reachable, KEV/EPSS
as-of dates read from the Enterprise store's own metadata, and the all-hosts aggregate — instead of
implying it. A run that never completed, or that lost a host, says so on the cover; `--allow-partial`
renders it anyway with the caveat stated, never hidden.

**Two honesty properties are enforced rather than asserted.** The executive HTML has a **no-egress
invariant**: the rendered file references no external network resource other than an `http(s)`/`mailto`
`<a href>`, proven by a shared predicate both the renderer and its tests drive. And the Jira CSV's
import mapping **has not been verified against a live Jira instance** — that sentence is in the
module's own header and in the README, because a mapping nobody has driven is a claim, not a feature.
⚠️ It is NOT in the emitted CSV, which carries the column row and the data rows only: a reader who
receives the file alone does not receive the caveat with it.

**Branding is loaded defensively, not trustingly:** escaped fields, a magic-byte logo check, a
stat-gated size cap, realpath containment, and explicit refusal of SVG, URLs, network paths and
traversal — each closed with its own mutant.

Also in this release: `normaliseHost` reduced to the simplest rule that survives review (last `@`,
then cut the path) after four attempts at cleverer ones each bought a way to emit a credential; a
deny-by-default output whitelist closing `@`-lookalikes; and the run record's failure paths made
atomic (no stray `.tmp`, no host-write race).

⚠️ A value-less `--from` / `--brand` / `--run` / `--out` is a **fatal error, not a silent default**.

---

## 0.2.50 (2026-09-02) — paired with Enterprise 0.43.0: no Community change, and the reason is worth stating

**No Community Edition behaviour changed in this cycle.** The version moves so the trio stays
in lockstep and so `npm` users can pin a matched set; nothing here requires an upgrade.

**Why the Enterprise release did NOT raise the peer floor.** EE 0.43.0 closes a defect whose
fix depends on one Community behaviour — the plugin manager classifying a plugin result that
carries `error` as `error` rather than `ran`, so `auditedProviders` excludes a cloud whose SDK
never loaded. **That behaviour already shipped in 0.2.49**, so the floor stays `>= 0.2.49`
rather than being raised reflexively to this version. An operator on 0.2.49 gets the full
Enterprise fix; raising the floor would have charged them an upgrade that buys nothing.

---

## 0.2.49 (2026-08-27) — paired with Enterprise 0.42.0: partition detection stops calling sovereign regions "commercial"

**This is NOT a pairing no-op — CE behaviour changes, and Enterprise now requires it (`>=0.2.49`, raised from `>=0.2.45`).**

- **`detectPartition` recognises the ISO and European Sovereign partitions.** It tested only `cn-` and `us-gov-` and then returned `'aws'`, so every `us-iso-*` / `us-isob-*` / `us-isof-*` / `eu-isoe-*` / `eusc-*` region resolved to the COMMERCIAL partition. Downstream in Enterprise that meant an ISO account inherited the 32 commercial regions as its static region fallback and the scan-scope disclosure reported that as its denominator — **a disclosure asserting the wrong denominator is worse than none, because it looks like coverage arithmetic.**
  ⚠️ **No ISO or EUSC region ids are enumerated, deliberately.** The rule added is STRUCTURAL, over the region-id prefix; `regionsForPartition` returns the existing frozen empty list for these partitions. An ISO account therefore gets an EMPTY static fallback and the live `DescribeRegions` path — correct in any partition — stays its only source of truth. Guessing a region list would have put a wrong scan SCOPE into the fallback, which is the silent direction.
- **`NSA_ENV_FILE` now clears ambient Azure CLOUD SELECTORS.** `PROVIDER_CRED_KEYS` listed the Azure credentials but not the variables that decide which Azure cloud is addressed. The env file is the scan-target selector, and a subscription id together with the cloud whose ARM hosts it are ONE selection, not two — so an ambient `AZURE_ENVIRONMENT`, `ARM_ENVIRONMENT` or `AZURE_ARM_ENDPOINT` could redirect a scan the file had selected, and `AZURE_AUTHORITY_HOST` is read by `@azure/identity` itself. All four are now cleared when the file does not set them; a selector the file DOES set is honoured, unchanged.

**What Enterprise 0.42.0 adds, if you run the pair:** GovCloud/partition correctness across 19 executable defects (a public S3 access point riding a GovCloud bucket delegation emitted no finding; IAM privesc demoted CRITICAL→HIGH and lost graph edges; the effective-decrypt ladder collapsed to `info`), Azure sovereign-cloud addressing that REFUSES rather than falling back to commercial, an SBOM generated over the package a customer installs, and a FIPS posture statement. Plugin counts unchanged — 27 Community scanners, 29 Enterprise plugins, 56 with a licence active. All eight coverage matrices UNCHANGED.

## 0.2.48 (2026-08-26) — paired with Enterprise 0.41.0: the 29th plugin (Amazon DocumentDB)

**No CE code change; peer floor stays `>=0.2.45`, unraised.** npm freezes a README at publish
time, so this bump pairs the package page with Enterprise 0.41.0 and refreshes the plugin counts
it states (28 → 29 Enterprise plugins; 27 → 28 cloud auditors). Enterprise adds plugin
`1230 AWS DocumentDB Auditor` (docdb-engine ownership on the shared RDS control plane: encryption
+ custody, `tls` parameter, audit logging + CloudWatch export, retention, deletion protection,
replica/AZ topology, snapshot sharing) and engine-filters DocumentDB and Neptune out of the RDS
auditor with counted skips and a standing disclosure — a Neptune estate is now explicitly stated
as unaudited. All eight coverage matrices UNCHANGED.

## 0.2.46 (2026-08-23) — paired no-code bump with Enterprise 0.40.2

**No CE code change.** This release exists for two reasons, both about surfaces npm freezes at
publish time:

1. **It delivers the README corrections made since 0.2.45** — the eighth framework
   (NIST SP 800-171 Rev 2) was missing from four places on the npm page, and the Activation section
   taught the `export` form the CLI Reference had already corrected. A README fixed in git reaches
   nobody until a publish carries it.
2. **It pairs the trio with Enterprise 0.40.2**, whose changes are Enterprise-side. On the
   **opt-in** RFC 3161 timestamping path (`NSAUDITOR_TSA_URL`, no default authority) a Time-Stamp
   Authority rejection is now refused rather than mistaken for a valid timestamp, recorded with one
   of five named reason codes in the chain-of-custody envelope; the TSA policy-OID option
   (`NSAUDITOR_TSA_POLICY_OID`) works on OpenSSL ≥ 3.0 hosts for the first time; internal `(Dim N)`
   dimension codes are removed from customer-facing GCP finding prose.

**Peer floor unchanged:** Enterprise requires `nsauditor-ai >= 0.2.45`; 0.2.46 satisfies it. No
scanning behaviour, schema, or MCP surface change.

## 0.2.45 (2026-08-20) — the eighth framework: CE registers the `nist-800-171` stem

**Paired with Enterprise 0.40.0, and this is a REAL peer raise: `>=0.2.45`.** Unlike the last two
cycles, an older CE does not merely miss a nicety — it **rejects the framework outright**. The
framework-name validation lives in CE, so `--compliance nist-800-171` against CE 0.2.44 fails at the
CLI before Enterprise is ever consulted. That is why the floor moved and why EE 0.40.0 declares it.

### What changed here

`FRAMEWORK_STEMS` gains `nist-800-171`, and the alias table resolves `800-171`, `800171`,
`sp800-171`, `sp-800-171`, `cmmc`, `cmmc-l2` and `cmmc2` onto it. **Bare `nist` still resolves to
NIST CSF 2.0 and was deliberately NOT re-pointed** — two NIST publications now ship, and silently
changing what every existing `--compliance nist` invocation produces is a breaking change wearing
the shape of a convenience. 800-171 is reachable by its number, which is unambiguous.

⚠️ **A `cmmc` token is not a CMMC claim.** It resolves because it is what a defense contractor will
actually type; the artifact it produces names itself *"evidence substrate for CMMC Level 2
preparation"* on its own cover page. The engine emits no certification, no MET / NOT MET verdict and
no SPRS score — those are C3PAO determinations.

⚠️ **Requirement ids collide EXACTLY with PCI DSS sub-requirement ids** — `3.5.1` is real in both
standards. Both frameworks abstain from bare-id stripping and qualify their citations in prose
instead, so always write "NIST SP 800-171 3.5.1" or "Req 3.5.1".

### Also in this release

An invalid `--compliance` token still fails fast and writes **no compliance report** — an empty
report for an unknown framework would be indistinguishable from a clean one.

## 0.2.44 (2026-08-19) — `scan_cloud` stops naming a provider roster it cannot derive

**Paired with Enterprise 0.39.0. No CE scanning behaviour change; the peer floor stays `>=0.2.43`,
unraised, because nothing in this cycle needs new CE code.** What moves is one model-facing sentence
— and it needs its own publish for the reason every README correction here needs one: **npm freezes
it at publish time**, and this string is read by an assistant on every `scan_cloud` call until CE
republishes.

### The defect

The `scan_cloud` tool description told the model: *"Today only the AWS plugins declare their
capability boundaries; Azure and GCP declare none."* Enterprise 0.39.0 falsifies it — its seven GCP
and Azure plugins now declare theirs. But the deeper problem is that the sentence was **unsound in
principle, not merely stale**: CE floats over a peer RANGE (`>=0.2.43` in the other direction) and
cannot derive Enterprise's plugin roster at any version, so a description that counted providers was
making a claim CE had no way to check, and would go stale again on the next Enterprise release with
nothing in this repo to notice.

### What ships

The sentence is rewritten to the invariant that is true in **both** states and that CE can stand
behind: not every plugin declares its capability boundaries, so `deferredScope` bounds only what the
**declaring** plugins state and is never a coverage inventory — an empty or short list is not a
claim of full coverage, and the model is told to say so plainly rather than report completeness.
Pinned two-way by `tests/scan_cloud_deferred_scope_wording.test.mjs`, which also carries a PARSE leg:
the first version of that guard read `mcp_server.mjs` as TEXT and passed while an editing slip had
left the module unimportable. A wording guard over a code file cannot tell you the code runs.

The edition-comparison chart also gains the Ed25519 evidence-pack signing row, for an operator-held key over one framework's envelope and the artifacts it enumerates, never a vendor attestation. That scope is permanent and travels with every mention of it.

### And a third, found by Gate 3 — the invariant shipped and did not arrive

**Claude Desktop truncates the `scan_cloud` tool description at exactly 2,048 characters. It was
3,024. The 976 characters that never reached the model were the honesty half** — "a static
capability boundary, NOT an evidence gap and NOT a finding", "AN EMPTY OR SHORT deferredScope IS NOT
A CLAIM OF FULL COVERAGE", the per-plugin sentence 0.2.44 exists to deliver, and the INFO-tier rule.

Found by an operator running the release's own acceptance prompts and reporting that the text cut
off mid-word. ⚠️ **The gate passed anyway, and that is the instructive part:** the model applied the
invariant correctly in every prompt because the agent-skill was ALSO teaching it. Behaviour was
double-sourced, so testing behaviour could not see the missing half. An agent running this server
WITHOUT the skill had nothing.

**The fix is ORDER, not length.** MCP specifies no description limit and client bounds are
heterogeneous — OpenAI-compatible clients cap near 1,024, Claude Desktop at 2,048, Claude Code
delivers well past both intact. Writing to any one measured bound is writing to one client, and the
agent-skill README advertises clients in both families. So the description now **leads with its
hedges**: truncation can cost mechanics, never honesty, under a bound nobody has measured yet. The
service enumeration that bulked the string is duplicated in `SKILL.md` and both READMEs, so it
points rather than repeats.

Rewritten 3,024 → **1,012** characters, with all three reading rules inside the first 750.

`tests/mcp_tool_description_budget.test.mjs` guards both properties, because either alone is a trap:
a BUDGET leg (no description over the tightest advertised client bound, derived across every
registered tool) and an ORDER leg (the coverage invariant appears within the first 600 chars). Without
the order leg, a future edit could shrink a description under budget while moving the hedge to the
tail — staying green while reintroducing exactly this defect. 3 mutants, 3 RED.

⚠️ **The server cannot detect this itself, ever.** `tools/list` is fire-and-forget; MCP gives a server
no channel by which a client reports what it rendered. Emission is the only place it can be defended.

### And a second defect, found by a release seat trying to USE the 0.38.0 headline

`compliance sign-pack` and `compliance verify-pack` — the two commands CE 0.2.43 / EE 0.38.0 was
named after — **dispatched correctly and were absent from `nsauditor-ai help` for the entire
release.** They were documented in both READMEs, both changelogs, the press release, the
architecture record and the contract; the one surface that omitted them was the tool's own help,
which is where a user actually looks. Nothing was red, because every reachability guard this repo
owns asks *can a customer REACH this?* — and the answer was yes. **Nobody asked whether a customer
could FIND it.**

Both now carry a usage block in the same register as their siblings: `sign-pack` with its permanent
scope bound, `verify-pack` with its two trust anchors and what the `--public-key` arm discloses it
skipped. `tests/cli_help_dispatch_parity.test.mjs` derives the dispatched verb set from the dispatch
site itself — never a hand-written list, which would be a second copy going stale in exactly the
case it guards — and asserts equality in BOTH directions: a dispatched verb missing from help, and a
help entry nothing dispatches. The phantom direction is the worse failure and had never occurred, so
it was written first. Its own first run then reported `attest` as a phantom, because that verb is
dispatched by a NEGATIVE test (`sub !== 'attest'`) and the parse modelled only equality — *a
derivation that models one idiom reports on that idiom, not on the code.*

---

## 0.2.43 (2026-08-17) — the pack-signing commands are reachable here, not yet proven: CE is where the sign/verify entry points live

**Paired with Enterprise 0.38.0.** Two new `compliance` subcommands, both thin forwards — Enterprise
owns validation, the signing decision, every refusal and the exit code; CE contributes a flag
surface and decides nothing.

- `compliance sign-pack --manifest <scan_chain_of_custody_<framework>.json>` — signs one
  chain-of-custody envelope with an operator-held Ed25519 key — reachable, **not yet** proven by the
  gate that runs against published bytes. The key comes from `NSAUDITOR_SIGNING_KEY`, forwarded with
  its provenance, so a refusal names the setting you actually touched.
- `compliance verify-pack --manifest <envelope>` with **either** `--registry <path>` (resolve the
  approver through your identity registry; revocation and validity checked as at signing time) **or**
  `--public-key <pem>` (verify against a key you supply; the run discloses that identity, revocation
  and validity checks did not run). Supplying both is refused rather than resolved by precedence.

Exit **0** verified · **1** a violation · **2** the run could not measure. The third is not a
failure — an unsigned pack, an unreadable manifest, an unsupplied key and a registry member with no
key material all report it, and CE never collapses it into 1.

Requires `@nsasoft/nsauditor-ai-ee` >= 0.38.0 for these two verbs; everything else in CE is
unchanged.

## 0.2.42 (2026-08-15) — the `feed` commands: CE is where the air-gap entry points live

**MINOR: two new subcommands, one refusal that used to be a silent wrong answer, one plugin fix.**

**`nsauditor-ai feed bundle | import`** — the hand-carry pipeline for offline CVE data. `bundle`
merges the NVD feed files you downloaded on a connected host into one portable archive; `import`
reads one into the offline store on an isolated host. The implementations are Enterprise-side
(**requires `@nsasoft/nsauditor-ai-ee` >= 0.37.0**); the commands, flags and usage text are here,
because this is the package with the `bin`.

Optional `--kev` / `--epss` on `bundle` carry **your own** downloads from CISA and FIRST inside the
archive, and `--extras-dir` on `import` places them and prints the environment lines to set. No
exploit data ships with either package — these are your files.

`import` now names WHY it skipped records, split by reason. About a quarter of a real NVD year file
is skipped by design (withdrawn CVEs, entries with no CPE data), and a bare `skipped 9353` reads as
data loss; malformed records are called out separately because those are **not** expected.

**`--flag=value` is now refused by name.** It was previously parsed as a valueless flag with the
value discarded, so `--severity=high` ran a scan at the default severity and reported success — a
wrong answer that looked like a right one. The `--flag value` form is unchanged; full `=` support
is its own lane rather than something smuggled in beside a feature.

**mDNS discovery: the module-shape fallback was a TDZ self-reference**, so it never once fell back.

---

## 0.2.41 (2026-08-13) — Paired with EE 0.36.0: the report verifies the signatures it renders

**PATCH: no CE behaviour change. Version pairing only — every capability in this cycle is Enterprise-side.**

Enterprise 0.36.0 makes every compliance report cryptographically verify each suppression signature it renders — the Ed25519 suppression-signing capability this exercises stays **not yet proven**, its verification gate not having run against published bytes, and adds `report.signatureVerification` to the machine-JSON report. CE forwards `compliance suppress | review | renew | keygen` exactly as it did at 0.2.40 and needs no change to do so — the EE peer floor stays `>=0.2.40` for that reason rather than being raised out of habit.

Recorded because a paired no-op release is where a README goes stale: npm freezes this file at publish, so a version that ships without its own entry is a page that keeps describing the previous cycle until the next publish.

## 0.2.40 (2026-08-12) — Paired with EE 0.35.0: the suppression-approval commands reach the CLI

**MINOR: four new `compliance` subcommands; no change to scanning, and no existing flag moves.**

`compliance suppress | review | renew | keygen` are thin forwards to the Enterprise package, in the discipline `compliance attest` established — EE owns validation, defaults, the signing decision and every refusal; CE contributes flags and an exit code and decides nothing. CLI-only by design: the MCP surface does not reach them, the same ruling the GRC push carries.

The flags parse in `parseArgs` alongside every other flag rather than from `process.argv` inside the subcommand. The first cut did the latter and broke on its first real invocation — a second parser is a second set of edge cases, which is the drift shape this product has paid for elsewhere.

⚠️ `--flag=value` is NOT supported, here or anywhere else in this CLI: `--host=10.0.0.1` yields `undefined` today and always has. That limitation is now pinned by a test naming it, rather than left as a surprise for the first operator who types the other shape. Widening it would change the parse of every existing flag and belongs in its own change.

`NSAUDITOR_SIGNING_KEY` is CONSUMED from this release: with EE 0.35.0, `compliance suppress` signs the approval it writes when the variable names a local Ed25519 key — a capability that is **not yet proven**, because its verification gate has not run against published bytes.

---

## 0.2.39 (2026-08-10) — Paired with EE 0.34.0: exploit intelligence lands in Pro, and the risk-score claim is corrected here

**No CE behaviour change.** Scanning, plugins, concluder and output are unchanged.

Enterprise findings that carry CVEs are now joined by CVE-ID against a local **CISA KEV** catalog
and a local **FIRST EPSS** scores file, banded, and ordered exploit-first so a KEV-listed MEDIUM
outranks an unexploited CRITICAL. Both stores are **operator-populated — no feed data ships** —
and fail closed when stale, so an out-of-date catalog never reports "not exploited".

The CE-side change is a correction this package owed its readers. `README.md` and
`docs/architecture.md` described *"a composite risk score (severity x exploitability x impact x
exposure)"*; the engine computes **CVSS weighted by verification status, with an uplift for
initial-access techniques**, and no exploitability input existed at all until EE 0.34.0. The
documented `FindingQueue.prioritize()` sorts by **severity rank alone** — the exploit-aware
ordering is Enterprise-side.

---

## 0.2.38 (2026-08-07) — Paired with EE 0.33.1: the opt-in RFC 3161 register stops understating itself

**No behaviour change. Wording only — and it is the wording npm freezes onto the package page.**

Trusted timestamping is opt-in, became operator-configurable at EE 0.33.0, and has since been
proven end to end against a real Time-Stamp Authority twice over: on the npm path, and separately from inside the
published `:0.33.0` Marketplace container image. Six places in this README still told a reader the
container leg was unverified.

They now state what is true: **RFC 3161 timestamping is opt-in via `NSAUDITOR_TSA_URL`** — no
default ever, an outbound call to the authority you name, and it needs the `openssl` binary. The
one caveat that survives is **version scope**: retained images at `:0.32.11` and earlier carry no
`openssl` at all, so nothing in that section speaks for them.

The paragraph explaining WHY the container was a separate question is kept rather than trimmed,
because the reasoning still holds — a distroless runtime carries no `openssl` unless deliberately
given one, and the check must be made by RUNNING the image, since a negative from a broken probe
reads exactly like a negative from a missing binary. What changed is the answer.

**Ed25519 suppression signing was unchanged at this release and still not reachable then** — the suppression workflow
shipped, the signature did not, and no shipped entry point signed a suppression at that release.

---

## 0.2.37 (2026-08-07) — the Enterprise entry points, and a catch that was deleting the deliverable

**Paired with Enterprise 0.33.0, and REQUIRED by it** — that release's peer floor is
`>=0.2.37`, because the entry points its docs call reachable live here.

- **`compliance attest`** — Type II recurring-scan attestation over a directory of prior
  scans. Exit 3 on an empty history: absence of evidence is the finding this command exists
  to surface, so it must not exit 0.
- **`--sla-policy <file>` and `--compliance-history <dir>`** — reach the SLA/MTTR engine,
  which had been wired inside the compliance phase behind options no flag ever set.
- **Startup posture preflight, exit 2.** `NSAUDITOR_OFFLINE_ONLY=1` together with a
  configured outbound path is a contradiction the operator cannot have meant. It runs at
  every tier and every command: a contradiction between two operator settings is a
  configuration error regardless of what a licence unlocks.
- **⚠️ The bare `catch {}` around the Enterprise stage is SPLIT.** It wrapped the import AND
  the call, so "Enterprise is not installed" — legitimate and silent for every Community
  user — was indistinguishable from "Enterprise ran and threw", which exits 0, writes no
  compliance report and prints nothing. Absence stays silent; failure names the lost stages
  and marks the result.
- **`--help` fix:** the note on plugin 1023 gave `--plugins 023`, which resolves to nothing
  (ids match exactly). Measured by driving the CLI, `--plugins 1023` does not work either —
  1023 requires the host confirmed up by a discovery plugin, so selecting it alone removes
  the plugin that satisfies its own precondition. It runs on a network-host scan.
- **Frozen-page corrections:** the MCP tool tables advertised seven tools that are not
  registered and omitted two that are; WORM evidence storage carried a ✅ though its writer
  has no caller; `compliance_matrix` was listed as available on every tier when it needs the
  Enterprise pack; and the "28 cloud plugins" gloss counted a network-scan check as a cloud
  auditor.

## 0.2.36 (2026-08-05) — Paired with EE 0.32.11: the summary stops hiding its own scope limits, and a new MCP tool removes the reason to invent a matrix

This is a substantive CE release, not a lockstep bump. Every item was driven by the Desktop-MCP Gate-3 battery.

### `scan_cloud`'s summary was dropping a whole tier

`renderCloudFindingsMarkdown` rendered `CRITICAL · HIGH · MEDIUM · LOW · PASS`. **INFO was not a column**, `findings[]` admitted only CRITICAL/HIGH, and the rollup only MEDIUM/LOW — so on a real AWS scan **55 of 62 INFO records appeared in no summary anywhere**. Several were `deferredScope` declarations, the EE contract marker that exists so a customer can tell *not assessed* from *assessed and clean*. The plugins emitted them correctly; this layer dropped them.

- **INFO is a header column and rolls up by category.** Records with their own channel (evidence gaps, scope boundaries) are excluded from the rollup so a cross-cloud roll-up cannot double-count them.
- **`findingsSummary[provider].deferredScope[]` is new** (additive), rendered under `[🔎 SCOPE NOT ASSESSED]` — deliberately NOT the evidence-gap badge, which would re-assert the routing claim EE's contract forbids for a static boundary.
- **`describeFinding` collapses whitespace.** Producers build these declarations as `"…:\n- alpha\n- beta"`, and the renderer emits one list item per line, so an embedded newline terminated the item and dumped the rest as unformatted text — a truncated disclosure reading as a complete one. It also takes an optional `max`, because a 160-character slice of an eight-dimension boundary discloses one dimension and looks like the whole boundary.

### NEW MCP tool: `compliance_matrix`

Asked for the SOC 2 coverage matrix, an assistant with no authoritative surface built one from the plugin inventory and published 5 / 18 / 38 = 61 against a shipped 10 / 4 / 37 = 51. `compliance_matrix` returns any of the seven frameworks (or all seven), **derived from the shipped EE framework JSON at call time, never a constant**, and **fails closed** with an explicit "Enterprise pack not installed" rather than an empty matrix — an empty matrix is the void a synthesised one fills. `outOfScope` is the **flattened** sub-criterion count, not the group count.

### `pdfExport` withdrawn, and every capability now has a description

`pdfExport` was registered and minted while nothing implemented or read it. Gone. More durably: `CAPABILITIES` entries now carry a `desc`, and `license --capabilities` prints it. Bare identifiers are a claim surface with no text to sweep — a reader with nothing to quote expands the NAME, which is how `airGapped` became "air-gapped deployment", a withdrawn phrase.

### `--watch` is described honestly, including the part the first correction got wrong

`--watch` is a CTEM **alerting** loop. But "writes no evidence artifacts" is false: `opts.compliance` is set before the watch branch and each tick runs an ordinary scan, so `--watch --compliance <fw> --out <dir>` writes that tick's artifacts. The register now says what is actually missing — no retention, no cross-run aggregation, no period sampling, and SARIF/CSV/Markdown and `--fail-on` are skipped. The artifacts are not the missing piece; the relation between them is.

### Also

- Two MCP guards that could not fail are now equality pins — one listed five tool names and asserted `includes` while six shipped; the other checked four of six handlers. Both were completeness titles over subset checks.
- `tests/license.test.mjs` no longer asserts a withdrawn capability is present in a frozen fixture JWT. That assertion kept passing after the flag was removed everywhere — a green assertion, inside the suite, asserting a phantom is still minted.

---

## 0.2.35 (2026-08-03) — Paired with EE 0.32.10: a version bump, and the honest reason for it

**No CE behaviour change.** This is the paired half of the Enterprise 0.32.10 cycle, published in lockstep so the two halves of the product never drift apart on the registry.

What moved is on the Enterprise side, and it is worth reading if you evaluate tooling on how it treats its own instruments: the dependency-advisory gate had been auditing the maintainer's working tree while calling it the production closure. It now packs the tarball, installs it the way you would, and audits **that** — and it refuses to report a clean result unless it can first prove an advisory database actually answered. Measured on the corrected subject, the two trees shared 5 of 26 advisory packages and **zero** high-severity ones, so the number that had been reported for weeks described a tree no customer installs.

Also in the paired release: the SOC 2 coverage matrix is enumerated in full (**10 / 4 / 37 = 51** — completeness, not a coverage change; no control moved status and no routing changed), the Type II documentation now says which mechanisms are reachable from a shipped entry point and which are roadmap, and every unhedged mention of a not-yet-shipping capability is off the public pages.

## 0.2.34 (2026-07-29) — Paired with EE 0.32.9: the MCP summary learns both spellings of the evidence-gap prefix

EE 0.32.9 renamed the evidence-gap routing prefix — it renders as the **violation title** in the customer's evidence pack, and it used to be an internal roadmap id no auditor could resolve:

```
before:  EE-RT.1.2 multi-region-enumeration-incomplete:
after:   Evidence gap (multi-region enumeration incomplete):
```

`ROUTING_PREFIX_RE` in `utils/cloud_finding_summary.mjs` strips that prefix at the presentation layer so the 160-character `scan_cloud` summary spends its budget on substance — and it only knew the old spelling. Without this, the summary would have re-printed ~51 characters of a prefix the `[⚠ EVIDENCE GAP]` badge already conveys.

**BOTH spellings are recognised, deliberately.** CE ships independently of EE and an operator can pair any supported EE with this CE, so dropping the legacy alternative would leave the old prefix unstripped on every paired-with-older-EE run.

**Also — `validate` stopped misreporting where plugins came from.** `checkPlugins` returned the AGGREGATE count across all three discovery sources beside a single `basePath`, so `nsauditor-ai validate` could say *"28 plugins loaded / basePath: <dir>"* for a directory containing none of them (the EE package is resolved globally — `pkgRoot` cannot reach it, by design). It now reports per source: `27 plugins at basePath (+ 28 ee)`, with `details.basePathCount` and `details.bySource`. When an injected `discover` returns plugins carrying no source label, the aggregate wording is kept rather than claiming an attribution we do not have.

Found by the release gate: three tests had been passing **vacuously** because `@nsasoft/nsauditor-ai-ee` did not resolve from the CE dev tree, so their assertions were skipped. One of them also expected EE plugin ids in the retired 3-digit range (`020`), years after they moved to 1000+. All three now assert in both worlds.

No other behaviour change. Suite 1236/1236.

## 0.2.33 (2026-07-28) — Paired with EE 0.32.8: capability-claim honesty pass, part 2 (the air-gapped-delivery class)

Paired with **Enterprise 0.32.8**. Mostly a documentation-and-prose release — no detection, routing, or compliance behaviour change — **plus one CLI fix found by the pre-publish smoke gate** (below).

### Fix — `--out <dir>` silently wrote to the parent directory when the directory name contained a dot

Running the documented command with a version-named output directory — `--out .../audit-evidence-samples/ee-0.32.8` — wrote every artifact to `.../audit-evidence-samples/` instead. Exit 0, no warning, evidence in a folder the operator did not ask for.

`resolveBaseOutDir` decided file-vs-directory by asking whether the path had an extension, and `path.parse('ee-0.32.8').ext` is `'.8'`. So it treated the directory as a file and returned its parent. The same shape breaks `v1.2.3` and `release-2026.07` — and it hit the exact naming convention used for this project's own evidence archives, which is how a full three-cloud audit run surfaced it.

An extension is now recognised as file-like only when it **starts with a letter** (`.json`, `.html`, `.csv`, `.sarif`). A trailing `.8` / `.07` / `.28` is a version or date component, not a file type. The documented `--out report.json` affordance is unchanged and is pinned by its own test in the opposite direction, so the fix cannot degrade into "always treat it as a directory".

**Why it matters beyond the inconvenience:** a flag whose entire job is to say where the evidence goes must not put it somewhere else without saying so. Scattering artifacts into a shared parent risks mixing runs, and a silent success is worse than a failure here. 0.32.7 withdrew six phantom capability *flags*; an audit of the air-gapped-delivery claims found the same class one layer down, in prose, across **27 sites** (distinct lines) in the three published packages.

**CE change this cycle — the ZDE section's air-gap claim.** *"Fully air-gappable. Every feature works without internet access (Enterprise includes offline NVD feeds)"* was false in two ways, and both are corrected:

- **The absolute form.** A **default** scan attempts NVD egress unless `NSAUDITOR_OFFLINE_ONLY=1` is set. The claim is now *"Air-gappable, once configured for it"*, with the qualifier stated rather than implied: scanning, analysis, license verification and evidence-pack generation all run with no outbound network access, and the only other outbound paths — AI enrichment and the GRC push — are opt-in and off by default.
- **"Enterprise includes offline NVD feeds."** **Withdrawn** — no feed data is delivered with the product and no pipeline produces a bundle. What Enterprise adds is the offline *query* path: CVE lookups served from a local NVD store, emitting an explicit coverage gap rather than a silent clean when the store cannot answer. Populating that store is the operator's.

**New guard.** `tests/capability_claim_honesty.test.mjs` fails the build both if the absolute claim returns **and** if the honest qualifier is deleted — because withdrawing an overclaim by deletion trades one inaccuracy for another. Each withdrawn pattern carries a hand-written probe it must match, so the pattern list cannot be dead and green at the same time. Mutation-proven before landing.

On the Enterprise side the same sweep found **five wrong rendered runtime strings** — coverage-gap rationales that render verbatim into the assessor-facing evidence pack and instructed the reader to run a CLI command that does not exist. See the Enterprise changelog for that detail and the full 22-site table.

Plugin count UNCHANGED at 28; all seven coverage matrices UNCHANGED.

---

## 0.2.32 (2026-07-21) — Paired with EE 0.32.7: cross-framework routing + capability-claim honesty pass

Paired with **Enterprise 0.32.7**, which does two things: the network-scan analysis agents' findings now route in **all seven compliance frameworks** (they previously reached only SOC 2 off the same scan — a host serving cleartext or exposing SMB failed SOC 2 and read clean in HIPAA / NIST / ISO / CIS / PCI / GDPR), and a **capability-claim honesty pass** withdraws several Pro/Enterprise capabilities that were advertised without a shipping implementation. See the Enterprise package for the full detail.

- **CE code change this cycle** (the honesty pass reaches CE too): the tier-capability map (`utils/capabilities.mjs`) drops six flags — `verificationEngine`, `brandedReports`, `usageMetering`, `dockerIsolation` (WITHDRAWN — no implementation) and `zdePolicyEngine`, `enterpriseCTEM` (real cores ship + are claimed in prose; no distinct engine behind the name) — in lockstep with EE and both licensing repos, so `nsauditor-ai license --capabilities` and every minted license now name only capabilities that ship. `resolveCapabilities(tier)` already derives from tier and ignores the JWT capability array, so **issued licenses are unaffected**. The README drops a "verification status" prompt-injection claim and a "Verification Probes" design-pattern entry — the Verification Engine is **WITHDRAWN** as of this cycle (EE 0.32.7), no verification probes ship, and every finding is emitted `UNVERIFIED`.
- Plugin count UNCHANGED at 28; all seven coverage matrices UNCHANGED (Enterprise 0.32.7 is matrix-neutral — every finding routes to already-covered controls). Paired **EE 0.32.7** + agent-skill 0.2.30 (peer `nsauditor-ai >=0.2.8` unchanged).

## 0.2.31 (2026-07-19) — Paired bump for EE 0.32.6 (network-scan false-negative closures)

**No CE code change this cycle** — a paired content/version bump for the EE 0.32.6 trio. Enterprise 0.32.6 is a **matrix-neutral** false-negative-hardening release on the EE analysis-agent (network-scan) path: **cleartext transport** is now flagged where before only weak-TLS-where-TLS-exists was — a conditional inversion in the crypto agent (a service that should be encrypted but offers no TLS at all used to read clean) → **SOC 2 CC6.7**; **SMB-alone** exposure is now its own **HIGH** finding rather than being silenced by an `SMB && RDP` conjunction — a severity-inverted conjunction in the exposure agent (SMB without RDP is the higher-risk case) → **CC6.6**; and **WinRM 5985/5986 · Elasticsearch 9300 · MSRPC 135 · a new aggregate open-port-count rule** are new exposure signals → **CC6.6**. Routed SOC 2-first with drift-detector coverage; **SOC 2 routing only this cycle — the cross-framework mappings (HIPAA §164.312(e)(1) · CIS 4.x · NIST PR.*) are deferred**. No new plugins, plugin count UNCHANGED at 28, all seven coverage matrices unchanged. See the EE package for the full detail. Paired **EE 0.32.6** + agent-skill 0.2.29.

## 0.2.30 (2026-07-18) — Marketplace registration in CLI help; paired with EE 0.32.5 report-quality release

- **AWS Marketplace license registration surfaced in the CLI.** `--help` and `nsauditor-ai license --status` now name the registration step, so a Marketplace buyer can complete fulfilment without leaving the terminal.
- Paired with **EE 0.32.5** — matrix-neutral report-quality + routing-integrity release: API Gateway mapping repair (routing was never broken; the defect was stale auditor-facing prose), six rationale rewrites, `renderJSON` no longer shipping raw routing regexes, a CI/CD AccessDenied false-negative closed fail-closed, and three mutation-proven compliance-guard hardenings. Plugin count UNCHANGED at 28; all seven coverage matrices UNCHANGED.

## 0.2.29 (2026-07-13) — Paired bump for EE 0.32.4 (RDS false-negative depth pass, part 2)

**No CE code change this cycle** — a paired content/version bump for the EE 0.32.4 trio. Enterprise 0.32.4 is a **matrix-neutral** RDS false-negative-and-report-quality depth pass on plugin 1140: **RDS Proxy client↔proxy TLS** (a proxy with `RequireTLS` off accepts cleartext client connections — a transit leg distinct from the DB-engine SSL parameter — now a HIGH finding, fail-closed on false-or-absent), a new **retained / cross-region-replicated automated-backup at-rest surface** (an unencrypted automated backup that survives instance/cluster deletion, invisible to the live-resource and snapshot scans, is now caught), the **Aurora cluster-member double-audit closure** (a provisioned Aurora cluster's members no longer double-report the cluster-scoped SSL / Multi-AZ settings as instance-level false positives), and a **cross-framework report-quality leak closure** (a renderer backstop strips foreign framework control-ids out of the violation prose that renders into every framework report). No new plugins, all seven coverage matrices unchanged. See **[CHANGELOG.md](./CHANGELOG.md)** and the EE package for the full history. Paired **EE 0.32.4** + agent-skill 0.2.27.

---

## 0.2.28 (2026-07-12) — GRC-push startup preflight (CE code change) + paired bump for EE 0.32.3 (RDS cluster-level SSL enforcement)

**CE code change this cycle:** the CLI now runs a **GRC-push configuration preflight** at scan startup. When a scan requests a compliance framework and `COMPLIANCE_GRC_PROVIDER` is set, `preflightGrcConfig(process.env)` validates the provider / token / control-map **before** the scan runs, so a misconfiguration fails **fast** with a clear message instead of only surfacing at push time after a full multi-region scan — a real per-org UX fix for MSP/MSSP operators pointing `--env clientX.env` at many client tenants. Framework-less recon scans are unaffected (the preflight is gated to scan + framework + provider). GRC push remains a CLI-only surface (not reachable via the MCP `scan_cloud` tool), by design.

**Paired with EE 0.32.3** — a **matrix-neutral** RDS false-negative depth pass: plugin 1140 now audits **cluster-level SSL enforcement** (closing a cleartext false-negative on instance-less Aurora Serverless v1 clusters, whose cluster parameter group was never checked) and applies **staged-parameter (`ParameterApplyStatus`) discipline** so a set-but-not-yet-applied `rds.force_ssl` / `pgaudit` is no longer affirmed as effective. No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED (the new cluster findings route to existing transit-encryption controls via a titlePattern-only anchor edit). Paired **EE 0.32.3** + **agent-skill 0.2.26**.

---

## 0.2.27 (2026-07-10) — Paired content bump for EE 0.32.2 (GRC connector trio complete — Secureframe + cross-framework report-quality leak closure)

Paired version bump for the EE 0.32.2 trio — no CE code change this cycle. EE 0.32.2 is a **matrix-neutral** release with two legs: (1) a new **Secureframe** GRC push connector completes the Vanta · Drata · Secureframe trio at the same early-access opt-in shape (records model — NSAuditor pushes structured control records to a workspace evidence collection and your Secureframe rules evaluate them; outbound, single-workspace, opt-in; API shape published-assumed, live-tenant validation deferred); and (2) the **cross-framework foreign-token leak** in the Enterprise compliance rationales is closed — an internal `Inherits from soc2.json CC6.1` note, bare foreign control-ids, cross-framework routing-maps, and a `real-engine verified ==` QA-note no longer leak a foreign framework's name into a HIPAA / PCI / ISO / NIST / CIS / GDPR Report on Compliance (~300 rationales across all seven frameworks, pure-deletion + class-level guard, routing byte-neutral). No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED. Paired **EE 0.32.2** + **agent-skill 0.2.25**.

---

## 0.2.26 (2026-07-09) — Paired content bump for EE 0.32.1 (compliance report-quality hygiene + deeper positive-substrate curation + GRC-connector DRY refactor)

Paired version bump for the EE 0.32.1 trio — no CE code change this cycle. EE 0.32.1 is a matrix-neutral patch: it cleans internal engineering markers (`[[wiki-links]]`, `EE-RT` work-codes, reviewer-codes, `Rn-SEVERITY` review-round IDs) out of the "Why this violates" rationales that render into every Report on Compliance across all seven frameworks (~900 rationales), fixes a KMS-parse-failure rationale that leaked a reviewer-code + a foreign-framework token into all seven reports, opts more Azure + deeper-AWS PASS-tier findings into the display-only positive-substrate RoC view, and collapses the Vanta + Drata push loops into a shared `_runPushBatch`. No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED. Paired **EE 0.32.1** + **agent-skill 0.2.24**.

---

## 0.2.25 (2026-07-07) — Paired content bump for EE 0.32.0 (Enterprise GRC push activation — Vanta + Drata)

Paired content bump — **no CE engine/CLI/MCP change this cycle**. The README "What's New" is trimmed to a concise headline + CHANGELOG pointer, and a new **GRC Connectors (Vanta & Drata)** section documents the Enterprise scan-time GRC push (opt-in via `COMPLIANCE_GRC_PROVIDER`, ZDE-redaction-gated, per-platform status + honest-status callout). **EE 0.32.0** ships the headline: the Vanta push connector is now wired for scan-time activation and a new Drata connector (Custom Connections) ships alongside it, plus the T1/T2 AWS positive-substrate curation (60 PASS-tier findings; display-only, non-flipping, count-neutral). Live validation against production Vanta/Drata tenants is in progress — early-access, single-workspace, not a multi-tenant sync. **No new plugins (still 28), all seven coverage matrices UNCHANGED.** Paired **EE 0.32.0** + **agent-skill 0.2.23** (peer `nsauditor-ai >=0.2.8` unchanged).

## 0.2.24 (2026-07-05) — Multi-cloud scope-integrity: `--host aws,gcp,azure` / `--host-file` CLOUD_PROVIDER reconcile (false-clean fix) + manifest skip-status

Closes a **false-clean** in the multi-cloud one-liner: `--host aws,gcp,azure` (and a `--host-file` of cloud sentinels) under a stale or tool-implied `CLOUD_PROVIDER` silently skipped the un-covered cloud legs and reported them **"audited-clean" over zero API calls**. CE-side, matrix-neutral, TDD'd + externally reviewed across two rounds (Mythos 🟢 SHIP-CLEAR on both commits).

- **Move 2.7 — `resolveScanEnv` CSV/host-file reconcile (`utils/env_loader.mjs`):** the reconcile previously fired only for a SINGLE sentinel host, so the CSV multi-host form never matched. It now derives the distinct cloud legs from a `--host` string (single **or** CSV) **and** a `--host-file` resolved host list, and either **fail-fasts** (an operator-pinned `CLOUD_PROVIDER` that misses any leg → a hard error, not a silent skip) or **implies the union** of the legs. Throw-vs-imply keys on operator-pinned (captured *before* the `--aws-profile` implication), so the reasonable `--aws-profile prod --host aws,gcp,azure` flow union-merges instead of wrongly throwing. All three panel-found reachability paths closed (stale `.env`, `--aws-profile` self-poison, `--host-file` with `host=undefined`). `sentinelLegs` gives the `--host-file` source precedence over `--host` (mirrors the CLI's host-file-XOR-host dispatch — no over-widening, no false-positive throw). Help text corrected to match.
- **Move 2.8 (cheap half) — manifest skip-status (`plugin_manager.mjs`):** both classifiers now map a gate-skip envelope `{up:false, skipped:true, …}` to status `'skipped'` (only when nothing ran + no timeout/error — timeout/error still win, a skip+real-run mix stays `'ran'`), so a self-skipped cloud drops out of `auditedProviders` → the pre-existing anti-false-clean note surfaces `audited:false` instead of a bare "audited, 0 findings".
- TDD throughout (RED→GREEN, mutation-proven guards + an argv-level `--host-file` end-to-end test); regression **1198 / 1197 pass / 1** pre-existing license-env baseline; no framework/plugin change. Paired **EE 0.31.10** (the in-tree GCP scope-integrity gate for 1024/1025 + T4 positive-substrate) + agent-skill 0.2.22 (peer `>=0.2.8` unchanged). Deferred residuals (`--host <path>` implicit host-file, the strict-gate skip envelope across 5 plugins, the up-front-parse TOCTOU) tracked for the next cycle.

---

## 0.2.23 (2026-07-03) — Operator bug-fix cycle: network-host cloud-scope integrity (BUG2b) + AI-conclusion robustness (BUG1) + bail-message (BUG2a)

A **real Community-Edition fix cycle** (not a paired no-op) addressing three operator-reported bugs from a live test against the test-infra + a router host (`tasks/BUG_REPORT.md` in the paired EE repo). Each fix was TDD'd and externally reviewed across multiple rounds (Mythos: CHANGES REQUESTED → fold → 🟢 PASS) with fable-5 adversarial-review workflows.

- **BUG2b — cloud-scan scope integrity (was MEDIUM-HIGH):** cloud auditor plugins ran during a `--host 192.168.1.1` **network** scan (they self-gated only on `CLOUD_PROVIDER` + credentials in the environment, ignoring the host). New operator-confirmed contract: a cloud auditor runs **if and only if** the host is its own cloud sentinel (`aws`/`gcp`/`azure`) — `--host` is the sole cloud-intent signal; credentials are a capability, never intent; there is no escape hatch. `plugin_manager.run()` now excludes every `cloudProvider`-tagged plugin whose provider ≠ the host's sentinel (a network host strips all cloud plugins; `--host gcp --plugins 1020` strips the foreign AWS auditor), for the implicit `all` **and** an explicit `--plugins` selection, across **every** dispatch route — `run` / `runByName` / `runCloud` / the MCP `probe_service` single-plugin tool. Excluded plugins emit a `skipped` manifest entry (machine-visible), `opts.hostKind` is threaded as a defense-in-depth signal, `findingsCount` now rolls in cloud findings (was service-level only → a false-clean cloud-scan history), and the CLI `--help` documents the network-host inverse.
- **BUG1 — AI-conclusion robustness:** the AI conclusion aborted on cloud-scale payloads (a fixed 120s AbortController). The timeout now **scales with payload size** (120s floor → 600s ceiling; an explicit `NSA_AI_TIMEOUT_MS` wins and is also applied as the SDK request timeout, with `maxRetries: 0` so the abort can't race SDK-internal retries); on failure the pipeline writes a **visible** `scan_response_ai.txt` stub naming the error + the `NSA_AI_TIMEOUT_MS` remedy (was fail-quiet — only a JSON error file + a scrolled-away `console.error`); and a one-line end-of-scan AI status is printed.
- **BUG2a:** the AI bail message no longer prints "AI_ENABLED=false" when AI is enabled and the API **key** failed to resolve — it names the provider env var (e.g. `ANTHROPIC_API_KEY`).

Also hardened during review: the MCP `probe_service` route (M-1) and a follow-up SSRF fold (M1-SSRF — a network plugin is rejected on a cloud-sentinel host, so the sentinel whitelist can't reopen the SSRF boundary). Full CE suite **1175 / 1174 pass / 1 fail** (the 1 = a pre-existing environment-dependent license-tier test). Paired **EE 0.31.9** + agent-skill 0.2.21. **EE 0.31.9 requires CE 0.2.8+** — the cloud-scope fix is CE-side and works with any installed EE.

---

## 0.2.22 (2026-07-01) — Paired content bump for EE 0.31.8 (GAP-1 positive-substrate polish: framework-aware PCI Req 10.5.1 caveat restoration + SOC 2 GRC-push hygiene)

No CE engine behavior change — detection and compliance routing live in the Enterprise engine; this is a paired content bump (README + this changelog). EE 0.31.8 restores per-framework precision to the 0.31.7 positive-substrate caveat: the RDS audit-log-retention substrate finding routes to both PCI DSS 10.5.1 and (via the inheritance anchor) SOC 2 CC7.2, and now carries a per-framework caveat override so the PCI report restores the `Req 10.5.1` citation while SOC 2 keeps the neutral base (no PCI leak). It also hardens the mechanism (framework-neutral category so no `pci` machine substring rides the SOC 2 renderJSON → GRC-connector push, empty-string-safe caveat selection, genuine renderJSON GRC-channel tests). **No new framework, no new plugins (still 28), all seven coverage matrices UNCHANGED.** Paired **EE 0.31.8** + agent-skill 0.2.20. **EE 0.31.8 requires CE 0.2.8+.**

---

## 0.2.21 (2026-06-29) — Paired content bump for EE 0.31.7 (RDS audit-log no-false-clean (generation + retention) + opt-in positive-substrate RoC surfacing)

No CE engine behavior change — detection and compliance routing live in the Enterprise engine; this is a paired content bump (README + this changelog). EE 0.31.7 closes the *zero-audit-log* false-clean: a database producing no audit logs (CloudWatch exports off, or PostgreSQL pgAudit disabled/misconfigured) now fails closed against every framework's audit-log-**generation** control (SOC 2 CC7.2 · HIPAA §164.312(b) · PCI 10.2.1 · CIS 8.2 + 8.5 · NIST PR.PS-04 · ISO A.8.15, + NIST DE.CM-09 for pgAudit) — not the retention controls. It also adds a conservative PCI DSS 10.5.1 ≥12-month retention substrate and surfaces opt-in positive-substrate evidence per-control in the RoC. **No new framework, no new plugins (still 28), all seven coverage matrices UNCHANGED.** Paired **EE 0.31.7** + agent-skill 0.2.19. **EE 0.31.7 requires CE 0.2.8+.**

---

## 0.2.20 (2026-06-27) — Paired content bump for EE 0.31.6 (RDS enumeration-truncation no-false-clean class CLOSED + audit-log retention routing-depth sweep; CIS matrix 17/22/114 → 17/23/113)

No CE engine behavior change — detection and compliance routing live in the Enterprise engine; this is a paired content bump (README + this changelog). EE 0.31.6 closes the RDS *enumeration-truncation* silent-false-clean class across all four plugin-1140 enumerators (snapshots, live DB/cluster lists, audit-log groups now fail closed on page-cap truncation), registers the RDS auditor in the compliance-engine drift detector, and maps RDS audit-log retention to every framework's retention control — flipping **CIS Controls v8 Safeguard 8.10 "Retain Audit Logs" OOS → partial** (CIS matrix **17/22/114 → 17/23/113**; IG1 cyber-insurance baseline UNCHANGED at 23/56). The other six coverage matrices are UNCHANGED; plugin count UNCHANGED at 28. Paired **EE 0.31.6** + agent-skill 0.2.18. **EE 0.31.6 requires CE 0.2.8+.**

---

## 0.2.19 (2026-06-26) — Paired content bump for EE 0.31.5 (RDS Multi-AZ DB cluster REAL snapshot detection + at-rest snapshot routing fleet sweep)

A paired content bump — no CE engine behavior change. The Enterprise engine promotes a non-Aurora RDS Multi-AZ DB cluster snapshot to real detection (public `restore=all` CRITICAL, cross-account / unencrypted HIGH) and closes a cross-framework **single-framework snapshot false-clean** (an unencrypted snapshot now routes to the at-rest control in **all seven** frameworks; a public/cross-account share also routes to access-control — SOC 2 CC6.1 + the Required HIPAA §164.312(a)(1)). **No new framework, no new plugins (still 28), no coverage-matrix changes.** Paired with EE 0.31.5 + agent-skill 0.2.17. **EE 0.31.5 requires CE 0.2.8+.**

## 0.2.18 (2026-06-25) — clearer sentinel-host auto-scope skip message (multi-cloud)

The per-host auto-scope log line no longer implies other clouds are dropped. On a multi-cloud run (`--host aws,gcp,azure`) the AWS pass printed `skipping 35 non-aws plugin(s) (other clouds + non-cloud)` — misleading, because Azure/GCP **are** scanned, just on their own pass. Now reads: `skipping 35 non-aws plugin(s) not applicable to this host (other-cloud plugins run on their own --host pass; non-cloud plugins need a network host/CIDR)`. The `--host` `--help` auto-scope note is reworded to match. Message-only change (no behavior change); CLI-only (CE). Paired EE 0.31.4 + agent-skill 0.2.16.

## 0.2.17 (2026-06-25) — `--host` multi-cloud comma list + clearer help (CLI usability fix)

`--host aws,gcp,azure` now scans **one or more clouds in a single run** (comma-separated; `--host aws` for one cloud). Previously a comma list was treated as a single bogus hostname and rejected by the SSRF guard (`getaddrinfo ENOTFOUND aws,gcp,azure`) — there was no way to audit multiple clouds in one command. `parseHostArg` now splits a comma list and parses each token, so cloud sentinels, CIDRs, ranges, and plain hosts all compose (e.g. `aws,10.0.0.0/30`); the existing multi-host loop scans each. The `--host` `--help` now documents the comma form, shows a `--host aws,gcp,azure` example, and warns that the `aws|gcp|azure` (pipe) form is *notation* — a shell treats `|` as a pipe. **CLI-only change (CE)**; EE 0.31.4 unaffected (peer `nsauditor-ai >=0.2.8` unchanged). TDD: 5 new `parseHostArg` comma tests (RED→GREEN); host_iterator suite 29/29. Paired EE 0.31.4 + agent-skill 0.2.16.

## 0.2.16 (2026-06-25) — `--compliance` --help docs for EE 0.31.4 (cloud-scan presentation false-clean fix + `--compliance all`)

The CE `--help` for `--compliance` now documents **`all`** (= all seven frameworks), the seven valid stems + aliases (`nist`/`pci`/`iso`/`cis`), and the new **fail-fast on an unknown token** behavior — plus a copy-pasteable `--compliance all` example (the full-cloud-audit invocation). Paired content bump for the Enterprise **"Cloud-scan presentation false-clean fix + `--compliance all` / fail-fast validation"** cycle: a `--host aws|azure|gcp` scan with real findings no longer surfaces the network concluder's *"Host is UP — No open services detected"* over real misconfigurations (the conclusion is rewritten in the Enterprise engine, before the tier gate), and a plugin that times out/errors routes to **coverage UNVERIFIED** instead of an affirmative clean verdict. **No CE engine behavior change beyond the `--help` text** (the detection + conclusion-rewrite live in the Enterprise engine). **No new framework, no new plugins (still 28), no coverage-matrix changes.** Paired with EE 0.31.4 + agent-skill 0.2.16. **EE 0.31.4 requires CE 0.2.8+.**

## 0.2.15 (2026-06-24) — Paired content bump for EE 0.31.3 (Enumeration-failure fleet sweep + Aurora DB-cluster snapshot dimension)

Paired content bump (no CE engine behavior change). EE 0.31.3 is a false-negative hardening patch: it closes a fleet-wide class of **enumeration-failure** false-cleans across **12 AWS plugins** — a scanner that cannot enumerate a resource population now fails **CLOSED** with a routed evidence-gap instead of reading CLEAN (covering the uncaught-escape, in-region-catch, and AccessDenied-arm variants) — and adds the Aurora **DB-cluster snapshot** dimension to plugin 1140 (the cluster snapshot surface instance-level scans never see — a public `restore=all` cluster snapshot is CRITICAL, an unencrypted one HIGH), with a Multi-AZ DB cluster fail-close. **No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED** (titlePattern-only anchor loosening). The CE-side `scan_cloud` description (which already names all seven frameworks) is unchanged; this is a README/version content bump for marketing lockstep. Paired with EE 0.31.3 + agent-skill 0.2.15. **EE 0.31.3 requires CE 0.2.8+.**

## 0.2.14 (2026-06-22) — Paired content bump for EE 0.31.2 (At-rest → ISO A.8.24 fleet sweep + cross-cloud KEY-CUSTODY-HOME doctrine + SOC 2 file-lock fix)

Paired content bump (no CE engine behavior change). EE 0.31.2 is a compliance-mapping depth + cross-cloud routing-doctrine release: it completes **every AWS at-rest-encryption source** (RDS · S3 · EC2/EBS · SQS/SNS · ElastiCache) to the canonical 7-control at-rest set {SOC 2 C1.1 / HIPAA 164.312(a)(2)(iv) / NIST PR.DS-01 / PCI 3.5.1 / ISO A.8.24 / CIS 3.11 / GDPR Art.32(1)(a)}, fixes the DynamoDB + EC2-indeterminate class-O false-cleans (an unverifiable/unclassifiable encryption posture now fails-close instead of reading CLEAN), and establishes the **cross-cloud KEY-CUSTODY-HOME doctrine** — a provider-managed key on an always-encrypted service routes to {SOC 2 C1.1 (GCP CC6.1) / HIPAA / ISO A.8.24} (key management), not the encryption-presence set, closing a live PCI 3.5.1 + GDPR Art.32(1)(a) over-claim on always-encrypted Azure storage. It also fixes a SOC 2 "no silent data loss" mutual-exclusion bug in the Enterprise-side suppression/WORM file lock. **No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED.** The CE-side `scan_cloud` description (which already names all seven frameworks) is unchanged; this is a README/version content bump for marketing lockstep. Paired with EE 0.31.2 + agent-skill 0.2.14. **EE 0.31.2 requires CE 0.2.8+.**

## 0.2.13 (2026-06-21) — Paired content bump for EE 0.30.1 (AWS RDS + API Gateway false-negative depth pass + AXIS_MAP graduation)

Paired content bump (no CE engine behavior change). EE 0.30.1 is a detection-depth + mapping-correctness patch closing the last two AWS sources' silent false-cleans: **RDS (1140)** gains a snapshot-sharing dimension (a `restore=all` shared snapshot is CRITICAL public exposure even when encrypted) + a `DescribeDBInstances` evidence-gap + 57 class-O routing anchors; **API Gateway (1050)** closes its WAF deep-audit gap arm (6 evidence-gaps now fail-close the WAF native set == the positives) + unknown-auth + WebSocket-skip + deleted-WebACL + unencrypted-cache routing. Both graduate `KNOWN_UNCOVERED → AXIS_MAP`, so every AWS source now has a dedicated false-negative pass. Cross-framework parity folds route the API Gateway resource-policy public-grant to **PCI 7.2.1 + GDPR Art.32(1)(b)**, the deleted-WebACL to **PCI 6.4.1 / ISO A.8.21**, and the unencrypted cache to **ISO A.8.24**. **No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED.** The CE-side `scan_cloud` description (which already names all seven frameworks) is unchanged; this is a README/version content bump for marketing lockstep. Paired with EE 0.30.1 + agent-skill 0.2.13. **EE 0.30.1 requires CE 0.2.8+.**

## 0.2.12 (2026-06-18) — Paired content bump for EE 0.30.0 (AWS + Azure false-negative depth-pass + cross-source compliance-mapping parity)

Paired content bump (no CE engine behavior change). EE 0.30.0 is a detection-depth + mapping-correctness release: it closes a wave of cloud-misconfiguration false-negatives across AWS (S3 access-point public-exposure · resource-policy effective-exposure on Lambda/DynamoDB/SQS-SNS/VPC-endpoints/Secrets/API-Gateway · EC2-SG public-vs-private-CIDR + split-range · KMS effective-decrypt + cross-account key-policy · IAM ListUsers truncation) and Azure (storage/NSG/Key-Vault/cloud-scanner class-O fail-opens), then makes the compliance verdict consistent across all seven frameworks (architecturally-identical confidentiality / least-privilege exposures route to the same controls — incl. a public application entry-point now on NIST CSF **PR.AA-05**). **No new framework, plugin count UNCHANGED at 28, all seven coverage matrices UNCHANGED.** The CE-side `scan_cloud` description (which already names all seven frameworks) is unchanged; this is a README/version content bump for marketing lockstep. Paired with EE 0.30.0 + agent-skill 0.2.12. **EE 0.30.0 requires CE 0.2.8+.**

## 0.2.11 (2026-06-12) — Paired content bump for EE 0.20.0 (GDPR Article 32 — the 7th compliance framework)

> **Published 2026-06-12 — live on npm.**

Paired content bump (no engine behavior change). EE 0.20.0 adds the **seventh compliance framework**: GDPR **Article 32 (security-of-processing) infrastructure substrate** — mapped against Regulation (EU) 2016/679, an 11-unit sub-measure matrix (4 covered / 5 partial / 2 OOS) — explicitly **GDPR Article 32 infrastructure substrate ONLY, NOT GDPR compliance** (Art. 32 is the only article an infrastructure scanner can substrate-evidence; the rest of GDPR's 99 articles are OOS-by-design). On the CE side: the `scan_cloud` tool description now **lists GDPR Article 32 (security-of-processing substrate)** alongside the existing six frameworks, so Desktop agents surface it; the paired **agent-skill 0.2.11** teaches the 7th framework (scope doctrine, four-factor proportionality, sub-measure discipline, Art. 83(4) lower fine tier). Plugin count UNCHANGED at 28; the six existing coverage matrices UNCHANGED. Paired with EE 0.20.0 + agent-skill 0.2.11.

## 0.2.10 (2026-06-11) — MCP affordance II: actionable-finding visibility (category rollup) + `get_findings` drill-down (paired with EE 0.19.4 + agent-skill 0.2.10)

A **real Community Edition feature** that closes the MEDIUM-invisibility false-clean surfaced by the EE 0.19.4 Claude Desktop validation: the `scan_cloud` summary itemized only CRITICAL/HIGH + evidence-gaps, so actionable MEDIUM/LOW findings (e.g. 4 live SQS/SNS no-alarm MEDIUMs) were count-only and a Desktop agent narrated "the alarm dimension came back clean" while they fired.

- **Category rollup** (`utils/cloud_finding_summary.mjs`): the `scan_cloud` summary now rolls up MEDIUM + LOW findings per provider by `details.category`, count-descending (e.g. `MEDIUM (8) sqs-age-alarm-missing ×2 · sns-failure-alarm-missing ×2 · …`). LOW is counts-only; gap-marked findings stay in the `evidenceGaps` channel (no double-count); a per-plugin `uncategorized(<id>)` fallback keeps the rollup actionable for category-less plugins. No-silent-cap — the line *compacts*, it never *caps*.
- **`get_findings` (NEW MCP tool, Enterprise-gated):** drills the MOST RECENT scan's per-provider cache — filter by provider/plugin/severity/category, paginate (`cursor`/`limit`, server-capped at 20 + disclosed), and get the FULL untruncated finding text. The cache is per-provider (one slot each, last-writer-wins), per-session (cleared on server restart), keyed by a monotonic `scanId` the `scan_cloud` summary footer carries. The Enterprise dispatch gate covers `get_findings` BEFORE any cache read — a CE/Pro caller gets the same 🔒 denial as `scan_cloud`, never cached Enterprise findings.
- **Collector fixes:** the evidence-gap companion now joins ALL actionable clauses (not just the first); `describeFinding` truncates on a word boundary (the full text is reachable via `get_findings`); evidence-gaps carry a `gapKind` (`walkthrough-required` vs `couldnt-read`, fail-close default). The `scan_cloud` description now steers agents to prefer it over raw cloud-provider APIs/MCPs.

Each change TDD'd (RED→GREEN) + reviewed; a committed integration test guards that the rollup line, its `get_findings` suffix, and the `scanId` footer compose in a single render. Paired with **EE 0.19.4** (unchanged — peer `nsauditor-ai >=0.2.8` already satisfied) + **agent-skill 0.2.10** (documents `get_findings`).

## 0.2.9 (2026-06-11) — Paired-release pin for EE 0.19.4 (Routing-Integrity Hardening)

Paired no-op bump (no Community Edition code change; README-refresh only). Enterprise 0.19.4 closes the routing-integrity false-clean class — a real finding (or a visible evidence-gap) that mapped to **zero** compliance controls while the verdict stayed green: a generic build-time routing guard (a complete-partition `nativeFrameworks` allowlist that fails the build on any marked-but-unrouted gap) + GuardDuty (1200) dedupe/class-O routing + a single-source `MULTI_REGION_GAP_PREFIX` routing prefix; a deferred-scope **unmark** across 8 plugins (a capability boundary is not an evidence-gap, so it no longer pollutes the MCP "unverified" list); the 1160 AWS-default VPC-endpoint full-access policy down-rated CRITICAL→MEDIUM with its 3 policy-gap emissions now routed (SOC 2 CC6.6 / HIPAA 164.312(a)(1) + cross-framework PCI 1.4.1 / ISO A.8.22 / CIS 12.2); and 1150 SQS/SNS alarm-independence (alarm posture is now classified even under a `Get*Attributes` deny, and all four `alarm-coverage-unverifiable` causes fail-close soc2{A1.2,CC7.2}+hipaa{164.312(b)}). **PCI DSS coverage matrix shifts 20/8/39 → 19/9/39** (Req 7.2.2 covered→partial — access-by-job-classification is process/HR-gated, a QSA-detectable overclaim — backed by 1030 over-privilege mapping); plugin count UNCHANGED at 28; the other five matrices UNCHANGED. No change to the MCP `scan_cloud` surface or schemas this CE exposes. Paired with EE 0.19.4 + agent-skill 0.2.9.

## 0.2.8 (2026-06-09) — MCP affordance: scan_cloud routing description + actionable gap-list visibility (paired with EE 0.19.3)

A **real Community Edition code change** (the first since 0.2.5), surfaced by the EE 0.19.2 Claude Desktop validation:

- **`scan_cloud` description is now a routing surface** (`mcp/mcp_server.mjs`): it enumerates the real per-service coverage (AWS S3 / IAM / KMS / CloudTrail / CodePipeline-CodeBuild SoD / Lambda / API GW / DynamoDB / RDS / SQS-SNS / Secrets / Backup / VPC endpoints / SG perimeter / ElastiCache / SES / GuardDuty; Azure Key Vault / Storage / NSG / RBAC; GCP firewall / storage / impersonation) plus the 6 compliance frameworks, and directs agents to use the tool for service-specific audit asks. Previously a service-named ask (e.g. "audit my CodePipeline approvals") was not routed to the scanner at all. `TOOLS` is exported for direct testing; 7 pin tests.
- **Badge-coherent, actionable gap lines** (`utils/cloud_finding_summary.mjs`): `describeFinding(x, {prefer})` classifies issue clauses (gap / substrate-PASS / actionable). The CRIT/HIGH findings list leads actionable-first; the `[⚠ EVIDENCE GAP]` list leads GAP-first and carries the first actionable clause as an `· actionable:` companion — a mixed rollup (e.g. a Key Vault over-privilege grant buried behind a key-enumeration gap clause) is no longer invisible via MCP. The new exported `GAP_CLAUSE_RE` is an exact source mirror of the EE evidence-gap anchor, **cross-repo drift-pinned by an EE meta-test**.
- **Review folds (cross-cutting pre-publish batch review):** the internal `EE-RT.x.y <token>:` compliance-routing tag is stripped at the presentation layer (it consumed up to 47 chars of each gap line's 160-char budget, cutting the remediation tail); the actionable companion is computed for all severities and deduped post-cap only when the finding's CRIT/HIGH list entry actually survived eviction; substrate-PASS clauses never lead a line while an alternative exists.

Paired with **EE 0.19.3** ("MCP affordance + class-O truncation sweep" — see the EE changelog) + agent-skill 0.2.8. EE 0.19.3 sets its peer floor to `nsauditor-ai >=0.2.8`.

## 0.2.7 (2026-06-08) — Paired-release pin for EE 0.19.2 (Confirmed false-negative tail)

Paired no-op bump (no Community Edition code change). Enterprise 0.19.2 closes six more gauntlet-confirmed Tier-B false-negatives across the Pro/Enterprise cloud auditors, each TDD'd + independently adversarially reviewed: **1222** Azure Key Vault legacy access-policy per-verb breadth (2-verb decrypt+unwrapKey envelope-decryption grant) + 2 surfaced titlePattern anchor-drifts + drift-detector closure; **1021** GCP broad-but-not-full public firewall ranges → HIGH (RFC1918 discounted); **1070** AWS KMS PendingDeletion keys now policy-audited (reversible deletion); **1100** CodePipeline sticky approval-latch (each prod stage needs its own gate); **1024** GCP Storage bucket-enumeration truncation evidence-gap (class-O); **1040** CloudTrail data-events read-coverage caveat (WriteOnly drops S3 GetObject). Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED at the count level. Paired with EE 0.19.2 + agent-skill 0.2.7.

## 0.2.6 (2026-06-08) — Paired-release pin for EE 0.19.1 (Confirmed false-negative batch)

Paired no-op bump (no Community Edition code change). Enterprise 0.19.1 closes seven gauntlet-confirmed Tier-B false-negatives across the Pro/Enterprise cloud auditors, each TDD'd (RED→GREEN) and independently adversarially reviewed with every confirmed review finding folded the same session: **1030** AWS IAM — prefix-glob privesc actions (`iam:Create*`/`iam:Put*`/`sts:Assume*`) now match the shadow-admin set + the access-key `Status`-casing dead-code is revived; **1150** AWS SQS/SNS — a wildcard-Principal SQS queue policy is now audited (was SNS-only) + glob-aware sensitive actions + wildcard-ARN resource scoping; **1130** AWS Backup — the air-gapped KMS key-policy verifier catches `kms:CreateGrant`/`kms:GenerateDataKey`; **1120** AWS S3 — versioned-bucket noncurrent-version disposal via a read-only `GetBucketVersioning` fetch; **1080** AWS Lambda — the bare `provided` (AL1) runtime + a no-more-allowlist-fail-open runtime check (unknown runtimes emit a routed currency evidence-gap); **1025** GCP IAM — `getOpenIdToken` + `workloadIdentityPoolProviders.create` admin-equivalence parity; **1160** AWS VPC endpoints — sensitive-action matching by service namespace. Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED at the count level (additive class-O anchors on already-covered controls). Paired with EE 0.19.1 + agent-skill 0.2.6.

## 0.2.5 (2026-06-07) — Paired-release pin for EE 0.19.0 (No silent false-clean)

Paired no-op bump (no Community Edition code change). Enterprise 0.19.0 is the largest false-clean-class closure since the framework cycles: an un-scanned cloud region, a denied API call, or a logging-but-not-delivering trail can no longer read CLEAN at EITHER the compliance verdict OR the MCP `scan_cloud` transport. The shared `forEachRegion` (used by all 16 regional AWS plugins) now emits a per-region `region-scan-evidence-gap` LOW + `evidenceGap` finding for every errored or access-denied region — pre-fix such a region was recorded in `scanScope` but emitted ZERO findings, so the findings-only compliance engine and the MCP summary both saw it as CLEAN — and class-O routing fail-closes EXACTLY that source's native attested controls across all six frameworks (additive titlePattern anchors; matrices UNCHANGED at the count level). Four per-plugin swallow→gap retrofits land alongside it: 1150 SQS/SNS region `AccessDenied`, 1022 Azure storage enumeration-error (now distinguishes SDK-absent soft-degrade from a real failure), 1200 GuardDuty `ListDetectors` `AccessDenied` (no longer mis-read as a definitive "GuardDuty NOT ENABLED" HIGH), and 1040 CloudTrail (`LatestDeliveryError` → a trail logging but failing to deliver to S3 is now flagged HIGH). EE 0.19.0 also closes two air-gapped/IAM criticals from the Mythos architecture review (the offline CVE matcher now fails-CLOSED on distro/epoch/build-suffixed package versions like `1.1.1i-1ubuntu` / `1:8.0p1` / `1.2.3+deb11u2`; plugin 1110 keeps HIGH on the AWS-default `…:root` root-delegation KMS key policy) and hardens AI-egress privacy (the AI-enrichment prompt no longer leaks the scan target — public IPv4/IPv6/hostname or MAC/email/AWS-key/Bearer/SNMP-community — to the external LLM, anonymizing every target host to a deterministic `[target-N]` label and routing the block through CE's content-scrubber). Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED at the count level. Paired with EE 0.19.0 + agent-skill 0.2.5.

## 0.2.4 (2026-06-05) — Paired-release pin for EE 0.18.3 (GCP IAM + Azure Key Vault false-negative hardening III)

Paired no-op bump (no Community Edition code change). Enterprise 0.18.3 closes three cloud false-negatives: an Azure Key Vault custom role granting ONLY a narrow data-plane crypto/extraction verb (`decrypt`/`wrap`/`unwrap`/…) is now flagged (plugin 1222); the GCP IAM service-account impersonation BFS now fail-closes on depth-cap truncation instead of reading "zero reachability paths" (plugin 1025 H3); and when the optional `googleapis` IAM Admin SDK is absent, the GCP IAM custom-role / SA-key / impersonation dims now fail-close to compliance-routed evidence-gaps instead of silently vanishing (plugin 1025 M2). Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED at the count level. Paired with EE 0.18.3 + agent-skill 0.2.4.

## 0.2.3 (2026-06-05) — scan_cloud evidence-gap visibility (the collector) — paired with EE 0.18.2 + agent-skill 0.2.3

The MCP `scan_cloud` summary now **surfaces** the no-false-clean evidence-gaps that the Enterprise cloud plugins emit. Previously `utils/cloud_finding_summary.mjs` itemized only CRITICAL/HIGH findings; evidence-gaps (emitted at LOW/INFO with `details.evidenceGap: true`) contributed only to severity counts, so a Desktop/MCP auditor saw a silent "LOW: N" over a surface the scanner could not actually read — a transport-layer false-clean (surfaced by the EE 0.18.1 Desktop validation, where the agent even misdescribed plugin coverage). `summarizeCloudFindings` now collects every finding carrying `details.evidenceGap === true` into a per-provider **`evidenceGaps`** array (severity-agnostic, independent of the CRITICAL/HIGH cap), `renderCloudFindingsMarkdown` adds an "[⚠ EVIDENCE GAP — unverified]" section, and the `scan_cloud` tool description tells the agent to read them as "unverified posture, NOT clean". **Additive** — counts and the CRITICAL/HIGH list are unchanged; existing consumers are unaffected. Paired with **EE 0.18.2** (which retrofits the AWS S3 / Azure / IAM plugins to carry the marker via a new CI producer-contract) + agent-skill 0.2.3.

---

## 0.2.2 (2026-06-05) — Paired docs release for EE 0.18.1 (GCP false-negative hardening II + read-only enforcement) + agent-skill 0.2.2

Paired CE bump (no CE code change). EE 0.18.1 batches five cycles on already-covered controls: **(1) plugin 1021 — split-range firewall full-IPv4 coverage** — a GCP INGRESS rule whose split `sourceRanges` union to the whole IPv4 internet (e.g. `0.0.0.0/1` + `128.0.0.0/1`) now flags as the `0.0.0.0/0` CRITICAL via a conservative full-coverage helper, instead of dodging the exact-string check; **(2) plugin 1025 — IAM impersonation-graph completeness** — the SA-impersonation BFS now fail-closes with a LOW evidence-gap (suppressing the over-confident `GRAPH_CLEAN`) when any input is degraded (per-SA policy denied, custom-roles unavailable, or either list pagination-truncated); **(3) plugin 1024 — default-object-ACL public exposure** — a bucket whose DEFAULT object ACL grants `allUsers`/`allAuthenticatedUsers` (every future object born public) is now detected, with empty/non-array treated as an evidence-gap not a PASS; **(4) fleet-wide read-only enforcement** — a new CI meta-test makes it impossible to ship a mutating cloud API call across all 28 plugins; **(5) read-only credential requirement** — EULA §5.5 + README/SECURITY guidance requiring read-only/least-privilege credentials. **Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED** (SOC 2 + HIPAA + NIST CSF 2.0 + PCI DSS v4.0.1 + ISO 27001:2022 + CIS Controls v8) — substrate-depth false-negative fixes on already-covered controls, NOT new controls.

---

## 0.2.1 (2026-06-03) — Paired docs release for EE 0.18.0 (GCP false-negative hardening) + agent-skill 0.2.1

No CE code change — a docs/paired bump that keeps the npm README current and pins the trio in lockstep with EE 0.18.0. The fixes live entirely in the `@nsasoft/nsauditor-ai-ee` package; CE is bumped so the published README tracks the current Enterprise release.

EE 0.18.0 closes five GCP false-negative CRITICAL/HIGH defects — all substrate-depth fixes on **already-covered controls** (no new controls):

- **GCP evidence-gap routing (plugin 1021)** — an `AccessDenied` GCP firewall / IAM / bucket enumeration now routes into the scan findings (single-owner anchors) and **FAILS** its controls instead of false-CLEANing at the compliance layer.
- **GCP project-IAM public-exposure now actually fires (plugin 1021)** — the project-IAM-public check called `getIamPolicy` on the Compute `ProjectsClient`, which has no IAM methods, so it failed on every live scan (`client.getIamPolicy is not a function`) and never detected a publicly-bound project IAM policy; it now reads the project IAM policy via the correct Resource Manager `ProjectsClient` (the client plugin 1025 already uses), so `allUsers` / `allAuthenticatedUsers` project-level bindings are detected instead of perpetually evidence-gapping. Caught by the new pack + global-install + test-infra smoke gate; live-validated under pure ADC.
- **GCP IAM auditor pure-ADC auth (plugin 1025)** — the `googleapis` IAM-admin client that powers Dim 4–6 (custom-role audit, service-account-key custody, and the impersonation BFS where the K1/K2 fixes live) only set auth for the impersonation / key-file modes; under **pure Application Default Credentials** it had no auth, and — unlike the `@google-cloud` gax clients (storage / resource-manager), which auto-detect ADC — the `googleapis` REST library does **not**, so Dim 4–6 returned `AccessDenied` even for a project owner and never ran live. Fixed with an explicit scoped `GoogleAuth` for the pure-ADC path. Pre-existing; same class as the plugin-1021 wrong-client fix above. Caught by the live Task-12 owner-ADC smoke.
- **Legacy-ACL public-exposure detection (GCP Cloud Storage, plugin 1024)** — a bucket made public via a legacy ACL (`allUsers` / `allAuthenticatedUsers`) while Uniform Bucket-Level Access is disabled was reading CLEAN; the auditor now scans the bucket ACL + a sampled object-ACL surface → CRITICAL / HIGH + evidence-gap (routed to SOC 2 CC6.6 / HIPAA 164.312(a)(1) / CIS v8 3.3).
- **GCP IAM impersonation-BFS completeness (plugin 1025)** — project-scope `roles/iam.serviceAccountKeyAdmin` now fires the project-scope impersonation CRITICAL (a long-lived key = offline impersonation of any service account), and a service account privileged via an admin-equivalent custom role (`iam.serviceAccounts.actAs`…) is now marked admin in the impersonation graph so paths terminating there are detected.

**Live validation (pure owner-ADC, test-infra GCP project).** With the pure-ADC fix in place, the impersonation findings were validated end-to-end against a real project: the project-scope `serviceAccountKeyAdmin` CRITICAL (K1) and a custom-role-`actAs` SA reached over a `tokenCreator` edge (K2) both fired live; Dim 4–6 confirmed running (`accessDeniedByApi: {}`); the plugin-1021 project-IAM read works live (no `getIamPolicy is not a function`); and the no-false-clean invariant held under degraded auth (evidence-gaps, never false-clean). The legacy-public-bucket (1024) and `allUsers` project-binding (1021) **findings** could not be created live because the org enforces `publicAccessPrevention` + `allowedPolicyMemberDomains` and the project owner lacks org-level policy-admin — environmental, not a product gap; those two paths remain unit-test + storage-enumeration-live proven. Fixtures were torn down and the project left clean.

Plugin count UNCHANGED at 28; all six coverage matrices (SOC 2 + HIPAA + NIST CSF 2.0 + PCI DSS v4.0.1 + ISO 27001:2022 + CIS Controls v8) UNCHANGED.

## 0.2.0 (2026-06-01) — `--aws-region` scoping + multi-region fan-out (paired with EE 0.17.0 + agent-skill 0.2.0)

**Minor-version feature release — the `--aws-region` flag + the MCP `scan_cloud` `regions` argument live in CE.**

NEW `--aws-region <one|csv|all>` CLI flag: scopes an AWS audit to a single region, a CSV of regions, or every account-enabled region (`all`). Built on a new canonical AWS-region data module (`utils/aws_regions.mjs`, no SDK dependency), a `RegionIntent` builder + validator (`utils/region_intent.mjs` — an unknown region fails fast for the explicit flag, warns-and-proceeds when derived from `AWS_REGION`; `NSA_AWS_REGION_ALLOW_UNKNOWN=1` bypasses for a brand-new region), threaded into the scan as `opts.awsRegionIntent`.

The MCP `scan_cloud` tool gains a `regions` argument with a **divergent default**: omit it to scan the server-configured `AWS_REGION` (single region) — omitting does **not** fan out; pass `["all"]` explicitly to scan every enabled region (so a Claude Desktop tool-call does not blow its ~60s timeout by default). An implicit-only "incomplete region coverage" advisory is emitted when the region scope is implicit (it maps to no compliance control, so posture is unchanged).

Precedence: `--aws-region` › `AWS_REGION` › single-region default. The per-region fan-out + scoping is executed by the EE regional plugins (see EE 0.17.0). Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED.

## 0.1.98 (2026-05-31) — Paired no-op bump for EE 0.16.7 + agent-skill 0.1.66

No CE code change. Trio-versioning pin for EE 0.16.7 (CloudTrail plugin 1040 multi-region hotfix: per-region client fast-fail timeout + an errored region no longer discards the whole multi-region scan). The fix is in the `@nsasoft/nsauditor-ai-ee` package; CE is bumped to keep the trio in lockstep.

## 0.1.97 (2026-05-31) — Paired no-op bump for EE 0.16.6 + agent-skill 0.1.65

No CE code change. Trio-versioning pin for EE 0.16.6 (CloudTrail soft-budget `min()` regression hotfix + plugin 1110 KMS AWS-managed-key grant-decrypt false-positive fold + compliance-engine PASS-tier-not-a-violation fold). All three fixes are in the `@nsasoft/nsauditor-ai-ee` package; CE is bumped to keep the trio in lockstep.

## 0.1.96 (2026-05-31) — Paired no-op bump for EE 0.16.5 + agent-skill 0.1.64

EE 0.16.5 fixes four compliance-mapping false-cleans (perimeter exposures now route cross-framework to PCI/ISO/NIST; CloudTrail fails-closed on abort; GCP Cloud Storage emits an evidence-gap on enumeration failure; internal review-process markers + repo paths scrubbed from the shipped framework JSONs). These live entirely in EE (`data/compliance/*.json` + plugins 1040/1024) — **no CE code change**. Plugin count UNCHANGED (28); all six coverage matrices UNCHANGED.

## 0.1.95 (2026-05-30) — `scan_cloud` surfaces cloud findings (false-clean fix) — paired with EE 0.16.4 + agent-skill 0.1.63

### Fixed
- **`scan_cloud` now surfaces cloud findings directly from the scan results** (NEW `findingsSummary`: per-provider
  severity counts + the CRITICAL/HIGH list), instead of deriving them from the network-host concluder
  (`result_concluder.mjs`). That concluder is built for port/service scans and does not understand cloud compliance
  findings — it silently **dropped** them, so a scan could report `audited:true` with **0 findings over real
  CRITICALs** (shadow-admin IAM users, public Lambda URLs, internet-exposed security groups…). This is a distinct
  false-clean class from the 0.1.93 fold (which covered *not-audited* reported as clean); here the cloud **was**
  audited but the findings never reached the caller. Every finding in the raw results is now counted, and every
  CRITICAL/HIGH is listed (capped at `CLOUD_FINDINGS_CAP`, default 60, with a `truncated` flag — counts are never
  capped). The misleading host "conclusion" is no longer surfaced for the cloud path. No EE plugin change; the
  network `scan_host` path is unchanged.

### Changed
- **Scoping guidance:** the `scan_cloud` tool description and the agent skill now steer "audit my AWS account" to
  `providers:["aws"]` (audit only the cloud the user names), reducing over-auditing and concurrent load.

## 0.1.94 (2026-05-30) — parallel `scan_cloud` execution (fits the 60s MCP budget) — paired with EE 0.16.3 + agent-skill 0.1.62

### Changed
- **`scan_cloud` now runs cloud plugins concurrently** (default up to 20 at once) with a dedicated per-run
  timeout (`CLOUD_PLUGIN_TIMEOUT_MS`, default 25000ms), instead of sequentially under the network
  `PLUGIN_TIMEOUT_MS`. This lets a full ~20-plugin cloud audit complete within Claude Desktop's ~60s MCP
  tool-call limit — previously the heaviest, most security-critical plugins (IAM, S3, EC2, Inspector/GuardDuty,
  IAM decrypt-path) timed out at the 5s the 60s budget forced under sequential execution. Tunable via
  `CLOUD_SCAN_CONCURRENCY` (default 20). Cloud plugins are independent, so each runs in its own context; the
  network-scan / `scan_host` path is unchanged. The anti-false-clean reporting (a cloud is "audited" only if a
  plugin actually ran) is preserved — a timed-out plugin still surfaces as a coverage gap, never a clean pass.

### Fixed
- **`callPlugin` hardened against synchronously-throwing plugins** (review fold) — a plugin whose `run()` threw
  before its first `await` previously aborted the whole batch (sequential or parallel); `mod.run` is now wrapped
  so the throw becomes a handled per-plugin `error` and the other plugins still complete. A negative
  `CLOUD_PLUGIN_TIMEOUT_MS` is clamped to the default (no instant-timeout-everything).

---

## 0.1.93 (2026-05-30) — MCP `scan_cloud` tool: audit cloud accounts directly (paired with EE 0.16.2 + agent-skill 0.1.60)

### Added
- **MCP `scan_cloud` tool** — audit one or more cloud accounts (AWS / GCP / Azure) directly through the MCP
  server, with no network host: *"Audit my AWS account"* / *"Audit my AWS and Azure accounts"* (omit the
  providers to audit all). The MCP analog of the 0.16.0 CLI `--host aws --plugins all` scoping. Reuses the
  cloud-plugin scoping (new `scopeSelectionForProviders` + new `pluginManager.runCloud`); the handler
  save/sets/restores `CLOUD_PROVIDER` around the run so it never leaks into the next call. **Enterprise-gated**
  (`enterpriseMCP`), advertised to all tiers with an upgrade message — consistent with cloud scanning being the
  enterprise `cloudScanners` capability, with defense-in-depth at the plugin layer. No network host → no SSRF
  surface. No new plugin; no coverage-matrix change.
- **Anti-false-clean reporting** (closed an R-HIGH the `audit-cloud-plugin-false-negatives` review caught) — a
  cloud is reported "audited" only if ≥1 of its plugins actually ran. The response carries `audited` /
  `auditedProviders`; `pluginsRan` counts completed audits (not error envelopes); and any not-effectively-audited
  cloud (no plugins / missing credentials / skipped) is surfaced as an explicit note, never a silent empty "clean".

---

## 0.1.92 (2026-05-30) — MCP `NSA_ENV_FILE`: per-environment `.env` for the MCP server (paired with EE 0.16.1 + agent-skill 0.1.59)

The MCP analog of the 0.16.0 CLI `--env`. **No plugin-count or coverage-matrix change** — this is an MCP-server ergonomics + safety feature.

### Added
- **MCP `NSA_ENV_FILE`** — the MCP server now loads a per-environment dotenv file named by `NSA_ENV_FILE` at startup (reusing the 0.16.0 CLI `--env` loader `utils/env_loader.mjs#resolveScanEnv`, via the new thin `utils/mcp_env_file.mjs#applyScanEnvFile`). Switch scan environments by changing one path in the Claude Desktop / Claude Code config instead of editing every credential inline.
- Loaded in `startStdioServer()` **after** the auth gate + license resolution and **before** `createServer()`, so it carries **scan-target vars only** (cloud creds / `CLOUD_PROVIDER` / scan tuning) and can neither bypass the MCP auth gate nor escalate the license tier; `NSA_MCP_AUTH_KEY` / `NSAUDITOR_LICENSE_KEY` are **ignored** if present in the file.
- **Fail-fast** on a missing file, an INI/`~/.aws/credentials` file, or a set-but-empty `NSA_ENV_FILE` — the server refuses to start rather than silently scanning ambient credentials.
- **The file is the authoritative scan target:** ambient explicit provider credentials (e.g. a previous account's `AWS_*`/GCP/Azure keys left in the config `env` block) that the file does **not** set are cleared, so a partial file can't silently scan a leftover account. Instance-role / ADC identity is untouched. When `NSA_ENV_FILE` is unused, behavior is unchanged.

### Notes
- Built brainstorm → spec → TDD plan → subagent-driven, then reviewed through the `audit-cloud-plugin-false-negatives` lens (SHIP-WITH-FOLDS). The review verified the auth/license boundary, installed-entrypoint execution, fail-fast plumbing, and secret-name-only logging, and caught one **exploitable false-clean** — a partial env-file letting leftover ambient creds scan the wrong account — folded same-session (the authoritative-file clearing above + set-but-empty fail-fast).
- 13 new tests (`tests/mcp_env_file.test.mjs` 11 + `tests/mcp_env_file_shim.test.mjs` 2 — the shim test spawns the **installed** `bin/nsauditor-ai-mcp.mjs`, per the "test the installed entrypoint" lesson). CE regression GREEN (the single failing `license.test.mjs` case is a pre-existing environmental license-fixture artifact). No new dependencies.

---

## 0.1.91 (2026-05-29; paired with EE 0.16.0) — `--env` / `--aws-profile` + sentinel-host plugin scoping

### Added

- **`--env <path>`** — load a per-scan dotenv (`KEY=value`) file for that one scan (override-on: the file's values take precedence over existing shell variables). Fail-fast on a missing file. INI / credentials-format files (multi-section `[profile]`) are detected at load time and redirect with an actionable error to `--aws-profile`.
- **`--aws-profile <name>`** — use a named profile from the OS-default `~/.aws/credentials` (`%USERPROFILE%\.aws\credentials` on Windows). Clears any explicit `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` already in the environment, sets `AWS_SDK_LOAD_CONFIG=1` so `~/.aws/config` is also read, and **implies `CLOUD_PROVIDER=aws`** (when unset) so you don't have to export it separately.
- **Sentinel-host plugin scoping** — `--host aws|gcp|azure` combined with `--plugins all` now runs **only that cloud's plugins**; the other clouds' plugins and the non-cloud network plugins are skipped (the skip is logged). Explicit `--plugins` lists (e.g. `--plugins 1020,1021`) are unaffected — scoping applies only to the `all` expansion.
- **Fix: bin wrapper now calls `main()`** — an entrypoint-guard regression was caught during development that would have made the installed CLI a silent no-op; fixed before release.

---

## 0.1.90 (2026-05-29; paired with EE 0.15.9) — Paired no-op for the EE 0.15.9 hotfix (cross-cloud bleed gate moved from preflight() to run() — the load-bearing path). No CE code change.

## 0.1.89 (2026-05-29; paired with EE 0.15.8) — Paired no-op for the EE cloud-plugin scoping fixes (AWS CLOUD_PROVIDER gate + GCP evidence-gap). No CE code change.

## 0.1.88 (2026-05-29; paired with EE 0.15.7) — Paired no-op for the EE GCP SDK refresh

No CE code change. Version bump preserves the trio + `@latest` pin alignment. EE 0.15.7 re-applies the GCP SDK major bump (`@google-cloud/compute` ^6 / `@google-cloud/iam` ^2 / `googleapis` ^173) on the pure-ADC credential path, documents the compute-client impersonation gap, and folds the plugin-1021 project-resolution fix. Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED.

## 0.1.87 (2026-05-28; paired with EE 0.15.6) — Paired no-op for the EE compliance-mapping correctness patch

No CE code/behavior change. Version bump preserves the trio + `@latest` pin alignment. EE 0.15.6 closes two cross-framework defects in the S3 public-exposure compliance routing: a publicly-accessible bucket now correctly maps to NIST CSF PR.AA-05 + PR.DS-01 and PCI DSS 7.2.1 (previously CLEAN on those two frameworks), and the missing-Public-Access-Block MEDIUM (a guardrail gap, not a confirmed exposure) no longer false-FAILs the confidentiality-exposure controls. Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED.

## 0.1.86 (2026-05-28; paired with EE 0.15.5) — Dependency-hygiene / institutional-trust patch

Removes npm deprecation warnings + advisories institutional clients see on `npm install`. No feature/behavior change.

- **In-house tech fingerprinter replaces the abandoned `simple-wappalyzer`.** NEW zero-dependency `utils/tech_fingerprint.mjs` (signature matching over HTTP headers / HTML / `<script src>` / cookies / `<meta>`; confidence `min(100, 25+25×matched-surfaces)`; `implies` + version extraction; 13 seed signatures) wired into `plugins/webapp_detector.mjs`, returning the same `{name, categories, confidence, version}` shape. Eliminates the deprecated `wappalyzer-core` transitive (Wappalyzer went commercial / unmaintained).
- **`@anthropic-ai/sdk` `^0.82.0` → `^0.100.0`** — exits the GHSA-p7fg-763f-g4gf (0.79.0–0.91.0) advisory range. CE only calls `messages.create` (the Filesystem Memory Tool the advisory concerns is never used).
- **Direct `uuid` dependency removed** — replaced by the native `crypto.randomUUID()` in `plugins/wsd_scanner.mjs` + `utils/finding_schema.mjs`.
- **NEW `SECURITY.md`** dependency-transparency statement.
- All tests green (1 pre-existing unrelated `license.test.mjs` failure aside).

## 0.1.85 (PUBLISHED 2026-05-28) — Paired with EE 0.15.4 plugin 1020 non-current-version ACL sampling + public WRITE-vs-READ differentiation

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.15.4 closes the two residuals the 0.15.3 spec §8 carried as deferred. **(R-MEDIUM-2)** NEW step 2c-v samples public ACLs on **non-current** object versions: when `GetBucketVersioning` Status is Enabled or Suspended (Suspended buckets RETAIN old versions), plugin 1020 calls `ListObjectVersions` (first-page, bounded by `AWS_S3_AUDIT_OBJECT_SAMPLE_CAP`), filters to `IsLatest !== true`, skips `DeleteMarkers`, and reads each with `GetObjectAcl({Key, VersionId})` — closing the Class-B miss where a private current object retains a public-ACL overwritten version still served at `?versionId=`. Public `AllUsers`/`AuthenticatedUsers` grant → CRITICAL via the existing `"publicly accessible"` anchor; PAB `IgnorePublicAcls` → LOW; skipped on `BucketOwnerEnforced`. **(R-LOW-1)** NEW `extractPublicWriteGroups` helper flags public WRITE/WRITE_ACP/FULL_CONTROL grants (anyone-can-overwrite) as a distinct enrichment line + counter on the already-CRITICAL finding at bucket/object/non-current-version ACL sites — no severity change, no new anchor. NEW evidence-gaps reuse the `"S3 object-ACL evidence-gap"` anchor: `ListObjectVersions AccessDenied` (distinct `s3:ListBucketVersions` IAM action) + per-version aggregate-failure threshold + version-list truncation + (folded from the `audit-cloud-plugin-false-negatives` review) a `GetBucketVersioning AccessDenied` gap (previously a silent skip of the whole version surface; now a routed LOW, suppressed on BOE). **Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED; ZERO framework-JSON edits.** No new dependencies; EE regression **6628/6628 GREEN** (+27 tests vs the 6601 baseline). The framework-agnostic CE engine consumes the new findings automatically once the EE package is installed. _(Staged on `main`; awaiting live AWS smoke on extended versioned fixtures + trio publish.)_

---

## 0.1.84 (2026-05-28) — Paired with EE 0.15.3 plugin 1020 object-level ACL enumeration + BucketOwnerEnforced short-circuit

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.15.3 closes the 4th and final S3 public-exposure vector (object-level ACLs) documented as a residual in the 0.15.2 closure. Plugin 1020 gains NEW step 2c sampled `GetObjectAcl` enumeration over first-page objects (`AWS_S3_AUDIT_OBJECT_SAMPLE_CAP` default 10, clamped `[1, 1000]`; `AWS_S3_AUDIT_OBJECT_RATE_MS` default 50ms throttle BEFORE each call) + NEW step 2a `GetBucketOwnershipControls` upstream short-circuit that skips both 2b (bucket-ACL) and 2c (object-ACL) on `BucketOwnerEnforced` buckets — the default ownership mode on every bucket created after April 2023; saves 11+ API calls per BOE bucket on modern estates AND closes a false-positive class. **INTENTIONAL MATRIX DELTA from 0.15.2**: BOE buckets with legacy stored public bucket-ACL grants previously emitted CRITICAL via 2b; they now emit informational only (downgraded to the BOE informational) because S3 structurally ignores ACL grants under BOE — the prior CRITICAL was a false-positive class. BOE short-circuit is unconditional (no env-var override). NEW shared `extractPublicGroups` helper used by BOTH step 2b (refactored byte-identical) AND step 2c. 4 LOW evidence-gap emissions via NEW `"S3 object-ACL evidence-gap"` substring anchor on SOC 2 CC7.1 + HIPAA §164.312(b) — surfaces ListObjectsV2 AccessDenied, IsTruncated coverage gaps, and per-object GetObjectAcl AccessDenied/other > `AWS_S3_AUDIT_OBJECT_ACL_PARTIAL_THRESHOLD` (default 0.5, strict >). **Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED**. No new dependencies; EE regression **6601/6601 GREEN** (+33 tests vs the 6568 baseline). Live AWS smoke against the test account — all 4 spot-checks PASS (BOE detection; E1 CRITICAL en-dash byte preservation; cap clamping; objectRateMs throttling). The framework-agnostic CE engine consumes the new calibrated findings automatically once the EE package is installed.

---

## 0.1.83 (2026-05-27) — Paired with EE 0.15.2 audit-accuracy calibration + CloudTrail hardening + Azure 1221/1222 folds

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.15.2 is a patch cycle of four real-production-account-driven folds. **Fold 1** — plugin 1020 (S3) effective-public-exposure calibration: missing/partial Public Access Block downgraded CRITICAL→MEDIUM (a guardrail gap, not a current exposure), plus a NEW `GetBucketAcl` check completing the ACL × bucket-policy × PAB join (a public `AllUsers`/`AuthenticatedUsers` ACL grant → CRITICAL unless neutralized by PAB `IgnorePublicAcls`) — fixes false-CRITICALs AND closes a public-via-ACL false-negative. **Fold 2** — plugin 1040 (CloudTrail) KMS-CMK calibration: trail-level "KmsKeyId not set" downgraded MEDIUM→LOW when the destination bucket has default SSE-KMS (logs already CMK-encrypted at rest). **Fold 3** — plugin 1040 (CloudTrail) multi-region timeout hardening: an `AbortController` tied to the soft-budget deadline lets a hung disabled-region abort so the plugin finalizes PARTIAL evidence instead of being hard-cancelled with zero output. **Fold 4** — plugin 1221 (Azure NSG) +10 restricted UDP ports (RADIUS 1812/1813/1645/1646, L2TP 1701, SIP 5060, mDNS 5353, RIP 520, XDMCP 177, chargen 19) + plugin 1222 (Azure Key Vault) F-2 custom-role resolution (via `roleDefinitions.getById` + KV-privilege inspection) + F-7.2 HSM dim (software-vs-HSM `key.kty` LOW hardening rec). **Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED.** No new dependencies; EE regression **6568/6568 GREEN** (+42 tests vs the 6526 baseline). The framework-agnostic CE engine consumes the calibrated findings automatically once the EE package is installed.

## 0.1.82 (PUBLISHED 2026-05-27) — Paired with EE 0.15.1 plugin 1222 hotfix (Dim-3 SDK-shape + Dim-4 inherited-admin re-tune)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.15.1 is a follow-up hotfix closing two defects in plugin 1222 (`azure-keyvault-deep-auditor`) surfaced by the 0.15.0 published-build live smoke. **H-1** — the Dim-3 diagnostic-logging probe `for await`-ed `@azure/arm-monitor`'s `diagnosticSettings.list()`, which returns a `Promise<{value:[]}>` collection object (NOT a paged async-iterator), so the dim always threw and degraded to a non-functional evidence-gap; fixed to `await` the call and read `.value` (confirmed against live Azure), with the unit-test mock corrected to the real `Promise<{value}>` shape (the mock-vs-real-SDK mismatch that masked the bug). **H-2** — the Dim-4 privileged-access dim flagged inherited subscription/management-group-scope Owner/Contributor as HIGH on every RBAC vault (a ubiquitous Azure control-plane reality); re-tuned so inherited Owner/User-Access-Administrator → MEDIUM, inherited Contributor → LOW, with HIGH reserved for VAULT-scoped control-plane god roles + Key Vault Administrator at any scope. **Plugin count UNCHANGED at 28; all six coverage matrices UNCHANGED.** Additive bug-fix only; EE regression **6526/6526 GREEN**. The framework-agnostic CE engine consumes the corrected findings automatically once the EE package is installed.

## 0.1.81 (PUBLISHED 2026-05-27) — Paired with EE 0.15.0 NEW plugin 1222 (Azure Key Vault Deep Auditor)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.15.0 (Move C-2.3) adds NEW **plugin 1222 `azure-keyvault-deep-auditor`** — the third dedicated Azure auditor (after 1220 storage + 1221 NSG), the KV analog of how 1221 deepens 1022's flat NSG dim — taking the EE plugin count **27 → 28** (cloud-audit 26 → 27; ID range now 1020-1222). It enumerates each vault's keys, role assignments, and diagnostic settings across 4 dims: (1) key auto-rotation policy + (2) key expiry (epoch-s/ms/Date/string coerced) + (3) diagnostic logging → Log Analytics (`@azure/arm-monitor`) + (4) privileged-access depth (RBAC `roleAssignments` admin/data-plane/scope-aware + legacy `accessPolicies` export/wide-crypto breadth). Deliberately orthogonal to plugin 1022's vault-property dims (purge/soft-delete/network-ACL/RBAC-mode) — no double-emission. Secret/cert expiry is a deliberate data-plane scope boundary. Findings route across all six frameworks (SOC 2 CC6.3/C1.1/CC6.1/CC7.2 / HIPAA §164.312(a)(2)(iv)/(b)/(a)(1) / NIST CSF PR.DS-01/DE.CM-09/PR.AA-05 / PCI DSS 3.5.1/10.2.1/7.2.1 / ISO 27001 A.8.24/A.8.15/A.5.15+A.8.2 / CIS v8 3.11/8.2/5.4) — **all six coverage matrices UNCHANGED** (substrate-depth uplift on already-covered key-mgmt / logging / access controls). The CE `--compliance` CSV is unchanged; the framework-agnostic engine consumes the new findings automatically once the EE package is installed. README EE plugin catalog updated to the full 28 plugins (1020-1222); cloud-plugin count 26 → 27, enterprise-plugin count 27 → 28.

## 0.1.80 (PUBLISHED 2026-05-27) — Paired with EE 0.14.1 (plugin 1221 UDP restricted-port lane)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.14.1 folds a **UDP restricted-port lane** into plugin 1221 (the Azure NSG perimeter auditor), closing the R-MEDIUM-2 false negative where a public-internet UDP management/amplification service (SNMP 161 / CLDAP 389 / NTP 123 / rpcbind 111 / IPMI 623 / IKE 500 / Memcached 11211, etc.) was silently bucketed as benign non-restricted "web tier" INFO. NEW Dim 2u/3u (UDP public-source + `::/0`), attachment-aware (attached → CRITICAL effective; orphaned → MEDIUM latent), per-transport priority/deny-override resolution; Dim-4 made protocol-aware (a UDP/restricted-port rule — or a range covering one — no longer mis-counts as benign INFO). The two per-port 1221 titlePatterns were generalized `permits TCP inbound …` → `permits (?:TCP|UDP) inbound …` across all six framework JSONs so UDP findings route to the same CC6.6/perimeter controls. **Plugin count UNCHANGED at 27; all six coverage matrices UNCHANGED.** EE regression 6495/6495 GREEN (+14). The CE `--compliance` CSV is unchanged; the framework-agnostic engine consumes the new findings automatically once the EE package is installed.

## 0.1.79 (PUBLISHED 2026-05-26) — Paired with EE 0.14.0 NEW plugin 1221 (Azure NSG Perimeter Auditor)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.14.0 (Move C-2.2) adds NEW **plugin 1221 `azure-nsg-perimeter-auditor`** — the Azure analog of AWS plugin 1170 — taking the EE plugin count **26 → 27** (cloud-audit 25 → 26). It is a CC6.6 network-segmentation perimeter auditor for Azure Network Security Groups: evaluates each NSG's inbound rules in Azure priority order (first match wins; DenyAllInbound default) across all-protocol public Allow + public-source (`*`/`0.0.0.0/0`/`Internet`) to a restricted management/data-tier port + `::/0` IPv6-wildcard (the dimension the multi-purpose 1022 scanner's flat per-rule NSG lint misses) + public→non-restricted INFO + PASS substrate, with attachment-aware severity (attached → CRITICAL effective; orphaned → MEDIUM latent), effective priority/deny-override resolution, and `0.0.0.0/1` split-range coverage. Deliberately non-overlapping-by-depth with 1022's coarse NSG dim (no double-emission). Findings route across all six frameworks (SOC 2 CC6.6 / HIPAA / NIST CSF / PCI DSS / ISO 27001 / CIS v8) — **all six coverage matrices UNCHANGED** (substrate-depth uplift on already-covered perimeter controls). The CE `--compliance` CSV is unchanged; the framework-agnostic engine consumes the new findings automatically once the EE package is installed. README EE plugin catalog updated to the full 27 plugins (1020-1221); cloud-plugin count 25 → 26, enterprise-plugin count 26 → 27.

## 0.1.78 (PUBLISHED 2026-05-26) — Paired with EE 0.13.3 (plugin 1220 deepening: blob-recoverability + per-container public-access dims)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.13.3 (Move C-2.1) deepens plugin 1220 with two new secondary-resource-path data-protection dims — blob recoverability (soft-delete + versioning via `blobServices.getServiceProperties`) + per-container anonymous public access (account-toggle-aware via `blobContainers.list`). Plugin count UNCHANGED at 26 (deepening, not a new plugin); all six coverage matrices UNCHANGED. The framework-agnostic CE engine consumes the new findings automatically once the EE package is installed.

## 0.1.77 (PUBLISHED 2026-05-26) — Paired with EE 0.13.2 NEW plugin 1220 (Azure Storage Account Data-Protection Auditor)

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.13.2 (Move C-2) adds NEW **plugin 1220 `azure-storage-hardening-auditor`** — the first dedicated Azure auditor beyond the multi-purpose 1022 scanner — taking the EE plugin count **25 → 26** (cloud-audit 24 → 25). It audits the Azure Storage Account encryption-at-rest / in-transit / authorization-mode surface (HTTPS-only `enableHttpsTrafficOnly` + minimum TLS version + Shared Key authorization `allowSharedKeyAccess` + infrastructure double encryption + customer-managed-key reachability + rotation `keyVaultProperties`), deliberately non-overlapping with 1022's network-exposure dims (no double-emission; mirrors the AWS 1020 + 1120 two-plugin S3 split). Findings route across all six frameworks (SOC 2 / HIPAA / NIST CSF / PCI DSS / ISO 27001 / CIS v8) — **all six coverage matrices UNCHANGED** (substrate-depth uplift on already-covered transit/auth/at-rest controls). The CE `--compliance` CSV is unchanged; the framework-agnostic engine consumes the new findings automatically once the EE package is installed. README EE plugin catalog updated to the full 26 plugins (1020-1220); cloud-plugin count 24 → 25, enterprise-plugin count 25 → 26.

## 0.1.76 (PUBLISHED 2026-05-25) — Paired with EE 0.13.1 CIS-Hardened-Image LIVE detection + plugin 1210

**Paired-publish for trio-publish discipline; no CE code changes.** EE 0.13.1 turns CIS-Hardened-Image detection LIVE and adds NEW **plugin 1210 `aws-ec2-instance-auditor`** (the AWS EC2 instance-level auditor + Hardened-Image producer), taking the EE plugin count **24 → 25**. Azure (1022) + GCP (1021) gain `cisImageInventory` capture so multi-cloud Hardened-Image detection fires end-to-end on CIS Safeguards 4.1/4.2/4.6. CIS Controls v8 matrix grows 17/21/115 → **17/22/114** (Safeguard 9.5 Implement DMARC OOS→partial; IG1 cyber-insurance baseline UNCHANGED at 23/56). All four ISO 0.12.1 deferrals closed (Major/Minor NC triage matrix + 93-control SoA template + 93-row 2013→2022 migration table + expectedOperatingCadence backfill). The CE `--compliance` CSV is unchanged; the framework-agnostic engine consumes the new producer feed automatically once the EE package is installed. README EE plugin catalog updated to the full 25 plugins (1020-1210).

## 0.1.75 (PUBLISHED 2026-05-24) — Paired with EE 0.13.0 CIS Critical Security Controls v8 sixth-framework introduction

**Cycle hook**: EE 0.13.0 ships CIS Critical Security Controls v8 (Center for Internet Security, May 2021; v8.1 errata June 2024) as the SIXTH Track 3 framework alongside SOC 2 + HIPAA + NIST CSF 2.0 + PCI DSS v4.0.1 + ISO/IEC 27001:2022. Per-Safeguard mapping (the atomic, attestable unit; coverage claimed at the SAFEGUARD level, never the Control level) — **17 covered + 21 partial + 115 OOS across 153 Safeguards / 18 Controls / 3 cumulative Implementation Groups** (engine substrate IG1 23-of-56 / IG2-cumulative 36-of-130 / IG3-cumulative 38-of-153). **Implementation Group cumulative discipline** (IG1=56 cyber-insurance baseline / IG2 cumulative=130 / IG3 cumulative=153; NEVER report IG2 as 74-of-74 in isolation) + **no-certification-body attestation discipline** (engine output is INPUT to CSAT / CIS-CAT Pro self-attestation OR a SOC 2 auditor cross-validating CIS scope, never "CIS certified") + Cloud Companion Guide v8 shared-responsibility-model boundary + CIS-Hardened-Image substrate-evidence credit (Safeguards 4.1/4.2/4.6) + 5 Security Functions (NOT 6 — no Govern) + 6 Asset Types + MS-ISAC/EI-ISAC/H-ISAC sector baselines + v7.1-to-v8 cross-reference. Skill #19 `audit-cis-controls-v8-implementation-group-perspective` authored 2026-05-24 via /skill-creator (833 lines / 5 files) per the Per-Framework Adversarial-Audit Skill Pairing pattern — surfacing 16 ship-blocker classes pre-author for a clean P5 ship.

**No CE code changes** — paired-publish for trio-publish discipline + customer discoverability. CE's `--compliance` flag accepts the new `cis-v8` value via the framework-agnostic `loadFrameworkMap()` engine; per-framework JSON ships with EE.

**Plugin catalog**: UNCHANGED at 24 plugins; CE plugin set unchanged. **SOC 2 + HIPAA + NIST CSF + PCI DSS + ISO 27001 matrices ALL UNCHANGED**; **CIS Controls v8 matrix NEW at 17/21/115 across 153 Safeguards**.

**THIRTY-SECOND consecutive trio-publish** institutionalized 0.4.5–0.13.0.

---

## 0.1.74 (PUBLISHED 2026-05-24) — Paired with EE 0.12.0 ISO/IEC 27001:2022 fifth-framework introduction

**Cycle hook**: EE 0.12.0 ships ISO/IEC 27001:2022 as the FIFTH Track 3 framework alongside SOC 2 + HIPAA + NIST CSF 2.0 + PCI DSS v4.0.1. Per-Annex-A-code mapping at the auditor-canonical level for ISO/IEC 17021-1 accredited certification body assessors walking Stage 1 (documentation) / Stage 2 (implementation + operating-effectiveness sampling) / annual surveillance / 3-year recertification. 17 covered + 14 partial + 62 OOS across 93 Annex A controls (the complete Annex A universe across 4 themes: A.5 Organizational 37 + A.6 People 8 + A.7 Physical 14 + A.8 Technological 34). 11 NEW 2022 controls explicitly enumerated (3 COVERED + 2 PARTIAL + 6 OOS). Statement of Applicability per Clause 6.1.3.d discipline + ISMS Clauses 4-10 OOS-by-design framing (7 Major Nonconformity classes — absence of internal audit per Clause 9.2 or management review per Clause 9.3 = auto-fail Stage 2) + 5-attribute taxonomy + 2013-to-2022 transition discipline (transition deadline passed October 31, 2025).

**No CE code changes** — paired-publish for trio-publish discipline + customer discoverability. CE's `--compliance` flag accepts the new `iso-27001` value via the framework-agnostic `loadFrameworkMap()` engine; per-framework JSON ships with EE.

**Plugin catalog**: UNCHANGED at 24 plugins; CE plugin set unchanged.

**THIRTY-FIRST consecutive trio-publish** institutionalized 0.4.5–0.12.0.

---

## 0.1.73 (PUBLISHED 2026-05-23 to npm as `latest`) — Paired with EE 0.11.1 PCI DSS v4.0.1 patch cycle (CAO authorship + 4 R-MEDIUM folds + `license --reset` subcommand)

NEW CE-side `nsauditor-ai license --reset` subcommand for the macOS customer license-rotation flow. Atomic dual-channel reset clears BOTH `~/.nsauditor/license-state.json` AND the macOS Keychain `NSAUDITOR_LICENSE_ID` entry — single-surface clearing ("rm ~/.nsauditor/license-state.json") is a HALF-fix on macOS because `_readLicenseState` (`utils/license.mjs:402-434`) also reads from Keychain and Keychain wins on read. The replay-defense check (`license.mjs:664-670`) then compares persisted-vs-payload `licenseId` and returns `license_id_mismatch` with tier downgrade to CE, even though the customer holds a valid EE JWT.

Customer-facing failure mode (discovered during EE 0.11.0 first-install rehearsal on operator machine, 2026-05-23): customer pays for seat expansion / org change → support reissues new JWT with rotated `licenseId` → customer runs `license install <new-JWT>` (Keychain JWT updated) → next `license --status` call returns `license_id_mismatch` and falls back to CE despite valid Enterprise JWT in Keychain. Pre-this-release recipe required customer to run `security delete-generic-password -s nsauditor-ai -a NSAUDITOR_LICENSE_ID` blind from a support email.

Behavior:
- **Default** (`license --reset`): clears state-file + Keychain `NSAUDITOR_LICENSE_ID`; preserves `NSAUDITOR_LICENSE_KEY` (JWT). Next license check re-binds the new `licenseId` cleanly. Customer sees Enterprise active immediately on next `--status` call.
- **`--purge` flag**: additionally clears Keychain `NSAUDITOR_LICENSE_KEY` (JWT). Forces full re-install with `license install <KEY>`. Linux/Windows file-based JWT purge deferred (would require editing `~/.nsauditor/.env` which may contain unrelated env vars).

Verified end-to-end on operator machine: state file (119 bytes) + Keychain `NSAUDITOR_LICENSE_ID` (lic_f7ff29ad-...) cleared; JWT preserved; next `license --status` re-binds cleanly with Enterprise tier active.

**Paired EE 0.11.1 highlights** (full detail in EE CHANGELOG):
- 5 R-MEDIUM authoring folds shipped: CDE-scope badge per-control display, Req 12.8.5 TPSP shared-responsibility matrix renderer, QSA enforcement-priority ranked view, CAO authorship for all 26 customized-eligible sub-requirements per PCI DSS v4.0.1 Appendix D, + comprehensive test suite extensions
- HIGH-IMPACT pre-existing OCR-categorizer bug fix (`v.issue` → `v.text` — HIPAA OCR-priority section had been silently emitting empty buckets since EE 0.9.4 due to co-evolved test/prod schema drift)
- Dual-skill reviewer pass via `audit-pci-dss-qsa-perspective` + `audit-soc2-evidence-sufficiency` — 0 R-CRITICAL + 3 same-session folds (R-HIGH-1 IPv6 ::/0 regex + R-MEDIUM-1 6-direction leak matrix + stale-comment cleanup)
- Regression: 6236/6236 tests across 1015 suites GREEN (+44 net new tests vs EE 0.11.0 baseline) — 76-session 100% green streak preserved + extended
- **Plugin count UNCHANGED at 24** — pure patch cycle. SOC 2 + HIPAA + NIST CSF 2.0 + PCI DSS coverage matrices ALL UNCHANGED.

**THIRTIETH consecutive trio-publish** institutionalized 0.4.5–0.11.1. Auto-memory: `[[macos_license_reset_dual_channel]]` documents the dual-channel persistence trap.

KNOWN PRE-EXISTING TEST FAILURE (not caused by 0.1.73, tracked for next CE cycle): `tests/license.test.mjs:106` ('returns CE tier when no key') fails on dev machines with installed Enterprise license — `resolveLicenseKey()` 3-source chain (env → Keychain → ~/.nsauditor/.env file) only stubs env var in test setup; Keychain + file resolutions still hit the operator's real JWT on dev machines. CI passes because no JWT exists in any source there. Fix requires extending `loadLicense` to pass opts through to `resolveLicenseKey`. Latent since `resolveLicenseKey` was authored.

---

## 0.1.72 (PUBLISHED 2026-05-23) — Paired with EE 0.11.0 PCI DSS v4.0.1 Track 3 fourth-framework cycle

No CE code changes — paired-publish for trio-publish discipline + customer discoverability. CE's `--compliance` flag already accepts CSV (wired since EE 0.3.0); the engine is framework-agnostic per the institutional cycle pattern. Engine paths are EE-side; CE binary surfaces the framework via `--compliance pci-dss` (or `--compliance soc2,hipaa,nist-csf,pci-dss` for the full 4-framework pack from a single scan).

**Paired EE 0.11.0 highlights** (full detail in EE CHANGELOG):
- NEW `data/compliance/pci-dss.json` (auditor-canonical sub-requirement-level mapping per PCI SSC RoC Reporting Template Appendix B; **MVP-67 density: 20 covered + 8 partial + 39 OOS across 67 of ~250 sub-requirements**; 6 OOS groups; `requirement` / `subRequirement` / `requirementText` / `customizedApproachObjective` / `informativeReferences` schema-additive fields PLUS 4 load-bearing schema enrichments: `controlType` / `approachEligibility` / `cloudProviderAttestation` / `cdeScope` defending against 13 ship-blocker classes surfaced by skill-research synthesis)
- **Req 12 Information Security Program OOS-by-design entirely** (Targeted Risk Analysis Req 12.3.1 + Customized Approach Documentation Req 12.3.2 + TPSP Responsibility Matrix Req 12.8.5 + IR personnel training Req 12.10.4 all Defined-only per Appendix E)
- **Req 5 anti-malware + Req 9 physical OOS-entirely** (endpoint EDR + facility-tier substrate that infrastructure scanning cannot produce)
- **Req 3 stored CHD OOS-by-design at technical-control layer** pending operator CDE attestation via CDE Data Flow Diagram per Req 1.2.4 + Req 12.5.1
- **Defined-vs-Customized Approach discipline per PCI DSS v4.0.1 Appendix E** — 15 Defined-only sub-requirements enforced at schema layer; misclassifying as Customized-eligible is PCI analog of HIPAA's "Addressable as Required" overclaim
- **Customized Approach Objective (CAO) text MVP-deferred to EE 0.11.1 patch** (`customizedApproachObjective: null` on every entry; renderer surfaces explicit CAO MVP-deferral disclaimer directing operators to PCI DSS v4.0.1 Appendix D)
- **Card-brand AOC enforcement priority view** (Visa CISP / Mastercard SDP / Amex DSOP / Discover DISC — the actual penalty mechanism for PCI DSS non-compliance)
- **Cloud-provider PCI DSS Service Provider AOC inheritance** (AWS PCI DSS Service Provider AOC v4.0 + Microsoft Azure PCI DSS v4.0 AOC + Google Cloud Platform PCI DSS v4.0 AOC currently-named as of 2026-05-23)
- EXTENDED EE `utils/soc2_renderer.mjs` (`'pci-dss'` slot table in `frameworkControlCitation` with 8 slots incl. NEW PCI-specific `chd-scope` disclaimer slot; `isPciDssReport` flag; CHD Scope OOS disclaimer + CAO MVP-deferral framing + Defined-only invariant exemplars + card-brand AOC enforcement priority view + preventive-control discipline caveat — markdown + HTML render-path parity)
- 88 net new tests across 3 new EE test files (29 anchor-drift incl. R-LOW-3 reviewer-fold positive-defense for full 15-ID Appendix-E Defined-only enumeration + 31 mapping + 28 renderer); 6-direction cross-framework citation-leak defense (4 frameworks → C(4,2)=6 pair-tests)
- 501-line `docs/pci-dss-coverage.md` companion to existing soc2-coverage + hipaa-coverage + nist-csf-coverage docs
- **3 NEW audit skills authored 2026-05-23 via /skill-creator** (1,916 lines / 13 files): `audit-pci-dss-qsa-perspective` (725 lines / 5 files; pairs with EE 0.11.0 PCI cycle) + `audit-grc-connector-idempotency` (601 lines / 4 files; completes Phase-4 SOC 2/HIPAA/PCI/GRC quad) + `audit-nist-csf-2-implementation-tiers` (590 lines / 4 files; retroactive close of EE 0.10.0 NIST CSF pairing gap). **Per-Framework Adversarial-Audit Skill Pairing institutional pattern** NEW 2026-05-23 — Phase-4 Compliance/GRC chain 5-of-5 COMPLETE for shipped frameworks.

**Cross-repo cascade**:
- nsauditor.com: NEW /docs/pci/ 880-line landing page + /docs/index.html + /enterprise/index.html (replaced "npm install EE 0.10.0 →" callout with "PCI DSS v4.0.1 coverage →" link) + root /index.html + /ai/index.html (all updated to quad-framework framing)
- nsasoft.us: meta + OG + Twitter quad-framework framing + RSS feed (EE 0.11.0 + EE 0.10.0 NIST CSF backfill items) + React src cleaned of stale EE 0.4.5 references + sitemap

**Plugin count UNCHANGED at 24**. **SOC 2 + HIPAA + NIST CSF coverage matrices UNCHANGED** (10/4/33 + 7/3/45 + 13/10/83). **EE regression 6192/6192 across 1010 suites** (+88 net new PCI tests vs 0.10.0 baseline); **76-session 100% green streak preserved + extended**. **Twenty-ninth consecutive trio-publish** institutionalized 0.4.5–0.11.0.

---

## 0.1.71 (PUBLISHED 2026-05-22) — Paired with EE 0.10.0 NIST CSF 2.0 Track 3 third-framework cycle

No CE code changes — paired-publish for trio-publish discipline + customer discoverability. CE's `--compliance` flag already accepts CSV (wired since EE 0.3.0); the engine is framework-agnostic per the EE 0.9.0 + EE 0.10.0 cycle pattern. Engine paths are EE-side; CE binary surfaces the framework via `--compliance nist-csf` (or `--compliance soc2,hipaa,nist-csf` for the full 3-framework pack from a single scan).

**Paired EE 0.10.0 highlights** (full detail in EE CHANGELOG):
- NEW `data/compliance/nist-csf.json` (auditor-canonical Subcategory-level mapping; 23 declared + 6 OOS groups; 13/10/83 matrix across 106 of CSF 2.0's 107 Subcategories)
- EXTENDED EE `utils/soc2_renderer.mjs` (`'nist-csf'` slot table in `frameworkControlCitation` with 8 slots incl. NEW `implementation-tiers` disclaimer; `isNistCsfReport` flag; Tiers OOS disclaimer section in BOTH markdown AND HTML render paths — R-HIGH-2 reviewer fold from 2nd reviewer pass)
- Schema-additive fields propagation to controlEntries (R-HIGH-1 reviewer fold from 2nd reviewer pass) — closes the ghost-schema gap for `function` / `categoryCode` / `subcategory` / `outcomeText` / `informativeReferences` (NIST CSF) AND `requiredOrAddressable` / `standardOrSpec` / `ruleText` (HIPAA, EE 0.9.0) AND `manualProcedure` (SOC 2 + HIPAA, EE 0.9.3 + 0.9.4) — all pre-fold were declared in framework JSON + validated by tests but never reached auditor-facing output
- 91 net new tests across 3 new test files (anchor-drift + mapping + renderer)
- 560-line `docs/nist-csf-coverage.md`
- 2 reviewer passes (single-agent A with combined NIST/code lens + parallel-reviewer B with security/air-gap/citation-leak lens); 5 same-session folds total
- EE regression 6104/6104 across 983 suites; 75-session 100% green streak preserved

**Plugin count UNCHANGED at 24**; **SOC 2 + HIPAA coverage matrices UNCHANGED**; **NIST CSF 2.0 coverage matrix introduced at 13/10/83**. **Govern function OOS-by-design with GV.SC-04 partial as substrate-evidence exception; Respond function OOS-entirely; Implementation Tiers OOS as organizational-maturity claim.** **Twenty-eighth consecutive trio-publish** institutionalized 0.4.5–0.10.0.

No breaking changes — additive only.

---

## 0.1.70 (PUBLISHED 2026-05-22 to npm as `latest`, superseded by 0.1.71 on trio-publish) — **License verifier air-gap operational hardening + paired with EE 0.9.1 external-audit-findings ship-blocker patch**

Three new defenses against the realistic license-abuse paths the external adversarial-audit-skill cycle (2026-05-22) called out as D-HIGH-1, D-HIGH-2, D-HIGH-3. The JWT verifier itself remains cryptographically tight (algorithm-pinned ES256 + iss/aud/sub pinned + clock-tolerance bounded); the new defenses close the operational gaps that don't require JWT forgery.

### D-HIGH-1 — Per-host licenseId replay defense

A `seats:1` Pro license can no longer be installed on 10,000 machines. First successful activation persists the `licenseId` to platform-appropriate storage; subsequent loads with a different licenseId fail-closed to CE with `reason: 'license_id_mismatch'`. Closes the seat-cloning class.

Storage routing per `_getLicenseStateFilePath`:
- macOS: file at `~/.nsauditor/license-state.json` (mode 0600); licenseId additionally written to Keychain via service=`nsauditor-ai` account=`NSAUDITOR_LICENSE_ID`. Keychain wins on read.
- Linux: file at `$XDG_STATE_HOME/nsauditor/license-state.json` (falls back to `~/.nsauditor/license-state.json`); mode 0600.
- Windows: file at `%LOCALAPPDATA%\nsauditor\license-state.json`; profile ACL inherited.

Atomic write semantics via `.tmp` + rename; survives partial-crash without leaving an in-flight half-written state file.

### D-HIGH-2 — Signed revocation blocklist baked into the package

New `data/license-revocations.json` shipped in the npm tarball. Vendors can revoke individual licenses via CE patch bump without rotating `PUBLIC_KEY_PEM` (which would invalidate ALL licenses). Verification chain:
- File contains `{ schema_version, issued_at, revoked: [licenseId, ...], signature }`.
- License-manager service signs the canonical JSON (revoked array sorted alphabetically; signature field excluded from signing input) with the same ES256 private key as JWTs.
- Verifier loads `PUBLIC_KEY_PEM`, asserts `asymmetricKeyType === 'ec'` AND `namedCurve === 'prime256v1'` (algorithm-pinning fold per reviewer pass — future RSA-key rotation cannot silently enable RS256 forgery), then verifies via `createVerify('SHA256') + dsaEncoding: 'der'`.
- Fail-open posture on invalid signature / malformed JSON / missing file (returns `[]`, no revocation enforced) — by design; tampering of `node_modules/` already implies full privilege; fail-closed would brick legitimate customers via a single bad patch.

Initial 0.9.1 ship: empty-list envelope; license-manager service signs subsequent updates.

### D-HIGH-3 — Monotonic-clock anchor against faketime/clock-rollback

Persisted `lastSeenUnixTs` checked on each load; wall-clock rewind beyond `CLOCK_ROLLBACK_TOLERANCE_S` (default 300s — covers NTP step + DST + suspend/resume) fails-closed with `reason: 'clock_rollback_detected'`. Defeats `faketime`-style attacks against the JWT `exp` claim in air-gap deployments where NTP cannot be consulted at verification time.

Configurable via `NSAUDITOR_LICENSE_CLOCK_TOLERANCE_S` env (capped at 24h per reviewer fold — anything beyond a day is a backdoor disable, not a "clock skew", and should go through the explicit `NSAUDITOR_LICENSE_CLOCK_ANCHOR=0` env var).

### Support-only escape hatches

Three env vars disable individual defenses for documented edge cases (hardware migration without vendor support, emergency clock rollback for a stuck system, etc.). All accept case-insensitive `0` / `false` / `no` / `off` / `disabled`:
- `NSAUDITOR_LICENSE_ID_REPLAY_DEFENSE`
- `NSAUDITOR_LICENSE_REVOCATION_CHECK`
- `NSAUDITOR_LICENSE_CLOCK_ANCHOR`

Persistent audit-trail of disable events is deferred to CE 0.1.71 — operators concerned about defense hygiene should grep their env at deployment time.

### New test file: `tests/license_air_gap_hardening.test.mjs`

+33 tests across 7 describe blocks covering: state-file round-trip + path resolution + mode 0600 + atomic-write semantics; replay defense end-to-end (first activation persists, mismatch rejection, seat-clone scenario, escape hatch); signed-blocklist verification (valid + invalid signature + wrong-key + missing-file + malformed-JSON + unsupported-schema + end-to-end loadLicense rejection + escape hatch); monotonic-clock-anchor scenarios (forward / small-rewind tolerance / large-rewind rejection / `faketime` attack / configurable tolerance / escape hatch); cross-defense interaction ordering (revocation → replay → clock); canonicalization stability under array reordering.

### Regression

**CE regression: 968 tests across 32 suites; 967 pass** (was 935/934). The 1 pre-existing failure (`returns CE tier when no key`) is an operator-machine quirk where the local Keychain contains a real license that satisfies the resolver chain — not a regression introduced by 0.1.70. Existing `tests/license.test.mjs` redirects state file + disables new defenses in its `before()` hook so the JWT-verification path tests remain isolated from the air-gap hardening.

### Paired with EE 0.9.1

EE 0.9.1 ship-blockers A-CRIT-1 (NVD offline feed importer), B-CRIT-1/2 (plugin 1110 KMS layer cross-reference), and C-CRIT-1..4 (plugin 1030 PRIVESC_ACTIONS additions) — see EE [CHANGELOG.md](https://github.com/nsasoft/nsauditor-ai-ee/blob/main/CHANGELOG.md) for full detail. **Twenty-seventh consecutive trio-publish** institutionalized 0.4.5–0.9.1.

---

## 0.1.69 — docs-only: paired-release announcement for EE 0.9.0 HIPAA FRAMEWORK CYCLE (first 0.9.x release; HIPAA Security Rule §164.312 Technical Safeguards ships as second supported compliance framework alongside SOC 2; HIPAA coverage matrix 7 covered + 3 partial + 45 OOS; HHS Required/Addressable discipline per control; §164.312(c)(1) ransomware-defense substrate via Logically Air-Gapped Backup Vault cross-verification; per-framework SLA-citation map; 6 same-session reviewer folds; +85 new tests across 3 new suites; plugin count UNCHANGED at 24; SOC 2 coverage matrix UNCHANGED at 10/4/33; EE regression 5890/5890 across 928 suites; 69-session 100% green streak preserved; twenty-sixth consecutive trio-publish; no breaking changes — additive only)

No code changes. CE 0.1.69 ships the same code as 0.1.40–0.1.68 with README + CHANGELOG updated for the paired EE 0.9.0 release.

**EE 0.9.0 paired-release highlights:**

- **MINOR VERSION MILESTONE — HIPAA framework cycle**: HIPAA Security Rule §164.312 Technical Safeguards ships as the second supported compliance framework alongside SOC 2. Closes the long-standing "planned" gap in EE's `docs/architecture.md` for the highest-demand next framework after SOC 2. New `data/compliance/hipaa.json` (175 mappings inherited from soc2.json's grep-verified pattern set with HIPAA-grounded rationales). New `docs/hipaa-coverage.md` (~440 lines) — auditor-grade coverage doc mirroring `docs/soc2-coverage.md` shape.

- **HIPAA coverage matrix**: 7 covered + 3 partial + 45 OOS within §164.312 + entire §164.308 Administrative Safeguards (31 specs) + entire §164.310 Physical Safeguards (12 specs). The §164.308 + §164.310 OOS sets are *architecturally* OOS for any infrastructure scanner (governance/training/BAAs/facility-access/device-disposal evidence streams require HR systems + GRC platforms + facilities-management vendors). Pair with HIPAA-focused GRC platforms (Drata HIPAA, Vanta HIPAA, Compliancy Group, Tugboat Logic) for §164.308 + §164.310 coverage.

- **HHS Required vs Addressable discipline**: schema-additive `requiredOrAddressable: 'R'|'A'` + `standardOrSpec: 'standard'|'implementation-specification'` + `ruleText: <HHS rule text>` fields per control in `data/compliance/hipaa.json`. Misrepresenting Addressable as Required (or vice versa) is overclaiming — auditors specifically test for this. NSAuditor surfaces the classification per control in the rendered HIPAA report.

- **§164.312(c)(1) Integrity ransomware-defense substrate**: EE's `aws-backup-auditor` Logically Air-Gapped Backup Vault cross-verification (KMS policy + Grants + replicas + VPC-endpoint composite attestation) produces the strongest substrate evidence available on the AWS layer — HHS-OCR has highlighted ransomware-resilient ePHI backups in 2024 enforcement actions. A composite-attestation PASS evidences that ePHI backups would survive a full source-account compromise.

- **Per-framework SLA-citation map** in EE's `utils/soc2_renderer.mjs`: new `frameworkControlCitation(framework, slot)` helper threaded through markdown + HTML renderers. HIPAA reports cite `§164.312(b) audit-controls cadence` (SLA), `§164.308 administrative-safeguards governance — OOS for §164.312 Technical-Safeguards report` (governance sentinel), `§164.312(d) Person or Entity Authentication` (identity). SOC 2 reports remain byte-identical (single-line cosmetic golden-fixture update). Closes the auditor-detectable cross-framework citation leak class.

- **Zero engine / CLI changes required**: EE's `loadFrameworkMap` already framework-agnostic (reads `data/compliance/{framework}.json` by parameter); CE's `--compliance` flag already accepts CSV (wired since EE 0.3.0). Multi-framework workflow shipping today: `nsauditor-ai scan --host aws --plugins all --compliance soc2,hipaa --out evidence/` produces separate `scan_compliance_soc2.{md,html,json}` AND `scan_compliance_hipaa.{md,html,json}` artifact sets in one scan.

- **Zero BAA required** — Zero Data Exfiltration architecture means ePHI never leaves customer infrastructure — WITHDRAWN 2026-10-12 as worded, because the opt-in AI and GRC paths send finding text to providers the customer configures; the true claim is party-scoped, that no scan data is ever sent to Nsasoft. Nsasoft does not see, store, or process customer ePHI under any condition; no Business Associate Agreement needed under HIPAA §160.103.

- **6 same-session reviewer folds** (2 R-HIGH defensive-coding + 2 R-MEDIUM scope-broadening + 1 R-LOW comment fix + 1 docstring strengthening; 0 R-CRITICAL — clean cycle). Two parallel reviewers: HIPAA Security Officer perspective + senior code reviewer perspective. Confirmed: §164.312 sub-criteria routing clean, HHS R/A classification correct, §164.308 + §164.310 OOS enumerations complete against 45 CFR.

- **+85 new tests across 3 new suites**: `tests/hipaa_mapping_anchor_drift.test.mjs` (32) — load-bearing anchor-drift defense via inheritance contract from soc2.json; `tests/hipaa_mapping.test.mjs` (36) — engine-end-to-end fixture tests across all 7 covered + 3 partial §164.312 controls + sub-criteria discrimination (CloudTrail does NOT fire (a)(1); TLS does NOT fire (a)(2)(iv); encryption-at-rest does NOT fire (e)(1)); `tests/hipaa_renderer.test.mjs` (17) — per-framework citation correctness + SOC 2 regression-protection.

- **EE regression: 5890/5890 across 928 suites; 69-session 100% green streak preserved.**

- **AWS-dogfood verified — 2026-05-21 smoke scan** against operator's test AWS account produced 207 findings analyzed, all routed to correct §164.312 sub-criteria; per-framework citation map confirmed firing in production reports; ransomware-defense substrate §164.312(c)(1) surfaces correctly. Zero regression on SOC 2 path (same 207 findings → 9 FAIL + 4 PASS + 1 partial + 33 OOS matching 10/4/33 exactly).

- **No breaking changes** — additive only. The 0.8.0 customer migration carryover (suppressions targeting `match.source: 'azure-cloud-scanner'` silently no-op post-0.8.0) remains as-is. **HIPAA framework cycle is opt-in via `--compliance hipaa` or `--compliance soc2,hipaa`**.

- **Plugin count UNCHANGED at 24**. **SOC 2 coverage matrix UNCHANGED at 10/4/33** (additive-only cycle; no SOC 2 mappings changed). **HIPAA coverage matrix introduced at 7/3/45**.

---

## 0.1.68 — docs-only: paired-release announcement for EE 0.8.0 MINOR VERSION MILESTONE (EE-RT.23 Move B plugin 1022 per-dim source-attribution refactor + Engine `details.category` projection contract + Key Vault soc2.json gap closure +13 mappings; 7 same-session reviewer folds; +23 new tests / +6 new suites; plugin count UNCHANGED at 24; coverage matrix UNCHANGED at 10/4/33; EE regression 5805/5805 across 907 suites; 68-session 100% green streak preserved; twenty-fifth consecutive trio-publish; ⚠️ customer migration: `match.source: 'azure-cloud-scanner'` suppressions silently no-op post-0.8.0)

No code changes. CE 0.1.68 ships the same code as 0.1.40–0.1.67 with README + CHANGELOG updated for the paired EE 0.8.0 release.

**EE 0.8.0 paired-release highlights:**

- **MINOR VERSION MILESTONE — EE-RT.23 Move B**: plugin 1022 Azure scanner refactored to per-dim source attribution. Each of the 4 helpers (`auditNsgRules` / `auditRbac` / `auditStorageAccounts` / `auditKeyVaults`) attaches its own `source` to every finding emission: `azure-nsg-auditor` / `azure-rbac-auditor` / `azure-storage-auditor` / `azure-keyvault-auditor`. PLUGIN_ID stays `"1022"`; `--plugins 1022` continues to work (backward-compat). The umbrella `azure-cloud-scanner` source stays in `CLOUD_PLUGIN_SOURCE_MAP` as defense-in-depth fallback only (no soc2.json mappings; defends against a future maintainer adding a 5th helper without attaching source). Closes the long-standing blocker (originally flagged in EE 0.6.9 R1-MEDIUM-1) for routing Azure storage findings into Appendix A "Cloud Bucket Exposure Attestation" without commingling NSG / RBAC / Key Vault.

- **Engine `details.category` projection contract** — `normalizeFindings` + `analyseAgainstFramework` violation surface now carry `category` (additive, backward-compat via raw escape hatch). Generally-useful for dim-discriminator use cases across plugin 1024 GCS / plugin 1025 GCP IAM / future plugins. **Engine projection contract change is the institutional rationale for the 0.7.x → 0.8.0 MINOR bump.**

- **Key Vault soc2.json gap closure — 13 new mappings** (3 CC6.1 + 3 CC6.3 + 3 C1.1 + 4 A1.2). Pre-0.8.0 Key Vault dim emitted 10 distinct `details.category` values but had ZERO soc2.json routing — latent silent false-clean class on CC6.1 / CC6.3 / C1.1 / A1.2 substrate evidence.

- **Appendix A multi-cloud expansion** — `_CLOUD_BUCKET_AUDIT_SOURCES` extended from 2 (AWS S3 + GCS) to 3 (+ `azure-storage-auditor`); NSG / RBAC / Key Vault remain intentionally OUT of the Set (not bucket-equivalent). F2 reviewer fold: `computeBucketStats` dedup key now provider-qualified `${source}::${resource}` (closes cross-cloud bucket-name collision for multi-cloud customers using shared naming conventions; common for DR replication).

- **7 same-session reviewer folds** (2 R-HIGH + 3 R-MEDIUM + 2 R-LOW; 0 R-CRITICAL — clean cycle on the institutional-CRITICAL anchor-drift class surface). F1 R-HIGH: anchor-drift defense test now loads patterns from shipped soc2.json directly (single source of truth — closes EE-RT.20-class recurrence INSIDE the defense test).

- **+23 new tests / +6 new suites** across EE's `tests/azure_cloud_scanner.test.mjs` + `tests/compliance_engine.test.mjs` + `tests/soc2_renderer.test.mjs`. Includes KV category-name stability pin (LOAD-BEARING — category is now the routing key for soc2.json so a typo-fix would break routing silently).

- **EE regression: 5805/5805 across 907 suites; 68-session 100% green streak preserved.**

- **⚠️ Customer migration required**: any suppression file with `match.source: 'azure-cloud-scanner'` will silently no-op post-0.8.0 (umbrella source is now defense-in-depth fallback only). Split into per-dim entries:
  - `RBAC: Owner role assigned` → `match.source: 'azure-rbac-auditor'`
  - `NSG rule "..." allows inbound` → `match.source: 'azure-nsg-auditor'`
  - `Storage account ...` → `match.source: 'azure-storage-auditor'`
  - `Key Vault '...' ...` → `match.source: 'azure-keyvault-auditor'`

- **Plugin count UNCHANGED at 24**. **Coverage matrix UNCHANGED at 10/4/33** (pure substrate-evidence depth uplift on already-covered controls — but Key Vault dim now has 13 mappings where it had ZERO).

---

## 0.1.67 — docs-only: paired-release announcement for EE 0.7.3 R-CRITICAL hotfix (closes 2 production bugs surfaced by EE 0.7.2 dogfood scan: cross-version google-auth-library fragmentation broke SA impersonation chains [R-CRITICAL — 100% false-clean impact on free-trial/gmail GCP customers + business GCP customers with no-long-lived-SA-keys policy]; GOOGLE_CLOUD_PROJECT_ID env-var alias silently skipped [R-MEDIUM]; +14 new tests across 2 new suites including a regression pin replicating the gax 5.x grpc adapter idiom; plugin count UNCHANGED at 24; coverage matrix UNCHANGED at 10/4/33; EE regression 5782/5782 across 900 suites; 67-session 100% green streak preserved; twenty-fourth consecutive trio-publish)

No code changes. CE 0.1.67 ships the same code as 0.1.40–0.1.66 with README + CHANGELOG updated for the paired EE 0.7.3 release.

**EE 0.7.3 paired-release highlights:**

- **R-CRITICAL fix — Headers-shape shim for cross-version `google-auth-library` fragmentation.** EE's `utils/gcp_auth.mjs` resolves `google-auth-library@9.15.1` (hoisted via `googleapis@^144`) → 9.x's `Impersonated.getRequestHeaders()` returns plain object. But `@google-cloud/resource-manager@^6` bundles nested `google-auth-library@10.6.2` + `google-gax@5.x` → gax 5.x's grpc adapter calls `headers.forEach((value, key) => ...)` expecting WHATWG Headers instance. Cross-version fragmentation → TypeError → `2 UNKNOWN: Getting metadata from plugin failed with error: headers.forEach is not a function` on the FIRST IAM call. Plugin 1025's conservative classifier correctly emitted `gcp-iam-project-unreadable` LOW + walkthroughRequired — but underneath the impersonation chain was completely broken, so ALL 7 dims silently skipped. **Production false-clean impact**: ~100% on any impersonation-using deployment in EE v0.7.0–0.7.2. NEW `_wrapAuthClientHeadersShim` monkey-patches the Impersonated instance's `getRequestHeaders` to coerce 9.x's plain-object return into a Headers instance; 10.x pass-through; version-agnostic + future-proof. +8 new tests including a regression pin that exactly replicates the gax 5.x grpc adapter idiom.

- **Customer-segment impact:**
  - **GCP free-trial / gmail customers** — impersonation is the ONLY working credential model when `iam.disableServiceAccountKeyCreation` is enforced (Google's "Secure by default"). Pre-0.7.3 100% false-clean. **Post-0.7.3 audit works end-to-end.**
  - **Business GCP customers with no-long-lived-SA-keys security policy** — same impact. Many enterprise security teams mandate impersonation as their auth model. **Post-0.7.3 audit works.**
  - **Business GCP customers using JSON keyfiles or pure ADC** — unaffected (R-CRITICAL specific to impersonation injection).

- **R-MEDIUM fix — Accept `GOOGLE_CLOUD_PROJECT_ID` as a third env-var alias.** Operators following the `gcloud auth application-default login` setup convention (which writes `GOOGLE_CLOUD_PROJECT_ID`, with `_ID` suffix) saw silent skip with `[plugin 1025] No GCP_PROJECT_ID configured`. Extended `loadConfig` + `preflight` from 2-way OR to 3-way OR: `opts.projectId > GCP_PROJECT_ID > GOOGLE_CLOUD_PROJECT > GOOGLE_CLOUD_PROJECT_ID`. +6 new tests covering all precedence paths.

- **Dogfood validation (post-fix)** — Re-ran `nsauditor-ai scan --plugins 1025 --compliance soc2` against operator's GCP test project with `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` set + ONLY `GOOGLE_CLOUD_PROJECT_ID` (no `GCP_PROJECT_ID` aliasing). **8 findings emitted** (was 1 false-clean LOW pre-fix): 5 PASS + 2 MEDIUM + 1 LOW. All 7 dims exercise via the impersonated `nsauditor-readonly` audit SA. `accessDeniedByApi.listPolicies: 1` confirms the 0.7.2 R2-MED-13 counter wiring works end-to-end against real GCP.

- **Pure bug-fix patch** — no plugin emissions changed; no soc2.json changes; no new SDK deps; no new plugins. Demonstrates the institutional value of post-publish dogfood scans against real cloud infra: two production bugs caught within 30 minutes of trio publish, both fixed + tested + re-validated in the same session.

- **Plugin count UNCHANGED at 24**. **Coverage matrix UNCHANGED at 10/4/33**. **EE regression: 5782/5782 across 900 suites; 67-session 100% green streak preserved.**

---

## 0.1.66 — docs-only: paired-release announcement for EE 0.7.2 Move B pure-test functional patch (closes 5 deferred 0.7.1 reviewer-pass coverage gaps: R2-MED-7 BFS edge cases (+17), R2-MED-13 counter wiring (+15 parameterized across 5 v2 apiName strings × 3 counter classes), R2-LOW-16/17 helper edges (+10), R2-HIGH-4 SDK loader graceful-degradation contract (+8), R2-MED-12 real-SDK fallback (+3 via generated PKCS#8 keypair); +50 new tests across 6 new suites; no production code changes; no plugin emissions changed; no soc2.json changes; no new SDK deps; plugin count UNCHANGED at 24; coverage matrix UNCHANGED at 10/4/33; EE regression 5768/5768 across 898 suites; 66-session 100% green streak preserved; twenty-third consecutive trio-publish)

No code changes. CE 0.1.66 ships the same code as 0.1.40 → 0.1.65 with README/CHANGELOG updated for the paired EE 0.7.2 release.

**EE 0.7.2 paired-release highlights:**

- **Move B pure-test functional patch** — closes the 5 test-coverage gaps marked low-priority at 0.7.1's reviewer pass. **R2-MED-7** BFS edge cases (+17 tests in `tests/gcp_iam_project_auditor.test.mjs`): disjoint cycles, disconnected subgraphs, terminate-at-first-admin (multi-admin chain), parallel branches to distinct admins, depthCap exact-match + one-short boundaries, depthCap=1 minimum, per-PATH visited Set semantics, malformed edges (null / missing-to / non-string-to), nonexistent edge targets, cycle through admin, self-loop on start, edge label fallback chain (label → displayName → key), fractional depthCap, parallel edges to same admin. **R2-MED-13** counter wiring (+15 parameterized): 5 v2 apiName strings (`projects.roles.list`, `projects.serviceAccounts.list`, `projects.serviceAccounts.keys.list`, `projects.serviceAccounts.getIamPolicy`, `listPolicies`) × 3 counter classes (throttle-retry, access-denied, wall-budget-exhausted). **R2-LOW-16/17** helper edges (+10): `_saEmailFromName` slash boundaries + control-char-before-slash; `_parseIso8601ToMs` UTC-vs-offset discriminator. **R2-HIGH-4** SDK loader graceful-degradation contract (+8): direct unit tests for `_loadGoogleApisIamAdminSdk` + `_loadOrgPolicySdk` missing-dep error branches. **R2-MED-12** `buildGcpAuthOptions` real-SDK fallback (+3 in `tests/gcp_auth.test.mjs`): generated PKCS#8 keypair + tmpdir SA keyfile exercises `_loadGoogleAuthLibrarySdk` end-to-end.

- **No production code changes** — pure-test functional patch. No plugin emissions changed; no soc2.json changes; no new SDK deps. Demonstrates the institutional discipline of separating test-coverage backfill from feature work.

- **Bundled staged peerDep bump** — `peerDependencies.nsauditor-ai` ^0.1.40 → ^0.1.65 (queued at 0.7.1 post-publish per `[[npm_tarball_replacement_trap]]` discipline to avoid a docs-only patch right after a fresh functional release). Pre-0.7.2 EE installs against deprecated CE versions emit `npm WARN deprecated` but install + work; post-0.7.2 installs cleanly against CE 0.1.66 only.

- **Plugin count UNCHANGED at 24**. **Coverage matrix UNCHANGED at 10/4/33** (pure-test patch — no plugin emissions changed). **EE regression: 5768/5768 across 898 suites; 66-session 100% green streak preserved.**

---

## 0.1.65 — docs-only: paired-release announcement for EE 0.7.1 EE-RT.22 v2 plugin 1025 R2 expansion (extends GCP IAM Project-Level Auditor from 3 dims to 7 dims; +4 new dims: custom-role permission audit + SA key custody + SA impersonation graph BFS + Organization Policy constraint enumeration; NEW `utils/gcp_auth.mjs` helper honors `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT`; **17 same-session reviewer folds = NEW HIGH-WATER MARK** vs 0.7.0's 12 (1 R-CRITICAL EE-RT.20 class recurrence catch + 7 R-HIGH + 8 R-MEDIUM + 1 R-LOW(+1 grouped)); plugin count UNCHANGED at 24; +22 new soc2.json mappings; new SDK deps `googleapis` + `@google-cloud/org-policy` in optionalDependencies; twenty-second consecutive trio-publish)

No code changes. CE 0.1.65 ships the same code as 0.1.40 → 0.1.64 with README/CHANGELOG updated for the paired EE 0.7.1 release.

**EE 0.7.1 paired-release highlights:**

- **EE-RT.22 v2 plugin 1025 R2 expansion** — closes all 4 v1-deferred dimensions of the GCP IAM Project-Level Auditor. Plugin grows from 3 dims to 7. **Dim 4** custom-role permission audit (CC6.1; `iam.projects.roles.list` view=FULL; `*` wildcard = CRITICAL, admin-equivalent permission intersection across `_ADMIN_EQUIVALENT_PERMISSIONS` 16-entry allowlist = HIGH). **Dim 5** SA key custody (CC6.1 + C1.1 dual-mapped; user-managed long-lived keys = HIGH — the canonical SA-credential-leakage class; 90-day rotation narrative-uplift). **Dim 6** SA impersonation graph BFS — flagship dim (CC6.1; mirrors plugin 1030 shadow-admin BFS adapted to GCP IAM data model; per-PATH visited Set for cycle defense; depth cap = 4; 2-hop = HIGH, 3+ hop = CRITICAL; project-scope impersonation grants surface independently as CRITICAL via R1-HIGH-2 reviewer fold). **Dim 7** Organization Policy constraint enumeration (CC6.6 + C1.1 dual-mapped; 4 sensitive constraints incl. `iam.disableServiceAccountKeyCreation`).

- **NEW `utils/gcp_auth.mjs` helper** — shared `buildGcpAuthOptions` honoring `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` env var. Closes the gap where GCP client libraries do NOT honor gcloud CLI's `auth/impersonate_service_account` config — pre-helper plugins 1024/1025 silently fell back to raw ADC when running locally against environments with `iam.disableServiceAccountKeyCreation` enforced. Three credential modes: keyFilename, pure ADC, ADC + impersonation via `google-auth-library`'s `Impersonated` class.

- **R-CRITICAL fold (R2-CRITICAL-1) — EE-RT.20 R1-CRITICAL-1 class recurrence catch.** soc2.json PASS-tier SA-key patterns silently failed to match when plugin emitted `(display: 'X')` optional segment between email and `has` clause. Production false-clean impact would have been ~100% on real GCP fixtures (every SA has `displayName` populated). Patterns rewritten to use `.*` to tolerate the optional segment.

- **Plugin count UNCHANGED at 24** (v2 = in-place expansion of plugin 1025, not new plugin). **Coverage matrix UNCHANGED at 10/4/33** — pure substrate-evidence depth uplift on already-covered CC6.1 / CC6.6 / C1.1 controls. **EE regression: 5715/5715 across 892 suites; 65-session 100% green streak preserved.**

- **Cross-repo privacy scrub (parallel non-functional work)** — operator-flagged CRITICAL privacy class at 0.7.1 review: shipped npm files MUST NOT contain operator-private references. Substitutions applied across all 3 repos for personal emails / internal repo paths / real account IDs. New memory `[[npm_package_privacy]]` pinned. Force-push history rewrite applied to CE + agent-skill public repos.

---

## 0.1.64 — docs-only: paired-release announcement for EE 0.7.0 MINOR-VERSION MILESTONE (NEW plugin 1025 GCP IAM Project-Level Auditor opening the v0.7.x cross-cloud-parity line; first plugin in the GCP-IAM-deep-audit cohort; 3 audit dimensions across CC6.1 + CC6.6 substrate evidence; 12 R1 reviewer folds (0 R-CRITICAL + 2 R-HIGH + 5 R-MEDIUM + 5 R-LOW — clean review pass); plugin count 23 → 24; 11 new soc2.json mappings; new SDK dep `@google-cloud/resource-manager`; twenty-first consecutive trio-publish)

---

## 0.1.63 — docs-only: paired-release announcement for EE 0.6.9 (patch-level EE-RT.21 v2 R2 reviewer-deferred-items cleanup for plugin 1024 GCP Cloud Storage Auditor; 5 R1 reviewer folds (0 R-CRITICAL + 1 R-HIGH + 1 R-MEDIUM + 3 R-LOW — clean review pass); plugin count UNCHANGED at 23; 3 new soc2.json mappings; NEW institutional pre-publish doc-consistency gate; twentieth consecutive trio-publish)

No code changes. CE 0.1.63 ships the same code as 0.1.40 → 0.1.62 with README/CHANGELOG updated for the paired EE 0.6.9 release.

**EE 0.6.9 paired-release highlights:**

- **Appendix A multi-cloud parity** — `utils/soc2_renderer.mjs:computeBucketStats` extended from AWS-S3-only filter to multi-cloud (AWS S3 + GCS). "Cloud Bucket Exposure Attestation" appendix now correctly surfaces plugin 1024 GCS findings alongside plugin 1020 AWS S3 findings. Filter lifted to a frozen Set `_CLOUD_BUCKET_AUDIT_SOURCES` per `[[emit_literal_set_drift]]`. Azure plugin 1022 intentionally excluded (commingled NSG/RBAC/Storage emissions + engine-projection constraint; deferred to a future plugin-1022 refactor cycle).
- **Evidence-gap soc2.json routing** — two new titlePattern entries route `_CAT_METADATA_UNREADABLE` + `_CAT_IAM_UNREADABLE` LOW + evidenceGap emissions explicitly to CC6.6. Pre-fold these emissions relied on the downstream renderer honoring the `evidenceGap: true` flag — but explicit titlePattern routing is the safer pattern per `[[soc2_titlepattern_anchor_drift]]`.
- **R1-HIGH-1 C1.1 dual-mapping fold** — reviewer caught rationale-vs-implementation drift: rationale text asserted "+ C1.1 confidentiality boundary" but the metadata-unreadable mapping shipped only under CC6.6. Added the parallel C1.1 entry. Restores cross-cloud parity with plugin 1020 S3 (whose `_CAT_ENCRYPTION_UNVERIFIABLE` also dual-maps to C1.1). Institutional learning: every claim in a soc2.json rationale must be implemented by the corresponding JSON structure.
- **NEW pre-publish doc-consistency gate** — introduced this cycle in `tasks/CLAUDE.md` after the 0.6.8 → user-caught doc drift. 22 doc-surface audit checklist (14 EE + 4 CE + 4 agent-skill files) + auto-grep + SOC 2 matrix invariant check. Codified as `[[pre_publish_doc_consistency_gate]]` auto-memory for cross-session persistence.
- **Plugin count UNCHANGED at 23**. Coverage matrix UNCHANGED at 10/4/33 — pure substrate-evidence quality uplift.
- **EE full regression: 5423/5423 across 851 suites; 61-session 100% green streak preserved.**

**Trio-publish institutionalization continued.** Paired with EE 0.6.9 + agent-skill 0.1.30 — **twentieth consecutive trio-publish across EE + CE + agent-skill in a single session** (0.4.5–0.6.9).

**Customer install (post-trio-publish):**

```bash
npm install -g nsauditor-ai@0.1.63 @nsasoft/nsauditor-ai-ee@0.6.9
npm install nsauditor-ai-agent-skill@0.1.30   # AI-coding-agent users
```

---

## 0.1.62 — docs-only: paired-release announcement for EE 0.6.8 (NEW plugin 1024 GCP Cloud Storage Auditor — first multi-cloud parity plugin in 6 months; 4 R1 reviewer folds (0 R-CRITICAL + 0 R-HIGH + 3 R-MEDIUM + 1 R-LOW — clean review pass); plugin count 22 → 23; 20 new soc2.json mappings; nineteenth consecutive trio-publish)

No code changes. CE 0.1.62 ships the same code as 0.1.40 → 0.1.61 with README/CHANGELOG updated for the paired EE 0.6.8 release.

**EE 0.6.8 paired-release highlights:**

- **NEW plugin 1024 GCP Cloud Storage Auditor** — first NEW EE plugin since 0.6.1 (six months); first multi-cloud parity plugin since the v0.6.x line opened. Audits Google Cloud Storage buckets against AICPA Trust Services Criteria 2017 across 6 dimensions mirroring plugin 1020 AWS S3 Auditor: bucket-level IAM public bindings (CC6.6 — allUsers = CRITICAL, allAuthenticatedUsers = HIGH), Uniform Bucket-Level Access enforcement (CC6.6 + C1.1 dual-mapped — closes legacy bucket-ACL false-PASS class), Object Versioning (C1.1 + A1.2 dual-mapped per S3 versioning precedent), Bucket Lock retention policy (C1.1 + C1.2 dual-mapped per S3 Object Lock COMPLIANCE-mode precedent; SEC 17a-4 / FINRA 4511 WORM-alignment), Customer-Managed Encryption Keys via Cloud KMS (CC6.1 four-tier custody ladder mirroring plugin 1140 v2 RDS), and bucket-level access logging (CC7.1 evidence acquisition).
- **Co-existing public-member-types fold** (R1-MEDIUM-1) — when both `allUsers` and `allAuthenticatedUsers` are present in different bindings, the CRITICAL finding surfaces the HIGH evidence (`alsoPublicAuthenticatedCount` + roles + narrative). Pre-fold the HIGH evidence was silently dropped at the precedence gate; distinct CC6.6 sub-postures have distinct remediation paths.
- **CMEK regex tightening** (R1-LOW-1) — full-format 6-segment regex `^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+(/cryptoKeyVersions/[^/]+)?$` replaces the substring check. Prevents `projects/x/oops/cryptokeys/k` adversarial-mimic false-PASS.
- **Cross-cloud parity dual-mappings** (R1-MEDIUM-1 mappings) — 5 new soc2.json entries dual-mapping GCS retention + versioning findings to C1.2 + A1.2 matching the AWS S3 (plugin 1020) precedents.
- **Conservative classifier severity consistency** (R1-MEDIUM-2) — run()-level per-bucket exception emits LOW + evidenceGap (not INFO), matching the metadata-error pattern in `_auditBucket`.
- **Institutional contract applied day-1**: EE-RT.13 PLUGIN_ID exported constant + Thread H equivalent (`_callGcsWithInstrumentation` with HTTP-code→AWS-style error normalization + AccessDenied counter + throttle-retry with wall budget) + ZDE `_stripControlChars` on every GCS-returned string surface + `result.ok===true` envelope per EE-RT.12.25.
- **New SDK dep**: `@google-cloud/storage` in optionalDependencies. Plugin 1021 (legacy GCP Cloud Scanner) keeps its dynamic import.
- **Plugin count 22 → 23**. Coverage matrix UNCHANGED at 10/4/33 — pure substrate-evidence depth uplift on already-covered controls.
- **EE full regression: 5415/5415 across 851 suites; 60-session 100% green streak preserved.**

**Trio-publish institutionalization continued.** Paired with EE 0.6.8 + agent-skill 0.1.29 — **nineteenth consecutive trio-publish across EE + CE + agent-skill in a single session** (0.4.5–0.6.8).

**Customer install (post-trio-publish):**

```bash
npm install -g nsauditor-ai@0.1.62 @nsasoft/nsauditor-ai-ee@0.6.8
npm install nsauditor-ai-agent-skill@0.1.29   # AI-coding-agent users
```

---

## 0.1.61 — docs-only: paired-release announcement for EE 0.6.7 (patch-level R2 reviewer-deferred-items cleanup cycle — EE-RT.16 v3.1 plugin 1170 SG-reference-graph edge dedup + EE-RT.20.5 v6.1 plugin 1200 CloudWatch Logs probe retry-on-empty parity; 4 R1 reviewer folds (0 R-CRITICAL + 0 R-HIGH + 1 R-MEDIUM + 3 R-LOW — clean review pass) + 1 unanticipated `_retryOnNotFound` two-phase restructure (caught by test interaction); plugin count UNCHANGED at 22; soc2.json UNCHANGED; eighteenth consecutive trio-publish)

No code changes. CE 0.1.61 ships the same code as 0.1.40 → 0.1.60 with README/CHANGELOG updated for the paired EE 0.6.7 release.

**EE 0.6.7 paired-release highlights:**

- **Plugin 1170 SG-reference-graph edge dedup (the substrate-evidence headline)** — `_buildSgReferenceGraph` now dedupes edges by `(sourceGroupId, targetGroupId)` with `ports` aggregated as array. Pre-fold a real-world ALB-fronting-app SG (3 ingress perms for ports 80/443/8080 all referencing the same source SG) emitted 3 distinct edges A→B; the BFS treated each as a separate chain, inflating auditor-visible `chainCount` 2-5× and exhausting per-target chain caps on noise rather than on genuinely distinct reachability paths. Post-fold the BFS sees exactly 1 chain per distinct (source, target) pair — auditor visibility into genuinely distinct exposure paths restored. `isCrossVpc` aggregation is AND-semantic — if ANY pair is same-VPC, the merged edge is treated as same-VPC (per `[[conservative_classifier_principle]]`: walk a possibly-same-VPC chain rather than silently skip).
- **Plugin 1200 CloudWatch Logs probe retry-on-empty parity (the long-tail consistency headline)** — the v6 CWL Logs probe was asymmetric: `DescribeLogGroups` returns `logGroups: []` (NOT a thrown exception) on missing groups, so the shared `_retryOnNotFound` helper's thrown-NotFound retry path never fired. A freshly-created CWL log group probed within seconds of creation could false-DEAD. Post-fold `_retryOnNotFound` accepts an optional retry-on-result predicate; the CWL call site passes a predicate that fires retry when the response carries no exact-name match (covers both empty and prefix-only-sibling responses). Eventual-consistency parity now consistent across IAM / Lambda / SNS / SQS / EventBridge API destination / CloudWatch Logs.
- **Two-phase restructure of `_retryOnNotFound`** — initially the result-based retry was added inside the existing try block, but a compound-path test interaction (transient empty → second-call throws `ResourceNotFoundException`) caused 3 total network calls (initial + result-retry + thrown-retry). Restructured to two mutually-exclusive phases — Phase 1 = initial call + thrown-NotFound retry; Phase 2 = result-based retry — capping total calls at 2 on all compound paths. The per-call-site outer catch routes a second-call thrown error (NotFound → DEAD; AccessDenied → UNVERIFIABLE).
- **R-MEDIUM-1 reviewer fold — arrival-order independence** locked with a second regression fixture mirroring the first (SAME-VPC pair declared first, cross-VPC pair second) + JSDoc tightened to call out the AND-semantic explicitly.
- **R-LOW-1 reviewer fold — partial-render contract** on malformed port specs in the array documented + 2 regression fixtures.
- **R-LOW-2 reviewer fold — `_portKeys` scratch lifetime** documented at the function-signature comment so future refactor can't expose the dedup index.
- **R-LOW-1 reviewer fold — compound-path coverage** with 2 new tests (transient empty → second-call AccessDenied → UNVERIFIABLE / transient empty → second-call thrown RNF → DEAD). Both verify total network calls = 2 — drove the two-phase restructure.
- **soc2.json UNCHANGED** — no new emission categories (internal graph structure + retry-policy refinement).
- **Plugin count UNCHANGED at 22**; coverage matrix UNCHANGED at 10/4/33.
- **EE full regression: 5314/5314 across 834 suites; 59-session 100% green streak preserved.**

**Trio-publish institutionalization continued.** Paired with EE 0.6.7 + agent-skill 0.1.28 — **eighteenth consecutive trio-publish across EE + CE + agent-skill in a single session** (0.4.5–0.6.7).

**Customer install (post-trio-publish):**

```bash
npm install -g nsauditor-ai@0.1.61 @nsasoft/nsauditor-ai-ee@0.6.7
npm install nsauditor-ai-agent-skill@0.1.28   # AI-coding-agent users
```

---

## 0.1.60 — docs-only: paired-release announcement for EE 0.6.6 (minor cycle — EE-RT.16 v3 plugin 1170 SG→SG transitive chain reachability + EE-RT.20.5 v6 plugin 1200 dead-target probe warm-up (IAM role + EventBridge API destination + CloudWatch Logs); 5 R1 reviewer folds (1 R-HIGH + 2 R-MEDIUM + 2 R-LOW; 0 R-CRITICAL — clean review pass); plugin count UNCHANGED at 22; seventeenth consecutive trio-publish)

No code changes. CE 0.1.60 ships the same code as 0.1.40 → 0.1.59 with README/CHANGELOG updated for the paired EE 0.6.6 release.

**EE 0.6.6 paired-release highlights:**

- **SG→SG transitive chain reachability (the substrate-evidence headline)** — plugin 1170 (`aws-ec2-sg-perimeter-auditor`) gains v3 transitive reachability analysis. Pre-v3, each EC2 Security Group was audited in isolation: a SG with no direct public-CIDR ingress would emit the PASS-tier "no direct public-internet ingress CIDR rules" finding — even if it was transitively reachable from the internet through a chain of `UserIdGroupPairs` SG-references. Post-v3, the plugin builds the SG-reference graph, identifies public-CIDR roots (0.0.0.0/0 / ::/0 ingress), and BFS-walks the graph with cycle defense, depth cap (default 5, max 20, operator-tunable), and per-target chain cap (default 10, max 100). 2-hop chains emit **HIGH**; 3+ hop chains emit **CRITICAL** (operator-blindness principle: deeper chains are less likely to be noticed in a per-SG review). Cross-VPC edges are skipped (out-of-scope for v3 v1; surfaced as INFO trailer). New operator opts: `skipTransitiveReachability` / `transitiveChainDepthCap` / `transitiveChainsPerTargetCap` / `transitiveChainSamplesPerFindingCap`. v3 v1 documented limitation: per-hop port-flow tracked but NOT intersected (walkthroughRequired=true on every transitive finding).
- **Dead-target probe warm-up (the long-tail closure)** — plugin 1200 v6 closes the 0.6.5 reviewer-deferred long-tail of unverifiable EventBridge target ARN shapes. New probes for IAM role (`iam:GetRole`), EventBridge API destination (`events:DescribeApiDestination`), and CloudWatch Logs (`logs:DescribeLogGroups` with exact-name disambiguation guard so prefix-match siblings don't false-LIVE). New SDK deps `@aws-sdk/client-iam` + `@aws-sdk/client-cloudwatch-logs` (both in optionalDependencies). **Operator note**: `iam:GetRole` is a global API resolving per-partition (aws / aws-cn / aws-us-gov / ISO). Orchestrators wiring `opts._iamClient` must construct a single global IAM client per-partition (NOT per-region). Documented at `_loadIamSdk` per R-MEDIUM-2 reviewer fold.
- **R-HIGH-1 reviewer fold — BFS short-circuits enqueue past per-target cap**: pre-fold the plugin 1170 v3 BFS marked the target truncated but kept enqueueing further work through the capped target, cloning `path` and `visited` Sets each frame. On hub-and-spoke topologies (common in shared-services VPCs with 200+ SGs and fan-out ≥10), this produced path-enumeration explosion with O(paths × depth) heap usage — multi-second hang + 100+MB transient heap on pathological accounts. Post-fold: when the per-target cap is hit, BFS skips enqueueing through that edge entirely. Regression test pins hub-and-spoke fixture.
- **R-MEDIUM-1 reviewer fold — IAM `NoSuchEntityException` lifted into `_DEAD_TARGET_NOTFOUND_ERROR_NAMES` Set**: pre-fold the bare disjunction `err.name === "NoSuchEntityException"` at the IAM catch site bypassed the Set, AND the `_retryOnNotFound` wrapper was silently disabled for IAM (the canonical worst-case for AWS eventual consistency — IAM lag 10-30s documented). Per `[[emit_literal_set_drift]]` (now 9× cumulative recurrence of this class across the EE codebase), bare literals lift to the Set. Post-fold: `"nosuchentityexception"` and `"nosuchentity"` added to the Set; bare disjunction collapsed; eventual-consistency retry restored for IAM (a freshly-created role added to an EventBridge rule within ~30s of probe time now retries before confirming DEAD instead of emitting a false-DEAD companion-LOW).
- **R-MEDIUM-2 reviewer fold — IAM partition-routing contract documented**: orchestrator-facing contract surfaced at `_loadIamSdk` so GovCloud / aws-cn / ISO operators don't construct a regional IAM client by mistake.
- **R-LOW-2 reviewer fold — plugin 1170 v3 depth-cap-hit surfaced separately from per-target-cap**: pre-fold a graph deeper than `transitiveChainDepthCap` silently truncated without operator-visible signal — false-CLEAN class on deeply-buried CRITICAL exposures. Post-fold: `_walkTransitiveReachability` returns `depthCapHit: boolean`; the INFO trailer distinguishes "raise chainsPerTargetCap" from "raise depthCap" with separate reason strings.
- **R-LOW-2 reviewer fold — plugin 1200 v6 API destination ARN regex future-proofed**: trailing `/` made optional so future AWS ARN shapes without UUID suffix don't false-malformed.
- **R2 reviewer-deferred (queued for 0.6.7)**: plugin 1170 v3 edge-dedup in `_buildSgReferenceGraph` (multi-rule SG references currently inflate chain counts 2-5×) + plugin 1200 v6 Logs probe retry-on-empty parity with Lambda/SNS/SQS + R-NIT documentation folds.
- **3 new soc2.json mappings** under CC6.6 (transitive-public HIGH + CRITICAL + INFO truncation trailer).
- **EE full regression: 5304/5304 across 834 suites; 58-session 100% green streak preserved.**

**Trio-publish institutionalization continued.** Paired with EE 0.6.6 + agent-skill 0.1.27 — **seventeenth consecutive trio-publish across EE + CE + agent-skill in a single session** (0.4.5–0.6.6).

**Customer install (post-trio-publish):**

```bash
npm install -g nsauditor-ai@0.1.60 @nsasoft/nsauditor-ai-ee@0.6.6
npm install nsauditor-ai-agent-skill@0.1.27   # AI-coding-agent users
```

---

## 0.1.59 — docs-only: paired-release announcement for EE 0.6.5 (patch-level v4-reviewer-cleanup cycle — EE-RT.20.4 plugin 1200 v5: R-NIT named-constants + targetVerificationReason sentinel observability + sessionToken cross-plugin sweep (18 plugins) + dead-target companion-LOW (Lambda + SNS + SQS); 5 R1 reviewer folds; plugin count UNCHANGED at 22; sixteenth consecutive trio-publish)

No code changes. CE 0.1.59 ships the same code as 0.1.40 → 0.1.58 with README/CHANGELOG updated for the paired EE 0.6.5 release.

**EE 0.6.5 paired-release highlights:**

- **sessionToken cross-plugin sweep (the operator-impact headline)** — 18 EE AWS plugins (1020 through 1200) now thread `sessionToken` through their AWS-SDK credentials block. Pre-0.6.5, auditors using `aws sts assume-role` (the canonical cross-account audit pattern) saw all auto-loaded clients fail signing because the temporary `sessionToken` was silently dropped. Post-0.6.5: AssumeRole-style auditor credentials work uniformly across the entire EE catalog. New source-level regression test pins the contract.
- **Dead-target companion-LOW (the substrate-evidence headline)** — closes the EE 0.6.4 R-HIGH-2 documented limitation. Plugin 1200 now probes per-target liveness for the 3 most-common EventBridge target types: Lambda (`lambda:GetFunction` on full qualified ARN — alias/version correctness verified server-side), SNS (`sns:GetTopicAttributes`), and SQS (`sqs:GetQueueUrl` + `sqs:GetQueueAttributes` — partition-aware via SDK URL resolution). When at least one verified rule contains targets pointing to deleted resources, the plugin emits a **companion LOW finding alongside the PASS verdict** carrying the affected ARNs (capped at 10 + `deadTargetArnsTruncated` count). New operator opts: `skipTargetLivenessProbe: true` + `deadTargetProbeTimeoutMs`.
- **Three deferred target types** (IAM role + API destination + CloudWatch Logs) queued for 0.6.6 — would add 3-4 IAM grants. Unknown ARN shapes currently route to UNVERIFIABLE per the conservative-classifier discipline.
- **R-HIGH-1 reviewer fold — case-insensitive NotFound matching**: defends against future AWS SDK case changes per `[[aws_string_case_normalization]]` (15× recurrent class). Pre-fold a future `aws.simplequeueservice.*` (lowercase variant) would have crashed the region scan; post-fold the matcher is case-insensitive at the boundary.
- **R-HIGH-2 reviewer fold — one-retry on NotFound (eventual-consistency defense)**: freshly-created Lambda/SNS/SQS resources (added to EB rule within ~30s of probe time) may transiently return `ResourceNotFoundException`. Pre-fold this emitted false-DEAD findings on legitimately-active resources — operator-credibility hit. Post-fold: one retry with 750ms backoff before confirming DEAD.
- **R-HIGH-3 reviewer fold — Lambda probe passes FULL qualified ARN** to `GetFunction.FunctionName` (alias `PROD` pointing to a deleted version surfaces as DEAD instead of false-LIVE).
- **R-HIGH (Explore) reviewer fold — parallel probes via Promise.all** with per-target timeout (default 2s; operator-tunable). Latency-bounded fan-out across N targets per rule.
- **R-MEDIUM-1 reviewer fold — SQS partition-aware via `GetQueueUrl`** instead of synthesized URL. Pre-fold the synthesized `amazonaws.com` URL would have thrown `UnknownEndpoint` on aws-cn / aws-us-gov / aws-iso partitions, crashing the region scan.
- **Sentinel observability — `targetVerificationReason` enum** on rule shape (AccessDenied / SdkUnavailable / BeyondCap / SkippedByOpts). Auditors drill down by failure mode instead of seeing opaque `targetCount: null`.
- **R-NIT named-constants consolidation** — frozen Set `SH_HUB_NOT_ENABLED_ERROR_NAMES` lifts 2 bare-string sites in SecurityHub probe helpers per `[[emit_literal_set_drift]]`.
- **Plugin count UNCHANGED at 22**; coverage matrix UNCHANGED at 10/4/33 — pure evidence-acquisition depth uplift on CC7.1.

**Upgrade guidance:**

- **Auditors using AssumeRole-style credentials on any EE plugin** — Upgrade. EE 0.6.4 and earlier silently dropped `sessionToken` across all 18 plugins. This blocks cross-account audits with temporary credentials.
- **Customers with EventBridge rules routing GuardDuty / Inspector2 findings to Lambda / SNS / SQS targets** — Upgrade. Dead-target companion-LOW closes a real false-PASS class for rules still referencing deleted resources.
- **GovCloud / aws-cn / ISO-partition operators using SQS targets** — Upgrade. Pre-fold SQS URL synthesis assumed commercial AWS and would have thrown `UnknownEndpoint` on non-commercial partitions.
- **Cost-sensitive scheduled runs** — Set `skipTargetLivenessProbe: true` to preserve 0.6.4 dim cost profile (per-target probes add latency).

See [EE 0.6.5 release notes](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee/v/0.6.5) for full per-fold breakdown.

**Customer install (paired):**

```bash
npm install -g nsauditor-ai@0.1.59 @nsasoft/nsauditor-ai-ee@0.6.5
npm install nsauditor-ai-agent-skill@0.1.26   # AI-coding-agent users
```

---

## 0.1.58 — docs-only: paired-release announcement for EE 0.6.4 (patch-level reviewer-cleanup cycle — EE-RT.20.3 plugin 1200 v4: EventBridge target verification + multi-failedAccount surface + trigger uniformity; 5 R1 reviewer folds incl. R-HIGH-1 cap-skew classifier closure; plugin count UNCHANGED at 22; fifteenth consecutive trio-publish)

No code changes. CE 0.1.58 ships the same code as 0.1.40 → 0.1.57 with README/CHANGELOG updated for the paired EE 0.6.4 release.

**EE 0.6.4 paired-release highlights:**
- **EventBridge target verification (R-HIGH-2)** — closes the substrate-without-sink false-PASS class at the RULE level. Pre-fold, a rule could be PASS even with zero `Targets` (sink-less rule routing findings nowhere); post-fold `events:ListTargetsByRule` verifies each matched rule has ≥1 target. New MEDIUM `*-alerting-destination-targetless` verdict for sink-less rules.
- **Multi-failedAccount surface (R-MEDIUM-2)** — Inspector2 `BatchGetAccountStatus` helper now returns `failedAccounts: <array>` (was singular pre-fold; the rest of failed accounts silently dropped on delegated-admin scans). Caller emits one LOW per failed account with `accountId` + `errorCode` + `errorMessage` in details.
- **Trigger uniformity (R-LOW-2)** — GuardDuty alerting-destination trigger gates on `detector.Status === ENABLED` (matches Inspector2's enabled-only semantic). SUSPENDED detectors no longer noise the alerting check.
- **R-HIGH-1 reviewer fold — cap-skew classifier closure**. Pre-fold, rules 1-10 target-less + rules 11+ beyond verification cap → emitted MEDIUM TARGETLESS. But rule 11 could be the actual sink (cap-skew false-MEDIUM). Post-fold: emits LOW UNVERIFIABLE with `capExceeded: true` and explicit "raise `targetVerificationRuleCap`" remediation. Conservative-classifier discipline restored.
- **R-HIGH consolidated reviewer fold** — `_listEventBridgeRuleTargets` pagination loop (AWS historical max 5 targets per rule but API supports NextToken; defensive hard-cap 500) + JSDoc clarity on return shape.
- **R-MEDIUM-1 reviewer fold — multi-failedAccount per-region emission cap**. Pre-fold worst-case = 100 failed accounts × 17 regions = 1700 individual LOWs (finding-surface pollution). Post-fold per-region cap of 10 + rollup LOW per region with `omittedCount` + `sampledOmittedAccountIds: array`. Surface reduced ~9× while preserving operator-actionable evidence at the head.
- **R-HIGH-2 reviewer fold — dead-target documented-limitation note**. Target COUNT verified, per-target LIVENESS not (Target.Arn could point to deleted Lambda / detached SNS topic). Per-target liveness probes would require ~6 new IAM grants on Lambda / SNS / SQS / etc. Companion-LOW finding queued for 0.6.5; soc2.json PASS rationale now documents the limitation explicitly.
- **New operator opts** — `skipEventBridgeTargetVerification: true` (opt-out for cost-sensitive runs or operators without `events:ListTargetsByRule` IAM grant) + `targetVerificationRuleCap: 1..100` (per-rule verification cap; default 10).
- **Plugin count UNCHANGED at 22**; coverage matrix UNCHANGED at 10 covered / 4 partial / 33 OOS — pure evidence-depth hardening on CC7.1.

**Upgrade guidance:**
- **Customers running plugin 1200 on EE 0.6.3** — Upgrade. The target-verification dim closes a real false-PASS class at the rule level.
- **Customers running delegated-admin Inspector2 scans across member accounts** — Upgrade. EE 0.6.3 silently dropped all but the first failed account per region; 0.6.4 surfaces each (capped at 10 + rollup per region).
- **Customers with cost-sensitive scheduled runs OR no events:ListTargetsByRule IAM grant** — Set `skipEventBridgeTargetVerification: true` to preserve the 0.6.3 dimension cost profile (verdict routes to LOW UNVERIFIABLE — correct conservative-classifier output when target-presence is unknown).

See [EE 0.6.4 release notes](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee/v/0.6.4) for full per-fold breakdown.

**Customer install (paired):**

```bash
npm install -g nsauditor-ai@0.1.58 @nsasoft/nsauditor-ai-ee@0.6.4
npm install nsauditor-ai-agent-skill@0.1.25   # AI-coding-agent users
```

---

## 0.1.57 — docs-only: paired-release announcement for EE 0.6.3 (patch-level evidence-acquisition extension — EE-RT.20.2 plugin 1200 v3: alerting-destination dim closes substrate-without-sink false-PASS class for GuardDuty/Inspector2; R-CRITICAL-1 Inspector Classic ARN-collision fold + R-HIGH-1 SH-only PASS narrative split + R-HIGH-3 EventBridge content-filter grammar; plugin count UNCHANGED at 22; fourteenth consecutive trio-publish)

No code changes. CE 0.1.57 ships the same code as 0.1.40 → 0.1.56 with README/CHANGELOG updated for the paired EE 0.6.3 release.

**EE 0.6.3 paired-release highlights:**
- **Alerting-destination dim (NEW)** — closes the substrate-without-sink false-PASS class for GuardDuty + Inspector2. Verifies at least one of EventBridge rule (source=`aws.guardduty` / `aws.inspector2`) OR SecurityHub product subscription is wired per service per region. Without one of these routing paths, findings live only in the AWS service console — no proactive paging, no SOC 2 monitoring-evidence stream.
- **Verdict tiers** (per service per region): PASS `alerting-destination-present` (EB rule present) / MEDIUM `alerting-destination-sh-only` (SH aggregates but no paging guarantee; auditor walkthrough required to confirm SH → downstream paging) / HIGH `alerting-destination-missing` (no path; substrate-without-sink class) / LOW `alerting-destination-unverifiable` (AccessDenied / SDK unavailable; conservative classifier).
- **R-CRITICAL-1 reviewer fold** — SecurityHub product ARN substring collision closure (Inspector Classic vs Inspector2). Pre-fold the substring `:product/aws/inspector` matched BOTH Inspector Classic (deprecated 2024) AND Inspector2 — a stale Classic subscription emitting zero findings would have falsely PASSed the Inspector2 dim. Post-fold: boundary-anchored helper with strict `/aws/inspector2` constant.
- **R-HIGH-1 reviewer fold** — SH-only path is institutionally insufficient (SecurityHub aggregates findings but doesn't guarantee proactive paging out). Post-fold: SH-only emits MEDIUM (was PASS pre-fold) with walkthrough prompt to confirm operator has wired an `aws.securityhub` EventBridge rule downstream.
- **R-HIGH-3 reviewer fold** — EventBridge content-filter grammar (`{prefix: "aws."}`, `{wildcard: "aws.guard*"}`). Pre-fold the source matcher was strict-equality; catch-all routing rules emitted false-HIGH "no destination." Post-fold: `_eventBridgeSourceMatches` helper recognizes string + prefix + wildcard forms (case-insensitive; regex-meta escape in wildcard pattern for defense against operator IaC).
- **Inspector2 helper hardening (R-MEDIUM-2 + item d)** — `_getInspector2AccountStatus` now returns `{accountStatus, accessDenied, failedAccount}` (was `null | <obj>` conflating four cases). New `_CAT_INS_FAILED_ACCOUNT` LOW surfaces AWS-published `failedAccounts[].errorCode + errorMessage` instead of generic UNVERIFIABLE.
- **New SDK deps** — `@aws-sdk/client-eventbridge` + `@aws-sdk/client-securityhub` added to optionalDependencies. When unavailable, the dimension downgrades to LOW + evidenceGap; rest of plugin 1200 continues uninterrupted.
- **Plugin count UNCHANGED at 22**; coverage matrix UNCHANGED at 10 covered / 4 partial / 33 OOS — pure substrate-evidence depth uplift on CC7.1 controls already classified as 'covered'.

**Upgrade guidance:**
- **Customers running plugin 1200 on EE 0.6.0 / 0.6.1 / 0.6.2** — Upgrade. The substrate-without-sink false-PASS class affects every plugin 1200 deployment.
- **Customers running Amazon Inspector Classic alongside Inspector2** — Upgrade. The R-CRITICAL ARN-collision closure prevents a false-PASS from stale Classic subscriptions.
- **Customers using `{prefix}` / `{wildcard}` content-filter EventBridge rules** — Upgrade. Catch-all routing rules now match correctly.
- **Customers with cost-sensitive scheduled runs** — `skipAlertingDestination: true` opts out of the new dimension entirely.

See [EE 0.6.3 release notes](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee/v/0.6.3) for full per-fold breakdown.

**Customer install (paired):**

```bash
npm install -g nsauditor-ai@0.1.57 @nsasoft/nsauditor-ai-ee@0.6.3
npm install nsauditor-ai-agent-skill@0.1.24   # AI-coding-agent users
```

---

## 0.1.56 — docs-only: paired-release announcement for EE 0.6.2 (patch-level evidence-acquisition extension — EE-RT.20.1 plugin 1200 v2: multi-region enumeration + FindingPublishingFrequency check + Inspector2 baseline expansion; closes FedRAMP / StateRAMP / IL5+ false-PASS class for GovCloud + ISO regions; plugin count UNCHANGED at 22; thirteenth consecutive trio-publish)

No code changes. CE 0.1.56 ships the same code as 0.1.40 → 0.1.55 with README/CHANGELOG updated for the paired EE 0.6.2 release.

**EE 0.6.2 paired-release highlights:**
- **Multi-region GuardDuty + Inspector2 enumeration** (closes the single-region false-PASS class). `ec2:DescribeRegions` enumerates opted-in regions; per-region dispatch; per-region findings carry region tag. Operator opts: `regions: string[]` (filter to subset), `skipMultiRegion: true` (cost-sensitive opt-out), `regionListCap` (1..256 clamp; default 64).
- **GovCloud + ISO region support** — closes a **FedRAMP / StateRAMP / IL5+ false-PASS class**: pre-0.6.2 region regex silently rejected 4-part region IDs (`us-gov-east-1` / `us-iso-east-1` / `us-isob-east-1` / `us-isof-south-1`); operator passing those regions explicitly got silent skip. Post-fold regex admits both 3-part and 4-part forms.
- **GuardDuty `FindingPublishingFrequency` check** — CC7.1 detection-latency. 4 outcomes (PASS optimal / LOW suboptimal / LOW unverifiable for null detector or unknown enum). Operator-tunable baseline (`gdFrequencyPassFrequency`); default FIFTEEN_MINUTES. Ordering-based comparison — a detector publishing more frequently than the operator-tuned baseline still emits PASS rather than misclassified LOW.
- **Inspector2 baseline expansion** — `lambdaCode` (Lambda code scanning) + `codeRepository` (Inspector2 GitHub/GitLab scanning, GA 2024+) added to institutional baseline. Operators with Inspector2 enabled but the newer scan-targets disabled see a partial-coverage MEDIUM finding with the disabled resources named, instead of false-CLEAN PASS.
- **Soft-degrade** — EC2 SDK load failure or `DescribeRegions` AccessDenied → fall back to client's configured region + emit distinct LOW finding pinpointing the IAM gap.
- **Backward compatibility** — Operators on EE 0.6.1 who passed singular GuardDuty or Inspector2 clients into the plugin's test seam keep legacy single-region behavior. No 0.6.1 integrations break on upgrade.
- **Plugin count UNCHANGED at 22**; coverage matrix UNCHANGED at 10 covered / 4 partial / 33 OOS — pure substrate-evidence depth uplift on CC7.1 controls already classified as 'covered'.

**Upgrade guidance:**
- **GovCloud, ISO, or ISO-B operators on EE 0.6.0 / 0.6.1** — Upgrade. The earlier region regex silently skipped 4-part region IDs.
- **Multi-region AWS operators on EE 0.6.0 / 0.6.1** — Upgrade. Single-region scope previously masked per-region posture gaps.
- **Single-region commercial-AWS operators on EE 0.6.1** — Optional. Set `skipMultiRegion: true` to preserve 0.6.1 behavior; the FindingPublishingFrequency and Inspector2 baseline-expansion checks still apply.

See [EE 0.6.2 release notes](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee/v/0.6.2) for full per-fold breakdown.

**Customer install (paired):**

```bash
npm install -g nsauditor-ai@0.1.56 @nsasoft/nsauditor-ai-ee@0.6.2
npm install nsauditor-ai-agent-skill@0.1.23   # AI-coding-agent users
```

---

## 0.1.55 — docs-only: paired-release announcement for EE 0.6.1 (patch-level new-plugin extension — EE-RT.20 v1 NEW plugin 1200 AWS Inspector2 / GuardDuty Enablement Auditor; plugin count 21 → 22; first AWS-managed-threat-detection substrate audit; twelfth consecutive trio-publish)

No code changes. CE 0.1.55 ships the same code as 0.1.40 → 0.1.54 with README/CHANGELOG updated for the paired EE 0.6.1 release.

**EE 0.6.1 paired-release highlights:**
- **NEW plugin 1200 AWS Inspector2 / GuardDuty Enablement Auditor** — plugin count 21 → 22 (second plugin-count increase in the v0.6.x line). First AWS-managed-threat-detection substrate audit; bundles GuardDuty + Inspector2 per the plugin 1150 multi-service precedent.
- **4 active SOC 2 substrate-evidence dimensions** (dim 5 org-scope deferred to v2): GuardDuty Detector enablement per region (CC7.1 — HIGH `gd-not-enabled` institutional silent-blind class), GuardDuty protection-feature coverage (CC7.1 — institutional baseline S3_DATA_EVENTS / EKS_AUDIT_LOGS / EBS_MALWARE_PROTECTION / RDS_LOGIN_EVENTS / LAMBDA_NETWORK_LOGS / RUNTIME_MONITORING), Inspector2 enablement (CC7.1 + CC7.2 — DISABLED/SUSPENDED = HIGH silent-blind for CVE coverage on EC2/ECR/Lambda fleet), Inspector2 scan-target coverage (CC7.1 zero / CC7.2 partial — institutional baseline {EC2, ECR, Lambda}).
- **6 same-session R1 reviewer folds** (network-security + Explore in parallel): **R1-CRITICAL-1 soc2.json titlePattern misalignment closure** (4 patterns; would have silently failed CC7.1/CC7.2 compliance routing — every plugin 1200 finding routes correctly post-fold) + R1-CRITICAL-1 AccessDenied distinct findings + R1-CRITICAL-2 legacy DataSources case normalization + R1-HIGH-2 SUSPENDED/DISABLED Detector Status guard + R1-HIGH-3/4 dead-code drift closures.
- **4 R2 reviewer-deferred** (queued in EE-RT.20.1): all-regions enumeration / FindingPublishingFrequency check / alerting-destination check / BatchGetAccountStatus contract verification.
- **+52 new tests**; EE full regression: 5096/5096 across 803 suites; **54-session 100% green streak preserved**.
- **7 new soc2.json rules** (4 CC7.1 + 3 CC7.2) — all anchored to actual plugin emission strings.
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty (plugin 1200 deepens evidence on already-covered CC7.1 + CC7.2).
- **CE binary unchanged.**
- **Twelfth consecutive trio-publish across EE + CE + agent-skill** — 0.4.5–0.6.1 (12 ship cycles).

```bash
npm install -g nsauditor-ai@0.1.55 @nsasoft/nsauditor-ai-ee@0.6.1
npm install nsauditor-ai-agent-skill@0.1.22  # AI-coding-agent users
```

---

## 0.1.54 — docs-only: paired-release announcement for EE 0.6.0 (minor-version milestone — EE-RT.19 v1 NEW plugin 1160 AWS VPC Endpoints / PrivateLink Auditor; plugin count 20 → 21; first plugin to specifically audit the PrivateLink isolation boundary)

No code changes. CE 0.1.54 ships the same code as 0.1.40 → 0.1.53 with README/CHANGELOG updated for the paired EE 0.6.0 release.

**EE 0.6.0 paired-release highlights:**
- **NEW plugin 1160 AWS VPC Endpoints / PrivateLink Auditor** — plugin count 20 → 21 (first new plugin since EE 0.4.7 introduced plugin 1190; entire v0.5.x line was evidence-quality + surface widening on existing 20 plugins).
- **4 SOC 2 substrate-evidence dimensions**: endpoint resource policy permissive principals (CC6.6 — CRITICAL on unconditional wildcard breaking PrivateLink isolation), PrivateDNS enabled (CC6.6 — MEDIUM silent-bypass when Interface + PrivateDnsEnabled=false), endpoint state (A1.2 + CC7.2 — HIGH `failed` silent-failure class), endpoint type substrate disclosure (Privacy + CC6.6).
- **Clean reviewer pass** (0 R-CRITICAL + 0 R-HIGH); 2 R-MEDIUM/NIT folded same-session (unknown-type fail-safe + Effect case-insensitivity pin).
- **+59 new tests** (57 base + 2 reviewer-fold pins); full EE regression: 5044/5044 across 792 suites; 51-session 100% green streak preserved.
- **7 new soc2.json mapping rules** (5 CC6.6 + 2 CC7.2/A1.2 dual-mapped). Coverage matrix UNCHANGED at 10/4/33 — pure substrate-evidence depth uplift.
- **No new SDK dependencies** — `@aws-sdk/client-ec2` already declared since EE 0.4.5.
- **Eleventh consecutive trio-publish across EE + CE + agent-skill in a single session** — 0.4.5/0.4.6/0.4.7/0.4.8/0.4.9/0.5.0/0.5.1/0.5.2/0.5.3/0.5.4/0.6.0.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.54 @nsasoft/nsauditor-ai-ee@0.6.0` (+ `npm install nsauditor-ai-agent-skill@0.1.21` for AI-coding-agent users).

---

## 0.1.53 — docs-only: paired-release announcement for EE 0.5.4 (cross-plugin Thread H sweep in v0.5.x — §7.5 _promote*FromKms signature hardening on plugin 1140 v2 + 1180 v2 + §8 operator-config DoS caps on plugin 1170 v2; clean reviewer pass; final v0.5.x close-out cycle)

No code changes. CE 0.1.53 ships the same code as 0.1.40 → 0.1.52 with README/CHANGELOG updated for the paired EE 0.5.4 release.

**EE 0.5.4 paired-release highlights:**
- **§7.5 — `_promote*FromKms` cross-plugin signature hardening** (plugin 1140 v2 + plugin 1180 v2): accepts BOTH legacy `keyManager` string OR new `keyManagerByArn: Map<arn, keyManager>` — Map form looks up by `finding.details.kmsKeyArn` (single source of truth, closes caller-side parallel-threading false-CLEAN class).
- **§8 — Operator-config DoS caps** (plugin 1170 v2): new `_OPERATOR_CONFIG_MAX_ENTRIES = 1000` bounds `additionalRestrictedPorts` / `additionalRestrictedPortNames` / `additionalSystemManagedSgNamePrefixes`. Operator-tunable caps. Defends against hostile config-injection DoS.
- **Clean reviewer pass** (0 R-CRITICAL + 0 R-HIGH; 2 R-MEDIUM coverage gaps + 1 R-LOW edge-case folded same-session).
- **+20 new tests this cycle**; full EE regression: 4982/4982; 50-session 100% green streak preserved.
- **Coverage matrix UNCHANGED at 10/4/33** — pure structural-discipline tightening.
- **Tenth consecutive trio-publish across EE + CE + agent-skill in a single session** — 0.4.5/0.4.6/0.4.7/0.4.8/0.4.9/0.5.0/0.5.1/0.5.2/0.5.3/0.5.4. **v0.5.x close-out cycle**; ready for 0.6.0 milestone (EE-RT.19 VPC Endpoints / PrivateLink Auditor NEW plugin recommended).

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.53 @nsasoft/nsauditor-ai-ee@0.5.4` (+ `npm install nsauditor-ai-agent-skill@0.1.20` for AI-coding-agent users).

---

## 0.1.52 — docs-only: paired-release announcement for EE 0.5.3 (patch-level extension in v0.5.x — EE-RT.18 v3 plugin 1190 SES Email Integrity Auditor: Part A DKIM public-key fingerprint capture/pin + Part B in-band DMARC alignment classifier + 5 same-session reviewer folds incl. 1 R-CRITICAL false-CLEAN closure on truncated DKIM keys)

No code changes. CE 0.1.52 ships the same code as 0.1.40 → 0.1.51 with README updated to announce the paired **EE 0.5.3 release** and reflect the plugin 1190 v3 extension. CE binary is code-identical to the 0.1.40-line; bump carries the EE-paired-release narrative + deprecates 0.1.51.

**EE 0.5.3 paired-release highlights:**

- **Part A — DKIM public-key fingerprint capture/pin**: new emission categories `ses-dkim-fingerprint-verified` (PASS) / `ses-dkim-fingerprint-mismatch` (HIGH — catches unauthorized rotation / key substitution attacks via operator-supplied `opts.dkimFingerprintPinStore`) / `ses-dkim-fingerprint-unverifiable` (LOW + evidenceGap).
- **Part B — In-band DMARC alignment classifier**: new emissions `ses-dmarc-alignment-strict-met` (PASS) / `ses-dmarc-alignment-relaxed` (INFO) / `ses-dmarc-alignment-dkim-strict-impossible` (HIGH — adkim=s + DKIM disabled = guaranteed failure) / `ses-dmarc-alignment-spf-strict-impossible` (HIGH — aspf=s + no custom MailFrom = guaranteed failure) / `ses-dmarc-alignment-unverifiable` (LOW).
- **R-CRITICAL closure (discovered via test)**: `_stripControlChars` 256-char truncation corrupted long DKIM keys producing wrong SHA-256 fingerprints (false-CLEAN pin matches against truncated hashes) — new `_stripControlCharsNoTruncate` helper bypasses the cap at cryptographic-data surface only.
- **R-HIGH closures**: empty/short-key floor (≥128 bytes) + multiple-DKIM1-records LOW + evidenceGap + DMARC double-failure visibility (`spfStrictAlsoImpossible` detail when both alignment paths impossible).
- **R-MEDIUM closure**: pin-store + failed-capture-on-pinned-token downgraded to LOW + evidenceGap (closes silent-PASS class for stale-pin OR hidden-mismatch).
- **+61 new tests this cycle** (45 v3 base + 16 reviewer-fold pins); plugin 1190 test count grew 248 → 309 across 49 → 60 suites. **EE full regression: 4962/4962; 49-session 100% green streak preserved**.
- **8 new soc2.json mapping rules** (CC6.1). Coverage matrix UNCHANGED at 10/4/33.
- **No new SDK dependencies** — v3 uses existing node:dns/promises + node:crypto.
- **Ninth consecutive trio-publish across EE + CE + agent-skill in a single session** — 0.4.5/0.4.6/0.4.7/0.4.8/0.4.9/0.5.0/0.5.1/0.5.2/0.5.3.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.52 @nsasoft/nsauditor-ai-ee@0.5.3` (+ `npm install nsauditor-ai-agent-skill@0.1.19` for AI-coding-agent users).

---

## 0.1.51 — docs-only: paired-release announcement for EE 0.5.2 (patch-level consolidation in v0.5.x — EE-RT.18 v2.1 plugin 1190 SES Email Integrity Auditor deferred-items sweep: 7 deferred reviewer-fold items closed + 6 same-session reviewer folds incl. 1 CRITICAL soc2 mapping closure + silent-loss-class closure on SES classic API quota exhaustion)

No code changes. CE 0.1.51 ships the same code as 0.1.40 → 0.1.50 with README updated to announce the paired **EE 0.5.2 release** and reflect the plugin 1190 v2.1 consolidation in the public plugin catalog. CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.50 with the explicit EE-paired-release pointer. **0.5.2 is a patch-level consolidation cycle** in the v0.5.x line — pure plugin 1190 deferred-items sweep, no new SDK boundary, no new evidence-acquisition surface.

**EE 0.5.2 paired-release highlights:**

- **7 deferred-items closed from 0.5.0 cycle:** R-MEDIUM-2 (DKIM partial-match severity tier — new MEDIUM `ses-dkim-dns-partial-with-transients`) + R-MEDIUM-4 (explicit `_DNS_TRANSIENT_ERROR_CODES` named Set + module-load-time disjointness IIFE) + R-MEDIUM-5 (broadened classic-side error taxonomy: `IdentityNotVerified` / `ConfigurationSetDoesNotExist` / quota-error names) + R-LOW-4 (DMARC chunk-split end-to-end) + R-LOW-5 (DKIM special-chars) + R-LOW-6 (identityType producer→consumer normalization) + R-NIT-1/2 (cosmetic).
- **R-CRITICAL closure**: missing `soc2.json` mapping for new `ses-dkim-dns-partial-with-transients` MEDIUM emission — added CC6.1 titlePattern.
- **R-HIGH closures**: unknown-DNS-code fail-safe call-site pin (2 new tests) + **silent-loss-class closure on SES classic API quota exhaustion** (post-retry-exhaustion bubble now emits `ses-classic-policy-unverifiable` LOW + evidenceGap with `cause: "classic-sdk-quota-exhausted"` rather than disappearing into warnings.push) + identityType producer→consumer round-trip integration test.
- **R-MEDIUM closures**: mixed-failure-mode test + module-load-time disjointness IIFE (`_assertDnsErrorCodeSetsDisjoint()` promotes the `_DNS_NORECORD_ERROR_CODES ∩ _DNS_TRANSIENT_ERROR_CODES = ∅` invariant from test-time to Node startup enforcement).
- **+41 new tests this cycle** (34 deferred-items sweep base + 7 reviewer-fold pins); plugin 1190 test count grew 207 → 248 across 40 → 49 suites. **EE full regression: 4901/4901; 48-session 100% green streak preserved**.
- **1 new soc2.json mapping rule** (CC6.1). Coverage matrix UNCHANGED at 10/4/33 — pure evidence-quality uplift on already-covered CC6.1 + CC6.6 + A1.2 + CC7.1 + CC7.2 controls.
- **No new SDK dependencies** — pure plugin 1190 v2 consolidation.
- **Eighth consecutive trio-publish across EE + CE + agent-skill in a single session** — institutionalized discipline now spans 8 ship cycles (0.4.5/0.4.6/0.4.7/0.4.8/0.4.9/0.5.0/0.5.1/0.5.2). Paired agent-skill 0.1.18 catalog refresh reflects the plugin 1190 v2.1 consolidation on the AI-coding-agent knowledge surface.

**CE-side state:** unchanged binary. CE 0.1.51 = CE 0.1.50 = ... = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative + deprecate 0.1.50 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.51 @nsasoft/nsauditor-ai-ee@0.5.2` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.18` for AI-coding-agent users).

---

## 0.1.50 — docs-only: paired-release announcement for EE 0.5.1 (patch-level extension in v0.5.x — EE-RT.15 v2 plugin 1150 SQS/SNS Auditor + 6th + 7th dimensions: CloudWatch alarm coverage on SQS ApproximateAgeOfOldestMessage + SNS NumberOfNotificationsFailed + 7 same-session reviewer folds incl. 1 CRITICAL false-CLEAN closure on empty-AlarmActions silent-PASS)

No code changes. CE 0.1.50 ships the same code as 0.1.40 → 0.1.49 with README updated to announce the paired **EE 0.5.1 release** and reflect the plugin 1150 v2 extension in the public plugin catalog. CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.49 with the explicit EE-paired-release pointer. **0.5.1 is a patch-level extension** in the v0.5.x line — first plugin-1150 dim to cross an SDK boundary (SQS+SNS → CloudWatch); single-fetch budget via `_enumerateMetricAlarms` paginating `cloudwatch:DescribeAlarms` once + `_buildAlarmIndex` building per-resource Maps for O(1) lookup. Closes the **"messaging monitoring" SOC 2 dimension** per `tasks/things-to-check.md` §4 institutional checklist.

**EE 0.5.1 paired-release highlights:**

- **Dim 6 — SQS ApproximateAgeOfOldestMessage CloudWatch alarm coverage** (CC7.2 + A1.2): per-queue PASS / MEDIUM / LOW / LOW + evidenceGap severity ladder. Closes false-CLEAN window where SQS queue exists with no operational substrate.
- **Dim 7 — SNS NumberOfNotificationsFailed CloudWatch alarm coverage** (CC7.2 + A1.2): per-topic analogue. Closes false-CLEAN window where SNS subscription delivery failures produce no operator paging.
- **R-CRITICAL fold closure**: `ActionsEnabled=true + AlarmActions=[]` was silent PASS pre-fold — CloudWatch fires NO operator paging on empty AlarmActions. Post-fold `actionable` requires BOTH `ActionsEnabled=true` AND non-empty `AlarmActions[]`. Discriminates "all disabled" vs "all empty actions" in remediation narrative.
- **R-HIGH closure**: soc2.json PASS-tier titlePatterns narrowed to anchor on `AWS/SQS:ApproximateAgeOfOldestMessage` / `AWS/SNS:NumberOfNotificationsFailed` clauses (prevents adjacent-severity narrative-drift partial-match).
- **R-MEDIUM-1 closure**: defensive `typeof .get === "function"` guard on `cwState.alarmIndex` shape.
- **R-LOW (FIFO) closure**: end-to-end FIFO queue test + stripped-dim defense (case-sensitive split-surface).
- **+52 new tests this cycle** (41 v2 base + 11 reviewer-fold pins); plugin 1150 test count grew 116 → 168 across 22 → 33 suites. **EE full regression: 4860/4860; 47-session 100% green streak preserved**.
- **No new SDK dependencies** — `@aws-sdk/client-cloudwatch` already declared in optionalDependencies since EE 0.4.0 (used by plugin 1040).
- **12 new soc2.json titlePattern entries** (8 CC7.2 + 4 A1.2 dual-mapped). Coverage matrix UNCHANGED at 10/4/33 — institutional honesty per the matrix-shift discipline; 0.5.1 adds substrate evidence depth on already-covered CC7.2 + A1.2.
- **Synthetic-mock validation only** this cycle — real-AWS smoke deferred (no SQS/SNS paired fixtures yet in operator's internal test infrastructure; ship-without per documented gap, EE 0.5.0 SES precedent).
- **Seventh consecutive trio-publish across EE + CE + agent-skill in a single session** — institutionalized discipline now spans 7 ship cycles (0.4.5/0.4.6/0.4.7/0.4.8/0.4.9/0.5.0/0.5.1). Paired agent-skill 0.1.17 catalog refresh reflects the plugin 1150 v2 extension on the AI-coding-agent knowledge surface.

**CE-side state:** unchanged binary. CE 0.1.50 = CE 0.1.49 = ... = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative + deprecate 0.1.49 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.50 @nsasoft/nsauditor-ai-ee@0.5.1` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.17` for AI-coding-agent users).

---

## 0.1.49 — docs-only: paired-release announcement for EE 0.5.0 (minor-version milestone bump 0.4.x → 0.5.x — EE-RT.18 v2 plugin 1190 SES Email Integrity Auditor extension: DKIM CNAME DNS resolution + DMARC TXT record parser + SES classic API parity + 8 same-session reviewer folds incl. 1 CRITICAL false-CLEAN closure on DMARC pct=0 + 1 HIGH false-NEGATIVE closure on DMARC sp subdomain-policy override)

No code changes. CE 0.1.49 ships the same code as 0.1.40 → 0.1.48 with README updated to announce the paired **EE 0.5.0 release** and reflect the plugin 1190 v2 extension in the public plugin catalog. CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.48 with the explicit EE-paired-release pointer. **0.5.0 is a minor-version milestone bump** (vs the natural 0.4.10) marking the first ship to add NETWORK-LAYER cross-reference (live DNS resolution via `node:dns/promises`) to the AWS-SDK-substrate evidence baseline — structurally distinct evidence-acquisition surface from prior 0.4.x cycles.

---

## 0.1.48 — docs-only: paired-release announcement for EE 0.4.9 (seventh-ship-cycle in 0.4.x — EE-RT.17 v2 plugin 1180 ElastiCache Redis Auditor extension: KMS-DescribeKey promotion + subnet route-table verifier + 7 same-session reviewer folds incl. 1 MEDIUM false-NEGATIVE closure on default-VPC main-RT inheritance)

No code changes. CE 0.1.48 ships the same code as 0.1.40 → 0.1.47 with README updated to announce the paired **EE 0.4.9 release** and reflect the plugin 1180 v2 extension in the public plugin catalog. CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.47 with the explicit EE-paired-release pointer.

**EE 0.4.9 paired-release highlights:**

- **Plugin 1180 EXTENDED across dims 2 + 6** via **EE-RT.17 v2** — single-plugin extension cycle. Closes **both** v1 deferred items (R-MEDIUM-3 KMS-DescribeKey promotion + R-LOW-2 subnet route-table cross-reference).
- **Part A — kms:DescribeKey cross-reference promotion** (dim 2 at-rest encryption; mirrors plugin 1140 v2 pattern). UNVERIFIABLE `:key/UUID` ARN shapes promoted via `KeyMetadata.KeyManager` to deterministic PASS (CUSTOMER) / MEDIUM (AWS). Conservative on AccessDenied / NotFound / unknown KeyManager — no false-CLEAN promotion.
- **Part B — Subnet route-table verifier** (dim 6 subnet placement; closes v1 R-LOW-2; cross-plugin sister with plugin 1170 SG perimeter). `elasticache:DescribeCacheSubnetGroups` + `ec2:DescribeRouteTables` walk. Per-subnet IGW-route detection via `/^igw-[a-f0-9]+$/i` (correctly excludes egress-only `eigw-`). HIGH on IGW-routed subnet(s) (with per-subnet `igwDestinationsBySubnet` evidence per R-HIGH-1 fold for auditor evidentiary completeness) / PASS on all-verified-private / **LOW + evidenceGap on main-RT-inheritance per R-MEDIUM-2 reviewer-fold false-NEGATIVE closure** (default-VPC main-RT typically carries `0.0.0.0/0 → igw-*`; cache subnet groups using subnets with no explicit RT associations are a real false-NEGATIVE hazard).
- **EE plugin count: UNCHANGED at 20** (no new plugin; existing 1180 grew in scope).
- **7 same-session reviewer folds across the cycle** (independent `general-purpose-agent` review yielded 12 findings; 7 folded same-session, 1 deferred to cross-plugin Thread H sweep, 4 withdrawn after verification). **MEDIUM-2 closure (most important)**: main-RT-inheritance escalated INFO → LOW + evidenceGap. **HIGH-1 closure**: IGW destination CIDR blocks surfaced in HIGH finding details. **MEDIUM-3/LOW-6/7/9/10/11/NIT-12 closures**: cache-key semantic legibility + dead-branch removal + SDK-injection threading + test gaps + doc-comment past-tense for v2-shipped.
- **DEFERRED R-MEDIUM-4** to cross-plugin Thread H sweep: `_promote*FromKms(finding, keyManager)` signature brittleness across plugins 1140 v2 + 1180 v2 — cross-plugin fold to `(finding, keyManagerByArn: Map)` signature for single-source-of-truth lookup.
- **No new SDK dependencies** — `@aws-sdk/client-kms` + `@aws-sdk/client-ec2` already declared in optionalDependencies since EE 0.4.5 (used by plugins 1140 v2 + 1170).
- **Real-AWS smoke validation END-TO-END**: smoke against `<operator-test-account>` (no fixture changes needed). `redis-leaky-cache` → dim 6 LOW `elasticache-subnet-main-rt-inheritance` (the R-MEDIUM-2 fold escalation demonstrably firing against the real default-VPC main-RT-inheritance pattern). Both KMS + EC2 clients load cleanly with no AccessDenied / no throttling; per-resource caches populate correctly. `findingsBySeverity: { pass:1, medium:3, high:5, low:2, info:1 }`; durationMs=1428. **No real-AWS exercise of KMS promotion path** — existing ElastiCache fixtures use alias-form CMK keys (unit tests + plugin 1140 v2 real-AWS validation cover the promotion path).
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; 5 new aws-elasticache-redis-auditor mapping rules add evidence depth on already-covered CC6.6 + C1.1 controls.
- **EE-side stats: +29 new tests** (22 v2 base + 7 reviewer-fold pin tests); **EE full regression: 4696/4696; 45-session 100% green streak preserved**.
- **Fifth consecutive trio-publish across EE + CE + agent-skill in a single session** — institutionalized discipline now spans 5 ship cycles (0.4.5/0.4.6/0.4.7/0.4.8/0.4.9). Paired agent-skill 0.1.15 catalog refresh reflects the plugin 1180 v2 extension on the AI-coding-agent knowledge surface.
- **Memory tag closures**: `aws_string_case_normalization` holds steady at **20×** (v2 reinforced KeyManager + IGW GatewayId case-norm at comparison boundary per SPLIT-SURFACE variant); `conservative_classifier_principle` reinforced in 4 new fold sites; `emit_literal_set_drift` extended with `ELASTICACHE_AT_REST_KMS_UNVERIFIABLE_CATEGORY` named-constant discipline.

**CE-side state:** unchanged binary. CE 0.1.48 = CE 0.1.47 = ... = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative + deprecate 0.1.47 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.48 @nsasoft/nsauditor-ai-ee@0.4.9` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.15` for AI-coding-agent users).

---

## 0.1.47 — docs-only: paired-release announcement for EE 0.4.8 (sixth-ship-cycle in 0.4.x — EE-RT.14 v3 plugin 1140 RDS Auditor 7 → 10 dimensions with database audit-logging + 9 same-session reviewer folds incl. 1 HIGH false-INFO closure on Aurora cluster log path; first 0.4.x extension cycle to validate PASS+HIGH path end-to-end against real AWS)

No code changes. CE 0.1.47 ships the same code as 0.1.40 → 0.1.46 with README updated to announce the paired **EE 0.4.8 release** and update plugin **1140 AWS RDS Auditor** row in the public plugin catalog to reflect the v3 extension (7 → 10 dimensions; +database audit-logging triad). CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.46 with the explicit EE-paired-release pointer.

**EE 0.4.8 paired-release highlights:**

- **Plugin 1140 EXTENDED 7 → 10 dimensions** via **EE-RT.14 v3** — first 0.4.x extension cycle of an existing plugin (vs. NEW plugin cycles). Closes the "database activity logs" SOC 2 dimension per `tasks/things-to-check.md` §4 audit-canonical checklist (CC7.2 + CC7.3 continuous monitoring + event evaluation).
- **3 new audit-logging dimensions**: **dim 8 pgAudit enabled** (postgres-only — `DescribeDBParameters → pgaudit.log` + cross-checks `shared_preload_libraries` contains `pgaudit` token per R-MEDIUM-2 reviewer-fold **false-PASS closure** since Postgres silently ignores the GUC when SPL omits pgaudit; new MEDIUM category `rds-pgaudit-misconfigured`), **dim 9 CloudWatch Logs exports** (`EnabledCloudwatchLogsExports` engine-dispatched essential/optional policy: postgres essential=`postgresql`; mysql/mariadb essential=`error`; oracle essential=`audit`+`trace`; sqlserver essential=`error`), **dim 10 CloudWatch Logs retention** (`logs:DescribeLogGroups` enumeration on engine-dispatched prefix per R-HIGH-1 reviewer-fold: `/aws/rds/instance/<id>/` for non-Aurora, `/aws/rds/cluster/<DBClusterIdentifier>/` for `aurora-*` engines — pre-fold hard-coded the instance path → 0 log groups on every Aurora node = false-INFO MEDIUM across whole Aurora fleet).
- **EE plugin count: UNCHANGED at 20** (no new plugin; existing 1140 grew in scope).
- **9 same-session reviewer folds across the cycle** (independent `general-purpose-agent` review yielded 12 findings; 9 folded same-session, 3 deferred to v3.1 / cross-plugin sweep). **HIGH-1 closure**: Aurora cluster log-path detection (false-INFO closure across whole Aurora fleet). **MEDIUM-2 closure**: pgAudit + shared_preload_libraries cross-check (false-PASS closure on misconfigured pgaudit instances). **MEDIUM-3/4/5 closures**: cwl-opt-out + retentionDistribution + transient-error all surfaced as distinct categories for auditor evidence-pack legibility.
- **Real-AWS smoke validation END-TO-END**: in-place modification of existing `rds-compliant-cluster` fixture (cost $0; brief Multi-AZ failover during apply-immediately reboot) validated ALL 3 v3 PASS-path classifiers; unmodified `rds-violator-db` validated HIGH path. Account-wide finding distribution: 9 PASS + 2 MEDIUM + 4 INFO + 5 HIGH. **First 0.4.x extension cycle to validate BOTH PASS-path AND HIGH-path classifiers** against real AWS in the same smoke run.
- **`@aws-sdk/client-cloudwatch-logs` already declared in optionalDependencies** (used by plugin 1040 since EE 0.4.0); v3 reuses it via new `_loadCwlSdk` lazy loader.
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; 7 new aws-rds-auditor mapping rules under CC7.2 add evidence depth on already-covered controls.
- **EE-side stats: +68 new tests** (49 v3 base + 19 reviewer-fold pin tests); **EE full regression: 4642/4642; 44-session 100% green streak preserved**.
- **Fourth consecutive trio-publish across EE + CE + agent-skill in a single session** — institutionalized discipline now spans 4 ship cycles (0.4.5/0.4.6/0.4.7/0.4.8). Paired agent-skill 0.1.14 catalog refresh reflects the plugin 1140 v3 extension on the AI-coding-agent knowledge surface.
- **Memory tag closures**: `aws_string_case_normalization` extended (engine + log-name normalization in v3 classifiers; recurrence count holds at **20×** with SPLIT-SURFACE callout); `conservative_classifier_principle` reinforced in 4 new fold sites; `emit_literal_set_drift` extended with `_PGAUDIT_LIBRARY_NAME` + `_SHARED_PRELOAD_LIBRARIES_PARAM` named-constant discipline.

**CE-side state:** unchanged binary. CE 0.1.47 = CE 0.1.46 = CE 0.1.45 = ... = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative + deprecate 0.1.46 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.47 @nsasoft/nsauditor-ai-ee@0.4.8` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.14` for AI-coding-agent users).

---

## 0.1.46 — docs-only: paired-release announcement for EE 0.4.7 (fifth-ship-cycle in 0.4.x — EE-RT.18 v1 NEW plugin 1190 AWS SES Email Integrity Auditor + 11 same-session reviewer folds incl. 1 CRITICAL false-CLEAN closure on NotPrincipal+Allow wildcard-equivalence)

No code changes. CE 0.1.46 ships the same code as 0.1.40 → 0.1.45 with README updated to announce the paired **EE 0.4.7 release** and add plugin **1190 AWS SES Email Integrity Auditor** to the public plugin catalog. CE binary is code-identical to the 0.1.40-line; the bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.45 with the explicit EE-paired-release pointer.

**EE 0.4.7 paired-release highlights:**

- **NEW plugin 1190 `aws-ses-auditor`** (EE-RT.18 v1) — first plugin in the 1190-1199 ID range. Closes the next-highest-priority gap from `tasks/things-to-check.md` AWS SOC 2 audit-canonical compliance checklist after Redis closed in 0.4.6. **6 audit dimensions:** DKIM enablement + signing status (CC6.1 / Privacy — HIGH on SigningEnabled=false; transient INFO + walkthroughRequired; FAILED MEDIUM on DNS drift) + custom MailFrom domain alignment (Privacy substrate — DMARC alignment substrate via MailFromDomainStatus) + configuration set TLS enforcement (C1.1 — REQUIRE PASS / OPTIONAL HIGH SMTP-downgrade-attack window / non-string distinct LOW with tlsPolicyType evidence per R-MEDIUM-7 fold) + identity sending authorization policy permissive principals (CC6.6 — multi-class wildcard detector covering bare `"*"` / `{AWS:*}` / `{Service:*}` / `{Federated:*}` / `{CanonicalUser:*}` / array forms per R-HIGH-4 fold + distinct HIGH `ses-sending-auth-notprincipal-allow` per R-CRITICAL-1 fold catching universal-grant-minus-exclusion-list wildcard-EQUIVALENT class + LOW + evidenceGap `ses-sending-auth-malformed-statement` for Effect-missing send-action statements per R-HIGH-2 fold) + dedicated IP pool sending posture (CC7.1 substrate, account-level) + suppression list state (CC7.1 deliverability substrate — ZDE invariant: NEVER reads suppressed-destination email addresses; count + reason only).
- **EE plugin count: 19 → 20** (plugin 1190 added).
- **11 same-session reviewer folds across the cycle** — ties the single-cycle reviewer-fold record for security-classifier-correctness-surface plugins (independent `general-purpose-agent` review yielded 12 findings; 11 folded same-session, 1 deferred to cross-plugin Thread H sweep). **CRITICAL-1 closure** — NotPrincipal+Effect=Allow distinct HIGH category (pre-fold silently classified as bounded = false-CLEAN; matches plugins 1070 + 1150 NotPrincipal+Allow discipline). **HIGH-4 closure** — `_isWildcardPrincipal` walks every Principal class value (pre-fold only `principal.AWS` inspected). **HIGH-2 closure** — missing-Effect malformed-statement LOW + evidenceGap (pre-fold silently dropped).
- **Fourth EE plugin to ship without smoke-time SDK hotfix** — `@aws-sdk/client-ses` + `@aws-sdk/client-sesv2` both preemptively added to optionalDependencies BEFORE smoke validation per the 11th pre-implementation checklist item (preemptive SDK addition now institutional discipline).
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; EE 0.4.7 adds substrate evidence depth on already-covered CC6.1 / CC6.6 / C1.1 via 8 new aws-ses-auditor mapping rules.
- **EE-side stats: +116 new tests** (94 EE-RT.18 v1 unit-test suite + 22 reviewer-fold pin tests); **EE full regression: 4574/4574; 43-session 100% green streak preserved**.
- **No real-AWS smoke against violation-tier fixtures** — operator's internal test infrastructure has NO SES paired fixtures yet (full-stack fixtures deferred to EE-RT.18 v2 alongside DKIM CNAME DNS resolution + DMARC TXT record parsing). Empty-account smoke baseline against <operator-test-account> DID succeed end-to-end (plugin loads via CE→EE binding, all 4 SESv2 API enumerations succeed, baseline 2 INFO findings emit correctly, durationMs=842, ZDE invariant preserved).
- **Third consecutive trio-publish across EE + CE + agent-skill in a single session** — institutional discipline (after 0.4.5 institutionalized the pattern + 0.4.6 confirmed it). Paired agent-skill 0.1.13 catalog refresh adds plugin 1190 to the AI-coding-agent knowledge surface.
- **Memory tag closures:** `aws_string_case_normalization` at **20×** with explicit SPLIT-SURFACE callout (DKIM/Tls/MailFromStatus enums upcased / IAM Action/Effect lowercased); `conservative_classifier_principle` reinforced in 5 new fold sites; `emit_literal_set_drift` extended with `_DKIM_STATUS_VALID` + `_MAILFROM_STATUS_SUCCESS` + `_TLS_POLICY_VALID` named-constant discipline.

**CE-side state:** unchanged binary. CE 0.1.46 = CE 0.1.45 = CE 0.1.44 = CE 0.1.43 = CE 0.1.42 = CE 0.1.41 = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.45 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.46 @nsasoft/nsauditor-ai-ee@0.4.7` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.13` for AI-coding-agent users).

---

## 0.1.45 — docs-only: paired-release announcement for EE 0.4.6 (fourth multi-ship cycle in 0.4.x — EE-RT.16 v2 SG Perimeter extension RESTRICTED_PORTS 13 → 23 ports + EE-RT.17 v1 NEW plugin 1180 AWS ElastiCache Redis Auditor + 10 same-session reviewer folds incl. 2 CONVERGENT-CRITICAL findings)

No code changes. CE 0.1.45 ships the same code as 0.1.40 / 0.1.41 / 0.1.42 / 0.1.43 / 0.1.44 with README updated to announce the paired **EE 0.4.6 release** and add plugin **1180 AWS ElastiCache Redis Auditor** to the public plugin catalog (plus update the plugin 1170 row to reflect EE-RT.16 v2 RESTRICTED_PORTS growth from 13 → 23 ports per CIS AWS Foundations v3.0).

**EE 0.4.6 paired-release highlights:**

- **EE plugin count: 18 → 19** — fourth plugin-count growth in the 0.4.x cycle. NEW plugin **1180 AWS ElastiCache Redis Auditor** (EE-RT.17 v1) covers 6 SOC 2 substrate-evidence dimensions: transit encryption (C1.1), at-rest encryption with KMS key custody (C1.1 four-tier ladder), Redis AUTH / IAM-auth user groups (CC6.1 + CC6.2), Multi-AZ deployment (A1.2), SnapshotRetentionLimit cadence (A1.2), subnet placement (CC6.6). Dual API enumeration (DescribeReplicationGroups + DescribeCacheClusters) with inter-API dedup. Memcached out-of-scope by design. Closes the highest-priority gap from `tasks/things-to-check.md` AWS SOC 2 audit-canonical compliance checklist.
- **Plus EE-RT.16 v2** — plugin 1170 AWS EC2 SG Perimeter Auditor extension; **RESTRICTED_PORTS grown 13 → 23 ports** per CIS AWS Foundations Benchmark v3.0 (adds Redshift 5439, K8s API 6443, etcd 2379-2380, Kibana 5601, InfluxDB 8086, Kafka 9092, Consul 8500, ZooKeeper 2181, Vault 8200) + new `opts.additionalRestrictedPorts` operator-config knob (integer-validated 0-65535 + deduped against baseline) + per-SG cardinality cap with rollup trailer (`...and N more` overflow) + system-managed-SG name-prefix exclusion list (`ElasticMapReduce-`, `eks-cluster-sg-`, `AWSServiceRole`, `awseb-` etc.).
- **Ten same-session reviewer folds applied across the cycle** (7 EE-RT.16 v2 incl. 2 CONVERGENT-CRITICAL + 3 EE-RT.17 v1) — **most-folds-in-a-single-cycle for 0.4.x to date**:
  - EE-RT.16 v2: **C1 (CONVERGENT-CRITICAL)** pre-existing v1 PASS-tier titlePattern bug (v1 R-HIGH-1 fold softened narrative but did NOT update soc2.json regex); **C2 (CONVERGENT-CRITICAL)** cardinality-cap-trailer titlePatterns silently dropped at framework-engine harvest pre-fold; R-HIGH-1 CIS v3.0 alignment narrative; R-MEDIUM-1 `default-` over-broad prefix removal; R-MEDIUM-2 additionalRestrictedPorts integer validation; R-LOW-1 canonical-pattern parity; NIT-2 header comment refresh.
  - EE-RT.17 v1: R-MEDIUM-1 UserGroupIds cardinality cap via `_USER_GROUP_DISPLAY_CAP = 10` (canonical-pattern parity with plugin 1170 v2); R-LOW-1 transient Multi-AZ state INFO + evidenceGap (avoid false-CLEAN on enabling/disabling); R-LOW-2 inter-API dedup test pin.
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; EE 0.4.6 adds evidence depth on already-covered CC6.1 / CC6.2 / CC6.6 / A1.2 / C1.1.
- **EE full regression: 4458/4458** (was 4361 at EE 0.4.5 publish; +97 tests: 56 EE-RT.16 v2 + 41 EE-RT.17 v1). 42-session 100% green streak preserved.
- **Memory tag closures:** `aws_string_case_normalization` at **19×** cross-codebase (+2 fold-sites this cycle); `conservative_classifier_principle` reinforced in 6 fold sites; `emit_literal_set_drift` holds at 17×.
- **Third EE plugin to ship without smoke-time SDK hotfix** — `@aws-sdk/client-elasticache` preemptively added to optionalDependencies per the 11th pre-implementation checklist item (plugins 1150, 1170, 1180 all shipped without smoke-time hotfix; preemptive SDK addition now institutional discipline).
- **Second trio-publish across EE + CE + agent-skill in a single session** — institutionalizes the trio-publish pattern that started in the 0.4.5 cycle. Paired agent-skill 0.1.12 catalog refresh adds plugin 1180 + plugin 1170 v2 to AI-coding-agent knowledge surface.
- **Real-AWS smoke-validated** against `operator's internal test infrastructure` paired fixtures (account <operator-test-account>, plugins 1170 v2 + 1180 v1): `findingCount: 21`; CC6.6 → FAIL (8), C1.1 → FAIL (4), CC6.1 → FAIL (2), A1.2 → FAIL (3). Plugin 1180 correctly classifies `redis-secure-cache` (PASS transit + MEDIUM at-rest AWS-owned-default + MEDIUM no-auth + HIGH Multi-AZ disabled + HIGH SnapshotRetention=0 + INFO subnet) + `redis-leaky-cache` (HIGH on transit + at-rest + retention; INFO standalone-not-applicable for Multi-AZ).

**CE-side state:** unchanged binary. CE 0.1.45 = CE 0.1.44 = CE 0.1.43 = CE 0.1.42 = CE 0.1.41 = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.44 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.45 @nsasoft/nsauditor-ai-ee@0.4.6` (paired upgrade; + `npm install nsauditor-ai-agent-skill@0.1.12` for AI-coding-agent users).

---

## 0.1.44 — docs-only: paired-release announcement for EE 0.4.5 (third multi-ship cycle in 0.4.x — EE-RT.14 v2 RDS extension to 7 dims + kms:DescribeKey + EE-RT.16 v1 NEW plugin 1170 AWS EC2 SG Perimeter Auditor + 9 same-session reviewer folds)

No code changes. CE 0.1.44 ships the same code as 0.1.40 / 0.1.41 / 0.1.42 / 0.1.43 with README updated to announce the paired **EE 0.4.5 release** and add plugin **1170 AWS EC2 SG Perimeter Auditor** to the public plugin catalog (plus update the plugin 1140 row to reflect EE-RT.14 v2 growth from 3 dims → 7).

**EE 0.4.5 paired-release highlights:**

- **EE plugin count: 17 → 18** — third plugin-count growth in the 0.4.x cycle. NEW plugin **1170 AWS EC2 SG Perimeter Auditor** (EE-RT.16 v1) covers 6 SOC 2 CC6.6 network-segmentation dimensions + 1 CC6.2 governance dimension. RESTRICTED_PORTS covers 13 ports (SSH/RDP/MS SQL/MySQL/Postgres/Redis/Memcached/MongoDB/Elasticsearch/CouchDB/Docker/Kubelet). Orthogonal evidence to plugin 1023 zero-trust-checker (1023 = OBSERVED ports; 1170 = DECLARED policy). Cross-plugin sister of the EE-RT.14 v2 `_classifyPublicAccessibility` dimension.
- **Plus EE-RT.14 v2** — plugin 1140 AWS RDS Auditor grown from 3 substrate dimensions to **7**: BackupRetentionPeriod (A1.2 cadence), PubliclyAccessible (CC6.6 perimeter), IAMDatabaseAuthenticationEnabled (CC6.1 password-less auth), snapshot encryption (C1.1 cross-cycle). Plus the **kms:DescribeKey cross-reference path** that promotes UNVERIFIABLE `:key/UUID` ARN shapes to deterministic PASS (customer-managed) / MEDIUM (AWS-managed) via `KeyMetadata.KeyManager`. Closes the v1 smoke-discovered fixture-design gap where `rds-compliant-cluster` references its CMK by bare UUID form. Conservative on AccessDenied/NotFound/unknown KeyManager — leaves at UNVERIFIABLE LOW (no false-CLEAN promotion).
- **Nine same-session reviewer folds applied across the cycle** (5 EE-RT.14 v2 + 4 EE-RT.16 v1):
  - EE-RT.14 v2: R-HIGH-1 `_IAM_AUTH_SUPPORTED_ENGINES` lifted + frozen; R-MEDIUM-1 `RDS_STORAGE_KMS_UNVERIFIABLE_CATEGORY` named constant; R-MEDIUM-3 `_isUnverifiableKmsShape` single source of truth; R-LOW-1 upper-bound clamp on backup-retention override; R-NIT-1 explicit `IncludeShared=false` on snapshot enumeration.
  - EE-RT.16 v1: R-HIGH-1 UserIdGroupPairs evidenceGap + softened PASS narrative (false-CLEAN closure on intra-VPC SG-as-source rules); R-MEDIUM-1 all-protocol SG-scope suppression (single CRITICAL/SG instead of N+1); R-MEDIUM-1 CONVERGENT SG-list + ENI AccessDenied account-level evidenceGap findings (operator-channel warnings → auditor-channel findings); NIT-3 header comment accuracy.
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; EE 0.4.5 adds evidence depth on already-covered CC6.1 / CC6.2 / CC6.6 / A1.2 / C1.1.
- **EE full regression: 4361/4361** (was 4255 at EE 0.4.4 publish; +106 tests: 52 EE-RT.14 v2 + 54 EE-RT.16 v1 — 49 initial + 5 reviewer-fold pins). 40-session 100% green streak preserved.
- **Memory tag closures:** `emit_literal_set_drift` recurrence at **17×** cross-codebase (+3 EE-RT.14 v2 fold-sites); `aws_string_case_normalization` at **17×** (+1 preemptive in plugin 1170 IpProtocol normalization); `conservative_classifier_principle` reinforced in 5 fold sites.
- **No new SDK deps required** — `@aws-sdk/client-ec2` + `@aws-sdk/client-kms` both already in EE `optionalDependencies` from the EE 0.4.0 cohort.

**CE-side state:** unchanged binary. CE 0.1.44 = CE 0.1.43 = CE 0.1.42 = CE 0.1.41 = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.43 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.44 @nsasoft/nsauditor-ai-ee@0.4.5` (paired upgrade).

---

## 0.1.43 — docs-only: paired-release announcement for EE 0.4.4 (second new EE plugin in the 0.4.x cycle — AWS SQS/SNS Auditor 1150 + 3 same-session reviewer folds)

No code changes. CE 0.1.43 ships the same code as 0.1.40 / 0.1.41 / 0.1.42 with README updated to announce the paired **EE 0.4.4 release** and add plugin **1150 AWS SQS/SNS Auditor** to the public plugin catalog.

**EE 0.4.4 paired-release highlights:**

- **EE plugin count: 16 → 17** — second plugin-count growth in the 0.4.x cycle (paired with the EE 0.4.3 addition of plugin 1140). New plugin **1150 AWS SQS/SNS Auditor** (EE-RT.15 v1) covers **5 SOC 2 substrate-evidence dimensions** spanning two AWS services in one plugin: SQS encryption at rest (C1.1; four-tier severity ladder matching plugin 1140's structure), SQS transit-encryption policy (CC6.6; `aws:SecureTransport=false` Deny statement), SNS encryption at rest (C1.1; SNS has no SQS-managed-SSE equivalent so absent = HIGH), SNS topic-policy permissive-Principal (CC6.6; wildcard-Principal with full NotAction-Allow + NotPrincipal-Allow + Resource-scope filtering per plugin 1070 + 1110 precedent), and SQS dead-letter queue presence (A1.2 + CC7.1, **dual-mapped** — missing DLQ is the canonical silent-message-loss class for event-driven architectures).
- **Three same-session reviewer folds applied** (R-HIGH-1 NotAction/NotPrincipal bypass class — closes the AWS-documented wildcard-equivalent classes that plugins 1070 + 1110 already handle; R-HIGH-2 Resource-scope filter — prevents false-positive emissions on statements scoped to other topics' ARNs; R-MEDIUM-1 per-resource AccessDenied evidenceGap — same false-CLEAN-class family as the EE-RT.14 v1 hotfix lineage, emits INFO + evidenceGap + walkthroughRequired finding rather than silent-omit on per-queue/topic AccessDenied).
- **First EE plugin to ship WITHOUT a smoke-time SDK hotfix** — `@aws-sdk/client-sqs` + `@aws-sdk/client-sns` were added to EE `optionalDependencies` PREEMPTIVELY per the 11th pre-implementation checklist item (EE-RT.14 v1 lesson institutionalized).
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; EE-RT.15 v1 adds SQS/SNS substrate evidence under already-covered C1.1 + CC6.6 + A1.2 + CC7.1.
- **EE full regression: 4255/4255** (was 4160 at EE 0.4.3 publish; +95 tests: 78 EE-RT.15 v1 unit-test suite + 17 same-session reviewer-fold tests). 38-session 100% green streak preserved.
- **Real-AWS smoke-validated** against `operator's internal test infrastructure` paired fixtures (account `<operator-test-account>`, 4 resources: `sqs-encrypted-queue` + `sqs-cleartext-queue` + `sns-encrypted-topic` + `sns-cleartext-topic`): `findingCount: 0 → 10`; **C1.1 → FAIL (4)**, **CC6.6 → FAIL (4)**, **A1.2 → FAIL (2)**, **CC7.1 → FAIL (2)**. All 10 classifications match ground truth (AWS-managed `alias/aws/sqs` correctly = MEDIUM not PASS; SNS default policy wildcard-Principal-WITH-Condition correctly = HIGH not CRITICAL — institutionally-correct conservative-classifier-discipline emissions).
- **No pre-publish smoke gap** — unlike EE 0.4.3 (which discovered missing `@aws-sdk/client-rds` at smoke and required a hotfix), EE 0.4.4 cleared the smoke gate on first attempt thanks to the preemptive SDK declaration.

**CE-side state:** unchanged binary. CE 0.1.43 = CE 0.1.42 = CE 0.1.41 = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.42 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.43 @nsasoft/nsauditor-ai-ee@0.4.4` (paired upgrade).

---

## 0.1.42 — docs-only: paired-release announcement for EE 0.4.3 (first new EE plugin since the 0.4.0 cohort — AWS RDS Auditor 1140 + EE-RT.13 structural fix)

No code changes. CE 0.1.42 ships the same code as 0.1.40 / 0.1.41 with README updated to announce the paired **EE 0.4.3 release** and add plugin **1140 AWS RDS Auditor** to the public plugin catalog.

**EE 0.4.3 paired-release highlights:**

- **EE plugin count: 15 → 16** — first growth since EE 0.4.0 (which expanded 8→15 with the v0.4.0 Runtime Assurance cohort 1070–1130). New plugin **1140 AWS RDS Auditor** (EE-RT.14 v1) covers 3 SOC 2 substrate-evidence dimensions in v1: Multi-AZ deployment (A1.2 availability), storage encryption at rest with KMS-key custody classification (C1.1 confidentiality — four-tier severity ladder including conservative LOW+evidenceGap on `:key/UUID` ARN shapes per institutional `conservative_classifier_principle` memory), and parameter-group SSL enforcement (C1.1 transit-encryption — postgres `rds.force_ssl` + mysql `require_secure_transport`). v2+ defers 4 more dimensions (BackupRetentionPeriod / PubliclyAccessible / IAMDatabaseAuthentication / snapshot encryption) + `kms:DescribeKey` cross-reference.
- **EE-RT.13 structural fix for the EE-0.4.2-HOTFIX regression class** — PLUGIN_ID lifted to plugin-exported constants imported by `CLOUD_PLUGIN_SOURCE_MAP` via computed-key syntax. 16-file refactor (15 plugin files + engine). Module-load-time guarantee against the false-clean SOC 2 reporting regression that shipped in EE 0.3.9 / 0.4.0 / 0.4.1.
- **EE-RT.10.x.1 plugin 1110 effective-decrypt whitespace defense** — 8th sibling `aws_string_case_normalization` fold (memory tag at 15× recurrence; cumulative 8 plugins / 26 fold-sites).
- **Coverage matrix UNCHANGED at 10/4/33** — institutional honesty per the matrix-shift discipline; EE-RT.14 v1 adds RDS substrate evidence under A1.2 + C1.1 (both already covered).
- **EE full regression: 4160/4160** (was 4097 at EE 0.4.2 publish; +63 tests). 37-session 100% green streak preserved.
- **Real-AWS smoke-validated** against `operator's internal test infrastructure` paired fixtures (account `<operator-test-account>`): `findingCount: 0 → 6`; A1.2 → FAIL; C1.1 → FAIL.
- **Pre-publish smoke gap caught + hotfixed:** `@aws-sdk/client-rds` was missing from EE `optionalDependencies` (same false-CLEAN class as EE-0.3.3.5 missing `arm-storage`). Hotfixed in `package.json` before any customer impact — institutional defense of pre-publish smoke against silent SDK-load failure validated.

**CE-side state:** unchanged binary. CE 0.1.42 = CE 0.1.41 = CE 0.1.40 = CE 0.1.39 code-identical; bump exists solely to carry the EE-paired-release narrative to the npm landing page and to deprecate 0.1.41 with the explicit EE-paired-release pointer.

**Recommended upgrade path:** `npm install -g nsauditor-ai@0.1.42 @nsasoft/nsauditor-ai-ee@0.4.3` (paired upgrade).

---

## 0.1.41 — docs-only: paired-release announcement for EE 0.4.2 (CRITICAL HOTFIX + 31 recurrence-class surface closures across 7 plugins)

No code changes. CE 0.1.41 ships the same code as 0.1.40 with README updated to announce the paired **EE 0.4.2 publish**, which closed a CRITICAL silent false-clean SOC 2 reporting regression that affected EE 0.3.9 / 0.4.0 / 0.4.1 (cloud-finding harvester's `CLOUD_PLUGIN_SOURCE_MAP` had stale pre-0.3.9 plugin IDs → every plugin emission silently dropped at harvester boundary → `findingCount: 0` regardless of AWS state). EE 0.4.2 also shipped 31 recurrence-class surface closures across 7 plugins (8 `emit_literal_set_drift` in plugin 1130 + 23 `aws_string_case_normalization` fold-sites across plugins 1030/1060/1070/1080/1090/1120) + EE-RT.12.25 cross-plugin run()-level integration scaffold (6 of 15 EE plugins at parity).

---

## 0.1.40 — docs-only: paired-release announcement for EE 0.4.0 (cohort expansion 8 → 15 EE plugins)

No code changes. CE 0.1.40 ships the same code as 0.1.39 with README updated to announce the paired **EE 0.4.0 publish**. EE plugin count grew **8 → 15** with 7 new AWS auditor plugins: 1070 KMS Auditor (EE-RT.3) + 1080 Lambda Security Auditor (EE-RT.5) + 1090 Secrets Manager + SSM Parameter Store Auditor (EE-RT.8) + 1100 CodePipeline + CodeBuild Operational Integrity (EE-RT.9 + 9.1) + 1110 IAM Effective Decrypt-Path Auditor (EE-RT.10 + 10.1) + 1120 S3 Lifecycle + Cross-Region Replication Auditor (EE-RT.4 + 4.1) + the **headline thread** — 1130 AWS Backup Auditor (EE-RT.12 v1 → v1.24, ~7800 lines / 545 tests / 12-dimension air-gapped vault attestation arc). **`peerDependencies` floor bumped `^0.1.38` → `^0.1.40` at EE 0.4.0** — clean paired-release coordination floor.

---

## 0.1.39 — docs-only: paired-release announcement for EE 0.3.9 (PI1.5 matrix shift + plugin-ID range realignment + collision-shadow disclosure)

No code changes. CE 0.1.39 ships the same code as 0.1.38 with README updated to announce the paired **EE 0.3.9 release** + carry the **plugin-ID rename disclosure** to the CE npm landing page.

**EE-paired release highlights (institutional-grade transparency on the CE README so a customer landing on the CE npm page sees both the new EE plugins AND the prior-version collision-shadow disclosure):**

1. **MATRIX SHIFT 10/3/34 → 10/4/33** — EE 0.3.9 opens **PI1.5 (Stored items)** as partial coverage via the new `aws-dynamodb-auditor` plugin (1060). First SOC 2 Processing Integrity evidence stream in the EE v0.4.0 Runtime Assurance track.

2. **NEW EE plugin 1050** — `aws-apigateway-auditor`. First entry-point evidence plugin for Serverless-Framework deployments. CC6.1 + CC6.6 + CC6.7 + CC7.1 + A1.2 per-method/route audit (NONE-auth CRITICAL, TLS_1_0 HIGH, stage-level access logging / throttling / WAF).

3. **NEW EE plugin 1060** — `aws-dynamodb-auditor`. PI1.5 partial-coverage substrate evidence: PITR + deletion-protection + KMS-CMK + resource-policy + CloudTrail data-event cross-reference. Closes the auditor-canonical "audit-the-auditor" question on AWS DynamoDB audit-store / payroll-runs / financial-batch tables.

4. **EE plugin-ID range realignment to 1000+** — all 8 EE plugins moved from CE-overlapping IDs (020 / 021 / 022 / 023 / 030 / 040 / 050 / 060) to the disjoint 1000+ range (1020 / 1021 / 1022 / 1023 / 1030 / 1040 / 1050 / 1060). CE retains 001-099.

**🚨 INSTITUTIONAL DISCLOSURE — silent plugin-shadow class on EE 0.3.7 + 0.3.8:**

Pre-EE-0.3.9, CE plugin 040 (`TLS Cert Auditor`, priority 450) and EE plugin 040 (`AWS CloudTrail Operational Integrity`, priority 510) declared the same string `id: "040"`. The CE plugin manager's `findPlugin()` resolver at `plugin_manager.mjs:494` returns the **first match** by ID via `Array.find()`. Plugins are loaded via `discoverPlugins()` sorted ascending-by-priority, so the lower-priority CE plugin won the ID lookup. **Practical consequence**: customers running `nsauditor-ai scan --host aws --plugins 040 --compliance soc2` on EE 0.3.7 or 0.3.8 received **CE TLS Cert Auditor evidence (NOT EE CloudTrail evidence)** for that ID slot. `--plugins all` was unaffected (both plugins ran via the iteration path); the collision only manifested in ID-based selection.

**Same collision class would have affected EE plugin 050 (API Gateway, unpublished) and EE plugin 060 (DynamoDB, unpublished) — caught and fixed pre-publish.**

**Type-II auditors evaluating evidence from EE 0.3.7 / 0.3.8 scans**: treat any `--plugins 040` evidence as CE TLS Cert Auditor evidence (`_source: 'ce'`), not EE CloudTrail evidence (`_source: 'ee'`). Re-scan with EE 0.3.9 + `--plugins 1040` for the intended CC7.2 + CC7.3 substrate evidence.

**Migration for existing scripts pinning EE plugin IDs:**

```bash
# Old (EE 0.3.7 / 0.3.8 — partially broken due to 040 collision):
nsauditor-ai scan --host aws --plugins 020,030,040 --compliance soc2

# New (EE 0.3.9 — disjoint 1000+ namespace, all 8 EE plugins available):
nsauditor-ai scan --host aws --plugins 1020,1030,1040,1050,1060 --compliance soc2
```

`--plugins all` continues to work unchanged across all versions.

**CE 0.1.39 ↔ EE 0.3.9 pairing:** EE 0.3.9's `peerDependencies` floor is `^0.1.38`, so CE 0.1.38 OR 0.1.39 satisfy the floor. CE 0.1.39 is the recommended pairing because its README carries the collision-shadow disclosure on the npm landing page. Either CE version works functionally.

```bash
npm install -g nsauditor-ai@0.1.39 @nsasoft/nsauditor-ai-ee@0.3.9
```

If you're already on 0.1.38, this upgrade carries no functional difference. Upgrade for fresh-install README quality + the EE-paired-release disclosure.

---

## 0.1.38 — docs-only: README cleanup + CHANGELOG split

No code changes. The README on the npm package page used to lead with eight stacked "What's New" release-note blocks for 0.1.30 → 0.1.37 (plus an EE 0.3.3 paired note), which buried features and usage below ~220 lines of release narrative. 0.1.38 ships the same code as 0.1.37 with the README rewritten to be feature-and-usage focused on the first screen and the per-release history moved to this CHANGELOG. A new `docs/mcp-verification.md` page carries the previously-inline forensics on Claude Desktop response fabrication and the `nsauditor-ai mcp verify-call <id>` workflow.

If you're already on 0.1.37, this upgrade carries no functional difference. Upgrade only if you want the new README on a freshly-installed copy or you're a contributor looking at the source. The 0.1.37 security fix (MCP bin shim auth/license bypass) is the most recent functional change — see below.

```bash
npm install -g nsauditor-ai@0.1.38
```

---

## 0.1.37 — 🛑 SECURITY FIX: bin shim bypassed auth + license verification

**Affects all installations using Claude Desktop (or any MCP client invoking the published `nsauditor-ai-mcp` binary).** Pre-0.1.37, the bin shim at `bin/nsauditor-ai-mcp.mjs` directly called `createServer() + server.connect()` and never invoked the startup block in `mcp_server.mjs` that runs:

1. **`authorizeMcpServerStartup()`** — the `NSA_MCP_AUTH_KEY` enforcement we shipped in EE-SEC.1 (CE 0.1.31). Skipped means **any process with stdio access to the spawned MCP child could call the tools without supplying the auth key**.
2. **`await loadLicense()`** — JWT verification of the operator's license key. Skipped means `_tier` stuck at the module-load CE default, so paid Pro/Enterprise customers saw "Current tier: CE" responses and lost MCP access to gated tools entirely.
3. Rotation cadence warnings, keychain-locked diagnostics — all silent.

**Root cause**: an `argv[1].endsWith('mcp_server.mjs')` guard in `mcp_server.mjs` only matched when the server was invoked directly as `node mcp_server.mjs`. Claude Desktop spawns via the published bin (`nsauditor-ai-mcp`), so the guard was always false in production. The guard existed so that test imports of the module wouldn't auto-start the server — but the fix should have been to extract the startup into a function the bin shim explicitly calls.

**Detection**: in 0.1.36 you could spot this if you noticed your MCP responses said `Current tier: Community Edition (CE)` despite `nsauditor-ai mcp tier` from the shell saying `enterprise`. The disagreement was the 0.1.37 bug surfacing.

**Fix**:
- Extracted the entire startup sequence into `export async function startStdioServer()` in `mcp_server.mjs`.
- `bin/nsauditor-ai-mcp.mjs` now imports and awaits `startStdioServer()`. Every Claude Desktop spawn now runs the auth check and license verification it always should have.
- Regression test (`tests/mcp_bin_startup.test.mjs`) spawns the bin shim with no auth key in env and asserts the auth check refuses startup. If the bin shim ever regresses to bypassing startup again, this test fails.

**Action required**: upgrade immediately.

```bash
npm install -g nsauditor-ai@0.1.37
# Restart Claude Desktop. Verify with:
# - Real MCP call from Claude → response should say "Current tier: Enterprise" (or Pro)
# - nsauditor-ai mcp verify-call <uuid>  ← the 0.1.36 sentinel still works
```

**Threat model note**: a process needing stdio access to your Claude Desktop MCP child already had to be running as your user (or able to write to your `~/Library/Application Support/Claude/` config). The auth-bypass exposure is *defense-in-depth degradation*, not "anyone on the internet can call your scanner." But the tier-stuck-at-CE bug definitely cost paying customers actual functionality, and SOC 2 evidence generated from MCP-routed CE-tier responses would fail audit because it lacked enterprise-tier checks.

Thanks to the customer who caught this in the wild while we were chasing what looked like a Claude Desktop hallucination — turned out the bug was on our side.

---

## 0.1.36 — cryptographic per-call sentinel UUID (hallucination becomes mathematically detectable)

The version-block comparison shipped in 0.1.34/0.1.35 catches lazy hallucinations, but a sufficiently capable AI client can still copy a previously-seen version block from chat context and pass off a fabricated response. **0.1.36 closes that gap** with a per-call cryptographic sentinel that the AI cannot fake.

**How it works:**
- Each `tools/call` invocation mints a fresh server-side UUID via Node's `crypto.randomUUID()`.
- The UUID is appended to the response text under a `── Verified MCP call ──` footer.
- The same UUID is persisted to `~/.nsauditor/mcp-calls.log` (mode 0600, JSON-per-line) **before** the response is returned.
- A new CLI subcommand `nsauditor-ai mcp verify-call <uuid>` greps the log:
  - **Found** → the UUID was issued by your local MCP server, so the response bearing it is genuine.
  - **Not found** → the UUID was never issued, so the entire response was fabricated by the AI client.

**Customer verification workflow (10 seconds):**

```bash
# 1. In Claude Desktop, ask Claude to use any MCP tool (e.g., list_plugins).
# 2. The response ends with:
#       ── Verified MCP call ──
#       call_id: 3f8a1b22-7e44-4c91-9d62-12bd0a4f5e91
#       Verify: nsauditor-ai mcp verify-call 3f8a1b22-7e44-4c91-9d62-12bd0a4f5e91
# 3. Run that exact verify command in your terminal:
nsauditor-ai mcp verify-call 3f8a1b22-7e44-4c91-9d62-12bd0a4f5e91
# ✓ Verified MCP call → genuine
# ✗ call_id not found  → fabricated (response was AI-generated, not from the MCP server)
```

This makes the hallucination detection unfakeable in principle: the AI client has no access to your local Node `crypto.randomUUID()` output, and the sentinel is generated **at the moment the call hits the server** — there's no way to forge a UUID that will appear in a log file the client cannot read or write.

The 0.1.34/0.1.35 version-block check remains as the first line of defense (instant visual mismatch). The 0.1.36 UUID is the cryptographic ground truth for any response you'd act on.

`scan_host`, `probe_service`, `get_vulnerabilities`, and `list_plugins` all mint sentinels — even Pro-tier denials carry a UUID so customers can prove the call reached the server.

```bash
npm install -g nsauditor-ai@0.1.36
```

---

## 0.1.35 — CLI provenance footer matches MCP response (so the comparison actually works)

0.1.34 added the version-provenance block to the MCP server's `list_plugins` response, but **the CLI baseline (`license --plugins` / `license --status`) didn't show versions** — so customers couldn't easily compare. 0.1.35 fixes that asymmetry.

Both CLI commands now emit an identical provenance block:

```
── Installation provenance ──
  nsauditor-ai (CE):              0.1.35
  @nsasoft/nsauditor-ai-ee (EE):  0.3.4 (loaded)
```

**Customer hallucination-detection workflow (5 seconds, no log archeology):**

1. In Claude Desktop: ask "list plugins" → receive a response that should end with the provenance block
2. In your terminal: run `nsauditor-ai license --plugins`
3. Compare the two `── Installation provenance ──` blocks character-for-character
4. **Match** → real MCP `tools/call` happened, response is trustworthy
5. **Mismatch / missing block** → Claude fabricated the response (see 0.1.33 advisory)

This is the v1 mitigation; the v2 (0.1.36) adds per-call cryptographic sentinel UUIDs that the customer can grep against the server log directly. v1 catches the common case where Claude either omits the block entirely (unlikely to fabricate the new structure verbatim) or includes a stale version pulled from training data.

---

## 0.1.34 — list_plugins now embeds CE+EE versions for hallucination detection

Companion to the 0.1.33 advisory. The `list_plugins` MCP tool's response now appends the actual installed CE + EE version numbers, so customers can verify a Claude Desktop response in **5 seconds** without log archeology:

```
── Installation provenance (verify against your shell) ──
nsauditor-ai (CE):              0.1.34
@nsasoft/nsauditor-ai-ee (EE):  0.3.4 (loaded)
Verify: nsauditor-ai --version  &&  npm list -g @nsasoft/nsauditor-ai-ee
If versions in this response don't match your shell, the response was
AI-generated rather than retrieved from the MCP server (see CE 0.1.33 advisory).
```

How it works as a hallucination detector:
- The MCP server reads `process.execPath`'s package.json + tries to resolve `@nsasoft/nsauditor-ai-ee/package.json` at request time. Both are real machine-specific values.
- Claude Desktop fabricated responses in the wild have shown stale version numbers from training data, missing version lines entirely, or different counts each time the same question is asked (observed 32→32→31 plugin counts in three consecutive hallucinations on 2026-05-10).
- A real tool response will exactly match `nsauditor-ai --version` + `npm list -g @nsasoft/nsauditor-ai-ee`. Mismatch = hallucinated.

This is a v1 mitigation — 0.1.36 adds per-call cryptographic sentinel UUIDs that the customer can grep against the server log.

---

## 0.1.33 — ⚠ MCP integration with Claude Desktop is unreliable

**Critical advisory for customers using NSAuditor AI through Claude Desktop's MCP integration.** During the maintainer's own integration test on 2026-05-10, we discovered that **Claude Desktop's AI fabricates scan results, plugin lists, vulnerability findings, and tier information without actually invoking the MCP tools** for our specific server. Other MCP servers in the same Claude Desktop config receive real `tools/call` invocations; ours does not.

**Empirical evidence**:
- `~/Library/Logs/Claude/main.log` shows multiple permission grants for `mcp__nsauditor-ai__list_plugins` and `mcp__nsauditor-ai__scan_host` on 2026-05-10
- `~/Library/Logs/Claude/mcp-server-nsauditor-ai.log` shows **zero** `"method":"tools/call"` entries on the same day
- Other servers in the same config logged real calls (ns-ftp:29, wp-publisher-netsecmag:14, ai-pr-distribution:6, sendgrid:3)
- When asked to scan 1.1.1.1, Claude Desktop returned a detailed report with plugin breakdown + Zero Trust score — entirely fabricated

**Likely cause**: Claude Desktop's MCP client appears to time out our server (which loads PluginManager + 32 plugins + license verify before responding). Claude (the AI) silently substitutes fabricated responses from training rather than surfacing the timeout. The hallucinations are convincingly formatted and indistinguishable from real output without log inspection.

**Mandatory verification — for any output you'd act on**:

```bash
# Tier check (ground truth bypassing Claude AI synthesis):
nsauditor-ai mcp tier

# Real plugin scan (always hits the network):
nsauditor-ai scan --host <X> --plugins all --out <dir>

# Confirm Claude Desktop actually called the MCP server:
grep '"method":"tools/call"' ~/Library/Logs/Claude/mcp-server-nsauditor-ai.log | tail -5
# If main.log shows recent permission grants for nsauditor-ai tools but
# THIS file shows no matching tools/call entries, the responses you saw
# in Claude Desktop were AI-generated, NOT real.
```

**SOC 2 evidence and any compliance report MUST be generated via the CLI** — never via the Claude Desktop MCP integration — until this is resolved upstream. The 0.1.36 per-call cryptographic sentinel ships the structural mitigation: see [docs/mcp-verification.md](./docs/mcp-verification.md).

---

## 0.1.32 — Claude Desktop integration overhaul + ground-truth diagnostics

The 0.1.32 line bundles three operational improvements driven by real customer-onboarding friction surfaced during the developer's own Claude Desktop integration test (2026-05-10):

- **`nsauditor-ai mcp install-key` now auto-generates a machine-specific Claude Desktop config snippet.** Reads `process.execPath` (the Node binary actually running) and derives the script path from `import.meta.url` — the printed JSON has absolute paths that work whether you're on system Node, homebrew, nvm, fnm, local-project install, Linux, or Windows. No install-type detective work, no PATH-misalignment failures. On macOS, the snippet uses `keychain:` indirection for **both** auth and license — secrets never land in the world-readable Claude Desktop config file.
- **License `keychain:` indirection.** `loadLicense()` and `resolveLicenseKey()` honor the `keychain:LABEL` prefix on the env-supplied value (mirrors the EE-SEC.1 MCP-auth pattern). Operators can put `"NSAUDITOR_LICENSE_KEY": "keychain:NSAUDITOR_LICENSE_KEY"` in their Claude Desktop env block; the JWT stays in macOS Keychain. Backward-compat: literal JWTs continue to work unchanged.
- **`nsauditor-ai mcp tier` ground-truth subcommand.** Customer-side check that prints the EXACT tier the spawned MCP server resolves to. We discovered Claude Desktop reports of "Current tier: CE" despite verified Pro/Enterprise license were caused by Claude (the AI) **synthesizing the tier text from training data + context** instead of actually calling `list_plugins` via MCP. The MCP server's resolution was always correct. `mcp tier` bypasses Claude's interpretive layer — paste the output into a support ticket to distinguish "MCP genuinely broken" from "Claude misreading."
- **MCP key rotation cadence (Thread I).** Optional 90-day rotation soft warning at server startup + `mcp status` (override via `NSA_MCP_AUTH_KEY_ROTATION_DAYS`, clamped to [7, 365]). SOC 2 CC6.1/CC6.7 reviewers expect a credential-rotation cadence; an unrotated MCP auth key is treated the same way as an unrotated IAM access key.
- **Keychain-locked vs Keychain-empty distinction.** New `keychain-locked` source variant in `mcp status` for headless macOS / SSH-only CI runners — instead of falling through silently to "unconfigured", operators get an actionable error with three GUI-free workarounds.
- **Atomic file writes** for `~/.nsauditor/.env` (`.tmp` + POSIX-rename) so concurrent readers + crash recovery never observe a truncated file.
- **Auto-mirror license file→Keychain on `mcp install-key`** (macOS) when the license is configured in `~/.nsauditor/.env` but absent from Keychain. Lets the printed snippet's `keychain:` indirection actually resolve, with original storage location preserved unchanged.

**Breaking change for existing 0.1.31 operators**: nothing breaks, but the recommended Claude Desktop config snippet has changed. Re-run `nsauditor-ai mcp install-key` after upgrading to get the new auto-generated snippet with absolute paths + license indirection. Old configs continue to work.

```bash
npm install -g nsauditor-ai@0.1.32
nsauditor-ai mcp install-key   # prints the new snippet — paste into Claude Desktop config
nsauditor-ai mcp tier          # confirm the actual MCP server tier (ground truth)
```

---

## 0.1.31 — security release

**MCP server authentication is now required.** Pre-0.1.31, the local MCP server (stdio transport) accepted any incoming JSON-RPC frames — any process running as your user could spawn it and use the Pro/Enterprise tools (which include the AWS-talking shadow-admin path detectors that ship in `@nsasoft/nsauditor-ai-ee`). 0.1.31 closes this gap with a per-operator shared-secret check at startup.

**Breaking change for existing operators**: after upgrading, run `nsauditor-ai mcp install-key` once. Without this step, the MCP server refuses to start and Claude Desktop will report a connection failure. The error message points back at this command.

```bash
npm install -g nsauditor-ai@0.1.31
nsauditor-ai mcp install-key   # generates a 256-bit key, persists it, prints Claude Desktop config snippet
```

**What's in the box (EE-SEC.1):**

- `nsauditor-ai mcp install-key` — generates a 256-bit auth key, stores it in macOS Keychain (or `~/.nsauditor/.env` mode 0600 elsewhere), prints a paste-ready Claude Desktop config snippet. Run once per machine.
- `nsauditor-ai mcp status` / `print-key --confirm` / `rotate-key --confirm` — inspect, reveal (TTY-only by default), and rotate the key.
- **`keychain:` indirection on macOS** — the printed config snippet uses `"NSA_MCP_AUTH_KEY": "keychain:NSA_MCP_AUTH_KEY"` instead of the literal key. The MCP server resolves the placeholder at startup; **the secret never lands in your `claude_desktop_config.json`** (which is mode 0644 on macOS by default — readable by other local users and any sandboxed app). On Linux/Windows where there's no Keychain equivalent, the snippet falls back to the literal key with a `chmod 600` warning.
- **`NSA_MCP_AUTH_DISABLE=1`** escape hatch for CI / dev — emits a stderr warning every startup so you don't forget; a louder warning fires when DISABLE is set AND no key was ever installed.
- Multi-source resolver mirrors the existing license-key pattern: env → Keychain → file. Constant-time key comparison via `crypto.timingSafeEqual`. Full threat model documented in [`utils/mcp_auth.mjs`](./utils/mcp_auth.mjs).

---

## Enterprise Edition 0.3.3 (paired note)

The Enterprise Edition (`@nsasoft/nsauditor-ai-ee`) shipped a 0.3.3 point release on 2026-05-08. CE stays at 0.1.30 — no CE bump required, the EE upgrade is single-line: `npm install -g @nsasoft/nsauditor-ai-ee@latest`. The release closes a Critical false-clean SOC 2 reporting bug that mirrored the AWS-side bug fixed in 0.3.2 — this time in the Azure cloud scanner — and extends mapped SOC 2 coverage to multi-cloud:

- **Azure plugin (022) finding-shape rewrite** — the EE-0.3.2.1 cloud-finding harvester only recognized one canonical shape (`{resource, severity, issues[]}`); plugin 022 was emitting `{severity, finding, resource}` (singular `finding`). Findings reached the engine but were silently dropped — Azure customers running `--compliance soc2` saw "6/6 covered controls passing" against subscriptions with real RBAC + NSG + Storage issues. Caught at internal dogfood against a live Azure subscription.
- **GCP plugin (021) preventive shape port** — plugin 021 had the same `{finding}` singular shape; pre-emptively migrated to the canonical shape so the same bug doesn't re-emerge for GCP customers in v0.4.0 when GCP `mapsToFindings` rules ship.
- **Azure → SOC 2 mapping rules added** — RBAC `Owner | Contributor | User Access Administrator at subscription scope` → CC6.1 (3 patterns); NSG `0.0.0.0/0 → port` anchored regex → CC6.6; Storage `allowBlobPublicAccess` + `enableHttpsTrafficOnly` → C1.1. CC6.1, CC6.6, and C1.1 now have *both* AWS-side and Azure-side evidence rows — actual multi-cloud SOC 2 evidence.
- **Drift detector extended to all three cloud plugins** — every `azure-cloud-scanner` `titlePattern` in `soc2.json` is now asserted to match at least one canonical issue string the plugin emits, and vice versa. The class-of-bug that produced two false-clean variants in successive releases is now structurally closed.
- **Pre-publish gate fixes** — `@azure/arm-authorization` peer-dep was pinned at `^10.0.0` (latest published is 9.0.0; clean installs would have failed); `@azure/arm-storage` was missing from `optionalDependencies` (Storage audit silently no-op'd on clean install). Both caught at the pre-publish clean-tarball smoke and corrected before ship.

See the [EE package on npm](https://www.npmjs.com/package/@nsasoft/nsauditor-ai-ee) for the full EE changelog.

---

## 0.1.30

Paired release with `@nsasoft/nsauditor-ai-ee@0.3.2` that closes the customer-onboarding gap and a critical false-clean SOC 2 reporting bug:

- **`nsauditor-ai license install <KEY>`** — verifies the JWT *before* persisting; writes to macOS Keychain or `~/.nsauditor/.env` (mode 0600) depending on platform. Three-line install flow: `npm install -g` → `license install` → `license --status`. No more shell-rc edits.
- **Multi-source license loader** — `loadLicense()` resolves keys from env var → platform Keychain → `~/.nsauditor/.env`, in that order. CI/CD env-var override still wins.
- **`nsauditor-ai license --plugins`** — real enumeration of discovered plugins, grouped by source (CE / EE / custom), with active-or-required-tier status.
- **`nsauditor-ai --version` / `-v`** — prints version and exits 0 (parallel to `--help`'s discovery-flag UX).
- **Cloud-sentinel SSRF bypass** — `--host aws|gcp|azure` no longer requires `NSA_ALLOW_ALL_HOSTS=1`. The sentinel literals route to EE cloud-scanner plugins via the provider's API; the SSRF guard's RFC 1918 / loopback protection is preserved for real network targets.
- **EE-0.3.2.1 hard dep** — CE forwards the per-plugin `results` array to `enrichScan()`. Without this, EE 0.3.2's cloud-finding harvester sees nothing and produces false-clean SOC 2 reports against AWS accounts. EE emits a runtime version-skew warning when this opt is missing.
