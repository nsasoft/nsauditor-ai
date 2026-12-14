# Using NSAuditor AI with OpenAI

NSAuditor AI can send a redacted summary of each scan to an OpenAI model and save the model's written assessment and remediation guidance next to the scan output. This page covers setup, exactly what is sent, and where everything is written.

The AI stage is **opt-in** and runs on **your own OpenAI API key**. Data goes straight from your machine to OpenAI under your account; Nsasoft never receives scan data, prompts or responses. OpenAI is one of three supported providers (`openai`, `claude`, `ollama`) and is the default when `AI_PROVIDER` is not set. For air-gapped or no-egress deployments, use a local Ollama model instead — OpenAI mode needs outbound HTTPS to the OpenAI API.

## Setup

Export in the shell, or add to a file you pass with `--env <file>`:

```ini
AI_ENABLED=true                 # the AI stage is off unless this is true
AI_PROVIDER=openai
OPENAI_API_KEY=sk-...           # or a keychain:<label> reference
OPENAI_MODEL=gpt-6-luna         # built-in default from Community 1.0.0 (gpt-4o-mini before); set any model your account can use
OPENAI_PROMPT_MODE=optimized    # basic (default) | pro | optimized
OPENAI_REDACT=true              # default true — leave on
```

Then run a scan as usual, for example (a private range needs `NSA_ALLOW_ALL_HOSTS=1` on the CLI — without it the scan is
refused before anything runs):

```bash
NSA_ALLOW_ALL_HOSTS=1 nsauditor-ai scan --host 10.0.0.0/24 --plugins all \
  --compliance soc2 --output-format md --out ./evidence/
```

If the stage is skipped, the log says why: `AI_ENABLED is not set to true`, or `AI_ENABLED=true but the API key could not be resolved` (the key variable is empty or its `keychain:` reference did not resolve).

## What is sent to OpenAI

One request per scan: a system prompt (selected by `OPENAI_PROMPT_MODE`) and the scan payload.

- **CE** sends the basic scan summary — services, ports, versions.
- **Pro and Enterprise** add an intelligence block — CVE matches, KEV and EPSS where a store was applied, MITRE ATT&CK
  technique annotations and composite risk scores — for better-grounded output. **It travels in the SYSTEM PROMPT**: the
  redactor below does not see it, and from Community 1.0.0 it is recorded in `scan_response_ai_system_prompt.txt`, beside
  the payload (Community 0.2.57 and earlier recorded no system prompt). The Enterprise plugin pack scrubs
  the block with its own pass before adding it, whatever `OPENAI_REDACT` says: the target host on each finding becomes
  `[target-N]`; e-mail addresses, private and loopback IPv4 addresses (unless `REDACT_INTERNAL_IPS=false`), URLs to
  private addresses, colon-form MAC addresses, SNMP community strings and `.internal` / `.local` / `.corp` / `.lan` /
  `.intra` / `.priv` hostnames are masked; `NSA_AI_REDACT_LEVEL=strict` adds config and key file paths, AWS key IDs and
  Bearer tokens. Public addresses and hostnames elsewhere in the block are not masked. Measured on 2026-10-11, the block
  for a router scan carried no address, hostname, e-mail address or account ID, and a cloud scan's block was empty.

With `OPENAI_REDACT=true` (the default), before the payload is sent:

- the top-level host is replaced with `[REDACTED_HOST]`, and a private IPv4 address left in the summary also becomes
  `[REDACTED_HOST]` (a public one is `[IP]` there, as everywhere);
- public IPv4 addresses anywhere in the payload are replaced with `[IP]`;
- private-range IPv4 addresses (10/8, 172.16/12, 192.168/16) in service and evidence strings are replaced with `[REDACTED_IP]`;
- colon-separated MAC addresses become `[MAC]`, full-form IPv6 addresses `[IPv6]`, and link-local IPv6 `[FE80::/64]`;
- a serial number under a `Serial:` (or `Serial=`) label or a `serial` / `serialNumber` / `sn` key — a field, or the same key inside text (a JSON object kept as a string, the key's value a string, a number or a bare word and its quotes escaped up to five levels deep, or an XML element such as a UPnP device description's `<serialNumber>`) — becomes `[REDACTED_HIDDEN]`, whatever `CONFIDENTIAL_KEYWORDS` says. A serial under another label or key, or in another form, is sent: the not-masked list below names every form measured. The key inside text is masked from Community 1.6.0: through 1.5.0 a UPnP device's serial reached the payload in the UPnP Scanner's banner and in its device description;
- a scanned service's Set-Cookie value (its session token) is redacted;
- the fields `ip6`, `deviceWebPage`, `deviceWebPageInstruction`, `hardwareVersion` and `firmwareVersion` are dropped;
- any field whose key matches `CONFIDENTIAL_KEYWORDS` (for example `serial,password,token,secret`) is replaced with `[REDACTED_HIDDEN]`.
- from Community 1.0.0, an AWS account ID found in an ARN's account field (any partition) or in the account segment of an
  `amazonaws.com/<id>/…` URL becomes `[ACCOUNT_ID]` — there and everywhere else it occurs, inside resource names too (the
  names themselves are kept) — and any other 12-digit number becomes `[REDACTED_ID]`, a neutral label, since a 12-digit
  number in a banner is not necessarily an account. Community 0.2.57 and earlier send both.

**Not masked** (measured on 2026-10-11 against a router and an AWS account, with a real request): cloud resource names
themselves — bucket, queue, topic and user names stay, with any account ID inside them masked from Community 1.0.0; a
12-digit ID glued to letters (`logs123456789012`) that no ARN or AWS URL in the payload names; Azure subscription IDs and
GCP project IDs and numbers (not measured — a GCP project number is 12 digits and falls under the `[REDACTED_ID]` rule, a
GCP project ID is free text and cannot be masked by shape); AWS access-key IDs (`AKIA…`, `ASIA…` — on the measured run they were not sent, but only because they
sit in the scan's findings rather than in the evidence the payload carries); hostnames, e-mail addresses and certificate
subjects in service banners and certificate details; compressed IPv6 addresses; dash- and dot-form MAC addresses; a UPnP device's UUID (UDN, USN) and its friendly, manufacturer and model names, the MAC address a UPnP UUID can end in (a version-1 UUID's last 12 hex digits), and a serial in any form other than those masked above, which is sent. Measured 2026-12-12 against a local UPnP responder and the redactor: a serial under another label (`Serial Number:`, `Serial No.`, `S/N:`, `SN:`, `Serial X`, `Serial - X`, `Serial#`, `device_serial:`, `Seriennummer:`, an HTML table cell) or key name (`serial_number`, `SerialNo`, `deviceSerial`, `serial-number`, a key name with a trailing space), a serial key written as plain text (`sn=…`, `serialNumber=…`, `serialNumber: …`), a serial key in JSON text whose value is a list or an object, JSON text whose quotes are written `\u0022` or percent-encoded, single-quoted JSON, an XML attribute, entity-escaped XML, an XML opening tag whose unquoted attribute value ends in `/`, a key escaped more than five levels deep, a `Serial:` value in quotes, in brackets or after `#` (sent whole), and the part of a `Serial:` value after a space or after a character other than a letter, a digit, `.`, `_` or `-`. **Inspect the payload file below before using the AI stage on
production data**, extend `CONFIDENTIAL_KEYWORDS` for fields you do not want to leave the host, and use a local Ollama
model where none of this may leave it.

## What is written, and where

Every scan writes into its own per-scan folder under `--out`. The AI stage adds:

| File | Contents |
|---|---|
| `scan_response_ai_payload.json` | The scan payload sent to OpenAI, written **before** the request — your audit record of the scan data that left the machine. The system prompt is the next row |
| `scan_response_ai_system_prompt.txt` | From Community 1.0.0: the system prompt sent with it — the prompt mode's own text, preceded on Pro and Enterprise by the intelligence block — written **before** the request. With the payload file it is the content of the request; the model name and your key are the rest |
| `scan_response_ai.json` | The raw API response. From Community 1.1.1 it also carries `nsauditorMeta.inputCoverage` when the provider reported an input count (see "When the provider reads part of the input"), and from 1.7.0 `nsauditorMeta.cveCheck` when the response names a CVE id (see "CVE ids in the AI text") |
| `scan_response_ai.txt` / `.html` | The model's assessment as text and HTML. From 1.7.0 a CVE id that is not one of the scan's CVE findings is marked, under a notice that names it (see "CVE ids in the AI text") |
| `scan_response_ai_error.json` | Written if the call fails or times out; `scan_response_ai.txt` then holds a readable failure notice naming the error. It records what the scan observed: `failureKind` (`timeout` when the scan's own AI timeout ran out, `connect` when it could not connect to the provider, `connection` when the connection failed after it may have reached the provider, `other` for an error the provider returned or a local one), `windowFired`, `elapsedMs`, `timeoutMs`, `attempts`, and `cause`, the network error behind each attempt (`null` when there was none) |

## CVE ids in the AI text

From Community 1.7.0 the AI text may name only the scan's own CVE findings. These are the ids the engine attributed to a
service: the `evidence.cve` ids of the Enterprise finding queue (false positives left out, as the intelligence block
leaves them out), and any CVE field on a service in the payload. They are read from those records, never from text. A
banner, a header or a service name that quotes a CVE id does not make it a finding, even where the intelligence block
prints it: the target wrote that text. A coverage-gap note for a CVE that NVD files against the product with no version
names the id but attributes it to nothing; such an id is its own class, "listed by the scan, not attributed".

- **The prompt.** Every prompt mode tells the model to name a CVE id only when it is one of the scan's CVE findings, and
  to put a coverage-gap note's id in the Leads table. It also tells the model to recommend updating firmware or
  software only where the payload shows the installed version, and otherwise to recommend checking whether an update
  exists. These are instructions to the model, not a guarantee.
- **The check.** After the response arrives and before any file is written, the check first removes, until nothing
  changes, every `[not a scan finding]` and `[listed by the scan, not attributed]` mark the text arrived with: plain,
  markdown-escaped or with its brackets written as HTML character references, wherever it stands. It also removes
  NSAuditor's notice wording. A line that begins with that wording is removed; anywhere else only the words are
  removed, so the line keeps its CVE ids. Only the check writes these. When it removed anything, its notice says so
  and says to read the findings from the scan's own report. It then marks every CVE id in the text that is not one of
  the scan's CVE findings where it stands: `[listed by the scan, not attributed]` for a listed id,
  `[not a scan finding]` for any other. An id inside a link target is left as written in the text, and is still
  counted. A notice above the text names each marked id and says when the scan had no CVE findings at all. The HTML
  report takes the verdict from the check as data, never from text. An id the check marked is shown in red (not a
  scan finding) or amber (listed by the scan) and is not linked: a link the model wrote whose address holds the id
  is removed and the link's text kept, whatever that text is and whatever the site (NVD in any address form, cve.org,
  MITRE, an advisory search, a vendor page; the address is read percent-decoded). A link whose address holds no marked
  id stays. An id that appears only inside an encoded address is never marked, so its link stays.
  Every other id links to NVD.
  `scan_response_ai.json` keeps the provider's response unchanged, as the record of what the model said. It adds
  `nsauditorMeta.cveCheck`, which holds `engineCveIds` (how many CVE findings the scan had), `responseCveIds`,
  `notScanFindings`, `listedNotAttributed` and `modelMarksRemoved`. The value printed as `ai_conclusion` is the checked
  text.
- **A response that names no CVE id** and carries none of those marks or that notice wording is left exactly as it
  was: no notice and no `cveCheck` record.

The check reads an id written in the standard form: `CVE`, the year and the number, joined by an ASCII hyphen or one of
the dashes U+2010 to U+2014, and the slash shorthand `CVE-2019-12107/12108`. An id written with any other separator
(a minus sign, a space) or split by markup is not seen, so it is neither counted nor marked. The check also does not
judge whether a CVE the scan found applies to the version shown, nor the severity, score or description the model wrote
beside the id. In the `.txt`, wording that imitates a mark in another spelling (split over a line break, or carrying
a zero-width character) is the model's text; in the HTML report only the coloured id is NSAuditor's verdict.

## When the provider reads part of the input

From Community 1.1.1, after every response the AI stage compares the input tokens the provider reports with an estimate
of the input's size: the characters of the system prompt and the payload, divided by four. When the provider reports
reading less than half of that estimate:

- `scan_response_ai.json` records `nsauditorMeta.inputCoverage` with `inputTruncated: true`, `providerInputTokens` and
  `estimatedInputTokens`;
- `scan_response_ai.txt` and `scan_response_ai.html` open with one line: *the provider reports reading N tokens of an
  input estimated at M; this assessment covers part of the scan*;
- the console summary line and the run record carry the same figures for that host.

What was measured, on 2026-10-28: the four OpenAI runs (three network scans and an AWS scan) reported 1.12 to 1.26
times the estimate. A scan sent
through Ollama 0.40.11 and `llama3.2`, with Ollama's settings left at their defaults, reported reading 2,050 tokens of
an input estimated at 19,992 (about 80,000 characters), so the model assessed about a tenth of the scan, and before this
release nothing said so. If the line appears with Ollama, check the model's context length in your Ollama
configuration and re-run until the line is gone. A provider that reports no input count is recorded as unknown, never
as whole. The Claude provider's `input_tokens` is read the same way; the threshold was not measured on it.

## Timeouts

The request timeout scales with payload size: 120 s minimum, plus 15 s per KB, capped at 10 minutes, so large cloud-scan payloads get more time than small host scans. Override with `NSA_AI_TIMEOUT_MS`. A failed or timed-out call writes `scan_response_ai_error.json` plus a `scan_response_ai.txt` that names the error, so a missing assessment is never silent. The notice advises `NSA_AI_TIMEOUT_MS` only when the scan's own timeout ran out, with a value twice the one that ran out (no more than 300000 from a value under 300 s). When the scan could not connect to the provider it says so, with the time it took and the network error, and says that a longer timeout will not help. A failure to connect, before any request was sent, is retried once within the same timeout; a request that may have reached the provider is never sent again. Node's fetch waits at most 300 s for the provider to start its reply, so a timeout above 300 s does not lengthen that wait; when the reply does not start in time the notice says so. Requests to the provider do not follow redirects (`redirect: 'manual'`), so the API key is never sent to a redirect target; give `OLLAMA_BASE_URL` as the final URL.

## Compliance notes

- The AI assessment is advisory narrative. Compliance evidence packs and control determinations come from the scan and the compliance engine, not from the model.
- Record the provider, model and prompt mode used for any report you hand to an auditor, and keep `scan_response_ai_payload.json` and `scan_response_ai_system_prompt.txt` with it.
- Your OpenAI organization's own data-retention and data-use settings apply to the request; NSAuditor AI does not change them.

See [configuration.md](./configuration.md) for every AI-related variable.
