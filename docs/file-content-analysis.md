# File content analysis

The File page reads **inside** a file as well as hashing it: documents, archives, scripts and web pages are opened in
the browser, their macros, links, forms and embedded files are extracted, and a registry of rules turns what was found
into findings. It is triage, never a verdict: "no suspicious traits found" is not "safe", and nothing written inside a
file can lower a score.

## Architecture

```
FilePage ─► useContentAnalysis ─► runContentAnalysis ─► Web Worker (src/lib/contentWorker.ts)
                │                    hard timeout, cancel, progress        │
                │                                                          ▼
                │                                            shared/fileContent/analyze.ts
                │                                    (containers → extractors → URLs → rules → report)
                ▼
        createPipeline (src/lib/fileContentPipeline.ts)  ──►  /api/url/lookup (passive)
        ranked URLs / embedded hashes                    ──►  /api/url/sandbox/capture (top few)
                                                         ──►  /api/file/hash (embedded hashes only)
```

| Module (`shared/fileContent/`) | Role |
| --- | --- |
| `limits.ts` | Every limit as a constant, plus `Budget` (counters, the list of limits that tripped, soft time budget on an injected clock) |
| `zip.ts`, `inflate.ts` | ZIP directory (incl. ZIP64) and entries; capped `DecompressionStream` inflate |
| `cfb.ts`, `ovba.ts` | OLE / compound files; MS-OVBA decompression and the VBA `dir` stream, so macro source is readable |
| `detect.ts`, `names.ts` | Content type (extends `detectType`), entry-name hazards and display-safe names |
| `extract/` | `ooxml` (+ODF, JAR), `ole`, `rtf`, `pdf`, `text` (text, CSV, HTML, SVG, scripts), `misc` (LNK, OneNote, TAR, gzip) |
| `urls.ts` | URL extraction (plain, defanged, URL-encoded, base64, character codes), normalisation, de-duplication, ranking |
| `rules.ts` | The rule registry (`CONTENT_RULES`) |
| `analyze.ts` | Orchestrator: recursion, hashing, flags, report. Pure: bytes and a name in, a report out |
| `score.ts` | Merges content findings into the existing `findings` / `score` / `level` model |
| `enrich.ts` | Findings and the one-line overview from URL, capture and hash results (pure) |
| `markdown.ts` | Markdown summary: derived data only |

The functions take bytes and a name, with no DOM, network or `Date.now()` (time comes from an injected `now`), so the
same code can later read email attachments (`shared/phishing/attachments.ts`). That is not wired in yet.

Wording rules read English. Text that looks like another language is never sent to a translator (contents stay in the browser), so the
report gets an info finding "Wording could not be analysed (<language>)" and is marked partial: few wording findings in such a file
is not a clean result. Text files that are not ASCII (Cyrillic, CJK, accented Latin) are opened as text, not skipped as binary.

Nothing is executed, rendered, written to disk or sent anywhere by the extractors. Extracted text is kept in memory for
the rules only; the report keeps a capped excerpt (8,000 characters) for display.

## Supported formats

| Format | What is extracted |
| --- | --- |
| ZIP, OOXML (docx/xlsx/pptx and macro variants), ODF, JAR | Entry tree with hashes and flags. OOXML: text of body, headers, footers, comments, footnotes; shared strings, formulas, defined names, hidden and "very hidden" sheets, XLM macro sheets; slide and notes text; every `TargetMode="External"` relationship; fields (DDE, INCLUDETEXT…), `altChunk`, ActiveX, OLE objects, `vbaProject.bin` (opened as OLE). ODF: text, links, form targets, scripts and script events. JAR: manifest `Main-Class` |
| OLE / CFB (doc, xls, ppt, vbaProject.bin) | Directory; VBA module source (MS-OVBA); auto-run entry points; OLE packages (`Ole10Native`) and objects; Equation objects; suspicious stream names; readable strings of the document streams |
| RTF | `\objdata` decoded and typed (OLE1 class, executable magic), equation objects, `\*\template`, `\objupdate`/linked objects, field instructions, readable text |
| PDF | FlateDecode content-stream text (best effort: fonts with custom encodings read as noise), `/URI` actions, `/SubmitForm` targets, `/JS` source, `/AcroForm` field names, `/Launch`, embedded files (opened as children) |
| Text, CSV, HTML/HTM/HTA, SVG, scripts (JS, VBS, PS1, BAT/CMD, WSF…) | Text with BOM and UTF-16 handling; forms and their targets, hidden frames, scripts, meta refresh, `data:` URIs, SVG script / foreignObject / links; CSV formula injection; Script Encoder |
| gzip, TAR, nested archives | Opened and recursed into (depth-limited) |
| LNK | Strings (target path, arguments); flagged as a shortcut |
| OneNote | Strings (links); embedded files opened as children |

**Not opened, always shown as "not opened: <reason>":** RAR, 7z, CAB (listed and hashed only), ISO/IMG (not listed),
encrypted ZIP entries (no password prompt is offered), unsupported compression methods, truncated or corrupt data, and
anything past a limit. EML and MSG are out of scope (the phishing page reads them). Not covered at all: Excel 4.0 macro
sheets inside legacy `.xls` (BIFF), p-code-only VBA, PDF streams with LZW/ASCII85/DCT filters, password-protected OOXML.

## Limits

Each is a constant in `limits.ts`. A trip is recorded once, shown under "Analysis truncated" and adds an info finding;
a truncated result is never an all-clear.

| Limit | Value |
| --- | --- |
| Input size | `MAX_LOCAL_BYTES`, 100 MiB (one definition, shared with the File page) |
| Entries per archive / in total | 2,000 / 5,000 |
| Bytes extracted in total / per entry | 128 MiB / 32 MiB |
| Compression ratio ceiling | 250:1 (entries over 1 MiB). It also bounds how far a lying header can make us inflate |
| Nesting depth | 4 (the file is depth 0) |
| Text kept per entry / in total | 1 M / 4 M characters |
| URL occurrences collected / unique URLs kept / counted | 5,000 / 500 / 20,000 |
| Facts, findings, evidence lines per finding | 3,000, 200, 5 |
| Soft time budget / worker hard timeout | 25 s / 45 s |

Entry names are untrusted: path traversal, absolute paths, backslashes, control and bidirectional characters, overlong
and duplicate names are flagged. They are displayed with `<U+XXXX>` markers, never written to disk and never rendered as
markup. Encrypted entries are flagged and not opened. A hard timeout terminates the worker, so a regex that never ends
cannot freeze the page.

## Rules and severities

A rule is a pure function over the extracted content returning findings with a severity, an explanation and evidence
(entry name and a short escaped excerpt). Findings only add to the score. A content finding can replace the older static
finding it explains (`supersedes`) so one fact never scores twice. The level is never "clean"; the best is "no findings".

| Rule | Findings (severity) |
| --- | --- |
| `macro-present` | VBA macro project (high) |
| `macro-autorun` | Macro runs when the file opens, incl. `Auto_Open` names (high) |
| `exec-download` | Downloads and runs code (high); starts programs, downloads, abused built-in tools (medium) |
| `powershell` | Encoded or downloaded command (high); hidden or protections off (medium) |
| `obfuscation` | Obfuscated code (medium; high when it also runs or downloads) |
| `excel-macrosheet` | XLM macro sheet (high); very hidden sheet (high); hidden sheet (low) |
| `dde` | DDE field or formula, CSV command cell (high); CSV remote-data cell (medium) |
| `remote-content` | Remote template, UNC / `file:` target, INCLUDETEXT, linked OLE, frameset (high); altChunk, MACROBUTTON, sub-document, external workbook (medium); linked image (low) |
| `ole-objects` | Equation object, package dropping an executable, hidden executable (high); embedded objects, ActiveX, suspicious streams, `\objupdate` (medium) |
| `embedded-payload` | Executable in a document or archive, shortcut (high); scripts, disk image, macro document (medium); file hiding its type (medium / high) |
| `archive-hygiene` | Bidirectional-override names (high); traversal, control characters, duplicates, encrypted entries, decompression bomb (medium); odd names, damaged archive (low) |
| `invoice-macro-name` | Macro document named like an invoice or payment (medium) |
| `credential-form` | Form collecting passwords, codes, cards or recovery phrases (high when posting to another host, else medium); PDF submit form (medium / high) |
| `signin-kit` | Microsoft sign-in markup (high); brand-styled login page (medium) |
| `js-exfil` | Script reading and sending field values, runtime form, webhook / relay targets (high) |
| `html-smuggling` | Blob + download + base64, HTML `data:` URI (high); large file `data:` URI (medium) |
| `html-active` | SVG script (high); hidden iframe, foreignObject, Script Encoder, OpenDocument scripts, OneNote embeds (medium); meta refresh, SVG link (low) |
| `lure-wording` | Phishing wording via the existing `shared/phishing/content.ts` rules (medium / low) |
| `lure-tricks` | Enable editing or content (medium, high with macros); archive password; QR hints (medium); scanned or safe claim, image-only page (low) |
| `oauth-ms` | Every extracted URL through `shared/oauthMs.ts` (consent and device-code flows) |
| `url-traits` | Links hidden by encoding, executable or archive links, macro URLs (medium); raw IP, shortener (low) |
| `completeness` | Truncation and unopened parts (info) |

A rule that throws becomes a visible info finding. Each rule has a positive fixture and a benign look-alike (an ordinary
invoice, a spreadsheet with formulas, a contact form posting to its own host) in `tests/fileContent.test.ts`.

## URLs: extraction, ranking, enrichment

* **Extraction** covers visible text, hyperlinks, relationship targets, form actions, PDF actions, macro and script
  strings, HTML attributes, defanged forms (`hxxp`, `[.]`, `(dot)`), URL-encoded forms and base64 or character-code
  encoded URLs in code (bounded, depth 2). Each URL keeps its sources (entry and kind). Namespace identifiers such as
  `schemas.openxmlformats.org` are not links. The total and what was cut are always shown.
* **Ranking** before any quota is spent: external-template 100, macro 90, script 85, form action 70, PDF action 60,
  relationship 55, attribute 45, hyperlink 40, text 30, plus shorteners, IP hosts, unusual TLDs, executable or archive
  extensions, look-alike heuristics, Microsoft OAuth endpoints, hosts that appear in several places and encoded URLs.
* **Never requested directly.** The browser and the Worker never fetch a file's URLs. Lookups use `active: '0'`
  (passive: threat-intelligence sources, DNS, RDAP). Only the remote browser (the existing capture) visits a page.

| Budget | Value |
| --- | --- |
| Automatic lookups (existing `/api/url/lookup`) | top 10, 2 at a time |
| Automatic captures (existing capture, same `CaptureView`) | top 3, 1 at a time, only after the URL's lookup, never for a target the lookup refused |
| Hash lookups (existing `/api/file/hash`) | top 6 embedded files, 1 at a time, hashes only |
| Client pacing | 36 cost units per rolling minute (lookup 3, capture 5, hash 3, pinned to `costFor` by a test) under the Worker's 60 |

A 429 pauses every lane for `Retry-After` (capped at 90 s) and retries once; a second one stops the automatic work with
the reason on each remaining item. A capture that comes back skipped or busy (per-client allowance, unit budget,
Browserless) stops further automatic captures with the reason on each URL. Every other URL has a "Look up" and a "Capture"
button. Provider budgets (for example VirusTotal's 4 per minute) still apply server-side: a provider that did not answer
is listed per URL ("1 of 2 sources answered. Not answered: …"), never shown as a clean result. In-flight work is aborted
when another file is loaded or the page is left, and a late result is dropped by a session token.

## Privacy: what leaves the browser

| Leaves the browser | Where |
| --- | --- |
| Extracted URLs (ranked top 10) | `/api/url/lookup`, passive, the same processors as URL Intelligence |
| Top 3 URLs | The existing remote-browser capture |
| SHA-256 of embedded executables, scripts, macro documents, archives (top 6) | `/api/file/hash` |
| The whole file | Only if the analyst ticks the consent box for the existing VirusTotal upload |

File bytes, extracted text, macro source and the report's excerpt are never sent, stored or exported. The Markdown
summary and the investigation graph contain derived data only (findings, URLs, hashes, entry names, types, sizes).
Investigations are saved only behind the existing "Save investigations on this device" switch.

## Adding an extractor or a rule

* **Extractor:** add `shared/fileContent/extract/<format>.ts` exporting `async function extractX(env, entryPath, bytes)`.
  Write text with `env.addText(entry, kind, text)` (URLs in it are extracted for you), traits with `env.addFact`, URLs
  with `env.addUrl`, nested files with `await env.child(name, bytes, why)`, and anything unreadable with
  `env.notOpened(entry, reason)`. Register the type in `detect.ts` and the dispatch in `analyze.ts`. Bound every loop.
* **Rule:** write a function `(ctx) => ContentFinding[]` in `rules.ts` and append it to `CONTENT_RULES`. Add a positive
  fixture and a benign look-alike to `tests/fileContent.test.ts`. Keep regexes free of nested quantifiers.
* **Fixtures:** `tests/contentFixtures.ts` builds zip, OOXML, OLE/CFB, MS-OVBA, RTF, PDF and HTML samples in code with
  benign marker strings. No real malware is committed.
