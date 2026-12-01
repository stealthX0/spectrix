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
| `limits.ts` | Every limit as a constant (including each extractor's caps), plus `Budget` (counters, the list of limits that tripped, soft time budget on an injected clock) |
| `zip.ts`, `inflate.ts` | ZIP directory (incl. ZIP64) and entries; capped `DecompressionStream` inflate |
| `cfb.ts`, `ovba.ts` | OLE / compound files; MS-OVBA decompression and the VBA `dir` stream, so macro source is readable |
| `detect.ts`, `names.ts` | Content type (extends `detectType`), entry-name hazards and display-safe names |
| `extract/` | `ooxml` (+ODF, JAR), `ole`, `rtf`, `pdf`, `text` (text, CSV, HTML, SVG, scripts), `misc` (LNK, OneNote, TAR, gzip) |
| `urls.ts` | URL extraction (plain, defanged, URL-encoded, base64, character codes, hex, joined string pieces), normalisation, de-duplication, ranking, token redaction |
| `rules.ts` | The rule registry (`CONTENT_RULES`) |
| `analyze.ts` | Orchestrator: recursion, hashing, flags, report. Pure: bytes and a name in, a report out |
| `score.ts` | Merges content findings into the existing `findings` / `score` / `level` model |
| `enrich.ts` | Findings and the one-line overview from URL, capture and hash results (pure) |
| `markdown.ts` | Markdown summary: derived data only, every value escaped or in a code span, URLs defanged |

The functions take bytes and a name, with no DOM, network or `Date.now()` (time comes from an injected `now`), so the
same code reads e-mail attachments on the phishing page (`shared/phishing/attachmentContent.ts` turns a report into
phishing findings: one `attachment_content_traits` and one `attachment_lure_wording` finding per file at most).

Wording rules read English. When the readable prose looks like another language, the analysis hands that text (never the
file) back to the page with the report (`analyzeContentWithWording`, `shared/fileContent/wording.ts`), and the page sends
it, up to 20,000 characters, to `POST /api/file/translate`: the same Azure Translator path as the phishing parse. When
Azure cannot translate it (not configured, allowance spent, an error, `TRANSLATE_CONTENT=false`), the browser's built-in
translator is tried when its language pack is already installed. `applyWordingTranslation` then reruns the wording rules
on the English text (an info finding names the language and the engine; quoted evidence is from the translation). When
nothing can translate it, the report keeps the info finding "Wording could not be analysed (<language>)" with the reason
and stays partial: few wording findings in such a file is not a clean result. The language is only judged on real prose (about 80 letters of varied text, ideographs counting
more), so binary strings or one letter per file are not called "Somali" or "Spanish". Text files that are not ASCII
(Cyrillic, CJK, accented Latin) are opened as text, not skipped as binary.

Nothing is executed, rendered, written to disk or sent anywhere by the extractors. Extracted text is kept in memory for
the rules only; the report keeps a capped excerpt (8,000 characters) for display.

## Supported formats

| Format | What is extracted |
| --- | --- |
| ZIP, OOXML (docx/xlsx/pptx and macro variants), ODF, JAR | Entry tree with hashes and flags. OOXML: text of body, headers, footers, comments, footnotes and the glossary (building blocks); `docProps/*.xml` and `customXml/item*.xml` (macros read payloads from them); shared strings, formulas, defined names, hidden and "very hidden" sheets, XLM macro sheets; slide and notes text; every `TargetMode="External"` relationship; fields (DDE, INCLUDETEXT…), with a field's instruction joined across runs (`DD` + `EAUTO …` is read as `DDEAUTO …`); `altChunk`, ActiveX, OLE objects, `vbaProject.bin` (opened as OLE). Package parts with fixed names (`vbaProject.bin`, `oleObject1.bin`, `activeX1.bin`) are not flagged for their `.bin` extension, and their macros count once, for the document. ODF: text, links, form targets, scripts and script events. JAR: manifest `Main-Class` |
| OLE / CFB (doc, xls, ppt, vbaProject.bin) | Directory; VBA module source (MS-OVBA); auto-run entry points, including ActiveX control events (`InkPicture1_Painted`, `*_Layout`, `Document_ContentControlOnEnter`); OLE packages (`Ole10Native`) and objects; Equation objects; suspicious stream names; readable strings of the document streams. Streams that share one sector chain are read once, and all reads from one file together are capped at twice its size plus 16 MiB |
| RTF | `\objdata` decoded and typed (OLE1 class, executable magic), hex or raw `\binN` bytes; equation objects, `\*\template`, `\objupdate`/linked objects, field instructions, readable text |
| PDF | FlateDecode content-stream text, decoded through each font's ToUnicode map when it has one (Type0 / Identity-H fonts from Word, Google Docs and most "Save as PDF" output; best effort: a font with a custom encoding and no map still reads as noise), `/URI` actions, `/SubmitForm` targets, `/JS` source, `/AcroForm` field names, `/Launch` actions, embedded files (opened as children), including what sits inside compressed object streams. Names written with `#xx` escapes (`/J#61vaScript`) are decoded first. A file over 16 MiB is read from its first 14 MiB and its last 2 MiB |
| Text, CSV, HTML/HTM/HTA, SVG, scripts (JS, VBS, PS1, BAT/CMD, WSF…) | Text with BOM and UTF-16 handling; forms and their targets (a protocol-relative `//host/path` action counts as another host), hidden frames, scripts, meta refresh, `data:` URIs, SVG script / event handlers / `javascript:` attribute values / `<set>` or `<animate>` rewriting a link / foreignObject / links; CSV formula injection; Script Encoder |
| gzip, TAR, nested archives | Opened and recursed into (depth-limited). Below the depth limit a ZIP's directory is still read (no data), so executable or script names there are reported |
| A ZIP appended to any other format | A PDF or executable followed by a ZIP (a polyglot or a self-extractor) has the archive opened as a child, "appended ZIP", and is flagged |
| LNK | Strings (target path, arguments); flagged as a shortcut |
| OneNote | Strings (links); embedded files opened as children |

**Not opened, always shown as "not opened: <reason>":** RAR, 7z, CAB (listed and hashed only), ISO/IMG (not listed),
encrypted ZIP entries (no password prompt is offered; executables and scripts among them are still flagged by name),
unsupported compression methods, entries whose data overlaps another entry, encrypted PDFs, PDF streams that fail to
inflate or use LZW / ASCII85 and similar filters (image-only filters such as DCT are not counted), the middle of a PDF
or the end of an RTF past the size limit, OLE streams over 512 KiB (not read for text), a damaged ZIP directory,
truncated or corrupt data, and anything past a limit. EML and MSG are out of scope (the phishing page reads them). Not
covered at all: Excel 4.0 macro sheets inside legacy `.xls` (BIFF), p-code-only VBA, password-protected OOXML.

## Limits

Each is a constant in `LIMITS` (`limits.ts`), the extractors' own caps included. A trip is recorded once, shown under
"Analysis truncated" and adds an info finding; a truncated result is never an all-clear.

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
| Soft time budget / worker hard timeout | 25 s / 45 s. The soft budget is checked between entries, inside the OLE, OOXML, PDF, TAR and OneNote loops, and before each rule |
| Characters one rule pattern scans | 4 M across all texts (600,000 per text) |
| PDF | 16 MiB read (first 14 + last 2), 600 streams, 4 MiB per stream, 32 MiB of streams, 5 embedded files, 50 scripts, 500 links, 20 submit actions |
| RTF | 16 MiB read, 10 objects, 8 M hex characters per object, 500 fields |
| OLE | 4 VBA projects, 80 modules, 4 MiB per module, 10 nested objects, 8 MiB of text, streams over 512 KiB not read for text |
| OOXML / ODF parts | 400 relationship parts, 60 Word parts, 80 sheets, 200 slides, 40 property parts, 40 ODF scripts |
| HTML | 100 scripts, 50 `data:` URIs, 50 forms; OneNote: 20 embedded files |

Every inflated byte counts toward the 128 MiB total, kept or not, PDF streams included. The total-entries limit is
checked before an entry is inflated. An entry that inflates far past the size its header declares (past both 1 MiB
and 250 times the declared size) is reported as a decompression bomb, and so are entries whose data overlaps another's.

Entry names are untrusted: path traversal, absolute paths, backslashes, control, bidirectional and invisible (zero-width,
line separator) characters, overlong and duplicate names are flagged. They are displayed with `<U+XXXX>` markers (the
tree separator `›` too, so a name cannot fake a deeper path), never written to disk and never rendered as markup. Encrypted entries are flagged and not opened. A hard timeout terminates the worker, so a regex that never ends
cannot freeze the page.

## Rules and severities

A rule is a pure function over the extracted content returning findings with a severity, an explanation and evidence
(entry name and a short escaped excerpt, with URLs in it defanged and stripped of credentials). Findings only add to the
score. A content finding can replace the older static finding it explains (`supersedes`, where `*` stands for a count in
the title) so one fact never scores twice; if the static finding was more severe, the replacement takes its severity, so
a replacement never lowers a score. The level is never "clean"; the best is "no findings".

Rules that read code see it both as written and as it runs: chains of string literals joined (`"WScr" & "ipt.Sh" &
"ell"`) and cmd / PowerShell escape characters dropped (`p^o^w^e^r^s^h^e^l^l`).

If the analysis does not finish (the worker is killed at the hard timeout, or it fails), the File page adds a medium
finding "Content analysis could not finish (possible evasion)", so padding a file until it stalls the analysis cannot
leave it at "no findings". A cancelled analysis adds an info finding. A rule that throws, or rules skipped because the
time budget was spent, mark the result partial.

| Rule | Findings (severity) |
| --- | --- |
| `macro-present` | VBA macro project (high) |
| `macro-autorun` | Macro runs when the file opens, incl. `Auto_Open` names (high) |
| `exec-download` | Downloads and runs code (high; medium when the file is a standalone script, as installer scripts look the same); starts programs, downloads, abused built-in tools (medium) |
| `powershell` | Encoded or downloaded command (high); hidden or protections off (medium) |
| `obfuscation` | Long blobs, `Chr()` chains, string splicing, XOR loops, `StrReverse` / `CallByName`, caret or backtick escapes (medium; high when it also runs or downloads) |
| `excel-macrosheet` | XLM macro sheet (high); very hidden sheet (high); hidden sheet (low) |
| `dde` | DDE field or formula, CSV command cell (high); CSV remote-data cell (medium) |
| `remote-content` | Remote template (high for a macro template, an IP or shortener host, an unusual TLD or no template file name; otherwise medium, as company templates do this), UNC / `file:` target on another host, INCLUDETEXT, linked OLE, frameset (high); altChunk, MACROBUTTON, sub-document, external workbook (medium); linked image (low); a local drive path such as `file:///C:/…` (info: it cannot leak credentials) |
| `pdf-active` | PDF JavaScript that opens links, launches, exports or submits, `/Launch` action (high); other PDF JavaScript, embedded files (medium); encrypted PDF (low) |
| `ole-objects` | Equation object, package dropping an executable, hidden executable (high); embedded objects, ActiveX, suspicious streams, `\objupdate` (medium) |
| `embedded-payload` | Executable in a document or archive, shortcut (high); scripts, disk image, macro document, appended ZIP (polyglot), payload names in an archive past the depth limit, JAR with a main class, a `.lnk` file itself (medium); file hiding its type (medium / high) |
| `archive-hygiene` | Bidirectional-override names (high); traversal, control or invisible characters, duplicates, encrypted entries, decompression bomb, overlapping entries (medium); odd names, damaged archive or OLE file, TAR links (low) |
| `invoice-macro-name` | Macro document named like an invoice or payment (medium) |
| `credential-form` | Form collecting passwords, codes, cards or recovery phrases (high when posting to another host, else medium); PDF submit form (medium / high) |
| `signin-kit` | Microsoft sign-in markup (high); brand-styled login page (medium) |
| `js-exfil` | Script reading and sending field values to an absolute address, runtime form, webhook / relay targets (high). An application's own login code posting to a relative path is not flagged |
| `html-smuggling` | Blob (also as `window["Blob"]`) + download + base64, `fromCharCode` or a large byte-array literal; HTML `data:` URI (high); large file `data:` URI (medium) |
| `html-active` | SVG script, event handler or `javascript:` value (high); hidden iframe, foreignObject, Script Encoder, OpenDocument scripts, OneNote embeds (medium); meta refresh, SVG link (low) |
| `lure-wording` | Phishing wording via the existing `shared/phishing/content.ts` rules (medium / low) |
| `lure-tricks` | Enable editing or content (medium, high with macros); archive password; QR hints (medium); scanned or safe claim, image-only page (low) |
| `oauth-ms` | Every extracted URL through `shared/oauthMs.ts` (consent and device-code flows) |
| `url-traits` | Links hidden by encoding, executable or archive links, URLs in macros or in scripts inside a document or archive (medium); raw IP, shortener (low) |
| `completeness` | Truncation, unopened parts, skipped checks (info); analysis could not finish (medium, added by the File page) |

A rule that throws becomes a visible info finding. Rules have positive fixtures and benign look-alikes (an ordinary
invoice, a spreadsheet with formulas, a contact form posting to its own host, a harmless macro, an admin script, an
application's login code, a local template path) in `tests/fileContent.test.ts` and `tests/fileContentReview.test.ts`.
Every fact an extractor records is read by a rule or listed in `CONTEXT_FACTS`; a test fails on a fact nobody reads.

## URLs: extraction, ranking, enrichment

* **Extraction** covers visible text, hyperlinks, relationship targets, form actions, PDF actions, macro and script
  strings, HTML attributes, defanged forms (`hxxp`, `[.]`, `(dot)`), URL-encoded forms, and base64, character-code or
  hex encoded URLs and URLs built from joined string pieces in code (bounded, depth 2). IPv6 literal hosts are read,
  a closing parenthesis the URL opened is kept (`…/Foo_(bar)`), and a URL wrapped at a line break after `/ ? = &` is
  rejoined. Each URL keeps its sources (entry and kind). Namespace identifiers such as `schemas.openxmlformats.org` in
  plain text (no query string) are not links; they are counted and the count is shown. In macros, scripts, hyperlinks
  and forms they are kept. URLs that differ only in tracking parameters (`utm_*`, `fbclid`, `gclid`…) count once. The
  total and what was cut are always shown.
* **Ranking** before any quota is spent: external-template 100, macro 90, script 85, form action 70, PDF action 60,
  relationship 55, attribute 45, hyperlink 40, text 30, plus shorteners, IP hosts, unusual TLDs, executable or archive
  extensions, look-alike heuristics, Microsoft OAuth endpoints, hosts that appear in several places and encoded URLs.
* **Never requested directly.** The browser and the Worker never fetch a file's URLs. Lookups use `active: '0'`
  (passive: threat-intelligence sources, DNS, RDAP). Only the remote browser (the existing capture) visits a page.

| Budget | Value |
| --- | --- |
| Automatic lookups (existing `/api/url/lookup`) | 10, 2 at a time: 2 slots reserved for hyperlinks and form actions, at most 2 per site (registrable domain) until every site has had its turn, then by rank. Decoys ranked above the real link cannot push it out |
| Automatic captures (existing capture, same `CaptureView`) | 3, 1 at a time, only after the URL's lookup, never for a target the lookup refused; a slot whose lookup failed or was refused passes to the next looked-up URL. Never automatic for a recipient-specific link (a token or e-mail address in its query or path): visiting it would tell the sender and can use up a one-time link |
| Hash lookups (existing `/api/file/hash`) | top 6 embedded files, 1 at a time, hashes only |
| Client pacing | 36 cost units per rolling minute (lookup 3, capture 5, hash 3, pinned to `costFor` by a test) under the Worker's 60 |

A 429 pauses every lane for `Retry-After` (capped at 90 s) and retries once; a second one stops the automatic work with
the reason on each remaining item. A capture that comes back skipped or busy (per-client allowance, unit budget,
Browserless) stops further automatic captures with the reason on each URL. Every other URL has a "Look up" and a "Capture"
button; the overview line says how many URLs were not checked automatically. The Capture button runs the lookup first
and captures nothing when that lookup does not finish. One pacer serves the whole page, so loading the same file again
does not start a fresh allowance. Provider budgets (for example VirusTotal's 4 per minute) still apply server-side: a provider that did not answer
is listed per URL ("1 of 2 sources answered. Not answered: …"), never shown as a clean result. In-flight work is aborted
when another file is loaded or the page is left, and a late result is dropped by a session token.

## Privacy: what leaves the browser

| Leaves the browser | Where |
| --- | --- |
| Extracted URLs (ranked top 10) | `/api/url/lookup`, passive, the same processors as URL Intelligence |
| Up to 3 URLs (not recipient-specific ones) | The existing remote-browser capture |
| SHA-256 of embedded executables, scripts, macro documents, archives (top 6) | `/api/file/hash` |
| The extracted prose, only when it is not English (up to 20,000 characters) | `/api/file/translate`: Azure Translator (see data-processors.md) |
| The whole file (up to 32 MB) | Automatically, once the report is shown: VirusTotal (`/api/file/upload`, or `/api/file/reanalyse` with no bytes when VirusTotal's copy was last analysed over a month ago, nothing when within the month), Hybrid Analysis (`/api/file/hybrid/submit`) and MalwareBazaar (`/api/file/bazaar`) |

Apart from those uploads, file bytes, macro source and the report's excerpt are never sent, stored or exported; extracted text is sent only to the
translator, as above, and is not kept in the report. The Markdown
summary and the investigation graph contain derived data (findings, URLs, hashes, entry names, types, sizes). The
summary's evidence lines are short excerpts (at most 120 characters) put in code spans, with URLs defanged and stripped
of credentials; every other value is escaped, so pasting it into a wiki or ticket creates no link, image or HTML. With
"Redact tokens in export and graph" on (the default), query values that look like tokens or e-mail addresses are
replaced by `REDACTED` in the summary and in graph URL entities, and lookups of such URLs are left out of the graph with
a step that says so. Investigations are saved only behind the existing "Save investigations on this device" switch.

## Adding an extractor or a rule

* **Extractor:** add `shared/fileContent/extract/<format>.ts` exporting `async function extractX(env, entryPath, bytes)`.
  Write text with `env.addText(entry, kind, text)` (URLs in it are extracted for you), traits with `env.addFact`, URLs
  with `env.addUrl`, nested files with `await env.child(name, bytes, why)`, and anything unreadable with
  `env.notOpened(entry, reason)`. Register the type in `detect.ts` and the dispatch in `analyze.ts`. Bound every loop
  with a constant in `LIMITS`, and call `env.budget.trip(limit, detail)` when the bound cuts something off; check
  `env.budget.expired()` in long loops.
* **Rule:** write a function `(ctx) => ContentFinding[]` in `rules.ts` and append it to `CONTENT_RULES`. Add a positive
  fixture and a benign look-alike to `tests/fileContent.test.ts`. Keep regexes free of nested quantifiers, of unbounded
  quantifiers next to each other over the same characters (`\s*["']?\s*`), and of `\s` with the `m` flag where a line
  start is meant; add hostile inputs for new patterns to the ReDoS test.
* **Fixtures:** `tests/contentFixtures.ts` builds zip, OOXML, OLE/CFB, MS-OVBA, RTF, PDF and HTML samples in code with
  benign marker strings. No real malware is committed.
