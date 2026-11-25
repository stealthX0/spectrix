# Review: File "Content analysis" feature

Independent review of commit `f552762` ("Add files via upload"), which adds content analysis to the File page. I checked every claim against the code and by running it. I did not change any source code. Throwaway scripts and fixtures lived outside the repository. Date: 2026-11-25.

## 1. Summary

The design is sound. Parsing runs in a Web Worker with a hard kill. The binary parsers are bounded and did not crash on any hostile input I tried. Extracted text reaches the page as React text only. No file bytes or extracted text are sent anywhere, and every network call goes through the existing endpoints. Tests pass, and coverage of the new modules is good.

However, some core promises do not hold:

1. **A small hostile file can wipe out the whole content analysis, and the timeout then counts for nothing in the score (High, F-01).** A 2,045-byte .docx with a DDEAUTO field and a remote template is analysed for 45 s and then killed (seen in the production build in Chromium). The page then shows only the static finding (level "medium") instead of two high findings. The causes are quadratic regexes, a CFB copy blow-up, and no soft-time checks inside the extractors or the rules.
2. **`npm run typecheck`, and so `npm run build` / `npm run deploy`, fail (High, F-02).** The cause is `shared/fileContent/decode.ts` under the Worker tsconfig.
3. **Several cuts are silent and leave the report marked "complete" (High, F-03).** Examples: PDFs over 16 MB, encrypted PDFs, failed PDF streams, and many caps inside the extractors. Padding a PDF to 17 MB hides a script at its end, and the result is "no findings, complete".
4. **Some classic techniques are missed completely (High, F-04).** A DDE field split across Word runs is not seen. PDF JavaScript, `/Launch` and embedded-file facts are extracted, but no rule uses them. As a result, a PDF with JavaScript in a compressed object stream scores "no findings".
5. **The scoring breaks its own rules (Medium, F-05 and F-06).**
   - A content finding can **lower** the static score: an RTF with an OLE object goes from 32 to 16.
   - Every macro document is counted three times (high + medium + medium). Every `.docm` with a harmless macro therefore lands at level "high".

**Would I ship it as is? No.** F-01 to F-04 need fixing first. F-02 blocks the build anyway. Most fixes are small (see section 8).

## 2. Scope and method

### Files in the feature (from `git show --stat f552762`; 52 files, +5,193 / −28)

- **Shared logic:** `shared/fileContent/{analyze,cfb,decode,detect,enrich,env,hash,inflate,limits,markdown,names,ovba,rules,score,types,urls,zip}.ts` and `shared/fileContent/extract/{misc,ole,ooxml,pdf,rtf,tags,text,xml}.ts`.
- **Graph:** `shared/graph/normalize/filecontent.ts`, plus small changes to `shared/graph/{sources,types}.ts`.
- **Changed shared file:** `shared/fileAnalysis.ts` (`inspectName` and `scoreFindings` split out).
- **Browser:** `src/lib/{contentAnalysis,contentWorker,contentWorkerFactory,fileContentApi,fileContentGraph,fileContentPipeline}.ts` and `src/lib/fileApi.ts`. Plus `src/pages/FilePage.tsx` and `src/pages/file/{ContentAnalysis.tsx,contentView.ts,useContentAnalysis.ts}`.
- **Tests:** `tests/{contentAnalysis,fileContent,fileContentPipeline,fileContentUi,fileContentUrls,graph-normalize-filecontent}.test.ts` and `tests/contentFixtures.ts`. Small changes to `tests/{fileAnalysis,graph-ids}.test.ts`.
- **Docs:** `docs/file-content-analysis.md`, `docs/data-processors.md`, `README.md`.
- **Dependencies:** none added (`package.json` is unchanged; inflate uses the platform `DecompressionStream`).

### Data flow

```
File (main thread) ──► analyzeFile() static inspect (unchanged) ─────────────────────────────┐
     │                                                                                          │
     └─► runContentAnalysis(File) ─► Worker (contentWorker.ts) ─► analyzeContent(bytes)          │
           45 s kill, cancel          zip / CFB / RTF / PDF / text extractors ─► facts, texts, URL hits
                                      collectUrls (normalise, dedupe, rank) ─► runRules ─► ContentReport
                                                                                  │ postMessage │
           useContentAnalysis ◄────────────────────────────────────────────────────┘             │
              ├─► mergeContent(static, report, enrichment) ─► findings / score / level ◄─────────┘
              ├─► createPipeline: top 10 URLs  → POST /api/url/lookup {q, active:'0'}
              │                   top 3 URLs   → POST /api/url/sandbox/capture {q}   (Browserless, server validateTarget/preTrace)
              │                   top 6 hashes → POST /api/file/hash {hash}
              ├─► Copy Markdown (contentMarkdown) → clipboard
              └─► Open graph (normalizeFileContent) → saveInvestigation (only if the opt-in toggle is on)
```

**Network calls** (from the code, and from a network log of the production build in Chromium). The browser made only these requests:

| Request | Body |
| --- | --- |
| `POST /api/session` | (existing) |
| `POST /api/file/hash` | `{"hash":"<sha256>"}` |
| `POST /api/url/lookup` | `{"q":"http://phish.example.test/login?token=abc123SECRET","active":"0"}` |

- No file bytes and no extracted text went to the Worker API.
- The VirusTotal upload is unchanged and still needs the consent checkbox (`FilePage.tsx:251-252`).
- The capture request is `{q}` only (`sandboxApi.ts:22`).
- Server side, `/api/url/lookup` with `active=0` skips the trace. VirusTotal and urlscan are only queried (GET/search), never submitted to (`worker/api/url/lookup.ts:130,213`).

### What I ran

- **Baseline:**
  - `npm ci`.
  - `npm run typecheck`: **fails** (F-02).
  - `npm test` twice: **1544/1544 pass both times**, about 14 s.
  - `npm run build`: **fails** (the typecheck step). `npx vite build` alone works; the worker is emitted as `assets/contentWorker-*.js`. Only warning: the existing >500 kB `InvestigatePage` chunk.
- **Coverage** (`tsx --test --experimental-test-coverage`, lcov reporter): line coverage of the new modules is 77–98% and branch coverage 59–94% (`zip.ts` 77/68, `inflate.ts` 77/79, `pdf.ts` 89/66, `score.ts` 80/94, `rules.ts` 98/87). The Node tree reporter crashes, so I used lcov.
- **Hostile inputs and timing:** run against the real `analyzeContent` in Node 22 with peak RSS sampling, and in the **production build** in Chromium (Playwright, static server sending the CSP from `public/_headers`).
- **Hand mutations:** 11, applied to a scratch copy of the repository.

### What I could not test

- Firefox and Safari (only Chromium is installed).
- Real Browserless captures and real provider answers (no keys; the API answered 503 offline). I tested the pipeline with injected fakes.
- Screen readers. I reviewed accessibility from the markup only.

## 3. Findings

### High

**F-01 — A small hostile file can force the 45 s hard timeout, and a timed-out analysis is not reflected in the score.** Status: Verified (Node and Chromium production build).

**Location:**
- Regexes: `rules.ts:62` (`EXEC_API`, the `\b\w*[Ss]hell\w*\.Run` branch) and `extract/text.ts:109` (`CSV_INJECTION`, `^\s*` with the `m` flag).
- Copy blow-up: `cfb.ts` `read()` called from `extract/ole.ts:104-110`.
- No time checks: `extract/ole.ts` (none), `runRules` (none).
- Score: `score.ts:18-19` (`mergeContent(base, null)` returns the static result unchanged).

**What is wrong:**
- Two regexes are quadratic on attacker-shaped text. The soft 25 s budget (`Budget.expired`) is only checked between entries and in a few extractor loops, never inside the OLE extractor or the rule phase.
- When the Worker is killed, `report` is `null`. The page then shows the static findings alone, with no "analysis incomplete" finding, and the level is unchanged. The amber "Analysis stopped" box appears only inside the content card.

**Evidence:**

| Input | Node 22 | Chromium production build |
| --- | --- | --- |
| `.vbs` of `'x = ' + 'Shell'.repeat(120000)` (600 KB) | 90.0 s | 45 s → timeout; same regex alone took 24.2 s in a page |
| `.csv` of `'a,b\n' + '\n'.repeat(200000)` | 43.5 s | 10.4 s for this regex alone; the text cap is 1 M characters, so about 250 s at full size |
| `.doc` with 3,900 directory entries named `\x01Ole10Native` sharing one 16 MB sector chain (16.5 MB file) | 29.2 s; budget never tripped; `truncated: ["facts"]` only | — |

The CFB case copies the same 16 MB once per directory entry; a 4.5 MB version took 7.8 s.

**End-to-end, production build, Chromium:**
- `nodos.docx` (973 B: DDEAUTO field, remote template, "enable editing") → "Highly suspicious", with two high findings.
- `dos2.docx` (2,045 B): the same document plus `word/embeddings/data.csv` holding 1 M newlines (compresses to about 1 KB).
  - Content analysis ends with "Analysis stopped: limit reached (time)" after 45 s.
  - The Findings card shows only `medium: Office document with embedded objects`.
  - Both high findings are lost.
- In Node: `mergeContent({...inspect(dos.docx)}, null, [])` → level `no-findings`, findings `["No suspicious traits found by this static check"]`.

**Impact:** a few bytes of padding remove every content finding, and the scored result looks no worse than the static check. This is the main evasion route against the feature.

**Fix:**
- (a) On `timeout` or `failed`, add a medium-or-higher "Content analysis could not finish (possible evasion)" finding to `mergeContent`, so the level cannot stay "no findings".
- (b) Rewrite the two regexes linearly:
  - `EXEC_API`: use `\b[A-Za-z_]\w{0,40}\.Run\s*\(` plus a separate `[Ss]hell` test.
  - `CSV_INJECTION`: use `(?:^|[,;\t"])[ \t]*[=+\-@][ \t]*(?:…)` (no `\s` that crosses lines).
- (c) Call `budget.expired()` in the CFB stream loops, per rule in `runRules`, and between regex passes. Add a per-call scan cap.
- (d) In `parseCfb`, cache `read()` per start sector, or refuse more than N streams sharing a chain.
- (e) Add these exact inputs to the ReDoS test.

**Effort:** M.

---

**F-02 — `npm run typecheck` fails, so `npm run build` and `npm run deploy` fail.** Status: Verified.

**Location:** `shared/fileContent/decode.ts:19,40`.

**What is wrong:** `new TextDecoder('utf-8', { fatal: true })` does not compile under `worker/tsconfig.json`. That config includes `../shared/**/*.ts` and uses `@cloudflare/workers-types`, which requires `ignoreBOM`. The error is `TS2345 … Property 'ignoreBOM' is missing`. The browser config passes.

**Repro:**

```bash
npx tsc -p worker/tsconfig.json --noEmit
```

**Impact:** CLAUDE.md says to "Finish every task with typecheck passing". The build and deploy scripts stop at this step.

**Fix:** pass `{ fatal: true, ignoreBOM: false }`, or cast the options.

**Effort:** S.

---

**F-03 — Several cuts are silent and the report stays "complete".** Status: Verified.

**Location:**

| Cut | Where |
| --- | --- |
| PDF read only to 16 MB (`MAX_PDF`) | `extract/pdf.ts:10,61` |
| PDF stream cap of 600 | `pdf.ts:72` |
| Failed inflate skipped with `continue` | `pdf.ts:89` |
| No `/Encrypt` handling | — |
| RTF read only to 16 MB (`MAX_RTF`) | `extract/rtf.ts:63` |
| OLE: 8 MB text budget, streams over 512 KB, more than 80 modules, more than 4 VBA storages, more than 10 children | `extract/ole.ts:73,80,104,118-123` |
| OOXML part caps: 400 `.rels`, 60 Word parts, 80 sheets, 200 slides | `extract/ooxml.ts` |
| Other caps: 10 `\objdata`, 5 PDF embedded files, 50 `data:` URIs, 100 scripts | various |

**What is wrong:** none of these cuts calls `budget.trip` or `env.notOpened`. The report keeps `complete: true`, which breaks the CLAUDE.md rule "A failed, skipped or unconfigured source is always a visible step".

**Evidence** (`analyzeContent` plus `mergeContent`):
- `big.pdf`: a 17 MB PDF (short valid PDF, padding, then `/S /JavaScript /JS (app.launchURL(...))`) → `level=no-findings`, `complete=true`, no findings.
- An encrypted PDF (`trailer << /Encrypt 2 0 R >>` with one unreadable Flate stream) → `complete=true`, and no step says it could not be read.

**Impact:** padding or encryption hides content, and the result looks complete.

**Fix:**
- Move every cap into `LIMITS`.
- Have each cap call `budget.trip`, or `env.notOpened` for each part not read.
- Detect `/Encrypt` and mark the file "encrypted PDF: streams not readable".
- Record failed stream inflates as one aggregated "not opened" step.

**Effort:** M.

---

**F-04 — Missed detections for classic techniques: DDE split across runs, and PDF JavaScript, `/Launch` and embedded files that no rule turns into a finding.** Status: Verified.

**Location:**
- `extract/ooxml.ts:68`: each `<w:instrText>` is pushed separately and joined with `\n`, so `DD` + `EAUTO …` becomes `"DD\nEAUTO …"`.
- Unused facts: `pdf-javascript`, `pdf-launch`, `pdf-embedded-file` and `pdf-uri` have no consumer in `rules.ts`. Neither do `defined-names`, `jar-main`, `lnk-present`, `ole-damaged`, `ole-directory`, `tar-special`, `text-encoding` and `oversize`.

**Evidence:**
- A docx whose field is split into `<w:instrText>DD</w:instrText><w:instrText>EAUTO c:\\windows\\system32\\cmd.exe "/k calc"</w:instrText>` → `level=no-findings`, no findings.
- A PDF whose only JavaScript (`app.launchURL(...)`, `exportDataObject({nLaunch:2})`) sits in a Flate `/ObjStm`:
  - Content analysis extracts the URL, but there is no finding.
  - The static check sees only compressed bytes.
  - Result: `level=no-findings`.
- A `/Launch` with `/F (cmd.exe)` gets no content finding; only the static medium remains.

**Impact:** classic carriers are missed. The docs say the static check covers PDF keywords, but it cannot see inside compressed object streams.

**Fix:**
- Join the `instrText` runs of one field (from the `begin` `fldChar` to `end`) with `''`, not `\n`.
- Add a `pdf-active` rule:
  - JavaScript: high when the code launches, exports or submits, otherwise medium.
  - `/Launch`: high.
  - Embedded file: medium.
  - Normalise `#xx` escapes in PDF names first.
- Add a test that fails when a fact has no consumer.

**Effort:** S–M.

### Medium

**F-05 — A content finding can lower the static score.** Status: Verified.

**Location:** `rules.ts:226` (`supersedes: ['RTF with embedded OLE objects']` on a **medium** finding). The static finding at `fileAnalysis.ts:507` is **high**. `score.ts:21-23` drops the superseded finding with no severity check.

**Evidence:** an RTF with an `\objdata` object of class `Word.Document.8` gives static `32 medium [high: RTF with embedded OLE objects]` but merged `16 medium [medium: Embedded OLE objects]`.

**Impact:** this breaks the stated rule "Findings only add … nothing … can lower a score". The doc test "assurance text never lowers a score" does not cover it.

**Fix:** in `mergeContent`, only drop a superseded finding when the replacing finding's severity is at least as high. Otherwise raise the replacement to the static severity. Add a test that runs every `supersedes` pair.

**Effort:** S.

---

**F-06 — One macro project is counted three times; `.bin` parts are reported as "hiding their type".** Status: Verified.

**Location:**
- `analyze.ts:204` adds the `macro-document` flag to the OLE node (`word/vbaProject.bin`).
- `ruleEmbedded` (`rules.ts:242-275`) then reports "Container holds a macro-enabled document".
- `analyze.ts:85-88` runs `inspectName` on `vbaProject.bin` and `oleObject1.bin`; ".bin does not match OLE2" becomes `disguised`.

**Evidence:**
- A docm with a harmless `Sub FormatTable()` and no auto-run gives high "Contains a VBA macro project", plus medium "Container holds a macro-enabled document", plus medium "A file inside hides its real type" (evidence `Extension ".bin" does not match the content`). Score 64 → level **high**.
- The same three appear in every macro fixture (E1, E2, E21, E26).

**Impact:**
- Ordinary macro documents score high and the score saturates.
- Every Office file with an embedded object gets a false "disguised" medium.

**Fix:**
- Skip the `macro-document` flag and `inspectName` for package parts with known names (`vbaProject.bin`, `oleObject*.bin`, `activeX*.bin`, `embeddings/*`).
- Keep `macro-document` for real nested `.docm` / `.xlsm` files.

**Effort:** S.

---

**F-07 — The Markdown export carries live links, raw HTML and secrets from extracted text.** Status: Verified.

**Location:** `markdown.ts:7` (`cell()` only strips `|`, newlines and backticks) and `markdown.ts:22,25` (evidence and file lines). Entry names and evidence excerpts are written as they are.

**Evidence:** a zip with an entry named `**IMPORTANT** [open](https://n.example.test).txt` whose text contains `[Login](javascript:alert(1))` and `https://user:hunter2@creds.example.test/reset?token=SECRET123` exports:

```
- a.zip › **IMPORTANT** [open](https://n.example.test).txt: …avascript:alert(1)) enable content now https://user:hunter2@creds.example.test/reset?token=SEC…
```

In the browser, an entry named `<img src=x onerror=alert(1)>.txt` is exported as-is.

**Impact:**
- Pasted into a ticket or wiki that renders Markdown, the export gives live attacker links, tracking images (`![](…)`), and possibly HTML.
- It contains a URL password that the URL list itself strips.
- This contradicts the docs: "derived data only… no live links" and "extracted text… never exported".

**Fix:**
- Escape Markdown metacharacters (`\ * _ [ ] ( ) ! < > #`) in every cell.
- Put evidence excerpts in inline code.
- Apply `defang` and strip userinfo in excerpts (in `excerptAt`, or in the rules' `scan`).
- Add the first tests for `markdown.ts` (it has none; see M-6 below).

**Effort:** S.

---

**F-08 — URL ranking is fully controlled by the file, and a failed top lookup costs a capture slot.** Status: Verified.

**Location:** `urls.ts:103-130` (`KIND_BASE`: script 85, shortener +15) and `fileContentPipeline.ts:232-248`.

**Evidence:**
- An HTML lure with one real link (`<a href="https://real-phish.example.test/owa/login">`) and 12 `"https://bit.ly/decoyN"` strings in a `<script>` puts the decoys at rank 100 (positions 1–12). The real link is 13th at rank 40, so it is neither looked up nor captured automatically.
- With fakes, when the top URL's lookup fails, only 2 of 3 captures run. The pipeline does not move on to the next URL.

**Impact:** attackers can hide the link that matters from the automatic checks.

**Fix:**
- Rank by diversity: at most N lookups per host or registrable domain.
- Reserve slots for each source kind (at least 2 hyperlink or form-action URLs).
- Fill a failed capture slot from the next candidate.
- Show "N URLs not checked automatically" next to the overview line.

**Effort:** M.

---

**F-09 — Polyglot and appended archives are not opened, yet the report is "complete".** Status: Verified.

**Location:** `analyze.ts:104-121`. The dispatch uses only the magic bytes at offset 0.

**Evidence:**
- A valid PDF followed by a zip holding `evil.exe` and `run.js` → content analysis finds nothing, `complete=true`; static check → `no-findings`.
- A PE followed by a zip (self-extractor) → nothing from content analysis.

**Fix:** look for an end-of-central-directory record in the last 64 KB of any file. If one exists and the root is not a zip, open it as a child "appended ZIP", flag a polyglot (medium) and recurse.

**Effort:** S.

---

**F-10 — The automatic capture visits recipient-specific links, which undermines the "passive" lookup.** Status: Verified from the code (design issue).

**Location:** `fileContentPipeline.ts:25` (`captureTop: 3`, automatic) and `:232-248`. Compare `worker/api/url/lookup.ts:360`: "a recipient-specific or one-time link is not triggered and the sender sees nothing".

**What is wrong:** the lookup is passive for this reason, but the top 3 URLs (the ones most likely to carry tokens, such as `…/login?token=abc123SECRET`) are then opened automatically in Browserless.

**Impact:**
- The attacker learns that the file was opened in an analysis tool.
- One-time links are used up.

**Fix:**
- Make automatic capture opt-in (a setting, off by default), or
- Skip automatic capture for URLs whose query looks like a token or contains an email address, and offer the button instead.

**Effort:** S.

---

**F-11 — Archive limits are enforced only by the clock: inflate work for rejected or overlapping entries is not counted, and a lying header is not called a bomb.** Status: Verified.

**Location:**
- `zip.ts:115-123`: truncated inflates return before `budget.bytes += …` (line 123).
- `analyze.ts:161-190`: no check for overlapping entries, and `readZipEntry` (line 182) runs before `listNode`, so entries past `entries-total` are still inflated.

**Evidence:**

| Input | Time | Result |
| --- | --- | --- |
| 1.1 MB zip, 2,000 central-directory entries all pointing at one deflate stream of 1 GB of zeros | 25.1 s; 5.3 GB inflated | `bytesRead: 0`; stopped only by `time` |
| 150 KB variant (40 MB stream) | 25.0 s | same |
| Header claims 100 B, entry inflates to 1 GB | — | only "entry-bytes" (info); no "Possible decompression bomb" finding |

The limits still hold for nested decoding: a 124 KB zip whose entries all point at one inner zip of 2,000 files stopped at `entries-total` and `total-bytes` after 1.9 s, with 110 MB of RSS.

**Fix:**
- Count every inflated byte, including truncated output, toward `maxTotalBytes`.
- Refuse a central-directory entry whose local-header and data range overlaps one already read (flag "overlapping entries", medium).
- Check `entries.length >= maxEntriesTotal` before `readZipEntry`.
- When the inflated size exceeds the declared size by more than the ratio, report `zip-bomb` / "size mismatch".

**Effort:** S–M.

---

**F-12 — False positives: severity calibration.** Status: Verified (fixture results in section 4).

| Benign fixture | Result | Comment |
| --- | --- | --- |
| docx with local template `file:///C:\Users\…\Corp.dotx` | **high** "Points at a UNC or file: path… NTLM hash" | A local drive path cannot leak NTLM. Most corporate documents built from templates have this. |
| docx with company template on https | high "Remote template injection" | Medium is enough unless the template is `.dotm`, or the host is an IP, a shortener or another domain. |
| Admin `install.ps1` (Invoke-WebRequest + Start-Process) | level high (70) | |
| `login.js` source (fetch + `.value` + "password") | high "JavaScript reads field values and sends them out" | |
| zip of source code | level high (64) | |
| any `.py` file containing a URL | medium "Macro or script contains web addresses" | |

**Fix:**
- `unc-target`: high only for `\\host`, `//host` or `file://host/` (not drive letters). A drive-letter path is info, or low at most.
- `js-exfil`: require a non-relative destination, or an `EXFIL_SERVICES` match.
- `url-traits` "Macro or script contains web addresses": only for macros, or scripts inside documents or archives.
- `exec-download` on a standalone root script: medium.

**Effort:** S.

---

**F-13 — Other detection gaps.** Status: Verified. See section 4 for each fixture and the proposed rule.

Missed:
- RTF `\bin` object data.
- ActiveX auto-run events (`InkPicture1_Painted`, `*_Layout`, `Document_ContentControlOnEnter`, …).
- Caret-obfuscated `p^o^w^e^r^s^h^e^l^l`.
- SVG `<set>` / `<animate>` with a `javascript:` href.
- HTML smuggling without `atob` (a byte-array literal).
- Protocol-relative form action `//host/p`: medium instead of high, and the URL is not extracted.
- PDF names with `#xx` escapes (`/J#53`, `/U#52I`).
- Parts that are not read: `word/glossary/`, `docProps/custom.xml`, `customXml/`.
- Hex-encoded URLs; string-split URLs in macros.

**Effort:** M in total.

### Low

| ID | Status | Location | Issue, evidence and fix |
| --- | --- | --- | --- |
| L-01 | Verified | `fileContentPipeline.ts:256-264`, `doCapture` (`:166`) | The manual "Capture" button still captures when the lookup **failed** (`lookup = null`, so `captureBlocked` is skipped). The docs say "never for a target the lookup refused". With fakes: `captureUrl('https://fail…')` → `['lookup …', 'capture …']`. The server's `validateTarget`/`preTrace` still protects it. Fix: when there is no lookup, mark it "not captured: lookup did not finish" and ask to retry. |
| L-02 | Verified | `fileContentPipeline.ts:211` | A new client pacer is created for each file load. Loading the same file 5 times gave 50 lookups, 10 captures and 30 hash calls. Server limits (60 units per minute per client, the capture allowance, the Browserless budget) still apply. The pacer is also a second, client-side limiter, close to the CLAUDE.md rule "do not build another limiter". Fix: keep one pacer per page, and note the rationale in CLAUDE.md. |
| L-03 | Verified | `rules.ts:427-440` | The language detector labels binary or junk strings as another language. A 2,000-file zip with `x` in each file → "Wording could not be analysed (Spanish)"; a CFB of `AAAA…` → "(Somali)". The report becomes "incomplete", which trains analysts to ignore that state. Fix: require at least ~200 letters of word-like text before checking the language. |
| L-04 | Verified | `urls.ts:14,22,24` | URL extraction quality: IPv6 literals are rejected (`]` is excluded); `…/Foo_(bar)` becomes `…/Foo_(bar`; any `www.microsoft.com` / `www.w3.org` / `purl.org` URL found in text, macros or scripts is dropped without being counted; tracking parameters are not normalised; a URL split across a line break is cut at the break. |
| L-05 | Verified (Node) / Suspected (other engines) | `extract/xml.ts:37`, `extract/rtf.ts:37` | `/[ \t]+\n/g` is quadratic in Node 22: 6.0 s for 100,000 spaces; an 806-byte docx took 21.7 s. Current Chromium does it in 1 ms. Firefox, Safari and workerd (for the planned email-attachment use) are untested. Fix: `/[ \t]+(?=\n)/g`, or split on lines. The DDE regex `\s*["']?\s*` is also quadratic, but cannot be reached in practice because field text is trimmed. |
| L-06 | Verified | `ContentAnalysis.tsx:63,96` | Large results are not virtualised. A zip with 5,000 entries: "Show all" takes 2.0 s and gives 71,826 DOM nodes; all 500 URL rows render. Fix: windowed list, or a capped "show next 500". |
| L-07 | Verified | `names.ts:3`, `analyze.ts:238` | Zero-width characters (U+200B–200D, U+2060, U+FEFF) and U+2028/2029 are not marked in names or the excerpt. An entry name containing ` › ` can fake the tree path. Fix: add them to `BIDI` or make a new class; escape ` › ` in names. |
| L-08 | Verified | `analyze.ts:224`, `rules.ts:538-543` | A rule that throws adds an info finding but leaves `complete: true`. Fix: count it in `complete`. |
| L-09 | Verified | graph and Markdown | Query strings with tokens (`?token=SECRET123`) are kept in graph URL entities (saved when the toggle is on) and in the export. Userinfo is stripped. Fix: offer redaction of query values for parameters that look like tokens or emails. |
| L-10 | Verified | `ovba.ts:11` | `decompressOvba` allocates `min(maxOut, 16 MB)` up front for every call (4 MB per module, up to 320 calls). Fix: grow the buffer as needed. |
| L-11 | Suspected | `cfb.ts:38-52` | A hostile DIFAT can repeat FAT sector ids, so the `fat` array can reach `maxSectors × 128` doubles (about 200 MB for a 100 MB file). Not measured. Fix: dedupe `fatIds`. |
| L-12 | Verified | `extract/ole.ts`, `ovba.ts` | Duplicated logic: `printableStrings` (`ole.ts`) duplicates `extractStrings` (`fileAnalysis.ts:301`); the auto-run name lists exist in three places (`ovba.ts`, `fileAnalysis.ts:488`, `phishing/attachments.ts`). |

### Info

- I-01: Pre-existing, outside this feature. The static "Archive contents" table on the File page shows entry names with a **raw** U+202E (the Chromium DOM showed `invoice‮fdp.exe`). The new tree shows `<U+202E>`.
- I-02: A corrupt central-directory offset is reported as limit `entries` ("N entries listed… only the first 0 were read") rather than as damage.
- I-03: `FilePage` reads the whole file on the main thread (existing `analyzeFile`), and the Worker reads it again, so a 100 MB file needs about 2× memory.

## 4. Detection gaps

Each fixture was run through `analyzeContent` + `inspect` + `mergeContent`. "Level" is the merged file level. All fixtures are benign strings built in code.

| Fixture | Result | Level | Proposed change |
| --- | --- | --- | --- |
| B1 invoice docx + hyperlink | correct (no findings) | no-findings | — |
| B2 contract docx + links | correct | no-findings | — |
| B3 xlsx SUM / HYPERLINK / VLOOKUP | correct | no-findings | — |
| B4 docx, https company template | **false positive** (high) | medium | Medium unless `.dotm`, IP host, shortener or another domain (F-12) |
| B4b docx, local `file:///C:` template | **false positive** (high, NTLM) | medium | UNC only for host paths (F-12) |
| B5 HTML newsletter (1×1 pixel, unsubscribe) | correct | no-findings | — |
| B6 PDF with links | correct | no-findings | — |
| B7 admin PowerShell installer | **false positive** (high dropper) | high | Medium for a standalone script (F-12) |
| B8 Python source with a URL | **false positive** (medium) | medium | Rule only for macros or nested scripts |
| B9 JS login handler source | **false positive** (high js-exfil) | medium | Require an external destination |
| B10 zip of source code | **false positive** | high | as B8 and B9 |
| B11 docm with a harmless macro, no auto-run | **false positive** (counted 3×) | high | F-06 |
| B12 saved own login page (relative action) | medium "Form collects passwords" | medium | Acceptable |
| B13 password policy text | correct | no-findings | — |
| E1 VBA `"WScr" & "ipt.Sh" & "ell"` + `Chr()` + AutoOpen | detected (macro, auto-run) | high | The split `WScript.Shell` itself is not decoded; join string literals before scanning |
| E1b `CallByName` + `StrReverse` | detected (macro, auto-run) | high | Add `StrReverse` / `CallByName` to obfuscation |
| E2 `Shell "powershell -w hidden -enc …"` | detected | high | — |
| E2b `p^o^w^e^r^s^h^e^l^l -e …` | partly: the PowerShell rule is **missed** | high | Remove `^` and `` ` `` before scanning |
| E3 JS hex → base64 → URL | partly ("Obfuscated code" only; URL not decoded) | high | Add a bounded hex decoder to `urlsFromText` |
| E4 XLM `EXEC` + `Auto_Open` name | detected | high | — |
| E5 very hidden sheet | detected | medium | — |
| E6 RTF objdata hex padded with spaces and newlines (PE) | detected | high | — |
| E6b RTF objdata via `\binN` raw bytes | **missed** (PE not extracted) | medium (static) | Handle `\binN` in the `\objdata` scan |
| E7 RTF `Equation.3` | detected | high | — |
| E8 PDF JS in a compressed `/ObjStm` | **missed** (URL found, no finding) | **no-findings** | `pdf-active` rule (F-04) |
| E8b PDF `/J#61vaScript /J#53`, `/U#52I` | **missed** by content analysis (static medium only) | medium | Decode `#xx` in names |
| E8c encrypted PDF | **unreadable but shown as complete** | low (static) | `/Encrypt` → "not opened" step (F-03) |
| E8d 17 MB PDF, JS at the end | **missed, silent** | **no-findings** | Trip `pdf-size`, scan the tail (F-03) |
| E8e PDF `/Launch cmd.exe` | **missed** by content analysis (static medium) | medium | `pdf-active` rule |
| E9 HTML smuggling, `atob` of joined chunks | detected | medium | — |
| E9b smuggling with a byte-array literal and bracket property access | **missed** | no-findings | Match `Blob` + (`download` or `createObjectURL`) + a large numeric array |
| E10 SVG `<script>` | detected | medium | — |
| E10b SVG `ONLOAD=` (upper case) | detected | high | — |
| E10c SVG `<set attributeName="href" to="javascript:…">` | **missed** | no-findings | Flag `javascript:` in any SVG attribute value, and `<set>` / `<animate>` targeting href |
| E11 encrypted zip + password in text | detected | high | — |
| E13 LNK with `powershell -w hidden -enc` | detected | high | — |
| E14 OneNote with embedded HTA | detected | high | — |
| E15 form action `//collect.example.test/p` | partly (medium; URL not extracted) | medium | Resolve protocol-relative URLs as https; count as external |
| E15b action `" HTTPS://…"` | detected (high) | medium | — |
| E16 entity-encoded href | URL extracted (correct, no finding needed) | no-findings | — |
| E17 form built by JS with a concatenated action | partly ("collects passwords without a form") | medium | Join string literals before URL extraction |
| E19 ISO | listed as not opened (correct) | low | Docs say this |
| E20 DDE split across runs | **missed** | **no-findings** | F-04 |
| E21 VBA `InkPicture1_Painted` auto-run | partly (auto-run missed) | high | Add ActiveX event names to `AUTO_RUN_NAMES` |
| E22 xlsx formula `cmd\|' /C calc'!A0` | detected | medium | — |
| E24 HTA with `WScript.Shell` + `mshta` | detected | high | — |
| E26 payload in `docProps/custom.xml` | partly (macro found; payload not read) | high | Read `docProps/*.xml` and `customXml/*.xml` as text |
| E27 lure and URL only in `word/glossary/document.xml` | **missed** | no-findings | Add `glossary/` to `WORD_TEXT` |
| PDF + appended zip (polyglot) | **missed**, report complete | no-findings | F-09 |
| Unsupported method (deflate64) `.exe` in zip | not opened (visible); not flagged by name | medium (static) | Flag executables by entry name even when not opened |
| Executable at depth 10 | depth limit (visible, info) | — | Flag executable extensions by name below the depth limit |

## 5. Limits audit

"Before?" means the limit is checked before the work is done. All times are from Node 22 unless marked.

| Documented limit | Value in code | Where enforced | Before? | Measured worst case |
| --- | --- | --- | --- | --- |
| Input size 100 MiB | `MAX_LOCAL_BYTES` (`limits.ts:7`) | `FilePage.handleFile` | Yes | — |
| Entries per archive 2,000 | `maxEntriesPerArchive` | `readZipDirectory` loop | Yes | 2,050 entries → cut and reported |
| Entries in total 5,000 | `maxEntriesTotal` | `listNode` | **No**: `readZipEntry` inflates first (`analyze.ts:182`) | 124 KB zip → 5,000 entries, 134 MB read, 1.9 s, 110 MB RSS |
| Bytes in total 128 MiB / per entry 32 MiB | `maxTotalBytes`, `maxEntryBytes` | `readZipEntry`, gzip, TAR | Per-entry cap: yes (inflate output is capped). Total: only for successful reads (F-11). The PDF inflate budget (32 MB per PDF, `pdf.ts:13`) is separate and not counted in total bytes | 1.1 MB zip → 5.3 GB inflated in 25 s (time limit only) |
| Ratio 250:1 (entries over 1 MiB) | `maxRatio`, `ratioFloorBytes` | declared ratio check; ratio cap during inflate | Yes (inflate output cap) | Lying header (100 B → 1 GB) stops at 32 MB in 243 ms, 72 MB RSS; **not reported as a bomb** |
| Depth 4 | `maxDepth` | `processFile` | Yes (after hashing the node) | 10 levels → stops at depth 5, visible |
| Text 1 M per entry / 4 M total | `maxTextPerEntry`, `maxTextTotal` | `env.addText`; `decodeText` | Yes | Reported (`text-entry`) |
| URL hits 5,000 / kept 500 / counted 20,000 | `maxUrlHits`, `maxUrls`, `maxUrlCount` | `env.addUrl`, `collectUrls` | Yes | 2,000 URLs → 500 kept, the cut shown |
| Facts 3,000; findings 200; evidence 5 | yes | `env.addFact`, `analyze.ts:216`, `find()` | Yes | 3,900 OLE streams → `facts` tripped |
| Excerpt 8,000 | `maxExcerpt` | `buildExcerpt` | Yes | — |
| Soft time 25 s | `maxParseMs` | `Budget.expired()`: between entries, in OOXML / PDF / TAR loops | **No** inside the OLE extractor, regex scans or `runRules` | CFB 16.5 MB → 29.2 s, budget not tripped; 600 KB .vbs → 90 s with `complete=true` |
| Hard timeout 45 s | `CONTENT_HARD_TIMEOUT_MS` | `runContentAnalysis` → `worker.terminate()` | Yes | Chromium: worker closed at 45 s and the page stayed responsive (main-thread round trip ≤ 11 ms). The result is lost and not scored (F-01) |
| Not documented | `MAX_PDF` 16 MB, `MAX_RTF` 16 MB, 600 PDF streams, 4 MB per stream, `MAX_STREAM` 4 MB, OLE text budget 8 MB, 80 modules, 4 VBA storages, 10 objdata, 5 PDF embedded files, 400 `.rels`, 60 / 80 / 200 parts | inside the extractors | Silent (F-03) | 17 MB PDF → JS missed, `complete=true` |
| Client pacing 36 per minute; lookups 10 / captures 3 / hashes 6 | `PIPELINE`, `COST` (pinned to `costFor` by a test) | `createPacer` | Yes, per file load (L-02) | 500 URLs and 200 hashes → 10 / 2 / 6 calls (2 captures because the top lookup failed) |

## 6. Docs mismatches and test gaps

### Docs mismatches (`docs/file-content-analysis.md`, `README.md`, `docs/data-processors.md`)

1. "Each [limit] is a constant in `limits.ts`. A trip is recorded once, shown under 'Analysis truncated'": at least 15 caps live in the extractors and are silent (F-03).
2. "Not opened, always shown… truncated or corrupt data": failed PDF stream inflates and encrypted PDFs are silent.
3. "Findings only add to the score": wrong for RTF OLE objects (F-05).
4. The rules table has no PDF JavaScript or `/Launch` rule, although the formats table lists `/JS` source and `/Launch` as extracted. The note that "the existing static check already counts" them is not true for compressed object streams (F-04).
5. "Automatic captures… never for a target the lookup refused": true for automatic captures only, not for the manual button (L-01).
6. "File bytes, extracted text… never… exported. The Markdown summary… derived data only": the export includes evidence excerpts (extracted text, up to about 160 characters each), including URL passwords (F-07).
7. "It also bounds how far a lying header can make us inflate": true, but such an entry is reported only as "larger than the extraction limit", not as a bomb (F-11).
8. "Each rule has a positive fixture and a benign look-alike": no benign test for `macro-present` / `macro-autorun` (the harmless docm), `powershell`, `exec-download` (admin script), `js-exfil` (app JS), `signin-kit`, `html-smuggling`, `html-active`, `embedded-payload`, `url-traits`, `invoice-macro-name`.
9. "Namespace identifiers such as `schemas.openxmlformats.org` are not links": the list also drops every `www.microsoft.com` URL found in text, macros or scripts (L-04).
10. "Extraction covers… macro and script strings": URLs built from split strings or hex are not rebuilt (E1, E3, E17).
11. The README says the feature finds "DDE": a DDE field split across runs is missed (F-04).
12. The values in the limits table match the code: 100 MiB; 2,000 / 5,000; 128 / 32 MiB; 250:1 over 1 MiB; depth 4; 1 M / 4 M; 5,000 / 500 / 20,000; 3,000 / 200 / 5; 25 s / 45 s. So do the budgets: 10 / 3 / 6; 36 per minute; costs 3 / 5 / 3.

### Test gaps

- **Mutation results** (11 hand mutations, run against the six new test files):

| Mutation | Result |
| --- | --- |
| Depth limit raised by 10 | killed |
| "Analysis incomplete" finding removed | killed |
| Credential-form sensitive classes reduced | killed |
| DDE field regex broken | killed |
| Weaker declared-ratio check | **survived** |
| Ratio cap on inflate removed | **survived** |
| exec + download high finding removed | **survived** |
| Markdown URL `defang` removed | **survived** |
| Total-text limit removed | **survived** |
| `maxEntriesTotal` raised to 5,000,000 | **survived** |
| `useContentAnalysis` timeout path changed | not tested (no hook test) |

- **Weak assertions:**
  - "a lying header cannot make us inflate beyond the cap" asserts `bytesRead < 35 MB`. That is always true, because truncated reads are never counted. It does not measure inflate work.
  - The ReDoS test uses generic strings and misses every quadratic pattern found here (F-01, L-05).
  - Its assertion (8 s per input across 3 runs) is generous, but it is a timing test and could be flaky on slow CI.
- **Missing tests:**
  - `markdown.ts` has **no tests** at all.
  - The total-entries limit and the total-text limit are not tested at their boundaries.
  - Nothing tests overlapping zip entries, polyglots, the encrypted PDF, the >16 MB PDF, split DDE, or `supersedes` severity.
  - Nothing tests the timeout → score path (`mergeContent` with `null`).
  - No test fails when a fact has no consumer.
- **Mocking:** the pipeline tests use injected fakes. That is appropriate, and the costs are pinned to `costFor` (good).
- **Fixtures:** built in code with benign strings (good).

## 7. What is done well (keep it)

- **Off the main thread, with a real kill.** I confirmed in the production build that the Worker loads under the strict CSP. `script-src 'self'` covers the module Worker (same-origin chunk). No CSP violations or console errors appeared apart from the offline 503s. The page stays responsive, and Cancel or loading another file terminates the Worker. Late results are dropped by the token in `useContentAnalysis` and the session id in the pipeline.
- **Rendering safety.** Everything extracted is shown as React text. There is no `dangerouslySetInnerHTML`, `href`, `src` or `window.open` built from file data. URLs are defanged in `Indicator`. Hostile names such as `<img onerror>` and RLO showed no injected elements, and RLO appears as `<U+202E>` in the new tree.
- **Bounded binary parsers.** None of the hostile inputs crashed or threw past the per-entry `try`/`catch`: cyclic CFB chains (visited sets), the iterative directory walk, OVBA bounds checks, ZIP64, truncated or corrupt zips, the gzip bomb, TAR checksums. Errors in one entry become a visible "not opened" step.
- **Privacy.** Only URLs and SHA-256 values leave the browser. Lookups are passive (`active:'0'`). Upload stays behind consent. Saving the graph stays behind `GRAPH_SAVE_ENABLED_KEY`. Userinfo is stripped from URL records.
- **Reuse.** The code reuses `phishing/content`, `oauthMs`, `phishing/html` (`eachTag`, `parseAttrs`, `htmlToText`), `inspectName`, `parseTargetUrl` and `analyzeUrlHeuristics`, rather than copying them. `shared/` stays pure: no `Date.now()`, DOM or network, and the clock is injected.
- **Visible states.** Pipeline failure paths (429 pause and stop, a capture that comes back skipped or busy, providers not answered) appear on each row. "No detections" is never shown as "safe". `NOT_AN_ALL_CLEAR` is shown, and the best level is "no findings".
- **The graph normaliser** caps URLs and embedded files with visible `graph-cap|…` steps, uses stable ids, and holds no file text.

## 8. Prioritised improvement plan (for an implementation agent)

1. **Fix the typecheck:** `decode.ts` → `{ fatal: true, ignoreBOM: false }`. Run `npm run typecheck` and `npm run build`. (F-02; S)
2. **Score timeouts and failures:**
   - In `mergeContent`, when the content state is `timeout` or `failed`, add a medium finding "Content analysis could not finish (possible evasion)". Pass the state from `FilePage`.
   - Count a rule that throws in `complete`.
   - (F-01 part a, L-08; S)
3. **Never lower a score:** severity guard on `supersedes` in `mergeContent`, plus a test over every pair. (F-05; S)
4. **Stop the triple counting:** skip `macro-document` and `inspectName` for known package parts (`vbaProject.bin`, `oleObject*.bin`, `activeX*.bin`, `embeddings/*`). (F-06; S)
5. **Fix the quadratic regexes:**
   - Rewrite `EXEC_API`'s `\w*[Ss]hell\w*` branch and `CSV_INJECTION`'s `\s*`.
   - Use `/[ \t]+(?=\n)/` in `xmlText` and `rtfToText`.
   - Put the exact inputs from F-01 and L-05 into the ReDoS test.
   - (F-01 part b, L-05; S)
6. **Fix the Markdown export:** escape metacharacters, wrap excerpts in code, defang excerpts and strip userinfo from them, and add tests for `markdown.ts`. (F-07; S)
7. **Close the classic detection gaps:**
   - Join one field's `instrText` runs with `''`.
   - Add a `pdf-active` rule over `pdf-javascript`, `pdf-launch` and `pdf-embedded-file`, with `#xx` name decoding.
   - Add a test that every produced fact id has a consumer.
   - (F-04; S–M)
8. **Make silent cuts visible:**
   - Move all extractor caps into `LIMITS`, with `trip` / `notOpened` on each.
   - Detect `/Encrypt`.
   - Aggregate failed stream inflates into a "not opened" step.
   - (F-03; M)
9. **Enforce time inside the extractors:**
   - `budget.expired()` in the CFB/OLE loops, per rule and per scan.
   - Cache CFB `read()` by start sector.
   - Count every inflated byte; detect overlapping zip entries; check `maxEntriesTotal` before inflating; report lying headers as bombs.
   - (F-01 parts c–d, F-11; M)
10. **Open appended archives:** look for an end-of-central-directory record in the tail of non-zip roots and flag polyglots. (F-09; S)
11. **Calibrate severities:** UNC only for host paths; `js-exfil` needs an external destination; `url-traits` "web addresses" only for macros or nested scripts; a remote template is medium unless risky; a standalone script's dropper finding is medium. (F-12; S)
12. **URL pipeline:**
    - Diversity-aware ranking and reserved slots for hyperlink / form-action URLs.
    - Fill a failed capture slot from the next candidate.
    - Automatic capture opt-in, or skipped for token-like URLs.
    - Manual capture needs a finished lookup.
    - One pacer per page.
    - (F-08, F-10, L-01, L-02; M)
13. **Remaining detection gaps:** `\bin` in RTF objdata, ActiveX auto-run names, caret stripping, SVG `javascript:` attributes, smuggling without `atob`, protocol-relative form actions, reading `glossary/` / `docProps/` / `customXml/`, hex and split-string URL rebuilding, flagging executables by name in unopened entries. (F-13; M)
14. **Polish:** virtualise or page the tree and URL table; mark zero-width characters; escape ` › ` in names; require more text before language detection; grow the OVBA buffer as needed; dedupe the DIFAT; consolidate `printableStrings` and the auto-run name lists; offer query-token redaction in export and graph. (L-03, L-04, L-06, L-07, L-09–L-12; S each)

## 9. Resolution

Every finding above was addressed in the follow-up change. Regression tests for each one live in
`tests/fileContentReview.test.ts` (plus pipeline cases in `tests/fileContentPipeline.test.ts`); the current behaviour is
described in `docs/file-content-analysis.md`.

| ID | Fix |
| --- | --- |
| F-01 | `mergeContent` takes the stop state: timeout or failure adds a medium "Content analysis could not finish (possible evasion)" finding, cancel an info one. `EXEC_API`, `CSV_INJECTION` and the DDE pattern are linear; `xmlText` / `rtfToText` use a linear `tidyLines`. The soft budget is checked in the OLE loops and before each rule; each rule pattern scans at most 4 M characters. `parseCfb` reads each sector chain once and caps all reads at twice the file size plus 16 MiB. |
| F-02 | `TextDecoder` options include `ignoreBOM: false`; `npm run typecheck` and `npm run build` pass. |
| F-03 | All extractor caps are in `LIMITS` and trip by name. PDFs over 16 MiB are read head and tail (trip `pdf-size`, the middle is "not opened"); `/Encrypt`, failed inflates and undecoded filters are "not opened" steps. |
| F-04 | Field instructions are joined per field (`wordFields`). New `pdf-active` rule (JavaScript, `/Launch`, embedded files, encryption) with `#xx` name decoding; a test fails on any fact no rule reads (`CONTEXT_FACTS` lists the context-only ones). |
| F-05 | A replacement is raised to the severity of the static finding it supersedes; `*` in `supersedes` matches a count. Tested over every title at every severity pair. |
| F-06 | Package parts with fixed names are not flagged for `.bin` and do not make a second macro document. |
| F-07 | The export escapes every value, puts excerpts and names in code spans, defangs URLs and strips credentials (`excerptAt` does so for all evidence); token-like query values are redacted by default. |
| F-08 | `pickLookups`: two slots for hyperlinks / form actions, two per site, then rank. A failed capture slot passes to the next candidate. The overview says how many URLs were not checked automatically. |
| F-09 | A ZIP found in the tail of any other format is opened as "appended ZIP" (relative and self-extractor offsets) and flagged as a polyglot. |
| F-10 | Recipient-specific links (token or e-mail in query or path) are looked up but never captured automatically. |
| F-11 | Every inflated byte counts toward the total; overlapping entries are refused and flagged; the total-entries limit is checked before inflating; a header that lies about the size is a decompression bomb. |
| F-12 | UNC is high only for another host (a drive path is info); remote templates are medium unless risky; `js-exfil` needs an absolute destination; macro-URL finding only for macros or nested scripts; a standalone script's dropper finding is medium. |
| F-13 | `\binN` object data, ActiveX auto-run events, caret / backtick stripping and joined string literals for code rules, SVG `javascript:` and `<set>` / `<animate>`, smuggling with byte arrays or `window["Blob"]`, protocol-relative actions, glossary / `docProps` / `customXml`, hex and joined-string URLs, executables flagged by name when not opened (and in the first archive past the depth limit), `StrReverse` / `CallByName`. |
| L-01 | The Capture button captures nothing without a finished lookup. |
| L-02 | One pacer per page; the rationale is noted in CLAUDE.md. |
| L-03 | The language is judged only on real prose. |
| L-04 | IPv6 hosts, balanced parentheses, wrapped URLs, namespace hosts kept in code and counted elsewhere, tracking parameters normalised. |
| L-05 | Fixed with F-01. |
| L-06 | The tree and URL table render 80 rows and add 500 at a time. |
| L-07 | Zero-width and separator characters are marked and flagged; `›` is marked inside name segments. |
| L-08 | A rule that throws marks the report partial. |
| L-09 | "Redact tokens in export and graph" (on by default) for the Markdown summary and graph URL entities. |
| L-10 | The OVBA buffer grows as needed. |
| L-11 | DIFAT sector ids are de-duplicated. |
| L-12 | One `stringRuns` and one auto-run list (`AUTO_RUN_NAMES` in `fileAnalysis.ts`). |
| I-01 | The static archive table shows names through `safeName`. |
| I-02 | A directory that ends early is reported as damage, not as the entries limit. |
| I-03 | The bytes the page already read are transferred to the worker instead of reading the file twice. |
