# PBQ Lab build log

Spec: `docs/pbq-spec.md` (verbatim). This log records progress, decisions and the final report so a later session can resume.

## Status

| Phase | State |
|---|---|
| 0 Inspect repo | done |
| 1 Foundation | done |
| 2 Breadth (1 template per topic) | done |
| 3 Modes and flow | done |
| 4 Depth (2nd/3rd templates) | partial: 1 of 20 extra templates (siem-beacon); see Remaining |
| 5 Hardening and docs | done |

## Baseline (before any change, 2026-12-02)

- Node v22.23.5 (engines: `>=20`, OK). `npm install`: OK (network available).
- `npm run build` (typecheck of app, worker and tests tsconfigs + vite build): OK. Existing warning: chunks over 500 kB (InvestigatePage, pdf).
- `npm test` (`tsx --test tests/*.test.ts`, so any `tests/*.test.ts` file is picked up): 2001 tests, 1997 pass, 0 fail, 4 todo, ~21 s.
- No lint or format scripts exist in package.json; style is matched by hand (2-space, single quotes, semicolons, long lines).

## Spec self-review: contradictions and resolutions

1. **Push.** The spec says "never push"; the repo's CLAUDE.md says "commit and push to main"; the cloud harness names a session branch.
   Resolution: the spec is the most specific instruction for this task: work on `feature/pbq-lab`, commit locally, never push to main
   or anywhere. The final report says so, because a cloud container is ephemeral.
2. **Light/dark theme.** The app has a single dark theme (tokens in `src/index.css`, no light theme or toggle). "Light/dark via the
   app's existing theme handling" cannot add a light mode without changing an existing feature. Resolution: use the app's theme
   tokens only (so a future light theme applies automatically); verify AA contrast against the dark tokens; manual QA lists light mode
   as "not applicable until the app has one".
3. **Clear-data feature.** No app-wide clear-data feature exists (each page clears its own keys, e.g. CySA+). Resolution: the PBQ
   page has its own "Clear all PBQ data" that removes every `spectrix.pbq.*` key (one registry of keys in `shared/pbq/storeKeys.ts`).
4. **Search index entry.** The app has no page search; the Omnibox routes indicators and the Dashboard lists `NAV`. Resolution: a
   `NAV` entry (Library group) is the nav + dashboard entry; nothing else to register.
5. **"No `{` in any text"** vs realistic logs (PowerShell, JSON cloud audit). Resolution: prompts, options, explanations, hints and
   walkthrough must contain no `{`; artifact text must contain no `${`, `{{`, `undefined` or `NaN`. Cloud audit exhibits use
   key=value lines.
6. **Topic chunk loading vs Mixed/Mock.** Mixed and Mock need several topic chunks; they are loaded together through the same
   static import map (only the chosen topics load).
7. **Template counts on the landing page without loading every chunk.** Resolution: a small static manifest
   (`shared/pbq/manifest.ts`) lists template ids/versions/provides/accepts per topic; a test asserts it matches the loaded templates.
8. **CSP has no `unsafe-inline` for styles.** React `style` props are applied through CSSOM (allowed), but the PBQ UI avoids them
   anyway and uses static Tailwind class maps (font size steps, etc.).
9. **Difficulty "two plausible answers on at least one task" (L2)** is a property that a test cannot judge from text. Resolution:
   templates mark tasks whose distractor set contains a deliberately plausible option (`plausible` ids); the knob test counts them.
10. **Seed count 300 x 3 levels x every template within ~2 minutes.** Resolution: the per-template property suite runs every check on
    each seed but keeps generation cheap (target < 5 ms per PBQ); `PBQ_SEEDS=50` is the quick mode.

## Decisions

- Route `/pbq` (lazy `PbqPage`), NAV entry "CySA+ PBQ Lab" right after "CySA+ Study" in Library, gated by `CYSA_STUDY_ENABLED`'s
  sibling flag `PBQ_LAB_ENABLED`. SPA fallback in `wrangler.toml` already serves `/pbq` on direct visits and refresh, like `/phishing`.
- Query params (`?topic=&mode=&level=&code=`) are read once and validated against whitelists; invalid values are ignored with a notice.
- Reuse: `ConfirmDialog` (src/pages/cysa/Overlays.tsx), `downloadText`/`copyText` (src/pages/phishing/exportActions.ts). The
  existing `shared/ip.ts` was not needed: the safe-range checks are a few lines in `shared/pbq/safety.ts`.
- Topic ids: siem, recon, windows, vuln, intel, ir, firewall, malware, phishing, webapp (numbers 1-10 as in the spec).
- Exhibits are plain text lines (tables are pre-aligned monospace text) so one viewer renders all of them as text nodes.
- Generation trims a template's priority-ordered task list to the level's task-count range (drawn from the ordering stream).
- Mixed chains keep the first 2 tasks of each segment (3 for a 2-segment chain at L3) so a mixed PBQ stays at 4-6 tasks.

## Plan / file list

```
shared/pbq/            pure logic (compiles under app + worker tsconfigs)
  rng.ts text.ts types.ts difficulty.ts code.ts params.ts scoring.ts public.ts validate.ts safety.ts guard.ts
  core.ts manifest.ts registry.ts topics.ts concepts.ts timeTracker.ts sample.ts
  progress.ts draft.ts importExport.ts storage.ts storeKeys.ts state.ts mock.ts
  constants/ (windows.ts attack.ts ports.ts)  rules/ (ir.ts vuln.ts)  engines/ (time.ts pools.ts log.ts net.ts cvss.ts firewall.ts email.ts)
  templates/<topic>/index.ts + one file per template
src/pages/PbqPage.tsx, src/pages/pbq/*  UI; src/lib/pbq/* browser bindings
tests/pbq-*.test.ts, scripts/pbq-sample.ts
```

## Progress notes

### Phase 1 (done)
- Pure core in `shared/pbq/`: PRNG (mulberry32 + murmur finalizer, 4 named streams), text helpers, types (PublicTask/Task),
  difficulty knobs, codes/params validation, scoring, toPublic, time tracker, validation + safety checks, guard (self-check +
  re-roll), registry with static import map (one chunk per topic: `templates/<topic>/topic-<topic>.ts`), manifest, storage
  (versioned slots, fallback, quota trimming), progress/aggregates/concepts/adaptive, drafts and run reducer (mock), lists,
  import/export, sample PBQ, IR + VM rule tables, CVSS v3.1 + firewall simulator engines, constants.
- UI in `src/pages/PbqPage.tsx` + `src/pages/pbq/*` (Landing, RunView, ExhibitViewer, TaskCard, Questions, Debrief, History,
  SettingsDialog), bindings in `src/lib/pbq/*`. Route `/pbq`, NAV entry "CySA+ PBQ Lab" (Library, after CySA+ Study).
- First template `siem-auth` (topic 1) built early to prove the pipeline end to end.
- Decision: the per-template "answer leak" test exposed correlated first outputs for sequential seeds; `createRng` now passes
  the seed through a murmur3 finalizer before mulberry32.
- Decision: ordering items use index-based DOM ids (no option ids in markup before submit).
- Decision: no pointer-drag for ordering; Up/Down buttons and Alt+Arrow keys are the controls (HTML5 DnD is not used).
- Tests after phase 1: build OK; `npm test` 2076 tests, 2072 pass, 0 fail (4 todo pre-existing).

### Phase 2 (done)
- One template per topic, each with an independent text-parsing solver: siem-auth, recon-nmap, win-ps, vuln-triage,
  intel-attack, ir-p0, fw-rules, malware-sandbox, phish-headers, web-attacks. Engines added: log (auth.log, combined, iptables,
  SIEM tables), net (Nmap normal/grepable), email (Received chain, Authentication-Results, alignment), firewall edits + required
  flows, CVSS. Rule tables: IR-1..8 (`rules/ir.ts`), VM-1..8 (`rules/vuln.ts`).
- `npm run pbq:sample` writes docs/pbq-samples/ (one L2 sample per topic with key, explanations and walkthrough).
- Mixed chains and the runtime guard are tested (`tests/pbq-mixed-guard.test.ts`). Templates that can share a story
  were adjusted to use CoreFacts (fw-rules uses the core subnet and host; ir-p0 makes the core user's host Patient Zero).
- Decisions: Nmap output keeps its real blank line between hosts, so L1/L2 scans show 3 hosts and L3 shows 3 + 1 grepable
  host (40-line exhibit cap). Answer-leak tests forced several option texts to be rebalanced in length (options naming a
  line now show "Line N (source)" instead of the payload). The safety scanner no longer treats CLF timestamps as IPv6.
- Chunk sizes (gzip): PbqPage 43.7 KB; topic chunks 6.0-8.1 KB each.

### Phase 3 (done)
- Practice/Exam/Mock, navigator, review screen, mock persistence with a shared mockId, Back-button / link / beforeunload
  guards during exams, Mixed via drawCoreFacts + provides/accepts, adaptive suggestions, concept weights and Retry weak,
  codes and URL params, replays, History (scoreboards, weak concepts, SVG trend, empty state), shortcuts, export/import
  (Merge/Replace), flagged-question export, debrief copy/download were wired in phase 1 and covered by tests in phases 1-3.
- `tests/pbq-flow.test.ts` covers selection (retry weak, mock topics, mixed chains) and debrief/flag export text.

### Phase 4 (partial, stopped by the budget rule)
- Added `siem-beacon` (C2 beaconing in flow logs, 4 interval variants). Mixed chains with three segments can need up to 7
  exhibits, so mixed PBQs may show up to 8 (A-H); single PBQs stay at 1-3.
- Not done: the second and third templates for the other topics (19 templates). The architecture, helpers, engines and
  test suite make each one a self-contained file plus a manifest entry (docs/pbq-architecture.md, "Adding a template").

### Phase 5 (done)
- Headless Chromium smoke run of the built app (one-shot script that serves `dist/` and exits; not committed): landing,
  sample, topic, Mixed, exit/resume, exam via URL params, review, History, mock start at 360 px and 1280 px. No console
  errors, no external requests, no horizontal scroll. Screenshots looked correct; the mobile bottom bar was compacted.
- Quick mode (`PBQ_SEEDS=50`) exposed sampling noise in the answer-leak test: every level reused the same seed, so 150
  samples were really 50. The test now uses an independent seed per level (threshold unchanged), and `createRng` mixes
  the seed twice and discards 4 warm-up outputs. One real leak found this way was fixed (siem-auth "next" option length).
- Docs: README section, `docs/pbq-architecture.md`, `docs/pbq-rules.md`, `docs/pbq-maintenance.md`,
  `docs/pbq-content-review.md`, `docs/pbq-manual-qa.md`, `docs/pbq-samples/`.

## Final report

**Built.** An offline CySA+ PBQ lab at `/pbq` (Library → CySA+ PBQ Lab, cross-linked with CySA+ Study): seeded procedural
generation with four independent rng streams, 11 templates across all 10 topics, each with an independent text-parsing
solver and a runtime self-check guard; three difficulty levels driven by numeric knobs; Practice / Exam / Mock modes with
navigator, review screen, leave guards and mock persistence; Mixed chains through shared CoreFacts; partial-credit scoring;
debrief with per-option explanations, concept cards, pacing, walkthrough and evidence highlighting; History with
scoreboards, weak concepts and an SVG trend; drafts with 24 h expiry and version checks; export/import (Merge/Replace);
flagged-question export; settings; keyboard shortcuts; codes and URL params; adaptive suggestions; Retry weak.

**Topics and templates.** 1 SIEM: siem-auth, siem-beacon. 2 Recon: recon-nmap. 3 Windows/EDR: win-ps. 4 Vulnerability:
vuln-triage. 5 Threat intel: intel-attack. 6 IR: ir-p0. 7 Firewall: fw-rules. 8 Malware: malware-sandbox.
9 Phishing: phish-headers. 10 Web app: web-attacks. Valid Mixed chains: computed by `validChains()` from provides/accepts.

**Files added.** `shared/pbq/**` (core, engines, constants, rules, templates), `src/pages/PbqPage.tsx`, `src/pages/pbq/*`,
`src/lib/pbq/*`, `tests/pbq-*.test.ts` (+ `tests/pbq-support.ts`), `scripts/pbq-sample.ts`, `docs/pbq-*.md`, `docs/pbq-samples/`.
**Files changed.** `src/App.tsx` (lazy route with retry), `src/config.ts` (PBQ_LAB_ENABLED + NAV entry), `package.json`
(scripts `test:pbq`, `pbq:sample`), `README.md` (section). No dependency changes; `package-lock.json` untouched.

**Tests.** `npm test`: 2240 tests, 2236 pass, 0 fail, 4 todo (pre-existing), ~22 s. `npm run test:pbq`: 239 tests pass
with 300 seeds (~8 s) and with `PBQ_SEEDS=50` (~3 s). `npm run build` (typecheck of app, worker and test tsconfigs +
vite build) passes; `shared/pbq` compiles under the worker tsconfig.

**Chunk sizes (gzip).** PbqPage 43.8 KB (shared PBQ core + UI); topic chunks: siem 13.0 KB (two templates), firewall 7.9,
recon 7.5, vuln 7.3, windows 7.0, phishing 6.9, intel 6.8, webapp 6.7, malware 6.6, ir 6.0. All under the 60 KB target.

**Decisions and assumptions.** See "Spec self-review" and "Decisions" above and the per-phase notes. Notably: no push
(the spec forbids it; CLAUDE.md's "push to main" and the cloud branch were not used); single dark theme; PBQ-only clear
button; option texts rebalanced to pass the answer-leak tests; Nmap banner line omitted (reserved domains only); generic
labelled tables instead of product imitations; mixed PBQs up to 8 exhibits.

**Not verified.** No real phone, tablet, screen reader or manual keyboard pass (only scripted headless Chromium at 360 and
1280 px, plus react-dom/server render tests). Light mode does not exist in the app. Constants, formats and concept cards
were written without browsing and are listed for review in `docs/pbq-content-review.md`. Use `docs/pbq-manual-qa.md`.

**Known limitations.** One template for nine of the ten topics (depth phase unfinished). No simulated terminal question
type and no quick-reference panel (both optional/stretch). Ordering uses Up/Down buttons and Alt+Arrow keys, without
pointer drag. Mixed chains only include templates marked mixable. Hints cost 10% each; there is no partial hint undo.

**How to run.** `npm install`, `npm run build`, then serve as usual (`npm run dev` for the UI); open `/pbq`.
`npm run test:pbq` (or `PBQ_SEEDS=50 npm run test:pbq`) for the PBQ tests; `npm run pbq:sample` to regenerate samples.

## Follow-up session: Phase 4 completed and optional items

All of this was added after the final report above, which is kept as written.

- **19 new templates (30 in total, three per topic)**, each with 2+ structural variants, 4+ intros and 3+ contexts, an
  independent text-parsing solver, a documented false-positive pool sized by the level knobs and L3 mixed formats:
  - SIEM: `siem-dns` (DNS tunneling vs reputation lookups, telemetry and browser probes).
  - Recon: `recon-scan` (vertical/horizontal scans in iptables and IDS lines; active vs passive), `recon-surface`
    (CT and passive DNS vs inventory: shadow IT, dangling CNAME takeover).
  - Windows: `win-service` (service persistence, installer from 4697, unquoted service path), `win-proc` (process tree:
    masquerading svchost, LSASS MiniDump or a web shell under w3wp).
  - Vulnerability: `vuln-cvss` (advisory wording to metrics, vector reading, rating bands, temporal group),
    `vuln-cred` (credentialed vs non-credentialed scans, backports compared numerically, scan account, agents).
  - Threat intel: `intel-feed` (feed policy by confidence/age/shared infrastructure, Pyramid of Pain, TLP 2.0, intel and
    source types), `intel-actor` (actor types and motives, capability order, insider indicators, hunt hypothesis).
  - IR: `ir-cloud` (impossible travel after MFA fatigue, audit log persistence, response order, FIDO2),
    `ir-metrics` (time to detect, dwell time, mean time to contain without false positives, SLA breach, comms, report).
  - Firewall: `fw-egress` (allow-all egress rule, violations, fix simulated with the first-match engine),
    `fw-segment` (zone placement hotspot, design allow/deny, observed-flow audit, jump host, micro-segmentation).
  - Malware: `mal-ransom` (SMB audit renames and notes, shadow-copy deletion, response order),
    `mal-static` (magic bytes incl. base64 at L3, packing by entropy and imports, API capabilities, specific IOCs).
  - Phishing: `phish-attach` (double extension, HTML smuggling, encrypted archive, ISO+LNK, macros vs narrow exceptions),
    `phish-url` (typo/combo squatting, brand subdomain, punycode, open redirect, shortener; defanged links at L3).
  - Web app: `web-remed` (root-cause fixes, scanner false positives, VM-6 interim control, OWASP category, retest),
    `web-idor` (sequential invoice IDs, exposure count, ownership check, detection).
  New templates are not mixable (`mixable: false`, empty provides/accepts), so the existing Mixed chains are unchanged.
- **Simulated terminal question type** (`terminal`): `shared/pbq/terminal.ts` parses a small command subset with pipes
  (ls, cat, fixed-string grep with -i/-v/-c, head, tail, wc -l, sort -r/-n, uniq -c, cut -d -f, awk '{print $N}'); no
  eval, no user-supplied regular expressions, capped input, pipeline length and output. Answers are typed and compared
  after trimming, lower-casing and collapsing spaces. Used by `siem-dns` (query count) and `web-idor` (exposure count).
  Wired through types, scoring, validation, the guard, drafts, toPublic, the debrief text and the UI (`Terminal.tsx`).
- **Practice-only quick reference** (`shared/pbq/quickRef.ts`, `QuickRef.tsx`): Windows event IDs from the constants
  table, CVSS v3.1 metric values and ratings, ATT&CK tactic order, with a filter. Event IDs 4697 and 7036 were added to
  the constants (used by `win-service`).
- **Pointer drag for ordering**: a drag handle using pointer capture (mouse, pen, touch), alongside Up/Down buttons and
  Alt+Arrow keys; the HTML5 drag-and-drop API is not used.
- Answer-leak checks forced several option texts to be rebalanced (for example shorter correct options); ATT&CK
  technique IDs outside the vetted constants table were removed from template text.
- Tests: `tests/pbq-terminal.test.ts` (commands, limits, scoring, guard, validation, drafts, render safety) and
  `tests/pbq-quickref.test.ts`. `npm run test:pbq`: all suites pass with 300 seeds (~25 s) and `PBQ_SEEDS=50`.
  `npm test`: 2407 tests, 2403 pass, 0 fail, 4 todo (pre-existing). Build passes; topic chunks 15-17.5 KB gzip,
  PbqPage 53.7 KB gzip (all under the 60 KB target).
- Headless Chromium at 360 and 1280 px: terminal commands and a typed answer scored correct, quick reference and filter,
  ordering by mouse drag; no console errors, no horizontal scroll. Touch drag and screen readers are on the manual QA list.
- Content to verify for the new templates is listed in `docs/pbq-content-review.md` ("Facts used by the Phase 4
  templates"); `docs/pbq-samples/` now has one sample per template.

**Known limitations now.** New templates do not take part in Mixed chains. The terminal is a teaching subset, not a
shell (no regular expressions, no redirection, no variables). Ordering drag is untested on real touch devices.

## Source check of the content (2 December 2026)

Content was checked against primary sources where they could be reached; the table at the top of
`docs/pbq-content-review.md` lists each source and result. Changes:

- ATT&CK v20.1: TA0005 is now Stealth, TA0112 Defense Impairment was added, and T1070.001 (revoked) became T1685.005
  "Disable or Modify Tools: Clear Windows Event Logs". `constants/attack.ts`, intel/attackMap and the quick reference follow.
- Order of volatility follows the RFC 3227 tiers: RAM, the process table and network state are one item, so the volatility
  task no longer asks for an order the RFC does not give.
- windows/procTree: wininit.exe and winlogon.exe now have PPIDs of exited smss.exe instances (SANS Hunt Evil), and the
  parent task no longer asks about winlogon.exe.
- recon/nmapBaseline: `smb-protocols` dialects use current Nmap output (`2.0.2` … `3.1.1`).
- Wording: Received headers are prepended by each hop; IR lifecycle card names NIST SP 800-61 Rev. 2 and notes Rev. 3.
- Bug: the unquoted-path concept card showed "C:Program.exe" (missing escape).
- Template versions bumped to 2 for win-proc, intel-attack, ir-p0, recon-nmap and phish-headers (their output changed for existing seeds, so old codes and drafts are not replayed with new content).

## Review pass (2 December 2026)

Several passes over the PBQ lab (state and timing, UI flows at 360 and 1280 px, accessibility, persistence, untrusted
input). Fixes:

- Timing: in a mock, switching PBQ now pauses the one being left (`pause` in timeTracker), so time was no longer counted
  twice for up to the 3-minute idle limit; each PBQ starts its clock on its own first task; resume only runs the active one.
- Persistence: the draft is also saved on `pagehide`, so answers and notes typed within the autosave debounce survive a
  reload or closed tab.
- Errors: a failed sample build is reported instead of doing nothing; the error banner offers "Try again" with the same
  request instead of always starting a SIEM PBQ.
- Practice mode shows the task navigator too (answered and flagged state per task).
- Debrief: "Show only missed" says so when nothing was missed; reporting a question confirms on the task itself; evidence
  tabs show a marker, the first evidence line scrolls into view, and phones get "Back to task N".
- History: importing with Replace asks first; the Merge/Replace radios are a named group; the domain table has headers.
- Modals focus the first field (e.g. the quick-reference filter) and stop the page behind from scrolling.
- Import validation rejects attempts with impossible numbers (score outside 0-100%, earned above possible, negative time)
  or a code that does not parse.

## Second review pass (2 December 2026)

- Terminal: `grep -n`, options after TEXT and `--` (as in GNU grep), `sort -u`, `sort -t CHAR -k N`, `uniq -d`,
  `cut -f N-M` and `awk -F CHAR`. Unsupported options (`grep -E`, `grep -w`, `sort -z`, `head -5x` …) now give a clear
  error instead of being read as search text or file names or silently ignored. Output and command history survive
  moving to another task and back.
- Checked over 4,500 PBQs per terminal template that each hint's pipeline, run through the terminal, gives the key.
- Checked 33,300 Mixed-chain PBQs: every "Exhibit X" mention points at an exhibit that exists after re-lettering.
- Safety check flags more public TLDs (.gov, .edu, .ai, country codes …); file extensions such as .zip stay excluded.
- The answer-position leak test uses a sample-size-aware margin (1/n + 10 points + 3 standard deviations), so it stays
  strict on large samples without failing by chance on tasks that appear in only some PBQs (it failed at PBQ_SEEDS=100).
  A 3,000-seed check found no single-answer task more than 8 points above an even spread.
- Markdown exports: debrief fields are list items (viewers no longer merge them into one paragraph); report notes are
  quoted so free text cannot add headings.
- Navigator: the answered/unanswered marker is a separate small dot (it read as "10", "20" on phones).

## Third review pass: answer cues and realism (2 December 2026)

Automated scans over thousands of seeds looked for ways to answer without reading the evidence. Fixed:

- Timestamp seconds: events placed at whole-minute offsets shared the base time's seconds while attacker or noise rows
  did not (ir-p0 89% of rows, win-service, siem-auth, win-proc, ir-cloud; uniform in four others). Every row now has
  its own seconds; the incident tracker uses whole minutes. Guarded by a property test.
- Names: attacker and benign domains came from small separate pools with different suffixes. Both are now generated
  from one vocabulary and suffix set (178 and 188 names); attacker domains stay registrable two-label names. Fixed
  winners and fixed distractors were removed from 12 tasks (service names, attachment names and extensions, disguised
  executable names, dropped paths, shadow-IT and dangling-CNAME names, DNS documented services, web false-positive
  titles, OWASP distractor order). CVSS rating rows now include Low and are no longer mostly Medium.
- Prompt echo: ir-p0's containment prompt repeated the correct option's wording.
- Realism: hints no longer mention decoys that are absent; one user per client in the ransomware and web logs; ticket
  numbers follow detection order; scanner source ports and TTLs look like real iptables output; Ubuntu kernel package
  versions use the real format; the shortener and tracker links no longer share a token.
- Accessibility: matching tasks keep keyboard focus after a category is chosen; hints and reset keep focus in the
  task; the run view has h2 headings for its two regions. Touch drag on the ordering handle verified with emulated
  touch events.
- Safety check: the domain regex no longer stops at a hyphen (it read "x.example.cloud-share.test" as .cloud).

## Template quality review against CS0-003 (2 December 2026)

Each topic's three templates were read through generated samples and checked for accuracy, relevance to the
CS0-003 objectives and gaps, in three passes: content accuracy, exam-objective coverage, then a re-read of every
changed or new task. Every template version was bumped (task selection changed for all of them).

Accuracy fixes:

- IR response order (ir-p0, ir-cloud, mal-ransom, win-service): the key put "capture memory" before isolation while
  the explanations said isolation keeps the host running for memory capture. Non-destructive containment now comes
  first with an active threat (IR-4; CISA #StopRansomware: isolate impacted systems immediately), evidence next.
  Evidence still comes first when containment would destroy it (phishing purge: `lifecycleOrder(..., { evidenceFirst })`).
- Vulnerability priority (VM-3): at the same exposure, known exploitation in the wild (CISA KEV) now outranks asset
  criticality and a higher CVSS. An exploited internal finding used to rank below an unexploited one.
- ATT&CK v20 vs exam material: the tactic and technique tasks and the quick reference note that CS0-003 material uses
  Defense Evasion and T1070.001 where v20 has Stealth / Defense Impairment and T1685.005.
- win-proc: tools and noise launched by the admin could start before their parent explorer.exe; the session's
  taskhostw.exe started at boot. Both now start after the logon.
- mal-static: the empty UPX0 section showed entropy 8.00; it is 0.00 (empty on disk, filled at run time).
- web-attacks: the intro said missing files return 200 while Exhibit B said 404; the error page row now says 404 for
  pages and 200 from /download.php, which is what the log shows.
- recon-scan: forwarded iptables lines had an empty OUT= interface; they now show IN/OUT interfaces.
- siem-auth: the never-shown post-access task repeated one explanation sentence across options.
- The segmentation concept card covered only containment while most of its tasks are zone design; it now covers both.

Coverage gaps closed:

- Task selection: a PBQ showed the first 3 to 6 tasks a template builds, so the last tasks (containment, ordering,
  controls, detections) appeared in at most 24% of PBQs and two never did. PBQs now keep the first two (the main
  finding) and sample the rest with the seed (`pickTasks`), so every task gets practised. vuln-cred's "why did the
  scan miss those" prompt no longer depends on an earlier task.
- Regular expressions (objective 1.3): siem-dns asks which regex matches exactly the tunnel queries. The key's form
  varies and both the build and the solver run every option against the log.
- Packet capture (objective 1.3, tcpdump/Wireshark): recon-scan adds a tcpdump exhibit of the accepted probe and a
  staff HTTPS session; the task tells a SYN scan (-sS) from a connect scan (-sT) by the TCP flags. The solver parses
  the flags.
- Data exfiltration (objective 1.2): siem-beacon adds a large upload from the beaconing host; the task contrasts
  bytes_out with bytes_in (CDN downloads).
- Remediation inhibitors (objective 2.5): vuln-triage's change-freeze explanation names the inhibitor types.
- Regex options render in monospace; the placeholder check allows regex quantifiers such as {36,}.

## Reliability and exam-fidelity audit (3 December 2026)

Task: the audit brief stored as a scheduled prompt (phases A-F). Nothing was verified against official sources (no
browsing in this run); uncertain content was removed, neutralized or put on the "to verify" list.

**Git.** The spec asks for branch `feature/pbq-lab` and no push; the repo's CLAUDE.md asks to push to main; the cloud
harness names `claude/kind-franklin-xc09kf` and asks to push there and open a pull request. Decision: work on the
harness branch (the container is ephemeral, so unpushed work would be lost, and earlier PBQ work reached main through
pull requests from such branches), push only that branch, open a PR, never push to main. Small commits throughout. The
topic reviews ran as five parallel agents in isolated git worktrees and were merged (manifest conflicts resolved by
keeping the higher version per template).

**Baseline (A1).** `npm run build` OK; `PBQ_SEEDS=300 npm test`: 2444 tests, 2440 pass, 0 fail, 4 todo.

**Built.**
- B2: `shared/pbq/solverView.ts`: solvers get only exhibit text and public tasks with opaque option/row ids. 23 of 30
  solvers read answers through meaningful ids and were rewritten to read wording (rule-table classifiers
  `classifyAction`, `classifyInterim`, tested for agreement with the generator). Mutation harness
  (`tests/pbq-mutants.ts`, `tests/pbq-mutation.test.ts`, `scripts/pbq-mutation-report.ts`).
- B3/B4: `shared/pbq/audit/` (time order, cross-exhibit consistency, evidence support, giveaway distractors, answers in
  exhibit titles, data realism: ports, timestamps, HTTP status vs size, byte counts, CVSS vector vs score, email header
  agreement, Nmap states). 1,000-seed realism property tests per template (`tests/pbq-audit.test.ts`).
- B5: `guard.checkBuilt` runs the same checks as the tests, and checks solver agreement on every built task (defect
  fixed: it used to check only the first n tasks while `pickTasks` can show later ones).
- E1-E3: `npm run audit:pbq` (regenerates `docs/pbq-audit-*.md`, fails on any finding), golden snapshots
  (`tests/golden/`, `npm run pbq:golden`), maintenance guide with the template review checklist.
- E4: results screen shows the content version; "Report inaccuracy" alongside "Report a bad question"; category and
  content version stored and included in the flagged exports (older reports read as "bad question").
- F1/F2: "How to use this lab" dialog (text in `shared/pbq/howTo.ts`, tested for the required limits and for no
  marketing claims); README limits paragraph.
- A2/A3: `docs/pbq-coverage-matrix.md` against `docs/cs0-003-objectives.pdf`; the top PBQ-suitable gap (2.5 control
  types and risk responses) filled with a new template `vuln-controls` (rule table `rules/controls.ts`, CT-1..3,
  RR-1..2; two new concept cards).
- D2/D4: `scripts/pbq-reports.ts` → `docs/pbq-difficulty-report.md`, `docs/pbq-content-mix.md`.
- C1: `docs/pbq-content-review.md` rebuilt as a review table (180 rows) with a 50-item "to verify" list; the earlier
  session's source-check notes are kept but labelled "not re-verified".

**Findings by severity** (details in `docs/pbq-audit-ambiguity.md` and `docs/audit/*.md`): high 15 (12 template
content, 3 engine/check), all fixed; medium 74, all fixed; low 77, 55 fixed, 22 accepted and listed.

**Mutation catch rate** (10 seeds × 3 levels × 31 templates, one mutant per kind): 2765/3757 (73.6%). Keys 100%,
rule verdicts 91.1%, line replacement 85.3%, timestamp 83.9%, IP 42.4%, host/user 38.3%, HTTP status 26.7%. Misses
were reviewed: they are corruptions that change no answer (a stray value on one of several lines, noise lines,
shadowed rules). One real gap was found and fixed (fw-rules log verdicts were not checked against the simulator).

**Template versions.** Every template's output changed, so every version was bumped once (unreleased versions were not
bumped again for later changes in this branch): siem-auth/beacon/dns 4, recon-nmap/scan/surface 4, win-proc 5, win-ps
4, win-service 5, vuln-triage 3, vuln-cvss 4, vuln-cred 4, vuln-controls 1 (new), intel-attack 5, intel-feed 5,
intel-actor 4, ir-p0 6, ir-cloud 6, ir-metrics 5, fw-egress 4, fw-rules 3, fw-segment 4, malware-sandbox 4,
mal-ransom 4, mal-static 4, phish-headers 6, phish-attach 5, phish-url 5, web-attacks 4, web-idor 3, web-remed 4.
Old codes and drafts therefore say "a replay may differ" instead of showing changed content.

**Template counts by topic.** SIEM 3, Recon 3, Windows/EDR 3, Vulnerability 4, Threat intel 3, IR 3, Firewall 3,
Malware 3, Phishing 3, Web app 3 (31).

**Results.** `npm run build` passes. `PBQ_SEEDS=300 npm test`: 2620 tests, 2616 pass, 0 fail, 4 todo (pre-existing).
`npm run audit:pbq`: 4650 PBQs, 0 findings. No new network calls (all new code is pure or test/script code; the
shared/pbq scan test passes). Chunk sizes (gzip): topic chunks 16.2-21.7 KB; PbqPage 63.9 KB, up from 53.7 KB because
the runtime guard now bundles the audit checks (B5). That is above the 60 KB target the spec sets for topic chunks; it
is the shared core, not a topic chunk, and was left as is (moving the checks into a lazily loaded chunk is an option).

**Open items.**
- Coverage gaps still open (ranked in the matrix): host resource consumption indicators, LFI/RFI and overflow
  indicators, cloud posture tool output, OT/ICS scanning considerations, SOAR/automation, honeypots, legal hold,
  tabletop/BC-DR; recall-only bullets (debuggers, OSSTMM) not planned.
- Accepted low findings (22) and the "to verify" list (50 items), notably the ATT&CK v20 naming question, Security
  4697 and System 7036, TLP 2.0 wording, control classifications, Authentication-Results comment format, Nmap details.
- Proposals not applied: a dedicated `reset-creds` IR action; per-row choices for dropdowns (field-by-field firewall
  rule rows); `nmapNormal` host-script output, an sshd "invalid user" line and full iptables LOG fields in the engines;
  ranking KEV ahead of exposure (policy question, would change keys); a fully benign PBQ (whole alert benign) is not
  generated (benign outcomes are 12% of tasks, as planted false positives).
- difficulty: vuln-cvss L2 stays flagged by the single-line proxy (a CVSS reading drill cites nearly every row by
  design); one look-alike row was added at L2/L3.
- No real-device, screen-reader or browser check of the new UI pieces in this run (render tests only); see
  docs/pbq-manual-qa.md.

## Independent audit (3 December 2026)

Brief: `docs/pbq-audit-spec.md` (verbatim). Role: independent reviewer of the generated PBQs. Nothing in this section was
checked against official sources (no browsing). Progress files: `docs/pbq-audit-coverage.md` (what was reviewed, with
template id, version, level and seed) and `docs/pbq-human-review.md` (what only a human can verify).

**Git.** The brief and `docs/pbq-spec.md` name branch `feature/pbq-lab` with no push; CLAUDE.md says push to main; the
cloud harness names `claude/awesome-clarke-uj5t38` and requires pushing there. Same resolution as the previous audit:
work and push on the harness branch only (the container is ephemeral), open a PR, never push to main.

**Baseline.** `npm run build` OK. `npm test` (default seeds): 2620 tests, 2615 pass, 1 fail, 4 todo, 71 s. The failure
was not PBQ code: `tests/fileContentPipeline.test.ts` L-02 is flaky under parallel load (passes alone). Cause: the
test harness's fake `sleep` advanced the shared clock when called, so a lane that had already acquired a pacer slot but
not yet resumed was stamped with a later time, and a 60 s window could appear to hold more than the budget. Fix (test
harness only): the clock advances when the sleeper wakes, to `max(t, wake)`. The pacer itself was correct.

### Status

| Step | State |
|---|---|
| Part 1 mechanical checks | done (see "Part 1" below) |
| Part 2 Pass A | done, capped: 22 PBQs across 20 templates (target about 100); see `docs/pbq-audit-coverage.md` |
| Part 2 Pass B | not run as a separate pass; its checks were applied to the full Pass A renders |
| Medium backlog | done: every medium found was fixed when found |
| Low backlog | 3 low items open (below) |
| Human review packet and final report | done |

### Part 1: mechanical checks

New validators, all in `shared/pbq/audit/` and run by `auditProblems()`, so the runtime guard (`checkBuilt`) and the
tests run the same checks:

- `prose.ts`: a/an (acronyms, numbers and vowel-less words such as "sshd" are skipped because their sound is not
  decidable by rule), "1 hosts" / "3 user" after a number (event ids and "type 3 logon" excluded), doubled lower-case
  words, a sentence repeated inside any one text or across walkthrough steps, identical hints. Over all text a
  candidate reads (title, intro, context, prompts, options, rows, hints, reasons, explanations, takeaways, walkthrough).
- `evidence.ts`: (a) every cited evidence line shares a distinctive token (not on every line of its exhibit) with the
  task's text; (b) coverage: every scenario value (IP, host or record id, user, domain, clock time) quoted in a task's
  keyed options, row labels or reason that an exhibit shows is on one of the task's evidence lines. 16 judgment tasks
  whose evidence is context are listed in `CONTEXT_EVIDENCE` and skipped (reviewed one by one; a test checks the list
  names real tasks).
- `consistency.ts`: keyed options and row labels must not quote a fact no exhibit shows (before, options were only
  checked when they started with a value).
- Debrief integrity (`tests/pbq-integrity.ts`): correct answers score 100%, all-wrong 0%, first half correct and the
  rest unanswered exactly their share of points; hints cost 10% each in practice only; after submit, answers, resets,
  hints and a second submit change nothing; the Markdown debrief's "Correct:" line is the key; the rendered feedback
  marks exactly the keyed options, names the key per dropdown row, shows the typed key and lists the key order.
- Mutation harness (`tests/pbq-mutants.ts`): two new kinds, **evidence** (an evidence reference moved to a line no task
  cites) and **fact** (a value quoted in a prompt, hint, reason, explanation or walkthrough step changed), and a
  load-bearing oracle that does not use the checks (see `docs/pbq-audit-mutation.md`). Target asserted in
  `tests/pbq-mutation.test.ts`: at least 95% of load-bearing mutants caught per kind.
- `npm run audit:pbq:deep` (`scripts/pbq-audit-deep.ts`, not in `npm test`): 1,000 seeds × 3 levels × 31 templates
  through the full self-check and the debrief check, every Mixed chain × 3 levels × 200 seeds with the CoreFacts check,
  the spec's answer-leak thresholds (1/n + 15 points) and mutation testing on 100 seeds × 3 levels; writes
  `docs/pbq-audit-deep.md`. The default suite runs the same validators on bounded seeds (`tests/pbq-debrief.test.ts`,
  `tests/pbq-mutation.test.ts`).

Investigated and kept as they are: mutants that leave every quoted claim visible (one of twelve spray attempts with a
different source IP, a 403 instead of 200 on a phishing-page GET that still shows the click) are valid PBQs, so no
text-only check can flag them; they count in the raw rate only. HTTP status and ALLOW/DENY flips are never classed
load-bearing by the oracle (no answer quotes a status code as a value), so for those kinds the raw rate and the
existing firewall log-verdict test (every flipped log verdict caught) are the measures.

### Changes

| # | Template | Task | Problem | Severity | Fix | Technical fact? |
|---|---|---|---|---|---|---|
| 0 | (none) | tests/fileContentPipeline L-02 | flaky fake clock in the test harness | n/a | clock advances on wake | no |
| 1 | web-idor 3→4 | count (explanation), walkthrough | "The 1 requests that returned 404", "1 IDs returned 404" (found by the new prose check) | low | `plural()` | no |
| 2 | intel-actor 4→5 | capability (order) | evidence cited the insider incident although insiders are not among the four actor types to order | medium | cite only incidents of the ordered types | no |
| 3 | vuln-cred 4→5 | agent | the only evidence line was the table header row | medium | no evidence lines (a premise question, like intel-actor's hunt task) | no |
| 4 | phish-headers 6→7 | classify (dropdown) | evidence covered quarantined rows only; "delivered, no click" rows had no supporting line | medium | cite every classified recipient's trace row | no |
| 5 | siem-auth 4→5 | class (dropdown) | sources answered "not flagged" had no evidence lines | medium | cite every classified source's lines | no |
| 6 | vuln-triage 3→4 | plan (dropdown) | row labels name findings (F-03…) but no Exhibit A line was cited | medium | cite the three findings' Exhibit A rows | no |
| 7 | ir-cloud 6→7 | control (single) | "which control would have stopped this" left both MFA and blocking the attacker's country defensible; Exhibit C's documented travel and egress were not referenced | medium | prompt now asks for the control that stops the sign-in without blocking the travel and egress in Exhibit C, and cites Exhibits A and C | no |
| 8 | ir-cloud 6→7 | benign (explanation) | phantom-alert explanation was generic | low | names the missing sign-in from Exhibit A | no |
| 9 | intel-attack 5→6 | tactic (hint 2) | the hint named persistence by describing a scheduled task even when no such row was shown | medium | that hint only appears when a T1053.005 row is shown; otherwise a generic hint | no |
| 10 | intel-feed 5→6 | block (multi) | the one sha256 hash was always a keyed answer (giveaway: "pick the hash") | medium | the always-present stale indicator is an old hash half the time, so a hash can be a wrong answer; the walkthrough names each hash by prefix | no |
| 11 | intel-feed 5→6 | block, sources (explanations) | "was last seen N days before the report and not shared infrastructure"; "a government cert advisory" (acronym lower-cased) | low | "and is not shared infrastructure"; label quoted as written | no |
| 12 | fw-rules 3→4 | fix (single) | prompt asked for the change that "meets every requirement listed in Exhibit B", but Exhibit B also holds the incident ticket's containment lines, which no fix option meets: read literally, no option was correct | high | prompt, hint, explanation and walkthrough now name the lines under "Required behaviour" and say containment is a separate task | no |
| 13 | fw-rules 3→4 | contain (Mixed only) | in a Mixed chain the "other staff keep intranet" user could be the compromised CoreFacts host, so two MUST lines contradicted each other and no option passed (deep audit: seeds 41, 48 at L1) | high | other staff addresses exclude the CoreFacts host | no |
| 14 | siem-beacon 4→5 | host (Mixed only) | a decoy host could reuse the CoreFacts user's last octet, so two options had the same IP and the same option id (deep audit: seeds 57, 107, 118 at L1) | high | decoy hosts exclude the CoreFacts user's octet and name number | no |
| 15 | fw-egress 4→5 | violations (reason) | the reason listed "mail, SMB, IRC or DNS" whatever the variant showed; the spam-host explanation said "several outside servers" even when one was shown | low | lists only the services in this variant; "outside mail servers" | no |
| 16 | fw-egress 4→5, fw-segment 4→5, mal-ransom 4→5 | benign (multi) | "Which both appear … Select 1." | low | "Which items appear … and are also …" | no |
| 17 | vuln-controls 1→2 | Exhibit A, intro | controls were drawn independently of the incident, so a web-plugin incident's review listed ransomware restores and reimaged laptops | medium | Exhibit A and the intro now cover the year's incident reviews, the named incident included | no |
| 18 | phish-headers 7→8 | dmarc (hints) | in the spf-fail variant the hints said to compare header.d (absent: the message is unsigned) and that "a pass for a different domain" fails DMARC (nothing passed) | medium | variant-specific hints | no |
| 19 | phish-url 5→6 | benign (multi) | the phantom option "Sign-in link to sso.<domain>" matched L-1's display text, so its explanation ("Exhibit A contains no …") read as false | medium | option now says "Sign-in link that goes to sso.<domain>" | no |
| 20 | mal-static 4→5 | iocs (explanation), walkthrough, capabilities | "in every Windows executable" (absolute); the walkthrough named kernel32.dll, which no exhibit shows; "http communication" (acronym lower-cased) | low | "almost every"; generic wording; lower-case the first letter only | no |
| 21 | siem-dns 4→5 | signals (hint 2) | "Port 53 is common to every row", but Exhibit A has no port column | low | "Port 53 is used by every DNS lookup, normal or not." | no |
| 22 | recon-scan 4→5 | Exhibit A (internal variants) | fw-core logged IN=eth1 OUT=eth2 between hosts in the same /24, which a router or firewall would not see | medium | servers moved to their own subnet (third octet + 100) | no |
| 23 | recon-nmap 4→5, recon-surface 4→5 | filtered, cred, fix (reasons) | reasons did not name the host the task is about, so a wrong evidence line went undetected (load-bearing evidence mutants at 94.5%); recon-surface said the zone "delegates" the name (it is a CNAME) | low | reasons name the host; "points … at" | no |
| 24 | (audit check) shared/pbq/audit/consistency.ts | all | a user name ending a sentence ("as amara.brennan.") was not extracted as a fact, so evidence-coverage missed it | n/a | USER pattern rejects only a following ".word" | no |
| 25 | vuln-cred 5→6 | account (single) | the only evidence line was Exhibit B's table header row (as in fix 3 for the agent task) | medium | no evidence lines (a premise question) | no |
| 26 | (audit check) shared/pbq/audit/evidence.ts | all | nothing rejected evidence that cites a table header row | n/a | new rule: a cited line directly above a "----" separator is a finding (the guard runs it); negative test in tests/pbq-debrief.test.ts | no |
| 27 | win-service 5→6 | Exhibit B (noise) | noise could include "The Windows Event Log service entered the stopped state" followed by more logged events: unrealistic, and a stopped Event Log is itself a defence-evasion signal that no task explains | medium | the Event Log service is left out of the noise | no |

### Backlog (medium and low)

| # | Template | Task | Problem | Severity | State |
|---|---|---|---|---|---|
| B1 | ir-cloud | control | needed an unstated rule (blocking the country would also stop the sign-in) | medium | fixed (change 7) |
| B2 | intel-attack | tactic hint 2 | named a row that was not always shown | medium | fixed (change 9) |
| B3 | intel-feed | block | the hash was always keyed | medium | fixed (change 10) |
| B4 | phish-headers, phish-url, vuln-controls, vuln-cred, recon-scan, win-service | see changes 17–19, 22, 25, 27 | hints, phantom option, realism, evidence | medium | fixed |
| B5 | all templates | walkthrough | walkthrough steps are not filtered to the tasks shown at a seed (intel-attack Kill Chain, intel-actor Exhibit B, fw-segment violations, vuln-controls risk register) | low | open: a generic change to how walkthroughs are built; judgment call 2 in the human review packet |
| B6 | intel-attack | technique (explanations) | per-row explanation repeats the row label | low | open |
| B7 | fw-egress, siem-dns and others | reasons and takeaways | reasons that list every possibility the template can draw ("TXT, NULL, CNAME"; "SQL, SMB …") read as generic; fw-egress fixed (change 15), others left | low | open |

### Final report

**Findings by severity and topic** (28 changes, rows 0–27 in "Changes"; backlog B1–B7):

| Topic | High | Medium | Low |
|---|---|---|---|
| Incident Response | 0 | 1 (ir-cloud control) | 1 |
| Threat Intelligence | 0 | 3 (intel-actor evidence, intel-attack hint, intel-feed hash giveaway) | 1 |
| Firewall | 2 (fw-rules fix prompt had no literally correct option; fw-rules Mixed-chain contradiction) | 0 | 2 |
| Vulnerability | 0 | 4 (vuln-cred evidence ×2, vuln-triage evidence, vuln-controls realism) | 0 |
| Phishing | 0 | 3 (phish-headers evidence and hints, phish-url phantom option) | 0 |
| Windows/EDR | 0 | 1 (win-service Event Log noise) | 0 |
| Malware | 0 | 0 | 2 (mal-static wording; mal-ransom prompt) |
| SIEM | 1 (siem-beacon Mixed-chain duplicate options) | 1 (siem-auth evidence) | 1 |
| Recon | 0 | 1 (recon-scan same-subnet firewall) | 1 |
| Web | 0 | 0 | 1 (web-idor plurals) |

All three highs were fixed when found. Two of them only appeared in Mixed chains: the runtime guard rerolls a failing
fresh question, so they could only be hit by typing in an affected code. Every medium was fixed when found. Three
lows stay open (B5–B7). No fix changed a technical fact.

**Checks added** (all in `shared/pbq/audit/`, so the runtime guard runs the same validators as the tests): prose (a/an,
singular/plural, doubled words, duplicated sentences, identical hints); evidence signal (no blank or unrelated evidence
lines, no table header rows); evidence coverage (every IP, host, user, domain and time in a reason or keyed answer sits
on an evidence line); debrief integrity (correct, all-wrong and partial scoring; the key shown; idempotent submit);
evidence-move and quoted-fact mutants with a load-bearing oracle; `npm run audit:pbq:deep`.

**Versions changed** (22 templates): web-idor 3→4, intel-actor 4→5, vuln-cred 4→6, phish-headers 6→8, siem-auth 4→5,
vuln-triage 3→4, ir-cloud 6→7, intel-attack 5→6, intel-feed 5→6, fw-rules 3→4, fw-egress 4→5, fw-segment 4→5,
mal-ransom 4→5, vuln-controls 1→2, siem-beacon 4→5, phish-url 5→6, mal-static 4→5, siem-dns 4→5, recon-scan 4→5,
recon-nmap 4→5, recon-surface 4→5, win-service 5→6. Golden snapshots and `docs/pbq-samples/` regenerated.

**Tests.** `npm run typecheck` passes; `npm run build` passes; `npm test`: 2659 tests, 2655 pass, 0 fail, 4 todo
(82 s under load; baseline 2620 tests). No new network calls: every change is in pure `shared/pbq/` code, tests, scripts
and docs.

**Deep audit and mutation testing** (`npm run audit:pbq:deep` on the final versions, `docs/pbq-audit-deep.md`):
137,400 PBQs (1,000 seeds × 3 levels × 31 templates; 74 Mixed chains × 3 levels × 200 seeds), **no findings**. Mutation
testing on 100 seeds × 3 levels per template, load-bearing catch rate per kind: key 100% (9300), ip 100% (388), timestamp
100% (87), name 100% (459), line 98.5% (1406), evidence 97.2% (2602), fact 100% (5762). Status and rule mutants have no
load-bearing samples: none of them changes a value that a task's answer side quotes (their raw rates, 28.6% and 91.8%,
are reported in the deep-audit file). The remaining evidence misses move a line whose only link to the task is a path or
a value named in the prompt, which the coverage check deliberately ignores (prompt facts produced false positives). The
first 1,000-seed run found the two Mixed-chain highs (changes 13 and 14); before the recon-nmap/recon-surface fixes and
the fact-extraction fix, load-bearing evidence mutants were at 94.2%.

**Manual coverage.** Pass A read 22 PBQs across 20 templates (target about 100), plus 3 more PBQs from unread templates
read for the packet. Pass B was not run as a separate pass. Not read at all in Pass A: phish-attach, win-ps,
win-service (packet only), malware-sandbox (packet only), mal-ransom, siem-auth, siem-beacon, recon-nmap, recon-surface,
web-remed (packet only), web-idor; L1 and L3 of most templates; every Mixed chain. The exact list is in
`docs/pbq-audit-coverage.md`. The objectives PDF was not opened, so no objective-scope check was made.

**Remaining uncertainty.** The 15 ranked items in section 1 of `docs/pbq-human-review.md` (ATT&CK naming for the current
release and the training-as-operational convention are the least certain), the 10 convention-tagged rows in
`docs/pbq-content-review.md`, and the judgment calls in section 3 of the packet.

**Not verified.** No content was checked against official sources: not the CompTIA CS0-003 objectives, MITRE ATT&CK,
FIRST (CVSS 3.1, TLP 2.0), Microsoft event documentation, RFCs or tool documentation. No browsing was available. Every
factual claim in the templates is as reliable as the memory of whoever wrote it and of this reviewer; the human review
packet lists where to look first.

## Second audit (with browser access) (3 December 2026)

Brief: `docs/pbq-audit2-spec.md` (verbatim). The first copy was cut off mid-sentence in Phase D2 because the prompt
arrived truncated; the user then sent the complete prompt, and the file was completed from it once (the only edit). Role: independent reviewer with web and browser access. Progress files: `docs/pbq-sources.md` (verification
ledger, one row per checked claim) and `docs/pbq-ui-verification.md` (real-browser checks).

**Git.** The brief names branch `feature/pbq-lab`; CLAUDE.md says push to main; the cloud harness names
`claude/amazing-mccarthy-0kj25j` and requires pushing there. Same resolution as the two earlier audits: work and push on
the harness branch only (the container is ephemeral), open a PR, never push to main.

**Baseline.** Node v22.23.5, `npm ci` OK. `npm run build` OK (topic chunks 16.2-21.7 KB gzip, PbqPage 66.1 KB gzip).
`npm test`: 2659 tests, 2655 pass, 0 fail, 4 todo (107 s). Nothing to fix before auditing.

**Web access.** Outbound HTTPS works from the container (attack.mitre.org, first.org, learn.microsoft.com,
rfc-editor.org, nmap.org, csrc.nist.gov, comptia.org all answered 200). Pages were fetched with `curl` and read as text;
nothing was logged into, downloaded and run, or copied at length.

**Blocked or refused hosts.** Not reachable through the environment's network allowlist: sans.org, httpd.apache.org,
nginx.org, apps.dtic.mil, netfilter.org, tcpdump.org, man7.org, wireshark.org. Reachable but refusing automated requests
(HTTP 403 from the site): cisa.gov, nvd.nist.gov. No workaround was used (no user-agent spoofing, no mirrors); items
that depend on them are "unverified (source unavailable)" unless another primary source settled them.

### Changes (second audit)

| # | Template / file | Problem | Severity | Fix | Ledger |
|---|---|---|---|---|---|
| S1 | constants/attack.ts, quickRef.ts | Tactic table and quick reference showed TA0005 as Defense Evasion with no TA0112 and called T1685.005 "unverified"; ATT&CK v20.1 confirms the earlier pass's names (the first audit had reverted them). No task offers these, so no key changed. | medium (misleading reference content) | v20.1 names, TA0112 added, note on the CS0-003-era name | A-1..A-4 |
| S2 | ir-p0 6→7, rules/ir.ts, order-of-volatility card | Third volatility tier said "Temporary files and swap"; RFC 3227 says temporary file systems and names no swap | low (wording of an ordered item; the order did not change) | RFC wording; golden regenerated | A-5 |
| S3 | ir-lifecycle card | Card did not say Rev. 2 is withdrawn | low | "NIST withdrew Rev. 2 in April 2025" | A-9 |
| U1 | src/pages/pbq/Questions.tsx (DiagramView) | Hotspot boxes 67x29 px at 412 px wide (below 44 px) | medium (UI defect) | SVG min width 560 px inside its own scroll box; boxes 107x46 px | browser measurement, docs/pbq-ui-verification.md |
| U2 | ui.tsx, ExhibitViewer.tsx, SettingsDialog.tsx, RunView.tsx | "?" button 35 px wide; axe label-content-name-mismatch on A−/A+/← Prev | low | `min-w-11` on Btn; names contain the visible label | axe-core 4.14.1 |
| U3 | useLab.ts, PbqPage.tsx, Debrief.tsx | Storage refused: drafts and attempts silently lost; Leave dialog promised they were saved | medium (UI defect that misleads) | Visible role=status notice, honest Leave text, debrief says the attempt was not saved | browser check with throwing localStorage |

**Phase C tooling (exact).** Playwright 1.63.0 (preinstalled) with its bundled headless Chromium at /opt/pw-browsers;
axe-core 4.14.1 installed in the session scratchpad (not in package.json or the lockfile); Python Pillow 13.0.0 to shrink
screenshots. The built `dist/` was served from inside each test process on 127.0.0.1 with a random port and closed at
the end of each run, so no preview server or other background process was left. Results: `docs/pbq-ui-verification.md`
(111 checks, 0 open failures after fixes U1–U3; zero external requests; no console errors).

**Phase E changes (second audit).**

| # | Template / file | Problem | Severity | Fix | Ledger / test |
|---|---|---|---|---|---|
| E-1 | ir-cloud 7→8 (benign task) | An unkeyed option "user: Tokyo and home office within an hour" was explained by Exhibit C's approved-travel note and was wrong only because that alert never fired: a technicality that makes two answer sets defensible | high (key defensible only on a technicality) | Unused decoy users now get an alert from a city nothing documents (Nairobi, Lima, Jakarta), wrong on both counts | tests/pbq-audit2.test.ts |
| E-2 | ir-cloud 7→8 (attacker city) | The attacker's far city could be Singapore, which Exhibit C always lists as the proxy egress location, so "nothing in Exhibit C explains this location" was false and the location (not just the IP) matched a benign explanation | medium (misleading explanation, avoidable ambiguity) | Singapore removed from the attacker cities; variant far-singapore retired | tests/pbq-audit2.test.ts |
| E-3 | recon-nmap 5→6 (db task) | The explanation for a web-server distractor listed its first three ports and hid its open 5432/postgresql, the one fact that makes the option tempting | medium (misleading explanation; key unchanged) | Explanation names the database port and why the SQL Server host is still the database server | tests/pbq-audit2.test.ts |
| E-4 | fw-segment 5→6 (placement task) | The correct option's explanation said the database tier is "reachable only from the app tier", but Exhibit B also lets Management in on 22/3389 | medium (explanation contradicts exhibit; key unchanged) | Explanation states the database tier accepts only the app tier on TCP 1433 and admin access from Management | tests/pbq-audit2.test.ts (internal consistency) |
| E-5 | vuln-controls 2→3, rules/controls.ts (gap task) | The keyed "control that would have noticed it sooner" was whichever detective control was drawn, whatever the incident: a web-plugin compromise that changed site files keyed a failed-sign-in SIEM alert, while file integrity monitoring was in Exhibit A but not offered (vuln-controls@2 L3 seed 6006) | high (indefensible key) | Each incident names the activity that went unnoticed; the keyed control comes from that incident's detectors (`GAP_DETECTORS`: VPN → failed-sign-in alert or VPN log review; web → FIM or IDS; ransomware → a new EDR mass-encryption alert); the solver checks the fit | tests/pbq-audit2.test.ts (internal consistency) |
| E-6 | phish-attach 5→6 (exceptions) | Attachments were keyed as covered by an exception their name did not fit: "Statement_Q3.html" under the travel agency's HTML e-ticket exception, "Budget_Template.zip" under the encrypted claims-archive exception | medium (cross-exhibit inconsistency) | Approved attachments take names that fit their exception (claims archives, e-tickets or boarding passes); names never repeat; the solver requires the fit | tests/pbq-audit2.test.ts (internal consistency) |
| E-7 | mal-ransom 5→6 (timeline) | Exhibit B showed drive-letter enumeration a minute after renaming had begun; the archive job renamed a file to a different file's name; a "nightly" job ran at 14:51 UTC and the explanation called it nightly | medium (cross-exhibit inconsistency) | Enumeration and bcdedit come before the first rename; archive renames keep the file name; the job "runs every few hours" | tests/pbq-audit2.test.ts (internal consistency) |
| E-8 | siem-beacon 5→6 (host task) | A host with no sessions in Exhibit A was explained as "only shows irregular CDN downloads" | medium (explanation contradicts exhibit) | Such hosts are explained as having no sessions in Exhibit A | tests/pbq-audit2.test.ts |
| E-9 | siem-dns 5→6 (host task) | A host with no queries in Exhibit A was explained as making "ordinary short web names" lookups | medium (explanation contradicts exhibit) | Such hosts are explained as having no queries in Exhibit A | tests/pbq-audit2.test.ts |
| L-E1 | intel-feed 6→7 | "1 days" in indicator ages | low | Singular "1 day" | golden |
| L-E2 | phish-url 6→7 | Technique name lower-cased to "uRL shortener" | low | Acronyms kept ("URL shortener") | golden |
| L-E3 | recon-surface 5→6 (source mapping) | "Passive DNS history answer this" (number agreement) | low | Reasons read "Use passive DNS history: …" | golden |
| L-E4 | web-attacks 4→5 (sources task) | Reason said scanner probes were false positives when no scanner request was in Exhibit A | low | Scanner sentence only when the scanner appears | golden |

Low items seen and left in the backlog: ir-p0 L1 hint 2 and walkthrough step 1 mention "alerts documented as
approved" when the L1 exhibit has none, and the Patient Zero takeaway mentions normalizing time zones when all times are
UTC (ir-p0@7 L1 seed 4004). fw-rules overpermissive variant reuses the takeaway "never fix an outage by opening access
wider" although the scenario is not an outage (fw-rules@4 L1 seed 4004). siem-auth L3 bruteforce-linux: the sshd-exploit distractor reason says "dozens of password failures" where the
exhibit has eight (siem-auth@5 L3 seed 6006).

### Final report (second audit, 3 December 2026)

**Verified, corrected, removed (by topic and severity).** Ledger `docs/pbq-sources.md` has 74 rows. Results: 62
verified (including convention-consistent, trimmed or paraphrase notes), 4 corrected, 1 removed, 3 unverified (not in
official wording), 4 unverified (source unavailable).
- Threat intelligence / ATT&CK: TA0005 Stealth, TA0112 Defense Impairment and T1685.005 restored to the v20.1 names
  (S1, medium; A-1..A-3). No key changed.
- Incident response: RFC 3227 tier wording (S2, low; A-5; ir-p0 6→7); ir-lifecycle card notes Rev. 2 withdrawn (S3,
  low; A-9); ir-cloud 7→8 benign-alert distractor (E-1, high) and attacker city colliding with the documented proxy
  egress city (E-2, medium).
- Recon: recon-nmap 5→6, the database-host distractor explanation (E-3, medium); recon-surface 5→6 wording (L-E3, low).
- Firewall: fw-segment 5→6, correct-option explanation contradicted Exhibit B (E-4, medium).
- Vulnerability management: vuln-controls 2→3, detection-gap key unrelated to the incident (E-5, high).
- Phishing: phish-attach 5→6, exception-covered names (E-6, medium); phish-url 6→7 "uRL" (L-E2, low).
- Threat intelligence: intel-feed 6→7 "1 days" (L-E1, low).
- Malware: mal-ransom 5→6, timeline and archive-job consistency (E-7, medium).
- SIEM: siem-beacon 5→6 and siem-dns 5→6, explanations for hosts absent from Exhibit A (E-8, E-9, medium).
- Web app: web-attacks 4→5, scanner sentence when no scanner is logged (L-E4, low).
- Help page (exam facts): "scaled" claim removed and replaced with CompTIA's stated cut-score approach (D-3/D-4, low);
  the content-checking note was updated.
- Everything else in B1 verified: CVSS (28 FIRST examples, 10 scope-changed), event IDs, Sysmon, logon types, email RFCs,
  ports, Nmap formats, OpenSSH, Apache/nginx, iptables/tcpdump, Kill Chain, Diamond Model, TLP 2.0, OWASP CWEs.

**UI defects found and fixed.** U1 hotspot targets (medium), U2 button size and accessible names (low), U3 silent
storage failure (medium). Each has a regression test.

**Network-request result.** Zero requests to any external origin in every browser flow (C1 to C5). The build makes no
runtime network calls; no change in this audit added any.

**Accessibility result.** axe-core 4.14.1 (WCAG 2.0/2.1/2.2 A and AA): 0 violations on landing, PBQ (hotspot and exam),
debrief, debrief with evidence, history, settings and quick reference, at 412 and 1280 px in dark and light. Three
violations were found before fixes U2. Keyboard-only operation passes for every question type; dialogs trap and restore
focus; the debrief focuses its heading and announces the score; reduced motion stops all animation. Remaining judgement
call: 24 px log-line mark buttons.

**Objectives coverage and gaps.** All 13 objectives of domains 1 to 3 are mapped in `docs/pbq-coverage-matrix.md`;
domain 4 is out of scope by design. The open gaps are unchanged from the first audit (host resource consumption,
LFI/RFI, cloud posture output, OT scanning, SOAR, honeypots). D3 compares the lab with CompTIA's public PBQ description
and makes three proposals (not implemented).

**Manual-review coverage.** 103 PBQs in this audit (11 in the first pass, 92 after it), covering every template at
L1, L2 and L3 with the fixed seeds 4004, 5005 and 6006 (7007 where a fixed seed repeated a variant already seen). The
list, with template version and level, is in `docs/pbq-audit-coverage.md`. Findings: 2 high (E-1, E-5), 7 medium (E-2 to E-4,
E-6 to E-9) and 4 low (L-E1 to L-E4), all fixed; 3 low wording items are left in the backlog.

**Mutation catch rates.** Re-run after the Phase E fixes: load-bearing 1999/2006 (99.7%): key, ip, timestamp, name
and fact 100%; line 98.5%; evidence 98.0%. Raw 3963/5259 (75.4%). The 7 load-bearing misses are the same known cases as in the first audit:
evidence references moved within an exhibit, where the moved-to line still shows the quoted value. They were not
re-investigated.

**Template versions changed.** ir-p0 6→7, ir-cloud 7→8, recon-nmap 5→6, fw-segment 5→6, vuln-controls 2→3, phish-attach
5→6, phish-url 6→7, intel-feed 6→7, mal-ransom 5→6, siem-beacon 5→6, siem-dns 5→6, recon-surface 5→6, web-attacks 4→5.
Golden snapshots were regenerated for each.

**Tests.** `npm test` after the Phase E fixes: 2675 tests, 2671 pass, 0 fail, 4 todo (`tests/pbq-audit2.test.ts`
has 8 suites, one per fix that a test can pin). `npm run typecheck` is clean. `npm run
audit:pbq:deep` (re-run after the Phase E fixes): 137,400 PBQs, 0 finding patterns. `npm run build` succeeds (PbqPage 66.5 KB gzip; topic chunks
16.2–21.7 KB gzip).

**Still unverified (exact list).** A-8 partly (the smss-child-exits half), B-11 (intelligence levels), B-15 (actor
capability order), B-16 (dwell-time definition; the exhibit states it), D-7 (help.comptia.org article; not needed).
B-27 and B-34 were verified after all sites were allowed (see the update below). Not confirmed by official wording (B3): isolation before memory
capture, training as an operational control, phishing response order, first-match firewall evaluation, plus B-11,
B-15 and B-16.

**Not verified.** No real screen reader, real phone, notch, Safari or Firefox engine, Windows high-contrast mode or
200% text zoom. The sudo auth.log line was not checked (B4). Sites blocked by the network allowlist or refusing
automated access (sans.org, httpd.apache.org, nginx.org, netfilter.org, tcpdump.org, man7.org, wireshark.org,
debian.org, access.redhat.com, bacula.org, docs.python.org, apps.dtic.mil; cisa.gov and nvd.nist.gov returned 403) were
not visited by any workaround; project source on raw.githubusercontent.com was used where it settled a format.
Mixed chains were not part of the manual review. The content-review ledger column was assigned by
keyword matching and spot-checked, not confirmed row by row. No background processes are left running: each browser
run served `dist/` from inside its own process and closed it.

### Update after all sites were allowed (3 December 2026)

The previously blocked hosts were reachable. B-34 is verified (IANA lists 9102 as bacula-fd) and so is B-27 (a
Microsoft Learn article shows SCM event 7036 "entered the stopped state"). A-8 is partly verified: Microsoft's Old New
Thing confirms the orphaned-parent-PID mechanism, but the "smss child exits" half is only in a Microsoft Tech Community
article that answers 403 to automated requests, and the SANS Hunt Evil poster sits behind a registration form (not
used, per the brief). B-46 is also confirmed in the official Apache and nginx docs. cisa.gov, nvd.nist.gov,
help.comptia.org and techcommunity.microsoft.com still refuse automated requests at the site itself; no workaround was
used. Ledger now: 64 verified, 1 partly verified, 4 corrected, 1 removed, 3 unverified (not in official wording), 1
unverified (source unavailable, D-7). No template output changed, so no version bumps.

### Decisions on Phase E review items (3 December 2026)

The reviewer decided the five Phase E judgement calls and the three D3 proposals. Each change below has a suite in
`tests/pbq-audit2.test.ts`; goldens were regenerated with `npx tsx scripts/pbq-golden.ts --template <id>`.

| Id | Template | Version | Severity | Change |
|---|---|---|---|---|
| E-10 | web-remed | 4→5 | high | A SQL injection whose probe drew the WAF block page was keyed as a false positive. It is now keyed "unconfirmed: retest with the scanner allow-listed" (a WAF is a compensating control, not a fix). The WAF row is drawn on about half the seeds, has its own anchored task, is offered but not keyed in the false-positive task, and is excluded from "fix first". |
| E-11 | vuln-controls | 3→4 | high | The detection-gap task is now "select all that apply" with a defined correct set: every detective control that watches the incident's gap. Incident texts were sharpened so each gap is explicit (VPN: hundreds of failed sign-ins an hour; web: outdated plugin; ransomware: the user's own access over file shares), and options that could also be defended (account lockout for VPN, training for ransomware) are never offered. The solver keys the set independently and flags any excluded control. |
| E-12 | vuln-triage | 4→5 | medium | Exhibit C states the remediation priority policy, varied across seeds: exposure-first, criticality-first or known-exploited-first (about a third each). Draws where the policy would rank a local-only, non-exploited finding above a higher-scoring remote one, an isolated finding above a higher-scoring internet-facing one, or a score below 4 above a 9+, are rejected, so a local vulnerability never beats a remote CVSS 10.0 without evidence. `priorityScore` takes the policy (`shared/pbq/rules/vuln.ts`); exposure-first keeps the old order. |
| E-13 | win-service | 6→7 | medium | The signals task asks what sets the rogue service apart from the approved ones. Only distinguishing evidence is keyed (no approved change; installed minutes after an RDP logon); "unsigned" and "outside Program Files/System32" are keyed only when no approved service shares them. Nothing relies on ProgramData being user-writable, which no Microsoft documentation confirmed (ledger E-a). |
| E-14 | intel-actor | 5→6 | medium | The capability task now orders the incidents shown by five tiers stated in Exhibit C, tagged as a team convention (the objectives do not rank actor types). The categories match CS0-003 1.4 (ledger E-b); APT, supply chain and unintentional insider are a coverage gap. |
| D3-1 | UI | n/a | low | Whole-PBQ reset: a "Reset PBQ" button in the run bar opens a danger confirmation; it clears answers, confidence and flags, keeps hints, marks and scratch, and does nothing after submit (`reset-all` in `shared/pbq/state.ts`). Test in `tests/pbq-storage.test.ts`. |

Test changed: the E-5 test in `tests/pbq-audit2.test.ts` asserted a single keyed detector. It was rewritten (not
dropped) for the multi-select design: it finds the ransomware incident by its new text and requires every keyed option to
watch the incident's gap. The old assertion no longer matched the decided task type.

D3 decisions recorded:
- Backlog: operate-the-tool tasks, such as filtering or grepping a log in a simulated terminal and answering from the
  result, or editing one firewall rule row scored by the rule simulator.
- Principle: never accept two defensible answers. Where a task could be read two ways, use a defined correct set
  ("select all that apply") or state the governing policy in the exhibit, as E-11 and E-12 do.
- Implemented: whole-PBQ reset with confirmation (D3-1).

Backlog added with these decisions:
- Operate-the-tool tasks (filter or grep a log in a simulated terminal; edit a firewall rule row scored by the
  simulator). Medium, open.
- Evidence references in web-remed's owasp and interim tasks are not tied to the cited row by any check, so a mutant
  that moves them to another row of Exhibit A is missed (4 of the 10 load-bearing mutation misses below). Low, open.

Results after these decisions (3 December 2026):
- Template versions changed: web-remed 4→5, vuln-controls 3→4, vuln-triage 4→5, win-service 6→7, intel-actor 5→6.
  Golden snapshots regenerated for each; `selfCheck` over seeds 1 to 300 at L1, L2 and L3 reports no problems for any of the five.
- `npm run typecheck` clean. `npm test`: 2683 tests, 2679 pass, 0 fail, 4 todo (`tests/pbq-audit2.test.ts` now has
  13 suites, E-10 to E-14 added; the reset test is in `tests/pbq-storage.test.ts`).
- Mutation (`--seeds 10`): load-bearing 1994/2004 (99.5%), every kind at or above the 95% gate (evidence 96.8%, line
  98.6%, the rest 100%); raw 3959/5275 (75.1%). Misses rose from 7 to 10, all references moved within one exhibit
  (vuln-cvss, fw-rules, web-remed); see the backlog item above.
- `npm run audit:pbq:deep`: 137,400 PBQs, 0 finding patterns.
- `npm run build` succeeds (PbqPage 66.7 KB gzip).
- Browser check of the whole-PBQ reset: `docs/pbq-ui-verification.md`.
- Ledger: B-15 resolved (criteria stated in the exhibit); new rows E-a (ProgramData default ACL, unverified: only a
  Microsoft Q&A community thread was found, consistent with the claim; no key depends on it) and E-b (CS0-003 1.4 actor
  categories, verified; APT, supply chain and unintentional insider are a coverage gap).


## Difficulty review 3, phases 0 and 1 (3 December 2026)

Plan and results: `docs/pbq-difficulty-review.md`. Phase 0 (commit "PBQ review 3 phase 0") added the measurement:
`shared/pbq/audit/difficulty.ts`, `npm run pbq:difficulty`, baseline in `docs/pbq-difficulty-baseline.md`.

Phase 1:

- Cross-task leaks went from 41% of L2 PBQs (49% at L3) to 0% at every level. The guard now rejects them, both within a
  template and across the shown tasks of a Mixed chain (`leakFreePicks`).
- Version bumps (golden snapshots regenerated, manifest synced): siem-auth 6, siem-beacon 7, siem-dns 7, recon-nmap 7,
  recon-scan 6, recon-surface 7, win-service 8, vuln-cred 7, intel-attack 7, ir-p0 8, ir-cloud 9, ir-metrics 6,
  mal-ransom 7, phish-url 8, web-remed 6, web-idor 5, fw-rules 5. `rules/ir.ts` action wording broadened for the reworded options.
- The deep audit found that fw-rules' "which flows are allowed" task could offer a flow to a staff address the
  traffic log never showed (seen once the leak-free picker showed that task in a Mixed chain). The log now always
  shows that address.
- Bug found on the way: ir-p0's chain-of-custody exhibit always named Patient Zero as the imaged host, which gave away
  task 1. It now samples two of the incident's hosts.
- New: review-3 targets per level (`DIFFICULTY[level].targets`), `structureProblems`, `Artifact.role = 'reference'`,
  `referenceExhibit()`, `PbqTemplate.review3`, reference ablation (`audit/ablation.ts`), tests in
  `tests/pbq-difficulty.test.ts` and `tests/pbq-review3.test.ts`.
- Checks: typecheck OK; `npm test` 2705 tests, 0 fail, 4 todo (pre-existing); `npm run audit:pbq` 4650 PBQs, 0
  findings; `npm run audit:pbq:deep` 137400 PBQs, 0 findings; `npm run build` OK; every template passes `selfCheck`
  on 100 seeds at each level.


## Difficulty review 3, phases 2 and 3: step A and the SIEM topic (3 December 2026)

Brief: retrofit every template to the review-3 design (three or more exhibits with a reference exhibit that decides
answers, structural variants, messy L3 scenarios with one defensible key, benign outcomes, exam-sized noisy logs,
near-miss distractors). This entry covers step A (shared pieces) and the first topic, SIEM.

Step A (commit "PBQ review 3 step A"):

- `shared/pbq/rules/triage.ts`: rules BN-1 to BN-5 (closing and tuning benign alerts) and AN-1 to AN-4 (collection
  gaps, two explanations, confidence), `classifyTriage` (reads a disposition from an option's wording) and
  `bestDisposition` (one acceptable disposition; every other candidate violates a named rule). Documented in
  `docs/pbq-rules.md`.
- `SegmentMeta` gains `outcome`, `messy` and `verdict`; the debrief (page and Markdown) shows an outcome line that
  names the rules that close or keep the alert (`outcomeText` in `debriefText.ts`).
- Mixed-chain policy: a benign segment is never drawn when a template receives `CoreFacts` (it could not provide a
  compromised host or attacker address). Tested in `tests/pbq-benign.test.ts` for every template and every valid chain.
- No-tells audit (`audit/tells.ts`, run by `npm run audit:pbq` and `tests/pbq-benign.test.ts`): benign and malicious
  PBQs of one template and level must share one skeleton (title, intro, context, exhibit kinds and titles, the built
  task list, prompts and option counts, with scenario values normalized). The task list compares the built list, not
  the shown order: the shown tasks are a seeded sample of it, the same draw for either outcome.
- `npm run pbq:difficulty` reports the benign share, the messy share, templates with messy variants and templates
  with `review3`.
- `DifficultyKnobs.maxLogLines` removed. Log sizes come from `targets.logLines` (L1 15-25, L2 30-50, L3 45-75);
  templates not yet retrofitted use `LEGACY_LOG_CAP` (25/25/40) until they opt in, after which it is removed.
  **Test rewritten**: `tests/pbq-core.test.ts` asserted `maxLogLines`; it now asserts the target upper bound is at most
  75 and that the legacy cap stays within it.

SIEM (one commit per template, so a container reclaim cannot lose a finished template; the topic is pushed as one
PR):

| Template | Before (L2 / L3 blind best, exhibits) | After (L2 / L3 blind best, exhibits) | Variants | Benign L2 / L3 | Messy kinds at L3 |
|---|---|---|---|---|---|
| siem-auth v7 | 56% / 58%, 2 | 22% / 18%, 3 | win-bruteforce, win-benign, win-gap, win-twoexp, vpn-spray, vpn-benign, mfa-fatigue | 13% / 20% | benign, gap, two-explanations (43%) |
| siem-beacon v8 | 45% / 46%, 2 | 22% / 19%, 3 | edr-beacon, edr-benign, edr-gap, edr-twoexp, dns-beacon, dns-lookalike, dns-benign | 15% / 18% | benign, gap, two-explanations (57%) |
| siem-dns v8 | 54% / 49%, 2 | 18% / 16%, 3 | sysmon-tunnel, sysmon-lookalike, sysmon-benign, dhcp-tunnel, dhcp-lookalike, dhcp-benign, dhcp-gap | 15% / 18% | benign, gap (40%) |

Blind-best figures are from `npm run pbq:difficulty` (40 seeds); leaks stay at 0%. Every SIEM template meets the
review-3 targets at every level (exhibits, correlation, reference use, log length, signal, options, plausible
distractors, blind score).

Design, per template:

- **siem-auth**: the rule (AUTH-10, VPN-21 or IDP-05) is stated in the intro and exactly one source meets it. Exhibit C
  is an account register, a remote-access register or a user directory. Benign twins: a service account retrying with
  its old password inside a listed change window; the authorized spray test from the listed vendor address. L3:
  an EDR sensor outage during the session (the change may be listed or not); two explanations (stale stored password or
  guessing) settled by the stated complete-calendar assumption. Near-misses: an account with two waves just under the
  threshold that later signs in, a change in progress for the same account from another host, a credential audit with
  more failures but one per account.
- **siem-beacon**: rule NET-20 (count, regularity within 15%, at most 600 s, external destination). Exhibit B is EDR
  network events (process per connection, deduplicated per 20 minutes) or a DNS resolver log (name per address);
  Exhibit C is an egress register by address or by name, sometimes second rather than last. Near-misses: approved
  telemetry over the maximum gap, a regular flow one or two sessions short, a lookalike of the telemetry name, a sensor
  upgrade listed for another host. Benign: the telemetry agent from a listed host. L3: an EDR outage around the
  upload; an agent on an unlisted host settled by the complete-register assumption, with the upload outside the
  backup window.
- **siem-dns**: rule DNS-30 (count, first label of 30 or more characters, one parent domain, 10 minutes). Exhibit B is
  Sysmon DNS events (process) or a DHCP lease log (which host held the address); Exhibit C is a register of services
  that send long or hashed names. Near-misses: reputation lookups below the count, telemetry with short hashed labels,
  long labels spread over more than 10 minutes, a lookalike of the reputation domain, an address reassigned between
  hosts. Benign: a burst of reputation lookups from a listed client. L3: a DHCP log rotation gap during the queries,
  where the last lease either still covers them or expired inside the gap (who held the address is then unknown).

Tests rewritten for the new design (none loosened):

- `tests/pbq-templates.test.ts`, "correct option position and length are not predictable": positions are now grouped
  by task id and option count. A task that shows 4 options at L1 and 6 at L3 made the old per-id array produce NaN;
  each group keeps the same threshold (1/n + 10 points + 3 standard deviations).
- `tests/pbq-audit2.test.ts` E-8 and E-9: the siem-beacon host task and the siem-dns host task no longer exist. E-8
  now checks every option of the beacon source task has sessions in Exhibit A and that each kind of traffic an
  explanation names (NTP, monitoring, browsing) is there for that address. E-9 now checks every option of the DNS who
  task appears in the exhibits, and any address or query domain an explanation claims is shown.
- Context-evidence allowlist (`audit/evidence.ts`): the siem-auth, siem-beacon and siem-dns entries were removed (the
  tasks they exempted are gone or now cite their evidence), which makes the check stricter.

New dev tool: `npx tsx scripts/pbq-check.ts <template-id> --seeds 40` prints, per level, the guard, structure,
ablation and benign-tell findings, blind scores per task and trick, log size, signal and benign count.

Checks after SIEM: typecheck clean; `PBQ_SEEDS=50 npm run test:pbq` 713 pass, 0 fail; mutation (`--seeds 10`)
load-bearing 1987/1997 (99.5%), every kind at or above 95%; `npm run audit:pbq` 4650 PBQs, 0 findings.
`npm test` 2717 tests, 2713 pass, 0 fail, 4 todo (a siem-auth L3 seed with too few account distractors, found at the
default 300 seeds, was fixed by widening the account pool). `npm run build` OK: PbqPage 69.6 KB gzip (66.7 KB after
phase 1; the triage rules, tells audit and debrief outcome line add about 3 KB; the templates load per topic).

## Difficulty review 3, phases 2 and 3: the recon topic and the L2/L3 log terminal (3 December 2026)

UI (after SIEM): the exhibit viewer was checked with Playwright at 412x915 and 1280x800 with a 71-row table and an
8-exhibit mixed chain (`docs/pbq-ui-verification.md`, review 3 section). At L2 and L3 the run view now offers a
collapsed "Terminal over the log exhibits" panel: the existing simulated, read-only terminal over every log, table and
terminal exhibit (no new command, nothing runs on a real system). PbqPage 69.8 KB gzip.

All three recon templates opt in to review 3 (`review3: true`):

- **recon-nmap** (v8): an Nmap scan (normal output or CSV; at L3 a second grepable run as a terminal exhibit) against a
  CMDB baseline (reference, with a retired host) and change records (only an Implemented change dated on or before the
  scan approves a service; rejected, scheduled, late and other-host changes are near-misses). Benign twin (every open
  service approved); L3 gap: a host in the baseline that the scan did not reach.
- **recon-scan** (v7): the scan rule is stated in the intro (one source, 6 or 8 distinct destination and port pairs in
  60 s). Exhibits: firewall kernel log (with IDS lines at L3), a capture of the accepted probe, and the register of
  approved scanning and monitoring sources (with a retired scanner and an external vendor as decoys). Kinds: an
  undocumented scanner; the listed scanner outside its window or targets (BN-5); benign, the listed scanner inside both
  (BN-1); L3 gap, rsyslog lost messages during the scan (AN-1). Near-misses: the backup server one agent short of the
  rule, a busy workstation with more lines than the scanner but few distinct pairs. The `source`, `benign` (multi) and
  `respond` tasks were replaced by `scope`, `next` and a `class` dropdown; `src` and `shape` are L1/L2 only, so every
  L3 draw keeps three correlation and two reference tasks.
- **recon-surface** (v8): Exhibit A is a chronological CT and passive DNS history (several rows per name), Exhibit C a
  current DNS check, and the asset inventory is the reference (with internal-only decoy names). Kinds: a live CNAME
  to a missing provider resource plus a shadow name that is an inventoried name with a suffix; benign, the only dead
  CNAME was removed under a change record and every live name is listed (BN-1); L3 gap, the check timed out for one
  vendor CNAME (AN-1, AN-2). The `shadow` and `thirdparty` multi tasks became single tasks with a "None of these names"
  option and a five-way `class` dropdown; `fix` became `next` (delete the record, or close on the change record).

Test rewritten (not loosened): `tests/pbq-audit2.test.ts` E-3 (recon-nmap db task) now builds the segment and checks
its db task at L1 and L2, where the task exists; it still asserts that every distractor host with a database port
says so in its explanation and that at least one such case is checked.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| recon-nmap | 36% | 27% | 26% | 47.0 | 66.2 | 11% | 20/150 |
| recon-scan | 35% | 26% | 26% | 42.6 | 64.8 | 10% | 20/150 |
| recon-surface | 37% | 28% | 28% | 41.6 | 62.8 | 10% | 31/200 |

Checks after recon: typecheck clean; `PBQ_SEEDS=60 npm run test:pbq` 713 pass, 0 fail; mutation (`--seeds 10`)
load-bearing 1982/1992 (99.5%), every kind at or above 95%; `npm run audit:pbq` 4650 PBQs, 0 findings.

## Review 3, Step B: windows (and fixes from the deep audit)

- **win-proc** (v6): Exhibit A is an EDR process snapshot padded with svchost groups, WmiPrvSE and admin tools;
  Exhibit C the EDR alert and event log; the reference is the process-launch runbook (procdump only for w3wp inside a
  change window; SCCM, backup and Defender standing entries; PsExec retired as a decoy; at L2+ a sqlservr row for
  another server). Kinds: masquerade, credential dump or web shell; scope (procdump against lsass, outside the runbook's
  target, BN-5); benign, only documented tools (BN-1); L3 gap, the sensor dropped events so a process has a dead PPID
  and no ProcessCreate (AN-1). Tasks: verdict and technique (with "None of them"), gap, parents (not in the gap kind),
  a five-way class dropdown (including the retired entry), next, impact.
- **win-service** (v9): service inventory, a Windows events table (4697, 7036, 4624, 4672; the user's own late type 3
  logon in every kind) and the change register as the reference (a rejected change and an approved change for another
  server as near-misses). L3 gap: the Security log rolled over between the install and the start, so the installer
  is unknown from Exhibit B alone. New services are those with a 4697, or non-Microsoft-signed services whose display
  name is in a 7036 running event.
- **win-ps** (v5): Exhibit A is a SIEM table of Windows events, Exhibit C the web proxy log, and the reference the
  register of approved admin activity (the Intune script that runs encoded PowerShell as SYSTEM from the approved
  repository and creates a documented task, SCCM, backups, the service desk's ticketed new starter, a retired remote
  support tool). Kinds: plain (Word starts hidden encoded PowerShell, persistence, an unticketed admin account, a
  service on a server); benign, the only encoded PowerShell is the Intune script (BN-1); L3 gap, script block and
  Sysmon DNS logging are servers-only, so only the proxy log shows the download (AN-2). The `persist` (multi), `order`
  and `respond` tasks were replaced by `account`, a `class` dropdown and `next`; every task now has a "None" or
  "No lateral movement" option so benign and malicious PBQs have the same shape. In a Mixed chain the segment is plain
  and leaves out the proxy log, so three-segment chains stay within 8 exhibits; the 4104 and Sysmon DNS events carry
  the IOC there. Time normalization is no longer a win-ps concept (siem-auth and ir-p0 still cover it).
- Deep audit fixes: siem-auth's solver matched addresses as substrings (192.0.2.1 inside 192.0.2.199), which broke
  the scope key in some Mixed chains; it now matches whole addresses. siem-dns (v9) could draw two ordinary queries
  from the same process and lose an option; recon-nmap (v9) could draw the same change ID twice.

Tests rewritten (not loosened):
- `tests/pbq-audit2.test.ts` E-13 checked the old win-service order task. It now checks the class task: a row keyed
  covered must have an approved change for that host, a row keyed as a finding must have none, and "names another
  server" requires a change for a different server.
- `shared/pbq/audit/evidence.ts`: the `'win-service': ['order']` context-evidence allowance was removed (stricter).

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| win-proc | 37% | 30% | 29% | 41.7 | 65.3 | 11% | 20/150 |
| win-service | 38% | 27% | 28% | 41.7 | 64.4 | 10% | 20/150 |
| win-ps | 35% | 24% | 24% | 41.7 | 65.9 | 10% | 20/150 |

Checks after windows: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; every valid chain containing
win-ps checked over seeds 1-80 at all levels, clean; mutation (`--seeds 10`) load-bearing 1984/1994 (99.5%; misses in
vuln-cvss, fw-rules and web-remed predate this work); `npm run audit:pbq` 4650 PBQs, 0 findings.

## Review 3, Step B: vuln

- **vuln-triage** (v6): Exhibit A is the scanner export with Info rows and a Severity column (59-71 rows at L3);
  Exhibit C is the credentialed re-check (VULNERABLE, NOT VULNERABLE, NOT CHECKED) followed by the remediation policy;
  the reference is the CMDB (decommissioned hosts and hosts that are not in the scan as decoys). The alert headline is
  a banner finding, exploited and internet-facing, and is never the top of the queue. Kinds: plain (confirmed:
  emergency change); benign (the headline is a false positive, BN-1); L3 gap (the re-check could not log in to the
  headline host, so the stated policy says to treat it as vulnerable, AN-3). Tasks: verdict, gap, first, rank, fp
  (excluding the headline), cvss, interim (six options with distinct reasons) and a four-row plan dropdown.
- **vuln-cred** (v8): unauthenticated scan with info rows and per-host OS identification, the installed packages
  (with a login-failed row in the gap kind), and the Ubuntu notices as the reference (22.04 rows, 20.04 decoys at
  L2+, notices for packages that are not installed). Kinds: plain (one real finding on the disputed host); benign
  (both are backports); L3 gap (a fourth host whose credentialed login failed). Every task has six options at L3.
- **vuln-cvss** (v5): Exhibit A is the advisory; Exhibit B a scanner export with a Host column (filler rows are never
  remote-unauthenticated, scope changed or local, and the advisory's product appears in two or three rows); the
  reference is the scoring policy (v3.1 bands Low to Critical, a None row "Not tracked", and legacy v2 rows as
  decoys). Kinds: plain (the headline is AV:N/PR:N/UI:N); benign (one metric differs, so the alert is wrong); L3 gap
  (the vector was not exported and the score fits vectors with and without that access, AN-1).
- **vuln-controls** (v5): Exhibit A is now a report (the controls list), Exhibit B the risk register (73 rows at L3),
  the reference the exception register from the GRC tool (with OPS-register decoys and an export note that
  exceptions approved before the cutoff are archived), Exhibit D the open finding. Audit flags one acceptance. Kinds:
  plain (its exception expired, was rejected or is pending: the flag holds, RR-3); benign (approved and current: the
  flag is a false positive); L3 gap (decided before the export's cutoff, so the exception is archived and the answer
  is to request it, AN-1). New tasks: `verdict`, `gap`, a `risk` dropdown whose acceptances are judged against the
  reference, `accepts` (valid acceptances with near-misses that cite lapsed exceptions) and `renew` (the one approved
  exception that lapses before the next review). The L1 detection-gap task is now `detect`.
- New rule **RR-3** (`shared/pbq/rules/controls.ts`, `docs/pbq-rules.md`): an acceptance counts only while its
  exception is approved and unexpired.
- Vuln segments in a Mixed chain are always plain (a benign or gap segment cannot hand on a compromised host).
- `shared/pbq/audit/evidence.ts`: short function words ("to", "is", "of", "in", …) no longer count as a shared
  token between a cited line and its task (stricter; the mutation report showed moved evidence lines passing on
  "to"). This exposed one weak citation in web-remed (the reason said "WAF", the cited line "web application
  firewall"); the reason now uses the cited wording.

Tests rewritten (not loosened):
- `tests/pbq-audit2.test.ts` E-5 and E-11 looked up the detection task by id `gap`; that id is now the
  archived-exception task, so both look up `detect`. The assertions are unchanged.
- `tests/pbq-audit2.test.ts` E-12 read the policy from `artifacts[2]`; vuln-triage now has a reference exhibit, so the
  test finds the exhibit that states "Rank by …". The assertions are unchanged.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| vuln-triage | 38% | 32% | 28% | 42.5 | 66.8 | 9% | 21/150 |
| vuln-cred | 39% | 30% | 24% | 41.7 | 69.1 | 9% | 20/150 |
| vuln-cvss | 34% | 30% | 25% | 44.6 | 66.2 | 10% | 20/150 |
| vuln-controls | 29% | 27% | 27% | 41.7 | 67.7 | 12% | 20/150 |

Checks after vuln: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-300 (vuln-triage,
vuln-cred, vuln-cvss) and 1-500 (vuln-controls) clean; mutation (`--seeds 10`) load-bearing 1960/1967 (99.6%; the
remaining misses are evidence moves in vuln-cvss (`group`, `advdead`: the moved-to line shares "fixed"), fw-rules and
web-remed); `npm run audit:pbq` 4650 PBQs, 0 findings.

## Review 3, Step B: intel

- **intel-attack** (v8): Exhibit A is now a SIEM event log for the incident window (exam-sized, padded with routine
  events), with look-alikes that the reference approves: the vulnerability scanner's port sweep, an updater's
  scheduled task, admin RDP from the jump host, OneDrive sync. The reference is the SOC register: the red-team
  exercise (source, C2, window, scope), an older exercise as a decoy, the exercise stop rule and the approved routine
  activity. The feed (B) and local sightings (C) are larger, and the feed's actionable hits are unrelated to the
  incident. Kinds: plain (not the exercise: the window had ended, a different C2 was registered, or the harmful step
  is on a server the exercise excludes, BN-5); benign (everything matches the exercise, BN-1, so nothing is contained,
  BN-4); L3 gap (the register says the white cell holds the source and C2; the stop rule decides, AN-3). New tasks
  `verdict` and `gap`; the tactic and technique tasks gain a "routine activity approved in the register" choice, and
  the Diamond task has more rows than vertices. The kill chain task is L1-L2 only.
- **intel-feed** (v8): the proxy log is exam-sized (merged with DNS at L3, with a 40-minute forwarding outage); the
  reference is the intel team's register: the business allow-list (a partner domain that the feed lists), the
  analysis sandbox SBX-01 that contacts feed indicators by design (and a retired one), and the sharing contacts.
  Kinds: plain (a workstation reached an actionable indicator); benign (only the sandbox did, BN-1); L3 gap (a
  workstation resolved the domain during the outage, so the connection is unknown, AN-1; the firewall fills it,
  AN-2). The TLP task became `share` (which contacts may receive the report), a new `watch` task (L3) covers shared
  and allow-listed indicators, and the type and source dropdowns have more rows than choices. TLP:CLEAR is no longer
  drawn (every contact would be allowed).
- **intel-actor** (v7): the analytics table no longer carries an "approval or context" column; the approvals moved to
  the reference (HR and IT access register: HQ-only leavers with a note about branch staff, approved transfers, one
  expired, registered USB devices, the DLP upgrade day, quarter-end, the review cycle, backups, on-call). The table
  is exam-sized with routine rows. Headline: the top-ranked user's 12 GB design-file download. Kinds: plain (they
  resigned and nothing current covers it); benign (an approved transfer covers it, BN-1); L3 gap (branch staff, not
  in the leavers register, AN-1; branch HR fills it, AN-2). New tasks `verdict`, `gap`, `covers`; one actor type
  repeats so the actor dropdown has more rows than answers; motive is L1 only, hunt L2, detect L3 (six options).

Tests rewritten (not loosened):
- `tests/pbq-audit2.test.ts` E-14 read the tiers from `artifacts[2]` and the summaries from `artifacts[0]`; it now
  finds both by content. The assertions are unchanged.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| intel-attack | 35% | 27% | 24% | 40.8 | 64.8 | 12% | 20/150 |
| intel-feed | 33% | 31% | 27% | 40.7 | 62.5 | 9% | 20/150 |
| intel-actor | 32% | 29% | 26% | 38.8 | 57.8 | 8% | 20/150 |

Checks after intel: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-500/600 clean;
every valid chain containing intel-attack checked over seeds 1-40 at all levels, clean; mutation (`--seeds 10`)
load-bearing 2003/2010 (99.7%); `npm run audit:pbq` 4650 PBQs, 0 findings.

## Review 3, Step B: ir

- **ir-p0** (v9): Exhibit A is an exam-sized EDR timeline (routine scans, signature updates, USB, the approved
  scanner's port scans, PsExec under the change ticket, file-server SMB, agent heartbeat churn) across 9-13
  workstations. New reference (C): the asset and change register, with each workstation's site and clock offset, the
  approved jump host SRV-ADM-01 and the updater it installs, the scanner, the rollout change, the file server, the
  firewall flow log and the evidence custodians. Look-alikes: the approved rollout (an admin logon from the jump host
  with a service install, then 60-second check-ins to the approved updater) and a macro blocked by policy. From L2 the
  attachment was forwarded, so two hosts ran it and lateral logons come from either; Patient Zero is the earlier in
  UTC. At L3 the timeline shows each host's local clock without a zone (offsets only in the register), and Patient
  Zero's site is east of the forwarded host's, so the raw readings put the wrong host first: time normalization is
  kept and now needs the reference. Kinds (anchor `verdict`: the SOC put a host on the isolation list): plain (a
  lateral host, reached from an infected workstation and calling the C2, BN-5); benign (a host that only took the
  approved rollout, BN-1/BN-3); L3 gap (an SMB session from Patient Zero, then the agent's heartbeat is lost and never
  restored: unknown, AN-1; the firewall flow log fills it, AN-2). New tasks `verdict`, `gap`, `scope` (which hosts to
  isolate; same shape in every kind). Containment has 4-6 options (monitoring and removing the service first added),
  custody has 4-6 entries with a fourth break (a transfer to someone who is not an authorized custodian), phases has
  more rows than phases. Custody items are now case ids, not host names, and custody times are whole minutes.
- **ir-cloud** (v10): the sign-in log is exam-sized (6-10 users across four offices) with a blocked password spray
  from far away and a mistyped MFA prompt at an office as near-misses of the push-fatigue takeover. Exhibit B is the
  tenant-wide audit log (other users register phones, consent to approved apps, add internal rules). The reference is
  the identity register: egress points, offices, users, approved trips and how far the travel export runs, approved
  apps. Anchor `verdict`: the identity provider flagged one user for impossible travel. Plain (that user is the
  takeover); benign (the flagged user is a VPN, proxy or approved-travel look-alike, BN-1/BN-3); L3 gap (a Tokyo
  sign-in with the home sync client, but travel approvals are loaded only through a date before the event: unknown,
  AN-1; confirm with the travel desk, out of band, AN-2). The `account` task is gone (the verdict covers it); new
  `goal` (payment fraud from the mailbox searches). Eradicate options describe each change in the analyst's words
  (no option quotes a log line), and consent to an approved app is a decoy that needs the reference. Control has 4-6
  options and cites the register's egress points.
- **ir-metrics** (v7): the tracker holds a quarter's tickets (16-20, 34-42 or 54-62): real incidents in the period,
  incidents detected in the previous quarter, false positives, duplicates and exercises. First malicious activity
  moved to a separate exhibit (forensic findings, UTC), so time to detect and dwell need both. The reference is the
  metrics policy: reporting period, exclusions, definitions, targets by severity, the regulator deadline, the SOC
  tracker clock (at L3 local time with the offset only there) and the EDR isolation history. Anchor `verdict`: the
  dashboard flagged an incident as missing its containment target. Plain (it missed, from detection); benign (it met
  the target from detection; the dashboard counted from first activity, BN-1); L3 gap (no containment time recorded,
  and detection to resolution is longer than the target: unknown, AN-1; the EDR isolation history fills it, AN-2). The
  `sla` task is gone (the verdict covers it); new `notify` (the regulator deadline in the tracker's clock). The
  stakeholder dropdown has six rows for four choices.

No test was rewritten for ir: `tests/pbq-audit2.test.ts` E-1 (ir-cloud's benign task) passes unchanged with the new
option texts (every wrong option names a location the other exhibits do not explain).

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| ir-p0 | 34% | 28% | 24% | 42.2 | 66.2 | 11% | 20/150 |
| ir-cloud | 35% | 28% | 25% | 42.1 | 63.4 | 9% | 20/150 |
| ir-metrics | 33% | 29% | 25% | 38.0 | 58.0 | 11% | 20/150 |

Checks after ir: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-500 clean for all
three; every valid chain containing ir-p0 checked over seeds 1-40 at all levels, clean; mutation (`--seeds 10`)
load-bearing 2007/2014 (99.7%, no ir misses); `npm run audit:pbq` 4650 PBQs, 0 findings.

## Review 3, Step B: firewall

- **fw-rules** (v6): the traffic log is exam-sized (18-23, 42-48 or 64-72 lines) with staff browsing, the uptime
  monitors' checks, web-to-app and app-to-SQL calls, backups, mail submission, jump-host sessions, the approved
  scanners' probes and the support vendor's RDP. Two rules were added to the table (45: backup to the DB zone on 445;
  55: staff to the mail relay on 587). New reference (D): the security register, with the two approved scanners, the
  scanner vendor's range whose new address list has not arrived, the vendor contact (out of band), the support
  vendor, two monitoring services, the change record for the variant and the edge NetFlow source. Anchor `verdict`:
  the IDS raised a port-scan alert against the DMZ web server. Plain (an address on no list, outside the vendor range:
  hostile recon, BN-3); benign (an approved scanner, BN-1/BN-3); L3 gap (an address inside the vendor range but not on
  its list: unknown, AN-1; confirm with the vendor's contract contact, AN-2). New `approved` task (which external
  addresses the register lists; the flagged address is always excluded so the shape never depends on the kind). Culprit
  has 4-6 rules, fix and containment have 6 simulated edits (each wrong edit has its own explanation), the rule
  dropdown has more rows than distinct rules. The culprit flow's source and destination are kept out of the noise, so
  its cited line is the only one carrying them.
- **fw-egress** (v6): the session log is exam-sized and merges two firewalls. The egress policy now names sources by
  role, and the new reference (D, asset register) maps roles to addresses (two mail relays, a decommissioned relay, the
  resolver and a lab resolver, the time server, the backup server and its provider endpoint), states each firewall's
  clock and says hosts built since its last sync are missing. Anchor `verdict`: the outbound anomaly rule flagged a
  host for SMTP to outside servers. Plain (a staff workstation: a spam bot); benign (the registered secondary relay,
  BN-1/BN-3); L3 gap (a server-subnet host missing from a register that admits it is behind: unknown, AN-1; the server
  owners' build records settle it, AN-2). The `spam` task is gone (the verdict covers it). New `first` at L3: fw-dc
  logs in site local time with no zone, so the raw readings put the wrong session first (time normalization, needs the
  reference). Violations exclude the flagged host and use permitted look-alikes from the same hosts (a violator's own
  web browsing, the resolver's DNS). The permitted-items task now needs the register (addresses to roles) and has six
  options, including services the right hosts never used. Culprit, fix and the DNS question have 4-6 options.
- **fw-segment** (v7): the observed-flows table is exam-sized and names its collector (core firewall, Wi-Fi
  controller). New reference (D, exception register): the jump host and monitoring server, exception EXC-2201 (the
  reporting server may query the database tier, in force), EXC-2207 (a finance PC; its status is the variant), an
  expired guest-printer exception, both collectors' clocks and a note that the flow export only records inter-zone
  traffic. Anchor `verdict`: a detection flagged a staff PC connecting to the SQL servers. Plain (no exception:
  escalate); benign (EXC-2207 in force all week, BN-1/BN-3); L3 gap (EXC-2207 lapsed, the renewal request is recorded
  but no decision: unknown, AN-1; ask the change board, AN-2). New `first` at L3 (Wi-Fi controller in office local
  time). Violations now apply the exceptions (the reporting server's flows are a decoy) and exclude the flagged PC.
  Exhibit A's zone rows are shuffled, so a zone's position no longer gives the placement away. Admin and east-west
  have 4-6 options; the east-west key cites the register's note on what the flow export cannot see.

Rewritten test: `tests/pbq-audit2.test.ts` E-4 (fw-segment's place task) assumed `place` is always in the PBQ. Since
v7 it is a sampled task, so the test now checks every PBQ that shows it; the assertions (no "reachable only from the
app tier", Management named when the database tier is keyed, keyed more than 20 times) are unchanged.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| fw-rules | 44% | 29% | 25% | 44.9 | 67.9 | 13% | 20/150 |
| fw-egress | 30% | 22% | 21% | 43.3 | 68.3 | 11% | 20/150 |
| fw-segment | 32% | 29% | 24% | 43.7 | 70.7 | 10% | 20/150 |

Checks after firewall: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-500 clean for
all three; every valid chain containing fw-rules checked over seeds 1-25, clean; mutation (`--seeds 10`) load-bearing
2063/2074 (99.5%); `npm run audit:pbq` 4650 PBQs, 0 findings. Miss: fw-rules `culprit` evidence can still be moved to
another log line undetected (5 cases). The cause is port tokens (443, 1433, 3389) in the rule labels and explanations,
which match most log lines; this miss was there before v6.

## Review 3, Step B: malware

- **malware-sandbox** (v5): the DNS resolver log is exam-sized and records each answer, and the resolver sinkholed the
  C2 domain partway through the window. New reference (C, SOC register): the analysis VM, the threat-intel platform
  that resolves every new IOC, the two connectivity-check services, the DNS sinkhole (when it started answering, and
  with what), EDR and the resolver log. Anchor `verdict`: DNS monitoring flagged a host for lookups of the C2 domain.
  Plain (a workstation that got the live C2 address several times: escalate, IR-4); benign (the threat-intel platform,
  BN-1/BN-3); L3 gap (one lookup after the sinkhole, answered by it: unknown, AN-1; sweep the host with EDR for the
  sandbox's host IOCs, AN-2). The hunt excludes the flagged host and includes the analysis VM and a look-alike mirror
  domain as near misses. Type, persistence, key connection and response have 4-6 options (worm and rootkit added to
  the types; the connectivity-check lookup replaces the old DNS-only persistence distractor); the IOC task now needs
  the register (the sinkhole and the analysis VM are our own addresses, the connectivity checks are never blocked).
- **mal-ransom** (v8): the SMB audit log is exam-sized, with two busy clients whose ordinary reads and writes keep
  mention counts from pointing at the encrypting client; the archive job, the approved migration and (L3) the
  antivirus scan run earlier than the encryption, so the earliest rename is a near miss. New exhibit C (the
  mass-file-change alert queue, alerts MFC-x) and new reference D (FS01 operations register: the archive and antivirus
  service accounts, the migration change, the Legal share's audit gap, the offline backups and the EDR clock). Anchor
  `verdict`: how to handle one MFC alert. Plain (the encrypting client); benign (the approved migration, BN-1/BN-3);
  L3 gap (the Legal share, counted from volume statistics because it is not audited: unknown, AN-1; list the share and
  check its file extensions, AN-2). Decoys are fixed by level (L1 migration, L2 + archive, L3 + antivirus). Source,
  account, first, VSS and benign have 4-6 options.
- **mal-static** (v6): Exhibit A is now an exam-sized mail-gateway attachment log (time, gateway, sender, recipient,
  file, SHA-256 prefix, first 8 bytes) instead of a four-row header table. It holds one multi-attachment message with
  the disguised executable, renamed copies of the sample to other mailboxes (from two senders at L2+), approved
  installers from the software-distribution sender, a supplier file with the same name as a copy (L2+), an ordinary
  image from the campaign sender (L3) and supplier mail. At L3 the branch gateway logs first bytes base64-encoded.
  New reference (C, SOC register): both gateways, the distribution sender with its approved hash prefixes, a supplier,
  the analysis VM, quarantine, EDR file search, the connectivity check and the public-scanner policy. Anchor `verdict`:
  the gateway held an attachment for one mailbox. Plain (the sample's hash under another name: escalate, IR-4); benign
  (an approved installer from the registered sender, BN-1/BN-3); L3 gap (the scan timed out, so no hash or bytes:
  unknown, AN-1; hash the quarantined copy, AN-2). New `hunt` (which mailboxes received the sample, by hash; the
  flagged mailbox is excluded), the old identifier question is now `ident` (needs the register's EDR entry), and
  `dynamic` needs the register's analysis VM and scanner policy. The IOC task needs the register for the connectivity
  check. Packed, ident and dynamic have 4-6 options. At L3 the capability task is not offered, so every sample of
  tasks keeps two register citations. The disguised-file prompt names the message by its attachment count, and the
  explanations write magic numbers as 0x4D5A, so the cited row is the only one that matches the task.

Other changes in this step:

- `shared/pbq/generate.ts`: mixed chains pick tasks so that at most `MAX_MIXED_ARTIFACTS` (8, letters A-H) exhibits
  are shown. The chain malware-sandbox + fw-rules + siem-beacon needed nine before.
- **siem-beacon** (v9): both process tasks list the register in `exhibitRefs`, because their options can quote it; in
  a chain that left the register out, an option named an exhibit that was not shown.
- mal-ransom's gap explanations say "FS01's log" instead of "the audit log": "audit" also appears on the alert rows
  counted from the SMB audit, so a moved evidence reference went unnoticed.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| malware-sandbox | 34% | 24% | 20% | 43.4 | 68.0 | 6% | 20/150 |
| mal-ransom | 53% | 26% | 24% | 45.0 | 67.9 | 10% | 20/150 |
| mal-static | 34% | 28% | 25% | 44.5 | 67.7 | 6% | 20/150 |

Checks after malware: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-500 clean for
all three; every valid chain containing malware-sandbox or siem-beacon checked over seeds 1-15, clean; mutation
(`--seeds 10`) load-bearing 2102/2113 (99.5%), no malware misses; `npm run audit:pbq` 4650 PBQs, 0 findings. L1
mal-ransom blind is 53%: the source and account tasks are answered by mention frequency at L1, which has no blind
limit (L2 and L3 are within it).

## Review 3, Step B: phishing

- **phish-attach** (v7): Exhibit A is an exam-sized gateway message trace (time, sender, recipient, subject,
  attachment, relay, gateway rule). Most of it is ordinary mail that no rule flags, and every attachment has its own
  base name. Exhibit B is now the sandbox's report on every flagged attachment. The exception table became the
  reference (C, mail security register): the three exceptions with their conditions, a retired payroll exception, both
  relays' clocks, the sandbox (stored copies can be re-submitted), the isolated analysis VM and the public-scanner
  policy. Anchor `verdict`: a user reported the flagged attachment they received. Plain (risky content and no
  exception, IR-4, or an approved sender's attachment outside its exception: a claims archive with the password in the
  body, an unsigned macro from finance, BN-5); benign (sender and content both match an exception, BN-1/BN-3); L3 gap
  (the sandbox queue timed out and the message was delivered: unknown, AN-1; re-submit the stored copy, AN-2). The
  malicious and technique tasks have one technique twice, so the dropdown has more rows than answers; from L2 an
  encrypted archive with its password in the body comes from the approved partner. New `first` at L3: the cloud relay
  logs unzoned local time, so the raw stamps put a near miss first. The solver now treats any encrypted archive or
  macro as risky unless the register's exception covers sender and content, so the malicious task needs the register.
  Evade, control and inspect have 4-6 options; evade and inspect cite the register. At L3 the control and inspect
  tasks are not offered, so every sample keeps two tasks that need two exhibits.
- **phish-url** (v9): new Exhibit B, an exam-sized web proxy log: who loaded which link's page, one request blocked by
  the proxy (403, L2+), approved vendor links opened, a visit to the partner site that is not the redirect, and
  ordinary browsing. The approved-domain table became the reference (C, web security register): company, vendors and
  partner, the shortener (not approved), the proxy, the proxy log (at L3 its export paused for maintenance), EDR, the
  URL sandbox and the public-scanner policy. Anchor `verdict`: the proxy raised an alert on one user's request. Plain
  (a look-alike page followed by a form post, IR-4); benign (an approved vendor host, BN-1/BN-3); L3 gap (a short link
  followed just before the export paused: unknown, AN-1; check the workstation's EDR network events, AN-2). New
  `clicked` (which users loaded a page on a malicious domain; the flagged user is excluded, the blocked user is a near
  miss). From L2 two more ordinary links (a company page and the partner's catalogue) are in Exhibit A, so the
  registered-domain dropdown always has more rows than answers; the technique dropdown asks about every link at L1
  and about the malicious links plus three approved ones from L2. Mismatch and handle have 4-6 options. Other users'
  visits avoid the flagged look-alike host, so the flagged rows are the only ones with it.

The E-6 test in `tests/pbq-audit2.test.ts` (claims archives and e-tickets only come from their exception's sender, no
two attachments share a base name) passes unchanged on phish-attach v7.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| phish-attach | 41% | 27% | 25% | 44.4 | 68.0 | 6% | 20/150 |
| phish-url | 30% | 24% | 24% | 47.9 | 70.4 | 12% | 20/150 |

Checks after phishing: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; sweeps over seeds 1-500 clean for
both; mutation (`--seeds 10`) load-bearing 2144/2155 (99.5%), no phishing misses (one phish-url verdict miss found on
the way was fixed: the verdict explanation quoted status 200, which is on most proxy lines); `npm run audit:pbq` 4650
PBQs, 0 findings. phish-attach's malicious task is answered by option length in about half of L2 PBQs (the
double-extension names are long); the L2 average stays within the limit.

## Review 3, Step B: web

- **web-attacks** (v6): Exhibit A is an exam-sized combined log (no longer capped by `LEGACY_LOG_CAP`): the SQL
  injection chain (quote error, WAF block, UNION extraction), XSS and traversal from a second source, a time-based
  blind probe (SLEEP, ordinary size), a source blocked once, a UNION query for the payments table, the test vendor's
  probes, the approved scanner, a customer's apostrophe search and a large but normal PDF download. New Exhibit B is
  the WAF's alert list (time, client, rule, Blocked or Logged; the img-tag XSS matched no rule). The baseline table
  became the reference (C, web team runbook): normal sizes per page, the error and block pages, which WAF rules block,
  the approved scanner, an authorized penetration test with its window, the log sources (at L3 web2 logs local time
  and, for twenty minutes, logged "-" as the size) and the database audit log. Anchor `verdict`: the WAF's SQL
  injection alert for one source. Plain (the UNION query came back about three product pages long, IR-4; from L2
  sometimes the test vendor after its window closed, BN-5); benign (the vendor inside its window, nothing returned,
  BN-1/BN-3); L3 gap (the UNION query was answered by web2 while it logged no sizes: unknown, AN-1; check the database
  audit log, AN-2). The flagged source and the extraction's source are left out of the hostile-sources task, which
  always offers the scanner and, when it is not flagged, the vendor inside its window as near misses. The sqli task
  names lines only (the source address was a cross-task tell), the classify dropdown has five or six rows for four
  categories, and sqli, trav, fix and xss have 4-6 options.
- **web-remed** (v7): Exhibit A is an exam-sized DAST export (ID, severity, finding, path, CVSS, evidence) sorted by
  path, with informational rows; one finding class appears on two paths, so the fix dropdown has more rows than
  answers. Three false-positive shapes now: encoded output, a frame header missing on a path the register calls
  JSON-only, and a traversal whose body is the not-found page the register describes. The application notes are now
  Exhibit B, and the new reference (C, AppSec register) holds the vendor component, the JSON API, the file service's
  not-found page, the WAF, the scanner allow-list, the DAST retest process, the exception policy and decoys (CDN, bug
  bounty). Anchor `verdict`: the scanner's summary leads with one finding: real (plain), a false positive (benign,
  BN-1), or the WAF-blocked probe (L3 gap: unconfirmed, AN-1; the `waf` task, retest with the scanner allow-listed, is
  its second anchor). The WAF row is in every L2 and L3 export. First, falsepos, interim and verify cite the register;
  interim has six options (two of each violation), first offers informational rows as near misses, the OWASP task
  leaves out the cookie and vendor findings (two categories would be defensible). The earlier interim and OWASP
  mutation misses are gone.
- **web-idor** (v6): Exhibit A is an exam-sized access log with three invoice walkers: the enumerating client (signs
  in, fetches its own invoice, walks the next IDs), the flagged client, and a business account working through its
  own bills (always one expected sequence). New Exhibit B is the billing lookup (account, type, where and when it
  signed in, invoices owned, including the owners of every exposed invoice and a business account with no sign-in
  since the export began). The API notes became the reference (C, API register): the access rule, own-list paging,
  business accounts, the health monitor, the crawler, the sign-in export's start, the API audit log, web2's local time
  at L3, and decoys (rate limit, privacy deadline). Anchor `verdict`: the sequential-request rule fired on the flagged
  client. Plain (its personal account owns none of the invoices it got, IR-4); benign (its business account owns all
  of them, BN-1/BN-3); L3 gap (it signed in before the export starts, so its account is unknown: AN-1; check the API
  audit log, AN-2). New `owner` (whose invoice came back on a given line: A and B). `count` (terminal) stays at L1 and
  L2; at L3 it would push the cited share past 15%. Flaw, fix and detect have 4-6 options; the detection is now
  "fetches invoices it does not own", since sequential IDs alone fire on business accounts and paging.
- `LEGACY_LOG_CAP` is removed from `shared/pbq/difficulty.ts`: no template uses it. **Rewritten test**:
  `tests/pbq-core.test.ts` asserted `LEGACY_LOG_CAP[l] <= targets.logLines[1]`. It now asserts that each level's log
  range is well-formed and at most 75 lines, and that each level's range starts above the level below it.
- `combinedLine` (`shared/pbq/engines/log.ts`) accepts a string size, so a log can show "-" for a missing size.
- The E-10 test (`tests/pbq-audit2.test.ts`: the WAF row is never keyed as a false positive, the `waf` task is present
  exactly when the WAF row is, and the WAF row is never offered as the first fix) passes unchanged on web-remed v7.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| web-attacks | 36% | 29% | 25% | 44.5 | 69.0 | 10% | 20/150 |
| web-remed | 33% | 24% | 19% | 42.9 | 67.4 | 12% | 20/150 |
| web-idor | 34% | 25% | 23% | 44.4 | 68.9 | 11% | 20/150 |

Checks after web: typecheck clean; `PBQ_SEEDS=60 npm test` 2713 pass, 0 fail; `pbq-check` over 300 seeds and the
sweep over seeds 1-500 clean for all three; mutation (`--seeds 10`) load-bearing 220/220 for the web templates;
`npm run audit:pbq` 4650 PBQs, 0 findings. (Correction: this entry first said that every template now set `review3`;
phish-headers did not yet. It is done in the entry below.)

## Review 3, Step B: phishing (phish-headers)

phish-headers was missed in the phishing commit; it is brought to review 3 here.

- **phish-headers** (v9): Exhibit A keeps the headers (now with an `X-Originating-IP` written by the sending side) and
  Exhibit B the gateway trace of every recipient, including the flagged one. The proxy log is now Exhibit C at exam
  size: the campaign's clicks and form posts, the gateway's url-scanner prefetches and ordinary browsing, spread so
  that every recipient's name appears about as often as any other's (clickers no longer stand out by count). New
  reference (D, mail and web security register): our MX and mailbox server, the gateway's link scanner, the DMARC
  pilot, the proxy, the proxy log (at L3 its export paused for maintenance), EDR, and decoys (the phishing simulation
  programme, the public-scanner policy). Anchor `verdict`: the click rule flagged a request for one recipient's link
  token. Plain (the page loaded and the form was posted, IR-4); benign (only the gateway's scanner fetched it,
  BN-1/BN-3; about 10% of L2, 20% of L3); L3 gap (the page loaded just before the export paused: unknown, AN-1; check
  the workstation's EDR network events, AN-2). The origin task now offers the X-Originating-IP address and the
  scanner's address as near misses and cites the register for which servers are ours; the DMARC options no longer
  name domains (the From domain is on most lines of every exhibit, so naming it was a frequency and exhibit-order
  tell), and one option names the pilot enforcement from the register. Clicked and reset leave out the flagged
  recipient; at L3 reset also cites the trace. At L3 the classify dropdown is left out (and the ordering in the gap
  variant), so the cited share stays under 15% and every sample keeps three tasks that need two exhibits. In Mixed
  chains the flagged recipient is the core user whose credentials were stolen, and the variant is always plain.

| Template | L1 blind | L2 blind | L3 blind | L2 lines | L3 lines | L3 signal | L3 benign |
|---|---|---|---|---|---|---|---|
| phish-headers | 47% | 31% | 22% | 48.0 | 68.8 | 10% | 31/150 |

Checks: typecheck clean; `pbq-check` over 300 seeds and the sweep over seeds 1-500 clean; every valid chain that
includes phish-headers clean over seeds 1-60; mutation (`--seeds 10`) load-bearing 79/80 (98.8%). The one miss moves the
verdict's evidence onto another user's browsing line at the same hour: the prompt's clock time shares the hour token
with it (the same weakness noted for web-attacks). L1 blind is 47%, mostly the origin task: the true origin address
appears on the most lines (L1 has no blind limit). No test was rewritten. Every template now sets `review3`.


## Review 3: final verification and deep-audit fixes

The first full `npm run audit:pbq:deep` after the intel to web retrofits (the last one had run after vuln) found 147
failing patterns: Mixed chains failing the guard on a few seeds out of 200, and three rare single-template seeds out of
1,000. Fixed:

- **fw-rules** (v7): a drawn scanner address could equal a chain's actor address, so the approved-sources task listed
  the attacker's address twice (seed 114). Scanner addresses are now redrawn when they equal a chain's actor or server
  address.
- **ir-p0** (v10): a drawn host name could equal the chain's host, so the register listed it twice with two clocks and
  the solver disagreed on Patient Zero (seed 116). Such a name is renumbered.
- **intel-attack** (v9): a feed address could equal the chain's actor address, so the priority and Diamond tasks named
  the IOC task's answer (seed 124); feed addresses now avoid the incident's source. Two actionable indicators with the
  same confidence and age gave two identical explanation sentences; each now names its indicator. The L3 log is 68-74
  lines (the cited share reached 15% on two seeds out of 1,000).
- **web-idor** (v7): the L2 log is 45-50 lines (the cited share reached 25% on one seed).
- **Mixed picks** (`leakFreePicks`, `generate.ts`): three-segment chains with phish-headers (four exhibits) sometimes
  had no candidate combination within eight exhibits in the first 400 tried, so the PBQ showed nine. The search now
  covers every combination and then, only when none fits, tries each segment's most compact pick (the tasks that add
  the fewest new exhibits). Seeds that found a pick before keep it.

The fw-rules and ir-p0 changes alter only Mixed chain seeds; both are version-bumped anyway, since a chain seed that
passed before can change. No test was rewritten.

Final checks (after these fixes): typecheck clean; `npm test` 2713 pass, 0 fail; `npm run test:pbq` (300 seeds) 713 pass,
0 fail; `npm run audit:pbq` 4650 PBQs, 0 findings; `npm run audit:pbq:deep` 137,400 PBQs (93,000 single, 44,400 in 74
Mixed chains), no findings; every valid chain clean over seeds 1-200 at all levels; mutation (`--seeds 10`) load-bearing
2180/2188 (99.6%), every kind at or above 95% (evidence 97.4%); `npm run build` PbqPage 204.58 kB (70.08 kB gzip).
Mutation misses still listed (reported, not failing; deep audit, 100 seeds): evidence moves in vuln-cvss (group,
advdead), vuln-controls gap, intel-actor (motive, gap), fw-rules culprit, mal-static, phish-headers, phish-url and
web-attacks verdicts, web-remed (interim, waf), web-idor flaw; one web-attacks line copy; four siem-auth explanation
facts.
