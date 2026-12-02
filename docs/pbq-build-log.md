# PBQ Lab build log

Spec: `docs/pbq-spec.md` (verbatim). This log records progress, decisions and the final report so a later session can resume.

## Status

| Phase | State |
|---|---|
| 0 Inspect repo | done |
| 1 Foundation | done |
| 2 Breadth (1 template per topic) | done |
| 3 Modes and flow | done |
| 4 Depth (2nd/3rd templates) | in progress |
| 5 Hardening and docs | not started |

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
