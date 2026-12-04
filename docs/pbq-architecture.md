# CySA+ PBQ Lab: architecture

The PBQ lab (`/pbq`, Library → **CySA+ PBQ Lab**) generates performance-based practice questions in the browser from
templates and a seed. There is no AI, no API, no Worker route and no network call at runtime: the page, its code and every
topic's templates are static assets. Progress is stored in this browser's `localStorage` only.

> Unofficial practice material, not affiliated with or endorsed by CompTIA. CompTIA and CySA+ are trademarks of CompTIA.
>
> MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use.

## Privacy

Nothing leaves the browser. Seeds come from `crypto.getRandomValues`; generation, scoring and storage are local. Exports
(debrief Markdown, progress JSON, flagged questions) are created with Blob URLs and downloaded by an explicit click. No
personal data is stored: attempts hold codes, scores and per-task results only.

## Layout

```
shared/pbq/                 pure TypeScript, compiled by the app AND worker tsconfigs (no DOM, no Node APIs)
  rng.ts                    mulberry32 + murmur finalizer; splitStreams(seed) -> facts / noise / order / phrase streams
  types.ts                  Artifact, Task (full) / PublicTask (pre-submit), PbqTemplate, GeneratedPbq, CoreFacts
  text.ts                   a/an, plurals, list joining, sentence case, aligned tables
  difficulty.ts             numeric knobs per level (task count, false positives, plausible distractors, mixed format)
  generate.ts               templates + seed + level -> GeneratedPbq (task trimming, mixed-chain assembly)
  guard.ts                  self-check (validate + independent solver) and re-roll for generated seeds only
  validate.ts, safety.ts    schema/quality checks; documentation IPs, reserved domains, giveaway names
  registry.ts, manifest.ts  static import map (one chunk per topic) and the static template manifest
  core.ts                   drawCoreFacts for Mixed chains
  audit/difficulty.ts       review 3: cross-task leaks, blind test-taking heuristics, structure metrics and targets
  audit/ablation.ts         review 3: a task citing the reference exhibit must change when that exhibit is emptied
  audit/tells.ts            review 3: benign PBQs must look like malicious ones before analysis (titles, task list, shapes)
  audit/evidence.ts         every cited line shares something distinctive with its task; quoted values are on cited lines
  scoring.ts, public.ts     partial credit; toPublic() projection
  terminal.ts               simulated terminal: fixed-string grep, head/tail, wc -l, sort, uniq, cut, awk '{print $N}', pipes
  quickRef.ts               Practice-only quick reference (event IDs, CVSS metric values, ATT&CK tactic order)
  storage.ts, progress.ts, run.ts, lists.ts, importExport.ts, storeKeys.ts   persistence (injected key/value store)
  state.ts, run.ts          pure reducers (answers, hints, flags, marks, navigator, mock sequencing)
  select.ts                 template/chain/mock selection, Retry weak
  timeTracker.ts            silent active-time tracker with an injected clock (idle after 3 min, paused when hidden)
  concepts.ts               concept cards
  constants/                vetted Windows event IDs, ATT&CK tactics/techniques, ports
  rules/                    IR and VM rule tables used by judgment tasks (docs/pbq-rules.md)
  engines/                  time, pools, log, net (Nmap), email, cvss, firewall
  templates/<topic>/        topic-<topic>.ts (chunk entry) + one file per template
src/pages/PbqPage.tsx       page shell, error boundary, URL params, leave guards
src/pages/pbq/*             Landing, RunView, ExhibitViewer, TaskCard, Questions, Terminal, QuickRef, Debrief, History, SettingsDialog, useLab
src/lib/pbq/*               browser bindings (localStorage KV, entropy, session), lazy-load with retry, PBQ building
```

## Generation

1. `drawFacts(streams, level, core?)` draws the facts from the **facts** stream only (a test checks that changing the noise
   stream leaves the facts unchanged).
2. `build(facts, streams, level)` writes the exhibits from the facts (noise from the **noise** stream, option order from
   the **order** stream, wording from the **phrase** stream) and builds tasks whose keys come from the same facts.
3. `solve(view)` is the independent solver. It receives `solverView(segment)` (`solverView.ts`): the exhibit text and
   the public task text only, with every option, row and hotspot id replaced by an opaque id (`o1`, `r1` …). No facts,
   keys, explanations, hints, evidence refs, walkthrough or variant label reach it, so it must derive each key from the
   wording, the rule tables (`rules/`, including the wording classifiers `classifyAction` / `classifyInterim`) and the
   engines (CVSS calculator, firewall simulator). Judgment tasks must give exactly one answer.
4. `guard.generateChecked` runs `checkBuilt`: schema validation (`validate.ts`), the shared audit checks (`audit/`:
   time order, cross-exhibit consistency, evidence support, giveaway distractors, answers named in exhibit titles, data
   realism), cross-task leaks (`audit/difficulty.ts`: no task may name another task's answer, checked over every task
   the template built and over the shown tasks of a Mixed chain), the review-3 structure targets for templates that set
   `review3` (`structureProblems`), and the solver, compared with the key of **every** task the template built (a PBQ
   shows a seeded sample of them). The tests call the same function, so the runtime guard is never weaker than the test suite. Freshly generated
   seeds are re-rolled up to 20 times; an entered code or a replay is never re-rolled: it is shown exactly or rejected
   with a clear message. Failures are recorded in `spectrix.pbq.selfcheck.v1`.

Every template sets `review3` (Phases 2 and 3, December 2026). Each builds at least three exhibits, the last a
reference exhibit (`role: 'reference'`: register, inventory, runbook, exception list) with decoy rows; an anchor task
(`verdict`) asks how to handle one alert, and its answer depends on the variant the facts draw: plain (malicious, IR
rules), benign (the reference shows the activity is approved: BN rules; about 10% of L2 and 10-20% of L3) or, at L3,
a collection gap (a log source paused or incomplete: "cannot tell yet", AN-1, plus a `gap` task naming the independent
source that settles it, AN-2). `SegmentMeta.outcome` and `SegmentMeta.messy` record which. Mixed chains always use the
plain variant, so the chain's story holds.

Regression protection: `tests/pbq-golden.test.ts` compares fixed seeds with `tests/golden/*.json` (bump the version and
run `npm run pbq:golden` after an intended change); `tests/pbq-mutation.test.ts` corrupts keys and evidence lines and
checks the guard catches them; `npm run audit:pbq` regenerates the audit reports. See docs/pbq-maintenance.md.

Codes: `templateId@version/seed/level` (single) and `a@1+b@2/seed/level` (mixed). `parseCode` validates strictly.

Mixed chains share hosts, accounts and addresses, so a task in one segment can name the answer to a task in another.
`leakFreePicks` (`generate.ts`) chooses each segment's shown tasks from a fixed, seeded list of candidate picks (the
usual pick first, then picks without the tasks involved in cross-segment leaks, then reseeded picks) and keeps the first
combination with no leak.

Mixed chains: each template declares `provides` / `accepts`; `validChains()` returns chains of 2-3 distinct topics where
each later segment accepts something an earlier one provides. All segments share one `CoreFacts` (org, users, hosts, IPs,
C2 domain, base time), so the same names appear across exhibits. Each task keeps its own topic tag. Mixed PBQs keep the
first tasks of each segment (task budget per level) and may show up to 8 exhibits (A-H).

## UI and key hygiene

Components render `PublicTask` (no key, hints, explanations or evidence) until submit. Hints are read from the full task
only when the user deliberately asks for one (Practice only, each costs 10% of the task). Option ids never appear in the
markup before submit (ordering items use index-based DOM ids). All generated and user text is rendered as React text
nodes; there is no `dangerouslySetInnerHTML`, `innerHTML` or `eval` (tests scan for these).

Tailwind classes are static literals or static class maps (font size steps, tones); a test scans for dynamically built
class names.

## Persistence (all keys `spectrix.pbq.*`, versioned `{ v, data }`, try/catch with an in-memory fallback)

| Key | Contents |
|---|---|
| `progress.v1` | attempt summaries (unique id, mockId, code, level, mode, isReplay, per-task results and confidence, elapsed), capped at 200 |
| `aggregates.v1` | per-topic and per-domain counts, sums and last 20 scores (non-replay only), survives the attempt cap |
| `concepts.v1` | concept weights (miss +1 up to 5, correct ×0.5, 0 below 0.1; weak at ≥ 1) |
| `draft.v1` | single resume slot (the whole run: answers, marks, scratchpad, flags, hints, active task, time), 24 h expiry, version-checked |
| `recent.v1` | recent fingerprints used to re-roll repeats of generated seeds |
| `flags.v1` | "Report a bad question" entries |
| `selfcheck.v1` | self-check failures |
| `settings.v1` | font size, wrap, line numbers, shortcuts, default mode and level, first-run flags |

Writes are read-modify-write at save time; the page listens to the `storage` event. A quota error trims the oldest
attempts and retries, and the debrief says once that data was trimmed. "Clear all PBQ data" (History) removes every
`spectrix.pbq.*` key. The session (covered topics, count for the every-third-PBQ check-in) lives in `sessionStorage`.

## Question types

single, multi, dropdown, order, match, hotspot and terminal. Ordering uses Up/Down buttons, Alt+Arrow keys and pointer
drag on a handle (pointer capture, so it works with mouse, pen and touch; the HTML5 drag-and-drop API is not used).
Terminal tasks show a small shell over the task's exhibits (`exhibit_a.txt`, ...): commands are parsed by
`shared/pbq/terminal.ts`, nothing is evaluated, `grep` matches fixed text (no user-supplied regular expressions), input,
pipeline length and output are capped, and the typed answer is compared after trimming, lower-casing and collapsing
spaces. The terminal is hidden after submit. The Practice-only quick reference opens from the PBQ header.

## Adding a template

1. Create `shared/pbq/templates/<topic>/<name>.ts` exporting a `PbqTemplate`: `drawFacts` (facts stream only),
   `build` (≥ 6 priority-ordered tasks, using the helpers in `templates/helpers.ts`), and `solve` (parse the exhibit text).
   Use only constants from `shared/pbq/constants/` and safe data (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC1918,
   2001:db8::/32, `.test` / `.example` / `.invalid` / example.com/.net/.org).
2. Judgment tasks: derive the key from `rules/*.ts` and cite the rule ids; every distractor must violate a rule.
   For a typed answer worked out with the simulated terminal, use `terminalTask` (key `{ text }`, an `answerHint` such as
   "a number", and a hint that shows a working pipeline); the solver must produce the same text from the exhibit.
3. Give at least 4 intros and 3 contexts (phrase stream) and 2+ structural variants; honour `DIFFICULTY[level]`
   (false-positive range, plausible distractors, mixed time zones or formats at L3 with labelled offsets).
4. Register it in `templates/<topic>/topic-<topic>.ts` and add a matching entry to `shared/pbq/manifest.ts`.
5. Run `PBQ_SEEDS=50 npm run test:pbq` while iterating, then `npm run test:pbq` (300 seeds) and `npm run pbq:sample`.
   Bump `version` whenever a change alters output for an existing seed (stored drafts of the old version are discarded).

## Tests

`npm run test:pbq` runs only the PBQ suites (`tests/pbq-*.test.ts`); `PBQ_SEEDS` (default 300, 50 = quick mode) sets the
seed count of the per-template property suite (schema, solver agreement, safety, time order, determinism, speed,
diversity, stream split, answer leaks). Other suites cover the PRNG, text helpers, scoring, CVSS vectors, the firewall
simulator, constants, codes and URL params, storage, drafts, import/export, the guard, mixed chains, selection, debrief
text, render safety and source scans.
