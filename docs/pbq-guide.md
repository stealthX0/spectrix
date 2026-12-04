# CySA+ PBQ Lab: guide

The PBQ lab (`/pbq`, Library → **CySA+ PBQ Lab**) generates performance-based practice questions in the browser from
templates and a seed. There is no AI, no API, no Worker route and no network call at runtime: the page, its code and every
topic's templates are static assets. Progress is stored in this browser's `localStorage` only.

> Unofficial practice material, not affiliated with or endorsed by CompTIA. CompTIA and CySA+ are trademarks of CompTIA.
>
> MITRE ATT&CK® is a registered trademark of The MITRE Corporation. ATT&CK content © The MITRE Corporation, used under its terms of use.

This guide is the one hand-written reference for the lab: how it is built, how to maintain it, the rule tables the
answer keys follow, and the checks that still need a person. The other PBQ docs: `docs/pbq-content.md` (objective
coverage, source ledger, open questions), `docs/pbq-reports.md` (generated audit and difficulty reports),
`docs/pbq-samples.md` (one generated PBQ per template) and `docs/pbq-history.md` (build log and audit history).

## Architecture

### Privacy

Nothing leaves the browser. Seeds come from `crypto.getRandomValues`; generation, scoring and storage are local. Exports
(debrief Markdown, progress JSON, flagged questions) are created with Blob URLs and downloaded by an explicit click. No
personal data is stored: attempts hold codes, scores and per-task results only.

### Layout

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
  rules/                    IR and VM rule tables used by judgment tasks (Rule tables and scoring, below)
  engines/                  time, pools, log, net (Nmap), email, cvss, firewall
  templates/<topic>/        topic-<topic>.ts (chunk entry) + one file per template
src/pages/PbqPage.tsx       page shell, error boundary, URL params, leave guards
src/pages/pbq/*             Landing, RunView, ExhibitViewer, TaskCard, Questions, Terminal, QuickRef, Debrief, History, SettingsDialog, useLab
src/lib/pbq/*               browser bindings (localStorage KV, entropy, session), lazy-load with retry, PBQ building
```

### Generation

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
checks the guard catches them; `npm run audit:pbq` regenerates the audit reports. See Maintenance, below.

Codes: `templateId@version/seed/level` (single) and `a@1+b@2/seed/level` (mixed). `parseCode` validates strictly.

Mixed chains share hosts, accounts and addresses, so a task in one segment can name the answer to a task in another.
`leakFreePicks` (`generate.ts`) chooses each segment's shown tasks from a fixed, seeded list of candidate picks (the
usual pick first, then picks without the tasks involved in cross-segment leaks, then reseeded picks) and keeps the first
combination with no leak.

Mixed chains: each template declares `provides` / `accepts`; `validChains()` returns chains of 2-3 distinct topics where
each later segment accepts something an earlier one provides. All segments share one `CoreFacts` (org, users, hosts, IPs,
C2 domain, base time), so the same names appear across exhibits. Each task keeps its own topic tag. Mixed PBQs keep the
first tasks of each segment (task budget per level) and may show up to 8 exhibits (A-H).

### UI and key hygiene

Components render `PublicTask` (no key, hints, explanations or evidence) until submit. Hints are read from the full task
only when the user deliberately asks for one (Practice only, each costs 10% of the task). Option ids never appear in the
markup before submit (ordering items use index-based DOM ids). All generated and user text is rendered as React text
nodes; there is no `dangerouslySetInnerHTML`, `innerHTML` or `eval` (tests scan for these).

Tailwind classes are static literals or static class maps (font size steps, tones); a test scans for dynamically built
class names.

### Persistence (all keys `spectrix.pbq.*`, versioned `{ v, data }`, try/catch with an in-memory fallback)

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

### Question types

single, multi, dropdown, order, match, hotspot and terminal. Ordering uses Up/Down buttons, Alt+Arrow keys and pointer
drag on a handle (pointer capture, so it works with mouse, pen and touch; the HTML5 drag-and-drop API is not used).
Terminal tasks show a small shell over the task's exhibits (`exhibit_a.txt`, ...): commands are parsed by
`shared/pbq/terminal.ts`, nothing is evaluated, `grep` matches fixed text (no user-supplied regular expressions), input,
pipeline length and output are capped, and the typed answer is compared after trimming, lower-casing and collapsing
spaces. The terminal is hidden after submit. The Practice-only quick reference opens from the PBQ header.

### Adding a template

Every new template is born at review 3. This list is the one checklist it follows; the numbers come from
`DIFFICULTY[level].targets` ("Review-3 targets", below) and the review checklist further down.

1. **Check for duplicates.** Read the `variants` of every template in the topic (and its sample in
   `docs/pbq-samples.md`): a new template must not repeat an existing attack path, exhibit set or variant.
2. **Shape.** Create `shared/pbq/templates/<topic>/<name>.ts` exporting a `PbqTemplate` with `review3: true`:
   `drawFacts` (facts stream only), `build` (at least 6 priority-ordered tasks made with the helpers in
   `templates/helpers.ts`; the first two are the anchors every PBQ keeps, and the first is `verdict`), and `solve`, an
   independent solver that parses the exhibit text and, for correlation tasks, joins the exhibits itself. At least 4
   intros and 3 contexts (phrase stream). Use only constants from `shared/pbq/constants/` or facts checked in the source
   ledger, and safe data (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, RFC1918, 2001:db8::/32, `.test` / `.example` /
   `.invalid` / example.com/.net/.org, the pools in `engines/` and `safety.ts`). Imitate a real tool's output only where
   the format is known exactly; otherwise use a clearly labelled generic table.
3. **Reference exhibit.** Build it with `referenceExhibit()` (`role: 'reference'`): a register, inventory, runbook,
   allow-list or exception list with a realistic title and decoy rows (retired, expired, other-host or other-window
   entries). Some rows must flip the naive answer (approved activity that looks malicious, an unapproved item that looks
   routine). Put it last in most variants, not all. Every task whose evidence cites it must pass reference ablation (the
   solver answers differently, or not at all, without its rows).
4. **Variants.** At least 3 structural variants, each with its own attack path, log sources, exhibit set and task set.
   The `verdict` anchor has a plain (malicious) variant, a benign variant (the reference explains every flagged event:
   BN-1/BN-3; about 10% of L2 and 10-20% of L3; record `meta.outcome = 'benign'`, `meta.messy = 'benign'` and a
   `meta.verdict`) and an L3 collection-gap variant (a log source paused or incomplete: "cannot tell yet", AN-1) with a
   `gap` task naming the independent source that settles it (AN-2). Add two-explanation L3 variants where they fit,
   settled by a stated assumption (AN-3). Benign and malicious PBQs share one skeleton (`audit/tells.ts`): same title
   pool, intro, exhibit titles, task list, prompts and option counts.
5. **Targets at every level.** At least 3 exhibits; tasks whose evidence spans two exhibits (L1 1, L2 2, L3 3) and
   tasks that cite the reference (L1 1, L2 1, L3 2) in every seeded sample of shown tasks; logs and tables of L1 15-25,
   L2 30-50, L3 45-75 data lines built from realistic background activity (mostly near-misses); cited evidence at most
   25% (L2) and 15% (L3) of log lines; single tasks with at least 4/5/6 options; near-miss distractors (`plausible`) on
   at least 0/2/3 tasks; dropdown and match tasks with more rows than distinct answers; the best blind trick at most 35%
   (L2) and 30% (L3) averaged over seeds; L3 mixes time zones or formats (labelled) and sets `meta.mixedFormat`.
6. **Keys.** One defensible answer per task. Judgment keys come from `rules/*.ts` and cite rule ids; every distractor
   violates a named rule (add rule entries where needed and test them like the existing tables). For a typed answer
   worked out with the simulated terminal, use `terminalTask` (key `{ text }`, an `answerHint`, a hint with a working
   pipeline); the solver must produce the same text. No task names another task's answer: refer to roles ("the
   beaconing host"), never values. No exhibit title names an answer.
7. **Mixed chains.** Set `provides` / `accepts` and `mixable` where the template can join a chain (extend the
   vocabulary only when needed, and test it). A segment that receives `CoreFacts` always draws the plain variant.
8. **Register.** Add the template to `templates/<topic>/topic-<topic>.ts`, a matching entry to `shared/pbq/manifest.ts`,
   concept cards for new concepts in `concepts.ts` (and quick-reference entries where they apply), and generate its
   golden snapshot with `npm run pbq:golden -- --template <id>`.
9. **Check.** While iterating, `npx tsx scripts/pbq-check.ts <id> --seeds 60`; before committing, the same at 300 seeds,
   `PBQ_SEEDS=50 npm run test:pbq` and `npm run audit:pbq -- --template <id> --no-write`. Then `npm run pbq:sample`.
   Bump `version` whenever a later change alters output for an existing seed (stored drafts of the old version are
   discarded), and regenerate the golden snapshot.

### Tests

`npm run test:pbq` runs only the PBQ suites (`tests/pbq-*.test.ts`); `PBQ_SEEDS` (default 300, 50 = quick mode) sets the
seed count of the per-template property suite (schema, solver agreement, safety, time order, determinism, speed,
diversity, stream split, answer leaks). Other suites cover the PRNG, text helpers, scoring, CVSS vectors, the firewall
simulator, constants, codes and URL params, storage, drafts, import/export, the guard, mixed chains, selection, debrief
text, render safety and source scans.

## Maintenance

### Reports from users (flagged-question exports)

1. On the results screen each task has **Report a bad question** (unclear, unfair, more than one defensible answer, wrong
   key) and **Report inaccuracy** (a technical or factual error: an event ID, port, ATT&CK mapping, tool format or
   explanation that is wrong). Both save `{code, task id, category, content version, note}` locally (note capped at 500
   characters). The results screen also shows the **content version** (template ids and versions) of the PBQ.
2. In **History → Your data**, **Download flagged (JSON)** or **(Markdown)** exports every report with the category, the
   content version, the code, the task text, the candidate's answer, the key and the note. Reports saved before
   categories existed read as "bad question".
3. Hand the file to a maintainer or coding assistant. Each code (`templateId@version/seed/level`) regenerates the PBQ
   exactly: paste it into the lab's "Have a code?" box, or print it with
   `npx tsx scripts/pbq-review.ts <templateId> --show <seed>/<level>` (exhibits, tasks, keys, explanations, walkthrough).
   If the report's version is older than the current template version, the PBQ may already have changed.
4. Treat **inaccuracy** reports as content review items: check the claim against a primary source (Microsoft docs,
   MITRE ATT&CK, the FIRST CVSS v3.1 specification, RFCs, tool documentation, the CompTIA objectives), fix it, and update
   `docs/pbq-content.md`. Never "fix" content from memory alone; if unsure, neutralize it (remove the specific
   claim or switch to a clearly labelled generic format) and add it to the "to verify" list.
5. Fix the template, add a regression assertion, **bump the template `version`** in both the template and
   `shared/pbq/manifest.ts` when output for existing seeds changes, and regenerate the golden snapshot (below).
6. Run the gates (below), then `npm run pbq:sample` and review the changed sample in `docs/pbq-samples.md`.

Self-check failures seen by users (`spectrix.pbq.selfcheck.v1`) indicate a template whose output failed the runtime
guard for some seed; reproduce with the recorded code (`selfCheck([template], seed, level).problems` lists the reasons).

### Gates and tools

| Command | What it does |
|---|---|
| `npm run test:pbq` | All PBQ suites (`PBQ_SEEDS=50` quick mode; default 300 seeds per template and level; realism property tests use 1,000 seeds per template at the default). |
| `npm run audit:pbq:deep` | 1,000 seeds per template and level, every Mixed chain over 200 seeds and mutation testing on 100 seeds; writes the deep-audit section of `docs/pbq-reports.md`. Takes about 25 minutes. |
| `npm run audit:pbq` | Full self-check over every template × level × 50 seeds; regenerates the consistency, realism and solver sections of `docs/pbq-reports.md`; exits 1 on any finding. `-- --template id --no-write` for one template. |
| `npx tsx scripts/pbq-review.ts <id>` | Every distinct prompt / option / key wording of a template over 50 seeds × 3 levels, with explanations: the input for an ambiguity review. `--show seed/level` prints one full PBQ. |
| `npx tsx scripts/pbq-mutation-report.ts` | Mutation catch rate (corrupted keys, IPs, timestamps, status codes, rule ids, names, lines); writes its section of `docs/pbq-reports.md`. |
| `npx tsx scripts/pbq-reports.ts` | Difficulty proxies per template and level and the content mix (two sections of `docs/pbq-reports.md`). |
| `npx tsx scripts/pbq-check.ts <id> [<id> …] [--seeds 60]` | Developer check while changing a template: per level, the guard's findings grouped by pattern, the review-3 structure targets, reference ablation, leaks, benign tells, average lines, signal and options, and the best blind trick per task (with the random baseline). Run it at 300 seeds before committing a template change. |
| `npm run pbq:golden` | Regenerates `tests/golden/*.json` (only after an intended change and a version bump). |
| `npm run pbq:difficulty` | Review-3 difficulty report: cross-task leaks, blind test-taking tricks, structure and each template's gaps against the review-3 targets. `-- --seeds N --out path --label text`; without `--out` it writes the difficulty section of `docs/pbq-reports.md`. |

The runtime guard (`shared/pbq/guard.ts`) runs exactly the checks the tests run on each PBQ: schema validation
(`validate.ts`), the shared audit checks (`audit/`: time order, cross-exhibit consistency, evidence support, giveaway
distractors, data realism), cross-task leaks (`audit/difficulty.ts`: among every task the template built, and among
the shown tasks of a Mixed chain), the review-3 structure targets for templates that set `review3`, and the template's
independent solver on the redacted view (`solverView.ts`), for every task the template built.

### Golden snapshots

`tests/pbq-golden.test.ts` regenerates fixed seeds (1, 2, 3, 1000, 424242 at every level) for every template and
compares a SHA-256 of the whole generated PBQ with `tests/golden/<id>.json`.

- **Unintended change** (the test says "output changed without a version bump"): a refactor, engine or pool change
  altered existing PBQs. Undo it or make it intended.
- **Intended change**: bump `version` in the template and in `shared/pbq/manifest.ts` (old codes and drafts then say
  "a replay may differ" instead of silently showing different content), then run
  `npm run pbq:golden -- --template <id>` and commit the new snapshot with the change. The snapshot's readable excerpt
  (title, task ids, first exhibit line) shows reviewers what moved.
- A shared change (engine, pool, helpers) that alters several templates needs a version bump for each of them.

### Review-3 targets (difficulty)

`DIFFICULTY[level].targets` (`shared/pbq/difficulty.ts`) sets what a PBQ must look like once its template is brought
up to review 3: at least three exhibits including a reference exhibit (`referenceExhibit()` in `templates/helpers.ts`,
`role: 'reference'`: asset inventory, approved administrative tools, change calendar, allow-list), tasks that need two
exhibits and tasks that need the reference exhibit, exam-sized logs (data lines L1 15-25, L2 30-50, L3 45-75) where
cited evidence is a minority, more options on single-answer tasks and more near-miss distractors. Numbers and reasons:
`docs/pbq-history.md`.

To retrofit a template: meet the targets, then set `review3: true` on it. From then on the guard enforces
`structureProblems` on every PBQ it generates, and `tests/pbq-review3.test.ts` also checks, over seeds, that its best
blind trick stays under `maxBlind` and that every task citing the reference exhibit really needs it (the solver run
again without the reference rows must fail or change its answer: `audit/ablation.ts`). `npm run pbq:difficulty` lists
each template's remaining gaps.

All 31 templates set `review3` (December 2026). A change that keeps it must keep: the reference exhibit with decoy rows
and tasks that need it (ablation), the anchor `verdict` with its plain, benign and L3 gap variants (benign about 10% of
L2 and 10-20% of L3; the gap variant's `gap` task), at least three structural variants, dropdown and match tasks with
more rows than distinct answers, and no benign tells (`audit/tells.ts`: a benign PBQ shows the same titles, task list
and task shapes as a malicious one). Typical fixes when `pbq-check` reports a blind trick: an option that names a value
found on many exhibit lines (frequency) or early in an exhibit (exhibit-order), a key longer than its distractors
(longest), or a name that appears more often for the keyed users than for the others (spread the noise lines evenly).

### Template review checklist

Every new template, and every change to an existing one, must pass all of these before it is registered.

**Answer key**
- [ ] Each task has exactly one defensible best answer (or a clearly defined correct set), answerable from the exhibits
      alone. Where two answers are deliberately plausible, the prompt or a rule table (Rule tables and scoring, below) states the
      rule that picks one, and the explanation cites it.
- [ ] Ran `scripts/pbq-review.ts <id>` and judged every distinct option as a skeptical expert: no wrong option is
      defensible; the key does not depend on an unstated assumption.
- [ ] Judgment tasks (containment, ordering, priority, interim actions) take their key from a rule table; every
      distractor violates a named rule; option wording reads unambiguously as the intended action
      (`classifyAction` / `classifyInterim` agree — tested).
- [ ] The independent solver derives every answer from the redacted view only (exhibit text, public task text, opaque
      option ids, rule tables). It never reads facts, keys or meaningful ids.

**Evidence and consistency**
- [ ] Every fact quoted in a prompt, hint, explanation or walkthrough (host, user, IP, domain, time, port, record id)
      appears in an exhibit; hints and walkthroughs mention decoys only when they are present at that level.
- [ ] Evidence refs point at the lines that prove the answer, including mapping lines (e.g. the inventory row that
      turns an IP into a hostname).
- [ ] Every value-type option (IP, host, user, domain) appears in the exhibits, so no distractor can be eliminated
      without analysis; option length and position do not leak the answer (answer-leak tests).
- [ ] Timestamps are consistent and in order; time zones are labelled; L3 mixing is deliberate and labelled.

**Content accuracy**
- [ ] Every constant (event IDs, Sysmon IDs, logon types, ports, ATT&CK ids/names/tactics, Kill Chain phases, Diamond
      Model terms, CVSS metrics, header fields) comes from `shared/pbq/constants/` or is checked in
      the source ledger in `docs/pbq-content.md`, with the source it was checked against. Anything not certain is
      removed, neutralized or marked "to verify".
- [ ] Tool output imitates a real format only where the format is known exactly; otherwise it is a clearly labelled
      generic table.
- [ ] Explanations, takeaways, hints, walkthroughs and concept cards avoid "always / never / only" where real practice
      varies, and use CompTIA-style terms (IR phases; true/false positive; credentialed vs non-credentialed; active vs
      passive; preventative / detective / corrective / compensating controls).

**Exam style**
- [ ] Concise scenario; tasks ask for the best / first / most likely answer; distractors test real distinctions.
- [ ] No giveaways in names (neutral hosts, users, files), prompt echoes or option specificity.
- [ ] No task reveals another task's answer (`crossTaskLeakProblems`, enforced by the guard): a later prompt or option
      refers to an earlier finding by role ("the beaconing host", "the compromised account"), never by its value, unless
      it lists that value among the same distractors. Exhibits do not name the answer either (a custody log or a title
      that names Patient Zero gives it away).
- [ ] Includes "benign / no action needed" outcomes where they fit (the content-mix report tracks the share).
- [ ] L2 is not trivially easy (difficulty report flags) and needs no knowledge the exhibits and objectives do not imply.

**Engineering**
- [ ] Determinism rules (no `Math.random`, `Date.now`, argument-less `new Date()`, `Intl`, `toLocale*`); facts from the
      facts stream only; safe data ranges only; inert payloads.
- [ ] `npm run audit:pbq` reports 0 findings; `npm run test:pbq` passes (including golden, mutation and audit suites);
      `npm run typecheck` passes.
- [ ] Version bumped and golden snapshot regenerated if output changed; manifest entry matches; sample regenerated.
- [ ] Concept cards for new concepts in `shared/pbq/concepts.ts`, listed in `docs/pbq-content.md`.

## Rule tables and scoring

Judgment tasks take their keys from these tables (`shared/pbq/rules/`). The explanation of each option cites the rule it
follows or violates; solvers re-evaluate every option against the same table and require exactly one correct option.

### Incident response (`rules/ir.ts`)

| Id | Rule |
|---|---|
| IR-1 | Contain before you eradicate. |
| IR-2 | Eradicate before you recover (restoring a host with persistence reinfects it). |
| IR-3 | Preserve volatile evidence before any action that destroys it (power off, reimage, purge). Non-destructive containment such as EDR isolation keeps it, so it can come first. |
| IR-4 | An active threat requires containment now; monitoring alone is not enough. |
| IR-5 | Prefer the least disruptive containment that fully stops the threat. |
| IR-6 | Lessons learned and reporting belong to post-incident activity, after recovery. |
| IR-7 | Collect evidence in order of volatility. |
| IR-8 | Every evidence transfer records who, when and a matching hash (chain of custody). |

`bestContainment(candidates, { activeThreat })` marks power-off/reimage as IR-3, eradicate/recover actions as IR-1, monitoring
during an active threat as IR-4, disruptive actions as IR-5; the single remaining containment action is the key.
`lifecycleOrder` sorts contain → evidence → eradicate → recover → post (non-destructive containment first, IR-4); with `evidenceFirst` (the containment step would destroy the evidence, e.g. purging a message) evidence comes first. Lifecycle terms: Preparation; Detection and
analysis; Containment, eradication, and recovery; Post-incident activity.

### Vulnerability management (`rules/vuln.ts`)

| Id | Rule |
|---|---|
| VM-1 | A confirmed false positive (credentialed check shows the fix) is documented and suppressed, not remediated. |
| VM-2 | Known exploitation on an internet-facing asset outranks everything else. |
| VM-3 | Then exposure: internet-facing, internal, isolated; at the same exposure, known exploitation in the wild (e.g. CISA KEV) first. |
| VM-4 | Then asset criticality: critical, high, low. |
| VM-5 | Then CVSS base score. |
| VM-6 | If a patch cannot be applied yet, apply and track a compensating control. A WAF virtual patch suits injection-style flaws; it cannot enforce authorization (IDOR) or CSRF tokens, so those take segmentation or disabling the feature. |
| VM-7 | Never edit scanner results to hide a finding. |
| VM-8 | Doing nothing until the next scan leaves a known risk open; acceptance needs a documented exception. |

`priorityScore` implements VM-1..VM-5 lexicographically. CVSS v3.1 base scores come from `engines/cvss.ts` (FIRST
specification weights and Roundup), tested against published vectors.

### Control and risk-response rules (`rules/controls.ts`, template vuln-controls)

| Id | Rule |
|---|---|
| CT-1 | Classify a control by the role it plays in the scenario: one that stands in for a required control that cannot be applied yet is compensating, even if it also blocks or detects. |
| CT-2 | Preventative stops an event before it happens; detective identifies or alerts on it; corrective repairs or restores afterwards. |
| CT-3 | Managerial = policies, plans and risk decisions; operational = carried out by people as routine work; technical = enforced by hardware or software. |
| RR-1 | Accept (documented owner decision), transfer (another party bears the loss), avoid (stop the activity), mitigate (add or improve controls). |
| RR-2 | Closing or ignoring a finding without a documented, approved decision is not risk acceptance. |
| RR-3 | An acceptance counts only while its exception record is approved and unexpired; one that cites a rejected, pending or expired exception, or none, is not a valid risk response. |

The control pool lists only controls whose function and/or type is unambiguous under these rules; a control is used
only in the dimension it is unambiguous in (for example awareness training is used for type, not function). NIST SP 800-53 Rev. 3 classes awareness training as operational
(`docs/pbq-content.md`, ledger G item 2).

### Alert triage, benign outcomes and messy evidence (`rules/triage.ts`, review 3)

| Id | Rule |
|---|---|
| BN-1 | Close an alert as benign (a false positive for this detection) only when every flagged event is explained by documented, approved activity; record the reason and the supporting evidence. |
| BN-2 | Tune a noisy detection narrowly: scope it, exclude only the approved source for its documented purpose, or adjust the threshold. Do not disable the rule or suppress every alert for the host. |
| BN-3 | Evidence that justifies closing: the source matches an approved entry in the reference exhibit, the activity stays inside that entry's documented scope (window, target, tool), and nothing after it indicates compromise. |
| BN-4 | Do not contain documented, approved activity (disabling the account, isolating the host or blocking an approved source). |
| BN-5 | An approval covers only its stated scope: activity outside the window, from another host, by another account or with another tool is not covered. |
| AN-1 | A collection gap is reported as a gap: no events while a sensor was offline is not evidence that nothing happened. |
| AN-2 | Fill a gap from an independent source that recorded the same period and activity. |
| AN-3 | When two explanations fit, decide by the stated governing assumption or by the evidence that tells them apart, never by which is more alarming. |
| AN-4 | Confidence: high when independent sources agree; moderate when one source shows it and a corroborating source is missing; low when only circumstantial evidence supports it. |

`bestDisposition(candidates, { benign })` keys the alert disposition (benign: close as a false positive with the reason
recorded; otherwise escalate and contain) and names the rule each other candidate violates; `classifyTriage` reads an
option's wording as a disposition. Benign PBQs set `SegmentMeta.outcome = 'benign'` and a `verdict` that the debrief
shows (`outcomeText`). Benign variants are never drawn in a Mixed chain (a benign segment cannot provide a compromised
host or an attacker address to the next segment); `tests/pbq-benign.test.ts` checks both, and `audit/tells.ts` checks
that benign and malicious PBQs of one template share one skeleton (title, intro, exhibit titles, task list and order,
prompts, option counts).

### Rule wording classifiers

Solvers read judgment options by their wording: `classifyAction` (rules/ir.ts) maps option text to an IR action and
`classifyInterim` (rules/vuln.ts) to an interim action; `tests/pbq-audit.test.ts` checks that every generated judgment
option reads as the action the generator intended. "Reset passwords …" currently reads as the eradicate-phase action
`remove-persist` (a dedicated `reset-creds` action is an open proposal).

### Firewall simulator (`engines/firewall.ts`)

Rules are evaluated top-down; the first rule whose source CIDR, destination CIDR, port list/range and protocol all match
decides; no match means default deny. Fix and containment options are encoded as edits ("Move rule X below rule Y",
"Change rule X to …", "Insert at the top: …"), applied to the parsed rule table and checked against the MUST ALLOW /
MUST BLOCK lines in the exhibit. Exactly one option must satisfy every requirement.

### Scoring (`shared/pbq/scoring.ts`)

- Single select: all or nothing.
- Multi select and hotspot: max(0, (correct selected − wrong selected) / number correct).
- Dropdown rows and matching: fraction of rows correct (unanswered rows are wrong).
- Ordering: fraction of the n−1 adjacent key pairs (key[i], key[i+1]) that appear adjacent and in order in the answer.
- Task score = fraction × points; hints cost 10% of the task's points each, floor 0, Practice only. Percentages are
  rounded only for display. Scores are practice scores and do not predict a scaled exam result.

## Manual QA checklist

Second audit (3 December 2026): 22 items were verified with real-browser automation (Playwright and headless
Chromium) and removed from this list; their results are in `docs/pbq-history.md`. The items left still need a person, a real device or a screen reader:
notches, text zoom, VoiceOver/TalkBack/NVDA, on-screen keyboards, finger and pen drag, iOS select zoom and stale-chunk
reload.

Automated checks ran in Node (unit, property and render tests) and a scripted headless-Chromium smoke run of the built app
(360 px and 1280 px: landing, sample, a topic, Mixed, exit + resume card, exam via URL params, review screen, History,
starting a mock; no console errors, no external requests, no horizontal scroll). A second scripted run covered the
terminal question type (commands, typed answer scored correct), the quick reference with its filter, and ordering by
mouse drag, at 360 px and 1280 px. Everything below still needs a person,
on real devices and assistive technology.

### Layout and theme
- [ ] Safe-area insets on a notched phone (bottom bar padding).
- [ ] Text zoom 200%: no clipped controls.

### Keyboard and screen reader
- [ ] Shortcuts n / p / f / 1-9 / ? work and are ignored while typing in the filter, scratchpad, code box or a select.
- [ ] VoiceOver / TalkBack / NVDA basics: option labels, "Select N" text, answered/flagged state in the navigator, score announced after submit.

### Question types
- [ ] Dropdown per row: native select on touch devices, 16 px font (no zoom on iOS).
- [ ] Ordering: Up/Down buttons by tap; Alt+Up/Down on a focused item; "Keep this order as my answer".
- [ ] Ordering by drag: drag the ⠿ handle with a finger on a phone and with a pen; the page does not scroll while dragging; the drop position matches the highlighted row.
- [ ] Terminal: on-screen keyboard does not cover the command line; Up/Down recall history; long lines scroll inside the terminal; quotes and pipes work; `help` and `clear`; the n/p/f shortcuts are ignored while typing a command; the terminal disappears after submit and the debrief shows the typed answer against the key.

### Modes and flow
- [ ] Back button during an exam or mock asks for confirmation; in-app sidebar links too; closing the tab warns.
- [ ] Close and reopen the browser mid-PBQ (within 24 h): Resume works; after 24 h the draft is discarded with a message.
- [ ] After submit the PBQ is read-only; Next / Harder / Easier / Retry weak / Replay / Mock work; Replay is labelled and not counted.
- [ ] Copy debrief, Download debrief (Markdown), Copy code; pasting the code on the landing page reproduces the same PBQ.
- [ ] URL params: `/pbq?topic=siem&mode=exam&level=3`, `/pbq?code=...`; invalid values show a notice and are ignored.
- [ ] Adaptive suggestion after two results > 85% (or < 50%) at the same level; dismissible.
- [ ] Session check-in after every third counted PBQ; "New session" resets covered topics.
- [ ] Two tabs open: finishing a PBQ in one refreshes History/landing in the other.
- [ ] Simulate a stale chunk (deploy while the page is open): "Could not load, tap to reload" appears instead of a blank page.
- [ ] Landing: "How to use this lab" opens a dialog (unofficial, PBQ-style only, no Reporting and Communication, scores do not predict, verify content); Escape and the close button work; focus returns to the button.
- [ ] Results screen shows "Content version" (template id and version) next to the code, at 360 px without overflow.
- [ ] Each debrief task has "Report a bad question" and "Report inaccuracy"; the dialog title and help text differ; after saving, the task shows "Reported".
- [ ] History shows the count of reports by category; the JSON and Markdown downloads include the category and content version.
- [ ] New template vuln-controls (Vulnerability topic): dropdowns for function, type and risk responses render at 360 px; L3 shows the table plus the plan excerpt.
