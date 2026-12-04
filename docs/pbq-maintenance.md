# Maintaining PBQ templates

## Reports from users (flagged-question exports)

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
   `docs/pbq-content-review.md`. Never "fix" content from memory alone; if unsure, neutralize it (remove the specific
   claim or switch to a clearly labelled generic format) and add it to the "to verify" list.
5. Fix the template, add a regression assertion, **bump the template `version`** in both the template and
   `shared/pbq/manifest.ts` when output for existing seeds changes, and regenerate the golden snapshot (below).
6. Run the gates (below), then `npm run pbq:sample` and review the changed sample in `docs/pbq-samples/`.

Self-check failures seen by users (`spectrix.pbq.selfcheck.v1`) indicate a template whose output failed the runtime
guard for some seed; reproduce with the recorded code (`selfCheck([template], seed, level).problems` lists the reasons).

## Gates and tools

| Command | What it does |
|---|---|
| `npm run test:pbq` | All PBQ suites (`PBQ_SEEDS=50` quick mode; default 300 seeds per template and level; realism property tests use 1,000 seeds per template at the default). |
| `npm run audit:pbq` | Full self-check over every template × level × 50 seeds; regenerates `docs/pbq-audit-consistency.md`, `docs/pbq-audit-realism.md` and the automated block of `docs/pbq-audit-ambiguity.md`; exits 1 on any finding. `-- --template id --no-write` for one template. |
| `npx tsx scripts/pbq-review.ts <id>` | Every distinct prompt / option / key wording of a template over 50 seeds × 3 levels, with explanations: the input for an ambiguity review. `--show seed/level` prints one full PBQ. |
| `npx tsx scripts/pbq-mutation-report.ts` | Mutation catch rate (corrupted keys, IPs, timestamps, status codes, rule ids, names, lines); writes `docs/pbq-audit-mutation.md`. |
| `npx tsx scripts/pbq-reports.ts` | Difficulty proxies per template and level (`docs/pbq-difficulty-report.md`) and content mix (`docs/pbq-content-mix.md`). |
| `npx tsx scripts/pbq-check.ts <id> [<id> …] [--seeds 60]` | Developer check while changing a template: per level, the guard's findings grouped by pattern, the review-3 structure targets, reference ablation, leaks, benign tells, average lines, signal and options, and the best blind trick per task (with the random baseline). Run it at 300 seeds before committing a template change. |
| `npm run pbq:golden` | Regenerates `tests/golden/*.json` (only after an intended change and a version bump). |
| `npm run pbq:difficulty` | Review-3 difficulty report: cross-task leaks, blind test-taking tricks, structure and each template's gaps against the review-3 targets. `-- --seeds N --out path --label text`; the living copy is `docs/pbq-difficulty-current.md` (see `docs/pbq-difficulty-review.md`). |

The runtime guard (`shared/pbq/guard.ts`) runs exactly the checks the tests run on each PBQ: schema validation
(`validate.ts`), the shared audit checks (`audit/`: time order, cross-exhibit consistency, evidence support, giveaway
distractors, data realism), cross-task leaks (`audit/difficulty.ts`: among every task the template built, and among
the shown tasks of a Mixed chain), the review-3 structure targets for templates that set `review3`, and the template's
independent solver on the redacted view (`solverView.ts`), for every task the template built.

## Golden snapshots

`tests/pbq-golden.test.ts` regenerates fixed seeds (1, 2, 3, 1000, 424242 at every level) for every template and
compares a SHA-256 of the whole generated PBQ with `tests/golden/<id>.json`.

- **Unintended change** (the test says "output changed without a version bump"): a refactor, engine or pool change
  altered existing PBQs. Undo it or make it intended.
- **Intended change**: bump `version` in the template and in `shared/pbq/manifest.ts` (old codes and drafts then say
  "a replay may differ" instead of silently showing different content), then run
  `npm run pbq:golden -- --template <id>` and commit the new snapshot with the change. The snapshot's readable excerpt
  (title, task ids, first exhibit line) shows reviewers what moved.
- A shared change (engine, pool, helpers) that alters several templates needs a version bump for each of them.

## Review-3 targets (difficulty)

`DIFFICULTY[level].targets` (`shared/pbq/difficulty.ts`) sets what a PBQ must look like once its template is brought
up to review 3: at least three exhibits including a reference exhibit (`referenceExhibit()` in `templates/helpers.ts`,
`role: 'reference'`: asset inventory, approved administrative tools, change calendar, allow-list), tasks that need two
exhibits and tasks that need the reference exhibit, exam-sized logs (data lines L1 15-25, L2 30-50, L3 45-75) where
cited evidence is a minority, more options on single-answer tasks and more near-miss distractors. Numbers and reasons:
`docs/pbq-difficulty-review.md`.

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

## Template review checklist

Every new template, and every change to an existing one, must pass all of these before it is registered.

**Answer key**
- [ ] Each task has exactly one defensible best answer (or a clearly defined correct set), answerable from the exhibits
      alone. Where two answers are deliberately plausible, the prompt or a rule table (`docs/pbq-rules.md`) states the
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
      Model terms, CVSS metrics, header fields) comes from `shared/pbq/constants/` or is listed in
      `docs/pbq-content-review.md` with a confidence level and the source to check it against. Anything not certain is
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
- [ ] Concept cards for new concepts in `shared/pbq/concepts.ts`, listed in `docs/pbq-content-review.md`.
