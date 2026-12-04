# PBQ difficulty review (review 3)

A learner preparing for CySA+ CS0-003 reported that L2 and L3 felt easy:

1. The answer is easy to pick out from the choices; distractors are not tricky.
2. Browsing ahead gives answers away: a later task's prompt or options often name the answer to task 1 or 2.
3. Too few exhibits and too little correlation. Every PBQ should show at least three exhibits, usually ending with a
   reference exhibit (documented administrative tooling, asset inventory, allow-lists), so some tasks need the analyst
   to correlate exhibits.
4. Too few templates, and variants differ only in names and addresses.
5. L3 should be messy (ambiguous evidence, a missing log, two explanations settled by a stated assumption, a fully
   benign alert), and exhibits should be noisier.

Scope note: the lab is exam preparation, so exhibits stay exam-sized (tens of lines). Difficulty comes from
correlation, near-miss distractors and the absence of giveaways, not from reading length.

The work is split into phases: 0 measure, 1 generator-wide rules and infrastructure, 2 retrofit the 31 templates, 3 messy
L3 scenarios, 4 more templates.

## Phase 0: measurement

`shared/pbq/audit/difficulty.ts` adds three measurements, and `npm run pbq:difficulty` (`scripts/pbq-difficulty.ts`)
reports them per template and level:

- **Cross-task leaks** (`crossTaskLeakProblems`): a value that only one task's key carries (a host, account, IP,
  domain, record id ...) named in another task's prompt, or in its options or rows with none of the first task's
  distractors beside it; or a long prose key quoted verbatim in another prompt. Listing every candidate is fair, and so
  is a neutral reference ("the host you identified in Task 1"). Every pair of tasks a template builds is checked, since a
  PBQ shows a seeded sample of them.
- **Blind heuristics** (`blindScores`): the points a test-taking trick earns without analysis: the value that appears
  most in the exhibits (frequency), any value that appears at all (present), the longest option, the option with an odd
  format, word overlap with the prompt, values named in other tasks (cross-task), exhibit order for ordering tasks, and
  row/choice word overlap for dropdowns. Ties are broken at random with a fixed seed. "Oracle" (best trick chosen per
  task) is an upper bound.
- **Structure** (`structureOf`): exhibits, longest log, signal share (cited lines / log and table lines), tasks whose
  evidence spans two exhibits (correlation), tasks that cite a reference exhibit, average options, and the number of
  distinct variant labels and of distinct structures (exhibit kinds plus task set) over the seeds.

Reference exhibits are marked with `Artifact.role = 'reference'`. Until templates set it, the report recognises one by
its title (inventory, approved, allow-list, baseline, policy, change record ...), which over-counts a little.

### Baseline (40 seeds per template and level; full tables in [pbq-difficulty-baseline.md](pbq-difficulty-baseline.md))

| Level | Leak (shown) | Leak (any) | Random | Blind best | Oracle | Exhibits | Templates < 3 exhibits | Longest log | Signal | Correlation | Reference |
|---|---|---|---|---|---|---|---|---|---|---|---|
| L1 | 32% | 53% | 24% | 38% | 58% | 2.5 | 17 | 8.9 | 43% | 0.6 | 0.5 |
| L2 | 41% | 54% | 24% | 36% | 55% | 2.5 | 17 | 11.9 | 47% | 0.7 | 0.6 |
| L3 | 49% | 53% | 24% | 35% | 55% | 2.5 | 16 | 16.0 | 48% | 0.9 | 0.7 |

What the baseline shows, in the learner's terms:

- **Leaks are real and common.** 41% of L2 PBQs and 49% of L3 PBQs show at least one task that names another shown
  task's answer; 18 of 31 templates leak on some seed at L2. Typical patterns: a containment option that reads "Disable
  `<the compromised account>` and block `<the attacking IP>`" while no other option names any account (siem-auth),
  "The host `<answer to task 1>` is beaconing; what next?" (siem-beacon, siem-dns, ir-p0), and ordering or timeline
  options that name only the compromised account (win-service, mal-ransom, ir-cloud).
- **The choices give answers away.** Picking the value that appears most often in the exhibits scores 56% on siem-auth
  L2, 54% on siem-dns and 53% on mal-ransom, against 21-25% for guessing. Per task, at least one trick works on more
  than half the points (oracle 55%).
- **Little correlation.** 16-17 templates show fewer than three exhibits; an L2 PBQ has 0.7 tasks whose evidence spans
  two exhibits, and reference exhibits are rare outside the firewall and vulnerability templates.
- **Signal is dense.** About half of every log is cited evidence, so the odd lines stand out rather than needing a
  filter.
- **Variants are cosmetic.** 28 of 31 templates build the same exhibit kinds and the same task set on every seed;
  the variant label changes names, OS or wording only.

### Targets (enforced by Phase 1 rules once a template is retrofitted)

| | L1 | L2 | L3 |
|---|---|---|---|
| Cross-task leaks | 0 | 0 | 0 |
| Best blind trick (points, per template) | report only | ≤ 35% | ≤ 30% |
| Exhibits | ≥ 3 | ≥ 3 | ≥ 3 |
| Tasks whose evidence spans 2+ exhibits | ≥ 1 | ≥ 2 | ≥ 3 |
| Reference exhibit (role set) | yes | yes | yes |
| Log/table exhibit length (data lines) | 15-25 | 30-50 | 45-75 |
| Signal share of log/table lines | report only | ≤ 25% | ≤ 15% |
| Options on a single-answer task | ≥ 4 | ≥ 5 | ≥ 6 |
| Plausible (near-miss) distractors per PBQ | 0 | ≥ 2 | ≥ 3 |
| Structural variants per template | ≥ 3 | ≥ 3 | ≥ 3 |

## Phase 1: rules and leak fixes (3 December 2026)

Full tables: [pbq-difficulty-current.md](pbq-difficulty-current.md) (`npm run pbq:difficulty`, 40 seeds).

| Level | Leak (shown) before → after | Leak (any task built) before → after | Blind best before → after |
|---|---|---|---|
| L1 | 32% → 0% | 53% → 0% | 38% → 37% |
| L2 | 41% → 0% | 54% → 0% | 36% → 35% |
| L3 | 49% → 0% | 53% → 0% | 35% → 34% |

What changed:

- **Cross-task leaks are a guard rule.** `checkBuilt` rejects a PBQ when any task the template built (and, in a Mixed
  chain, any shown task) names a value only another task's key carries. 16 templates were reworded so later prompts and
  options refer to roles ("the beaconing host", "the tunnel domain", "the account that ran the encryption") instead of
  the answer; ir-p0's custody exhibit no longer always names Patient Zero, and phish-url's technique and registered-domain
  tasks list every link so the answer is not the only candidate.
- **Mixed chains pick leak-free task sets.** `leakFreePicks` in `generate.ts`; 592 chain PBQs checked, none leak.
- **Targets per level** (`DIFFICULTY[level].targets`, sized for the CySA+ exam: logs of 15-25, 30-50 and 45-75 data
  lines) with `structureProblems`, the `role: 'reference'` exhibit marker and the `referenceExhibit` helper, and the
  reference ablation check (`audit/ablation.ts`). The guard enforces the targets only for templates that set
  `review3: true`; tests also hold those templates to the blind-trick limit and the ablation check.

Not done in Phase 1 (moved to Phase 2): no template sets `review3` yet, so the structure gaps in
pbq-difficulty-current.md remain (every template lacks a reference exhibit, has logs shorter than the target and too few
options); the viewer has not been checked at 75 lines; the terminal is not yet offered on every exhibit.

Phase 2 to-do: retrofit templates one topic at a time (add the reference exhibit last, lengthen the logs with noise,
add options and near-miss distractors, make at least two tasks need the reference exhibit), set `review3`, bump the
version and regenerate the golden snapshot; then the structural variants and the messy L3 scenarios.

## Phases 2 and 3: retrofit and messy L3 (4 December 2026)

All 31 templates set `review3`: the guard enforces the targets above on every PBQ they generate, and the tests hold
each template to the blind-trick limit and the reference ablation. Per-topic details and per-template numbers are in
[pbq-build-log.md](pbq-build-log.md) ("Review 3, Step B" entries); full tables in
[pbq-difficulty-current.md](pbq-difficulty-current.md) (40 seeds).

| Level | Blind best before → after | Oracle | Random | Exhibits | Longest log | Signal | Correlation | Reference | Options | Benign share | Messy share |
|---|---|---|---|---|---|---|---|---|---|---|---|
| L1 | 37% → 27% | 56% → 48% | 24% → 24% | 2.5 → 3.3 | 9.0 → 20.4 | 44% → 18% | 0.6 → 2.7 | 0.5 → 2.5 | 4.3 → 4.3 | 0% | 0% |
| L2 | 35% → 20% | 54% → 39% | 24% → 19% | 2.5 → 3.3 | 11.9 → 43.0 | 47% → 13% | 0.7 → 3.5 | 0.6 → 3.2 | 4.4 → 5.3 | 15% | 15% |
| L3 | 34% → 18% | 53% → 35% | 24% → 17% | 2.5 → 3.3 | 16.0 → 66.2 | 48% → 10% | 0.9 → 4.4 | 0.7 → 4.1 | 4.5 → 6.0 | 17% | 40% |

"Blind best" is the single best trick averaged over all templates; the per-template limit (L2 35%, L3 30%) holds for
every template. Leaks stay at 0%. Every template now has:

- **A reference exhibit** with decoy rows (approved tools, registers, runbooks, exception lists); tasks that cite it
  change their answer when it is emptied (ablation).
- **An anchor task** (`verdict`) on one alert whose answer depends on the variant: plain (malicious, IR rules); benign
  (the reference explains every flagged event: BN-1/BN-3), about 10% of L2 and 10-20% of L3; and at L3 a collection
  gap (a paused export, a register behind, a log without sizes: "cannot tell yet", AN-1, and a `gap` task naming the
  independent source that settles it, AN-2). Some templates add a two-explanations variant settled by a stated
  assumption (AN-3). Benign PBQs show the same titles, task list and task shapes as malicious ones (`audit/tells.ts`).
- **At least three structural variants**, exam-sized logs (L1 15-25, L2 30-50, L3 45-75 data lines) with cited
  evidence a minority, near-miss distractors, and dropdown and match tasks with more rows than distinct answers.

What did not reach its goal, honestly:

- L1 has no blind limit, and some templates stay easy to guess there: mal-ransom L1 about 53%, phish-headers L1 47%
  (the true origin address appears on the most lines).
- A few tasks still give their answer away to one trick in a minority of PBQs: phish-attach's malicious task by option
  length in about half of L2 PBQs (the L2 average stays within the limit).
- Mutation misses that remain (all above the 95% gate): vuln-cvss group and advdead evidence, fw-rules culprit
  evidence, and one phish-headers verdict evidence move (shared hour token).
- Phase 4 (more templates) was out of scope.
