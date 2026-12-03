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
