# PBQ independent audit coverage

Per template, variant and level: which seeds (with template version) were manually reviewed in Pass A (key
defensibility) and Pass B (deeper checks), and which were not. Mechanical checks (Part 1) cover every template, level and
variant automatically; see `npm run audit:pbq:deep`.

Format: `templateId@version L<level> seed <n> (variant)`.

## Pass A

Each template also had an aggregate option review (`npx tsx scripts/pbq-review.ts <id> --seeds 40`: every prompt and
option wording across 40 seeds × 3 levels with how often it was keyed), so every option wording was judged, not only
those in the rendered PBQs. Rendered with `npx tsx scripts/pbq-audit-render.ts show <id> <seed> <level>`.

### Incident Response
- ir-p0@6: L2 seed 1 (break-hash); L1 seed 19 (break-gap, custody task and Exhibit B); L3 seed 1001 (mixed-zones, Exhibit A and Patient Zero with UTC conversion by hand). Not rendered: break-unsigned (seen in the aggregate only).
- ir-cloud@6 (fixed → 7): L2 seed 2002 (far-sydney). Other far-* variants differ only in the remote city (aggregate only). L1 and L3: aggregate only.
- ir-metrics@5: L2 seed 3003 (fp-2), every metric recomputed by hand. fp-1, fp-3 and L3 mixed-zones: aggregate only.

## Pass B

## Not manually reviewed
