# Investigation graph: progress

Plan: `docs/investigation-graph-implementation-plan.md`. Do the tasks in the order listed here; only T3, T4 and T5 may run at the same time.

**Each session:** tick your task's box in the same commit as the task, and do not tick anything else.

## Phase 1: graph from existing endpoints

- [x] T1. Types and canonical ids (Sonnet)
- [x] T2. Merge and confidence (Opus)
- [x] T3. Normalizers: IP, DNS, WHOIS, SSL (Sonnet)
- [ ] T4. Normalizers: URL, file, email address, phishing parse (Sonnet)
- [ ] T5. Plans and seed detection (Sonnet)
- [ ] T6. Runner, hook and page (Opus)
- [ ] T7. Graph canvas, sidebar, filters (Opus)

## Phase 2: persistence, shared indicators, export

- [ ] T8. Store (Sonnet)
- [ ] T10. Export and import (Sonnet)
- [ ] T9. Shared indicators (Sonnet)

## Phase 3 and 4: pivot sources, actors and campaigns

- [ ] T11. Pivot endpoint with ThreatFox (Opus)
- [ ] T12. URLhaus pivot (Sonnet)
- [ ] T13. RIPEstat and urlscan pivots (Sonnet)
- [ ] T14. ATT&CK bundle and attribution gate (Opus)
- [ ] T15. OTX (Sonnet)

## Phase 5: timeline, phishing hand-off, deep pivot

- [ ] T16. Timeline panel (Sonnet)
- [ ] T17. Phishing hand-off (Opus)
- [ ] T18. VirusTotal relationships (Sonnet)

## Tests written ahead

The test files for T1–T10 are already in `tests/graph-*.test.ts` and fail until the code exists. Later tasks write their own tests.
