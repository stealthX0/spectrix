# Spectrix investigation graph: implementation plan for executing agents

Give each agent section 0 plus its own task card; later cards add to the section 0 contracts and say so. Provider request shapes, quotas and the Cytoscape bundle size are from memory, so each provider task starts by checking the provider's public docs.

## Architecture in brief

```
/investigate (new page)
  seed → shared/graph/plan.ts → existing endpoints, called from the browser
       → shared/graph/normalize/* → GraphDelta → shared/graph/merge.ts → Graph
  expand(entity) → same plan, plus GET /api/graph/pivot (new, one source per call)
  Graph → IndexedDB (this device only) → canvas, sidebar, timeline, export
```

- **Storage:** IndexedDB only, on this device. No server-side storage, no D1.
- **Normalizers:** pure functions in `shared/graph/`, one per existing wire type. Existing endpoints do not change.
- **Provenance:** reuses `TrustLevel`, `Reliability` and `Exactness` from `shared/phishing/types.ts`, plus one new field, `basis` (`observed | reported | inferred`).
- **Rendering:** Cytoscape.js, lazy-loaded with the `/investigate` chunk only.
- **Expand:** the browser orchestrates, one endpoint call per step, manual and one hop at a time. New sources go through one pivot endpoint, one source per call.

## 0. Rules and shared contracts (every agent reads this)

### Rules

- Extend only. Do not change the response shape of any existing endpoint or any existing exported type.
- No new dependencies, except `cytoscape` in T7.
- Shared code in `shared/graph/` is pure: no DOM, no network, no `Date.now()` without an injectable `now`.
- A failed, skipped or unconfigured source is always a visible step, never an empty clean result.
- Never store or export email bodies, raw headers or file bytes.
- Finish every task with `npm run typecheck && npm test` passing, one commit per task.
- Tests go in `tests/graph-<topic>.test.ts`, `node:test` style, using the mocking helpers in `tests/helpers.ts`.

### Contract A: types (`shared/graph/types.ts`, built in T1)

- `EntityType`: `ip | domain | url | hash | email | cert | asn | malware | actor | campaign | message`.
- `Basis`: `observed | reported | inferred`.
- `Relation`: `resolves_to | ptr | announced_by | subdomain_of | hosted_on | redirects_to | delivers | cert_covers | nameserver | mail_server | address_at | sent_from | contains_link | has_attachment | communicates_with | member_of_family | attributed_to`.
- `Entity`: `id`, `type`, `value`, `label`, `attrs` (flat string/number/boolean/null map), `tags[]`, `firstSeen`, `lastSeen`, `expanded` (source id → ISO time).
- `Evidence`: `source`, `basis`, `reliability`, `trust`, `exactness` (the last three imported from `shared/phishing/types.ts`), `firstSeen`, `lastSeen`, `collectedAt`, `detail`, `link`.
- `Edge`: `id` (`from|relation|to`), `from`, `to`, `relation`, `evidence[]`, `confidence` (0–1).
- `GraphStep`: `id`, `label`, `source`, `status` (existing `CheckStatus`), `result`, `detail`, `entityId`, `at`.
- `GraphDelta`: `entities[]`, `edges[]`, `steps[]`.
- `Graph`: `entities` and `edges` as id-keyed records.
- `Investigation`: `schemaVersion: 1`, `id`, `title`, `seed {kind, value}`, `createdAt`, `updatedAt`, `graph`, `steps[]`, `notes`.
- `GRAPH_LIMITS`: 2,000 entities, 20 evidence items per edge, 25 neighbours per relation before bundling.

### Contract B: normalizers

- Signature: `normalizeX(data, ctx) → GraphDelta`, where `ctx = { collectedAt: string }`.
- Every `ProviderStatus` in the input becomes one `GraphStep`: ok → `complete`, skipped → `skipped`, otherwise `failed`.

### Contract C: plan steps (`shared/graph/plan.ts`, built in T5)

- `PlanStep`: `id`, `label`, `sourceId`, `path`, `method`, `params` or `body`, `normalizer` (a key into a normalizer map), `active`, `costly`.
- `planFor(entity, { now, allowActive, deep }) → PlanStep[]`.

### Contract D: pivot endpoint (built in T11)

- `GET /api/graph/pivot?source=&type=&value=` returns `PivotResult { source, entity, delta, providers }`.
- Source metadata (id, label, applicable entity types, `costly`) lives in `shared/graph/sources.ts`; the fetch code lives in `worker/_lib/intel/<source>.ts`.

### Order

- T1 → T2 → T3, T4, T5 (parallel) → T6 → T7 → T8, T10 (parallel) → T9.
- T11 → T12 → T13 → T15 → T18, serially: they all touch the source registry, `ratelimit.ts` and `env.ts`.
- T14 after T4. T16 after T7. T17 after T4 and T8.

## Phase 1: graph from existing endpoints

### T1. Types and canonical ids

- **Files:** `shared/graph/types.ts`, `shared/graph/ids.ts`, `tests/graph-ids.test.ts`.
- Build Contract A.
- Add `entityId(type, raw)`, returning null for invalid input, plus `makeEntity`, `makeEdge` and `makeEvidence` helpers with conservative defaults (model them on `makeFinding` in `shared/phishing/findings.ts`).
- Canonical rules:
  - Domains: `normalizeDomain` from `shared/domain.ts`.
  - IPs: `normalizeIP` from `shared/ip.ts`.
  - URLs: lower-case scheme and host, drop the fragment and any credentials.
  - Hashes: lower-case hex.
  - Emails: lower-case.
  - ASN: `AS<number>`.
  - Certificates: `issuer|serial`, lower-cased.
  - Malware, actor, campaign: lower-case, trimmed, spaces collapsed.
- **Tests:** case and trailing-dot folding; IPv6 forms collapse to one id; URL credentials and fragment are stripped; invalid values return null; edge id is stable.

### T2. Merge and confidence

- **Files:** `shared/graph/merge.ts`, `shared/graph/confidence.ts`, `shared/graph/sources.ts` (reliability table only), `tests/graph-merge.test.ts`.
- `mergeDelta(graph, delta) → Graph`, returning a new object:
  - Union `attrs` and `tags`; widen `firstSeen`/`lastSeen`.
  - Evidence with the same `source` and `basis` on an edge replaces the old item.
  - Cap evidence at 20 per edge and stop adding entities at 2,000, emitting a `failed` step that says the cap was hit.
- `edgeConfidence(edge, now)`:
  - Per evidence: basis (0.9 / 0.7 / 0.4) × reliability (1 / 0.75 / 0.5) × freshness (1 under 90 days, 0.7 under a year, 0.4 older; applied to `resolves_to` and `hosted_on` only).
  - Combine as `1 − Π(1 − w)`, one term per distinct source.
- `confidenceLevel`: high ≥ 0.8, medium ≥ 0.5, otherwise low.
- `SOURCE_RELIABILITY`:
  - High: DNS, own HTTP trace, RDAP, CT logs, RIPEstat, abuse.ch.
  - Medium: VirusTotal, urlscan, Shodan, Pulsedive, ipapi.is, OTX passive DNS.
  - Low: OTX pulses, and anything not in the table.
- **Tests:** merging twice is idempotent; same-source evidence is not duplicated; two sources beat one; inferred-only never reaches high; caps hold.

### T3. Normalizers: IP, DNS, WHOIS, SSL

- **Files:** `shared/graph/normalize/{ip,dns,whois,ssl}.ts`, `tests/graph-normalize-infra.test.ts`.
- Input types are in `shared/types.ts`: `IpLookup`, `DnsLookup`, `WhoisResult`, `CertResult`.
- IP:
  - `announced_by` to the ASN (reported; source is the `geoSource` or RIPEstat), with the prefix as an attribute.
  - `ptr` to each reverse-DNS name (observed).
  - `resolves_to` from each Shodan hostname (reported).
  - Pulsedive threats become tags only; T14 handles them.
  - A non-public IP returns the entity and nothing else.
- DNS:
  - A/AAAA → `resolves_to`; NS → `nameserver`; MX → `mail_server`. All observed.
  - `subdomain_of` to the registrable domain (inferred).
- WHOIS:
  - Registrar, dates and age as attributes; nameservers → `nameserver` (reported).
- SSL:
  - Up to 30 `cert` entities, each with `cert_covers` to each of its names (reported).
  - `notBefore`/`notAfter` become `firstSeen`/`lastSeen`.
  - Subdomains become `domain` entities with `subdomain_of`.
- **Tests:** fixture inputs give the expected ids and basis; a skipped provider gives a skipped step and no edges; a private IP gives no edges.

### T4. Normalizers: URL, file, email address, phishing parse

- **Files:** `shared/graph/normalize/{url,file,email,phishing}.ts`, `tests/graph-normalize-indicators.test.ts`.
- URL (`UrlLookup`):
  - `hosted_on` to the host (inferred).
  - Trace hops → `redirects_to` chain (observed); a hop IP → `resolves_to` (observed).
  - `domain.addresses` → `resolves_to`.
  - URLhaus threat and tags as tags.
- File (`FileReputation`):
  - One `hash` entity keyed on SHA-256 when known, with MD5, SHA-1 and names as attributes.
  - MalwareBazaar `signature` and Hybrid Analysis `family` → `malware` entity via `member_of_family` (reported).
- Email address (`EmailCheck` or `EmailReputation`):
  - `address_at` to the domain (inferred); flags as attributes.
- Phishing (`ParseStageResult`, using its `IndicatorSet`):
  - One `message` entity whose value is a digest of subject and date; its only attributes are the subject clipped to 200 characters and the date.
  - `sent_from` to emails, domains and IPs; `contains_link` to URLs; `has_attachment` to hashes.
  - Carry each indicator's `trust` and role into the evidence; basis is `observed`.
- **Tests:** redirect chain order; family node creation; roles and trust on evidence; no body or header text anywhere in the delta (scan the serialized JSON for a marker string).

### T5. Plans and seed detection

- **Files:** `shared/graph/plan.ts`, `tests/graph-plan.test.ts`.
- `detectSeed(raw)`:
  - Wrap `detectInput` from `shared/domain.ts`.
  - Multi-line text with header-like lines (`Received:`, `From:`) is `message`.
  - Kinds are `ip | domain | url | hash | email | message | file`.
- `planFor` per entity type:
  - `ip`: `/api/ip/lookup`.
  - `domain`: `/api/dns/lookup` (type ALL), `/api/domain/whois` (registrable domain only), `/api/domain/ssl?subdomains=1`.
  - `url`: `/api/url/lookup`, `active: true`.
  - `hash`: `/api/file/hash`.
  - `email`: `/api/email/ipqs`, with `/api/email/usercheck` as the declared fallback.
  - `message`: `POST /api/phishing/parse`.
  - Other types: nothing until T11.
- Drop a step when `entity.expanded[sourceId]` is under 24 hours old.
- Drop active steps unless `allowActive`, and costly steps unless `deep`.
- **Tests:** every seed kind maps correctly; a domain has no active step; the freshness skip works.

### T6. Runner hook and page (table view, no graph library yet)

- **Files:** `src/pages/investigate/useInvestigation.ts`, `src/pages/InvestigatePage.tsx`, `src/App.tsx`, `src/components/Layout.tsx`, `src/components/Omnibox.tsx`, `tests/graph-runner.test.ts`.
- Read `src/pages/phishing/hooks.ts` and `src/lib/api.ts` first for the existing patterns.
- Put the queue logic in a pure, testable function that takes an injected `api`:
  - At most 3 concurrent calls.
  - On a 429, wait for `Retry-After` and retry once.
  - Any other error becomes a `failed` step.
  - The IPQS error path runs the UserCheck fallback.
  - After each success: normalize, `mergeDelta`, stamp `expanded`.
- Page:
  - Seed input; a file picker that hashes in the browser (reuse the hashing in `shared/fileAnalysis.ts`).
  - A notice before any active step.
  - Entity table, edge table, and a step list showing failed and skipped sources.
  - An "Expand" button per entity.
- Add the route `/investigate`, a nav entry, and an omnibox action.
- **Tests:** concurrency cap; retry; failure becomes a failed step; fallback.

### T7. Graph canvas, sidebar, filters

- **Files:** `src/pages/investigate/{GraphCanvas,EntitySidebar,FilterBar}.tsx`, `shared/graph/query.ts`, `package.json`, `tests/graph-query.test.ts`.
- Add `cytoscape`, imported only inside the lazy `/investigate` chunk. Record the gzipped chunk size from `vite build` in the commit message.
- `query.ts`:
  - `filterGraph(graph, { relations, sources, from, to, minConfidence })`.
  - `shortestPath(graph, a, b)`, returning the edge chain.
  - `bundle(graph, limit)`, collapsing neighbours over the limit per relation into one "+N" node.
- Canvas:
  - Colour and icon per entity type.
  - Solid edges for observed or reported, dashed for inferred; opacity by confidence.
  - Count badge on bundle nodes.
  - Layout only the newly added neighbourhood.
- Sidebar:
  - Attributes, tags, sources.
  - Per-edge evidence list (source, basis, reliability, dates, link).
  - Expand buttons, including the gated active and deep ones.
  - "Why connected" for two selected nodes.
- **Tests** (`query.ts` only): each filter; path with evidence; bundle counts.

## Phase 2: persistence, shared indicators, export

### T8. Store

- **Files:** `src/lib/graphStore.ts`, `src/pages/investigate/InvestigationList.tsx`, `tests/graph-store.test.ts`.
- Follow the `HistoryStore` injection pattern in `src/lib/phishingHistory.ts`.
- `GraphStore` interface: `list`, `get`, `put`, `delete`, `clear`, `investigationsFor(entityId)`.
- Two implementations: memory (used in tests) and IndexedDB.
  - Database `spectrix-graph`, stores `investigations` and `entityIndex`; the index is rewritten on every `put`.
- Add a "Save investigations on this device" switch (default on) and a clear-all button.
- Every call is guarded and never throws into the UI.
- **Tests** (memory store): round trip; delete removes index rows; a throwing store is survivable; switch off writes nothing.

### T9. Shared indicators

- **Files:** `InvestigationList.tsx`, `EntitySidebar.tsx`, `GraphCanvas.tsx`, `shared/graph/query.ts`, `tests/graph-shared.test.ts`.
- `sharedEntities(currentId, index)` returns, per entity, the other investigations that contain it.
- Show a badge on the node, and a sidebar list with links to those investigations.
- **Tests:** detected across two investigations; cleared after one is deleted.

### T10. Export and import

- **Files:** `shared/graph/export.ts`, `src/pages/investigate/ExportMenu.tsx`, `tests/graph-export.test.ts`.
- Renderers:
  - JSON: the full `Investigation`.
  - CSV: one file for entities, one for edges with flattened evidence.
  - Markdown evidence report.
  - PNG via the canvas.
- Defang Markdown and CSV with `defangText` from `shared/phishing/report.ts`. JSON stays raw so it can be re-imported, and says so in a top-level note.
- `parseStoredGraph(raw)`: model it on `parseStoredReport`. Validate the schema version, clip strings, drop unknown fields, enforce `GRAPH_LIMITS`.
- **Tests:** defanging; JSON round trip; unknown fields dropped; oversized input rejected.

## Phase 3: pivot sources

### T11. Pivot endpoint with ThreatFox

- **Files:** `worker/api/graph/pivot.ts`, `worker/_lib/intel/threatfox.ts`, `shared/graph/sources.ts`, `shared/graph/normalize/pivot.ts`, `worker/routes.ts`, `worker/_lib/ratelimit.ts`, `worker/_lib/internal.ts`, `shared/graph/plan.ts`, `tests/graph-pivot.test.ts`.
- Endpoint:
  - Validate `source` against the registry and `type`/`value` with `entityId`; bad input is a 400.
  - Use `route()`, `cached()`, `track()`, `skipped()` and `takeProviderBudget` exactly as `worker/api/url/lookup.ts` does.
  - Cache for 6 hours when healthy, 120 seconds otherwise.
  - Cost 2 in `costFor`.
  - Block `/api/graph/` in `callInternal`.
- ThreatFox:
  - Uses `ABUSECH_AUTH_KEY`; budget `threatfox` at 500 a day.
  - Applies to `ip`, `domain`, `url`, `hash`.
  - Yields `member_of_family` to a `malware` entity (reported, high reliability), with first/last seen, the ThreatFox confidence as an attribute, and the reference link.
- Add pivot steps to `planFor` from the source metadata.
- **Tests:** no key → skipped with "No ABUSECH_AUTH_KEY configured"; spent budget → skipped; unknown source → 400; "no result" → complete with zero edges; key never in a response; `callInternal` refuses the path.

### T12. URLhaus pivot

- **Files:** `worker/_lib/intel/urlhausPivot.ts`, registry entries, tests.
- Same key.
- `hash` → delivering URLs (`delivers`, dated).
- `domain`/`ip` → listed URLs on that host (`hosted_on`).
- `url` → payload hashes.
- Cap at 25 results.
- **Tests:** each direction; empty result is complete.

### T13. RIPEstat and urlscan pivots

- **Files:** `worker/_lib/intel/{ripestat,urlscanPivot}.ts`, registry entries, tests.
- RIPEstat:
  - No key.
  - `asn` → holder attribute and up to 25 announced prefixes as attributes.
- urlscan:
  - Uses optional `URLSCAN_API_KEY` and the existing `urlscan` budget.
  - `domain`/`ip` → `resolves_to` and `announced_by` from past scans, with the scan time as `lastSeen` (reported, medium).
- At most 4 outbound fetches per call.
- **Tests:** mock count ≤ 4; scan dates carried.

### T15. OTX

- **Files:** `worker/_lib/intel/otx.ts`, `worker/_lib/env.ts`, `wrangler.toml` (comment line), registry entry, tests.
- Before coding, confirm the free tier still exists and report back if not.
- New optional `OTX_API_KEY`; budget `otx` at 1,000 a day.
- Passive DNS rows → dated `resolves_to` (reported, medium).
- Pulses → tags, plus attribution claims passed to the gate from T14.
- **Tests:** no key → skipped; dated edges; pulse adversary does not create an actor node on its own.

## Phase 4: actors and campaigns

### T14. ATT&CK bundle and attribution gate

- **Files:** `scripts/extract-attack.mjs`, `src/data/attack-groups.json`, `shared/graph/attribution.ts`, changes to `normalize/file.ts`, `normalize/ip.ts` and `normalize/pivot.ts`, `tests/graph-attribution.test.ts`.
- Script: reduce the public ATT&CK enterprise STIX file to groups (id, name, aliases) and software (name, aliases, group ids). Commit the output.
- `applyAttribution(delta, claims)`:
  - A family that matches ATT&CK software gets `attributed_to` to each group (inferred, with the fixed detail "family is used by this group; this does not attribute the sample").
  - Any other actor or campaign claim creates a node only with two independent sources, or ThreatFox confidence ≥ 75; otherwise it becomes a tag.
- **Tests:** alias match; single weak claim → tag only; two sources → node; edge is always inferred.

## Phase 5: timeline, phishing hand-off, deep pivot

### T16. Timeline panel

- **Files:** `src/pages/investigate/Timeline.tsx`, `shared/graph/query.ts`, tests.
- `timelineEvents(graph)`: one event per evidence date (`firstSeen`, `lastSeen`), sorted.
- Hand-built SVG strip; dragging a range sets the time filter.
- **Tests:** ordering; range filter.

### T17. Phishing hand-off

- **Files:** `src/pages/phishing/InvestigationDashboard.tsx`, `shared/graph/normalize/phishing.ts`, `src/App.tsx`, tests.
- Add an "Open in graph" button:
  - Build a delta from the parse result plus the sender, link and attachment stage data already passed in as props, reusing the T3/T4 normalizers on their lookup payloads.
  - Save through `GraphStore` and navigate to `/investigate/<id>`.
- Add that route parameter in `App.tsx`.
- **Tests:** message-rooted graph has sender, link, IP and hash nodes; no body text stored.

### T18. VirusTotal relationships

- **Files:** `worker/_lib/intel/vtRelations.ts`, registry entry (`costly: true`), tests.
- One relationship per call (resolutions, or communicating files), drawing on the existing `virustotal` budget.
- A 403 is a failed step saying the relationship is not available on the public API.
- **Tests:** only planned when `deep`; budget drawn; 403 handled.

## Closing step for each phase

- Update `README.md` (API table, quota notes) and `docs/investigation-graph.md` (what leaves the app, source reliability table, limits) for what the phase added.

## To verify before the provider tasks

- Cytoscape's gzipped chunk size (expected roughly 110–130 KB) and that it stays out of the main bundle.
- urlscan.io search quota, with and without a key.
- AlienVault OTX is still free under LevelBlue.
- Which VirusTotal relationships the public API allows; its terms are non-commercial only.
- KV writes: each budgeted pivot costs one or two of the 1,000 daily writes, so new sources get a daily budget only.

## Deferred

- Opt-in D1 sync, STIX export, a merged all-investigations graph, Mnemonic passive DNS, automatic multi-hop expansion.
