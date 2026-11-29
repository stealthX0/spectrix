# Spectrix investigation graph: implementation plan for executing agents

Give each agent section 0 plus its own task card. Section 0 is the contract: names, signatures and file paths in it are exact, and the test files for T1–T10 already import them. If a card and section 0 disagree, section 0 wins; report the conflict instead of guessing.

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

- Shared code in `shared/graph/` is pure: no DOM, no network, no `Date.now()` (take `now: number` or `ctx.collectedAt`). It is compiled by both tsconfigs (browser and worker), so it must not import from `src/` or `worker/`.
- A failed, skipped or unconfigured source is always a visible `GraphStep`, never an empty clean result.
- Never store or export email bodies, raw headers or file bytes.
- Finish every task with `npm run typecheck` passing and `npm test` showing no failures other than `tests/graph-*.test.ts` files that belong to tasks not yet ticked in `docs/graph-progress.md` (they fail on a missing import until their task is done). Your own task's test file must pass in full.
- Tests go in `tests/graph-<topic>.test.ts`, `node:test` style (run by `tsx`). `tests/` is not type-checked. Worker tests (T11 onward) use `mockFetch`, `jsonRes` and `ctxFor` from `tests/helpers.ts`; the pure tests (T1–T10) need no helpers.
- Ids are opaque. Never split an entity id or edge id to recover its parts; use the object's fields.
- Any value that `entityId` rejects is skipped silently (no entity, no edge, no error).

### Contract A: types (`shared/graph/types.ts`, built in T1)

```ts
import type { CheckStatus, Exactness, Reliability, TrustLevel } from '../phishing/types';

export type EntityType = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'cert' | 'asn' | 'malware' | 'actor' | 'campaign' | 'message';
export const ENTITY_TYPES: readonly EntityType[];           // all eleven, in the order above
export type Basis = 'observed' | 'reported' | 'inferred';
export type Relation =
  | 'resolves_to' | 'ptr' | 'announced_by' | 'subdomain_of' | 'alias_of' | 'hosted_on' | 'redirects_to' | 'delivers'
  | 'cert_covers' | 'nameserver' | 'mail_server' | 'address_at' | 'sent_from' | 'contains_link' | 'has_attachment'
  | 'communicates_with' | 'member_of_family' | 'attributed_to';
export const RELATIONS: readonly Relation[];
export type AttrValue = string | number | boolean | null;

export interface Entity {
  id: string; type: EntityType; value: string; label: string;
  attrs: Record<string, AttrValue>; tags: string[];
  firstSeen: string | null; lastSeen: string | null;       // ISO 8601
  expanded: Record<string, string>;                         // sourceId → ISO time of the last successful expand
}
export interface Evidence {
  source: string;                                           // one of the SRC strings in shared/graph/sources.ts
  basis: Basis; reliability: Reliability; trust: TrustLevel; exactness: Exactness;
  firstSeen: string | null; lastSeen: string | null; collectedAt: string;
  detail: string | null; link: string | null;
}
export interface Edge { id: string; from: string; to: string; relation: Relation; evidence: Evidence[]; confidence: number } // 0–1
export interface GraphStep {
  id: string; label: string; source: string; status: CheckStatus;
  result: string | null; detail: string | null; entityId: string | null; at: string;
}
export interface AttributionClaim { kind: 'actor' | 'campaign'; name: string; source: string; subjectId: string; confidence: number | null }
export interface GraphDelta { entities: Entity[]; edges: Edge[]; steps: GraphStep[]; claims?: AttributionClaim[] } // claims: T14
export interface Graph { entities: Record<string, Entity>; edges: Record<string, Edge> }
export type SeedKind = 'ip' | 'domain' | 'url' | 'hash' | 'email' | 'asn' | 'message' | 'file';
export interface Investigation {
  schemaVersion: 1; id: string; title: string; seed: { kind: SeedKind; value: string };
  createdAt: string; updatedAt: string; graph: Graph; steps: GraphStep[]; notes: string;
}
export type NormalizerKey = 'ip' | 'dns' | 'whois' | 'ssl' | 'url' | 'file' | 'email' | 'phishing' | 'pivot';
export interface NormalizeCtx { collectedAt: string }
export const GRAPH_LIMITS = { maxEntities: 2000, maxEdges: 10000, maxEvidencePerEdge: 20, bundleThreshold: 25, maxSteps: 500 } as const;
export const emptyGraph: () => Graph;                       // { entities: {}, edges: {} }
```

- For a `message` seed, `Investigation.seed.value` is the message entity's digest, never the pasted text.

### Contract A2: ids and helpers (`shared/graph/ids.ts`, built in T1)

```ts
export function entityId(type: EntityType, raw: string): string | null;       // `${type}:${canonical}`, null when invalid
export function certValue(issuer: string, serial: string): string;            // `${issuer}|${serial}`
export function edgeId(from: string, relation: Relation, to: string): string; // `${from}|${relation}|${to}`
export function makeEntity(type: EntityType, raw: string, init?: Partial<Pick<Entity, 'label' | 'attrs' | 'tags' | 'firstSeen' | 'lastSeen'>>): Entity | null;
export function makeEvidence(init: Pick<Evidence, 'source' | 'basis' | 'collectedAt'> & Partial<Evidence>): Evidence;
export function makeEdge(from: string, relation: Relation, to: string, evidence: Evidence[]): Edge;   // confidence 0 until merged
export function makeStep(init: Pick<GraphStep, 'id' | 'label' | 'source' | 'status' | 'at'> & Partial<GraphStep>): GraphStep;
export function stepsFromProviders(providers: ProviderStatus[], entityId: string | null, at: string): GraphStep[];
```

- `makeEntity`: `value` is the canonical value (the id without the `type:` prefix); `label` defaults to `value`; `attrs {}`, `tags []`, dates null, `expanded {}`.
- `makeEvidence` defaults: `reliability 'medium'`, `trust 'derived'`, `exactness 'related'`, dates null, `detail null`, `link null`. Normalizers always pass `reliability: reliabilityOf(source)`.
- `makeStep` defaults: `result null`, `detail null`, `entityId null`.
- `stepsFromProviders`: one step per `ProviderStatus` (`shared/types.ts`). `label` and `source` are the provider `name`; id is `` `${name}|${entityId ?? ''}` ``.
  - `skipped: true` → `skipped`, `detail` = `error`.
  - `ok: true` → `complete`, `result 'ok'`.
  - otherwise → `failed`, `detail` = `error`.

### Contract B: normalizers (`shared/graph/normalize/*.ts`)

- Signature: `normalizeX(data, ctx: NormalizeCtx) → GraphDelta`. Exact names are in T3 and T4.
- Input with a `providers` array: steps come from `stepsFromProviders`.
- Input without one (`WhoisResult`, `CertResult`, `ParseStageResult`): exactly one synthetic `complete` step, named in the card, with id `` `${label}|${root id}` ``.
- Every step carries the root entity's id as `entityId` (null when there is no valid root) and `ctx.collectedAt` as `at`. Evidence `collectedAt` is `ctx.collectedAt`.
- Evidence `source` strings come from `SRC` in `shared/graph/sources.ts` (T2), never free text.
- `subdomain_of`, `address_at` and `hosted_on` (URL → its own host) are structural: basis `inferred`, source `SRC.spectrix`.
- The registrable domain comes from `registrableOf` in `shared/phishing/domains.ts`.

### Contract C: plan steps (`shared/graph/plan.ts`, built in T5)

```ts
export interface PlanStep {
  id: string;                     // `${sourceId}:${entity.id}`
  label: string; sourceId: string; path: string; method: 'GET' | 'POST';
  params?: Record<string, string>; body?: unknown;
  normalizer: NormalizerKey; active: boolean; costly: boolean;
  fallback?: PlanStep;            // run when this step does not succeed
}
export function detectSeed(raw: string): { kind: SeedKind; value: string } | null;
export function planFor(entity: Pick<Entity, 'id' | 'type' | 'value' | 'expanded'>, opts: { now: number; allowActive?: boolean; deep?: boolean }): PlanStep[];
export function messagePlan(input: PhishingInput): PlanStep;   // PhishingInput from shared/phishing/types.ts
```

### Contract D: pivot endpoint (built in T11)

- `GET /api/graph/pivot?source=&type=&value=` returns `PivotResult { source: string; entity: { id: string; type: EntityType; value: string }; delta: GraphDelta; providers: ProviderStatus[] }`.
- The worker builds the delta. Source metadata lives in `shared/graph/sources.ts` as `PIVOT_SOURCES: PivotSource[]` with `PivotSource { id: string; label: string; types: EntityType[]; costly: boolean; evidenceSource: string }`.
- Fetch code lives in `worker/_lib/intel/<source>.ts`; raw-response-to-delta code lives in `shared/graph/normalize/pivot.ts`.

### Order

Run strictly in this sequence. The only tasks that may run at the same time are T3, T4 and T5.

```
T1 → T2 → (T3 ∥ T4 ∥ T5) → T6 → T7 → T8 → T10 → T9
   → T11 → T12 → T13 → T14 → T15 → T16 → T17 → T18
```

- T14 runs after T13 and before T15: it needs ThreatFox confidence and `normalize/pivot.ts` from T11, and T15 feeds its gate.
- T10 runs after T8 (import writes to the store) and before T9.
- T16 runs after T9 because both edit `shared/graph/query.ts`.
- Documentation is owned by the last task of each phase: T7 (phase 1), T9 (phase 2), T15 (phases 3 and 4), T18 (phase 5). See "Closing step".

## Phase 1: graph from existing endpoints

### T1. Types and canonical ids

- **Files:** `shared/graph/types.ts`, `shared/graph/ids.ts`, `tests/graph-ids.test.ts`.
- Build Contracts A and A2. Model the `make*` helpers on `makeFinding` in `shared/phishing/findings.ts`.
- Canonical rules for `entityId` (trim first; empty → null):
  - `domain`: strip one leading `*.`, then `normalizeDomain` from `shared/domain.ts`.
  - `ip`: `normalizeIP` from `shared/ip.ts`.
  - `url`: `new URL(raw)`; only `http:` and `https:`; clear `username`, `password` and `hash`; use `href`. Null on a parse error.
  - `hash`: `normalizeHash` from `shared/fileHash.ts` (32, 40 or 64 hex), `.hash`.
  - `email`: `parseEmail` from `shared/domain.ts`, then `` `${local}@${domain}` `` lower-cased.
  - `asn`: `/^(?:AS)?(\d{1,10})$/i` → `AS<number>` without leading zeros.
  - `cert`: lower-case, whitespace collapsed; must contain `|` with a non-empty part on each side. Build the raw value with `certValue`.
  - `malware`, `actor`, `campaign`: lower-case, trimmed, whitespace collapsed; null when longer than 120 characters.
  - `message`: must match `/^[a-f0-9]{32}$/` after lower-casing (the digest from T4).
- **Tests:** case and trailing-dot folding; IPv6 forms collapse to one id; URL credentials and fragment are stripped; invalid values return null; edge id is stable; helper defaults; provider-to-step mapping.

### T2. Merge and confidence

- **Files:** `shared/graph/merge.ts`, `shared/graph/confidence.ts`, `shared/graph/sources.ts` (source names and reliability only), `tests/graph-merge.test.ts`.
- `sources.ts`:
  - `SRC` (exact strings): `dns 'DNS'`, `trace 'Redirect trace'`, `rdap 'RDAP'`, `apilayer 'APILayer WHOIS'`, `ctlogs 'ctlogs.dev'`, `crtsh 'crt.sh'`, `ripestat 'RIPEstat'`, `urlhaus 'URLhaus'`, `threatfox 'ThreatFox'`, `malwarebazaar 'MalwareBazaar'`, `attack 'MITRE ATT&CK'`, `spectrix 'Spectrix'`, `virustotal 'VirusTotal'`, `urlscan 'urlscan.io'`, `shodan 'Shodan InternetDB'`, `pulsedive 'Pulsedive'`, `ipapiis 'ipapi.is'`, `ipwhois 'ipwho.is'`, `ipapico 'ipapi.co'`, `hybrid 'Hybrid Analysis'`, `ipqs 'IPQualityScore'`, `usercheck 'UserCheck'`, `message 'Submitted message'`, `otxPdns 'OTX passive DNS'`, `otxPulse 'OTX pulses'`.
  - `SOURCE_RELIABILITY: Record<string, Reliability>`: high for `dns` through `spectrix` in the list above; medium for `virustotal` through `otxPdns`; low for `otxPulse`.
  - `reliabilityOf(source: string): Reliability`: exact lookup, `'low'` when absent.
- `mergeDelta(graph: Graph, delta: GraphDelta, now: number): { graph: Graph; steps: GraphStep[] }`. Never mutates its inputs.
  - Entities: new non-null attrs override, null never overrides; tags are a de-duplicated union; `firstSeen` is the earliest non-null, `lastSeen` the latest; `expanded` keeps the later time per source; an existing label is kept.
  - Entity cap: once the graph has `maxEntities`, new entities are dropped. Return one extra step: id `graph-cap`, source `SRC.spectrix`, label `Graph size limit`, status `failed`, detail naming the limit and the number dropped.
  - Edges whose `from` or `to` is not in the merged graph are dropped.
  - Evidence with the same `source` and `basis` replaces the old item, keeping the earliest `firstSeen` and latest `lastSeen` of the two.
  - Evidence cap: keep the `maxEvidencePerEdge` items with the highest weight (ties: newest `collectedAt`).
  - Every touched edge gets `confidence = edgeConfidence(edge, now)`.
  - `steps` is `delta.steps` plus the cap step, if any.
- `edgeConfidence(edge: Edge, now: number): number`, rounded to 3 decimals:
  - Weight per evidence = basis (observed 0.9, reported 0.7, inferred 0.4) × reliability (high 1, medium 0.75, low 0.5) × freshness.
  - Freshness applies to `resolves_to` and `hosted_on` only. Age is `now` minus `lastSeen ?? firstSeen ?? collectedAt`: under 90 days 1, under 365 days 0.7, older 0.4.
  - Per source take the highest weight, then combine as `1 − Π(1 − w)`.
  - If every evidence item is `inferred`, cap the result at 0.75.
- `confidenceLevel(c: number): 'high' | 'medium' | 'low'`: high ≥ 0.8, medium ≥ 0.5, otherwise low.
- **Tests:** merging twice is idempotent; same-source evidence is not duplicated; two sources beat one; inferred-only never reaches high; caps hold; inputs are not mutated.

### T3. Normalizers: IP, DNS, WHOIS, SSL

- **Files:** `shared/graph/normalize/{ip,dns,whois,ssl}.ts`, `tests/graph-normalize-infra.test.ts`.
- Input types are in `shared/types.ts`.
- `normalizeIpLookup(data: IpLookup, ctx)` in `ip.ts`:
  - `ip` entity with attrs `scope`, `country` (`geo.countryCode`), `org`, `asn`, `prefix` (from `network`); `flags` become tags.
  - `isPublic === false`: return the entity and the provider steps, nothing else.
  - `network.asn` → `asn` entity (attr `org`); edge ip `announced_by` asn, reported. Source is `SRC.ipapiis`, `SRC.ipwhois` or `SRC.ipapico` according to `geoSource`, or `SRC.ripestat` when `geoSource` is null.
  - Each `reverseDns` name → edge ip `ptr` domain, observed, `SRC.dns`.
  - Each `exposure.hostnames` name → edge domain `resolves_to` ip, reported, `SRC.shodan`.
  - Each `pulsedive.threats[].name` → tag `threat:<name>` on the ip. No entity.
- `normalizeDnsLookup(data: DnsLookup, ctx)` in `dns.ts`. All edges observed, `SRC.dns`:
  - Root is the `domain` entity for `data.name`; if that is not a valid domain, return the steps only.
  - The edge starts at the record's own `name` (falling back to the root).
  - A/AAAA → `resolves_to` ip. NS → `nameserver` domain. CNAME → `alias_of` domain.
  - MX → `mail_server` domain; the host is the last whitespace-separated token of `data` (`"10 mx.example.com."`).
  - Other record types are ignored.
  - If `registrableOf(root)` differs from the root: edge root `subdomain_of` registrable domain (structural).
- `normalizeWhois(data: WhoisResult, ctx)` in `whois.ts`:
  - `domain` entity with attrs `registrar` (`registrar.name`), `registered`, `expires` (from `dates`), `ageDays`, `whoisRegistered`.
  - Each nameserver → edge domain `nameserver` domain, reported; source `SRC.rdap` or `SRC.apilayer` according to `data.source`.
  - Synthetic step: label `WHOIS / RDAP`, that source, result `registered` or `not registered`.
- `normalizeCerts(data: CertResult, ctx)` in `ssl.ts`:
  - First 30 `certificates`. Each → `cert` entity (`certValue(issuer, serial)`), label `commonName`, attrs `issuer`, `serial`, `notBefore`, `notAfter`; entity `firstSeen`/`lastSeen` are `notBefore`/`notAfter`.
  - Edge cert `cert_covers` domain for each of its first 50 `names`, reported, source `SRC.ctlogs` or `SRC.crtsh` according to `data.source`, evidence dates as above.
  - Each entry of `subdomains` (when not null) → `domain` entity with `subdomain_of` to `data.domain` (structural).
  - Synthetic step: label `Certificate Transparency`, that source, result `<n> certificates` where n is the number of `cert` entities created (the word is always plural).
- **Tests:** fixture inputs give the expected ids and basis; a skipped provider gives a skipped step and no edges; a private IP gives no edges.

### T4. Normalizers: URL, file, email address, phishing parse

- **Files:** `shared/graph/normalize/{url,file,email,phishing}.ts`, `tests/graph-normalize-indicators.test.ts`.
- `normalizeUrlLookup(data: UrlLookup, ctx)` in `url.ts`:
  - `url` entity for `data.url`, attrs `verdict`, `score`.
  - Every URL in the delta (the seed and each trace hop) gets `hosted_on` to its host: an `ip` entity when the host is an IP literal, otherwise a `domain` (structural).
  - `trace.hops` in order: edge hop[i] `redirects_to` hop[i+1], observed, `SRC.trace`, detail `HTTP <status>`.
  - A hop with `ip` and a domain host: edge domain `resolves_to` ip, observed, `SRC.trace`.
  - `domain.addresses` → edge `domain.name` `resolves_to` ip, observed, `SRC.dns`.
  - `intel.urlhaus.threat` → tag `threat:<threat>`; `intel.urlhaus.tags` → tags.
- `normalizeFileReputation(data: FileReputation, ctx)` in `file.ts`:
  - One `hash` entity keyed on `data.sha256 ?? data.hash`; `malwarebazaar.tags` become tags.
  - Attrs, where known: the input `hash` under its `algo` name; `sha256`; VirusTotal's `md5` and `sha1`; `name` (`virustotal.meaningfulName ?? malwarebazaar.fileName`); `fileType` (`malwarebazaar.fileType ?? hybrid.fileType`).
  - `malwarebazaar.signature` → `malware` entity; edge hash `member_of_family` malware, reported, `SRC.malwarebazaar`, `firstSeen` and `link` from MalwareBazaar.
  - `hybrid.family` → the same with `SRC.hybrid`. The same family from both sources is one edge with two evidence items.
- `normalizeEmailAddress(data: EmailCheck | EmailReputation, ctx)` in `email.ts`:
  - `email` and `domain` entities; edge email `address_at` domain (structural).
  - Tell the two inputs apart with `'recentAbuse' in data` (the IPQS fraud score is not kept).
  - `EmailReputation` attrs: `valid`, `disposable`, `recentAbuse`, `leaked`, `honeypot`, `freeProvider`.
  - `EmailCheck` attrs: `disposable`, `spam`, `publicDomain`, `roleAccount`, `mx`, `domainAgeDays`.
- `normalizePhishingParse(data: ParseStageResult, ctx)` and `messageDigest(subject: string | null, date: string | null): string` in `phishing.ts`:
  - `messageDigest` is `md5` (from `shared/fileAnalysis.ts`) of the UTF-8 bytes of `` `${subject ?? ''}\n${date ?? ''}` ``.
  - Subject is `content.subject`; date is `forensics?.summary.date ?? null`.
  - One `message` entity: value is the digest, label is the subject clipped to 80 characters (or `Message`), no tags. Attrs are exactly `subject` (clipped to 200) and `date`; both keys are always present, null when unknown.
  - All edges start at the message: basis observed, source `SRC.message`, exactness `exact`.
  - `sent_from` → each `indicators.emails` address and `indicators.domains` domain: trust `unverified`, detail is the roles joined with `, `.
  - `sent_from` → each `indicators.ips` ip: trust is the indicator's own `trust`, detail is its `role`.
  - `contains_link` → each `indicators.urls` URL: trust `unverified`.
  - `has_attachment` → each `indicators.attachments` item that has a `hash`: `hash` entity with attrs `name` (`filename`) and `size`.
  - Synthetic step: label `Message parse`, source `SRC.message`.
  - Read nothing else from the input: not `content.text`, not `links`, not header values.
- **Tests:** redirect chain order; family node creation; roles and trust on evidence; no body or header text anywhere in the delta (scan the serialized JSON for a marker string).

### T5. Plans and seed detection

- **Files:** `shared/graph/plan.ts`, `tests/graph-plan.test.ts`.
- `detectSeed(raw)`:
  - `message` when the text has a line break and at least two lines matching `/^(received|from|to|subject|date|message-id|return-path):/i`; `value` is the text unchanged.
  - Otherwise wrap `detectInput` from `shared/domain.ts`: `ipv4`/`ipv6` → `ip`; `domain`, `url`, `hash`, `email`, `asn` unchanged; `cve` and `text` → null.
  - Never returns `file`: the page sets that kind itself after hashing a picked file.
- `planFor` per entity type (source id, path, parameters):

| Type | `sourceId` | Path | Params | Normalizer | Notes |
|---|---|---|---|---|---|
| `ip` | `ip-lookup` | `/api/ip/lookup` | `q` | `ip` | |
| `domain` | `dns` | `/api/dns/lookup` | `name`, `type: 'ALL'` | `dns` | |
| `domain` | `whois` | `/api/domain/whois` | `domain` | `whois` | only when `registrableOf(value) === value` |
| `domain` | `ssl` | `/api/domain/ssl` | `domain`, `subdomains: '1'` | `ssl` | |
| `url` | `url-lookup` | `/api/url/lookup` | `q` | `url` | `active: true` |
| `hash` | `file-hash` | `/api/file/hash` | `hash` | `file` | |
| `email` | `email-reputation` | `/api/email/ipqs` | `email` | `email` | `fallback`: `/api/email/usercheck`, same `sourceId` and params, id ends in `:fallback` |

  - All are `GET` and `costly: false`. Every other type returns `[]` (pivot steps arrive in T11).
- `messagePlan(input)`: `POST /api/phishing/parse`, `body: input`, `sourceId 'phishing-parse'`, normalizer `phishing`, id `phishing-parse:seed`. The page uses it once for a message seed; the text is never stored, so a `message` entity cannot be re-expanded.
- Drop a step when `expanded[sourceId]` is under 24 hours before `now`.
- Drop active steps unless `allowActive`, and costly steps unless `deep`. A URL therefore has no steps until the user allows active checks.
- **Tests:** every seed kind maps correctly; a domain has no active step; the freshness skip works.

### T6. Runner, hook and page (table view, no graph library yet)

- **Files:** `shared/graph/normalize/index.ts`, `src/pages/investigate/runner.ts`, `src/pages/investigate/useInvestigation.ts`, `src/pages/InvestigatePage.tsx`, `src/App.tsx`, `src/components/Layout.tsx`, `src/lib/omnibox.ts`, `tests/graph-runner.test.ts`.
- Read `src/pages/phishing/hooks.ts` and `src/lib/api.ts` first for the existing patterns.
- `normalize/index.ts`: `NORMALIZERS: Record<NormalizerKey, (data: never, ctx: NormalizeCtx) => GraphDelta>` and `normalize(key, data: unknown, ctx)`. The `pivot` entry returns an empty delta until T11.
- `runner.ts` (pure, no React):

```ts
export type ApiFn = (path: string, opts?: { params?: Record<string, string>; method?: 'GET' | 'POST'; body?: unknown }) => Promise<{ data: unknown; cached: boolean }>;
export interface RunnerDeps {
  api: ApiFn;
  normalize: (key: NormalizerKey, data: unknown, ctx: NormalizeCtx) => GraphDelta;
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  concurrency?: number;            // default 3
}
export function runSteps(graph: Graph, entityId: string | null, steps: PlanStep[], deps: RunnerDeps): Promise<{ graph: Graph; steps: GraphStep[] }>;
```

  - At most `concurrency` calls in flight. Each call is `api(step.path, { params: step.params, method: step.method, body: step.body })`.
  - Errors are read by duck typing (`status`, `code`, `retryAfter`, `message`), which matches `ApiClientError`.
  - Status 429 with `retryAfter` between 1 and 30: `sleep(retryAfter * 1000)`, then retry once.
  - Code `NOT_CONFIGURED` or `PROVIDER_BUDGET`: a `skipped` step, never retried. Anything else (including an error without a `code`): a `failed` step. Both carry the error message as `detail`, with id `step.id`, label `step.label`, source `step.sourceId`, the `entityId` argument and the ISO form of `now()` as `at`.
  - A step that does not succeed and has a `fallback`: record its step as above, then run the fallback as its own step.
  - On success: normalize with { collectedAt: <ISO of now()> }, apply attribute if given, then mergeDelta. Then set expanded[sourceId] on the entity (when entityId is not null) to the same ISO time, unless the delta has steps and either none is complete or any one failed: a response in which a provider failed is not a successful expand, and the source is planned again next time so the analyst can retry. Skipped providers do not block the stamp (an unconfigured provider would otherwise block it forever). A step that did not succeed sets nothing.
  - The input graph is never mutated.
  - Returned `steps` are in completion order.
- `useInvestigation.ts`: React state around `detectSeed`, `planFor`, `messagePlan` and `runSteps`, using `api` from `src/lib/api.ts`.
- Page:
  - Seed input; a file picker that hashes in the browser with `hashBytes` from `shared/fileAnalysis.ts` and seeds the SHA-256 as kind `file`.
  - A notice before any active step.
  - Entity table, edge table, and a step list showing failed and skipped sources.
  - An "Expand" button per entity.
- Add the route `/investigate` (lazy, like the other pages) and a nav entry.
- Omnibox: do not change `routeFor` results (`tests/frontend.test.ts` covers them). Add `investigateRouteFor(raw): Route | null` to `src/lib/omnibox.ts`, returning `/investigate?q=<value>` for any `detectSeed` hit, and show it as a second action in `Omnibox.tsx`.
- **Tests:** concurrency cap; retry; failure becomes a failed step; unconfigured becomes skipped; fallback.

### T7. Graph canvas, sidebar, filters

- **Files:** `src/pages/investigate/{GraphCanvas,EntitySidebar,FilterBar}.tsx`, `src/pages/InvestigatePage.tsx` (mount them), `shared/graph/query.ts`, `package.json`, `package-lock.json`, `tests/graph-query.test.ts`.
- Add `cytoscape`, imported only inside the lazy `/investigate` chunk. Record the gzipped chunk size from `vite build` in the commit message (expect about 140 KB; see "Verified facts").
- `query.ts`:

```ts
export interface GraphFilter { relations?: Relation[]; sources?: string[]; from?: string; to?: string; minConfidence?: number; keep?: string[] }
export function filterGraph(graph: Graph, f: GraphFilter): Graph;
export function shortestPath(graph: Graph, a: string, b: string): Edge[] | null;
export interface Bundle { id: string; hub: string; relation: Relation; count: number; members: string[] }
export function bundle(graph: Graph, limit?: number): { graph: Graph; bundles: Bundle[] };
```

  - `filterGraph`: an edge stays when it passes every filter that is set. `sources`: at least one evidence item from a listed source. `from`/`to` (ISO): at least one evidence item whose range `firstSeen ?? collectedAt` to `lastSeen ?? collectedAt` overlaps. Entities kept: endpoints of kept edges plus `keep`. An empty filter returns the graph unchanged.
  - `shortestPath`: edges are treated as undirected; fewest edges wins; `[]` when `a === b`; null when there is no path or an id is unknown.
  - `bundle`: default limit `GRAPH_LIMITS.bundleThreshold`. Per hub and relation, look only at leaf neighbours (entities with exactly one edge). When there are more than `limit`, keep the `limit` with the highest edge confidence (ties by id) and remove the rest from the returned graph; the `Bundle` lists the removed ids.
- Canvas:
  - Colour and icon per entity type.
  - Solid edges for observed or reported, dashed for inferred; opacity by confidence.
  - A "+N" node per bundle.
  - Layout only the newly added neighbourhood.
- Sidebar:
  - Attributes, tags, sources.
  - Per-edge evidence list (source, basis, reliability, dates, link).
  - Expand buttons, including the gated active and deep ones.
  - "Why connected" for two selected nodes (`shortestPath`).
- **Tests** (`query.ts` only): each filter; path with evidence; bundle counts.
- **Closing step:** phase 1 documentation.

## Phase 2: persistence, shared indicators, export

### T8. Store

- **Files:** `src/lib/graphStore.ts`, `src/pages/investigate/InvestigationList.tsx`, `src/pages/investigate/useInvestigation.ts` (save after each run), `src/pages/InvestigatePage.tsx` (mount the list), `tests/graph-store.test.ts`.
- Dependency injection follows `src/lib/phishingHistory.ts`, but the store is asynchronous:

```ts
export interface InvestigationSummary { id: string; title: string; seed: Investigation['seed']; updatedAt: string; entityCount: number; edgeCount: number }
export interface GraphStore {
  list(): Promise<InvestigationSummary[]>;                 // newest updatedAt first
  get(id: string): Promise<Investigation | null>;
  put(inv: Investigation): Promise<void>;
  delete(id: string): Promise<void>;
  clear(): Promise<void>;
  investigationsFor(entityId: string): Promise<string[]>;
  entityIndex(): Promise<Record<string, string[]>>;        // entity id → investigation ids
}
export function memoryGraphStore(): GraphStore;
export function indexedDbGraphStore(): GraphStore;         // database `spectrix-graph`, stores `investigations` and `entityIndex`
export const GRAPH_SAVE_ENABLED_KEY = 'spectrix.graph.save.enabled';
export function saveInvestigation(inv: Investigation, opts: { store: GraphStore; flags?: HistoryStore }): Promise<boolean>;
export function loadInvestigation(id: string, store: GraphStore): Promise<Investigation | null>;
export function listInvestigations(store: GraphStore): Promise<InvestigationSummary[]>;
export function deleteInvestigation(id: string, store: GraphStore): Promise<boolean>;
export function clearInvestigations(store: GraphStore): Promise<boolean>;
export function sharedIndex(store: GraphStore): Promise<Record<string, string[]>>;
```

  - The five wrappers never throw: on a store error they return `false`, `null`, `[]` or `{}`.
  - `saveInvestigation` writes nothing and returns `false` when `flags.read(GRAPH_SAVE_ENABLED_KEY, true)` is false. `flags` defaults to `browserStore` from `phishingHistory.ts`.
  - The entity index is rewritten on every `put` and cleaned on `delete` and `clear`; `investigationsFor` returns ids in the order they were first saved.
  - The memory store keeps its own copies (`structuredClone` on `put` and `get`).
- UI: a "Save investigations on this device" switch (default on) and a clear-all button. Components call the wrappers only.
- **Tests** (memory store): round trip; delete removes index rows; a throwing store is survivable; switch off writes nothing.

### T10. Export and import

- **Files:** `shared/graph/export.ts`, `src/pages/investigate/ExportMenu.tsx`, `src/pages/InvestigatePage.tsx` (mount it), `tests/graph-export.test.ts`.

```ts
export const EXPORT_NOTE: string;                             // says indicators are not defanged so the file can be re-imported
export function toJson(inv: Investigation): string;           // JSON of { note: EXPORT_NOTE, ...inv }
export function entitiesCsv(inv: Investigation): string;      // header: id,type,value,label,tags,firstSeen,lastSeen
export function edgesCsv(inv: Investigation): string;         // one row per evidence item
export function toMarkdown(inv: Investigation): string;
export function parseStoredGraph(raw: unknown): Investigation | null;
```

- `edgesCsv` header: `from,relation,to,confidence,source,basis,reliability,firstSeen,lastSeen,detail,link`.
- Every Markdown value and every CSV cell (ids and sources included) passes through `defangText` from `shared/phishing/report.ts`. JSON stays raw.
- Markdown: the title, then the entities, then one line per evidence item naming both ends, the relation, the source and the detail.
- CSV: RFC 4180 quoting; a cell starting with `=`, `+`, `-` or `@` is prefixed with `'`.
- `parseStoredGraph` (model it on `parseStoredReport`; input is already-parsed JSON):
  - Null when not a plain object (arrays included), `schemaVersion !== 1`, `id` is not a non-empty string, `graph` is not an object, `seed.kind` is not a `SeedKind`, or there are more than `maxEntities` entities or `maxEdges` edges.
  - Rebuild every object field by field so unknown fields are dropped at every level (including the top-level `note`).
  - Clip strings: value 2,048, label and title 200, detail 500, notes 5,000.
  - Drop entities whose `id` is not `entityId(type, value)`; drop edges with an unknown relation or a missing endpoint.
  - Attrs: keep string, number, boolean and null values only (strings clipped to 500), at most 50 per entity.
  - Drop evidence with an unknown `basis`; unknown `reliability`, `trust` or `exactness` fall back to the `makeEvidence` defaults; clamp `confidence` to 0–1; an unknown step status becomes `skipped`.
  - Trim evidence to the first `maxEvidencePerEdge` items and steps to the first `maxSteps`.
  - A valid investigation comes back deep-equal to what `toJson` was given.
- `ExportMenu`: the four downloads (PNG comes from the Cytoscape canvas) and an import button that runs `JSON.parse`, `parseStoredGraph`, then `saveInvestigation`.
- **Tests:** defanging; JSON round trip; unknown fields dropped; oversized input rejected.

### T9. Shared indicators

- **Files:** `src/pages/investigate/{InvestigationList,EntitySidebar,GraphCanvas}.tsx`, `shared/graph/query.ts`, `tests/graph-shared.test.ts`.
- `sharedEntities(currentId: string, graph: Graph, index: Record<string, string[]>): Record<string, string[]>` in `query.ts`: for each entity in `graph`, the other investigation ids that contain it (never `currentId`); entities with none are omitted. `index` comes from `sharedIndex(store)`.
- Show a badge on the node, and a sidebar list with links to those investigations.
- **Tests:** detected across two investigations; cleared after one is deleted.
- **Closing step:** phase 2 documentation.

## Phase 3: pivot sources

Every provider task starts by reading "Verified facts" below. Where an item is marked UNVERIFIED, check the provider's documentation first and report back if it differs.

### T11. Pivot endpoint with ThreatFox

- **Files:** `worker/api/graph/pivot.ts`, `worker/_lib/intel/threatfox.ts`, `shared/graph/sources.ts`, `shared/graph/normalize/pivot.ts`, `shared/graph/normalize/index.ts`, `worker/routes.ts`, `worker/_lib/ratelimit.ts`, `worker/_lib/internal.ts`, `shared/graph/plan.ts`, `tests/graph-pivot.test.ts`.
- Endpoint:
  - Validate `source` against `PIVOT_SOURCES` and `type`/`value` with `entityId`; bad input is a 400 (`badInput`).
  - Use `route()`, `cached()`, `track()`, `skipped()` and `takeProviderBudget` exactly as `worker/api/url/lookup.ts` does (see its `budgeted` helper).
  - Cache key `pivot:<source>:<entity id>:<k|n>` (key configured or not). Cache for 6 hours when every provider is ok, 120 seconds otherwise.
  - Cost 2 in `costFor`.
  - Block `/api/graph/` in `callInternal`, next to `/api/phishing/`.
- ThreatFox:
  - Uses `ABUSECH_AUTH_KEY`; add `threatfox: { daily: 500 }` to `PROVIDER_BUDGETS`.
  - Applies to `ip`, `domain`, `url`, `hash`.
  - Yields `member_of_family` to a `malware` entity (reported, `SRC.threatfox`), with first/last seen, the ThreatFox confidence as attr `threatfoxConfidence`, and the reference link.
  - ThreatFox dates look like `2020-12-08 13:36:27 UTC`; convert to ISO.
- `NORMALIZERS.pivot` becomes: return `data.delta` with `stepsFromProviders(data.providers, data.entity.id, ctx.collectedAt)` appended.
- `planFor` adds one step per `PIVOT_SOURCES` entry whose `types` include the entity type: `sourceId` is the source id, path `/api/graph/pivot`, params `source`, `type`, `value`, normalizer `pivot`, `costly` from the registry.
- **Tests:** no key → skipped with "No ABUSECH_AUTH_KEY configured"; spent budget → skipped; unknown source → 400; "no result" → complete with zero edges; key never in a response; `callInternal` refuses the path.

### T12. URLhaus pivot

- **Files:** `worker/_lib/intel/urlhausPivot.ts`, `worker/api/graph/pivot.ts`, `shared/graph/sources.ts`, `shared/graph/normalize/pivot.ts`, `tests/graph-pivot-urlhaus.test.ts`.
- Same key as T11; no budget (the existing URLhaus calls have none).
- `hash` → delivering URLs: edge url `delivers` hash, dated.
- `domain`/`ip` → listed URLs on that host: edge url `hosted_on` host (reported, `SRC.urlhaus`).
- `url` → payload hashes: edge url `delivers` hash.
- Cap at 25 results.
- **Tests:** each direction; empty result is complete.

### T13. RIPEstat and urlscan pivots

- **Files:** `worker/_lib/intel/{ripestat,urlscanPivot}.ts`, `worker/api/graph/pivot.ts`, `shared/graph/sources.ts`, `shared/graph/normalize/pivot.ts`, `tests/graph-pivot-infra.test.ts`.
- RIPEstat:
  - No key, no budget. Send `sourceapp=spectrix`.
  - `asn` → holder as attr `holder` and up to 25 announced prefixes as attr `prefixes` (comma-joined).
- urlscan:
  - Requires `URLSCAN_API_KEY`; without it the step is skipped with "No URLSCAN_API_KEY configured". Uses the existing `urlscan` budget.
  - Search API only; never call the result endpoint.
  - `domain`/`ip` → `resolves_to` and `announced_by` from past scans, with the scan time as `lastSeen` (reported, `SRC.urlscan`).
- At most 4 outbound fetches per call.
- **Tests:** mock count ≤ 4; scan dates carried; urlscan without a key is skipped.

## Phase 4: actors and campaigns

### T14. ATT&CK bundle and attribution gate

- **Files:** `scripts/extract-attack.mjs`, `src/data/attack-groups.json`, `shared/graph/attribution.ts`, `src/pages/investigate/runner.ts`, `src/pages/investigate/useInvestigation.ts`, `tests/graph-attribution.test.ts`.
- Script: reduce the public ATT&CK enterprise STIX file to `AttackData { groups: { id, name, aliases[] }[]; software: { name, aliases[], groupIds[] }[] }`. Commit the output.
- `applyAttribution(graph: Graph, delta: GraphDelta, attack: AttackData): GraphDelta` in `attribution.ts`. The data is a parameter; `shared/` never imports the JSON.
  - Each `malware` entity in the delta whose value matches a software name or alias (lower-cased) gets `attributed_to` to an `actor` entity per group: inferred, `SRC.attack`, fixed detail "family is used by this group; this does not attribute the sample".
  - Each `delta.claims` item becomes an `actor`/`campaign` node with `attributed_to` (inferred) only when two distinct sources claim the same name for the same subject.
  - Review follow-up (L17): a "one ThreatFox claim with confidence ≥ 75" branch was removed. ThreatFox IOC records have no actor or campaign field, so nothing emits a ThreatFox claim and the branch was dead code. Only OTX pulses emit claims today, so in practice every claim stays a tag: the gate fails safe. Earlier claims are read back from tags only when the tag names `SRC.otxPulse` or `SRC.threatfox`, and normalizers drop upstream tags shaped like a claim (`actor?:…`, `campaign?:…`).
  - Otherwise it becomes the tag `` `${kind}?:${name} (${source})` `` on the subject. Earlier claims are read back from those tags in `graph`.
  - The returned delta has no `claims`.
- `RunnerDeps` gains optional `attribute?: (graph: Graph, delta: GraphDelta) => GraphDelta`, called between `normalize` and `mergeDelta`. `useInvestigation.ts` imports the JSON and supplies it.
- Normalizers are not changed by this task.
- **Tests:** alias match; single weak claim → tag only; two sources → node; edge is always inferred.

### T15. OTX

- **Files:** `worker/_lib/intel/otx.ts`, `worker/api/graph/pivot.ts`, `worker/_lib/env.ts`, `worker/_lib/ratelimit.ts`, `wrangler.toml` (comment line), `shared/graph/sources.ts`, `shared/graph/normalize/pivot.ts`, `tests/graph-pivot-otx.test.ts`.
- Before coding, confirm the free tier still exists and report back if not.
- New optional `OTX_API_KEY`; budget `otx: { daily: 1000 }`.
- Passive DNS rows → dated `resolves_to` (reported, `SRC.otxPdns`).
- Pulses → tags, plus `delta.claims` (source `SRC.otxPulse`) for each pulse adversary.
- **Tests:** no key → skipped; dated edges; pulse adversary does not create an actor node on its own.
- **Closing step:** phase 3 and 4 documentation.

## Phase 5: timeline, phishing hand-off, deep pivot

### T16. Timeline panel

- **Files:** `src/pages/investigate/Timeline.tsx`, `src/pages/InvestigatePage.tsx` (mount it), `shared/graph/query.ts`, `tests/graph-timeline.test.ts`.
- `timelineEvents(graph: Graph): { at: string; kind: 'firstSeen' | 'lastSeen'; edgeId: string; source: string }[]`: one event per non-null evidence date, sorted ascending.
- Hand-built SVG strip; dragging a range sets `from`/`to` on the `GraphFilter`.
- **Tests:** ordering; range filter.

### T17. Phishing hand-off

- **Files:** `src/pages/phishing/InvestigationDashboard.tsx`, `shared/graph/normalize/phishing.ts`, `src/App.tsx`, `src/pages/InvestigatePage.tsx`, `shared/phishing/urlTriage.ts`, `worker/api/phishing/urls.ts`, `src/pages/phishing/hooks.ts`, `tests/graph-handoff.test.ts`.
- `UrlStageResult` (`shared/phishing/urlTriage.ts`) gains the optional field `lookupData?: Record<string, UrlLookup>`: the complete `/api/url/lookup` response behind each summary in `lookups`, with the same keys. `/api/phishing/urls` returns it for every link it deep-checks, and `mergeStage` in `src/pages/phishing/hooks.ts` merges it across batches like `lookups`. The summaries do not hold enough to build the graph (no redirect chain, hosts or addresses), so the hand-off reads `lookupData`. The response carries each lookup twice (summary and complete); this is accepted for the hand-off.
- Add an "Open in graph" button:
  - `phishingToDeltas(r: ParseStageResult, lookups: { ip?: IpLookup[]; url?: UrlLookup[]; file?: FileReputation[]; email?: (EmailCheck | EmailReputation)[] }, ctx): GraphDelta[]` in `normalize/phishing.ts`, reusing the T3/T4 normalizers.
  - The dashboard collects the lookup payloads from its `sender`, `links` and `att` props (`DashboardProps`), merges the deltas, saves through `saveInvestigation` and navigates to `/investigate/<id>`.
  - Before each delta is merged, the dashboard passes it through `applyAttribution` (`shared/graph/attribution.ts`, with `src/data/attack-groups.json`), as the runner does, so a handed-off graph has the same ATT&CK links and claim tags as one built on the Investigate page.
- Add the route `/investigate/:id` in `App.tsx`; the page loads that investigation.
- **Tests:** message-rooted graph has sender, link, IP and hash nodes; no body text stored; a malware family in a lookup is linked to its ATT&CK groups.

### T18. VirusTotal relationships

- **Files:** `worker/_lib/intel/vtRelations.ts`, `worker/api/graph/pivot.ts`, `shared/graph/sources.ts` (`costly: true`), `shared/graph/normalize/pivot.ts`, `tests/graph-pivot-vt.test.ts`.
- One relationship per call (resolutions, or communicating files), drawing on the existing `virustotal` budget.
- A 403 is a failed step saying the relationship is not available on the public API.
- **Tests:** only planned when `deep`; budget drawn; 403 handled.
- **Closing step:** phase 5 documentation.

## Closing step

The last task of each phase (see "Order") updates, for what that phase added:

- `README.md`: API table, quota notes.
- `docs/investigation-graph.md` (created by T7): what leaves the app, source reliability table, limits.

## Verified facts (checked 2026-11-14)

### Live checks (2026-11-21, with real keys)

- OTX `passive_dns` rows carry `hostname`, `address`, `record_type`, `first`, `last` (plus `asn`, `asset_type`, `indicator_link`, flags); times have no zone (`2026-07-27T23:19:17`). `address` is `NXDOMAIN` or a host name for some rows, which the normalizer skips. An IPv6 path with the colons written as `%3A` is accepted (the `general` answer echoes the address). Uncached OTX answers can take over 60 s, so a timeout is a failed step, not an encoding problem.
- ThreatFox: a miss is `{"query_status":"no_result"}`. An exact search for a bare IP also answers `no_result`, even when `ip:port` IOCs exist; a non-exact search returns them. IPs are therefore searched with `exact_match: false` and filtered to the address (`worker/_lib/intel/threatfox.ts`).
- urlscan.io `GET /api/v1/quotas` (free key, per user): search 120/min, 1,000/hour, 1,000/day; retrieve 120/min, 5,000/hour, 10,000/day. The `urlscan` budget is set to 20/min and 900/day, shared by the URL lookup and the pivot.
- VirusTotal: `/api/v3/{domains|ip_addresses}/{id}/{resolutions|communicating_files}` works on a public key. Resolutions carry `attributes.date`, `host_name`, `ip_address`; files carry `sha256`, `last_analysis_stats`, `popular_threat_classification`, `meaningful_name`. An unknown indicator and a path VirusTotal does not serve both return 404 `NotFoundError`; only the message differs (`Domain "x" not found` vs `Resource not found.`), so a 404 is an empty result only when its message names the indicator (`worker/_lib/intel/vtRelations.ts`).

The provider documentation sites could not be opened directly from the planning session, so most items were checked through web search results that quote those pages. "Verified" below means an official page was quoted; anything else is marked.

### Cytoscape (T7)

- Version 3.35.0, MIT, no runtime dependencies, ships its own types (`"types": "index.d.ts"`). `@types/cytoscape` is a deprecated stub. Source: <https://registry.npmjs.org/cytoscape/latest>, <https://registry.npmjs.org/@types/cytoscape/latest>.
- Measured from the npm tarball: `dist/cytoscape.esm.min.mjs` is 441,349 bytes, 137,724 bytes gzipped (`gzip -9`). Expect a chunk of about 140 KB gzipped, not the 110–130 KB first estimated.

### urlscan.io (T13)

- Verified: quotas are per minute, per hour and per day for each action; they are counted per user when an `API-Key` header is sent and per IP address otherwise; unauthenticated callers get only minor quotas. Source: <https://docs.urlscan.io/pages/api-rate-limits>, <https://urlscan.io/blog/2020/09/01/api-quotas-rate-limits-active/>.
- Verified: since 4 May 2026 the scan result, DOM snapshot and response endpoints accept authenticated requests only. Search is not on that list, but urlscan asks for the key on every request. Source: <https://urlscan.io/blog/2026/03/18/api-auth-required/>.
- UNVERIFIED: the actual numbers, with or without a key. Read them at run time from the `X-Rate-Limit-*` response headers or `https://urlscan.io/api/v1/quotas`.
- Verified by a live search (2026-11-14): each result has `task.time` (ISO), `task.uuid`, `page.domain`, `page.ip`, `page.asn` (`AS13335`) and `page.asnname`.
- Search call already used in the repo: `GET https://urlscan.io/api/v1/search/?q=<query>&size=<n>` with header `API-Key` (`worker/api/url/lookup.ts`).

### AlienVault / LevelBlue OTX (T15)

- Verified by third-party sources and a LevelBlue blog post only: `GET https://otx.alienvault.com/api/v1/indicators/{domain|hostname|IPv4}/{value}/{section}` with header `X-OTX-API-KEY`; sections include `general` and `passive_dns`. Source: <https://www.levelblue.com/blogs/levelblue-blog/the-upgraded-alienvault-otx-api-ways-to-score-swag>.
- LevelBlue's documentation still tells users to sign up for an OTX account and key. Source: <https://docs.levelblue.com/documentation/usm-anywhere/user-guide/otx/otx-key>.
- Verified in the official Python SDK (2026-11-15, <https://github.com/AlienVault-OTX/OTX-Python-SDK>, `OTXv2.py`, `IndicatorTypes.py`, `examples/is_malicious/get_malicious.py`): the path prefix `/api/v1/indicators/`; the header `X-OTX-API-KEY`; the type slugs `IPv4`, `IPv6`, `domain` and `hostname`, each with the sections `general` and `passive_dns`; pulses are read from `pulse_info.pulses` of the `general` section; a pulse has `name`, `tags` and `adversary`.
- Free tier (checked for T15, 2026-11-14): LevelBlue's documentation (link above) and third-party integration guides still describe a free account with one API key. No official OTX page could be opened, so this is not confirmed at the source.
- Rate limit: none is published as far as could be found; third-party posts say there is no hard cap. T15 therefore sets its own cap, `otx: { daily: 1000 }`, drawn once per upstream request (two per pivot).
- UNVERIFIED: the field names of a `passive_dns` row. T15 reads `hostname`, `address`, `record_type`, `first` and `last` (times without a zone, taken as UTC) from memory of the API; `otx.alienvault.com` was blocked from the build session, so no live response was seen. Check one real response once a key is configured: if a name is wrong, OTX connections come back undated or not at all.

### ThreatFox (T11)

- Verified: `POST https://threatfox-api.abuse.ch/api/v1/` with header `Auth-Key` and JSON body `{ "query": "search_ioc", "search_term": "<ioc>", "exact_match": true }`. A hit returns `query_status: "ok"` and a `data` array whose items include `malware_printable`, `confidence_level` and `first_seen` (`2020-12-08 13:36:27 UTC`). Source: <https://threatfox.abuse.ch/api/>.
- Verified on <https://threatfox.abuse.ch/api/> (2026-11-14, during T11–T13): `exact_match` is optional and defaults to a wildcard search; IP indicators are stored as `ip:port`, and an exact search for the bare address returns them; items also carry `id`, `ioc`, `threat_type_desc`, `malware_malpedia`, `last_seen` and `reference` (the last two may be null). `search_hash` exists (field `hash`, MD5 or SHA-256) and finds IOCs linked to a sample; T11 does not use it.
- UNVERIFIED: the no-match status string (believed `no_result`; the page shows only `ok`). Treat `ok` as a hit, `no_result` as complete with zero edges, anything else as failed.

### URLhaus (T12)

- Verified by working code in this repo: `POST https://urlhaus-api.abuse.ch/v1/url/` (form field `url`) and `/v1/host/` (form field `host`) with header `Auth-Key`, via `postForm` (`worker/api/url/lookup.ts`).
- Verified on <https://urlhaus-api.abuse.ch/> (2026-11-14): `/v1/payload/` takes form field `md5_hash` or `sha256_hash` and returns `urls[]` with `url`, `url_status`, `urlhaus_reference`, `firstseen`, `lastseen`; the no-match status is `no_results` on every query. Per-URL payload dates are date only (`2019-01-19`); other dates are `2019-01-19 13:59:06`, with or without ` UTC`.

### RIPEstat (T13)

- Verified: no API key; no hard request limit, but users who regularly exceed 1,000 requests a day should register; at most 8 concurrent requests per IP address; a `sourceapp` parameter identifies the caller. Source: <https://stat.ripe.net/docs/data_api>.
- Call already used in the repo: `GET https://stat.ripe.net/data/prefix-overview/data.json?resource=<ip>` (`worker/api/ip/lookup.ts`).
- Verified by live calls (2026-11-14): `as-overview` returns `data.holder`; `announced-prefixes` returns `data.prefixes[].prefix`; both at `https://stat.ripe.net/data/<call>/data.json?resource=AS<n>&sourceapp=spectrix`.
- UNVERIFIED: whether commercial use needs permission (stated inconsistently on ripe.net).

### VirusTotal (T18)

- Verified: the public API allows 4 requests a minute and 500 a day, must not be used in commercial products or services, and must not be used in business workflows that do not contribute new files. Source: <https://docs.virustotal.com/reference/public-vs-premium-api>.
- Verified: some relationships are premium only; the page names contacted domains, embedded domains and embedded IP addresses as examples.
- UNVERIFIED: whether `resolutions` and `communicating_files` are open to public keys, and the exact path (`/api/v3/ip_addresses/{ip}/resolutions` or `/relationships/resolutions`). T18 keeps the 403 handling for this reason.

### Cloudflare KV

- Each budgeted pivot costs one or two of the 1,000 daily KV writes on the free plan, so new sources get a daily budget only (no per-minute budget). UNVERIFIED against current Cloudflare limits.

## Deferred

- Opt-in D1 sync, STIX export, a merged all-investigations graph, Mnemonic passive DNS, automatic multi-hop expansion.
