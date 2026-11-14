# Investigation graph

The Investigation Graph page (`/investigate`) expands one indicator into the entities connected to it. This page describes phases 1 and 2: a graph built from the endpoints Spectrix already had, saved on this device, with shared indicators, export and import. Later phases add more sources; the plan is `docs/investigation-graph-implementation-plan.md`.

## How it works

1. A seed is recognised (`detectSeed` in `shared/graph/plan.ts`): IP, domain, URL, file hash, e-mail address, AS number, or pasted message headers. A picked file is hashed in the browser and seeded by its SHA-256.
2. `planFor` lists the lookups for that entity type. The browser runs them (`src/pages/investigate/runner.ts`), at most three at once.
3. Each response goes through a normalizer in `shared/graph/normalize/`, which returns entities, connections with evidence, and one step per source.
4. `mergeDelta` folds that into the graph and recalculates the confidence of every connection it touched.
5. Expanding any entity repeats steps 2 to 4 for that entity. Expansion is manual and one hop at a time.

| Entity type | Lookups run on expand |
|---|---|
| IP | `/api/ip/lookup` |
| Domain | `/api/dns/lookup` (all record types), `/api/domain/ssl` with subdomains, and `/api/domain/whois` for a registrable domain |
| URL | `/api/url/lookup`. This is an **active** check and runs only after confirmation |
| File hash | `/api/file/hash` |
| E-mail address | `/api/email/ipqs`, falling back to `/api/email/usercheck` |
| Message (seed only) | `/api/phishing/parse`, once |
| ASN, certificate, malware family, actor, campaign | none yet |

A source expanded successfully in the last 24 hours is not called again for the same entity.

## What leaves the app

- **To the Spectrix API:** the value being expanded (an IP, domain, URL, hash or e-mail address), exactly as the matching tool page would send it. The API passes it to the providers listed for each endpoint in the README.
- **A picked file never leaves the browser.** Only its SHA-256 is looked up. Its name and size are kept as attributes of the hash entity.
- **A pasted message** is sent once to `/api/phishing/parse`, as on the Phishing Investigation page. The graph keeps only the indicators found in it (addresses, domains, IPs, links, attachment hashes), plus the subject (up to 200 characters) and the date header. The body, the raw headers and the pasted text are not kept, and the message entity is identified by a digest of subject and date. Because the text is not kept, a message cannot be expanded again.
- **Nothing is stored on the server.** Investigations are saved in this browser only; see "Saved investigations" below.
- **Exports are files you download.** They are built in the browser and sent nowhere. Import reads a file in the browser and makes no request.
- **Active checks:** only the URL lookup contacts the target (it follows the redirect chain). Every other lookup queries third-party data about the indicator.

## Evidence and confidence

Every connection carries one or more evidence items: the source, a basis, the source's reliability, and dates.

| Basis | Meaning | Weight |
|---|---|---|
| observed | Spectrix saw it directly (a DNS answer, a redirect, an indicator in the submitted message) | 0.9 |
| reported | A third party says so (RDAP, Certificate Transparency, a reputation provider) | 0.7 |
| inferred | Follows from the values themselves (a subdomain and its registrable domain, a URL and its host, an address and its domain) | 0.4 |

Confidence of a connection (`shared/graph/confidence.ts`):

- Each evidence item weighs basis × reliability (high 1, medium 0.75, low 0.5) × freshness.
- Freshness applies only to `resolves_to` and `hosted_on`, which go stale: under 90 days 1, under 365 days 0.7, older 0.4.
- Each source counts once, at its best weight. Sources combine as `1 − Π(1 − weight)`, so two independent sources beat one.
- A connection supported only by inference is capped at 0.75.
- Levels: high from 0.8, medium from 0.5, otherwise low.

In the graph, a dashed line is a connection with only inferred evidence, and a fainter line has lower confidence.

### Source reliability

| Reliability | Sources |
|---|---|
| High | DNS, Redirect trace, RDAP, APILayer WHOIS, ctlogs.dev, crt.sh, RIPEstat, URLhaus, ThreatFox, MalwareBazaar, MITRE ATT&CK, Spectrix (structural inference) |
| Medium | VirusTotal, urlscan.io, Shodan InternetDB, Pulsedive, ipapi.is, ipwho.is, ipapi.co, Hybrid Analysis, IPQualityScore, UserCheck, Submitted message, OTX passive DNS |
| Low | OTX pulses, and any source not in this list |

The list is `SOURCE_RELIABILITY` in `shared/graph/sources.ts`. Some of these sources are only used by later phases.

## Failed and skipped sources

A source that fails, is not configured or is out of quota is always shown as a step in "Sources queried", never as an empty result. Skipped means the source was not asked (no API key, or its budget is spent); failed means it was asked and did not answer usably. A `429` with a `Retry-After` of 1 to 30 seconds is retried once.

## Limits

| Limit | Value |
|---|---|
| Entities in one graph | 2,000. Further entities are dropped and a failed "Graph size limit" step says how many |
| Connections in one graph | 10,000 |
| Evidence items per connection | 20, keeping the strongest |
| Steps kept in the log | 500 |
| Leaf neighbours drawn per entity and relation | 25. The rest fold into a "+N" node; click it to show them. The tables always list everything |
| Certificates read per lookup | 30, with up to 50 names each |
| Calls in flight | 3 |
| Re-expand interval per source | 24 hours |
| Saved investigations | No fixed count; bounded by the browser's IndexedDB quota for the site |
| Import file size | 25 MB, and the entity and connection limits above |
| Attributes per entity on import | 50, strings clipped to 500 characters |

## Saved investigations

With "Save investigations on this device" on (the default), the investigation on screen is written to this browser's IndexedDB after every lookup. It is never sent anywhere, and no server-side storage is used.

- **Where:** database `spectrix-graph`, with two stores: `investigations` (one record per investigation) and `entityIndex` (entity id to the investigations that contain it). The switch itself is the localStorage key `spectrix.graph.save.enabled`.
- **What is stored:** the seed, a title, the entities with their attributes and tags, the connections with their evidence, the log of sources queried, and timestamps. For a pasted message the seed is the message digest, never the pasted text. An e-mail body, raw headers and file bytes are never stored.
- **Opening** a saved investigation shows it as it was left and queries nothing. Expanding continues from there, and the 24-hour re-expand interval still applies.
- **Switching saving off** stops new saves. It does not delete what is already saved; use Delete on a row or "Clear all" for that. Deleting or clearing also removes the matching index rows.
- If IndexedDB is unavailable (private mode, blocked storage), the page keeps working and simply does not save.
- A saved investigation is checked again every time it is opened, with the same validator as an import (see "Export and import"): a damaged or hand-edited record loses its bad parts or is refused.
- The code is `src/lib/graphStore.ts`. Components use its wrappers, which return an empty result instead of throwing.

### Shared indicators

An entity that also appears in another saved investigation is a shared indicator. It gets an amber halo in the graph, and the sidebar lists the other investigations with a button to open each. Rows in the saved list that have something in common with the open investigation are labelled "shared indicators".

- Matching is by canonical entity id, so `EXAMPLE.com` and `example.com` are the same indicator, and nothing fuzzier than that is matched.
- Only investigations saved on this device are compared. With saving off, the open investigation is still compared against the saved ones.
- A shared indicator says the same value was seen in two investigations. It is not evidence that the two are related: shared hosting, CDNs and public resolvers are shared by unrelated parties.

## Export and import

| Format | Contents | Indicators |
|---|---|---|
| JSON | The complete investigation plus a `note` field | **Live**, so the file can be imported again |
| Entities CSV | `id,type,value,label,tags,firstSeen,lastSeen`, one row per entity | Defanged |
| Connections CSV | `from,relation,to,confidence,source,basis,reliability,firstSeen,lastSeen,detail,link`, one row per evidence item | Defanged |
| Markdown | Title, entities, one line per evidence item, sources queried, notes | Defanged |
| PNG | The whole graph as drawn, whatever the zoom (filters and folded "+N" nodes apply), rendered by Cytoscape at twice screen resolution, up to 4,000 pixels a side | **Live** labels, as on screen |

- Defanging (`hxxp`, `[.]`, `[@]`) applies to every CSV cell and Markdown value, ids and source names included, so `urlscan.io` reads `urlscan[.]io`.
- CSV follows RFC 4180 quoting. A cell that starts with `=`, `+`, `-` or `@` is prefixed with `'` so a spreadsheet does not run it as a formula.
- File names carry the investigation id, not an indicator.
- **Import** accepts a JSON export. `parseStoredGraph` (`shared/graph/export.ts`) rebuilds it field by field: unknown fields are dropped at every level, strings are clipped (values 2,048 characters, labels and title 200, evidence detail 500, notes 5,000), entities whose id does not match their type and value are dropped, and so are connections with an unknown relation or a missing end. A file that is not a version 1 investigation, or that has more than 2,000 entities or 10,000 connections, is refused.
- An imported investigation is opened and, when saving is on, saved. It replaces a saved investigation with the same id.
- Treat an imported file like any other untrusted input: the validator makes it safe to load, not true.

## Reading the graph

- Colour shows the family: infrastructure (IP, domain, ASN, certificate), artifact (URL, file hash, e-mail address, message) or threat (malware family, actor, campaign). Shape and the glyph inside the node show the type.
- Click a node for its attributes, tags, sources and the evidence behind each connection. Shift-click a second node to see the shortest chain of connections between the two.
- Filters (relation, source, confidence, date range) only change what is shown.
- The Entities and Connections tables below the graph list the same data as text.
