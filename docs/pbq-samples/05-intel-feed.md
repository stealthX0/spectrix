# 5. Threat Intelligence & Framework Mapping: IOC feed triage

Code: `intel-feed@6/20251/2` · template intel-feed@6 · variant tlp-amber · self-check: passed

You are reviewing the intel team’s feed policy with a new analyst. Northwind Health shares intelligence with clients only where TLP allows.

## Exhibit A: Indicators from the vendor feed (report date 2025-03-03)

```text
 1  Indicator                                                         Type    Confidence  Last seen   Tag
 2  ----------------------------------------------------------------  ------  ----------  ----------  --------
 3  203.0.113.130                                                     ipv4    Medium      2025-01-08  scanner
 4  2326206544e99e1c177183f8fa2dbcb98c405f7bbf0c172190f327ece53a1bcc  sha256  High        2025-02-24  loader
 5  198.51.100.77                                                     ipv4    Medium      2025-02-19  C2
 6  sync-box.invalid                                                  domain  High        2024-02-17  C2
 7  api-store.example                                                 domain  High        2025-02-24  C2
 8  cdn-host.example                                                  domain  Low         2025-02-26  phishing
```

## Exhibit B: Web proxy log (UTC)

```text
 1  2025-03-03T17:00:36Z proxy01 client=WS-MKT-081 CONNECT acct-relay.test:443 status=200
 2  2025-03-03T17:05:19Z proxy01 client=WS-OPS-016 CONNECT data-box.invalid:443 status=200
 3  2025-03-03T17:39:08Z proxy01 client=WS-OPS-086 CONNECT 198.51.100.77:443 status=200
 4  2025-03-03T17:40:05Z proxy01 client=WS-OPS-086 CONNECT 198.51.100.77:443 status=200
 5  2025-03-03T17:40:54Z proxy01 client=WS-OPS-086 CONNECT 198.51.100.77:443 status=200
 6  2025-03-03T17:45:08Z proxy01 client=WS-OPS-054 CONNECT sync-box.invalid:443 status=200
 7  2025-03-03T17:47:36Z proxy01 client=WS-OPS-016 CONNECT secure-metrics.test:443 status=200
 8  2025-03-03T17:56:51Z proxy01 client=WS-FIN-130 CONNECT cdn-portal.test:443 status=200
 9  2025-03-03T18:07:31Z proxy01 client=WS-FIN-130 CONNECT mail-metrics.test:443 status=200
10  2025-03-03T18:17:08Z proxy01 client=WS-OPS-086 CONNECT update-center.example:443 status=200
11  2025-03-03T18:17:10Z proxy01 client=WS-OPS-054 CONNECT static.example.com:443 status=200
```

## Exhibit C: Feed policy and sharing note

```text
 1  Blocking policy for feed indicators:
 2  - Block only indicators with High or Medium confidence.
 3  - Block only indicators last seen in the 30 days before the report date.
 4  - Never block indicators tagged as shared infrastructure; monitor them instead.
 5  Sharing: the analyst report that came with this feed is marked TLP:AMBER.
```

## Task 1 (multi, 1 pt, IOC matching and false positives)

Under the policy in Exhibit C, which indicators should be blocked? Select 3.

- 203.0.113.130
- 2326206544e99e1c… (sha256)
- 198.51.100.77
- api-store.example
- sync-box.invalid
- cdn-host.example

**Key:** 2326206544e99e1c… (sha256), 198.51.100.77, api-store.example

**Why:** Indicators decay: addresses and domains get reused, and shared infrastructure hosts many innocent sites. A policy on confidence, age and sharing keeps the block list from breaking business traffic.

**Per option / row:**
- 203.0.113.130: Last seen 54 days before the report, outside the 30-day window: the indicator has likely moved on.
- 2326206544e99e1c… (sha256): Correct: the hash has High confidence, was last seen 7 days before the report and is not shared infrastructure.
- 198.51.100.77: Correct: 198.51.100.77 has Medium confidence, was last seen 12 days before the report and is not shared infrastructure.
- api-store.example: Correct: api-store.example has High confidence, was last seen 7 days before the report and is not shared infrastructure.
- sync-box.invalid: Last seen 380 days before the report, outside the 30-day window: the indicator has likely moved on.
- cdn-host.example: Low confidence: the policy does not allow blocking it.

**Hints:** 1) Check confidence, then the last-seen date against the report date. 2) Look for the shared-infrastructure tag.

**Takeaway:** Block fresh, confident, specific indicators; monitor the rest.

Evidence: A:4,5,7

## Task 2 (single, 1 pt, IOC matching and false positives)

Which host contacted an indicator that the policy says to block?

- WS-OPS-054
- WS-OPS-086
- WS-OPS-016
- WS-FIN-130

**Key:** WS-OPS-086

**Why:** WS-OPS-086 made repeated connections to 198.51.100.77. That indicator passes every policy test, so this is the sighting to escalate; the others match stale or shared indicators.

**Per option / row:**
- WS-OPS-054: WS-OPS-054 reached sync-box.invalid, but that indicator is stale.
- WS-OPS-086: Correct: WS-OPS-086 connected to 198.51.100.77, an actionable ipv4 indicator.
- WS-OPS-016: WS-OPS-016 only visited ordinary sites.
- WS-FIN-130: WS-FIN-130 only visited ordinary sites.

**Hints:** 1) List the actionable indicators first. 2) Then search Exhibit B for each.

**Takeaway:** A sighting matters when the indicator is actionable.

Evidence: B:3,4,5

## Task 3 (single, 1 pt, Traffic Light Protocol (TLP 2.0))

Under TLP 2.0, who may you share the analyst report described in Exhibit C with?

- Only within your own organization
- Only the people who received it directly
- Anyone, including public posts
- Your organization and its clients, need-to-know

**Key:** Your organization and its clients, need-to-know

**Why:** The report is TLP:AMBER. TLP 2.0: RED = named recipients only; AMBER+STRICT = own organization; AMBER = own organization and its clients; GREEN = community; CLEAR = public.

**Per option / row:**
- Only within your own organization: That is the audience for TLP:AMBER+STRICT, not TLP:AMBER.
- Only the people who received it directly: That is the audience for TLP:RED, not TLP:AMBER.
- Anyone, including public posts: That is the audience for TLP:CLEAR, not TLP:AMBER.
- Your organization and its clients, need-to-know: Correct: that is the TLP:AMBER audience.

**Hints:** 1) Find the TLP label in Exhibit C. 2) AMBER+STRICT is narrower than AMBER.

**Takeaway:** RED < AMBER+STRICT < AMBER < GREEN < CLEAR.

Evidence: C:5

## Task 4 (dropdown, 1 pt, Intelligence types and sources)

Classify each intelligence source.

Rows:
- A security researcher’s public blog post
- A government CERT advisory posted on its website
- Indicators taken from your own incident tickets
- A paid vendor feed with analyst notes

Choices:
- Open source
- Information-sharing community (ISAC)
- Commercial
- Internal

**Key:** A security researcher’s public blog post -> Open source; A government CERT advisory posted on its website -> Open source; Indicators taken from your own incident tickets -> Internal; A paid vendor feed with analyst notes -> Commercial

**Why:** Open-source intelligence is public; ISACs share within a trusted sector; commercial feeds are paid; internal intelligence comes from your own incidents and telemetry and is often the most relevant.

**Per option / row:**
- A security researcher’s public blog post: Publicly available to anyone, so “A security researcher’s public blog post” is open source.
- A government CERT advisory posted on its website: Publicly available to anyone, so “A government CERT advisory posted on its website” is open source.
- Indicators taken from your own incident tickets: Produced from your own environment: internal.
- A paid vendor feed with analyst notes: Bought from a vendor: commercial.

**Hints:** 1) Is it public, paid, shared among members or your own? 2) A government website is public.

**Takeaway:** Know the source type: it affects trust, cost and sharing rules.

Evidence: none

## Walkthrough

1. Apply the three policy tests in Exhibit C to every indicator in Exhibit A.
2. Actionable: the hash 2326206544e99e1c…, 198.51.100.77, api-store.example.
3. WS-OPS-086 contacted 198.51.100.77.
4. Candidates lose points by blocking stale or shared indicators or by over-sharing a TLP-marked report.
