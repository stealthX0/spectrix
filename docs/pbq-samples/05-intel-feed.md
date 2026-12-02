# 5. Threat Intelligence & Framework Mapping: IOC feed triage

Code: `intel-feed@1/20251/2` · template intel-feed@1 · variant tlp-amber · self-check: passed

You are reviewing the intel team’s feed policy with a new analyst. Larkspur County Services shares intelligence with clients only where TLP allows.

## Exhibit A: Indicators from the vendor feed (report date 2025-09-24)

```text
 1  Indicator                                                         Type    Confidence  Last seen   Tag
 2  ----------------------------------------------------------------  ------  ----------  ----------  --------
 3  sync-service.invalid                                              domain  Low         2025-09-17  phishing
 4  acct-verify.test                                                  domain  High        2025-09-19  C2
 5  198.51.100.182                                                    ipv4    Medium      2025-09-18  C2
 6  198.51.100.34                                                     ipv4    Medium      2025-06-03  scanner
 7  mail-relay.test                                                   domain  High        2025-01-09  C2
 8  999ad8455af7c1101e9233a40f7368e82edd3ee34a843d1e41b2f47483cf1569  sha256  High        2025-09-09  loader
```

## Exhibit B: Web proxy log (UTC)

```text
 1  2025-09-24T09:39:00Z proxy01 client=WS-MKT-089 CONNECT www.example.org:443 status=200
 2  2025-09-24T09:45:39Z proxy01 client=WS-SAL-058 CONNECT login.example.com:443 status=200
 3  2025-09-24T09:59:31Z proxy01 client=WS-ENG-134 CONNECT update.example.com:443 status=200
 4  2025-09-24T10:02:46Z proxy01 client=WS-MKT-089 CONNECT login.example.com:443 status=200
 5  2025-09-24T10:04:39Z proxy01 client=WS-HR-081 CONNECT acct-verify.test:443 status=200
 6  2025-09-24T10:05:36Z proxy01 client=WS-HR-081 CONNECT acct-verify.test:443 status=200
 7  2025-09-24T10:06:25Z proxy01 client=WS-HR-081 CONNECT acct-verify.test:443 status=200
 8  2025-09-24T10:10:39Z proxy01 client=WS-SAL-045 CONNECT mail-relay.test:443 status=200
 9  2025-09-24T10:24:13Z proxy01 client=WS-HR-081 CONNECT www.example.org:443 status=200
10  2025-09-24T10:42:39Z proxy01 client=WS-ENG-134 CONNECT cdn.example.net:443 status=200
11  2025-09-24T10:42:41Z proxy01 client=WS-HR-081 CONNECT cdn.example.net:443 status=200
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

- sync-service.invalid
- acct-verify.test
- 198.51.100.182
- mail-relay.test
- 198.51.100.34
- 999ad8455af7c110… (sha256)

**Key:** acct-verify.test, 198.51.100.182, 999ad8455af7c110… (sha256)

**Why:** Indicators decay: addresses and domains get reused, and shared infrastructure hosts many innocent sites. A policy on confidence, age and sharing keeps the block list from breaking business traffic.

**Per option / row:**
- sync-service.invalid: Low confidence: the policy does not allow blocking it.
- acct-verify.test: Correct: acct-verify.test has High confidence, was last seen 5 days before the report and not shared infrastructure.
- 198.51.100.182: Correct: 198.51.100.182 has Medium confidence, was last seen 6 days before the report and not shared infrastructure.
- mail-relay.test: Last seen 258 days before the report, outside the 30-day window: the indicator has likely moved on.
- 198.51.100.34: Last seen 113 days before the report, outside the 30-day window: the indicator has likely moved on.
- 999ad8455af7c110… (sha256): Correct: the hash has High confidence, was last seen 15 days before the report and not shared infrastructure.

**Hints:** 1) Check confidence, then the last-seen date against the report date. 2) Look for the shared-infrastructure tag.

**Takeaway:** Block fresh, confident, specific indicators; monitor the rest.

Evidence: A:4,5,8

## Task 2 (single, 1 pt, IOC matching and false positives)

Which host contacted an indicator that the policy says to block?

- WS-HR-081
- WS-ENG-134
- WS-SAL-045
- WS-SAL-058

**Key:** WS-HR-081

**Why:** WS-HR-081 made repeated connections to acct-verify.test. That indicator passes every policy test, so this is the sighting to escalate; the others match stale or shared indicators.

**Per option / row:**
- WS-HR-081: Correct: WS-HR-081 connected to acct-verify.test, an actionable domain indicator.
- WS-ENG-134: WS-ENG-134 only visited ordinary sites.
- WS-SAL-045: WS-SAL-045 reached mail-relay.test, but that indicator is stale.
- WS-SAL-058: WS-SAL-058 only visited ordinary sites.

**Hints:** 1) List the actionable indicators first. 2) Then search Exhibit B for each.

**Takeaway:** A sighting matters when the indicator is actionable.

Evidence: B:5,6,7

## Task 3 (order, 1 pt, Pyramid of Pain)

Order these indicator types by how much pain blocking them causes the adversary, least first.

- TTPs
- Hash values
- Network and host artifacts
- IP addresses

**Key:** Hash values > IP addresses > Network and host artifacts > TTPs

**Why:** Hashes change with one recompile and addresses with a new server, but tools and especially TTPs take real effort to replace. Detections higher on the pyramid last longer.

**Per option / row:**
- Hash values: Level 1 of 6 on the Pyramid of Pain: the easiest of these for an attacker to change.
- IP addresses: Level 2 of 6 on the Pyramid of Pain: between the others.
- Network and host artifacts: Level 4 of 6 on the Pyramid of Pain: between the others.
- TTPs: Level 6 of 6 on the Pyramid of Pain: the hardest of these to change.

**Hints:** 1) Which is trivial for an attacker to change? 2) Behaviour (TTPs) is the hardest to change.

**Takeaway:** Hash < IP < domain < artifacts < tools < TTPs.

Evidence: A:4,5,8

## Task 4 (single, 1 pt, Traffic Light Protocol (TLP 2.0))

Who may you share the analyst report with?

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

## Walkthrough

1. Apply the three policy tests in Exhibit C to every indicator in Exhibit A.
2. Actionable: acct-verify.test, 198.51.100.182, the sha256 hash.
3. WS-HR-081 contacted acct-verify.test.
4. Candidates lose points by blocking stale or shared indicators or by over-sharing a TLP-marked report.
