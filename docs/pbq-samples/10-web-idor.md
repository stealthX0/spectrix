# 10. Web Application Security: Invoice API enumeration

Code: `web-idor@4/20251/2` · template web-idor@4 · variant n-10 · self-check: passed

A bug bounty report claims invoice IDs can be guessed. Northwind Health publishes a blog that an approved crawler indexes.

## Exhibit A: Access log for billing.example.com (UTC)

```text
 1  198.51.100.95 - - [20/May/2025:08:12:03 +0000] "POST /login HTTP/1.1" 302 0 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 2  198.51.100.68 - - [20/May/2025:08:12:05 +0000] "GET / HTTP/1.1" 200 3461 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 3  198.51.100.68 - - [20/May/2025:08:12:05 +0000] "GET /account HTTP/1.1" 200 842 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 4  203.0.113.38 - - [20/May/2025:08:12:10 +0000] "GET /api/invoices?page=1 HTTP/1.1" 200 7933 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 5  198.51.100.95 - - [20/May/2025:08:12:17 +0000] "GET /api/invoices/12373 HTTP/1.1" 200 2656 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 6  198.51.100.95 - - [20/May/2025:08:12:18 +0000] "GET /api/invoices/12374 HTTP/1.1" 200 3236 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 7  198.51.100.95 - - [20/May/2025:08:12:20 +0000] "GET /api/invoices/12375 HTTP/1.1" 200 4116 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 8  198.51.100.95 - - [20/May/2025:08:12:21 +0000] "GET /api/invoices/12376 HTTP/1.1" 200 1888 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 9  198.51.100.95 - - [20/May/2025:08:12:23 +0000] "GET /api/invoices/12377 HTTP/1.1" 200 2942 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
10  198.51.100.203 - - [20/May/2025:08:12:23 +0000] "GET /blog/page/1 HTTP/1.1" 200 13290 "-" "ExampleBot/2.1 (+https://www.example.com/bot)"
11  198.51.100.95 - - [20/May/2025:08:12:24 +0000] "GET /api/invoices/12378 HTTP/1.1" 200 3821 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
12  198.51.100.203 - - [20/May/2025:08:12:25 +0000] "GET /blog/page/2 HTTP/1.1" 200 13374 "-" "ExampleBot/2.1 (+https://www.example.com/bot)"
13  198.51.100.95 - - [20/May/2025:08:12:26 +0000] "GET /api/invoices/12379 HTTP/1.1" 404 112 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
14  198.51.100.68 - - [20/May/2025:08:12:26 +0000] "GET /api/invoices?page=1 HTTP/1.1" 200 2480 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
15  198.51.100.95 - - [20/May/2025:08:12:27 +0000] "GET /api/invoices/12380 HTTP/1.1" 200 1839 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
16  198.51.100.203 - - [20/May/2025:08:12:27 +0000] "GET /blog/page/3 HTTP/1.1" 200 12453 "-" "ExampleBot/2.1 (+https://www.example.com/bot)"
17  198.51.100.95 - - [20/May/2025:08:12:29 +0000] "GET /api/invoices/12381 HTTP/1.1" 404 112 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
18  203.0.113.38 - - [20/May/2025:08:12:30 +0000] "GET /api/invoices?page=1 HTTP/1.1" 200 1294 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
19  198.51.100.95 - - [20/May/2025:08:12:31 +0000] "GET /api/invoices/12382 HTTP/1.1" 200 4133 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
```

## Exhibit B: API notes and account lookup

```text
 1  Item                                  Note
 2  ------------------------------------  -----------------------------------------------------
 3  GET /api/invoices/<id>                Returns one invoice; customers may only see their own
 4  GET /api/invoices?page=N              Lists the signed-in customer’s own invoices, paged
 5  10.40.12.37                           Load balancer health checks to /health
 6  ExampleBot                            Approved search crawler for public blog pages
 7  Account signed in from 198.51.100.95  Owns invoice 12373 only
 8  Account signed in from 198.51.100.68  Owns invoices 12368 and 12389
```

## Task 1 (single, 1 pt, Insecure direct object references)

Which client is enumerating other customers’ data?

- 198.51.100.95
- 198.51.100.203
- 198.51.100.68
- 203.0.113.38

**Key:** 198.51.100.95

**Why:** 198.51.100.95 signs in, fetches its own invoice 12373, then walks the next IDs one by one within seconds. Every 200 after the first is another customer’s invoice.

**Per option / row:**
- 198.51.100.95: Correct: 198.51.100.95 requests invoice after invoice in sequence and gets 200s for IDs it does not own.
- 198.51.100.203: This is the approved crawler paging public blog posts.
- 198.51.100.68: 198.51.100.68 makes ordinary page requests and fetches no invoice by ID.
- 203.0.113.38: 203.0.113.38 makes ordinary page requests and fetches no invoice by ID.

**Hints:** 1) Look for a run of /api/invoices/ requests with increasing IDs. 2) Who owns those invoices, per Exhibit B?

**Takeaway:** Sequential object IDs from one client with 200s = enumeration.

Evidence: A:1,5,6,7,8,9,11,13,15,17,19

## Task 2 (single, 1 pt, Insecure direct object references)

Which vulnerability does this traffic demonstrate?

- Insecure direct object reference
- SQL injection in the invoice ID
- Stored cross-site scripting in invoices
- Brute force of the login page

**Key:** Insecure direct object reference

**Why:** The server trusts the ID in the URL. Exhibit B says customers may only see their own invoices, but the 200 responses show no ownership check: broken access control (IDOR).

**Per option / row:**
- Insecure direct object reference: Correct: the API returns objects by ID without checking that they belong to the caller.
- SQL injection in the invoice ID: The IDs are plain numbers; no injection syntax appears.
- Stored cross-site scripting in invoices: Nothing in the requests carries script content.
- Brute force of the login page: There is a single successful login; the abuse happens after it.

**Hints:** 1) What changes between requests? 2) What should the server have checked?

**Takeaway:** IDOR = object access without an authorization check.

Evidence: A:6,7,8,9,11,15,19 · B:3

## Task 3 (multi, 1 pt, True vs false positive)

A sequential-request rule also fired on other traffic. Which of it is expected? Select 1.

- 198.51.100.203 requesting /blog/page/1, 2, 3
- 10.40.12.37 requesting /health repeatedly
- 198.51.100.95 requesting /api/invoices/12374, 12375, …
- 198.51.100.68 requesting /api/invoices?page=1, 2, 3

**Key:** 198.51.100.203 requesting /blog/page/1, 2, 3

**Why:** Crawlers, health checks and paginated lists are sequential by nature. What matters is whose data comes back: public pages and the caller’s own list are fine; other customers’ objects are not.

**Per option / row:**
- 198.51.100.203 requesting /blog/page/1, 2, 3: Correct: Exhibit B explains it (the approved crawler on public pages).
- 10.40.12.37 requesting /health repeatedly: Exhibit A contains no “10.40.12.37 requesting /health repeatedly” traffic.
- 198.51.100.95 requesting /api/invoices/12374, 12375, …: These are other customers’ invoices; nothing allows that.
- 198.51.100.68 requesting /api/invoices?page=1, 2, 3: Exhibit A contains no “198.51.100.68 requesting /api/invoices?page=1, 2, 3” traffic.

**Hints:** 1) Match each source or path to Exhibit B. 2) Does the traffic really appear in Exhibit A?

**Takeaway:** Sequential is not suspicious; unauthorized objects are.

Evidence: A:10,12,16

## Task 4 (single, 1 pt, Insecure direct object references)

Which detection would catch this abuse in the future?

- Alert on every successful login
- Alert on any single 404 from the API
- Alert on many distinct invoice IDs per session
- Alert when any API response is larger than 10 MB in size

**Key:** Alert on many distinct invoice IDs per session

**Why:** Behaviour per session separates abuse from use: legitimate customers request a handful of their own objects, while enumeration produces many distinct IDs in a short time.

**Per option / row:**
- Alert on every successful login: That alerts on all customers and misses what happens after login.
- Alert on any single 404 from the API: Single 404s are common and say little; most of this attack returned 200.
- Alert on many distinct invoice IDs per session: Correct: a normal customer touches a few of their own invoices; a fast run of distinct IDs from one session is enumeration.
- Alert when any API response is larger than 10 MB in size: Each invoice is small; size thresholds would not fire.

**Hints:** 1) What does a normal customer’s traffic look like? 2) Which option counts per client?

**Takeaway:** Detect enumeration by distinct objects per session.

Evidence: A:1,5,6,7,8,9,11,13,15,17,19

## Walkthrough

1. 198.51.100.95 signs in, fetches invoice 12373, then walks the following IDs.
2. 7 other invoices came back with 200; 2 IDs returned 404.
3. The other sequential traffic (crawler pages, health checks, own-list paging) is explained by Exhibit B.
4. Candidates lose points by counting the client’s own invoice or by choosing random IDs as the fix.
