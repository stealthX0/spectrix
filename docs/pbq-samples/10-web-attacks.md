# 10. Web Application Security: Attacks against store.example.net

Code: `web-attacks@2/20251/2` · template web-attacks@2 · variant traversal-success · self-check: passed

An external researcher emailed about a possible injection flaw. Arcadia Software's storefront returns a custom error page with HTTP 200 for missing files.

## Exhibit A: Access log for store.example.net

```text
 1  198.51.100.13 - - [23/Apr/2025:10:06:06 +0000] "GET / HTTP/1.1" 200 8584 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 2  10.20.30.236 - - [23/Apr/2025:10:13:31 +0000] "GET /admin/ HTTP/1.1" 404 1267 "-" "internal-vuln-scanner/4.2"
 3  198.51.100.13 - - [23/Apr/2025:10:28:53 +0000] "GET /search?q=o%27brien%20hiking%20boots HTTP/1.1" 200 3115 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 4  198.51.100.13 - - [23/Apr/2025:10:30:56 +0000] "GET /products.php?id=16 HTTP/1.1" 200 5327 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 5  198.51.100.235 - - [23/Apr/2025:10:40:17 +0000] "GET /products.php?id=38 HTTP/1.1" 200 5227 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
 6  203.0.113.92 - - [23/Apr/2025:10:42:43 +0000] "GET /products.php?id=7%27 HTTP/1.1" 500 575 "-" "sqlmap/1.7.2"
 7  203.0.113.92 - - [23/Apr/2025:10:42:48 +0000] "GET /products.php?id=7%27%20OR%20%271%27=%271 HTTP/1.1" 403 199 "-" "sqlmap/1.7.2"
 8  203.0.113.92 - - [23/Apr/2025:10:42:51 +0000] "GET /products.php?id=7%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 17079 "-" "sqlmap/1.7.2"
 9  198.51.100.235 - - [23/Apr/2025:10:48:05 +0000] "GET /search?q=boots HTTP/1.1" 200 3088 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
10  192.0.2.68 - - [23/Apr/2025:10:49:03 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 199 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
11  192.0.2.68 - - [23/Apr/2025:10:49:08 +0000] "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 3057 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
12  192.0.2.68 - - [23/Apr/2025:10:49:22 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 1912 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
13  198.51.100.13 - - [23/Apr/2025:10:52:20 +0000] "GET /download.php?file=warranty.pdf HTTP/1.1" 200 408189 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
14  198.51.100.13 - - [23/Apr/2025:10:59:34 +0000] "GET / HTTP/1.1" 200 8390 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
15  198.51.100.13 - - [23/Apr/2025:10:59:46 +0000] "GET /search?q=stove HTTP/1.1" 200 3017 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
16  198.51.100.235 - - [23/Apr/2025:11:02:09 +0000] "GET /download.php?file=catalog-2025.pdf HTTP/1.1" 200 418738 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
17  198.51.100.235 - - [23/Apr/2025:11:14:36 +0000] "GET /search?q=stove HTTP/1.1" 200 3031 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
```

## Exhibit B: Normal response sizes and known sources

```text
 1  Page or source                         Normal response
 2  -------------------------------------  ------------------------------------------------
 3  /products.php?id=<n>                   200, 5200-5500 bytes
 4  /search?q=<text>                       200, 3000-3300 bytes
 5  /download.php?file=<name>              200, PDFs of 180000-450000 bytes
 6  Custom error page (404, missing file)  1267 bytes
 7  WAF block page                         403, 199 bytes
 8  10.20.30.236                           Approved internal vulnerability scanner (weekly)
```

## Task 1 (single, 1 pt, Status codes and response size)

Which request most likely returned data from the database to the attacker?

- Line 8 (203.0.113.92)
- Line 6 (203.0.113.92)
- Line 7 (203.0.113.92)
- Line 3 (198.51.100.13)

**Key:** Line 8 (203.0.113.92)

**Why:** Only the UNION SELECT request returned 200 with a response far larger than the normal product page range in Exhibit B. The extra bytes are the injected query results.

**Per option / row:**
- Line 8 (203.0.113.92): Correct: a 200 response roughly three times the normal product page size (Exhibit B) means the UNION query added rows to the page.
- Line 6 (203.0.113.92): The single quote caused a 500 error: it shows the parameter is injectable, but no data came back.
- Line 7 (203.0.113.92): A 403 with 199 bytes is the WAF block page, so this attempt never reached the application.
- Line 3 (198.51.100.13): This is a customer search containing an apostrophe; status and size are normal for the search page.

**Hints:** 1) Compare each response size with the normal ranges in Exhibit B. 2) A 500 or a 403 tells you something different from a large 200.

**Takeaway:** Success = expected status AND an abnormal size compared with the page baseline.

Evidence: A:8

## Task 2 (dropdown, 1 pt, SQL injection in logs)

Classify each request from Exhibit A (payloads shown decoded).

Rows:
- Line 7: /products.php?id=7' OR '1'='1
- Line 3: /search?q=o'brien hiking boots
- Line 11: /search?q="><img src=x onerror=alert(1)>
- Line 12: /download.php?file=../../../../etc/passwd

Choices:
- SQL injection
- Cross-site scripting
- Directory traversal
- Benign

**Key:** Line 7: /products.php?id=7' OR '1'='1 -> SQL injection; Line 3: /search?q=o'brien hiking boots -> Benign; Line 11: /search?q="><img src=x onerror=alert(1)> -> Cross-site scripting; Line 12: /download.php?file=../../../../etc/passwd -> Directory traversal

**Why:** Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.

**Per option / row:**
- Line 7: /products.php?id=7' OR '1'='1: A quote plus OR '1'='1' is a boolean SQL injection test.
- Line 3: /search?q=o'brien hiking boots: An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.
- Line 11: /search?q="><img src=x onerror=alert(1)>: An injected img tag with an onerror handler is a cross-site scripting payload.
- Line 12: /download.php?file=../../../../etc/passwd: Repeated ../ sequences try to escape the web root: directory traversal.

**Hints:** 1) Decode %27 (quote), %20 (space), %3C and %3E (angle brackets). 2) Which line contains an apostrophe but no SQL syntax?

**Takeaway:** Decode the URL first, then classify by payload syntax, not by keywords alone.

Evidence: A:7,11,12,3

## Task 3 (single, 1 pt, Directory traversal)

Did the directory traversal on line 12 succeed?

- No: the response is exactly the custom error page size
- Yes: a 200 with a small file size unlike any normal PDF
- Yes: a 200 response always proves the requested file was returned
- No: the WAF blocked the request and returned its 403 block page

**Key:** Yes: a 200 with a small file size unlike any normal PDF

**Why:** The request returned 200 with 1912 bytes, which matches neither a PDF nor the error page in Exhibit B, so the server returned a different, small file.

**Per option / row:**
- No: the response is exactly the custom error page size: The error page is 1267 bytes; this response is 1912 bytes.
- Yes: a 200 with a small file size unlike any normal PDF: Correct: 1912 bytes is neither a PDF (180000+) nor the 1267-byte error page, consistent with /etc/passwd.
- Yes: a 200 response always proves the requested file was returned: Status alone is not proof: this application returns its error page with 200.
- No: the WAF blocked the request and returned its 403 block page: The status is 200, not the 403 block page.

**Hints:** 1) Look up the custom error page size in Exhibit B. 2) Is the response size a PDF, the error page, or something else?

**Takeaway:** Never judge success by status code alone; compare the size with known responses.

Evidence: A:12 · B:6

## Task 4 (single, 1 pt, Remediation vs compensating control)

Which action fixes the root cause of the vulnerability exploited on /products.php?

- Use parameterized queries for the id parameter
- HTML-encode all output from the products page
- Add a WAF signature that blocks the word UNION
- Hide database error messages from users

**Key:** Use parameterized queries for the id parameter

**Why:** SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules and hidden errors only make exploitation harder.

**Per option / row:**
- Use parameterized queries for the id parameter: Correct: prepared statements keep user input as data, so it can never change the SQL structure.
- HTML-encode all output from the products page: Output encoding fixes cross-site scripting, not SQL injection.
- Add a WAF signature that blocks the word UNION: A WAF rule is a compensating control that attackers can bypass with encoding; the flaw stays in the code.
- Hide database error messages from users: Suppressing errors only removes a clue; blind injection still works.

**Hints:** 1) Remediation removes the flaw; a compensating control reduces risk. 2) Which option changes how the query is built?

**Takeaway:** Remediate SQLi in code with parameterized queries; WAF rules are compensating.

Evidence: A:6,7,8

## Walkthrough

1. Decode the payloads and group requests by source address.
2. For each attack, compare status and size with Exhibit B: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.
3. The traversal returned 1912 bytes: not a PDF and not the error page, so it likely leaked /etc/passwd.
4. Ignore the approved scanner and the apostrophe search: false positives.
5. Candidates lose points by trusting status codes alone and by choosing WAF rules as the fix.
