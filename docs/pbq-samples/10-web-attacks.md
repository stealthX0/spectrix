# 10. Web Application Security: Attacks against shop.example.com

Code: `web-attacks@1/20251/2` · template web-attacks@1 · variant traversal-failed · self-check: passed

An external researcher emailed about a possible injection flaw. Calder Freight runs a weekly internal vulnerability scan against the site.

## Exhibit A: Access log for shop.example.com

```text
 1  198.51.100.191 - - [26/Feb/2025:10:45:22 +0000] "GET /download.php?file=warranty.pdf HTTP/1.1" 200 381028 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 2  198.51.100.41 - - [26/Feb/2025:10:55:24 +0000] "GET /search?q=o%27brien%20hiking%20boots HTTP/1.1" 200 3270 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 3  198.51.100.41 - - [26/Feb/2025:11:00:41 +0000] "GET / HTTP/1.1" 200 8448 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
 4  10.40.12.249 - - [26/Feb/2025:11:07:56 +0000] "GET /.git/config HTTP/1.1" 404 1289 "-" "internal-vuln-scanner/4.2"
 5  192.0.2.21 - - [26/Feb/2025:11:13:00 +0000] "GET /products.php?id=7%27 HTTP/1.1" 500 618 "-" "sqlmap/1.7.2"
 6  192.0.2.21 - - [26/Feb/2025:11:13:08 +0000] "GET /products.php?id=7%27%20OR%20%271%27=%271 HTTP/1.1" 403 199 "-" "sqlmap/1.7.2"
 7  192.0.2.21 - - [26/Feb/2025:11:13:16 +0000] "GET /products.php?id=7%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 16647 "-" "sqlmap/1.7.2"
 8  203.0.113.138 - - [26/Feb/2025:11:18:20 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 403 199 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
 9  203.0.113.138 - - [26/Feb/2025:11:18:25 +0000] "GET /search?q=%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E HTTP/1.1" 200 3183 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
10  203.0.113.138 - - [26/Feb/2025:11:18:37 +0000] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 200 1289 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
11  198.51.100.109 - - [26/Feb/2025:11:19:07 +0000] "GET /search?q=rain+jacket HTTP/1.1" 200 3158 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
12  198.51.100.109 - - [26/Feb/2025:11:23:04 +0000] "GET /products.php?id=60 HTTP/1.1" 200 5112 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
13  198.51.100.109 - - [26/Feb/2025:11:38:26 +0000] "GET /search?q=tent HTTP/1.1" 200 3010 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
14  198.51.100.191 - - [26/Feb/2025:11:40:27 +0000] "GET /download.php?file=manual-x2.pdf HTTP/1.1" 200 197437 "-" "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)"
15  198.51.100.41 - - [26/Feb/2025:11:48:06 +0000] "GET / HTTP/1.1" 200 8557 "-" "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)"
```

## Exhibit B: Normal response sizes and known sources

```text
 1  Page or source                         Normal response
 2  -------------------------------------  ------------------------------------------------
 3  /products.php?id=<n>                   200, 5000-5500 bytes
 4  /search?q=<text>                       200, 3000-3300 bytes
 5  /download.php?file=<name>              200, PDFs of 180000-450000 bytes
 6  Custom error page (404, missing file)  1289 bytes
 7  WAF block page                         403, 199 bytes
 8  10.40.12.249                           Approved internal vulnerability scanner (weekly)
```

## Task 1 (single, 1 pt, Status codes and response size)

Which request most likely returned data from the database to the attacker?

- Line 7 (192.0.2.21)
- Line 5 (192.0.2.21)
- Line 2 (198.51.100.41)
- Line 6 (192.0.2.21)

**Key:** Line 7 (192.0.2.21)

**Why:** Only the UNION SELECT request returned 200 with a response far larger than the normal product page range in Exhibit B. The extra bytes are the injected query results.

**Per option / row:**
- Line 7 (192.0.2.21): Correct: a 200 response roughly three times the normal product page size (Exhibit B) means the UNION query added rows to the page.
- Line 5 (192.0.2.21): The single quote caused a 500 error: it shows the parameter is injectable, but no data came back.
- Line 2 (198.51.100.41): This is a customer search containing an apostrophe; status and size are normal for the search page.
- Line 6 (192.0.2.21): A 403 with 199 bytes is the WAF block page, so this attempt never reached the application.

**Hints:** 1) Compare each response size with the normal ranges in Exhibit B. 2) A 500 or a 403 tells you something different from a large 200.

**Takeaway:** Success = expected status AND an abnormal size compared with the page baseline.

Evidence: A:7

## Task 2 (dropdown, 1 pt, SQL injection in logs)

Classify each request from Exhibit A (payloads shown decoded).

Rows:
- Line 2: /search?q=o'brien hiking boots
- Line 6: /products.php?id=7' OR '1'='1
- Line 10: /download.php?file=../../../../etc/passwd
- Line 9: /search?q="><img src=x onerror=alert(1)>

Choices:
- SQL injection
- Cross-site scripting
- Directory traversal
- Benign

**Key:** Line 2: /search?q=o'brien hiking boots -> Benign; Line 6: /products.php?id=7' OR '1'='1 -> SQL injection; Line 10: /download.php?file=../../../../etc/passwd -> Directory traversal; Line 9: /search?q="><img src=x onerror=alert(1)> -> Cross-site scripting

**Why:** Recognize the payload family from its syntax: quotes and SQL keywords, HTML or script injection, and ../ path sequences. A lone apostrophe in a natural-language search is not an attack.

**Per option / row:**
- Line 2: /search?q=o'brien hiking boots: An apostrophe inside a normal product search is ordinary input, a false positive for naive SQLi rules.
- Line 6: /products.php?id=7' OR '1'='1: A quote plus OR '1'='1' is a boolean SQL injection test.
- Line 10: /download.php?file=../../../../etc/passwd: Repeated ../ sequences try to escape the web root: directory traversal.
- Line 9: /search?q="><img src=x onerror=alert(1)>: An injected img tag with an onerror handler is a cross-site scripting payload.

**Hints:** 1) Decode %27 (quote), %20 (space), %3C and %3E (angle brackets). 2) Which line contains an apostrophe but no SQL syntax?

**Takeaway:** Decode the URL first, then classify by payload syntax, not by keywords alone.

Evidence: A:6,9,10,2

## Task 3 (single, 1 pt, Directory traversal)

Did the directory traversal on line 10 succeed?

- No: the WAF blocked the request and returned its 403 block page
- No: the response is exactly the custom error page size
- Yes: a 200 with a small file size unlike any normal PDF
- Yes: a 200 response always proves the requested file was returned

**Key:** No: the response is exactly the custom error page size

**Why:** The request returned 200, but the 1289-byte size is the custom error page from Exhibit B, so the traversal failed.

**Per option / row:**
- No: the WAF blocked the request and returned its 403 block page: The status is 200, not the 403 block page.
- No: the response is exactly the custom error page size: Correct: the 200 status hides the custom error page (1289 bytes), so no file was returned.
- Yes: a 200 with a small file size unlike any normal PDF: The 1289-byte response is exactly the custom error page size in Exhibit B.
- Yes: a 200 response always proves the requested file was returned: Status alone is not proof: this application returns its error page with 200.

**Hints:** 1) Look up the custom error page size in Exhibit B. 2) Is the response size a PDF, the error page, or something else?

**Takeaway:** Never judge success by status code alone; compare the size with known responses.

Evidence: A:10 · B:6

## Task 4 (single, 1 pt, Remediation vs compensating control)

Which action fixes the root cause of the vulnerability exploited on /products.php?

- Add a WAF signature that blocks the word UNION
- Use parameterized queries for the id parameter
- HTML-encode all output from the products page
- Hide database error messages from users

**Key:** Use parameterized queries for the id parameter

**Why:** SQL injection exists because input is concatenated into the query. Parameterized queries (prepared statements) remove that root cause; WAF rules and hidden errors only make exploitation harder.

**Per option / row:**
- Add a WAF signature that blocks the word UNION: A WAF rule is a compensating control that attackers can bypass with encoding; the flaw stays in the code.
- Use parameterized queries for the id parameter: Correct: prepared statements keep user input as data, so it can never change the SQL structure.
- HTML-encode all output from the products page: Output encoding fixes cross-site scripting, not SQL injection.
- Hide database error messages from users: Suppressing errors only removes a clue; blind injection still works.

**Hints:** 1) Remediation removes the flaw; a compensating control reduces risk. 2) Which option changes how the query is built?

**Takeaway:** Remediate SQLi in code with parameterized queries; WAF rules are compensating.

Evidence: A:5,6,7

## Walkthrough

1. Decode the payloads and group requests by source address.
2. For each attack, compare status and size with Exhibit B: 403/199 bytes is the WAF; 500 is an error; a large 200 on the product page is data.
3. The traversal returned the 1289-byte error page with 200: failed despite the status.
4. Ignore the approved scanner and the apostrophe search: false positives.
5. Candidates lose points by trusting status codes alone and by choosing WAF rules as the fix.
