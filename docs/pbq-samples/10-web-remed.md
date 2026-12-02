# 10. Web Application Security: Web findings remediation plan

Code: `web-remed@1/20251/2` · template web-remed@1 · variant vendor-csrf · self-check: passed

A penetration test of the partner portal is due, so the scan results need cleaning up first. Brightwater Credit Union fixes web findings in two-week sprints.

## Exhibit A: DAST findings for the partner portal

```text
 1  ID   Finding                                 Path                          CVSS  Evidence
 2  ---  --------------------------------------  ----------------------------  ----  -------------------------------------------------------------------------------
 3  W-1  Server-side request forgery             /fetch                        8.6   url=http://10.0.0.1/admin returns the internal admin page
 4  W-2  SQL injection (auth bypass)             /login                        9.8   POST username=admin'-- → 302 to /dashboard without a password
 5  W-3  Path traversal                          /download                     7.5   file=../../etc/passwd returns lines starting root:x:0:0
 6  W-4  SQL injection (error based)             /products                     9.8   id=1' → 403 “Request blocked by WAF” page; no database error
 7  W-5  Cross-site request forgery              /vendor-module/account/email  6.5   State-changing POST has no anti-CSRF token; a cross-site form changes the email
 8  W-6  Clickjacking: frame protection missing  /api/v1/status                4.3   No X-Frame-Options on a JSON-only status endpoint
```

## Exhibit B: Application notes

```text
 1  The partner portal is internet-facing and handles customer accounts.
 2  Everything under /vendor-module is a licensed vendor component.
 3  The vendor will not ship a fix until next quarter; we cannot change its code.
 4  A web application firewall sits in front of the whole site.
```

## Task 1 (dropdown, 1 pt, Fixing web application flaws)

Choose the fix that removes the root cause of each real finding.

Rows:
- W-1: Server-side request forgery
- W-5: Cross-site request forgery
- W-2: SQL injection (auth bypass)
- W-3: Path traversal

Choices:
- Parameterized queries
- Context-aware output encoding
- Server-side authorization check per object
- Anti-CSRF tokens and SameSite cookies
- Set the Secure and HttpOnly flags
- Allow-list outbound destinations
- Canonicalize paths and allow-list files

**Key:** W-1: Server-side request forgery -> Allow-list outbound destinations; W-5: Cross-site request forgery -> Anti-CSRF tokens and SameSite cookies; W-2: SQL injection (auth bypass) -> Parameterized queries; W-3: Path traversal -> Canonicalize paths and allow-list files

**Why:** Each class of flaw has a root-cause fix in code or configuration: parameterized queries for injection, encoding for XSS, authorization checks for object access, tokens for CSRF, cookie flags, outbound allow-lists for SSRF and canonical paths for traversal.

**Per option / row:**
- W-1: Server-side request forgery: Server-side request forgery: allow-list outbound destinations.
- W-5: Cross-site request forgery: Cross-site request forgery: anti-csrf tokens and samesite cookies.
- W-2: SQL injection (auth bypass): SQL injection (auth bypass): parameterized queries.
- W-3: Path traversal: Path traversal: canonicalize paths and allow-list files.

**Hints:** 1) What does the evidence show the attacker controlling? 2) Input validation alone rarely fixes the root cause.

**Takeaway:** Match each flaw to the fix that removes its cause.

Evidence: A:3,4,5,7

## Task 2 (single, 1 pt, Remediation vs compensating control)

W-5 is in the vendor module. What should happen now?

- Close W-5 as “vendor issue” without approval
- WAF virtual patch for /vendor-module/account/email; track the fix
- Leave it open until the vendor’s release next quarter arrives
- Lower W-5’s score to Low until the vendor ships

**Key:** WAF virtual patch for /vendor-module/account/email; track the fix

**Why:** When the code cannot be fixed yet, a compensating control such as a WAF virtual patch reduces risk until the vendor fix arrives; the finding stays open and tracked.

**Per option / row:**
- Close W-5 as “vendor issue” without approval: Violates VM-6: risk acceptance needs a documented, approved exception.
- WAF virtual patch for /vendor-module/account/email; track the fix: Correct: a virtual patch reduces the risk now, and tracking it ensures the real fix lands (VM-6).
- Leave it open until the vendor’s release next quarter arrives: Violates VM-8: a known, exposed flaw stays open for months.
- Lower W-5’s score to Low until the vendor ships: Violates VM-7: editing the score hides the risk instead of reducing it.

**Hints:** 1) Which option lowers the actual risk? 2) Which options only change paperwork?

**Takeaway:** Can’t patch yet? Compensate and track.

Evidence: A:7 · B:2,3,4 · rules VM-6, VM-7, VM-8

## Task 3 (multi, 1 pt, Scanner false positives)

Which findings are scanner false positives? Select 2.

- W-6: Clickjacking: frame protection missing
- W-3: Path traversal
- W-1: Server-side request forgery
- W-4: SQL injection (error based)
- W-2: SQL injection (auth bypass)

**Key:** W-4: SQL injection (error based), W-6: Clickjacking: frame protection missing

**Why:** Scanners flag patterns; the evidence decides. Encoded output, a WAF block page or a missing frame header on a JSON endpoint show the attack did not work or cannot matter.

**Per option / row:**
- W-6: Clickjacking: frame protection missing: Correct: a JSON endpoint renders no page that could be framed.
- W-3: Path traversal: W-3’s evidence shows the attack working: file=../../etc/passwd returns lines starting root:x:0:0.
- W-1: Server-side request forgery: W-1’s evidence shows the attack working: url=http://10.0.0.1/admin returns the internal admin page.
- W-4: SQL injection (error based): Correct: the “error” is the WAF block page, not a database error.
- W-2: SQL injection (auth bypass): W-2’s evidence shows the attack working: 302 to /dashboard without a password.

**Hints:** 1) Did the payload come back encoded? 2) Is the error from the database or from the WAF?

**Takeaway:** Read the evidence before trusting a finding.

Evidence: A:6,8

## Task 4 (single, 1 pt, Risk-based prioritization)

Which finding should be fixed first?

- W-2
- W-4
- W-1
- W-3

**Key:** W-2

**Why:** Among real findings on the same internet-facing app, the highest CVSS goes first: W-2 (9.8). A false positive is never first, even with a 9.8.

**Per option / row:**
- W-2: Correct: the highest-scoring real finding (9.8) on an internet-facing app.
- W-4: W-4 is a false positive, whatever its score.
- W-1: W-1 is real but scores lower (8.6).
- W-3: W-3 is real but scores lower (7.5).

**Hints:** 1) Remove the false positives first. 2) Then compare scores.

**Takeaway:** Drop false positives, then rank what is real.

Evidence: A:4

## Walkthrough

1. Read the evidence of every finding: did the attack actually work?
2. False positives: W-4, W-6.
3. Fix the rest at the root cause; W-5 needs a WAF virtual patch until the vendor ships.
4. Candidates lose points by fixing a 9.8 false positive first or by lowering a score instead of reducing risk.
