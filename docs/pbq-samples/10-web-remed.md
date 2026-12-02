# 10. Web Application Security: Web findings remediation plan

Code: `web-remed@2/20251/2` · template web-remed@2 · variant vendor-csrf · self-check: passed

A penetration test of the booking site is due, so the scan results need cleaning up first. Pinecrest University fixes web findings in two-week sprints.

## Exhibit A: DAST findings for the booking site

```text
 1  ID   Finding                         Path                          CVSS  Evidence
 2  ---  ------------------------------  ----------------------------  ----  -------------------------------------------------------------------------------
 3  W-1  Path traversal                  /download                     7.5   file=../../etc/passwd returns lines starting root:x:0:0
 4  W-2  Cross-site request forgery      /vendor-module/account/email  6.5   State-changing POST has no anti-CSRF token; a cross-site form changes the email
 5  W-3  SQL injection                   /login                        9.8   POST username=admin'-- → 302 to /dashboard without a password
 6  W-4  Server-side request forgery     /fetch                        8.6   url=http://10.0.0.1/admin returns the internal admin page
 7  W-5  Reflected cross-site scripting  /help                         6.1   q=<script> is returned as &lt;script&gt; (HTML-encoded)
```

## Exhibit B: Application notes

```text
 1  The booking site is internet-facing and handles customer accounts.
 2  Everything under /vendor-module is a licensed vendor component.
 3  The vendor will not ship a fix until next quarter; we cannot change its code.
 4  A web application firewall sits in front of the whole site.
```

## Task 1 (dropdown, 1 pt, Fixing web application flaws)

Choose the fix that removes the root cause of each real finding.

Rows:
- W-1: Path traversal
- W-2: Cross-site request forgery
- W-4: Server-side request forgery
- W-3: SQL injection

Choices:
- Parameterized queries
- Context-aware output encoding
- Server-side authorization check per object
- Anti-CSRF tokens and SameSite cookies
- Set the Secure and HttpOnly flags
- Allow-list outbound destinations
- Canonicalize paths and allow-list files
- Send CSP frame-ancestors (or X-Frame-Options)

**Key:** W-1: Path traversal -> Canonicalize paths and allow-list files; W-2: Cross-site request forgery -> Anti-CSRF tokens and SameSite cookies; W-4: Server-side request forgery -> Allow-list outbound destinations; W-3: SQL injection -> Parameterized queries

**Why:** Each class of flaw has a root-cause fix in code or configuration: parameterized queries for injection, encoding for XSS, authorization checks for object access, tokens for CSRF, cookie flags, outbound allow-lists for SSRF and canonical paths for traversal.

**Per option / row:**
- W-1: Path traversal: Path traversal: canonicalize paths and allow-list files.
- W-2: Cross-site request forgery: Cross-site request forgery: anti-csrf tokens and samesite cookies.
- W-4: Server-side request forgery: Server-side request forgery: allow-list outbound destinations.
- W-3: SQL injection: SQL injection: parameterized queries.

**Hints:** 1) What does the evidence show the attacker controlling? 2) Input validation alone rarely fixes the root cause.

**Takeaway:** Match each flaw to the fix that removes its cause.

Evidence: A:3,4,5,6

## Task 2 (single, 1 pt, Remediation vs compensating control)

W-2 is in the vendor module. What should happen now?

- WAF virtual patch for /vendor-module/account/email; track the fix
- Leave it open until the vendor’s release next quarter arrives
- Lower W-2’s score to Low until the vendor ships
- Close W-2 as “vendor issue” without approval

**Key:** WAF virtual patch for /vendor-module/account/email; track the fix

**Why:** When the code cannot be fixed yet, a compensating control such as a WAF virtual patch reduces risk until the vendor fix arrives; the finding stays open and tracked.

**Per option / row:**
- WAF virtual patch for /vendor-module/account/email; track the fix: Correct: a virtual patch reduces the risk now, and tracking it ensures the real fix lands (VM-6).
- Leave it open until the vendor’s release next quarter arrives: Violates VM-8: a known, exposed flaw stays open for months.
- Lower W-2’s score to Low until the vendor ships: Violates VM-7: editing the score hides the risk instead of reducing it.
- Close W-2 as “vendor issue” without approval: Violates VM-6: risk acceptance needs a documented, approved exception.

**Hints:** 1) Which option lowers the actual risk? 2) Which options only change paperwork?

**Takeaway:** Can’t patch yet? Compensate and track.

Evidence: A:4 · B:2,3,4 · rules VM-6, VM-7, VM-8

## Task 3 (multi, 1 pt, Scanner false positives)

Which findings are scanner false positives? Select 1.

- W-3: SQL injection
- W-4: Server-side request forgery
- W-5: Reflected cross-site scripting
- W-2: Cross-site request forgery
- W-1: Path traversal

**Key:** W-5: Reflected cross-site scripting

**Why:** Scanners flag patterns; the evidence decides. Encoded output, a WAF block page or a missing frame header on a JSON endpoint show the attack did not work or cannot matter.

**Per option / row:**
- W-3: SQL injection: W-3’s evidence shows the attack working: 302 to /dashboard without a password.
- W-4: Server-side request forgery: W-4’s evidence shows the attack working: url=http://10.0.0.1/admin returns the internal admin page.
- W-5: Reflected cross-site scripting: Correct: the payload comes back encoded, so the browser shows it as text.
- W-2: Cross-site request forgery: W-2’s evidence shows the attack working: a cross-site form changes the email.
- W-1: Path traversal: W-1’s evidence shows the attack working: file=../../etc/passwd returns lines starting root:x:0:0.

**Hints:** 1) Did the payload come back encoded? 2) Is the error from the database or from the WAF?

**Takeaway:** Read the evidence before trusting a finding.

Evidence: A:7

## Task 4 (single, 1 pt, Risk-based prioritization)

Which finding should be fixed first?

- W-2
- W-5
- W-1
- W-3

**Key:** W-3

**Why:** Among real findings on the same internet-facing app, the highest CVSS goes first: W-3 (9.8). A false positive is never first, even with a 9.8.

**Per option / row:**
- W-2: W-2 is real but scores lower (6.5).
- W-5: W-5 is a false positive, whatever its score.
- W-1: W-1 is real but scores lower (7.5).
- W-3: Correct: the highest-scoring real finding (9.8) on an internet-facing app.

**Hints:** 1) Remove the false positives first. 2) Then compare scores.

**Takeaway:** Drop false positives, then rank what is real.

Evidence: A:5

## Walkthrough

1. Read the evidence of every finding: did the attack actually work?
2. False positives: W-5.
3. Fix the rest at the root cause; W-2 needs a WAF virtual patch until the vendor ships.
4. Candidates lose points by fixing a 9.8 false positive first or by lowering a score instead of reducing risk.
