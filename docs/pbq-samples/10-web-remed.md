# 10. Web Application Security: Web findings remediation plan

Code: `web-remed@4/20251/2` · template web-remed@4 · variant vendor-csrf · self-check: passed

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
- W-1: Path traversal: Path traversal: Canonicalize paths and allow-list files. The resolved path is checked against the allowed files, so ../ cannot escape the folder.
- W-2: Cross-site request forgery: Cross-site request forgery: Anti-CSRF tokens and SameSite cookies. A forged cross-site request lacks the secret token, and SameSite stops the browser sending the session cookie with it.
- W-4: Server-side request forgery: Server-side request forgery: Allow-list outbound destinations. The server only fetches from approved destinations, so internal addresses are refused.
- W-3: SQL injection: SQL injection: Parameterized queries. Input is bound as data and cannot change the query.

**Hints:** 1) What does the evidence show the attacker controlling? 2) Input validation alone rarely fixes the root cause.

**Takeaway:** Match each flaw to the fix that removes its cause.

Evidence: A:3,4,5,6

## Task 2 (single, 1 pt, Remediation vs compensating control)

W-2 is in the vendor module, which cannot be patched until next quarter. What should happen now?

- Disable the /vendor-module/account/email feature until the vendor fix ships; track it
- Leave it open until the vendor’s release next quarter arrives
- Lower W-2’s score to Low until the vendor ships
- Close W-2 as “vendor issue” without approval

**Key:** Disable the /vendor-module/account/email feature until the vendor fix ships; track it

**Why:** When the code cannot be fixed yet, a compensating control (a WAF virtual patch, or disabling the feature) reduces risk until the vendor fix arrives; the finding stays open and tracked (VM-6). Editing the score (VM-7), waiting (VM-8) or closing it without an approved exception (VM-6) changes only the paperwork.

**Per option / row:**
- Disable the /vendor-module/account/email feature until the vendor fix ships; track it: Correct: a WAF cannot check ownership or tokens, so disabling the feature is the compensating control that removes the risk now; tracking it ensures the real fix lands (VM-6).
- Leave it open until the vendor’s release next quarter arrives: Violates VM-8: a known, exposed flaw stays open for months.
- Lower W-2’s score to Low until the vendor ships: Violates VM-7: editing the score hides the risk instead of reducing it.
- Close W-2 as “vendor issue” without approval: Violates VM-6: risk acceptance needs a documented, approved exception.

**Hints:** 1) Which option lowers the actual risk? 2) Which options only change paperwork?

**Takeaway:** Can’t patch yet? Compensate and track.

Evidence: A:4 · B:2,3,4 · rules VM-6, VM-7, VM-8

## Task 3 (single, 1 pt, Risk-based prioritization)

Your developers can change everything except /vendor-module. All findings are on the same internet-facing app. Which finding should they fix first?

- W-4
- W-5
- W-2
- W-3

**Key:** W-3

**Why:** Drop false positives (VM-1) and the vendor finding the developers cannot change (VM-6). Among the rest, all on the same internet-facing app, the highest CVSS base score goes first (VM-5): W-3 (9.8).

**Per option / row:**
- W-4: W-4 is real but scores lower (8.6), so it comes later (VM-5).
- W-5: W-5 is a false positive, whatever its score (VM-1).
- W-2: W-2 is in the vendor module, which the developers cannot change; it gets a compensating control instead (VM-6).
- W-3: Correct: the highest-scoring real finding (9.8) the developers can change (VM-5).

**Hints:** 1) Remove the false positives first. 2) Then compare scores.

**Takeaway:** Drop false positives, then rank what is real.

Evidence: A:5 · rules VM-1, VM-5, VM-6

## Task 4 (single, 1 pt, Fixing web application flaws)

The developers say the fixes are deployed. How should you confirm?

- Check that the WAF blocked no attacks this week
- Retest each finding, then run a full scan
- Close the findings based on the release notes
- Wait for next year’s penetration test

**Key:** Retest each finding, then run a full scan

**Why:** Validation closes the loop: reproduce each finding against the fixed version, then scan broadly to make sure nothing else broke.

**Per option / row:**
- Check that the WAF blocked no attacks this week: A quiet WAF log says nothing about whether the code is fixed.
- Retest each finding, then run a full scan: Correct: a targeted retest proves each fix and a full scan catches regressions.
- Close the findings based on the release notes: Release notes are claims; only a retest shows the flaw is gone.
- Wait for next year’s penetration test: That leaves unverified fixes, and possibly open flaws, for months.

**Hints:** 1) Which option produces evidence? 2) What could a fix break elsewhere?

**Takeaway:** Verify remediation by retesting.

Evidence: A:3,4,5,6

## Walkthrough

1. Read the evidence of every finding: did the attack actually work?
2. False positives: W-5.
3. Fix the rest at the root cause; W-2 needs a compensating control (disable the feature) until the vendor ships.
4. Candidates lose points by fixing a 9.8 false positive first or by lowering a score instead of reducing risk.
