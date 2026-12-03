# 9. Phishing & Email Investigation: Suspicious link analysis

Code: `phish-url@6/20251/2` · template phish-url@6 · variant tech-subdomain-short-redirect · self-check: passed

A user entered a password on a page that looked like the company sign-in. Meridian Retail Group hosts web images on a content delivery network.

## Exhibit A: Links from reported messages

```text
 1  Link  Display text                              Target URL
 2  ----  ----------------------------------------  ---------------------------------------------------------------
 3  L-1   Reset your password                       https://meridianretail.example.assets-hub.test/sso
 4  L-2   https://sso.meridianretail.example/login  https://s.shortlink.test/x2555
 5  L-3   View the shared file                      https://www.example.com/out?url=https://statics-docs.test/login
 6  L-4   Read our newsletter                       https://click.mailvendor.test/r/c55527
 7  L-5   https://www.meridianretail.example/news   https://www.meridianretail.example/news
```

## Exhibit B: Approved domains

```text
 1  Domain                  Owner / use
 2  ----------------------  -----------------------------------------------------
 3  meridianretail.example  Meridian Retail Group (all subdomains, including sso)
 4  mailvendor.test         Newsletter platform click tracking
 5  cdnvendor.test          Content delivery network for our web assets
 6  example.com             Partner site (does not vouch for redirect targets)
```

## Task 1 (multi, 1 pt, Analysing phishing links)

Which links lead somewhere other than an approved domain? Select 3.

- L-1
- L-4
- L-2
- L-5
- L-3

**Key:** L-1, L-2, L-3

**Why:** Read each URL right to left to find the registered domain, then check it against the allow list. Brand names in a subdomain, extra words or swapped characters do not make a domain the company’s.

**Per option / row:**
- L-1: Correct: L-1 really goes to assets-hub.test, which is not approved (brand used as a subdomain of another domain).
- L-4: L-4 goes to mailvendor.test, which Exhibit B approves.
- L-2: Correct: L-2 really goes to shortlink.test, which is not approved (uRL shortener hiding the target).
- L-5: L-5 goes to meridianretail.example, which Exhibit B approves.
- L-3: Correct: L-3 really goes to statics-docs.test, which is not approved (open redirect on a trusted site).

**Hints:** 1) Find the last two labels of each host name. 2) For redirects, look at the url= parameter.

**Takeaway:** The registered domain decides who controls a link.

Evidence: A:3,4,5

## Task 2 (dropdown, 1 pt, Analysing phishing links)

Name the technique each malicious link uses.

Rows:
- L-1
- L-3
- L-2

Choices:
- Typosquatting
- Combosquatting (brand plus a word)
- Brand used as a subdomain of another domain
- Punycode look-alike
- Open redirect on a trusted site
- URL shortener hiding the target

**Key:** L-1 -> Brand used as a subdomain of another domain; L-3 -> Open redirect on a trusted site; L-2 -> URL shortener hiding the target

**Why:** Typosquats swap characters, combosquats add words, subdomain tricks put the brand on the left of someone else’s domain, punycode uses look-alike Unicode, redirects borrow a trusted site, and shorteners hide the target.

**Per option / row:**
- L-1: L-1 (assets-hub.test): brand used as a subdomain of another domain.
- L-3: L-3 (statics-docs.test): open redirect on a trusted site.
- L-2: L-2 (shortlink.test): uRL shortener hiding the target.

**Hints:** 1) Compare each host with the real company domain character by character. 2) Look for xn--, url= and very short paths.

**Takeaway:** Name the trick to explain it to users and to block it.

Evidence: A:3,4,5

## Task 3 (single, 1 pt, Analysing phishing links)

Which link shows one address in its text but goes to another?

- L-1
- L-5
- L-2
- L-3

**Key:** L-2

**Why:** Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.

**Per option / row:**
- L-1: L-1’s display text is a phrase, not an address, so there is nothing to contradict.
- L-5: L-5’s display text is a URL, but it is the same address as the target, so nothing is hidden.
- L-2: Correct: the text shows the company SSO address, but the target is shortlink.test.
- L-3: L-3’s display text is a phrase, not an address, so there is nothing to contradict.

**Hints:** 1) Which display texts are themselves URLs? 2) Does each one match its target?

**Takeaway:** Hover: the display text is not the destination.

Evidence: A:4

## Task 4 (single, 1 pt, Analysing phishing links)

How should you share and check a suspicious link?

- Open it in a private browser window
- Defang it, then check it in a URL sandbox
- Paste the live link into the team chat
- Open it on a personal phone to see what loads

**Key:** Defang it, then check it in a URL sandbox

**Why:** Defanged URLs can be shared without becoming clickable, and an isolated URL sandbox renders the page without exposing a workstation.

**Per option / row:**
- Open it in a private browser window: Private browsing does not isolate the device from the page.
- Defang it, then check it in a URL sandbox: Correct: defanging (hxxps, [.]) stops accidental clicks, and a sandbox visits the page safely.
- Paste the live link into the team chat: Live links in chat invite accidental clicks and previews.
- Open it on a personal phone to see what loads: Phones get phished too, and personal devices are outside your controls.

**Hints:** 1) Which option prevents accidental clicks? 2) Which option keeps your device away from the page?

**Takeaway:** Defang to share, sandbox to visit.

Evidence: A:3,4,5

## Walkthrough

1. Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).
2. Compare it with the allow list in Exhibit B.
3. L-1 is assets-hub.test, not meridianretail.example.
4. Candidates lose points by blocking approved vendor links that carry the company name, or by trusting a brand name in a subdomain.
