# 9. Phishing & Email Investigation: Suspicious link analysis

Code: `phish-url@1/20251/2` · template phish-url@1 · variant tech-subdomain-short-redirect · self-check: passed

A user entered a password on a page that looked like the company sign-in. Meridian Retail Group hosts web images on a content delivery network.

## Exhibit A: Links from reported messages

```text
 1  Link  Display text                              Target URL
 2  ----  ----------------------------------------  ------------------------------------------------------------------
 3  L-1   https://sso.meridianretail.example/login  https://meridianretail.example.mail-relay.test/sso
 4  L-2   Reset your password                       https://s.shortlink.test/Kd830
 5  L-3   View the shared file                      https://www.example.com/out?url=https://sync-service.invalid/login
 6  L-4   Read our newsletter                       https://click.mailvendor.test/r/Kd830
 7  L-5   Company news                              https://www.meridianretail.example/news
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
- L-1: Correct: L-1 really goes to mail-relay.test, which is not approved (brand used as a subdomain of another domain).
- L-4: L-4 goes to mailvendor.test, which Exhibit B approves.
- L-2: Correct: L-2 really goes to shortlink.test, which is not approved (url shortener hiding the target).
- L-5: L-5 goes to meridianretail.example, which Exhibit B approves.
- L-3: Correct: L-3 really goes to sync-service.invalid, which is not approved (open redirect on a trusted site).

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
- L-1: L-1 (mail-relay.test): brand used as a subdomain of another domain.
- L-3: L-3 (sync-service.invalid): open redirect on a trusted site.
- L-2: L-2 (shortlink.test): url shortener hiding the target.

**Hints:** 1) Compare each host with the real company domain character by character. 2) Look for xn--, url= and very short paths.

**Takeaway:** Name the trick to explain it to users and to block it.

Evidence: A:3,4,5

## Task 3 (single, 1 pt, Analysing phishing links)

Which registered domain actually controls L-1?

- test
- mail-relay.test
- secure-docs.invalid
- meridianretail.example

**Key:** mail-relay.test

**Why:** Domain names are read right to left. In meridianretail.example.mail-relay.test, the registered domain is mail-relay.test; the brand on the left is decoration.

**Per option / row:**
- test: That is only the top-level suffix, which nobody controls on their own.
- mail-relay.test: Correct: the host ends in mail-relay.test; everything to its left, including meridianretail.example, is just a subdomain its owner chose.
- secure-docs.invalid: secure-docs.invalid does not appear in L-1 at all.
- meridianretail.example: meridianretail.example appears at the start of the host, but only as a label under someone else’s domain.

**Hints:** 1) Which part of the host would someone have to register? 2) Ignore everything left of the last two labels.

**Takeaway:** Read host names right to left.

Evidence: A:3

## Task 4 (single, 1 pt, Analysing phishing links)

Which link shows one address in its text but goes to another?

- L-3
- L-2
- L-1
- L-4

**Key:** L-1

**Why:** Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.

**Per option / row:**
- L-3: L-3’s display text is a phrase, not an address, so there is nothing to contradict.
- L-2: L-2’s display text is a phrase, not an address, so there is nothing to contradict.
- L-1: Correct: the text shows the company SSO address, but the target is mail-relay.test.
- L-4: L-4’s display text is a phrase, not an address, so there is nothing to contradict.

**Hints:** 1) Which display text is itself a URL? 2) Does it match the target?

**Takeaway:** Hover: the display text is not the destination.

Evidence: A:3

## Walkthrough

1. Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).
2. Compare it with the allow list in Exhibit B.
3. L-1 is mail-relay.test, not meridianretail.example.
4. Candidates lose points by blocking the CDN or tracker links, or trusting a brand name in a subdomain.
