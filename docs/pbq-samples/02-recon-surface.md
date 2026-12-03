# 2. Network Reconnaissance & Security Analysis: External attack surface review

Code: `recon-surface@4/20251/2` · template recon-surface@4 · variant takeover-pages · self-check: passed

Management asked for a list of internet-facing names nobody owns. Meridian Retail Group keeps external names in a CMDB that is updated by change requests.

## Exhibit A: Discovered hostnames

```text
 1  hostname                            type   value                                  status    source       first seen
 2  ----------------------------------  -----  -------------------------------------  --------  -----------  ----------
 3  dev-test.meridianretail.example     A      198.51.100.92                          resolves  CT log       2025-01-18
 4  demo.meridianretail.example         A      198.51.100.51                          resolves  CT log       2024-07-17
 5  jenkins-old.meridianretail.example  A      198.51.100.152                         resolves  CT log       2024-10-04
 6  www.meridianretail.example          A      198.51.100.38                          resolves  Passive DNS  2024-10-08
 7  help.meridianretail.example         CNAME  desk.helpdesk-saas.test                resolves  CT log       2024-12-25
 8  mail.meridianretail.example         A      198.51.100.153                         resolves  CT log       2025-03-01
 9  backup-gw.meridianretail.example    A      198.51.100.246                         resolves  Passive DNS  2025-03-06
10  staging2.meridianretail.example     A      198.51.100.13                          resolves  Passive DNS  2024-06-01
11  status.meridianretail.example       CNAME  meridianretail-status.pages-host.test  NXDOMAIN  Passive DNS  2024-05-26
12  shop.meridianretail.example         CNAME  stores.commerce-saas.test              resolves  Passive DNS  2025-02-12
```

## Exhibit B: Asset inventory (external names)

```text
 1  hostname                            notes
 2  ----------------------------------  -------------------------------------------
 3  shop.meridianretail.example         Online store run by our e-commerce provider
 4  dev-test.meridianretail.example     Production, owned by IT
 5  status.meridianretail.example       Campaign site, decommissioned last year
 6  mail.meridianretail.example         Production, owned by IT
 7  demo.meridianretail.example         Production, owned by IT
 8  jenkins-old.meridianretail.example  Production, owned by IT
 9  www.meridianretail.example          Production, owned by IT
10  help.meridianretail.example         Customer help center (SaaS)
```

## Task 1 (single, 1 pt, External attack surface)

Which hostname is at risk of subdomain takeover?

- demo.meridianretail.example
- status.meridianretail.example
- backup-gw.meridianretail.example
- shop.meridianretail.example

**Key:** status.meridianretail.example

**Why:** A CNAME that points to a third-party resource that returns NXDOMAIN is dangling: anyone who registers meridianretail-status.pages-host.test at the provider would serve content as status.meridianretail.example.

**Per option / row:**
- demo.meridianretail.example: This production A record resolves and is in the inventory.
- status.meridianretail.example: Correct: its CNAME points to meridianretail-status.pages-host.test, which no longer exists, and the inventory says the site was decommissioned.
- backup-gw.meridianretail.example: This A record is missing from the inventory (shadow IT), but it resolves to a live address instead of pointing at an unclaimed third-party resource.
- shop.meridianretail.example: Its CNAME target resolves and the vendor is documented, so the name is still claimed.

**Hints:** 1) Which CNAME target does not resolve? 2) Check what the inventory says about that hostname.

**Takeaway:** Dangling CNAME to an unclaimed provider resource = takeover risk.

Evidence: A:11

## Task 2 (multi, 1 pt, External attack surface)

Which discovered hostnames are missing from the asset inventory? Select 2.

- demo.meridianretail.example
- dev-test.meridianretail.example
- staging2.meridianretail.example
- backup-gw.meridianretail.example
- shop.meridianretail.example
- status.meridianretail.example

**Key:** backup-gw.meridianretail.example, staging2.meridianretail.example

**Why:** Comparing what the internet can see with what the inventory lists finds shadow IT: systems with no owner, patching or monitoring. Each needs an owner or decommissioning.

**Per option / row:**
- demo.meridianretail.example: demo.meridianretail.example is listed as production in the inventory.
- dev-test.meridianretail.example: dev-test.meridianretail.example is listed as production in the inventory.
- staging2.meridianretail.example: Correct: staging2.meridianretail.example is publicly visible and resolves, but has no inventory entry: shadow IT that nobody may be patching or monitoring.
- backup-gw.meridianretail.example: Correct: backup-gw.meridianretail.example is publicly visible and resolves, but has no inventory entry: shadow IT that nobody may be patching or monitoring.
- shop.meridianretail.example: This vendor-hosted name is listed in the inventory.
- status.meridianretail.example: It is in the inventory (as decommissioned); its problem is the leftover CNAME.

**Hints:** 1) Tick off every Exhibit A hostname that appears in Exhibit B. 2) Vendor-hosted names can still be in the inventory.

**Takeaway:** Discovery minus inventory = shadow IT.

Evidence: A:9,10

## Task 3 (multi, 1 pt, True vs false positive)

A review flagged every CNAME to a third party. Which flagged names in Exhibit A are expected? Select 2.

- help.meridianretail.example
- backup-gw.meridianretail.example
- shop.meridianretail.example
- status.meridianretail.example

**Key:** shop.meridianretail.example, help.meridianretail.example

**Why:** Outsourced services are normally CNAMEs to the provider. When the inventory documents them and the target resolves, they are expected rather than findings.

**Per option / row:**
- help.meridianretail.example: Correct: the inventory documents it (customer help center (saas)) and its CNAME resolves.
- backup-gw.meridianretail.example: backup-gw.meridianretail.example is an A record to our own address range, not a CNAME to a third party, so the review did not flag it (it is shadow IT, a different finding).
- shop.meridianretail.example: Correct: the inventory documents it (online store run by our e-commerce provider) and its CNAME resolves.
- status.meridianretail.example: Its target does not resolve and the site was decommissioned, so it is not expected.

**Hints:** 1) Match each CNAME with an inventory note. 2) Confirm the target still resolves.

**Takeaway:** Third-party hosting is fine when it is documented and still claimed.

Evidence: A:7,12

## Task 4 (single, 1 pt, Active vs passive reconnaissance)

Which next step is active reconnaissance that needs written authorization first?

- Search CT logs again next week for new names
- Port scan the shadow hosts
- Look up the domain registration record
- Pull passive DNS history for the dangling name

**Key:** Port scan the shadow hosts

**Why:** Everything in Exhibit A came from third-party data. Scanning the hosts sends traffic to them, which is active and needs authorization and a defined scope, even for your own organization’s names.

**Per option / row:**
- Search CT logs again next week for new names: CT logs are public third-party data: passive.
- Port scan the shadow hosts: Correct: a scan sends packets to the hosts, so it is active and must be authorized and scoped.
- Look up the domain registration record: WHOIS data is held by the registry, not the target.
- Pull passive DNS history for the dangling name: Passive DNS comes from third-party sensors and does not touch the host.

**Hints:** 1) Which option sends traffic to the hosts? 2) Third-party data is passive.

**Takeaway:** Active steps need authorization and scope; passive ones do not touch the target.

Evidence: A:9,10

## Walkthrough

1. Compare each hostname in Exhibit A with the inventory in Exhibit B.
2. status.meridianretail.example is a CNAME to an NXDOMAIN target: takeover risk; remove the record.
3. Shadow IT: backup-gw.meridianretail.example, staging2.meridianretail.example.
4. Candidates lose points by flagging documented vendor CNAMEs or by treating a scan as passive.
