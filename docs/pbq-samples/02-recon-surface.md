# 2. Network Reconnaissance & Security Analysis: External attack surface review

Code: `recon-surface@2/20251/2` · template recon-surface@2 · variant takeover-pages · self-check: passed

Management asked for a list of internet-facing names nobody owns. Meridian Retail Group keeps external names in a CMDB that is updated by change requests.

## Exhibit A: Discovered hostnames

```text
 1  hostname                            type   value                                  status    source       first seen
 2  ----------------------------------  -----  -------------------------------------  --------  -----------  ----------
 3  dev-test.meridianretail.example     A      198.51.100.92                          resolves  CT log       2025-01-18
 4  demo.meridianretail.example         A      198.51.100.51                          resolves  CT log       2024-07-17
 5  jenkins-old.meridianretail.example  A      198.51.100.152                         resolves  CT log       2024-10-04
 6  www.meridianretail.example          A      198.51.100.38                          resolves  Passive DNS  2024-10-08
 7  help.meridianretail.example         CNAME  desk.helpdesk-saas.test                resolves  Passive DNS  2025-02-12
 8  mail.meridianretail.example         A      198.51.100.153                         resolves  CT log       2025-03-01
 9  backup-gw.meridianretail.example    A      198.51.100.246                         resolves  CT log       2024-02-22
10  staging2.meridianretail.example     A      198.51.100.13                          resolves  CT log       2025-03-06
11  status.meridianretail.example       CNAME  meridianretail-status.pages-host.test  NXDOMAIN  Passive DNS  2024-07-13
12  shop.meridianretail.example         CNAME  stores.commerce-saas.test              resolves  Passive DNS  2024-05-26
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
- backup-gw.meridianretail.example: This is an undocumented A record that resolves to our own range: shadow IT, not a takeover.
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
- staging2.meridianretail.example: Correct: staging2.meridianretail.example has a certificate and resolves, but no inventory entry: shadow IT that nobody patches or monitors.
- backup-gw.meridianretail.example: Correct: backup-gw.meridianretail.example has a certificate and resolves, but no inventory entry: shadow IT that nobody patches or monitors.
- shop.meridianretail.example: This vendor-hosted name is listed in the inventory.
- status.meridianretail.example: It is in the inventory (as decommissioned); its problem is the leftover CNAME.

**Hints:** 1) Tick off every Exhibit A hostname that appears in Exhibit B. 2) Vendor-hosted names can still be in the inventory.

**Takeaway:** Discovery minus inventory = shadow IT.

Evidence: A:9,10

## Task 3 (single, 1 pt, External attack surface)

What fixes the risk on status.meridianretail.example?

- Add a WAF rule for the hostname
- Delete the CNAME record from our DNS zone
- Renew the TLS certificate for status.meridianretail.example
- Block status.meridianretail.example on the perimeter firewall for inbound and outbound traffic

**Key:** Delete the CNAME record from our DNS zone

**Why:** The risk exists because our zone still delegates the name to a resource we no longer own. Removing the record (or reclaiming the resource) closes it; controls on our own network do not apply.

**Per option / row:**
- Add a WAF rule for the hostname: Our WAF does not sit in front of a third-party provider resource.
- Delete the CNAME record from our DNS zone: Correct: without the record, nobody can serve content under our hostname, whoever claims the provider name.
- Renew the TLS certificate for status.meridianretail.example: A certificate does not stop someone claiming the provider resource; the record still points there.
- Block status.meridianretail.example on the perimeter firewall for inbound and outbound traffic: The content would be served by the provider, outside our firewall, so a block here changes nothing.

**Hints:** 1) Where would a takeover site actually be hosted? 2) What links our name to the provider?

**Takeaway:** Remove DNS records when you decommission what they point to.

Evidence: A:11

## Task 4 (multi, 1 pt, True vs false positive)

A review flagged every CNAME to a third party. Which flagged names in Exhibit A are expected? Select 2.

- help.meridianretail.example
- uptime.meridianretail.example
- shop.meridianretail.example
- status.meridianretail.example

**Key:** shop.meridianretail.example, help.meridianretail.example

**Why:** Outsourced services are normally CNAMEs to the provider. When the inventory documents them and the target resolves, they are expected rather than findings.

**Per option / row:**
- help.meridianretail.example: Correct: the inventory documents it (customer help center (saas)) and its CNAME resolves.
- uptime.meridianretail.example: uptime.meridianretail.example does not appear in Exhibit A.
- shop.meridianretail.example: Correct: the inventory documents it (online store run by our e-commerce provider) and its CNAME resolves.
- status.meridianretail.example: Its target does not resolve and the site was decommissioned, so it is not expected.

**Hints:** 1) Match each CNAME with an inventory note. 2) Confirm the target still resolves.

**Takeaway:** Third-party hosting is fine when it is documented and still claimed.

Evidence: A:7,12

## Walkthrough

1. Compare each hostname in Exhibit A with the inventory in Exhibit B.
2. status.meridianretail.example is a CNAME to an NXDOMAIN target: takeover risk; remove the record.
3. Shadow IT: backup-gw.meridianretail.example, staging2.meridianretail.example.
4. Candidates lose points by flagging documented vendor CNAMEs or by treating a scan as passive.
