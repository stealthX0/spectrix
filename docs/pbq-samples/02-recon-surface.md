# 2. Network Reconnaissance & Security Analysis: External attack surface review

Code: `recon-surface@1/20251/2` · template recon-surface@1 · variant takeover-cloud · self-check: passed

Management asked for a list of internet-facing names nobody owns. Meridian Retail Group keeps external names in a CMDB that is updated by change requests.

## Exhibit A: Discovered hostnames

```text
 1  hostname                            type   value                                        status    source       first seen
 2  ----------------------------------  -----  -------------------------------------------  --------  -----------  ----------
 3  api.meridianretail.example          A      203.0.113.51                                 resolves  CT log       2025-02-12
 4  portal.meridianretail.example       A      203.0.113.153                                resolves  CT log       2025-09-27
 5  www.meridianretail.example          A      203.0.113.92                                 resolves  CT log       2025-08-16
 6  campaign.meridianretail.example     CNAME  meridianretail-campaign.apps.cloudhost.test  NXDOMAIN  Passive DNS  2025-02-08
 7  files.meridianretail.example        A      203.0.113.38                                 resolves  Passive DNS  2025-05-06
 8  intranet-gw.meridianretail.example  A      203.0.113.152                                resolves  CT log       2025-05-02
 9  temp-upload.meridianretail.example  A      203.0.113.246                                resolves  CT log       2024-09-19
10  dev-test.meridianretail.example     A      203.0.113.13                                 resolves  CT log       2025-10-02
11  help.meridianretail.example         CNAME  desk.helpdesk-saas.test                      resolves  Passive DNS  2024-12-22
```

## Exhibit B: Asset inventory (external names)

```text
 1  hostname                            notes
 2  ----------------------------------  ---------------------------------------
 3  help.meridianretail.example         Customer help center (SaaS)
 4  intranet-gw.meridianretail.example  Production, owned by IT
 5  api.meridianretail.example          Production, owned by IT
 6  files.meridianretail.example        Production, owned by IT
 7  www.meridianretail.example          Production, owned by IT
 8  campaign.meridianretail.example     Campaign site, decommissioned last year
 9  portal.meridianretail.example       Production, owned by IT
```

## Task 1 (single, 1 pt, External attack surface)

Which hostname is at risk of subdomain takeover?

- temp-upload.meridianretail.example
- api.meridianretail.example
- help.meridianretail.example
- campaign.meridianretail.example

**Key:** campaign.meridianretail.example

**Why:** A CNAME that points to a third-party resource that returns NXDOMAIN is dangling: anyone who registers meridianretail-campaign.apps.cloudhost.test at the provider would serve content as campaign.meridianretail.example.

**Per option / row:**
- temp-upload.meridianretail.example: This is an undocumented A record that resolves to our own range: shadow IT, not a takeover.
- api.meridianretail.example: This production A record resolves and is in the inventory.
- help.meridianretail.example: Its CNAME target resolves and the vendor is documented, so the name is still claimed.
- campaign.meridianretail.example: Correct: its CNAME points to meridianretail-campaign.apps.cloudhost.test, which no longer exists, and the inventory says the site was decommissioned.

**Hints:** 1) Which CNAME target does not resolve? 2) Check what the inventory says about that hostname.

**Takeaway:** Dangling CNAME to an unclaimed provider resource = takeover risk.

Evidence: A:6

## Task 2 (multi, 1 pt, External attack surface)

Which discovered hostnames are missing from the asset inventory? Select 2.

- help.meridianretail.example
- temp-upload.meridianretail.example
- campaign.meridianretail.example
- www.meridianretail.example
- dev-test.meridianretail.example
- api.meridianretail.example

**Key:** temp-upload.meridianretail.example, dev-test.meridianretail.example

**Why:** Comparing what the internet can see with what the inventory lists finds shadow IT: systems with no owner, patching or monitoring. Each needs an owner or decommissioning.

**Per option / row:**
- help.meridianretail.example: This vendor-hosted name is listed in the inventory.
- temp-upload.meridianretail.example: Correct: temp-upload.meridianretail.example has a certificate and resolves, but no inventory entry: shadow IT that nobody patches or monitors.
- campaign.meridianretail.example: It is in the inventory (as decommissioned); its problem is the leftover CNAME.
- www.meridianretail.example: www.meridianretail.example is listed as production in the inventory.
- dev-test.meridianretail.example: Correct: dev-test.meridianretail.example has a certificate and resolves, but no inventory entry: shadow IT that nobody patches or monitors.
- api.meridianretail.example: api.meridianretail.example is listed as production in the inventory.

**Hints:** 1) Tick off every Exhibit A hostname that appears in Exhibit B. 2) Vendor-hosted names can still be in the inventory.

**Takeaway:** Discovery minus inventory = shadow IT.

Evidence: A:9,10

## Task 3 (single, 1 pt, External attack surface)

What fixes the risk on campaign.meridianretail.example?

- Delete the CNAME record from our DNS zone
- Renew the TLS certificate for campaign.meridianretail.example
- Add a WAF rule for the hostname
- Block campaign.meridianretail.example on the perimeter firewall for inbound and outbound traffic

**Key:** Delete the CNAME record from our DNS zone

**Why:** The risk exists because our zone still delegates the name to a resource we no longer own. Removing the record (or reclaiming the resource) closes it; controls on our own network do not apply.

**Per option / row:**
- Delete the CNAME record from our DNS zone: Correct: without the record, nobody can serve content under our hostname, whoever claims the provider name.
- Renew the TLS certificate for campaign.meridianretail.example: A certificate does not stop someone claiming the provider resource; the record still points there.
- Add a WAF rule for the hostname: Our WAF does not sit in front of a third-party provider resource.
- Block campaign.meridianretail.example on the perimeter firewall for inbound and outbound traffic: The content would be served by the provider, outside our firewall, so a block here changes nothing.

**Hints:** 1) Where would a takeover site actually be hosted? 2) What links our name to the provider?

**Takeaway:** Remove DNS records when you decommission what they point to.

Evidence: A:6

## Task 4 (multi, 1 pt, True vs false positive)

A review flagged every CNAME to a third party. Which flagged names in Exhibit A are expected? Select 1.

- status.meridianretail.example
- shop.meridianretail.example
- help.meridianretail.example
- campaign.meridianretail.example

**Key:** help.meridianretail.example

**Why:** Outsourced services are normally CNAMEs to the provider. When the inventory documents them and the target resolves, they are expected rather than findings.

**Per option / row:**
- status.meridianretail.example: status.meridianretail.example does not appear in Exhibit A.
- shop.meridianretail.example: shop.meridianretail.example does not appear in Exhibit A.
- help.meridianretail.example: Correct: the inventory documents it (customer help center (saas)) and its CNAME resolves.
- campaign.meridianretail.example: Its target does not resolve and the site was decommissioned, so it is not expected.

**Hints:** 1) Match each CNAME with an inventory note. 2) Confirm the target still resolves.

**Takeaway:** Third-party hosting is fine when it is documented and still claimed.

Evidence: A:11

## Walkthrough

1. Compare each hostname in Exhibit A with the inventory in Exhibit B.
2. campaign.meridianretail.example is a CNAME to an NXDOMAIN target: takeover risk; remove the record.
3. Shadow IT: temp-upload.meridianretail.example, dev-test.meridianretail.example.
4. Candidates lose points by flagging documented vendor CNAMEs or by treating a scan as passive.
