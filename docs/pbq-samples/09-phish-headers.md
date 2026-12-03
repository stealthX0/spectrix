# 9. Phishing & Email Investigation: Reported phish: "Action required: password expires today"

Code: `phish-headers@8/20251/2` · template phish-headers@8 · variant spf-fail · self-check: passed

The SOC is scoping a phishing wave that started this morning. Meridian Retail Group publishes a DMARC quarantine policy and is rolling out enforcement on its gateway, starting with a pilot group.

## Exhibit A: Headers of the reported message "Action required: password expires today"

```text
 1  Return-Path: <bounce@meridianretail.example>
 2  Received: from mx02.meridianretail.example (mx02.meridianretail.example [10.40.12.5]) by mbx03.meridianretail.example with SMTP id 32115b5b24; Fri, 10 Oct 2025 13:28:18 +0000
 3  Received: from mail.cdn-host.example (mail.cdn-host.example [192.0.2.13]) by mx02.meridianretail.example with ESMTPS id 98d479c41f; Fri, 10 Oct 2025 13:28:16 +0000
 4  Received: from smtp.cdn-host.example (smtp.cdn-host.example [203.0.113.167]) by mail.cdn-host.example with ESMTPS id 656df8c701; Fri, 10 Oct 2025 13:28:15 +0000
 5  Received: from [192.168.8.216] (unknown [192.168.8.216]) by smtp.cdn-host.example with ESMTPSA id 14b72f305b; Fri, 10 Oct 2025 13:28:14 +0000
 6  Authentication-Results: mx02.meridianretail.example; spf=fail (sender IP is 192.0.2.13) smtp.mailfrom=meridianretail.example; dkim=none (message not signed); dmarc=fail (p=quarantine) header.from=meridianretail.example
 7  From: "IT Service Desk" <it-support@meridianretail.example>
 8  Reply-To: helpdesk@sync-metrics.example
 9  To: undisclosed-recipients:;
10  Subject: Action required: password expires today
11  Date: Fri, 10 Oct 2025 13:28:13 +0000
12  Message-ID: <e49e8f2589c31a9f@mail.cdn-host.example>
```

## Exhibit B: Mail gateway message trace for this campaign (DMARC quarantine is enforced only for the pilot group so far)

```text
 1  Recipient                              Delivery            Message ID
 2  -------------------------------------  ------------------  ----------------------------------------
 3  lena.moreau@meridianretail.example     Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
 4  mateo.kowalski@meridianretail.example  Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
 5  rosa.adeyemi@meridianretail.example    Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
 6  zoe.castillo@meridianretail.example    Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
 7  uma.novak@meridianretail.example       Quarantined         <e49e8f2589c31a9f@mail.cdn-host.example>
 8  quinn.olsen@meridianretail.example     Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
 9  jonas.kowalski@meridianretail.example  Delivered to inbox  <e49e8f2589c31a9f@mail.cdn-host.example>
```

## Exhibit C: Web proxy log (times UTC)

```text
 1  2025-10-10 13:17:56 10.40.12.218 lena.moreau GET https://pay-store.example/ 200 50475 "Mozilla/5.0"
 2  2025-10-10 13:29:00 10.40.12.253 - GET https://sync-metrics.example/reset?u=quinn.olsen 200 4586 "url-scanner/2.1"
 3  2025-10-10 13:32:17 10.40.12.39 mateo.kowalski GET https://sync-metrics.example/reset?u=mateo.kowalski 200 5920 "Mozilla/5.0"
 4  2025-10-10 13:33:44 10.40.12.39 mateo.kowalski POST https://sync-metrics.example/reset/submit 302 467 "Mozilla/5.0"
 5  2025-10-10 13:34:18 10.40.12.87 quinn.olsen GET https://acct-hub.test/ 200 82085 "Mozilla/5.0"
 6  2025-10-10 13:40:51 10.40.12.218 lena.moreau GET https://sync-metrics.example/reset?u=lena.moreau 200 4184 "Mozilla/5.0"
 7  2025-10-10 13:41:22 10.40.12.218 lena.moreau POST https://sync-metrics.example/reset/submit 302 378 "Mozilla/5.0"
 8  2025-10-10 13:42:00 10.40.12.145 jonas.kowalski GET https://sync-metrics.example/reset?u=jonas.kowalski 200 5235 "Mozilla/5.0"
 9  2025-10-10 13:47:11 10.40.12.43 zoe.castillo GET https://data-verify.test/ 200 67565 "Mozilla/5.0"
10  2025-10-10 13:51:07 10.40.12.218 lena.moreau GET https://static.example.com/ 200 16855 "Mozilla/5.0"
11  2025-10-10 13:55:23 10.40.12.39 mateo.kowalski GET https://data-verify.test/ 200 30783 "Mozilla/5.0"
12  2025-10-10 14:16:21 10.40.12.145 jonas.kowalski GET https://statics-service.example/ 200 64739 "Mozilla/5.0"
```

## Task 1 (single, 1 pt, Reading the Received chain)

Received lines written by servers outside your organization can be forged. Based on Exhibit A, which originating IP address is the most trustworthy?

- 192.0.2.13
- 192.168.8.216
- 10.40.12.5
- 203.0.113.167

**Key:** 192.0.2.13

**Why:** Each hop adds its Received header above the existing ones, so the bottom ones are closest to the sender but are written by servers you do not control. The header added by mx02.meridianretail.example shows 192.0.2.13, the first hop recorded by your own infrastructure.

**Per option / row:**
- 192.0.2.13: Correct: mx02.meridianretail.example recorded the connection from 192.0.2.13; it is the first hop your own server observed.
- 192.168.8.216: 192.168.8.216 is a private address written by the sender’s own submission server; it cannot be verified and is not routable.
- 10.40.12.5: 10.40.12.5 is your internal MX handing the message to the mailbox server.
- 203.0.113.167: 203.0.113.167 appears in a Received line written by mail.cdn-host.example, a server outside your organization; whoever runs it could have written any address there.

**Hints:** 1) Read the Received headers from the bottom up. 2) Which header was added by a server in your own domain?

**Takeaway:** Trust the Received line your own MX wrote; lines below it can be forged.

Evidence: A:3

## Task 2 (single, 1 pt, SPF, DKIM and DMARC)

According to the Authentication-Results header in Exhibit A, why did DMARC fail?

- SPF failed for meridianretail.example and the message had no DKIM signature
- SPF passing should be enough; the gateway made an evaluation error
- SPF and DKIM passed, but for cdn-host.example, not the From domain
- meridianretail.example has no DMARC record, so evaluation defaulted to fail

**Key:** SPF failed for meridianretail.example and the message had no DKIM signature

**Why:** The sending IP is not in meridianretail.example’s SPF record and there is no DKIM signature, so neither mechanism can produce an aligned pass. DMARC therefore fails.

**Per option / row:**
- SPF failed for meridianretail.example and the message had no DKIM signature: Correct: 192.0.2.13 is not authorized by meridianretail.example’s SPF record and nothing was signed, so DMARC has no aligned pass.
- SPF passing should be enough; the gateway made an evaluation error: SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.
- SPF and DKIM passed, but for cdn-host.example, not the From domain: Exhibit A shows spf=fail and dkim=none, so nothing passed at all.
- meridianretail.example has no DMARC record, so evaluation defaulted to fail: The result shows p=quarantine, so meridianretail.example does publish a DMARC policy.

**Hints:** 1) Read the spf= and dkim= results in Authentication-Results. 2) DMARC needs at least one of SPF or DKIM to pass for the From domain.

**Takeaway:** DMARC = SPF or DKIM pass AND alignment with the visible From domain.

Evidence: A:6

## Task 3 (multi, 1 pt, Scoping a phishing campaign)

Which accounts must have their passwords reset and sessions revoked? Select 2.

- rosa.adeyemi
- mateo.kowalski
- jonas.kowalski
- zoe.castillo
- lena.moreau
- quinn.olsen

**Key:** lena.moreau, mateo.kowalski

**Why:** A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).

**Per option / row:**
- rosa.adeyemi: rosa.adeyemi never submitted anything to sync-metrics.example.
- mateo.kowalski: Correct: mateo.kowalski sent a POST to the phishing form, so the password must be treated as stolen.
- jonas.kowalski: jonas.kowalski opened the page but never posted the form, so no credentials were sent.
- zoe.castillo: zoe.castillo never submitted anything to sync-metrics.example.
- lena.moreau: Correct: lena.moreau sent a POST to the phishing form, so the password must be treated as stolen.
- quinn.olsen: quinn.olsen never submitted anything to sync-metrics.example.

**Hints:** 1) Which HTTP method sends form data? 2) Find the requests to sync-metrics.example/reset/submit.

**Takeaway:** Clicked is at risk; submitted credentials is compromised.

Evidence: C:4,7

## Task 4 (order, 1 pt, IR lifecycle)

Put the response steps in order. Preserve evidence a later step would destroy (IR-3), stop the campaign before removing the attacker’s access (IR-1), and finish with post-incident activity (IR-6).

- Run targeted awareness training and tune mail filters
- Block sync-metrics.example at the proxy and purge the message from every mailbox
- Preserve the original message with full headers as evidence
- Reset passwords and revoke sessions for every account that submitted credentials

**Key:** Preserve the original message with full headers as evidence > Block sync-metrics.example at the proxy and purge the message from every mailbox > Reset passwords and revoke sessions for every account that submitted credentials > Run targeted awareness training and tune mail filters

**Why:** Preserve the evidence before purging it, contain the campaign by blocking the site and purging the message so no one else submits, then remove the attacker’s access by resetting every stolen credential, and finish with lessons learned. In practice the block and the resets often run minutes apart; blocking first means no new submitter is missed.

**Per option / row:**
- Preserve the original message with full headers as evidence: Step 1: the purge in the containment step destroys the message, so preserve it first (IR-3).
- Block sync-metrics.example at the proxy and purge the message from every mailbox: Step 2: containment stops new clicks and submissions before anything else changes (IR-1).
- Reset passwords and revoke sessions for every account that submitted credentials: Step 3: with the campaign contained, the list of submitters is final; resetting their credentials removes the attacker’s access (eradication, after containment: IR-1).
- Run targeted awareness training and tune mail filters: Step 4: awareness training and filter tuning are post-incident activity (IR-6).

**Hints:** 1) What would be lost if you purged first? 2) Which step makes the list of affected accounts final?

**Takeaway:** Evidence, containment, eradication, then post-incident improvements.

Evidence: C:4,7 · rules IR-3, IR-1, IR-6

## Walkthrough

1. Read Exhibit A bottom-up: the line written by mx02.meridianretail.example gives the origin 192.0.2.13; the lines below it were written by the sender’s own servers.
2. Authentication-Results: SPF fails and nothing is signed, so DMARC fails.
3. In Exhibit C, separate user clicks from gateway scanner fetches (10.40.12.253, url-scanner).
4. POST requests mark credential submission: lena.moreau and mateo.kowalski.
5. Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.
