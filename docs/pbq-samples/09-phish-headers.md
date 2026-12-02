# 9. Phishing & Email Investigation: Reported phish: "Action required: password expires today"

Code: `phish-headers@1/20251/2` · template phish-headers@1 · variant unaligned · self-check: passed

The SOC is scoping a phishing wave that started this morning. Hollis Manufacturing's mail gateway rewrites links and pre-scans them before delivery.

## Exhibit A: Headers of the reported message "Action required: password expires today"

```text
 1  Return-Path: <bounce@mail-relay.test>
 2  Received: from mx02.hollis-mfg.example (mx02.hollis-mfg.example [192.168.50.5]) by mbx03.hollis-mfg.example with SMTP id b989de5bde; Tue, 26 Aug 2025 13:15:33 +0000
 3  Received: from mail.mail-relay.test (mail.mail-relay.test [203.0.113.150]) by mx02.hollis-mfg.example with ESMTPS id 9200740d6b; Tue, 26 Aug 2025 13:15:31 +0000
 4  Received: from [192.168.8.198] (unknown [192.168.8.198]) by mail.mail-relay.test with ESMTPSA id 99c50a476c; Tue, 26 Aug 2025 13:15:29 +0000
 5  Authentication-Results: mx02.hollis-mfg.example; spf=pass (sender IP is 203.0.113.150) smtp.mailfrom=mail-relay.test; dkim=pass header.d=mail-relay.test; dmarc=fail (p=quarantine) header.from=hollis-mfg.example
 6  From: "IT Service Desk" <it-support@hollis-mfg.example>
 7  Reply-To: helpdesk@sync-service.invalid
 8  To: undisclosed-recipients:;
 9  Subject: Action required: password expires today
10  Date: Tue, 26 Aug 2025 13:15:28 +0000
11  Message-ID: <094da9cc72a814a4@mail.mail-relay.test>
```

## Exhibit B: Mail gateway message trace for this campaign

```text
 1  Recipient                         Delivery            Message ID
 2  --------------------------------  ------------------  ---------------------------------------
 3  ben.lindqvist@hollis-mfg.example  Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
 4  chen.tanaka@hollis-mfg.example    Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
 5  jonas.okafor@hollis-mfg.example   Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
 6  ben.keller@hollis-mfg.example     Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
 7  sam.keller@hollis-mfg.example     Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
 8  tariq.rahman@hollis-mfg.example   Quarantined         <094da9cc72a814a4@mail.mail-relay.test>
 9  jonas.silva@hollis-mfg.example    Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
10  ines.mensah@hollis-mfg.example    Delivered to inbox  <094da9cc72a814a4@mail.mail-relay.test>
```

## Exhibit C: Web proxy log (times UTC)

```text
 1  2025-08-26 13:16:00 192.168.50.250 - GET https://sync-service.invalid/reset?u=jonas.okafor 200 5632 "url-scanner/2.1"
 2  2025-08-26 13:16:06 192.168.50.250 - GET https://sync-service.invalid/reset?u=ben.lindqvist 200 5151 "url-scanner/2.1"
 3  2025-08-26 13:17:03 192.168.50.203 jonas.okafor GET https://api.example.org/ 200 60208 "Mozilla/5.0"
 4  2025-08-26 13:22:56 192.168.50.178 ben.keller GET https://sync-service.invalid/reset?u=ben.keller 200 4704 "Mozilla/5.0"
 5  2025-08-26 13:23:44 192.168.50.178 ben.keller POST https://sync-service.invalid/reset/submit 302 486 "Mozilla/5.0"
 6  2025-08-26 13:39:25 192.168.50.131 jonas.silva GET https://sync-service.invalid/reset?u=jonas.silva 200 5799 "Mozilla/5.0"
 7  2025-08-26 13:40:01 192.168.50.131 jonas.silva POST https://sync-service.invalid/reset/submit 302 310 "Mozilla/5.0"
 8  2025-08-26 13:43:09 192.168.50.235 ben.lindqvist GET https://time.example.com/ 200 60541 "Mozilla/5.0"
 9  2025-08-26 13:44:13 192.168.50.221 ines.mensah GET https://sync-service.invalid/reset?u=ines.mensah 200 4961 "Mozilla/5.0"
10  2025-08-26 14:05:19 192.168.50.198 sam.keller GET https://update.example.com/ 200 9778 "Mozilla/5.0"
11  2025-08-26 14:10:41 192.168.50.178 ben.keller GET https://static.example.net/ 200 39773 "Mozilla/5.0"
12  2025-08-26 14:11:15 192.168.50.178 ben.keller GET https://static.example.net/ 200 77243 "Mozilla/5.0"
```

## Task 1 (single, 1 pt, Reading the Received chain)

Based on the Received headers in Exhibit A, what is the most trustworthy originating IP address?

- 203.0.113.150
- 192.168.8.198
- 192.168.50.250
- 192.168.50.5

**Key:** 203.0.113.150

**Why:** Received headers are added top-down, so the bottom ones are closest to the sender but are written by servers you do not control. The header added by mx02.hollis-mfg.example shows 203.0.113.150, the first hop recorded by your own infrastructure.

**Per option / row:**
- 203.0.113.150: Correct: mx02.hollis-mfg.example recorded the connection from 203.0.113.150; it is the first hop your own server observed.
- 192.168.8.198: 192.168.8.198 is a private address written by the sender’s own relay; it cannot be verified and is not routable.
- 192.168.50.250: 192.168.50.250 is your gateway’s link scanner, which appears in the proxy log, not in the headers.
- 192.168.50.5: 192.168.50.5 is your internal MX handing the message to the mailbox server.

**Hints:** 1) Read the Received headers from the bottom up. 2) Which header was added by a server in your own domain?

**Takeaway:** Trust the Received line your own MX wrote; lines below it can be forged.

Evidence: A:3

## Task 2 (single, 1 pt, SPF, DKIM and DMARC)

According to the Authentication-Results header in Exhibit A, why did DMARC fail?

- SPF passing should be enough; the gateway made an evaluation error
- SPF failed for hollis-mfg.example and the message had no DKIM signature
- hollis-mfg.example has no DMARC record, so evaluation defaulted to fail
- SPF and DKIM passed, but for mail-relay.test, not the From domain

**Key:** SPF and DKIM passed, but for mail-relay.test, not the From domain

**Why:** DMARC needs SPF or DKIM to pass for a domain that aligns with the From header. Both passed for mail-relay.test, but the From address claims hollis-mfg.example, so there is no alignment.

**Per option / row:**
- SPF passing should be enough; the gateway made an evaluation error: SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.
- SPF failed for hollis-mfg.example and the message had no DKIM signature: SPF actually passed in Exhibit A, for mail-relay.test.
- hollis-mfg.example has no DMARC record, so evaluation defaulted to fail: The result shows p=quarantine, so hollis-mfg.example does publish a DMARC policy.
- SPF and DKIM passed, but for mail-relay.test, not the From domain: Correct: both checks passed for mail-relay.test, which does not align with the visible From domain hollis-mfg.example.

**Hints:** 1) Compare smtp.mailfrom and header.d with header.from. 2) A pass for a different domain does not satisfy DMARC.

**Takeaway:** DMARC = SPF or DKIM pass AND alignment with the visible From domain.

Evidence: A:5

## Task 3 (multi, 1 pt, Scoping a phishing campaign)

Which users clicked the phishing link themselves? Select 3.

- chen.tanaka
- jonas.silva
- jonas.okafor
- ben.keller
- sam.keller
- ben.lindqvist
- ines.mensah

**Key:** ben.keller, jonas.silva, ines.mensah

**Why:** User clicks come from the user’s own workstation with a browser user agent. Requests from the gateway address with the url-scanner agent are automated link checks, not clicks.

**Per option / row:**
- chen.tanaka: No request to sync-service.invalid carries chen.tanaka’s token.
- jonas.silva: Correct: jonas.silva requested the phishing URL from workstation 192.168.50.131.
- jonas.okafor: The only request for jonas.okafor’s link came from the gateway scanner (192.168.50.250, url-scanner), not from the user: a false positive.
- ben.keller: Correct: ben.keller requested the phishing URL from workstation 192.168.50.178.
- sam.keller: No request to sync-service.invalid carries sam.keller’s token.
- ben.lindqvist: The only request for ben.lindqvist’s link came from the gateway scanner (192.168.50.250, url-scanner), not from the user: a false positive.
- ines.mensah: Correct: ines.mensah requested the phishing URL from workstation 192.168.50.221.

**Hints:** 1) Filter Exhibit C for sync-service.invalid. 2) Look at the source address and user agent of each request.

**Takeaway:** Exclude security-scanner prefetches before counting clicks.

Evidence: C:4,5,6,7,9

## Task 4 (multi, 1 pt, Scoping a phishing campaign)

Which accounts must have their passwords reset and sessions revoked? Select 2.

- ben.keller
- ben.lindqvist
- sam.keller
- chen.tanaka
- jonas.okafor
- jonas.silva
- ines.mensah

**Key:** ben.keller, jonas.silva

**Why:** A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).

**Per option / row:**
- ben.keller: Correct: ben.keller sent a POST to the phishing form, so the password must be treated as stolen.
- ben.lindqvist: ben.lindqvist never submitted anything to sync-service.invalid.
- sam.keller: sam.keller never submitted anything to sync-service.invalid.
- chen.tanaka: chen.tanaka never submitted anything to sync-service.invalid.
- jonas.okafor: jonas.okafor never submitted anything to sync-service.invalid.
- jonas.silva: Correct: jonas.silva sent a POST to the phishing form, so the password must be treated as stolen.
- ines.mensah: ines.mensah opened the page but never posted the form, so no credentials were sent.

**Hints:** 1) Which HTTP method sends form data? 2) Find the requests to sync-service.invalid/reset/submit.

**Takeaway:** Clicked is at risk; submitted credentials is compromised.

Evidence: C:5,7

## Walkthrough

1. Read Exhibit A bottom-up: the line written by mx02.hollis-mfg.example gives the origin 203.0.113.150.
2. Authentication-Results: SPF and DKIM pass for mail-relay.test, but the From domain is hollis-mfg.example: no alignment.
3. In Exhibit C, separate user clicks from gateway scanner fetches (192.168.50.250).
4. POST requests mark credential submission: ben.keller and jonas.silva.
5. Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.
