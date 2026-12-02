# 9. Phishing & Email Investigation: Reported phish: "Mailbox storage full: verify account"

Code: `phish-headers@2/20251/2` · template phish-headers@2 · variant spf-fail · self-check: passed

The SOC is scoping a phishing wave that started this morning. Meridian Retail Group enforces DMARC with a quarantine policy on its own domain.

## Exhibit A: Headers of the reported message "Mailbox storage full: verify account"

```text
 1  Return-Path: <bounce@meridianretail.example>
 2  Received: from mx02.meridianretail.example (mx02.meridianretail.example [10.40.12.6]) by mbx03.meridianretail.example with SMTP id 32115b5b24; Wed, 24 Sep 2025 08:04:43 +0000
 3  Received: from mail.docs-review.test (mail.docs-review.test [198.51.100.226]) by mx02.meridianretail.example with ESMTPS id 98d479c41f; Wed, 24 Sep 2025 08:04:41 +0000
 4  Received: from [192.168.9.148] (unknown [192.168.9.148]) by mail.docs-review.test with ESMTPSA id 656df8c701; Wed, 24 Sep 2025 08:04:39 +0000
 5  Authentication-Results: mx02.meridianretail.example; spf=fail (sender IP is 198.51.100.226) smtp.mailfrom=meridianretail.example; dkim=none (message not signed); dmarc=fail (p=quarantine) header.from=meridianretail.example
 6  From: "IT Service Desk" <it-support@meridianretail.example>
 7  Reply-To: helpdesk@login-portal.invalid
 8  To: undisclosed-recipients:;
 9  Subject: Mailbox storage full: verify account
10  Date: Wed, 24 Sep 2025 08:04:38 +0000
11  Message-ID: <14b72f305b21e2b7@mail.docs-review.test>
```

## Exhibit B: Mail gateway message trace for this campaign

```text
 1  Recipient                             Delivery            Message ID
 2  ------------------------------------  ------------------  ----------------------------------------
 3  hiro.mensah@meridianretail.example    Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 4  lena.ferreira@meridianretail.example  Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 5  elif.rahman@meridianretail.example    Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 6  ben.nguyen@meridianretail.example     Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 7  sam.moreau@meridianretail.example     Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 8  viktor.nguyen@meridianretail.example  Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
 9  jonas.olsen@meridianretail.example    Delivered to inbox  <14b72f305b21e2b7@mail.docs-review.test>
10  priya.moreau@meridianretail.example   Quarantined         <14b72f305b21e2b7@mail.docs-review.test>
```

## Exhibit C: Web proxy log (times UTC)

```text
 1  2025-09-24 07:50:03 10.40.12.108 elif.rahman GET https://static.example.net/ 200 16861 "Mozilla/5.0"
 2  2025-09-24 07:54:05 10.40.12.218 viktor.nguyen GET https://login.example.com/ 200 48639 "Mozilla/5.0"
 3  2025-09-24 07:57:31 10.40.12.72 sam.moreau GET https://cdn.example.net/ 200 6354 "Mozilla/5.0"
 4  2025-09-24 08:04:51 10.40.12.253 - GET https://login-portal.invalid/reset?u=viktor.nguyen 200 5920 "url-scanner/2.1"
 5  2025-09-24 08:05:11 10.40.12.253 - GET https://login-portal.invalid/reset?u=elif.rahman 200 4208 "url-scanner/2.1"
 6  2025-09-24 08:25:53 10.40.12.72 sam.moreau GET https://login-portal.invalid/reset?u=sam.moreau 200 5247 "Mozilla/5.0"
 7  2025-09-24 08:26:24 10.40.12.72 sam.moreau POST https://login-portal.invalid/reset/submit 302 327 "Mozilla/5.0"
 8  2025-09-24 08:43:12 10.40.12.231 jonas.olsen GET https://login-portal.invalid/reset?u=jonas.olsen 200 5144 "Mozilla/5.0"
 9  2025-09-24 08:43:40 10.40.12.231 jonas.olsen POST https://login-portal.invalid/reset/submit 302 567 "Mozilla/5.0"
10  2025-09-24 08:45:23 10.40.12.133 ben.nguyen GET https://login-portal.invalid/reset?u=ben.nguyen 200 4123 "Mozilla/5.0"
11  2025-09-24 08:47:16 10.40.12.108 elif.rahman GET https://cdn.example.net/ 200 87743 "Mozilla/5.0"
12  2025-09-24 08:55:41 10.40.12.133 ben.nguyen GET https://www.example.org/ 200 72595 "Mozilla/5.0"
13  2025-09-24 09:01:31 10.40.12.133 ben.nguyen GET https://api.example.org/ 200 12111 "Mozilla/5.0"
```

## Task 1 (single, 1 pt, Reading the Received chain)

Based on the Received headers in Exhibit A, what is the most trustworthy originating IP address?

- 198.51.100.226
- 192.168.9.148
- 10.40.12.6
- 10.40.12.253

**Key:** 198.51.100.226

**Why:** Each hop adds its Received header above the existing ones, so the bottom ones are closest to the sender but are written by servers you do not control. The header added by mx02.meridianretail.example shows 198.51.100.226, the first hop recorded by your own infrastructure.

**Per option / row:**
- 198.51.100.226: Correct: mx02.meridianretail.example recorded the connection from 198.51.100.226; it is the first hop your own server observed.
- 192.168.9.148: 192.168.9.148 is a private address written by the sender’s own relay; it cannot be verified and is not routable.
- 10.40.12.6: 10.40.12.6 is your internal MX handing the message to the mailbox server.
- 10.40.12.253: 10.40.12.253 is your gateway’s link scanner, which appears in the proxy log, not in the headers.

**Hints:** 1) Read the Received headers from the bottom up. 2) Which header was added by a server in your own domain?

**Takeaway:** Trust the Received line your own MX wrote; lines below it can be forged.

Evidence: A:3

## Task 2 (single, 1 pt, SPF, DKIM and DMARC)

According to the Authentication-Results header in Exhibit A, why did DMARC fail?

- SPF failed for meridianretail.example and the message had no DKIM signature
- SPF passing should be enough; the gateway made an evaluation error
- SPF and DKIM passed, but for docs-review.test, not the From domain
- meridianretail.example has no DMARC record, so evaluation defaulted to fail

**Key:** SPF failed for meridianretail.example and the message had no DKIM signature

**Why:** The sending IP is not in meridianretail.example’s SPF record and there is no DKIM signature, so neither mechanism can produce an aligned pass. DMARC therefore fails.

**Per option / row:**
- SPF failed for meridianretail.example and the message had no DKIM signature: Correct: 198.51.100.226 is not authorized by meridianretail.example’s SPF record and nothing was signed, so DMARC has no aligned pass.
- SPF passing should be enough; the gateway made an evaluation error: SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.
- SPF and DKIM passed, but for docs-review.test, not the From domain: Exhibit A shows spf=fail and dkim=none, so nothing passed at all.
- meridianretail.example has no DMARC record, so evaluation defaulted to fail: The result shows p=quarantine, so meridianretail.example does publish a DMARC policy.

**Hints:** 1) Compare smtp.mailfrom and header.d with header.from. 2) A pass for a different domain does not satisfy DMARC.

**Takeaway:** DMARC = SPF or DKIM pass AND alignment with the visible From domain.

Evidence: A:5

## Task 3 (multi, 1 pt, Scoping a phishing campaign)

Which users clicked the phishing link themselves? Select 3.

- hiro.mensah
- jonas.olsen
- lena.ferreira
- ben.nguyen
- elif.rahman
- viktor.nguyen
- sam.moreau

**Key:** ben.nguyen, sam.moreau, jonas.olsen

**Why:** User clicks come from the user’s own workstation with a browser user agent. Requests from the gateway address with the url-scanner agent are automated link checks, not clicks.

**Per option / row:**
- hiro.mensah: No request to login-portal.invalid carries hiro.mensah’s token.
- jonas.olsen: Correct: jonas.olsen requested the phishing URL from workstation 10.40.12.231.
- lena.ferreira: No request to login-portal.invalid carries lena.ferreira’s token.
- ben.nguyen: Correct: ben.nguyen requested the phishing URL from workstation 10.40.12.133.
- elif.rahman: The only request for elif.rahman’s link came from the gateway scanner (10.40.12.253, url-scanner), not from the user: a false positive.
- viktor.nguyen: The only request for viktor.nguyen’s link came from the gateway scanner (10.40.12.253, url-scanner), not from the user: a false positive.
- sam.moreau: Correct: sam.moreau requested the phishing URL from workstation 10.40.12.72.

**Hints:** 1) Filter Exhibit C for login-portal.invalid. 2) Look at the source address and user agent of each request.

**Takeaway:** Exclude security-scanner prefetches before counting clicks.

Evidence: C:6,7,8,9,10

## Task 4 (multi, 1 pt, Scoping a phishing campaign)

Which accounts must have their passwords reset and sessions revoked? Select 2.

- viktor.nguyen
- ben.nguyen
- lena.ferreira
- elif.rahman
- jonas.olsen
- sam.moreau
- hiro.mensah

**Key:** sam.moreau, jonas.olsen

**Why:** A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).

**Per option / row:**
- viktor.nguyen: viktor.nguyen never submitted anything to login-portal.invalid.
- ben.nguyen: ben.nguyen opened the page but never posted the form, so no credentials were sent.
- lena.ferreira: lena.ferreira never submitted anything to login-portal.invalid.
- elif.rahman: elif.rahman never submitted anything to login-portal.invalid.
- jonas.olsen: Correct: jonas.olsen sent a POST to the phishing form, so the password must be treated as stolen.
- sam.moreau: Correct: sam.moreau sent a POST to the phishing form, so the password must be treated as stolen.
- hiro.mensah: hiro.mensah never submitted anything to login-portal.invalid.

**Hints:** 1) Which HTTP method sends form data? 2) Find the requests to login-portal.invalid/reset/submit.

**Takeaway:** Clicked is at risk; submitted credentials is compromised.

Evidence: C:7,9

## Walkthrough

1. Read Exhibit A bottom-up: the line written by mx02.meridianretail.example gives the origin 198.51.100.226.
2. Authentication-Results: SPF fails and nothing is signed, so DMARC fails.
3. In Exhibit C, separate user clicks from gateway scanner fetches (10.40.12.253).
4. POST requests mark credential submission: sam.moreau and jonas.olsen.
5. Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.
