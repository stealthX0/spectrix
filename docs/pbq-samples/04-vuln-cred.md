# 4. Vulnerability Triage & Prioritization: Credentialed vs non-credentialed results

Code: `vuln-cred@1/20251/2` · template vuln-cred@1 · variant fp-2-loc-2 · self-check: passed

An audit asked why credentialed scanning is worth the extra effort. Northwind Health has many staff laptops that rarely visit the office.

## Exhibit A: Network scan (no credentials): banner-based findings

```text
 1  Host                  Port     Finding                Evidence
 2  --------------------  -------  ---------------------  --------------------------------
 3  intra01.corp.example  80/tcp   PHP outdated           X-Powered-By: PHP/8.1.2-1ubuntu2
 4  mail01.corp.example   25/tcp   Postfix outdated       220 ESMTP Postfix (Ubuntu)
 5  web01.corp.example    443/tcp  OpenSSL outdated       TLS stack reports OpenSSL/3.0.2
 6  intra01.corp.example  443/tcp  Apache httpd outdated  Server: Apache/2.4.52 (Ubuntu)
```

## Exhibit B: Credentialed scan: installed package versions against vendor fixed versions

```text
 1  Host                  Package              Installed                    Fixed in
 2  --------------------  -------------------  ---------------------------  ---------------------------
 3  intra01.corp.example  php8.1               8.1.2-1ubuntu2.3             8.1.2-1ubuntu2.3
 4  intra01.corp.example  apache2              2.4.52-1ubuntu4.3            2.4.52-1ubuntu4.8
 5  intra01.corp.example  policykit-1          0.105-33ubuntu0.4            0.105-33ubuntu0.5
 6  intra01.corp.example  linux-image-generic  5.15.0-91-generic-ubuntu0.2  5.15.0-91-generic-ubuntu0.5
 7  intra01.corp.example  libc6                2.35-0ubuntu3.10             2.35-0ubuntu3.7
 8  mail01.corp.example   postfix              3.6.4-1ubuntu1.4             3.6.4-1ubuntu1.5
 9  web01.corp.example    libssl3              3.0.2-0ubuntu1.8             3.0.2-0ubuntu1.6
```

## Task 1 (multi, 1 pt, Scanner false positives)

Which network-scan findings are false positives? Select 2.

- mail01: Postfix outdated
- intra01: PHP outdated
- intra01: Apache httpd outdated
- web01: OpenSSL outdated

**Key:** intra01: PHP outdated, web01: OpenSSL outdated

**Why:** Distributions backport security fixes without changing the upstream version in the banner. Only the installed package revision, which a credentialed scan can read, shows whether the fix is present.

**Per option / row:**
- mail01: Postfix outdated: postfix on mail01 is 3.6.4-1ubuntu1.4, below the fixed 3.6.4-1ubuntu1.5: the finding is real.
- intra01: PHP outdated: Correct: php8.1 on intra01 is 8.1.2-1ubuntu2.3, at or above the fixed 8.1.2-1ubuntu2.3; the banner did not change when the fix was backported.
- intra01: Apache httpd outdated: apache2 on intra01 is 2.4.52-1ubuntu4.3, below the fixed 2.4.52-1ubuntu4.8: the finding is real.
- web01: OpenSSL outdated: Correct: libssl3 on web01 is 3.0.2-0ubuntu1.8, at or above the fixed 3.0.2-0ubuntu1.6; the banner did not change when the fix was backported.

**Hints:** 1) Find each finding’s package in Exhibit B. 2) Compare the last number of the revision numerically: 10 is higher than 4.

**Takeaway:** Banner findings need confirming with installed package versions.

Evidence: B:3,9

## Task 2 (single, 1 pt, Scanner false positives)

Why is “intra01: PHP outdated” a false positive?

- The installed package already contains the fix
- The service is not running on the host
- The scanner probed the wrong port for that service
- An administrator spoofed the version banner

**Key:** The installed package already contains the fix

**Why:** The banner shows the upstream version the distribution started from. The package revision shows the security fixes applied since, which is what decides whether the flaw is present.

**Per option / row:**
- The installed package already contains the fix: Correct: 8.1.2-1ubuntu2.3 is at or above the fixed revision, so the fix was backported.
- The service is not running on the host: The scanner read a live banner, so the service is running.
- The scanner probed the wrong port for that service: The finding’s port matches the service; the problem is how the version was judged.
- An administrator spoofed the version banner: Nothing suggests a modified banner; distribution banners keep the upstream version.

**Hints:** 1) What does the banner show, and what does Exhibit B show? 2) Compare installed with fixed.

**Takeaway:** Backports fix the flaw without changing the banner.

Evidence: A:3 · B:3

## Task 3 (multi, 1 pt, Credentialed scanning)

Which real vulnerabilities did only the credentialed scan find? Select 2.

- intra01: libc6
- intra01: policykit-1
- intra01: PHP outdated
- mail01: Postfix outdated
- intra01: linux-image-generic

**Key:** intra01: linux-image-generic, intra01: policykit-1

**Why:** Local packages such as sudo, the kernel or libc do not listen on the network, so an unauthenticated scan cannot see them. A credentialed scan reads the installed versions directly.

**Per option / row:**
- intra01: libc6: libc6 is at or above its fixed revision, so it is not vulnerable.
- intra01: policykit-1: Correct: policykit-1 is below the fixed revision (local privilege escalation) and has no network banner to detect.
- intra01: PHP outdated: This is a banner false positive, not a real vulnerability.
- mail01: Postfix outdated: The network scan found this one too (Exhibit A); credentials only confirmed it.
- intra01: linux-image-generic: Correct: linux-image-generic is below the fixed revision (kernel local privilege escalation) and has no network banner to detect.

**Hints:** 1) Which Exhibit B packages have no matching Exhibit A finding? 2) Of those, which are below the fixed revision?

**Takeaway:** Credentialed scans find local vulnerabilities that network scans cannot.

Evidence: B:5,6

## Task 4 (single, 1 pt, Credentialed scanning)

Why did the network scan miss those local vulnerabilities?

- Unauthenticated scans test web applications only
- They need a login to read installed packages
- The hosts block ICMP echo requests
- The scan policy skipped the high port range

**Key:** They need a login to read installed packages

**Why:** An unauthenticated scan can only judge what services reveal over the network. Local software needs a login (or an agent) to inventory.

**Per option / row:**
- Unauthenticated scans test web applications only: Exhibit A shows SSH and mail findings too, so that is not the limit.
- They need a login to read installed packages: Correct: the packages expose nothing on the network, so only an authenticated check can read their versions.
- The hosts block ICMP echo requests: The network scan clearly reached the hosts and read their banners.
- The scan policy skipped the high port range: The packages do not listen on any port, high or low.

**Hints:** 1) Do sudo or the kernel listen on a port? 2) What does a credentialed scan add?

**Takeaway:** No credentials, no view of local software.

Evidence: B:5,6

## Walkthrough

1. Join each Exhibit A finding to its package in Exhibit B and compare installed with fixed numerically.
2. False positives (backports): intra01: PHP outdated, web01: OpenSSL outdated.
3. Exhibit B packages with no network counterpart and an old revision are credentialed-only findings.
4. Candidates lose points by comparing revisions as text (so .10 looks lower than .4).
