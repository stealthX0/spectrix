# 4. Vulnerability Triage & Prioritization: Credentialed vs non-credentialed results

Code: `vuln-cred@6/20251/2` · template vuln-cred@6 · variant fp-2-loc-2 · self-check: passed

An audit asked why credentialed scanning is worth the extra effort. Northwind Health has many staff laptops that rarely visit the office.

## Exhibit A: Network scan (no credentials): banner-based findings

```text
 1  Host                  Port     Finding                Evidence
 2  --------------------  -------  ---------------------  -------------------------------
 3  intra01.corp.example  80/tcp   nginx outdated         Server: nginx/1.18.0 (Ubuntu)
 4  mail01.corp.example   25/tcp   Exim outdated          220 ESMTP Exim 4.95 Ubuntu
 5  web01.corp.example    443/tcp  OpenSSL outdated       TLS stack reports OpenSSL/3.0.2
 6  intra01.corp.example  443/tcp  Apache httpd outdated  Server: Apache/2.4.52 (Ubuntu)
```

## Exhibit B: Credentialed scan: installed package versions against vendor fixed versions

```text
 1  Host                  Package              Installed           Fixed in
 2  --------------------  -------------------  ------------------  ------------------
 3  intra01.corp.example  nginx-core           1.18.0-6ubuntu14.3  1.18.0-6ubuntu14.3
 4  intra01.corp.example  apache2              2.4.52-1ubuntu4.3   2.4.52-1ubuntu4.8
 5  intra01.corp.example  policykit-1          0.105-33ubuntu0.4   0.105-33ubuntu0.5
 6  intra01.corp.example  linux-image-generic  5.15.0-91.2         5.15.0-91.5
 7  intra01.corp.example  libc6                2.35-0ubuntu3.10    2.35-0ubuntu3.7
 8  mail01.corp.example   exim4-daemon-light   4.95-4ubuntu2.4     4.95-4ubuntu2.5
 9  web01.corp.example    libssl3              3.0.2-0ubuntu1.8    3.0.2-0ubuntu1.6
```

## Task 1 (multi, 1 pt, Scanner false positives)

Which network-scan findings are false positives? Select 2.

- mail01: Exim outdated
- intra01: nginx outdated
- intra01: Apache httpd outdated
- web01: OpenSSL outdated

**Key:** intra01: nginx outdated, web01: OpenSSL outdated

**Why:** Distributions backport security fixes without changing the upstream version in the banner. Only the installed package revision, which a credentialed scan can read, shows whether the fix is present.

**Per option / row:**
- mail01: Exim outdated: exim4-daemon-light on mail01 is 4.95-4ubuntu2.4, below the fixed 4.95-4ubuntu2.5: the finding is real.
- intra01: nginx outdated: Correct: nginx-core on intra01 is 1.18.0-6ubuntu14.3, at or above the fixed 1.18.0-6ubuntu14.3; the banner did not change when the fix was backported.
- intra01: Apache httpd outdated: apache2 on intra01 is 2.4.52-1ubuntu4.3, below the fixed 2.4.52-1ubuntu4.8: the finding is real.
- web01: OpenSSL outdated: Correct: libssl3 on web01 is 3.0.2-0ubuntu1.8, at or above the fixed 3.0.2-0ubuntu1.6; the banner did not change when the fix was backported.

**Hints:** 1) Find each finding’s package in Exhibit B. 2) Compare the last number of the revision numerically: 10 is higher than 4.

**Takeaway:** Banner findings need confirming with installed package versions.

Evidence: B:3,9

## Task 2 (single, 1 pt, Scanner false positives)

Why is “intra01: nginx outdated” a false positive?

- The installed package already contains the fix
- The service is not running on the host
- The scanner probed the wrong port for that service
- An administrator spoofed the version banner

**Key:** The installed package already contains the fix

**Why:** The banner shows the upstream version the distribution started from. The package revision shows the security fixes applied since, which is what decides whether the flaw is present.

**Per option / row:**
- The installed package already contains the fix: Correct: 1.18.0-6ubuntu14.3 is at or above the fixed revision, so the fix was backported.
- The service is not running on the host: The scanner read a live banner, so the service is running.
- The scanner probed the wrong port for that service: The finding’s port matches the service; the problem is how the version was judged.
- An administrator spoofed the version banner: Nothing suggests a modified banner; distribution banners keep the upstream version.

**Hints:** 1) What does the banner show, and what does Exhibit B show? 2) Compare installed with fixed.

**Takeaway:** Backports fix the flaw without changing the banner.

Evidence: A:3 · B:3

## Task 3 (single, 1 pt, Credentialed scanning)

Why can the network scan in Exhibit A not find vulnerable local packages such as the kernel or libc?

- Unauthenticated scans test web applications only
- They need a login to read installed packages
- The hosts block ICMP echo requests
- The scan policy skipped the high port range

**Key:** They need a login to read installed packages

**Why:** An unauthenticated scan can only judge what services reveal over the network. Local software needs a login (or an agent) to inventory.

**Per option / row:**
- Unauthenticated scans test web applications only: Exhibit A also shows Exim (25/tcp), so web applications are not the limit.
- They need a login to read installed packages: Correct: the packages expose nothing on the network, so only an authenticated check can read their versions.
- The hosts block ICMP echo requests: The network scan clearly reached the hosts and read their banners.
- The scan policy skipped the high port range: The packages do not listen on any port, high or low.

**Hints:** 1) Do sudo or the kernel listen on a port? 2) What does a credentialed scan add?

**Takeaway:** No credentials, no view of local software.

Evidence: B:5,6

## Task 4 (single, 1 pt, Credentialed scanning)

Laptops are often away from the office when scans run. Which approach still covers them?

- Agent-based scanning
- More frequent network scans of the office
- An external scan from the internet
- Passive monitoring of office network traffic

**Key:** Agent-based scanning

**Why:** Agents run on the endpoint, so coverage does not depend on the device being reachable from a scanner during a scan window.

**Per option / row:**
- Agent-based scanning: Correct: an agent on the laptop checks locally and reports when it next has a connection.
- More frequent network scans of the office: More office scans still miss devices that are not in the office.
- An external scan from the internet: Laptops on home networks are behind routers an external scan cannot see through.
- Passive monitoring of office network traffic: Passive monitoring sees only devices on the monitored network.

**Hints:** 1) Where would the check have to run? 2) Which option does not need the laptop on the office network?

**Takeaway:** Agents cover devices that network scans cannot reach.

Evidence: none

## Walkthrough

1. Join each Exhibit A finding to its package in Exhibit B and compare installed with fixed numerically.
2. False positives (backports): intra01: nginx outdated, web01: OpenSSL outdated.
3. Exhibit B packages with no network counterpart and an old revision are credentialed-only findings.
4. Candidates lose points by comparing revisions as text (so .10 looks lower than .4).
