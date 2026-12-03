# 1. SIEM & Log Correlation: Suspected DNS tunneling

Code: `siem-dns@4/20251/2` · template siem-dns@4 · variant txt-hex · self-check: passed

Intel reported a tool that hides data in DNS queries. Brightwater Credit Union has an office with its own resolver in another time zone.

## Exhibit A: Resolver query log (times UTC)

```text
 1  time                  resolver    client        query                                                               type  rcode
 2  --------------------  ----------  ------------  ------------------------------------------------------------------  ----  --------
 3  2025-03-17T14:21:45Z  dns-hq      172.20.4.73   b299f00971d64076f09bb90125e36eae881fb07.auth-relay.test             TXT   NOERROR
 4  2025-03-17T14:21:51Z  dns-hq      172.20.4.73   a400ff890e44c94fd17b87feb18e02c516e29.auth-relay.test               TXT   NOERROR
 5  2025-03-17T14:21:55Z  dns-hq      172.20.4.99   cdn-review.example                                                  A     NOERROR
 6  2025-03-17T14:21:59Z  dns-hq      172.20.4.73   a1bf8eb0506bb6437f374478b6ab92d05aac00579.auth-relay.test           TXT   NOERROR
 7  2025-03-17T14:22:03Z  dns-hq      172.20.4.73   d236c128a539bf3ced9953d51bd632537012acc823b4e1.auth-relay.test      TXT   NOERROR
 8  2025-03-17T14:22:07Z  dns-hq      172.20.4.73   cd4b351c2fc964b3132be286a199fe90f699b6c71e.auth-relay.test          TXT   NOERROR
 9  2025-03-17T14:22:08Z  dns-branch  172.20.4.101  e24bd71c17515940c743ba6ec5c93104.rep.avscan.example                 A     NOERROR
10  2025-03-17T14:22:10Z  dns-hq      172.20.4.73   f48fe67c4a43b3a6fcf26de201d8d202a0cf08fa796e5fbdb5.auth-relay.test  TXT   NOERROR
11  2025-03-17T14:22:12Z  dns-branch  172.20.4.210  cloud-update.test                                                   A     NOERROR
12  2025-03-17T14:22:14Z  dns-hq      172.20.4.73   d2dfefa2db43221c93f1b24f475e43fc71ff9caeca4d6a82fb.auth-relay.test  TXT   NOERROR
13  2025-03-17T14:22:14Z  dns-hq      172.20.4.73   files-docs.invalid                                                  A     NOERROR
14  2025-03-17T14:22:15Z  dns-branch  172.20.4.101  da0b26f056b4378212aa7a7e9de51627.rep.avscan.example                 A     NOERROR
15  2025-03-17T14:22:23Z  dns-hq      172.20.4.73   ca0afa0d22a5413dab2e96045ca710c03cabfff7fe73.auth-relay.test        TXT   NOERROR
16  2025-03-17T14:22:27Z  dns-branch  172.20.4.78   mail-review.example                                                 AAAA  NOERROR
17  2025-03-17T14:22:31Z  dns-hq      172.20.4.99   aqsqqqqigucm                                                        A     NXDOMAIN
18  2025-03-17T14:22:32Z  dns-branch  172.20.4.101  ab3f55c492669fa12a2e3d2879b26650.rep.avscan.example                 A     NOERROR
19  2025-03-17T14:22:32Z  dns-hq      172.20.4.99   yjqxxxmkdfhdwom                                                     A     NXDOMAIN
20  2025-03-17T14:22:33Z  dns-hq      172.20.4.99   iaqjbarroqqlyui                                                     A     NXDOMAIN
21  2025-03-17T14:22:37Z  dns-hq      172.20.4.210  assets-store.example                                                A     NOERROR
22  2025-03-17T14:22:37Z  dns-hq      172.20.4.101  api-hub.test                                                        AAAA  NOERROR
23  2025-03-17T14:22:38Z  dns-branch  172.20.4.101  a70f9d133411065ae5cae8b642c8e531.rep.avscan.example                 A     NOERROR
24  2025-03-17T14:22:39Z  dns-branch  172.20.4.210  secure-desk.example                                                 A     NOERROR
25  2025-03-17T14:22:44Z  dns-branch  172.20.4.99   docs-share.invalid                                                  AAAA  NOERROR
```

## Exhibit B: Hosts and documented DNS activity

```text
 1  Item                 Note
 2  -------------------  -------------------------------------------------------------------------------
 3  172.20.4.101         WS-OPS-101 (staff workstation)
 4  172.20.4.73          WS-SAL-073 (staff workstation)
 5  172.20.4.210         WS-MKT-210 (staff workstation)
 6  172.20.4.99          WS-ENG-099 (staff workstation)
 7  172.20.4.78          WS-HR-078 (staff workstation)
 8  rep.avscan.example   Endpoint protection file-reputation service: file hashes are sent as DNS labels
 9  diag.os-vendor.test  Approved OS telemetry: hashed device IDs in subdomains
10  Single-label names   Browser start-up check: a few random names expected to fail (NXDOMAIN)
```

## Task 1 (single, 1 pt, DNS tunneling)

Which host is most likely tunneling data over DNS?

- WS-OPS-101 (172.20.4.101)
- WS-SAL-073 (172.20.4.73)
- WS-MKT-210 (172.20.4.210)
- WS-ENG-099 (172.20.4.99)
- WS-HR-078 (172.20.4.78)

**Key:** WS-SAL-073 (172.20.4.73)

**Why:** Every query from 172.20.4.73 to auth-relay.test carries a different 36 to 52 character label and asks for TXT records. Encoded data in labels, many unique names and an undocumented domain are the tunneling pattern.

**Per option / row:**
- WS-OPS-101 (172.20.4.101): 172.20.4.101 sends long hashed names, but only to the documented reputation service rep.avscan.example.
- WS-SAL-073 (172.20.4.73): Correct: 172.20.4.73 sends a stream of long, unique, random-looking names under auth-relay.test, an undocumented domain.
- WS-MKT-210 (172.20.4.210): 172.20.4.210 makes no lookups with long encoded labels; its queries are ordinary short web names.
- WS-ENG-099 (172.20.4.99): 172.20.4.99’s random names are the browser start-up check: three quick NXDOMAIN lookups.
- WS-HR-078 (172.20.4.78): 172.20.4.78 makes no lookups with long encoded labels; its queries are ordinary short web names.

**Hints:** 1) Group the queries by the domain at the end of each name. 2) Which long-label domain is not in Exhibit B?

**Takeaway:** Long, unique, random labels under one undocumented domain point to DNS tunneling.

Evidence: A:3,4,6,7,8,10,12,15 · B:4

## Task 2 (single, 1 pt, DNS tunneling)

Which domain should be sinkholed on the internal resolver?

- auth-relay.test
- rep.avscan.example
- cloud-update.test
- diag.os-vendor.test

**Key:** auth-relay.test

**Why:** auth-relay.test is the only domain with many unique encoded labels that Exhibit B does not explain. Sinkholing it on the resolver cuts the channel for every host at once.

**Per option / row:**
- auth-relay.test: Correct: the undocumented domain receiving the encoded labels.
- rep.avscan.example: This is the documented reputation service; its long labels are file hashes, and blocking it breaks endpoint protection.
- cloud-update.test: This is an ordinary web name with short labels; nothing is encoded in it.
- diag.os-vendor.test: This approved telemetry domain is listed in Exhibit B.

**Hints:** 1) Long names alone are not enough: check Exhibit B. 2) Which long-label domain has no documented purpose?

**Takeaway:** Sinkhole the tunnel domain, not documented services with long names.

Evidence: A:3,4,6,7,8,10,12,15

## Task 3 (terminal, 1 pt, DNS tunneling)

Use the terminal: how many queries did 172.20.4.73 send under auth-relay.test?


**Key:** 8

**Why:** Filtering Exhibit A for the client and the domain gives 8 queries, each with a unique label: the volume of the channel in this window.

**Per option / row:**
- answer: Every one of the 8 lookups from 172.20.4.73 under auth-relay.test carries a new chunk of encoded data; the count helps size what may have left.

**Hints:** 1) Try: grep '172.20.4.73' exhibit_a.txt | grep 'auth-relay.test' | wc -l 2) Each matching line is one query.

**Takeaway:** Quantify a channel before you report it.

Evidence: A:3,4,6,7,8,10,12,15

## Task 4 (single, 1 pt, Containment vs eradication)

What should happen first for WS-SAL-073?

- Reimage WS-SAL-073 from the gold image now
- Unplug WS-SAL-073 and switch it off
- Keep watching WS-SAL-073 for another day
- Isolate WS-SAL-073 with the EDR agent

**Key:** Isolate WS-SAL-073 with the EDR agent

**Why:** Isolation stops the exfiltration immediately while the host stays powered on for memory capture; the domain block and a hunt for other clients follow.

**Per option / row:**
- Reimage WS-SAL-073 from the gold image now: Violates IR-3: evidence is wiped before scope is known.
- Unplug WS-SAL-073 and switch it off: Violates IR-3: the memory of the tunneling process is lost.
- Keep watching WS-SAL-073 for another day: Violates IR-4: data is leaving now, so waiting is not acceptable.
- Isolate WS-SAL-073 with the EDR agent: Correct: stops the channel and keeps memory for analysis (IR-1, IR-3).

**Hints:** 1) Which option keeps volatile evidence? 2) Is waiting acceptable while data leaves?

**Takeaway:** Isolate first, keep memory, then hunt.

Evidence: A:3,4,6,7,8,10,12,15 · rules IR-1, IR-3, IR-4

## Walkthrough

1. Group queries by the registered domain and look at label length and uniqueness.
2. Explain the documented patterns first with Exhibit B (rep, probe).
3. 172.20.4.73 sends unique encoded labels under auth-relay.test asking for TXT: tunneling.
4. Candidates lose points by blocking the reputation service or by choosing a perimeter 443 block.
