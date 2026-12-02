# 1. SIEM & Log Correlation: Suspected DNS tunneling

Code: `siem-dns@2/20251/2` · template siem-dns@2 · variant txt-hex · self-check: passed

Intel reported a tool that hides data in DNS queries. Brightwater Credit Union has an office with its own resolver in another time zone.

## Exhibit A: Resolver query log (times UTC)

```text
 1  time                  resolver    client        query                                                                 type  rcode
 2  --------------------  ----------  ------------  --------------------------------------------------------------------  ----  --------
 3  2025-03-17T14:21:45Z  dns-hq      172.20.4.73   a299f00971d64076f09bb90125e36eae881fb07.auth-relay.test               TXT   NOERROR
 4  2025-03-17T14:21:45Z  dns-branch  172.20.4.73   mail.example.org                                                      A     NOERROR
 5  2025-03-17T14:21:48Z  dns-hq      172.20.4.73   a1400ff890e44c94fd17b87feb18e02c516e292d501bf8.auth-relay.test        TXT   NOERROR
 6  2025-03-17T14:21:57Z  dns-hq      172.20.4.73   a506bb6437f374478b6ab92d05aac005790599236c128a5.auth-relay.test       TXT   NOERROR
 7  2025-03-17T14:22:00Z  dns-hq      172.20.4.73   bf3ced9953d51bd632537012acc823b4e1a56cd4b351c.auth-relay.test         TXT   NOERROR
 8  2025-03-17T14:22:03Z  dns-hq      172.20.4.73   c964b3132be286a199fe90f699b6c71e2d448fe67c4a43b3a6fc.auth-relay.test  TXT   NOERROR
 9  2025-03-17T14:22:05Z  dns-branch  172.20.4.101  c93104c81a0b26f056b4378212aa7a7e.rep.avscan.example                   A     NOERROR
10  2025-03-17T14:22:05Z  dns-hq      172.20.4.101  mail-docs.invalid                                                     A     NOERROR
11  2025-03-17T14:22:07Z  dns-branch  172.20.4.99   mail-box.example                                                      AAAA  NOERROR
12  2025-03-17T14:22:11Z  dns-hq      172.20.4.99   ezqqlhddy                                                             A     NXDOMAIN
13  2025-03-17T14:22:12Z  dns-hq      172.20.4.73   ade201d8d202a0cf08fa796e5fbdb5e4e22dfe.auth-relay.test                TXT   NOERROR
14  2025-03-17T14:22:12Z  dns-hq      172.20.4.99   aqsqqqqigucm                                                          A     NXDOMAIN
15  2025-03-17T14:22:12Z  dns-branch  172.20.4.210  update-hub.invalid                                                    AAAA  NOERROR
16  2025-03-17T14:22:13Z  dns-hq      172.20.4.99   ayjqxxx                                                               A     NXDOMAIN
17  2025-03-17T14:22:17Z  dns-branch  172.20.4.210  pay-metrics.example                                                   AAAA  NOERROR
18  2025-03-17T14:22:20Z  dns-branch  172.20.4.101  de516278d170f9d133411065ae5cae8b.rep.avscan.example                   A     NOERROR
19  2025-03-17T14:22:21Z  dns-hq      172.20.4.73   adb43221c93f1b24f475e43fc71ff9caeca4d6a82fb8f88.auth-relay.test       TXT   NOERROR
20  2025-03-17T14:22:27Z  dns-branch  172.20.4.101  a665006724bd71c17515940c743ba6ec.rep.avscan.example                   A     NOERROR
21  2025-03-17T14:22:27Z  dns-hq      172.20.4.73   help-portal.example                                                   A     NOERROR
22  2025-03-17T14:22:28Z  dns-hq      172.20.4.73   afa0d22a5413dab2e96045ca710c03cabfff.auth-relay.test                  TXT   NOERROR
23  2025-03-17T14:22:45Z  dns-branch  172.20.4.101  e7372c7b3f55c492669fa12a2e3d2879.rep.avscan.example                   A     NOERROR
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
- WS-MKT-210 (172.20.4.210): 172.20.4.210 only resolves ordinary, documented web names.
- WS-ENG-099 (172.20.4.99): 172.20.4.99’s random names are the browser start-up check: three quick NXDOMAIN lookups.
- WS-HR-078 (172.20.4.78): 172.20.4.78 only resolves ordinary, documented web names.

**Hints:** 1) Group the queries by the domain at the end of each name. 2) Which long-label domain is not in Exhibit B?

**Takeaway:** Long, unique, random labels under one undocumented domain point to DNS tunneling.

Evidence: A:3,5,6,7,8,13,19,22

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

Evidence: A:3,5,6,7,8,13,19,22

## Task 3 (terminal, 1 pt, DNS tunneling)

Use the terminal: how many queries did 172.20.4.73 send under auth-relay.test?


**Key:** 8

**Why:** Filtering Exhibit A for the client and the domain gives 8 queries, each with a unique label: the volume of the channel in this window.

**Per option / row:**
- answer: Every one of the 8 lookups from 172.20.4.73 under auth-relay.test carries a new chunk of encoded data; the count helps size what may have left.

**Hints:** 1) Try: grep '172.20.4.73' exhibit_a.txt | grep 'auth-relay.test' | wc -l 2) Each matching line is one query.

**Takeaway:** Quantify a channel before you report it.

Evidence: A:3,5,6,7,8,13,19,22

## Task 4 (multi, 1 pt, DNS tunneling)

Which characteristics of the suspect queries indicate tunneling? Select 3.

- Labels of 36+ random-looking characters
- The responses return NOERROR
- Every query name is different
- The queries use UDP port 53
- TXT record type requested
- They go through the internal resolver

**Key:** Labels of 36+ random-looking characters, Every query name is different, TXT record type requested

**Why:** Tunneling tools split data into encoded chunks, so names are long, random and never repeat, and they ask for record types that return data. Port, rcode and the resolver used are the same for normal traffic.

**Per option / row:**
- Labels of 36+ random-looking characters: Correct: data is encoded into the labels, so they are long and high-entropy.
- The responses return NOERROR: Most normal lookups succeed with NOERROR too.
- Every query name is different: Correct: each query carries a new chunk of data, so names never repeat (no caching).
- The queries use UDP port 53: All DNS uses port 53; it does not separate tunneling from normal lookups.
- TXT record type requested: Correct: TXT answers can carry data back, which is why tunnels prefer them over plain A lookups.
- They go through the internal resolver: Every client in Exhibit A uses the internal resolvers.

**Hints:** 1) Which properties differ from the ordinary web lookups? 2) Port 53 is common to every row.

**Takeaway:** Label length, uniqueness and record type are the DNS tunneling tells.

Evidence: A:3,5,6,7,8,13,19,22

## Walkthrough

1. Group queries by the registered domain and look at label length and uniqueness.
2. Explain the documented patterns first with Exhibit B (rep, probe).
3. 172.20.4.73 sends unique encoded labels under auth-relay.test asking for TXT: tunneling.
4. Candidates lose points by blocking the reputation service or by choosing a perimeter 443 block.
