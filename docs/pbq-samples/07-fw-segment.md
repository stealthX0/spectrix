# 7. Firewall Rules & Network Segmentation: Segmentation design review

Code: `fw-segment@2/20251/2` · template fw-segment@2 · variant place-db · self-check: passed

The network team wants a second opinion on the zone design. Pinecrest University requires all server administration to go through a jump host.

## Exhibit A: Network zones

```text
 1  Zone           Subnet              Contains
 2  -------------  ------------------  ---------------------------------
 3  Internet       any public address  Customers, partners, attackers
 4  DMZ            172.16.43.0/24      Public web servers, reverse proxy
 5  App tier       10.39.31.0/24       Application servers
 6  Database tier  10.39.87.0/24       Database servers
 7  User LAN       10.39.42.0/24       Staff PCs and laptops
 8  Management     10.39.33.0/24       Jump host, monitoring server
 9  Guest Wi-Fi    192.168.172.0/24    Visitor devices
```

## Exhibit B: Approved inter-zone flows (everything else is denied)

```text
 1  From         To             Service      Purpose
 2  -----------  -------------  -----------  ---------------------------------
 3  Internet     DMZ            TCP 443      Public website
 4  DMZ          App tier       TCP 8443     Web tier calls the app API
 5  App tier     Database tier  TCP 1433     App reads and writes the database
 6  User LAN     App tier       TCP 443      Staff use the internal app
 7  Management   DMZ            TCP 22,3389  Admin access via the jump host
 8  Management   App tier       TCP 22,3389  Admin access via the jump host
 9  Management   Database tier  TCP 22,3389  Admin access via the jump host
10  Management   DMZ            UDP 161      SNMP monitoring
11  Guest Wi-Fi  Internet       TCP 80,443   Guest internet access
```

## Exhibit C: Observed flows this week, first seen (UTC)

```text
 1  first seen            src              dst            service   sessions
 2  --------------------  ---------------  -------------  --------  --------
 3  2025-04-21T18:08:55Z  203.0.113.65     10.39.31.77    TCP 8443  25
 4  2025-04-21T20:05:57Z  10.39.42.50      10.39.31.36    TCP 443   7982
 5  2025-04-22T02:34:52Z  10.39.42.212     10.39.31.157   TCP 443   4324
 6  2025-04-22T15:45:14Z  192.168.172.19   10.39.42.212   TCP 445   8
 7  2025-04-23T05:50:10Z  192.168.172.105  203.0.113.65   TCP 80    2742
 8  2025-04-23T18:51:09Z  10.39.33.92      10.39.87.204   TCP 3389  64
 9  2025-04-24T00:26:45Z  203.0.113.65     172.16.43.96   TCP 443   5077
10  2025-04-24T08:06:00Z  10.39.33.92      172.16.43.180  UDP 161   766
11  2025-04-25T01:47:28Z  172.16.43.20     10.39.87.164   TCP 1433  39
12  2025-04-25T05:21:58Z  192.0.2.100      172.16.43.180  TCP 443   557
13  2025-04-27T05:51:49Z  203.0.113.65     172.16.43.20   TCP 443   530
14  2025-04-27T07:32:53Z  172.16.43.20     10.39.31.77    TCP 8443  6588
```

## Task 1 (hotspot, 1 pt, Containment by segmentation)

Click the zone where a new database server for the customer app should go.

- DMZ
- App tier
- Database tier
- User LAN
- Management

**Key:** Database tier

**Why:** Databases belong in the innermost tier, reachable only from the app servers that use them, so that no exposed system can query them directly.

**Per option / row:**
- DMZ: The DMZ is exposed to the internet; a database belongs deeper inside.
- App tier: The app tier holds application servers and is not reachable from the internet.
- Database tier: Correct: databases go in the database tier, reachable only from the app tier.
- User LAN: Servers never belong on the user LAN with staff devices.
- Management: The management zone is for admin tools such as the jump host, not production services.

**Hints:** 1) Which zones may the internet reach in Exhibit B? 2) Which zone may reach the database tier?

**Takeaway:** Exposed services in the DMZ; data in the innermost tier.

Evidence: B:3,5

## Task 2 (dropdown, 1 pt, Containment by segmentation)

Does the design allow or deny each flow?

Rows:
- Internet → DMZ TCP 443
- App tier → Database tier TCP 1433
- Guest Wi-Fi → User LAN TCP 445
- User LAN → Management TCP 22

Choices:
- Allow
- Deny

**Key:** Internet → DMZ TCP 443 -> Allow; App tier → Database tier TCP 1433 -> Allow; Guest Wi-Fi → User LAN TCP 445 -> Deny; User LAN → Management TCP 22 -> Deny

**Why:** The design is an allow list between zones: a flow is permitted only if Exhibit B names its source zone, destination zone and service.

**Per option / row:**
- Internet → DMZ TCP 443: Exhibit B lists Internet to DMZ on TCP 443.
- App tier → Database tier TCP 1433: Exhibit B lists App tier to Database tier on TCP 1433.
- Guest Wi-Fi → User LAN TCP 445: No line in Exhibit B covers Guest Wi-Fi to User LAN on TCP 445, so the default deny applies.
- User LAN → Management TCP 22: No line in Exhibit B covers User LAN to Management on TCP 22, so the default deny applies.

**Hints:** 1) Look for an exact zone pair and service in Exhibit B. 2) If it is not listed, it is denied.

**Takeaway:** Inter-zone traffic: allow list, default deny.

Evidence: B:3,4,5,6,7,8,9,10,11

## Task 3 (multi, 1 pt, Containment by segmentation)

Which observed flows break the design? Select 3.

- 10.39.33.92 → 10.39.87.204 TCP 3389
- 203.0.113.65 → 10.39.31.77 TCP 8443
- 172.16.43.20 → 10.39.87.164 TCP 1433
- 192.168.172.19 → 10.39.42.212 TCP 445
- 10.39.33.92 → 172.16.43.180 UDP 161

**Key:** 203.0.113.65 → 10.39.31.77 TCP 8443, 192.168.172.19 → 10.39.42.212 TCP 445, 172.16.43.20 → 10.39.87.164 TCP 1433

**Why:** Map each address to its zone with Exhibit A, then look for the zone pair and service in Exhibit B. Flows with no matching line mean the firewall does not enforce the design.

**Per option / row:**
- 10.39.33.92 → 10.39.87.204 TCP 3389: Allowed: Exhibit B lists Management to Database tier on TCP 3389.
- 203.0.113.65 → 10.39.31.77 TCP 8443: Correct: the internet reaching the app API directly; Exhibit B has no such flow.
- 172.16.43.20 → 10.39.87.164 TCP 1433: Correct: the web tier skipping the app tier to reach the database; Exhibit B has no such flow.
- 192.168.172.19 → 10.39.42.212 TCP 445: Correct: a guest device reaching file sharing on the user LAN; Exhibit B has no such flow.
- 10.39.33.92 → 172.16.43.180 UDP 161: Allowed: Exhibit B lists Management to DMZ on UDP 161.

**Hints:** 1) Use the subnets in Exhibit A to name each zone. 2) Database access on 1433 is allowed from one zone only.

**Takeaway:** Address → zone → approved flow? If not, it is a violation.

Evidence: C:3,6,11

## Task 4 (single, 1 pt, Containment by segmentation)

How should administrators reach the servers?

- From the guest Wi-Fi to keep admin traffic separate
- Directly from their own PCs on the user LAN
- Through the jump host in Management, with MFA
- Over the internet with RDP published in the DMZ

**Key:** Through the jump host in Management, with MFA

**Why:** A jump host in a management zone concentrates admin access in one hardened, monitored place, so servers only accept admin protocols from it.

**Per option / row:**
- From the guest Wi-Fi to keep admin traffic separate: Guest Wi-Fi is the least trusted zone and must not reach servers.
- Directly from their own PCs on the user LAN: Admin access from ordinary PCs exposes servers to any compromised workstation.
- Through the jump host in Management, with MFA: Correct: one hardened, logged entry point, which is what Exhibit B allows.
- Over the internet with RDP published in the DMZ: Publishing RDP to the internet invites brute force and exploitation.

**Hints:** 1) Which zone may use 22 and 3389 in Exhibit B? 2) Which option keeps admin protocols off user PCs?

**Takeaway:** Admin access via a hardened jump host.

Evidence: B:7,8,9

## Walkthrough

1. Use Exhibit A to turn every address into a zone.
2. A flow is allowed only if Exhibit B names that zone pair and service.
3. Violations: a guest device reaching file sharing on the user LAN; the web tier skipping the app tier to reach the database; the internet reaching the app API directly.
4. Candidates lose points by flagging approved app-to-database or jump host traffic.
