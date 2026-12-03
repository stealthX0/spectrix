# PBQ independent audit coverage

Per template, variant and level: which seeds (with template version) were manually reviewed in Pass A (key
defensibility) and Pass B (deeper checks), and which were not. Mechanical checks (Part 1) cover every template, level and
variant automatically; see `npm run audit:pbq:deep`.

Format: `templateId@version L<level> seed <n> (variant)`.

## Pass A

Each template also had an aggregate option review (`npx tsx scripts/pbq-review.ts <id> --seeds 40`: every prompt and
option wording across 40 seeds × 3 levels with how often it was keyed), so every option wording was judged, not only
those in the rendered PBQs. Rendered with `npx tsx scripts/pbq-audit-render.ts show <id> <seed> <level>`.

### Incident Response
- ir-p0@6: L2 seed 1 (break-hash); L1 seed 19 (break-gap, custody task and Exhibit B); L3 seed 1001 (mixed-zones, Exhibit A and Patient Zero with UTC conversion by hand). Not rendered: break-unsigned (seen in the aggregate only).
- ir-cloud@6 (fixed → 7): L2 seed 2002 (far-sydney). Other far-* variants differ only in the remote city (aggregate only). L1 and L3: aggregate only.
- ir-metrics@5: L2 seed 3003 (fp-2), every metric recomputed by hand. fp-1, fp-3 and L3 mixed-zones: aggregate only.

### Threat Intelligence
- intel-attack@5 (fixed → 6): L2 seed 1001 (exfil); aggregate review of every option. ransom variant, L1 and L3: aggregate only.
- intel-feed@5 (fixed → 6): L2 seed 47 (tlp-red), every day count recomputed by hand. Other TLP variants differ only in the label (TLP task checked in the aggregate). L1 and L3: aggregate only.
- intel-actor@5: L2 seed 1001 (set-cnhu).

### Firewall and segmentation
- fw-rules@3 (fixed → 4): L2 seed 2002 (overpermissive), every option simulated by hand against every MUST line. outage variant, L1 and L3: not rendered.
- fw-egress@4 (fixed → 5): L2 seed 3003 (viol-smtp-irc-dns).
- fw-segment@4 (fixed → 5): L2 seed 1001 (place-app).

### Vulnerability management
- vuln-cvss@4: L2 seed 1001 (adv-nu); every base score in Exhibit B recomputed by hand.
- vuln-triage@4: L3 seed 2002 (mixed-scanners); priority order and the three distractor scores (9.3, 9.8, 9.9) recomputed by hand.
- vuln-controls@1 (fixed → 2): L2 seed 3003 (web-2).
- vuln-cred@5 (fixed → 6): L2 seed 1001 (fp-2-loc-1).

### Phishing
- phish-headers@7 (fixed → 8): L2 seed 1001 (spf-fail).
- phish-url@5 (fixed → 6): L2 seed 2002 (tech-subdomain-typo-redirect).

### Windows and EDR
- win-proc@5: L2 seed 1001 (dump).

### Malware
- mal-static@4 (fixed → 5): L2 seed 2002 (docx-plain).

### SIEM
- siem-dns@4 (fixed → 5): L2 seed 3003 (cname-b32).

### Recon
- recon-scan@4 (fixed → 5): L2 seed 1001 (horizontal-internal).

### Web
- web-attacks@4: L2 seed 3003 (traversal-success).

Pass A total: 22 rendered PBQs across 20 templates (the brief's target was about 100), plus aggregate option reviews for
the IR and Threat Intel templates. Templates that were not rendered still had automated checks (below), and several were
changed through findings from those checks: siem-beacon, siem-auth, recon-nmap, recon-surface, mal-ransom (wording) and
web-idor.

## Pass B

Not run as a separate pass. Every Pass A PBQ was rendered in full (exhibits, tasks, key, every per-option explanation,
hints, takeaway and walkthrough), and the Pass B checks were applied to those renders as they were read: explanation
accuracy and absolute claims (mal-static), hints (intel-attack, phish-headers, siem-dns), realism (recon-scan,
vuln-controls), giveaways (intel-feed) and terminology. The difficulty-fit notes are in `docs/pbq-difficulty-report.md`.
The objectives PDF (`docs/cs0-003-objectives.pdf`) was not opened in this session, so no objective-scope check was made.

## Mechanical coverage (every template, variant and level)

`npm run audit:pbq:deep`: 1,000 seeds × 3 levels × 31 templates, every valid Mixed chain × 3 levels × 200 seeds, and
mutation testing on 100 seeds × 3 levels per template. Results are in `docs/pbq-audit-deep.md`.

## Not manually reviewed

No seed was rendered and read for these templates (at any level or variant):

- Phishing: phish-attach@5 (all tech-* variants)
- Windows and EDR: win-ps@4 (task, runkey); win-service@5 (dir-0, dir-1, dir-2)
- Malware: malware-sandbox@4 (ransomware, rat, downloader, infostealer); mal-ransom@5 (ext-*)
- SIEM: siem-auth@5 (all four variants); siem-beacon@5 (iv-*)
- Recon: recon-nmap@5 (with-mail, no-mail, mixed-output); recon-surface@5 (takeover-*)
- Web: web-remed@4 (vendor-*); web-idor@4 (n-*)

These variants and levels of reviewed templates were not rendered:

- L1 and L3 of every template except ir-p0 (L1 seed 19, L3 seed 1001) and vuln-triage (L3 seed 2002)
- ir-p0 break-unsigned; ir-cloud far-singapore, far-saopaulo, far-lagos, far-mumbai; ir-metrics fp-1, fp-3, mixed-zones
- intel-attack ransom; intel-feed tlp-amber+strict, tlp-amber, tlp-green, tlp-clear
- fw-rules outage; fw-egress (all except viol-smtp-irc-dns); fw-segment place-web, place-db
- vuln-cvss (all except adv-nu); vuln-triage kev-exposed, no-kev; vuln-controls vpn-*, ransom-*; vuln-cred (all except fp-2-loc-1)
- phish-headers unaligned; phish-url (other technique sets)
- win-proc masq, webshell; mal-static (all except docx-plain); siem-dns (all except cname-b32)
- recon-scan vertical-*, horizontal-external; web-attacks traversal-failed
- Every Mixed chain (mechanical checks only)

## Second audit (Phase E, 3 December 2026)

Independence kept: each PBQ was judged from the rendered exhibits and the rule tables first (`npx tsx
scripts/pbq-audit-render.ts show <id> <seed> <level>`), and earlier documents were compared afterwards. CVSS scores
and incident times were recomputed by hand. Only levels and variants the first audit had not rendered were chosen,
in risk order, with the fixed seeds 4004, 5005 and 6006.

Reviewed: 103 PBQs, covering all 31 templates at L1, L2 and L3. The first pass reviewed 11 PBQs (52 tasks), listed
first; the continuation reviewed 92 more, listed under "Continuation". Every option of every task was judged:

- ir-p0@7 L1 seed 4004 (break-unsigned): keys defensible; two low hint/takeaway wording items (log backlog).
- ir-cloud@7 L3 seed 5005 (far-lagos): **E-1** found (benign task). Fixed in ir-cloud@8.
- ir-cloud@7 L1 seed 2 (far-singapore), found by the E-1 regression test: **E-2**. Fixed in ir-cloud@8.
- ir-metrics@5 L3 seed 6006 (mixed-zones): every duration recomputed by hand; keys defensible.
- intel-attack@6 L3 seed 6006 (exfil): day counts recomputed (669 and 585 days); keys defensible.
- fw-rules@4 L1 seed 4004 (overpermissive): every option simulated against every MUST line; keys defensible; one low takeaway.
- fw-segment@5 L3 seed 6006 (place-web): keys defensible.
- vuln-cvss@4 L3 seed 5005 (adv-nc): all seven base scores and the advisory vector (5.4) recomputed by hand; keys defensible.
- phish-headers@8 L3 seed 4004 (unaligned): keys defensible (DMARC alignment per RFC 7489, ledger B-rows).
- win-proc@5 L1 seed 5005 (dump): keys defensible.
- recon-nmap@5 L3 seed 5005 (mixed-output): **E-3** (explanation). Fixed in recon-nmap@6.


### Continuation (92 PBQs)

The `@n` after each id is the template version that was reviewed. Fixes bumped the version, and a fixed PBQ was
re-rendered at the new version.

- ir-p0@7 L2 seed 5005 (break-unsigned): keys defensible; isolation-before-memory order stated in the prompt.
- ir-p0@7 L3 seed 6006 (mixed-zones): all times converted to UTC by hand (WS-FIN-016 15:56Z first; WS-OPS-095 local clock earliest but 16:14Z); custody entry 3 has no previous custodian; keys defensible.
- ir-cloud@8 L1 seed 4004 (far-sydney): 70 min Madrid→Sydney recomputed; revoke-before-export order justified by the prompt; new decoys unexplained as intended; keys defensible.
- ir-cloud@8 L2 seed 5005 (far-lagos): 46 min Chicago→Lagos; eradication set matches attacker-IP rows; keys defensible.
- ir-cloud@8 L3 seed 6006 (far-saopaulo): Exhibit B +01:00 times converted (attacker changes after the 14:47Z approval); travel and proxy decoys explained by Exhibit C; keys defensible.
- ir-metrics@5 L1 seed 4004 (fp-1): all durations recomputed; keys defensible. Low: "after converting both to UTC" when every time is UTC.
- ir-metrics@5 L2 seed 5005 (fp-2): MTTC 11 h 44 min and the three distractor means (MTTD, MTTR, with false positives) recomputed by hand; keys defensible.
- ir-metrics@5 L3 seed 7007 (mixed-zones): every -05:00 time converted; INC-2411's local detection reads before its UTC first activity (the trap) and the key handles it; MTTC 9 h 59 min and the one missed target (INC-2406, 5 h 05 min) recomputed; keys defensible.
- intel-attack@6 L1 seed 4004 (ransom): tactic/technique/Diamond mappings checked against ATT&CK v20.1; IOC recency (18 and 13 days) recomputed; keys defensible.
- intel-attack@6 L2 seed 5005 (ransom): mappings and the event-order task checked; contain-first is the in-progress encryption; keys defensible.
- intel-attack@6 L3 seed 7007 (ransom): stale counts 620 and 696 days (across the 2024 leap day) and the 40-day window recomputed; keys defensible.
- intel-feed@6 L1 seed 4004 (tlp-green): ages 7, 12, 22, 84 and 358 days recomputed from the 2025-08-11 report date; TLP:GREEN audience per TLP 2.0; tactical/operational mapping defensible (a current named campaign is operational); keys defensible.
- intel-feed@6 L2 seed 5005 (tlp-amber): ages recomputed (378 days spans one year plus 13); Pyramid of Pain order domain < artifacts < tools < TTPs matches Bianco's levels 3-6; source types defensible; keys defensible.
- intel-feed@6 L3 seed 6006 (tlp-red): shared-CDN IP correctly monitored, not blocked; WS-SAL-129 is the only host reaching an actionable indicator; TLP:RED audience correct; keys defensible. Low: "last seen 1 days" (no singular), logged as backlog L-E1.
- intel-actor@5 L1 seed 4004 (set-hnci): actor types from exhibit cues (cause claim, post-disciplinary admin, bespoke implant with no payment demand, double extortion); hypothesis option is the only testable one; keys defensible. The capability order hacktivist < organized crime is convention (already on the human list).
- intel-actor@5 L2 seed 5005 (set-inch): the insider set excludes the approved quarter-end ledger export; behaviour-based detection beats hash, IP and domain blocks (Pyramid of Pain); keys defensible.
- intel-actor@5 L3 seed 6006 (set-uicn): script kiddie (unchanged PoC with default user agent, failed on a patched host) and grievance motive defensible; keys defensible. Exhibit B (mixed zones) is not used by any L3 task: acceptable as a distractor.
- fw-rules@4 L1 seed 7007 (outage): walked every flow first-match by hand; rule 25 shadows rule 30; "move 25 below 30" keeps staff→SQL and internet RDP blocked; host-specific deny at the top is the only containment that meets all three ticket lines; keys defensible.
- fw-rules@4 L2 seed 5005 (outage): allowed-flow set (jump→SQL:22 via rule 50, which rule 25 does not cover because it is 1433-only; staff→web:443 via rule 10) and the 443 reachability set recomputed; keys defensible.
- fw-rules@4 L3 seed 6006 (outage): same checks, plus the mixed-zone log (fw-core +01:00) where no answer depends on time; keys defensible.
- fw-egress@5 L1 seed 4004 (viol-smtp-irc): each session checked against Exhibit C; violations are workstation SMTP and IRC on rule 40; the spam-bot host is the workstation sending SMTP; the DNS rationale (central logging and filtering) is standard; keys defensible.
- fw-egress@5 L2 seed 5005 (viol-smtp-smb-dns): three violations confirmed; "delete rule 40" is the only fix that keeps every permitted service (blanket port-25 deny breaks the relay); the benign set needs a session in Exhibit B (no relay or NTP session appears); keys defensible.
- fw-egress@5 L3 seed 6006 (viol-smtp-dns-irc): +01:00 fw-dc rows do not affect any answer; violation, spam-bot and benign sets defensible; keys defensible.
- fw-segment@5 L1 seed 4004 (place-db): flow verdicts, jump-host admin and micro-segmentation answers defensible. Medium: the correct-option explanation said the database tier is "reachable only from the app tier", but Exhibit B also lets Management in on 22/3389 (fixed as E-4, v6).
- fw-segment@5 L2 seed 5005 (place-db): violation set (user PC→DB 1433, DMZ→DB 1433, user PC→app RDP) and benign set (needs both Exhibit B approval and a flow in Exhibit C) recomputed; keys defensible; same E-4 explanation.
- fw-segment@5 L3 seed 7007 (place-app): internet→app 8443 is correctly a violation; the -05:00 Wi-Fi rows affect no answer; keys defensible.
- vuln-triage@4 L1 seed 4004 (kev-exposed): ordering follows the stated policy (exposure dominates); the backport false positive comes from the credentialed re-check; F-05 8.1 recomputed with the v3.1 formula; compensating control under a freeze; keys defensible.
- vuln-triage@4 L2 seed 5005 (kev-exposed): the internet-facing AV:L kernel LPE ranks above an internal CVSS 10.0 only because the written policy ranks exposure first; the prompt states that rule, so the key is defensible. A senior analyst might argue for F-01; the policy text settles it. Treatment rows defensible.
- vuln-triage@4 L3 seed 6006 (mixed-scanners): 6.5 and its distractors (7.2 with S:C, 5.1 with AV:L, 5.4 with PR:L) recomputed by hand; two backport false positives; ranking defensible.
- vuln-cvss@4 L1 seed 4004 (adv-au): advisory wording to metric values defensible (FIRST v3.1 spec definitions); Exhibit B scores 6.1, 5.2, 8.2 and 5.4 recomputed by hand; severity bands per spec; keys defensible.
- vuln-cvss@4 L2 seed 7007 (adv-lu): 8.3, 7.1 and 5.3 recomputed; exploit maturity is Temporal in v3.1; keys defensible.
- vuln-cvss@4 L3 seed 6006 (adv-nc): scope-change wording maps to S:C; mixed vector formats parsed correctly; 7.1 recomputed; keys defensible.
- vuln-cred@6 L1 seed 4004 (fp-1-loc-2): every installed-vs-fixed pair compared by hand; the one backport false positive (installed equals fixed) is correct; scan-account and why-missed answers defensible; the account name matches Exhibit B's source line; keys defensible.
- vuln-cred@6 L2 seed 5005 (fp-2-loc-2): two false positives; the local-only set (kernel, vim) excludes polkit, which is at or above its fix; agent-based scanning for roaming laptops; keys defensible.
- vuln-cred@6 L3 seed 6006 (fp-2-loc-2): Debian revision comparison traps (ubuntu2.12 > ubuntu2.5, ubuntu0.14 > ubuntu0.5) resolved numerically as dpkg does; keys defensible.
- vuln-controls@2 L1 seed 4004 (web-1): function, type and risk rows defensible. Medium-high: the detection-gap task keyed "IDS alerts on known exploit signatures" only because it was the one detective option; the generator picked any detective control, whatever the incident.
- vuln-controls@2 L2 seed 5005 (vpn-2): risk-response rows (avoid, accept with a signed exception, mitigate, transfer, two non-responses) and CT-1 compensating defensible; keys defensible.
- vuln-controls@2 L3 seed 6006 (web-2): High. The gap task for a web-plugin compromise that changed site files keyed "SIEM alert on ten failed sign-ins", which would not have noticed that activity. File integrity monitoring, the fitting control, was in Exhibit A but not offered. Fixed as E-5 (v3): the gap control is drawn from the detectors that watch the incident (GAP_DETECTORS: VPN → failed-sign-in alert or VPN log review; web → FIM or IDS; ransomware → new EDR mass-encryption alert); the prompt names the unnoticed activity; the solver checks the fit independently. Re-rendered 4004/1, 5005/2 and 6006/3 at v3.
- phish-headers@8 L1 seed 4004 (unaligned): the first hop recorded by our own MX is the trustworthy origin; DMARC fails because SPF and DKIM both pass for an unaligned domain (RFC 7489 §3.1); reset set is the one POST; recipient classes defensible; keys defensible.
- phish-headers@8 L2 seed 5005 (unaligned): gateway url-scanner fetch excluded from "clicked themselves"; the response order follows the three rules stated in the prompt; keys defensible.
- phish-headers@8 L3 seed 6006 (spf-fail): -0400 Date (08:56Z) lines up with the scanner's fetches in the UTC proxy log; own-domain spoof gives spf=fail plus dkim=none; reset set {ben.duarte, mateo.castillo}; keys defensible.
- phish-attach@5 L1 seed 4004 (tech-iso-zip): malicious set and techniques defensible; the signed finance macro is covered by its exception; blocking risky types inside containers is the best control; keys defensible.
- phish-attach@5 L2 seed 5005 (tech-smuggle-zip-iso): Medium (cross-exhibit). "Statement_Q3.html", subject "Quarterly statement", was keyed as covered by the travel agency's "HTML e-tickets" exception; the sender and content matched, but the item was not an e-ticket.
- phish-attach@5 L3 seed 6006 (tech-macro-double-smuggle): same issue, with "Budget_Template.zip" (FY budget template) keyed as covered by the "encrypted claims archives" exception. Fixed as E-6 (v6): approved attachments take names that fit their exception (claims archives, e-tickets or boarding passes); no two attachments share a name; the solver also requires the name to fit. Re-rendered 5005/2 and 6006/3 at v6.
- phish-url@6 L1 seed 4004 (tech-subdomain-redirect): registered-domain reasoning and open-redirect handling (example.com does not vouch for redirect targets) defensible; display/target mismatch is L-3 only; keys defensible.
- phish-url@6 L2 seed 5005 (tech-subdomain-combo-short): the registered domain for brand-as-subdomain is the rightmost registrable name; defang and sandbox; keys defensible. Low: "(uRL shortener ...)" from first-letter lowercasing of an acronym (fixed, v7, backlog L-E2).
- phish-url@6 L3 seed 6006 (tech-subdomain-short-puny): defanged targets parsed correctly; punycode xn-- host is not approved; benign set (SSO, CDN logo, newsletter tracking) defensible; keys defensible.
- intel-feed: "1 days" fixed (v7, backlog L-E1).
- win-ps@4 L1 seed 4004 (runkey): Word→encoded PowerShell is the first malicious process; persistence = Run key (Sysmon 13) plus backdoor admin (4720/4732), with the ticketed new starter excluded by Exhibit B; lateral = type 3 logon, 4672, then 7045; event IDs match Microsoft Learn and Sysmon docs; keys defensible.
- win-ps@4 L2 seed 5005 (task): SCCM CcmExec PowerShell excluded by Exhibit B; 4698 task plus backdoor account; proxy block is the 4104 download host confirmed by Sysmon 22 from powershell.exe; isolate before eradicating (IR-1/3/4); keys defensible.
- win-ps@4 L3 seed 6006 (task): +02:00 server times converted (7045 at 10:36:25Z is last); keys defensible.
- win-service@6 L1 seed 4004 (dir-1): unauthorized service = unsigned, in C:\Windows\Temp, 4697 after RDP logon, no change record; unquoted-path answer correct (Windows tries C:\Program.exe and so on); benign set needs a change record; keys defensible.
- win-service@6 L2 seed 5005 (dir-0): installer account taken from the 4697 subject; response order follows the four rules cited; keys defensible. Judgment: the approved BkAgent also sits under ProgramData, yet "user-writable folder" is a keyed signal for svcupd. The task's reason text says outright that a writable location can have an innocent explanation and that the three signals work together, so the key stands (human list).
- win-service@6 L3 seed 6006 (dir-0): +01:00 log; same checks; keys defensible.
- win-proc@5 L1 seed 7007 (masq): svchost.exe in AppData with explorer.exe as parent is masquerading (T1036); the pre-backup cmd under bkagent matches Exhibit B; collect the binary and hunt its hash; keys defensible.
- win-proc@5 L2 seed 5005 (dump): rundll32 comsvcs.dll MiniDump targeting the lsass PID is credential dumping (T1003.001); expected parents (svchost→services, taskhostw→svchost, services and lsass→wininit) match the snapshot and Windows norms; keys defensible.
- win-proc@5 L3 seed 6006 (dump): procdump on the w3wp PID (not LSASS) under a change is benign; the SCCM PowerShell is documented; resetting credentials cached in LSASS follows; keys defensible.
- malware-sandbox@4 L1 seed 4004 (ransomware): shadow-copy deletion, new extension and notes = ransomware; IOC set excludes the connectivity checks, the generic registry read and the sandbox IP; Run key is the persistence; the POST to the resolved C2 is the check-in; keys defensible.
- malware-sandbox@4 L2 seed 5005 (downloader): 880 KB second stage, then launch and exit = loader; hunt set excludes the sandbox VM's own lookups; isolate first; keys defensible.
- malware-sandbox@4 L3 seed 6006 (rat): 30 s beacon receiving shell commands = RAT; C2 is the repeated POST, not the connectivity check; keys defensible.
- mal-ransom@5 L1 seed 4004 (ext-locked): source client, account and benign set defensible (documented jobs with no matching rows in Exhibit A are excluded); VSS deletion blocks local restore; keys defensible. Medium (cross-exhibit): Exhibit B showed the program "enumerating mapped drive letters" a minute after it had begun renaming files on those shares.
- mal-ransom@5 L2 seed 5005 (ext-crypt): first encryption 15:10:53 (the VSS deletion is preparation); response order follows the cited rules; keys defensible. Same enumeration-order issue.
- mal-ransom@5 L3 seed 6006 (ext-enc9): -05:00 EDR times converted; keys defensible. Medium: the archive job renamed "audit_notes.docx" to "vendor_list.csv.bak" (a different file's name), and a "Nightly" job ran at 14:51 UTC, yet the benign explanation called it the nightly job. Fixed as E-7 (v6): archive renames keep the file name (no repeats); the job is "runs every few hours"; enumeration now comes before the first rename. Re-rendered 6006/3 at v6.
- mal-static@5 L1 seed 4004 (jpg-plain): magic bytes (MZ, %PDF, PK, FF D8 FF) correct; unpacked (entropy around 6.3, full imports); IOC strings exclude the DOS stub and kernel32; SHA-256 to hunt; keys defensible.
- mal-static@5 L2 seed 5005 (jpg-packed): UPX0 empty plus UPX1 entropy 7.94 plus a 4-function import table = packed; capabilities read from the run-time API list; sandbox VM for dynamic analysis; keys defensible.
- mal-static@5 L3 seed 6006 (docx-plain): base64 "UEsDBBQABgA=" decoded by hand to 50 4B 03 04 14 00 06 00 (real DOCX); keys defensible.
- siem-auth@5 L1 seed 4004 (spray-windows): one failure each on four accounts, then a success on a fifth = spraying; 4625/4624 type 10 semantics per Microsoft Learn; containment = disable the account, block the source and end its sessions; keys defensible.
- siem-auth@5 L2 seed 5005 (spray-windows): TP/FP/not-flagged classes recomputed; post-access set = the compromised account's commands after 10:24:36 only (its 08:24 chrome is before); keys defensible.
- siem-auth@5 L3 seed 6006 (bruteforce-linux): eight failures on one account = brute force; auditd -05:00 times converted (crontab at 09:46:19 local = 14:46:19Z, after the 14:45:52Z login); keys defensible. Low: the sshd-exploit distractor reason says "dozens of password failures" where there are eight (wording only; backlog).
- siem-beacon@5 L1 seed 4004 (iv-300): beacon host, interval (gaps of about 4.5-5 minutes), benign backup heartbeat and the 72 MB outbound session recomputed; keys defensible. Medium: the WS-OPS-217 option was explained as "only shows irregular CDN downloads", but that host has no rows in Exhibit A.
- siem-beacon@5 L2 seed 5005 (iv-120): 2-minute gaps recomputed (the 1-minute monitoring check-in is the decoy); isolate first; keys defensible; same wrong explanation for WS-ENG-022.
- siem-beacon@5 L3 seed 6006 (iv-60): +01:00 branch rows converted; perimeter block = the undocumented beacon destination; keys defensible; same issue for WS-FIN-114. Fixed as E-8 (v6): hosts with no sessions are explained as such.
- siem-dns@5 L1 seed 4004, L2 seed 5005, L3 seed 6006: tunneling host (long hex labels to one domain, NULL/TXT types), the documented reputation/telemetry/browser-probe decoys and the regex filter rows recomputed; the L3 count of 10 matching rows verified; keys defensible. Medium: hosts with no rows in Exhibit A (172.18.22.140 at 4004/1, 172.16.8.37 at 6006/3) were explained as making "ordinary short web names" lookups. Fixed as E-9 (v6): such hosts are explained as having no queries in Exhibit A.
- recon-nmap@6 L1 seed 4004 (with-mail): "Not shown" counts agree with the listed TCP ports on every host; database server = 1433 ms-sql-s; insecure = telnet, SNMPv1 (public), TFTP; RDP/SSH/HTTPS distractor reasons correct; filtered = state unknown (nmap.org port-states); keys defensible.
- recon-nmap@6 L2 seed 7007 (with-mail): same checks, plus the credentialed-scan step for banner versus backported fixes; keys defensible.
- recon-nmap@6 L3 seed 6006 (mixed-output): grepable Exhibit C for adm02 consistent with the CMDB; sql03 runs both SQL Server and PostgreSQL, so "database server" stays unambiguous; keys defensible.
- recon-scan@5 L1 seed 4004 (horizontal-external): 8 probes to 3389 across 8 hosts (7 dropped, 1 accepted) recounted; fixed source port with RST after SYN-ACK in Exhibit C = half-open SYN scan (nmap.org); WHOIS/CT logs passive; keys defensible.
- recon-scan@5 L2 seed 5005 (vertical-internal): 9 ports on one host recounted; internal unlisted source -> investigate and isolate (edge block reason correct); keys defensible.
- recon-scan@5 L3 seed 6006 (vertical-external): 12 probes / 12 ports recounted with IDS rows interleaved; the only accepted probe = 1433; external source -> edge block; keys defensible.
- recon-surface@5 L1 seed 4004 (takeover-cdn): dangling CNAME = NXDOMAIN target of a decommissioned site; shadow name = the only Exhibit A name absent from Exhibit B; documented SaaS CNAME expected; keys defensible. Low: source-mapping reasons read "Passive DNS history answer this" (number agreement). Fixed as L-E3 (v6): reasons now read "Use passive DNS history: …".
- recon-surface@6 L2 seed 5005 (takeover-cloud): shadow set (api, intranet-gw) recomputed; deleting the dangling CNAME is the fix (WAF, firewall and certificate reasons correct); port scan is the only active step; keys defensible.
- recon-surface@6 L3 seed 6006 (takeover-cloud, mixed date formats): shadow set (temp-upload, jenkins-old) and the three expected vendor CNAMEs recomputed; keys defensible.
- web-attacks@4 L1 seed 4004 (traversal-failed): UNION line = only 200 far above the product size range; 500/403 lines correctly not data; payload classes and the parameterized-query fix (OWASP SQLi prevention) correct; hostile sources recounted; keys defensible. Low: the sources reason always said "Scanner probes from an approved, documented source … are false positives" even when no scanner request appears in Exhibit A. Fixed as L-E4 (v5): the scanner sentence appears only when the scanner is in the log.
- web-attacks@5 L2 seed 5005 (traversal-failed): traversal 200 with exactly the custom error-page size = failed; output encoding is the XSS fix (OWASP XSS prevention); keys defensible.
- web-attacks@5 L3 seed 6006 (traversal-success, mixed +0200/+0000): offsets converted, order consistent; approved scanner listed and explained; keys defensible.
- web-remed@4 L1 seed 4004 (vendor-xss): root-cause fixes per class (OWASP cheat sheets), WAF virtual patch for the unpatchable vendor path (VM-6/7/8), first fix = highest-scoring real non-vendor finding (SSRF 8.6), cookie flags = A05 Security Misconfiguration (B-55); keys defensible.
- web-remed@4 L2 seed 5005 (vendor-xss): the only false positive = clickjacking on a JSON-only endpoint; retest then full scan for verification; keys defensible.
- web-remed@4 L3 seed 6006 (vendor-frame, URL-encoded evidence): path traversal = A01 Broken Access Control (B-55); first fix W-2 (7.5) once the WAF-blocked SQLi (W-3) and the vendor finding are set aside; keys defensible under the template's rules. Judgment call for the human list: W-3 (a 9.8 SQL injection whose probe got the WAF block page) is treated as a false positive; a stricter reading would call it unconfirmed and retest with the scanner allow-listed.
- web-idor@4 L1 seed 4004 (n-7): enumerating client walks IDs after its own invoice; IDOR; crawler expected (health check and paging options are not in Exhibit A and are explained so); server-side ownership check is the root-cause fix (OWASP IDOR prevention); keys defensible.
- web-idor@4 L2 seed 5005 (n-9): typed count recomputed: 6 foreign invoices returned 200 (2 were 404); per-session distinct-ID detection; keys defensible.
- web-idor@4 L3 seed 6006 (n-12, UTC and +0200 lines mixed): order consistent after conversion; health checks, crawler and own-list paging expected; keys defensible.

Not reviewed manually: Mixed chains (mechanical checks only). Seeds were the fixed 4004, 5005 and 6006, with 7007
where a fixed seed repeated a variant already reviewed.
