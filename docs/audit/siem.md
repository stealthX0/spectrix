# PBQ audit: topic siem

Templates: `siem-auth` (shared/pbq/templates/siem/authAttack.ts), `siem-beacon` (beacon.ts), `siem-dns` (dnsTunnel.ts).
Reviewed with `scripts/pbq-review.ts` (50 seeds × 3 levels, every distinct wording) and full PBQs at each level and
variant (e.g. siem-auth 7/2, 11/3; siem-beacon 4/3; siem-dns 5/3). Automated audit with the stricter checker from
`claude/kind-franklin-xc09kf` (giveaway options that start with a value, answers named in exhibit titles):
`npx tsx scripts/pbq-audit.ts --template siem-auth,siem-beacon,siem-dns --seeds 100 --no-write` → 0 findings.

## Ambiguity findings

| ID | Template / task | Severity | Finding | Fix | Status |
|---|---|---|---|---|---|
| SIEM-A1 | siem-auth / src | medium | Distractor `decoyIp` appeared in no exhibit, so it could be ruled out without analysis. | The decoy is now a real external sign-in in Exhibit A: one successful key/RDP logon by a remote staff member with no failures, so "external" on its own does not decide the answer. | fixed |
| SIEM-A2 | siem-auth / src | medium | With no false-positive source (L1), the fallback distractor `normals[2].ip` could be missing from Exhibit A. | The fallback is now `normals[1]`, which always appears. | fixed |
| SIEM-A3 | siem-auth / class | medium | The "False positive" vs "Normal" labels relied on an unstated alert rule. | The prompt states the rule (it flags every source with at least one failure). The choice is relabelled "Not flagged: no failures". | fixed |
| SIEM-A4 | siem-auth / post | medium | Every attacker row was a discovery command and every other row a business app, so a candidate could choose by command wording without correlating account and time. | At L2+ a clean account runs a routine admin-looking command (`ipconfig /all`, `whoami`, `sudo systemctl restart nginx`, `id`), and its explanation says why it is not the attacker. | fixed |
| SIEM-A5 | siem-auth / next | medium | "Disable the account and block the IP" did not end the attacker's session, which the prompt says is still active. A skeptic could argue that this option does not contain the active session. | The key option now reads "...; end its sessions". The distractors were lengthened so the key is not the longest option. | fixed |
| SIEM-A6 | siem-auth / time | low | At L1/L2 one distractor was a time that appears in no exhibit (the success minus one hour), so it could be ruled out without analysis. | Replaced by the attacker's last refused attempt. | fixed |
| SIEM-A7 | siem-auth / acct | medium | The brute-force distractor explanation said `normals[1]` "only appears in internal logons", which became false once that user also had the external decoy logon. | The explanations now say these accounts have no failures and no logon from the attacking source. | fixed |
| SIEM-A8 | siem-auth / post | low | The explanation called other users' rows "routine activity" without giving a reason. | It now says the account is not compromised and has no logon from the attacking source. | fixed |
| SIEM-A9 | siem-beacon / host | medium | The key option names the hostname, but the evidence only pointed at flow rows (IPs). | The evidence now includes the Exhibit B inventory line that maps the IP to the host. | fixed |
| SIEM-A10 | siem-beacon / benign | medium | The key options start with the source IP, but the evidence only pointed at Exhibit B server lines. | The evidence now includes the periodic flow rows in Exhibit A. | fixed |
| SIEM-A11 | siem-beacon / respond | low | The prompt "What should happen first?" gave no context. | It now reads "The implant on HOST is still checking in. What should happen first?" | fixed |
| SIEM-A12 | siem-beacon / block | low | "An internal monitoring server cannot be blocked at the perimeter" was technically wrong. | It now says the server's traffic stays inside the network, so a perimeter block would do nothing. | fixed |
| SIEM-A13 | siem-beacon / benign | low | The CDN option is documented in Exhibit B but is not periodic. A reader could take it for "documented, expected" activity. | Kept: the option text says "in bursts" and the prompt asks for periodic flows. Noted for human review. | open |
| SIEM-A14 | siem-dns / host | medium | The key names the hostname, but the evidence only had query rows. | Added the Exhibit B inventory line. | fixed |
| SIEM-A15 | siem-dns / domain | medium | The web-name distractor (`fa.web`) was not always in the log. | The first ordinary lookup in the log is now that name. | fixed |
| SIEM-A16 | siem-dns / host | low | The explanation for clean hosts said they resolve "documented" web names, but Exhibit B documents no web names. | It now reads "no lookups with long encoded labels; its queries are ordinary short web names". | fixed |
| SIEM-A17 | siem-dns / regex | low | "Letters only ... most suspect queries are missed" overstated the effect. | It now says "suspect queries are missed". | fixed |
| SIEM-A18 | siem-dns / signals | low | "All DNS uses port 53" is wrong (DNS over TLS uses 853, DNS over HTTPS uses 443). | It now says "Ordinary DNS lookups use port 53 too". | fixed |

Totals: high 0; medium 10 (fixed 10); low 8 (fixed 7, open 1).

## Consistency and realism fixes

The first audit run (60 seeds) reported:
- solver exceptions in siem-auth, siem-beacon and siem-dns: the solvers read `act-…`/`r-…` ids that are now opaque. Fixed: see Solver changes.
- `siem-beacon host` / `siem-dns host`: the key hostname was not on any evidence line. Fixed (SIEM-A9, A14).
- `siem-beacon benign`: the key IP was not on any evidence line. Fixed (SIEM-A10).
- `siem-auth src` and `siem-dns domain`: an option appeared in no exhibit. Fixed (SIEM-A1, A15).

Realism changes beyond the checker:
- Linux sprays now log `Failed password for invalid user X` for generic names that have no local account (admin, ubuntu, oracle, test, backup). The exhibit is retitled "sshd entries from /var/log/auth.log", because it is a filtered view: the preceding `Invalid user X from …` and pam lines are not shown.
- Windows noise logons no longer use Logon_Type 2 (interactive) with a remote source address. Noise now uses types 3 and 10.
- DNS hex labels no longer always start with "a": a leading digit is replaced by a random letter from the label's own alphabet.

## Solver changes

All solvers read only the `SolverView`. They find options by text (`optionByText`, `choiceByLabel`, or an exact-text predicate that must match exactly one option) and never use option or row ids.
- **siem-auth**: parses auth.log or the 4624/4625 table, including `invalid user`. The attacker is the external source with 3 or more failures and a later success. The technique is chosen by the account count per source and matched against the option wording. `next`: each option is read with `classifyAction`, and the result of `bestContainment` picks the option. `class` maps through `choiceByLabel` to the template's choice labels. `post` keeps the compromised account's rows at or after the success, after normalizing time zones.
- **siem-beacon**: groups flows; the beacon is the undocumented destination with regular gaps. `interval` picks the option whose text is the `IV_TEXT` label nearest the median gap. `signal` uses the wording of the measured property. `respond` uses `classifyAction` and `bestContainment`. `exfil` and `benign` parse the option text against the flows.
- **siem-dns**: the tunnel domain is the group of undocumented names with unique labels of 30 or more characters. `domain` is the option that every tunnel name ends in and that is not documented. `control` is the option that sinkholes that domain (template-local `CONTROL_TEXT` wording). `regex` tests every option against the query column. `respond` uses `classifyAction` and `bestContainment`.

## Content review

| Item | Where used | Confidence | Check against | Action |
|---|---|---|---|---|
| Windows Security 4624 / 4625 | siem-auth Exhibit A | certain | Microsoft docs | keep |
| Logon types 2, 3, 10 | siem-auth | certain (meanings) | Microsoft docs | keep; type 2 removed from remote-source rows |
| 4625 Logon_Type for failed RDP when NLA is on (often 3, not 10) | siem-auth Windows attacker rows show 10 | unsure | Microsoft docs, RDP/NLA logging | To verify; no task depends on it |
| 4769 as the Kerberoasting signal | siem-auth tech explanation | certain | Microsoft docs, MITRE T1558.003 | keep |
| Pass-the-hash shows as successful network logons without failures | siem-auth tech explanation | likely | MITRE T1550.002 | keep |
| sshd `Accepted/Failed password|publickey for [invalid user] X from IP port N ssh2` | siem-auth | certain | OpenSSH logs | keep |
| Discovery commands (whoami /all, net group "Domain Admins" /domain, nltest /dclist:, net user /domain, quser) | siem-auth Exhibit B | likely (nltest with an empty domain) | Microsoft docs | keep |
| Spray vs brute force definitions | siem-auth | certain | MITRE T1110.003 / T1110.001 | keep; softened the lockout claim |
| NTP UDP 123, 76-byte packets (48-byte payload + UDP + IPv4 headers), poll 1024 s | siem-beacon | likely | RFC 5905, ntpd docs | keep |
| Backup agent on TCP 9102 (Bacula file daemon port) | siem-beacon, recon-scan | likely | Bacula docs | keep; the label is generic |
| Beacon jitter, exfiltration direction (bytes_out) | siem-beacon | certain (concepts) | CompTIA 1.2 | keep; "Many implants add jitter" |
| Tunneling record types TXT, NULL, CNAME | siem-dns | likely | iodine / dnscat2 docs | keep; wording softened |
| Browser start-up probes of random single labels returning NXDOMAIN | siem-dns Exhibit B | likely | Chromium docs (intranet redirect detector) | keep |
| AV file reputation via DNS lookups of hashes | siem-dns | likely | vendor docs | keep; labelled as a generic service |
| Sinkhole plus egress DNS only from the resolvers | siem-dns control | certain | NIST / CISA guidance | keep |
| IR rule ids IR-1, 3, 4, 5 (contain before eradicate, keep volatile evidence) | siem-* respond/next | certain (rule table) | docs/pbq-rules.md, NIST SP 800-61 | keep |

## Wording, absolute statements and terminology

- "stays under lockout thresholds" → "tends to stay under account-lockout thresholds".
- "Malware adds jitter" → "Many implants add jitter".
- "names never repeat" → "names do not repeat and the resolver cannot answer from its cache".
- "tunnels prefer them" → "many tunneling tools use them".
- "All DNS uses port 53" → "Ordinary DNS lookups use port 53 too".
- "never crosses the perimeter" → "stays inside the network".
- Containment wording follows the IR phase "Containment, eradication, and recovery". The siem-auth key is labelled "Correct (containment)".

## Added tasks

None. Every template already builds more tasks than L3 shows (6). The existing tasks already cover the common PBQ types: selecting evidence lines (post), classifying sources (class), and choosing a control (dns control).

## To verify

1. Logon_Type recorded in 4625 events for failed RDP logons with Network Level Authentication enabled (3 or 10).
2. `nltest /dclist:` with an empty domain name works as shown.
3. NTP default maximum poll interval of 1024 s and the 76-byte IPv4 packet size.
4. Bacula File Daemon default port 9102.
5. iodine's default record type (NULL) and the record types dnscat2 supports.
6. Chromium's random-hostname start-up probes (length 7–15, NXDOMAIN expected).

## Proposed shared changes

- `shared/pbq/engines/log.ts` `sshLine`: add an optional "invalid user" flag, and optionally emit the preceding `Invalid user X from IP port N` line, so templates do not have to prefix the user name. The template currently passes `invalid user X` as the user.
- `shared/pbq/rules/ir.ts` `ACTION_WORDING`: allow `^disable \S+ and block` to be followed by ", end its sessions" (it already matches). No change is needed; this is listed only so a future wording test includes the siem-auth key text.

## Version bumps

- siem-auth: 3 → 4
- siem-beacon: 3 → 4
- siem-dns: 3 → 4

(both in the templates and in shared/pbq/manifest.ts)

## Objective coverage notes

Exercised:
- 1.2 Network-related: Beaconing; Data exfiltration; Unexpected outbound communication; Bandwidth consumption (exfil bytes).
- 1.2 Host/application-related: Unauthorized privileges (discovery after compromise); Abnormal account activity.
- 1.3 Log analysis/correlation (SIEM); Pattern recognition; Command and control; Interpreting suspicious commands; Regular expressions; DNS reputation; Shell-style analysis (terminal task: grep, wc -l).
- 1.1 Log ingestion: Time synchronization (mixed time zones at L3).
- 3.x Containment (first action) through the IR rule table.

Gaps that would suit a PBQ:
- 1.2 Irregular peer-to-peer communication (east-west SMB/RDP between workstations).
- 1.3 User behavior analysis: impossible travel. Could fit siem-auth with geo-IP columns.
- 1.3 SOAR: ordering playbook steps for a brute-force alert.
