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

Reviewed (11 PBQs, 52 tasks). This is far short of the ~100 the brief asked for: the budget went to Phases A to C as
the brief prioritised. Every option of every task was judged:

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

Not reviewed manually in either audit (mechanical checks only): the remaining L1/L3 levels and variants of intel-feed,
intel-actor, fw-egress, vuln-triage, vuln-controls, vuln-cred, phish-url, the other Windows, malware, SIEM and web-app
templates, and Mixed chains at L3.
