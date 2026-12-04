/**
 * Recon 3 (review 3): passive attack-surface review. Exhibit A is the passive history of the domain's names (certificate
 * transparency entries and passive DNS observations, several rows per name); a current DNS check shows what each CNAME
 * resolves to today; the asset inventory is the reference exhibit (with entries that were never published as decoys).
 *
 * Kinds, with the same title, intro, context and task list:
 *  - plain: one CNAME points at a provider resource that no longer exists (takeover risk) and one name is missing from
 *    the inventory (shadow IT, named like an inventoried host). A near-miss: a CNAME the history shows that was already
 *    removed under a change record;
 *  - benign (L2 about 10%, L3 about 17%): every flagged name is explained: the only CNAME to a dead resource was removed
 *    under a change record (the history still shows it), and every live name is in the inventory (BN-1);
 *  - gap (L3): plain, and the current check timed out for one documented vendor CNAME, so its state is unknown (AN-1).
 * The solver re-derives every key from the three exhibits.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { ORGS, distinct } from '../../engines/pools';
import { drawBaseTime, day } from '../../engines/time';
import type { Streams } from '../../rng';
import { choiceByLabel, optionByText } from '../../solverView';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, referenceExhibit, rowsTask, single } from '../helpers';

type Provider = 'cloud' | 'pages' | 'cdn';
type Kind = 'plain' | 'benign' | 'gap';
const PROVIDER: Record<Provider, string> = { cloud: 'apps.cloudhost.test', pages: 'pages-host.test', cdn: 'edge.cdnvendor.test' };
const VENDORS: { sub: string; target: string; note: string }[] = [
  { sub: 'status', target: 'status.vendorpage.test', note: 'Status page hosted by our monitoring vendor' },
  { sub: 'shop', target: 'stores.commerce-saas.test', note: 'Online store run by our e-commerce provider' },
  { sub: 'help', target: 'desk.helpdesk-saas.test', note: 'Customer help center (SaaS)' },
  { sub: 'careers', target: 'jobs.recruit-saas.test', note: 'Careers site run by our recruiting vendor' },
];
/** Inventoried and shadow hosts come from one list (the inventory, not the name, tells them apart). */
const HOSTS = ['www', 'vpn', 'mail', 'api', 'portal', 'sso', 'files', 'grafana', 'reports', 'backup-gw', 'remote', 'owa', 'webmail', 'cdn', 'assets', 'login', 'auth', 'docs', 'wiki', 'git', 'ci', 'monitor', 'support', 'partners', 'extranet', 'ftp', 'mail-gw', 'web-app', 'api-docs', 'remote-access', 'vpn-gw', 'sftp-in'];
/** Shadow names look like an inventoried host with a suffix. */
/** Hyphenated, like several inventoried names, so the shadow name has no unique shape. */
const SUFFIX = ['-old', '-dev', '-new', '-bak', '-gw', '-v2'];
const CAMPAIGN = ['promo', 'events', 'campaign', 'beta', 'launch', 'summit', 'spring-sale', 'webinar'];
const ROLES = ['Production, owned by IT', 'Production, owned by the web team', 'Production, owned by IT operations'];
const DECOYS = [['intranet', 'Internal only, not published externally'], ['hr-portal', 'Internal only, not published externally'], ['print', 'Internal only, not published externally'], ['dc01', 'Internal only, not published externally']];

interface Facts {
  level: Level; org: string; domain: string; kind: Kind; provider: Provider;
  normal: string[]; shadowBase: number; shadow: string; dangle: string; removed: string; vendors: number[]; gapVendor: number;
  net: string; base: number; goals: number[]; refFirst: boolean;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const kind: Kind = core || level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.33], ['plain', 0.5]]);
  const [org, , domain] = f.pick(ORGS);
  const nNormal = level === 1 ? 5 : level === 2 ? 9 : 11;
  // The shadow name is a short inventoried name plus a suffix, so it is not reliably the longest option.
  const shortBase = f.pick(HOSTS.filter((h) => h.length <= 4));
  const hy = f.pick(HOSTS.filter((h) => h.includes('-')));
  const normal = f.shuffle([shortBase, hy, ...f.sample(HOSTS.filter((h) => h !== shortBase && h !== hy), nNormal - 2)]);
  const shadowBase = normal.indexOf(shortBase);
  const [dangle, removed] = f.sample(CAMPAIGN, 2);
  const vendors = f.sample([0, 1, 2, 3], level === 1 ? 1 : level === 2 ? 2 : 3);
  return {
    level, org: core?.org ?? org, domain: core?.domain ?? domain, kind, provider: f.pick<Provider>(['cloud', 'pages', 'cdn']),
    normal, shadowBase, shadow: `${shortBase}${f.pick(SUFFIX.filter((x) => !HOSTS.includes(`${shortBase}${x}`)))}`, dangle, removed, vendors, gapVendor: f.int(0, vendors.length - 1),
    net: f.pick(['203.0.113', '198.51.100']), base: core?.baseTime ?? drawBaseTime(f), goals: f.sample([0, 1, 2, 3, 4, 5, 6], 5), refFirst: level >= 2 && f.chance(0.25),
  };
}

const GOALS: { label: string; src: string; why: string }[] = [
  { label: 'List every hostname that was ever named on a public TLS cert', src: 'g-ct', why: 'every publicly trusted certificate is logged with the names it covers' },
  { label: 'Find the registrant contact and name servers of the domain', src: 'g-whois', why: 'the registry holds the registrant and the delegated name servers' },
  { label: 'See which addresses a hostname resolved to last year', src: 'g-pdns', why: 'sensors record past answers for a name, with first and last seen dates' },
  { label: 'Find published documents whose metadata names internal users', src: 'g-search', why: 'search engines index public documents, and their metadata comes with them' },
  { label: 'Find subdomains that got new TLS certs in the last month', src: 'g-ct', why: 'CT entries carry issuance dates, so recent names show up within hours' },
  { label: 'Check which other names shared an address in the past', src: 'g-pdns', why: 'passive DNS can be searched by address as well as by name' },
  { label: 'Find the date the domain\u2019s lease with the registrar runs out', src: 'g-whois', why: 'the registration record carries the expiry date' },
];
const GOAL_CHOICES = [{ id: 'g-ct', text: 'Certificate transparency logs' }, { id: 'g-whois', text: 'WHOIS / registration data' }, { id: 'g-pdns', text: 'Passive DNS history' }, { id: 'g-search', text: 'Search engine queries' }];
const CLASS = [
  { id: 'c-inv', text: 'Inventoried, live and owned' },
  { id: 'c-shadow', text: 'Missing from the inventory (shadow IT)' },
  { id: 'c-dangle', text: 'Dangling CNAME: takeover risk' },
  { id: 'c-vendor', text: 'Documented third-party CNAME' },
  { id: 'c-removed', text: 'Record already removed: history only' },
];
const NEXT = {
  dns: 'Delete the CNAME record for the name at risk from our DNS zone',
  close: 'Close the takeover finding and cite the change record that removed it',
  provider: 'Ask the hosting provider to delete the unused resource behind the name',
  cert: 'Renew the TLS certificate for the hostname that the tool flagged as at risk',
  fw: 'Block the flagged hostname on the perimeter firewall, inbound and outbound',
  waf: 'Add a WAF rule for the flagged hostname in front of our web servers',
} as const;
type NextId = keyof typeof NEXT;
const AUTH = [
  { id: 'a-scan', text: 'Port scan the hostnames that resolve to our address range', active: true },
  { id: 'a-ct', text: 'Search certificate transparency logs again next week for new names', active: false },
  { id: 'a-pdns', text: 'Pull passive DNS history for every name in the discovery results', active: false },
  { id: 'a-whois', text: 'Look up the domain registration record and its name servers', active: false },
  { id: 'a-search', text: 'Query search engines for documents published under the domain', active: false },
  { id: 'a-cmdb', text: 'Review the change history of each name in the asset inventory', active: false },
];
const AUTH_WHY: Record<string, string> = {
  'a-scan': 'Correct: a port scan sends packets to the hosts, so it is active and needs written authorization and a defined scope.',
  'a-ct': 'CT logs are public third-party records; reading them does not touch our hosts.',
  'a-pdns': 'Passive DNS comes from third-party sensors and sends nothing to the hosts.',
  'a-whois': 'Registration data is held by the registry, not by our hosts.',
  'a-search': 'Search engines answer from their own index; no traffic reaches our servers.',
  'a-cmdb': 'The change history is our own internal record; reviewing it touches no host.',
};
const GAP_TEXT = {
  unknown: 'Its current state is unknown; repeat the check from an independent resolver',
  safe: 'It is safe, because the asset inventory documents this vendor-hosted name and its owner',
  dangling: 'It is dangling too, because a timed-out query means the target is gone',
  removed: 'Its record was removed, because the current check returned no answer',
  shadow: 'It is shadow IT, because the check could not confirm that anyone owns it',
  history: 'Passive DNS proves it still resolves to the vendor, so the timeout can be safely ignored',
} as const;

interface Rec { host: string; type: 'A' | 'CNAME' | 'cert'; value: string; src: 'CT log' | 'Passive DNS'; first: number; last: number; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const kind = fa.kind;
  const benign = kind === 'benign';
  const fq = (s: string) => `${s}.${fa.domain}`;
  const DAY = 86_400_000;
  const [lo, hi] = k.targets.logLines;
  const goal = level === 1 ? n.int(lo + 1, hi - 3) : level === 2 ? n.int(lo + 6, hi - 4) : n.int(lo + 10, hi - 6);
  const octs = distinct(40, () => n.int(2, 254));
  let oi = 0;
  const ip = () => `${fa.net}.${octs[oi++ % octs.length]}`;
  const hosts = [
    ...fa.normal.map((s) => ({ host: fq(s), kind: 'normal' })),
    ...(benign ? [] : [{ host: fq(fa.shadow), kind: 'shadow' }]),
    ...(benign ? [] : [{ host: fq(fa.dangle), kind: 'dangle' }]),
    { host: fq(fa.removed), kind: 'removed' },
    ...fa.vendors.map((v, i) => ({ host: fq(VENDORS[v].sub), kind: kind === 'gap' && i === fa.gapVendor ? 'gapvendor' : 'vendor' })),
  ];
  const dangleTarget = `${fa.domain.split('.')[0]}-${fa.dangle}.${PROVIDER[fa.provider]}`;
  const removedTarget = `${fa.domain.split('.')[0]}-${fa.removed}.${PROVIDER[fa.provider]}`;
  const recs: Rec[] = [];
  const targetOf = (h: { host: string; kind: string }) => (h.kind === 'dangle' ? dangleTarget : h.kind === 'removed' ? removedTarget : h.kind === 'vendor' || h.kind === 'gapvendor' ? VENDORS[fa.vendors[hosts.filter((x) => x.kind === 'vendor' || x.kind === 'gapvendor').indexOf(h)]].target : '');
  // Each name: one certificate entry and one passive DNS observation; extra observations fill the exhibit.
  const addObs = (h: { host: string; kind: string }) => {
    const first = fa.base - n.int(40, 700) * DAY;
    const last = h.kind === 'removed' ? fa.base - n.int(60, 200) * DAY : fa.base - n.int(0, 6) * DAY;
    const t = targetOf(h);
    recs.push({ host: h.host, type: t ? 'CNAME' : 'A', value: t || ip(), src: 'Passive DNS', first, last: Math.max(first + DAY, last), kind: h.kind });
  };
  for (const h of hosts) {
    if (n.chance(0.8)) { const t = fa.base - n.int(20, 600) * DAY; recs.push({ host: h.host, type: 'cert', value: 'TLS certificate issued', src: 'CT log', first: t, last: t, kind: h.kind }); }
    addObs(h);
  }
  // Filler observations go to inventoried production names only (earlier addresses), so no name stands out by volume.
  const normals = hosts.filter((h) => h.kind === 'normal');
  while (recs.length < goal) { const h = n.pick(normals); recs.push({ host: h.host, type: 'A', value: ip(), src: 'Passive DNS', first: fa.base - n.int(400, 1200) * DAY, last: fa.base - n.int(100, 399) * DAY, kind: 'normal' }); }
  recs.sort((a, b) => a.first - b.first || a.host.localeCompare(b.host));
  const date = (x: Rec, t: number) => (level === 3 && x.src === 'Passive DNS' ? new Date(t).toUTCString().slice(5, 16) : day(t));
  const A: Artifact = { id: '', kind: 'table', ordered: false,
    title: level === 3 ? 'Discovery history for the domain (CT dates ISO; passive DNS dates as day month year)' : 'Discovery history for the domain (CT and passive DNS)', source: 'Passive reconnaissance results',
    lines: table(['hostname', 'type', 'value', 'source', 'first seen', 'last seen'], recs.map((x) => [x.host, x.type, x.value, x.src, date(x, x.first), date(x, x.last)])) };

  // The current check: every CNAME the history shows, plus two production names.
  const checked = [...hosts.filter((h) => h.kind !== 'normal' && h.kind !== 'shadow'), ...n.sample(normals, 2)];
  const curOf = (h: { host: string; kind: string }) => {
    if (h.kind === 'dangle') return `CNAME ${dangleTarget}.  ->  NXDOMAIN (target does not exist)`;
    if (h.kind === 'removed') return 'NXDOMAIN (no record for the name)';
    if (h.kind === 'gapvendor') return ';; connection timed out; no servers could be reached';
    if (h.kind === 'vendor') return `CNAME ${targetOf(h)}.  ->  ${ip()}`;
    return `A ${recs.filter((x) => x.host === h.host && x.type === 'A').sort((a, b) => b.last - a.last)[0].value}`;
  };
  const shownChk = o.shuffle(checked);
  const C: Artifact = { id: '', kind: 'terminal', title: 'Current DNS check of the CNAMEs and two production names (run today)', source: 'Analyst workstation',
    lines: ['$ while read h; do printf "%-34s " "$h"; dnscheck "$h"; done < names.txt', ...shownChk.map((h) => `${h.host.padEnd(34)} ${curOf(h)}`)] };

  const chg = `CHG-${n.int(10000, 99999)}`;
  const invRows: string[][] = [
    ...fa.normal.map((s) => [fq(s), n.pick(ROLES)]),
    ...(benign ? [] : [[fq(fa.dangle), 'Campaign site, decommissioned last year']]),
    [fq(fa.removed), `Campaign site, decommissioned; DNS record removed under ${chg}`],
    ...fa.vendors.map((v) => [fq(VENDORS[v].sub), VENDORS[v].note]),
    ...n.sample(DECOYS, level === 1 ? 1 : 2).map(([s, note]) => [fq(s), note]),
  ];
  const B = referenceExhibit({ id: '', title: 'Asset inventory (external names)', source: 'CMDB export', columns: ['hostname', 'notes'], rows: o.shuffle(invRows) });
  const arts = fa.refFirst ? [A, B, C] : [A, C, B];
  arts.forEach((a, i) => { a.id = 'ABC'[i]; });
  const BI = B.id; const CI = C.id;
  const aRow = (host: string) => [recs.findIndex((x) => x.host === host && x.src === 'Passive DNS') + 3];
  const bRow = (host: string) => B.lines.flatMap((l, i) => (i >= 2 && cells(l)[0] === host ? [i + 1] : []));
  const cRow = (host: string) => C.lines.flatMap((l, i) => (l.startsWith(`${host} `) ? [i + 1] : []));
  const nOpts = level >= 2 ? 6 : 4;
  const tag = { topic: 'recon' as const };
  const tasks: Task[] = [];
  const D = fq(fa.dangle); const RM = fq(fa.removed); const SH = fq(fa.shadow); const SB = fq(fa.normal[fa.shadowBase]);
  const vendorHosts = hosts.filter((h) => h.kind === 'vendor' || h.kind === 'gapvendor').map((h) => h.host);
  const V0 = hosts.find((h) => h.kind === 'vendor')?.host ?? vendorHosts[0];
  const GV = hosts.find((h) => h.kind === 'gapvendor')?.host;
  // Kept under 20 characters: the other options are hostnames quoted verbatim, and a long sentence would stand out.
  const NONE_T = 'None of these names';
  const NONE_S = 'None of these names';

  // 1. takeover (anchor)
  const tOpts = [
    ...(benign ? [] : [{ id: 't-dangle', text: D, why: `Correct: Exhibit ${CI} shows its CNAME still points to ${dangleTarget}, which returns NXDOMAIN, and the inventory says the site was decommissioned: anyone who claims that resource at the provider serves content as ${D}.` }]),
    { id: 't-removed', text: RM, why: `The history shows a CNAME to ${removedTarget}, but Exhibit ${CI} shows the record itself is gone (removed under ${chg}), so nothing points there now.` },
    { id: 't-none', text: NONE_T, why: benign ? `Correct (BN-1): the only CNAME to a missing resource in the history, ${RM}, was removed under ${chg}; Exhibit ${CI} shows no record for it, and every other CNAME resolves.` : `Exhibit ${CI} shows ${D} still pointing at a target that returns NXDOMAIN.` },
    { id: 't-vendor', text: V0, why: 'Its CNAME target resolves and the vendor is documented in the inventory, so the resource is still claimed.' },
    { id: 't-normal', text: SB, why: 'This production A record is in the inventory and resolves to our own address.' },
    ...vendorHosts.filter((h) => h !== V0 && h !== GV).map((h, i) => ({ id: `t-v${i}`, text: h, why: `${h} is a documented vendor CNAME whose target still resolves today.` })),
    ...fa.normal.filter((_, i) => i !== fa.shadowBase).slice(0, 3).map((x, i) => ({ id: `t-n${i}`, text: fq(x), why: `${fq(x)} is a production A record listed in the inventory.` })),
  ];
  const tKey = benign ? 't-none' : 't-dangle';
  tasks.push(single({ ...tag, id: 'takeover', exhibitRefs: ['A', CI, BI], concept: 'attack-surface', rules: benign ? ['BN-1', 'BN-3'] : undefined,
    prompt: `The tool flagged possible subdomain takeovers. Which name does Exhibit ${CI} confirm is at risk today?`,
    options: o.shuffle([tOpts.find((x) => x.id === tKey)!, ...tOpts.filter((x) => x.id === 't-removed'), ...o.shuffle(tOpts.filter((x) => x.id !== tKey && x.id !== 't-removed'))].slice(0, nOpts)), correct: tKey,
    reason: benign ? `The history in Exhibit A still shows ${RM} as a CNAME to ${removedTarget}, but the current check finds no record for the name and the inventory cites ${chg}. Nothing points at a missing resource today, so the flag is a false positive from old history.`
      : `A CNAME to a third-party resource that returns NXDOMAIN is dangling: anyone who registers ${dangleTarget} at the provider would serve content as ${D}. ${RM} looks similar in the history, but its record is already gone.`,
    takeaway: 'Takeover risk needs a live CNAME to a missing resource today; history alone is not enough.',
    hints: [`Which CNAMEs in Exhibit ${CI} point at a target that does not exist?`, `Check what Exhibit ${BI} says about that name.`],
    evidence: benign ? [ev('A', aRow(RM)), ev(CI, cRow(RM)), ev(BI, bRow(RM))] : [ev('A', aRow(D)), ev(CI, [...cRow(D), ...cRow(RM)]), ev(BI, bRow(D))], plausible: ['t-removed'] }, o));

  // 2. gap (L3 anchor 2)
  if (GV) {
    const gWhy: Record<keyof typeof GAP_TEXT, string> = {
      unknown: `Correct (AN-1, AN-2): the query for ${GV} timed out, so the check says nothing about its target today; the inventory and history cannot stand in for a current answer.`,
      safe: 'Violates AN-1: the inventory says what the name is for, not whether its target still exists today.',
      dangling: 'Violates AN-1: a timeout is no answer at all; NXDOMAIN would be an answer.',
      removed: 'Violates AN-1: a removed record answers NXDOMAIN for the name; a timeout is no answer.',
      shadow: 'The inventory lists the name with its vendor, so it is documented, whatever the check returned.',
      history: 'Passive DNS shows past resolutions; it cannot show what the name resolves to today.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['A', CI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `One query in Exhibit ${CI} timed out. What can be concluded about that name?`,
      options: o.shuffle((Object.keys(GAP_TEXT) as (keyof typeof GAP_TEXT)[]).map((id) => ({ id: `g-${id}`, text: GAP_TEXT[id], why: gWhy[id] }))), correct: 'g-unknown',
      reason: `The check for ${GV} returned no answer. Until an independent resolver answers, whether its target still exists is unknown: a gap, not evidence of either state.`,
      takeaway: 'A timed-out check is a gap: repeat it from an independent source before concluding.',
      hints: [`Find the line in Exhibit ${CI} without an answer.`, 'What would a removed record or a dead target return instead?'],
      evidence: [ev('A', aRow(GV)), ev(CI, cRow(GV))], plausible: ['g-safe', 'g-history'] }, o));
  }

  // 3. shadow IT
  const sOpts = [
    ...(benign ? [] : [{ id: 's-shadow', text: SH, why: `Correct: ${SH} resolves to our address range, but Exhibit ${BI} has no entry for it (only ${SB}): shadow IT that nobody may be patching.` }]),
    { id: 's-none', text: NONE_S, why: benign ? `Correct (BN-1): every name with a live record in Exhibit A has an entry in Exhibit ${BI}.` : `${SH} resolves but has no entry in Exhibit ${BI}.` },
    { id: 's-base', text: SB, why: `${SB} is listed in the inventory as production.` },
    // Other distractors are drawn from every inventoried name, so the near-match key is not reliably the longest.
    ...o.shuffle([
      { id: 's-removed', text: RM, why: `${RM} is listed in the inventory, with the change record that removed it.` },
      ...(benign ? [] : [{ id: 's-dangle', text: D, why: `${D} is listed in the inventory as a decommissioned campaign site.` }]),
      ...vendorHosts.map((h, i) => ({ id: `s-v${i}`, text: h, why: `${h} is listed in the inventory as vendor-hosted.` })),
      ...fa.normal.filter((_, i) => i !== fa.shadowBase).map((x) => ({ id: `s-n-${x}`, text: fq(x), why: `${fq(x)} is listed as production in the inventory.` })),
    ]),
  ];
  const sKey = benign ? 's-none' : 's-shadow';
  tasks.push(single({ ...tag, id: 'shadow', exhibitRefs: ['A', BI], concept: 'attack-surface', rules: benign ? ['BN-1'] : undefined,
    prompt: `Compare the live names in Exhibit A with Exhibit ${BI}. Which name, if any, is missing from the inventory?`,
    options: o.shuffle([sOpts.find((x) => x.id === sKey)!, ...sOpts.filter((x) => x.id === 's-base'), ...sOpts.filter((x) => x.id !== sKey && x.text.split('.')[0].includes('-')).slice(0, 1), ...o.shuffle(sOpts.filter((x) => x.id !== sKey && x.id !== 's-base'))].filter((x, i, a) => a.indexOf(x) === i).slice(0, nOpts)), correct: sKey,
    reason: benign ? `Every live name in the history has an inventory entry; the decoy entries in Exhibit ${BI} are internal names that were never published.` : `${SH} is close to the inventoried ${SB}, but the inventory lists names exactly; a near match is not an entry. Discovery minus inventory is shadow IT.`,
    takeaway: 'Discovery minus inventory = shadow IT; match names exactly.',
    hints: [`Tick off every Exhibit A hostname that appears in Exhibit ${BI}.`, 'Look closely at names that differ by a suffix.'],
    evidence: benign ? [ev('A', aRow(SB)), ev(BI, bRow(SB))] : [ev('A', aRow(SH)), ev(BI, bRow(SB))], plausible: [benign ? 's-removed' : 's-base'] }, o));

  // 4. next step
  const nKey: NextId = benign ? 'close' : 'dns';
  const NW: Record<NextId, string> = {
    dns: benign ? `No record is left to delete: Exhibit ${CI} finds none for ${RM}.` : `Correct: without the record nobody can serve content under ${D}, whoever claims the provider name.`,
    close: benign ? `Correct (BN-1): ${chg} removed the record and the current check confirms it; close with that evidence recorded.` : `${chg} covers ${RM} only; ${D} still has a live CNAME to a missing resource.`,
    provider: 'The resource is already gone at the provider; that is what makes the name claimable by anyone.',
    cert: 'A certificate does not stop someone claiming the provider resource.',
    fw: 'A takeover site is served by the provider, outside our firewall, so a block here changes nothing.',
    waf: 'Our WAF does not sit in front of a third-party provider resource.',
  };
  const nIds = [nKey, ...(['dns', 'close', 'provider', 'cert', 'fw', 'waf'] as NextId[]).filter((x) => x !== nKey)].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'next', exhibitRefs: [CI, BI], concept: benign ? 'false-positive-triage' : 'attack-surface', rules: benign ? ['BN-1', 'BN-3'] : undefined,
    prompt: 'What is the right next step for the takeover finding?',
    options: o.shuffle(nIds.map((id) => ({ id: `n-${id}`, text: NEXT[id], why: NW[id] }))), correct: `n-${nKey}`,
    reason: benign ? `The flagged name's record was removed under ${chg}, and Exhibit ${CI} confirms no record exists, so the finding is closed with that evidence.` : `The risk exists because our zone still points ${D} at a resource we no longer own. Removing the record closes it; controls on our own network do not apply.`,
    takeaway: 'Remove DNS records when you decommission what they point to; close findings with the evidence.',
    hints: [`Does the record still exist today (Exhibit ${CI})?`, `Is there a change record in Exhibit ${BI}?`],
    evidence: benign ? [ev(CI, cRow(RM)), ev(BI, bRow(RM))] : [ev(CI, cRow(D)), ev(BI, bRow(D))], plausible: [benign ? 'n-dns' : 'n-provider'] }, o));

  // 5. classify names (dropdown; more rows than distinct answers)
  const clOf = (kd: string) => (kd === 'dangle' ? 'c-dangle' : kd === 'shadow' ? 'c-shadow' : kd === 'removed' ? 'c-removed' : kd === 'vendor' ? 'c-vendor' : 'c-inv');
  const clWhy = (h: { host: string; kind: string }) => ({
    dangle: 'Live CNAME to a target that returns NXDOMAIN, and the site is decommissioned.',
    shadow: `Resolves to our range, but only ${SB} is in the inventory.`,
    removed: `The history shows a CNAME, but the record is gone (${chg}).`,
    vendor: `CNAME from ${h.host} to a vendor that the inventory documents, and the target resolves.`,
    normal: `${h.host} is an A record to our range, listed as production in the inventory.`,
  } as Record<string, string>)[h.kind];
  const clHosts = [
    ...hosts.filter((h) => h.kind !== 'normal' && h.kind !== 'gapvendor'),
    ...n.sample(normals, 6),
  ].slice(0, level === 1 ? 5 : 6);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'class', exhibitRefs: ['A', CI, BI], concept: 'attack-surface',
    prompt: `Classify each name using the history, the current check and Exhibit ${BI}.`, choices: CLASS,
    rows: o.shuffle(clHosts).map((h, i) => ({ id: `row-${i}`, label: h.host, correct: clOf(h.kind), why: clWhy(h) })),
    reason: 'Each name needs two answers: does the inventory list it, and what does its record point at today? Only a live record to a missing resource is a takeover risk, and only an unlisted live name is shadow IT.',
    takeaway: 'Inventory status and current DNS state together decide each name.',
    hints: [`Look each name up in Exhibit ${BI}.`, `For CNAMEs, check the answer in Exhibit ${CI}.`],
    evidence: [ev('A', clHosts.map((h) => aRow(h.host)[0])), ev(BI, clHosts.flatMap((h) => bRow(h.host)))], plausible: ['c-removed'] }, o));

  // 6. passive sources (dropdown; more rows than distinct answers)
  const goals = fa.goals.map((i) => GOALS[i]).slice(0, level === 1 ? 4 : 5);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'sources', exhibitRefs: ['A'], concept: 'active-passive', prompt: 'Choose the passive source that best answers each question.', choices: GOAL_CHOICES,
    rows: goals.map((g, i) => ({ id: `q-${i}`, label: g.label, correct: g.src, why: `Use ${GOAL_CHOICES.find((c) => c.id === g.src)!.text.replace(/^[A-Z](?=[a-z])/, (c) => c.toLowerCase())}: ${g.why}.` })),
    reason: 'Each passive source answers a different question without touching the target: CT logs for hostnames with certificates, WHOIS for registration, passive DNS for history, search engines for published content.',
    takeaway: 'Pick the passive source that holds the data you need.',
    hints: ['Which source logs every public certificate?', 'Which source records past DNS answers?'],
    evidence: [ev('A', aRow(SB))], plausible: ['g-pdns'] }, o));

  // 7. active step needing authorization
  tasks.push(single({ ...tag, id: 'authorize', exhibitRefs: ['A'], concept: 'active-passive', prompt: 'Which next step is active reconnaissance that needs written authorization first?',
    options: o.shuffle([AUTH[0], ...o.shuffle(AUTH.slice(1))].slice(0, nOpts).map((x) => ({ id: x.id, text: x.text, why: AUTH_WHY[x.id] }))), correct: 'a-scan',
    reason: 'Everything in Exhibit A came from third-party data. Scanning the hosts sends traffic to them, which is active and needs authorization and a defined scope, even for your own organization’s names.',
    takeaway: 'Active steps need authorization and scope; passive ones do not touch the target.',
    hints: ['Which option sends traffic to the hosts?', 'Third-party and internal records are passive.'],
    evidence: [ev('A', aRow(SB))], plausible: ['a-pdns'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'recon-surface', title: ph.pick(['External attack surface review', 'What can the internet see?', 'Subdomain discovery findings', 'Passive reconnaissance of our own domain']),
    intro: ph.pick(['An attack surface tool flagged possible subdomain takeovers and new hostnames for review.', 'Before a penetration test, you mapped the external footprint using passive sources and flagged names for review.', 'A bug bounty triager asked whether any of the domain’s names can be taken over, and whether any are unowned.']),
    context: ph.pick([`${fa.org} outsources several customer-facing sites to SaaS vendors and runs campaigns on short-lived cloud sites. Exhibit ${BI} is the authoritative inventory of external names.`, `${fa.org} keeps external names in a CMDB that is updated by change requests (Exhibit ${BI}, authoritative).`]),
    variant: `${fa.provider}-${kind}`, artifacts: arts, tasks,
    walkthrough: [
      { text: `Compare each hostname in Exhibit A with the inventory in Exhibit ${BI}, then check the CNAMEs in Exhibit ${CI}.` },
      benign ? { text: `${RM} was a CNAME to ${removedTarget}, but the record is gone (${chg}): history only, nothing to take over.`, evidenceRefs: [ev(CI, cRow(RM))] }
        : { text: `${D} is a live CNAME to an NXDOMAIN target: takeover risk; remove the record.`, evidenceRefs: [ev(CI, cRow(D))] },
      benign ? { text: 'Every live name is in the inventory: no shadow IT. Close the findings with the evidence (BN-1).' } : { text: `Shadow IT: ${SH} (only ${SB} is inventoried).`, evidenceRefs: [ev('A', aRow(SH))] },
      ...(GV ? [{ text: `The check for ${GV} timed out: its state today is unknown until re-checked (AN-1).` }] : []),
      { text: 'Common traps: treating old history as a live record, near-match names, and treating a scan as passive.' },
    ],
    meta: { falsePositives: Math.min(k.falsePositives[1], Math.max(k.falsePositives[0], level === 1 ? 1 : 2)), mixedFormat: level === 3,
      outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : GV ? 'gap' : undefined,
      verdict: benign ? `The flagged takeover, ${RM}, was already removed under ${chg}, and every live name is in the inventory.` : undefined },
    fingerprint: [`recon-surface:${kind}`, fa.domain, D, SH],
  };
}

function solve(seg: SolverView): SolverResult {
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('first seen'));
  const B = seg.artifacts.find((a) => cells(a.lines[0] ?? '').join() === 'hostname,notes');
  const C = seg.artifacts.find((a) => a.lines[0]?.startsWith('$ '));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  const rows = A.lines.slice(2).map(cells).map((c) => ({ host: c[0], type: c[1], value: c[2] }));
  const invRows = B.lines.slice(2).map(cells).filter((c) => c.length >= 2);
  if (!invRows.length) return { keys, problems: [`Exhibit ${B.id} has no rows`] };
  const inv = new Map(invRows.map((c) => [c[0], c[1]]));
  const cur = new Map(C.lines.slice(1).map((l) => { const m = /^(\S+)\s+(.*)$/.exec(l); return [m?.[1] ?? '', m?.[2] ?? '']; }));
  const state = (h: string) => { const s = cur.get(h); if (s === undefined) return 'unchecked'; if (/^CNAME .* NXDOMAIN/.test(s)) return 'dangling'; if (/^NXDOMAIN/.test(s)) return 'gone'; if (/timed out/.test(s)) return 'timeout'; return 'live'; };
  const names = [...new Set(rows.map((x) => x.host))];
  const dangling = names.filter((h) => state(h) === 'dangling');
  const shadow = names.filter((h) => !inv.has(h) && rows.some((x) => x.host === h && x.type === 'A'));
  if (dangling.length > 1 || shadow.length > 1) problems.push('expected at most one dangling name and one shadow name');
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const byText = (id: string, text: string) => { const task = t(id); if (!task) return; const op = optionByText(task, text); if (op) keys[id] = { ids: [op] }; else problems.push(`${id}: no option "${text}"`); };
  const byPrefix = (id: string, re: RegExp) => { const task = t(id); if (!task) return; const hit = task.options.filter((x) => re.test(x.text)); if (hit.length === 1) keys[id] = { ids: [hit[0].id] }; else problems.push(`${id}: ${hit.length} options match`); };
  if (dangling.length) byText('takeover', dangling[0]); else byPrefix('takeover', /^None of/);
  if (shadow.length) byText('shadow', shadow[0]); else byPrefix('shadow', /^None of/);
  // A live CNAME to a missing resource is removed from our zone; with none, the finding is closed on the change record.
  byText('next', dangling.length ? NEXT.dns : NEXT.close);
  const cls = t('class');
  if (cls) keys.class = { rows: Object.fromEntries((cls.rows ?? []).map((row) => {
    const h = row.label; const st = state(h);
    const isCname = rows.some((x) => x.host === h && x.type === 'CNAME');
    const c = st === 'dangling' ? 'c-dangle' : !inv.has(h) ? 'c-shadow' : st === 'gone' ? 'c-removed' : isCname ? 'c-vendor' : 'c-inv';
    return [row.id, choiceByLabel(cls, CLASS.find((x) => x.id === c)!.text) ?? '?'];
  })) };
  const so = t('sources');
  // Which data each question needs: certificates -> CT logs, registration -> WHOIS, past resolutions -> passive DNS,
  // indexed public documents -> search engines.
  if (so) keys.sources = { rows: Object.fromEntries((so.rows ?? []).map((row) => [row.id, choiceByLabel(so, /\bcerts?\b/.test(row.label) ? 'Certificate transparency logs' : /registr/.test(row.label) ? 'WHOIS / registration data' : /resolved to|shared an address/.test(row.label) ? 'Passive DNS history' : 'Search engine queries') ?? '?'])) };
  // Only a step that sends traffic to the hosts is active.
  byPrefix('authorize', /^port scan\b/i);
  if (t('gap')) { if (names.some((h) => state(h) === 'timeout')) byText('gap', GAP_TEXT.unknown); else problems.push('gap: no timed-out check'); }
  return { keys, problems };
}

export const surface: PbqTemplate<Facts> = {
  id: 'recon-surface', version: 8, topic: 'recon', domain: 'Security Operations', name: 'Passive attack-surface review: takeover, shadow IT or history only',
  concepts: ['attack-surface', 'false-positive-triage', 'active-passive', 'collection-gap'],
  variants: ['cloud-plain', 'pages-plain', 'cdn-plain', 'cloud-benign', 'pages-benign', 'cdn-benign', 'cloud-gap', 'pages-gap', 'cdn-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
