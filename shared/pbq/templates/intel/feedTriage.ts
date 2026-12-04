/**
 * Threat intel 2: working with an IOC feed (review 3). Apply the feed policy (confidence, age, shared infrastructure,
 * the business allow-list) to decide what to block and what to watch, find the workstation that contacted an
 * actionable indicator, decide who may receive the TLP-marked report, and classify intelligence types and sources.
 *
 * Exhibit A is the feed extract; Exhibit B the proxy log (merged with DNS at L3); Exhibit C the feed policy and the
 * report's TLP marking; the reference is the intel team's register: the business allow-list (a partner domain that
 * the feed lists), the analysis sandbox that contacts feed indicators by design (and a retired one as a decoy), and
 * the sharing contacts.
 * Kinds:
 *  - plain: a workstation reached an actionable indicator (the sandbox did too, by design).
 *  - benign (L2 10%, L3 17%): only the approved sandbox reached it; workstations reached only stale, shared or
 *    allow-listed indicators (BN-1).
 *  - gap (L3 30%): proxy forwarding stopped for a while; a workstation resolved the actionable domain inside that
 *    window, so whether it connected cannot be told from these logs (AN-1); the firewall log fills it (AN-2).
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, distinct, fakeHash } from '../../engines/pools';
import { day, drawBaseTime, iso, syslog, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { choiceByLabel } from '../../solverView';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Kind = 'plain' | 'benign' | 'gap';
type Decoy = 'stale' | 'shared' | 'lowconf';
type Tlp = 'RED' | 'AMBER+STRICT' | 'AMBER' | 'GREEN';
const TLPS: Tlp[] = ['RED', 'AMBER+STRICT', 'AMBER', 'GREEN'];
const PYRAMID = ['Hash values', 'IP addresses', 'Domain names', 'Network and host artifacts', 'Tools', 'TTPs'];
const INTEL_TYPES = [
  { label: 'A yearly report on ransomware trends in your sector for the board', kind: 't-strat' },
  { label: 'A briefing on a campaign’s lures, timing and targeted teams', kind: 't-oper' },
  { label: 'A list of C2 addresses and file hashes for the firewall and EDR', kind: 't-tact' },
  { label: 'An assessment of which nation-state groups target your industry and why', kind: 't-strat' },
  { label: 'Snort and YARA rules for a new loader', kind: 't-tact' },
  { label: 'A warning that a named group is running a phishing campaign against hospitals this month', kind: 't-oper' },
];
const SOURCES = [
  { label: 'A members-only alert from your industry’s sharing and analysis center', kind: 'src-isac' },
  { label: 'A paid vendor feed with analyst notes', kind: 'src-comm' },
  { label: 'Indicators taken from your own incident tickets', kind: 'src-int' },
  { label: 'A security researcher’s public blog post', kind: 'src-osint' },
  { label: 'A government CERT advisory posted on its website', kind: 'src-osint' },
];
/** Sharing contacts in the register, with the narrowest TLP 2.0 label that allows each. */
type Party = 'named' | 'staff' | 'client' | 'isac' | 'blog' | 'press';
const PARTY_MIN: Record<Party, number> = { named: 0, staff: 1, client: 2, isac: 3, blog: 4, press: 4 };

interface Ind { value: string; type: string; conf: 'High' | 'Medium' | 'Low'; age: number; tag: string; role: 'action' | 'allow' | Decoy | 'other' }
interface Facts {
  kind: Kind; inds: Ind[]; hosts: string[]; hit: number; sharedHosts: number[]; allowHost: number; staleHost: number; lowHost: number; gapHost: number;
  tlp: Tlp; base: number; level: Level; org: string; client: string; ciso: string; feed: string; partner: string;
  pyr: number[]; types: number[]; srcs: number[];
}

const HOST_NONE = 'None of them: only the analysis sandbox SBX-01 reached it';
const HOST_GAP = 'Cannot tell: proxy01 forwarding was down when it was resolved';
const GAP = {
  fw: 'Check the edge firewall’s log for the same forty minutes',
  clean: 'Report the host as clean, since no proxy line shows a connection',
  owned: 'Report the host as compromised, since resolving it proves a visit',
  close: 'Block the domain at the proxy and close the alert as handled',
  wipe: 'Reimage the host now, before anyone looks at other evidence',
  ask: 'Ask the user whether they remember visiting the domain that day',
} as const;

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const decoys = f.sample<Decoy>(['stale', 'shared', 'lowconf'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1])));
  const doms = f.sample(EXT_DOMAINS.filter((d) => d !== core?.c2Domain), 16);
  const ips = distinct(8, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`);
  const partner = f.pick(['payroll-hub.example.net', 'expense-cloud.example.org', 'hr-portal.example.com']);
  const inds: Ind[] = [
    { value: core?.c2Domain ?? doms[0], type: 'domain', conf: 'High', age: f.int(1, 10), tag: 'C2', role: 'action' },
    { value: ips[0], type: 'ipv4', conf: f.pick(['High', 'Medium'] as const), age: f.int(2, 25), tag: 'C2', role: 'action' },
    { value: fakeHash(f, 64), type: 'sha256', conf: 'High', age: f.int(1, 20), tag: 'loader', role: 'action' },
    // The partner domain was briefly abused; the feed lists it, but it is on the business allow-list.
    { value: partner, type: 'domain', conf: 'Medium', age: f.int(3, 20), tag: 'phishing', role: 'allow' },
  ];
  if (decoys.includes('stale')) inds.push({ value: doms[1], type: 'domain', conf: 'High', age: f.int(31, 45), tag: 'C2', role: 'stale' });
  if (decoys.includes('shared')) inds.push({ value: ips[1], type: 'ipv4', conf: 'Medium', age: f.int(1, 15), tag: 'shared hosting / CDN', role: 'shared' });
  if (decoys.includes('lowconf')) inds.push({ value: doms[2], type: 'domain', conf: 'Low', age: f.int(1, 15), tag: 'phishing', role: 'lowconf' });
  // The always-present stale indicator is an old hash half the time, so the hash type alone never marks an answer.
  inds.push(f.chance(0.5)
    ? { value: fakeHash(f, 64), type: 'sha256', conf: 'High', age: f.int(45, 120), tag: 'loader', role: 'stale' }
    : { value: ips[2], type: 'ipv4', conf: 'Medium', age: f.int(45, 120), tag: 'scanner', role: 'stale' });
  // Other feed rows nobody here contacted (some actionable, some not), so the feed is exam-sized.
  const nOther = level === 1 ? 2 : level === 2 ? 6 : 9;
  // Only the first is blockable; the rest are Low confidence or older than the policy window.
  for (let i = 0; i < nOther; i++) {
    const weak = i > 0 && f.chance(0.5);
    const conf = i === 0 ? f.pick(['High', 'Medium'] as const) : weak ? 'Low' : f.pick(['High', 'Medium'] as const);
    const age = i === 0 || weak ? f.int(1, 30) : f.int(31, 120);
    inds.push(i % 3 === 2 ? { value: ips[3 + (i % 5)], type: 'ipv4', conf, age, tag: f.pick(['scanner', 'botnet', 'C2']), role: 'other' }
      : { value: doms[3 + i], type: 'domain', conf, age, tag: f.pick(['phishing', 'typosquat', 'C2']), role: 'other' });
  }
  const hosts = distinct(6, () => `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'MKT'])}-${String(f.int(1, 150)).padStart(3, '0')}`);
  const idx = f.shuffle([0, 1, 2, 3, 4, 5]);
  return {
    kind, inds: f.shuffle(inds), hosts, hit: idx[0], sharedHosts: [idx[1], idx[2]], allowHost: idx[3], staleHost: idx[4], lowHost: idx[5], gapHost: idx[0],
    tlp: f.pick(TLPS), base: core?.baseTime ?? drawBaseTime(f), level, org: core?.org ?? f.pick(['Northwind Health', 'Brightwater Credit Union', 'Larkspur County Services', 'Calder Freight']),
    client: f.pick(['Harbor Logistics', 'Meadow Clinics', 'Summit Retail']), ciso: f.pick(['J. Ortiz', 'A. Novak', 'R. Mensah']),
    feed: f.pick(['partner feed', 'ISAC feed', 'vendor feed']), partner,
    pyr: f.sample([0, 1, 2, 3, 4, 5], level === 1 ? 4 : level === 2 ? 5 : 6).sort((a, b) => a - b), types: f.sample([0, 1, 2, 3, 4, 5], level === 1 ? 4 : 5), srcs: f.sample([0, 1, 2, 3, 4], level === 1 ? 4 : 5),
  };
}

const POLICY_DAYS = 30;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const DAY = 86_400_000;
  const blockable = (x: Ind) => x.conf !== 'Low' && x.age <= POLICY_DAYS && !/shared/.test(x.tag) && x.role !== 'allow';
  const A: Artifact = { id: '', kind: 'table', title: `Indicators from the ${fa.feed} (report date ${day(fa.base)})`, source: 'Threat intelligence platform', ordered: false,
    lines: table(['Indicator', 'Type', 'Confidence', 'Last seen', 'Tag'], fa.inds.map((x) => [x.value, x.type, x.conf, day(fa.base - x.age * DAY), x.tag])) };
  const hitInd = fa.inds.find((x) => x.role === 'action' && x.type === 'domain')!;
  const shared = fa.inds.find((x) => x.role === 'shared');
  const stale = fa.inds.find((x) => x.role === 'stale' && x.type !== 'sha256');
  const allow = fa.inds.find((x) => x.role === 'allow')!;
  const low = fa.inds.find((x) => x.role === 'lowconf');
  const H = (i: number) => fa.hosts[i];

  interface L { t: number; seq: number; host: string; dest: string; dns: boolean; kind: string; text?: string }
  const E: L[] = [];
  let seq = 0;
  const t0 = fa.base + 2 * 3600_000;
  // L3 only: proxy forwarding stopped for 40 minutes in every kind; only in the gap kind is anything of interest in it.
  const outFrom = t0 + 20 * MIN; const outTo = outFrom + 40 * MIN;
  const inOutage = (t: number) => level === 3 && t >= outFrom && t <= outTo;
  const at = (lo: number, hi: number) => { let t = t0 + n.int(lo, hi) * MIN + n.int(0, 59) * SEC; while (inOutage(t)) t = t0 + n.int(lo, hi) * MIN + n.int(0, 59) * SEC; return t; };
  // The sandbox detonates the feed's samples in every kind, so it reaches the actionable domain by design.
  E.push({ t: at(-60, -45), seq: seq++, host: 'SBX-01', dest: hitInd.value, dns: false, kind: 'sandbox' });
  if (!benign && !gapK) for (let i = 0; i < 2; i++) E.push({ t: t0 + 75 * MIN + i * n.int(50, 70) * SEC, seq: seq++, host: H(fa.hit), dest: hitInd.value, dns: false, kind: 'hit' });
  if (gapK) E.push({ t: outFrom + n.int(8, 30) * MIN, seq: seq++, host: H(fa.gapHost), dest: hitInd.value, dns: true, kind: 'gapq' });
  // Decoy hosts reach their indicators as often as the real one, so the busiest host is not the answer.
  // Each decoy indicator is reached about as often as the others (the allow-listed one is also named in the register).
  if (shared) for (const h of fa.sharedHosts) E.push({ t: at(-30, 100), seq: seq++, host: H(h), dest: shared.value, dns: false, kind: 'shared' });
  for (let i = 0; i < 2; i++) {
    if (stale) E.push({ t: at(-30, 100), seq: seq++, host: H(fa.staleHost), dest: stale.value, dns: false, kind: 'stale' });
    if (low) E.push({ t: at(-30, 100), seq: seq++, host: H(fa.lowHost), dest: low.value, dns: false, kind: 'low' });
  }
  E.push({ t: at(-30, 100), seq: seq++, host: H(fa.allowHost), dest: allow.value, dns: false, kind: 'allow' });
  if (level === 3) {
    E.push({ t: outFrom, seq: seq++, host: '', dest: '', dns: false, kind: 'outage', text: `${syslog(outFrom)} proxy01 log forwarding interrupted (SIEM connector timeout)` });
    E.push({ t: outTo, seq: seq++, host: '', dest: '', dns: false, kind: 'outage', text: `${syslog(outTo)} proxy01 log forwarding resumed` });
  }
  const goal = level === 1 ? n.int(17, 22) : level === 2 ? n.int(36, 46) : n.int(58, 68);
  let i = 0;
  // Ordinary browsing from every host; at L3 some lines are DNS queries, some of them inside the outage.
  while (E.length < goal) {
    const host = i < fa.hosts.length ? fa.hosts[i] : n.pick(fa.hosts);
    const dns = level === 3 && n.chance(0.4);
    E.push({ t: dns ? t0 + n.int(-40, 100) * MIN + n.int(0, 59) * SEC : at(-40, 100), seq: seq++, host, dest: n.pick(BENIGN_DOMAINS), dns, kind: 'noise' });
    i++;
  }
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const B: Artifact = { id: '', kind: 'log', title: level === 3 ? 'Proxy log and DNS log, merged (both UTC)' : 'Web proxy log (UTC)', source: level === 3 ? 'Proxy and DNS servers' : 'Web proxy',
    lines: E.map((e) => e.text ?? (e.dns ? `${syslog(e.t)} dns01 query ${e.dest} A from client=${e.host}` : `${iso(e.t)} proxy01 client=${e.host} CONNECT ${e.dest}:443 status=200`)) };
  const C: Artifact = { id: '', kind: 'report', title: 'Feed policy and sharing note', source: 'Intel team wiki', lines: [
    'Blocking policy for feed indicators:',
    '- Block only indicators with High or Medium confidence.',
    `- Block only indicators last seen in the ${POLICY_DAYS} days before the report date.`,
    '- Never block indicators tagged as shared infrastructure, or domains on the business allow-list: put them on the watch list.',
    `Sharing: the analyst report that came with this feed is marked TLP:${fa.tlp}.`,
  ] };
  const parties: [Party, string][] = [
    ['named', `${fa.ciso} (CISO, named recipient)`],
    ['staff', `${fa.org} SOC analysts (own staff)`],
    ['client', `${fa.client} (a client of ours)`],
    ['isac', 'Sector ISAC members (community peers)'],
    ['blog', 'Our public security blog'],
    ['press', 'A trade journalist covering the campaign'],
  ];
  const regRows: string[][] = [
    ['Business allow-list', `${fa.partner} (payroll partner, contract until next year)`, 'never block; watch list only'],
    ['Business allow-list', 'teams.example.com, update.example.org (collaboration and updates)', 'never block'],
    ['Analysis sandbox', 'SBX-01 detonates feed samples and contacts feed indicators by design', 'isolated VLAN; approved'],
    ['Analysis sandbox (retired)', 'SBX-OLD, decommissioned last quarter', 'no longer approved'],
    ...parties.map(([, who]) => ['Sharing contact', who, '']),
  ];
  const R = referenceExhibit({ id: '', title: 'Intel team register: allow-list, sandboxes and sharing contacts', source: 'Intel team register', columns: ['Entry', 'Details', 'Notes'], rows: n.shuffle(regRows) });
  const arts = [A, B, C, R];
  arts.forEach((a, k) => { a.id = 'ABCD'[k]; });
  const AI = A.id; const BI = B.id; const CI = C.id; const RI = R.id;
  const aL = (pred: (x: Ind) => boolean) => fa.inds.flatMap((x, k) => (pred(x) ? [k + 3] : []));
  const bL = (pred: (e: L) => boolean) => E.flatMap((e, k) => (pred(e) ? [k + 1] : []));
  const rL = (re: RegExp) => R.lines.flatMap((l, k) => (k >= 2 && re.test(l) ? [k + 1] : []));
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const tag = { topic: 'intel' as const };
  const tasks: Task[] = [];
  const indText = (x: Ind) => (x.type === 'sha256' ? `${x.value.slice(0, 16)}… (sha256)` : x.value);
  const act = fa.inds.filter((x) => x.role === 'action' || (x.role === 'other' && blockable(x)));

  // 1. which workstation reached an actionable indicator? (anchor)
  const hostKey = benign ? 'h-none' : gapK ? 'h-gap' : `h-${H(fa.hit)}`;
  const hostWhy = (h: string) => {
    const k = fa.hosts.indexOf(h);
    if (k === fa.hit && !benign && !gapK) return `Correct: ${h} connected to ${hitInd.value}, an actionable domain, three times.`;
    if (gapK && k === fa.gapHost) return `${h} resolved ${hitInd.value}, but the proxy lines for that time are missing, so a connection is not shown.`;
    if (fa.sharedHosts.includes(k) && shared) return `${h} only reached ${shared.value}, which is shared infrastructure.`;
    if (k === fa.staleHost && stale) return `${h} reached ${stale.value}, but that indicator is older than ${POLICY_DAYS} days.`;
    if (k === fa.allowHost) return `${h} reached ${fa.partner}, which is on the business allow-list.`;
    if (k === fa.lowHost && low) return `${h} reached ${low.value}, but that indicator has Low confidence.`;
    return `${h} only visited ordinary sites.`;
  };
  const decoyHosts = [fa.allowHost, ...(shared ? fa.sharedHosts : []), ...(stale ? [fa.staleHost] : []), ...(low ? [fa.lowHost] : []), ...fa.hosts.map((_, k) => k)].filter((k, j, a) => a.indexOf(k) === j && k !== fa.hit);
  const hostOpts: Opt[] = [
    ...(!benign && !gapK ? [{ id: `h-${H(fa.hit)}`, text: H(fa.hit), why: hostWhy(H(fa.hit)) }] : gapK ? [{ id: `h-${H(fa.gapHost)}`, text: H(fa.gapHost), why: hostWhy(H(fa.gapHost)) }] : []),
    { id: 'h-none', text: HOST_NONE, why: benign ? 'Correct (BN-1): SBX-01 is the approved analysis sandbox, and no workstation reached an actionable indicator.' : gapK ? 'A workstation resolved the domain while the proxy log was missing, so this cannot be shown.' : `${H(fa.hit)} reached it too, not only the sandbox.` },
    ...(level === 3 ? [{ id: 'h-gap', text: HOST_GAP, why: gapK ? `Correct (AN-1): ${H(fa.gapHost)} resolved ${hitInd.value} during the outage; whether it then connected is not in these logs.` : 'The outage hides nothing relevant here: no actionable indicator was resolved during it.' }] : []),
    ...decoyHosts.map((k) => ({ id: `h-${H(k)}`, text: H(k), why: hostWhy(H(k)) })),
  ];
  const hostKeyOpt = hostOpts.find((x) => x.id === hostKey)!;
  tasks.push(single({ ...tag, id: 'host', exhibitRefs: [AI, BI, CI, RI], concept: 'ioc-matching', rules: benign ? ['BN-1'] : gapK ? ['AN-1'] : undefined,
    prompt: 'Which workstation contacted an indicator that the policy says to block?',
    options: o.shuffle([hostKeyOpt, ...hostOpts.filter((x) => x !== hostKeyOpt).slice(0, nOpts - 1)]), correct: hostKey,
    reason: benign ? `Only SBX-01 reached ${hitInd.value}; the register approves it as the analysis sandbox. The workstations reached only stale, shared or allow-listed indicators, so no workstation needs escalating.`
      : gapK ? `${H(fa.gapHost)} resolved ${hitInd.value} during the 40 minutes when proxy01 was not forwarding, so these logs cannot show whether it connected (AN-1). The analysis sandbox reached it by design.`
        : `${H(fa.hit)} made repeated connections to ${hitInd.value}, which passes every policy test. The analysis sandbox reached it by design; the other hosts matched stale, shared or allow-listed indicators.`,
    takeaway: 'A sighting matters when the indicator is actionable and the host is not approved to reach it.',
    hints: ['List the actionable indicators first.', `Search Exhibit ${BI} for each, and check Exhibit ${RI} for approved hosts.`],
    evidence: [ev(AI, aL((x) => x === hitInd)), ev(BI, benign ? bL((e) => e.kind === 'sandbox') : gapK ? [...bL((e) => e.kind === 'gapq'), ...bL((e) => e.kind === 'outage').slice(0, 1)] : bL((e) => e.kind === 'hit').slice(0, 2)), ev(RI, rL(/^Analysis sandbox  /))],
    plausible: benign ? [`h-${H(fa.allowHost)}`, 'h-gap'].filter((id) => hostOpts.some((x) => x.id === id)) : gapK ? ['h-none', `h-${H(fa.gapHost)}`] : ['h-none', `h-${H(fa.allowHost)}`] }, o));

  // 2. how to settle the outage (L3 gap anchor 2)
  if (gapK) {
    const gWhy: Record<keyof typeof GAP, string> = {
      fw: 'Correct (AN-2): the edge firewall recorded the same period independently, so it shows whether a connection followed.',
      clean: 'Violates AN-1: no proxy line during an outage is not evidence that nothing happened.',
      owned: 'Violates AN-3: a DNS lookup alone does not prove a connection; the evidence that tells them apart is elsewhere.',
      close: 'Closing hides the question: the host may already have connected during the outage.',
      wipe: 'Reimaging first destroys evidence before anyone knows whether the host was ever involved (IR-3).',
      ask: 'A user’s memory is not independent evidence of a network connection.',
    };
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: [BI, RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the analyst settle whether ${H(fa.gapHost)} connected to the domain that it resolved while proxy01 was down?`,
      options: o.shuffle((Object.keys(GAP) as (keyof typeof GAP)[]).map((id) => ({ id: `g-${id}`, text: GAP[id], why: gWhy[id] }))), correct: 'g-fw',
      reason: `The DNS query sits inside the proxy01 outage, so Exhibit ${BI} cannot show the connection. Fill the gap from a source that recorded the same period: the edge firewall.`,
      takeaway: 'Fill a logging gap from an independent source for the same period.',
      hints: [`When did ${H(fa.gapHost)} resolve the domain?`, 'Which other device sees outbound connections?'],
      evidence: [ev(AI, aL((x) => x === hitInd)), ev(BI, [...bL((e) => e.kind === 'outage').slice(0, 1), ...bL((e) => e.kind === 'gapq')])], plausible: ['g-clean', 'g-owned'] }, o));
  }

  // 3. what to block (A, C and the allow-list)
  const blockShown = fa.inds.filter((x) => act.includes(x) || ['allow', 'stale', 'shared', 'lowconf'].includes(x.role));
  const bWhy = (x: Ind) => (blockable(x) ? `Correct: ${x.type === 'sha256' ? 'the hash' : x.value} has ${x.conf} confidence, was last seen ${x.age} ${x.age === 1 ? 'day' : 'days'} before the report and is not shared or allow-listed.`
    : x.role === 'allow' ? `${x.value} is on the business allow-list in Exhibit ${RI}: watch it, never block it.` : /shared/.test(x.tag) ? 'Tagged shared hosting / CDN: blocking it would cut off legitimate sites, so watch it instead.'
      : x.conf === 'Low' ? `${indText(x)} has Low confidence: the policy does not allow blocking it.` : `${indText(x)} was last seen ${x.age} days before the report, outside the ${POLICY_DAYS}-day window.`);
  tasks.push(multi({ ...tag, id: 'block', exhibitRefs: [AI, CI, RI], concept: 'ioc-matching', prompt: `Under the policy in Exhibit ${CI}, which indicators should be blocked? Select ${act.length}.`,
    options: blockShown.map((x) => ({ id: `i-${x.value.slice(0, 16)}`, text: indText(x), why: bWhy(x) })),
    correct: act.map((x) => `i-${x.value.slice(0, 16)}`),
    reason: `Indicators decay, and shared infrastructure or a business partner’s domain hosts legitimate traffic. Only fresh, confident, specific indicators that are not allow-listed are blocked: ${act.length} here.`,
    takeaway: 'Block fresh, confident, specific indicators; watch the rest.',
    hints: ['Check confidence, then the last-seen date against the report date.', `Check the shared tag and the allow-list in Exhibit ${RI}.`],
    evidence: [ev(AI, aL((x) => act.includes(x))), ev(RI, rL(new RegExp(fa.partner.replace(/\./g, '\\.'))))], plausible: [`i-${allow.value.slice(0, 16)}`, ...(stale ? [`i-${stale.value.slice(0, 16)}`] : [])] }, o));

  // 4. who may receive the report (C and the sharing contacts)
  const allowed = (p: Party) => PARTY_MIN[p] <= TLPS.indexOf(fa.tlp);
  const shown = level === 1 ? (['named', 'client', 'isac', 'blog'] as Party[]) : level === 2 ? (['named', 'staff', 'client', 'isac', 'blog'] as Party[]) : parties.map(([p]) => p);
  const tlpAud: Record<Tlp, string> = { RED: 'only the named recipients', 'AMBER+STRICT': 'only the recipient’s own organization', AMBER: 'the organization and its clients, on a need-to-know basis', GREEN: 'peers in the community, but not public channels' };
  const who: Record<Party, string> = { named: 'the named recipient', staff: 'your own SOC staff', client: 'a client', isac: 'community peers in the ISAC', blog: 'a public blog', press: 'the press' };
  const minTlp = ['RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR'];
  const pWhy = (p: Party) => (allowed(p) ? `Correct: ${who[p]} ${p === 'named' ? 'may always receive it' : `falls within TLP:${fa.tlp}, which allows ${tlpAud[fa.tlp]}`}.` : `Sharing with ${who[p]} needs at least TLP:${minTlp[PARTY_MIN[p]]}, wider than TLP:${fa.tlp}.`);
  tasks.push(multi({ ...tag, id: 'share', exhibitRefs: [CI, RI], concept: 'tlp', prompt: `Which sharing contacts in Exhibit ${RI} may receive the analyst report under TLP 2.0? Select ${shown.filter(allowed).length}.`,
    options: shown.map((p) => ({ id: `s-${p}`, text: parties.find((x) => x[0] === p)![1], why: pWhy(p) })),
    correct: shown.filter(allowed).map((p) => `s-${p}`),
    reason: `The report is TLP:${fa.tlp}. TLP 2.0: RED = named recipients only; AMBER+STRICT = own organization; AMBER = own organization and its clients; GREEN = community; CLEAR = public.`,
    takeaway: 'RED < AMBER+STRICT < AMBER < GREEN < CLEAR.',
    hints: [`Find the TLP label in Exhibit ${CI}.`, 'AMBER+STRICT is narrower than AMBER.'],
    evidence: [ev(CI, [5]), ev(RI, shown.filter(allowed).flatMap((p) => rL(new RegExp(parties.find((x) => x[0] === p)![1].slice(0, 12).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))))],
    plausible: shown.filter((p) => !allowed(p)).slice(0, 1).map((p) => `s-${p}`) }, o));

  // 5. Pyramid of Pain (L1 and L2)
  const pyr = fa.pyr.map((k) => PYRAMID[k]);
  if (level <= 2) tasks.push(ordering({ ...tag, id: 'pyramid', exhibitRefs: [AI], concept: 'pyramid-of-pain', prompt: 'Order these indicator types by how much pain blocking them causes the adversary, least first.',
    items: pyr.map((p, k) => ({ id: `p-${PYRAMID.indexOf(p)}`, text: p, why: `Level ${PYRAMID.indexOf(p) + 1} of 6 on the Pyramid of Pain: ${k === 0 ? 'the easiest of these for an attacker to change' : k === pyr.length - 1 ? 'the hardest of these to change' : 'between the others'}.` })),
    correctOrder: pyr.map((p) => `p-${PYRAMID.indexOf(p)}`),
    reason: 'Hashes change with one recompile and addresses with a new server, but tools and especially TTPs take real effort to replace. Detections higher on the pyramid last longer.',
    takeaway: 'Hash < IP < domain < artifacts < tools < TTPs.',
    hints: ['Which is trivial for an attacker to change?', 'Behaviour (TTPs) is the hardest to change.'],
    evidence: [] }, o));

  // 6. intel types and 7. sources (dropdowns with more rows than choices)
  const types = fa.types.map((k) => INTEL_TYPES[k]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'types', exhibitRefs: [AI], concept: 'intel-types', prompt: 'Classify each product as strategic, operational or tactical intelligence.',
    choices: [{ id: 't-strat', text: 'Strategic' }, { id: 't-oper', text: 'Operational' }, { id: 't-tact', text: 'Tactical' }],
    rows: types.map((x, k) => ({ id: `ty-${k}`, label: x.label, correct: x.kind, why: `“${x.label}” is ${x.kind === 't-strat' ? 'strategic: high-level trends and risk for leadership decisions' : x.kind === 't-oper' ? 'operational: how a specific campaign or actor operates' : 'tactical: machine-usable indicators and rules for defenders'}.` })),
    reason: 'Strategic intelligence informs leadership about trends and risk; operational intelligence describes specific campaigns and actor behaviour; tactical intelligence is indicators and signatures for tools.',
    takeaway: 'Strategic = why/who for leaders; operational = how a campaign works; tactical = indicators.',
    hints: ['Who is the audience of each product?', 'Indicators and rules are tactical.'],
    evidence: [], plausible: ['t-oper'] }, o));
  const srcs = fa.srcs.map((k) => SOURCES[k]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'sources', exhibitRefs: [AI], concept: 'intel-types', prompt: 'Classify each intelligence source.',
    choices: [{ id: 'src-osint', text: 'Open source' }, { id: 'src-isac', text: 'Information-sharing community (ISAC)' }, { id: 'src-comm', text: 'Commercial' }, { id: 'src-int', text: 'Internal' }],
    rows: srcs.map((x, k) => ({ id: `so-${k}`, label: x.label, correct: x.kind, why: x.kind === 'src-osint' ? `Publicly available to anyone, so “${x.label}” is open source.` : x.kind === 'src-isac' ? 'Shared among members of a sector community: ISAC.' : x.kind === 'src-comm' ? 'Bought from a vendor: commercial.' : 'Produced from your own environment: internal.' })),
    reason: 'Open-source intelligence is public; ISACs share within a trusted sector; commercial feeds are paid; internal intelligence comes from your own incidents and telemetry and is often the most relevant.',
    takeaway: 'Know the source type: it affects trust, cost and sharing rules.',
    hints: ['Is it public, paid, shared among members or your own?', 'A government website is public.'],
    evidence: [], plausible: ['src-isac'] }, o));

  // 8. watch list (L3): shared infrastructure and allow-listed domains
  const watch = fa.inds.filter((x) => x.role === 'allow' || x.role === 'shared');
  const watchShown = fa.inds.filter((x) => watch.includes(x) || ['stale', 'lowconf'].includes(x.role) || (x.role === 'other' && blockable(x)));
  if (level === 3) tasks.push(multi({ ...tag, id: 'watch', exhibitRefs: [AI, CI, RI], concept: 'ioc-matching', prompt: `Which indicators go on the watch list rather than the block list? Select ${watch.length}.`,
    options: watchShown.map((x) => ({ id: `w-${x.value.slice(0, 16)}`, text: indText(x), why: watch.includes(x) ? `Correct: ${x.role === 'allow' ? `${x.value} is on the business allow-list (Exhibit ${RI})` : 'it is tagged shared infrastructure'}, so the policy says watch it.` : blockable(x) ? 'It passes every test, so it is blocked, not just watched.' : x.conf === 'Low' ? 'Low confidence: the policy neither blocks nor watches it.' : `Stale (last seen ${x.age} days before the report): the policy neither blocks nor watches it.` })),
    correct: watch.map((x) => `w-${x.value.slice(0, 16)}`),
    reason: 'The policy sends two kinds of indicator to the watch list: shared infrastructure, and domains on the business allow-list. Stale and Low-confidence indicators are simply not acted on.',
    takeaway: 'Watch what you must not block; ignore what is too weak to act on.',
    hints: [`Read the last policy line in Exhibit ${CI}.`, `Check each domain against the allow-list in Exhibit ${RI}.`],
    evidence: [ev(AI, aL((x) => watch.includes(x))), ev(RI, rL(new RegExp(fa.partner.replace(/\./g, '\\.'))))], plausible: watchShown.filter((x) => x.role === 'stale').slice(0, 1).map((x) => `w-${x.value.slice(0, 16)}`) }, o));

  const order = level === 1 ? ['host', 'block', 'share', 'pyramid', 'types'] : level === 2 ? ['host', 'block', 'share', 'types', 'sources', 'pyramid'] : ['host', 'gap', 'block', 'watch', 'share', 'types', 'sources'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));

  const ph = r.phrase;
  return {
    templateId: 'intel-feed', title: ph.pick(['IOC feed triage', 'What should we block?', 'Threat intel feed review', 'Indicators to action']),
    intro: ph.pick([`A new batch of indicators arrived from the ${fa.feed}, and the proxy matched one of them.`, `The firewall team asked which ${fa.feed} indicators to block, and the SIEM matched a domain.`, `A proxy alert matched an indicator from this morning’s ${fa.feed}.`]),
    context: ph.pick([`${fa.org} blocks feed indicators only when they pass its policy.`, `${fa.org} belongs to a sector ISAC and buys one commercial feed.`, `${fa.org} shares intelligence with clients only where TLP allows.`]),
    variant: `tlp-${fa.tlp.toLowerCase()}-${kind}`, artifacts: arts, tasks: ordered,
    walkthrough: [
      { text: `Apply the policy tests in Exhibit ${CI} and the allow-list in Exhibit ${RI} to every indicator in Exhibit ${AI}.`, evidenceRefs: [ev(CI, [2, 3, 4])] },
      { text: benign ? 'Only the approved sandbox reached the actionable domain (BN-1).' : gapK ? `${H(fa.gapHost)} resolved it during the proxy outage: check the firewall (AN-2).` : `${H(fa.hit)} contacted ${hitInd.value}.`, evidenceRefs: [ev(BI, benign ? bL((e) => e.kind === 'sandbox') : gapK ? bL((e) => e.kind === 'gapq') : bL((e) => e.kind === 'hit').slice(0, 2))] },
      { text: `The report is TLP:${fa.tlp}: share it only with that audience.`, evidenceRefs: [ev(CI, [5])] },
      { text: 'Candidates lose points by blocking a partner’s domain, counting the sandbox as a victim, or over-sharing a TLP-marked report.' },
    ],
    meta: { falsePositives: fa.inds.filter((x) => ['stale', 'shared', 'lowconf'].includes(x.role)).length - 1, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `Only the approved analysis sandbox SBX-01 reached ${hitInd.value}; no workstation contacted an actionable indicator.` : undefined },
    fingerprint: ['intel-feed', kind, hitInd.value, fa.hosts[fa.hit], fa.tlp],
  };
}

function solve(seg: SolverView): SolverResult {
  const A = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Confidence'));
  const B = seg.artifacts.find((a) => a.lines.some((l) => /proxy01 client=/.test(l)));
  const C = seg.artifacts.find((a) => a.lines.some((l) => /^Sharing: /.test(l)));
  const R = seg.artifacts.find((a) => cells(a.lines[0] ?? '').includes('Notes'));
  if (!A || !B || !C || !R) return { keys: {}, problems: ['missing exhibits'] };
  const report = Date.parse(/report date (\d{4}-\d{2}-\d{2})/.exec(A.title)![1]);
  const days = Number(/last seen in the (\d+) days/.exec(C.lines.join('\n'))?.[1] ?? NaN);
  const reg = R.lines.slice(2).map(cells);
  const allowList = reg.filter((c) => c[0] === 'Business allow-list').flatMap((c) => c[1].match(/[a-z0-9-]+(\.[a-z0-9-]+)+/g) ?? []);
  const sandboxes = reg.filter((c) => c[0] === 'Analysis sandbox').map((c) => c[1].split(' ')[0]);
  const inds = A.lines.slice(2).map(cells).map((c) => ({ value: c[0], type: c[1], conf: c[2], age: Math.round((report - Date.parse(c[3])) / 86_400_000), tag: c[4] }));
  const blockable = (x: (typeof inds)[number]) => x.conf !== 'Low' && x.age <= days && !/shared/.test(x.tag) && !allowList.includes(x.value);
  const act = inds.filter(blockable);
  const watch = inds.filter((x) => /shared/.test(x.tag) || allowList.includes(x.value));
  const keys: SolverResult['keys'] = {};
  const problems: string[] = [];
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  // Proxy connections and DNS queries, with the outage window if any.
  const ts = (l: string) => (/^\d{4}-/.test(l) ? Date.parse(l.slice(0, 20)) : Date.parse(`${new Date(report).getUTCFullYear()} ${l.slice(0, 15)} UTC`));
  const down = B.lines.filter((l) => /forwarding interrupted/.test(l)).map(ts)[0];
  const up = B.lines.filter((l) => /forwarding resumed/.test(l)).map(ts)[0];
  const conns = B.lines.flatMap((l) => { const m = /client=(\S+) CONNECT (\S+):443/.exec(l); return m ? [{ host: m[1], dest: m[2] }] : []; });
  const queries = B.lines.flatMap((l) => { const m = /query (\S+) A from client=(\S+)/.exec(l); return m ? [{ t: ts(l), host: m[2], dest: m[1] }] : []; });
  const isAct = (d: string) => act.some((a) => a.value === d);
  const hitHosts = new Set(conns.filter((c) => isAct(c.dest) && !sandboxes.includes(c.host)).map((c) => c.host));
  const unresolved = queries.filter((q) => isAct(q.dest) && !sandboxes.includes(q.host) && down !== undefined && q.t >= down && q.t <= up && !hitHosts.has(q.host));
  const sandboxHit = conns.some((c) => isAct(c.dest) && sandboxes.includes(c.host));
  const ho = t('host');
  if (ho) {
    const want = hitHosts.size === 1 ? [...hitHosts][0] : hitHosts.size === 0 && unresolved.length === 1 ? HOST_GAP : hitHosts.size === 0 && sandboxHit ? HOST_NONE : '';
    const op = ho.options.find((x) => x.text === want);
    if (op) keys.host = { ids: [op.id] }; else problems.push(`host: cannot settle (${hitHosts.size} hosts, ${unresolved.length} unresolved)`);
  }
  const gp = t('gap');
  if (gp) { if (unresolved.length !== 1) problems.push('gap: no unresolved query'); const op = gp.options.find((x) => x.text === GAP.fw); if (op) keys.gap = { ids: [op.id] }; }
  const match = (op: { text: string }, x: (typeof inds)[number]) => op.text === x.value || (x.type === 'sha256' && op.text === `${x.value.slice(0, 16)}… (sha256)`);
  const bl = t('block'); if (bl) keys.block = { ids: bl.options.filter((op) => act.some((a) => match(op, a))).map((op) => op.id) };
  const wa = t('watch'); if (wa) keys.watch = { ids: wa.options.filter((op) => watch.some((a) => match(op, a))).map((op) => op.id) };
  const tlp = /TLP:(\S+?)\.$/.exec(C.lines.find((l) => /^Sharing: /.test(l)) ?? '')?.[1] as Tlp;
  const level = TLPS.indexOf(tlp);
  const partyOf = (s: string): Party => (/named recipient/.test(s) ? 'named' : /own staff/.test(s) ? 'staff' : /a client of/.test(s) ? 'client' : /ISAC/.test(s) ? 'isac' : /public/.test(s) ? 'blog' : 'press');
  const sh = t('share'); if (sh) keys.share = { ids: sh.options.filter((op) => PARTY_MIN[partyOf(op.text)] <= level).map((op) => op.id) };
  const py = t('pyramid'); if (py) keys.pyramid = { ids: [...py.options].sort((a, b) => PYRAMID.indexOf(a.text) - PYRAMID.indexOf(b.text)).map((op) => op.id) };
  // Intel type by audience and content: indicators and rules for tools are tactical, a specific campaign is operational,
  // trends and risk for leaders are strategic. Source type by who can get it: public, members only, paid, or your own.
  const typeOf = (s: string) => (/addresses and file hashes|rules for/.test(s) ? 'Tactical' : /campaign/.test(s) ? 'Operational' : /board|assessment|trends/.test(s) ? 'Strategic' : '');
  const srcOf = (s: string) => (/members-only/.test(s) ? 'Information-sharing community (ISAC)' : /paid/.test(s) ? 'Commercial' : /your own/.test(s) ? 'Internal' : /public|posted on its website/.test(s) ? 'Open source' : '');
  const ty = t('types'); if (ty) keys.types = { rows: Object.fromEntries((ty.rows ?? []).map((row) => [row.id, choiceByLabel(ty, typeOf(row.label)) ?? '?'])) };
  const so = t('sources'); if (so) keys.sources = { rows: Object.fromEntries((so.rows ?? []).map((row) => [row.id, choiceByLabel(so, srcOf(row.label)) ?? '?'])) };
  return { keys, problems };
}

export const feedTriage: PbqTemplate<Facts> = {
  id: 'intel-feed', version: 8, topic: 'intel', domain: 'Security Operations', name: 'IOC feed policy, Pyramid of Pain, TLP and intel types: who really hit the feed?',
  concepts: ['ioc-matching', 'pyramid-of-pain', 'tlp', 'intel-types', 'false-positive-triage', 'collection-gap'],
  variants: ['tlp-red-plain', 'tlp-amber+strict-plain', 'tlp-amber-plain', 'tlp-green-plain', 'tlp-red-benign', 'tlp-amber-benign', 'tlp-green-gap', 'tlp-amber+strict-gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
