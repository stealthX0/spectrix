/**
 * Recon 3: passive attack-surface review. Subdomains from certificate transparency and passive DNS against the asset
 * inventory: shadow IT, a dangling CNAME (subdomain takeover), documented third-party hosting (false positives), which
 * passive source answers which question, and which next step needs authorization because it is active.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { ORGS, distinct } from '../../engines/pools';
import { drawBaseTime, day } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Provider = 'cloud' | 'pages' | 'cdn';
const PROVIDER: Record<Provider, string> = { cloud: 'apps.cloudhost.test', pages: 'pages-host.test', cdn: 'edge.cdnvendor.test' };
const VENDORS: { sub: string; target: string; note: string }[] = [
  { sub: 'status', target: 'status.vendorpage.test', note: 'Status page hosted by our monitoring vendor' },
  { sub: 'shop', target: 'stores.commerce-saas.test', note: 'Online store run by our e-commerce provider' },
  { sub: 'help', target: 'desk.helpdesk-saas.test', note: 'Customer help center (SaaS)' },
];
/** Inventoried and shadow hosts come from one list (the inventory, not the name, tells them apart). */
const HOSTS = ['www', 'vpn', 'mail', 'api', 'portal', 'sso', 'intranet-gw', 'files', 'dev-test', 'staging2', 'jenkins-old', 'grafana', 'temp-upload', 'demo', 'reports', 'backup-gw'];
/** A dangling CNAME can also carry a name a documented vendor would use, when that vendor is not in this PBQ. */
const DANGLE = ['promo', 'events', 'campaign', 'beta', 'status', 'shop', 'help'];

interface Facts { domain: string; org: string; normal: string[]; shadow: string[]; dangle: string; provider: Provider; vendors: number[]; net: string; base: number; level: Level; goals: number[] }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [org, , domain] = f.pick(ORGS);
  const nNormal = level === 1 ? 4 : 5;
  const hosts = f.sample(HOSTS, nNormal + 2);
  const vendors = f.sample([0, 1, 2], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1])));
  return {
    domain: core?.domain ?? domain, org: core?.org ?? org, normal: hosts.slice(0, nNormal), shadow: hosts.slice(nNormal, nNormal + (level === 1 ? 1 : 2)),
    dangle: f.pick(DANGLE.filter((d) => !vendors.some((v) => VENDORS[v].sub === d))),
    provider: f.pick<Provider>(['cloud', 'pages', 'cdn']), vendors,
    net: f.pick(['203.0.113', '198.51.100']), base: core?.baseTime ?? drawBaseTime(f), level, goals: f.sample([0, 1, 2, 3, 4], 4),
  };
}

const GOALS: { label: string; src: string }[] = [
  { label: 'List hostnames that have ever had a public TLS certificate', src: 'g-ct' },
  { label: 'Find the registrant contact and name servers of the domain', src: 'g-whois' },
  { label: 'See which addresses a hostname resolved to last year', src: 'g-pdns' },
  { label: 'Find published documents whose metadata names internal users', src: 'g-search' },
  { label: 'Find subdomains issued certificates in the last month', src: 'g-ct' },
];
const GOAL_CHOICES = [{ id: 'g-ct', text: 'Certificate transparency logs' }, { id: 'g-whois', text: 'WHOIS / registration data' }, { id: 'g-pdns', text: 'Passive DNS history' }, { id: 'g-search', text: 'Search engine queries' }];

interface Rec { host: string; type: 'A' | 'CNAME'; value: string; status: 'resolves' | 'NXDOMAIN'; src: 'CT log' | 'Passive DNS'; seen: number; kind: string }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const fq = (s: string) => `${s}.${fa.domain}`;
  const octs = distinct(fa.normal.length + fa.shadow.length, () => n.int(2, 254));
  const seen = () => fa.base - n.int(10, 400) * 86_400_000;
  const R: Rec[] = [
    ...fa.normal.map((s, i) => ({ host: fq(s), type: 'A' as const, value: `${fa.net}.${octs[i]}`, status: 'resolves' as const, src: n.pick(['CT log', 'Passive DNS'] as const), seen: seen(), kind: 'normal' })),
    ...fa.shadow.map((s, i) => ({ host: fq(s), type: 'A' as const, value: `${fa.net}.${octs[fa.normal.length + i]}`, status: 'resolves' as const, src: n.pick(['CT log', 'Passive DNS'] as const), seen: seen(), kind: 'shadow' })),
    { host: fq(fa.dangle), type: 'CNAME', value: `${fa.domain.split('.')[0]}-${fa.dangle}.${PROVIDER[fa.provider]}`, status: 'NXDOMAIN', src: 'Passive DNS', seen: seen(), kind: 'dangle' },
    ...fa.vendors.map((v) => ({ host: fq(VENDORS[v].sub), type: 'CNAME' as const, value: VENDORS[v].target, status: 'resolves' as const, src: n.pick(['CT log', 'Passive DNS'] as const), seen: seen(), kind: 'vendor' })),
  ];
  const shown = o.shuffle(R);
  const seenText = (x: Rec) => (level === 3 && x.src === 'Passive DNS' ? new Date(x.seen).toUTCString().slice(5, 16) : day(x.seen));
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? 'Discovered hostnames (CT dates ISO; passive DNS dates as day month year)' : 'Discovered hostnames', source: 'Passive reconnaissance results', ordered: false,
    lines: table(['hostname', 'type', 'value', 'status', 'source', 'first seen'], shown.map((x) => [x.host, x.type, x.value, x.status, x.src, seenText(x)])) };
  const inv = [
    ...fa.normal.map((s) => [fq(s), 'Production, owned by IT']),
    [fq(fa.dangle), 'Campaign site, decommissioned last year'],
    ...fa.vendors.map((v) => [fq(VENDORS[v].sub), VENDORS[v].note]),
  ];
  const B = { id: 'B', kind: 'table' as const, title: 'Asset inventory (external names)', source: 'CMDB export', ordered: false, lines: table(['hostname', 'notes'], o.shuffle(inv)) };
  const line = (pred: (x: Rec) => boolean) => shown.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'recon' as const };
  const tasks = [];
  const dang = R.find((x) => x.kind === 'dangle')!;
  const vend = R.filter((x) => x.kind === 'vendor');
  const shadows = R.filter((x) => x.kind === 'shadow');

  tasks.push(single({ ...tag, id: 'takeover', exhibitRefs: ['A', 'B'], concept: 'attack-surface', prompt: 'Which hostname is at risk of subdomain takeover?',
    options: [
      { id: 't-dangle', text: dang.host, why: `Correct: its CNAME points to ${dang.value}, which no longer exists, and the inventory says the site was decommissioned.` },
      { id: 't-vendor', text: vend[0].host, why: 'Its CNAME target resolves and the vendor is documented, so the name is still claimed.' },
      { id: 't-shadow', text: shadows[0].host, why: 'This A record is missing from the inventory (shadow IT), but it resolves to a live address instead of pointing at an unclaimed third-party resource.' },
      { id: 't-normal', text: R[0].host, why: 'This production A record resolves and is in the inventory.' },
    ], correct: 't-dangle',
    reason: `A CNAME that points to a third-party resource that returns NXDOMAIN is dangling: anyone who registers ${dang.value} at the provider would serve content as ${dang.host}.`,
    takeaway: 'Dangling CNAME to an unclaimed provider resource = takeover risk.',
    hints: ['Which CNAME target does not resolve?', 'Check what the inventory says about that hostname.'],
    evidence: [ev('A', line((x) => x.kind === 'dangle'))], plausible: ['t-vendor'] }, o));

  tasks.push(multi({ ...tag, id: 'shadow', exhibitRefs: ['A', 'B'], concept: 'attack-surface', prompt: `Which discovered hostnames are missing from the asset inventory? Select ${shadows.length}.`,
    options: [
      ...shadows.map((x) => ({ id: `s-${x.host}`, text: x.host, why: `Correct: ${x.host} is publicly visible and resolves, but has no inventory entry: shadow IT that nobody may be patching or monitoring.` })),
      { id: 's-dangle', text: dang.host, why: 'It is in the inventory (as decommissioned); its problem is the leftover CNAME.' },
      { id: 's-vendor', text: vend[0].host, why: 'This vendor-hosted name is listed in the inventory.' },
      ...fa.normal.slice(0, 3 - shadows.length + 1).map((s) => ({ id: `s-n-${s}`, text: `${s}.${fa.domain}`, why: `${s}.${fa.domain} is listed as production in the inventory.` })),
    ], correct: shadows.map((x) => `s-${x.host}`),
    reason: 'Comparing what the internet can see with what the inventory lists finds shadow IT: systems with no owner, patching or monitoring. Each needs an owner or decommissioning.',
    takeaway: 'Discovery minus inventory = shadow IT.',
    hints: ['Tick off every Exhibit A hostname that appears in Exhibit B.', 'Vendor-hosted names can still be in the inventory.'],
    evidence: [ev('A', line((x) => x.kind === 'shadow'))], plausible: ['s-dangle'] }, o));

  tasks.push(single({ ...tag, id: 'fix', exhibitRefs: ['A'], concept: 'attack-surface', prompt: 'What fixes the subdomain takeover risk?',
    options: [
      { id: 'f-dns', text: 'Delete the CNAME record from our DNS zone', why: 'Correct: without the record, nobody can serve content under our hostname, whoever claims the provider name.' },
      { id: 'f-cert', text: 'Renew the TLS certificate for the hostname at risk', why: 'A certificate does not stop someone claiming the provider resource; the record still points there.' },
      { id: 'f-fw', text: 'Block the hostname at risk on the perimeter firewall for inbound and outbound traffic', why: 'The content would be served by the provider, outside our firewall, so a block here changes nothing.' },
      { id: 'f-waf', text: 'Add a WAF rule for the hostname', why: 'Our WAF does not sit in front of a third-party provider resource.' },
    ], correct: 'f-dns',
    reason: `The risk exists because our zone still points ${dang.host} at a resource we no longer own. Removing the record (or reclaiming the resource) closes it; controls on our own network do not apply.`,
    takeaway: 'Remove DNS records when you decommission what they point to.',
    hints: ['Where would a takeover site actually be hosted?', 'What links our name to the provider?'],
    evidence: [ev('A', line((x) => x.kind === 'dangle'))], plausible: ['f-cert'] }, o));

  // Fillers are names that are in Exhibit A but are not CNAMEs to a third party (our own A records).
  const fillers = [...shadows, ...R.filter((x) => x.kind === 'normal')].slice(0, 3 - fa.vendors.length);
  tasks.push(multi({ ...tag, id: 'thirdparty', exhibitRefs: ['A', 'B'], concept: 'false-positive-triage', prompt: `A review flagged every CNAME to a third party. Which flagged names in Exhibit A are expected? Select ${fa.vendors.length}.`,
    options: [
      ...fa.vendors.map((v) => ({ id: `v-${v}`, text: fq(VENDORS[v].sub), why: `Correct: the inventory documents it (${VENDORS[v].note.toLowerCase()}) and its CNAME resolves.` })),
      { id: 'v-dangle', text: dang.host, why: 'Its target does not resolve and the site was decommissioned, so it is not expected.' },
      ...fillers.map((x, i) => ({ id: `v-a${i}`, text: x.host, why: `${x.host} is an A record to our own address range, not a CNAME to a third party, so the review did not flag it${x.kind === 'shadow' ? ' (it is shadow IT, a different finding)' : ''}.` })),
    ], correct: fa.vendors.map((v) => `v-${v}`),
    reason: 'Outsourced services are normally CNAMEs to the provider. When the inventory documents them and the target resolves, they are expected rather than findings.',
    takeaway: 'Third-party hosting is fine when it is documented and still claimed.',
    hints: ['Match each CNAME with an inventory note.', 'Confirm the target still resolves.'],
    evidence: [ev('A', line((x) => x.kind === 'vendor'))], plausible: ['v-dangle'] }, o));

  const goals = fa.goals.map((i) => GOALS[i]).filter((g, i, a) => a.findIndex((x) => x.src === g.src) === i).slice(0, 4);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'sources', exhibitRefs: ['A'], concept: 'active-passive', prompt: 'Choose the passive source that best answers each question.', choices: GOAL_CHOICES,
    rows: goals.map((g, i) => ({ id: `q-${i}`, label: g.label, correct: g.src, why: `Use ${GOAL_CHOICES.find((c) => c.id === g.src)!.text.replace(/^[A-Z](?=[a-z])/, (c) => c.toLowerCase())}: ${g.src === 'g-ct' ? 'every public certificate is logged with its hostnames' : g.src === 'g-whois' ? 'the registry holds registrant and name server data' : g.src === 'g-pdns' ? 'sensors record historical resolutions' : 'search engines index public documents and their metadata'}.` })),
    reason: 'Each passive source answers a different question without touching the target: CT logs for hostnames with certificates, WHOIS for registration, passive DNS for history, search engines for published content.',
    takeaway: 'Pick the passive source that holds the data you need.',
    hints: ['Which source logs every public certificate?', 'Which source records past DNS answers?'],
    evidence: [ev('A', line(() => true).slice(0, 3))], plausible: ['g-pdns'] }, o));

  tasks.push(single({ ...tag, id: 'authorize', exhibitRefs: ['A'], concept: 'active-passive', prompt: 'Which next step is active reconnaissance that needs written authorization first?',
    options: [
      { id: 'a-scan', text: 'Port scan the shadow hosts', why: 'Correct: a scan sends packets to the hosts, so it is active and must be authorized and scoped.' },
      { id: 'a-ct', text: 'Search CT logs again next week for new names', why: 'CT logs are public third-party data: passive.' },
      { id: 'a-pdns', text: 'Pull passive DNS history for the dangling name', why: 'Passive DNS comes from third-party sensors and does not touch the host.' },
      { id: 'a-whois', text: 'Look up the domain registration record', why: 'WHOIS data is held by the registry, not the target.' },
    ], correct: 'a-scan',
    reason: 'Everything in Exhibit A came from third-party data. Scanning the hosts sends traffic to them, which is active and needs authorization and a defined scope, even for your own organization’s names.',
    takeaway: 'Active steps need authorization and scope; passive ones do not touch the target.',
    hints: ['Which option sends traffic to the hosts?', 'Third-party data is passive.'],
    evidence: [ev('A', line((x) => x.kind === 'shadow'))], plausible: ['a-pdns'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'recon-surface', title: ph.pick(['External attack surface review', 'What can the internet see?', 'Subdomain discovery findings', 'Passive reconnaissance of our own domain']),
    intro: ph.pick(['Before a penetration test, you mapped the external footprint using only passive sources.', 'An attack surface tool returned new hostnames for review.', 'A bug bounty report mentioned a subdomain nobody recognized.', 'Management asked for a list of internet-facing names nobody owns.']),
    context: ph.pick([`${fa.org} outsources several customer-facing sites to SaaS vendors.`, `${fa.org} runs marketing campaigns on short-lived cloud sites.`, `${fa.org} keeps external names in a CMDB that is updated by change requests.`]),
    variant: `takeover-${fa.provider}`, artifacts: [A, B], tasks,
    walkthrough: [
      { text: 'Compare each hostname in Exhibit A with the inventory in Exhibit B.' },
      { text: `${dang.host} is a CNAME to an NXDOMAIN target: takeover risk; remove the record.`, evidenceRefs: [ev('A', line((x) => x.kind === 'dangle'))] },
      { text: `Shadow IT: ${shadows.map((x) => x.host).join(', ')}.`, evidenceRefs: [ev('A', line((x) => x.kind === 'shadow'))] },
      { text: 'Candidates lose points by flagging documented vendor CNAMEs or by treating a scan as passive.' },
    ],
    meta: { falsePositives: fa.vendors.length, mixedFormat: level === 3 },
    fingerprint: ['recon-surface', fa.domain, dang.host, shadows.map((x) => x.host).join(',')],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B] = seg.artifacts;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ host: c[0], type: c[1], value: c[2], status: c[3] }));
  const inv = new Map(B.lines.slice(2).map(cells).map((c) => [c[0], c[1]]));
  const dangling = rows.filter((x) => x.type === 'CNAME' && x.status === 'NXDOMAIN');
  if (dangling.length !== 1) return { keys: {}, problems: ['expected one dangling CNAME'] };
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const problems: string[] = [];
  const one = (id: string, pick: (text: string) => boolean) => {
    const task = t(id);
    if (!task) return;
    const hit = task.options.filter((op) => pick(op.text));
    if (hit.length === 1) keys[id] = { ids: [hit[0].id] }; else problems.push(`${id}: ${hit.length} options match`);
  };
  one('takeover', (x) => x === dangling[0].host);
  const sh = t('shadow'); if (sh) keys.shadow = { ids: sh.options.filter((op) => rows.some((x) => x.host === op.text) && !inv.has(op.text)).map((op) => op.id) };
  // The takeover lives at the provider, so only changing our DNS zone (removing the CNAME) closes it.
  one('fix', (x) => /^delete the CNAME record from our DNS zone$/i.test(x));
  const tp = t('thirdparty');
  if (tp) keys.thirdparty = { ids: tp.options.filter((op) => rows.some((x) => x.host === op.text && x.type === 'CNAME' && x.status === 'resolves') && inv.has(op.text)).map((op) => op.id) };
  const so = t('sources');
  // Which data each question needs: certificates -> CT logs, registration -> WHOIS, past resolutions -> passive DNS,
  // indexed public documents -> search engines.
  if (so) keys.sources = { rows: Object.fromEntries((so.rows ?? []).map((row) => [row.id, choiceByLabel(so, /certificate/.test(row.label) ? 'Certificate transparency logs' : /registrant/.test(row.label) ? 'WHOIS / registration data' : /resolved to/.test(row.label) ? 'Passive DNS history' : 'Search engine queries') ?? '?'])) };
  // Only a step that sends traffic to the hosts is active.
  one('authorize', (x) => /^port scan\b/i.test(x));
  return { keys, problems };
}

export const surface: PbqTemplate<Facts> = {
  id: 'recon-surface', version: 7, topic: 'recon', domain: 'Security Operations', name: 'Passive attack-surface review',
  concepts: ['attack-surface', 'false-positive-triage', 'active-passive'],
  variants: ['takeover-cloud', 'takeover-pages', 'takeover-cdn'], provides: [], accepts: [],
  drawFacts, build, solve,
};
