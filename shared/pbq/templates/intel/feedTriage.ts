/**
 * Threat intel 2: working with an IOC feed. Apply the feed policy (confidence, age, shared infrastructure) to decide
 * what to block, find the host that contacted an actionable indicator, the Pyramid of Pain, TLP sharing limits,
 * intelligence types (strategic / operational / tactical) and source types.
 */
import { DIFFICULTY, LEGACY_LOG_CAP } from '../../difficulty';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, distinct, fakeHash } from '../../engines/pools';
import { day, drawBaseTime, iso, syslog, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { choiceByLabel } from '../../solverView';
import { ev, multi, ordering, rowsTask, single } from '../helpers';

type Decoy = 'stale' | 'shared' | 'lowconf';
type Tlp = 'RED' | 'AMBER+STRICT' | 'AMBER' | 'GREEN' | 'CLEAR';
const TLP_SCOPE: Record<Tlp, string> = {
  RED: 'Only the people who received it directly',
  'AMBER+STRICT': 'Only within your own organization',
  AMBER: 'Your organization and its clients, need-to-know',
  GREEN: 'Peers in your community, not public channels',
  CLEAR: 'Anyone, including public posts',
};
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

interface Ind { value: string; type: string; conf: 'High' | 'Medium' | 'Low'; age: number; tag: string; role: 'action' | Decoy }
interface Facts { inds: Ind[]; hosts: string[]; hit: number; sharedHosts: number[]; tlp: Tlp; base: number; level: Level; org: string; feed: string; pyr: number[]; types: number[]; srcs: number[] }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const decoys = f.sample<Decoy>(['stale', 'shared', 'lowconf'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1])));
  const doms = f.sample(EXT_DOMAINS, 4);
  const ips = distinct(4, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`);
  const inds: Ind[] = [
    { value: core?.c2Domain ?? doms[0], type: 'domain', conf: 'High', age: f.int(1, 10), tag: 'C2', role: 'action' },
    { value: ips[0], type: 'ipv4', conf: f.pick(['High', 'Medium'] as const), age: f.int(2, 25), tag: 'C2', role: 'action' },
    { value: fakeHash(f, 64), type: 'sha256', conf: 'High', age: f.int(1, 20), tag: 'loader', role: 'action' },
  ];
  if (decoys.includes('stale')) inds.push({ value: doms[1], type: 'domain', conf: 'High', age: f.int(200, 400), tag: 'C2', role: 'stale' });
  if (decoys.includes('shared')) inds.push({ value: ips[1], type: 'ipv4', conf: 'Medium', age: f.int(1, 15), tag: 'shared hosting / CDN', role: 'shared' });
  if (decoys.includes('lowconf')) inds.push({ value: doms[2], type: 'domain', conf: 'Low', age: f.int(1, 15), tag: 'phishing', role: 'lowconf' });
  // The always-present stale indicator is an old hash half the time, so the hash type alone never marks an answer.
  inds.push(f.chance(0.5)
    ? { value: fakeHash(f, 64), type: 'sha256', conf: 'High', age: f.int(45, 120), tag: 'loader', role: 'stale' }
    : { value: ips[2], type: 'ipv4', conf: 'Medium', age: f.int(45, 120), tag: 'scanner', role: 'stale' });
  const hosts = distinct(5, () => `WS-${f.pick(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'MKT'])}-${String(f.int(1, 150)).padStart(3, '0')}`);
  return {
    inds: f.shuffle(inds), hosts, hit: f.int(0, 4), sharedHosts: f.sample([0, 1, 2, 3, 4], 3), tlp: f.pick<Tlp>(['RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR']),
    base: core?.baseTime ?? drawBaseTime(f), level, org: core?.org ?? f.pick(['Northwind Health', 'Brightwater Credit Union', 'Larkspur County Services', 'Calder Freight']),
    feed: f.pick(['partner feed', 'ISAC feed', 'vendor feed']), pyr: f.sample([0, 1, 2, 3, 4, 5], 4).sort((a, b) => a - b), types: f.sample([0, 1, 2, 3, 4, 5], 3), srcs: f.sample([0, 1, 2, 3, 4], 4),
  };
}

const actionable = (x: Pick<Ind, 'conf' | 'age' | 'tag'>) => x.conf !== 'Low' && x.age <= 30 && !/shared/.test(x.tag);

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const k = DIFFICULTY[level];
  const DAY = 86_400_000;
  const A = { id: 'A', kind: 'table' as const, title: `Indicators from the ${fa.feed} (report date ${day(fa.base)})`, source: 'Threat intelligence platform', ordered: false,
    lines: table(['Indicator', 'Type', 'Confidence', 'Last seen', 'Tag'], fa.inds.map((x) => [x.value, x.type, x.conf, day(fa.base - x.age * DAY), x.tag])) };
  const hitInd = fa.inds.find((x) => x.role === 'action' && x.type !== 'sha256')!;
  interface L { t: number; seq: number; host: string; dest: string; dns: boolean; kind: string }
  const E: L[] = [];
  let seq = 0;
  const t0 = fa.base + 2 * 3600_000;
  for (let i = 0; i < 3; i++) E.push({ t: t0 + i * n.int(50, 70) * SEC, seq: seq++, host: fa.hosts[fa.hit], dest: hitInd.value, dns: false, kind: 'hit' });
  const shared = fa.inds.find((x) => x.role === 'shared');
  if (shared) for (const h of fa.sharedHosts) E.push({ t: t0 + n.int(-30, 30) * MIN, seq: seq++, host: fa.hosts[h], dest: shared.value, dns: false, kind: 'shared' });
  const stale = fa.inds.find((x) => x.role === 'stale' && x.type === 'domain');
  if (stale) E.push({ t: t0 + n.int(-30, 30) * MIN, seq: seq++, host: fa.hosts[(fa.hit + 1) % 5], dest: stale.value, dns: false, kind: 'stale' });
  const nNoise = Math.max(6, Math.min(LEGACY_LOG_CAP[level] - E.length - 2, n.int(k.noise[0], k.noise[1])));
  // The first five noise lines cycle through every host, so each host offered in the host task appears in Exhibit B.
  for (let i = 0; i < nNoise; i++) E.push({ t: t0 + n.int(-40, 40) * MIN + n.int(0, 59) * SEC, seq: seq++, host: i < fa.hosts.length ? fa.hosts[i] : n.pick(fa.hosts), dest: n.pick(BENIGN_DOMAINS), dns: level === 3 && n.chance(0.4), kind: 'noise' });
  if (level === 3) E.push({ t: t0 - 2 * SEC, seq: seq++, host: fa.hosts[fa.hit], dest: hitInd.value, dns: true, kind: 'hit' });
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const B = { id: 'B', kind: 'log' as const, title: level === 3 ? 'Proxy log and DNS log, merged (both UTC)' : 'Web proxy log (UTC)', source: level === 3 ? 'Proxy and DNS servers' : 'Web proxy',
    lines: E.map((e) => (e.dns ? `${syslog(e.t)} dns01 query ${e.dest} A from client=${e.host}` : `${iso(e.t)} proxy01 client=${e.host} CONNECT ${e.dest}:443 status=200`)) };
  const C = { id: 'C', kind: 'report' as const, title: 'Feed policy and sharing note', source: 'Intel team wiki', lines: [
    'Blocking policy for feed indicators:',
    '- Block only indicators with High or Medium confidence.',
    '- Block only indicators last seen in the 30 days before the report date.',
    '- Never block indicators tagged as shared infrastructure; monitor them instead.',
    `Sharing: the analyst report that came with this feed is marked TLP:${fa.tlp}.`,
  ] };
  const aL = (pred: (x: Ind) => boolean) => fa.inds.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const bL = (pred: (e: L) => boolean) => E.flatMap((e, i) => (pred(e) ? [i + 1] : []));
  const tag = { topic: 'intel' as const };
  const tasks = [];
  const act = fa.inds.filter((x) => x.role === 'action');
  const decoyInds = fa.inds.filter((x) => x.role !== 'action');

  tasks.push(multi({ ...tag, id: 'block', exhibitRefs: ['A', 'C'], concept: 'ioc-matching', prompt: `Under the policy in Exhibit C, which indicators should be blocked? Select ${act.length}.`,
    options: fa.inds.map((x) => ({ id: `i-${x.value.slice(0, 16)}`, text: x.type === 'sha256' ? `${x.value.slice(0, 16)}… (sha256)` : x.value, why: x.role === 'action' ? `Correct: ${x.type === 'sha256' ? 'the hash' : x.value} has ${x.conf} confidence, was last seen ${x.age} ${x.age === 1 ? 'day' : 'days'} before the report and is not shared infrastructure.` : x.role === 'shared' ? 'Tagged shared hosting / CDN: blocking it would cut off legitimate sites, so monitor it instead.' : x.conf === 'Low' ? 'Low confidence: the policy does not allow blocking it.' : `Last seen ${x.age} ${x.age === 1 ? 'day' : 'days'} before the report, outside the 30-day window: the indicator has likely moved on.` })),
    correct: act.map((x) => `i-${x.value.slice(0, 16)}`),
    reason: 'Indicators decay: addresses and domains get reused, and shared infrastructure hosts many innocent sites. A policy on confidence, age and sharing keeps the block list from breaking business traffic.',
    takeaway: 'Block fresh, confident, specific indicators; monitor the rest.',
    hints: ['Check confidence, then the last-seen date against the report date.', 'Look for the shared-infrastructure tag.'],
    evidence: [ev('A', aL((x) => x.role === 'action'))], plausible: decoyInds.slice(0, 1).map((x) => `i-${x.value.slice(0, 16)}`) }, o));

  tasks.push(single({ ...tag, id: 'host', exhibitRefs: ['A', 'B', 'C'], concept: 'ioc-matching', prompt: 'Which host contacted an indicator that the policy says to block?',
    options: (fa.hit < 4 ? fa.hosts.slice(0, 4) : [...fa.hosts.slice(0, 3), fa.hosts[4]]).map((h) => ({ id: `h-${h}`, text: h, why: h === fa.hosts[fa.hit] ? `Correct: ${h} connected to ${hitInd.value}, an actionable ${hitInd.type} indicator.` : E.some((e) => e.host === h && e.kind === 'shared') ? `${h} only reached ${shared?.value}, which is shared infrastructure.` : E.some((e) => e.host === h && e.kind === 'stale') ? `${h} reached ${stale?.value}, but that indicator is stale.` : `${h} only visited ordinary sites.` })),
    correct: `h-${fa.hosts[fa.hit]}`,
    reason: `${fa.hosts[fa.hit]} made repeated connections to ${hitInd.value}. That indicator passes every policy test, so this is the sighting to escalate; the others match stale or shared indicators.`,
    takeaway: 'A sighting matters when the indicator is actionable.',
    hints: ['List the actionable indicators first.', 'Then search Exhibit B for each.'],
    evidence: [ev('B', bL((e) => e.kind === 'hit'))], plausible: shared ? [`h-${fa.hosts[fa.sharedHosts.find((h) => h !== fa.hit) ?? 0]}`].filter((id) => id !== `h-${fa.hosts[fa.hit]}`) : [] }, o));

  const pyr = fa.pyr.map((i) => PYRAMID[i]);
  tasks.push(ordering({ ...tag, id: 'pyramid', exhibitRefs: ['A'], concept: 'pyramid-of-pain', prompt: 'Order these indicator types by how much pain blocking them causes the adversary, least first.',
    items: pyr.map((p, i) => ({ id: `p-${PYRAMID.indexOf(p)}`, text: p, why: `Level ${PYRAMID.indexOf(p) + 1} of 6 on the Pyramid of Pain: ${i === 0 ? 'the easiest of these for an attacker to change' : i === pyr.length - 1 ? 'the hardest of these to change' : 'between the others'}.` })),
    correctOrder: pyr.map((p) => `p-${PYRAMID.indexOf(p)}`),
    reason: 'Hashes change with one recompile and addresses with a new server, but tools and especially TTPs take real effort to replace. Detections higher on the pyramid last longer.',
    takeaway: 'Hash < IP < domain < artifacts < tools < TTPs.',
    hints: ['Which is trivial for an attacker to change?', 'Behaviour (TTPs) is the hardest to change.'],
    // The indicator types come from Exhibit A, but no single line answers the ordering: no evidence lines to highlight.
    evidence: [] }, o));

  const tlpOpts: Tlp[] = [fa.tlp, ...o.sample((['RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR'] as Tlp[]).filter((x) => x !== fa.tlp), 3)];
  tasks.push(single({ ...tag, id: 'tlp', exhibitRefs: ['C'], concept: 'tlp', prompt: 'Under TLP 2.0, who may you share the analyst report described in Exhibit C with?',
    options: tlpOpts.map((x) => ({ id: `tl-${x}`, text: TLP_SCOPE[x], why: x === fa.tlp ? `Correct: that is the TLP:${x} audience.` : `That is the audience for TLP:${x}, not TLP:${fa.tlp}.` })),
    correct: `tl-${fa.tlp}`,
    reason: `The report is TLP:${fa.tlp}. TLP 2.0: RED = named recipients only; AMBER+STRICT = own organization; AMBER = own organization and its clients; GREEN = community; CLEAR = public.`,
    takeaway: 'RED < AMBER+STRICT < AMBER < GREEN < CLEAR.',
    hints: ['Find the TLP label in Exhibit C.', 'AMBER+STRICT is narrower than AMBER.'],
    evidence: [ev('C', [5])], plausible: [`tl-${tlpOpts.find((x) => x !== fa.tlp)}`] }, o));

  const types = fa.types.map((i) => INTEL_TYPES[i]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'types', exhibitRefs: ['A'], concept: 'intel-types', prompt: 'Classify each product as strategic, operational or tactical intelligence.',
    choices: [{ id: 't-strat', text: 'Strategic' }, { id: 't-oper', text: 'Operational' }, { id: 't-tact', text: 'Tactical' }],
    rows: types.map((x, i) => ({ id: `ty-${i}`, label: x.label, correct: x.kind, why: `“${x.label}” is ${x.kind === 't-strat' ? 'strategic: high-level trends and risk for leadership decisions' : x.kind === 't-oper' ? 'operational: how a specific campaign or actor operates' : 'tactical: machine-usable indicators and rules for defenders'}.` })),
    reason: 'Strategic intelligence informs leadership about trends and risk; operational intelligence describes specific campaigns and actor behaviour; tactical intelligence is indicators and signatures for tools.',
    takeaway: 'Strategic = why/who for leaders; operational = how a campaign works; tactical = indicators.',
    hints: ['Who is the audience of each product?', 'Indicators and rules are tactical.'],
    evidence: [], plausible: ['t-oper'] }, o));

  const srcs = fa.srcs.map((i) => SOURCES[i]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'sources', exhibitRefs: ['A'], concept: 'intel-types', prompt: 'Classify each intelligence source.',
    choices: [{ id: 'src-osint', text: 'Open source' }, { id: 'src-isac', text: 'Information-sharing community (ISAC)' }, { id: 'src-comm', text: 'Commercial' }, { id: 'src-int', text: 'Internal' }],
    rows: srcs.map((x, i) => ({ id: `so-${i}`, label: x.label, correct: x.kind, why: x.kind === 'src-osint' ? `Publicly available to anyone, so “${x.label}” is open source.` : x.kind === 'src-isac' ? 'Shared among members of a sector community: ISAC.' : x.kind === 'src-comm' ? 'Bought from a vendor: commercial.' : 'Produced from your own environment: internal.' })),
    reason: 'Open-source intelligence is public; ISACs share within a trusted sector; commercial feeds are paid; internal intelligence comes from your own incidents and telemetry and is often the most relevant.',
    takeaway: 'Know the source type: it affects trust, cost and sharing rules.',
    hints: ['Is it public, paid, shared among members or your own?', 'A government website is public.'],
    evidence: [], plausible: ['src-isac'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'intel-feed', title: ph.pick(['IOC feed triage', 'What should we block?', 'Threat intel feed review', 'Indicators to action']),
    intro: ph.pick([`A new batch of indicators arrived from the ${fa.feed}.`, 'The firewall team asked which feed indicators they should block today.', 'A proxy alert matched an indicator from this morning’s feed.', 'You are reviewing the intel team’s feed policy with a new analyst.']),
    context: ph.pick([`${fa.org} blocks feed indicators automatically only when they pass its policy.`, `${fa.org} belongs to a sector ISAC and buys one commercial feed.`, `${fa.org} shares intelligence with clients only where TLP allows.`]),
    variant: `tlp-${fa.tlp.toLowerCase()}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Apply the three policy tests in Exhibit C to every indicator in Exhibit A.', evidenceRefs: [ev('C', [2, 3, 4])] },
      { text: `Actionable: ${act.map((x) => x.type === 'sha256' ? `the hash ${x.value.slice(0, 16)}…` : x.value).join(', ')}.`, evidenceRefs: [ev('A', aL((x) => x.role === 'action'))] },
      { text: `${fa.hosts[fa.hit]} contacted ${hitInd.value}.`, evidenceRefs: [ev('B', bL((e) => e.kind === 'hit'))] },
      { text: 'Candidates lose points by blocking stale or shared indicators or by over-sharing a TLP-marked report.' },
    ],
    meta: { falsePositives: decoyInds.length - 1, mixedFormat: level === 3 },
    fingerprint: ['intel-feed', hitInd.value, fa.hosts[fa.hit], fa.tlp],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const report = Date.parse(/report date (\d{4}-\d{2}-\d{2})/.exec(A.title)![1]);
  const inds = A.lines.slice(2).map(cells).map((c) => ({ value: c[0], type: c[1], conf: c[2] as 'High' | 'Medium' | 'Low', age: Math.round((report - Date.parse(c[3])) / 86_400_000), tag: c[4] }));
  const act = inds.filter(actionable);
  const hits = B.lines.flatMap((l) => { const h = /client=(\S+)/.exec(l)?.[1]; const d = /CONNECT (\S+):443/.exec(l)?.[1] ?? /query (\S+) A/.exec(l)?.[1]; return h && d ? [{ host: h, dest: d }] : []; });
  const hitHosts = new Set(hits.filter((h) => act.some((a) => a.value === h.dest)).map((h) => h.host));
  if (hitHosts.size !== 1) return { keys: {}, problems: [`expected one host hitting an actionable indicator, found ${hitHosts.size}`] };
  const tlp = /TLP:(\S+?)\.$/.exec(C.lines[4])![1] as Tlp;
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const bl = t('block'); if (bl) keys.block = { ids: bl.options.filter((op) => act.some((a) => op.text === a.value || (a.type === 'sha256' && op.text === `${a.value.slice(0, 16)}… (sha256)`))).map((op) => op.id) };
  const ho = t('host'); if (ho) keys.host = { ids: ho.options.filter((op) => hitHosts.has(op.text)).map((op) => op.id) };
  const py = t('pyramid'); if (py) keys.pyramid = { ids: [...py.options].sort((a, b) => PYRAMID.indexOf(a.text) - PYRAMID.indexOf(b.text)).map((op) => op.id) };
  const tl = t('tlp'); if (tl) keys.tlp = { ids: [tl.options.find((op) => op.text === TLP_SCOPE[tlp])!.id] };
  // Intel type by audience and content: indicators and rules for tools are tactical, a specific campaign is operational,
  // trends and risk for leaders are strategic. Source type by who can get it: public, members only, paid, or your own.
  const typeOf = (s: string) => (/addresses and file hashes|rules for/.test(s) ? 'Tactical' : /campaign/.test(s) ? 'Operational' : /board|assessment|trends/.test(s) ? 'Strategic' : '');
  const srcOf = (s: string) => (/members-only/.test(s) ? 'Information-sharing community (ISAC)' : /paid/.test(s) ? 'Commercial' : /your own/.test(s) ? 'Internal' : /public|posted on its website/.test(s) ? 'Open source' : '');
  const ty = t('types'); if (ty) keys.types = { rows: Object.fromEntries((ty.rows ?? []).map((row) => [row.id, choiceByLabel(ty, typeOf(row.label)) ?? '?'])) };
  const so = t('sources'); if (so) keys.sources = { rows: Object.fromEntries((so.rows ?? []).map((row) => [row.id, choiceByLabel(so, srcOf(row.label)) ?? '?'])) };
  return { keys, problems: [] };
}

export const feedTriage: PbqTemplate<Facts> = {
  id: 'intel-feed', version: 7, topic: 'intel', domain: 'Security Operations', name: 'IOC feed policy, Pyramid of Pain, TLP and intel types',
  concepts: ['ioc-matching', 'pyramid-of-pain', 'tlp', 'intel-types'],
  variants: ['tlp-red', 'tlp-amber+strict', 'tlp-amber', 'tlp-green', 'tlp-clear'], provides: [], accepts: [],
  drawFacts, build, solve,
};
