/**
 * Threat intel 3: threat actors. Classify incident summaries by actor type and motivation, rank the incidents by the
 * capability they show using the tiers stated in Exhibit C (a team convention, not an official ranking),
 * pick insider-risk indicators from user activity (documented activity is the false-positive pool), and choose a hunt
 * hypothesis and a detection that survives infrastructure changes.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { choiceByLabel } from '../../solverView';
import { ev, multi, ordering, rowsTask, single } from '../helpers';

type Actor = 'nation' | 'crime' | 'hacktivist' | 'insider' | 'unskilled';
type Motive = 'espionage' | 'financial' | 'ideology' | 'revenge';
const ACTOR_TEXT: Record<Actor, string> = { nation: 'Nation-state', crime: 'Organized crime', hacktivist: 'Hacktivist', insider: 'Insider threat', unskilled: 'Script kiddie' };
const MOTIVE_TEXT: Record<Motive, string> = { espionage: 'Espionage', financial: 'Financial gain', ideology: 'Ideology or a cause', revenge: 'Revenge or grievance' };
/** motive null: the summary shows no motive (an unskilled attacker running a public tool), so it is never asked. */
const INCIDENTS: { actor: Actor; motive: Motive | null; text: string }[] = [
  { actor: 'nation', motive: 'espionage', text: 'Months of quiet access to engineering shares with a custom implant never seen before; bid documents for a defense contract were copied; no ransom, no public claim.' },
  { actor: 'nation', motive: 'espionage', text: 'Mail of the policy team was read for a year through a stolen token; the tools were bespoke and the operators worked to a fixed office-hours schedule.' },
  { actor: 'crime', motive: 'financial', text: 'Servers were encrypted overnight and a note demanded payment in cryptocurrency, threatening to publish stolen files on a leak site.' },
  { actor: 'crime', motive: 'financial', text: 'A supplier’s mailbox was taken over and used to change bank details on invoices; the money went to mule accounts abroad.' },
  { actor: 'hacktivist', motive: 'ideology', text: 'The public website was defaced with a slogan the day after a policy announcement, and a group claimed a denial-of-service attack on social media.' },
  { actor: 'hacktivist', motive: 'ideology', text: 'Staff names and emails were dumped on a paste site with a statement opposing the company’s environmental record.' },
  { actor: 'insider', motive: 'revenge', text: 'An administrator deleted backup jobs and changed shared passwords hours after a disciplinary meeting.' },
  { actor: 'unskilled', motive: null, text: 'A public proof-of-concept was run unchanged against the VPN, with the tool’s default user agent; every attempt failed on a patched system.' },
];
const CAPABILITY: Actor[] = ['unskilled', 'hacktivist', 'crime', 'nation'];
/** Capability tiers stated in Exhibit C: observable behaviour, not reputation, places an incident (convention). */
const TIERS = [
  'Tier 1: runs public tools or proof-of-concept code unchanged, and does not adapt when it fails.',
  'Tier 2: simple, visible attacks for publicity: defacement, denial-of-service claims, dumps of easily reached data.',
  'Tier 3: an organized operation run for profit: ransomware with a leak site, or payment fraud through mule accounts.',
  'Tier 4: custom tooling never seen before, and long, quiet access aimed at strategic information.',
  'Insider incidents are rated by the access they abuse, not by tooling, and get no tier.',
];

type Sig = 'outside-role' | 'bulk-resign' | 'dlp-off' | 'personal-mail' | 'usb';
type Decoy = 'quarter-end' | 'hr-files' | 'backup';
const SIG_TEXT: Record<Sig, string> = {
  'outside-role': 'Opened 40 payroll files; role is warehouse supervisor',
  'bulk-resign': 'Downloaded 12 GB of design files; resignation submitted last week',
  'dlp-off': 'Stopped the DLP agent service on their laptop',
  'personal-mail': 'Emailed the customer list to a personal webmail address',
  usb: 'Copied 3,000 files to an unregistered USB drive',
};
const DECOY_TEXT: Record<Decoy, { act: string; role: string; ok: string }> = {
  'quarter-end': { act: 'Ran bulk ledger exports from the finance system', role: 'Accountant', ok: 'Quarter-end close, approved overtime' },
  'hr-files': { act: 'Opened 60 employee records', role: 'HR business partner', ok: 'Annual review cycle' },
  backup: { act: 'Read 400 GB from the file server', role: 'Backup service account', ok: 'Nightly backup job' },
};

interface Facts { incidents: number[]; motiveIdx: number; sigs: Sig[]; decoys: Decoy[]; users: string[]; base: number; offset: number; level: Level; org: string; group: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const types = f.sample<Actor>(['nation', 'crime', 'hacktivist', 'insider', 'unskilled'], 4);
  const incidents = types.map((a) => f.pick(INCIDENTS.map((x, i) => [x, i] as const).filter(([x]) => x.actor === a)).at(1) as number);
  const decoys = f.sample<Decoy>(['quarter-end', 'hr-files', 'backup'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1])));
  const sigs = f.sample<Sig>(['outside-role', 'bulk-resign', 'dlp-off', 'personal-mail', 'usb'], level === 1 ? 2 : 3);
  return { incidents, motiveIdx: f.int(0, 3), sigs, decoys, users: distinct(6, () => username(f)), base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, -300, 330]) : 0, level, org: core?.org ?? f.pick(['Hollis Manufacturing', 'Arcadia Software', 'Pinecrest University', 'Calder Freight']), group: f.pick(['Group 14', 'Cluster K', 'Actor set 7']) };
}

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const inc = fa.incidents.map((i) => INCIDENTS[i]);
  const A = { id: 'A', kind: 'report' as const, title: 'Incident summaries from the sector sharing group', source: 'ISAC quarterly digest', lines: inc.map((x, i) => `I-${i + 1}: ${x.text}`) };
  const C = { id: 'C', kind: 'report' as const, title: 'Capability tiers used in threat briefings', source: 'Threat intelligence team standard', lines: TIERS };
  interface Row { t: number; user: string; role: string; act: string; ok: string; site: 'HQ' | 'Branch'; kind: string }
  const roles: Record<Sig, string> = { 'outside-role': 'Warehouse supervisor', 'bulk-resign': 'Design engineer', 'dlp-off': 'Sales manager', 'personal-mail': 'Account executive', usb: 'Lab technician' };
  // Every decoy offered as an option is in Exhibit B (an option nobody did could be eliminated without analysis).
  const allD: Decoy[] = ['quarter-end', 'hr-files', 'backup'];
  const shownDecoys = [...fa.decoys, ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, Math.max(0, 4 - fa.sigs.length - fa.decoys.length))];
  const rows: Row[] = [
    ...fa.sigs.map((s, i) => ({ t: fa.base + n.int(-600, 600) * MIN + n.int(0, 59) * SEC, user: fa.users[i], role: roles[s], act: SIG_TEXT[s], ok: '-', site: n.pick(['HQ', 'Branch'] as const), kind: s })),
    ...shownDecoys.map((d, i) => ({ t: fa.base + n.int(-600, 600) * MIN + n.int(0, 59) * SEC, user: d === 'backup' ? 'svc_backup' : fa.users[3 + i], role: DECOY_TEXT[d].role, act: DECOY_TEXT[d].act, ok: DECOY_TEXT[d].ok, site: n.pick(['HQ', 'Branch'] as const), kind: d })),
  ].sort((a, b) => a.t - b.t);
  const stamp = (x: Row) => (fa.offset && x.site === 'Branch' ? iso(x.t, fa.offset) : iso(x.t));
  const B = { id: 'B', kind: 'table' as const, title: fa.offset ? 'User activity flagged by analytics (HQ in UTC; Branch in local time, offset shown)' : 'User activity flagged by analytics (UTC)', source: 'User behaviour analytics',
    lines: table(['time', 'site', 'user', 'role', 'activity', 'approval or context'], rows.map((x) => [stamp(x), x.site, x.user, x.role, x.act, x.ok])) };
  const bL = (pred: (x: Row) => boolean) => rows.flatMap((x, i) => (pred(x) ? [i + 3] : []));
  const tag = { topic: 'intel' as const };
  const tasks = [];
  const actorChoices = (Object.keys(ACTOR_TEXT) as Actor[]).map((a) => ({ id: `a-${a}`, text: ACTOR_TEXT[a] }));
  const clue: Record<Actor, string> = { nation: 'bespoke tools, long dwell time and theft of strategic information without any payment demand', crime: 'a direct money motive and an organized operation', hacktivist: 'a public claim tied to a cause', insider: 'misuse of legitimate, trusted access', unskilled: 'an unmodified public tool that failed against a patched system' };

  tasks.push(rowsTask('dropdown', { ...tag, id: 'actors', exhibitRefs: ['A'], concept: 'threat-actors', prompt: 'Classify the likely actor type behind each incident in Exhibit A.', choices: actorChoices,
    rows: inc.map((x, i) => ({ id: `ia-${i}`, label: `I-${i + 1}`, correct: `a-${x.actor}`, why: `I-${i + 1} shows ${clue[x.actor]}: ${ACTOR_TEXT[x.actor].toLowerCase()}.` })),
    reason: 'Actor types differ in motivation and capability: nation-states seek intelligence with bespoke tools and patience, organized crime seeks money, hacktivists want publicity for a cause, insiders abuse trusted access, and script kiddies run public tools as-is.',
    takeaway: 'Motive plus capability points to the actor type.',
    hints: ['Ask what each attacker wanted.', 'Custom tools and long, quiet access suggest the most capable actor.'],
    evidence: [ev('A', inc.map((_, i) => i + 1))], plausible: ['a-crime'] }, o));

  // The script-kiddie summary shows no motive, so the question moves to the next incident.
  const mi = inc[fa.motiveIdx].motive ? fa.motiveIdx : (fa.motiveIdx + 1) % inc.length;
  const mx = inc[mi];
  const motive = mx.motive as Motive;
  const motiveClue: Record<Motive, string> = { espionage: 'strategic information was copied over a long, quiet operation, and nothing was demanded or claimed', financial: 'the actor demanded or diverted money', ideology: 'a public claim tied to a cause', revenge: 'deliberate damage right after a disciplinary meeting' };
  tasks.push(single({ ...tag, id: 'motive', exhibitRefs: ['A'], concept: 'threat-actors', prompt: `What was the most likely motivation behind I-${mi + 1}?`,
    options: (Object.keys(MOTIVE_TEXT) as Motive[]).map((m) => ({ id: `m-${m}`, text: MOTIVE_TEXT[m], why: m === motive ? `Correct: in I-${mi + 1}, ${motiveClue[m]}.` : m === 'espionage' ? 'No strategic information was the aim here.' : m === 'financial' ? 'Nothing here points to an attempt to make money.' : m === 'ideology' ? 'No cause was claimed or publicized.' : 'There is no sign of a personal grievance.' })),
    correct: `m-${motive}`,
    reason: `Motivation is read from what the actor did and did not do: ${motiveClue[motive]}.`,
    takeaway: 'Look at what was taken, demanded or claimed.',
    hints: [`Reread I-${mi + 1}: what did the actor get?`, 'Was there a payment demand or a public claim?'],
    evidence: [ev('A', [mi + 1])], plausible: [motive === 'espionage' ? 'm-financial' : 'm-espionage'] }, o));

  tasks.push(multi({ ...tag, id: 'insider', exhibitRefs: ['B'], concept: 'insider-threat', prompt: `Which flagged activities are real insider-risk indicators? Select ${fa.sigs.length}.`,
    options: [
      ...fa.sigs.map((s) => ({ id: `s-${s}`, text: SIG_TEXT[s], why: `Correct: ${{ 'outside-role': 'access to data far outside the person’s role', 'bulk-resign': 'bulk collection right before leaving', 'dlp-off': 'deliberately disabling a monitoring control', 'personal-mail': 'sending company data to a personal account', usb: 'mass copying to unregistered removable media' }[s]}, with no approval.` })),
      ...shownDecoys.map((d) => ({ id: `d-${d}`, text: DECOY_TEXT[d].act, why: `${DECOY_TEXT[d].ok} explains this, and it fits the ${DECOY_TEXT[d].role.toLowerCase()} role.` })),
    ], correct: fa.sigs.map((s) => `s-${s}`),
    reason: 'Insider risk shows as access that does not fit the role, collection before departure, evading controls and moving data out. Quarter-end exports, HR staff reading HR records and backups are normal when the role or an approval explains them.',
    takeaway: 'Role, context and approvals separate insider risk from normal work.',
    hints: ['Does the activity fit the person’s role?', 'Is there an approval or business reason in the last column?'],
    evidence: [ev('B', bL((x) => fa.sigs.includes(x.kind as Sig)))], plausible: [`d-${fa.decoys[0]}`] }, o));

  // Rank the incidents (not actor types in general) by the tiers stated in Exhibit C; insider incidents get no tier.
  const tiered = inc.map((x, i) => ({ x, i })).filter(({ x }) => CAPABILITY.includes(x.actor)).sort((a, b) => CAPABILITY.indexOf(a.x.actor) - CAPABILITY.indexOf(b.x.actor));
  const tierOf = (a: Actor) => CAPABILITY.indexOf(a) + 1;
  const tierWhy: Record<Actor, string> = { unskilled: 'a public proof-of-concept run unchanged that failed', hacktivist: 'a simple, visible attack for publicity', crime: 'an organized operation for profit', nation: 'custom tooling and long, quiet access', insider: '' };
  tasks.push(ordering({ ...tag, id: 'capability', exhibitRefs: ['A', 'C'], concept: 'threat-actors', prompt: `Using the tiers in Exhibit C, order these incidents by the capability they show, lowest first.`,
    items: tiered.map(({ x, i }) => ({ id: `c-${x.actor}`, text: `I-${i + 1}`, why: `I-${i + 1} is Tier ${tierOf(x.actor)}: ${tierWhy[x.actor]}.` })),
    correctOrder: tiered.map(({ x }) => `c-${x.actor}`),
    reason: `Place each incident by the behaviour Exhibit C describes: ${tiered.map(({ x, i }) => `I-${i + 1} Tier ${tierOf(x.actor)}`).join(', ')}. The tiers are this team’s convention for briefings; the exam objectives list actor types without ranking them, and capable groups exist in every type.`,
    takeaway: 'Rate an incident by the capability it shows, against a stated scale.',
    hints: ['Match each incident to the behaviour in one tier.', 'Custom tools and months of quiet access are the top tier.'],
    evidence: [ev('A', tiered.map(({ i }) => i + 1)), ev('C', [...new Set(tiered.map(({ x }) => tierOf(x.actor)))].sort((a, b) => a - b))] }, o));

  // Hunt and detection questions rest on the intel quoted in the prompt, not on a line of the exhibits.
  tasks.push(single({ ...tag, id: 'hunt', exhibitRefs: ['A'], concept: 'threat-hunting', prompt: `Intel says ${fa.group} creates scheduled tasks named like updaters that launch HTTPS beacons. Which is the best hunt hypothesis?`,
    options: [
      { id: 'h-hyp', text: 'Updater-named scheduled tasks on our hosts are launching HTTPS beacons', why: 'Correct: a specific, testable statement built from the intel, which task and network data can confirm or refute.' },
      { id: 'h-vague', text: `${fa.group} may already be present somewhere in our network environment`, why: 'Too vague to test: it names no behaviour or data source to search.' },
      { id: 'h-wait', text: 'Our EDR will raise an alert on its own if the group is ever present here', why: 'Hunting starts from the assumption that detections may have missed it.' },
      { id: 'h-feed', text: `Block every IP address ever linked to ${fa.group} at the perimeter firewall`, why: 'Blocking is a response; it tests nothing and IPs change quickly.' },
    ], correct: 'h-hyp',
    reason: 'Threat hunting starts with a hypothesis drawn from intelligence about adversary behaviour, then searches the data to prove or disprove it.',
    takeaway: 'Hunt = testable hypothesis from intel, then search the data.',
    hints: ['Which option can be proven true or false with data?', 'Hunting assumes alerts can miss things.'],
    evidence: [], plausible: ['h-vague'] }, o));

  tasks.push(single({ ...tag, id: 'detect', exhibitRefs: ['A'], concept: 'pyramid-of-pain', prompt: `Intel says ${fa.group} creates scheduled tasks named like updaters that launch HTTPS beacons. Which detection is most likely to keep working after the group changes its servers, domains and malware builds?`,
    options: [
      { id: 'd-ttp', text: 'Alert on new scheduled tasks that start HTTPS beacons', why: 'Correct: it detects behaviour (a TTP), which the group cannot change as easily as servers or files.' },
      { id: 'd-ip', text: 'Block the group’s C2 address from last month’s report at the firewall', why: 'New infrastructure means a new address; the block stops working.' },
      { id: 'd-hash', text: 'Block the SHA-256 hash of the latest sample on every endpoint', why: 'A recompiled sample has a new hash.' },
      { id: 'd-domain', text: `Sinkhole the C2 domain named in the last ${fa.group} report`, why: 'Domains are cheap to replace.' },
    ], correct: 'd-ttp',
    reason: 'Hashes, addresses and domains sit low on the Pyramid of Pain and change with each campaign. Behavioural detections cover the technique itself.',
    takeaway: 'Detect behaviour to survive infrastructure changes.',
    hints: ['Which option does not depend on a specific server or file?', 'Think Pyramid of Pain.'],
    evidence: [], plausible: ['d-domain'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'intel-actor', title: ph.pick(['Threat actor profiling', 'Who is behind it?', 'Actors, motives and insider risk', 'Sector threat briefing review']),
    intro: ph.pick(['The sector sharing group published its quarterly incident digest.', 'Leadership asked which kinds of attackers the company should worry about.', 'User behaviour analytics flagged several staff this week.', 'You are preparing a threat briefing and a hunt plan.']),
    context: ph.pick([`${fa.org} belongs to a sector ISAC that shares incident summaries.`, `${fa.org} recently announced layoffs in two departments.`, `${fa.org} has staff at a head office and a branch in another time zone.`]),
    variant: `set-${inc.map((x) => x.actor[0]).join('')}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'For each incident, note what the actor took, demanded or claimed, and how capable they looked.', evidenceRefs: [ev('A', inc.map((_, i) => i + 1))] },
      { text: 'In Exhibit B, rule out activity that the role or an approval explains.', evidenceRefs: [ev('B', bL((x) => x.ok !== '-'))] },
      { text: 'Insider indicators: activity outside role, collection before leaving, disabling controls, data to personal channels.', evidenceRefs: [ev('B', bL((x) => x.ok === '-'))] },
      { text: 'Candidates lose points by calling every money-related incident organized crime, or flagging activity that the user’s role or an approval explains.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['intel-actor', fa.incidents.join(','), fa.sigs.join(',')],
  };
}

/*
 * Solver: an analyst's reading of each summary (its own cue table, tried in order: the nation-state summary says "no
 * ransom, no public claim", so bespoke tooling is checked first), the typical-capability ranking, and the Pyramid of Pain.
 */
const ACTOR_CUES: [RegExp, string][] = [
  [/custom implant|bespoke/, 'Nation-state'], [/disciplinary meeting/, 'Insider threat'], [/proof-of-concept was run unchanged|default user agent/, 'Script kiddie'],
  [/defaced|slogan|statement opposing/, 'Hacktivist'], [/demanded payment|bank details|mule accounts/, 'Organized crime'],
];
const MOTIVE_CUES: [RegExp, string][] = [
  [/disciplinary meeting/, 'Revenge or grievance'], [/bid documents|was read for a year/, 'Espionage'], [/slogan|statement opposing/, 'Ideology or a cause'],
  [/demanded payment|bank details|mule accounts/, 'Financial gain'],
];
const TIER_CUES: [RegExp, number][] = [
  [/proof-of-concept was run unchanged/, 1], [/defaced|statement opposing|paste site/, 2], [/leak site|mule accounts/, 3], [/custom implant|bespoke/, 4],
];
const PAIN: [RegExp, number][] = [[/scheduled task|process that|behaviour/i, 5], [/domain/i, 2], [/address|\bIP\b/i, 1], [/hash/i, 0]];
function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const problems: string[] = [];
  const summary = (label: string) => A.lines.find((l) => l.startsWith(`${label}: `)) ?? '';
  const cue = (table: [RegExp, string][], s: string) => { const hit = table.find(([re]) => re.test(s))?.[1]; if (!hit) problems.push(`no cue in: ${s}`); return hit ?? ''; };
  const rows = B.lines.slice(2).map(cells).map((c) => ({ act: c[4], ok: c[5] }));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const ac = t('actors'); if (ac) keys.actors = { rows: Object.fromEntries((ac.rows ?? []).map((row) => [row.id, choiceByLabel(ac, cue(ACTOR_CUES, summary(row.label))) ?? '?'])) };
  const mo = t('motive'); if (mo) keys.motive = { ids: [choiceByLabel(mo, cue(MOTIVE_CUES, summary(/I-\d+/.exec(mo.prompt)![0])))!] };
  // Insider indicators: flagged activity with no approval or business context.
  const ins = t('insider'); if (ins) keys.insider = { ids: ins.options.filter((op) => rows.some((x) => x.act === op.text && x.ok === '-')).map((op) => op.id) };
  const ca = t('capability');
  if (ca) {
    // Tier from Exhibit C's stated criteria, matched against each incident's summary.
    if (!C || !TIERS.every((l) => C.lines.includes(l))) problems.push('capability: Exhibit C does not state the tiers');
    const tier = (label: string) => { const s = summary(label); const hit = TIER_CUES.find(([re]) => re.test(s))?.[1]; if (!hit) problems.push(`capability: no tier for ${label}`); return hit ?? 0; };
    keys.capability = { ids: [...ca.options].sort((a, b) => tier(a.text) - tier(b.text)).map((op) => op.id) };
  }
  // A hypothesis is a testable statement: not a response (block/disable), not reliance on alerts, not a vague possibility.
  const hu = t('hunt'); if (hu) keys.hunt = { ids: hu.options.filter((op) => !/^(Block|Disable)\b|alert on its own|may already be/.test(op.text)).map((op) => op.id) };
  const de = t('detect');
  if (de) { const lvl = (s: string) => PAIN.find(([re]) => re.test(s))?.[1] ?? -1; const top = Math.max(...de.options.map((op) => lvl(op.text))); keys.detect = { ids: de.options.filter((op) => lvl(op.text) === top).map((op) => op.id) }; }
  return { keys, problems };
}

export const actors: PbqTemplate<Facts> = {
  id: 'intel-actor', version: 6, topic: 'intel', domain: 'Security Operations', name: 'Threat actors, motives, insider risk and hunting',
  concepts: ['threat-actors', 'insider-threat', 'threat-hunting', 'pyramid-of-pain'],
  variants: ['set-<initials of the four actor types shown>'], provides: [], accepts: [],
  drawFacts, build, solve,
};
