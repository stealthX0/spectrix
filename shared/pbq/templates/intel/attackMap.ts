/**
 * Threat intel 1: map observed behaviours to ATT&CK tactics/techniques (vetted table only), order them on the Kill
 * Chain, assign Diamond Model vertices, and match an IOC feed against local sightings (stale/shared = false positives).
 */
import { DIFFICULTY } from '../../difficulty';
import { DIAMOND, KILL_CHAIN, TACTICS, TECHNIQUES, tacticName, technique } from '../../constants/attack';
import { choiceByLabel } from '../../solverView';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, distinct } from '../../engines/pools';
import { day, drawBaseTime, hms, MIN } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { ATTACK_ATTRIBUTION } from '../../topics';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, ordering, rowsTask, single, type Opt } from '../helpers';

interface Beh { key: string; tech: string; kc: number; text: (f: Facts) => string; active?: boolean }
const BEHAVIOURS: Beh[] = [
  { key: 'scan', tech: 'T1595', kc: 0, text: (f) => `External host ${f.ips[0]} probed every port on the public web servers` },
  { key: 'phish', tech: 'T1566.001', kc: 2, text: () => 'An email from an external sender delivered a macro-enabled invoice attachment to a finance clerk' },
  { key: 'ps', tech: 'T1059.001', kc: 3, text: (f) => `Word launched hidden PowerShell that downloaded a script from ${f.c2}` },
  { key: 'task', tech: 'T1053.005', kc: 4, text: () => 'A scheduled task named UpdateCheck was created to relaunch the script at logon' },
  { key: 'lsass', tech: 'T1003.001', kc: 6, text: () => 'An unsigned process read the memory of lsass.exe on the workstation' },
  { key: 'rdp', tech: 'T1021.001', kc: 6, text: () => 'The attacker used a stolen admin password to open an RDP session to the file server' },
  { key: 'c2', tech: 'T1071.001', kc: 5, text: (f) => `The workstation sends HTTPS requests to ${f.c2} every 60 seconds` },
  // Context only, never asked: its tactic and technique id differ between ATT&CK v20 (Defense Impairment, T1685.005) and
  // the Defense Evasion / T1070.001 naming in CS0-003 study material, so no task maps it.
  { key: 'clear', tech: 'T1685.005', kc: 6, text: () => 'The Security event log on the file server was cleared (event 1102)' },
  { key: 'exfil', tech: 'T1567', kc: 6, text: () => 'Finance archives are being uploaded to a cloud file-sharing service', active: true },
  { key: 'encrypt', tech: 'T1486', kc: 6, text: () => 'Files on the file server are being encrypted and renamed with a .lock extension', active: true },
];

interface Facts { variant: 'exfil' | 'ransom'; behs: string[]; ips: string[]; c2: string; base: number; feed: { ind: string; type: string; conf: 'High' | 'Medium' | 'Low'; daysAgo: number; tag: string; seen: boolean }[]; actor: string; org: string; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const variant = f.chance(0.5) ? 'exfil' : 'ransom';
  const core6 = ['scan', 'phish', 'ps', 'task', 'c2', variant === 'exfil' ? 'exfil' : 'encrypt'];
  const extra = f.sample(['lsass', 'rdp', 'clear'], level === 1 ? 0 : level === 2 ? 1 : 2);
  const nets = f.shuffle(DOC_NETS);
  const ips = distinct(5, () => `${nets[0]}.${f.int(2, 254)}`);
  if (core && !ips.includes(core.actorIp)) ips[0] = core.actorIp;
  const c2 = core?.c2Domain ?? f.pick(EXT_DOMAINS);
  const others = f.sample(EXT_DOMAINS.filter((d) => d !== c2), 3);
  const nFp = f.int(k.falsePositives[0], k.falsePositives[1]);
  const feed: Facts['feed'] = [
    { ind: c2, type: 'domain', conf: 'High', daysAgo: f.int(1, 20), tag: 'loader C2', seen: true },
    { ind: ips[0], type: 'ipv4', conf: 'Medium', daysAgo: f.int(3, 40), tag: 'scanner', seen: true },
    { ind: others[0], type: 'domain', conf: 'High', daysAgo: f.int(5, 60), tag: 'phishing kit', seen: false },
    { ind: `${nets[1]}.${f.int(2, 254)}`, type: 'ipv4', conf: 'High', daysAgo: f.int(2, 30), tag: 'C2', seen: false },
  ];
  const fpPool: Facts['feed'] = [
    { ind: others[1], type: 'domain', conf: 'Medium', daysAgo: f.int(500, 900), tag: 'expired campaign', seen: true },
    { ind: f.pick(BENIGN_DOMAINS), type: 'domain', conf: 'Low', daysAgo: f.int(10, 90), tag: 'shared CDN hosting', seen: true },
    { ind: `${nets[2]}.${f.int(2, 254)}`, type: 'ipv4', conf: 'Low', daysAgo: f.int(400, 700), tag: 'old TOR exit', seen: true },
  ];
  feed.push(...f.sample(fpPool, nFp));
  return { variant, behs: [...core6, ...extra], ips, c2, base: core?.baseTime ?? drawBaseTime(f), feed: f.shuffle(feed), actor: f.pick(['TA-Kestrel', 'TA-Basalt', 'TA-Heron', 'TA-Quartz']), org: core?.org ?? f.pick(['Calder Freight', 'Arcadia Software', 'Brightwater Credit Union']), level };
}


function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const o = r.order; const n = r.noise;
  const behs = fa.behs.map((k) => BEHAVIOURS.find((b) => b.key === k)!);
  // Timeline order: kill-chain order, ties broken by catalog order.
  const timeline = [...behs].sort((a, b) => a.kc - b.kc || BEHAVIOURS.indexOf(a) - BEHAVIOURS.indexOf(b));
  let t = fa.base - 3 * 24 * 60 * MIN;
  const times = timeline.map((b, i) => (t += (i === 0 ? 0 : b.key === 'phish' ? 2 * 24 * 60 : n.int(5, 90)) * MIN));
  const A = { id: 'A', kind: 'report' as const, title: `Incident timeline (UTC), compiled ${day(fa.base)}`, source: 'IR analyst notes', lines: timeline.map((b, i) => `${day(times[i])} ${hms(times[i]).slice(0, 5)}  ${b.text(fa)}${b.active ? ' (still in progress)' : ''}`) };
  const B = { id: 'B', kind: 'table' as const, title: `Threat intelligence feed extract (as of ${day(fa.base)})`, source: 'Commercial TI feed', lines: table(['Indicator', 'Type', 'Confidence', 'Last seen', 'Tag'], fa.feed.map((x) => [x.ind, x.type, x.conf, day(fa.base - x.daysAgo * 24 * 60 * MIN), x.ind === fa.c2 ? `${fa.actor} ${x.tag}` : x.tag])) };
  const seen = fa.feed.filter((x) => x.seen);
  const C = { id: 'C', kind: 'table' as const, title: 'Local sightings (DNS and firewall, last 7 days)', source: 'SIEM lookup', lines: table(['Indicator', 'Seen by', 'Count'], [...seen.map((x) => [x.ind, x.type === 'domain' ? 'DNS resolver' : 'Edge firewall', String(n.int(2, 400))]), [fa.ips[3], 'Edge firewall', String(n.int(1, 9))]]) };
  const aLine = (key: string) => timeline.findIndex((b) => b.key === key) + 1;
  const tag = { topic: 'intel' as const };
  const tasks = [];
  const label = (b: Beh) => b.text(fa).replace(/ \(still in progress\)$/, '');

  // 1. tactics (dropdown)
  // The log-clearing step is never asked (see BEHAVIOURS), and Stealth / Defense Impairment are not offered: their names
  // differ from the Defense Evasion tactic that CS0-003 material uses.
  const tactRows = o.sample(behs.filter((b) => b.key !== 'scan' && b.key !== 'clear'), 4);
  const tactChoices = TACTICS.filter((x) => ['TA0001', 'TA0002', 'TA0003', 'TA0006', 'TA0008', 'TA0011', 'TA0010', 'TA0040'].includes(x.id)).map((x) => ({ id: x.id, text: x.name }));
  const tacticFor = (b: Beh) => (b.tech === 'T1053.005' ? 'TA0003' : technique(b.tech).tactics[0]);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'tactic', exhibitRefs: ['A'], concept: 'attack-mapping', prompt: 'Map each behaviour from Exhibit A to the ATT&CK tactic that best describes the adversary’s goal at that step.', choices: tactChoices,
    rows: tactRows.map((b, i) => ({ id: `ta-${i}`, label: label(b), correct: tacticFor(b), why: `${technique(b.tech).name} (${b.tech}) serves ${tacticName(tacticFor(b))}${b.tech === 'T1053.005' ? ': ATT&CK also lists Execution and Privilege Escalation for scheduled tasks, but this one exists to relaunch the script at logon, which is Persistence' : ''}.` })),
    reason: 'A tactic is the adversary’s goal at that step (why), while the technique is how they achieved it. Read what each behaviour accomplishes, then name the goal.',
    takeaway: 'Tactic = why; technique = how.',
    // The second hint names the persistence row only when that row is shown (a hint about an absent row misleads).
    hints: ['Ask what each step lets the attacker do next.', tactRows.some((b) => b.tech === 'T1053.005') ? 'Code set up to run again at every logon is about staying, not running once.' : 'Name the goal of each step: getting in, running code, staying, stealing credentials, moving, talking home or causing harm.'],
    evidence: [ev('A', tactRows.map((b) => aLine(b.key)))], plausible: ['TA0002'] }, o));

  // 2. techniques (click to match)
  const techRows = o.sample(behs.filter((b) => b.key !== 'clear'), 3);
  // Distractors that a behaviour in Exhibit A could also defensibly match are never offered: T1204.002 (the clerk's
  // macro document is also user execution), T1105 (PowerShell downloads a script), T1046 (a port scan), and T1685.005
  // (its id differs between ATT&CK versions).
  const AMBIGUOUS = ['T1204.002', 'T1105', 'T1046', 'T1685.005'];
  const pool = TECHNIQUES.map((x) => x.id).filter((id) => !AMBIGUOUS.includes(id) && !techRows.some((b) => b.tech === id));
  const techChoices = o.shuffle([...new Set([...techRows.map((b) => b.tech), ...o.sample(pool, 3)])]).map((id) => ({ id: `te-${id}`, text: `${id} ${technique(id).name}` }));
  tasks.push(rowsTask('match', { ...tag, id: 'technique', exhibitRefs: ['A'], concept: 'attack-mapping', prompt: 'Match each behaviour to its ATT&CK technique.', choices: techChoices,
    rows: techRows.map((b, i) => ({ id: `te-r${i}`, label: label(b), correct: `te-${b.tech}`, why: `${label(b)}: ${b.tech} ${technique(b.tech).name}.` })),
    reason: 'Each behaviour corresponds to one specific technique in the vetted list; sub-techniques (the .001 suffixes) name the exact method, such as PowerShell under Command and Scripting Interpreter.',
    takeaway: 'Map the observable method to the most specific technique you can defend.',
    hints: ['Look for the tool or mechanism named in each behaviour.', 'Prefer the sub-technique that names that mechanism.'],
    evidence: [ev('A', techRows.map((b) => aLine(b.key)))] }, o));

  // 3. kill chain ordering
  const kcItems = ['phish', 'ps', 'c2', fa.variant === 'exfil' ? 'exfil' : 'encrypt'].map((k) => BEHAVIOURS.find((b) => b.key === k)!);
  tasks.push(ordering({ ...tag, id: 'killchain', exhibitRefs: ['A'], concept: 'kill-chain', prompt: 'Order these events by Cyber Kill Chain phase, earliest phase first.',
    items: kcItems.map((b) => ({ id: `kc-${b.key}`, text: label(b), why: `This step belongs to the ${KILL_CHAIN[b.kc].toLowerCase()} phase of the Kill Chain.` })), correctOrder: kcItems.map((b) => `kc-${b.key}`),
    reason: 'Delivery (the attachment), exploitation (code runs), command and control (beacons), then actions on objectives (exfiltration or encryption).',
    takeaway: 'Kill Chain: recon, weaponize, deliver, exploit, install, C2, act.',
    hints: ['What has to happen before code can run?', 'Actions on objectives always come last.'],
    evidence: [ev('A', kcItems.map((b) => aLine(b.key)))] }, o));

  // 4. diamond model (match)
  const dChoices = ['Adversary', 'Capability', 'Infrastructure', 'Victim'].map((x) => ({ id: `dm-${x.toLowerCase()}`, text: x }));
  tasks.push(rowsTask('match', { ...tag, id: 'diamond', exhibitRefs: ['A', 'B'], concept: 'diamond-model', prompt: 'Assign each item from this incident to its Diamond Model vertex.', choices: dChoices,
    rows: [
      { id: 'dm-a', label: `The group tracked as ${fa.actor}`, correct: 'dm-adversary', why: 'The threat actor behind the intrusion is the adversary vertex.' },
      { id: 'dm-c', label: 'The macro document and the PowerShell loader', correct: 'dm-capability', why: 'Tools and malware used by the adversary are capabilities.' },
      { id: 'dm-i', label: 'The domain the workstation beacons to', correct: 'dm-infrastructure', why: 'Domains and IPs used to deliver or control are infrastructure.' },
      { id: 'dm-v', label: `${fa.org} finance workstations`, correct: 'dm-victim', why: 'The targeted organization and its assets are the victim vertex.' },
    ],
    reason: 'Every intrusion event links an adversary, using a capability, over infrastructure, against a victim. Pivoting between vertices (for example from the C2 domain to other victims) finds related activity.',
    takeaway: 'Diamond: adversary, capability, infrastructure, victim.',
    hints: ['Who, with what, over what, against whom?', 'Malware is a capability; a domain is infrastructure.'],
    evidence: [ev('A', [aLine('ps'), aLine('c2')]), ev('B', fa.feed.flatMap((x, i) => (x.ind === fa.c2 ? [i + 3] : [])))] }, o));

  // 5. actionable IOC matches
  const actionable = fa.feed.filter((x) => x.seen && x.conf !== 'Low' && x.daysAgo <= 90);
  const fps = fa.feed.filter((x) => x.seen && !actionable.includes(x));
  const iOpts: Opt[] = fa.feed.map((x) => ({ id: `ioc-${x.ind}`, text: x.ind,
    why: actionable.includes(x) ? `Correct: seen locally, ${x.conf.toLowerCase()} confidence and recent (${x.tag}).` : !x.seen ? `${x.ind} is in the feed but was never seen locally, so there is nothing to act on here.` : x.daysAgo > 90 ? `${x.ind} matches, but the indicator is stale (last seen ${x.daysAgo} days ago, ${x.tag}): likely a false positive.` : `${x.ind} matches, but it is low confidence ${x.tag}; shared infrastructure causes false positives.` }));
  tasks.push(multi({ ...tag, id: 'ioc', exhibitRefs: ['B', 'C'], concept: 'ioc-matching', prompt: `Treat a feed indicator as actionable when it was seen locally, its confidence is not Low and the feed last saw it within 90 days. Which indicators are actionable? Select ${actionable.length}.`, options: iOpts, correct: actionable.map((x) => `ioc-${x.ind}`),
    reason: `An actionable match is seen locally AND recent AND reasonably confident. ${fps.length ? 'Stale campaign indicators and low-confidence shared hosting match but are false positives.' : 'Indicators never seen locally need no action.'}`,
    takeaway: 'A feed hit is only as good as the indicator’s age, confidence and context.',
    hints: ['First find indicators present in both Exhibit B and Exhibit C.', 'Then check the confidence, last-seen date and tag of each.'],
    evidence: [ev('B', fa.feed.flatMap((x, i) => (actionable.includes(x) ? [i + 3] : []))), ev('C', seen.flatMap((x, i) => (actionable.includes(x) ? [i + 3] : [])))], plausible: fps.length ? [`ioc-${fps[0].ind}`] : undefined }, o));

  // 6. priority (activity in progress)
  const act = behs.find((b) => b.active)!;
  const prio = [act, BEHAVIOURS.find((b) => b.key === 'scan')!, BEHAVIOURS.find((b) => b.key === 'phish')!, BEHAVIOURS.find((b) => b.key === 'task')!];
  tasks.push(single({ ...tag, id: 'priority', exhibitRefs: ['A'], concept: 'alert-priority', domain: 'Incident Response and Management', prompt: 'Which behaviour should the team contain first?',
    options: prio.map((b, i) => ({ id: `pr-${b.key}`, text: label(b), why: i === 0 ? 'Correct: it is still in progress and causes direct harm now (IR-4).' : b.key === 'scan' ? 'The scan happened days earlier and caused no harm by itself.' : b.key === 'phish' ? 'The phishing email was the entry point; it is over and its effects are what matter now.' : 'The task is persistence to remove during eradication, after containing the active harm.' })),
    correct: `pr-${act.key}`, rules: ['IR-4'],
    reason: `${fa.variant === 'exfil' ? 'The upload' : 'The encryption'} is happening right now, so every minute adds damage. Completed steps such as the scan and the phishing email inform scoping but do not need containment first.`,
    takeaway: 'Contain activity in progress before cleaning up what already happened.',
    hints: ['Which behaviour is marked as still in progress?', 'Ongoing harm beats historical steps.'],
    evidence: [ev('A', [aLine(act.key)])], plausible: ['pr-task'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'intel-attack', title: ph.pick(['Mapping an intrusion to ATT&CK', 'Threat intel review of an active incident', 'Framework mapping for the IR report', 'Intel enrichment and IOC triage']),
    intro: ph.pick(['The IR lead asks you to map the incident for the threat intelligence team.', 'Leadership wants the incident described in a common framework.', 'Your threat intel feed matched several local sightings this morning.', 'You are preparing the intel section of an ongoing incident.']),
    context: ph.pick([`${fa.org} shares sanitized ATT&CK mappings with its industry ISAC.`, `${fa.org} subscribes to a commercial feed that includes old and shared indicators.`, `${fa.org} measures detection coverage against ATT&CK techniques.`]),
    variant: fa.variant, artifacts: [A, B, C], tasks, attribution: ATTACK_ATTRIBUTION,
    walkthrough: [
      { text: 'Read Exhibit A and write the goal (tactic) next to each behaviour before choosing techniques.', evidenceRefs: [ev('A', timeline.map((_, i) => i + 1))] },
      { text: 'For the Kill Chain, anchor on delivery (the attachment) and actions on objectives (the last harmful step).', evidenceRefs: [ev('A', [aLine('phish'), aLine(act.key)])] },
      { text: 'Intersect Exhibit B with Exhibit C, then drop stale and low-confidence shared indicators.' },
      { text: `${label(act)} is still in progress: contain it first.`, evidenceRefs: [ev('A', [aLine(act.key)])] },
      { text: 'Candidates lose points by mapping the scheduled task to Execution only, or by acting on stale feed hits.' },
    ],
    meta: { falsePositives: fps.length, mixedFormat: level === 3 },
    fingerprint: [`intel:${fa.variant}`, fa.c2, fa.ips[0], fa.actor],
  };
}

/* Solver: its own keyword catalog (independent of the template's catalog) plus the vetted constants. */
const KEYWORDS: [RegExp, string][] = [
  [/probed every port/, 'T1595'], [/macro-enabled .*attachment/, 'T1566.001'], [/hidden PowerShell/, 'T1059.001'], [/scheduled task/i, 'T1053.005'],
  [/memory of lsass/, 'T1003.001'], [/RDP session/, 'T1021.001'], [/HTTPS requests to .* every \d+ seconds/, 'T1071.001'],
  [/uploaded to a cloud file-sharing/, 'T1567'], [/encrypted .*\.lock extension/, 'T1486'],
];
const KC_KEY: [RegExp, (typeof KILL_CHAIN)[number]][] = [[/delivered .*attachment/, 'Delivery'], [/hidden PowerShell/, 'Exploitation'], [/every \d+ seconds/, 'Command and control'], [/uploaded|encrypted/, 'Actions on objectives']];
const VERTEX: [RegExp, (typeof DIAMOND)[number]][] = [[/^The group tracked as/, 'Adversary'], [/document|loader|malware/, 'Capability'], [/^The (domain|IP address)/, 'Infrastructure'], [/workstations$/, 'Victim']];
function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const [, B, C] = seg.artifacts;
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const techOf = (s: string) => { const id = KEYWORDS.find(([re]) => re.test(s))?.[1]; if (!id) problems.push(`no technique reads from: ${s}`); return id ?? ''; };
  const ta = t('tactic');
  // Tactic from the vetted ATT&CK table; a scheduled task created to relaunch code at logon is read as Persistence.
  if (ta) keys.tactic = { rows: Object.fromEntries((ta.rows ?? []).map((row) => { const te = techOf(row.label); const tac = te === 'T1053.005' && /relaunch .* at logon/.test(row.label) ? 'TA0003' : te ? technique(te).tactics[0] : ''; return [row.id, choiceByLabel(ta, tacticName(tac)) ?? '?']; })) };
  const te = t('technique');
  if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => { const id = techOf(row.label); return [row.id, te.options.find((o) => o.text.startsWith(`${id} `))?.id ?? '?']; })) };
  const kc = t('killchain');
  const phase = (s: string) => KILL_CHAIN.indexOf(KC_KEY.find(([re]) => re.test(s))?.[1] ?? ('?' as never));
  if (kc) keys.killchain = { ids: [...kc.options].sort((a, b) => phase(a.text) - phase(b.text)).map((o) => o.id) };
  const dm = t('diamond');
  if (dm) keys.diamond = { rows: Object.fromEntries((dm.rows ?? []).map((row) => [row.id, choiceByLabel(dm, VERTEX.find(([re]) => re.test(row.label))?.[1] ?? '') ?? '?'])) };
  const asOf = Date.parse(/as of (\d{4}-\d{2}-\d{2})/.exec(B.title)![1]);
  const local = new Set(C.lines.slice(2).map((l) => cells(l)[0]));
  const it = t('ioc');
  if (it) {
    const days = Number(/within (\d+) days/.exec(it.prompt)?.[1] ?? NaN);
    const act = B.lines.slice(2).map(cells).filter((c) => local.has(c[0]) && c[2] !== 'Low' && asOf - Date.parse(c[3]) <= days * 86_400_000).map((c) => c[0]);
    keys.ioc = { ids: it.options.filter((o) => act.includes(o.text)).map((o) => o.id) };
  }
  const A = seg.artifacts[0];
  const active = A.lines.filter((l) => l.includes('(still in progress)'));
  if (active.length !== 1) problems.push('expected one active behaviour');
  const pt = t('priority'); if (pt) keys.priority = { ids: [pt.options.find((o) => active[0]?.includes(o.text))!.id] };
  return { keys, problems };
}

export const attackMap: PbqTemplate<Facts> = {
  id: 'intel-attack', version: 7, topic: 'intel', domain: 'Security Operations', name: 'ATT&CK, Kill Chain, Diamond Model and IOC matching',
  concepts: ['attack-mapping', 'kill-chain', 'diamond-model', 'ioc-matching', 'alert-priority'],
  variants: ['exfil', 'ransom'], provides: [], accepts: ['compromised-host'],
  drawFacts, build, solve,
};
