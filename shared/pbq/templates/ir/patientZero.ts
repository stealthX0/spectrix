/**
 * IR 1: multi-host timeline (offsets labeled at L3) to find Patient Zero, IR lifecycle sequencing and phases, order of
 * volatility, containment choice (rule table) and a chain-of-custody log with one broken entry.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { EXT_DOMAINS, distinct, fakeHash, username } from '../../engines/pools';
import { drawBaseTime, iso, parseIso, MIN, SEC } from '../../engines/time';
import { IR_ACTIONS, VOLATILITY, bestContainment, classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import { choiceByLabel, optionByText } from '../../solverView';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { Artifact, CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, ordering, rowsTask, single } from '../helpers';

interface Host { name: string; offset: number }
type Break = 'hash' | 'gap' | 'unsigned';
interface Facts { hosts: Host[]; p0: number; user: string; c2: string; base: number; fps: number; brk: Break; analyst: string[]; level: Level; org: string }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const n = level === 1 ? 3 : 4;
  const nums = distinct(n, () => f.int(1, 199));
  const depts = f.sample(['FIN', 'HR', 'OPS', 'ENG', 'SAL', 'LEG'], n);
  const offs = level === 3 ? f.shuffle([0, -300, 60, 330, -240]).slice(0, n) : Array(n).fill(0);
  const hosts = nums.map((x, i) => ({ name: i === 0 && core ? core.users[0].host : `WS-${depts[i]}-${String(x).padStart(3, '0')}`, offset: offs[i] }));
  const names = distinct(4, () => username(f));
  return { hosts, p0: core ? 0 : f.int(0, n - 1), user: core?.users[0].name ?? names[3], c2: core?.c2Domain ?? f.pick(EXT_DOMAINS), base: core?.baseTime ?? drawBaseTime(f), fps: f.int(k.falsePositives[0], k.falsePositives[1]), brk: f.pick<Break>(['hash', 'gap', 'unsigned']), analyst: distinct(3, () => username(f)), level, org: core?.org ?? f.pick(['Northwind Health', 'Larkspur County Services', 'Meridian Retail Group']) };
}

interface Ev { t: number; seq: number; host: number; text: string; role: string }
const PHASES = ['Preparation', 'Detection and analysis', 'Containment, eradication, and recovery', 'Post-incident activity'];

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const E: Ev[] = [];
  let seq = 0;
  const p0 = fa.hosts[fa.p0];
  const t0 = fa.base;
  E.push({ t: t0, seq: seq++, host: fa.p0, text: `User ${fa.user} opened macro-enabled attachment Q3_report.docm; WINWORD.EXE spawned powershell.exe`, role: 'initial' });
  // Every event gets its own seconds (0-59 s): otherwise the attack chain shares t0's seconds while the false positives
  // do not, which gives the answer away. Beacons stay after their logon (1+ min later, jitter under a minute).
  const jit = () => n.int(0, 59) * SEC;
  E.push({ t: t0 + n.int(1, 4) * MIN + jit(), seq: seq++, host: fa.p0, text: `Beacon to ${fa.c2} every 60 s started`, role: 'beacon' });
  let t = t0 + n.int(15, 30) * MIN;
  fa.hosts.forEach((h, i) => {
    if (i === fa.p0) return;
    const tl = t + jit();
    E.push({ t: tl, seq: seq++, host: i, text: `Type 3 admin logon from ${p0.name}, then service install svcupd`, role: 'lateral' });
    E.push({ t: tl + n.int(1, 3) * MIN + jit(), seq: seq++, host: i, text: `Beacon to ${fa.c2} every 60 s started`, role: 'beacon' });
    t += n.int(10, 25) * MIN;
  });
  // False positives: benign alerts earlier than the real initial access.
  const fpTexts = ['Port scan detected (source: approved vulnerability scanner SRV-SCAN-01)', 'PsExec used by it.admin under change CHG-2291 (approved)', 'Login from new location: user on approved travel (ticket TRV-118)'];
  for (let i = 0; i < fa.fps; i++) E.push({ t: t0 - n.int(20, 90) * MIN - n.int(0, 59) * SEC, seq: seq++, host: (fa.p0 + 1 + i) % fa.hosts.length, text: fpTexts[i % 3], role: 'fp' });
  E.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const A: Artifact = { id: 'A', kind: 'table' as const, title: level === 3 ? 'EDR alert timeline (each host reports local time; offsets shown)' : 'EDR alert timeline (times UTC)', source: 'EDR console export',
    lines: table(['time', 'host', 'event'], E.map((e) => [fa.hosts[e.host].offset || level === 3 ? iso(e.t, fa.hosts[e.host].offset) : iso(e.t), fa.hosts[e.host].name, e.text])) };
  // Display order in the table is by host clock at L3 (as an export sorted by the raw time string would be), so normalization matters.
  if (level === 3) {
    const body = A.lines.slice(2).sort((x, y) => (x < y ? -1 : x > y ? 1 : 0));
    A.lines = [...A.lines.slice(0, 2), ...body];
    A.ordered = false;
  }
  // Chain of custody.
  const h = fakeHash(n, 64);
  const ts = (m: number) => iso(t0 + (180 + m) * MIN);
  // Images from any affected hosts (memory and disk from different ones): naming Patient Zero here would answer task 1.
  const [memHost, diskHost] = n.sample(fa.hosts, 2);
  const rows: string[][] = [
    ['1', `Memory image of ${memHost.name}`, `${fa.analyst[0]} (collected)`, ts(0), `SHA256 ${h.slice(0, 16)}`, 'Signed'],
    ['2', `Memory image of ${memHost.name}`, `${fa.analyst[0]} -> ${fa.analyst[1]}`, ts(35), `SHA256 ${fa.brk === 'hash' ? fakeHash(n, 64).slice(0, 16) : h.slice(0, 16)}`, fa.brk === 'unsigned' ? 'Not signed' : 'Signed'],
    ['3', `Memory image of ${memHost.name}`, fa.brk === 'gap' ? `(no record) -> ${fa.analyst[2]}` : `${fa.analyst[1]} -> ${fa.analyst[2]}`, ts(120), `SHA256 ${h.slice(0, 16)}`, 'Signed'],
    ['4', `Disk image of ${diskHost.name}`, `${fa.analyst[0]} (collected)`, ts(60), `SHA256 ${fakeHash(n, 64).slice(0, 16)}`, 'Signed'],
  ];
  const C = { id: 'B', kind: 'table' as const, title: 'Chain of custody log', source: 'Evidence management system', ordered: false, lines: table(['#', 'Item', 'Custody', 'Time (UTC)', 'Hash', 'Signature'], rows) };
  const aLine = (role: string, host?: number) => A.lines.findIndex((l, i) => i >= 2 && E.some((e) => e.role === role && (host === undefined || e.host === host) && l.includes(fa.hosts[e.host].name) && l.includes(e.text))) + 1;
  const tag = { topic: 'ir' as const };
  const tasks = [];

  // 1. Patient Zero
  const firstRaw = [...E].filter((e) => e.role !== 'fp').sort((a, b) => (iso(a.t, fa.hosts[a.host].offset) < iso(b.t, fa.hosts[b.host].offset) ? -1 : 1))[0];
  tasks.push(single({ ...tag, id: 'p0', exhibitRefs: ['A'], concept: level === 3 ? 'time-normalization' : 'patient-zero', prompt: 'Which host is Patient Zero?',
    options: fa.hosts.map((x, i) => ({ id: `p-${x.name}`, text: x.name, why: i === fa.p0 ? `Correct: ${x.name} shows the initial access (the macro attachment) first, and the other hosts’ logons come from it.` : E.some((e) => e.host === i && e.role === 'fp') && !(firstRaw.host === i && level === 3) ? `${x.name}’s earliest alert is documented benign activity; its compromise came later via a logon from ${p0.name}.` : level === 3 && firstRaw.host === i && i !== fa.p0 ? `${x.name}’s local clock reads earliest, but in UTC its activity is later and starts with a logon from ${p0.name}.` : `${x.name} was reached by a type 3 logon from ${p0.name}, so it was infected later.` })),
    correct: `p-${p0.name}`,
    reason: `${p0.name} has the initial-access event (macro document spawning PowerShell); every other host shows an admin logon coming from ${p0.name}.${level === 3 ? ' Comparing raw local times is misleading; convert each to UTC first.' : ''}`,
    takeaway: 'Patient Zero has the initial-access event, after normalizing time zones.',
    hints: ['Which host shows initial access rather than a logon from another host?', level === 3 ? 'Convert every timestamp to UTC before comparing.' : 'Ignore alerts documented as approved activity.'],
    evidence: [ev('A', [aLine('initial'), ...fa.hosts.map((_, i) => i).filter((i) => i !== fa.p0).map((i) => aLine('lateral', i))])], plausible: fa.hosts.length > 1 ? [`p-${fa.hosts[(fa.p0 + 1) % fa.hosts.length].name}`] : undefined }, o));

  // 2. containment (rule table)
  const cand: ActionId[] = ['isolate', 'poweroff', 'reimage', 'segment-site'];
  const v = bestContainment(cand, { activeThreat: true });
  const ctext: Record<string, string> = { isolate: 'Isolate the affected hosts with the EDR agent', poweroff: 'Power off the affected hosts at once', reimage: 'Reimage the affected hosts straight away', 'segment-site': 'Cut the entire office off from the corporate WAN' };
  const cwhy: Record<string, string> = { isolate: 'Correct: stops C2 and spread on exactly the affected hosts while memory stays intact.', poweroff: 'Violates IR-3: powering off destroys the memory evidence still to be imaged.', reimage: 'Violates IR-3 and IR-1: wipes evidence and jumps to recovery before scoping and containment.', 'segment-site': 'Violates IR-5: far more disruptive than isolating the known hosts.' };
  tasks.push(single({ ...tag, id: 'contain', exhibitRefs: ['A'], concept: 'containment-vs-eradication', prompt: 'Every compromised machine is still calling out to the C2 server. Which containment action is best?', options: cand.map((c) => ({ id: `c-${c}`, text: ctext[c], why: cwhy[c] })), correct: `c-${v.best}`, rules: ['IR-1', 'IR-3', 'IR-5'],
    reason: 'EDR isolation contains every beaconing host with the least disruption and keeps them running for memory capture. Powering off or reimaging destroys evidence; cutting the whole site off is disproportionate.',
    takeaway: 'Least disruptive containment that fully stops the threat and keeps evidence.',
    hints: ['Which option preserves volatile evidence?', 'Which option affects only the hosts involved?'],
    evidence: [ev('A', fa.hosts.map((_, i) => aLine('beacon', i)))], plausible: ['c-segment-site'] }, o));

  // 3. IR sequencing
  const steps = lifecycleOrder(['memory', 'isolate', 'remove-persist', 'restore', 'lessons']);
  const stext: Record<string, string> = { memory: 'Capture memory from each isolated host while it stays powered on', isolate: 'Isolate all affected hosts', 'remove-persist': 'Remove the svcupd service and the macro payload', restore: 'Restore the hosts to service and monitor closely', lessons: 'Hold a lessons-learned review and update the playbook' };
  tasks.push(ordering({ ...tag, id: 'sequence', exhibitRefs: ['A'], concept: 'ir-lifecycle', prompt: 'The affected hosts are still beaconing, and EDR isolation keeps a host powered on with its memory intact. Put the response steps in the correct order.', rules: ['IR-4', 'IR-3', 'IR-2', 'IR-6'],
    items: steps.map((s, i) => ({ id: `s-${s}`, text: stext[s], why: `Step ${i + 1}: ${IR_ACTIONS[s].phase === 'evidence' ? 'volatile evidence from the contained host, before anything destroys it (IR-3)' : IR_ACTIONS[s].phase === 'contain' ? 'the hosts are actively beaconing: contain now; EDR isolation keeps memory intact (IR-4)' : IR_ACTIONS[s].phase === 'eradicate' ? 'eradicate before recovery (IR-2)' : IR_ACTIONS[s].phase === 'recover' ? 'recovery after the cause is removed' : 'post-incident activity last (IR-6)'}.` })),
    correctOrder: steps.map((s) => `s-${s}`),
    reason: 'Contain the active intrusion with isolation (it keeps the hosts running), capture memory before anything reboots them, remove the cause, restore and monitor, then improve the process. Restoring before eradication would reinfect the hosts.',
    takeaway: 'Contain (without destroying evidence), capture, eradicate, recover, learn.',
    hints: ['Does EDR isolation destroy memory? Does waiting let the attacker spread?', 'Restoring a host that still has persistence reinfects it.'],
    evidence: [ev('A', [aLine('initial')])] }, o));

  // 4. order of volatility
  const vol = o.sample([0, 1, 2, 3, 4, 5], 4).sort((a, b) => a - b).map((i) => VOLATILITY[i]);
  tasks.push(ordering({ ...tag, id: 'volatility', exhibitRefs: ['B'], concept: 'order-of-volatility', prompt: 'Order these sources from an affected workstation by order of volatility, most volatile first.', rules: ['IR-7'],
    items: vol.map((x, i) => ({ id: `v-${VOLATILITY.indexOf(x)}`, text: x, why: `Position ${i + 1}: ${x} ${i === 0 ? 'changes or disappears soonest' : i === vol.length - 1 ? 'is the most persistent of these' : 'sits between the others in how quickly it changes'}.` })),
    correctOrder: vol.map((x) => `v-${VOLATILITY.indexOf(x)}`),
    reason: 'Collect from the most to the least volatile (RFC 3227): registers and cache; memory with the process table and network state; temporary files; disk; remote logs; then archival media.',
    takeaway: 'Most volatile first: CPU and RAM before disk and logs.',
    hints: ['Which source is gone the moment the power is cut?', 'Remote logs and archived backups change least.'],
    evidence: [ev('B', [3, 6])] }, o));

  // 5. chain of custody
  const bad = fa.brk === 'gap' ? 3 : 2;
  tasks.push(single({ ...tag, id: 'custody', exhibitRefs: ['B'], concept: 'chain-of-custody', prompt: 'Which entry in Exhibit B breaks the chain of custody?',
    options: [1, 2, 3, 4].map((x) => ({ id: `cc-${x}`, text: `Entry ${x}`, why: x === bad ? `Correct: ${fa.brk === 'hash' ? 'the hash no longer matches the hash recorded at collection' : fa.brk === 'gap' ? 'there is no record of who held the image before this transfer' : 'the transfer was not signed, so it cannot be attributed'}.` : x === 4 ? 'The disk image has its own hash and a signed collection record.' : x === 1 ? 'The original collection is signed and hashed.' : 'This transfer is signed, attributed and its hash matches entry 1.' })),
    correct: `cc-${bad}`, rules: ['IR-8'],
    reason: `Every transfer must show who handed the evidence to whom, when, with a signature and a matching hash. Entry ${bad} ${fa.brk === 'hash' ? 'records a different hash, so integrity is in question' : fa.brk === 'gap' ? 'has no named previous custodian' : 'is not signed'}.`,
    takeaway: 'Who, when, signature and a matching hash for every transfer.',
    hints: ['Compare each memory image hash with entry 1.', 'Check that every transfer names both people and is signed.'],
    evidence: [ev('B', [bad + 2])], plausible: ['cc-4'] }, o));

  // 6. IR phases
  const pChoices = PHASES.map((p, i) => ({ id: `ph-${i}`, text: p }));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'phases', exhibitRefs: ['A'], concept: 'ir-lifecycle', prompt: 'Assign each activity to its IR lifecycle phase.', choices: pChoices,
    rows: [
      { id: 'pr-prep', label: 'Deploying EDR agents with isolation rights before any incident', correct: 'ph-0', why: 'Tooling and playbooks put in place in advance are preparation.' },
      { id: 'pr-det', label: 'Correlating the EDR alerts to confirm an incident and its scope', correct: 'ph-1', why: 'Confirming and scoping an incident from alerts is detection and analysis.' },
      { id: 'pr-cer', label: 'Isolating the affected hosts and removing the svcupd service', correct: 'ph-2', why: 'Isolation and removal of persistence fall in containment, eradication, and recovery.' },
      { id: 'pr-post', label: 'Writing the incident report and updating detection rules', correct: 'ph-3', why: 'Reports and improvements after recovery are post-incident activity.' },
    ],
    reason: 'The IR lifecycle has four phases: preparation; detection and analysis; containment, eradication, and recovery; and post-incident activity.',
    takeaway: 'Know which phase each activity belongs to.',
    hints: ['Which activity happens before the incident?', 'Which activity happens after systems are back?'],
    evidence: [ev('A', [aLine('initial')])] }, o));

  const ph = r.phrase;
  return {
    templateId: 'ir-p0', title: ph.pick(['Multi-host intrusion: find Patient Zero', 'EDR alerts across several workstations', 'Incident response coordination', 'Containment and evidence handling']),
    intro: ph.pick(['You are the incident handler on call when several EDR alerts fire within an hour.', 'The SOC escalated a cluster of beaconing workstations to IR.', 'An overnight alert storm needs a timeline and a response plan.', 'Leadership wants to know where the intrusion started and what happens next.']),
    context: ph.pick([`${fa.org} has offices in several time zones and logs local time on endpoints.`, `${fa.org} may need the evidence for law enforcement, so custody matters.`, `${fa.org}'s EDR can isolate hosts remotely while keeping them powered on.`]),
    variant: level === 3 ? 'mixed-zones' : `break-${fa.brk}`, artifacts: [A, C], tasks,
    walkthrough: [
      { text: level === 3 ? 'Convert every timestamp in Exhibit A to UTC before comparing hosts.' : 'Read Exhibit A by time, ignoring alerts documented as approved.', evidenceRefs: [ev('A', fa.hosts.map((_, i) => aLine('beacon', i)))] },
      { text: `${p0.name} has the initial access; the others show logons from it.`, evidenceRefs: [ev('A', [aLine('initial')])] },
      { text: 'Contain with EDR isolation, capture memory, then eradicate and recover.' },
      { text: `In Exhibit B, entry ${bad} breaks custody.`, evidenceRefs: [ev('B', [bad + 2])] },
      { text: 'Candidates lose points by trusting local clock readings or by powering hosts off before imaging memory.' },
    ],
    meta: { falsePositives: fa.fps, mixedFormat: level === 3 },
    fingerprint: ['ir-p0', p0.name, fa.c2, fa.hosts.map((x) => x.name).join(',')],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((a) => a.id === 'A')!; const C = seg.artifacts.find((a) => a.id === 'B')!;
  const rows = A.lines.slice(2).map(cells).map((c) => ({ t: parseIso(c[0])!, host: c[1], text: c[2] }));
  const initial = rows.filter((r) => /opened macro-enabled attachment/.test(r.text)).sort((a, b) => a.t - b.t)[0];
  const laterals = rows.filter((r) => /admin logon from (\S+),/.test(r.text));
  if (laterals.some((r) => r.t < initial.t)) problems.push('lateral movement before initial access');
  if (laterals.some((r) => !r.text.includes(initial.host))) problems.push('lateral logons do not point at Patient Zero');
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id)!;
  keys.p0 = { ids: [optionByText(t('p0'), initial.host)!] };
  // Read each option's wording as an IR action, then apply the rule table (IR-1, IR-3, IR-5) and the lifecycle order.
  const read = (o: { id: string; text: string }) => { const a = classifyAction(o.text); if (!a) problems.push(`unreadable action wording: ${o.text}`); return { id: o.id, a: a as ActionId }; };
  const cands = t('contain').options.map(read);
  const v = bestContainment(cands.map((c) => c.a), { activeThreat: true });
  keys.contain = { ids: cands.filter((c) => c.a === v.best).map((c) => c.id) };
  const seq = t('sequence').options.map(read);
  keys.sequence = { ids: lifecycleOrder(seq.map((c) => c.a)).map((a) => seq.find((c) => c.a === a)!.id) };
  const vo = t('volatility');
  keys.volatility = { ids: [...vo.options].sort((a, b) => VOLATILITY.indexOf(a.text as (typeof VOLATILITY)[number]) - VOLATILITY.indexOf(b.text as (typeof VOLATILITY)[number])).map((o) => o.id) };
  const cr = C.lines.slice(2).map(cells);
  const origHash = cr[0][4];
  const bad = cr.filter((c) => /Memory/.test(c[1]) && (c[4] !== origHash || c[5] !== 'Signed' || /no record/.test(c[2])));
  if (bad.length !== 1) problems.push(`expected one broken custody entry, found ${bad.length}`);
  keys.custody = { ids: [optionByText(t('custody'), `Entry ${bad[0]?.[0]}`)!] };
  const pt = t('phases');
  const phaseOf = (label: string) => (/before any incident/.test(label) ? 'Preparation' : /^Correlating .* confirm/.test(label) ? 'Detection and analysis' : /^(Isolating|Removing|Restoring)/.test(label) ? 'Containment, eradication, and recovery' : /^Writing the incident report/.test(label) ? 'Post-incident activity' : '');
  keys.phases = { rows: Object.fromEntries((pt.rows ?? []).map((row) => [row.id, choiceByLabel(pt, phaseOf(row.label)) ?? '?'])) };
  return { keys, problems };
}

export const patientZero: PbqTemplate<Facts> = {
  id: 'ir-p0', version: 8, topic: 'ir', domain: 'Incident Response and Management', name: 'Patient Zero, sequencing, volatility and custody',
  concepts: ['patient-zero', 'time-normalization', 'containment-vs-eradication', 'ir-lifecycle', 'order-of-volatility', 'chain-of-custody'],
  variants: ['break-hash', 'break-gap', 'break-unsigned', 'mixed-zones'], provides: [], accepts: ['compromised-host', 'compromised-account'],
  drawFacts, build, solve,
};
