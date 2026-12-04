/**
 * Phishing 2: attachment-based phishing. An exam-sized gateway message trace (most mail is ordinary; the gateway flags
 * attachments by type), the sandbox's results for every flagged attachment, and the mail-security register (attachment
 * exceptions with their conditions, both relays' clocks, the sandbox, the analysis VM, the public-scanner policy). The
 * malicious attachments use double extensions, HTML smuggling, password-in-body archives, disk images with shortcuts and
 * unsigned macros; approved senders' attachments trip the same rules. The anchor is a user's report of one message: risky
 * content no exception covers (plain, sometimes from an approved sender outside its exception), content an exception
 * covers (benign), or an attachment the sandbox never analysed (L3 gap: re-submit the stored copy). At L3 the cloud
 * relay logs unzoned local time, so the raw stamps put the wrong flagged attachment first.
 */
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, ORGS, distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Tech = 'double' | 'smuggle' | 'zip' | 'iso' | 'macro';
const TECH_TEXT: Record<Tech, string> = { double: 'Double extension', smuggle: 'HTML smuggling', zip: 'Encrypted archive to dodge scanning', iso: 'Disk image hiding a shortcut', macro: 'Macro-enabled document' };
/** Business-sounding names shared by malicious and approved attachments (drawn per PBQ, so no name is memorable). */
const NAMES = [
  { b: 'Invoice_7731', s: 'Overdue invoice 7731' }, { b: 'Bonus_Schedule', s: 'Q3 bonus schedule' }, { b: 'Shipment_Docs', s: 'Shipment documents' },
  { b: 'Payment_Details', s: 'Payment details' }, { b: 'Budget_Template', s: 'FY budget template' }, { b: 'Claims_Batch_42', s: 'Claims batch 42' },
  { b: 'E-Ticket', s: 'Your e-ticket' }, { b: 'Secure_Message', s: 'You have a secure message' }, { b: 'Statement_Q3', s: 'Quarterly statement' },
  { b: 'Travel_Itinerary', s: 'Updated travel itinerary' }, { b: 'PO_5518', s: 'Purchase order 5518' }, { b: 'Policy_Update', s: 'Policy update for review' },
  { b: 'Claims_Batch_57', s: 'Claims batch 57' }, { b: 'Boarding_Pass', s: 'Your boarding pass' }, { b: 'Claims_Batch_63', s: 'Claims batch 63' },
  { b: 'Remittance_0412', s: 'Remittance advice' }, { b: 'Contract_Renewal', s: 'Contract renewal' }, { b: 'Salary_Review', s: 'Salary review letter' },
] as const;
/**
 * Names an approved attachment may carry, so it fits the wording of its exception in the register ("claims archives",
 * "e-tickets ... from the travel agency"). The signed-macro exception names no content, so any finance name fits.
 * Malicious attachments may still use these names: a name alone never proves an attachment is safe.
 */
const DECOY_NAMES: Record<Decoy, readonly string[]> = {
  finmacro: ['Invoice_7731', 'Bonus_Schedule', 'Payment_Details', 'Budget_Template', 'PO_5518', 'Statement_Q3', 'Shipment_Docs', 'Remittance_0412'],
  partnerzip: ['Claims_Batch_42', 'Claims_Batch_57', 'Claims_Batch_63'],
  eticket: ['E-Ticket', 'Boarding_Pass'],
};
type Named = { file: string; analysis: string; subject: string };
const badSpec = (t: Tech, n: { b: string; s: string }, macroExt: string): Named => ({
  double: { file: `${n.b}.pdf.exe`, analysis: 'PE executable (MZ header); icon copies a PDF reader icon', subject: n.s },
  smuggle: { file: `${n.b}.html`, analysis: `HTML with script that decodes a base64 blob and saves ${n.b}.iso in the browser`, subject: n.s },
  zip: { file: `${n.b}.zip`, analysis: 'ZIP, AES encrypted, cannot be scanned; body says “password: 4471”', subject: `${n.s} (protected)` },
  iso: { file: `${n.b}.iso`, analysis: `ISO image containing ${n.b}.lnk that runs powershell.exe -w hidden`, subject: n.s },
  macro: { file: `${n.b}.${macroExt}`, analysis: `${macroExt.toUpperCase()}, unsigned VBA macro with ${macroExt === 'xlsm' ? 'Workbook_Open' : 'AutoOpen'} launching powershell.exe`, subject: n.s },
}[t]);
type Decoy = 'finmacro' | 'partnerzip' | 'eticket';
const RULE: Record<Tech | Decoy, string> = { finmacro: 'Macro in attachment', partnerzip: 'Encrypted attachment', eticket: 'HTML attachment', macro: 'Macro in attachment', zip: 'Encrypted attachment', smuggle: 'HTML attachment', double: 'Executable attachment', iso: 'Disk image attachment' };
/** First clause of an analysis line, for explanations (keeps the tool's capitalization: PE, MZ, ZIP, AES, VBA). */
const first = (a: string) => a.split(';')[0];
const decoySpec = (d: Decoy, n: { b: string; s: string }, macroExt: string): Named => ({
  finmacro: { file: `${n.b}.${macroExt}`, analysis: `${macroExt.toUpperCase()}, VBA macro signed with the company code-signing certificate`, subject: n.s },
  partnerzip: { file: `${n.b}.zip`, analysis: 'ZIP, AES encrypted, cannot be scanned; no password in the message', subject: n.s },
  eticket: { file: `${n.b}.html`, analysis: 'HTML with inline styles and text only; no script', subject: n.s },
}[d]);
const NOT_ANALYSED = 'not analysed: the sandbox queue timed out and the message was delivered';
/** Ordinary attachments nobody flags; names are numbered so no two share a base name. */
const PLAIN = [['Minutes', 'pdf', 'Meeting minutes'], ['Rota', 'xlsx', 'Shift rota'], ['Agenda', 'docx', 'Agenda for Thursday'], ['Photo', 'jpg', 'Site photos'], ['Floorplan', 'png', 'New office floor plan'], ['Report', 'pdf', 'Monthly report'], ['Forecast', 'xlsx', 'Updated forecast'], ['Slides', 'pptx', 'Slides from today']] as const;

type Variant = 'plain' | 'benign' | 'gap';
type Reported = { mode: 'external'; tech: Tech } | { mode: 'scope'; via: 'partnerzip' | 'finmacro' } | { mode: 'covered'; decoy: Decoy } | { mode: 'unanalysed' };
interface Facts {
  kind: Variant; reported: Reported; techs: Tech[]; decoys: Decoy[]; names: number[]; macroExt: [string, string]; senders: string[]; partner: string; travel: string; payroll: string;
  colleagues: string[]; rcpts: string[]; domain: string; org: string; base: number; offset: number; level: Level;
}

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Variant = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Variant>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Variant = core ? 'plain' : drawn;
  const [org, , domain] = core ? [core.org, '', core.domain] : f.pick(ORGS);
  const ext = f.sample(EXT_DOMAINS, 7);
  const techs = f.sample<Tech>(['double', 'smuggle', 'zip', 'iso', 'macro'], level === 1 ? 2 : 3);
  const reported: Reported = kind === 'benign' ? { mode: 'covered', decoy: f.pick<Decoy>(['finmacro', 'partnerzip', 'eticket']) } : kind === 'gap' ? { mode: 'unanalysed' }
    : f.chance(0.5) ? { mode: 'scope', via: f.pick(['partnerzip', 'finmacro'] as const) } : { mode: 'external', tech: f.pick<Tech>(['double', 'smuggle', 'zip', 'iso', 'macro']) };
  return {
    kind, reported, techs, names: f.sample([...NAMES.keys()], NAMES.length), macroExt: [f.pick(['docm', 'xlsm']), f.pick(['docm', 'xlsm'])],
    // Level 1 always has an exception that needs its conditions read (signed macros or claims archives).
    decoys: level === 1 ? [f.pick<Decoy>(['finmacro', 'partnerzip'])] : level === 2 ? [f.pick<Decoy>(['finmacro', 'partnerzip']), 'eticket'] : ['finmacro', 'partnerzip', 'eticket'],
    senders: ext.slice(0, 5).map((d) => `${f.pick(['billing', 'notice', 'accounts', 'secure', 'logistics'])}@${d}`), partner: `claims@${ext[5]}`, travel: `tickets@${ext[6]}`,
    payroll: `payslips@${f.pick(BENIGN_DOMAINS.filter((d) => d.includes('-')))}`, colleagues: ['office', 'hr', 'facilities', 'projects'].map((u) => `${u}@${domain}`),
    rcpts: distinct(10, () => username(f)), domain, org, base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300]) : 0, level,
  };
}

interface M { t: number; from: string; to: string; subject: string; file: string; analysis: string | null; kind: string; relay: 'edge' | 'cloud'; rule: string; role: 'bad' | 'decoy' | 'reported' | 'plain' }

const VERDICT = {
  escalate: 'Escalate: risky content that no exception covers',
  close: 'Close: the sender and content match an exception',
  unknown: 'Cannot tell yet: the sandbox never analysed the file',
  name: 'Close: the file name fits the business it claims to be',
  spf: 'Close: the message passed SPF, so the sender is genuine',
  all: 'Escalate: every archive or macro file is hostile by default',
} as const;
type VKey = keyof typeof VERDICT;
const offText = (m: number) => `UTC${m < 0 ? '-' : '+'}${String(Math.floor(Math.abs(m) / 60)).padStart(2, '0')}:${String(Math.abs(m) % 60).padStart(2, '0')}`;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const M: M[] = [];
  const rc = (i: number) => `${fa.rcpts[i % fa.rcpts.length]}@${fa.domain}`;
  // Names: approved attachments take names that fit their exception, the rest take the drawn order; no two share one.
  const used = new Set<number>();
  // Claims and ticket names are kept for the partner and the travel agency, so their exceptions never run out of names.
  const reserved = new Set([...DECOY_NAMES.partnerzip, ...DECOY_NAMES.eticket]);
  const take = (allowed?: readonly string[]) => { const i = fa.names.find((j) => !used.has(j) && (allowed ? allowed.includes(NAMES[j].b) : !reserved.has(NAMES[j].b)))!; used.add(i); return NAMES[i]; };
  const fromOf = (d: Decoy) => (d === 'finmacro' ? `finance.ops@${fa.domain}` : d === 'partnerzip' ? fa.partner : fa.travel);
  // The reported message comes first so it always gets a name.
  const R = fa.reported;
  let rep: M;
  if (R.mode === 'covered') { const s = decoySpec(R.decoy, take(DECOY_NAMES[R.decoy]), fa.macroExt[1]); rep = { t: 0, from: fromOf(R.decoy), to: rc(9), ...s, kind: R.decoy, relay: R.decoy === 'finmacro' ? 'cloud' : 'edge', rule: RULE[R.decoy], role: 'reported' }; }
  else if (R.mode === 'scope') {
    const tech: Tech = R.via === 'partnerzip' ? 'zip' : 'macro';
    const s = badSpec(tech, take(R.via === 'partnerzip' ? DECOY_NAMES.partnerzip : DECOY_NAMES.finmacro), fa.macroExt[0]);
    rep = { t: 0, from: fromOf(R.via), to: rc(9), ...s, kind: tech, relay: R.via === 'finmacro' ? 'cloud' : 'edge', rule: RULE[tech], role: 'reported' };
  } else if (R.mode === 'external') { const s = badSpec(R.tech, take(), fa.macroExt[0]); rep = { t: 0, from: fa.senders[4], to: rc(9), ...s, kind: R.tech, relay: 'edge', rule: RULE[R.tech], role: 'reported' }; }
  else { const tech = n.pick<Tech>(['zip', 'macro', 'smuggle']); const s = badSpec(tech, take(), fa.macroExt[0]); rep = { t: 0, from: fa.senders[4], to: rc(9), ...s, analysis: null, kind: 'unanalysed', relay: 'edge', rule: RULE[tech], role: 'reported' }; }
  for (const d of fa.decoys) { const s = decoySpec(d, take(DECOY_NAMES[d]), fa.macroExt[1]); M.push({ t: 0, from: fromOf(d), to: '', ...s, kind: d, relay: d === 'finmacro' ? 'cloud' : 'edge', rule: RULE[d], role: 'decoy' }); }
  // Malicious attachments: the first technique twice, so the technique dropdown has more rows than answers. From L2 an
  // encrypted archive with its password in the body comes from the approved partner (outside its exception).
  const badTechs: Tech[] = [...fa.techs, fa.techs[0]].slice(0, level === 1 ? 3 : 4);
  badTechs.forEach((t, i) => {
    const viaPartner = level > 1 && t === 'zip' && i === badTechs.indexOf('zip') && fa.decoys.includes('partnerzip');
    const s = badSpec(t, take(viaPartner ? DECOY_NAMES.partnerzip : undefined), fa.macroExt[0]);
    M.push({ t: 0, from: viaPartner ? fa.partner : fa.senders[i], to: '', ...s, kind: t, relay: 'edge', rule: RULE[t], role: 'bad' });
  });
  const flagged = [...M];
  M.push(rep);
  // Recipients: the reporter (rc(9)) gets only the reported message; the others share the rest.
  flagged.forEach((m, i) => { m.to = rc(i); });
  // Times: flagged mail between one and five hours into the window.
  for (const m of flagged) m.t = fa.base + n.int(100, 300) * MIN + n.int(0, 59) * SEC;
  rep.t = fa.base + n.int(100, 300) * MIN + n.int(0, 59) * SEC;
  // L3: the cloud relay logs unzoned local time; the raw stamps put a near miss first.
  let keyFirst: M | undefined; let nearFirst: M | undefined;
  if (level === 3) {
    const off = fa.offset;
    const [k, nm] = n.sample(flagged, 2);
    keyFirst = k; nearFirst = nm;
    k.t = fa.base + n.int(10, 30) * MIN + n.int(0, 59) * SEC;
    if (off > 0) { k.relay = 'cloud'; nm.relay = 'edge'; nm.t = k.t + n.int(12, Math.max(13, off - 12)) * MIN; }
    else { k.relay = 'edge'; nm.relay = 'cloud'; nm.t = k.t + n.int(30, 120) * MIN; for (const m of flagged) if (m !== nm && m.relay === 'cloud') m.relay = 'edge'; }
    if (fromOf('finmacro') === k.from && k.relay === 'edge' && off > 0) k.relay = 'cloud';
  }
  // Ordinary mail fills the trace to exam size; nothing in it is flagged.
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(42, 47) : n.int(64, 71);
  const plainNames = new Set<string>();
  while (M.length < target) {
    const [w, x, subj] = n.pick(PLAIN);
    let file = ''; do file = `${w}_${n.int(100, 999)}.${x}`; while (plainNames.has(file.split('.')[0]));
    plainNames.add(file.split('.')[0]);
    const internal = n.chance(0.5);
    M.push({ t: fa.base + n.int(0, 310) * MIN + n.int(0, 59) * SEC, from: internal ? n.pick(fa.colleagues) : fa.payroll === '' ? '' : n.pick([`orders@${fa.payroll.split('@')[1]}`, ...fa.colleagues.slice(0, 1)]), to: rc(n.int(0, 8)), subject: subj, file, analysis: null, kind: 'plain', relay: internal ? 'cloud' : 'edge', rule: '-', role: 'plain' });
  }
  // L3 negative offset: no other cloud-relay row may look earlier than the near miss.
  if (level === 3 && fa.offset < 0) for (const m of M) if (m.relay === 'cloud' && m !== nearFirst) m.t = Math.max(m.t, (nearFirst!.t) + n.int(1, 30) * MIN);
  const shown = (m: M) => m.t + (level === 3 && m.relay === 'cloud' ? fa.offset * MIN : 0);
  M.sort((a, b) => shown(a) - shown(b));
  const stamp = (m: M) => (level === 3 && m.relay === 'cloud' ? iso(m.t, fa.offset).slice(0, 19) : iso(m.t));
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? 'Delivered messages with attachments (both relays, as each logs its time)' : 'Delivered messages with attachments (UTC)', source: 'Mail gateway message trace',
    lines: table(['time', 'from', 'to', 'subject', 'attachment', 'relay', 'rule'], M.map((m) => [stamp(m), m.from, m.to, m.subject, m.file, m.relay, m.rule])) };
  const aL = (pred: (m: M) => boolean) => M.flatMap((m, i) => (pred(m) ? [i + 3] : []));
  const analysed = o.shuffle(M.filter((m) => m.role !== 'plain'));
  const B = { id: 'B', kind: 'report' as const, title: 'Gateway sandbox: results for every flagged attachment', source: 'Gateway sandbox and file-type check',
    lines: analysed.map((m) => `${m.file}: ${m.analysis ?? NOT_ANALYSED}`) };
  const bL = (pred: (m: M) => boolean) => analysed.flatMap((m, i) => (pred(m) ? [i + 1] : []));

  const regRows: string[][] = [
    [`finance.ops@${fa.domain}`, 'Exception', 'Macro-enabled Office files signed with the company code-signing certificate'],
    [fa.partner, 'Exception', 'Encrypted claims archives; the password is agreed by phone, never sent by email'],
    [fa.travel, 'Exception', 'HTML e-tickets without scripts from the travel agency'],
    [fa.payroll, 'Exception', 'Password-protected PDF payslips (not in use since the payroll move)'],
    ['edge relay', 'Mail relay', 'Inbound from the internet; logs UTC'],
    ['cloud relay', 'Mail relay', level === 3 ? `Internal and cloud mail; logs local office time (${offText(fa.offset)}) with no zone` : 'Internal and cloud mail; logs UTC'],
    ['Sandbox', 'Control', 'Analyses every flagged attachment; stored copies can be re-submitted for 14 days'],
    ['Analysis VM', 'Control', 'Isolated; open suspicious files there as text, never in a browser'],
    ['Public scanners', 'Policy', 'Never upload attachments or links to public services'],
  ];
  const Rg = referenceExhibit({ id: 'C', title: 'Mail security register: attachment exceptions, relays and controls', source: 'Mail security policy', columns: ['Item', 'Type', 'Note'], rows: regRows });
  const RI = Rg.id;
  const rL = (item: string) => { const i = regRows.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'phishing' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others: Opt[]) => o.shuffle([key, ...o.shuffle(others)].slice(0, nOpts));
  const bad = flagged.filter((m) => m.role === 'bad');
  const dec = flagged.filter((m) => m.role === 'decoy');
  const scope = R.mode === 'scope';
  const repExc = R.mode === 'covered' ? R.decoy : R.mode === 'scope' ? R.via : null;
  const X = rep.to.split('@')[0];

  // 1. the reported message (anchor)
  const vKey: VKey = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const excNote = repExc ? regRows.find((x) => x[0] === fromOf(repExc))![2] : '';
  const vWhy: Record<VKey, string> = {
    escalate: vKey === 'escalate' ? (scope ? `Correct (BN-5): ${rep.from} has an exception, but ${first(rep.analysis!)} is outside it (${excNote.toLowerCase()}).` : `Correct (IR-4): ${first(rep.analysis!)}, from a sender no exception in Exhibit ${RI} covers.`) : benign ? `The content is exactly what the exception for ${rep.from} in Exhibit ${RI} allows.` : 'Nothing has been analysed yet, so nothing shows the content is risky.',
    close: vKey === 'close' ? `Correct (BN-1, BN-3): ${rep.from} has an exception in Exhibit ${RI}, and the sandbox result (${first(rep.analysis!)}) meets its conditions.` : scope ? `Violates BN-5: the exception for ${rep.from} covers only ${excNote.toLowerCase()}.` : gapK ? 'Nobody knows what the file contains yet.' : `No exception in Exhibit ${RI} names ${rep.from}.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): Exhibit B says the sandbox queue timed out for ${rep.file}, so its content is unknown.` : `Exhibit B has a result for ${rep.file}, so the content is known.`,
    name: 'Attackers choose business-like names; the name proves nothing.',
    spf: 'A sender’s own domain can publish SPF and pass; SPF says nothing about the attachment.',
    all: benign ? `This archive or macro is covered by an exception in Exhibit ${RI}; a blanket rule ignores it.` : 'Escalation follows the content and the exceptions, not a blanket rule about file types.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', 'B', RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : scope ? ['BN-5'] : ['IR-4'],
    prompt: `${X} reported the flagged attachment they received (Exhibit A). How should the report be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: benign ? `${rep.from} has an exception in Exhibit ${RI} (${excNote.toLowerCase()}), and the sandbox says ${rep.file} is ${first(rep.analysis!)}: sender and content both fit, so close the report and record why.`
      : gapK ? `Exhibit B says the sandbox queue timed out for ${rep.file} and the message was delivered: nothing shows what it contains. Exhibit ${RI} says stored copies can be re-submitted.`
        : scope ? `${rep.from} has an exception, but only for ${excNote.toLowerCase()}. ${rep.file} is ${first(rep.analysis!)}: outside the exception, so it is treated like any other risky attachment.`
          : `${rep.file} is ${first(rep.analysis!)}, and ${rep.from} has no exception in Exhibit ${RI}: escalate, purge it and find who opened it.`,
    takeaway: 'An exception covers one sender and one kind of content, nothing more.',
    hints: [`Find ${rep.file} in Exhibit A and Exhibit B.`, `Check its sender and content against Exhibit ${RI}.`],
    evidence: [ev('A', aL((m) => m === rep)), ev('B', bL((m) => m === rep)), ...(benign ? [ev(RI, rL(rep.from))] : gapK ? [ev(RI, rL('Sandbox'))] : [])],
    plausible: benign ? ['v-all', 'v-escalate'] : gapK ? ['v-escalate', 'v-close'] : scope ? ['v-close', 'v-name'] : ['v-name', 'v-spf'] }, o));

  // 2. the unanalysed attachment (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-resub', text: 'Re-submit the stored copy to the sandbox before deciding', why: `Correct (AN-2): Exhibit ${RI} keeps stored copies for re-submission; a finished analysis settles it.` },
      { id: 'g-close', text: 'Close it: the gateway delivered it, so it passed every check', why: 'Violates AN-1: it was delivered because the analysis timed out, not because it passed.' },
      { id: 'g-esc', text: 'Escalate it as malicious because the analysis never finished', why: 'A timeout says nothing about the file; it could be harmless.' },
      { id: 'g-open', text: `Ask ${X} to open it again and describe what happens`, why: 'That runs a possibly malicious file on a workstation.' },
      { id: 'g-public', text: 'Upload the file to a public scanning service for a verdict', why: `Exhibit ${RI} forbids uploading attachments to public services.` },
      { id: 'g-forward', text: 'Forward it to the whole team to ask if anyone expected it', why: 'Forwarding spreads the attachment to more people.' },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['B', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle ${X}’s report?`, options: o.shuffle(G), correct: 'g-resub',
      reason: `The sandbox never analysed ${rep.file}, so nothing shows what it is. Exhibit ${RI} says stored copies can be re-submitted for 14 days: a finished analysis decides it.`,
      takeaway: 'When one source goes blind, settle it with an independent one.',
      hints: ['What did the sandbox record for this file?', `What does Exhibit ${RI} say about stored copies?`],
      evidence: [ev('B', bL((m) => m === rep)), ev(RI, rL('Sandbox'))], plausible: ['g-close', 'g-esc'] }, o));
  }

  // 3. malicious attachments (the reported one is left out, so the shape never depends on the variant)
  const decWhy = (m: M) => `${m.file} from ${m.from} matches its exception in Exhibit ${RI}: ${first(m.analysis!)}.`;
  tasks.push(multi({ ...tag, id: 'malicious', exhibitRefs: ['A', 'B', RI], concept: 'attachment-analysis', prompt: `Apart from the one ${X} reported, which flagged attachments should be treated as malicious? Select ${bad.length}.`,
    options: o.shuffle([
      ...bad.map((m) => ({ id: `m-${m.file}`, text: m.file, why: m.from === fa.partner ? `Correct: ${m.file} is ${first(m.analysis!)}; ${fa.partner}’s exception never covers a password in the message.` : `Correct: ${m.file} is ${first(m.analysis!)}, from ${m.from}, which no exception covers.` })),
      ...dec.map((m) => ({ id: `m-${m.file}`, text: m.file, why: decWhy(m) })),
    ]), correct: bad.map((m) => `m-${m.file}`),
    reason: `Each malicious attachment hides or delivers executable content: an executable behind a second extension, script that builds a file in the browser, an unscannable archive with its password in the body, a disk image with a shortcut, or an unsigned macro. Encrypted archives and macros are only acceptable where an exception in Exhibit ${RI} covers both sender and content.`,
    takeaway: 'Judge an attachment by what it contains and who sent it, not by its name.',
    hints: ['Read Exhibit B for what each file really is.', `Check risky content against the exceptions in Exhibit ${RI}.`],
    evidence: [ev('B', bL((m) => m.role === 'bad')), ev(RI, dec.filter((m) => m.kind !== 'eticket').flatMap((m) => rL(m.from)))], plausible: dec.slice(0, 1).map((m) => `m-${m.file}`) }, o));

  // 4. technique per malicious attachment (one technique twice, so there are more rows than answers)
  tasks.push(rowsTask('dropdown', { ...tag, id: 'technique', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'Name the technique used by each malicious attachment.', choices: (Object.keys(TECH_TEXT) as Tech[]).map((t) => ({ id: `t-${t}`, text: TECH_TEXT[t] })),
    rows: bad.map((m) => ({ id: `r-${m.file}`, label: m.file, correct: `t-${m.kind}`, why: `${m.file}: ${TECH_TEXT[m.kind as Tech].toLowerCase()} (${first(m.analysis!)}).` })),
    reason: 'Each technique gets past a different control: double extensions fool users, smuggling builds the file in the browser after the gateway, encrypted archives cannot be scanned, disk images were used to keep the Mark-of-the-Web off the files inside (unpatched Windows), and macros abuse a trusted application.',
    takeaway: 'Know the common attachment delivery tricks.',
    hints: ['What does the analysis say is inside?', 'Which trick explains why the gateway delivered it?'],
    evidence: [ev('B', bL((m) => m.role === 'bad'))], plausible: ['t-zip'] }, o));

  // 5. which flagged messages an exception covers (near misses: risky files from the same rules, one from the partner)
  const notCovered = (m: M): string => m.from === fa.partner ? `${fa.partner} has an exception, but the password is in the body, which it explicitly excludes (BN-5).`
    : `${m.file}: ` + ({ zip: 'The sender is not the approved partner and the password is in the body.', macro: 'The macro is unsigned and the sender is not finance.ops, so no exception applies.', smuggle: 'This HTML contains script and does not come from the travel agency.', double: `Exhibit ${RI} has no exception for executables, and the sender is not on it.`, iso: `Exhibit ${RI} has no exception for disk images, and the sender is not on it.` } as Record<string, string>)[m.kind];
  const nearBad = [...bad.filter((m) => m.from === fa.partner), ...o.shuffle(bad.filter((m) => m.from !== fa.partner))].slice(0, Math.max(2, nOpts - dec.length));
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B', RI], concept: 'false-positive-triage', prompt: `Gateway rules flagged several other messages. Which are covered by an exception? Select ${dec.length}.`,
    options: o.shuffle([
      ...dec.map((m) => ({ id: `b-${m.file}`, text: `${m.file} (${m.rule.toLowerCase()})`, why: `Correct: ${m.from} and the content both match its exception in Exhibit ${RI}.` })),
      ...nearBad.map((m) => ({ id: `b-${m.file}`, text: `${m.file} (${m.rule.toLowerCase()})`, why: notCovered(m) })),
    ]), correct: dec.map((m) => `b-${m.file}`),
    reason: 'An exception covers a specific sender and a specific kind of content. A look-alike from another sender, or one that breaks the exception’s conditions, is not covered.',
    takeaway: 'Exceptions are narrow: right sender and right content.',
    hints: [`Check both the sender and the conditions in Exhibit ${RI}.`, 'Does Exhibit B show the content meets the exception’s conditions?'],
    evidence: [ev('A', aL((m) => m.role === 'decoy')), ev('B', bL((m) => m.role === 'decoy')), ev(RI, dec.flatMap((m) => rL(m.from)))], plausible: nearBad.slice(0, 1).map((m) => `b-${m.file}`) }, o));

  // 6. L3: which flagged attachment arrived first (the cloud relay's clock is in the register only)
  if (level === 3 && keyFirst && nearFirst) {
    const others = o.shuffle(flagged.filter((m) => m !== keyFirst && m !== nearFirst));
    const fOpts = [keyFirst, nearFirst, ...others].slice(0, nOpts);
    tasks.push(single({ ...tag, id: 'first', exhibitRefs: ['A', RI], concept: 'time-normalization',
      prompt: 'Exhibit A shows each relay’s time as it logged it. Which of these flagged attachments actually arrived first?',
      options: o.shuffle(fOpts.map((m) => ({ id: `f-${m.file}`, text: m.file, why: m === keyFirst ? `Correct: on one clock (UTC, using the cloud relay’s offset in Exhibit ${RI}), ${m.file} arrived before every other option.` : m === nearFirst ? `Its ${m.relay}-relay stamp looks earliest, but the cloud relay logs local time (Exhibit ${RI}); on one clock it came later.` : `${m.file} came through the ${m.relay} relay and, on one clock, arrived later than the correct option.` }))),
      correct: `f-${keyFirst.file}`,
      reason: `Exhibit ${RI} says the edge relay logs UTC and the cloud relay logs local office time (${offText(fa.offset)}) with no zone. Converting the cloud-relay stamps puts ${keyFirst.file} first, not ${nearFirst.file}.`,
      takeaway: 'Put every log on one clock before you order events.',
      hints: [`What clock does each relay use, per Exhibit ${RI}?`, 'Convert the cloud-relay times to UTC first.'],
      evidence: [ev('A', aL((m) => m === keyFirst)), ev(RI, [...rL('edge relay'), ...rL('cloud relay')])], plausible: [`f-${nearFirst.file}`] }, o));
  }

  // 7. why the password goes in the body
  const E: Opt[] = [
    { id: 'e-scan', text: 'The gateway cannot scan an encrypted archive', why: `Correct: without the password the scanner sees only ciphertext, while the user can still open it; Exhibit ${RI}’s partner exception forbids the password in email for that reason.` },
    { id: 'e-size', text: 'Encryption makes the attachment smaller to send', why: 'Encryption does not shrink files; compression does, and both are allowed anyway.' },
    { id: 'e-legal', text: 'Encryption is required for sending invoices by mail', why: 'There is no such requirement; the point is evading inspection.' },
    { id: 'e-spf', text: 'It helps the message pass SPF and DKIM checks', why: 'Sender authentication has nothing to do with attachment encryption.' },
    { id: 'e-unzip', text: 'Mail clients unpack such archives for the user', why: 'Mail clients do not unpack archives; the user has to type the password.' },
    { id: 'e-quota', text: 'Encrypted files do not count toward mailbox quota', why: 'Quotas count every byte, encrypted or not.' },
  ];
  tasks.push(single({ ...tag, id: 'evade', exhibitRefs: [RI], concept: 'attachment-analysis', prompt: 'Why do attackers send encrypted archives with the password in the message body?',
    options: pickOpts(E[0], E.slice(1)), correct: 'e-scan',
    reason: `Encrypted archives blind content inspection. Putting the password in the body keeps the attack working for the user, which is why the partner in Exhibit ${RI} agrees passwords by phone and never by email.`,
    takeaway: 'Encrypted archive + password in the body = evasion.',
    hints: ['What can the gateway see inside an encrypted file?', 'Why would a real partner share the password by phone?'],
    evidence: [ev(RI, rL(fa.partner))], plausible: ['e-spf'] }, o));

  // 8. which control
  const Cn: Opt[] = [
    { id: 'c-types', text: 'Block risky file types, even inside containers', why: 'Correct: executables, disk images, shortcuts and unsigned macro documents are rarely needed and can be blocked by true file type.' },
    { id: 'c-spf', text: 'Reject every message that fails its SPF check outright', why: 'These senders use their own domains, which can publish SPF records and pass.' },
    { id: 'c-size', text: 'Lower the attachment size limit to 1 MB for all mail', why: 'Most of these files are small and would still pass.' },
    { id: 'c-banner', text: 'Add an external-sender banner to every subject line', why: 'A banner helps users but blocks nothing.' },
    { id: 'c-dmarc', text: 'Quarantine mail that fails its DMARC alignment check', why: 'Attackers send from domains they control, which align and pass.' },
    { id: 'c-train', text: 'Run phishing awareness training for staff next quarter', why: 'Training helps over time but stops nothing at the gateway.' },
  ];
  tasks.push(single({ ...tag, id: 'control', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'Which gateway control would have stopped the most of these attachments?',
    options: pickOpts(Cn[0], Cn.slice(1)), correct: 'c-types',
    reason: 'Blocking dangerous types by real content (not extension), including inside archives and disk images, removes most attachment attacks before a user sees them.',
    takeaway: 'Block risky types by true file type, even inside containers.',
    hints: ['What do most malicious attachments here have in common?', 'Would an attacker’s own domain fail SPF?'],
    evidence: [ev('B', bL((m) => m.role === 'bad'))], plausible: ['c-banner'] }, o));

  // 9. how to inspect an HTML attachment
  const I: Opt[] = [
    { id: 'i-source', text: 'View its source as text on the isolated analysis VM', why: `Correct: reading the source shows any script without running it, and Exhibit ${RI} says the analysis VM is isolated for exactly this.` },
    { id: 'i-browser', text: 'Open it in the analyst’s normal browser to see what it does', why: 'Opening runs the script, which may build and save the file.' },
    { id: 'i-forward', text: 'Forward it to colleagues to ask whether they recognize it', why: 'Forwarding spreads the attachment to more people.' },
    { id: 'i-preview', text: 'Use the mail client preview pane on the analyst laptop', why: 'Preview may render active content and still exposes the workstation.' },
    { id: 'i-public', text: 'Upload it to a public sandbox service and read the report', why: `Exhibit ${RI} forbids uploading attachments to public services.` },
    { id: 'i-print', text: 'Print it to PDF from a browser and read the printout', why: 'Printing from a browser renders the page, which runs its script.' },
  ];
  tasks.push(single({ ...tag, id: 'inspect', exhibitRefs: [RI], concept: 'attachment-analysis', prompt: 'How should an analyst inspect a suspicious HTML attachment?',
    options: pickOpts(I[0], I.slice(1)), correct: 'i-source',
    reason: `Static inspection in an isolated environment (the analysis VM in Exhibit ${RI}) reveals smuggling scripts and encoded blobs without executing them.`,
    takeaway: 'Inspect active content as text, in isolation.',
    hints: ['Which option avoids running the script?', 'Which option keeps the analyst’s own machine safe?'],
    evidence: [ev(RI, rL('Analysis VM'))], plausible: ['i-preview'] }, o));

  // Anchors first; at L3 the knowledge-only tasks stay out so every pick keeps two tasks that need two exhibits.
  const order = level === 1 ? ['verdict', 'benign', 'malicious', 'technique', 'control', 'inspect', 'evade']
    : level === 2 ? ['verdict', 'benign', 'malicious', 'technique', 'evade', 'control', 'inspect']
      : gapK ? ['verdict', 'gap', 'first', 'benign', 'malicious', 'technique', 'evade'] : ['verdict', 'first', 'benign', 'malicious', 'technique', 'evade'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'phish-attach', title: ph.pick(['Malicious attachments review', 'Attachment-based phishing', 'What is inside these attachments?', 'Gateway trace triage']),
    intro: ph.pick([`${X} reported an odd attachment this morning.`, `The gateway sandbox finished yesterday’s flagged attachments, and ${X} has reported one of them.`, `The mail team asked which flagged attachments need action after ${X}’s report.`]),
    context: ph.pick([`${fa.org} allows a few senders to bypass attachment rules under documented exceptions.`, `${fa.org} uses an edge relay and a cloud relay for mail.`, `${fa.org} finance staff exchange macro workbooks every month.`]),
    variant: `${kind}-${R.mode}`, artifacts: [A, B, Rg], tasks: ordered,
    walkthrough: [
      { text: `Check ${rep.file} in Exhibit B and its sender in Exhibit ${RI}: ${benign ? 'sender and content match an exception, so close' : gapK ? 'never analysed, so re-submit the stored copy' : scope ? 'the sender has an exception, but this content is outside it, so escalate' : 'risky content and no exception, so escalate'}.`, evidenceRefs: [ev('B', bL((m) => m === rep))] },
      { text: 'Read what each flagged attachment really is in Exhibit B.', evidenceRefs: [ev('B', bL((m) => m.role === 'bad'))] },
      { text: `Check every flagged sender against the exceptions in Exhibit ${RI}, including the conditions.`, evidenceRefs: [ev(RI, dec.flatMap((m) => rL(m.from)))] },
      { text: `Malicious: ${bad.map((m) => m.file).join(', ')}.` },
      { text: 'Candidates lose points by trusting a file name, or by applying an exception to a different sender or to content it does not cover.' },
    ],
    meta: { falsePositives: dec.length, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${rep.file} from ${rep.from} is covered by its exception: the report is a false positive.` : undefined },
    fingerprint: ['phish-attach', kind, R.mode, fa.techs.join(','), fa.senders[0], fa.domain],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('attachment') && head(a).includes('relay'));
  const B = seg.artifacts.find((a) => a.kind === 'report' && a.lines.some((l) => /: (PE executable|HTML|ZIP|ISO|DOCM|XLSM|not analysed)/.test(l)));
  const C = seg.artifacts.find((a) => head(a).includes('Note') && head(a).includes('Type'));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  const reg = C.lines.slice(2).map(cells);
  const msgs = A.lines.slice(2).map(cells).map((c) => ({ time: c[0], from: c[1], to: c[2], file: c[4], relay: c[5] }));
  const an = new Map(B.lines.map((l) => { const i = l.indexOf(': '); return [l.slice(0, i), l.slice(i + 2)] as const; }));
  const exc = new Map(reg.filter((c) => c[1] === 'Exception').map((c) => [c[0], c[2]]));
  const covered = (m: { from: string; file: string }) => {
    const e = exc.get(m.from); const a = an.get(m.file) ?? '';
    if (!e) return false;
    if (/signed with the company/.test(e)) return /signed with the company/.test(a) && !/unsigned/.test(a);
    // Content must also fit the exception's wording: claims archives, travel e-tickets.
    if (/Encrypted claims/.test(e)) return /encrypted/i.test(a) && !/password:/.test(a) && /^Claims_/.test(m.file);
    if (/HTML e-tickets/.test(e)) return /no script/.test(a) && /^(E-Ticket|Boarding_Pass)\./.test(m.file);
    return false;
  };
  // Risky content: anything that runs or cannot be inspected. Only an exception (sender and content) makes it acceptable.
  const risky = (a: string) => /^PE executable|decodes a base64 blob|encrypted|^ISO image|VBA macro/i.test(a);
  const techOf = (a: string): Tech | null => /^PE executable/.test(a) ? 'double' : /decodes a base64 blob/.test(a) ? 'smuggle' : /password:/.test(a) ? 'zip' : /^ISO image/.test(a) ? 'iso' : /unsigned VBA macro/.test(a) ? 'macro' : null;
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const vt = t('verdict');
  let k: VKey | null = null;
  if (vt) {
    const who = /^(\S+) reported the flagged attachment/.exec(vt.prompt)?.[1] ?? '';
    const m = msgs.find((x) => x.to.split('@')[0] === who);
    const file = m?.file ?? '';
    const a = an.get(file);
    if (!m || a === undefined) problems.push('verdict: reported file not found');
    else if (/^not analysed/.test(a)) k = reg.some((c) => c[0] === 'Sandbox' && /re-submitted/.test(c[2])) ? 'unknown' : null;
    else if (covered(m)) k = 'close';
    else if (risky(a)) k = 'escalate';
    if (k) { const op = vt.options.find((x) => x.text === VERDICT[k!]); if (op) keys.verdict = { ids: [op.id] }; else problems.push(`verdict: no option "${VERDICT[k]}"`); } else if (m) problems.push('verdict: cannot place the reported file');
  }
  const gp = t('gap'); if (gp) { const ops = gp.options.filter((x) => /^Re-submit the stored copy/.test(x.text)); if (k === 'unknown' && ops.length === 1) keys.gap = { ids: [ops[0].id] }; else problems.push('gap: the reported file is not a collection gap'); }
  const ma = t('malicious'); if (ma) keys.malicious = { ids: ma.options.filter((op) => { const m = msgs.find((x) => x.file === op.text); return !!m && risky(an.get(op.text) ?? '') && !covered(m); }).map((op) => op.id) };
  const te = t('technique');
  if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => { const tk = techOf(an.get(row.label) ?? ''); return [row.id, (tk && choiceByLabel(te, TECH_TEXT[tk])) ?? '?']; })) };
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((op) => { const file = op.text.split(' (')[0]; const m = msgs.find((x) => x.file === file); return !!m && covered(m); }).map((op) => op.id) };
  const ft = t('first');
  if (ft) {
    // Edge stamps end in Z; cloud stamps are local time, with the offset only in the register.
    const note = reg.find((c) => c[0] === 'cloud relay')?.[2] ?? '';
    const om = /UTC([+-])(\d\d):(\d\d)/.exec(note);
    const off = om ? (om[1] === '-' ? -1 : 1) * (Number(om[2]) * 60 + Number(om[3])) : null;
    const at = (m: (typeof msgs)[number]) => (m.time.endsWith('Z') ? Date.parse(m.time) : off === null ? NaN : Date.parse(`${m.time}Z`) - off * 60_000);
    const cand = ft.options.map((op) => ({ op, at: at(msgs.find((x) => x.file === op.text)!) }));
    if (cand.some((c) => Number.isNaN(c.at))) problems.push('first: a relay clock is unknown');
    else { const min = Math.min(...cand.map((c) => c.at)); keys.first = { ids: cand.filter((c) => c.at === min).map((c) => c.op.id) }; }
  }
  // Knowledge tasks: the option that states the principle, where the register backs it.
  const pick = (id: string, re: RegExp, ok = true) => { const x = t(id); if (x) { if (ok) keys[id] = { ids: x.options.filter((op) => re.test(op.text)).map((op) => op.id) }; else problems.push(`${id}: the register does not back the answer`); } };
  pick('evade', /cannot scan an encrypted/, [...exc.values()].some((e) => /never sent by email/.test(e)));
  pick('control', /^Block risky file types/);
  pick('inspect', /source as text on the isolated analysis VM/, reg.some((c) => c[0] === 'Analysis VM' && /Isolated/.test(c[2])));
  return { keys, problems };
}

export const attachments: PbqTemplate<Facts> = {
  id: 'phish-attach', version: 7, topic: 'phishing', domain: 'Incident Response and Management', name: 'Attachment-based phishing techniques',
  concepts: ['attachment-analysis', 'false-positive-triage', 'collection-gap', 'time-normalization'],
  variants: ['plain-external', 'plain-scope', 'benign-covered', 'gap-unanalysed'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
