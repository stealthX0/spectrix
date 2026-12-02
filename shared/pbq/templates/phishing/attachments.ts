/**
 * Phishing 2: attachment-based phishing. Gateway log plus attachment analysis: double extensions, HTML smuggling,
 * password-protected archives, disk images with shortcuts and macro documents. Approved senders whose attachments
 * trip the same rules (signed internal macros, a partner's encrypted archives, static HTML tickets) are false positives.
 */
import { DIFFICULTY } from '../../difficulty';
import { cells } from '../../engines/log';
import { EXT_DOMAINS, ORGS, distinct, username } from '../../engines/pools';
import { drawBaseTime, iso, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult , SolverView } from '../../types';
import { ev, multi, rowsTask, single } from '../helpers';

type Tech = 'double' | 'smuggle' | 'zip' | 'iso' | 'macro';
const TECH_TEXT: Record<Tech, string> = { double: 'Double extension', smuggle: 'HTML smuggling', zip: 'Encrypted archive to dodge scanning', iso: 'Disk image hiding a shortcut', macro: 'Macro-enabled document' };
/** Business-sounding names shared by malicious and approved attachments (drawn per PBQ, so no name is memorable). */
const NAMES = [
  { b: 'Invoice_7731', s: 'Overdue invoice 7731' }, { b: 'Bonus_Schedule', s: 'Q3 bonus schedule' }, { b: 'Shipment_Docs', s: 'Shipment documents' },
  { b: 'Payment_Details', s: 'Payment details' }, { b: 'Budget_Template', s: 'FY budget template' }, { b: 'Claims_Batch_42', s: 'Claims batch 42' },
  { b: 'E-Ticket', s: 'Your e-ticket' }, { b: 'Secure_Message', s: 'You have a secure message' }, { b: 'Statement_Q3', s: 'Quarterly statement' },
  { b: 'Travel_Itinerary', s: 'Updated travel itinerary' }, { b: 'PO_5518', s: 'Purchase order 5518' }, { b: 'Policy_Update', s: 'Policy update for review' },
] as const;
type Named = { file: string; analysis: string; subject: string };
const badSpec = (t: Tech, n: { b: string; s: string }, macroExt: string): Named => ({
  double: { file: `${n.b}.pdf.exe`, analysis: 'PE executable (MZ header); icon copies a PDF reader icon', subject: n.s },
  smuggle: { file: `${n.b}.html`, analysis: `HTML with script that decodes a base64 blob and saves ${n.b}.iso in the browser`, subject: n.s },
  zip: { file: `${n.b}.zip`, analysis: 'ZIP, AES encrypted, cannot be scanned; body says “password: 4471”', subject: `${n.s} (protected)` },
  iso: { file: `${n.b}.iso`, analysis: `ISO image containing ${n.b}.lnk that runs powershell.exe -w hidden`, subject: n.s },
  macro: { file: `${n.b}.${macroExt}`, analysis: `${macroExt.toUpperCase()}, unsigned VBA macro with AutoOpen launching powershell.exe`, subject: n.s },
}[t]);
type Decoy = 'finmacro' | 'partnerzip' | 'eticket';
const RULE: Record<Decoy, string> = { finmacro: 'Macro in attachment', partnerzip: 'Encrypted attachment', eticket: 'HTML attachment' };
const decoySpec = (d: Decoy, n: { b: string; s: string }, macroExt: string): Named & { rule: string } => ({
  finmacro: { file: `${n.b}.${macroExt}`, analysis: `${macroExt.toUpperCase()}, VBA macro signed with the company code-signing certificate`, subject: n.s, rule: RULE.finmacro },
  partnerzip: { file: `${n.b}.zip`, analysis: 'ZIP, AES encrypted, cannot be scanned; no password in the message', subject: n.s, rule: RULE.partnerzip },
  eticket: { file: `${n.b}.html`, analysis: 'HTML with inline styles and text only; no script', subject: n.s, rule: RULE.eticket },
}[d]);

interface Facts { techs: Tech[]; decoys: Decoy[]; names: number[]; macroExt: [string, string]; senders: string[]; partner: string; travel: string; rcpts: string[]; domain: string; org: string; base: number; offset: number; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [org, , domain] = core ? [core.org, '', core.domain] : f.pick(ORGS);
  const ext = f.sample(EXT_DOMAINS, 5);
  return {
    techs: f.sample<Tech>(['double', 'smuggle', 'zip', 'iso', 'macro'], level === 1 ? 2 : 3), names: f.sample([...NAMES.keys()], 8), macroExt: [f.pick(['docm', 'xlsm']), f.pick(['docm', 'xlsm'])], decoys: f.sample<Decoy>(['finmacro', 'partnerzip', 'eticket'], Math.max(1, f.int(k.falsePositives[0], k.falsePositives[1]))),
    senders: ext.slice(0, 3).map((d) => `${f.pick(['billing', 'notice', 'accounts', 'secure', 'logistics'])}@${d}`), partner: `claims@${ext[3]}`, travel: `tickets@${ext[4]}`,
    rcpts: distinct(6, () => username(f)), domain, org, base: core?.baseTime ?? drawBaseTime(f), offset: level === 3 ? f.pick([60, 120, -300]) : 0, level,
  };
}

interface M { t: number; from: string; to: string; subject: string; file: string; analysis: string; kind: string; relay: 'edge' | 'cloud' }

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const M: M[] = [];
  const at = () => fa.base + n.int(0, 300) * MIN + n.int(0, 59) * SEC;
  const rc = (i: number) => `${fa.rcpts[i % fa.rcpts.length]}@${fa.domain}`;
  const TECHS: Tech[] = ['double', 'smuggle', 'zip', 'iso', 'macro'];
  const DECOYS: Decoy[] = ['finmacro', 'partnerzip', 'eticket'];
  const BAD = Object.fromEntries(TECHS.map((t, i) => [t, badSpec(t, NAMES[fa.names[i]], fa.macroExt[0])])) as Record<Tech, Named>;
  const DECOY = Object.fromEntries(DECOYS.map((d, i) => [d, decoySpec(d, NAMES[fa.names[5 + i]], fa.macroExt[1])])) as Record<Decoy, Named & { rule: string }>;
  fa.techs.forEach((t, i) => M.push({ t: at(), from: fa.senders[i], to: rc(i), subject: BAD[t].subject, file: BAD[t].file, analysis: BAD[t].analysis, kind: t, relay: 'edge' }));
  fa.decoys.forEach((d, i) => M.push({ t: at(), from: d === 'finmacro' ? `finance.ops@${fa.domain}` : d === 'partnerzip' ? fa.partner : fa.travel, to: rc(i + 3), subject: DECOY[d].subject, file: DECOY[d].file, analysis: DECOY[d].analysis, kind: d, relay: d === 'finmacro' ? 'cloud' : 'edge' }));
  const plain = [{ file: 'Minutes_0912.pdf', analysis: 'PDF, no JavaScript, no embedded files', subject: 'Meeting minutes' }, { file: 'Floorplan.png', analysis: 'PNG image', subject: 'New office floor plan' }];
  for (const p of n.sample(plain, level === 1 ? 1 : 2)) M.push({ t: at(), from: `office@${fa.domain}`, to: rc(n.int(0, 5)), subject: p.subject, file: p.file, analysis: p.analysis, kind: 'plain', relay: 'cloud' });
  M.sort((a, b) => a.t - b.t);
  const stamp = (m: M) => (fa.offset && m.relay === 'cloud' ? iso(m.t, fa.offset) : iso(m.t));
  const A = { id: 'A', kind: 'table' as const, title: fa.offset ? 'Delivered messages with attachments (edge relay in UTC; cloud relay in local time, offset shown)' : 'Delivered messages with attachments (UTC)', source: 'Mail gateway message trace',
    lines: table(['time', 'from', 'to', 'subject', 'attachment'], M.map((m) => [stamp(m), m.from, m.to, m.subject, m.file])) };
  const sortedFiles = o.shuffle(M);
  const B = { id: 'B', kind: 'table' as const, title: 'Attachment analysis', source: 'Gateway sandbox and file-type check', ordered: false, lines: table(['attachment', 'analysis'], sortedFiles.map((m) => [m.file, m.analysis])) };
  const C = { id: 'C', kind: 'table' as const, title: 'Approved attachment exceptions', source: 'Mail security policy', ordered: false, lines: table(['sender', 'exception'], [
    [`finance.ops@${fa.domain}`, 'Macro-enabled Office files signed with the company code-signing certificate'],
    [fa.partner, 'Encrypted claims archives; the password is agreed by phone, never sent by email'],
    [fa.travel, 'HTML e-tickets without scripts from the travel agency'],
  ]) };
  const aL = (pred: (m: M) => boolean) => M.flatMap((m, i) => (pred(m) ? [i + 3] : []));
  const bL = (pred: (m: M) => boolean) => sortedFiles.flatMap((m, i) => (pred(m) ? [i + 3] : []));
  const tag = { topic: 'phishing' as const };
  const tasks = [];
  const bad = M.filter((m) => fa.techs.includes(m.kind as Tech));
  const dec = M.filter((m) => fa.decoys.includes(m.kind as Decoy));
  const plainM = M.filter((m) => m.kind === 'plain');

  tasks.push(multi({ ...tag, id: 'malicious', exhibitRefs: ['A', 'B', 'C'], concept: 'attachment-analysis', prompt: `Which attachments are malicious? Select ${bad.length}.`,
    options: [
      ...bad.map((m) => ({ id: `m-${m.kind}`, text: m.file, why: `Correct: ${m.analysis.split(';')[0].toLowerCase()}, from an unknown external sender.` })),
      ...dec.map((m) => ({ id: `m-${m.kind}`, text: m.file, why: `${m.file} matches an approved exception in Exhibit C: ${DECOY[m.kind as Decoy].analysis.split(';')[0].toLowerCase()}.` })),
      ...plainM.slice(0, Math.max(0, 4 - bad.length - dec.length)).map((m) => ({ id: `m-${m.file}`, text: m.file, why: `${m.file} is a plain ${m.file.split('.').pop()!.toUpperCase()} with nothing active inside.` })),
    ], correct: bad.map((m) => `m-${m.kind}`),
    reason: 'Each malicious attachment hides or delivers executable content: an executable behind a second extension, script that builds a file in the browser, an unscannable archive with its password in the body, a disk image with a shortcut, or an unsigned macro.',
    takeaway: 'Judge an attachment by what it contains and who sent it, not by its name.',
    hints: ['Read Exhibit B for what each file really is.', 'Check senders against the exceptions in Exhibit C.'],
    evidence: [ev('B', bL((m) => fa.techs.includes(m.kind as Tech)))], plausible: dec.slice(0, 1).map((m) => `m-${m.kind}`) }, o));

  tasks.push(rowsTask('dropdown', { ...tag, id: 'technique', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'Name the technique used by each malicious attachment.', choices: (Object.keys(TECH_TEXT) as Tech[]).map((t) => ({ id: `t-${t}`, text: TECH_TEXT[t] })),
    rows: bad.map((m) => ({ id: `r-${m.kind}`, label: m.file, correct: `t-${m.kind}`, why: `${m.file}: ${TECH_TEXT[m.kind as Tech].toLowerCase()} (${m.analysis.split(';')[0].toLowerCase()}).` })),
    reason: 'Each technique gets past a different control: double extensions fool users, smuggling builds the file past the gateway, encrypted archives cannot be scanned, disk images drop the internet mark, and macros abuse a trusted application.',
    takeaway: 'Know the common attachment delivery tricks.',
    hints: ['What does the analysis say is inside?', 'Which trick explains why the gateway delivered it?'],
    evidence: [ev('B', bL((m) => fa.techs.includes(m.kind as Tech)))], plausible: ['t-zip'] }, o));

  const allD: Decoy[] = ['finmacro', 'partnerzip', 'eticket'];
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', 'B', 'C'], concept: 'false-positive-triage', prompt: `Gateway rules also flagged other messages. Which are covered by an exception? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: `${DECOY[d].file} (${DECOY[d].rule.toLowerCase()})`, why: `Correct: the sender and the content both match the exception in Exhibit C for ${DECOY[d].file}.` })),
      ...(fa.techs.includes('zip') ? [{ id: 'b-zip', text: `${BAD.zip.file} (encrypted attachment)`, why: 'The sender is unknown and the password is in the body, which the exception explicitly excludes.' }] : fa.techs.includes('macro') ? [{ id: 'b-macro', text: `${BAD.macro.file} (macro in attachment)`, why: 'The macro is unsigned and the sender is not finance.ops, so no exception applies.' }] : [{ id: 'b-smuggle', text: `${BAD.smuggle.file} (HTML attachment)`, why: 'This HTML contains script and comes from an unknown sender, unlike the approved e-tickets.' }]),
      ...allD.filter((d) => !fa.decoys.includes(d)).slice(0, 3 - fa.decoys.length).map((d) => ({ id: `b-${d}`, text: `${DECOY[d].file} (${DECOY[d].rule.toLowerCase()})`, why: `No message with ${DECOY[d].file} appears in Exhibit A.` })),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: 'An exception covers a specific sender and a specific kind of content. A look-alike from another sender, or one that breaks the exception’s conditions, is not covered.',
    takeaway: 'Exceptions are narrow: right sender and right content.',
    hints: ['Check both the sender and the conditions in Exhibit C.', 'Is the message really in Exhibit A?'],
    evidence: [ev('A', aL((m) => fa.decoys.includes(m.kind as Decoy)))], plausible: [fa.techs.includes('zip') ? 'b-zip' : fa.techs.includes('macro') ? 'b-macro' : 'b-smuggle'] }, o));

  tasks.push(single({ ...tag, id: 'evade', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'Why do attackers send encrypted archives with the password in the message body?',
    options: [
      { id: 'e-scan', text: 'The gateway cannot scan an encrypted archive', why: 'Correct: without the password the scanner sees only ciphertext, while the user can still open it.' },
      { id: 'e-size', text: 'Encryption makes the attachment smaller to send', why: 'Encryption does not shrink files; compression does, and both are allowed anyway.' },
      { id: 'e-legal', text: 'Encryption is required for sending invoices by mail', why: 'There is no such requirement; the point is evading inspection.' },
      { id: 'e-spf', text: 'It helps the message pass SPF and DKIM checks', why: 'Sender authentication has nothing to do with attachment encryption.' },
    ], correct: 'e-scan',
    reason: 'Encrypted archives blind content inspection. Putting the password in the body keeps the attack working for the user, which is why legitimate partners share passwords out of band.',
    takeaway: 'Encrypted archive + password in the body = evasion.',
    hints: ['What can the gateway see inside an encrypted file?', 'Why would a real partner share the password by phone?'],
    evidence: [ev('C', [4])], plausible: ['e-spf'] }, o));

  tasks.push(single({ ...tag, id: 'control', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'Which gateway control would have stopped the most of these attachments?',
    options: [
      { id: 'c-types', text: 'Block risky file types, even inside containers', why: 'Correct: executables, disk images, shortcuts and unsigned macro documents are rarely needed and can be blocked by true file type.' },
      { id: 'c-spf', text: 'Reject mail that fails SPF', why: 'Attackers send from their own domains, which pass SPF.' },
      { id: 'c-size', text: 'Lower the maximum attachment size to 1 MB for everyone', why: 'Most of these payloads are small and would still pass.' },
      { id: 'c-banner', text: 'Add an external-sender banner to subjects', why: 'A banner helps users but blocks nothing.' },
    ], correct: 'c-types',
    reason: 'Blocking dangerous types by real content (not extension), including inside archives and disk images, removes most attachment attacks before a user sees them.',
    takeaway: 'Block risky types by true file type, even inside containers.',
    hints: ['What do most malicious attachments here have in common?', 'Do attackers fail SPF for their own domains?'],
    evidence: [ev('B', bL((m) => fa.techs.includes(m.kind as Tech)))], plausible: ['c-banner'] }, o));

  tasks.push(single({ ...tag, id: 'inspect', exhibitRefs: ['B'], concept: 'attachment-analysis', prompt: 'How should an analyst inspect a suspicious HTML attachment?',
    options: [
      { id: 'i-source', text: 'View its source as text in an isolated VM', why: 'Correct: reading the source shows any script without running it, and isolation contains mistakes.' },
      { id: 'i-browser', text: 'Open it in the analyst’s normal browser to see what it does', why: 'Opening runs the script, which may build and save the payload.' },
      { id: 'i-forward', text: 'Forward it to colleagues to ask whether they recognize it', why: 'Forwarding spreads the attachment to more people.' },
      { id: 'i-preview', text: 'Use the mail client preview pane', why: 'Preview may render active content and still exposes the workstation.' },
    ], correct: 'i-source',
    reason: 'Static inspection in an isolated environment reveals smuggling scripts and encoded blobs without executing them.',
    takeaway: 'Inspect active content as text, in isolation.',
    hints: ['Which option avoids running the script?', 'Which option keeps the analyst’s own machine safe?'],
    evidence: [ev('B', [3])], plausible: ['i-preview'] }, o));

  const ph = r.phrase;
  return {
    templateId: 'phish-attach', title: ph.pick(['Malicious attachments review', 'Attachment-based phishing', 'What is inside these attachments?', 'Gateway trace triage']),
    intro: ph.pick(['Several users reported odd attachments this morning.', 'The gateway sandbox finished analysing yesterday’s delivered attachments.', 'An EDR alert on a laptop led back to an email attachment.', 'The mail team asked which flagged attachments need action.']),
    context: ph.pick([`${fa.org} allows a few senders to bypass attachment rules under documented exceptions.`, `${fa.org} uses an edge relay and a cloud relay for mail.`, `${fa.org} finance staff exchange macro workbooks every month.`]),
    variant: `tech-${fa.techs.join('-')}`, artifacts: [A, B, C], tasks,
    walkthrough: [
      { text: 'Read what each attachment really is in Exhibit B.', evidenceRefs: [ev('B', bL((m) => fa.techs.includes(m.kind as Tech)))] },
      { text: 'Check every flagged sender against the exceptions in Exhibit C, including the conditions.', evidenceRefs: [ev('C', [3, 4, 5])] },
      { text: `Malicious: ${bad.map((m) => m.file).join(', ')}.` },
      { text: 'Candidates lose points by trusting a file name, or by applying an exception to a different sender.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: fa.offset !== 0 },
    fingerprint: ['phish-attach', fa.techs.join(','), fa.senders[0], fa.domain],
  };
}

function solve(seg: SolverView): SolverResult {
  const [A, B, C] = seg.artifacts;
  const msgs = A.lines.slice(2).map(cells).map((c) => ({ from: c[1], file: c[4] }));
  const an = new Map(B.lines.slice(2).map(cells).map((c) => [c[0], c[1]]));
  const exc = new Map(C.lines.slice(2).map(cells).map((c) => [c[0], c[1]]));
  const covered = (m: { from: string; file: string }) => {
    const e = exc.get(m.from); const a = an.get(m.file) ?? '';
    if (!e) return false;
    if (/signed/.test(e)) return /signed with the company/.test(a) && !/unsigned/.test(a);
    if (/Encrypted/.test(e)) return /encrypted/i.test(a) && !/password:/.test(a);
    if (/HTML/.test(e)) return /no script/.test(a);
    return false;
  };
  const techOf = (a: string): Tech | null => /^PE executable/.test(a) ? 'double' : /decodes a base64 blob/.test(a) ? 'smuggle' : /password:/.test(a) ? 'zip' : /^ISO image/.test(a) ? 'iso' : /unsigned VBA macro/.test(a) ? 'macro' : null;
  const bad = msgs.filter((m) => !covered(m) && techOf(an.get(m.file) ?? ''));
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const ma = t('malicious'); if (ma) keys.malicious = { ids: ma.options.filter((op) => bad.some((m) => m.file === op.text)).map((op) => op.id) };
  const te = t('technique'); if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => [row.id, `t-${techOf(an.get(row.label)!)}`])) };
  const be = t('benign'); if (be) keys.benign = { ids: be.options.filter((op) => { const file = op.text.split(' (')[0]; const m = msgs.find((x) => x.file === file); return !!m && covered(m); }).map((op) => op.id) };
  const ev2 = t('evade'); if (ev2) keys.evade = { ids: [ev2.options.find((op) => /cannot scan/.test(op.text))!.id] };
  const co = t('control'); if (co) keys.control = { ids: [co.options.find((op) => /risky file types/.test(op.text))!.id] };
  const ins = t('inspect'); if (ins) keys.inspect = { ids: [ins.options.find((op) => /isolated VM/.test(op.text))!.id] };
  return { keys, problems: [] };
}

export const attachments: PbqTemplate<Facts> = {
  id: 'phish-attach', version: 4, topic: 'phishing', domain: 'Incident Response and Management', name: 'Attachment-based phishing techniques',
  concepts: ['attachment-analysis', 'false-positive-triage'],
  variants: ['tech-<two or three of double, smuggle, zip, iso, macro>'], provides: [], accepts: [],
  drawFacts, build, solve,
};
