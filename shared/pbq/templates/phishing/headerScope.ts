/**
 * Phishing 1: header analysis (origin IP, SPF/DKIM/DMARC alignment) and campaign scoping from a message trace and an
 * exam-sized proxy log (clicks vs link-scanner prefetches vs credential submissions). The mail and web security register
 * (reference) names our own mail servers, the gateway's link scanner, the DMARC rollout, the proxy and its log export
 * (paused for maintenance at L3), EDR, the phishing simulation programme and the public-scanner policy. The anchor is the
 * click rule flagging one recipient's link token: the recipient posted the form (plain), only the gateway's scanner
 * fetched it (benign), or the recipient loaded the page just before the proxy log export paused (L3 gap: check EDR).
 */
import { DIFFICULTY } from '../../difficulty';
import { aligned, authResultsLine, dmarcPass, parseAuthResults, receivedLine, type AuthResults, type Hop } from '../../engines/email';
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, DOC_NETS, EXT_DOMAINS, ORGS, PRIVATE_NETS, distinct, fakeHash, username } from '../../engines/pools';
import { drawBaseTime, dt, rfc5322, MIN, SEC } from '../../engines/time';
import { classifyAction, lifecycleOrder, type ActionId } from '../../rules/ir';
import type { Streams } from '../../rng';
import { joinList, table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, ordering, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Fate = 'quarantined' | 'ignored' | 'scanned' | 'clicked' | 'submitted';
type Kind = 'plain' | 'benign' | 'gap';
interface Rcpt { user: string; ip: string; fate: Fate }
interface Facts {
  kind: Kind; x: Rcpt; xorigIp: string;
  variant: 'spf-fail' | 'unaligned'; org: string; domain: string; phishDomain: string; relayDomain: string; originIp: string; senderLanIp: string;
  mx: string; mxIp: string; mbx: string; gwIp: string; rcpts: Rcpt[]; base: number; lure: string; offset: number; level: Level;
  /** Public address of the sender's submission server: written only by servers the attacker controls. */
  submitIp: string;
}
const LURES = ['Action required: password expires today', 'Shared document: Q3 bonus schedule', 'Mailbox storage full: verify account', 'Payroll update needs your confirmation', 'Unusual sign-in detected on your account'];

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const k = DIFFICULTY[level];
  const [org, , domain] = core ? [core.org, core.industry, core.domain] : f.pick(ORGS);
  const net = core ? core.internalNet.replace(/\.0\/24$/, '') : f.pick(PRIVATE_NETS);
  const [phishDomain, relayDomain] = f.sample(EXT_DOMAINS, 2);
  const nFp = f.int(k.falsePositives[0], k.falsePositives[1]);
  const drawn: Kind = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Kind>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Kind = core ? 'plain' : drawn;
  const names = distinct(24, () => username(f)).filter((u) => !core || !core.users.some((x) => x.name === u)).slice(0, 20);
  if (core) names.unshift(core.users[0].name, core.users[1].name);
  const hosts = distinct(24, () => f.int(20, 240));
  // The flagged recipient comes first (in a Mixed chain, the user whose credentials were stolen); the others keep the
  // campaign's usual spread: a submitter, a clicker, quarantined, ignored and scanner-only copies.
  const fates: Fate[] = ['clicked', 'submitted', 'quarantined', 'ignored', 'ignored', ...Array(nFp).fill('scanned'), ...(level >= 2 ? ['submitted' as Fate] : []), ...(level === 3 ? ['ignored' as Fate, 'quarantined' as Fate] : [])];
  const xFate: Fate = kind === 'benign' ? 'scanned' : kind === 'gap' ? 'clicked' : 'submitted';
  const x: Rcpt = { user: names[0], ip: core ? core.users[0].ip : `${net}.${hosts[0]}`, fate: xFate };
  const rcpts = fates.map((fate, i) => ({ user: names[i + 1], ip: core && i === 0 ? core.users[1].ip : `${net}.${hosts[i + 1]}`, fate }));
  const out: Facts = {
    kind, x, xorigIp: '',
    variant: f.chance(0.5) ? 'spf-fail' : 'unaligned', org, domain, phishDomain, relayDomain,
    originIp: core?.actorIp ?? `${f.pick(DOC_NETS)}.${f.int(2, 254)}`, senderLanIp: `192.168.${f.int(0, 9)}.${f.int(2, 250)}`,
    mx: `mx0${f.int(1, 3)}.${domain}`, mxIp: `${net}.${f.int(2, 9)}`, mbx: `mbx0${f.int(1, 4)}.${domain}`, gwIp: `${net}.${f.int(250, 254)}`,
    rcpts: f.shuffle(rcpts), base: core?.baseTime ?? drawBaseTime(f), lure: f.pick(LURES), offset: level === 3 ? f.pick([-300, -240, 180, 330]) : 0, level,
    submitIp: '',
  };
  // Drawn last so the facts above stay as they were for every seed.
  const origin = out.originIp;
  const pub = distinct(4, () => `${f.pick(DOC_NETS)}.${f.int(2, 254)}`).filter((ip) => ip !== origin && ip !== core?.actorIp2);
  out.submitIp = pub[0];
  out.xorigIp = pub[1];
  return out;
}

const VERDICT = {
  reset: 'Reset the password: the form was posted from that machine',
  none: 'No action: the gateway’s scanner fetched it, not the user',
  unknown: 'Cannot tell yet: the proxy log stops after the page loaded',
  click: 'Reset the password: loading the page alone gives it away',
  report: 'No action: the user reported the mail, so nothing happened',
  block: 'No action: the proxy blocked the phishing site for everyone',
} as const;
type VKey = keyof typeof VERDICT;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const t0 = fa.base;
  const relayHost = `mail.${fa.relayDomain}`;
  const submitHost = `smtp.${fa.relayDomain}`;
  // Newest first. Only the top two lines were written by servers in the organization's own domain; the two below them
  // (a submission server and its outbound relay) were written by servers the sender controls.
  const hops: Hop[] = [
    { fromName: fa.mx, fromIp: fa.mxIp, by: fa.mbx, t: t0 + 4 * SEC, offsetMin: 0, id: fakeHash(n, 32).slice(0, 10), proto: 'SMTP' },
    { fromName: relayHost, fromIp: fa.originIp, by: fa.mx, t: t0 + 2 * SEC, offsetMin: 0, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPS' },
    { fromName: submitHost, fromIp: fa.submitIp, by: relayHost, t: t0 + 1 * SEC, offsetMin: fa.offset, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPS' },
    { fromName: `[${fa.senderLanIp}]`, fromIp: fa.senderLanIp, by: submitHost, t: t0, offsetMin: fa.offset, id: fakeHash(n, 32).slice(0, 10), proto: 'ESMTPSA' },
  ];
  const spoofFrom = fa.domain;
  const auth: AuthResults = fa.variant === 'spf-fail'
    ? { server: fa.mx, spf: 'fail', spfIp: fa.originIp, mailfrom: spoofFrom, dkim: 'none', dmarc: 'fail', policy: 'quarantine', headerFrom: spoofFrom }
    : { server: fa.mx, spf: 'pass', spfIp: fa.originIp, mailfrom: fa.relayDomain, dkim: 'pass', dkimDomain: fa.relayDomain, dmarc: 'fail', policy: 'quarantine', headerFrom: spoofFrom };
  // A DKIM pass needs a signature in the message: the sender's relay signs with its own domain (d=), not the From domain.
  const dkimSig = auth.dkim === 'pass' ? [`DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=${auth.dkimDomain}; s=s1; h=from:to:subject:date:message-id; bh=${fakeHash(n, 32).slice(0, 22)}=; b=${fakeHash(n, 32).slice(0, 24)}...`] : [];
  const A = { id: 'A', kind: 'email' as const, ordered: false, title: `Headers of the reported message "${fa.lure}"`, source: 'Message source (headers only)', lines: [
    `Return-Path: <bounce@${auth.mailfrom}>`, ...hops.map(receivedLine), authResultsLine(auth), ...dkimSig,
    `From: "IT Service Desk" <it-support@${spoofFrom}>`, `Reply-To: helpdesk@${fa.phishDomain}`, `To: undisclosed-recipients:;`,
    `Subject: ${fa.lure}`, `Date: ${rfc5322(t0 - 1 * SEC, fa.offset)}`, `X-Originating-IP: [${fa.xorigIp}]`, `Message-ID: <${fakeHash(n, 32).slice(0, 16)}@${relayHost}>`,
  ] };
  const msgId = A.lines[A.lines.length - 1].replace('Message-ID: ', '');
  const all = o.shuffle([fa.x, ...fa.rcpts]);
  const B = { id: 'B', kind: 'table' as const, title: 'Mail gateway message trace for this campaign', source: 'Gateway trace', lines: table(['Recipient', 'Delivery', 'Message ID'], all.map((x) => [`${x.user}@${fa.domain}`, x.fate === 'quarantined' ? 'Quarantined' : 'Delivered to inbox', msgId])) };
  const bL = (pred: (x: Rcpt) => boolean) => all.flatMap((x, i) => (pred(x) ? [i + 3] : []));

  // Exhibit C: the proxy log. At L3 its export paused for maintenance; nothing but the flagged load falls near the pause.
  type P = { t: number; seq: number; ip: string; user: string; method: string; url: string; status: number; bytes: number; ua: string; tag: string };
  const P: P[] = [];
  let seq = 0;
  const pause = level === 3 ? { from: t0 + 45 * MIN, to: t0 + 65 * MIN } : null;
  const inPause = (t: number) => !!pause && t >= pause.from - 3 * MIN && t <= pause.to + MIN;
  const at = (lo: number, hi: number) => { let t: number; do t = t0 + n.int(lo, hi) * MIN + n.int(0, 59) * SEC; while (inPause(t)); return t; };
  const add = (p: Omit<P, 'seq'>) => P.push({ ...p, seq: seq++ });
  const phishUrl = (u: string) => `https://${fa.phishDomain}/reset?u=${u}`;
  const visit = (x: Rcpt, tag: string, tc = at(3, 40)) => {
    if (x.fate === 'scanned') { add({ t: t0 + n.int(10, 50) * SEC, ip: fa.gwIp, user: '-', method: 'GET', url: phishUrl(x.user), status: 200, bytes: n.int(4000, 6000), ua: 'url-scanner/2.1', tag }); return; }
    if (x.fate !== 'clicked' && x.fate !== 'submitted') return;
    add({ t: tc, ip: x.ip, user: x.user, method: 'GET', url: phishUrl(x.user), status: 200, bytes: n.int(4000, 6000), ua: 'Mozilla/5.0', tag });
    if (x.fate === 'submitted') add({ t: tc + n.int(25, 90) * SEC, ip: x.ip, user: x.user, method: 'POST', url: `https://${fa.phishDomain}/reset/submit`, status: 302, bytes: n.int(300, 600), ua: 'Mozilla/5.0', tag: `${tag}-post` });
  };
  const tX = gapK ? pause!.from - n.int(1, 2) * MIN - n.int(0, 59) * SEC : at(3, 40);
  visit(fa.x, 'flagged', tX);
  for (const x of fa.rcpts) visit(x, 'rcpt');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(46, 50) : n.int(66, 72);
  const others = fa.rcpts.filter((x) => x.fate !== 'quarantined');
  // Browsing noise goes to whoever is named least so far, so no user's name stands out by how often it appears.
  const seen = (x: Rcpt) => P.reduce((s, p) => s + (p.user === x.user ? 1 : 0) + (p.url.endsWith(`u=${x.user}`) ? 1 : 0), 0);
  while (P.length < target) { const lo = Math.min(...others.map(seen)); const x = n.pick(others.filter((y) => seen(y) === lo)); add({ t: at(-30, 100), ip: x.ip, user: x.user, method: 'GET', url: `https://${n.pick(BENIGN_DOMAINS)}${n.pick(['/', '/news', '/docs/', '/search?q=report'])}`, status: 200, bytes: n.int(2000, 90000), ua: 'Mozilla/5.0', tag: 'noise' }); }
  P.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const C = { id: 'C', kind: 'log' as const, title: 'Web proxy log (times UTC)', source: 'Forward proxy', lines: P.map((p) => `${dt(p.t)} ${p.ip} ${p.user} ${p.method} ${p.url} ${p.status} ${p.bytes} "${p.ua}"`) };
  const cl = (pred: (p: P) => boolean) => P.flatMap((p, i) => (pred(p) ? [i + 1] : []));
  const mxLine = A.lines.findIndex((l) => l.includes(`[${fa.originIp}]) by ${fa.mx}`)) + 1;
  const arLine = A.lines.findIndex((l) => l.startsWith('Authentication-Results:')) + 1;

  // Reference: the mail and web security register.
  const hm = (t: number) => dt(t).slice(11, 16);
  const regRows: string[][] = [
    [fa.mx, 'Our mail server', 'Inbound MX; writes Authentication-Results'],
    [fa.mbx, 'Our mail server', 'Mailbox server; receives only from our MX'],
    [fa.gwIp, 'Mail gateway', 'Fetches every link before delivery (user agent url-scanner)'],
    ['DMARC', 'Policy', `${fa.domain} publishes p=quarantine; the gateway enforces it for a pilot group only so far`],
    ['Proxy', 'Control', 'Logs every web request with the user name; blocks the Phishing category (403)'],
    ['Proxy log', 'Log source', pause ? `Export paused ${hm(pause.from)}-${hm(pause.to)} UTC for maintenance; nothing was recorded` : 'Complete for the day; kept 90 days'],
    ['EDR', 'Control', 'Records DNS lookups and network connections on every workstation'],
    ['Phishing simulation', 'Programme', 'Next run is next quarter, sent from sim.example.net'],
    ['Public scanners', 'Policy', 'Never submit links that carry a user’s token'],
  ];
  const R = referenceExhibit({ id: 'D', title: 'Mail and web security register: our servers, controls and log sources', source: 'Security operations', columns: ['Item', 'Type', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const j = regRows.findIndex((x) => x[0] === item); return j < 0 ? [] : [j + 3]; };
  const tag = { topic: 'phishing' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, rest: Opt[], must: string[] = []) => o.shuffle([key, ...rest.filter((x) => must.includes(x.id)), ...o.shuffle(rest.filter((x) => !must.includes(x.id)))].slice(0, nOpts));
  const X = fa.x.user;
  const xRows = P.filter((p) => p.tag === 'flagged' || p.tag === 'flagged-post');
  const flagRow = xRows[0];

  // 1. the click alert on X (anchor)
  const vKey: VKey = benign ? 'none' : gapK ? 'unknown' : 'reset';
  const vWhy: Record<VKey, string> = {
    reset: vKey === 'reset' ? `Correct (IR-4): ${X}’s workstation ${fa.x.ip} loaded the page and then posted the form to /reset/submit.` : benign ? `Nothing came from ${X}’s workstation; the only request is the gateway’s.` : `Exhibit C shows no form post from ${X}; the log stops right after the page loaded.`,
    none: vKey === 'none' ? `Correct (BN-1, BN-3): the request came from ${fa.gwIp} with the url-scanner agent, which Exhibit ${RI} lists as the gateway fetching every link before delivery.` : gapK ? `The request came from ${X}’s own workstation, not the gateway.` : `${X}’s own workstation loaded the page and posted the form.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${X} loaded the page at ${dt(tX).slice(11)}, and Exhibit ${RI} says the proxy log export paused right after, so a form post would not be recorded.` : `Exhibit C records what happened next, so the log does decide it.`,
    click: 'Loading the page sends nothing; only posting the form sends the password.',
    report: 'Reporting the mail is good, but it does not show what happened before.',
    block: 'The request got a 200, so the proxy did not block the site.',
  };
  const vPl = benign ? ['v-reset', 'v-click'] : gapK ? ['v-reset', 'v-none'] : ['v-click', 'v-none'];
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['C', RI], concept: 'phish-scope', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['IR-4'],
    prompt: `The click rule flagged a request for ${X}’s link token at ${dt(flagRow.t).slice(11)} (Exhibit C). How should ${X}’s account be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] })), vPl), correct: `v-${vKey}`,
    reason: benign ? `The only request for ${X}’s token came from ${fa.gwIp} with the url-scanner agent: the gateway checking the link before delivery (Exhibit ${RI}). ${X} never opened it, so no reset is needed.`
      : gapK ? `${X}’s workstation loaded the page at ${dt(tX).slice(11)}; Exhibit ${RI} says the proxy log export paused right after, so whether the form was posted was never recorded.`
        : `${X}’s workstation ${fa.x.ip} loaded the page and then posted the form: treat the password as stolen and revoke the sessions.`,
    takeaway: 'Check who made the request, and what followed it.',
    hints: [`Find every request for ${X}’s token in Exhibit C.`, `Check the source address against Exhibit ${RI}.`],
    evidence: [ev('C', xRows.map((p) => P.indexOf(p) + 1)), ev(RI, benign ? rL(fa.gwIp) : gapK ? rL('Proxy log') : rL('Proxy'))],
    plausible: vPl }, o));

  // 2. the paused log (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-edr', text: `Check the EDR network events on ${X}’s workstation`, why: `Correct (AN-2): Exhibit ${RI} says EDR records connections on every workstation, independent of the proxy log.` },
      { id: 'g-close', text: 'Close it: no form post from that user appears in the log', why: 'Violates AN-1: the export was paused, so an empty log proves nothing.' },
      { id: 'g-reset', text: `Reset ${X}’s password as stolen and close the alert at once`, why: 'Nothing shows the form was posted yet; one independent check settles it first.' },
      { id: 'g-ask', text: `Ask ${X} whether they typed a password into the page`, why: 'Users often do not remember or say; the workstation’s own records are reliable.' },
      { id: 'g-open', text: 'Open the phishing link on your own laptop to see the form', why: 'That visits a hostile page from a workstation and proves nothing about the user.' },
      { id: 'g-public', text: `Submit ${X}’s link to a public URL scanner for a verdict`, why: `Exhibit ${RI} forbids submitting links that carry a user’s token.` },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['C', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert on ${X}?`, options: o.shuffle(G), correct: 'g-edr',
      reason: `The proxy log has nothing from ${hm(pause!.from)} until the export resumed, so it cannot say whether ${X} posted the form. EDR records connections on the workstation itself (Exhibit ${RI}).`,
      takeaway: 'When one source goes blind, settle it with an independent one.',
      hints: [`Why is there nothing after ${X}’s page load?`, `Which other source in Exhibit ${RI} records connections?`],
      evidence: [ev('C', [P.indexOf(flagRow) + 1]), ev(RI, [...rL('Proxy log'), ...rL('EDR')])], plausible: ['g-close', 'g-reset'] }, o));
  }

  // 3. origin IP
  const ipOpts: Opt[] = [
    { id: 'o-real', text: fa.originIp, why: `Correct: ${fa.mx}, our own MX (Exhibit ${RI}), recorded the connection from ${fa.originIp}; it is the first hop our own server observed.` },
    { id: 'o-lan', text: fa.senderLanIp, why: `${fa.senderLanIp} is a private address written by the sender’s own submission server; it cannot be verified and is not routable.` },
    { id: 'o-mx', text: fa.mxIp, why: `${fa.mxIp} is our own MX handing the message to the mailbox server.` },
    { id: 'o-sub', text: fa.submitIp, why: `${fa.submitIp} appears in a Received line written by ${relayHost}, a server outside the organization; whoever runs it could have written any address there.` },
    { id: 'o-xorig', text: fa.xorigIp, why: 'X-Originating-IP is written by the sending side; nothing we run checked it.' },
    { id: 'o-gw', text: fa.gwIp, why: `${fa.gwIp} is our gateway’s link scanner fetching links after the message arrived.` },
  ];
  tasks.push(single({ ...tag, id: 'origin', exhibitRefs: ['A', RI], concept: 'received-chain', prompt: 'Received lines written by servers outside the organization can be forged. Based on Exhibit A, which originating IP address is the most trustworthy?',
    options: pickOpts(ipOpts[0], ipOpts.slice(1), ['o-sub', 'o-xorig']), correct: 'o-real',
    reason: `Each hop adds its Received header above the existing ones, so the bottom ones are closest to the sender but are written by servers we do not control. The header added by ${fa.mx}, our own MX per Exhibit ${RI}, shows ${fa.originIp}: the first hop recorded by our own infrastructure.`,
    takeaway: 'Trust the Received line your own MX wrote; lines below it can be forged.',
    hints: ['Read the Received headers from the bottom up.', `Which servers does Exhibit ${RI} say are ours?`],
    evidence: [ev('A', [mxLine]), ev(RI, rL(fa.mx))], plausible: ['o-sub', 'o-xorig'] }, o));

  // 4. why DMARC failed
  const spfFail = fa.variant === 'spf-fail';
  const dOpts: Opt[] = [
    { id: 'd-spf', text: 'SPF failed and the message carried no DKIM signature at all', why: spfFail ? `Correct: ${fa.originIp} is not authorized by ${spoofFrom}’s SPF record and nothing was signed, so DMARC has no aligned pass.` : `SPF actually passed in Exhibit A, for ${fa.relayDomain}.` },
    { id: 'd-align', text: 'SPF and DKIM passed, but for the relay’s domain, not the From domain', why: spfFail ? `Exhibit A shows spf=fail and dkim=none, so nothing passed at all.` : `Correct: both checks passed for ${fa.relayDomain}, which does not align with the visible From domain ${spoofFrom}.` },
    { id: 'd-norec', text: 'The From domain has no DMARC record, so the result defaulted to fail', why: `The result shows p=quarantine, so ${spoofFrom} does publish a DMARC policy.` },
    { id: 'd-spfok', text: 'SPF passing should be enough; the gateway made an evaluation error', why: 'SPF passing alone is not enough: DMARC also needs the SPF domain to align with the From domain.' },
    { id: 'd-reply', text: 'The Reply-To domain differs from the domain in the From header', why: 'DMARC never looks at Reply-To; it is a warning sign for a human, not a DMARC input.' },
    { id: 'd-pilot', text: 'The gateway enforces the quarantine policy for a pilot group only', why: 'That explains why most copies were delivered, not why DMARC failed.' },
  ];
  const dKey = spfFail ? 'd-spf' : 'd-align';
  tasks.push(single({ ...tag, id: 'dmarc', exhibitRefs: ['A'], concept: 'email-auth', prompt: 'According to the Authentication-Results header in Exhibit A, why did DMARC fail?',
    options: pickOpts(dOpts.find((x) => x.id === dKey)!, dOpts.filter((x) => x.id !== dKey), [spfFail ? 'd-align' : 'd-spf', 'd-spfok']), correct: dKey,
    reason: spfFail ? `The sending IP is not in ${spoofFrom}’s SPF record and there is no DKIM signature, so neither mechanism can produce an aligned pass. DMARC therefore fails.` : `DMARC needs SPF or DKIM to pass for a domain that aligns with the From header. Both passed for ${fa.relayDomain}, but the From address claims ${spoofFrom}, so there is no alignment.`,
    takeaway: 'DMARC = SPF or DKIM pass AND alignment with the visible From domain.',
    hints: spfFail ? ['Read the spf= and dkim= results in Authentication-Results.', 'DMARC needs at least one of SPF or DKIM to pass for the From domain.'] : ['Compare smtp.mailfrom and header.d with header.from.', 'A pass for a different domain does not satisfy DMARC.'],
    evidence: [ev('A', [arLine])], plausible: [spfFail ? 'd-align' : 'd-spfok'] }, o));

  // 5. who clicked (real users only; the flagged recipient is left out, so the shape never depends on the variant)
  const optR = fa.rcpts.filter((x) => x.fate !== 'quarantined');
  const opts3 = optR.map((x) => ({ id: `c-${x.user}`, text: x.user, why: x.fate === 'clicked' || x.fate === 'submitted' ? `Correct: ${x.user} requested the phishing URL from workstation ${x.ip}.` : x.fate === 'scanned' ? `The only request for ${x.user}’s link came from the gateway scanner (${fa.gwIp}, url-scanner), not from the user: a false positive.` : `No request to ${fa.phishDomain} carries ${x.user}’s token.` }));
  const clickers = fa.rcpts.filter((x) => x.fate === 'clicked' || x.fate === 'submitted');
  const scanned = fa.rcpts.find((x) => x.fate === 'scanned');
  tasks.push(multi({ ...tag, id: 'clicked', exhibitRefs: ['B', 'C', RI], concept: 'phish-scope', prompt: `Apart from ${X}, which users clicked the phishing link themselves? Select ${clickers.length}.`, options: opts3, correct: clickers.map((x) => `c-${x.user}`),
    reason: scanned ? `User clicks come from the user’s own workstation with a browser user agent. Requests from ${fa.gwIp} with the url-scanner agent are the gateway’s automated link checks (Exhibit ${RI}), not clicks.` : 'User clicks come from the user’s own workstation with a browser user agent; a delivered copy with no request for its token was not clicked.',
    takeaway: 'Exclude security-scanner prefetches before counting clicks.',
    hints: [`Filter Exhibit C for ${fa.phishDomain}.`, `Look up the source address of each request in Exhibit ${RI}.`],
    evidence: [ev('C', cl((p) => p.tag === 'rcpt' && p.method === 'GET' && p.user !== '-')), ev(RI, scanned ? rL(fa.gwIp) : [])], plausible: scanned ? [`c-${scanned.user}`] : undefined }, o));

  // 6. password resets
  const subs = fa.rcpts.filter((x) => x.fate === 'submitted');
  const clicker = fa.rcpts.find((x) => x.fate === 'clicked')!;
  tasks.push(multi({ ...tag, id: 'reset', exhibitRefs: ['B', 'C'], concept: 'phish-scope', prompt: `Apart from ${X}, which accounts must have their passwords reset and sessions revoked? Select ${subs.length}.`, options: opts3.map((x) => ({ ...x, id: x.id.replace(/^c-/, 'r-'), why: subs.some((s) => `c-${s.user}` === x.id) ? `Correct: ${x.text} sent a POST to the phishing form, so the password must be treated as stolen.` : fa.rcpts.find((y) => `c-${y.user}` === x.id)?.fate === 'clicked' ? `${x.text} opened the page but never posted the form, so no credentials were sent.` : `${x.text} never submitted anything to ${fa.phishDomain}.` })),
    correct: subs.map((x) => `r-${x.user}`),
    reason: 'A POST to the phishing form means credentials were submitted. Users who only loaded the page did not send their password, so a reset is not required for them (though they should be warned).',
    takeaway: 'Clicked is at risk; submitted credentials is compromised.',
    hints: ['Which HTTP method sends form data?', `Find the requests to ${fa.phishDomain}/reset/submit.`],
    evidence: [...(level === 3 ? [ev('B', bL((x) => subs.includes(x)))] : []), ev('C', cl((p) => p.tag === 'rcpt-post'))], plausible: [`r-${clicker.user}`] }, o));

  // 7. classify recipients (five rows, four outcomes; the flagged recipient is left out)
  const choices = [{ id: 'k-q', text: 'Not delivered' }, { id: 'k-none', text: 'Delivered, no click' }, { id: 'k-click', text: 'Clicked, no credentials' }, { id: 'k-sub', text: 'Submitted credentials' }];
  const kOf: Record<Fate, string> = { quarantined: 'k-q', ignored: 'k-none', scanned: 'k-none', clicked: 'k-click', submitted: 'k-sub' };
  const rowRcpts = fa.rcpts.filter((x, i, arr) => arr.findIndex((y) => y.fate === x.fate) === i);
  tasks.push(rowsTask('dropdown', { ...tag, id: 'classify', exhibitRefs: ['B', 'C'], concept: 'phish-scope', prompt: 'Classify each recipient using Exhibits B and C.', choices,
    rows: rowRcpts.map((x, i) => ({ id: `cr-${i}`, label: x.user, correct: kOf[x.fate], why: x.fate === 'quarantined' ? `${x.user}: the trace shows the message was quarantined.` : x.fate === 'ignored' ? `${x.user}: delivered, but no request to the phishing site.` : x.fate === 'scanned' ? `${x.user}: only the gateway scanner fetched the link, so the user did not click.` : x.fate === 'clicked' ? `${x.user}: a GET from the user’s workstation but no POST.` : `${x.user}: a GET then a POST to the form, credentials submitted.` })),
    reason: 'Scope comes from combining the delivery trace with the proxy evidence: delivered, clicked, and submitted are three different risk levels that need different responses.',
    takeaway: 'Received, clicked and submitted each call for a different response.',
    hints: ['Start with the delivery column in Exhibit B.', 'Then look for GET and POST requests per user in Exhibit C.'],
    evidence: [ev('B', bL((x) => rowRcpts.includes(x))), ev('C', cl((p) => p.tag.startsWith('rcpt') && rowRcpts.some((x) => p.url.endsWith(`u=${x.user}`) || (p.method === 'POST' && p.user === x.user))))] }, o));

  // 8. response order (IR lifecycle rules)
  const acts = lifecycleOrder(['memory', 'block-ip', 'remove-persist', 'lessons'], { evidenceFirst: true });
  const text: Record<string, string> = {
    memory: 'Preserve the original message with full headers as evidence',
    'block-ip': `Block ${fa.phishDomain} at the proxy and purge the message from every mailbox`,
    'remove-persist': 'Reset passwords and revoke sessions for every account that submitted credentials',
    lessons: 'Run targeted awareness training and tune mail filters',
  };
  const stepWhy: Record<string, string> = {
    memory: 'Step 1: the purge in the containment step destroys the message, so preserve it first (IR-3).',
    'block-ip': 'Step 2: containment stops new clicks and submissions before anything else changes (IR-1).',
    'remove-persist': 'Step 3: with the campaign contained, the list of submitters is final; resetting their credentials removes the attacker’s access (eradication, after containment: IR-1).',
    lessons: 'Step 4: awareness training and filter tuning are post-incident activity (IR-6).',
  };
  tasks.push(ordering({ ...tag, id: 'order', exhibitRefs: ['B', 'C'], domain: 'Incident Response and Management', concept: 'ir-lifecycle', rules: ['IR-3', 'IR-1', 'IR-6'],
    prompt: 'Put the response steps in order. Preserve evidence a later step would destroy (IR-3), stop the campaign before removing the attacker’s access (IR-1), and finish with post-incident activity (IR-6).',
    items: acts.map((a) => ({ id: `s-${a}`, text: text[a], why: stepWhy[a] })),
    correctOrder: acts.map((a) => `s-${a}`),
    reason: 'Preserve the evidence before purging it, contain the campaign by blocking the site and purging the message so no one else submits, then remove the attacker’s access by resetting every stolen credential, and finish with lessons learned. In practice the block and the resets often run minutes apart; blocking first means no new submitter is missed.',
    takeaway: 'Evidence, containment, eradication, then post-incident improvements.',
    hints: ['What would be lost if you purged first?', 'Which step makes the list of affected accounts final?'],
    evidence: [ev('C', cl((p) => p.tag === 'rcpt-post'))] }, o));

  // Anchors first; at L3 the classify dropdown and the ordering are left out (they cite many lines, and the sample must
  // keep three tasks that need two exhibits).
  const order = level === 1 ? ['verdict', 'origin', 'dmarc', 'clicked', 'reset', 'classify', 'order']
    : level === 2 ? ['verdict', 'origin', 'clicked', 'reset', 'dmarc', 'classify', 'order']
      : gapK ? ['verdict', 'gap', 'origin', 'clicked', 'reset', 'dmarc'] : ['verdict', 'origin', 'clicked', 'reset', 'dmarc', 'order'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'phish-headers', title: ph.pick([`Reported phish: "${fa.lure}"`, 'Credential phishing campaign', 'User-reported suspicious email', 'Phishing triage and scoping']),
    intro: ph.pick([`Several staff reported the same suspicious email, and the click rule has flagged ${X}’s link.`, `The mail gateway flagged a campaign after it had already reached inboxes; one alert names ${X}.`, `The SOC is scoping a phishing wave that started this morning, starting with an alert on ${X}.`]),
    context: ph.pick([`${fa.org} uses a forward proxy that logs every web request with the user name.`, `${fa.org}'s mail gateway rewrites links and pre-scans them before delivery.`, `${fa.org} publishes a DMARC quarantine policy and is rolling out enforcement on its gateway, starting with a pilot group.`]),
    variant: `${fa.variant}-${kind}`, artifacts: [A, B, C, R], tasks: ordered,
    walkthrough: [
      { text: `${X}: ${benign ? 'only the gateway scanner fetched the link, so no action' : gapK ? 'the page loaded just before the proxy log export paused, so check EDR' : 'the page loaded and the form was posted, so reset and revoke'}.`, evidenceRefs: [ev('C', xRows.map((p) => P.indexOf(p) + 1))] },
      { text: `Read Exhibit A bottom-up: the line written by ${fa.mx} gives the origin ${fa.originIp}; the lines below it were written by the sender’s own servers.`, evidenceRefs: [ev('A', [mxLine])] },
      { text: spfFail ? 'Authentication-Results: SPF fails and nothing is signed, so DMARC fails.' : `Authentication-Results: SPF and DKIM pass for ${fa.relayDomain}, but the From domain is ${spoofFrom}: no alignment.`, evidenceRefs: [ev('A', [arLine])] },
      { text: `POST requests mark credential submission: ${joinList(subs.map((x) => x.user))}.`, evidenceRefs: [ev('C', cl((p) => p.tag === 'rcpt-post'))] },
      { text: 'Candidates lose points by trusting the bottom Received line or by counting scanner prefetches as clicks.' },
    ],
    meta: { falsePositives: fa.rcpts.filter((x) => x.fate === 'scanned').length, mixedFormat: fa.offset !== 0, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `Only the gateway’s link scanner fetched ${X}’s link: the click alert is a false positive.` : undefined },
    fingerprint: [`phish:${fa.variant}`, kind, fa.phishDomain, fa.originIp, X],
  };
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const A = seg.artifacts.find((x) => x.id === 'A')!;
  const B = seg.artifacts.find((x) => x.id === 'B')!;
  const C = seg.artifacts.find((x) => x.id === 'C')!;
  const D = seg.artifacts.find((x) => x.id === 'D')!;
  const keys: SolverResult['keys'] = {};
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  const reg = D.lines.slice(2).map(cells).filter((c) => c.length >= 3);
  const ownServers = reg.filter((c) => c[1] === 'Our mail server').map((c) => c[0]);
  const scannerIps = reg.filter((c) => /url-scanner/.test(c[2])).map((c) => c[0]);
  const paused = reg.find((c) => c[0] === 'Proxy log' && /paused/.test(c[2]));
  const auth = parseAuthResults(A.lines.find((l) => l.startsWith('Authentication-Results:'))!)!;
  const recv = A.lines.filter((l) => l.startsWith('Received:')).map((l) => /^Received: from \S+ \(.*\[(\S+)\]\) by (\S+)/.exec(l)!);
  // The trustworthy origin is the first public address that one of our own servers (per the register) recorded.
  const priv = (ip: string) => ip.startsWith('10.') || ip.startsWith('192.168.') || /^172\.(1[6-9]|2\d|3[01])\./.test(ip);
  const firstExternal = recv.find((m) => ownServers.includes(m[2]) && !priv(m[1]));
  const ot = t('origin');
  if (ot) { if (!ownServers.length) problems.push('origin: the register names none of our mail servers'); else keys.origin = { ids: ot.options.filter((o) => o.text === firstExternal?.[1]).map((o) => o.id) }; }
  if (dmarcPass(auth)) problems.push('auth results would pass DMARC');
  const dt2 = t('dmarc');
  if (dt2) {
    const sig = A.lines.find((l) => l.startsWith('DKIM-Signature:'));
    if (auth.dkim === 'pass' && (!sig || !sig.includes(`d=${auth.dkimDomain};`))) problems.push('dkim=pass without a matching DKIM-Signature');
    const bothPassedUnaligned = auth.spf === 'pass' && auth.dkim === 'pass' && !aligned(auth.mailfrom, auth.headerFrom) && !aligned(auth.dkimDomain ?? '', auth.headerFrom);
    const nothingPassed = auth.spf === 'fail' && auth.dkim === 'none';
    // Both passed for the relay's own domain (smtp.mailfrom and header.d), which is not the From domain.
    const relayAuth = bothPassedUnaligned && auth.mailfrom === auth.dkimDomain;
    const want = relayAuth ? /^SPF and DKIM passed, but for the relay’s domain, not the From domain$/ : nothingPassed ? /^SPF failed and the message carried no DKIM signature at all$/ : null;
    const hits = want ? dt2.options.filter((o) => want.test(o.text)) : [];
    if (hits.length !== 1) problems.push('dmarc: no single option states the failure reason');
    keys.dmarc = { ids: hits.map((o) => o.id) };
  }
  const rows = C.lines.map((l) => { const m = /^(\S+ \S+) (\S+) (\S+) (GET|POST) (\S+) (\d+) (\d+) "(.*)"$/.exec(l)!; return { t: Date.parse(`${m[1].replace(' ', 'T')}Z`), ip: m[2], user: m[3], method: m[4], url: m[5], ua: m[8] }; });
  const phishHost = /https:\/\/([^/]+)\/reset\?u=/.exec(C.lines.join('\n'))![1];
  // A click is a GET for the link from a source that is not the gateway's scanner; without the register, a scanner fetch
  // cannot be told apart from a user's.
  const isScanner = (ip: string) => scannerIps.includes(ip);
  const tokenOf = (url: string) => /\?u=(\S+)$/.exec(url)?.[1];
  const clicked = new Set(rows.filter((x) => x.url.includes(phishHost) && x.method === 'GET' && !isScanner(x.ip)).map((x) => tokenOf(x.url)!));
  const submitted = new Set(rows.filter((x) => x.url.includes(phishHost) && x.method === 'POST').map((x) => x.user));
  const vt = t('verdict');
  if (vt) {
    const X = /for (\S+)’s link token/.exec(vt.prompt)![1];
    const mine = rows.filter((x) => tokenOf(x.url) === X || (x.method === 'POST' && x.user === X && x.url.includes(phishHost)));
    let v: string | null = null;
    if (submitted.has(X)) v = VERDICT.reset;
    else if (mine.length && mine.every((x) => isScanner(x.ip))) v = VERDICT.none;
    else if (clicked.has(X) && paused) {
      const m = /paused (\d\d:\d\d)-(\d\d:\d\d) UTC/.exec(paused[2])!;
      const day = new Date(mine[0].t).toISOString().slice(0, 10);
      const from = Date.parse(`${day}T${m[1]}:00Z`);
      const last = Math.max(...mine.map((x) => x.t));
      if (from - last <= 5 * 60_000 && from >= last && !rows.some((x) => x.user === X && x.t > last)) v = VERDICT.unknown;
    }
    if (!v) problems.push('verdict: no rule decides it'); else keys.verdict = { ids: vt.options.filter((o) => o.text === v).map((o) => o.id) };
  }
  const gt = t('gap'); if (gt) { if (reg.some((c) => c[0] === 'EDR')) keys.gap = { ids: gt.options.filter((o) => /^Check the EDR network events/.test(o.text)).map((o) => o.id) }; else problems.push('gap: no EDR in the register'); }
  const ct = t('clicked'); if (ct) { if (!scannerIps.length && rows.some((x) => /url-scanner/.test(x.ua))) problems.push('clicked: the register does not name the scanner'); else keys.clicked = { ids: ct.options.filter((o) => clicked.has(o.text)).map((o) => o.id) }; }
  const rt = t('reset'); if (rt) keys.reset = { ids: rt.options.filter((o) => submitted.has(o.text)).map((o) => o.id) };
  const quarantined = new Set(B.lines.slice(2).map(cells).filter((c) => c[1] === 'Quarantined').map((c) => c[0].split('@')[0]));
  const cls = t('classify');
  if (cls) {
    const userClicked = new Set(rows.filter((x) => x.url.includes(phishHost) && x.method === 'GET' && x.user !== '-').map((x) => x.user));
    const label = (u: string) => (quarantined.has(u) ? 'Not delivered' : submitted.has(u) ? 'Submitted credentials' : userClicked.has(u) ? 'Clicked, no credentials' : 'Delivered, no click');
    keys.classify = { rows: Object.fromEntries((cls.rows ?? []).map((row) => [row.id, choiceByLabel(cls, label(row.label)) ?? '?'])) };
  }
  const ord = t('order');
  if (ord) {
    // Read each step's wording as an IR action and order by the rule table; the purge destroys the message, so the
    // evidence step goes first (IR-3).
    const acts = ord.options.map((o) => ({ id: o.id, act: classifyAction(o.text) }));
    if (acts.some((a) => !a.act)) problems.push('order: a step reads as no known IR action');
    const purges = ord.options.some((o) => /\bpurge\b/i.test(o.text));
    const seq = lifecycleOrder(acts.map((a) => a.act as ActionId), { evidenceFirst: purges });
    keys.order = { ids: seq.map((a) => acts.find((x) => x.act === a)!.id) };
  }
  return { keys, problems };
}

export const headerScope: PbqTemplate<Facts> = {
  id: 'phish-headers', version: 9, topic: 'phishing', domain: 'Incident Response and Management', name: 'Header analysis and campaign scoping',
  concepts: ['received-chain', 'email-auth', 'phish-scope', 'ir-lifecycle', 'false-positive-triage', 'collection-gap'],
  variants: ['spf-fail-plain', 'unaligned-plain', 'spf-fail-benign', 'unaligned-benign', 'spf-fail-gap', 'unaligned-gap'], provides: ['phish-credentials', 'compromised-account'], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
