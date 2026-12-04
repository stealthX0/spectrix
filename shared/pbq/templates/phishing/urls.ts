/**
 * Phishing 3: link analysis. Reported links use typosquatting, combosquatting, a subdomain trick, punycode, an open
 * redirect or a shortener; approved vendor links that look similar (SSO, a click tracker, a CDN with the company name)
 * are the false-positive pool. An exam-sized web proxy log shows who followed which link (some requests blocked), and the
 * register lists the approved domains, the shortener, the proxy, its log export (paused for maintenance at L3), EDR, the
 * URL sandbox and the public-scanner policy. The anchor is a proxy alert on one user's request: a form posted to a
 * look-alike domain (plain), an approved vendor host (benign) or a short link followed just before the log export paused
 * (L3 gap: check the workstation's EDR network events).
 */
import { cells } from '../../engines/log';
import { BENIGN_DOMAINS, EXT_DOMAINS, ORGS, distinct, username } from '../../engines/pools';
import { drawBaseTime, dt, MIN, SEC } from '../../engines/time';
import type { Streams } from '../../rng';
import { table } from '../../text';
import { choiceByLabel } from '../../solverView';
import type { CoreFacts, Level, PbqSegment, PbqTemplate, SolverResult, SolverView, Task } from '../../types';
import { ev, multi, referenceExhibit, rowsTask, single, type Opt } from '../helpers';

type Tech = 'typo' | 'combo' | 'subdomain' | 'puny' | 'redirect' | 'short';
const APPROVED_TEXT = 'Approved destination: no technique';
const TECH_TEXT: Record<Tech, string> = { typo: 'Typosquatting', combo: 'Combosquatting (brand plus a word)', subdomain: 'Brand used as a subdomain of another domain', puny: 'Punycode look-alike', redirect: 'Open redirect on a trusted site', short: 'URL shortener hiding the target' };
type Decoy = 'sso' | 'tracker' | 'cdn';
type Variant = 'plain' | 'benign' | 'gap';

interface Facts { kind: Variant; org: string; domain: string; base: string; techs: Tech[]; decoys: Decoy[]; ext: string[]; mismatch: number; code: string; users: string[]; t0: number; level: Level }

function drawFacts(r: Streams, level: Level, core?: CoreFacts): Facts {
  const f = r.facts;
  const drawn: Variant = level === 1 ? 'plain' : level === 2 ? (f.chance(0.1) ? 'benign' : 'plain') : f.weighted<Variant>([['benign', 0.17], ['gap', 0.3], ['plain', 0.53]]);
  const kind: Variant = core ? 'plain' : drawn;
  const [org, , domain] = core ? [core.org, '', core.domain] : f.pick(ORGS);
  let techs: Tech[] = ['subdomain', ...f.sample<Tech>(['typo', 'combo', 'puny', 'redirect', 'short'], level === 1 ? 1 : 2)];
  // The gap is a short link followed just before the log export paused, so the shortener is always among the links.
  if (kind === 'gap' && !techs.includes('short')) techs = [...techs.slice(0, -1), 'short'];
  return {
    kind, org, domain, base: domain.split('.')[0], techs, decoys: level === 1 ? [f.pick<Decoy>(['tracker', 'cdn'])] : level === 2 ? f.sample<Decoy>(['sso', 'tracker', 'cdn'], 2) : ['sso', 'tracker', 'cdn'],
    ext: f.sample(EXT_DOMAINS, 3), mismatch: f.int(0, techs.length - 1), code: `${f.pick(['a8', 'Kd', 'x2', 'Pq'])}${f.int(100, 999)}`, users: distinct(16, () => username(f)), t0: core?.baseTime ?? drawBaseTime(f), level,
  };
}

function typo(base: string): string {
  const swaps: [RegExp, string][] = [[/i/, 'l'], [/o/, '0'], [/m/, 'rn'], [/l/, '1'], [/e/, '3'], [/a/, '4']];
  for (const [re, to] of swaps) if (re.test(base)) return base.replace(re, to);
  return `${base}s`;
}

interface Link { id: string; text: string; href: string; kind: Tech | Decoy | 'plain' | 'intranet' | 'careers' | 'partner'; reg: string }
const VERDICT = {
  escalate: 'Escalate: the user posted a form to a look-alike domain',
  close: 'Close: the request went to an approved vendor domain',
  unknown: 'Cannot tell yet: the log stops before the link resolved',
  brand: 'Close: the host name contains the company’s own domain',
  blocked: 'Close: the proxy blocked the request, so nothing happened',
  every: 'Escalate: every flagged request means a stolen password',
} as const;
type VKey = keyof typeof VERDICT;

function build(fa: Facts, r: Streams, level: Level): PbqSegment {
  const n = r.noise; const o = r.order;
  const kind = fa.kind; const benign = kind === 'benign'; const gapK = kind === 'gap';
  const nOpts = level === 1 ? 4 : level === 2 ? 5 : 6;
  const make = (k: Link['kind']): { href: string; reg: string } => {
    switch (k) {
      case 'plain': return { href: `https://www.${fa.domain}/news`, reg: fa.domain };
      case 'intranet': return { href: `https://intranet.${fa.domain}/benefits`, reg: fa.domain };
      case 'careers': return { href: `https://${fa.domain}/careers`, reg: fa.domain };
      case 'partner': return { href: 'https://www.example.com/catalogue', reg: 'example.com' };
      case 'typo': { const d = `${typo(fa.base)}.example`; return { href: `https://${d}/login`, reg: d }; }
      case 'combo': { const d = `${fa.base}-support.test`; return { href: `https://${d}/reset`, reg: d }; }
      case 'subdomain': return { href: `https://${fa.domain}.${fa.ext[0]}/sso`, reg: fa.ext[0] };
      case 'puny': { const d = `xn--${fa.base.slice(1)}-${n.pick(['7ob', 'qva', 'k2b'])}.test`; return { href: `https://${d}/`, reg: d }; }
      case 'redirect': return { href: `https://www.example.com/out?url=https://${fa.ext[1]}/login`, reg: fa.ext[1] };
      case 'short': return { href: `https://s.shortlink.test/${fa.code}`, reg: 'shortlink.test' };
      case 'sso': return { href: `https://sso.${fa.domain}/login`, reg: fa.domain };
      // Its own campaign token (sharing the shortener's code would tie the two links together).
      case 'tracker': return { href: `https://click.mailvendor.test/r/c${fa.code.split('').reverse().join('').replace(/x/g, '')}7`, reg: 'mailvendor.test' };
      case 'cdn': return { href: `https://${fa.base}.cdnvendor.test/assets/logo.png`, reg: 'cdnvendor.test' };
    }
  };
  const texts = ['Reset your password', 'View the shared file', 'Confirm your details', 'Open the secure portal', 'Track your delivery'];
  // From L2 two more ordinary links (a company page and the partner's catalogue) sit among the reported ones.
  const kinds: Link['kind'][] = [...fa.techs, ...fa.decoys, 'plain', 'intranet', ...(level > 1 ? ['careers', 'partner'] as const : [])];
  // make() draws the punycode suffix from the noise stream, so call it once per link: the exhibit and every explanation
  // must quote the same host.
  const links: Link[] = o.shuffle(kinds).map((k, i) => ({ id: `L-${i + 1}`, text: '', kind: k, ...make(k) }));
  const regOf = (k: Decoy) => links.find((l) => l.kind === k)!.reg;
  const mis = links.find((l) => l.kind === fa.techs[fa.mismatch])!;
  links.forEach((l) => { l.text = l === mis ? `https://sso.${fa.domain}/login` : l.kind === 'cdn' ? '(company logo image)' : l.kind === 'tracker' ? 'Read our newsletter' : l.kind === 'sso' ? 'Sign in to the portal' : l.kind === 'intranet' ? 'Benefits enrolment' : l.kind === 'careers' ? 'Open positions' : l.kind === 'partner' ? 'Partner catalogue' : l.kind === 'plain' ? l.href : n.pick(texts); });
  const plainLink = links.find((l) => l.kind === 'plain')!;
  const techLower = (k: Tech) => (/^[A-Z]{2}/.test(TECH_TEXT[k]) ? TECH_TEXT[k] : TECH_TEXT[k].charAt(0).toLowerCase() + TECH_TEXT[k].slice(1));
  const defang = (u: string) => u.replace(/^https/, 'hxxps').replace(/\.(test|example|invalid|com|net|org)\b/g, '[.]$1');
  const sub = links.find((l) => l.kind === 'subdomain')!;
  const hostOfLink = (l: Link) => l.href.replace('https://', '').split('/')[0];
  // The registered-domain task asks about every multi-label host except look-alikes with their own two-label domain, so
  // the rows it names do not mark any of them as malicious; two company links make more rows than answers.
  const labels = (l: Link) => hostOfLink(l).split('.').length;
  const regLinks = [sub, ...links.filter((l) => (l.kind === 'sso' || l.kind === 'tracker' || l.kind === 'cdn' || l.kind === 'plain' || l.kind === 'intranet' || l.kind === 'partner') && labels(l) >= 3)];
  // The reporting tool defanged some links (alternate rows). The links whose registered domain a task asks for are left
  // live so their hosts read the same everywhere.
  const shownHref = (l: Link, i: number) => (level === 3 && i % 2 === 1 && !regLinks.includes(l) ? defang(l.href) : l.href);
  const A = { id: 'A', kind: 'table' as const, title: level === 3 ? 'Links from reported messages (some already defanged by the reporting tool)' : 'Links from reported messages', source: 'Phishing report mailbox', ordered: false,
    lines: table(['Link', 'Display text', 'Target URL'], links.map((l, i) => [l.id, l.text, shownHref(l, i)])) };
  const aL = (pred: (l: Link) => boolean) => links.flatMap((l, i) => (pred(l) ? [i + 3] : []));
  const bad = links.filter((l) => fa.techs.includes(l.kind as Tech));
  const good = links.filter((l) => fa.decoys.includes(l.kind as Decoy));

  // Exhibit B: the web proxy log. Who followed which link, what the proxy blocked, and ordinary browsing.
  const U = fa.users;
  const X = U[0];
  const nHit = level === 1 ? 2 : 3;
  // Other users' visits avoid the flagged look-alike host where they can, so the flagged rows are the only ones with it.
  const reachAll = bad.filter((l) => l.kind !== 'short');
  const reach = reachAll.length > 1 ? reachAll.filter((l) => l !== sub) : reachAll;
  const hits = U.slice(1, 1 + nHit);
  const blockedU = U[1 + nHit];
  const vendorU = U.slice(2 + nHit, 4 + nHit);
  const partnerU = U[4 + nHit];
  const others = U.slice(5 + nHit);
  type P = { t: number; seq: number; user: string; method: string; host: string; path: string; status: number; cat: string; tag: string };
  const P: P[] = [];
  let seq = 0;
  const pause = level === 3 ? { from: fa.t0 + 40 * MIN, to: fa.t0 + 60 * MIN } : null;
  const inPause = (t: number) => !!pause && t >= pause.from - 2 * MIN && t <= pause.to + MIN;
  const at = () => { let t: number; do t = fa.t0 + n.int(-120, 150) * MIN + n.int(0, 59) * SEC; while (inPause(t)); return t; };
  const split = (href: string) => { const u = href.replace('https://', ''); const i = u.indexOf('/'); return { host: u.slice(0, i), path: u.slice(i) || '/' }; };
  const add = (t: number, user: string, method: string, href: string, status: number, cat: string, tag: string) => { const s = split(href); P.push({ t, seq: seq++, user, method, ...s, status, cat, tag }); };
  const visit = (t: number, user: string, l: Link, tag: string, status = 200) => {
    if (l.kind === 'redirect') { add(t, user, 'GET', l.href, 302, 'Business', tag); add(t + 2 * SEC, user, 'GET', `https://${fa.ext[1]}/login`, status, status === 403 ? 'Phishing (blocked)' : 'Uncategorized', tag); }
    else add(t, user, 'GET', l.href, status, status === 403 ? 'Phishing (blocked)' : l.reg === fa.domain ? 'Business' : good.includes(l) ? 'Business' : 'Uncategorized', tag);
  };
  // The flagged request.
  let tF = at();
  if (gapK) tF = pause!.from - n.int(1, 2) * MIN - n.int(0, 59) * SEC;
  const flagLink = benign ? n.pick(good) : gapK ? bad.find((l) => l.kind === 'short')! : sub;
  if (gapK) add(tF, X, 'GET', flagLink.href, 301, 'URL shortener', 'flagged');
  else { visit(tF, X, flagLink, 'flagged'); if (!benign) add(tF + n.int(20, 90) * SEC, X, 'POST', `https://${hostOfLink(sub)}/sso`, 302, 'Uncategorized', 'post'); }
  hits.forEach((u, i) => visit(at(), u, reach[i % reach.length], 'hit'));
  if (level > 1) visit(at(), blockedU, reach[reach.length - 1], 'blocked', 403);
  vendorU.forEach((u, i) => visit(at(), u, good[i % good.length], 'vendor'));
  if (bad.some((l) => l.kind === 'redirect')) add(at(), partnerU, 'GET', 'https://www.example.com/catalogue', 200, 'Business', 'partner');
  else add(at(), partnerU, 'GET', `https://${links.find((l) => l.kind === 'intranet')!.href.replace('https://', '')}`, 200, 'Business', 'partner');
  const target = level === 1 ? n.int(18, 23) : level === 2 ? n.int(46, 50) : n.int(68, 73);
  const noiseHosts = BENIGN_DOMAINS.filter((d) => !d.includes('-')).slice(0, 10);
  const optUsers = [...vendorU, partnerU, ...(level > 1 ? [blockedU] : []), ...hits];
  while (P.length < target) {
    const u = n.chance(0.5) ? n.pick(optUsers) : n.pick(others);
    const h = n.pick([...noiseHosts, `www.${fa.domain}`, `intranet.${fa.domain}`]);
    add(at(), u, 'GET', `https://${h}${n.pick(['/', '/news', '/search?q=report', '/static/app.js', '/docs/'])}`, 200, h.endsWith(fa.domain) ? 'Business' : 'General', 'noise');
  }
  P.sort((a, b) => a.t - b.t || a.seq - b.seq);
  const B = { id: 'B', kind: 'table' as const, title: `Web proxy log, ${dt(fa.t0).slice(0, 10)} (UTC)`, source: 'Forward proxy access log', ordered: true,
    lines: table(['time', 'user', 'method', 'host', 'path', 'status', 'category'], P.map((p) => [dt(p.t).slice(11), p.user, p.method, p.host, p.path, String(p.status), p.cat])) };
  const bL = (pred: (p: P) => boolean) => P.flatMap((p, i) => (pred(p) ? [i + 3] : []));

  // Reference: allow list and controls.
  const regRows: string[][] = [
    [fa.domain, 'Company', `${fa.org}: all subdomains, including sso and intranet`],
    ['mailvendor.test', 'Approved vendor', 'Newsletter platform click tracking'],
    ['cdnvendor.test', 'Approved vendor', 'Content delivery network for our web assets'],
    ['example.com', 'Partner', 'Partner site; does not vouch for redirect targets'],
    ['shortlink.test', 'Not approved', 'Public URL shortener; expand a link before judging it'],
    ['Proxy', 'Control', 'Blocks the Phishing category (status 403) and inspects TLS'],
    ['Proxy log', 'Log source', pause ? `Export paused ${dt(pause.from).slice(11)}-${dt(pause.to).slice(11)} UTC for maintenance; nothing was recorded` : 'Complete for the day; kept 90 days'],
    ['EDR', 'Control', 'Records DNS lookups and network connections on every workstation'],
    ['URL sandbox', 'Control', 'Expands and renders links safely for analysts'],
    ['Public scanners', 'Policy', 'Never submit links that carry a user’s token'],
  ];
  const R = referenceExhibit({ id: 'C', title: 'Web security register: approved domains, controls and log sources', source: 'Mail and web security policy', columns: ['Item', 'Type', 'Note'], rows: regRows });
  const RI = R.id;
  const rL = (item: string) => { const i = regRows.findIndex((x) => x[0] === item); return i < 0 ? [] : [i + 3]; };
  const tag = { topic: 'phishing' as const };
  const tasks: Task[] = [];
  const pickOpts = (key: Opt, others2: Opt[]) => o.shuffle([key, ...o.shuffle(others2)].slice(0, nOpts));
  const hm = (t: number) => dt(t).slice(11);

  // 1. the proxy alert (anchor)
  const vKey: VKey = benign ? 'close' : gapK ? 'unknown' : 'escalate';
  const fHost = hostOfLink(flagLink);
  const vWhy: Record<VKey, string> = {
    escalate: vKey === 'escalate' ? `Correct (IR-4): ${X} opened ${fHost}, a look-alike under ${sub.reg}, then posted its form.` : benign ? `${X} made one GET to ${fHost}; nothing was posted, and the domain is approved.` : `Exhibit B shows no form post from ${X}; the log stops right after the short link.`,
    close: vKey === 'close' ? `Correct (BN-1, BN-3): ${fHost} is under ${flagLink.reg}, which Exhibit ${RI} approves, and nothing else followed.` : gapK ? `${flagLink.reg} is a public shortener (Exhibit ${RI}); where it led is not known.` : `${sub.reg} is not in Exhibit ${RI}; the company name on the left is a subdomain.`,
    unknown: vKey === 'unknown' ? `Correct (AN-1): ${X} followed a short link at ${hm(tF)}, and Exhibit ${RI} says the proxy log export paused right after, so the destination is not recorded.` : `Exhibit B records what ${X} did next, so the log does decide it.`,
    brand: `A host name can start with any label; the registered domain at the right decides who controls it.`,
    blocked: 'The request was not blocked: the proxy blocks with status 403, and this one was let through.',
    every: 'A request is not a stolen password; only a form post to a hostile site suggests one.',
  };
  tasks.push(single({ ...tag, id: 'verdict', exhibitRefs: ['A', 'B', RI], concept: 'false-positive-triage', rules: benign ? ['BN-1', 'BN-3'] : gapK ? ['AN-1', 'AN-2'] : ['IR-4'],
    prompt: `The proxy raised an alert on ${X}’s request at ${hm(tF)} (Exhibit B). How should it be handled?`,
    options: pickOpts({ id: `v-${vKey}`, text: VERDICT[vKey], why: vWhy[vKey] }, (Object.keys(VERDICT) as VKey[]).filter((k) => k !== vKey).map((k) => ({ id: `v-${k}`, text: VERDICT[k], why: vWhy[k] }))), correct: `v-${vKey}`,
    reason: benign ? `${X}’s request went to ${fHost}, under ${flagLink.reg}, which Exhibit ${RI} lists as approved; the company name in the host tripped the rule. Close it and record why.`
      : gapK ? `${X} followed the short link ${flagLink.href} at ${hm(tF)}; Exhibit ${RI} says the proxy log export paused right after, so where it led was never recorded.`
        : `${X} opened ${fHost} (registered domain ${sub.reg}, not approved) and then posted its sign-in form: treat the password as stolen.`,
    takeaway: 'Check where the request went, and what followed it.',
    hints: [`Find ${X}’s rows in Exhibit B.`, `Check the host against Exhibit ${RI}.`],
    evidence: [ev('B', bL((p) => p.tag === 'flagged' || p.tag === 'post')), benign ? ev(RI, rL(flagLink.reg)) : gapK ? ev(RI, rL('Proxy log')) : ev('A', aL((l) => l === sub))],
    plausible: benign ? ['v-brand', 'v-escalate'] : gapK ? ['v-escalate', 'v-close'] : ['v-brand', 'v-blocked'] }, o));

  // 2. the paused log (L3 gap)
  if (gapK) {
    const G: Opt[] = [
      { id: 'g-edr', text: `Check the EDR network events on ${X}’s workstation`, why: `Correct (AN-2): Exhibit ${RI} says EDR records lookups and connections on every workstation, independent of the proxy log.` },
      { id: 'g-close', text: 'Close it: no later request from that user appears in the proxy log', why: 'Violates AN-1: the export was paused, so an empty log proves nothing.' },
      { id: 'g-reset', text: `Escalate and reset ${X}’s password as stolen right away`, why: 'Nothing shows a form was posted yet; one independent check settles it first.' },
      { id: 'g-ask', text: `Ask ${X} which page opened after clicking the link`, why: 'Users rarely remember; the workstation’s own records are reliable.' },
      { id: 'g-open', text: 'Open the short link on your own laptop to see where it leads', why: 'That visits a possibly hostile page from a workstation.' },
      { id: 'g-public', text: 'Submit the short link to a public URL scanner for a verdict', why: `Exhibit ${RI} forbids submitting links that carry a user’s token.` },
    ];
    tasks.push(single({ ...tag, id: 'gap', exhibitRefs: ['B', RI], concept: 'collection-gap', rules: ['AN-1', 'AN-2'],
      prompt: `How should the team settle the alert on ${X}?`, options: o.shuffle(G), correct: 'g-edr',
      reason: `The proxy log has nothing after ${hm(tF)} until the export resumed, so it cannot say where ${X} ended up. EDR records connections on the workstation itself (Exhibit ${RI}).`,
      takeaway: 'When one source goes blind, settle it with an independent one.',
      hints: ['Why is there nothing after the short link?', `Which other source in Exhibit ${RI} records connections?`],
      evidence: [ev('B', bL((p) => p.tag === 'flagged')), ev(RI, [...rL('Proxy log'), ...rL('EDR')])], plausible: ['g-close', 'g-reset'] }, o));
  }

  // 3. who reached a malicious destination (the flagged user is left out, so the shape never depends on the variant)
  const cOpts: Opt[] = [
    ...hits.map((u) => ({ id: `u-${u}`, text: u, why: `Correct: ${u} loaded a page on a look-alike domain that Exhibit ${RI} does not approve, and the proxy let it through.` })),
    ...(level > 1 ? [{ id: `u-${blockedU}`, text: blockedU, why: `${blockedU}’s request was blocked (status 403), so the page never loaded.` }] : []),
    ...vendorU.map((u) => ({ id: `u-${u}`, text: u, why: `${u} only opened an approved vendor link (Exhibit ${RI}).` })),
    { id: `u-${partnerU}`, text: partnerU, why: `${partnerU} only browsed ${bad.some((l) => l.kind === 'redirect') ? 'the partner site directly, not its redirect' : 'the company intranet'}.` },
  ];
  tasks.push(multi({ ...tag, id: 'clicked', exhibitRefs: ['A', 'B', RI], concept: 'phish-scope', prompt: `Apart from ${X}, which users loaded a page on a malicious domain? Select ${hits.length}.`,
    options: o.shuffle(cOpts), correct: hits.map((u) => `u-${u}`),
    reason: `${hits.join(', ')} loaded pages on look-alike domains (status 200). ${level > 1 ? 'One other request was blocked by the proxy (403); ' : ''}the rest only used approved domains from Exhibit ${RI}.`,
    takeaway: 'Scope a phish by who reached the page, not who received the mail.',
    hints: ['Which hosts in Exhibit B belong to the links in Exhibit A that are not approved?', 'Did the proxy block the request?'],
    evidence: [ev('B', bL((p) => p.tag === 'hit' && !/^www\.example\.com$/.test(p.host))), ev(RI, [...rL('mailvendor.test'), ...rL('cdnvendor.test')].filter((x) => good.some((g) => regRows[x - 3][0] === g.reg)))], plausible: level > 1 ? [`u-${blockedU}`] : [`u-${vendorU[0]}`] }, o));

  // 4. malicious links
  tasks.push(multi({ ...tag, id: 'malicious', exhibitRefs: ['A', RI], concept: 'url-analysis', prompt: `Which links lead somewhere other than an approved domain? Select ${bad.length}.`,
    options: links.map((l) => ({ id: `m-${l.id}`, text: l.id, why: bad.includes(l) ? `Correct: ${l.id} really goes to ${l.reg}, which is not approved (${techLower(l.kind as Tech)}).` : `${l.id} goes to ${l.reg}, which Exhibit ${RI} approves.` })),
    correct: bad.map((l) => `m-${l.id}`),
    reason: `Read each URL right to left to find the registered domain, then check it against Exhibit ${RI}. Brand names in a subdomain, extra words or swapped characters do not make a domain the company’s.`,
    takeaway: 'The registered domain decides who controls a link.',
    hints: ['Find the last two labels of each host name.', 'For redirects, look at the url= parameter.'],
    evidence: [ev('A', aL((l) => bad.includes(l))), ev(RI, [...new Set(good.map((g) => g.reg))].flatMap((d) => rL(d)))], plausible: good.filter((l) => l.kind === 'cdn' || l.kind === 'sso').map((l) => `m-${l.id}`).slice(0, 1) }, o));

  // 5. technique per link
  const techRows = level === 1 ? links : links.filter((l) => bad.includes(l) || l.kind === 'plain' || l.kind === 'intranet' || l.kind === 'partner');
  tasks.push(rowsTask('dropdown', { ...tag, id: 'technique', exhibitRefs: ['A', RI], concept: 'url-analysis', prompt: 'For each link, name the technique it uses, or mark it as going to an approved destination.', choices: [...(Object.keys(TECH_TEXT) as Tech[]).map((t) => ({ id: `t-${t}`, text: TECH_TEXT[t] })), { id: 't-none', text: APPROVED_TEXT }],
    // Approved links are rows too, so the rows do not reveal which links are malicious (from L2 the company and partner
    // links the registered-domain task also asks about, which keeps the cited share of the exhibits down).
    rows: techRows.map((l) => ({ id: `r-${l.id}`, label: l.id, correct: bad.includes(l) ? `t-${l.kind}` : 't-none', why: bad.includes(l) ? `${l.id} (${l.reg}): ${techLower(l.kind as Tech)}.` : `${l.id} goes to ${l.reg}, which Exhibit ${RI} approves, so no technique applies.` })),
    reason: 'Typosquats swap characters, combosquats add words, subdomain tricks put the brand on the left of someone else’s domain, punycode uses look-alike Unicode, redirects borrow a trusted site, and shorteners hide the target.',
    takeaway: 'Name the trick to explain it to users and to block it.',
    hints: ['Compare each host with the real company domain character by character.', 'Look for xn--, url= and very short paths.'],
    evidence: [ev('A', aL((l) => techRows.includes(l))), ev(RI, [...new Set(techRows.filter((l) => !bad.includes(l)).map((g) => g.reg))].flatMap((d) => rL(d)))], plausible: ['t-typo'] }, o));

  const subHost = hostOfLink(sub);
  const regChoices = [...new Set([...regLinks.map((l) => l.reg), subHost, fa.domain, ...links.map((l) => l.reg)])].slice(0, Math.max(5, new Set(regLinks.map((l) => l.reg)).size + 2));
  tasks.push(rowsTask('dropdown', { ...tag, id: 'registered', exhibitRefs: ['A'], concept: 'url-analysis', prompt: 'Which registered domain actually controls each of these links?',
    choices: regChoices.map((d, i) => ({ id: `g-${i}`, text: d })),
    rows: regLinks.map((l) => ({ id: `gr-${l.id}`, label: l.id, correct: `g-${regChoices.indexOf(l.reg)}`, why: l === sub
      ? `${l.id}: the host ${subHost} ends in ${l.reg}; everything to its left, including ${fa.domain}, is just a subdomain its owner chose.`
      : `${l.id}: the host ${hostOfLink(l)} ends in ${l.reg}; the label to its left is a subdomain under that registered domain.` })),
    reason: `Domain names are read right to left: the registered domain is the part someone registered, the last two labels here. In ${subHost} that is ${sub.reg}; the brand on the left is decoration.`,
    takeaway: 'Read host names right to left.',
    hints: ['Which part of each host would someone have to register?', 'Ignore everything left of the last two labels.'],
    evidence: [ev('A', aL((l) => regLinks.includes(l)))], plausible: [`g-${regChoices.indexOf(subHost)}`] }, o));

  // The plain company link shows its own URL as text, so spotting "a URL in the text" is not enough: compare it.
  const misOpts = [mis, plainLink, ...o.shuffle(links.filter((l) => l !== mis && l !== plainLink))].slice(0, nOpts);
  tasks.push(single({ ...tag, id: 'mismatch', exhibitRefs: ['A'], concept: 'url-analysis', prompt: 'Which link shows one address in its text but goes to another?',
    options: o.shuffle(misOpts.map((l) => ({ id: `x-${l.id}`, text: l.id, why: l === mis ? `Correct: the text shows the company SSO address, but the target is ${l.reg}.` : l === plainLink ? `${l.id}’s display text is a URL, but it is the same address as the target, so nothing is hidden.` : `${l.id}’s display text (“${l.text}”) is not an address, so there is nothing to contradict.` }))),
    correct: `x-${mis.id}`,
    reason: 'Display text can say anything. When it shows a URL, compare it with the real target; a mismatch is a strong phishing sign.',
    takeaway: 'Hover: the display text is not the destination.',
    hints: ['Which display texts are themselves URLs?', 'Does each one match its target?'],
    evidence: [ev('A', aL((l) => l === mis))], plausible: [`x-${plainLink.id}`] }, o));

  const allD: Decoy[] = ['sso', 'tracker', 'cdn'];
  const dText: Record<Decoy, string> = { sso: `Sign-in link that goes to sso.${fa.domain}`, tracker: 'Newsletter click-tracking link', cdn: `Logo image from ${fa.base}.cdnvendor.test` };
  tasks.push(multi({ ...tag, id: 'benign', exhibitRefs: ['A', RI], concept: 'false-positive-triage', prompt: `A look-alike rule also flagged links that use approved domains. Which flagged links are legitimate? Select ${fa.decoys.length}.`,
    options: [
      ...fa.decoys.map((d) => ({ id: `b-${d}`, text: dText[d], why: `Correct: it resolves under ${regOf(d)}, which Exhibit ${RI} approves.` })),
      { id: 'b-sub', text: `Link to ${subHost}`, why: `The registered domain is ${fa.ext[0]}, not ${fa.domain}.` },
      ...[
        ...bad.filter((l) => l !== sub && l.kind !== 'redirect').map((l) => ({ id: `b-${l.id}`, text: `Link to ${hostOfLink(l)}`, why: `The registered domain is ${l.reg}, which is not in Exhibit ${RI}.` })),
        ...allD.filter((d) => !fa.decoys.includes(d)).map((d) => ({ id: `b-${d}`, text: dText[d], why: `Exhibit A contains no “${dText[d].charAt(0).toLowerCase()}${dText[d].slice(1)}”.` })),
      ].slice(0, Math.max(2, 4 - fa.decoys.length)),
    ], correct: fa.decoys.map((d) => `b-${d}`),
    reason: `A company name in a vendor’s host name, a tracking redirect or a real company subdomain can all trip look-alike rules. The registered domain and Exhibit ${RI} settle it.`,
    takeaway: 'Check the registered domain against the allow list before blocking.',
    hints: ['Find each link’s registered domain.', `Is that domain in Exhibit ${RI}?`],
    evidence: [ev('A', aL((l) => good.includes(l))), ev(RI, [...new Set(good.map((g) => g.reg))].flatMap((d) => rL(d)))], plausible: ['b-sub'] }, o));

  const H: Opt[] = [
    { id: 'h-defang', text: 'Defang it, then check it in the URL sandbox', why: `Correct: defanging (hxxps, [.]) stops accidental clicks, and the URL sandbox in Exhibit ${RI} visits the page safely.` },
    { id: 'h-phone', text: 'Open it on a personal phone to see what loads', why: 'Phones get phished too, and personal devices are outside your controls.' },
    { id: 'h-chat', text: 'Paste the live link into the team chat channel', why: 'Live links in chat invite accidental clicks and previews.' },
    { id: 'h-private', text: 'Open it in a private window of your own browser', why: 'Private browsing does not isolate the device from the page.' },
    { id: 'h-public', text: 'Submit it, token and all, to a public URL scanner', why: `Exhibit ${RI} forbids submitting links that carry a user’s token.` },
    { id: 'h-curl', text: 'Fetch it with curl from your own workstation', why: 'That still connects your workstation to a hostile server.' },
  ];
  tasks.push(single({ ...tag, id: 'handle', exhibitRefs: [RI], concept: 'url-analysis', prompt: 'How should a suspicious link be passed around the team and examined?',
    options: pickOpts(H[0], H.slice(1)), correct: 'h-defang',
    reason: `Defanged URLs can be shared without becoming clickable, and the URL sandbox (Exhibit ${RI}) renders the page without exposing a workstation.`,
    takeaway: 'Defang to share, sandbox to visit.',
    hints: ['Which option prevents accidental clicks?', 'Which option keeps your device away from the page?'],
    evidence: [ev(RI, rL('URL sandbox'))], plausible: ['h-private'] }, o));

  // Anchors first; at L3 only tasks that need the register or a second exhibit are sampled after them.
  const order = level === 1 ? ['verdict', 'clicked', 'malicious', 'technique', 'registered', 'mismatch', 'benign', 'handle']
    : level === 2 ? ['verdict', 'clicked', 'malicious', 'benign', 'technique', 'registered', 'mismatch', 'handle']
      : gapK ? ['verdict', 'gap', 'clicked', 'malicious', 'benign', 'mismatch', 'handle'] : ['verdict', 'clicked', 'malicious', 'benign', 'mismatch', 'handle'];
  const ordered = order.flatMap((id) => tasks.filter((x) => x.id === id));
  const ph = r.phrase;
  return {
    templateId: 'phish-url', title: ph.pick(['Suspicious link analysis', 'Look-alike domains in reported mail', 'Where do these links really go?', 'URL triage from the report button']),
    intro: ph.pick([`Users reported several messages with links this morning, and the proxy raised an alert on ${X}.`, `A look-alike domain rule fired on links in inbound mail; one alert names ${X}.`, `The awareness team wants examples of today’s phishing links, and the proxy has flagged ${X}.`]),
    context: ph.pick([`${fa.org} uses ${fa.domain} for all its own sites, including single sign-on.`, `${fa.org} sends newsletters through a vendor that tracks clicks.`, `${fa.org} hosts web images on a content delivery network.`]),
    variant: kind, artifacts: [A, B, R], tasks: ordered,
    walkthrough: [
      { text: `Check ${X}’s request in Exhibit B against Exhibit ${RI}: ${benign ? 'an approved vendor domain, so close' : gapK ? 'a short link just before the log export paused, so check EDR' : 'a look-alike domain and a form post, so escalate'}.`, evidenceRefs: [ev('B', bL((p) => p.tag === 'flagged'))] },
      { text: 'Find each link’s registered domain by reading the host right to left (and the url= parameter for redirects).', evidenceRefs: [ev('A', aL((l) => bad.includes(l)))] },
      { text: `${sub.id} is ${fa.ext[0]}, not ${fa.domain}.`, evidenceRefs: [ev('A', aL((l) => l === sub))] },
      { text: `Users who loaded a look-alike page: ${hits.join(', ')}.`, evidenceRefs: [ev('B', bL((p) => p.tag === 'hit' && !/^www\.example\.com$/.test(p.host)))] },
      { text: 'Candidates lose points by blocking approved vendor links that carry the company name, or by trusting a brand name in a subdomain.' },
    ],
    meta: { falsePositives: fa.decoys.length, mixedFormat: level === 3, outcome: benign ? 'benign' : 'malicious', messy: benign ? 'benign' : gapK ? 'gap' : undefined,
      verdict: benign ? `${X}’s request went to an approved vendor domain: the proxy alert is a false positive.` : undefined },
    fingerprint: ['phish-url', kind, fa.domain, fa.techs.join(','), fa.ext[0], X],
  };
}

const live = (u: string) => u.replace(/^hxxp/, 'http').replace(/\[\.\]/g, '.');
const hostOf = (href: string) => /^https?:\/\/([^/?]+)/.exec(live(href))?.[1] ?? '';
const reg2 = (host: string) => host.split('.').slice(-2).join('.');

/** Registered domain (last two labels) of the link's real destination: the url= target for a redirect. */
function registered(href: string): string {
  const u = live(href);
  const red = /[?&]url=https?:\/\/([^/]+)/.exec(u);
  return reg2(red ? red[1] : hostOf(u));
}

function solve(seg: SolverView): SolverResult {
  const problems: string[] = [];
  const keys: SolverResult['keys'] = {};
  const head = (a: { lines: readonly string[] }) => cells(a.lines[0] ?? '');
  const A = seg.artifacts.find((a) => head(a).includes('Target URL'));
  const B = seg.artifacts.find((a) => head(a).includes('status') && head(a).includes('host'));
  const C = seg.artifacts.find((a) => head(a).includes('Note') && head(a).includes('Type'));
  if (!A || !B || !C) return { keys, problems: ['missing exhibits'] };
  const links = A.lines.slice(2).map(cells).map((c) => ({ id: c[0], text: c[1], href: c[2], reg: registered(c[2]) }));
  const reg = C.lines.slice(2).map(cells);
  // The partner row says it does not vouch for redirect targets, so a redirect is judged by its url= target.
  const ok = (d: string) => reg.some((c) => c[0] === d && /^(Company|Approved vendor|Partner)$/.test(c[1]));
  const company = reg.find((c) => c[1] === 'Company')?.[0] ?? '';
  const brand = company.split('.')[0];
  const bad = links.filter((l) => !ok(l.reg));
  const proxy = B.lines.slice(2).map(cells).map((c) => ({ time: c[0], user: c[1], method: c[2], host: c[3], path: c[4], status: Number(c[5]) }));
  const t = (id: string) => seg.tasks.find((x) => x.id === id);
  // Technique from the URL's shape, read the way an analyst would.
  const kindOf = (href: string): Tech => {
    const u = live(href); const host = hostOf(u); const rg = registered(u);
    if (/[?&]url=/.test(u)) return 'redirect';
    if (/^xn--/.test(host)) return 'puny';
    if (/^https:\/\/s\.[^/]+\/\w+$/.test(u)) return 'short';
    if (host !== rg && host.startsWith(`${company}.`)) return 'subdomain';
    if (rg.startsWith(`${brand}-`)) return 'combo';
    return 'typo';
  };
  const vt = t('verdict');
  let vk: VKey | null = null;
  if (vt) {
    const m = /alert on (\S+)’s request at (\S+) /.exec(vt.prompt);
    const row = m ? proxy.find((p) => p.user === m[1] && p.time === m[2]) : undefined;
    const pauseNote = reg.find((c) => c[0] === 'Proxy log')?.[2] ?? '';
    const pm = /paused (\d\d:\d\d:\d\d)-(\d\d:\d\d:\d\d)/.exec(pauseNote);
    if (!row) problems.push('verdict: no proxy row for the alert');
    else if (ok(reg2(row.host)) && !proxy.some((p) => p.user === row.user && p.method === 'POST')) vk = 'close';
    else if (proxy.some((p) => p.user === row.user && p.method === 'POST' && !ok(reg2(p.host)))) vk = 'escalate';
    else if (pm && row.time < pm[1] && !proxy.some((p) => p.user === row.user && p.time > row.time)) vk = 'unknown';
    if (vk) { const op = vt.options.find((x) => x.text === VERDICT[vk!]); if (op) keys.verdict = { ids: [op.id] }; else problems.push(`verdict: no option "${VERDICT[vk]}"`); } else if (row) problems.push('verdict: cannot place the alert');
  }
  const gp = t('gap'); if (gp) { const ops = gp.options.filter((x) => /^Check the EDR network events on/.test(x.text)); if (vk === 'unknown' && ops.length === 1 && reg.some((c) => c[0] === 'EDR')) keys.gap = { ids: [ops[0].id] }; else problems.push('gap: the alert is not a collection gap'); }
  // Malicious domains are the reported links' destinations that the register does not approve.
  const badDomains = new Set(bad.map((l) => l.reg));
  const ck = t('clicked'); if (ck) keys.clicked = { ids: ck.options.filter((op) => proxy.some((p) => p.user === op.text && p.status === 200 && badDomains.has(reg2(p.host)))).map((op) => op.id) };
  const ma = t('malicious'); if (ma) keys.malicious = { ids: ma.options.filter((op) => bad.some((l) => l.id === op.text)).map((op) => op.id) };
  const te = t('technique');
  if (te) keys.technique = { rows: Object.fromEntries((te.rows ?? []).map((row) => { const l = links.find((x) => x.id === row.label)!; return [row.id, choiceByLabel(te, ok(l.reg) ? APPROVED_TEXT : TECH_TEXT[kindOf(l.href)]) ?? '?']; })) };
  const rg = t('registered');
  if (rg) keys.registered = { rows: Object.fromEntries((rg.rows ?? []).map((row) => [row.id, rg.options.find((op) => op.text === links.find((l) => l.id === row.label)!.reg)?.id ?? '?'])) };
  const mi = t('mismatch');
  if (mi) keys.mismatch = { ids: mi.options.filter((op) => { const l = links.find((x) => x.id === op.text)!; return /^https?:\/\//.test(l.text) && registered(l.text) !== l.reg; }).map((op) => op.id) };
  const be = t('benign');
  if (be) keys.benign = { ids: be.options.filter((op) => {
    const host = /^Sign-in link that goes to (\S+)$/.exec(op.text)?.[1] ?? /^Link to (\S+)$/.exec(op.text)?.[1] ?? /from (\S+)$/.exec(op.text)?.[1];
    const l = host ? links.find((x) => hostOf(x.href) === host) : /click-tracking/.test(op.text) ? links.find((x) => x.text === 'Read our newsletter') : undefined;
    return !!l && ok(l.reg);
  }).map((op) => op.id) };
  const ha = t('handle'); if (ha) { if (reg.some((c) => c[0] === 'URL sandbox')) keys.handle = { ids: ha.options.filter((op) => /^Defang\b.*URL sandbox/.test(op.text)).map((op) => op.id) }; else problems.push('handle: no URL sandbox in the register'); }
  return { keys, problems };
}

export const urls: PbqTemplate<Facts> = {
  id: 'phish-url', version: 9, topic: 'phishing', domain: 'Incident Response and Management', name: 'Look-alike links and URL analysis',
  concepts: ['url-analysis', 'false-positive-triage', 'phish-scope', 'collection-gap'],
  variants: ['plain', 'benign', 'gap'], provides: [], accepts: [],
  review3: true,
  drawFacts, build, solve,
};
