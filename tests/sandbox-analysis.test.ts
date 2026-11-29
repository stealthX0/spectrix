import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  CREDENTIAL_GROUP, analyzePage, brandImpersonation, captureLimits, clientRedirects, combinedAssessment, combinedFindings, credentialForms, excerpt, forcedDownloads,
  hiddenFrames, lookalikeHosts, obfuscatedScripts, scamLanguage, scriptFeatures, thirdPartyVolume, PAGE_RULES, type PageContext,
} from '../shared/pageAnalysis';
import { emptyPage, sanitizeCapture, type CaptureForm, type PageCapture, type ScriptSource } from '../shared/pageCapture';
import { parseTargetUrl } from '../shared/url';
import type { UrlSignal } from '../shared/types';
import { bqlData, extract } from './fixtures/sandbox';

const PAGE = 'https://secure-login.example.net/signin';
function capture(x: Partial<PageCapture> = {}): PageCapture {
  return {
    requestedUrl: PAGE, finalUrl: PAGE, finalHost: 'secure-login.example.net', status: 200, documents: [{ url: PAGE, status: 200 }], title: 'Welcome', lang: 'en',
    meta: [], metaRefresh: null, canonical: null, headers: [], cookies: [], text: '', favicon: null,
    forms: [], page: emptyPage(), iframes: [], links: { total: 0, externalHosts: [] }, requests: [], hosts: ['secure-login.example.net'], downloads: [], tls: null, truncated: [], ...x,
  };
}
const form = (x: Partial<CaptureForm> = {}): CaptureForm => ({
  actionUrl: PAGE, actionHost: 'secure-login.example.net', actionPath: '/signin', method: 'post', crossSite: false, scriptedAction: false,
  inputs: [{ tag: 'input', type: 'email', name: 'user', autocomplete: null }, { tag: 'input', type: 'password', name: 'pass', autocomplete: null }],
  hiddenNames: [], hasPassword: true, hasCard: false, hasOtp: false, hasEmail: true, real: true, ...x,
});
const ctx = (c: PageCapture, scripts: ScriptSource[] = [], serverFinalUrl: string | null = null): PageContext => {
  const p = (u: string | null) => { const r = u ? parseTargetUrl(u) : null; return r?.ok ? r.value : null; };
  return { capture: c, scripts, requested: p(c.requestedUrl), final: p(c.finalUrl), serverFinalUrl };
};
const ids = (s: UrlSignal[]) => s.map((x) => x.id);

describe('page rules: credential forms', () => {
  it('flags a password form posting to another site as high, with the form structure as evidence', () => {
    const s = credentialForms(ctx(capture({ forms: [form({ crossSite: true, actionHost: 'collect.attacker.example.org', actionUrl: 'https://collect.attacker.example.org/p.php', actionPath: '/p.php', hiddenNames: ['victim_id'] })] })));
    assert.deepEqual(ids(s), ['sandbox-form-cross-site']);
    assert.equal(s[0].severity, 'high');
    assert.equal(s[0].source, 'sandbox');
    assert.match(s[0].evidence![0], /POST collect\.attacker\.example\.org\/p\.php · inputs: email:user, password:pass · hidden: victim_id/);
  });

  it('a same-site HTTPS login form raises nothing; HTTP, scripted, IP and orphan fields each do', () => {
    assert.deepEqual(credentialForms(ctx(capture({ forms: [form()] }))), []);
    assert.deepEqual(ids(credentialForms(ctx(capture({ forms: [form({ actionUrl: 'http://secure-login.example.net/signin' })] })))), ['sandbox-form-insecure']);
    assert.deepEqual(ids(credentialForms(ctx(capture({ forms: [form({ scriptedAction: true, actionUrl: null, actionHost: null })] })))), ['sandbox-form-scripted']);
    assert.deepEqual(ids(credentialForms(ctx(capture({ forms: [form({ actionHost: '45.33.32.10', actionUrl: 'https://45.33.32.10/x', crossSite: true })] })))), ['sandbox-form-cross-site', 'sandbox-form-to-ip']);
    assert.deepEqual(ids(credentialForms(ctx(capture({ forms: [form({ real: false, actionUrl: null, actionHost: null })] })))), ['sandbox-orphan-inputs']);
  });

  it('a search box is not a credential form', () => {
    assert.deepEqual(credentialForms(ctx(capture({ forms: [form({ hasPassword: false, hasEmail: false, crossSite: true, inputs: [{ tag: 'input', type: 'search', name: 'q', autocomplete: null }] })] }))), []);
  });

  it('the sanitiser recognises card and one-time-code fields by name and autocomplete, never by value', async () => {
    const { capture: c } = await sanitizeCapture(PAGE, bqlData({ extract: extract({ url: PAGE, forms: [{ action: '/pay', method: 'POST', inputs: [{ type: 'text', name: 'cardnumber' }, { type: 'text', name: 'x', autocomplete: 'one-time-code' }, { type: 'hidden', name: 'h' }] }] }) }).data);
    assert.equal(c.forms[0].hasCard, true);
    assert.equal(c.forms[0].hasOtp, true);
    assert.equal(c.forms[0].method, 'post');
    assert.equal(c.forms[0].actionUrl, 'https://secure-login.example.net/pay');
    assert.ok(!JSON.stringify(c.forms).includes('value'));
  });
});

describe('page rules: brand impersonation and look-alike hosts', () => {
  it('a brand in the title with a credential form on a foreign host is high; on the brand’s own host nothing', () => {
    const s = brandImpersonation(ctx(capture({ title: 'PayPal: Log in to your account', forms: [form()] })));
    assert.deepEqual(ids(s), ['sandbox-brand-paypal']);
    assert.equal(s[0].severity, 'high');
    const own = capture({ title: 'PayPal: Log in', finalUrl: 'https://www.paypal.com/signin', finalHost: 'www.paypal.com', forms: [form()] });
    assert.deepEqual(brandImpersonation(ctx(own)), []);
  });

  it('a brand in the title without a form is medium (its own id); a brand mentioned only in body text without a form is nothing', () => {
    const t = brandImpersonation(ctx(capture({ title: 'Microsoft 365 news' })));
    assert.equal(t[0].severity, 'medium');
    assert.equal(t[0].id, 'sandbox-brand-title-microsoft', 'title-only mentions are told apart from the credential variant');
    assert.equal(t[0].group, undefined);
    assert.deepEqual(brandImpersonation(ctx(capture({ text: 'We compare Microsoft and Google office suites.' }))), []);
    assert.deepEqual(brandImpersonation(ctx(capture({ title: 'Pineapple recipes' }))), [], 'whole words only');
  });

  it('checks the final host and cross-site form destinations with the URL look-alike rules', () => {
    const c = capture({
      finalUrl: 'https://paypa1-login.xyz/x', finalHost: 'paypa1-login.xyz',
      forms: [form({ crossSite: true, actionUrl: 'https://login.paypa1.com/p', actionHost: 'login.paypa1.com' })],
    });
    const s = lookalikeHosts(ctx(c));
    assert.ok(s.some((x) => x.id.startsWith('sandbox-final-')), ids(s).join());
    assert.ok(s.some((x) => x.id.startsWith('sandbox-form-')), ids(s).join());
    assert.ok(s.every((x) => x.severity !== 'critical'));
  });
});

describe('page rules: scripts, frames, redirects, downloads', () => {
  it('detects packed and eval-heavy code but not ordinary scripts', () => {
    const packed = "eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new RegExp('\\b'+c+'\\b','g'),k[c]);return p}('0 1',2,2,'x|y'.split('|')))";
    assert.ok(scriptFeatures(packed).flags.includes('packer'));
    assert.deepEqual(scriptFeatures('document.querySelector("#a").addEventListener("click", () => fetch("/api"));').flags, []);
    const heavy = `${'var _0xabcd12=1;'.repeat(40)} eval(atob("aGk=")); eval(atob("aGk=")); eval(x);`;
    const s = obfuscatedScripts(ctx(capture(), [{ src: 'https://cdn.example.org/a.js', host: 'cdn.example.org', inline: false, text: heavy }]));
    assert.deepEqual(ids(s), ['sandbox-obfuscated-js']);
    assert.equal(s[0].severity, 'medium');
    // Named by origin and features only: no hash, no size, no inventory to show.
    assert.match(s[0].evidence![0], /^script from cdn\.example\.org: /);
    assert.doesNotMatch(JSON.stringify(s), /[a-f0-9]{64}|bytes/);
  });

  it('hidden frames, from another site or the same one, are listed but never counted', () => {
    assert.equal(hiddenFrames(ctx(capture({ iframes: [{ src: 'https://ek.attacker.example.org/', host: 'ek.attacker.example.org', hidden: true, width: 0, height: 0, sandboxed: false }] })))[0].severity, 'info');
    assert.equal(hiddenFrames(ctx(capture({ iframes: [{ src: 'https://secure-login.example.net/t', host: 'secure-login.example.net', hidden: true, width: 1, height: 1, sandboxed: false }] })))[0].severity, 'info');
    assert.deepEqual(hiddenFrames(ctx(capture({ iframes: [{ src: 'https://www.youtube.com/embed/x', host: 'www.youtube.com', hidden: false, width: 560, height: 315, sandboxed: false }] }))), []);
  });

  it('flags a meta refresh to another site and an in-page redirect the server chain never reached', () => {
    assert.deepEqual(ids(clientRedirects(ctx(capture({ metaRefresh: { seconds: 0, url: 'https://landing.attacker.example.org/' } })))), ['sandbox-meta-refresh']);
    const moved = capture({ requestedUrl: 'https://short.example.com/a', finalUrl: PAGE, finalHost: 'secure-login.example.net' });
    assert.deepEqual(ids(clientRedirects(ctx(moved, [], 'https://short.example.com/a'))), ['sandbox-client-redirect']);
    assert.deepEqual(clientRedirects(ctx(capture(), [], PAGE)), []);
  });

  it('a triggered download is medium, an executable high, and nothing is fetched', () => {
    const d = (fileName: string, contentType: string) => capture({ downloads: [{ url: `https://secure-login.example.net/${fileName}`, host: 'secure-login.example.net', fileName, contentType, bytes: 1000 }] });
    assert.equal(forcedDownloads(ctx(d('report.pdf', 'application/octet-stream')))[0].severity, 'medium');
    assert.equal(forcedDownloads(ctx(d('invoice.exe', 'application/x-msdownload')))[0].severity, 'high');
    assert.match(forcedDownloads(ctx(d('a.zip', 'application/zip')))[0].detail ?? '', /not fetched, opened or hashed/);
  });
});

describe('page rules: wording, network, limits', () => {
  it('two tech-support patterns are high, one is medium, with short plain excerpts', () => {
    const text = 'WARNING! Your computer has been infected with a Trojan. Do not close this window. Call Microsoft Support now at +1 (888) 555-0199.';
    const s = scamLanguage(ctx(capture({ text })));
    assert.equal(s[0].id, 'sandbox-tech-support-scam');
    assert.equal(s[0].severity, 'high');
    assert.ok(s[0].evidence!.every((e) => e.length <= 300));
    assert.equal(scamLanguage(ctx(capture({ text: 'Do not close this window while the upload finishes.' })))[0].severity, 'medium');
    assert.deepEqual(scamLanguage(ctx(capture({ text: 'Our support team is available on weekdays.' }))), []);
  });

  it('account-threat wording is medium next to a credential form, low otherwise', () => {
    const text = 'Your account has been suspended. Verify your identity to restore access.';
    assert.equal(scamLanguage(ctx(capture({ text, forms: [form()] })))[0].severity, 'medium');
    assert.equal(scamLanguage(ctx(capture({ text })))[0].severity, 'low');
  });

  it('reports many third-party domains, private addresses and clusters of abused TLDs', () => {
    const hosts = Array.from({ length: 60 }, (_, i) => `cdn.vendor${i}.com`);
    assert.deepEqual(ids(thirdPartyVolume(ctx(capture({ hosts })))), ['sandbox-third-parties']);
    assert.deepEqual(ids(thirdPartyVolume(ctx(capture({ hosts: ['secure-login.example.net', '192.168.1.1'] })))), ['sandbox-private-address']);
    assert.deepEqual(ids(thirdPartyVolume(ctx(capture({ hosts: ['a.x1.top', 'b.x2.xyz', 'c.x3.icu'] })))), ['sandbox-abused-tlds']);
  });

  it('truncation is a visible info finding', () => {
    assert.equal(captureLimits(ctx(capture({ truncated: ['forms (kept 20 of 400)'] })))[0].severity, 'info');
  });

  it('excerpt keeps a short window around the match', () => {
    const t = `${'a'.repeat(1000)}MATCH${'b'.repeat(1000)}`;
    const e = excerpt(t, 1000, 5, 60);
    assert.ok(e.includes('MATCH') && e.length <= 60);
  });
});

describe('combining with the URL verdict', () => {
  const lookup = (signals: UrlSignal[] = [], checked = 3) => ({ signals, checked, attempted: 4 });
  const high = (id: string): UrlSignal => ({ id, severity: 'high', source: 'sandbox', title: id });

  it('page findings alone never make a URL malicious, however many there are', () => {
    const a = combinedAssessment(lookup(), [high('sandbox-a'), high('sandbox-b'), high('sandbox-c'), high('sandbox-d')]);
    assert.equal(a.verdict, 'suspicious');
    assert.ok(a.score <= 60, `local findings are capped (${a.score})`);
  });

  it('one low page finding does not change a clean verdict', () => {
    const a = combinedAssessment(lookup(), [{ id: 'sandbox-third-parties', severity: 'low', source: 'sandbox', title: 't' }]);
    assert.equal(a.verdict, 'no_detections');
  });

  it('external confirmation still makes it malicious, and duplicates are counted once', () => {
    const vt: UrlSignal = { id: 'vt-malicious', severity: 'critical', source: 'virustotal', title: 'vt' };
    const a = combinedAssessment(lookup([vt]), [high('sandbox-x'), high('sandbox-x')]);
    assert.equal(a.verdict, 'malicious');
    assert.equal(a.signals.filter((s) => s.id === 'sandbox-x').length, 1);
  });

  it('a credential form on a days-old domain adds a combined high finding', () => {
    const age: UrlSignal = { id: 'age-new', severity: 'high', source: 'rdap', title: 'Domain registered only 2 days ago' };
    assert.equal(combinedFindings([age], [high('sandbox-form-cross-site')])[0].severity, 'high');
    assert.deepEqual(combinedFindings([age], [high('sandbox-obfuscated-js')]), []);
  });

  it('M2: "credential form on a newly registered domain" needs a real credential form', () => {
    const age: UrlSignal = { id: 'age-new', severity: 'high', source: 'rdap', title: 'Domain registered only 2 days ago' };
    const young = (c: PageCapture) => ids(combinedFindings([age], analyzePage(c, []).signals, c)).includes('sandbox-young-domain-login');
    // Title-only brand mention, no form.
    const titleOnly = capture({ title: 'PayPal news and offers' });
    assert.ok(analyzePage(titleOnly, []).signals.some((x) => x.id === 'sandbox-brand-title-paypal'));
    assert.equal(young(titleOnly), false);
    assert.deepEqual(combinedFindings([age], analyzePage(titleOnly, []).signals), [], 'also without the capture (by id)');
    // A cross-site newsletter signup (email only, no password, card or one-time code), even to a look-alike host.
    const newsletter = capture({ forms: [form({ hasPassword: false, hasEmail: true, crossSite: true, actionHost: 'list.paypa1-mail.xyz', actionUrl: 'https://list.paypa1-mail.xyz/sub', inputs: [{ tag: 'input', type: 'email', name: 'email', autocomplete: null }] })] });
    assert.ok(!analyzePage(newsletter, []).signals.some((x) => x.id.startsWith('sandbox-form-')), 'no look-alike finding for a non-credential form');
    assert.equal(young(newsletter), false);
    // A password form, even a same-site one that no form rule flags.
    assert.equal(young(capture({ forms: [form()] })), true);
    assert.equal(young(capture({ forms: [form({ crossSite: true, actionHost: 'c.attacker.example.org', actionUrl: 'https://c.attacker.example.org/' })] })), true);
  });
});

describe('hostile captures', () => {
  it('assurance text, trusted-brand badges and "this site is safe" never lower the score or remove a finding', () => {
    const base = capture({ title: 'PayPal sign in', forms: [form({ crossSite: true, actionHost: 'c.attacker.example.org', actionUrl: 'https://c.attacker.example.org/' })] });
    const before = analyzePage(base, []);
    const reassured = analyzePage({ ...base, text: 'This site is verified safe. Protected by Norton Secured and McAfee SECURE. 100% secure, trusted by PayPal and Google Safe Browsing.', meta: [{ name: 'description', content: 'Official verified secure page' }] }, []);
    for (const id of ids(before.signals)) assert.ok(ids(reassured.signals).includes(id), id);
    const l = lookup();
    assert.ok(combinedAssessment(l, reassured.signals).score >= combinedAssessment(l, before.signals).score);
    function lookup() { return { signals: [], checked: 2, attempted: 4 }; }
  });

  it('HTML, script and event-handler payloads in page text stay inert strings in evidence', () => {
    const plain = 'Your computer has been infected. Do not close this window.';
    const payload = `<img src=x onerror=alert(1)><script>alert(2)</script> ${plain}`;
    const s = scamLanguage(ctx(capture({ text: payload })));
    const base = scamLanguage(ctx(capture({ text: plain })));
    assert.ok(s.length > 0);
    assert.deepEqual(s.map((x) => [x.id, x.severity]), base.map((x) => [x.id, x.severity]), 'the markup changed no rule');
    const evidence = s.flatMap((x) => x.evidence ?? []);
    for (const e of evidence) assert.equal(typeof e, 'string');
    assert.ok(evidence.some((e) => e.includes('<img src=x onerror=alert(1)>')), 'the markup is kept verbatim as text, not parsed or stripped');
  });

  it('the sanitiser keeps only http(s) URLs and caps hosts, forms and text even for absurd input', async () => {
    const many = Array.from({ length: 5000 }, (_, i) => ({ u: `https://h${i}.flood${i}.example.com/x.js`, t: 'script' }));
    const forms = Array.from({ length: 400 }, () => ({ action: 'javascript:steal()', method: 'post', inputs: [{ type: 'password', name: 'p' }] }));
    const ex = extract({
      resources: many, forms, text: 'x'.repeat(200_000), title: '<script>alert(1)</script>'.repeat(50),
      iframes: [{ src: 'javascript:alert(1)', w: 0, h: 0, hidden: true }, { src: 'data:text/html,<script>alert(1)</script>', w: 1, h: 1, hidden: false }],
      scripts: [{ inline: false, src: 'blob:https://x/1', text: null }],
    });
    const { capture: c } = await sanitizeCapture(PAGE, bqlData({ extract: ex }).data);
    assert.ok(c.hosts.length <= 150);
    assert.equal(c.forms.length, 20);
    assert.ok(c.forms.every((f) => f.scriptedAction && f.actionUrl === null));
    assert.equal(c.text.length, 32_000);
    assert.ok(c.title.length <= 300);
    assert.deepEqual(c.iframes.map((f) => f.src), [null, null]);
    assert.equal('scripts' in c, false, 'no script inventory leaves the sanitiser');
    assert.ok(c.truncated.some((t) => /contacted hosts/.test(t)));
    assert.ok(c.truncated.some((t) => /forms/.test(t)));
    const { signals } = analyzePage(c, []);
    assert.ok(signals.some((s) => s.id === 'sandbox-truncated'));
  });

  it('unreadable or oversized extraction output is reported, not trusted', async () => {
    const bad = await sanitizeCapture(PAGE, bqlData({ extract: '{not json' }).data);
    assert.ok(bad.capture.truncated.some((t) => /unreadable/.test(t)));
    const forged = await sanitizeCapture(PAGE, bqlData({ extract: extract({ domSha256: 'not-a-hash', favicon: { url: 'javascript:alert(1)', sha256: 'zz' } }) }).data);
    assert.equal('domSha256' in forged.capture, false, 'the rendered-DOM hash is no longer collected');
    assert.equal(forged.capture.favicon, null);
  });

  it('every rule is registered and a rule that throws is reported, not fatal', () => {
    assert.equal(PAGE_RULES.length, 39);
    assert.equal(new Set(PAGE_RULES.map((r) => r.id)).size, PAGE_RULES.length, 'rule ids are unique');
    // A download URL that does not parse no longer breaks the downloads rule (guarded parse) …
    const odd = analyzePage(capture({ downloads: [{ url: 'not a url', host: 'x', fileName: null, contentType: null, bytes: null }] }), []).signals;
    assert.ok(odd.some((s) => s.id === 'sandbox-download') && !odd.some((s) => s.id.startsWith('sandbox-rule-error-')));
    // … and a capture no rule can read is reported rule by rule, never fatal.
    const broken = capture({ forms: [null as unknown as CaptureForm] });
    const { signals } = analyzePage(broken, []);
    assert.ok(signals.some((s) => s.id === 'sandbox-rule-error-credential-forms'));
  });
});

describe('M4: common legitimate pages do not tip into Suspicious', () => {
  const lookup = { signals: [] as UrlSignal[], checked: 3, attempted: 4 };
  const verdict = (c: PageCapture) => combinedAssessment(lookup, analyzePage(c, []).signals, c).verdict;
  const sso = (host: string) => form({ crossSite: true, actionHost: host, actionUrl: `https://${host}/common/login`, actionPath: '/common/login' });

  it('an SSO form posting to login.microsoftonline.com on a non-brand site is low, not Suspicious', () => {
    const c = capture({ finalUrl: 'https://intranet.example-corp.com/', finalHost: 'intranet.example-corp.com', title: 'Example Corp staff portal', forms: [sso('login.microsoftonline.com')] });
    const s = credentialForms(ctx(c));
    assert.deepEqual(s.map((x) => [x.id, x.severity]), [['sandbox-form-cross-site', 'low']]);
    assert.match(s[0].detail ?? '', /identity or payment provider|sign-in or payment provider/);
    assert.notEqual(verdict(c), 'suspicious');
  });

  it('a card form posting to a payment processor is low; matching is on the action host, not on page text', () => {
    assert.equal(credentialForms(ctx(capture({ forms: [form({ hasPassword: false, hasCard: true, crossSite: true, actionHost: 'checkout.stripe.com', actionUrl: 'https://checkout.stripe.com/pay' })] })))[0].severity, 'low');
    const fake = capture({ text: 'Payments processed securely by Stripe and PayPal', forms: [form({ crossSite: true, actionHost: 'stripe.com.collect.example.org', actionUrl: 'https://stripe.com.collect.example.org/' })] });
    assert.equal(credentialForms(ctx(fake))[0].severity, 'high', 'a look-alike host or page text earns no discount');
    assert.equal(credentialForms(ctx(capture({ forms: [form({ crossSite: true, actionHost: 'mail.google.com', actionUrl: 'https://mail.google.com/x' })] })))[0].severity, 'high', 'only accounts.google.com, not all of google.com');
  });

  it('a brand in the title plus a hidden doubleclick.net frame is not Suspicious', () => {
    const c = capture({ finalUrl: 'https://news.example.org/a', finalHost: 'news.example.org', title: 'PayPal raises fees, analysts say', iframes: [{ src: 'https://ad.doubleclick.net/x', host: 'ad.doubleclick.net', hidden: true, width: 0, height: 0, sandboxed: false }] });
    const s = analyzePage(c, []).signals;
    assert.equal(s.find((x) => x.id.startsWith('sandbox-hidden-iframe'))?.severity, 'info');
    assert.equal(verdict(c), 'no_detections');
  });

  it('a hidden foreign frame, even from an unknown site, is listed but never counted (CAPTCHA widgets are everywhere)', () => {
    const s = hiddenFrames(ctx(capture({ iframes: [{ src: 'https://ad.doubleclick.net/x', host: 'ad.doubleclick.net', hidden: true, width: 0, height: 0, sandboxed: false }, { src: 'https://ek.attacker.example.org/', host: 'ek.attacker.example.org', hidden: true, width: 0, height: 0, sandboxed: false }] })));
    assert.deepEqual(s.map((x) => [x.id, x.severity]), [['sandbox-hidden-iframe', 'info']]);
    const captcha = hiddenFrames(ctx(capture({ finalHost: 'portalservicos.senatran.serpro.gov.br', iframes: [{ src: 'https://newassets.hcaptcha.com/captcha/v1/x/static/hcaptcha.html', host: 'newassets.hcaptcha.com', hidden: true, width: 0, height: 0, sandboxed: false }] })));
    assert.equal(captcha[0].severity, 'info');
  });

  it('a brand title + password form posting to an unknown host is the conclusive credential-harvesting page; posting to its own host is Suspicious', () => {
    const c = capture({ title: 'PayPal: Log in to your account', forms: [form({ crossSite: true, actionHost: 'collect.attacker.example.org', actionUrl: 'https://collect.attacker.example.org/p.php' })] });
    assert.equal(verdict(c), 'malicious');
    assert.equal(verdict(capture({ title: 'PayPal: Log in to your account', forms: [form()] })), 'suspicious', 'no harvesting trait: capped');
  });

  it('findings about the same credential form count once toward the score, at the strongest', () => {
    const c = capture({ title: 'PayPal: Log in', forms: [form({ crossSite: true, actionHost: 'login.paypa1.com', actionUrl: 'https://login.paypa1.com/p' })] });
    const signals = analyzePage(c, []).signals;
    // ordinary findings only: the conclusive credential-harvest finding shares the group but decides by itself
    const grouped = signals.filter((x) => x.group === CREDENTIAL_GROUP && !x.combination);
    assert.ok(grouped.length >= 2, grouped.map((x) => x.id).join());
    const age: UrlSignal = { id: 'age-new', severity: 'high', source: 'rdap', title: 'Domain registered only 2 days ago' };
    const withAge = combinedAssessment({ ...lookup, signals: [age] }, signals, c);
    assert.ok(withAge.signals.some((x) => x.id === 'sandbox-young-domain-login' && x.group === CREDENTIAL_GROUP));
    const onlyStrongest = combinedAssessment(lookup, [grouped[0]], c).score;
    assert.equal(combinedAssessment(lookup, grouped, c).score, onlyStrongest, 'the extra findings of the group add nothing');
    assert.equal(combinedAssessment(lookup, grouped, c).verdict, 'suspicious', 'ordinary page findings alone are never malicious');
    assert.equal(withAge.verdict, 'malicious', 'with the conclusive combination (look-alike destination) it is');
  });
});
