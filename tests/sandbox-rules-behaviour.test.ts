import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { behaviourOf, reduceLiveCapture, sanitizeCapture } from '../shared/pageCapture';
import { bitb, gated, prefilledVictim } from '../shared/pageRules/behaviour';
import { CREDENTIAL_GROUP, combinedFindings, techniqueOf } from '../shared/pageAnalysis';
import type { UrlSignal } from '../shared/types';
import { bqlData, behaviour, extract, inline, pageCapture as capture, pageCtx as ctx, pageForm as form } from './fixtures/sandbox';

describe('behaviour block: sanitiser', () => {
  it('keeps only booleans, capped counts, short one-line strings and the selectors it asked about', () => {
    const b = behaviourOf({
      overlays: 9999, urlBars: [{ text: 'https://accounts.google.com/signin\n<script>', windowLike: 'yes' }, ...Array.from({ length: 10 }, () => ({ text: 'x.example.com', windowLike: true }))],
      fullscreen: 'true', historyLength: '12', contextMenuBlocked: 1, captcha: ['.cf-turnstile', '<img onerror=x>', '.cf-turnstile'], blobDownloads: -5, htmlChars: 'big',
      emailInUrl: true, emailPrefilled: 'victim@example.com', emailShown: false,
    });
    assert.equal(b.overlays, 50);
    assert.equal(b.urlBars.length, 5);
    assert.equal(b.urlBars[0].text, 'https://accounts.google.com/signin <script>');
    assert.equal(b.urlBars[0].windowLike, false, 'only true is true');
    assert.equal(b.fullscreen, false);
    assert.equal(b.historyLength, 12);
    assert.equal(b.contextMenuBlocked, false);
    assert.deepEqual(b.captcha, ['.cf-turnstile']);
    assert.equal(b.blobDownloads, 0);
    assert.equal(b.htmlChars, null);
    assert.deepEqual([b.emailInUrl, b.emailPrefilled, b.emailShown], [true, false, false], 'an address in place of a boolean is dropped');
    assert.ok(!JSON.stringify(b).includes('victim@'));
  });

  it('sanitizeCapture attaches the block (empty when the page sent none); the live re-analysis drops queries from drawn address bars', async () => {
    const none = await sanitizeCapture('https://phish.example.net/login', bqlData().data);
    assert.equal(none.capture.page.behaviour?.overlays, 0);
    const raw = JSON.parse(extract());
    raw.behaviour = { urlBars: [{ text: 'https://login.microsoftonline.com/common?login_hint=victim@example.com', windowLike: true }], emailInUrl: true };
    const { capture: c } = await sanitizeCapture('https://phish.example.net/login', bqlData({ extract: JSON.stringify(raw) }).data);
    assert.equal(c.page.behaviour?.emailInUrl, true);
    const live = reduceLiveCapture(c);
    assert.equal(live.page.behaviour?.urlBars[0].text, 'https://login.microsoftonline.com/common');
  });
});

describe('behaviour rules', () => {
  it('a fake window with a drawn Google sign-in address bar is browser-in-the-browser (high)', () => {
    const c = capture({ forms: [form()] }, { behaviour: behaviour({ urlBars: [{ text: 'https://accounts.google.com/signin/v2/identifier', windowLike: true }] }) });
    const s = bitb(ctx(c));
    assert.equal(s[0].id, 'sandbox-bitb');
    assert.equal(s[0].severity, 'high');
    assert.equal(techniqueOf(s[0]), 'Browser-in-the-browser');
  });

  it('a sign-in address in ordinary text (not a floating window) and Google’s own page are nothing', () => {
    assert.deepEqual(bitb(ctx(capture({}, { behaviour: behaviour({ urlBars: [{ text: 'accounts.google.com', windowLike: false }] }) }))), []);
    const own = capture({ finalUrl: 'https://accounts.google.com/signin' }, { behaviour: behaviour({ urlBars: [{ text: 'accounts.google.com/signin', windowLike: true }] }) });
    assert.deepEqual(bitb(ctx(own)), []);
  });

  it('a challenge-only page is low; with an IP lookup and a bot check it is medium', () => {
    const challenge = capture({ text: 'Checking your browser…' }, { behaviour: behaviour({ captcha: ['.cf-turnstile'] }) });
    assert.equal(gated(ctx(challenge))[0].severity, 'low');
    assert.equal(gated(ctx(challenge, [inline('if (navigator.webdriver) stop()')]))[0].severity, 'low', 'a CDN challenge with a bot check');
    const geo = gated(ctx(challenge, [inline("if (navigator.webdriver) stop(); fetch('https://ipinfo.io/json')")]));
    assert.equal(geo[0].severity, 'medium');
    assert.deepEqual(gated(ctx(capture({ text: 'A normal article. '.repeat(40) }))), []);
  });

  it('an e-mail from the link pre-filled next to a password is high; an address in the URL that the page ignores is nothing', () => {
    const s = prefilledVictim(ctx(capture({ forms: [form()] }, { behaviour: behaviour({ emailInUrl: true, emailPrefilled: true }) })));
    assert.equal(s[0].severity, 'high');
    assert.equal(s[0].group, CREDENTIAL_GROUP);
    assert.ok(!JSON.stringify(s).includes('@'), 'the address is never in the finding');
    assert.equal(prefilledVictim(ctx(capture({}, { behaviour: behaviour({ emailInUrl: true, emailShown: true }) })))[0].severity, 'medium');
    assert.deepEqual(prefilledVictim(ctx(capture({}, { behaviour: behaviour({ emailInUrl: true }) }))), []);
  });

  it('a personalised link only counts toward “credential form on a young domain” when it was next to a credential field', () => {
    const young: UrlSignal = { id: 'age-new', severity: 'medium', source: 'rdap', title: 'Registered 3 days ago' };
    const withForm = prefilledVictim(ctx(capture({ forms: [form()] }, { behaviour: behaviour({ emailInUrl: true, emailPrefilled: true }) })));
    assert.equal(combinedFindings([young], withForm).some((s) => s.id === 'sandbox-young-domain-login'), true);
    const noForm = prefilledVictim(ctx(capture({}, { behaviour: behaviour({ emailInUrl: true, emailShown: true }) })));
    assert.equal(combinedFindings([young], noForm).some((s) => s.id === 'sandbox-young-domain-login'), false);
  });
});
