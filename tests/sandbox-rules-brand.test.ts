import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { brandOfHost, faviconBrand, faviconBrandOf, hotlinkedBrandAssets } from '../shared/pageRules/brandAssets';
import { freeHostLogin, freePlatformOf } from '../shared/pageRules/hosting';
import { brandImpersonation, CREDENTIAL_GROUP, techniqueOf } from '../shared/pageAnalysis';
import { cardForm, external, pageCapture as capture, pageCtx as ctx, pageForm as form } from './fixtures/sandbox';

const HASH = 'ab'.repeat(32);
const fav = (url: string | null, sha256: string | null = null) => ({ url, sha256, bytes: 100, contentType: 'image/x-icon' });

describe('page rules: favicon', () => {
  it('a favicon loaded from PayPal’s servers next to a password form is high and names the technique', () => {
    const s = faviconBrand(ctx(capture({ forms: [form()], favicon: fav('https://www.paypalobjects.com/webstatic/icon/pp258.png') })));
    assert.equal(s[0].id, 'sandbox-favicon-paypal');
    assert.equal(s[0].severity, 'high');
    assert.equal(s[0].group, CREDENTIAL_GROUP);
    assert.equal(techniqueOf(s[0]), 'Brand-impersonating credential phishing');
  });

  it('the exact hash of a brand favicon is matched; without a credential form it is a medium lead, not a technique', () => {
    const c = capture({ favicon: fav('https://secure-login.example.net/favicon.ico', HASH) });
    assert.deepEqual(faviconBrandOf(ctx(c), { [HASH]: 'netflix' }), { brand: 'netflix', byHash: true });
    const s = faviconBrand(ctx(c), { [HASH]: 'netflix' });
    assert.equal(s[0].id, 'sandbox-favicon-only-netflix');
    assert.equal(s[0].severity, 'medium');
    assert.equal(techniqueOf(s[0]), null);
    assert.deepEqual(faviconBrand(ctx(c), { constructor: 'paypal' }), [], 'only own keys of the hash table count');
  });

  it('the brand’s own site, S3, Google’s favicon service and an unknown host are nothing', () => {
    const own = capture({ finalUrl: 'https://www.paypal.com/signin', forms: [form()], favicon: fav('https://www.paypalobjects.com/favicon.ico') });
    assert.deepEqual(faviconBrand(ctx(own)), []);
    assert.deepEqual(faviconBrand(ctx(capture({ forms: [form()], favicon: fav('https://bucket.s3.amazonaws.com/favicon.ico') }))), []);
    assert.deepEqual(faviconBrand(ctx(capture({ forms: [form()], favicon: fav('https://www.google.com/s2/favicons?domain=example.net') }))), []);
    assert.deepEqual(faviconBrand(ctx(capture({ forms: [form()], favicon: fav('https://cdn.example.org/favicon.ico') }))), []);
    assert.equal(brandOfHost('storage.googleapis.com'), null);
    assert.equal(brandOfHost('aadcdn.msftauth.net'), 'microsoft');
  });

  it('a brand favicon counts like the brand name in the title for brand impersonation', () => {
    const s = brandImpersonation(ctx(capture({ title: 'Sign in', forms: [form()], favicon: fav('https://www.paypalobjects.com/favicon.ico') })));
    assert.equal(s[0].id, 'sandbox-brand-paypal');
    assert.ok(s[0].evidence!.some((e) => /favicon: paypal’s icon from its own servers/.test(e)));
  });
});

describe('page rules: hot-linked brand assets', () => {
  it('a credential page loading PayPal’s logo from its CDN is medium; the same image without a form is nothing', () => {
    const logo = { alt: '', title: '', file: 'logo.svg', host: 'www.paypalobjects.com', width: 120, height: 40, dataUri: false };
    const s = hotlinkedBrandAssets(ctx(capture({ forms: [form()] }, { images: [logo] })));
    assert.equal(s[0].id, 'sandbox-hotlink-paypal');
    assert.equal(s[0].severity, 'medium');
    assert.deepEqual(hotlinkedBrandAssets(ctx(capture({}, { images: [logo] }))), []);
  });

  it('small button icons, Google scripts and fonts never count', () => {
    const icon = { alt: 'Facebook', title: '', file: 'f.png', host: 'static.xx.fbcdn.net', width: 16, height: 16, dataUri: false };
    assert.deepEqual(hotlinkedBrandAssets(ctx(capture({ forms: [form()] }, { images: [icon] }))), []);
    const recaptcha = external('https://www.gstatic.com/recaptcha/releases/x/recaptcha__en.js', '/* recaptcha */');
    assert.deepEqual(hotlinkedBrandAssets(ctx(capture({ forms: [form()] }), [recaptcha])), []);
  });
});

describe('page rules: free hosting', () => {
  it('a password form on a pages.dev subdomain is medium; on the brand’s own host or the platform host itself, nothing', () => {
    const s = freeHostLogin(ctx(capture({ finalUrl: 'https://m365-verify.pages.dev/', forms: [form()] })));
    assert.equal(s[0].id, 'sandbox-free-host-login');
    assert.equal(s[0].severity, 'medium');
    assert.match(s[0].title, /pages\.dev/);
    assert.deepEqual(freeHostLogin(ctx(capture({ finalUrl: 'https://m365-verify.pages.dev/' }))), [], 'no credential field: nothing');
    assert.deepEqual(freeHostLogin(ctx(capture({ finalUrl: 'https://www.dropbox.com/login', forms: [form()] }))), [], 'Dropbox’s own sign-in');
    assert.deepEqual(freeHostLogin(ctx(capture({ finalUrl: 'https://wordpress.com/log-in', forms: [form()] }))), [], 'the platform’s own sign-in');
  });

  it('a card form on Google Sites and an IPFS gateway count; ordinary domains do not', () => {
    assert.equal(freeHostLogin(ctx(capture({ finalUrl: 'https://sites.google.com/view/billing', forms: [cardForm()] })))[0].severity, 'medium');
    assert.equal(freePlatformOf('bafybeigdyrzt.ipfs.dweb.link'), 'dweb.link');
    assert.equal(freePlatformOf('login.example-bank.com'), null);
    assert.equal(freePlatformOf('www.netlify.app'), null);
  });
});
