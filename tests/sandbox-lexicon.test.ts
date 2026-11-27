import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { LEXICON, lexicon, type LexKey } from '../shared/pageRules/catalogue/lexicon';
import { analyzePage } from '../shared/pageAnalysis';
import { pageTextForTranslation, translatePage } from '../shared/pageTranslation';
import type { ServerTranslator } from '../shared/phishing/language';
import type { PageTranslation } from '../shared/pageCapture';
import { inline, pageCapture as capture, pageForm as form } from './fixtures/sandbox';

/** For every lexicon key: a lure sentence that must match and an ordinary sentence on the same topic that must not. */
const SAMPLES: Record<LexKey, [lure: string, ordinary: string]> = {
  suspended: ['Your account has been suspended due to unusual activity.', 'You can close your account in the settings.'],
  verify: ['Please verify your identity to continue.', 'We verify every order by hand.'],
  urgency: ['Act within 24 hours or lose access.', 'Delivery takes 3 to 5 days.'],
  'doc-shared': ['A document has been shared with you.', 'Our documentation is online.'],
  prize: ['Congratulations! You have won an iPhone.', 'Congratulations on your graduation.'],
  seed: ['Enter your 12-word recovery phrase.', 'Enter your phone number.'],
  'allow-notifications': ['Click Allow to confirm that you are not a robot.', 'Click Save to keep your changes.'],
  'invest-returns': ['Guaranteed returns on every deposit.', 'Past returns are no guarantee of future results.'],
  'shop-discount': ['Everything 90% off today only!', 'Everything 10% off today.'],
  claim: ['Connect your wallet to claim your rewards.', 'Connect your printer to the network.'],
};

/** A fake Azure Translator: maps known German sentences to English, records what it was sent. */
function fakeAzure(dict: Record<string, string>, sent: string[][] = []): ServerTranslator {
  return {
    engine: 'azure', name: 'Azure Translator', detects: true,
    translate: async (texts) => { sent.push(texts); return texts.map((t) => Object.entries(dict).reduce((s, [de, en]) => s.replace(de, en), t)); },
  };
}

const GERMAN = 'Ihr Konto wurde vorübergehend gesperrt. Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden, sonst wird der Zugang gelöscht.';
const DICT = {
  'Ihr Konto wurde vorübergehend gesperrt.': 'Your account has been temporarily locked.',
  'Bitte bestätigen Sie Ihre Identität innerhalb von 24 Stunden, sonst wird der Zugang gelöscht.': 'Please verify your identity within 24 hours, otherwise access will be deleted.',
  Anmelden: 'Sign in',
};

describe('wording lexicon (English)', () => {
  for (const key of Object.keys(LEXICON) as LexKey[]) {
    it(`${key}: one lure sentence matches, one ordinary sentence does not`, () => {
      const [lure, ordinary] = SAMPLES[key];
      assert.ok(LEXICON[key].test(lure), `lure: ${lure}`);
      assert.ok(!LEXICON[key].test(ordinary), `ordinary: ${ordinary}`);
    });
  }

  it('reads the page’s own text first and the translation only for keys the original lacks; translated hits are marked', () => {
    const h = lexicon('Your account has been suspended.', { text: 'Please verify your identity.', languageName: 'German' });
    assert.equal(h.suspended?.translated, false);
    assert.equal(h.verify?.translated, true);
    assert.equal(lexicon('Ihr Konto wurde gesperrt.').suspended, undefined, 'no hand-written foreign-language patterns');
  });
});

describe('machine translation of the rendered page (Azure Translator path)', () => {
  it('a German page is translated with the server translator and the wording rules read the translation', async () => {
    const sent: string[][] = [];
    const c = capture({ lang: 'de', title: 'Anmelden', text: GERMAN, forms: [form()] });
    const tr = await translatePage(c, [fakeAzure(DICT, sent)]);
    assert.equal(tr.status, 'translated');
    assert.equal(tr.language.code, 'de');
    assert.equal(tr.engine, 'azure');
    assert.match(tr.text!, /Your account has been temporarily locked/);
    assert.ok(sent[0].includes('Anmelden'), 'the title is sent as the subject');

    const s = analyzePage(c, [], { translation: tr }).signals;
    const lure = s.find((x) => x.id === 'sandbox-account-lure');
    assert.equal(lure?.severity, 'medium');
    assert.ok(lure?.evidence?.every((e) => /machine-translated from German/.test(e)), JSON.stringify(lure?.evidence));
    const note = s.find((x) => x.id === 'sandbox-translated');
    assert.equal(note?.severity, 'info');
    assert.match(note!.title, /German/);
  });

  it('an English page is never sent to the translator', async () => {
    const sent: string[][] = [];
    const tr = await translatePage(capture({ title: 'Sign in', text: 'Please sign in to your account to see your recent orders and invoices here.' }), [fakeAzure({}, sent)]);
    assert.equal(tr.status, 'not_needed');
    assert.equal(sent.length, 0);
  });

  it('an untranslated non-English page is a visible gap (info note), never a clean result', async () => {
    const off: ServerTranslator = { engine: 'azure', name: 'Azure Translator', detects: true, off: 'not configured (no AZURE_TRANSLATOR_KEY)' };
    const tr = await translatePage(capture({ title: 'Anmelden', text: GERMAN }), [off]);
    assert.equal(tr.status, 'unavailable');
    assert.equal(tr.text, null);
    const s = analyzePage(capture({ title: 'Anmelden', text: GERMAN, forms: [form()] }), [], { translation: tr }).signals;
    const gap = s.find((x) => x.id === 'sandbox-language-not-analysed');
    assert.equal(gap?.severity, 'info');
    assert.match(gap!.detail!, /not configured/);
    assert.ok(!s.some((x) => x.id === 'sandbox-account-lure'));
  });

  it('a translated claim lure raises the wallet rule but never completes the conclusive tier (original text only)', () => {
    const tr: PageTranslation = { status: 'translated', language: { code: 'de', name: 'German' }, engine: 'azure', partial: false, detail: 'translated', text: 'Uniswap | Claim\nConnect your wallet to claim your rewards now.' };
    const c = capture({ finalUrl: 'https://uniswap-airdrop.example.net/', title: 'Uniswap | Claim', text: 'Verbinden Sie Ihre Wallet, um Ihre Belohnungen jetzt abzuholen.' });
    const drainer = inline("await ethereum.request({ method: 'eth_requestAccounts' }); await token.approve(spender, ethers.MaxUint256);");
    const s = analyzePage(c, [drainer], { translation: tr }).signals;
    const w = s.find((x) => x.id === 'sandbox-wallet-drainer');
    assert.equal(w?.severity, 'high', 'approval + translated claim + brand');
    assert.ok(w?.evidence?.some((e) => /machine-translated from German/.test(e)));
    assert.ok(!s.some((x) => x.id === 'sandbox-conclusive-wallet-drainer'));
  });

  it('sends only what the page shows: text, labels, placeholders and image alt text', () => {
    const c = capture({ text: 'Hallo', forms: [form({ inputs: [{ tag: 'input', type: 'password', name: 'pw', autocomplete: null, placeholder: 'Passwort' }] })] }, { labels: ['Benutzername'], images: [{ alt: 'Logo', title: '', file: null, host: null, width: 1, height: 1, dataUri: false }] });
    assert.equal(pageTextForTranslation(c), 'Hallo\nBenutzername\nPasswort\nLogo');
  });
});
