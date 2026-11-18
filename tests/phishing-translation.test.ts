import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectLanguage, chunkText, translateForAnalysis, type ServerTranslator, type Translator } from '../shared/phishing/language';
import { parseSubmission } from '../shared/phishing/parse';
import { resetRateLimitMemory } from '../worker/_lib/ratelimit';

const FR = 'Votre identifiant Cloud a été bloqué. Vos photos et vidéos seront supprimées. Vérifiez votre mot de passe immédiatement pour éviter la suspension de votre compte.';
const EN = 'Your Cloud ID has been blocked. Your photos and videos will be deleted. Verify your password immediately to avoid the suspension of your account.';
/** A fake translator: the French sample maps to its English text, anything else is returned unchanged. */
/** Wraps a fake Translator as the server translator (a fake that cannot detect languages itself). */
const srv = (translate: Translator): ServerTranslator[] => [{ engine: 'azure', name: 'Azure Translator', detects: false, translate }];
const fake: Translator = async (texts) => texts.map((t) => (t.includes('identifiant Cloud') ? EN : t === 'Compte bloqué' ? 'Account blocked' : t));

test('detects common languages locally and leaves English alone', () => {
  assert.equal(detectLanguage(FR).code, 'fr');
  assert.equal(detectLanguage('Sie haben eine Zahlung auf Ihrem Konto erhalten. Bitte bestätigen Sie die Zahlung innerhalb von 24 Stunden.').code, 'de');
  assert.equal(detectLanguage('Informamos que seu CPF foi identificado com pendência de renegociação. Regularize agora para evitar bloqueio.').code, 'pt');
  assert.equal(detectLanguage('お支払い情報を更新してください。アカウントは二十四時間以内に停止されます。ご確認をお願いいたします。').code, 'ja');
  assert.equal(detectLanguage('Please pay the attached invoice today by bank transfer, the amount is overdue and must be settled.').code, 'en');
  assert.equal(detectLanguage('Hi').code, null, 'too short to tell');
});

test('chunks long text at sentence boundaries without losing words', () => {
  const t = Array.from({ length: 60 }, (_, i) => `Sentence number ${i} is here.`).join(' ');
  const c = chunkText(t, 200);
  assert.ok(c.length > 3 && c.every((x) => x.length <= 200));
  assert.equal(c.join(' ').split(/\s+/).length, t.split(/\s+/).length);
});

test('non-English wording is translated, then the English rules find the lure', async () => {
  const r = await parseSubmission({ subject: 'Compte bloqué', body: FR }, { translators: srv(fake) });
  assert.equal(r.content.analysis.language?.status, 'translated');
  assert.equal(r.content.analysis.language?.name, 'French');
  assert.equal(r.content.analysis.languageSupported, true);
  assert.ok(r.findings.some((f) => f.id === 'content_credential_request'), r.findings.map((f) => f.id).join(','));
  assert.equal(r.checks.find((c) => c.id === 'content.translate')?.status, 'complete');
  assert.match(r.content.analysis.language?.translatedText ?? '', /Verify your password/);
});

test('without translation a Latin-script foreign language is reported as not analysed, not as clean', async () => {
  const r = await parseSubmission({ body: FR });
  assert.equal(r.content.analysis.languageSupported, false);
  assert.ok(r.findings.some((f) => f.id === 'content_language_not_analysed'));
  assert.equal(r.checks.find((c) => c.id === 'content.translate')?.status, 'skipped');
  const failing = await translateForAnalysis(null, FR, srv(async () => { throw new Error('quota'); }));
  assert.equal(failing.status, 'unavailable');
});

test('English needs no translation and the translator is never called', async () => {
  let called = 0;
  const r = await parseSubmission({ body: EN }, { translators: srv(async (t) => { called++; return t; }) });
  assert.equal(called, 0);
  assert.equal(r.checks.find((c) => c.id === 'content.translate'), undefined);
});

test('all the text the wording rules read is translated (no 5,000 / 2,000-character limit)', async () => {
  const long = `${FR} `.repeat(60); // ~9,000 characters
  let sent = 0;
  const r = await translateForAnalysis(null, long, srv(async (t) => { sent = t.join('').length; return t; }));
  assert.equal(r.partial, false);
  assert.ok(sent > 8500, String(sent));
  const ja = 'お支払い情報を更新してください。アカウントは二十四時間以内に停止されます。'.repeat(150); // ~5,500 characters
  const rj = await translateForAnalysis(null, ja, srv(async (t) => { sent = t.join('').length; return t; }));
  assert.equal(rj.partial, false);
  assert.ok(sent > 5000, String(sent));
  // a 20,000-character message (the most the parse reads) fits a browser translation too
  const huge = `${FR}\n`.repeat(140).slice(0, 20_000);
  const req = (await translateForAnalysis(null, huge)).request!;
  assert.ok(validatePretranslated({ source: 'fr', pieces: req.pieces, out: req.pieces }), `${req.pieces.length} pieces`);
});

import { computeVerdict } from '../shared/phishing/verdict';
import { mail, SENDER_DONE } from './fixtures/phishing-corpus';
test('a message whose language could not be read is never cleared as likely legitimate', async () => {
  const r = await parseSubmission({ headers: mail({ from: 'support@cloud.example' }), body: FR });
  const v = computeVerdict({ parse: r, findings: r.findings, checks: [...r.checks, ...SENDER_DONE] });
  assert.notEqual(v.label, 'likely_legitimate');
  assert.ok(v.gaps.some((g) => g.critical && /French, not translated/.test(g.text)));
});

/* ------------------------------------------- in-browser fallback (Chrome / Edge built-in Translator API) */
import { validatePretranslated } from '../shared/phishing/language';
import { translateInBrowser } from '../src/lib/browserTranslate';
import { onRequestPost } from '../worker/api/phishing/parse';

test('when the server cannot translate, the parse returns the exact pieces for the browser', async () => {
  const exhausted: Translator = async () => null; // budget spent / 4006 daily allocation exceeded
  const r = await parseSubmission({ subject: 'Compte bloqué', body: FR }, { translators: srv(exhausted) });
  assert.equal(r.content.analysis.language?.status, 'unavailable');
  assert.equal(r.translationRequest?.source, 'fr');
  assert.equal(r.translationRequest?.languageName, 'French');
  assert.equal(r.translationRequest?.pieces[0], 'Compte bloqué');
  assert.equal(r.translationRequest?.pieces.slice(1).join(' ').replace(/\s+/g, ' '), FR);
  const none = await parseSubmission({ body: FR });
  assert.ok(none.translationRequest, 'also when no server translator is configured');
  assert.equal((await parseSubmission({ body: EN })).translationRequest, undefined);
});

test('a browser translation of exactly those pieces is used instead of the server translator', async () => {
  const req = (await parseSubmission({ subject: 'Compte bloqué', body: FR })).translationRequest!;
  const pre = validatePretranslated({ engine: 'browser', source: 'fr', pieces: req.pieces, out: ['Account blocked', EN] })!;
  let server = 0;
  const r = await parseSubmission({ subject: 'Compte bloqué', body: FR }, { pretranslated: pre, translators: srv(async (t) => { server++; return t; }) });
  assert.equal(server, 0);
  assert.equal(r.content.analysis.language?.status, 'translated');
  assert.equal(r.content.analysis.language?.engine, 'browser');
  assert.equal(r.translationRequest, undefined);
  assert.ok(r.findings.some((f) => f.id === 'content_credential_request'));
  assert.match(r.checks.find((c) => c.id === 'content.translate')?.result ?? '', /in the browser/);
  // server translations are labelled as such
  assert.equal((await parseSubmission({ body: FR }, { translators: srv(fake) })).content.analysis.language?.engine, 'azure');
});

test('a browser translation for different text, or malformed, is ignored', async () => {
  const wrong = validatePretranslated({ source: 'fr', pieces: ['autre chose'], out: ['something else'] })!;
  const r = await parseSubmission({ body: FR }, { pretranslated: wrong });
  assert.equal(r.content.analysis.language?.status, 'unavailable');
  assert.ok(r.translationRequest);
  for (const bad of [null, 'x', { source: 'fr', pieces: ['a'], out: [] }, { source: '<script>', pieces: ['a'], out: ['b'] }, { source: 'fr', pieces: Array(201).fill('a'), out: Array(201).fill('b') }, { source: 'fr', pieces: ['a'], out: [1] }]) {
    assert.equal(validatePretranslated(bad), null, JSON.stringify(bad)?.slice(0, 60));
  }
});

const LT = 'Jūsų paskyra buvo užblokuota. Nedelsdami patvirtinkite savo slaptažodį, kitaip jūsų paskyra rytoj bus visam laikui ištrinta. Ačiū už bendradarbiavimą.';
test('a language with no known code can still be translated by the browser, which detects it', async () => {
  const r = await parseSubmission({ body: LT });
  assert.equal(r.content.analysis.language?.status, 'unsupported');
  assert.equal(r.translationRequest?.source, null, 'the browser detects the language itself');
  const pre = validatePretranslated({ source: 'lt', pieces: r.translationRequest!.pieces, out: ['Your account has been blocked. Verify your password immediately, otherwise your account will be permanently deleted tomorrow.'] })!;
  const t = await parseSubmission({ body: LT }, { pretranslated: pre });
  assert.equal(t.content.analysis.language?.status, 'translated');
  assert.equal(t.content.analysis.language?.name, 'Lithuanian');
});

test('the parse endpoint uses browserTranslation and makes no server translation call', async () => {
  const req = (await parseSubmission({ body: FR })).translationRequest!;
  const env = { AZURE_TRANSLATOR_KEY: 'test-azure-key-not-real', AI: { run: async () => { throw new Error('Workers AI must not be called'); } } };
  const net = mockFetch([]); // records (and refuses) any outbound call
  const post = async (body: unknown) => {
    const res = await onRequestPost({ request: new Request('https://x/api/phishing/parse', { method: 'POST', body: JSON.stringify(body) }), env } as never);
    return ((await res.json()) as { data: { content: { analysis: { language?: { status: string; engine?: string } } } } }).data;
  };
  try {
    const d = await post({ body: FR, browserTranslation: { source: 'fr', pieces: req.pieces, out: [EN] } });
    assert.equal(d.content.analysis.language?.engine, 'browser');
    assert.deepEqual(net.calls, [], 'no server translation call');
  } finally { net.restore(); }
});

/** Minimal stand-in for Chrome / Edge's built-in Translator + LanguageDetector globals. */
function fakeBrowser(o: { availability: string; detect?: string; refuseCreate?: boolean }) {
  const g = globalThis as Record<string, unknown>;
  const created: string[] = [];
  g.Translator = {
    availability: async () => o.availability,
    create: async (p: { sourceLanguage: string; monitor?: (m: { addEventListener: (t: string, cb: (e: { loaded: number }) => void) => void }) => void }) => {
      if (o.refuseCreate) throw Object.assign(new Error('Requires user activation'), { name: 'NotAllowedError' });
      p.monitor?.({ addEventListener: (_t, cb) => cb({ loaded: 1 }) });
      created.push(p.sourceLanguage);
      return { translate: async (t: string) => `EN(${t.slice(0, 10)})`, destroy() {} };
    },
  };
  g.LanguageDetector = { availability: async () => 'available', create: async () => ({ detect: async () => [{ detectedLanguage: o.detect ?? 'und', confidence: 0.9 }], destroy() {} }) };
  return { created, restore: () => { delete g.Translator; delete g.LanguageDetector; } };
}

test('browser translator: translates when the pack is present, asks first when it must download', async () => {
  const req = { source: 'fr', languageName: 'French', pieces: ['un', 'deux'], partial: false };
  let b = fakeBrowser({ availability: 'available' });
  const ok = await translateInBrowser(req, { allowDownload: false });
  assert.ok(ok.ok && ok.value.out.length === 2 && ok.value.source === 'fr');
  b.restore();
  b = fakeBrowser({ availability: 'downloadable' });
  const ask = await translateInBrowser(req, { allowDownload: false });
  assert.equal(!ask.ok && ask.reason, 'needs_download');
  assert.equal(b.created.length, 0, 'no download without a click');
  let progress = 0;
  assert.equal((await translateInBrowser(req, { allowDownload: true, onProgress: (x) => { progress = x; } })).ok, true);
  assert.equal(progress, 1);
  b.restore();
  b = fakeBrowser({ availability: 'downloadable', refuseCreate: true });
  const refused = await translateInBrowser(req, { allowDownload: true });
  assert.equal(!refused.ok && refused.reason, 'needs_download');
  b.restore();
  b = fakeBrowser({ availability: 'unavailable' });
  assert.equal(((await translateInBrowser(req, { allowDownload: true })) as { reason?: string }).reason, 'unsupported_language');
  b.restore();
  assert.equal(((await translateInBrowser(req, { allowDownload: true })) as { reason?: string }).reason, 'unsupported_browser');
  b = fakeBrowser({ availability: 'available', detect: 'fi' });
  const det = await translateInBrowser({ ...req, source: null, languageName: 'fin' }, { allowDownload: false });
  assert.ok(det.ok && det.value.source === 'fi');
  b.restore();
});

test('Chinese, Japanese, Korean and Thai go in smaller pieces so translators do not cut them short', async () => {
  let longest = 0, count = 0;
  const spy: Translator = async (t) => { count = t.length; longest = Math.max(...t.map((x) => x.length)); return t; };
  const ja = 'お支払い情報を更新してください。アカウントは二十四時間以内に停止されます。'.repeat(150);
  await translateForAnalysis(null, ja, srv(spy));
  assert.ok(longest <= 150, `ja piece ${longest}`);
  await translateForAnalysis(null, `${FR} `.repeat(20), srv(spy));
  assert.ok(longest > 150 && longest <= 700, `fr piece ${longest}`);
  // the most a dense-script message can produce (20,000 characters) still fits a browser translation
  const big = 'お支払い情報を更新してください。'.repeat(1300).slice(0, 20_000);
  const req = (await translateForAnalysis(null, big)).request!;
  assert.ok(req.pieces.length > 120 && !!validatePretranslated({ source: 'ja', pieces: req.pieces, out: req.pieces }), `${req.pieces.length} pieces`);
  void count;
});


/* ------------------------------------------- Azure Translator (server), the browser as fallback */
import { azureTranslator, serverTranslators } from '../worker/_lib/translate';
import { mockFetch, jsonRes } from './helpers';

const AZ_KEY = 'test-azure-key-not-real';
/** Azure Translator v3 stand-in: records each call, answers with EN(...) per text, or with `status`. */
function azureMock(o: { status?: number; detect?: string } = {}) {
  const seen: { url: URL; headers: Headers; body: { Text: string }[] }[] = [];
  const m = mockFetch([(url, init) => {
    if (!url.hostname.endsWith('cognitive.microsofttranslator.com')) return undefined;
    const body = JSON.parse(String(init?.body)) as { Text: string }[];
    seen.push({ url, headers: new Headers(init?.headers), body });
    if (o.status) return jsonRes({ error: { code: o.status * 1000, message: 'nope' } }, o.status);
    return jsonRes(body.map((b) => ({ ...(o.detect ? { detectedLanguage: { language: o.detect, score: 1 } } : {}), translations: [{ text: b.Text.includes('identifiant Cloud') ? EN : `EN(${b.Text})`, to: 'en' }] })));
  }]);
  return { seen, restore: m.restore };
}
const quiet = async <T,>(fn: () => Promise<T>): Promise<{ v: T; lines: string[] }> => {
  const lines: string[] = [];
  const orig = console.log;
  console.log = (...a: unknown[]) => { lines.push(a.join(' ')); };
  try { return { v: await fn(), lines }; } finally { console.log = orig; }
};

test('Azure Translator: reported as not configured without a key or with a foreign endpoint; TRANSLATE_CONTENT=false turns all off', () => {
  const none = azureTranslator({} as never);
  assert.equal(none.translate, undefined);
  assert.match(none.off!, /AZURE_TRANSLATOR_KEY/);
  const evil = azureTranslator({ AZURE_TRANSLATOR_KEY: AZ_KEY, AZURE_TRANSLATOR_ENDPOINT: 'https://attacker.example' } as never);
  assert.equal(evil.translate, undefined);
  assert.equal(azureTranslator({ AZURE_TRANSLATOR_KEY: AZ_KEY, AZURE_TRANSLATOR_ENDPOINT: 'http://api.cognitive.microsofttranslator.com' } as never).translate, undefined);
  assert.ok(azureTranslator({ AZURE_TRANSLATOR_KEY: AZ_KEY, AZURE_TRANSLATOR_ENDPOINT: 'https://api-eur.cognitive.microsofttranslator.com/' } as never).translate);
  assert.deepEqual(serverTranslators({ AZURE_TRANSLATOR_KEY: AZ_KEY, TRANSLATE_CONTENT: 'false' } as never), []);
  assert.deepEqual(serverTranslators({} as never).map((t) => [t.engine, !!t.translate]), [['azure', false]]);
});

test('Azure Translator: v3 request shape, key and region headers, one batch, timing-only log', async () => {
  resetRateLimitMemory();
  const az = azureMock();
  try {
    const t = azureTranslator({ AZURE_TRANSLATOR_KEY: AZ_KEY, AZURE_TRANSLATOR_REGION: 'westeurope', AZURE_TRANSLATOR_ENDPOINT: 'https://api-eur.cognitive.microsofttranslator.com' } as never);
    const { v, lines } = await quiet(() => t.translate!(['secret un', 'secret deux'], 'fr'));
    assert.deepEqual(v, { out: ['EN(secret un)', 'EN(secret deux)'] });
    assert.equal(az.seen.length, 1);
    const { url, headers, body } = az.seen[0];
    assert.equal(url.origin + url.pathname, 'https://api-eur.cognitive.microsofttranslator.com/translate');
    assert.equal(url.searchParams.get('api-version'), '3.0');
    assert.equal(url.searchParams.get('to'), 'en');
    assert.equal(url.searchParams.get('from'), 'fr');
    assert.equal(headers.get('ocp-apim-subscription-key'), AZ_KEY);
    assert.equal(headers.get('ocp-apim-subscription-region'), 'westeurope');
    assert.deepEqual(body, [{ Text: 'secret un' }, { Text: 'secret deux' }]);
    assert.match(lines.join('\n'), /\[translate\] azure fr->en ok pieces=2 chars=\d+ ms=\d+/);
    assert.ok(!lines.join('\n').includes('secret') && !lines.join('\n').includes(AZ_KEY), 'no text or key in logs');
    // Chinese (script unknown) and Filipino: Azure detects or gets its own code
    await quiet(() => t.translate!(['你好'], 'zh'));
    assert.equal(az.seen[1].url.searchParams.get('from'), null);
    await quiet(() => t.translate!(['Kumusta'], 'tl'));
    assert.equal(az.seen[2].url.searchParams.get('from'), 'fil');
  } finally { az.restore(); }
});

test('Azure translates, and Cloudflare Workers AI is never called even when the AI binding exists', async () => {
  resetRateLimitMemory();
  const az = azureMock();
  let ai = 0;
  try {
    const env = { AZURE_TRANSLATOR_KEY: AZ_KEY, AI: { run: async () => { ai++; return { translated_text: 'x' }; } } };
    const { v: r } = await quiet(() => parseSubmission({ subject: 'Compte bloqué', body: FR }, { translators: serverTranslators(env as never) }));
    assert.equal(ai, 0);
    assert.deepEqual(serverTranslators(env as never).map((t) => t.engine), ['azure']);
    assert.equal(r.content.analysis.language?.engine, 'azure');
    assert.ok(r.findings.some((f) => f.id === 'content_credential_request'));
    assert.match(r.checks.find((c) => c.id === 'content.translate')?.result ?? '', /by Azure Translator/);
    assert.equal(r.translationRequest, undefined);
    assert.ok(!JSON.stringify(r).includes(AZ_KEY), 'the key never reaches the response');
  } finally { az.restore(); }
});

test('Azure refused (HTTP 403) -> not translated, the failure is visible, and the browser gets the pieces', async () => {
  resetRateLimitMemory();
  const az = azureMock({ status: 403 });
  let ai = 0;
  try {
    const env = { AZURE_TRANSLATOR_KEY: AZ_KEY, AI: { run: async () => { ai++; return { translated_text: EN }; } } };
    const { v: r } = await quiet(() => parseSubmission({ subject: 'Compte bloqué', body: FR }, { translators: serverTranslators(env as never) }));
    assert.equal(ai, 0, 'no fallback to Workers AI');
    assert.equal(r.content.analysis.language?.status, 'unavailable');
    assert.equal(r.checks.find((c) => c.id === 'content.translate')?.status, 'skipped');
    const att = r.content.analysis.language?.attempts ?? [];
    assert.deepEqual(att.map((a) => [a.engine, a.outcome]), [['azure', 'failed']]);
    assert.match(att[0].detail, /HTTP 403, code 403000/);
    assert.match(r.content.analysis.language?.detail ?? '', /Azure Translator: refused the request/);
    assert.ok(r.translationRequest);
    assert.ok(r.findings.some((f) => f.id === 'content_language_not_analysed'));
    assert.ok(!JSON.stringify(r).includes(AZ_KEY));
  } finally { az.restore(); }
  // a rejected key reads as such
  resetRateLimitMemory();
  const az401 = azureMock({ status: 401 });
  try {
    const { v: r } = await quiet(() => parseSubmission({ body: FR }, { translators: serverTranslators({ AZURE_TRANSLATOR_KEY: AZ_KEY } as never) }));
    assert.match(r.content.analysis.language?.detail ?? '', /Azure Translator: rejected the key \(HTTP 401/);
  } finally { az401.restore(); }
  // nothing configured: shown as not configured, never a clean result
  const r2 = await parseSubmission({ body: FR }, { translators: serverTranslators({} as never) });
  assert.equal(r2.content.analysis.language?.status, 'unavailable');
  assert.match(r2.content.analysis.language?.detail ?? '', /Azure Translator: not configured/);
  assert.ok(r2.translationRequest);
});

test('Azure: no daily cap by default; an optional AZURETRANSLATOR_DAILY cap leaves the rest untranslated for the browser', async () => {
  resetRateLimitMemory();
  const az = azureMock();
  try {
    const env = { AZURE_TRANSLATOR_KEY: AZ_KEY, AZURETRANSLATOR_DAILY: '100' };
    const { v: r } = await quiet(() => parseSubmission({ body: FR }, { translators: serverTranslators(env as never) }));
    assert.equal(az.seen.length, 0);
    assert.equal(r.content.analysis.language?.status, 'unavailable');
    assert.match(r.content.analysis.language?.attempts?.[0].detail ?? '', /Daily characters budget reached/);
    assert.ok(r.translationRequest);
  } finally { az.restore(); }
  // no cap of the tool's own by default: Azure's monthly allowance is the only limit
  resetRateLimitMemory();
  const az2 = azureMock();
  try {
    const t = azureTranslator({ AZURE_TRANSLATOR_KEY: AZ_KEY } as never);
    const piece = 'x'.repeat(20_000);
    for (let i = 0; i < 10; i++) assert.ok(!('error' in ((await quiet(() => t.translate!([piece], 'fr'))).v as object)));
    assert.equal(az2.seen.length, 10, '200,000 characters in a day all go to Azure');
  } finally { az2.restore(); }
});

test('a language with no known code is translated by Azure, which detects it', async () => {
  resetRateLimitMemory();
  assert.equal((await parseSubmission({ body: LT })).content.analysis.language?.status, 'unsupported');
  const az = azureMock({ detect: 'lt' });
  try {
    const { v: r } = await quiet(() => parseSubmission({ body: LT }, { translators: serverTranslators({ AZURE_TRANSLATOR_KEY: AZ_KEY } as never) }));
    assert.equal(az.seen[0].url.searchParams.get('from'), null, 'Azure detects the language');
    assert.equal(r.content.analysis.language?.status, 'translated');
    assert.equal(r.content.analysis.language?.name, 'Lithuanian');
    assert.deepEqual(r.content.analysis.language?.attempts?.map((a) => [a.engine, a.outcome]), [['azure', 'translated']]);
    assert.equal(r.content.analysis.language?.engine, 'azure');
  } finally { az.restore(); }
});

test('the parse endpoint translates with Azure and never with the AI binding', async () => {
  resetRateLimitMemory();
  const az = azureMock();
  let ai = 0;
  try {
    const env = { AZURE_TRANSLATOR_KEY: AZ_KEY, AI: { run: async () => { ai++; return { translated_text: 'x' }; } } };
    const { v: res } = await quiet(() => onRequestPost({ request: new Request('https://x/api/phishing/parse', { method: 'POST', body: JSON.stringify({ body: FR }) }), env } as never) as Promise<Response>);
    const d = ((await res.json()) as { data: { content: { analysis: { language?: { engine?: string } } } } }).data;
    assert.equal(d.content.analysis.language?.engine, 'azure');
    assert.equal(az.seen.length, 1);
    assert.equal(ai, 0);
  } finally { az.restore(); }
});
