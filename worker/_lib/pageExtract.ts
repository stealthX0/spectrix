/**
 * The extraction script the capture sends to BrowserQL's `evaluate` mutation. It runs INSIDE the remote browser, in the
 * page under investigation (never in the Worker or the analyst's browser), and returns one JSON string of structure:
 * title, meta, forms (types, names, placeholders and labels only, never values), scripts, iframes, link hosts, resource
 * URLs, favicon hash, visible text, and the page-content block (headings, link and button text with their targets,
 * labels, noscript text, image alt/title/src as text, Microsoft sign-in element names) and a behaviour block (overlays,
 * drawn address bars, full screen, history length, challenge widgets, blob downloads, whether an e-mail address in the
 * URL is pre-filled or shown: booleans and counts, never the address or a field value). Every list and string is capped
 * in the page too. Nothing new is fetched for the page-content block: image sources are read as strings, never loaded.
 *
 * The page can tamper with anything this script calls (it shares the page's JavaScript world), so its output is
 * untrusted and shared/pageCapture.ts re-validates all of it. Fetches made here (external scripts, favicon) are made by
 * the remote browser with `cache: 'force-cache'`, so they normally come from the cache it filled while loading the page;
 * a URL that was not cached is requested again from Browserless's network. To keep page-chosen URLs from steering those
 * extra requests: at most 50 script URLs, never a host that is an IP literal or a local name (localhost, *.local,
 * *.internal, *.localhost), and the favicon only when the page actually requested it (it appears in resource timing).
 */
export const EXTRACT_SCRIPT = String.raw`
const L = { text: 32000, headings: 40, actions: 150, labels: 80, images: 60, quoted: 40, kit: ['loginfmt', 'passwd', 'i0116', 'i0118', 'idSIButton9', 'idBtn_Back', 'flowToken', 'canary', 'hpgrequestid', 'i0281', 'idA_PWD_ForgotPassword'], script: 262144, scriptsTotal: 786432, scripts: 50, forms: 20, inputs: 40, iframes: 30, meta: 40, linkHosts: 200, resources: 1000, favicon: 524288 };
const out = { truncated: false };
const cut = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
const at = (el, n, max = 2048) => cut(el.getAttribute(n) || '', max);
const abs = (v) => { try { return v ? new URL(v, document.baseURI).href : ''; } catch (e) { return ''; } };
const hex = async (buf) => { const d = await crypto.subtle.digest('SHA-256', buf); return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join(''); };
const limited = async (res, max) => {
  const reader = res.body && res.body.getReader();
  if (!reader) return null;
  const parts = []; let total = 0;
  for (;;) { const r = await reader.read(); if (r.done) break; total += r.value.byteLength; if (total > max) { try { await reader.cancel(); } catch (e) {} return null; } parts.push(r.value); }
  const all = new Uint8Array(total); let o = 0; for (const p of parts) { all.set(p, o); o += p.byteLength; }
  return all;
};
const fetchable = (url) => {
  try {
    const u = new URL(url);
    if (!/^https?:$/.test(u.protocol)) return false;
    const h = u.hostname.toLowerCase().replace(/\.$/, '');
    if (h.startsWith('[') || /^\d+(\.\d+){0,3}$/.test(h) || /^0x[0-9a-f]+$/.test(h)) return false;
    return !(h === 'localhost' || /\.(local|internal|localhost)$/.test(h) || !h.includes('.'));
  } catch (e) { return false; }
};
const labelOf = (i) => { try { const l = i.labels && i.labels[0]; return cut((l ? l.innerText || l.textContent : '') || at(i, 'aria-label', 120), 120); } catch (e) { return ''; } };
const input = (i) => ({ tag: i.tagName.toLowerCase(), type: at(i, 'type', 30).toLowerCase(), name: at(i, 'name', 80) || at(i, 'id', 80), autocomplete: at(i, 'autocomplete', 40), placeholder: at(i, 'placeholder', 80), label: labelOf(i) });
const visible = (el) => { try { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) >= 0.05; } catch (e) { return true; } };
const textOf = (el, n) => cut(((el.innerText || el.textContent || '') + '').replace(/\s+/g, ' ').trim() || at(el, 'aria-label', n) || at(el, 'value', n) || at(el, 'title', n), n);
const dataUrl = (el) => { try { for (const a of Array.from(el.attributes || [])) { if (/^data-/.test(a.name) && /^(https?:)?\/\//i.test(a.value || '')) return cut(a.value, 2048); } } catch (e) {} return ''; };

out.url = String(location.href).slice(0, 4096);
out.title = cut(document.title || '', 300);
out.lang = at(document.documentElement, 'lang', 20);
const metas = Array.from(document.querySelectorAll('meta'));
if (metas.length > L.meta) out.truncated = true;
out.meta = metas.slice(0, L.meta).map((m) => ({ name: (m.getAttribute('name') || m.getAttribute('property') || m.getAttribute('http-equiv') || '').slice(0, 80), content: at(m, 'content', 500) })).filter((m) => m.name);
const canon = document.querySelector('link[rel~="canonical"]');
out.canonical = canon ? abs(canon.getAttribute('href')) : '';

try { out.text = cut(document.body ? document.body.innerText : '', L.text); } catch (e) { out.text = ''; }

const forms = Array.from(document.forms);
if (forms.length > L.forms) out.truncated = true;
out.forms = forms.slice(0, L.forms).map((f) => ({
  action: f.hasAttribute('action') ? at(f, 'action') : '',
  method: at(f, 'method', 10),
  inputs: Array.from(f.querySelectorAll('input,select,textarea')).slice(0, L.inputs + 1).map(input),
}));
out.orphanInputs = Array.from(document.querySelectorAll('input,select,textarea')).filter((i) => !i.form).slice(0, L.inputs).map(input);

const scripts = Array.from(document.scripts);
if (scripts.length > L.scripts) out.truncated = true;
let scriptBytes = 0;
out.scripts = [];
for (const s of scripts.slice(0, L.scripts)) {
  const src = s.getAttribute('src');
  if (!src) {
    const t = s.textContent || '';
    const room = Math.max(0, L.scriptsTotal - scriptBytes);
    const text = t.slice(0, Math.min(L.script, room));
    scriptBytes += text.length;
    out.scripts.push({ inline: true, bytes: t.length, text: room > 0 ? text : null });
    continue;
  }
  const url = abs(src);
  const entry = { inline: false, src: url, bytes: null, text: null };
  if (fetchable(url) && scriptBytes < L.scriptsTotal) {
    try {
      const res = await fetch(url, { cache: 'force-cache', credentials: 'omit' });
      const bytes = res.ok ? await limited(res, L.script) : null;
      if (bytes) { entry.bytes = bytes.byteLength; entry.text = new TextDecoder().decode(bytes); scriptBytes += bytes.byteLength; }
    } catch (e) { /* cross-origin without CORS: the source is not readable from the page */ }
  }
  out.scripts.push(entry);
}

out.page = {};
try {
  const hs = Array.from(document.querySelectorAll('h1,h2,h3,[role="heading"]'));
  if (hs.length > L.headings) out.truncated = true;
  out.page.headings = hs.slice(0, L.headings).map((h) => textOf(h, 200)).filter(Boolean);
} catch (e) { out.page.headings = []; }
try {
  const els = Array.from(document.querySelectorAll('a[href],button,input[type="submit"],input[type="button"],[role="button"],[onclick],[data-href],[data-url],[data-link]'));
  if (els.length > L.actions) out.truncated = true;
  out.page.actions = els.slice(0, L.actions).map((el) => {
    const tag = (el.tagName || '').toLowerCase();
    const oc = at(el, 'onclick', 600);
    return { k: tag === 'a' ? 'link' : (tag === 'button' || tag === 'input' || at(el, 'role', 20) === 'button') ? 'button' : oc ? 'onclick' : 'data', t: textOf(el, 160), h: tag === 'a' ? at(el, 'href') : '', oc, d: dataUrl(el), v: visible(el) };
  });
} catch (e) { out.page.actions = []; }
try {
  const ls = Array.from(document.querySelectorAll('label'));
  if (ls.length > L.labels) out.truncated = true;
  out.page.labels = ls.slice(0, L.labels).map((l) => textOf(l, 120)).filter(Boolean);
} catch (e) { out.page.labels = []; }
try { out.page.noscript = cut(Array.from(document.querySelectorAll('noscript')).map((n) => n.textContent || '').join(' ').replace(/\s+/g, ' '), 2000); } catch (e) { out.page.noscript = ''; }
try {
  const imgs = Array.from(document.querySelectorAll('img,svg[aria-label],[role="img"]'));
  if (imgs.length > L.images) out.truncated = true;
  out.page.images = imgs.slice(0, L.images).map((i) => {
    let w = null; let h = null;
    try { const r = i.getBoundingClientRect(); w = Math.round(r.width); h = Math.round(r.height); } catch (e) {}
    // The source is read as text only (file name and host); the image is never fetched again.
    return { alt: at(i, 'alt', 200) || at(i, 'aria-label', 200), title: at(i, 'title', 200), src: (i.tagName || '').toLowerCase() === 'img' ? at(i, 'src', 4096) : '', w, h };
  });
} catch (e) { out.page.images = []; }
try {
  // Text the page shows as code, preformatted output or a quotation (documentation, tutorials, training pages quote
  // device codes and lure wording this way). Used only to keep such text out of the conclusive tier
  // (shared/pageConclusive.ts); the token pattern must match DEVICE_USER_CODE there.
  const qs = Array.from(document.querySelectorAll('pre,code,blockquote,q,kbd,samp,tt')).filter(visible);
  if (qs.length > L.quoted) out.truncated = true;
  const texts = qs.slice(0, L.quoted).map((el) => ((el.innerText || el.textContent || '') + ''));
  out.page.quoted = texts.map((t) => cut(t.replace(/\s+/g, ' ').trim(), 300)).filter(Boolean);
  const toks = new Set();
  for (const t of texts) { for (const m of t.slice(0, 20000).match(/[A-Z0-9]{9}/g) || []) { if (toks.size >= 60) break; toks.add(m); } }
  out.page.quotedCodes = Array.from(toks);
} catch (e) { out.page.quoted = []; out.page.quotedCodes = []; }
try { out.page.kit = L.kit.filter((n) => { try { return !!(document.querySelector('#' + n) || document.querySelector('[name="' + n + '"]')); } catch (e) { return false; } }); } catch (e) { out.page.kit = []; }

const frames = Array.from(document.querySelectorAll('iframe,frame'));
if (frames.length > L.iframes) out.truncated = true;
out.iframes = frames.slice(0, L.iframes).map((f) => {
  let hidden = false; let w = null; let h = null;
  try {
    const r = f.getBoundingClientRect(); const cs = getComputedStyle(f);
    w = Math.round(r.width); h = Math.round(r.height);
    hidden = cs.display === 'none' || cs.visibility === 'hidden' || Number(cs.opacity) < 0.05 || r.right < 0 || r.bottom < 0;
  } catch (e) {}
  return { src: abs(f.getAttribute('src')), w, h, hidden, sandbox: f.hasAttribute('sandbox') };
});

const anchors = Array.from(document.querySelectorAll('a[href]'));
const hosts = new Set();
for (const a of anchors) { if (hosts.size >= L.linkHosts) { out.truncated = true; break; } try { const u = new URL(a.getAttribute('href'), document.baseURI); if (/^https?:$/.test(u.protocol)) hosts.add(u.hostname); } catch (e) {} }
out.links = { total: anchors.length, hosts: Array.from(hosts) };

try {
  const entries = performance.getEntriesByType('resource');
  if (entries.length > L.resources) out.truncated = true;
  out.resources = entries.slice(0, L.resources).map((e) => ({ u: String(e.name).slice(0, 2048), t: e.initiatorType }));
} catch (e) { out.resources = []; }

try {
  const icon = document.querySelector('link[rel~="icon"], link[rel="shortcut icon"], link[rel~="apple-touch-icon"]');
  const url = abs(icon ? icon.getAttribute('href') : '/favicon.ico');
  out.favicon = { url };
  // Only an icon the page already loaded (so the fetch is a cache hit); otherwise its URL is reported unhashed.
  const loaded = (out.resources || []).some((r) => r.u === url);
  if (loaded && fetchable(url)) {
    const res = await fetch(url, { cache: 'force-cache', credentials: 'omit' });
    const bytes = res.ok ? await limited(res, L.favicon) : null;
    if (bytes && bytes.byteLength) Object.assign(out.favicon, { sha256: await hex(bytes), bytes: bytes.byteLength, type: (res.headers.get('content-type') || '').slice(0, 80) });
  }
} catch (e) {}

// Behaviour block (shared/pageCapture.ts behaviourOf): booleans, counts and short page-drawn strings only. Field
// values and the e-mail address are compared here, inside the page, and never leave it. Its own try: a slow or odd
// page loses only this block. At most 3,000 elements get a computed style.
out.behaviour = {};
try {
  const b = out.behaviour;
  const vw = (typeof innerWidth === 'number' && innerWidth) || 1280, vh = (typeof innerHeight === 'number' && innerHeight) || 800;
  const urlLike = /^\s*(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[\/?#]\S*)?\s*$/i;
  const boxed = (el) => { // an ancestor drawn as a floating window that holds a sign-in form or a frame
    for (let a = el.parentElement, i = 0; a && i < 8; a = a.parentElement, i++) {
      const p = getComputedStyle(a).position;
      if ((p === 'fixed' || p === 'absolute') && a.querySelector('input[type="password"], input[type="email"], iframe, form')) return true;
    }
    return false;
  };
  let overlays = 0; const bars = [];
  for (const el of Array.from(document.querySelectorAll('body *')).slice(0, 3000)) {
    const cs = getComputedStyle(el);
    if (cs.position === 'fixed') {
      const r = el.getBoundingClientRect();
      if (r.width >= vw * 0.9 && r.height >= vh * 0.9 && Number(cs.zIndex) >= 1000 && visible(el)) overlays++;
    }
    // Browser-in-the-browser: a leaf element whose own text is a bare URL, drawn inside a floating window.
    if (bars.length < 5 && el.children && el.children.length === 0 && !/^(a|input|textarea|code|pre|kbd|samp|script|style)$/i.test(el.tagName || '')) {
      const t = (el.textContent || '').trim();
      if (t.length >= 8 && t.length <= 200 && urlLike.test(t) && visible(el)) bars.push({ text: cut(t, 200), windowLike: boxed(el) });
    }
  }
  b.overlays = overlays; b.urlBars = bars;
  b.fullscreen = !!document.fullscreenElement;
  b.historyLength = typeof history !== 'undefined' ? history.length : null;
  b.contextMenuBlocked = typeof document.oncontextmenu === 'function' || !!(document.body && document.body.getAttribute && document.body.getAttribute('oncontextmenu'));
  const CAPTCHA = ['iframe[src*="challenges.cloudflare.com"]', '.cf-turnstile', 'iframe[src*="hcaptcha.com"]', '.h-captcha', 'iframe[src*="/recaptcha/"]', '.g-recaptcha'];
  b.captcha = CAPTCHA.filter((s) => { try { return !!document.querySelector(s); } catch (e) { return false; } });
  b.blobDownloads = document.querySelectorAll('a[download][href^="blob:"], a[href^="data:application/"]').length;
  b.htmlChars = ((document.documentElement && document.documentElement.outerHTML) || '').length;
  // The visitor's e-mail address carried in the URL (fragment or query, plain or base64), and whether the page uses it.
  const dec = (s) => { try { return decodeURIComponent(s); } catch (e) { return s; } };
  const loc = dec(String(location.hash || '') + ' ' + String(location.search || ''));
  const EMAIL = /[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+/g;
  const emails = new Set(loc.match(EMAIL) || []);
  for (const tok of (loc.match(/[A-Za-z0-9+\/=_-]{16,200}/g) || []).slice(0, 10)) {
    try { for (const m of atob(tok.replace(/-/g, '+').replace(/_/g, '/')).match(EMAIL) || []) emails.add(m); } catch (e) {}
  }
  const lower = new Set(Array.from(emails, (e) => e.toLowerCase()));
  const shown = (document.body ? (document.body.innerText || '') : '').toLowerCase();
  b.emailInUrl = lower.size > 0;
  b.emailPrefilled = lower.size > 0 && Array.from(document.querySelectorAll('input')).some((i) => lower.has(String(i.value || '').trim().toLowerCase()));
  b.emailShown = Array.from(lower).some((e) => shown.includes(e));
} catch (e) { out.behaviour = out.behaviour || {}; }

return JSON.stringify(out);
`;
