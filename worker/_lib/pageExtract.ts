/**
 * The extraction script the capture sends to BrowserQL's `evaluate` mutation. It runs INSIDE the remote browser, in the
 * page under investigation (never in the Worker or the analyst's browser), and returns one JSON string of structure:
 * title, meta, forms (types and names only, never values), scripts, iframes, link hosts, resource URLs, favicon hash,
 * DOM hash, visible text. Every list and string is capped in the page too.
 *
 * The page can tamper with anything this script calls (it shares the page's JavaScript world), so its output is
 * untrusted and shared/pageCapture.ts re-validates all of it. Fetches made here (external scripts, favicon) are made by
 * the remote browser with `cache: 'force-cache'`, so they normally come from the cache it filled while loading the page;
 * a URL that was not cached is requested again from Browserless's network. To keep page-chosen URLs from steering those
 * extra requests: at most 50 script URLs, never a host that is an IP literal or a local name (localhost, *.local,
 * *.internal, *.localhost), and the favicon only when the page actually requested it (it appears in resource timing).
 */
export const EXTRACT_SCRIPT = String.raw`
const L = { text: 20000, script: 262144, scriptsTotal: 786432, scripts: 50, forms: 20, inputs: 40, iframes: 30, meta: 40, linkHosts: 200, resources: 1000, favicon: 524288 };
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
const input = (i) => ({ tag: i.tagName.toLowerCase(), type: at(i, 'type', 30).toLowerCase(), name: at(i, 'name', 80) || at(i, 'id', 80), autocomplete: at(i, 'autocomplete', 40), placeholder: at(i, 'placeholder', 80) });

out.url = String(location.href).slice(0, 4096);
out.title = cut(document.title || '', 300);
out.lang = at(document.documentElement, 'lang', 20);
const metas = Array.from(document.querySelectorAll('meta'));
if (metas.length > L.meta) out.truncated = true;
out.meta = metas.slice(0, L.meta).map((m) => ({ name: (m.getAttribute('name') || m.getAttribute('property') || m.getAttribute('http-equiv') || '').slice(0, 80), content: at(m, 'content', 500) })).filter((m) => m.name);
const canon = document.querySelector('link[rel~="canonical"]');
out.canonical = canon ? abs(canon.getAttribute('href')) : '';

try { const html = document.documentElement ? document.documentElement.outerHTML : ''; out.domBytes = html.length; out.domSha256 = await hex(new TextEncoder().encode(html)); } catch (e) {}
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

return JSON.stringify(out);
`;
