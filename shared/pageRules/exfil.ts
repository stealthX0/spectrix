/**
 * Exfiltration endpoints on the page (pure): every chat bot, webhook or form back-end the page contacted (a recorded
 * request) or names in its forms, links, buttons and script code. Secrets in those URLs (Telegram bot tokens, Discord
 * and Slack webhook secrets) are redacted before they reach any evidence line.
 */
import { CHAT_KINDS, EXFIL_ENDPOINTS, TELEGRAM_TOKEN, redactExfil, type ExfilKind } from './catalogue/exfil';
import { hostInList, pageOf, safeUrl, scriptLabel, type PageContext } from './core';

export interface ExfilHit {
  kind: ExfilKind;
  label: string;
  /** Where it was seen: "POST request (xhr)", "form action", "link or button", "inline script 2" … */
  where: string;
  /** The URL with secrets redacted. */
  url: string;
  /** The browser contacted it while loading (a recorded request), not only named in code. */
  observed: boolean;
  /** Index into ctx.scripts when it was named in a script. */
  script?: number;
}

const URL_IN_TEXT = /https?:\/\/[a-z0-9.-]{3,253}(?::\d{2,5})?\/[^\s'"`<>\\)]{0,300}/gi;
const MAX_HITS = 20;

export function matchExfil(url: string): { kind: ExfilKind; label: string } | null {
  const u = safeUrl(url);
  if (!u) return null;
  const e = EXFIL_ENDPOINTS.find((x) => hostInList(u.hostname, [x.host]) && (!x.path || x.path.test(u.pathname)));
  return e ? { kind: e.kind, label: e.label } : null;
}

export const isChat = (h: ExfilHit): boolean => CHAT_KINDS.includes(h.kind);

/** Every exfiltration endpoint the page contacted (observed) or names in code, forms or links (named). */
export function exfilHits(ctx: PageContext): ExfilHit[] {
  const out: ExfilHit[] = [];
  const add = (url: string, where: string, observed: boolean, script?: number) => {
    const m = matchExfil(url);
    if (!m || out.length >= MAX_HITS) return;
    const clean = redactExfil(url).slice(0, 300);
    if (out.some((h) => h.url === clean && h.where === where)) return;
    out.push({ ...m, url: clean, where, observed, ...(script === undefined ? {} : { script }) });
  };
  for (const r of ctx.capture.requests) add(r.url, `${r.method} request (${r.type})`, true);
  for (const f of ctx.capture.forms) if (f.actionUrl) add(f.actionUrl, 'form action', false);
  for (const a of pageOf(ctx).actions) if (a.target) add(a.target, 'link or button', false);
  ctx.scripts.forEach((s, i) => {
    const where = scriptLabel(s, i);
    for (const m of s.text.matchAll(URL_IN_TEXT)) { if (out.length >= MAX_HITS) break; add(m[0], where, false, i); }
    // A kit that builds the URL by concatenation ('https://api.telegram.org/bot' + token + '/sendMessage').
    const token = /api\.telegram\.org/.test(s.text) ? TELEGRAM_TOKEN.exec(s.text) : null;
    if (token && !out.some((h) => h.kind === 'telegram' && h.script === i) && out.length < MAX_HITS) {
      out.push({ kind: 'telegram', label: 'Telegram Bot API (URL built in script)', where, url: `https://api.telegram.org/bot${token[1]}:[token removed]/`, observed: false, script: i });
    }
  });
  return out;
}
