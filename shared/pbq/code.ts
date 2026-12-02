/**
 * PBQ codes. Grammar:
 *   single: <templateId>@<version>/<seed>/<level>        e.g. siem-bruteforce@1/123456/2
 *   mixed:  <a>@<v>+<b>@<v>[+<c>@<v>]/<seed>/<level>
 * templateId: [a-z][a-z0-9-]{1,39}; version: 1..999; seed: unsigned 32-bit integer; level: 1..3.
 */
import { isSeed } from './rng';
import type { Level } from './types';

export interface CodeParts { templates: { id: string; version: number }[]; seed: number; level: Level }

const ID_RE = /^[a-z][a-z0-9-]{1,39}$/;
const MAX_CODE = 200;

export function serialize(c: CodeParts): string {
  return `${c.templates.map((t) => `${t.id}@${t.version}`).join('+')}/${c.seed >>> 0}/${c.level}`;
}

export type ParseResult = { ok: true; code: CodeParts } | { ok: false; error: string };

export function parseCode(input: unknown): ParseResult {
  if (typeof input !== 'string') return { ok: false, error: 'A code must be text.' };
  const s = input.trim();
  if (!s) return { ok: false, error: 'Enter a code.' };
  if (s.length > MAX_CODE) return { ok: false, error: 'That code is too long.' };
  const parts = s.split('/');
  if (parts.length !== 3) return { ok: false, error: 'A code looks like template@1/12345/2.' };
  const [tpl, seedStr, levelStr] = parts;
  if (!/^\d{1,10}$/.test(seedStr)) return { ok: false, error: 'The seed must be a whole number.' };
  const seed = Number(seedStr);
  if (!isSeed(seed)) return { ok: false, error: 'The seed must be between 0 and 4294967295.' };
  if (!/^[123]$/.test(levelStr)) return { ok: false, error: 'The level must be 1, 2 or 3.' };
  const segs = tpl.split('+');
  if (segs.length < 1 || segs.length > 3) return { ok: false, error: 'A code names one to three templates.' };
  const templates: CodeParts['templates'] = [];
  for (const seg of segs) {
    const m = /^([^@]+)@(\d{1,3})$/.exec(seg);
    if (!m || !ID_RE.test(m[1])) return { ok: false, error: `"${seg.slice(0, 40)}" is not a template reference.` };
    const version = Number(m[2]);
    if (version < 1) return { ok: false, error: 'Template versions start at 1.' };
    if (templates.some((t) => t.id === m[1])) return { ok: false, error: 'A template appears twice.' };
    templates.push({ id: m[1], version });
  }
  return { ok: true, code: { templates, seed, level: Number(levelStr) as Level } };
}
