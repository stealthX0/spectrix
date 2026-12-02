/** Small capped lists and settings: recent fingerprints, reported questions, self-check failures, settings. */
import { isLevel } from './difficulty';
import { parseCode } from './code';
import { isMode } from './params';
import { PBQ_KEYS } from './storeKeys';
import { isObj, updateSlot, type KV, type Slot } from './storage';
import type { Level, Mode } from './types';

export const RECENT_CAP = 30;
export const FLAGS_CAP = 100;
export const SELFCHECK_CAP = 50;
export const NOTE_MAX = 500;

const strList = (x: unknown, max: number): string[] | null => (Array.isArray(x) ? x.filter((s): s is string => typeof s === 'string' && s.length <= 200).slice(0, max) : null);

export interface RecentEntry { templateId: string; parts: string[] }
export const RECENT: Slot<RecentEntry[]> = {
  key: PBQ_KEYS.recent, version: 1, empty: () => [],
  validate: (x) => (Array.isArray(x) ? x.flatMap((e) => (isObj(e) && typeof e.templateId === 'string' && strList(e.parts, 20) ? [{ templateId: e.templateId, parts: strList(e.parts, 20) as string[] }] : [])).slice(-RECENT_CAP) : null),
};
/** A fingerprint collides when it shares most of its host/range/scenario parts with a recent entry. */
export function fingerprintCollides(recent: readonly RecentEntry[], fp: readonly string[]): boolean {
  return recent.some((r) => fp.filter((p) => r.parts.includes(p)).length >= Math.max(2, Math.ceil(fp.length / 2)));
}
export const pushRecent = (kv: KV, e: RecentEntry) => updateSlot(kv, RECENT, (l) => [...l, e].slice(-RECENT_CAP));

/** "bad-question": unclear, unfair or broken task; "inaccuracy": a technical or factual error in the content. */
export type FlagCategory = 'bad-question' | 'inaccuracy';
export const FLAG_CATEGORIES: readonly FlagCategory[] = ['bad-question', 'inaccuracy'];
export const FLAG_CATEGORY_LABEL: Record<FlagCategory, string> = { 'bad-question': 'Bad question', inaccuracy: 'Inaccuracy' };
export interface FlagReport {
  id: string; at: number; code: string; taskId: string; taskText: string; answer: string; key: string; note: string;
  /** Older reports (before categories) read as "bad-question". */
  category: FlagCategory;
  /** Content version: template ids and versions, e.g. "siem-auth v4". */
  content: string;
}
/** "siem-auth v4 + win-ps v3" from a PBQ code. */
export function contentVersion(code: string): string {
  const parsed = parseCode(code);
  return parsed.ok ? parsed.code.templates.map((t) => `${t.id} v${t.version}`).join(' + ') : '';
}
export const FLAGS: Slot<FlagReport[]> = {
  key: PBQ_KEYS.flags, version: 1, empty: () => [],
  validate: (x) => (Array.isArray(x) ? x.flatMap((f) => {
    if (!isObj(f)) return [];
    const s = (k: string, max: number) => (typeof f[k] === 'string' ? (f[k] as string).slice(0, max) : '');
    if (typeof f.at !== 'number' || !s('code', 200) || !s('taskId', 40)) return [];
    const category: FlagCategory = f.category === 'inaccuracy' ? 'inaccuracy' : 'bad-question';
    return [{ id: s('id', 64), at: f.at, code: s('code', 200), taskId: s('taskId', 40), taskText: s('taskText', 2000), answer: s('answer', 1000), key: s('key', 1000), note: s('note', NOTE_MAX), category, content: s('content', 200) || contentVersion(s('code', 200)) }];
  }).slice(-FLAGS_CAP) : null),
};
export const addFlag = (kv: KV, f: FlagReport) => updateSlot(kv, FLAGS, (l) => [...l.filter((x) => x.id !== f.id), { ...f, note: f.note.slice(0, NOTE_MAX) }].slice(-FLAGS_CAP));

export interface SelfcheckFailure { at: number; code: string; reason: string }
export const SELFCHECK: Slot<SelfcheckFailure[]> = {
  key: PBQ_KEYS.selfcheck, version: 1, empty: () => [],
  validate: (x) => (Array.isArray(x) ? x.flatMap((f) => (isObj(f) && typeof f.at === 'number' && typeof f.code === 'string' && typeof f.reason === 'string' ? [{ at: f.at, code: f.code.slice(0, 200), reason: f.reason.slice(0, 500) }] : [])).slice(-SELFCHECK_CAP) : null),
};
export const addSelfcheck = (kv: KV, f: SelfcheckFailure) => updateSlot(kv, SELFCHECK, (l) => [...l, f].slice(-SELFCHECK_CAP));

export interface Settings { fontStep: number; wrap: boolean; lineNumbers: boolean; shortcuts: boolean; mode: Mode; level: Level; coachSeen: boolean; introSeen: boolean }
export const DEFAULT_SETTINGS: Settings = { fontStep: 2, wrap: false, lineNumbers: true, shortcuts: true, mode: 'practice', level: 2, coachSeen: false, introSeen: false };
export const FONT_STEPS = 5;
export const SETTINGS: Slot<Settings> = {
  key: PBQ_KEYS.settings, version: 1, empty: () => ({ ...DEFAULT_SETTINGS }),
  validate: (x) => {
    if (!isObj(x)) return null;
    const d = DEFAULT_SETTINGS;
    const b = (k: keyof Settings) => (typeof x[k] === 'boolean' ? (x[k] as boolean) : (d[k] as boolean));
    return {
      fontStep: typeof x.fontStep === 'number' && Number.isInteger(x.fontStep) && x.fontStep >= 0 && x.fontStep < FONT_STEPS ? x.fontStep : d.fontStep,
      wrap: b('wrap'), lineNumbers: b('lineNumbers'), shortcuts: b('shortcuts'), coachSeen: b('coachSeen'), introSeen: b('introSeen'),
      mode: isMode(x.mode) ? x.mode : d.mode, level: isLevel(x.level) ? x.level : d.level,
    };
  },
};
