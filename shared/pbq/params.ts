/** Validation of untrusted URL query params (topic, mode, level, code). Invalid values are dropped and reported. */
import { parseCode, type CodeParts } from './code';
import { isTopic } from './topics';
import type { Level, Mode, TopicId } from './types';

export const MODES: readonly Mode[] = ['practice', 'exam', 'mock'];
export const isMode = (s: unknown): s is Mode => typeof s === 'string' && (MODES as readonly string[]).includes(s);

export interface PbqParams { topic?: TopicId | 'mixed'; mode?: Mode; level?: Level; code?: CodeParts; rejected: string[] }

export function readParams(get: (name: string) => string | null): PbqParams {
  const out: PbqParams = { rejected: [] };
  const topic = get('topic');
  if (topic !== null) { if (topic === 'mixed' || isTopic(topic)) out.topic = topic; else out.rejected.push('topic'); }
  const mode = get('mode');
  if (mode !== null) { if (isMode(mode)) out.mode = mode; else out.rejected.push('mode'); }
  const level = get('level') ?? get('difficulty');
  if (level !== null) { if (/^[123]$/.test(level)) out.level = Number(level) as Level; else out.rejected.push('level'); }
  const code = get('code');
  if (code !== null) { const r = parseCode(code); if (r.ok) out.code = r.code; else out.rejected.push('code'); }
  return out;
}
