/** Builds PBQs for the UI: loads the needed topic chunks, then runs the self-check guard. */
import { parseCode } from '../../../shared/pbq/code';
import { generateChecked } from '../../../shared/pbq/guard';
import { addSelfcheck, fingerprintCollides, RECENT } from '../../../shared/pbq/lists';
import { MANIFEST } from '../../../shared/pbq/manifest';
import { loadTopics } from '../../../shared/pbq/registry';
import { SAMPLE_CODE, SAMPLE_ID, SAMPLE_PBQ } from '../../../shared/pbq/sample';
import { readSlot } from '../../../shared/pbq/storage';
import type { GeneratedPbq, Level } from '../../../shared/pbq/types';
import { kv, now } from './browser';

export const LOAD_FAILED = 'Could not load the question templates. Tap to reload.';
export type Built = { ok: true; pbq: GeneratedPbq; notice?: string } | { ok: false; error: string };

/** Generates from template ids. `reroll` only for freshly generated seeds (never for entered codes or replays). */
export async function buildPbq(templateIds: string[], seed: number, level: Level, reroll: boolean): Promise<Built> {
  if (templateIds.length === 1 && templateIds[0] === SAMPLE_ID) return { ok: true, pbq: SAMPLE_PBQ };
  const entries = templateIds.map((id) => MANIFEST.find((m) => m.id === id));
  if (entries.some((e) => !e)) return { ok: false, error: 'This code names a template that does not exist in this version of the lab.' };
  let all;
  try { all = await loadTopics(entries.map((e) => e!.topic)); } catch { return { ok: false, error: LOAD_FAILED }; }
  const templates = templateIds.map((id) => all.find((t) => t.id === id)!);
  if (templates.some((t) => !t)) return { ok: false, error: 'A template could not be loaded.' };
  const recent = readSlot(kv, RECENT);
  const r = generateChecked(templates, seed, level, {
    reroll,
    collides: (fp) => fingerprintCollides(recent, fp),
    onFailure: (code, reason) => addSelfcheck(kv, { at: now(), code, reason }),
  });
  return r.ok ? { ok: true, pbq: r.pbq } : { ok: false, error: r.error };
}

/** Rebuilds from a code exactly (draft restore, replay, entered code). Version differences produce a notice. */
export async function buildFromCode(code: string): Promise<Built> {
  if (code === SAMPLE_CODE) return { ok: true, pbq: SAMPLE_PBQ };
  const p = parseCode(code);
  if (!p.ok) return { ok: false, error: p.error };
  const stale = p.code.templates.filter((t) => MANIFEST.find((m) => m.id === t.id && m.version !== t.version));
  const r = await buildPbq(p.code.templates.map((t) => t.id), p.code.seed, p.code.level, false);
  if (r.ok && stale.length) return { ...r, notice: `This code was made with an older version of ${stale.map((s) => s.id).join(', ')}, so this replay may differ from the original question.` };
  return r;
}
