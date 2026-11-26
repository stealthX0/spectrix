import { ok, route } from '../../_lib/respond';
import { badInput } from '../../_lib/errors';
import { readTextLimited } from '../../_lib/input';
import { serverTranslators } from '../../_lib/translate';
import { TRANSLATE_MAX_CHARS, translateForAnalysis } from '../../../shared/phishing/language';
import type { FileTranslateResponse } from '../../../shared/fileContent/wording';
import type { Env } from '../../_lib/env';

/** Characters accepted: the translator reads this many, plus room for the multi-byte characters most scripts use. */
const MAX_BODY_BYTES = TRANSLATE_MAX_CHARS * 4 + 1024;

/**
 * POST /api/file/translate   body: { text: string } (JSON)
 * Machine translation of the wording extracted from a file (File page, and attachments on the phishing page) so the
 * English wording rules can read it: the same Azure Translator path as /api/phishing/parse (free F0 tier; Microsoft does
 * not store the text). Only the extracted text is sent, never the file. Nothing is stored, cached or logged except the
 * translator's timing line (engine, language, sizes, milliseconds). TRANSLATE_CONTENT=false switches it off, and an
 * unconfigured or refused translator is reported in `attempts` and `detail`, never hidden.
 */
export const onRequestPost = route(async (ctx) => {
  const raw = await readTextLimited(ctx.request, MAX_BODY_BYTES);
  let json: unknown;
  try { json = JSON.parse(raw); } catch { throw badInput('Request body must be JSON.'); }
  const text = (json as { text?: unknown } | null)?.text;
  if (typeof text !== 'string' || !text.trim()) throw badInput('"text" must be a non-empty string.');
  if (text.length > TRANSLATE_MAX_CHARS) throw badInput(`"text" must be at most ${TRANSLATE_MAX_CHARS} characters.`);

  const tr = await translateForAnalysis(null, text, serverTranslators(ctx.env as Env));
  const out: FileTranslateResponse = {
    status: tr.status, language: { code: tr.language.code, name: tr.language.name }, partial: tr.partial, detail: tr.detail, attempts: tr.attempts,
    ...(tr.engine ? { engine: tr.engine } : {}),
    ...(tr.status === 'translated' ? { text: tr.text } : {}),
    ...(tr.request ? { request: tr.request } : {}),
  };
  return ok(out);
});
