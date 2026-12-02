import { useEffect, useState } from 'react';
import { Icon } from '../../components/icons';
import { isCorrect, isMulti } from '../../lib/cysa/quiz';
import type { ChoiceKey, Question } from '../../lib/cysa/types';

/**
 * One question. Everything from the question bank is rendered as React text children (never as HTML), so strings such as
 * "<script>" or encoded payloads in questions, choices, code and explanations display literally.
 */
export interface QuestionViewProps {
  q: Question;
  position: number;
  total: number;
  setTitle: string;
  /** The locked answer, if any. */
  answer: ChoiceKey[] | undefined;
  /** Multi-select choices toggled but not yet submitted. */
  pending: ChoiceKey[];
  /** Read-only review: always revealed, choices cannot be changed. */
  review?: boolean;
  onChoose?: (key: ChoiceKey) => void;
  onSubmit?: () => void;
  /** Pre-resolved image URLs (tests); otherwise loaded lazily with `loadImage`. */
  images?: (string | null)[];
  loadImage?: (name: string) => Promise<string | null>;
}

export function QuestionView({ q, position, total, setTitle, answer, pending, review = false, onChoose, onSubmit, images, loadImage }: QuestionViewProps) {
  const multi = isMulti(q);
  const revealed = review || !!answer?.length;
  const need = q.correct.length;
  const verdict = isCorrect(answer, q.correct);
  const pct = total ? Math.round(((position + 1) / total) * 100) : 0;

  return (
    <article aria-labelledby={`q-${q.id}`} className="text-base leading-relaxed">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 text-sm text-muted">
        <span className="font-mono text-fg" aria-label={`Question ${position + 1} of ${total}`}>{position + 1} / {total}</span>
        <span className="min-w-0 truncate">{setTitle}</span>
      </div>
      <div role="progressbar" aria-label="Progress" aria-valuemin={1} aria-valuemax={total} aria-valuenow={position + 1} className="mb-5 h-1.5 overflow-hidden rounded-full bg-line">
        <div className="h-full rounded-full bg-teal motion-safe:transition-[width]" style={{ width: `${pct}%` }} />
      </div>

      {q.stem && <p className="mb-3 whitespace-pre-line rounded-lg border border-line bg-panel2/60 p-3 text-base text-muted [overflow-wrap:anywhere]">{q.stem}</p>}
      <h2 id={`q-${q.id}`} tabIndex={-1} className="mb-3 outline-none whitespace-pre-line font-medium text-fg [overflow-wrap:anywhere]">{q.question}</h2>
      {q.code && (
        <pre tabIndex={0} aria-label="Exhibit" className="mb-3 max-h-[60dvh] overflow-auto rounded-lg border border-line bg-bg2 p-3 font-mono text-[13px] leading-snug whitespace-pre text-fg">{q.code}</pre>
      )}
      {q.images.map((name, i) => <Exhibit key={name} name={name} url={images?.[i]} load={loadImage} />)}

      {multi && !revealed && <p className="mb-2 text-sm font-medium text-amber">Select {need}</p>}
      {review && !answer?.length && <p className="mb-3 text-base font-semibold text-amber">You did not answer this question — the answer is {q.correct.join(' and ')}</p>}
      {revealed && !!answer?.length && (
        <p className={`mb-3 flex items-center gap-1.5 text-base font-semibold ${verdict ? 'text-green' : 'text-rose'}`}>
          <Icon name={verdict ? 'check' : 'x'} size={18} strokeWidth={2.6} />
          {verdict ? 'Correct' : `Incorrect — the answer is ${q.correct.join(' and ')}`}
        </p>
      )}
      <div role={multi ? 'group' : 'radiogroup'} aria-label="Choices" className="space-y-3">
        {q.choices.map((c) => {
          const chosen = (answer ?? pending).includes(c.key);
          const right = q.correct.includes(c.key);
          const x = q.explanations[c.key];
          const tone = !revealed ? (chosen ? 'border-teal bg-teal/10' : 'border-line2 bg-panel hover:border-teal/50')
            : right ? 'border-green/60 bg-green/10' : chosen ? 'border-rose/60 bg-rose/10' : 'border-line bg-panel/60';
          return (
            <div key={c.key} className={`rounded-xl border ${tone}`}>
              <button
                type="button"
                role={multi ? 'checkbox' : 'radio'}
                aria-checked={chosen}
                aria-disabled={revealed || undefined}
                onClick={() => !revealed && onChoose?.(c.key)}
                className={`flex min-h-12 w-full touch-manipulation items-start gap-3 rounded-xl p-3 text-left [-webkit-tap-highlight-color:transparent] [overflow-wrap:anywhere] ${revealed ? '' : 'active:bg-overlay/[.06]'}`}
              >
                <span className={`grid size-7 shrink-0 place-items-center rounded-full border font-mono text-sm ${chosen ? 'border-teal text-teal' : 'border-line2 text-muted'}`}>{c.key}</span>
                <span className="min-w-0 flex-1 pt-0.5">
                  <span className="whitespace-pre-line text-fg">{c.text}</span>
                  {revealed && (right || chosen) && (
                    <span className={`mt-1 flex items-center gap-1 text-sm font-medium ${right ? 'text-green' : 'text-rose'}`}>
                      <Icon name={right ? 'check' : 'x'} size={15} strokeWidth={2.6} />
                      {right ? (chosen ? 'Correct answer — your choice' : 'Correct answer') : 'Your answer — incorrect'}
                    </span>
                  )}
                </span>
              </button>
              {revealed && x && (
                <div className="border-t border-line/70 px-3 pb-3 pt-2 text-base [overflow-wrap:anywhere]">
                  <p className={`mb-0.5 text-xs font-semibold uppercase tracking-wider ${right ? 'text-green' : 'text-muted'}`}>{right ? 'Why this is correct' : 'Why this is wrong'}</p>
                  <p className="text-fg/90">{x.text}</p>
                </div>
              )}
            </div>
          );
        })}
      </div>
      {multi && !revealed && (
        <button
          type="button"
          disabled={pending.length !== need}
          onClick={onSubmit}
          className="mt-4 min-h-12 w-full touch-manipulation rounded-xl bg-teal px-4 font-semibold text-on-accent disabled:cursor-not-allowed disabled:opacity-40"
        >
          Submit ({pending.length}/{need})
        </button>
      )}
    </article>
  );
}

function Exhibit({ name, url: given, load }: { name: string; url?: string | null; load?: (name: string) => Promise<string | null> }) {
  const [url, setUrl] = useState<string | null | undefined>(given ?? (load ? undefined : null));
  useEffect(() => {
    if (given !== undefined || !load) return;
    let live = true;
    load(name).then((u) => live && setUrl(u));
    return () => { live = false; };
  }, [name, given, load]);
  if (url === undefined) return <div className="mb-3 h-32 animate-pulse rounded-lg bg-panel2 motion-reduce:animate-none" aria-label="Loading exhibit" />;
  if (url === null) return <p className="mb-3 rounded-lg border border-dashed border-line2 p-3 text-sm text-muted">The exhibit image for this question could not be loaded. Reload the page to try again.</p>;
  return (
    <figure className="mb-3 overflow-hidden rounded-lg border border-line bg-white">
      <img src={url} alt="Exhibit from the question bank (no text version available)" loading="lazy" className="block h-auto w-full" />
      <figcaption className="bg-panel px-3 py-1.5 text-xs">
        <a href={url} target="_blank" rel="noopener" className="inline-flex min-h-8 items-center gap-1 text-teal hover:underline">Open full size <Icon name="ext" size={12} /></a>
      </figcaption>
    </figure>
  );
}
