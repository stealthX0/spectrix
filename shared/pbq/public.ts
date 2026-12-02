/** toPublic(): the projection the UI renders before submit (no key, hints, explanations or evidence). */
import type { GeneratedPbq, PublicPbq, PublicTask, Task } from './types';

export function toPublicTask(t: Task): PublicTask {
  const out: PublicTask = {
    id: t.id, type: t.type, prompt: t.prompt, exhibitRefs: [...t.exhibitRefs], points: t.points, topic: t.topic, domain: t.domain,
    concept: t.concept, options: t.options.map((o) => ({ id: o.id, text: o.text })), hintCount: t.hints.length,
  };
  if (t.rows) out.rows = t.rows.map((r) => ({ id: r.id, label: r.label }));
  if (t.selectCount !== undefined) out.selectCount = t.selectCount;
  if (t.diagram) out.diagram = t.diagram;
  if (t.answerHint) out.answerHint = t.answerHint;
  return out;
}

export function toPublic(p: GeneratedPbq): PublicPbq {
  const { tasks, walkthrough: _w, ...rest } = p;
  return { ...rest, tasks: tasks.map(toPublicTask) };
}
