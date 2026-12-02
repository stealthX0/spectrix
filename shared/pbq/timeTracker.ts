/**
 * Silent elapsed-time tracker with an injected clock. Counts active time per PBQ and per task (only while that task is
 * the active one), pauses while hidden, and stops counting after IDLE_MS without interaction. Pure: state in, state out.
 */
export const IDLE_MS = 3 * 60_000;

export interface TimeState {
  total: number;
  perTask: Record<string, number>;
  activeTask: string | null;
  /** Timestamp counting started from, or null while paused/idle. */
  since: number | null;
  lastInteraction: number;
  hidden: boolean;
}

export const initTime = (now: number, activeTask: string | null = null, prev?: Pick<TimeState, 'total' | 'perTask'>): TimeState => ({
  total: prev?.total ?? 0, perTask: { ...(prev?.perTask ?? {}) }, activeTask, since: now, lastInteraction: now, hidden: false,
});

/** Settles counted time up to `now` (capped at the idle threshold after the last interaction). */
export function settle(s: TimeState, now: number): TimeState {
  if (s.since === null || s.hidden) return s;
  const end = Math.min(now, s.lastInteraction + IDLE_MS);
  const add = Math.max(0, end - s.since);
  const perTask = { ...s.perTask };
  if (s.activeTask && add) perTask[s.activeTask] = (perTask[s.activeTask] ?? 0) + add;
  const idle = now >= s.lastInteraction + IDLE_MS;
  return { ...s, total: s.total + add, perTask, since: idle ? null : now };
}

/** Any interaction: settles, then resumes counting from now. */
export function interact(s: TimeState, now: number, task?: string | null): TimeState {
  const t = settle(s, now);
  return { ...t, activeTask: task === undefined ? t.activeTask : task, since: t.hidden ? null : now, lastInteraction: now };
}

/** Stops counting (another PBQ in the run became active); the next interaction resumes it. */
export function pause(s: TimeState, now: number): TimeState {
  return { ...settle(s, now), since: null };
}

export function setHidden(s: TimeState, now: number, hidden: boolean): TimeState {
  if (hidden) { const t = settle(s, now); return { ...t, hidden: true, since: null }; }
  return { ...s, hidden: false, since: now, lastInteraction: now };
}

export const formatMinutes = (ms: number) => {
  const m = Math.floor(ms / 60_000);
  const sec = Math.round((ms % 60_000) / 1000);
  return m ? `${m} min ${sec} s` : `${sec} s`;
};
