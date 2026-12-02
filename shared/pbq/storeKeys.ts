/** Every localStorage key the PBQ lab uses (registered with "Clear all PBQ data"). */
export const PBQ_KEYS = {
  progress: 'spectrix.pbq.progress.v1',
  aggregates: 'spectrix.pbq.aggregates.v1',
  concepts: 'spectrix.pbq.concepts.v1',
  recent: 'spectrix.pbq.recent.v1',
  flags: 'spectrix.pbq.flags.v1',
  selfcheck: 'spectrix.pbq.selfcheck.v1',
  settings: 'spectrix.pbq.settings.v1',
  draft: 'spectrix.pbq.draft.v1',
  prefs: 'spectrix.pbq.prefs.v1',
} as const;
export const PBQ_KEY_PREFIX = 'spectrix.pbq.';
export const SESSION_KEY = 'spectrix.pbq.session';
