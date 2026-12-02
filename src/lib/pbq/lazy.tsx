/** lazy() with one retry (stale chunk after a redeploy) and a visible "tap to reload" fallback instead of a blank page. */
import { lazy, type ComponentType } from 'react';

export function LoadFailed() {
  return (
    <div className="py-16 text-center">
      <p className="text-lg font-semibold">Could not load this page.</p>
      <button type="button" onClick={() => window.location.reload()} className="mt-3 min-h-11 rounded-xl bg-teal px-4 font-semibold text-[#04202a]">Could not load, tap to reload</button>
    </div>
  );
}

export function lazyWithRetry<T extends ComponentType<any>>(load: () => Promise<{ default: T }>) {
  return lazy(() => load().catch(() => load()).catch(() => ({ default: LoadFailed as unknown as T })));
}
