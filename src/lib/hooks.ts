import { useCallback, useEffect, useRef, useState } from 'react';
import { api, ApiClientError } from './api';

export interface ApiState<T> {
  status: 'idle' | 'loading' | 'success' | 'error';
  data: T | null;
  error: ApiClientError | null;
  reload: () => void;
}

/**
 * Runs a lookup whenever `params` change. Pass `params = null` to stay idle.
 * Parameters go in a JSON POST body (the default), never the query string: every lookup endpoint takes them that way, so
 * indicators stay out of request URLs. In-flight requests are aborted when inputs change or the component unmounts,
 * so a slow earlier response can never overwrite a newer one.
 */
export function useApi<T>(path: string, params: Record<string, string | number | undefined> | null, opts: { method?: 'GET' | 'POST' } = {}): ApiState<T> {
  const [state, setState] = useState<Omit<ApiState<T>, 'reload'>>({ status: 'idle', data: null, error: null });
  const [nonce, setNonce] = useState(0);
  const method = opts.method ?? 'POST';
  const key = params === null ? null : JSON.stringify([path, method, params, nonce]);
  const paramsRef = useRef(params);
  paramsRef.current = params;

  useEffect(() => {
    if (key === null || paramsRef.current === null) {
      setState({ status: 'idle', data: null, error: null });
      return;
    }
    const ctrl = new AbortController();
    setState((s) => ({ ...s, status: 'loading', error: null }));
    const p = paramsRef.current;
    api<T>(path, method === 'POST' ? { method, body: p, signal: ctrl.signal } : { params: p, signal: ctrl.signal }).then(
      (r) => setState({ status: 'success', data: r.data, error: null }),
      (e) => {
        if (e instanceof DOMException && e.name === 'AbortError') return;
        setState({ status: 'error', data: null, error: e instanceof ApiClientError ? e : new ApiClientError('Request failed.', 'UNKNOWN', 0) });
      },
    );
    return () => ctrl.abort();
  }, [key, path, method]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { ...state, reload };
}

/** One-shot request triggered by a user action (e.g. POST of pasted headers). */
export function useAction<T, A>(fn: (arg: A, signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<{ status: 'idle' | 'loading' | 'success' | 'error'; data: T | null; error: ApiClientError | null }>({ status: 'idle', data: null, error: null });
  const ctrl = useRef<AbortController | null>(null);
  // run is stable, so it calls the latest fn: options the caller closes over (a checkbox, a setting) are read at click time.
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const run = useCallback(
    async (arg: A) => {
      ctrl.current?.abort();
      const c = new AbortController();
      ctrl.current = c;
      setState({ status: 'loading', data: null, error: null });
      try {
        const data = await fnRef.current(arg, c.signal);
        if (!c.signal.aborted) setState({ status: 'success', data, error: null });
      } catch (e) {
        if (c.signal.aborted) return;
        setState({ status: 'error', data: null, error: e instanceof ApiClientError ? e : new ApiClientError('Request failed.', 'UNKNOWN', 0) });
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  const reset = useCallback(() => {
    ctrl.current?.abort();
    ctrl.current = null;
    setState({ status: 'idle', data: null, error: null });
  }, []);
  useEffect(() => () => ctrl.current?.abort(), []);
  return { ...state, run, reset };
}
