// Data loading: useApi fetches, refetches on every backend change and every
// minute, and keeps the last answer on screen while the next one loads.
import { useCallback, useEffect, useRef, useState } from "react";

import { me, subscribe, type Me } from "./api/client";

export const refreshMs = 60_000;

// One change stream for the whole page, however many hooks listen.
const listeners = new Set<() => void>();
let close: (() => void) | null = null;

export function onChange(listener: () => void): () => void {
  listeners.add(listener);
  if (!close) {
    close = subscribe(() => listeners.forEach((l) => l()));
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && close) {
      close();
      close = null;
    }
  };
}

export type ApiState<T> = {
  data: T | undefined;
  error: Error | undefined;
  loading: boolean;
  reload: () => void;
};

type Result<T> = {
  data: T | undefined;
  error: Error | undefined;
  // done is the request the result belongs to.
  done: string;
};

// useApi runs fetcher whenever deps (primitives) change, the backend reports a
// change, a minute passes or reload is called.
export function useApi<T>(
  fetcher: () => Promise<T>,
  deps: readonly unknown[],
): ApiState<T> {
  const key = JSON.stringify(deps);
  const [tick, setTick] = useState(0);
  const [result, setResult] = useState<Result<T>>({
    data: undefined,
    error: undefined,
    done: "",
  });
  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  const reload = useCallback(() => setTick((t) => t + 1), []);

  const request = `${key}#${tick}`;
  useEffect(() => {
    let live = true;
    fetcherRef.current().then(
      (data) => {
        if (live) setResult({ data, error: undefined, done: request });
      },
      (err: unknown) => {
        if (!live) return;
        const error = err instanceof Error ? err : new Error(String(err));
        setResult((r) => ({ data: r.data, error, done: request }));
      },
    );
    return () => {
      live = false;
    };
  }, [request]);

  useEffect(() => {
    const off = onChange(reload);
    const timer = window.setInterval(reload, refreshMs);
    return () => {
      off();
      window.clearInterval(timer);
    };
  }, [reload]);

  return {
    data: result.data,
    error: result.error,
    loading: result.done !== request,
    reload,
  };
}

// useMe is who is signed in. Its regular refetch also notices an ended
// session: the 401 sends the browser to the login page.
export function useMe(): ApiState<Me> {
  return useApi(me, []);
}
