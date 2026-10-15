import { useCallback, useEffect, useState } from "react";
import { api, APIError, type Problem } from "./client";

// Load is what a screen shows: loading, an empty result, a problem
// (missing or hidden, forbidden, other), or data (docs/08 section 3).
export type Load<T> = { kind: "loading" } | { kind: "problem"; problem: Problem } | { kind: "data"; data: T };

export function useApi<T>(path: string | null): [Load<T>, () => void] {
  const [state, setState] = useState<Load<T>>({ kind: "loading" });
  const [n, setN] = useState(0);
  const reload = useCallback(() => setN((x) => x + 1), []);
  const [loadedPath, setLoadedPath] = useState<string | null>(null);
  useEffect(() => {
    if (path === null) return;
    let live = true;
    // A refresh of the same path keeps showing the last result until the
    // new one arrives; a new path starts from loading.
    if (path !== loadedPath) setState({ kind: "loading" });
    setLoadedPath(path);
    api<T>(path)
      .then((data) => live && setState({ kind: "data", data }))
      .catch((e: unknown) => {
        if (!live) return;
        const problem = e instanceof APIError ? e.problem : { status: 0, title: e instanceof Error ? e.message : String(e) };
        setState({ kind: "problem", problem });
      });
    return () => {
      live = false;
    };
  }, [path, n]);
  return [state, reload];
}
