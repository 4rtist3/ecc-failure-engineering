import { useEffect, useState } from "react";
import { fetchLabRuns, type LabBundle } from "../lib/labRuns.js";

export type LabBundleState =
  | { kind: "loading" }
  | { kind: "empty" }
  | { kind: "ready"; data: LabBundle }
  | { kind: "error"; message: string };

/** Fetches the operator's evidence bundle once; a 404 means "not bundled yet", not a failure. */
export function useLabBundle(url: string): LabBundleState {
  const [state, setState] = useState<LabBundleState>({ kind: "loading" });
  useEffect(() => {
    const ctrl = new AbortController();
    fetchLabRuns(url, ctrl.signal)
      .then((b) => setState(b.runs.length ? { kind: "ready", data: b } : { kind: "empty" }))
      .catch((e: Error) => {
        if (ctrl.signal.aborted) return;
        setState(/HTTP 404/.test(e.message) ? { kind: "empty" } : { kind: "error", message: e.message });
      });
    return () => ctrl.abort();
  }, [url]);
  return state;
}
