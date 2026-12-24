// The overview: what needs action across software and network.
import type { Overview } from "../api/types";
import { ErrorNote } from "../components/ErrorNote";
import type { ApiState } from "../data";
import { usePageTitle } from "../router";

// The other pages and components import these from here.
export {
  beingChecked,
  clip,
  rowClick,
  scanIncomplete,
  scanNotes,
} from "./Software";

export function OverviewPage({ state }: { state: ApiState<Overview> }) {
  usePageTitle();
  const { data, error, reload } = state;
  return (
    <>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      <h1 className="title">Overview</h1>
    </>
  );
}
