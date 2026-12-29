// How the watched entries stand, in one sentence: clean is the rule and said
// once for all of them, only what is not clean is counted.
import type { ListingRow, NetworkCounts } from "../api/types";
import { Dot } from "./Dot";
import { RelTime } from "./RelTime";

// entriesOf counts the entries that lead to one of the listings.
function entriesOf(ls: ListingRow[]): number {
  return new Set(ls.flatMap((l) => l.entryIds)).size;
}

// VerdictCounts leaves out watched: the sentence names no single entry.
export type VerdictCounts = Omit<NetworkCounts, "watched">;

export function NetVerdict({ counts: c }: { counts: VerdictCounts }) {
  const loud = c.listings.filter((l) => !l.muted);
  const listed = entriesOf(loud);
  const muted = entriesOf(c.listings) - listed;
  const clean = c.entries - listed - muted - c.unchecked;
  const checked = c.lastChecked && (
    <>
      , checked <RelTime at={c.lastChecked} />
    </>
  );
  if (clean === c.entries)
    return (
      <span>
        <Dot tone="ok" />
        {c.entries === 1 ? "Clean" : `All ${c.entries} clean`}
        {checked}
      </span>
    );
  const parts = [
    listed > 0 && `${listed} of ${c.entries} on threat feeds`,
    c.unchecked > 0 && `${c.unchecked} not checked yet`,
    muted > 0 && `${muted} listed, muted`,
    clean > 0 && `${clean} clean`,
  ].filter((p) => p !== false);
  return (
    <span className={listed > 0 ? "bad-t" : undefined}>
      <Dot tone={listed > 0 ? "bad" : undefined} />
      {parts.join(", ")}
      {c.unchecked < c.entries && checked}
    </span>
  );
}
