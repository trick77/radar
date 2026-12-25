// An announced network from its first address to its last, cut into equal
// parts: the brighter a part, the more of it is on threat feeds. The parts
// with something of ours in them have a colour of their own. Other people's
// listings are information: grey, never red. Red is a listing of our own.
import type { CSSProperties } from "react";

import type { EntryRow, NetworkRow } from "../api/types";

// nearText says how many of the listed are next to the entry's addresses in
// this network, one sentence per neighbourhood.
function nearText(n: NetworkRow, e: EntryRow): string {
  const hoods = new Map<string, number>();
  for (const a of e.addresses)
    if (a.network === n.prefix && a.near !== null)
      hoods.set(a.hood, Math.max(hoods.get(a.hood) ?? 0, a.near));
  return [...hoods]
    .map(([hood, near]) =>
      near > 0
        ? `${near.toLocaleString("en-US")} of them next to you, in ${hood}`
        : `None of them in ${hood}`,
    )
    .join("; ");
}

export function BlockStrip({ n, e }: { n: NetworkRow; e: EntryRow }) {
  if (n.cells.length === 0) return null;
  const near = nearText(n, e);
  // An IPv6 network is too large for its parts to say anything: a part of a
  // /32 is a /38. What is left is how many are next to the entry.
  if (n.size === null)
    return near ? (
      <div className="blk">
        <div className="blk-cap">
          <span className="blk-near">{near}</span>
        </div>
      </div>
    ) : null;
  const max = Math.max(1, ...n.cells);
  // The key to the colour stands on its own: a subnet too wide for a
  // neighbourhood has no sentence to carry it.
  const ours = n.marks.some((m) => !m.listed);
  const marked = (i: number, listed: boolean) =>
    n.marks.some((m) => m.listed === listed && m.from <= i && i <= m.to);
  return (
    <div className="blk">
      <div
        className="blk-strip"
        role="img"
        aria-label={`Where the listed sit between ${n.first} and ${n.last}`}
        style={{ gridTemplateColumns: `repeat(${n.cells.length}, 1fr)` }}
      >
        {n.cells.map((c, i) => {
          const hit = marked(i, true);
          return (
            <i
              key={i}
              className={
                [marked(i, false) && "ours", hit && "struck"]
                  .filter(Boolean)
                  .join(" ") || undefined
              }
              style={
                c > 0 && !hit && !marked(i, false)
                  ? ({ "--lit": 0.18 + 0.72 * (c / max) } as CSSProperties)
                  : undefined
              }
              data-n={c}
              title={
                [marked(i, false) && "Yours", c > 0 && `${c} listed`]
                  .filter(Boolean)
                  .join(", ") || undefined
              }
            />
          );
        })}
      </div>
      <div className="blk-cap">
        <span className="ver">{n.first}</span>
        {(ours || near) && (
          <span className="blk-near">
            {ours && <span className="blk-key" title="You" />}
            {near}
          </span>
        )}
        <span className="ver">{n.last}</span>
      </div>
    </div>
  );
}
