// The versions a source calls affected, a row per range: what is affected,
// where it is fixed, and whether a version in use falls into it.
import type { ReactNode } from "react";

import { Cell } from "./Cell";
import { comparable, inRange, isStart, type Range } from "./versions";

export type AffectedPkg = {
  ecosystem: string;
  package: string;
  ranges: Range[];
  versions: string[];
};

// affectedText says where a range begins and, without a fix, where it ends.
export function affectedText(r: Range): string {
  if (!isStart(r.introduced)) {
    return r.fixed || !r.lastAffected
      ? `from ${r.introduced}`
      : `from ${r.introduced} through ${r.lastAffected}`;
  }
  if (r.fixed) return "every version before the fix";
  if (r.lastAffected) return `through ${r.lastAffected}`;
  return "all versions";
}

// Yours is what the versions in use have to do with a row. hit are the ones
// that fall into it; placed is false when they cannot be compared with it.
function Yours({
  running,
  hit,
  placed,
  miss,
}: {
  running: string[];
  hit: string[];
  placed: boolean;
  miss: string;
}) {
  if (running.length === 0) return null;
  if (!placed) {
    return (
      <>
        <span className="ver whitespace-normal">{running.join(", ")}</span>{" "}
        <span className="text-muted">cannot be compared</span>
      </>
    );
  }
  if (hit.length === 0) return <span className="text-muted">{miss}</span>;
  return (
    <>
      <span className="ver whitespace-normal">{hit.join(", ")}</span>{" "}
      <span className="aff-hit">affected</span>
    </>
  );
}

type Row = {
  affected: ReactNode;
  fixed: ReactNode;
  hit: string[];
  placed: boolean;
  miss: string;
};

// rowsOf are the rows of one package: its ranges, then the releases it lists
// one by one where no range says it or the ranges cannot be compared.
function rowsOf(a: AffectedPkg, running: string[]): Row[] {
  const placed = comparable(a.ranges, running);
  const rows: Row[] = a.ranges.map((r) => {
    let fixed: ReactNode = <span className="text-muted">no fix yet</span>;
    if (r.fixed) fixed = <span className="ver fix">{r.fixed}</span>;
    else if (r.lastAffected) {
      fixed = <span className="text-muted">after {r.lastAffected}</span>;
    }
    // A range without a beginning or an end holds every version, also one
    // that cannot be compared.
    const all = isStart(r.introduced) && !r.fixed && !r.lastAffected;
    let hit: string[] = [];
    if (all) hit = running;
    else if (placed) hit = running.filter((v) => inRange(v, r));
    return {
      affected: affectedText(r),
      fixed,
      hit,
      placed: placed || all,
      miss: "not in this range",
    };
  });
  if (a.versions.length > 0 && !placed) {
    rows.push({
      affected: (
        <>
          releases{" "}
          <span className="ver whitespace-normal">{a.versions.join(", ")}</span>
        </>
      ),
      fixed: null,
      hit: running.filter((v) => a.versions.includes(v)),
      placed: true,
      miss: "not among them",
    });
  }
  if (rows.length === 0) {
    rows.push({
      affected: <span className="text-muted">no versions listed</span>,
      fixed: null,
      hit: [],
      placed: true,
      miss: "",
    });
  }
  return rows;
}

// running holds, per package, the versions in use that belong to it.
export function AffectedTable({
  pkgs,
  running,
}: {
  pkgs: AffectedPkg[];
  running: string[][];
}) {
  return (
    <table className="t t-cards">
      <thead>
        <tr>
          <th>Package</th>
          <th>Affected</th>
          <th>Fixed in</th>
          <th>Yours</th>
        </tr>
      </thead>
      <tbody>
        {pkgs.flatMap((a, i) =>
          rowsOf(a, running[i]).map((row, j) => (
            <tr
              key={`${a.package}-${i}-${j}`}
              className={row.hit.length > 0 ? undefined : "quiet"}
            >
              <Cell className="cell-head">
                <span className="ver whitespace-normal">{a.package}</span>
                {a.ecosystem && (
                  <span className="text-faint"> {a.ecosystem}</span>
                )}
              </Cell>
              <Cell label="Affected">{row.affected}</Cell>
              <Cell label="Fixed in">{row.fixed}</Cell>
              <Cell label="Yours">
                <Yours
                  running={running[i]}
                  hit={row.hit}
                  placed={row.placed}
                  miss={row.miss}
                />
              </Cell>
            </tr>
          )),
        )}
      </tbody>
    </table>
  );
}
