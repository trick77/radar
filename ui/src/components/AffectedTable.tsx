// The versions a source calls affected, a row per range: what is affected,
// where it is fixed, and which version in use falls into it.
import type { ReactNode } from "react";

import { Cell } from "./Cell";
import {
  comparable,
  compareVersions,
  inRange,
  isStart,
  isVersion,
  type Range,
} from "./versions";

export type AffectedPkg = {
  ecosystem: string;
  package: string;
  ranges: Range[];
  versions: string[];
};

// Mine is a version in use with the fix its finding names. The hub found it
// affected; the table only says in which row.
export type Mine = { version: string; fixedIn: string };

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

// place says which ranges hold m, and which cannot tell. The range that ends
// in the finding's own fix is the one, without comparing: the hub put it
// there, and it orders versions this file cannot (a Debian "+deb13u1"). A
// range without a beginning or an end holds every version. Anything else is
// compared, where both sides are versions.
export function place(
  ranges: Range[],
  m: Mine,
): { hits: number[]; unknown: number[] } {
  const own = ranges.findIndex(
    (r) => m.fixedIn !== "" && r.fixed === m.fixedIn,
  );
  if (own >= 0) return { hits: [own], unknown: [] };
  const hits: number[] = [];
  const unknown: number[] = [];
  ranges.forEach((r, i) => {
    if (isStart(r.introduced) && !r.fixed && !r.lastAffected) hits.push(i);
    else if (!comparable([r], [m.version])) unknown.push(i);
    else if (inRange(m.version, r)) hits.push(i);
  });
  return { hits, unknown };
}

// same says whether a listed release is the version in use, however the "v"
// is spelled.
function same(a: string, b: string): boolean {
  if (a === b) return true;
  return isVersion(a) && isVersion(b) && compareVersions(a, b) === 0;
}

const maxListed = 12;

type Row = {
  affected: ReactNode;
  fixed: ReactNode;
  hit: string[];
  // unknown are the versions in use the row cannot be compared with.
  unknown: string[];
  miss: string;
};

const uniq = (xs: string[]) => xs.filter((x, i) => xs.indexOf(x) === i);

// rowsOf are the rows of one package: its ranges, then the releases it lists
// one by one, where there is no range, a range cannot be compared, or a
// version in use falls into none.
function rowsOf(a: AffectedPkg, running: Mine[]): Row[] {
  const placed = running.map((m) => place(a.ranges, m));
  const rows: Row[] = a.ranges.map((r, i) => {
    let fixed: ReactNode = <span className="text-muted">no fix yet</span>;
    if (r.fixed) fixed = <span className="ver fix">{r.fixed}</span>;
    else if (r.lastAffected) {
      fixed = <span className="text-muted">after {r.lastAffected}</span>;
    }
    const of = (pick: (p: (typeof placed)[number]) => boolean) =>
      uniq(running.filter((_, k) => pick(placed[k])).map((m) => m.version));
    return {
      affected: affectedText(r),
      fixed,
      hit: of((p) => p.hits.includes(i)),
      unknown: of((p) => p.hits.length === 0 && p.unknown.includes(i)),
      miss: "not in this range",
    };
  });
  const outside = running.filter((_, k) => placed[k].hits.length === 0);
  const plain = a.ranges.every((r) => comparable([r], []));
  if (
    a.versions.length > 0 &&
    (a.ranges.length === 0 || !plain || outside.length > 0)
  ) {
    const more = a.versions.length - maxListed;
    rows.push({
      affected: (
        <>
          releases{" "}
          <span className="ver whitespace-normal">
            {a.versions.slice(0, maxListed).join(", ")}
          </span>
          {more > 0 && ` and ${more} more`}
        </>
      ),
      fixed: null,
      hit: uniq(
        outside
          .filter((m) => a.versions.some((v) => same(v, m.version)))
          .map((m) => m.version),
      ),
      unknown: [],
      miss: "not among them",
    });
  }
  if (rows.length === 0) {
    rows.push({
      affected: <span className="text-muted">no versions listed</span>,
      fixed: null,
      hit: [],
      unknown: [],
      miss: "",
    });
  }
  return rows;
}

// Yours is what the versions in use have to do with a row.
function Yours({ row, any }: { row: Row; any: boolean }) {
  if (row.hit.length === 0 && row.unknown.length === 0) {
    return any ? <span className="text-muted">{row.miss}</span> : null;
  }
  return (
    <>
      {row.hit.length > 0 && (
        <>
          <span className="ver whitespace-normal">{row.hit.join(", ")}</span>{" "}
          <span className="aff-hit">affected</span>
        </>
      )}
      {row.hit.length > 0 && row.unknown.length > 0 && ", "}
      {row.unknown.length > 0 && (
        <>
          <span className="ver whitespace-normal">
            {row.unknown.join(", ")}
          </span>{" "}
          <span className="text-muted">cannot be compared</span>
        </>
      )}
    </>
  );
}

// running holds, per package, the versions in use that belong to it.
export function AffectedTable({
  pkgs,
  running,
}: {
  pkgs: AffectedPkg[];
  running: Mine[][];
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
                <Yours row={row} any={running[i].length > 0} />
              </Cell>
            </tr>
          )),
        )}
      </tbody>
    </table>
  );
}
