// Affected version ranges of one package as bars on a shared axis: each range
// runs from where it was introduced to its fix (or last affected release), and
// the running version is marked where it falls.
import { sep } from "../router";

export type Range = { introduced: string; fixed: string; lastAffected: string };

// tokens splits a version into its numeric and textual parts: "3.4.0-RC1" →
// [3, 4, 0, "rc", 1].
function tokens(v: string): (number | string)[] {
  const parts = v
    .trim()
    .replace(/^v/i, "")
    .toLowerCase()
    .match(/\d+|[a-z]+/g);
  return (parts ?? []).map((t) => (/^\d+$/.test(t) ? Number(t) : t));
}

// compareVersions orders dotted versions numerically: 3.10.0 after 3.9.2,
// 1.0.0-rc1 before 1.0.0. Negative when a sorts first.
export function compareVersions(a: string, b: string): number {
  const x = tokens(a);
  const y = tokens(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i];
    const q = y[i];
    if (p === q) continue;
    // A missing part: a pre-release tag ("rc") sorts before the release, a
    // further number and Python's "post" after it.
    if (p === undefined) return typeof q === "string" && q !== "post" ? 1 : -1;
    if (q === undefined) return typeof p === "string" && p !== "post" ? -1 : 1;
    if (typeof p === "number" && typeof q === "number") return p - q;
    if (typeof p === "number") return 1;
    if (typeof q === "number") return -1;
    if (p === "post" || q === "post") return p === "post" ? 1 : -1;
    return p < q ? -1 : 1;
  }
  return 0;
}

// lowestVersion is the earliest of versions, "" when there is none.
export function lowestVersion(versions: string[]): string {
  const vs = versions.filter((v) => v !== "");
  return vs.length === 0
    ? ""
    : vs.reduce((a, b) => (compareVersions(b, a) < 0 ? b : a));
}

// isVersion is a version a bar can place: it starts with a number (git
// commit hashes and dates in words cannot be placed).
export function isVersion(v: string): boolean {
  return /^v?\d+(\.\d+)*([.+_-]?[0-9a-z]+)*$/i.test(v.trim());
}

const isStart = (v: string) => v === "" || v === "0";

// inRange says whether version falls into r.
export function inRange(version: string, r: Range): boolean {
  if (!isStart(r.introduced) && compareVersions(version, r.introduced) < 0) {
    return false;
  }
  if (r.fixed) return compareVersions(version, r.fixed) < 0;
  if (r.lastAffected) return compareVersions(version, r.lastAffected) <= 0;
  return true;
}

// rangeText says a range in words: "from 2.0.0, fixed in 2.18.4".
export function rangeText(r: Range): string {
  const from = isStart(r.introduced) ? "" : `from ${r.introduced}`;
  let to: string;
  if (r.fixed) to = from ? `fixed in ${r.fixed}` : `before ${r.fixed}`;
  else if (r.lastAffected) to = `through ${r.lastAffected}`;
  else to = from ? "no fix yet" : "all versions, no fix yet";
  return from ? `${from}${sep}${to}` : to;
}

// drawable says whether every range and running version can be placed on an axis.
export function drawable(ranges: Range[], running: string[]): boolean {
  if (ranges.length === 0) return false;
  const points = ranges.flatMap((r) => [
    isStart(r.introduced) ? "1" : r.introduced,
    r.fixed || "1",
    r.lastAffected || "1",
  ]);
  return [...points, ...running].every(isVersion);
}

// axis places each version at an even step between 5 and 85 %: what matters
// is the order of the boundaries, not the distance between version numbers.
// The ends stay free for "before the first" and "after the last" boundary.
export function axis(
  ranges: Range[],
  running: string[],
): (v: string) => number {
  const all = [
    ...ranges.flatMap((r) => [r.introduced, r.fixed, r.lastAffected]),
    ...running,
  ].filter((v) => !isStart(v));
  const sorted = all
    .filter((v, i) => all.indexOf(v) === i)
    .sort(compareVersions);
  const n = sorted.length;
  return (v) => {
    const i = sorted.findIndex((s) => compareVersions(s, v) === 0);
    return n <= 1 ? 45 : 5 + (i / (n - 1)) * 80;
  };
}

export function VersionBar({
  pkg,
  ecosystem,
  ranges,
  versions,
  running,
}: {
  pkg: string;
  ecosystem: string;
  ranges: Range[];
  versions: string[];
  // running are the versions in use of this package.
  running: string[];
}) {
  const head = (
    <div className="range-pkg">
      <span className="code">{pkg}</span>
      {ecosystem && <span className="text-faint">{ecosystem}</span>}
    </div>
  );

  if (!drawable(ranges, running)) {
    return (
      <div className="range-block">
        {head}
        <ul className="range-list">
          {ranges.map((r, i) => (
            <li key={i}>{rangeText(r)}</li>
          ))}
          {versions.length > 0 && (
            <li>
              affected releases:{" "}
              <span className="code">{versions.join(", ")}</span>
            </li>
          )}
          {ranges.length === 0 && versions.length === 0 && (
            <li className="text-muted">no versions listed</li>
          )}
          {running.map((v) => (
            <li key={v}>
              your version <span className="code">{v}</span>
            </li>
          ))}
        </ul>
      </div>
    );
  }

  const at = axis(ranges, running);
  return (
    <div className="range-block">
      {head}
      {ranges.map((r, i) => {
        const start = isStart(r.introduced) ? 0 : at(r.introduced);
        const end = r.fixed
          ? at(r.fixed)
          : r.lastAffected
            ? at(r.lastAffected)
            : 100;
        const mine = running.filter((v) => inRange(v, r));
        return (
          <div className="range" key={i}>
            <div className="range-label">
              {rangeText(r)}
              {mine.length > 0 && (
                <span className="you">your {mine.join(", ")} is affected</span>
              )}
            </div>
            <div
              className="bar"
              role="img"
              aria-label={`Affected ${rangeText(r)}${
                mine.length > 0 ? `; your ${mine.join(", ")} is affected` : ""
              }`}
            >
              <i
                style={{
                  left: `${start}%`,
                  width: `${Math.max(1, end - start)}%`,
                }}
              />
              {r.fixed && <u style={{ left: `${end}%` }} />}
              {running.map((v) => (
                <em key={v} style={{ left: `${at(v)}%` }} title={`your ${v}`} />
              ))}
            </div>
          </div>
        );
      })}
    </div>
  );
}
