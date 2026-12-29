// Versions and the ranges of them an advisory calls affected: how they order,
// and whether one falls into a range.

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

// isVersion is a version that can be compared: it starts with a number (git
// commit hashes and dates in words cannot), after a Debian epoch ("1:") if
// it has one.
export function isVersion(v: string): boolean {
  return /^(\d+:)?v?\d+(\.\d+)*([.+_-]?[0-9a-z]+)*$/i.test(v.trim());
}

const hasEpoch = (v: string) => /^\d+:/.test(v.trim());

// isStart is a range's beginning that names no version: from the first one.
export const isStart = (v: string) => v === "" || v === "0";

// inRange says whether version falls into r.
export function inRange(version: string, r: Range): boolean {
  if (!isStart(r.introduced) && compareVersions(version, r.introduced) < 0) {
    return false;
  }
  if (r.fixed) return compareVersions(version, r.fixed) < 0;
  if (r.lastAffected) return compareVersions(version, r.lastAffected) <= 0;
  return true;
}

// comparable says whether every boundary of the ranges and every running
// version is a version: only then can a running version be placed in a range.
// An epoch outranks everything after it, which compareVersions does not know:
// versions compare only when all of them carry one or none does.
export function comparable(ranges: Range[], running: string[]): boolean {
  if (ranges.length === 0) return false;
  const all = [
    ...ranges.flatMap((r) => [
      isStart(r.introduced) ? "" : r.introduced,
      r.fixed,
      r.lastAffected,
    ]),
    ...running,
  ].filter((v) => v !== "");
  const epochs = all.filter(hasEpoch).length;
  return all.every(isVersion) && (epochs === 0 || epochs === all.length);
}
