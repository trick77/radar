// What Radar knows about the vulnerabilities of a version to upgrade to.
import type {
  CheckScope,
  FindingRow,
  NofixReason,
  TargetCheck,
} from "../api/types";
import { sep } from "../router";
import { findingAction } from "./LevelBadge";

// knownCount says "1 known vulnerability" or "3 known vulnerabilities".
export function knownCount(n: number): string {
  return `${n} known ${n === 1 ? "vulnerability" : "vulnerabilities"}`;
}

const unverified = (m: number) => (m > 0 ? ` · ${m} unverified` : "");

// knownText is the line under an upgrade target, null when it was not
// checked. warn is set when the target has known vulnerabilities of its own.
export function knownText(
  c: TargetCheck | null,
  scope: CheckScope,
  product: string,
): { text: string; warn: boolean } | null {
  if (!c) return null;
  if (c.affected > 0) {
    const partial = !c.complete || scope === "self" ? " so far" : "";
    return {
      text: `${knownCount(c.affected)}${partial}${unverified(c.unknown)}`,
      warn: true,
    };
  }
  if (!c.complete) return { text: "not fully checked", warn: false };
  if (scope === "self")
    return {
      text: `none known in ${product} itself; managed libraries not checked`,
      warn: false,
    };
  return {
    text: `no known vulnerabilities${unverified(c.unknown)}`,
    warn: false,
  };
}

// Upgrade is the version to name for a fix and, when the fixed release has
// known vulnerabilities of its own, why that is worth knowing.
export type Upgrade = { target: string; note: string };

// upgradeFor picks the upgrade: the clean release when the fixed one has known
// vulnerabilities and a different one has none, else the fixed release.
export function upgradeFor(
  fixedIn: string,
  cleanIn: string,
  fixKnown: number | null,
): Upgrade {
  const n = fixKnown ?? 0;
  if (!fixedIn || n <= 0) return { target: fixedIn, note: "" };
  if (cleanIn && cleanIn !== fixedIn)
    return {
      target: cleanIn,
      note: `${fixedIn} fixes this but has ${knownCount(n)}`,
    };
  return {
    target: fixedIn,
    note: `has ${n} other known ${n === 1 ? "vulnerability" : "vulnerabilities"}`,
  };
}

// noFixWords is what a finding without a stable release to patch to says
// instead of an upgrade: text for a cell or the Fix tile, sub for the line
// under the tile. A missing reason (an older hub) reads as unknown. release is
// the version without an image, named for "noimage" in place of fixedIn.
export function noFixWords(
  reason: NofixReason | undefined,
  fixedIn: string,
  release?: string,
): { text: string; sub: string } {
  switch (reason) {
    case "prerelease":
      return {
        text: "no stable fix yet",
        sub: `only in prerelease ${fixedIn}`,
      };
    case "older-line":
      return {
        text: "no fix for this line",
        sub: `fixed only in ${fixedIn}, an older line`,
      };
    case "noimage":
      return {
        text: "no image yet",
        sub: `fixed in ${release || fixedIn}, no image yet`,
      };
    default:
      return { text: "no fix yet", sub: "no release with the fix known" };
  }
}

// UpgradeCell is the upgrade of a finding in a table cell. A fix that is no
// upgrade target (a prerelease, an older line, a release without an image) is
// named, small, after the note.
export function UpgradeCell({ f }: { f: FindingRow }) {
  if (findingAction(f) === "nofix") {
    const named = (f.nofixReason === "noimage" && f.nofixRelease) || f.fixedIn;
    return (
      <>
        <span className="font-sans text-muted">
          {noFixWords(f.nofixReason, f.fixedIn, f.nofixRelease).text}
        </span>
        {named && (
          <span className="text-faint text-[0.85em]">
            {sep}
            {named}
          </span>
        )}
      </>
    );
  }
  if (!f.fixedIn)
    return <span className="font-sans text-muted">no fix yet</span>;
  const u = upgradeFor(f.fixedIn, f.cleanIn, f.fixKnown);
  return (
    <>
      {`→ ${u.target}`}
      {u.note && <span className="l2 warn-t whitespace-normal">{u.note}</span>}
    </>
  );
}
