// The action a level asks for, always as a word on its colour.
import type { Action, FindingRow, ProductRow } from "../api/types";

// actions are the counters and the findings filter, most urgent first:
// a finding without a stable fix counts on its own, not under its level.
export const actions: Action[] = ["now", "soon", "nofix", "watch"];

// BadgeLevel adds the product-only "update": nothing open, but a newer
// release to run. It has no counter and no findings filter.
export type BadgeLevel = Action | "clear" | "update";

export const levelLabel: Record<BadgeLevel, string> = {
  now: "Patch now",
  soon: "Patch soon",
  nofix: "No fix yet",
  watch: "Watch",
  clear: "Nothing to do",
  update: "Update",
};

// actionShort names an action's count in a line of counts ("5 soon").
export const actionShort: Record<Action, string> = {
  now: "now",
  soon: "soon",
  nofix: "no fix",
  watch: "to watch",
};

// actionHint says when a finding asks for an action.
export const actionHint: Record<Action, string> = {
  now: "Fix released; known exploited (KEV), public exploit, critical severity or EPSS ≥ 0.5",
  soon: "Fix released; high severity",
  nofix: "Would be patch now or soon, but no stable release fixes it yet",
  watch: "Below high severity, no exploit signal",
};

// updateOnly reports a product with nothing open after its first scan that
// still runs a version behind the latest. A latest with known vulnerabilities
// of its own is no update worth a badge.
export function updateOnly(
  p: Pick<ProductRow, "level" | "baselined" | "running" | "latestCheck">,
): boolean {
  return (
    p.level === "clear" &&
    p.baselined &&
    p.running.some((r) => r.behind) &&
    !(p.latestCheck && p.latestCheck.affected > 0)
  );
}

export function isAction(s: string | null | undefined): s is Action {
  return (actions as (string | null | undefined)[]).includes(s);
}

// findingAction is what a finding asks for: its action, its level when the
// hub sent none.
export function findingAction(f: Pick<FindingRow, "level" | "action">): Action {
  return f.action ?? f.level;
}

// LevelBadge shows a level; n, when above zero, is how many findings ask for
// it.
export function LevelBadge({
  level,
  n,
  title,
}: {
  level: BadgeLevel;
  n?: number;
  title?: string;
}) {
  return (
    <span className={`do do-${level}`} title={title}>
      {levelLabel[level]}
      {n !== undefined && n > 0 && (
        <>
          {" "}
          <span className="do-n">{n}</span>
        </>
      )}
    </span>
  );
}

// ActionBadge is a product's Action. Before its first scan is complete Radar
// cannot know there is nothing to do, so a clear level reads as the scan; a
// level found so far keeps its badge, with a note that more may follow. A
// clear product behind the latest release reads as an update (see updateOnly).
export function ActionBadge({
  level,
  baselined,
  update = false,
  n,
  title,
}: {
  level: Action | "clear";
  baselined: boolean;
  update?: boolean;
  n?: number;
  title?: string;
}) {
  if (baselined) {
    return (
      <LevelBadge
        level={level === "clear" && update ? "update" : level}
        n={n}
        title={title}
      />
    );
  }
  if (level === "clear") {
    return (
      <span className="text-muted whitespace-nowrap">First scan running</span>
    );
  }
  return (
    <>
      <LevelBadge level={level} n={n} title={title} />
      <span className="l2 whitespace-nowrap">First scan running</span>
    </>
  );
}

// countsKnown reports whether a product's open counts mean something: before
// the first scan is complete, zero everywhere is not yet known to be zero.
export function countsKnown(p: {
  level: Action | "clear";
  baselined: boolean;
}): boolean {
  return p.baselined || p.level !== "clear";
}
