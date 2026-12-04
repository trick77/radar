// The action a level asks for, always as a word on its colour.
import type { Action, FindingRow, Level } from "../api/types";

// levels are the stored levels, the ones the findings filter knows.
export const levels: Level[] = ["now", "soon", "watch"];

// actions are the counter columns, most urgent first: a finding without a
// stable fix counts on its own, not under its level.
export const actions: Action[] = ["now", "soon", "nofix", "watch"];

export const levelLabel: Record<Action | "clear", string> = {
  now: "Patch now",
  soon: "Patch soon",
  nofix: "No fix yet",
  watch: "Watch",
  clear: "Nothing to do",
};

export function isLevel(s: string | null | undefined): s is Level {
  return s === "now" || s === "soon" || s === "watch";
}

// findingAction is what a finding asks for: its action, its level when the
// hub sent none.
export function findingAction(f: Pick<FindingRow, "level" | "action">): Action {
  return f.action ?? f.level;
}

export function LevelBadge({ level }: { level: Action | "clear" }) {
  return <span className={`do do-${level}`}>{levelLabel[level]}</span>;
}

// ActionBadge is a product's Action. Before its first scan is complete Radar
// cannot know there is nothing to do, so a clear level reads as the scan; a
// level found so far keeps its badge, with a note that more may follow.
export function ActionBadge({
  level,
  baselined,
}: {
  level: Action | "clear";
  baselined: boolean;
}) {
  if (baselined) return <LevelBadge level={level} />;
  if (level === "clear") {
    return (
      <span className="text-muted whitespace-nowrap">First scan running</span>
    );
  }
  return (
    <>
      <LevelBadge level={level} />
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
