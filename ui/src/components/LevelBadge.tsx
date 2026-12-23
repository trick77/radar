// The action a level asks for, always as a word behind its colour.
import type { Action, FindingRow, ProductRow } from "../api/types";

// actions are the counters and the findings filter, most urgent first:
// a finding without a stable fix counts on its own, not under its level.
export const actions: Action[] = ["now", "soon", "nofix", "watch"];

export type BadgeLevel = Action | "clear";

export const levelLabel: Record<BadgeLevel, string> = {
  now: "Patch now",
  soon: "Patch soon",
  nofix: "No fix yet",
  watch: "Watch",
  clear: "Nothing to do",
};

// updateOnly reports a product with nothing open after its first scan that
// still runs a version behind the latest. A latest with known vulnerabilities
// of its own is no update worth a word.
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

// LevelBadge shows a level as its word, never with a bare number: a count
// beside it reads as nothing in particular.
export function LevelBadge({ level }: { level: BadgeLevel }) {
  return (
    <span className={`do do-${level} lv-${level}`}>{levelLabel[level]}</span>
  );
}
