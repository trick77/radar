// The action a level asks for, always as a word on its colour.
import type { Level } from "../api/types";

export const levels: Level[] = ["now", "soon", "watch"];

export const levelLabel: Record<Level | "clear", string> = {
  now: "Patch now",
  soon: "Patch soon",
  watch: "Watch",
  clear: "Nothing to do",
};

export function isLevel(s: string | null | undefined): s is Level {
  return s === "now" || s === "soon" || s === "watch";
}

export function LevelBadge({ level }: { level: Level | "clear" }) {
  return <span className={`do do-${level}`}>{levelLabel[level]}</span>;
}

// ActionBadge is a product's Action. Before its first scan is complete Radar
// cannot know there is nothing to do, so a clear level reads as the scan; a
// level found so far keeps its badge, with a note that more may follow.
export function ActionBadge({
  level,
  baselined,
}: {
  level: Level | "clear";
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
  level: Level | "clear";
  baselined: boolean;
}): boolean {
  return p.baselined || p.level !== "clear";
}
