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

// ActionBadge is a product's Action: before its first scan is complete Radar
// cannot know there is nothing to do, so a clear level reads as the scan.
export function ActionBadge({
  level,
  baselined,
}: {
  level: Level | "clear";
  baselined: boolean;
}) {
  if (level === "clear" && !baselined) {
    return (
      <span className="text-muted whitespace-nowrap">First scan running</span>
    );
  }
  return <LevelBadge level={level} />;
}
