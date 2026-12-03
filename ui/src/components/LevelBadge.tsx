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
