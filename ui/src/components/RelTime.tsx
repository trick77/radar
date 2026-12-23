// Times as people read them: "5 min ago", "16 days", "19.11.2026".
import { useSyncExternalStore } from "react";

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

// The clock relative times are measured against, refreshed twice a minute
// while anything shows one.
let now = Date.now();
const clockListeners = new Set<() => void>();
let clock: number | undefined;

function subscribeClock(onTick: () => void): () => void {
  clockListeners.add(onTick);
  if (clock === undefined) {
    now = Date.now();
    clock = window.setInterval(() => {
      now = Date.now();
      clockListeners.forEach((l) => l());
    }, 30_000);
  }
  return () => {
    clockListeners.delete(onTick);
    if (clockListeners.size === 0) {
      window.clearInterval(clock);
      clock = undefined;
    }
  };
}

export function useNow(): number {
  return useSyncExternalStore(subscribeClock, () => now);
}

function plural(n: number, unit: string): string {
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

// formatDate is the local date as dd.mm.yyyy.
export function formatDate(iso: string): string {
  const d = new Date(iso);
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}`;
}

// formatDateTime is the local date and time as dd.mm.yyyy hh:mm.
export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return `${formatDate(iso)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// relative says how long ago (or how far ahead) iso is, falling back to the
// date beyond a month.
export function relative(iso: string, at: number): string {
  const diff = at - new Date(iso).getTime();
  const abs = Math.abs(diff);
  if (Number.isNaN(diff)) return "";
  if (abs < minute) return "just now";
  if (abs >= 30 * day) return formatDate(iso);
  let span: string;
  if (abs < hour) span = `${Math.floor(abs / minute)} min`;
  else if (abs < day) span = `${Math.floor(abs / hour)} h`;
  else span = plural(Math.floor(abs / day), "day");
  return diff > 0 ? `${span} ago` : `in ${span}`;
}

// age is how long something has been open: "under an hour", "5 h", "16 days".
export function age(iso: string, at: number): string {
  const diff = at - new Date(iso).getTime();
  if (Number.isNaN(diff)) return "";
  if (diff < hour) return "under an hour";
  if (diff < day) return `${Math.floor(diff / hour)} h`;
  return plural(Math.floor(diff / day), "day");
}

// span is age in the unit a sentence would use: days up to two months, then
// months, then years.
export function span(iso: string, at: number): string {
  const days = Math.floor((at - new Date(iso).getTime()) / day);
  if (Number.isNaN(days) || days < 61) return age(iso, at);
  const months = Math.floor(days / 30.44);
  return months < 24
    ? plural(months, "month")
    : plural(Math.floor(months / 12), "year");
}

export function RelTime({ at, className }: { at: string; className?: string }) {
  const clockNow = useNow();
  return (
    <time dateTime={at} title={formatDateTime(at)} className={className}>
      {relative(at, clockNow)}
    </time>
  );
}
