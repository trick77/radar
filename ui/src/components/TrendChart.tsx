// Open findings per week as stacked bars: low at the bottom, urgent on top.
import { useEffect, useRef, useState, type RefObject } from "react";

import type { Level, TrendPoint } from "../api/types";

// trendLabel names a series. The chart counts findings by their stored level
// (severity, KEV, EPSS), not by what to do: a critical without a stable fix
// is urgent here, yet not "patch now".
export const trendLabel: Record<Level, string> = {
  now: "urgent",
  soon: "high",
  watch: "low",
};

// weekText is one week's counts in words.
function weekText(p: TrendPoint): string {
  return `${p.now} ${trendLabel.now}, ${p.soon} ${trendLabel.soon}, ${p.watch} ${trendLabel.watch}`;
}

// defaultWidth is the drawing width until the element has been measured.
const defaultWidth = 1000;
const H = 190;
const L = 34;
const T = 10;
const B = 22;
// minSlots keeps a young history from drawing one bar across the whole width.
const minSlots = 12;
const months = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

// gridStep is a round step of which four reach max.
export function gridStep(max: number): number {
  const raw = Math.max(max, 1) / 4;
  const mag = 10 ** Math.floor(Math.log10(raw));
  for (const m of [1, 2, 5, 10]) {
    if (m * mag >= raw) return Math.max(1, m * mag);
  }
  return Math.max(1, 10 * mag);
}

function weekLabel(week: string): string {
  const [, m, d] = week.split("-").map(Number);
  return `${d} ${months[m - 1] ?? ""}`;
}

const stack: Level[] = ["watch", "soon", "now"];

// useWidth is the element's width in CSS pixels, so the chart draws at its
// real size and its text stays legible on a phone.
function useWidth(): [RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => {
      setWidth(Math.round(entry.contentRect.width));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

export function TrendChart({ points }: { points: TrendPoint[] }) {
  const [ref, measured] = useWidth();
  const W = measured > 0 ? Math.max(240, measured) : defaultWidth;
  const n = points.length;
  const slots = Math.max(minSlots, n);
  const top = Math.max(0, ...points.map((p) => p.now + p.soon + p.watch));
  const step = gridStep(top);
  const max = step * 4;
  const ph = H - T - B;
  const slot = (W - L) / slots;
  const bw = Math.max(3, slot - Math.min(8, slot / 3));
  // Week labels need about 50 px each.
  const every = Math.max(1, Math.ceil(50 / slot));
  const last = points[n - 1];

  return (
    <div className="trend" ref={ref}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        role="img"
        aria-label={
          last
            ? `Open findings per week; week of ${last.week}: ${weekText(last)}`
            : "Open findings per week: no data yet"
        }
      >
        {[0, 1, 2, 3, 4].map((g) => {
          const y = T + ph - (g / 4) * ph;
          return (
            <g key={g}>
              <line x1={L} x2={W} y1={y} y2={y} className="grid" />
              <text x={L - 8} y={y + 4} textAnchor="end">
                {g * step}
              </text>
            </g>
          );
        })}
        {points.map((p, i) => {
          const x = L + (slots - n + i) * slot + (slot - bw) / 2;
          let y0 = T + ph;
          return (
            <g key={p.week}>
              <title>{`Week of ${p.week}: ${weekText(p)}`}</title>
              {stack.map((lv) => {
                const h = (p[lv] / max) * ph;
                if (h <= 0) return null;
                y0 -= h;
                return (
                  <rect
                    key={lv}
                    x={x}
                    y={y0}
                    width={bw}
                    height={Math.max(1, h - 1.5)}
                    rx={2}
                    className={`bar-${lv}`}
                  />
                );
              })}
              {(n - 1 - i) % every === 0 && (
                <text
                  x={x + bw / 2 + 24 > W ? W : x + bw / 2}
                  y={H - 5}
                  textAnchor={x + bw / 2 + 24 > W ? "end" : "middle"}
                >
                  {weekLabel(p.week)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="legend">
        {stack
          .slice()
          .reverse()
          .map((lv) => (
            <span key={lv}>
              <span className={`sw sw-${lv}`} aria-hidden="true" />
              {trendLabel[lv]}
            </span>
          ))}
        {n < 2 && <span>History builds up from today</span>}
      </div>
    </div>
  );
}
