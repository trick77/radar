// StatTile is one figure with its name above and a line below.
import type { ReactNode } from "react";

// Bone holds the place of some text; it sits in the line, so the line keeps its
// height.
export function Bone({ w }: { w: number }) {
  return <span className="bone skeleton" style={{ width: w }} />;
}

export function StatTile({
  label,
  value,
  unit,
  spark,
  from,
  children,
}: {
  label: string;
  // undefined while it loads, null when it is not known.
  value: string | null | undefined;
  unit?: string;
  // A small chart to the right of the figure.
  spark?: ReactNode;
  // The narrowest screen it shows on, a phone without it.
  from?: "tablet" | "desktop";
  children?: ReactNode;
}) {
  const loading = value === undefined;
  return (
    <div
      className={from ? `fig fig-${from}` : "fig"}
      role="group"
      aria-label={label}
    >
      <div className="fig-l">{label}</div>
      <div className="fig-row">
        <div className="fig-v">
          {loading ? <Bone w={64} /> : (value ?? "—")}
          {value && unit && <small>{unit}</small>}
        </div>
        {spark}
      </div>
      <div className="fig-d">{loading ? <Bone w={110} /> : children}</div>
    </div>
  );
}

// TileSpark is a tile's small line over a row of days, the last one marked.
// null is a day nobody counted: the line goes on past it.
export function TileSpark({
  values,
  label,
}: {
  values: (number | null)[];
  label: string;
}) {
  const known = values.flatMap((v, i) => (v === null ? [] : [{ v, i }]));
  // One point is no course.
  if (known.length < 2) return null;
  const low = Math.min(...known.map((k) => k.v));
  const high = Math.max(...known.map((k) => k.v));
  const px = (n: number) => Math.round(n * 10) / 10;
  const points = known.map(({ v, i }) => ({
    x: px(4 + (i * 76) / (values.length - 1)),
    // A flat line runs through the middle.
    y: high > low ? px(16 - ((v - low) / (high - low)) * 12) : 10,
  }));
  const last = points[points.length - 1];
  return (
    <svg
      className="fig-spark"
      viewBox="0 0 84 20"
      role="img"
      aria-label={label}
    >
      <polyline points={points.map((p) => `${p.x},${p.y}`).join(" ")} />
      <circle cx={last.x} cy={last.y} r="4" />
    </svg>
  );
}
