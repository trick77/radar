// How the count of a block moved over the last 30 days, and the arithmetic of
// comparing it with an earlier day.
import type { NetworkDay } from "../api/types";

const dayMs = 24 * 60 * 60 * 1000;
// windowDays is how far back the line goes: what the hub sends.
const windowDays = 30;
const width = 150;
const height = 34;

// dayNumber counts the days since 1970, UTC, of a day (2006-01-02) or a time.
export function dayNumber(at: string | number): number {
  const ms = typeof at === "number" ? at : Date.parse(`${at}T00:00:00Z`);
  return Math.floor(ms / dayMs);
}

// Point is a count on a day.
type Point = { day: number; listed: number };

// series is the trend with what is listed now as today's count; with null,
// when that is no full count, the trend ends where it ends.
function series(
  trend: NetworkDay[],
  listed: number | null,
  now: number,
): Point[] {
  const today = dayNumber(now);
  const out = trend
    .map((d) => ({ day: dayNumber(d.day), listed: d.listed }))
    .filter(
      (p) =>
        p.day >= today - windowDays &&
        (listed === null ? p.day <= today : p.day < today),
    );
  if (listed !== null) out.push({ day: today, listed });
  return out;
}

// before is the last count at least back days old, undefined when the trend
// does not reach that far.
export function before(
  trend: NetworkDay[],
  back: number,
  now: number,
): number | undefined {
  const limit = dayNumber(now) - back;
  return lastOf(trend, (d) => dayNumber(d.day) <= limit)?.listed;
}

function lastOf<T>(xs: T[], want: (x: T) => boolean): T | undefined {
  return xs.filter(want).pop();
}

// counted is for how many days the trend has counts, today included.
export function counted(trend: NetworkDay[], now: number): number {
  const first = trend[0];
  return first ? dayNumber(now) - dayNumber(first.day) + 1 : 1;
}

// Spark draws the line from zero, so a block that moves between 11 and 14 is
// a flat line and no storm. back marks the day the count is compared with.
export function Spark({
  trend,
  listed,
  back,
  now,
}: {
  trend: NetworkDay[];
  listed: number | null;
  back: number;
  now: number;
}) {
  const points = series(trend, listed, now);
  if (points.length < 2) return null;
  const today = dayNumber(now);
  const counts = points.map((p) => p.listed);
  const max = Math.max(1, ...counts);
  const x = (day: number) => ((day - today + windowDays) / windowDays) * width;
  const y = (n: number) => height - 3 - (n / max) * (height - 6);
  const then = lastOf(points, (p) => p.day <= today - back);
  const last = points[points.length - 1];
  return (
    <div className="spark">
      <svg viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
        {then && (
          <>
            <line
              className="spark-then"
              x1={x(then.day)}
              x2={x(then.day)}
              y1={0}
              y2={height}
            />
            <circle
              className="spark-from"
              cx={x(then.day)}
              cy={y(then.listed)}
              r={2.5}
            />
          </>
        )}
        <polyline
          className="spark-line"
          points={points
            .map((p) => `${x(p.day).toFixed(1)},${y(p.listed).toFixed(1)}`)
            .join(" ")}
        />
        <circle
          className="spark-now"
          cx={x(last.day)}
          cy={y(last.listed)}
          r={2.5}
        />
      </svg>
      <div className="spark-cap">
        <span>30 days</span>
        <span>
          {Math.min(...counts).toLocaleString("en-US")}–
          {Math.max(...counts).toLocaleString("en-US")}
        </span>
      </div>
    </div>
  );
}
