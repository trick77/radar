// How long findings have been open: one bar per finding on an axis of the last
// 26 weeks that ends today. Open bars reach today, closed ones are grey.
import type { Action, ExposureRow } from "../api/types";
import { age } from "./RelTime";

const day = 24 * 3_600_000;
const windowMs = 26 * 7 * day;

// An own image can have hundreds of findings; the rest is said as a number.
export const maxOpenBars = 12;
const maxClosedBars = 4;

const monthNames = [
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

// position is where a time falls on the axis, in percent, held to its ends.
export function position(at: number, now: number): number {
  return Math.min(100, Math.max(0, ((at - now + windowMs) / windowMs) * 100));
}

// months are the first days of a month on the axis.
export function months(now: number): { name: string; at: number }[] {
  const out: { name: string; at: number }[] = [];
  const first = new Date(now - windowMs);
  for (let i = 1; ; i++) {
    const d = new Date(first.getFullYear(), first.getMonth() + i, 1);
    if (d.getTime() > now) return out;
    out.push({
      name: monthNames[d.getMonth()],
      at: position(d.getTime(), now),
    });
  }
}

// AxisLabels names the months; one too close to "today" stays out, on a narrow
// axis (axis-late) from further away.
export function AxisLabels({ now }: { now: number }) {
  return (
    <div className="axis" aria-hidden="true">
      {months(now)
        .filter((m) => m.at < 86)
        .map((m) => (
          <span
            key={m.at}
            className={m.at > 68 ? "axis-late" : undefined}
            style={{ left: `${m.at}%` }}
          >
            {m.name}
          </span>
        ))}
      <span className="axis-now">today</span>
    </div>
  );
}

function Bar({ row, now }: { row: ExposureRow; now: number }) {
  const from = position(Date.parse(row.from), now);
  const to = row.to === null ? 100 : position(Date.parse(row.to), now);
  const kind = row.to === null ? row.action : "closed";
  return (
    <div className={`xbar xbar-${kind}`}>
      <i style={{ left: `${from}%`, width: `${to - from}%` }} />
      {row.to !== null && <b style={{ left: `${to}%` }} />}
    </div>
  );
}

const count = (n: number) => `${n} open ${n === 1 ? "finding" : "findings"}`;

// ExposureBars draws a product's bars, the closed ones on top; rows come most
// urgent first, so the bars left out are the least urgent.
export function ExposureBars({
  rows,
  name,
  now,
}: {
  rows: ExposureRow[];
  name: string;
  now: number;
}) {
  const open = rows.filter((r) => r.to === null);
  const closed = rows
    .filter((r) => r.to !== null)
    .sort((a, b) => Date.parse(b.to ?? "") - Date.parse(a.to ?? ""))
    .slice(0, maxClosedBars);
  const label =
    open.length === 0
      ? `${name}: nothing open`
      : `${name}: ${count(open.length)}, the most urgent open for ${age(open[0].from, now)}`;
  const more = open.length - maxOpenBars;
  return (
    <div className="xplot">
      {months(now).map((m) => (
        <i
          key={m.at}
          className="xgrid"
          aria-hidden="true"
          style={{ left: `${m.at}%` }}
        />
      ))}
      <div className="xbars" role="img" aria-label={label}>
        {[...closed, ...open.slice(0, maxOpenBars)].map((r, i) => (
          <Bar key={`${r.vulnId}-${i}`} row={r} now={now} />
        ))}
      </div>
      {more > 0 && <div className="xmore">{more} more open</div>}
    </div>
  );
}

// Swatch is an action's bar as a key: colour, height and pattern as drawn.
export function Swatch({ action }: { action: Action | "closed" }) {
  return (
    <span className={`xbar xbar-${action} xkey`} aria-hidden="true">
      <i />
    </span>
  );
}

const keyWords: [Action | "closed", string][] = [
  ["now", "now"],
  ["soon", "soon"],
  ["nofix", "no fix"],
  ["watch", "watch"],
  ["closed", "closed"],
];

// ExposureKey says what the bars' colours mean.
export function ExposureKey() {
  return (
    <div className="key">
      {keyWords.map(([action, word]) => (
        <span key={action}>
          <Swatch action={action} />
          {word}
        </span>
      ))}
    </div>
  );
}
