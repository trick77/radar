// What was open over the last 30 days: a row per product or listed address, a
// segment per level from the day it began, the most urgent on top.
import type { ReactNode } from "react";

import type {
  Action,
  ExposureRow,
  ListingRow,
  Overview,
  ProductRow,
  WatchedRow,
} from "../api/types";
import { Link } from "../router";
import { actions } from "./LevelBadge";
import { age, useNow } from "./RelTime";

const day = 24 * 3_600_000;
const windowMs = 30 * day;

type Level = Action | "muted";

// levels are most urgent first, as the rows are sorted; drawn in reverse.
const levels: Level[] = [...actions, "muted"];

const levelWord: Record<Level, string> = {
  now: "now",
  soon: "soon",
  nofix: "no fix yet",
  watch: "to watch",
  muted: "muted",
};

type Span = { level: Level; from: string; to: string | null };

// HistoryRow has its spans in drawing order: one per level when something is
// open, otherwise every one that ended, the latest end last.
export type HistoryRow = {
  key: string;
  name: string;
  href: string;
  address: boolean;
  open: boolean;
  spans: Span[];
};

const ms = (iso: string | null) => Date.parse(iso ?? "");

function layers(open: Span[]): Span[] {
  return [...levels].reverse().flatMap((level) => {
    const own = open.filter((s) => s.level === level);
    if (own.length === 0) return [];
    return [own.reduce((a, b) => (ms(b.from) < ms(a.from) ? b : a))];
  });
}

const exposureSpan = (r: ExposureRow): Span => ({
  level: r.muted ? "muted" : r.action,
  from: r.from,
  to: r.to,
});

const listingSpan = (l: ListingRow): Span => ({
  level: l.muted ? "muted" : "now",
  from: l.firstSeen,
  to: l.resolvedAt,
});

const last = (r: HistoryRow) => r.spans[r.spans.length - 1];

function byUrgency(a: HistoryRow, b: HistoryRow): number {
  return (
    levels.indexOf(last(a).level) - levels.indexOf(last(b).level) ||
    ms(last(b).from) - ms(last(a).from) ||
    a.name.localeCompare(b.name)
  );
}

function byEnd(a: HistoryRow, b: HistoryRow): number {
  return ms(last(b).to) - ms(last(a).to) || a.name.localeCompare(b.name);
}

// historyRows are the rows, the open ones first, what has none (quiet) and what
// has only closed ones. The hub sends 26 weeks; what ended before the window is
// dropped here.
export function historyRows(
  o: Overview,
  now: number,
): {
  rows: HistoryRow[];
  quietProducts: ProductRow[];
  quietEntries: WatchedRow[];
  closedProducts: ProductRow[];
  closedEntries: WatchedRow[];
} {
  const inWindow = (to: string | null) =>
    to === null || ms(to) >= now - windowMs;
  const rows: HistoryRow[] = [];
  const add = (row: Omit<HistoryRow, "open" | "spans">, all: Span[]) => {
    const open = all.filter((s) => s.to === null);
    rows.push({
      ...row,
      open: open.length > 0,
      spans:
        open.length > 0
          ? layers(open)
          : [...all].sort((a, b) => ms(a.to) - ms(b.to)),
    });
  };

  const quietProducts: ProductRow[] = [];
  const closedProducts: ProductRow[] = [];
  for (const p of o.products) {
    const spans = (o.exposure[p.id] ?? [])
      .filter((r) => inWindow(r.to))
      .map(exposureSpan);
    if (spans.length === 0) {
      quietProducts.push(p);
      continue;
    }
    if (spans.every((s) => s.to !== null)) closedProducts.push(p);
    add(
      {
        key: `p${p.id}`,
        name: p.name,
        href: `/p/${encodeURIComponent(p.id)}`,
        address: false,
      },
      spans,
    );
  }

  const listings = [...o.network.listings, ...o.network.ended].filter((l) =>
    inWindow(l.resolvedAt),
  );
  const bySubject = new Map<string, Span[]>();
  for (const l of listings) {
    bySubject.set(l.subject, [
      ...(bySubject.get(l.subject) ?? []),
      listingSpan(l),
    ]);
  }
  for (const [subject, spans] of bySubject) {
    add(
      { key: `l${subject}`, name: subject, href: "/network", address: true },
      spans,
    );
  }
  const seen = new Set(listings.flatMap((l) => l.entryIds));
  const listed = new Set(o.network.listings.flatMap((l) => l.entryIds));

  return {
    rows: [
      ...rows.filter((r) => r.open).sort(byUrgency),
      ...rows.filter((r) => !r.open).sort(byEnd),
    ],
    quietProducts,
    quietEntries: o.network.watched.filter((w) => !seen.has(w.id)),
    closedProducts,
    closedEntries: o.network.watched.filter(
      (w) => seen.has(w.id) && !listed.has(w.id),
    ),
  };
}

// position is where a time falls on the axis, in percent, held to its ends.
function position(at: number, now: number): number {
  return Math.min(100, Math.max(0, ((at - now + windowMs) / windowMs) * 100));
}

// weeks are the grid lines before today; every second gives way on a narrow
// axis.
function weeks(now: number): { name: string; at: number; late: boolean }[] {
  return [28, 21, 14, 7].map((days) => {
    const d = new Date(now);
    d.setDate(d.getDate() - days);
    return {
      name: `${d.getDate()} ${d.toLocaleString("en-US", { month: "short" })}`,
      at: position(d.getTime(), now),
      late: days % 14 !== 0,
    };
  });
}

function rowText(r: HistoryRow, now: number): string {
  if (!r.open)
    return `${r.name}: nothing open, closed ${age(last(r).to ?? "", now)} ago`;
  const parts = [...r.spans]
    .reverse()
    .map((s) => `${levelWord[s.level]}, open for ${age(s.from, now)}`);
  return `${r.name}: ${parts.join("; ")}`;
}

// Held at its right end, so one too short to see grows to the left.
function Segment({ span: s, now }: { span: Span; now: number }) {
  const from = position(ms(s.from), now);
  const to = s.to === null ? 100 : position(ms(s.to), now);
  return (
    <i
      className={`is-${s.to === null ? s.level : "closed"}`}
      style={{ right: `${100 - to}%`, width: `${to - from}%` }}
    />
  );
}

function Row({ row: r, now }: { row: HistoryRow; now: number }) {
  const text = rowText(r, now);
  return (
    <li className={r.open ? undefined : "over"}>
      <div className="hist-name">
        <Link
          to={r.href}
          className={r.address ? "ver" : undefined}
          title={r.name}
        >
          {r.name}
        </Link>
      </div>
      <div className="hist-bar" role="img" aria-label={text} title={text}>
        {r.spans.map((s, i) => (
          <Segment key={i} span={s} now={now} />
        ))}
      </div>
    </li>
  );
}

function Chart({ now, children }: { now: number; children: ReactNode }) {
  const lines = weeks(now);
  return (
    <div className="hist">
      <div className="hist-plot">
        <div className="hist-lines" aria-hidden="true">
          {lines.map((w) => (
            <i key={w.at} className="xgrid" style={{ left: `${w.at}%` }} />
          ))}
          <i className="xgrid hist-today" />
        </div>
        <ul className="plainlist hist-rows">{children}</ul>
      </div>
      <div className="axis hist-axis" aria-hidden="true">
        {lines.map((w) => (
          <span
            key={w.at}
            className={w.late ? "axis-late" : undefined}
            style={{ left: `${w.at}%` }}
          >
            {w.name}
          </span>
        ))}
        <span className="axis-now">today</span>
      </div>
    </div>
  );
}

export function History({ rows, now }: { rows: HistoryRow[]; now: number }) {
  if (rows.length === 0)
    return <p className="hist hist-none">Nothing was open in these 30 days.</p>;
  return (
    <Chart now={now}>
      {rows.map((r) => (
        <Row key={r.key} row={r} now={now} />
      ))}
    </Chart>
  );
}

// HistoryBones has the measures of a History of n rows.
export function HistoryBones({ n }: { n: number }) {
  const now = useNow();
  if (n === 0)
    return (
      <p className="hist hist-none">
        <span className="bone skeleton" style={{ width: 240 }} />
      </p>
    );
  return (
    <Chart now={now}>
      {Array.from({ length: n }, (_, i) => (
        <li key={i}>
          <div className="hist-name">
            <span className="bone skeleton" style={{ width: 110 }} />
          </div>
          <div className="hist-bar">
            <i className="skeleton" style={{ right: 0, width: "60%" }} />
          </div>
        </li>
      ))}
    </Chart>
  );
}
