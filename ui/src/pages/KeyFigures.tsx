// The overview's key figures: one row of tiles that never wraps, a narrower
// screen shows fewer of them.
import type { CSSProperties, ReactNode } from "react";

import type { Overview } from "../api/types";
import { age, RelTime, useNow } from "../components/RelTime";
import { StatTile, TileSpark } from "../components/StatTile";

// Oldest is the action open for longest, what in a few words.
export type Oldest = { since: string; what: string };

const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

// split parts "17 days" into the figure and its unit.
function split(text: string): { value: string; unit?: string } {
  if (text === "under an hour") return { value: "<1", unit: "h" };
  const [value, unit] = text.split(" ");
  return { value, unit };
}

// Moved says how the open findings changed within a week, which only the daily
// count of that day can tell.
function Moved({ open }: { open: (number | null)[] }) {
  const today = open[open.length - 1];
  const then = open[open.length - 8];
  if (typeof today !== "number" || typeof then !== "number")
    return "no count from a week ago";
  if (today === then) return "as many as a week ago";
  return (
    <>
      <b>{today > then ? `+${today - then}` : `−${then - today}`}</b> vs. a week
      ago
    </>
  );
}

function addresses({ watched }: Overview["network"]): ReactNode {
  if (watched.length === 0) return "none added yet";
  const of = (s: (typeof watched)[number]["standing"]) =>
    watched.filter((w) => w.standing === s).length;
  const [listed, muted, unchecked] = [
    of("listed"),
    of("muted"),
    of("unchecked"),
  ];
  if (unchecked === watched.length) return "none checked yet";
  return (
    <>
      {listed > 0 && (
        <>
          <b>{listed}</b> listed
        </>
      )}
      {listed + muted === 0 && "none listed"}
      {muted > 0 && `${listed > 0 ? ", " : ""}${muted} listed but muted`}
      {unchecked > 0 && `, ${unchecked} not checked`}
    </>
  );
}

function Read({ data }: { data: Overview }) {
  const { lastChecked } = data.network;
  if (lastChecked)
    return (
      <>
        feeds read <RelTime at={lastChecked} />
      </>
    );
  return "no feed read yet";
}

// KeyFigures without data is the row while it loads.
export function KeyFigures({
  data,
  oldest,
  style,
}: {
  data?: Overview;
  oldest?: Oldest;
  style?: CSSProperties;
}) {
  const now = useNow();
  const f = data?.figures;
  const hosts = f?.hosts;
  const closed = f?.closed.reduce((sum, n) => sum + n, 0);
  const median = f?.closedMedianHours;
  const sources = data?.sources ?? [];
  // A figure stays undefined until the data is there, null is not known.
  const of = (part: number, all: number) =>
    data && (all === 0 ? null : `${part} of ${all}`);
  const waited = oldest && split(age(oldest.since, now));
  return (
    <section className="figs" aria-label="Key figures" style={style}>
      <StatTile
        label="Hosts reporting"
        value={hosts && of(hosts.reporting, hosts.total)}
      >
        {data && hosts && hosts.total > 0
          ? `${count(data.products.length, "product")}, ${count(hosts.containers, "container")}`
          : "no host added yet"}
      </StatTile>
      <StatTile
        label="Open findings"
        value={f && String(f.open[f.open.length - 1])}
        spark={
          f && (
            <TileSpark
              values={f.open}
              label="Open findings per day, last 30 days"
            />
          )
        }
      >
        {f && <Moved open={f.open} />}
      </StatTile>
      <StatTile
        label="Oldest action"
        from="tablet"
        value={data && (waited?.value ?? null)}
        unit={waited?.unit}
      >
        {oldest?.what ?? "nothing to do"}
      </StatTile>
      <StatTile
        label="Closed, last 30 days"
        from="tablet"
        value={closed?.toString()}
        spark={
          f && (
            <TileSpark
              values={f.closed}
              label="Findings closed per day, last 30 days"
            />
          )
        }
      >
        {typeof median === "number" ? (
          <>
            <b>{age(new Date(0).toISOString(), median * 3_600_000)}</b> open in
            the median
          </>
        ) : (
          "none closed"
        )}
      </StatTile>
      <StatTile
        label="Addresses watched"
        from="desktop"
        value={data && String(data.network.entries)}
      >
        {data && addresses(data.network)}
      </StatTile>
      <StatTile
        label="Sources working"
        from="desktop"
        value={of(sources.filter((s) => s.healthy).length, sources.length)}
      >
        {data && <Read data={data} />}
      </StatTile>
    </section>
  );
}
