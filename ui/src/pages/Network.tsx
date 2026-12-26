// The network page: the watched addresses, domains and subnets, each with the
// announced network around it and how much of that is listed. Clean is the
// rule, so it is said once for all of them; only a listed or an unchecked
// entry gets words of its own.
import { useState } from "react";

import { deleteEntry, getNetwork } from "../api/client";
import type {
  EntryRow,
  ListingRow,
  NetworkCounts,
  NetworkList,
  NetworkRow,
} from "../api/types";
import { AddEntry } from "../components/AddEntry";
import { BlockStrip } from "../components/BlockStrip";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { feedsText, ListingBadge } from "../components/Listing";
import { NetVerdict } from "../components/NetVerdict";
import { age, span, useNow } from "../components/RelTime";
import { before, counted, Spark } from "../components/Spark";
import { useApi } from "../data";
import { Link, usePageTitle } from "../router";

// unchecked is an entry that can not be called clean: never matched against a
// feed, or a domain that leads nowhere.
function unchecked(e: EntryRow): boolean {
  return (
    e.listings.length === 0 &&
    (!e.lastChecked || (e.error !== "" && e.addresses.length === 0))
  );
}

// countsOf is what the overview gets from the hub, from the entries.
function countsOf(entries: EntryRow[]): NetworkCounts {
  const byId = new Map(
    entries.flatMap((e) => e.listings).map((l) => [l.id, l]),
  );
  const checks = entries
    .map((e) => e.lastChecked)
    .filter((c) => c !== null)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  return {
    entries: entries.length,
    unchecked: entries.filter(unchecked).length,
    lastChecked: checks[0] ?? null,
    listings: [...byId.values()],
  };
}

// rank puts the listed entries first, then the unchecked ones.
function rank(e: EntryRow): number {
  if (e.listings.some((l) => !l.muted)) return 0;
  return unchecked(e) ? 1 : 2;
}

// Hit is one listing of an entry; a domain or subnet names the address.
function Hit({ e, l }: { e: EntryRow; l: ListingRow }) {
  const now = useNow();
  return (
    <div className={l.muted ? "hit text-muted" : "hit"}>
      <ListingBadge listing={l} />
      <span>
        {l.subject !== e.value && (
          <>
            <span className="ver">{l.subject}</span>{" "}
          </>
        )}
        {feedsText(l)}
      </span>
      <span className="text-muted">for {age(l.firstSeen, now)}</span>
      {l.muteToken && (
        <Link
          to={`/m/${encodeURIComponent(l.muteToken)}`}
          className="textbtn"
          aria-label={`${l.muted ? "Unmute" : "Mute"} ${l.subject}`}
        >
          {l.muted ? "Unmute" : "Mute"}
        </Link>
      )}
    </div>
  );
}

// The days a count can be compared with.
const periods = [
  { back: 1, name: "yesterday", within: "since yesterday", ago: "yesterday" },
  { back: 7, name: "7 days ago", within: "in 7 days", ago: "a week ago" },
  { back: 30, name: "30 days ago", within: "in 30 days", ago: "a month ago" },
] as const;
type Period = (typeof periods)[number];

const num = (n: number) => n.toLocaleString("en-US");

// Delta is how the count moved since the day of the period. More is no alarm
// and fewer no success: they are other people's addresses.
function Delta({ n, period }: { n: NetworkRow; period: Period }) {
  const now = useNow();
  if (n.listed === null) return null;
  // A count without every block list is lower than it is: no fall to report.
  if (n.partial)
    return <span className="delta">a block list could not be read</span>;
  const then = before(n.trend, period.back, now);
  if (then === undefined) {
    const days = counted(n.trend, now);
    return (
      <span className="delta">
        counted {days > 1 ? `for ${days} days` : "since today"}
      </span>
    );
  }
  const d = n.listed - then;
  if (d === 0) return <span className="delta">unchanged {period.within}</span>;
  const pct = then > 0 && Math.round((Math.abs(d) / then) * 100);
  return (
    <span className="delta">
      <span className={d > 0 ? "text-ink" : undefined}>
        {d > 0 ? "▲" : "▼"} {num(Math.abs(d))}
      </span>{" "}
      {pct !== false && `(${d > 0 ? "+" : "−"}${pct} %) `}
      {period.within}
    </span>
  );
}

// share is how much of an IPv4 block is listed, in percent.
function share(listed: number, size: number): string {
  const pct = (listed / size) * 100;
  return pct < 0.1 ? "under 0.1" : pct.toFixed(1);
}

// Block is an announced network the entry is in: whose it is, how much of it
// is listed, how that moved and where in it the listed sit. Other people's
// listings are information, no finding of ours: never red.
function Block({
  n,
  e,
  period,
}: {
  n: NetworkRow;
  e: EntryRow;
  period: Period;
}) {
  const now = useNow();
  const some = n.listed !== null && n.listed > 0;
  // An empty block that was empty then too has nothing to say about it.
  const moved =
    some || n.partial || (before(n.trend, period.back, now) ?? 0) > 0;
  return (
    <div className="net-block">
      <div className="blk-top">
        <div>
          <span className="ver">{n.prefix}</span>
          <span className="l2">
            {n.asName ? `${n.asName}, AS${n.asn}` : `AS${n.asn}`}
          </span>
          {n.drop && <span className="l2">on Spamhaus DROP ({n.drop})</span>}
        </div>
        {n.listed === null ? (
          <div className="text-muted">Not checked yet</div>
        ) : (
          <div className={some ? undefined : "text-muted"}>
            <span className={some ? "blk-count" : undefined}>
              {some ? `${num(n.listed)} listed` : "None listed"}
            </span>
            {moved && <Delta n={n} period={period} />}
            <span className="l2">
              {some && n.size !== null
                ? `${share(n.listed, n.size)} % of ${num(n.size)} addresses`
                : "in this block"}
              {n.own > 0 && `, ${n.own} yours`}
            </span>
          </div>
        )}
        {n.listed !== null && (some || n.trend.some((d) => d.listed > 0)) && (
          <Spark
            trend={n.trend}
            listed={n.partial ? null : n.listed}
            back={period.back}
            now={now}
          />
        )}
      </div>
      {some && <BlockStrip n={n} e={e} />}
    </div>
  );
}

const dayMs = 24 * 60 * 60 * 1000;
const pastDays = 90;

// Past is what an entry has behind it: for how long it is clean, and its stays
// on the feeds of the last 90 days as a line, a listed day red.
function Past({ e }: { e: EntryRow }) {
  const now = useNow();
  if (unchecked(e)) return null;
  const start = now - pastDays * dayMs;
  const listed = (i: number) =>
    e.past.some(
      (p) =>
        Date.parse(p.from) < start + (i + 1) * dayMs &&
        (p.until === null || Date.parse(p.until) >= start + i * dayMs),
    );
  const stays = e.past.length;
  const said = [
    e.cleanSince && `Clean for ${span(e.cleanSince, now)}`,
    stays > 0 &&
      `${e.cleanSince ? "listed" : "Listed"} ${stays === 1 ? "once" : `${stays} times`} in ${pastDays} days`,
  ].filter((s) => !!s);
  if (said.length === 0) return null;
  return (
    <>
      {stays > 0 && (
        <span className="past" aria-hidden="true">
          {Array.from({ length: pastDays }, (_, i) => (
            <i key={i} className={listed(i) ? "on" : undefined} />
          ))}
        </span>
      )}
      <span className="l2">{said.join(", ")}</span>
    </>
  );
}

function Entry({
  e,
  blocks,
  period,
  onRemoved,
}: {
  e: EntryRow;
  blocks: NetworkRow[];
  period: Period;
  onRemoved: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  // A DROP entry over the address itself, where its block does not say it.
  const drops = new Set(
    e.addresses
      .map((a) => a.drop)
      .filter((d) => d !== "" && !blocks.some((n) => n.drop === d)),
  );
  const remove = () => {
    if (!window.confirm(`Stop watching ${e.value}?`)) return;
    setBusy(true);
    setFailed("");
    deleteEntry(e.id)
      .then(onRemoved, (err: unknown) =>
        setFailed(err instanceof Error ? err.message : String(err)),
      )
      .finally(() => setBusy(false));
  };
  return (
    <li>
      <div className="net-entry">
        <span className="net-value ver">{e.value}</span>
        {e.label && <span className="l2">{e.label}</span>}
        {e.kind === "domain" &&
          e.addresses.map((a) => (
            <span key={a.address} className="l2 ver">
              {a.address}
            </span>
          ))}
        {unchecked(e) && <span className="l2">Not checked yet</span>}
        {e.error && <span className="l2 warn-t">{e.error}</span>}
        {[...drops].map((d) => (
          <span key={d} className="l2">
            on Spamhaus DROP ({d})
          </span>
        ))}
        <Past e={e} />
      </div>
      <div className="net-blocks">
        {blocks.length === 0 ? (
          <span className="text-muted">No announced network known</span>
        ) : (
          blocks.map((n) => (
            <Block key={n.prefix} n={n} e={e} period={period} />
          ))
        )}
      </div>
      <div className="net-remove">
        <button
          type="button"
          className="textbtn"
          aria-label={`Remove ${e.value}`}
          disabled={busy}
          onClick={remove}
        >
          Remove
        </button>
      </div>
      {e.listings.map((l) => (
        <Hit key={l.id} e={e} l={l} />
      ))}
      {failed && (
        <div role="alert" className="hit bad-t">
          Could not remove: {failed}
        </div>
      )}
    </li>
  );
}

// around are the networks with an entry in them that were counted.
function around(networks: NetworkRow[]): NetworkRow[] {
  return networks.filter((n) => n.entries.length > 0 && n.listed !== null);
}

// Around says how much is listed in the networks around the entries, all of
// them together, and how that moved where it can be told.
function Around({
  networks,
  period,
}: {
  networks: NetworkRow[];
  period: Period;
}) {
  const now = useNow();
  const nets = around(networks);
  if (nets.length === 0) return null;
  // A network inside another one is counted with that one already.
  const outer = nets.filter(
    (n) => !n.inside.some((p) => nets.some((o) => o.prefix === p)),
  );
  const total = outer.reduce((s, n) => s + (n.listed ?? 0), 0);
  // One count that is too low makes the sum say nothing of how it moved.
  const whole = outer.every((n) => !n.partial);
  const moves = outer.flatMap((n) => {
    const then = before(n.trend, period.back, now);
    return then === undefined || !whole ? [] : [(n.listed ?? 0) - then];
  });
  const d = moves.reduce((s, m) => s + m, 0);
  const where = `in ${nets.length} ${nets.length === 1 ? "network" : "networks"}`;
  return (
    <p className="lead lead-line lead-more">
      Around you: <b>{total > 0 ? `${num(total)} listed` : "none listed"}</b>{" "}
      {where}
      {moves.length > 0 &&
        (d === 0 ? (
          <>, as many as {period.ago}</>
        ) : (
          <>
            ,{" "}
            <b>
              {num(Math.abs(d))} {d > 0 ? "more" : "fewer"}
            </b>{" "}
            than {period.ago}
          </>
        ))}
    </p>
  );
}

function Entries({
  data: { entries, networks },
  period,
  onPeriod,
  onRemoved,
}: {
  data: NetworkList;
  period: Period;
  onPeriod: (p: Period) => void;
  onRemoved: () => void;
}) {
  if (entries.length === 0)
    return (
      <div className="panel nets-panel">
        <Empty>Nothing watched yet. Add an address, domain or subnet.</Empty>
      </div>
    );
  return (
    <>
      {around(networks).length > 0 && (
        <div className="net-period" role="group" aria-label="Compared with">
          <span>Listed neighbours, compared with</span>
          {periods.map((p) => (
            <button
              key={p.back}
              type="button"
              aria-pressed={p === period}
              onClick={() => onPeriod(p)}
            >
              {p.name}
            </button>
          ))}
        </div>
      )}
      <ul className="panel nets-panel plainlist nets">
        {entries
          .slice()
          .sort((a, b) => rank(a) - rank(b))
          .map((e) => (
            <Entry
              key={e.id}
              e={e}
              blocks={networks.filter((n) => n.entries.includes(e.id))}
              period={period}
              onRemoved={onRemoved}
            />
          ))}
      </ul>
    </>
  );
}

function Bones({ w, l2 }: { w: number; l2: number }) {
  return (
    <div>
      <span className="bone skeleton" style={{ width: w }} />
      <span className="l2">
        <span className="bone skeleton" style={{ width: l2 }} />
      </span>
    </div>
  );
}

function Loading() {
  return (
    <ul className="panel nets-panel plainlist nets" aria-hidden="true">
      <li>
        <Bones w={130} l2={70} />
        <div className="net-blocks">
          <div className="net-block">
            <div className="blk-top">
              <Bones w={130} l2={190} />
              <Bones w={70} l2={80} />
            </div>
          </div>
        </div>
      </li>
    </ul>
  );
}

export function NetworkPage() {
  usePageTitle("Network");
  const { data, error, reload } = useApi(getNetwork, []);
  const [period, setPeriod] = useState<Period>(periods[1]);
  return (
    <>
      <div className="net-head">
        <div>
          <h1 className="sr-only">Network</h1>
          <p className="lead lead-line">
            {data
              ? data.entries.length > 0 && (
                  <NetVerdict counts={countsOf(data.entries)} />
                )
              : !error && (
                  <span
                    className="bone skeleton"
                    style={{ width: 210 }}
                    aria-hidden="true"
                  />
                )}
          </p>
          {data && <Around networks={data.networks} period={period} />}
        </div>
        <AddEntry onAdded={reload} />
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Entries
          data={data}
          period={period}
          onPeriod={setPeriod}
          onRemoved={reload}
        />
      ) : (
        !error && <Loading />
      )}
    </>
  );
}
