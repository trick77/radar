// The overview: what was open over the last 30 days, then what needs action. All
// of it comes with one answer, and the list of open length stands last, so
// nothing moves once the page is there.
import { Fragment, useEffect, useState, type ReactNode } from "react";

import type {
  Action,
  ListingRow,
  NewestFinding,
  Overview,
  ProductRow,
  WatchedRow,
} from "../api/types";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { History, HistoryBones, historyRows } from "../components/History";
import { actions, LevelBadge } from "../components/LevelBadge";
import { feedsText, ListingBadge } from "../components/Listing";
import { age, useNow } from "../components/RelTime";
import type { ApiState } from "../data";
import { Link, usePageTitle } from "../router";
import {
  beingChecked,
  clip,
  closesText,
  findingsStale,
  names,
  scanIncomplete,
} from "./Software";

// The other pages and components import these from here.
export {
  beingChecked,
  clip,
  rowClick,
  scanIncomplete,
  scanNotes,
} from "./Software";

const productUrl = (id: string) => `/p/${encodeURIComponent(id)}`;

function halfChecked(p: ProductRow): boolean {
  return !p.baselined || beingChecked(p) || scanIncomplete(p);
}

const historyTitle = "Open over the last 30 days";

// The number of rows of the last visit, so the placeholder is as tall as what
// replaces it.
const rowsKey = "radar.rows";

function lastRows(): number {
  try {
    const n = parseInt(localStorage.getItem(rowsKey) ?? "", 10);
    return n >= 0 && n < 1000 ? n : 8;
  } catch {
    return 8;
  }
}

const count = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;

// Closing counts what has no row in the history and names what was not fully
// looked at, of that and of what has only a closed row.
function Closing({
  data: { products, network },
  quietProducts,
  quietEntries,
  closedProducts,
  closedEntries,
}: {
  data: Overview;
  quietProducts: ProductRow[];
  quietEntries: WatchedRow[];
  closedProducts: ProductRow[];
  closedEntries: WatchedRow[];
}) {
  const quiet = [
    quietProducts.length > 0 &&
      count(quietProducts.length, "product", "products"),
    quietEntries.length > 0 &&
      count(quietEntries.length, "address", "addresses"),
  ].filter((s) => s !== false);
  const unread = [
    ...[...quietProducts, ...closedProducts]
      .filter(halfChecked)
      .map((p) => <b key={`p${p.id}`}>{p.name}</b>),
    ...[...quietEntries, ...closedEntries]
      .filter((w) => w.standing === "unchecked")
      .map((w) => (
        <b key={`w${w.id}`} className="ver">
          {w.value}
        </b>
      )),
  ];
  return (
    <p className="hist-closing">
      {quiet.length > 0 &&
        `${quiet.join(" and ")} had nothing open in these 30 days. `}
      {unread.length > 0 && (
        <>
          {unread.length} {unread.length === 1 ? "is" : "are"} not fully checked
          yet:{" "}
          {unread.map((name, i) => (
            <Fragment key={name.key}>
              {i > 0 && ", "}
              {name}
            </Fragment>
          ))}
          .{" "}
        </>
      )}
      {network.entries === 0 && (
        <>
          {products.length === 0
            ? "Nothing on the watchlist."
            : "No address is watched yet."}{" "}
          <Link to="/network" className="underline">
            Add an address
          </Link>
        </>
      )}
    </p>
  );
}

type Item = { urgent: boolean; since: string } & (
  { product: ProductRow; due: NewestFinding } | { listing: ListingRow }
);

// needsAction is a row per product to upgrade and per listing, without what is
// muted, now before soon, the newest first. A listing counts as now.
function needsAction(o: Overview): Item[] {
  const items: Item[] = [];
  for (const p of o.products) {
    const due = p.due;
    if (due?.level !== "now" && due?.level !== "soon") continue;
    // The exposure starts where the finding of an earlier version did.
    const since =
      (o.exposure[p.id] ?? []).find(
        (r) => r.to === null && r.vulnId === due.vulnId,
      )?.from ?? due.firstSeen;
    items.push({ urgent: due.level === "now", since, product: p, due });
  }
  for (const l of o.network.listings) {
    if (!l.muted) items.push({ urgent: true, since: l.firstSeen, listing: l });
  }
  return items.sort(
    (a, b) =>
      Number(b.urgent) - Number(a.urgent) || b.since.localeCompare(a.since),
  );
}

// What is what to install for a product, a line per running version that has
// an upgrade at least as urgent as level. An upgrade's own level counts muted
// findings too.
function What({ p, level }: { p: ProductRow; level: Action }) {
  const due = p.running.flatMap((r) =>
    r.upgrade && actions.indexOf(r.upgrade.level) <= actions.indexOf(level)
      ? [{ r, u: r.upgrade }]
      : [],
  );
  if (due.length === 0)
    return (
      <>
        <span className="act-what">No upgrade known yet</span>
        <span className="l2">
          {findingsStale(p)
            ? "The running version is being checked"
            : "No release with the fix known"}
        </span>
      </>
    );
  return due.map(({ r, u }) => {
    const libs = u.version === "" || u.componentsFirst;
    return (
      <div key={r.version}>
        <span className="act-what">
          {libs ? (
            `Update ${names(u.components)}`
          ) : (
            <>
              Upgrade to <span className="ver">{u.version}</span>
            </>
          )}
        </span>
        <span className="l2">
          {p.running.length > 1 && (
            <>
              From <span className="ver">{r.version}</span>
              {!libs && ", "}
            </>
          )}
          {!libs &&
            (p.running.length > 1
              ? closesText(u).replace(/^C/, "c")
              : closesText(u))}
        </span>
      </div>
    );
  });
}

function ActionRow({
  badge,
  who,
  sub,
  what,
  why,
  whySub,
  since,
}: {
  badge: ReactNode;
  who: ReactNode;
  sub: ReactNode;
  what: ReactNode;
  why: ReactNode;
  whySub: ReactNode;
  since: string;
}) {
  const now = useNow();
  return (
    <li>
      <div className="act-badge">{badge}</div>
      <div>
        <span className="act-who">{who}</span>
        <span className="l2">{sub}</span>
      </div>
      <div className="act-do">{what}</div>
      <div className="act-why">
        {why}
        <span className="l2">{whySub}</span>
      </div>
      <div className="act-age">{since && age(since, now)}</div>
    </li>
  );
}

function ProductAction({
  p,
  due,
  since,
}: {
  p: ProductRow;
  due: NewestFinding;
  since: string;
}) {
  return (
    <ActionRow
      badge={<LevelBadge level={due.level} />}
      who={<Link to={productUrl(p.id)}>{p.name}</Link>}
      sub={
        <span className="ver">
          {p.running.map((r) => r.version).join(", ")}
        </span>
      }
      what={<What p={p} level={due.level} />}
      why={clip(due.summary || due.vulnId, 90)}
      whySub={
        <Link to={`/v/${encodeURIComponent(due.vulnId)}`} className="code">
          {due.vulnId}
        </Link>
      }
      since={since}
    />
  );
}

function ListingAction({ l }: { l: ListingRow }) {
  const feeds = feedsText(l);
  return (
    <ActionRow
      badge={<ListingBadge listing={l} />}
      who={
        <Link to="/network" className="ver">
          {l.subject}
        </Link>
      }
      sub={l.names.join(", ")}
      what={<span className="act-what">Check the host</span>}
      why={feeds.charAt(0).toUpperCase() + feeds.slice(1)}
      whySub={null}
      since={l.firstSeen}
    />
  );
}

function Bone({ w }: { w: number }) {
  return <span className="bone skeleton" style={{ width: w }} />;
}

// Loading has the measures of what replaces it.
function Loading() {
  const [rows] = useState(lastRows);
  return (
    <div aria-hidden="true">
      <p className="lead say lead-line">
        <Bone w={230} />
      </p>
      <div className="h2">{historyTitle}</div>
      <HistoryBones n={rows} />
      <p className="hist-closing">
        <Bone w={420} />
      </p>
      <div className="sec">
        <div className="h2">Needs action</div>
      </div>
      <ul className="panel plainlist actions">
        {[1, 2, 3].map((i) => (
          <ActionRow
            key={i}
            badge={<Bone w={84} />}
            who={<Bone w={110} />}
            sub={<Bone w={60} />}
            what={<Bone w={150} />}
            why={<Bone w={240} />}
            whySub={<Bone w={110} />}
            since=""
          />
        ))}
      </ul>
    </div>
  );
}

function Loaded({ data }: { data: Overview }) {
  const { products, network } = data;
  const items = needsAction(data);
  const now = items.filter((i) => i.urgent).length;
  // Nothing found is an all-clear only once everything was looked at.
  const unread = products.some(halfChecked) || network.unchecked > 0;
  const clock = useNow();
  const { rows, ...rest } = historyRows(data, clock);
  useEffect(() => {
    try {
      localStorage.setItem(rowsKey, String(rows.length));
    } catch {
      // No storage: the placeholder keeps its default.
    }
  }, [rows.length]);
  return (
    <>
      <p className="lead say lead-line">
        {items.length === 0
          ? unread
            ? "Nothing found so far, not everything is checked yet"
            : "Nothing needs action"
          : `${count(items.length, "thing needs", "things need")} action, ${now === items.length ? (now === 1 ? "now" : "all of them now") : now === 0 ? "none of them now" : `${now} of them now`}`}
      </p>
      <section aria-label={historyTitle}>
        <h2 className="h2">{historyTitle}</h2>
        <History rows={rows} now={clock} />
        <Closing data={data} {...rest} />
      </section>
      <section aria-label="Needs action">
        <div className="sec">
          <h2 className="h2">Needs action</h2>
          <p className="end">
            <Link to="/findings">All findings</Link>
          </p>
        </div>
        {items.length === 0 ? (
          <div className="panel">
            <Empty>
              {unread
                ? "Nothing so far. What the open checks find shows up here."
                : "Nothing to install and no address to look after."}
            </Empty>
          </div>
        ) : (
          <ul className="panel plainlist actions">
            {items.map((i) =>
              "product" in i ? (
                <ProductAction
                  key={`p${i.product.id}`}
                  p={i.product}
                  due={i.due}
                  since={i.since}
                />
              ) : (
                <ListingAction key={`l${i.listing.id}`} l={i.listing} />
              ),
            )}
          </ul>
        )}
      </section>
    </>
  );
}

export function OverviewPage({ state }: { state: ApiState<Overview> }) {
  // The start page is plain "Radar" in the tab.
  usePageTitle();
  const { data, error, reload } = state;
  return (
    <>
      <h1 className="sr-only">Overview</h1>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? <Loaded data={data} /> : !error && <Loading />}
    </>
  );
}
