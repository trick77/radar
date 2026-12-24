// The overview: how software and network stand, then what needs action. All of
// it comes with one answer, and the list of open length stands last, so nothing
// moves once the page is there.
import { useEffect, useState, type KeyboardEvent, type ReactNode } from "react";

import type {
  Action,
  ListingRow,
  NetworkCounts,
  NewestFinding,
  Overview,
  ProductRow,
} from "../api/types";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { actions, LevelBadge } from "../components/LevelBadge";
import { feedsText, ListingBadge } from "../components/ListingRow";
import { NetVerdict } from "../components/NetVerdict";
import { age, useNow } from "../components/RelTime";
import type { ApiState } from "../data";
import { addressUrl, Link, usePageTitle } from "../router";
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

// Standing is what a product's cell shows; muted are products whose open
// findings are all muted, open those with nothing open whose contents were not
// all looked at.
type Standing = Action | "muted" | "open" | "clear";

const standings: Standing[] = [...actions, "muted", "open", "clear"];

const standingWord: Record<Standing, string> = {
  now: "now",
  soon: "soon",
  nofix: "no fix yet",
  watch: "to watch",
  muted: "muted",
  open: "not fully checked",
  clear: "nothing open",
};

function halfChecked(p: ProductRow): boolean {
  return !p.baselined || beingChecked(p) || scanIncomplete(p);
}

function standing(p: ProductRow): Standing {
  if (p.due) return p.due.level;
  if (p.level !== "clear") return "muted";
  return halfChecked(p) ? "open" : "clear";
}

// The number of products of the last visit, so the placeholder has as many
// cells, and lines of them, as what replaces it.
const cellsKey = "radar.products";

function lastCells(): number {
  try {
    const n = Number(localStorage.getItem(cellsKey));
    return n > 0 && n < 1000 ? n : 40;
  } catch {
    return 40;
  }
}

function Cells({ products }: { products: ProductRow[] }) {
  // One tab stop for all cells, the arrow keys go along them.
  const [at, setAt] = useState(0);
  const [hint, setHint] = useState("");
  const rows = products
    .map((p) => ({ p, s: standing(p) }))
    .sort((a, b) => standings.indexOf(a.s) - standings.indexOf(b.s));
  const stop = Math.min(at, rows.length - 1);
  const move = (e: KeyboardEvent<HTMLElement>) => {
    // With a modifier the arrows are the browser's Back and Forward.
    if (e.altKey || e.metaKey || e.ctrlKey || e.shiftKey) return;
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    const next = step && e.currentTarget.children[stop + step];
    if (!next) return;
    e.preventDefault();
    next.querySelector("a")?.focus();
  };
  return (
    <>
      <ul
        className="cells plainlist"
        onKeyDown={move}
        onMouseLeave={() => setHint("")}
        onBlur={() => setHint("")}
      >
        {rows.map(({ p, s }, i) => {
          const text = `${p.name}, ${standingWord[s]}`;
          return (
            <li key={p.id}>
              <Link
                to={productUrl(p.id)}
                className={`cell cell-${s}`}
                aria-label={text}
                tabIndex={i === stop ? 0 : -1}
                onFocus={() => {
                  setAt(i);
                  setHint(text);
                }}
                onMouseEnter={() => setHint(text)}
              />
            </li>
          );
        })}
      </ul>
      <p className="cells-key">
        {standings.map((s) => {
          const n = rows.filter((r) => r.s === s).length;
          return (
            n > 0 && (
              <span key={s}>
                <i className={`cell-${s}`} aria-hidden="true" />
                <b>{n}</b> {standingWord[s]}
              </span>
            )
          );
        })}
        <span className="cells-hint" aria-hidden="true">
          {hint}
        </span>
      </p>
    </>
  );
}

const maxListed = 3;

function Net({ counts: c }: { counts: NetworkCounts }) {
  if (c.entries === 0)
    return (
      <span className="text-muted">
        No address is watched yet.{" "}
        <Link to="/network" className="underline">
          Add an address
        </Link>
      </span>
    );
  const loud = c.listings.filter((l) => !l.muted);
  return (
    <>
      <NetVerdict counts={c} />
      {loud.slice(0, maxListed).map((l) => (
        <Link key={l.id} to={addressUrl(l.subject)} className="ver underline">
          {l.subject}
        </Link>
      ))}
    </>
  );
}

function Area({
  name,
  to,
  sub,
  children,
}: {
  name: string;
  to: string;
  sub: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="area" aria-label={name}>
      <div>
        <h2>
          <Link to={to}>{name}</Link>
        </h2>
        <span className="l2">{sub}</span>
      </div>
      <div className="area-body">{children}</div>
    </section>
  );
}

const count = (n: number, one: string, many: string) =>
  `${n} ${n === 1 ? one : many}`;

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
        <Link to={addressUrl(l.subject)} className="ver">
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
  const [cells] = useState(lastCells);
  return (
    <div aria-hidden="true">
      <p className="lead lead-line">
        <Bone w={230} />
      </p>
      <div className="panel areas">
        {["Software", "Network"].map((name) => (
          <div key={name} className="area">
            <div>
              <div className="area-name">{name}</div>
              <span className="l2">
                <Bone w={70} />
              </span>
            </div>
            <div className="area-body">
              {name === "Software" ? (
                <>
                  <div className="cells">
                    {Array.from({ length: cells }, (_, i) => (
                      <span key={i} className="cell skeleton" />
                    ))}
                  </div>
                  <p className="cells-key">
                    <Bone w={280} />
                  </p>
                </>
              ) : (
                <Bone w={210} />
              )}
            </div>
          </div>
        ))}
      </div>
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
  useEffect(() => {
    try {
      localStorage.setItem(cellsKey, String(products.length));
    } catch {
      // No storage: the placeholder keeps its default.
    }
  }, [products.length]);
  return (
    <>
      <p className="lead lead-line">
        {items.length === 0
          ? unread
            ? "Nothing found so far, not everything is checked yet"
            : "Nothing needs action"
          : `${count(items.length, "thing needs", "things need")} action, ${now === items.length ? (now === 1 ? "now" : "all of them now") : now === 0 ? "none of them now" : `${now} of them now`}`}
      </p>
      <div className="panel areas">
        <Area
          name="Software"
          to="/software"
          sub={count(products.length, "product", "products")}
        >
          {products.length === 0 ? (
            <span className="text-muted">Nothing on the watchlist.</span>
          ) : (
            <Cells products={products} />
          )}
        </Area>
        <Area
          name="Network"
          to="/network"
          sub={count(network.entries, "entry", "entries")}
        >
          <Net counts={network} />
        </Area>
      </div>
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
      <h1 className="title">Overview</h1>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? <Loaded data={data} /> : !error && <Loading />}
    </>
  );
}
