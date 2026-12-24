// The overview: what needs action across software and network, then a short
// summary of both.
import { Fragment } from "react";

import { getFindings } from "../api/client";
import type {
  FindingList,
  FindingRow,
  ListingRow as Listing,
  Overview,
  ProductRow,
} from "../api/types";
import { Dot } from "../components/Dot";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import {
  actions,
  findingAction,
  LevelBadge,
  levelLabel,
} from "../components/LevelBadge";
import { ListingRow } from "../components/ListingRow";
import { age, formatDate, useNow } from "../components/RelTime";
import { useApi, type ApiState } from "../data";
import { Link, usePageTitle } from "../router";
import { beingChecked, clip, scanIncomplete } from "./Software";

// The other pages and components import these from here.
export {
  beingChecked,
  clip,
  rowClick,
  scanIncomplete,
  scanNotes,
} from "./Software";

const productUrl = (id: string) => `/p/${encodeURIComponent(id)}`;

type Item = { urgent: boolean; firstSeen: string } & (
  { finding: FindingRow } | { listing: Listing }
);

// needsAction is the now and soon findings and the open listings nobody
// muted, now before soon, the newest first. A listing counts as now.
function needsAction(list: FindingList): Item[] {
  const items: Item[] = [];
  for (const finding of list.findings) {
    const action = findingAction(finding);
    if (finding.resolvedAt !== null || (action !== "now" && action !== "soon"))
      continue;
    items.push({
      urgent: action === "now",
      firstSeen: finding.firstSeen,
      finding,
    });
  }
  for (const listing of list.listings ?? []) {
    if (listing.resolvedAt !== null || listing.muted) continue;
    items.push({ urgent: true, firstSeen: listing.firstSeen, listing });
  }
  return items.sort(
    (a, b) =>
      Number(b.urgent) - Number(a.urgent) ||
      Date.parse(b.firstSeen) - Date.parse(a.firstSeen),
  );
}

// FindingLine is a finding laid out like a ListingRow.
function FindingLine({ f }: { f: FindingRow }) {
  const now = useNow();
  return (
    <div className={f.muted ? "listing quiet" : "listing"}>
      <div>
        <span className="pills">
          {f.muted ? (
            <>
              <span className="do">{levelLabel[findingAction(f)]}</span>
              <span className="pill">muted</span>
            </>
          ) : (
            <LevelBadge level={findingAction(f)} />
          )}
        </span>
      </div>
      <div className="min-w-0">
        <Link to={productUrl(f.productId)} className="subject">
          {f.productName}
        </Link>
        {f.running && (
          <span className="l2">
            running <span className="ver">{f.running}</span>
          </span>
        )}
      </div>
      <div className="min-w-0">
        <Link to={`/v/${encodeURIComponent(f.vulnId)}`} className="code">
          {f.vulnId}
        </Link>
        {f.summary && <span className="l2">{clip(f.summary)}</span>}
      </div>
      <div className="listing-age">
        {age(f.firstSeen, now)}
        <span className="l2">since {formatDate(f.firstSeen)}</span>
      </div>
    </div>
  );
}

function NeedsAction({ state }: { state: ApiState<FindingList> }) {
  const { data, error } = state;
  // Without a first answer nothing is known, so nothing is claimed.
  if (!data && error) return null;
  const items = data && needsAction(data);
  return (
    <section aria-label="Needs action">
      <div className="sec">
        <h2 className="h2">Needs action</h2>
        <p className="end">
          <Link to="/findings">All findings</Link>
        </p>
      </div>
      {!items ? (
        <span className="skeleton skeleton-block" />
      ) : items.length === 0 ? (
        <div className="panel">
          <Empty>Nothing needs action.</Empty>
        </div>
      ) : (
        <ul className="panel listings plainlist">
          {items.map((it) =>
            "finding" in it ? (
              <li key={`f${it.finding.id}`}>
                <FindingLine f={it.finding} />
              </li>
            ) : (
              <li key={`l${it.listing.id}`}>
                <ListingRow listing={it.listing} />
              </li>
            ),
          )}
        </ul>
      )}
    </section>
  );
}

const countTone = {
  now: "bad-t",
  soon: "warn-t",
  nofix: "text-muted",
  watch: "text-muted",
};
const countWord = { now: "now", soon: "soon", nofix: "no fix", watch: "watch" };

// OpenCounts is "1 now, 2 soon", or why there is nothing to count.
function OpenCounts({ p }: { p: ProductRow }) {
  const open = actions.filter((lv) => p.counts[lv] > 0);
  if (open.length > 0)
    return open.map((lv, i) => (
      <Fragment key={lv}>
        {i > 0 && ", "}
        <span className={countTone[lv]}>
          {p.counts[lv]} {countWord[lv]}
        </span>
      </Fragment>
    ));
  if (!p.baselined) return "First scan running";
  if (beingChecked(p)) return "Being checked";
  return scanIncomplete(p) ? "Scan incomplete" : "Nothing open";
}

function productTone(p: ProductRow): "ok" | "warn" | "bad" | undefined {
  if (p.counts.now > 0) return "bad";
  if (p.counts.soon > 0) return "warn";
  const clear =
    actions.every((lv) => p.counts[lv] === 0) &&
    p.baselined &&
    !beingChecked(p) &&
    !scanIncomplete(p);
  return clear ? "ok" : undefined;
}

function Software({ products }: { products: ProductRow[] }) {
  const rank = (p: ProductRow) =>
    p.level === "clear" ? actions.length : actions.indexOf(p.level);
  const rows = products.slice().sort((a, b) => rank(a) - rank(b));
  return (
    <section aria-label="Software">
      <div className="sec">
        <h2 className="h2">
          <Link to="/software">Software</Link>
        </h2>
        <p>
          {rows.length} {rows.length === 1 ? "product" : "products"}
        </p>
      </div>
      {rows.length === 0 ? (
        <div className="panel">
          <Empty>Nothing on the watchlist.</Empty>
        </div>
      ) : (
        <ul className="panel rows facts plainlist">
          {rows.map((p) => (
            <li key={p.id}>
              <Dot tone={productTone(p)} />
              <span>
                <Link to={productUrl(p.id)}>{p.name}</Link>{" "}
                <span className="text-muted ver">
                  {p.running.map((r) => r.version).join(", ")}
                </span>
              </span>
              <span className="text-muted">
                <OpenCounts p={p} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Network({ network }: { network: Overview["network"] }) {
  const { entries, watched, listed } = network ?? {
    entries: 0,
    watched: 0,
    listed: 0,
  };
  return (
    <section aria-label="Network">
      <div className="sec">
        <h2 className="h2">
          <Link to="/network">Network</Link>
        </h2>
      </div>
      {entries === 0 ? (
        <div className="panel">
          <Empty>
            No address is watched yet. <Link to="/network">Add an address</Link>
          </Empty>
        </div>
      ) : (
        <ul className="panel rows plainlist">
          <li>
            <span>
              {entries} {entries === 1 ? "entry" : "entries"}, {watched}{" "}
              {watched === 1 ? "address" : "addresses"} watched,{" "}
              <span className={listed > 0 ? "bad-t" : undefined}>
                {listed} listed
              </span>
            </span>
          </li>
        </ul>
      )}
    </section>
  );
}

export function OverviewPage({ state }: { state: ApiState<Overview> }) {
  // The start page is plain "Radar" in the tab.
  usePageTitle();
  const findings = useApi(() => getFindings(), []);
  const { data } = state;
  // Both loads usually fail together: one note, whose retry repeats both.
  const failed = [state, findings].filter((s) => s.error);
  const error = failed[0]?.error;
  return (
    <>
      {error && (
        <ErrorNote
          error={error}
          onRetry={() => failed.forEach((s) => s.reload())}
          stale={failed.every((s) => !!s.data)}
        />
      )}
      <h1 className="title">Overview</h1>
      <NeedsAction state={findings} />
      {data ? (
        <div className="cols">
          <Software products={data.products} />
          <Network network={data.network} />
        </div>
      ) : (
        !state.error && <span className="skeleton skeleton-block" />
      )}
    </>
  );
}
