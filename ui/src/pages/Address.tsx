// One watched or listed address or segment: the feeds that list it, the
// network around it, the entries that lead to it and what happened to it.
import { getAddress } from "../api/client";
import type {
  ActivityRow,
  AddressDetail,
  EntryRow,
  ListingRow,
  NetworkRow,
} from "../api/types";
import { Cell } from "../components/Cell";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import {
  feedName,
  ListingBadge,
  ListingRow as ListingLine,
} from "../components/ListingRow";
import { isNotFound, NotFound } from "../components/NotFound";
import { formatDate, formatDateTime, RelTime } from "../components/RelTime";
import { useApi } from "../data";
import { addressUrl, Link, usePageTitle } from "../router";

// neighbours says how much of an announced network is listed.
function neighbours(n: NetworkRow): string {
  return n.listed === 0
    ? "nothing listed"
    : `${n.listed} listed ${n.listed === 1 ? "address" : "addresses"} in this network, ${n.own} yours`;
}

function dropText(drop: string): string {
  return `on Spamhaus DROP (${drop})`;
}

// ListedCount is the state of what has open listings.
function ListedCount({ listings }: { listings: ListingRow[] }) {
  const muted = listings.every((l) => l.muted);
  return (
    <span className={muted ? "text-muted" : "bad-t"}>
      {listings.length} listed{muted && ", muted"}
    </span>
  );
}

// NoListing is the state of what has none: clean only once a feed was read.
function NoListing({ checked }: { checked: boolean }) {
  return (
    <span className="text-muted">{checked ? "Clean" : "Not checked yet"}</span>
  );
}

// listedInside are the open listings of addresses and segments inside the
// subject when it is a watched subnet.
function listedInside(d: AddressDetail): ListingRow[] {
  return d.entries
    .filter((e) => e.kind === "subnet" && e.value === d.subject)
    .flatMap((e) => e.listings)
    .filter((l) => l.subject !== d.subject);
}

// wasChecked is false until a feed was read for an entry leading here.
function wasChecked(d: AddressDetail): boolean {
  return d.entries.length === 0 || d.entries.some((e) => e.lastChecked);
}

function State({ d }: { d: AddressDetail }) {
  // No longer checked: its feeds may still list it.
  if (d.entries.length === 0) {
    return <span className="text-muted">Not watched</span>;
  }
  const own = d.listing && !d.listing.resolvedAt ? d.listing : null;
  const inside = listedInside(d);
  if (own && !own.muted) return <ListingBadge listing={own} />;
  if (inside.length > 0) return <ListedCount listings={inside} />;
  if (own) return <span className="text-muted">Muted</span>;
  return <NoListing checked={wasChecked(d)} />;
}

function Listings({ d }: { d: AddressDetail }) {
  const inside = listedInside(d);
  const onFeeds = d.listing && d.listing.feeds.length > 0;
  return (
    <>
      {onFeeds && <Feeds listing={d.listing!} />}
      {inside.length > 0 && (
        <ul
          className={`panel listings plainlist${onFeeds ? " mt-6" : ""}`}
          aria-label="Listed inside"
        >
          {inside.map((l) => (
            <li key={l.id}>
              <ListingLine listing={l} />
            </li>
          ))}
        </ul>
      )}
      {!onFeeds && inside.length === 0 && (
        <div className="panel">
          <Empty>
            {wasChecked(d) ? "Not on any feed." : "No feed read yet."}
          </Empty>
        </div>
      )}
    </>
  );
}

function Feeds({ listing }: { listing: ListingRow }) {
  return (
    <div className="panel">
      <table className="t t-cards">
        <thead>
          <tr>
            <th>Feed</th>
            <th>Detail</th>
            <th>First seen</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {listing.feeds.map((f) => (
            <tr key={f.feed} className={f.goneAt ? "quiet" : undefined}>
              <Cell className="cell-head">
                <span className="pname">{feedName(f.feed)}</span>
              </Cell>
              <Cell label="Detail" className="cell-wide">
                {f.detail || <span className="text-faint">{"—"}</span>}
              </Cell>
              <Cell label="First seen">
                <RelTime at={f.firstSeen} />
                <span className="l2">{formatDate(f.firstSeen)}</span>
              </Cell>
              <Cell label="Last seen">
                <RelTime at={f.lastSeen} />
                {f.goneAt && (
                  <span className="l2">
                    delisted <RelTime at={f.goneAt} />
                  </span>
                )}
              </Cell>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Around({
  subject,
  network: n,
  drops,
}: {
  subject: string;
  network: NetworkRow | null;
  // drops are the Spamhaus DROP entries over the subject itself.
  drops: string[];
}) {
  return (
    <div className="panel pad mt-6 text-muted">
      <h2 className="tile-k">Announced network</h2>
      {n ? (
        <>
          <p>
            <span className="ver subject">{n.prefix}</span>, AS{n.asn}{" "}
            {n.asName}
          </p>
          <p>{neighbours(n)}</p>
          {n.drop && <p>{dropText(n.drop)}</p>}
        </>
      ) : (
        <p>No announced network known.</p>
      )}
      {drops
        .filter((d) => d !== n?.drop)
        .map((d) => (
          <p key={d}>
            <span className="ver">{subject}</span> itself is {dropText(d)}
          </p>
        ))}
    </div>
  );
}

function Entries({ d }: { d: AddressDetail }) {
  const value = (e: EntryRow) =>
    e.kind === "domain" || e.value === d.subject ? (
      <span className="ver subject">{e.value}</span>
    ) : (
      <Link to={addressUrl(e.value)} className="ver subject">
        {e.value}
      </Link>
    );
  if (d.entries.length === 0) {
    return (
      <div className="panel">
        <Empty>No entry leads here any more.</Empty>
      </div>
    );
  }
  return (
    <ul className="panel rows kv plainlist">
      {d.entries.map((e) => (
        <li key={e.id}>
          <span>{e.kind}</span>
          <span>
            {value(e)}
            {e.label && <span className="l2">{e.label}</span>}
          </span>
        </li>
      ))}
    </ul>
  );
}

const kindNames: Record<string, string> = {
  "listing-new": "Listed",
  "listing-feed": "Further feed",
  "listing-resolved": "Delisted",
};

// kindName tells a listing that ended with its entry from one a feed dropped:
// both are "listing-resolved", only the text differs.
function kindName(r: ActivityRow): string {
  if (r.kind === "listing-resolved" && r.text.endsWith("no longer watched")) {
    return "No longer watched";
  }
  return kindNames[r.kind] ?? r.kind.replace(/-/g, " ");
}

function History({ rows }: { rows: ActivityRow[] }) {
  if (rows.length === 0) {
    return (
      <div className="panel">
        <Empty>No events yet.</Empty>
      </div>
    );
  }
  return (
    <ul className="panel rows tl hist plainlist">
      {rows.map((r, i) => (
        <li key={`${r.at}-${i}`}>
          <time dateTime={r.at}>{formatDateTime(r.at)}</time>
          <span className="text-muted">{kindName(r)}</span>
          <span>{r.text}</span>
        </li>
      ))}
    </ul>
  );
}

function Body({ d }: { d: AddressDetail }) {
  const drops = new Set(
    d.entries.flatMap((e) =>
      e.addresses
        .filter((a) => a.address === d.subject && a.drop)
        .map((a) => a.drop),
    ),
  );
  return (
    <>
      <h2 className="h2">Listings</h2>
      <Listings d={d} />
      <Around subject={d.subject} network={d.network} drops={[...drops]} />
      <h2 className="h2">Watched through</h2>
      <Entries d={d} />
      <h2 className="h2">History</h2>
      <History rows={d.history} />
    </>
  );
}

export function AddressPage({ subject }: { subject: string }) {
  const { data, error, reload } = useApi(
    async () => getAddress(subject),
    [subject],
  );
  const missing = !data && isNotFound(error);
  const name = data?.subject ?? subject;
  usePageTitle(missing ? "Not found" : name);
  if (missing) return <NotFound what="address" />;

  const l = data?.listing;
  return (
    <>
      <div className="crumb">
        <Link to="/network">Network</Link> / {name}
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      <div className="phead">
        <h1 className="title">
          <span className="ver">{name}</span>
        </h1>
        {data && <State d={data} />}
        {l && !l.resolvedAt && l.muteToken && (
          <Link
            to={`/m/${encodeURIComponent(l.muteToken)}`}
            className="btn end"
          >
            {l.muted ? "Unmute" : "Mute"}
          </Link>
        )}
      </div>
      {data && data.names.length > 0 && (
        <p className="lead">{data.names.join(", ")}</p>
      )}
      {data ? (
        <Body d={data} />
      ) : (
        !error && <span className="skeleton skeleton-block" />
      )}
    </>
  );
}
