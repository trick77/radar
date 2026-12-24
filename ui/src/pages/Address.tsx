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
import { feedName, ListingBadge } from "../components/ListingRow";
import { isNotFound, NotFound } from "../components/NotFound";
import { formatDate, formatDateTime, RelTime } from "../components/RelTime";
import { useApi } from "../data";
import { addressUrl, Link, usePageTitle } from "../router";
import { dropText, neighbours } from "./Network";

function State({ listing: l }: { listing: ListingRow | null }) {
  if (!l || l.resolvedAt) return <span className="text-muted">Clean</span>;
  if (l.muted) return <span className="text-muted">Muted</span>;
  return <ListingBadge listing={l} />;
}

function Listings({ listing }: { listing: ListingRow | null }) {
  if (!listing || listing.feeds.length === 0) {
    return (
      <div className="panel">
        <Empty>Not on any feed.</Empty>
      </div>
    );
  }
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
          <span className="text-muted">
            {kindNames[r.kind] ?? r.kind.replace(/-/g, " ")}
          </span>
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
      <Listings listing={d.listing} />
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
        {data && <State listing={data.listing} />}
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
