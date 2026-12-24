// The network page: the watched addresses, domains and subnets, grouped by the
// network a provider announces around them. That network is information only:
// it carries no badge, however many of its other addresses are listed.
import { useState } from "react";

import { deleteEntry, getNetwork } from "../api/client";
import type {
  EntryRow,
  ListingRow,
  NetworkList,
  NetworkRow,
} from "../api/types";
import { AddEntry } from "../components/AddEntry";
import { Cell } from "../components/Cell";
import { Empty, SkeletonRows } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import {
  feedsText,
  ListingBadge,
  ListingSubject,
} from "../components/ListingRow";
import { formatDate, RelTime } from "../components/RelTime";
import { useApi } from "../data";
import { addressUrl, Link, usePageTitle } from "../router";

const cols = 6;
// maxEarlier keeps a domain that moves often to a line.
const maxEarlier = 3;

// neighbours says how much of an announced network is listed.
export function neighbours(n: NetworkRow): string {
  return n.listed === 0
    ? "nothing listed"
    : `${n.listed} listed ${n.listed === 1 ? "address" : "addresses"} in this network, ${n.own} yours`;
}

// ListedCount is the state of what has open listings.
export function ListedCount({ listings }: { listings: ListingRow[] }) {
  const muted = listings.every((l) => l.muted);
  return (
    <span className={muted ? "text-muted" : "bad-t"}>
      {listings.length} listed{muted && ", muted"}
    </span>
  );
}

// NoListing is the state of what has none: clean only once a feed was read.
export function NoListing({ checked }: { checked: boolean }) {
  return (
    <span className="text-muted">{checked ? "Clean" : "Not checked yet"}</span>
  );
}

export function dropText(drop: string): string {
  return `on Spamhaus DROP (${drop})`;
}

export type Group = { network: NetworkRow | null; entries: EntryRow[] };

// groupEntries puts each entry under its announced networks (a domain can lead
// into several), and those in none last.
export function groupEntries({ entries, networks }: NetworkList): Group[] {
  const byId = new Map(entries.map((e) => [e.id, e]));
  const known = new Set(networks.flatMap((n) => n.entries));
  const groups: Group[] = networks.map((network) => ({
    network,
    entries: network.entries.flatMap((id) => byId.get(id) ?? []),
  }));
  groups.push({
    network: null,
    entries: entries.filter((e) => !known.has(e.id)),
  });
  return groups.filter((g) => g.entries.length > 0);
}

function Summary({ entries }: { entries: EntryRow[] }) {
  // Several entries can lead to one listed address.
  const listed = new Set(
    entries.flatMap((e) => e.listings.map((l) => l.subject)),
  ).size;
  return (
    <p className="lead">
      {entries.length} {entries.length === 1 ? "entry" : "entries"}, {listed}{" "}
      listed
    </p>
  );
}

function GroupHead({ network: n }: { network: NetworkRow | null }) {
  return (
    <tr className="grp">
      <td colSpan={cols}>
        {n ? (
          <div className="grp-line">
            <span className="tile-k">Announced network</span>
            <span className="ver">{n.prefix}</span>
            <span>
              AS{n.asn} {n.asName}
            </span>
            <span>{neighbours(n)}</span>
            {n.drop && <span>{dropText(n.drop)}</span>}
          </div>
        ) : (
          <div className="grp-line">No announced network known</div>
        )}
      </td>
    </tr>
  );
}

function Value({ e }: { e: EntryRow }) {
  if (e.kind !== "domain") {
    return (
      <Link to={addressUrl(e.value)} className="ver subject">
        {e.value}
      </Link>
    );
  }
  const earlier = [...e.earlier]
    .sort((a, b) => b.until.localeCompare(a.until))
    .slice(0, maxEarlier);
  return (
    <>
      <span className="ver subject">{e.value}</span>
      {e.addresses.map((a) => (
        <span key={a.address} className="l2">
          <Link to={addressUrl(a.address)} className="ver subject">
            {a.address}
          </Link>
        </span>
      ))}
      {earlier.map((a) => (
        <span key={`${a.address}|${a.until}`} className="l2">
          earlier <span className="ver subject">{a.address}</span>, until{" "}
          {formatDate(a.until)}
        </span>
      ))}
    </>
  );
}

function Status({ e, network }: { e: EntryRow; network: NetworkRow | null }) {
  // A domain that leads nowhere has nothing that could be clean.
  const checked = !!e.lastChecked && !(e.error && e.addresses.length === 0);
  // The head already names the DROP entry over the whole network.
  const drops = new Set(
    e.addresses.map((a) => a.drop).filter((d) => d && d !== network?.drop),
  );
  return (
    <>
      {e.listings.length > 0 ? (
        <ListedCount listings={e.listings} />
      ) : (
        <NoListing checked={checked} />
      )}
      {e.kind === "address" &&
        e.listings.map((l) => (
          <span key={l.id} className="l2">
            {feedsText(l)}
          </span>
        ))}
      {[...drops].map((d) => (
        <span key={d} className="l2">
          {dropText(d)}
        </span>
      ))}
      {e.error && <span className="l2">{e.error}</span>}
    </>
  );
}

function EntryView({
  e,
  network,
  onRemoved,
}: {
  e: EntryRow;
  network: NetworkRow | null;
  onRemoved: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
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
    <tr className="in-grp">
      <Cell className="cell-head">
        <Value e={e} />
      </Cell>
      <Cell label="Kind">{e.kind}</Cell>
      <Cell label="Label">
        {e.label || <span className="text-faint">{"—"}</span>}
      </Cell>
      <Cell label="Status">
        <Status e={e} network={network} />
      </Cell>
      <Cell label="Last checked" className="text-muted">
        {e.lastChecked ? <RelTime at={e.lastChecked} /> : "never"}
      </Cell>
      <Cell>
        <button
          type="button"
          className="textbtn"
          aria-label={`Remove ${e.value}`}
          disabled={busy}
          onClick={remove}
        >
          Remove
        </button>
        {failed && (
          <span role="alert" className="l2 bad-t">
            Could not remove: {failed}
          </span>
        )}
      </Cell>
    </tr>
  );
}

function ListingView({
  l,
  network,
}: {
  l: ListingRow;
  network: NetworkRow | null;
}) {
  // A domain stands under each of its networks, its listing is in one.
  const elsewhere = l.network && l.network.prefix !== network?.prefix;
  return (
    <tr className={l.muted ? "sub in-grp quiet" : "sub in-grp"}>
      <Cell className="cell-head">
        <ListingSubject listing={l} />
      </Cell>
      <Cell label="Feeds" colSpan={2}>
        {feedsText(l)}
        {elsewhere && (
          <span className="l2">
            in <span className="ver">{l.network?.prefix}</span>
          </span>
        )}
      </Cell>
      <Cell label="Status">
        <ListingBadge listing={l} />
      </Cell>
      <Cell colSpan={2} className="text-muted">
        since {formatDate(l.firstSeen)}
      </Cell>
    </tr>
  );
}

export function NetworkPage() {
  usePageTitle("Network");
  const { data, error, reload } = useApi(getNetwork, []);
  return (
    <>
      <h1 className="title">Network</h1>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data && <Summary entries={data.entries} />}
      <AddEntry onAdded={reload} />
      <div className="panel">
        <table className="t t-cards">
          <thead>
            <tr>
              <th>Entry</th>
              <th>Kind</th>
              <th>Label</th>
              <th>Status</th>
              <th>Last checked</th>
              <th>
                <span className="sr-only">Remove</span>
              </th>
            </tr>
          </thead>
          {data ? (
            groupEntries(data).map((g) => (
              <tbody key={g.network?.prefix ?? ""}>
                <GroupHead network={g.network} />
                {g.entries.flatMap((e) => [
                  <EntryView
                    key={e.id}
                    e={e}
                    network={g.network}
                    onRemoved={reload}
                  />,
                  ...(e.kind === "address"
                    ? []
                    : e.listings.map((l) => (
                        <ListingView
                          key={`${e.id}/${l.id}`}
                          l={l}
                          network={g.network}
                        />
                      ))),
                ])}
              </tbody>
            ))
          ) : (
            <tbody>
              <SkeletonRows cols={cols} rows={3} />
            </tbody>
          )}
        </table>
        {data && data.entries.length === 0 && (
          <Empty>Nothing watched yet. Add an address, domain or subnet.</Empty>
        )}
      </div>
      <p className="vfoot">
        A subnet you add is yours: every listed address inside it is a finding.
        The announced network is the provider&apos;s prefix around an entry, for
        information only; its other listed addresses raise no finding and no
        alert.
      </p>
    </>
  );
}
