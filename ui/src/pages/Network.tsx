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
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { feedsText, ListingBadge } from "../components/Listing";
import { NetVerdict } from "../components/NetVerdict";
import { age, useNow } from "../components/RelTime";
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

// Block is an announced network the entry is in: whose it is, and how much of
// it is listed. Other people's listings are information, no finding of ours:
// never red.
function Block({ n }: { n: NetworkRow }) {
  return (
    <div className="net-block">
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
        <div className={n.listed > 0 ? "text-ink" : "text-muted"}>
          {n.listed > 0 ? `${n.listed} listed` : "None listed"}
          <span className="l2">
            in this block{n.own > 0 && `, ${n.own} yours`}
          </span>
        </div>
      )}
    </div>
  );
}

function Entry({
  e,
  blocks,
  onRemoved,
}: {
  e: EntryRow;
  blocks: NetworkRow[];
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
      </div>
      <div className="net-blocks">
        {blocks.length === 0 ? (
          <span className="text-muted">No announced network known</span>
        ) : (
          blocks.map((n) => <Block key={n.prefix} n={n} />)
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

function Entries({
  data: { entries, networks },
  onRemoved,
}: {
  data: NetworkList;
  onRemoved: () => void;
}) {
  if (entries.length === 0)
    return (
      <div className="panel nets-panel">
        <Empty>Nothing watched yet. Add an address, domain or subnet.</Empty>
      </div>
    );
  return (
    <ul className="panel nets-panel plainlist nets">
      {entries
        .slice()
        .sort((a, b) => rank(a) - rank(b))
        .map((e) => (
          <Entry
            key={e.id}
            e={e}
            blocks={networks.filter((n) => n.entries.includes(e.id))}
            onRemoved={onRemoved}
          />
        ))}
    </ul>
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
            <Bones w={130} l2={190} />
            <Bones w={70} l2={80} />
          </div>
        </div>
      </li>
    </ul>
  );
}

export function NetworkPage() {
  usePageTitle("Network");
  const { data, error, reload } = useApi(getNetwork, []);
  return (
    <>
      <div className="net-head">
        <div>
          <h1 className="title">Network</h1>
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
        </div>
        <AddEntry onAdded={reload} />
      </div>
      {error && <ErrorNote error={error} onRetry={reload} stale={!!data} />}
      {data ? (
        <Entries data={data} onRemoved={reload} />
      ) : (
        !error && <Loading />
      )}
    </>
  );
}
