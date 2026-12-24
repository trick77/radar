// The network page: the watched addresses, domains and subnets, a line each.
// Clean is the rule, so it is said once for all of them; only a listed or an
// unchecked entry gets words of its own.
import { useState } from "react";

import { deleteEntry, getNetwork } from "../api/client";
import type {
  EntryRow,
  ListingRow,
  NetworkCounts,
  NetworkList,
} from "../api/types";
import { AddEntry } from "../components/AddEntry";
import { Empty } from "../components/Empty";
import { ErrorNote } from "../components/ErrorNote";
import { feedsText, ListingBadge } from "../components/ListingRow";
import { NetVerdict } from "../components/NetVerdict";
import { age, useNow } from "../components/RelTime";
import { useApi } from "../data";
import { addressUrl, Link, usePageTitle } from "../router";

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
            <Link to={addressUrl(l.subject)} className="ver underline">
              {l.subject}
            </Link>{" "}
          </>
        )}
        {feedsText(l)}
      </span>
      <span className="text-muted">for {age(l.firstSeen, now)}</span>
    </div>
  );
}

function Entry({
  e,
  providers,
  onRemoved,
}: {
  e: EntryRow;
  // providers are who announces the networks around the entry.
  providers: string[];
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
    <li>
      {e.listings.map((l) => (
        <Hit key={l.id} e={e} l={l} />
      ))}
      <div className="net-value ver">
        {e.kind === "domain" ? (
          e.value
        ) : (
          <Link to={addressUrl(e.value)}>{e.value}</Link>
        )}
      </div>
      <div className="net-label">
        {e.label}
        {e.kind === "domain" && e.addresses.length > 0 && (
          <span className="l2">
            {e.addresses.map((a, i) => (
              <span key={a.address}>
                {i > 0 && ", "}
                <Link to={addressUrl(a.address)} className="ver">
                  {a.address}
                </Link>
              </span>
            ))}
          </span>
        )}
        {unchecked(e) && <span className="l2">Not checked yet</span>}
        {e.error && <span className="l2 warn-t">{e.error}</span>}
      </div>
      <div className="net-around">{providers.join(", ")}</div>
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
  const providers = (e: EntryRow) => [
    ...new Set(
      networks
        .filter((n) => n.entries.includes(e.id))
        .map((n) => (n.asName ? `${n.asName}, AS${n.asn}` : `AS${n.asn}`)),
    ),
  ];
  return (
    <ul className="panel nets-panel plainlist nets">
      {entries
        .slice()
        .sort((a, b) => rank(a) - rank(b))
        .map((e) => (
          <Entry
            key={e.id}
            e={e}
            providers={providers(e)}
            onRemoved={onRemoved}
          />
        ))}
    </ul>
  );
}

function Loading() {
  return (
    <ul className="panel nets-panel plainlist nets" aria-hidden="true">
      <li>
        {[130, 70, 200].map((width) => (
          <div key={width}>
            <span className="bone skeleton" style={{ width }} />
          </div>
        ))}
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
