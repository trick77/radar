// A listing: an own address or segment that stands on threat feeds. ListingRow
// is the whole on one line; a table with columns of its own takes the parts.
import type { ListingRow as Listing } from "../api/types";
import { addressUrl, Link } from "../router";
import { age, formatDate, useNow } from "./RelTime";

const feedNames: Record<string, string> = {
  blocklist_de: "blocklist.de",
  cins: "CINS Army",
  ipsum: "IPsum",
  et_compromised: "Emerging Threats compromised",
};

// feedName is a feed's name for people, its key when Radar has none.
export function feedName(feed: string): string {
  return feedNames[feed] ?? feed;
}

// feedsText is "on 2 feeds: blocklist.de, CINS Army". An open listing names
// the feeds that list it now, a resolved one those that did.
export function feedsText(l: Pick<Listing, "feeds" | "resolvedAt">): string {
  const over = l.resolvedAt !== null;
  const names = l.feeds
    .filter((f) => over || f.goneAt === null)
    .map((f) => feedName(f.feed));
  const n = `${names.length} ${names.length === 1 ? "feed" : "feeds"}`;
  return `${over ? "was " : ""}on ${n}${names.length > 0 ? `: ${names.join(", ")}` : ""}`;
}

// ListingBadge looks like a LevelBadge, whose words are about patching.
export function ListingBadge({
  listing: l,
}: {
  listing: Pick<Listing, "muted" | "resolvedAt">;
}) {
  if (l.resolvedAt) return <span className="do">Resolved</span>;
  return (
    <span className="pills">
      <span className={l.muted ? "do" : "do do-now"}>Act now</span>
      {l.muted && <span className="pill">muted</span>}
    </span>
  );
}

// ListingSubject is the address, linked to its page, and its names.
export function ListingSubject({
  listing: l,
}: {
  listing: Pick<Listing, "subject" | "names">;
}) {
  return (
    <>
      <Link to={addressUrl(l.subject)} className="ver subject">
        {l.subject}
      </Link>
      {l.names.length > 0 && <span className="l2">{l.names.join(", ")}</span>}
    </>
  );
}

export function ListingRow({
  listing: l,
  showNetwork = false,
}: {
  listing: Listing;
  // showNetwork adds the announced network around the subject.
  showNetwork?: boolean;
}) {
  const now = useNow();
  const quiet = l.muted || l.resolvedAt !== null;
  return (
    <div className={quiet ? "listing quiet" : "listing"}>
      <div>
        <ListingBadge listing={l} />
      </div>
      <div className="min-w-0">
        <ListingSubject listing={l} />
      </div>
      <div className="min-w-0">
        {feedsText(l)}
        {showNetwork && l.network && (
          <span className="l2">
            in <span className="ver">{l.network.prefix}</span>, AS
            {l.network.asn} {l.network.asName}
          </span>
        )}
      </div>
      <div className="listing-age">
        {l.resolvedAt ? (
          <>
            resolved
            <span className="l2">{formatDate(l.resolvedAt)}</span>
          </>
        ) : (
          <>
            {age(l.firstSeen, now)}
            <span className="l2">since {formatDate(l.firstSeen)}</span>
          </>
        )}
      </div>
    </div>
  );
}
