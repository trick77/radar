// The parts of a listing: an own address or segment that stands on threat
// feeds.
import type { ListingRow as Listing } from "../api/types";
import { Link } from "../router";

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
    .map((f) => feedName(f.feed) + (f.detail && ` (${f.detail})`));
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

// ListingSubject is the address, linked to the network page, and its names.
export function ListingSubject({
  listing: l,
}: {
  listing: Pick<Listing, "subject" | "names">;
}) {
  return (
    <>
      <Link to="/network" className="ver subject">
        {l.subject}
      </Link>
      {l.names.length > 0 && <span className="l2">{l.names.join(", ")}</span>}
    </>
  );
}
