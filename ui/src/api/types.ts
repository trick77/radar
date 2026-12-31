// The JSON the backend answers under /api/v1 (backend/internal/httpapi/dto.go).
// Times are RFC 3339 in UTC.

export type Level = "now" | "soon" | "watch";

// Action is what a finding asks for: its level, or "nofix" for a now or soon
// finding without a stable release that fixes it.
export type Action = Level | "nofix";

// NofixReason is why there is no stable release to patch to: the fix is out
// only as a prerelease, exists only on an older release line, is released but
// has no image published yet, has to be built in by the maker of a program an
// own image copies, or no release with the fix is known.
export type NofixReason =
  "prerelease" | "older-line" | "noimage" | "upstream" | "unknown";

export type Severity = "none" | "low" | "medium" | "high" | "critical";

// Counts is open findings per action: a finding without a stable fix counts
// under nofix, not under its level.
export type Counts = {
  now: number;
  soon: number;
  nofix: number;
  watch: number;
};

export type Signals = {
  severity: Severity;
  cvss: number | null;
  kev: boolean;
  kevAdded: string | null;
  epss: number | null;
  exploit: boolean;
  redhat: Severity;
};

export type FindingRow = {
  id: number;
  vulnId: string;
  summary: string;
  productId: string;
  productName: string;
  component: string;
  // ecosystem and package name the affected package ("Go", "golang.org/x/net").
  ecosystem: string;
  package: string;
  version: string;
  running: string;
  verdict: "affected" | "unknown";
  fixedIn: string;
  // cleanIn is the lowest release that fixes the finding and has no known
  // vulnerability of its own, "" when none is known.
  cleanIn: string;
  // fixKnown is how many known vulnerabilities fixedIn has, null when it was
  // not checked.
  fixKnown: number | null;
  // level is the stored level; action is what to do about it now.
  level: Level;
  action?: Action;
  // fixRelease is the lowest stable product release that carries the fix, unset
  // when not known; fixedIn is the advisory's version and may never have shipped.
  fixRelease?: string;
  // deploy is an own image's newest release when that no longer has the vuln:
  // nothing is left to do but deploy it.
  deploy?: string;
  // nofixReason says why there is nothing to patch to: set for every nofix
  // finding and for a watch finding without a stable fix.
  nofixReason?: NofixReason;
  // nofixRelease is the released version that carries the fix but has no
  // image yet; set only with nofixReason "noimage".
  nofixRelease?: string;
  // upstream names the copied programs the package is in ("cosign,
  // docker-compose"); set only with nofixReason "upstream".
  upstream?: string;
  triggers: string[];
  signals: Signals;
  needs: string;
  firstSeen: string;
  resolvedAt: string | null;
  muted: boolean;
};

export type RunningRow = {
  version: string;
  line: string;
  hosts: number;
  since: string;
  support: "supported" | "ending" | "eol" | "unknown";
  eol: string | null;
  latestInLine: string;
  latest: string;
  behind: boolean;
  // The checks of latestInLine and latest; null when not checked.
  latestInLineCheck: TargetCheck | null;
  latestCheck: TargetCheck | null;
  // reported is true when a source other than the hand-set entry lists the
  // version, manual when it has a hand-set entry; both can be true.
  reported: boolean;
  manual: boolean;
  // pending is true while no pass has judged the version: having no findings
  // does not mean it is clean yet.
  pending: boolean;
  // upgrade is what to install for the version's open findings; null when
  // there is nothing to install.
  upgrade: RunningUpgrade | null;
};

// RunningUpgrade: version is the product release to go to ("" when only
// libraries have a fix; an own image's is out and only to be deployed), closes how many of the open findings it closes.
// components are the libraries with a fixed version of their own.
export type RunningUpgrade = {
  version: string;
  // level is the most urgent level among the findings it is for.
  level: Level;
  closes: number;
  open: number;
  components: string[];
  // componentsFirst: a library's finding is more urgent than all of the
  // product's own, so version is not known to help with it.
  componentsFirst: boolean;
  // check is what is known about version's own vulnerabilities.
  check: TargetCheck | null;
};

// ExposureRow is how long a finding has been open, or was (to set).
export type ExposureRow = {
  vulnId: string;
  action: Action;
  from: string;
  to: string | null;
  muted: boolean;
};

// TargetCheck is how many stored advisories affect an upgrade target and how
// many might; complete is false when the sources are known not to cover it.
export type TargetCheck = {
  affected: number;
  unknown: number;
  complete: boolean;
};

// CheckScope "self": the checks cover the product itself but not its managed
// libraries.
export type CheckScope = "full" | "self";

export type NewestFinding = {
  vulnId: string;
  summary: string;
  level: Action;
  verdict: FindingRow["verdict"];
  firstSeen: string;
  triggers: string[];
  fixedIn: string;
  nofixReason?: NofixReason;
  nofixRelease?: string;
  upstream?: string;
  // component is the package the finding is in when the product is an own
  // image: Radar does not know whether the image uses it.
  component?: string;
};

export type ProductRow = {
  id: string;
  name: string;
  kind: string;
  icon: string;
  note: string;
  running: RunningRow[];
  latest: string;
  latestAt: string | null;
  counts: Counts;
  // level is the highest action of the open findings, clear when none is open.
  level: Action | "clear";
  newest: NewestFinding | null;
  // due is newest without the muted findings and those shield is for.
  due: NewestFinding | null;
  // shield is the newest unmuted finding of level now that is exploited or has
  // a public exploit, without a stable fix or any known fixed version: nothing
  // to install, so the product goes offline or is shielded; with a component,
  // whether the product uses it is to be checked first. One of verdict unknown
  // is in due instead.
  shield: NewestFinding | null;
  baselined: boolean;
  // latestCheck is the check of latest; null when not checked.
  latestCheck: TargetCheck | null;
  checkScope: CheckScope;
  // origin "image": made from one of our own container images, not from the
  // watchlist file. repo is its GitHub repository ("trick77/radar", "" when
  // unknown), image its image repository.
  origin: "file" | "image";
  repo: string;
  image: string;
  // scan is how far the image's contents were read; null for watchlist products.
  scan: ScanState | null;
};

// ScanState: complete is false while a part of the contents is not read.
export type ScanState = {
  complete: boolean;
  issues: ScanIssue[];
};

// ScanIssue is a part of an image's contents not read (yet) for a version.
export type ScanIssue = {
  part: "sbom" | "npm";
  status: "pending" | "missing" | "error";
  version: string;
  reason: string;
};

export type ActivityRow = {
  at: string;
  kind: string;
  productId: string;
  vulnId: string;
  text: string;
};

export type SourceRow = {
  source: string;
  lastOk: string | null;
  lastErr: string | null;
  error: string;
  healthy: boolean;
};

export type Overview = {
  generatedAt: string;
  version: string;
  counts: Counts;
  products: ProductRow[];
  // exposure is each product's open and recently closed findings, by product
  // id: the open ones first, most urgent, then oldest.
  exposure: Record<string, ExposureRow[]>;
  activity: ActivityRow[];
  sources: SourceRow[];
  // ended are the listings that ended within 26 weeks, last ended first,
  // without those no entry leads to any more.
  network: NetworkCounts & { ended: ListingRow[] };
  figures: Figures;
};

// Figures: open and closed are findings per UTC day over the last 30 days,
// oldest first; open is null for a day nobody counted. containers leaves out
// those of dropped hosts.
export type Figures = {
  hosts: { total: number; reporting: number; containers: number };
  open: (number | null)[];
  closed: number[];
  closedMedianHours: number | null;
};

// NetworkCounts is how the watched entries stand. unchecked counts those
// without an open listing that can not be called clean: never matched against
// a feed, or a domain that leads nowhere. lastChecked is the oldest last check,
// null when there was none. listings are the open ones, muted ones included.
// watched are the entries, listed first, then muted, unchecked, clean, each by
// value.
export type NetworkCounts = {
  entries: number;
  unchecked: number;
  lastChecked: string | null;
  listings: ListingRow[];
  watched: WatchedRow[];
};

// WatchedRow is how one entry stands. feeds is the number of distinct feeds
// still listing it, 0 unless listed; counted by the hub.
export type WatchedRow = {
  id: number;
  value: string;
  standing: "listed" | "muted" | "unchecked" | "clean";
  feeds: number;
  // addresses are what a domain leads to now, IPv4 before IPv6, each with a
  // standing of its own; empty for an address or a subnet.
  addresses: WatchedAddress[];
};

export type WatchedAddress = Pick<WatchedRow, "standing" | "feeds"> & {
  address: string;
};

// FindingList: listings is unset from a hub that does not watch addresses yet.
export type FindingList = { findings: FindingRow[]; listings?: ListingRow[] };

// ListingFeed is a feed that lists a subject, or did until goneAt. detail is
// what the feed adds, such as IPsum's count or the listed prefix.
export type ListingFeed = {
  feed: string;
  detail: string;
  firstSeen: string;
  lastSeen: string;
  goneAt: string | null;
};

// ListingRow is one stay of an own address or segment on the threat feeds;
// resolvedAt is null while a feed still lists it.
export type ListingRow = {
  id: number;
  // subject is an address or a prefix ("203.0.113.128/25").
  subject: string;
  names: string[];
  entryIds: number[];
  feeds: ListingFeed[];
  firstSeen: string;
  lastSeen: string;
  resolvedAt: string | null;
  muted: boolean;
  muteToken: string;
  // network is the announced network around it, null when not known.
  network: { prefix: string; asn: number; asName: string } | null;
};

// EntryRow is a line of the hand-kept list of what to watch.
export type EntryRow = {
  id: number;
  kind: "address" | "domain" | "subnet";
  value: string;
  label: string;
  // drop is the number of the Spamhaus DROP entry over it, "" when none; it
  // is information only, never a listing.
  // network is the prefix of the announced network around it, "" when none
  // is known. near counts the feed entries of others in hood, the /24 (IPv6:
  // /48) around it; null and "" when not counted, or for a wider subnet.
  addresses: {
    address: string;
    since: string;
    drop: string;
    network: string;
    near: number | null;
    hood: string;
  }[];
  // earlier are addresses a domain no longer leads to.
  earlier: { address: string; from: string; until: string }[];
  // error is why the last lookup of a domain failed, "" when it worked.
  error: string;
  // lastChecked is when it was last matched against a threat feed, null
  // before the first time.
  lastChecked: string | null;
  // listings are the open ones.
  listings: ListingRow[];
  // past are its stays on the feeds in the last 90 days, the open ones too,
  // oldest first; until is null while one lasts.
  past: { from: string; until: string | null }[];
  // cleanSince is when the last stay ended, or else when it was added; null
  // while it is listed.
  cleanSince: string | null;
};

// NetworkDay is how many feed entries a network had inside it on day
// (2006-01-02, UTC).
export type NetworkDay = { day: string; listed: number };

// NetworkMark is a run of parts of a network, counted from 0: one a watched
// address or subnet lies in, or with listed one a listing of ours lies in.
export type NetworkMark = { from: number; to: number; listed: boolean };

// NetworkRow is the network a provider announces around entries: information
// only, its other listed addresses are not ours.
export type NetworkRow = {
  prefix: string;
  asn: number;
  asName: string;
  // listed counts the feed entries inside it, null before the first feed was
  // read; own those of them that are ours.
  listed: number | null;
  own: number;
  // drop is its Spamhaus DROP number, "" when it is not on that list.
  drop: string;
  // entries are the ids of the entries inside it.
  entries: number[];
  // first and last are its first and last address; size counts its
  // addresses, null for IPv6.
  first: string;
  last: string;
  size: number | null;
  // cells counts the feed entries in each of the equal parts it is cut into,
  // first part first; empty before they were counted.
  cells: number[];
  marks: NetworkMark[];
  // trend is listed day by day over the last 30 days, oldest first; a day
  // without a full count is left out. The last count before those days comes
  // first when there is one.
  trend: NetworkDay[];
  // partial says listed comes from a check that could not read every block
  // list: too low to compare with the trend.
  partial: boolean;
  // inside are the prefixes of the other networks around it: their counts
  // include its own.
  inside: string[];
};

export type NetworkList = { entries: EntryRow[]; networks: NetworkRow[] };

export type ComponentRow = {
  name: string;
  role: "self" | "managed" | "plugin" | "bundled";
  // ecosystem: "Go", "npm", "Debian:12"; "" for others.
  ecosystem: string;
  packages: string[];
  versions: { running: string; version: string }[];
  counts: Counts;
};

export type LineRow = {
  line: string;
  latest: string;
  eol: string | null;
  support: RunningRow["support"];
  lts: boolean;
  running: boolean;
};

// VulnRef is a vuln a checked version is affected by or might be.
export type VulnRef = {
  id: string;
  summary: string;
  severity: string;
};

// VersionRow is a checked or running version of the product's self component.
export type VersionRow = {
  version: string;
  line: string;
  published: string | null;
  running: boolean;
  hosts: number;
  latest: boolean;
  latestInLine: boolean;
  checked: boolean;
  complete: boolean;
  // affected and unknown are vuln ids, sorted; versionVulns holds their details.
  affected: string[];
  unknown: string[];
};

export type ProductDetail = {
  product: ProductRow;
  components: ComponentRow[];
  lines: LineRow[];
  versions: VersionRow[];
  // versionVulns holds every vuln id the version rows list, once.
  versionVulns: Record<string, VulnRef>;
  findings: FindingRow[];
  resolved: FindingRow[];
  exposure: ExposureRow[];
  hosts: ProductHost[];
};

// ProductHost is a host that runs the product at a version ("" = unknown).
export type ProductHost = {
  name: string;
  version: string;
  state: HostState;
};

export type HostState = "never" | "ok" | "stale" | "dropped";

// HostRow is an enrolled host with what its agent last reported.
export type HostRow = {
  name: string;
  // reportedName is the hostname the agent reports; display only.
  reportedName: string;
  agentVersion: string;
  os: string;
  arch: string;
  // error is the collection error of the last report, "" when none.
  error: string;
  lastSeen: string | null;
  state: HostState;
  images: number;
  assigned: number;
  unassigned: number;
};

export type ProductRef = { id: string; name: string };

// VersionSource is where a container's version came from: the tag, an image
// label, an image variable (env) or the registry tag of the digest; "" = none.
export type VersionSource = "tag" | "label" | "env" | "digest" | "";

// HostImageRow is a container a host's agent saw; product is null when no
// watchlist entry claims the image.
export type HostImageRow = {
  container: string;
  runtime: string;
  socket: string;
  image: string;
  digest: string;
  versionLabel: string;
  version: string;
  versionSource: VersionSource;
  product: ProductRef | null;
  status: "assigned" | "version-unknown" | "unassigned";
  lastSeen: string;
  // composeProject is the container's compose project, "" when none.
  composeProject: string;
  // also are the further products the container feeds through a version
  // variable (the wordpress image's PHP); absent when none.
  also?: AlsoRow[];
};

// AlsoRow is a further product a container feeds, always with a version.
export type AlsoRow = {
  product: ProductRef;
  version: string;
  versionSource: VersionSource;
};

export type HostPackageRow = {
  ecosystem: string;
  name: string;
  version: string;
  product: ProductRef | null;
};

export type HostList = { hosts: HostRow[] };

export type HostDetail = {
  host: HostRow;
  images: HostImageRow[];
  packages: HostPackageRow[];
};

export type RecordRow = {
  source: string;
  sourceId: string;
  url: string;
  severity: Signals["severity"];
  cvss: number | null;
  vector: string;
  published: string | null;
  modified: string | null;
  withdrawn: boolean;
  affected: {
    ecosystem: string;
    package: string;
    ranges: { introduced: string; fixed: string; lastAffected: string }[];
    versions: string[];
  }[];
};

export type TimelineRow = { at: string; kind: string; text: string };

export type TextRow = { text: string; model: string; at: string };

export type VulnDetail = {
  id: string;
  aliases: string[];
  // title is the language model's, "" unless summary is no title itself
  // (empty, or a whole description) and there is a text to write one from.
  title: string;
  summary: string;
  details: string;
  published: string | null;
  modified: string | null;
  cwes: string[];
  vector: string;
  signals: Signals;
  // level is the action of its most urgent open finding.
  level: Action | "clear";
  triggers: string[];
  plain: TextRow | null;
  needs: TextRow | null;
  records: RecordRow[];
  findings: FindingRow[];
  timeline: TimelineRow[];
};

// MuteState is what a mute link is about; kind is unset from a hub that knows
// findings only.
export type MuteState = {
  kind?: "finding" | "listing";
  // finding is set only for a finding: check kind first.
  finding: FindingRow;
  // subject, names and feeds are set only for a listing.
  subject?: string;
  names?: string[];
  feeds?: ListingFeed[];
  muted: boolean;
  mutedAt: string | null;
  note: string;
};

export type MuteAction = "mute" | "unmute";

// FindingParams filters getFindings; every field is optional.
export type FindingParams = {
  product?: string;
  // level filters by action.
  level?: Action;
  // type narrows to one kind of finding; both when unset.
  type?: "vulnerability" | "listing";
  q?: string;
  resolved?: boolean;
};
