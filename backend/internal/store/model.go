package store

import (
	"encoding/json"
	"time"

	"github.com/trick77/radar/internal/source"
)

// Product is a tracked product: as the watchlist last listed it, or made from a reported own image.
//
// Table: product
type Product struct {
	ID   string
	Name string
	// Kind is the watchlist kind: pypi, maven-boot, jdk, php, packagist, wordpress, go or github; image for a product
	// made from an own image.
	Kind string
	// Origin is "file" (the watchlist) or "image" (a reported image an own_images pattern covers); the watchlist sync
	// deletes only "file" products it no longer lists.
	Origin string
	// Image is the own image's repository, ghcr.io/trick77/radar-agent; empty for a watchlist product.
	Image string
	// EOL is the endoflife.date product slug the watchlist names (kinds go and github), empty when none is given.
	EOL string
	// CPEs are the NVD vendor:product pairs the watchlist names (kind github), nil when none are given; stored
	// space-separated.
	CPEs []string
	// NVDCPEs is the CPE set NVD last returned every CVE of (sorted), nil before the first full fetch; a set differing
	// from CPEs is fetched in full again. Stored space-separated; the watchlist sync leaves it alone.
	NVDCPEs []string
	// Repo is the GitHub owner/name, empty when none is given.
	Repo string
	Icon string
	Note string
	// Position is the product's place in the watchlist, from 0; image products sort after it (1000000).
	Position int
	// FirstSeen is when the product was first synced from the watchlist or first reported.
	FirstSeen time.Time
	// BaselineAt is when the first full ingest finished; nil while it is pending, so the findings of the first
	// ingest do not each fire an alert.
	BaselineAt *time.Time
}

// Component is a part of a product looked up on its own. Role is self (the product itself), managed (a library a
// Spring Boot release manages), plugin (a WordPress plugin) or bundled (a package inside an own image).
//
// Table: component
type Component struct {
	ID        int64
	ProductID string
	Name      string
	Role      string
}

// ComponentPackage is one name a component is known by in an advisory ecosystem: ("Maven",
// "org.springframework:spring-core"), ("PyPI", "litellm"), ("JDK", "temurin-25"), ("Go",
// "github.com/traefik/traefik/v3"), ("GitHub", "sonarr/sonarr").
//
// Table: component_package
type ComponentPackage struct {
	ComponentID int64
	Ecosystem   string
	Name        string
}

// RunningVersion is a version of a product in use. Source "manual" rows are set by hand in the UI, seeded from the
// watchlist for a product new to Radar; "agent" rows are what the hosts report.
//
// Table: running_version
type RunningVersion struct {
	ProductID string
	Version   string
	Source    string
	// Hosts counts the hosts reporting the version; 0 for a manual one, which no host reports.
	Hosts int
	// Since is when the version was first seen in use.
	Since time.Time
	// JudgedAt is when a fast pass first judged the version; nil while none has.
	JudgedAt *time.Time
}

// Host is an enrolled host whose agent reports what runs on it.
//
// Table: host
type Host struct {
	ID   int64
	Name string
	// TokenHash is the SHA-256 of the agent token; the token itself is never stored.
	TokenHash []byte
	CreatedAt time.Time
	// LastSeen is when the last report was accepted; nil while none was.
	LastSeen     *time.Time
	AgentVersion string
	// ReportedName is the hostname the agent reports; display only, never identity.
	ReportedName string
	OSID         string
	OSVersion    string
	Arch         string
	CollectError string
}

// HostImage is a container a host's agent saw, keyed by its name so a recreated container keeps its row.
//
// Table: host_image
type HostImage struct {
	HostID    int64
	Socket    string
	Container string
	// Runtime is docker or podman.
	Runtime      string
	Image        string
	Digest       string
	ImageID      string
	VersionLabel string
	// ProductID is "" while the image is not assigned to a product.
	ProductID string
	// Version is "" while the version is unknown.
	Version string
	// VersionEnv holds the image variables the agent reported (name ending in _VERSION → value), nil when none;
	// stored as a JSON object, '' for none.
	VersionEnv map[string]string
	// VersionSource is where Version came from: "tag", "label", "env" or "digest" (a registry tag carrying the image's
	// digest, see ImageVersion); "" while the version is unknown.
	VersionSource string
	// LastSeen is the last report that listed the container.
	LastSeen time.Time
	// ComposeProject is the container's compose project, "" when none was reported.
	ComposeProject string
	// Extra are the further products the container feeds (HostImageProduct), by product id; nil when none.
	Extra []HostImageProduct
}

// HostImageProduct is a further product a container feeds besides its primary one on host_image: a product naming a
// version variable that shares the image's pattern takes its version from that variable. Only rows with a version.
//
// Table: host_image_product
type HostImageProduct struct {
	ProductID string
	Version   string
	// VersionSource is where Version came from: "env".
	VersionSource string
}

// ReportedImage is one distinct image digest hosts currently report for an own-image product.
//
// Table: host_image
type ReportedImage struct {
	ProductID string
	// Repository is the product's image, the repository the digest is looked up in.
	Repository string
	Digest     string
	// Version is the version the containers of the digest map to, "" while unknown.
	Version string
	// Arch is the architecture of a host running the digest, "" when no such host reported one.
	Arch string
}

// ComposeContainer is a watchlist product's container that runs in a compose project beside an own image.
//
// Table: host_image
type ComposeContainer struct {
	ProductID string
	Version   string
	// Image is the ref as reported.
	Image string
	// Repo is the own image's GitHub owner/name.
	Repo string
}

// HostPackage is a package a host's agent saw installed.
//
// Table: host_package
type HostPackage struct {
	HostID    int64
	Ecosystem string
	Name      string
	Version   string
	// ProductID is "" while the package is not assigned to a product.
	ProductID string
	// LastSeen is the last report that listed the package.
	LastSeen time.Time
}

// ImageVersion is a registry's answer which version tag carries an image digest.
//
// Table: image_version
type ImageVersion struct {
	// Repository is the normalised repository, docker.io/library/wordpress.
	Repository string
	Digest     string
	// ProductID is the product whose version rule read the tags: one digest has an answer per product.
	ProductID string
	// Version is "" when no tag had the digest (a miss, asked again later); a hit is kept.
	Version string
	// Searched is how many of the newest versions a miss has asked so far, the search going on with older ones; 0
	// with a hit and once the search ran out (it starts over from the newest).
	Searched int
	// CheckedAt is when the registry last answered.
	CheckedAt time.Time
}

// ImageScan is what was read of one image digest of an own-image product: its SBOM attestation and the
// package-lock.json at the release commit.
//
// Table: image_scan
type ImageScan struct {
	ProductID string
	Digest    string
	Version   string
	// Repo is the GitHub owner/name and Revision the commit, both from the image config; empty when it names none.
	Repo     string
	Revision string
	// SBOMStatus is "ok", "missing" or "error", "" while not tried; SBOMAt is the last attempt.
	SBOMStatus string
	SBOMAt     *time.Time
	SBOMError  string
	// SBOMStale marks an SBOM read by an older version that kept less of it: valid, but to be read again.
	SBOMStale bool
	// NPMStatus is "ok", "none" (no lockfile) or "error", "" while not tried; NPMAt is the last attempt.
	NPMStatus string
	NPMAt     *time.Time
	NPMError  string
}

// ImageRelease is what the newest release of an own-image product contains, read while a host runs another image.
//
// Table: image_release
type ImageRelease struct {
	ProductID string
	// Digest is what the tag latest pointed at, Version the image's version label.
	Digest  string
	Version string
	// Packages is every package bundled in it, as its ComponentVersions would be.
	Packages []Bundled
	ReadAt   time.Time
}

// HookText is a vuln's plain text for the hook.
//
// Table: hook_text
type HookText struct {
	// VulnID is the id the vuln's findings were pushed under, which may be an alias by now.
	VulnID string
	// WrittenAt is when the text was written (llm_output.created_at).
	WrittenAt time.Time
	// Text is the vuln's llm_output; the row keeps only when it was written.
	Text string
}

// HookDelivery is a POST to the configured hook URL: findings or texts.
//
// Table: hook_delivery
type HookDelivery struct {
	ID int64
	// Payload is the JSON body.
	Payload   string
	CreatedAt time.Time
	// SentAt is nil while the delivery is pending.
	SentAt    *time.Time
	Attempts  int
	LastError string
	// LastAttempt is when the last failed send was; nil before the first.
	LastAttempt *time.Time
	// GaveUpAt is when the delivery was dropped for good; nil while it may still go.
	GaveUpAt *time.Time
}

// HookFinding is an own-image finding pushed to the hook. It lasts while the finding is open (PruneHookFindings), so
// it is pushed once per running version, and again only at a higher level.
//
// Table: hook_finding
type HookFinding struct {
	FindingID int64
	// Level is the level it was last pushed at.
	Level string
	// QueuedAt is when it was last queued for the hook.
	QueuedAt time.Time
}

// HookCompose is a finding of a third-party image a compose stack of Repo starts, as owed or pushed to the hook. A
// pushed one lasts while its vuln has an open finding (PruneHookComposes), so it is not pushed twice; a finding that
// resolves and opens again is pushed again.
//
// Table: hook_compose
type HookCompose struct {
	// Repo is the GitHub owner/name of the own image in the same compose project.
	Repo string
	// Image is the ref the container runs, without digest.
	Image   string
	VulnID  string
	FixedIn string
	// Level is the level it was last pushed at, "" while waiting.
	Level string
	// Tag is the registry tag found to carry the fix, "" while none.
	Tag string
	// CheckedAt is the last registry check.
	CheckedAt time.Time
	// QueuedAt is when it was last queued for the hook; nil while it waits for the tag.
	QueuedAt *time.Time
}

// SourceState is how an upstream source last went: its last success and failure, the failure's text and the
// source's resume cursor.
//
// Table: source_state
type SourceState struct {
	Source  string
	LastOK  *time.Time
	LastErr *time.Time
	ErrText string
	Cursor  string
}

// Vuln is a vulnerability merged from all the source records that share one of its ids. Its columns are recomputed
// from the records that are not withdrawn.
//
// Table: vuln
type Vuln struct {
	// ID is the canonical id: the lowest CVE id, else the lowest GHSA id, else the id it was created with.
	ID        string
	Summary   string
	Details   string
	Published time.Time
	Modified  time.Time
	// Severity is the highest of the records.
	Severity   source.Severity
	CVSSScore  float64
	CVSSVector string
	// CWEs is the union of the records' CWEs, sorted.
	CWEs      []string
	FirstSeen time.Time
}

// SourceRecord is one source's record of a vuln, as the source last answered.
//
// Table: source_record
type SourceRecord struct {
	Source     string
	SourceID   string
	VulnID     string
	URL        string
	Summary    string
	Details    string
	Severity   source.Severity
	CVSSScore  float64
	CVSSVector string
	CWEs       []string
	Aliases    []string
	Published  time.Time
	Modified   time.Time
	Withdrawn  bool
	Affected   []source.Affected
	// Raw is the source's answer, verbatim.
	Raw       json.RawMessage
	FetchedAt time.Time
	// TextOnly marks a record fetched only for the CVE's words (PutText): used while the full records have none.
	TextOnly bool
}

// Signal is what is known about a vuln being exploited: CISA KEV, EPSS, a public exploit and Red Hat's rating.
//
// Table: signal
type Signal struct {
	VulnID string
	// KEVAdded is when CISA listed the vuln as known exploited; nil while it is not listed.
	KEVAdded      *time.Time
	KEVDue        time.Time
	KEVRansomware bool
	// EPSS and EPSSPercentile are known when EPSSDate is set; they are stored NULL otherwise.
	EPSS           float64
	EPSSPercentile float64
	EPSSDate       time.Time
	// ExploitRef is where a public exploit was seen (a nuclei template path); empty when none is known.
	ExploitRef     string
	RedHatSeverity source.Severity
	RedHatScore    float64
	RedHatChecked  time.Time
	UpdatedAt      time.Time
}

// ComponentVersion is the version of a component a running product version carries.
//
// Table: component_version
type ComponentVersion struct {
	ProductID string
	Component string
	Running   string
	Version   string
	// Upstream names the programs a bundled package is compiled into when every one is copied ready-built from
	// upstream (only their maker's next build can raise it); empty when the image's own repo can.
	Upstream string
}

// Release is a published version of a product's component.
//
// Table: release
type Release struct {
	ProductID  string
	Component  string
	Version    string
	Published  time.Time
	Prerelease bool
	Yanked     bool
	// NoImage is true when the product's image repository had no tag for this stable release at the last poll;
	// such a release is listed but never counts as stable.
	NoImage   bool
	FirstSeen time.Time
}

// ReleaseCheck is one release of a product's component checked against every stored advisory. A version without a
// row was not checked.
//
// Table: release_check
type ReleaseCheck struct {
	ProductID string
	Component string
	Version   string
	// Affected and Unknown are the vuln ids that affect the version and those whose affectedness is unknown, sorted.
	Affected []string
	Unknown  []string
	// Complete is false when the advisory sources are known not to cover the version.
	Complete  bool
	CheckedAt time.Time
}

// ReleaseCheckCount is the size of one release check: how many vulns affect the version, how many are unknown, and
// whether the advisory sources cover it.
//
// Table: release_check
type ReleaseCheckCount struct {
	Affected, Unknown int
	Complete          bool
}

// CoreFetch is a product's last WPVulnerability core fetch of one version.
//
// Table: core_fetch
type CoreFetch struct {
	ProductID string
	Version   string
	// FetchedAt is the last successful fetch; nil when none succeeded.
	FetchedAt *time.Time
	TriedAt   time.Time
	// Fails counts the failed attempts since the last success.
	Fails int
	// IDs are the advisory ids the last successful fetch returned, sorted.
	IDs []string
}

// Cycle is a product's release line and its support window.
//
// Table: cycle
type Cycle struct {
	ProductID string
	Line      string
	Released  time.Time
	EOL       time.Time
	// EOLKnown is false while the end of life is not decided.
	EOLKnown bool
	Latest   string
	LTS      bool
}

// Finding is a vuln judged against a component of a running product version.
//
// Table: finding
type Finding struct {
	ID        int64
	VulnID    string
	ProductID string
	// Component is the component's name, not its row id: component rows are replaced when the watchlist changes.
	Component string
	// Running is the product version in use, Version the component version that was judged.
	Running string
	Version string
	// Verdict is VerdictAffected or VerdictUnknown.
	Verdict string
	FixedIn string
	// CleanIn is the lowest checked version at or above FixedIn with no known vulnerability; empty when none was
	// found or it was not searched.
	CleanIn string
	// FixKnown counts the affected advisories hitting FixedIn; nil when it was not checked.
	FixKnown *int
	// Level is LevelNow, LevelSoon or LevelWatch; Triggers say why.
	Level    string
	Triggers []string
	// Baseline marks a finding of the product's first ingest.
	Baseline  bool
	FirstSeen time.Time
	LastSeen  time.Time
	// ResolvedAt is when the finding stopped applying; nil while it is open.
	ResolvedAt *time.Time
	// SuccessorID is the finding that inherited this one's alerts and mute after the running version changed; 0
	// when none did.
	SuccessorID int64
	// Deploy is the own image's newest release when that no longer has the vuln: the fix is only to be deployed; empty
	// when there is none.
	Deploy string
	// Upstream is the Upstream of the component version the finding is about, read with it and never saved.
	Upstream string
}

// Alert is a push notification, queued until it is sent.
//
// Table: alert
type Alert struct {
	ID int64
	// FindingID is 0 for a product-level alert (baseline or component summary) and for a network alert.
	FindingID int64
	// ListingID is the net_listing the alert is about; 0 for every other alert and for a subnet's summary.
	ListingID int64
	ProductID string
	// Dedup keeps an alert from being queued twice: "f<finding id>:<trigger>", "baseline:<product>:<baseline_at
	// unix>", "component:<product>:<component>:<baseline_at unix>", "net:<listing id>:<feed>", "netgroup:<subnet>:<pass>".
	// "digest:<iso week>" rows from before migration 0005 may remain as history (sent or given up); no current code
	// writes them.
	Dedup     string
	Level     string
	Title     string
	Body      string
	CreatedAt time.Time
	// SentAt is nil while the alert is pending.
	SentAt   *time.Time
	Attempts int
	// LastAttempt is when the last failed send was; nil before the first.
	LastAttempt *time.Time
	// GaveUpAt is when the alert was dropped for good (too old, or its finding or listing resolved); nil while it
	// may still go.
	GaveUpAt  *time.Time
	LastError string
	// Covered marks a row that only records a trigger as already told (by a summary or another alert); it was
	// stored as sent and never pushed.
	Covered bool
}

// ComponentBaseline is when a component's first complete scan finished. A component of a baselined product
// without one was added later: its first findings are summarised once instead of pushed one by one.
//
// Table: component_baseline
type ComponentBaseline struct {
	ProductID string
	// Component is the component's name, not its row id: component rows are replaced when the watchlist changes.
	Component  string
	BaselineAt time.Time
}

// Mute silences a finding until its level rises above the one it was muted at.
//
// Table: mute
type Mute struct {
	FindingID int64
	MutedAt   time.Time
	Level     string
	Note      string
}

// Activity is one entry of the activity feed.
//
// Table: activity
type Activity struct {
	ID int64
	At time.Time
	// Kind is finding-new, finding-resolved, level-up, kev, exploit, release, fix-available, alert-sent, alert-failed,
	// hook-sent, hook-failed, muted, unmuted, source-error, listing-new, listing-feed or listing-resolved.
	Kind      string
	ProductID string
	VulnID    string
	Text      string
}

// Snapshot counts a product's open findings per level on one day.
//
// Table: snapshot
type Snapshot struct {
	// Day is the UTC date, 2006-01-02.
	Day       string
	ProductID string
	Now       int
	Soon      int
	Watch     int
}

// LLMOutput is a language model's text about a vuln, kept until its input (InputHash) changes.
//
// Table: llm_output
type LLMOutput struct {
	VulnID string
	// Kind is "plain", "needs" or "title"; a title's Output is "" when the advisory names no flaw.
	Kind      string
	Model     string
	InputHash string
	Output    string
	CreatedAt time.Time
}

// NetEntry is an address, domain or subnet the operator entered to be watched against threat feeds.
//
// Table: net_entry
type NetEntry struct {
	ID int64
	// Kind is NetKindAddress, NetKindDomain or NetKindSubnet.
	Kind string
	// Value is the normalised address, domain or CIDR, unique among the entries.
	Value     string
	Label     string
	CreatedAt time.Time
	// LastChecked is when the entry was last matched against at least one threat feed; nil before the first time.
	LastChecked *time.Time
	// Error is why the last lookup of a domain failed, empty when it went well.
	Error string
	// Addresses are the current net_entry_address rows by address, Earlier the ended ones, last ended first.
	Addresses []NetEntryAddress
	Earlier   []NetEntryAddress
}

// NetWatchedEntry names an entry leading to a watched subject.
//
// Table: net_entry
type NetWatchedEntry struct {
	ID    int64
	Kind  string
	Value string
	Label string
}

// NetEntryAddress is one address (or, for a subnet entry, the CIDR) an entry leads to, or led to until Until.
//
// Table: net_entry_address
type NetEntryAddress struct {
	EntryID   int64
	Address   string
	FirstSeen time.Time
	// Until is when the entry stopped leading to the address; nil while it is current.
	Until *time.Time
	// DropID is the Spamhaus SBL id of a DROP entry covering or overlapping the address, empty when there is none.
	DropID string
	// Near counts the feed entries of others in the neighbourhood of the address; nil when it was not counted or the
	// address is a subnet wider than a neighbourhood.
	Near *int
}

// NetListing is one episode of a watched subject being on threat feeds. Listed again after it resolved, the subject
// gets a new listing.
//
// Table: net_listing
type NetListing struct {
	ID int64
	// Subject is the listed address or CIDR.
	Subject   string
	FirstSeen time.Time
	LastSeen  time.Time
	// ResolvedAt is when no feed listed the subject any more or it was no longer watched; nil while it is open.
	ResolvedAt *time.Time
	// Feeds are the listing's net_listing_feed rows, first seen first, the gone ones included.
	Feeds []NetListingFeed
}

// NetListingFeed is a feed that lists, or listed, a listing's subject during the episode.
//
// Table: net_listing_feed
type NetListingFeed struct {
	ListingID int64
	Feed      string
	// Detail is what the feed says beyond listing it (IPsum's counter, the prefix that matched), may be empty.
	Detail    string
	FirstSeen time.Time
	LastSeen  time.Time
	// GoneAt is when the feed stopped listing the subject; nil while it lists it.
	GoneAt *time.Time
}

// NetNetwork is an announced network around a watched subject. Display only: it never makes a listing or an alert.
//
// Table: net_network
type NetNetwork struct {
	Prefix string
	ASN    int64
	ASName string
	// Listed counts the feed entries inside the prefix, -1 before the first feed was read; Own those of them that are
	// the operator's.
	Listed int
	Own    int
	// DropID is the Spamhaus SBL id when DROP has the whole network, empty otherwise.
	DropID string
	// Cells counts the feed entries in each of the equal parts the prefix is cut into, first part first; nil before
	// they were counted.
	Cells []int
	// Partial says the counts come from a pass that could not read every block list: they are too low to compare
	// with the count of a day.
	Partial bool
}

// NetNetworkDay is how many feed entries an announced network had inside it on a day.
//
// Table: net_network_day
type NetNetworkDay struct {
	// Day is 2006-01-02, UTC.
	Day    string
	Prefix string
	Listed int
	Own    int
}

// NetMute silences a subject, across listings, until a feed other than Feeds lists it.
//
// Table: net_mute
type NetMute struct {
	Subject string
	MutedAt time.Time
	// Feeds are the feeds that listed the subject when it was muted.
	Feeds []string
	Note  string
}
