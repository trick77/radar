package httpapi

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/trick77/toolkit/mcpserver"

	"github.com/trick77/radar/internal/llm"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// Product levels beyond the finding levels.
const levelClear = "clear"

// Support states of a release line.
const (
	supportSupported = "supported"
	supportEnding    = "ending"
	supportEOL       = "eol"
	supportUnknown   = "unknown"
)

const (
	// endingWithin is how close an end of life makes a line "ending".
	endingWithin = 90 * 24 * time.Hour
	// trendWeeks is how many ISO weeks a trend covers, the current one included.
	trendWeeks = 12
	// activityLimit is how many activity entries the overview lists.
	activityLimit = 30
	// resolvedLimit is how many resolved findings a product page lists.
	resolvedLimit = 20
)

// Counts is a number of open findings per action: a now or soon finding without a stable fix release counts as
// NoFix, not under its level.
type Counts struct {
	Now   int `json:"now"`
	Soon  int `json:"soon"`
	NoFix int `json:"nofix"`
	Watch int `json:"watch"`
}

// add counts one finding of action.
func (c *Counts) add(action string) {
	switch action {
	case store.LevelNow:
		c.Now++
	case store.LevelSoon:
		c.Soon++
	case patch.ActionNoFix:
		c.NoFix++
	case store.LevelWatch:
		c.Watch++
	}
}

// Signals is what is known about a vuln's severity and exploitation.
type Signals struct {
	Severity string   `json:"severity"`
	CVSS     *float64 `json:"cvss"`
	KEV      bool     `json:"kev"`
	KEVAdded *string  `json:"kevAdded"`
	EPSS     *float64 `json:"epss"`
	Exploit  bool     `json:"exploit"`
	RedHat   string   `json:"redhat"`
}

// FindingRow is a finding with its vuln's summary and signals.
type FindingRow struct {
	ID          int64  `json:"id"`
	VulnID      string `json:"vulnId"`
	Summary     string `json:"summary"`
	ProductID   string `json:"productId"`
	ProductName string `json:"productName"`
	Component   string `json:"component"`
	// Ecosystem and Package are the component's first package, "" when it has none.
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Running   string `json:"running"`
	Verdict   string `json:"verdict"`
	FixedIn   string `json:"fixedIn"`
	CleanIn   string `json:"cleanIn"`
	FixKnown  *int   `json:"fixKnown"`
	Level     string `json:"level"`
	// Action is Level, except "nofix" for a now or soon finding without a stable release to patch to.
	Action string `json:"action"`
	// FixRelease is the lowest stable product release that carries the fix, left out when it is not known: FixedIn
	// is the advisory's version, which may be a pre-release or never have shipped.
	FixRelease string `json:"fixRelease,omitempty"`
	// Deploy is an own image's newest release when that no longer has the vuln: nothing is left to do but deploy it.
	Deploy string `json:"deploy,omitempty"`
	// NoFixReason says why there is no stable fix: "prerelease", "older-line", "noimage", "upstream" or "unknown". Set
	// for every Action "nofix" and for a watch finding without one; left out when there is a fix to install.
	NoFixReason string `json:"nofixReason,omitempty"`
	// NoFixRelease is the release carrying the fix whose image is not out yet; set with NoFixReason "noimage" only.
	NoFixRelease string `json:"nofixRelease,omitempty"`
	// Upstream names the programs copied from upstream that the package is in ("cosign, docker-compose"); set with
	// NoFixReason "upstream" only.
	Upstream   string   `json:"upstream,omitempty"`
	Triggers   []string `json:"triggers"`
	Signals    Signals  `json:"signals"`
	Needs      string   `json:"needs"`
	FirstSeen  string   `json:"firstSeen"`
	ResolvedAt *string  `json:"resolvedAt"`
	Muted      bool     `json:"muted"`
}

// RunningRow is a product version in use with where it stands against the releases and its line's support.
type RunningRow struct {
	Version      string  `json:"version"`
	Line         string  `json:"line"`
	Hosts        int     `json:"hosts"`
	Since        string  `json:"since"`
	Support      string  `json:"support"`
	EOL          *string `json:"eol"`
	LatestInLine string  `json:"latestInLine"`
	Latest       string  `json:"latest"`
	Behind       bool    `json:"behind"`
	// LatestInLineCheck and LatestCheck are the checks of LatestInLine and Latest; nil when the version was not
	// checked.
	LatestInLineCheck *TargetCheck `json:"latestInLineCheck"`
	LatestCheck       *TargetCheck `json:"latestCheck"`
	// Reported is true when a source other than manual lists the version.
	Reported bool `json:"reported"`
	// Manual is true when the version was set by hand; it can be Reported too.
	Manual bool `json:"manual"`
	// Pending is true while no pass has judged the version: its missing findings do not mean it is clean yet. Always
	// false without a poller, where nothing is ever judged.
	Pending bool `json:"pending"`
	// Upgrade is what to install for the version's open findings; nil when there is nothing to install.
	Upgrade *RunningUpgrade `json:"upgrade"`
}

// TargetCheck is how many stored advisories affect an upgrade target and how many might.
type TargetCheck struct {
	Affected int `json:"affected"`
	Unknown  int `json:"unknown"`
	// Complete is false when the advisory sources are known not to cover the version.
	Complete bool `json:"complete"`
}

// Check scopes of a product: self when the checks cover the product itself but not its managed libraries.
const (
	scopeSelf = "self"
	scopeFull = "full"
)

// NewestFinding is a product's most urgent recent finding.
type NewestFinding struct {
	VulnID  string `json:"vulnId"`
	Summary string `json:"summary"`
	// Level is the finding's action: its level, or nofix.
	Level string `json:"level"`
	// Verdict is affected, or unknown when the advisory does not say whether the running version is.
	Verdict   string `json:"verdict"`
	FirstSeen string `json:"firstSeen"`
	// Triggers say why the finding has its level.
	Triggers []string `json:"triggers"`
	FixedIn  string   `json:"fixedIn"`
	// NoFixReason, NoFixRelease and Upstream are the FindingRow's.
	NoFixReason  string `json:"nofixReason,omitempty"`
	NoFixRelease string `json:"nofixRelease,omitempty"`
	Upstream     string `json:"upstream,omitempty"`
	// Component is the package the finding is in when the product is an own image: Radar does not know whether the
	// image uses a package bundled in it. Empty for any other product, whose components the watchlist names.
	Component string `json:"component,omitempty"`
}

// ProductRow is a product with its running versions and open findings at a glance.
type ProductRow struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Kind     string       `json:"kind"`
	Icon     string       `json:"icon"`
	Note     string       `json:"note"`
	Running  []RunningRow `json:"running"`
	Latest   string       `json:"latest"`
	LatestAt *string      `json:"latestAt"`
	Counts   Counts       `json:"counts"`
	// Level is the action of the most urgent open finding (now, soon, nofix, watch), clear when none is open; nofix
	// goes before soon when that finding is one Shield is for.
	Level  string         `json:"level"`
	Newest *NewestFinding `json:"newest"`
	// Due is Newest without the muted findings and those Shield is for; nil when no other is open.
	Due *NewestFinding `json:"due"`
	// Shield is the newest unmuted finding of level now that is exploited or has a public exploit, without a stable fix
	// or any known fixed version: with nothing to install the product has to go offline or be shielded (a package of an own image: its use is checked). One whose
	// verdict is unknown is not among them. Nil when there is none.
	Shield    *NewestFinding `json:"shield"`
	Baselined bool           `json:"baselined"`
	// LatestCheck is the check of Latest; nil when it was not checked.
	LatestCheck *TargetCheck `json:"latestCheck"`
	// CheckScope is scopeSelf or scopeFull.
	CheckScope string `json:"checkScope"`
	// Origin is "file" (the watchlist) or "image" (an own image); Repo the GitHub owner/name, "" when none is known;
	// Image the own image's repository, "" for a watchlist product.
	Origin string `json:"origin"`
	Repo   string `json:"repo"`
	Image  string `json:"image"`
	// Scan is how far an own image's contents are known; nil for a watchlist product.
	Scan *ScanState `json:"scan"`
}

// Scan parts and the states of a part that leave its contents unknown.
const (
	scanPending = "pending"
	scanMissing = "missing"
	scanError   = "error"
)

// ScanState is how far the contents of an own image are known.
type ScanState struct {
	// Complete is true when every part of every scanned image is ok or none.
	Complete bool `json:"complete"`
	// Issues are the parts not known, never null.
	Issues []ScanIssue `json:"issues"`
}

// ScanIssue is one part of an own image whose contents are not known.
type ScanIssue struct {
	// Part is store.PartSBOM or store.PartNPM.
	Part string `json:"part"`
	// Status is pending, missing or error.
	Status string `json:"status"`
	// Version is the running version the image carries.
	Version string `json:"version"`
	// Reason is one line: "no SBOM attestation in the image" for missing, the error for error, "" for pending.
	Reason string `json:"reason"`
}

// maxReasonRunes bounds a ScanIssue's reason.
const maxReasonRunes = 300

// scanState is how far an own image's contents are known from its scans; no scan yet is a pending SBOM. Issues are
// de-duplicated and ordered by part, version, status and reason.
func scanState(scans []store.ImageScan) *ScanState {
	if len(scans) == 0 {
		return &ScanState{Issues: []ScanIssue{{Part: store.PartSBOM, Status: scanPending}}}
	}
	seen := map[ScanIssue]bool{}
	issues := []ScanIssue{}
	add := func(is ScanIssue) {
		is.Reason = mcpserver.OneLine(is.Reason, maxReasonRunes)
		if !seen[is] {
			seen[is] = true
			issues = append(issues, is)
		}
	}
	for _, sc := range scans {
		switch sc.SBOMStatus {
		case "":
			add(ScanIssue{Part: store.PartSBOM, Status: scanPending, Version: sc.Version})
		case scanMissing:
			add(ScanIssue{Part: store.PartSBOM, Status: scanMissing, Version: sc.Version,
				Reason: "no SBOM attestation in the image"})
		case scanError:
			add(ScanIssue{Part: store.PartSBOM, Status: scanError, Version: sc.Version, Reason: sc.SBOMError})
		}
		switch sc.NPMStatus {
		case "":
			add(ScanIssue{Part: store.PartNPM, Status: scanPending, Version: sc.Version})
		case scanError:
			add(ScanIssue{Part: store.PartNPM, Status: scanError, Version: sc.Version, Reason: sc.NPMError})
		}
	}
	slices.SortFunc(issues, func(a, b ScanIssue) int {
		return cmp.Or(strings.Compare(a.Part, b.Part), strings.Compare(a.Version, b.Version),
			strings.Compare(a.Status, b.Status), strings.Compare(a.Reason, b.Reason))
	})
	return &ScanState{Complete: len(issues) == 0, Issues: issues}
}

// TrendPoint is the open findings of one ISO week, Week being its Monday.
type TrendPoint struct {
	Week  string `json:"week"`
	Now   int    `json:"now"`
	Soon  int    `json:"soon"`
	Watch int    `json:"watch"`
}

// ActivityRow is an activity feed entry.
type ActivityRow struct {
	At        string `json:"at"`
	Kind      string `json:"kind"`
	ProductID string `json:"productId"`
	VulnID    string `json:"vulnId"`
	Text      string `json:"text"`
}

// SourceRow is how an upstream source last went.
type SourceRow struct {
	Source  string  `json:"source"`
	LastOK  *string `json:"lastOk"`
	LastErr *string `json:"lastErr"`
	Error   string  `json:"error"`
	Healthy bool    `json:"healthy"`
}

// Overview is the dashboard's front page.
type Overview struct {
	GeneratedAt string        `json:"generatedAt"`
	Version     string        `json:"version"`
	Counts      Counts        `json:"counts"`
	Products    []ProductRow  `json:"products"`
	Activity    []ActivityRow `json:"activity"`
	Sources     []SourceRow   `json:"sources"`
	// Exposure is each product's open and recently closed findings over time, by product id.
	Exposure map[string][]ExposureRow `json:"exposure"`
	Network  NetworkCounts            `json:"network"`
	Figures  Figures                  `json:"figures"`
}

// NetworkCounts is how the watched entries stand.
type NetworkCounts struct {
	Entries int `json:"entries"`
	// Unchecked is how many entries without an open listing can not be called clean: never matched against a feed,
	// or a domain that leads nowhere.
	Unchecked int `json:"unchecked"`
	// LastChecked is the oldest last check of the entries that had one, nil when none had.
	LastChecked *string `json:"lastChecked"`
	// Listings are the open ones, muted ones included, newest first.
	Listings []ListingRow `json:"listings"`
	// Ended are the listings that ended within exposureWindow, the one that ended last first, without those no entry
	// leads to any more.
	Ended []ListingRow `json:"ended"`
	// Watched are the entries, listed first, then muted, unchecked, clean, each IPv4 first, then IPv6, then domains.
	Watched []WatchedRow `json:"watched"`
}

// WatchedRow is how one watched entry stands.
type WatchedRow struct {
	ID    int64  `json:"id"`
	Value string `json:"value"`
	// Standing is listed, muted (only muted listings), unchecked or clean.
	Standing string `json:"standing"`
	// Feeds is how many distinct feeds still list it, 0 unless listed.
	Feeds int `json:"feeds"`
	// Addresses are what a domain leads to now, IPv4 before IPv6; empty for an address or a subnet.
	Addresses []WatchedAddress `json:"addresses"`
}

// WatchedAddress is how one address of a watched domain stands, in the words of WatchedRow.
type WatchedAddress struct {
	Address  string `json:"address"`
	Standing string `json:"standing"`
	Feeds    int    `json:"feeds"`
}

// FindingList is the findings route's answer.
type FindingList struct {
	Findings []FindingRow `json:"findings"`
	Listings []ListingRow `json:"listings"`
}

// ListingFeed is a feed that lists a subject, or did until GoneAt.
type ListingFeed struct {
	Feed      string  `json:"feed"`
	Detail    string  `json:"detail"`
	FirstSeen string  `json:"firstSeen"`
	LastSeen  string  `json:"lastSeen"`
	GoneAt    *string `json:"goneAt"`
}

// ListingNetwork is the announced network around a listing's subject.
type ListingNetwork struct {
	Prefix string `json:"prefix"`
	ASN    int64  `json:"asn"`
	ASName string `json:"asName"`
}

// ListingRow is one stay of a watched address or segment on the threat feeds.
type ListingRow struct {
	ID      int64  `json:"id"`
	Subject string `json:"subject"`
	// Names and EntryIDs are those of the entries leading to the subject.
	Names      []string      `json:"names"`
	EntryIDs   []int64       `json:"entryIds"`
	Feeds      []ListingFeed `json:"feeds"`
	FirstSeen  string        `json:"firstSeen"`
	LastSeen   string        `json:"lastSeen"`
	ResolvedAt *string       `json:"resolvedAt"`
	Muted      bool          `json:"muted"`
	// MuteToken is "" when mute links are off.
	MuteToken string `json:"muteToken"`
	// Network is nil when not known.
	Network *ListingNetwork `json:"network"`
}

// EntryAddress is an address (or subnet) an entry leads to; Drop is the Spamhaus DROP number over it, "" for none.
type EntryAddress struct {
	Address string `json:"address"`
	Since   string `json:"since"`
	Drop    string `json:"drop"`
	// Network is the prefix of the announced network around it, "" when none is known.
	Network string `json:"network"`
	// Near counts the feed entries of others in Hood, the neighbourhood around it; nil and "" when not counted or for
	// a subnet wider than a neighbourhood.
	Near *int   `json:"near"`
	Hood string `json:"hood"`
}

// PastListing is a stay of an entry on the threat feeds; Until is nil while it lasts.
type PastListing struct {
	From  string  `json:"from"`
	Until *string `json:"until"`
}

// EarlierAddress is an address an entry no longer leads to.
type EarlierAddress struct {
	Address string `json:"address"`
	From    string `json:"from"`
	Until   string `json:"until"`
}

// EntryRow is an entry of the hand-kept list of what to watch.
type EntryRow struct {
	ID        int64            `json:"id"`
	Kind      string           `json:"kind"`
	Value     string           `json:"value"`
	Label     string           `json:"label"`
	Addresses []EntryAddress   `json:"addresses"`
	Earlier   []EarlierAddress `json:"earlier"`
	// Error is why the last lookup of a domain failed, "" when it worked.
	Error string `json:"error"`
	// LastChecked is when it was last matched against at least one threat feed, nil before the first time.
	LastChecked *string `json:"lastChecked"`
	// Listings are the open ones.
	Listings []ListingRow `json:"listings"`
	// Past are the stays of the last pastDays days on the feeds, the open ones too, oldest first. They are those of
	// the addresses it leads to now.
	Past []PastListing `json:"past"`
	// CleanSince is when the last stay ended, or else when the entry was added; nil while it is listed.
	CleanSince *string `json:"cleanSince"`
}

// NetworkRow is an announced network around watched addresses. Display only: what else is listed in it is not ours.
type NetworkRow struct {
	Prefix string `json:"prefix"`
	ASN    int64  `json:"asn"`
	ASName string `json:"asName"`
	// Listed counts the feed entries inside it, nil before the first feed was read; Own those of them that are ours.
	Listed *int   `json:"listed"`
	Own    int    `json:"own"`
	Drop   string `json:"drop"`
	// Entries are the ids of the entries with a current address inside it.
	Entries []int64 `json:"entries"`
	// First and Last are its first and last address; Size counts its addresses, nil for IPv6.
	First string `json:"first"`
	Last  string `json:"last"`
	Size  *int64 `json:"size"`
	// Cells counts the feed entries in each of the equal parts it is cut into, first part first; empty before they
	// were counted. Marks are the parts with something of ours in them.
	Cells []int         `json:"cells"`
	Marks []NetworkMark `json:"marks"`
	// Trend is Listed day by day over the last trendDays days, oldest first; a day without a full count is left out.
	// The last count before those days comes first when there is one, so the oldest of them has something to be
	// compared with.
	Trend []NetworkDay `json:"trend"`
	// Partial says Listed comes from a pass that could not read every block list: too low to compare with Trend.
	Partial bool `json:"partial"`
	// Inside are the prefixes of the other announced networks around it: their counts include its own.
	Inside []string `json:"inside"`
}

// NetworkMark is a run of parts of an announced network, counted from 0: one a watched address or subnet lies in, or
// with Listed one a listing of ours that is not muted lies in.
type NetworkMark struct {
	From   int  `json:"from"`
	To     int  `json:"to"`
	Listed bool `json:"listed"`
}

// NetworkDay is how many feed entries an announced network had inside it on Day (2006-01-02, UTC).
type NetworkDay struct {
	Day    string `json:"day"`
	Listed int    `json:"listed"`
}

// NetworkList is the network route's answer.
type NetworkList struct {
	Entries  []EntryRow   `json:"entries"`
	Networks []NetworkRow `json:"networks"`
}

// ComponentVersionRow is the component version a running product version carries.
type ComponentVersionRow struct {
	Running string `json:"running"`
	Version string `json:"version"`
}

// ComponentRow is a part of a product looked up on its own.
type ComponentRow struct {
	Name string `json:"name"`
	Role string `json:"role"`
	// Ecosystem is the first package's, "" without one.
	Ecosystem string                `json:"ecosystem"`
	Packages  []string              `json:"packages"`
	Versions  []ComponentVersionRow `json:"versions"`
	Counts    Counts                `json:"counts"`
}

// LineRow is a release line of a product.
type LineRow struct {
	Line    string  `json:"line"`
	Latest  string  `json:"latest"`
	EOL     *string `json:"eol"`
	Support string  `json:"support"`
	LTS     bool    `json:"lts"`
	Running bool    `json:"running"`
}

// VulnRef is a vuln a checked version is affected by or might be.
type VulnRef struct {
	ID       string `json:"id"`
	Summary  string `json:"summary"`
	Severity string `json:"severity"`
}

// VersionRow is a checked or running version of the product's self component.
type VersionRow struct {
	Version      string  `json:"version"`
	Line         string  `json:"line"`
	Published    *string `json:"published"`
	Running      bool    `json:"running"`
	Hosts        int     `json:"hosts"`
	Latest       bool    `json:"latest"`
	LatestInLine bool    `json:"latestInLine"`
	Checked      bool    `json:"checked"`
	Complete     bool    `json:"complete"`
	// Affected and Unknown are vuln ids, sorted; ProductDetail.VersionVulns holds each one's details.
	Affected []string `json:"affected"`
	Unknown  []string `json:"unknown"`
}

// ProductDetail is a product's page.
type ProductDetail struct {
	Product    ProductRow     `json:"product"`
	Components []ComponentRow `json:"components"`
	Lines      []LineRow      `json:"lines"`
	Versions   []VersionRow   `json:"versions"`
	// VersionVulns holds every vuln id the version rows list, once.
	VersionVulns map[string]VulnRef `json:"versionVulns"`
	Findings     []FindingRow       `json:"findings"`
	Resolved     []FindingRow       `json:"resolved"`
	Trend        []TrendPoint       `json:"trend"`
	Hosts        []ProductHost      `json:"hosts"`
	// Exposure is the product's open and recently closed findings over time.
	Exposure []ExposureRow `json:"exposure"`
}

// RangeRow is an affected version range.
type RangeRow struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"lastAffected"`
}

// AffectedRow is what a source record says about one package.
type AffectedRow struct {
	Ecosystem string     `json:"ecosystem"`
	Package   string     `json:"package"`
	Ranges    []RangeRow `json:"ranges"`
	Versions  []string   `json:"versions"`
}

// RecordRow is one source's record of a vuln.
type RecordRow struct {
	Source    string        `json:"source"`
	SourceID  string        `json:"sourceId"`
	URL       string        `json:"url"`
	Severity  string        `json:"severity"`
	CVSS      *float64      `json:"cvss"`
	Vector    string        `json:"vector"`
	Published *string       `json:"published"`
	Modified  *string       `json:"modified"`
	Withdrawn bool          `json:"withdrawn"`
	Affected  []AffectedRow `json:"affected"`
}

// TimelineRow is one event in a vuln's history.
type TimelineRow struct {
	At   string `json:"at"`
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// TextRow is a language model's text about a vuln.
type TextRow struct {
	Text  string `json:"text"`
	Model string `json:"model"`
	At    string `json:"at"`
}

// VulnDetail is a vuln's page.
type VulnDetail struct {
	ID      string   `json:"id"`
	Aliases []string `json:"aliases"`
	// Title is the language model's, "" unless Summary is no title itself (empty, or a whole description) and there
	// is a text to write one from.
	Title     string        `json:"title"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Published *string       `json:"published"`
	Modified  *string       `json:"modified"`
	CWEs      []string      `json:"cwes"`
	Vector    string        `json:"vector"`
	Signals   Signals       `json:"signals"`
	Level     string        `json:"level"`
	Triggers  []string      `json:"triggers"`
	Plain     *TextRow      `json:"plain"`
	Needs     *TextRow      `json:"needs"`
	Records   []RecordRow   `json:"records"`
	Findings  []FindingRow  `json:"findings"`
	Timeline  []TimelineRow `json:"timeline"`
}

// Kinds of a MuteState.
const (
	muteKindFinding = "finding"
	muteKindListing = "listing"
)

// MuteState is a finding or a listing as its mute link shows it.
type MuteState struct {
	Kind string `json:"kind"`
	// Finding is set only for a finding; Subject, Names and Feeds only for a listing.
	Finding *FindingRow   `json:"finding,omitempty"`
	Subject string        `json:"subject,omitempty"`
	Names   []string      `json:"names,omitzero"`
	Feeds   []ListingFeed `json:"feeds,omitzero"`
	Muted   bool          `json:"muted"`
	MutedAt *string       `json:"mutedAt"`
	Note    string        `json:"note"`
}

// ts is t as RFC 3339 in UTC.
func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// tsOrNull is ts(t), nil when t is zero.
func tsOrNull(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := ts(t)
	return &s
}

// tsPtr is ts(*t), nil when t is nil or zero.
func tsPtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	return tsOrNull(*t)
}

// list is xs, an empty list instead of nil, so JSON says [] rather than null.
func list[T any](xs []T) []T {
	if xs == nil {
		return []T{}
	}
	return xs
}

// scoreOrNull is a score, nil when 0 (no score known).
func scoreOrNull(f float64) *float64 {
	if f == 0 {
		return nil
	}
	return &f
}

// signals derives a vuln's Signals.
func signals(v store.Vuln, sg store.Signal) Signals {
	out := Signals{
		Severity: v.Severity.String(),
		CVSS:     scoreOrNull(v.CVSSScore),
		KEV:      sg.KEVAdded != nil,
		KEVAdded: tsPtr(sg.KEVAdded),
		Exploit:  sg.ExploitRef != "",
		RedHat:   sg.RedHatSeverity.String(),
	}
	if !sg.EPSSDate.IsZero() {
		epss := sg.EPSS
		out.EPSS = &epss
	}
	return out
}

// newestFirst orders versions under sc, newest first; the unparsable ones follow, by text descending.
func newestFirst(sc vercmp.Scheme, vs []string) []string {
	sorted, invalid := vercmp.Sort(sc, vs)
	slices.Reverse(sorted)
	slices.Sort(invalid)
	slices.Reverse(invalid)
	return append(sorted, invalid...)
}

// lineOf is v's release line, "" when v does not parse.
func lineOf(sc vercmp.Scheme, v string) string {
	l, err := vercmp.Line(sc, v)
	if err != nil {
		return ""
	}
	return l
}

// support is a line's support state and end of life at now: no cycle → unknown; no end date → supported; the end
// passed → eol; within 90 days → ending; else supported.
func support(c store.Cycle, ok bool, now time.Time) (state string, eol *string) {
	switch {
	case !ok:
		return supportUnknown, nil
	case c.EOL.IsZero():
		return supportSupported, nil
	case !now.Before(c.EOL):
		return supportEOL, tsOrNull(c.EOL)
	case c.EOL.Sub(now) <= endingWithin:
		return supportEnding, tsOrNull(c.EOL)
	default:
		return supportSupported, tsOrNull(c.EOL)
	}
}

// healthy reports whether a source's last success is newer than its last failure (or it never failed).
func healthy(st store.SourceState) bool {
	if st.LastErr == nil {
		return true
	}
	return st.LastOK != nil && st.LastOK.After(*st.LastErr)
}

// monday is the Monday 00:00 UTC of t's ISO week.
func monday(t time.Time) time.Time {
	t = t.UTC()
	d := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	return d.AddDate(0, 0, -((int(d.Weekday()) + 6) % 7))
}

// trendFrom is the first day of the trend at now: the Monday trendWeeks-1 weeks before now's.
func trendFrom(now time.Time) string {
	return monday(now).AddDate(0, 0, -7*(trendWeeks-1)).Format(time.DateOnly)
}

// trend sums the snapshots per ISO week: each product counts with the last day stored for it in that week. Weeks
// before trendFrom(now) and weeks without data are left out; oldest week first.
func trend(snaps []store.Snapshot, now time.Time) []TrendPoint {
	from := trendFrom(now)
	type key struct{ week, product string }
	last := map[key]store.Snapshot{}
	for _, sn := range snaps {
		day, err := time.Parse(time.DateOnly, sn.Day)
		if err != nil || sn.Day < from {
			continue
		}
		k := key{monday(day).Format(time.DateOnly), sn.ProductID}
		if cur, ok := last[k]; !ok || sn.Day > cur.Day {
			last[k] = sn
		}
	}
	weeks := map[string]*TrendPoint{}
	for k, sn := range last {
		p := weeks[k.week]
		if p == nil {
			p = &TrendPoint{Week: k.week}
			weeks[k.week] = p
		}
		p.Now += sn.Now
		p.Soon += sn.Soon
		p.Watch += sn.Watch
	}
	out := make([]TrendPoint, 0, len(weeks))
	for _, p := range weeks {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b TrendPoint) int { return strings.Compare(a.Week, b.Week) })
	return out
}

// sortByUrgency orders fs by patch.Urgency, the latest first seen first among equals.
func (r *reader) sortByUrgency(fs []store.Finding) error {
	rank := make(map[int64]int, len(fs))
	for _, f := range fs {
		action, err := r.action(f)
		if err != nil {
			return err
		}
		rank[f.ID] = patch.Urgency(action, f)
	}
	slices.SortStableFunc(fs, func(x, y store.Finding) int {
		return cmp.Or(cmp.Compare(rank[y.ID], rank[x.ID]), y.FirstSeen.Compare(x.FirstSeen), cmp.Compare(y.ID, x.ID))
	})
	return nil
}

// highest is the most urgent open finding (patch.Urgency), the latest first seen among equals, and its action; nil when
// none is open.
func (r *reader) highest(fs []store.Finding) (*store.Finding, string, error) {
	var (
		best       *store.Finding
		bestAction string
	)
	for i := range fs {
		f := &fs[i]
		if f.ResolvedAt != nil {
			continue
		}
		action, err := r.action(*f)
		if err != nil {
			return nil, "", err
		}
		if best == nil || cmp.Or(cmp.Compare(patch.Urgency(action, *f), patch.Urgency(bestAction, *best)),
			f.FirstSeen.Compare(best.FirstSeen)) > 0 {
			best, bestAction = f, action
		}
	}
	return best, bestAction, nil
}

// rowSummaryRunes bounds a row's summary made from an advisory's details.
const rowSummaryRunes = 200

// rowSummary is v's summary in a row: the source's own as it is when that is a title or there is no other, else title
// (reader.title), else the first sentence of the details on one line, cut at a word; "" when v has none of them.
func rowSummary(v store.Vuln, title string) string {
	text := v.Text()
	if text == v.Summary && (title == "" || !llm.NeedsTitle(v)) {
		return text
	}
	if title != "" {
		return title
	}
	text = firstSentence(strings.Join(strings.Fields(text), " "))
	cut := mcpserver.OneLine(text, rowSummaryRunes)
	if cut == text {
		return text
	}
	if i := strings.LastIndexByte(cut, ' '); i > 0 {
		cut = strings.TrimRight(cut[:i], " ,;:") + "…"
	}
	return cut
}

// firstSentence is s, a single line, up to its first full stop that a capital letter follows: "e.g. foo" and
// "v. 2.1" go on.
func firstSentence(s string) string {
	for i := range len(s) {
		if !strings.ContainsRune(".!?", rune(s[i])) {
			continue
		}
		rest, ok := strings.CutPrefix(s[i+1:], " ")
		if next, _ := utf8.DecodeRuneInString(rest); ok && unicode.IsUpper(next) {
			return s[:i+1]
		}
	}
	return s
}

// vulnInfo is what a FindingRow needs of its vuln.
type vulnInfo struct {
	vuln store.Vuln
	// title is the language model's, for the UI only: MCP answers take the vuln's own summary.
	title   string
	signals Signals
	needs   string
	aliases []string
}

// productFacts is what the product rows need of one product, read once.
type productFacts struct {
	scheme vercmp.Scheme
	// running is the product's versions in use, one per version over all sources, newest first.
	running []store.RunningVersion
	// reported is the set of versions a source other than manual lists, manual the set of those set by hand; a version
	// can be in both.
	reported, manual map[string]bool
	// judged is the set of versions a pass has judged, whatever their source.
	judged map[string]bool
	// stable is the self component's releases that count as "latest": not pre-release, not yanked, parsable;
	// ascending.
	stable []string
	// published is when each release of the self component came out, pre-releases and yanked ones included.
	published map[string]time.Time
	cycles    []store.Cycle
	comps     []store.Component
	// self is the self component's name, "" without one.
	self string
	// fix decides whether a finding of the product can be patched.
	fix patch.Product
	// checks is the self component's release checks by version, read by releaseChecks; a version without one was
	// not checked.
	checks map[string]store.ReleaseCheck
	// pkgs is every component's packages by component name; those of an own image, hundreds, are read by packages.
	pkgs map[string][]store.ComponentPackage
	// scan is an own image's scan state, read by scanState; nil before.
	scan *ScanState
}

// targetCheck is the TargetCheck of version v, nil when v is "" or was not checked.
func targetCheck(counts map[string]store.ReleaseCheckCount, v string) *TargetCheck {
	c, ok := counts[v]
	if v == "" || !ok {
		return nil
	}
	return &TargetCheck{Affected: c.Affected, Unknown: c.Unknown, Complete: c.Complete}
}

// checkScope is scopeSelf when a component is a managed or bundled library (the checks cover the self component
// only), else scopeFull.
func (pf *productFacts) checkScope() string {
	for _, c := range pf.comps {
		if c.Role == store.RoleManaged || c.Role == store.RoleBundled {
			return scopeSelf
		}
	}
	return scopeFull
}

// cycle is the stored cycle of line.
func (pf *productFacts) cycle(line string) (store.Cycle, bool) {
	for _, c := range pf.cycles {
		if c.Line == line {
			return c, true
		}
	}
	return store.Cycle{}, false
}

// latest is the highest stable release, of line when line is not "".
func (pf *productFacts) latest(line string) string {
	for _, v := range slices.Backward(pf.stable) {
		if line == "" || lineOf(pf.scheme, v) == line {
			return v
		}
	}
	return ""
}

// reader reads and caches the rows one request builds from.
type reader struct {
	ctx      context.Context
	st       *store.Store
	now      time.Time
	products []store.Product
	byID     map[string]store.Product
	mutes    map[int64]store.Mute
	vulns    map[string]*vulnInfo
	facts    map[string]*productFacts
	// polled is true when a poller judges the running versions (markPolled).
	polled bool
}

// newReader reads the products and mutes every builder needs.
func newReader(ctx context.Context, st *store.Store, now time.Time) (*reader, error) {
	prods, err := st.Products(ctx)
	if err != nil {
		return nil, err
	}
	mutes, err := st.Mutes(ctx)
	if err != nil {
		return nil, err
	}
	r := &reader{ctx: ctx, st: st, now: now, products: prods, byID: map[string]store.Product{}, mutes: mutes,
		vulns: map[string]*vulnInfo{}, facts: map[string]*productFacts{}}
	r.polled, _ = ctx.Value(polledKey{}).(bool)
	for _, p := range prods {
		r.byID[p.ID] = p
	}
	return r, nil
}

// vuln reads a vuln's summary, signals, needs and aliases, once per request.
func (r *reader) vuln(id string) (*vulnInfo, error) {
	if vi, ok := r.vulns[id]; ok {
		return vi, nil
	}
	v, ok, err := r.st.Vuln(r.ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		v = store.Vuln{ID: id}
	}
	sg, err := r.st.Signal(r.ctx, v.ID)
	if err != nil {
		return nil, err
	}
	needs, _, err := r.st.LLMOutput(r.ctx, v.ID, "needs")
	if err != nil {
		return nil, err
	}
	aliases, err := r.st.Aliases(r.ctx, v.ID)
	if err != nil {
		return nil, err
	}
	title, err := r.title(v)
	if err != nil {
		return nil, err
	}
	vi := &vulnInfo{vuln: v, title: title, signals: signals(v, sg), needs: needs.Output, aliases: aliases}
	r.vulns[id] = vi
	return vi, nil
}

// title is the language model's title of a vuln whose sources give a text but no summary that is a title
// (llm.TitleText); "" when its summary is one, it has no text at all or no title of its present text: a title is rewritten only while a finding is open, and a merge can bring one
// written for the other vuln's text.
func (r *reader) title(v store.Vuln) (string, error) {
	if !llm.NeedsTitle(v) {
		return "", nil
	}
	o, ok, err := r.st.LLMOutput(r.ctx, v.ID, llm.KindTitle)
	if err != nil || !ok || !llm.TitleHolds(o, v) {
		return "", err
	}
	return o.Output, nil
}

// watchedPackages is the set of every package a component of the current watchlist is known by.
func (r *reader) watchedPackages() (map[source.PackageRef]bool, error) {
	out := map[source.PackageRef]bool{}
	for _, p := range r.products {
		pf, err := r.packages(p)
		if err != nil {
			return nil, err
		}
		for _, pkgs := range pf.pkgs {
			for _, pk := range pkgs {
				out[source.PackageRef{Ecosystem: pk.Ecosystem, Name: pk.Name}] = true
			}
		}
	}
	return out, nil
}

// action is f's action: its level, "nofix" for a now or soon finding with nothing to install.
func (r *reader) action(f store.Finding) (string, error) {
	p, ok := r.byID[f.ProductID]
	if !ok {
		return f.Level, nil
	}
	pf, err := r.productFacts(p)
	if err != nil {
		return "", err
	}
	return pf.action(f), nil
}

// action is reader.action for a finding of pf's product.
func (pf *productFacts) action(f store.Finding) string {
	return patch.Action(f.Level, pf.fix.Patchable(f))
}

// noFix is why f has no stable fix, with the release still without an image or the upstream programs it waits for; all
// "" when it can be patched or its product is gone.
func (r *reader) noFix(f store.Finding) (reason, release, upstream string, err error) {
	p, ok := r.byID[f.ProductID]
	if !ok {
		return "", "", "", nil
	}
	pf, err := r.productFacts(p)
	if err != nil {
		return "", "", "", err
	}
	if pf.fix.Patchable(f) {
		return "", "", "", nil
	}
	switch reason = pf.fix.Reason(f); reason {
	case patch.ReasonNoImage:
		release = pf.fix.NoImageRelease(f)
	case patch.ReasonUpstream:
		upstream = f.Upstream
	}
	return reason, release, upstream, nil
}

// findingRow builds a FindingRow.
func (r *reader) findingRow(f store.Finding) (FindingRow, error) {
	vi, err := r.vuln(f.VulnID)
	if err != nil {
		return FindingRow{}, err
	}
	action, err := r.action(f)
	if err != nil {
		return FindingRow{}, err
	}
	reason, noFixRelease, upstream, err := r.noFix(f)
	if err != nil {
		return FindingRow{}, err
	}
	fixRelease := ""
	if p, ok := r.byID[f.ProductID]; ok {
		pf, err := r.productFacts(p)
		if err != nil {
			return FindingRow{}, err
		}
		fixRelease = pf.fix.Release(f)
	}
	pkg, _, err := r.firstPackage(f.ProductID, f.Component)
	if err != nil {
		return FindingRow{}, err
	}
	_, muted := r.mutes[f.ID]
	return FindingRow{
		ID: f.ID, VulnID: f.VulnID, Summary: rowSummary(vi.vuln, vi.title), ProductID: f.ProductID,
		ProductName: r.byID[f.ProductID].Name, Component: f.Component, Ecosystem: pkg.Ecosystem, Package: pkg.Name,
		Version: f.Version, Running: f.Running,
		Verdict: f.Verdict, FixedIn: f.FixedIn, CleanIn: f.CleanIn, FixKnown: f.FixKnown, Level: f.Level,
		Action: action, FixRelease: fixRelease, Deploy: f.Deploy, NoFixReason: reason, NoFixRelease: noFixRelease,
		Upstream: upstream, Triggers: list(f.Triggers), Signals: vi.signals, Needs: vi.needs, FirstSeen: ts(f.FirstSeen),
		ResolvedAt: tsPtr(f.ResolvedAt), Muted: muted,
	}, nil
}

// findingRows builds a FindingRow of each finding.
func (r *reader) findingRows(fs []store.Finding) ([]FindingRow, error) {
	out := make([]FindingRow, 0, len(fs))
	for _, f := range fs {
		row, err := r.findingRow(f)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

// matches reports whether q (lower-case) is in the finding's vuln id, an alias, the row's summary, the source's own
// summary (a title may stand in the row for it), the product name or the component.
func (r *reader) matches(f store.Finding, q string) (bool, error) {
	vi, err := r.vuln(f.VulnID)
	if err != nil {
		return false, err
	}
	in := func(s string) bool { return strings.Contains(strings.ToLower(s), q) }
	if in(f.VulnID) || in(rowSummary(vi.vuln, vi.title)) || in(vi.vuln.Summary) || in(r.byID[f.ProductID].Name) ||
		in(f.Component) {
		return true, nil
	}
	return slices.ContainsFunc(vi.aliases, in), nil
}

// productFacts reads a product's running versions, self releases, cycles and components, once per request.
func (r *reader) productFacts(p store.Product) (*productFacts, error) {
	if pf, ok := r.facts[p.ID]; ok {
		return pf, nil
	}
	pf := &productFacts{scheme: patch.Scheme(p.Kind), published: map[string]time.Time{}}
	pf.fix = patch.ForProduct(p)
	var err error
	if pf.comps, err = r.st.Components(r.ctx, p.ID); err != nil {
		return nil, err
	}
	if pf.cycles, err = r.st.Cycles(r.ctx, p.ID); err != nil {
		return nil, err
	}
	running, err := r.st.Running(r.ctx, p.ID)
	if err != nil {
		return nil, err
	}
	pf.reported, pf.manual, pf.judged = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, rv := range running {
		if rv.Source == store.SourceManual {
			pf.manual[rv.Version] = true
		} else {
			pf.reported[rv.Version] = true
		}
		if rv.JudgedAt != nil {
			pf.judged[rv.Version] = true
		}
	}
	byVersion := map[string]*store.RunningVersion{}
	var versions []string
	for _, rv := range running {
		// Only hosts an agent reports count: a manual version is in use by its row, not by a host, so rows that are
		// not an agent's carry no host count.
		if rv.Source != store.SourceAgent {
			rv.Hosts = 0
		}
		if cur, ok := byVersion[rv.Version]; ok {
			cur.Hosts += rv.Hosts
			if rv.Since.Before(cur.Since) {
				cur.Since = rv.Since
			}
			continue
		}
		byVersion[rv.Version] = &rv
		versions = append(versions, rv.Version)
	}
	for _, v := range newestFirst(pf.scheme, versions) {
		pf.running = append(pf.running, *byVersion[v])
	}
	for _, c := range pf.comps {
		if c.Role != store.RoleSelf {
			continue
		}
		rels, err := r.st.Releases(r.ctx, p.ID, c.Name)
		if err != nil {
			return nil, err
		}
		for _, rel := range rels {
			pf.published[rel.Version] = rel.Published
		}
		pf.fix = patch.New(pf.scheme, c.Name, rels)
		pf.stable = pf.fix.Stable
		pf.self = c.Name
		break
	}
	if !pf.fix.Bundled { // an own image's hundreds of packages decide nothing here
		if pf.pkgs, err = r.st.ProductPackages(r.ctx, p.ID); err != nil {
			return nil, err
		}
		pf.fix.Libs = patch.LibSchemes(pf.pkgs)
	}
	r.facts[p.ID] = pf
	return pf, nil
}

// packages reads the packages of every component of p into pf.pkgs, once per request.
func (r *reader) packages(p store.Product) (*productFacts, error) {
	pf, err := r.productFacts(p)
	if err != nil || pf.pkgs != nil {
		return pf, err
	}
	pf.pkgs, err = r.st.ProductPackages(r.ctx, p.ID)
	return pf, err
}

// firstPackage is the first package of a product's component; ok is false when the product or the component is
// unknown or the component has no package.
func (r *reader) firstPackage(productID, component string) (store.ComponentPackage, bool, error) {
	p, ok := r.byID[productID]
	if !ok {
		return store.ComponentPackage{}, false, nil
	}
	pf, err := r.packages(p)
	if err != nil {
		return store.ComponentPackage{}, false, err
	}
	if pk := pf.pkgs[component]; len(pk) > 0 {
		return pk[0], true, nil
	}
	return store.ComponentPackage{}, false, nil
}

// scanState is an own image's ScanState, nil for a watchlist product; read once per request.
func (r *reader) scanState(p store.Product) (*ScanState, error) {
	if p.Origin != store.OriginImage {
		return nil, nil
	}
	pf, err := r.productFacts(p)
	if err != nil || pf.scan != nil {
		return pf.scan, err
	}
	scans, err := r.st.ImageScans(r.ctx, p.ID)
	if err != nil {
		return nil, err
	}
	pf.scan = scanState(scans)
	return pf.scan, nil
}

// releaseChecks reads the self component's release checks of p into pf.checks, once per request.
func (r *reader) releaseChecks(p store.Product, pf *productFacts) (map[string]store.ReleaseCheck, error) {
	if pf.checks != nil {
		return pf.checks, nil
	}
	checks, err := r.st.ReleaseChecks(r.ctx, p.ID)
	if err != nil {
		return nil, err
	}
	pf.checks = map[string]store.ReleaseCheck{}
	for _, ch := range checks {
		if ch.Component == pf.self {
			pf.checks[ch.Version] = ch
		}
	}
	return pf.checks, nil
}

// productRow builds a ProductRow from the product's open findings.
func (r *reader) productRow(p store.Product, open []store.Finding) (ProductRow, error) {
	pf, err := r.productFacts(p)
	if err != nil {
		return ProductRow{}, err
	}
	latest := pf.latest("")
	// inLines holds each running version's newest release of its line, "" when none is an upgrade.
	inLines := make([]string, len(pf.running))
	for i, rv := range pf.running {
		inLine := ""
		if line := lineOf(pf.scheme, rv.Version); line != "" {
			inLine = pf.latest(line)
		}
		// The line's newest release is no upgrade when the running version (one the release list may not even hold)
		// is already past it.
		if inLine != "" {
			if n, err := vercmp.Compare(pf.scheme, inLine, rv.Version); err == nil && n < 0 {
				inLine = ""
			}
		}
		inLines[i] = inLine
	}
	counts, err := r.st.ReleaseCheckCounts(r.ctx, p.ID, pf.self, append([]string{latest}, inLines...))
	if err != nil {
		return ProductRow{}, err
	}
	row := ProductRow{ID: p.ID, Name: p.Name, Kind: p.Kind, Icon: p.Icon, Note: p.Note, Running: []RunningRow{},
		Latest: latest, LatestAt: tsOrNull(pf.published[latest]), Level: levelClear, Baselined: p.BaselineAt != nil,
		LatestCheck: targetCheck(counts, latest), CheckScope: pf.checkScope(), Origin: p.Origin, Repo: p.Repo,
		Image: p.Image}
	if row.Scan, err = r.scanState(p); err != nil {
		return ProductRow{}, err
	}
	for i, rv := range pf.running {
		line := lineOf(pf.scheme, rv.Version)
		c, ok := pf.cycle(line)
		if line == "" {
			ok = false
		}
		state, eol := support(c, ok, r.now)
		inLine := inLines[i]
		// behind compares with the newest release overall.
		behind := false
		if latest != "" {
			n, err := vercmp.Compare(pf.scheme, rv.Version, latest)
			behind = err == nil && n < 0
		}
		up, err := r.upgrade(p, pf, rv.Version, open)
		if err != nil {
			return ProductRow{}, err
		}
		row.Running = append(row.Running, RunningRow{Version: rv.Version, Line: line, Hosts: rv.Hosts,
			Since: ts(rv.Since), Support: state, EOL: eol, LatestInLine: inLine, Latest: latest, Behind: behind,
			LatestInLineCheck: targetCheck(counts, inLine), LatestCheck: targetCheck(counts, latest),
			Reported: pf.reported[rv.Version], Manual: pf.manual[rv.Version],
			Pending: r.polled && !pf.judged[rv.Version], Upgrade: up})
	}
	for _, f := range open {
		if f.ResolvedAt == nil {
			row.Counts.add(pf.action(f))
		}
	}
	if row.Newest, err = r.newest(open); err != nil {
		return ProductRow{}, err
	}
	if row.Newest != nil {
		row.Level = row.Newest.Level
	}
	var due, shield []store.Finding
	for _, f := range open {
		if _, muted := r.mutes[f.ID]; muted {
			continue
		}
		if pf.fix.Shield(f) {
			shield = append(shield, f)
		} else {
			due = append(due, f)
		}
	}
	if row.Due, err = r.newest(due); err != nil {
		return ProductRow{}, err
	}
	row.Shield, err = r.newest(shield)
	return row, err
}

// newest is the most urgent of the open findings, the newest of these; nil when none is open.
func (r *reader) newest(open []store.Finding) (*NewestFinding, error) {
	top, action, err := r.highest(open)
	if err != nil || top == nil {
		return nil, err
	}
	vi, err := r.vuln(top.VulnID)
	if err != nil {
		return nil, err
	}
	reason, release, upstream, err := r.noFix(*top)
	if err != nil {
		return nil, err
	}
	component := ""
	if r.byID[top.ProductID].Kind == store.KindImage {
		component = top.Component
	}
	return &NewestFinding{VulnID: top.VulnID, Summary: rowSummary(vi.vuln, vi.title), Level: action, Verdict: top.Verdict,
		FirstSeen: ts(top.FirstSeen), Triggers: list(top.Triggers), FixedIn: top.FixedIn, NoFixReason: reason,
		NoFixRelease: release, Upstream: upstream, Component: component}, nil
}

// componentRows builds the product's components, the self component first, then by name.
func (r *reader) componentRows(p store.Product, open []store.Finding) ([]ComponentRow, error) {
	pf, err := r.packages(p)
	if err != nil {
		return nil, err
	}
	cvs, err := r.st.ComponentVersions(r.ctx, p.ID)
	if err != nil {
		return nil, err
	}
	versions := map[string][]ComponentVersionRow{}
	for _, cv := range cvs {
		versions[cv.Component] = append(versions[cv.Component],
			ComponentVersionRow{Running: cv.Running, Version: cv.Version})
	}
	counts := map[string]*Counts{}
	for _, f := range open {
		c := counts[f.Component]
		if c == nil {
			c = &Counts{}
			counts[f.Component] = c
		}
		c.add(pf.action(f))
	}
	comps := slices.Clone(pf.comps)
	slices.SortStableFunc(comps, func(a, b store.Component) int {
		return cmp.Compare(boolRank(a.Role != store.RoleSelf), boolRank(b.Role != store.RoleSelf))
	})
	out := make([]ComponentRow, 0, len(comps))
	for _, c := range comps {
		row := ComponentRow{Name: c.Name, Role: c.Role, Packages: []string{},
			Versions: list(versions[c.Name])}
		for i, pk := range pf.pkgs[c.Name] {
			if i == 0 {
				row.Ecosystem = pk.Ecosystem
			}
			row.Packages = append(row.Packages, pk.Name)
		}
		if n := counts[c.Name]; n != nil {
			row.Counts = *n
		}
		if len(row.Versions) == 0 && c.Role == store.RoleSelf {
			for _, rv := range pf.running {
				row.Versions = append(row.Versions, ComponentVersionRow{Running: rv.Version, Version: rv.Version})
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// boolRank is 1 for true, 0 for false.
func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// lineRows builds one row per release line that has a cycle or a running version, newest line first.
func (r *reader) lineRows(p store.Product) ([]LineRow, error) {
	pf, err := r.productFacts(p)
	if err != nil {
		return nil, err
	}
	inUse := map[string]bool{}
	var lines []string
	for _, rv := range pf.running {
		if l := lineOf(pf.scheme, rv.Version); l != "" && !inUse[l] {
			inUse[l] = true
			lines = append(lines, l)
		}
	}
	for _, c := range pf.cycles {
		if !slices.Contains(lines, c.Line) {
			lines = append(lines, c.Line)
		}
	}
	out := make([]LineRow, 0, len(lines))
	for _, l := range newestFirst(pf.scheme, lines) {
		c, ok := pf.cycle(l)
		state, eol := support(c, ok, r.now)
		latest := pf.latest(l)
		if latest == "" {
			latest = c.Latest
		}
		out = append(out, LineRow{Line: l, Latest: latest, EOL: eol, Support: state, LTS: c.LTS, Running: inUse[l]})
	}
	return out, nil
}

// versionRows builds one row per checked version of the self component and one unchecked row per running version
// without a check, newest first, the unparsable ones last, and the vulns those rows list, by id, so a vuln that
// many versions share is sent once. A vuln id that no longer names a vuln of its own (it was merged into another)
// is left out of both.
func (r *reader) versionRows(p store.Product) ([]VersionRow, map[string]VulnRef, error) {
	pf, err := r.productFacts(p)
	if err != nil {
		return nil, nil, err
	}
	checks, err := r.releaseChecks(p, pf)
	if err != nil {
		return nil, nil, err
	}
	hosts := map[string]int{}
	versions := make([]string, 0, len(checks)+len(pf.running))
	for v := range checks {
		versions = append(versions, v)
	}
	for _, rv := range pf.running {
		hosts[rv.Version] = rv.Hosts
		if _, ok := checks[rv.Version]; !ok {
			versions = append(versions, rv.Version)
		}
	}
	var ids []string
	for _, c := range checks {
		ids = append(ids, c.Affected...)
		ids = append(ids, c.Unknown...)
	}
	slices.Sort(ids)
	vulns, err := r.st.VulnsByID(r.ctx, slices.Compact(ids))
	if err != nil {
		return nil, nil, err
	}
	refs := make(map[string]VulnRef, len(vulns))
	for id, v := range vulns {
		title, err := r.title(v)
		if err != nil {
			return nil, nil, err
		}
		refs[id] = VulnRef{ID: id, Summary: rowSummary(v, title), Severity: v.Severity.String()}
	}
	known := func(ids []string) []string {
		out := []string{}
		for _, id := range ids {
			if _, ok := refs[id]; ok {
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return out
	}
	latest := pf.latest("")
	out := make([]VersionRow, 0, len(versions))
	for _, v := range newestFirst(pf.scheme, versions) {
		line := lineOf(pf.scheme, v)
		_, running := hosts[v]
		c, checked := checks[v]
		row := VersionRow{Version: v, Line: line, Running: running, Hosts: hosts[v], Latest: v == latest,
			LatestInLine: line != "" && v == pf.latest(line), Checked: checked, Complete: c.Complete,
			Published: tsOrNull(pf.published[v]), Affected: known(c.Affected), Unknown: known(c.Unknown)}
		out = append(out, row)
	}
	return out, refs, nil
}

// trend reads the snapshots of one product, or of all with productID "", as a trend.
func (r *reader) trend(productID string) ([]TrendPoint, error) {
	snaps, err := r.st.Snapshots(r.ctx, productID, trendFrom(r.now))
	if err != nil {
		return nil, err
	}
	return trend(snaps, r.now), nil
}

// sourceRows builds every source's row.
func sourceRows(states []store.SourceState) []SourceRow {
	out := make([]SourceRow, 0, len(states))
	for _, st := range states {
		out = append(out, SourceRow{Source: st.Source, LastOK: tsPtr(st.LastOK), LastErr: tsPtr(st.LastErr),
			Error: st.ErrText, Healthy: healthy(st)})
	}
	return out
}

// activityRows builds the activity feed rows.
func activityRows(as []store.Activity) []ActivityRow {
	out := make([]ActivityRow, 0, len(as))
	for _, a := range as {
		out = append(out, ActivityRow{At: ts(a.At), Kind: a.Kind, ProductID: a.ProductID, VulnID: a.VulnID,
			Text: a.Text})
	}
	return out
}

// recordRow builds a RecordRow; its affected list keeps only the packages in watched (a component package of the
// current watchlist): a source can name packages nothing here runs (the OpenJDK adapter emits every JDK major).
func recordRow(rec store.SourceRecord, watched map[source.PackageRef]bool) RecordRow {
	row := RecordRow{Source: rec.Source, SourceID: rec.SourceID, URL: rec.URL, Severity: rec.Severity.String(),
		CVSS: scoreOrNull(rec.CVSSScore), Vector: rec.CVSSVector, Published: tsOrNull(rec.Published),
		Modified: tsOrNull(rec.Modified), Withdrawn: rec.Withdrawn, Affected: []AffectedRow{}}
	for _, af := range rec.Affected {
		if !watched[af.Package] {
			continue
		}
		a := AffectedRow{Ecosystem: af.Package.Ecosystem, Package: af.Package.Name, Ranges: []RangeRow{},
			Versions: list(af.Versions)}
		for _, rg := range af.Ranges {
			a.Ranges = append(a.Ranges, RangeRow{Introduced: rg.Introduced, Fixed: rg.Fixed,
				LastAffected: rg.LastAffected})
		}
		row.Affected = append(row.Affected, a)
	}
	return row
}

// textRow is an LLM output as a TextRow, nil when there is none.
func textRow(o store.LLMOutput, ok bool) *TextRow {
	if !ok {
		return nil
	}
	return &TextRow{Text: o.Output, Model: o.Model, At: ts(o.CreatedAt)}
}

// Timeline event kinds.
const (
	eventPublished = "published"
	eventSource    = "source"
	eventKEV       = "kev"
	eventFound     = "found"
	eventResolved  = "resolved"
	eventAlert     = "alert"
	eventMuted     = "muted"
)

// findingEvents are what happened to one finding: found, resolved, each sent alert, the mute.
type findingEvents struct {
	finding store.Finding
	product string
	alerts  []store.Alert
	mute    *store.Mute
}

// timeline is a vuln's history, oldest first: published, each record first seen at its source (the earlier of its
// modified and fetched times), KEV added, each finding's first seen and resolved, each sent alert and each mute.
// A covered alert row (stored as sent, never pushed) is no event, nor is a text-only record, which Radar fetched
// itself and fetches again.
func timeline(v store.Vuln, recs []store.SourceRecord, sg store.Signal, fes []findingEvents) []TimelineRow {
	var out []TimelineRow
	add := func(at time.Time, kind, text string) {
		if !at.IsZero() {
			out = append(out, TimelineRow{At: ts(at), Kind: kind, Text: text})
		}
	}
	add(v.Published, eventPublished, "Published")
	for _, rec := range recs {
		if rec.TextOnly {
			continue
		}
		at := rec.FetchedAt
		if !rec.Modified.IsZero() && rec.Modified.Before(at) {
			at = rec.Modified
		}
		add(at, eventSource, "First seen at "+rec.Source)
	}
	if sg.KEVAdded != nil {
		add(*sg.KEVAdded, eventKEV, "Added to CISA KEV")
	}
	for _, fe := range fes {
		f := fe.finding
		where := fmt.Sprintf("%s %s", fe.product, f.Running)
		if f.Component != "" && f.Component != f.ProductID {
			where += " (" + f.Component + " " + f.Version + ")"
		}
		add(f.FirstSeen, eventFound, "Found in "+where)
		if f.ResolvedAt != nil {
			add(*f.ResolvedAt, eventResolved, "Resolved in "+where)
		}
		for _, a := range fe.alerts {
			if a.SentAt != nil && !a.Covered {
				add(*a.SentAt, eventAlert, "Alert sent: "+a.Title)
			}
		}
		if fe.mute != nil {
			text := "Muted in " + where
			if fe.mute.Note != "" {
				text += ": " + fe.mute.Note
			}
			add(fe.mute.MutedAt, eventMuted, text)
		}
	}
	slices.SortStableFunc(out, func(a, b TimelineRow) int { return strings.Compare(a.At, b.At) })
	return list(out)
}

// vulnLevel is a vuln's level and triggers: the action and triggers of its most urgent open finding, clear when
// none is open.
func (r *reader) vulnLevel(fs []store.Finding) (string, []string, error) {
	top, action, err := r.highest(fs)
	if err != nil || top == nil {
		return levelClear, []string{}, err
	}
	return action, list(top.Triggers), nil
}
