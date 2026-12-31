package alert

import (
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/trick77/toolkit/notify"

	"github.com/trick77/radar/internal/level"
	"github.com/trick77/radar/internal/patch"
	"github.com/trick77/radar/internal/store"
)

// maxText caps a message's title and body together, in characters: Pushover takes 1024, the rest is headroom.
const maxText = 1000

// Caps for untrusted pieces of a message, in characters.
const (
	maxID      = 64
	maxVersion = 64
	maxLine    = 160
)

// titleSep separates a title's parts: a middot with an en space on each side.
const titleSep = " · "

// strength orders the triggers, strongest first.
var strength = []string{level.TriggerCompromised, level.TriggerKEV, level.TriggerExploit, level.TriggerCritical,
	level.TriggerEPSS, level.TriggerHigh}

// triggerRank is a trigger's place in strength; an unknown trigger sorts last.
func triggerRank(t string) int {
	for i, s := range strength {
		if s == t {
			return i
		}
	}
	return len(strength)
}

// reason words a trigger for a person.
func reason(trigger string, sg store.Signal) string {
	switch trigger {
	case level.TriggerKEV:
		return "exploited in the wild (CISA KEV)"
	case level.TriggerExploit:
		return "public exploit available"
	case level.TriggerCritical:
		return "critical severity"
	case level.TriggerEPSS:
		return "EPSS " + strconv.Itoa(int(math.Round(sg.EPSS*100))) + "%"
	case level.TriggerHigh:
		return "high severity"
	case level.TriggerCompromised:
		return "release reported as compromised"
	}
	return notify.Plain(trigger, maxID)
}

// reasons words triggers, joined by commas.
func reasons(triggers []string, sg store.Signal) string {
	out := make([]string, 0, len(triggers))
	for _, t := range triggers {
		out = append(out, reason(t, sg))
	}
	return strings.Join(out, ", ")
}

// runes counts the characters of s.
func runes(s string) int { return utf8.RuneCountInString(s) }

// clip shortens trusted text to max characters, ending in "…" when it was cut.
func clip(s string, max int) string {
	if max < 1 {
		return ""
	}
	if runes(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

// findingInput is what a finding's push is made of.
type findingInput struct {
	finding store.Finding
	product store.Product
	vuln    store.Vuln
	signal  store.Signal
	// escalated lists the new triggers of a finding pushed before (or unmuted); nil on a first push.
	escalated []string
	// noFix is true when there is nothing to install yet.
	noFix bool
	// shield is patch's Shield: exploited and noFix, so the push asks to take the product offline or shield it.
	shield bool
	// reason is patch's Reason of a noFix finding: why no stable release carries the fix.
	reason string
	// upgradeTo is the stable release that fixes the finding when it is another one than its fixed version (a
	// pre-release, or a fix on an older line); "" otherwise.
	upgradeTo string
	// released is the version that now fixes a finding told before without a fix; "" otherwise.
	released string
	// ofComponent is true when released is a version of the finding's component, not a release of the product.
	ofComponent bool
	// fixLost is true for a finding told with a fix that is gone.
	fixLost bool
}

// fixLostLine opens the push of a finding whose fix is gone.
const fixLostLine = "Its fix is no longer available"

// bundled reports whether a finding of prod is in a package bundled in an own image. Radar does not know whether the
// image uses it, so what would ask to take the product offline asks to check that instead. The components of any
// other product are named in the watchlist: their use is known.
func bundled(prod store.Product) bool { return prod.Kind == store.KindImage }

// checkUse is what a push asks for when a finding to shield is in a component.
func checkUse(product, component string) string {
	return "Check whether " + product + " uses " + notify.Plain(component, maxID)
}

// titlePrefix is how a push of the finding opens its title.
func (in findingInput) titlePrefix() string {
	switch {
	case in.shield && bundled(in.product):
		return "No fix, check use: "
	case in.shield:
		return "Take offline or shield: "
	case in.noFix:
		return "No fix yet: "
	case in.finding.Level == store.LevelNow:
		return "Patch now: "
	default:
		return "Patch soon: "
	}
}

// links is where a message points to: empty strings leave a link out.
type links struct{ details, mute string }

// findingLinks are the links of a finding's push; none without a public URL.
func findingLinks(publicURL string, secret []byte, f store.Finding) links {
	if publicURL == "" {
		return links{}
	}
	return links{
		details: publicURL + "/v/" + url.PathEscape(f.VulnID),
		mute:    publicURL + "/m/" + Token(secret, f.ID),
	}
}

// findingMessage is the title and body of a finding's push: at most maxText characters together; the summary is
// clipped first, then the title, never a link.
func findingMessage(in findingInput, l links) (title, body string) {
	f := in.finding
	title = in.titlePrefix() + in.product.Name + " " + f.Running + titleSep + notify.Plain(f.VulnID, maxID)

	var rest []string
	rest = append(rest, "Why: "+reasons(f.Triggers, in.signal))
	affected := "Affected: " + f.Component + " " + notify.Plain(f.Version, maxVersion)
	if f.Version != f.Running {
		affected += " (running " + f.Running + ")"
	}
	rest = append(rest, affected)
	if in.shield && bundled(in.product) {
		rest = append(rest, checkUse(in.product.Name, f.Component))
	}
	switch {
	case f.Deploy != "":
		rest = append(rest, "Fix: "+deployFix(in))
	case f.FixedIn == "":
		rest = append(rest, "No fixed version known yet")
	case in.noFix && in.reason == patch.ReasonOlderLine:
		rest = append(rest, "No newer stable release carries the fix (fixed in "+notify.Plain(f.FixedIn, maxVersion)+
			" on an older line)")
	case in.noFix && in.reason == patch.ReasonUpstream:
		rest = append(rest, "Fixed in "+notify.Plain(f.FixedIn, maxVersion)+", waits for upstream's next build of "+
			notify.Plain(f.Upstream, maxID))
	case in.noFix && in.reason == patch.ReasonPrerelease:
		rest = append(rest, "No stable release with the fix yet (fixed in "+notify.Plain(f.FixedIn, maxVersion)+")")
	case in.noFix:
		rest = append(rest, "No release with the fix known yet (fixed in "+notify.Plain(f.FixedIn, maxVersion)+")")
	case in.upgradeTo != "" && in.upgradeTo != f.FixedIn:
		rest = append(rest, "Fix: upgrade to "+notify.Plain(in.upgradeTo, maxVersion)+" or later")
	case in.ofComponent:
		rest = append(rest, fixLine(f, notify.Plain(f.Component, maxID)+" "))
	default:
		rest = append(rest, fixLine(f, ""))
	}
	if f.Verdict == store.VerdictUnknown {
		rest = append(rest, "Affectedness could not be verified")
	}
	if l.details != "" {
		rest = append(rest, "Details: "+l.details)
	}
	if l.mute != "" {
		rest = append(rest, "Mute: "+l.mute)
	}
	var head []string
	switch {
	case in.fixLost:
		head = append(head, fixLostLine)
	case in.released == "":
	case in.ofComponent:
		head = append(head, "Fix released: "+notify.Plain(f.Component, maxID)+" "+notify.Plain(in.released, maxVersion))
	default:
		head = append(head, "Stable fix released: "+notify.Plain(in.released, maxVersion))
	}
	if len(in.escalated) > 0 {
		head = append(head, "Escalated: "+reasons(in.escalated, in.signal))
	}

	summary := in.vuln.Text()
	fixed := runes(title) + runes(strings.Join(append(head, rest...), "\n"))
	// The summary takes what is left, its line break included.
	if budget := maxText - fixed - 1; strings.TrimSpace(summary) != "" && budget > 0 {
		head = append(head, notify.Plain(summary, budget))
	}
	body = strings.Join(append(head, rest...), "\n")
	if over := runes(title) + runes(body) - maxText; over > 0 {
		title = clip(title, runes(title)-over)
	}
	return title, body
}

// deployFix is what is left to do when the own image's newest release no longer has the finding.
func deployFix(in findingInput) string {
	return "deploy " + in.product.Name + " " + notify.Plain(in.finding.Deploy, maxVersion)
}

// fixLine is the fix line of a finding with a fixed version: a warning when the fix has known vulnerabilities of
// its own, pointing to the checked clean version when one was found. what is the component to upgrade with a trailing
// space, "" to leave it out.
func fixLine(f store.Finding, what string) string {
	fixed := notify.Plain(f.FixedIn, maxVersion)
	if f.FixKnown == nil || *f.FixKnown <= 0 {
		return "Fix: upgrade " + what + "to " + fixed + " or later"
	}
	n, noun := strconv.Itoa(*f.FixKnown), "vulnerabilities"
	if *f.FixKnown == 1 {
		noun = "vulnerability"
	}
	if f.CleanIn != "" && f.CleanIn != f.FixedIn {
		clean := notify.Plain(f.CleanIn, maxVersion)
		return "Fix: upgrade " + what + "to " + clean + " (" + fixed + " fixes this but has " + n + " known " + noun + "; " +
			clean + " has none known)"
	}
	return "Fix: upgrade " + what + "to " + fixed + " or later (it has " + n + " other known " + noun + ")"
}

// levelCounts counts open findings per action.
type levelCounts struct{ now, soon, noFix, watch int }

func (c *levelCounts) add(action string) {
	switch action {
	case store.LevelNow:
		c.now++
	case store.LevelSoon:
		c.soon++
	case patch.ActionNoFix:
		c.noFix++
	default:
		c.watch++
	}
}

// String lists the counts; "no fix yet" only when there are such findings.
func (c levelCounts) String() string {
	if c.noFix > 0 {
		return fmt.Sprintf("%d now, %d soon, %d no fix yet, %d watch", c.now, c.soon, c.noFix, c.watch)
	}
	return fmt.Sprintf("%d now, %d soon, %d watch", c.now, c.soon, c.watch)
}

// fitLines joins lines as a body that keeps title and body within maxText: lines that do not fit are dropped from
// the end and counted in a last "…and n more" line.
func fitLines(title string, lines []string) string {
	budget := maxText - runes(title)
	if all := strings.Join(lines, "\n"); runes(all) <= budget {
		return all
	}
	for n := len(lines) - 1; n > 0; n-- {
		s := strings.Join(lines[:n], "\n") + "\n" + fmt.Sprintf("…and %d more", len(lines)-n)
		if runes(s) <= budget {
			return s
		}
	}
	return clip(fmt.Sprintf("…and %d more", len(lines)), budget)
}

// listedFinding is a finding as a summary lists it.
type listedFinding struct {
	finding store.Finding
	summary string
	// shield is patch's Shield: listed as one to take offline or shield, not as one to patch.
	shield bool
}

// maxListed is how many findings a summary lists under each heading.
const maxListed = 5

// baselineMessage is a product's summary after its first ingest: the open findings per level, notes (an own image's
// incomplete scan parts) and the first listed ones.
func baselineMessage(prod store.Product, counts levelCounts, listed []listedFinding,
	notes []string) (title, body string) {
	return summaryMessage(prod, "Radar watches "+prod.Name, counts, listed, notes)
}

// componentMessage is the summary of a component added to a watched product, after its first complete scan.
func componentMessage(prod store.Product, component string, counts levelCounts,
	listed []listedFinding) (title, body string) {
	return summaryMessage(prod, "Radar watches "+notify.Plain(component, maxID)+" on "+prod.Name, counts, listed, nil)
}

// summaryMessage is a summary titled title: the open findings per level, notes right below, the first findings to
// shield (of an own image, prod: to check the use of) and the first to patch now. What does not fit is dropped from the end, one finding at a time.
func summaryMessage(prod store.Product, title string, counts levelCounts, listed []listedFinding,
	notes []string) (string, string) {
	top := []string{"Open findings: " + counts.String()}
	if counts == (levelCounts{}) {
		top = []string{"No open findings."}
	}
	top = append(top, notes...)
	var now, shield []listedFinding
	for _, lf := range listed {
		if lf.shield {
			shield = append(shield, lf)
		} else {
			now = append(now, lf)
		}
	}
	heading, what := "No fix yet, take offline or shield:", "to shield"
	if bundled(prod) {
		heading, what = "No fix yet, check whether it is used:", "to check"
	}
	budget := maxText - runes(title)
	nShield, nNow := min(len(shield), maxListed), min(len(now), maxListed)
	for {
		body := strings.Join(slices.Concat(top, listLines(heading, what, shield, nShield),
			listLines("Patch now:", "to patch now", now, nNow)), "\n")
		switch {
		case runes(body) <= budget:
			return title, body
		case nNow > 0:
			nNow--
		case nShield > 0:
			nShield--
		default:
			return title, clip(body, budget)
		}
	}
}

// listLines is heading and the first n of fs, one line each, and how many more there are. With n 0 the heading goes
// too and one line counts them all as what; nil when fs is empty.
func listLines(heading, what string, fs []listedFinding, n int) []string {
	if len(fs) == 0 {
		return nil
	}
	if n == 0 {
		return []string{fmt.Sprintf("…and %d %s", len(fs), what)}
	}
	lines := []string{heading}
	for _, lf := range fs[:n] {
		lines = append(lines, listLine(lf))
	}
	if len(fs) > n {
		lines = append(lines, fmt.Sprintf("…and %d more", len(fs)-n))
	}
	return lines
}

// Image scan part states that leave a part's contents unknown.
const (
	scanMissing = "missing"
	scanError   = "error"
)

// maxReason caps a scan error quoted in a summary, in characters.
const maxReason = 120

// scanNotes are the summary lines of an own image's scan parts read incompletely: one per part, the first reason
// found.
func scanNotes(scans []store.ImageScan) []string {
	var sbom, npm string
	for _, sc := range scans {
		switch {
		case sbom != "":
		case sc.SBOMStatus == scanMissing:
			sbom = "no SBOM attestation"
		case sc.SBOMStatus == scanError:
			sbom = scanReason(sc.SBOMError)
		}
		if npm == "" && sc.NPMStatus == scanError {
			npm = scanReason(sc.NPMError)
		}
	}
	var out []string
	if sbom != "" {
		out = append(out, "Scan incomplete: contents unknown ("+sbom+")")
	}
	if npm != "" {
		out = append(out, "Scan incomplete: npm unknown ("+npm+")")
	}
	return out
}

// scanReason is a scan error as one clipped line.
func scanReason(text string) string {
	if strings.TrimSpace(text) == "" {
		return "read failed"
	}
	return notify.Plain(text, maxReason)
}

// groupEntry is one own-image finding of a grouped push: its input and the triggers the push tells. key is the dedup
// suffix of a push about its fix, "" when the triggers are fresh and each has its own.
type groupEntry struct {
	in    findingInput
	fresh []string
	key   string
}

// keys are the dedup suffixes the push stores for e.
func (e groupEntry) keys() []string {
	if e.key != "" {
		return []string{e.key}
	}
	return e.fresh
}

// entryAction is the action of a group entry: its level, or patch.ActionNoFix.
func entryAction(e groupEntry) string {
	if e.in.noFix {
		return patch.ActionNoFix
	}
	return e.in.finding.Level
}

// stronger reports whether a outranks b for a group's title: what is to be shielded first, since "Patch now" over an
// image without a fix would hide it, then by patch.Urgency, level and strongest fresh trigger.
func stronger(a, b groupEntry) bool {
	if a.in.shield != b.in.shield {
		return a.in.shield
	}
	if x, y := patch.Urgency(entryAction(a), a.in.finding), patch.Urgency(entryAction(b), b.in.finding); x != y {
		return x > y
	}
	if x, y := store.LevelRank(a.in.finding.Level), store.LevelRank(b.in.finding.Level); x != y {
		return x > y
	}
	return triggerRank(a.fresh[0]) < triggerRank(b.fresh[0])
}

// groupMessage is the push of one vuln over the own images g (sorted, first one first): titled by the strongest
// entry, its fresh triggers as why, one line per image, those to shield first, a details link and no mute link (one
// per finding would not fit); a fix push (released set) opens with the released fix, a lost fix with the images it is
// lost for. At most maxText characters together; image lines are dropped first, then the summary is clipped, then the
// title.
func groupMessage(g []groupEntry, publicURL string) (title, body string) {
	first, top := g[0], g[0]
	for _, e := range g[1:] {
		if stronger(e, top) {
			top = e
		}
	}
	prefix := top.in.titlePrefix()
	f := first.in.finding
	vulnID := notify.Plain(f.VulnID, maxID)
	images := map[string]bool{}
	var lines, others, lost []string
	for _, e := range g {
		images[e.in.finding.ProductID] = true
		if e.in.shield {
			lines = append(lines, imageLine(e.in))
		} else {
			others = append(others, imageLine(e.in))
		}
		if e.in.fixLost {
			lost = append(lost, e.in.product.Name+" "+e.in.finding.Running)
		}
	}
	lines = append(lines, others...)
	if len(images) > 1 {
		title = prefix + vulnID + titleSep + strconv.Itoa(len(images)) + " images"
	} else {
		title = prefix + top.in.product.Name + " " + top.in.finding.Running + titleSep + vulnID
	}

	var head, tail []string
	switch len(lost) {
	case 0:
	case len(g):
		head = append(head, fixLostLine)
	default:
		head = append(head, clip(fixLostLine+" for "+strings.Join(lost, ", "), maxLine))
	}
	if first.in.released != "" {
		// A fix push: one version when every image takes the same, else each image line names its own.
		line := "Stable fix released"
		if !slices.ContainsFunc(g, func(e groupEntry) bool { return e.in.released != first.in.released }) {
			line += ": " + notify.Plain(first.in.released, maxVersion)
		}
		head = append(head, line)
	}
	if len(first.in.escalated) > 0 {
		head = append(head, "Escalated: "+reasons(first.in.escalated, first.in.signal))
	}
	if publicURL != "" {
		tail = append(tail, "Details: "+publicURL+"/v/"+url.PathEscape(f.VulnID))
	}
	why := "Why: " + reasons(top.fresh, top.in.signal)
	rest := func(n int) []string {
		out := append([]string{why}, lines[:n]...)
		if n < len(lines) {
			out = append(out, fmt.Sprintf("…and %d more", len(lines)-n))
		}
		return append(out, tail...)
	}
	n := min(len(lines), maxListed)
	for ; n > 1; n-- {
		if runes(title)+runes(strings.Join(append(slices.Clone(head), rest(n)...), "\n")) <= maxText {
			break
		}
	}
	all := rest(n)

	summary := first.in.vuln.Text()
	fixed := runes(title) + runes(strings.Join(append(slices.Clone(head), all...), "\n"))
	if budget := maxText - fixed - 1; strings.TrimSpace(summary) != "" && budget > 0 {
		head = append(head, notify.Plain(summary, budget))
	}
	body = strings.Join(append(head, all...), "\n")
	if over := runes(title) + runes(body) - maxText; over > 0 {
		title = clip(title, runes(title)-over)
	}
	return title, body
}

// imageLine is one image of a grouped push: product, running version, component and the fix, on one line.
func imageLine(in findingInput) string {
	f := in.finding
	fix := "no fix yet"
	if in.reason == patch.ReasonUpstream {
		fix = "waits for upstream (" + notify.Plain(f.Upstream, maxID) + ")"
	}
	switch {
	case f.Deploy != "":
		fix = deployFix(in)
	case !in.noFix && f.FixedIn != "":
		fix = notify.Plain(f.FixedIn, maxVersion)
	case in.shield && bundled(in.product):
		fix += ", check whether it is used"
	case in.shield:
		fix += ", take offline or shield"
	case f.Verdict == store.VerdictUnknown:
		fix += ", affectedness not verified"
	}
	return clip("- "+in.product.Name+" "+f.Running+": "+f.Component+" "+notify.Plain(f.Version, maxVersion)+" → "+
		fix, maxLine)
}

// listLine is one finding of a list: its id and summary on one line.
func listLine(lf listedFinding) string {
	id := notify.Plain(lf.finding.VulnID, maxID)
	if strings.TrimSpace(lf.summary) == "" {
		return "- " + id
	}
	return "- " + id + " " + notify.Plain(lf.summary, max(1, maxLine-runes(id)-3))
}
