// Package signal reads the per-CVE risk signals: CISA KEV, FIRST EPSS, public nuclei templates and Red Hat's own
// rating.
package signal

import (
	"strings"

	"github.com/trick77/radar/internal/source"
)

const (
	defaultKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultEPSSURL   = "https://api.first.org/data/v1/epss"
	defaultNucleiURL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
	defaultRedHatURL = "https://access.redhat.com/hydra/rest/securitydata/cve"

	feedMax = 16 << 20
)

// Feeds holds the feed URLs; an empty field means its public default.
type Feeds struct {
	HTTP      *source.Client
	KEVURL    string // https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
	EPSSURL   string // https://api.first.org/data/v1/epss
	NucleiURL string // https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json
	RedHatURL string // https://access.redhat.com/hydra/rest/securitydata/cve
}

// or returns u, or def when u is empty.
func or(u, def string) string {
	if u == "" {
		return def
	}
	return u
}

// normCVE upper-cases and trims a CVE id.
func normCVE(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}
