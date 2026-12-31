package httpapi

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/trick77/ship/kit/httpx"

	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/store"
)

// defaultHostDropAfter is the drop age when Deps.HostDropAfter is zero; it mirrors config.DefaultHostDropAfter,
// which this package does not import.
const defaultHostDropAfter = 7 * 24 * time.Hour

// Host states.
const (
	hostNever   = "never"
	hostOK      = "ok"
	hostStale   = "stale"
	hostDropped = "dropped"
)

// Host image statuses.
const (
	imageAssigned       = "assigned"
	imageVersionUnknown = "version-unknown"
	imageUnassigned     = "unassigned"
)

// HostRow is an enrolled host with what its agent last reported. The token hash is never part of it.
type HostRow struct {
	Name         string  `json:"name"`
	ReportedName string  `json:"reportedName"` // hostname the agent reports; display only
	AgentVersion string  `json:"agentVersion"`
	OS           string  `json:"os"` // os_id + " " + os_version, trimmed
	Arch         string  `json:"arch"`
	Error        string  `json:"error"`    // collect_error of the last report
	LastSeen     *string `json:"lastSeen"` // null = never reported
	State        string  `json:"state"`    // never | ok | stale | dropped
	Images       int     `json:"images"`
	Assigned     int     `json:"assigned"` // images with a product
	Unassigned   int     `json:"unassigned"`
}

// ProductRef names a product.
type ProductRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// HostImageRow is a container a host's agent saw.
type HostImageRow struct {
	Container    string `json:"container"`
	Runtime      string `json:"runtime"`
	Socket       string `json:"socket"`
	Image        string `json:"image"`
	Digest       string `json:"digest"`
	VersionLabel string `json:"versionLabel"`
	Version      string `json:"version"`
	// VersionSource is where Version came from: "tag", "label", "env" (an image variable) or "digest" (the registry tag
	// carrying the image's digest); "" = version unknown.
	VersionSource string      `json:"versionSource"`
	Product       *ProductRef `json:"product"` // null = not assigned
	Status        string      `json:"status"`  // assigned | version-unknown | unassigned
	LastSeen      string      `json:"lastSeen"`
	// ComposeProject is the container's compose project, "" when none.
	ComposeProject string `json:"composeProject"`
	// Also are the further products the container feeds through a version variable (the wordpress image's PHP);
	// Product, Version and Status are the primary one's. Omitted when none.
	Also []AlsoRow `json:"also,omitempty"`
}

// AlsoRow is a further product a container feeds, always with a version.
type AlsoRow struct {
	Product       ProductRef `json:"product"`
	Version       string     `json:"version"`
	VersionSource string     `json:"versionSource"` // "env"
}

// HostPackageRow is a package a host's agent saw installed.
type HostPackageRow struct {
	Ecosystem string      `json:"ecosystem"`
	Name      string      `json:"name"`
	Version   string      `json:"version"`
	Product   *ProductRef `json:"product"`
}

// HostDetail is a host's page.
type HostDetail struct {
	Host     HostRow          `json:"host"`
	Images   []HostImageRow   `json:"images"`
	Packages []HostPackageRow `json:"packages"`
}

// HostList is the hosts route's answer.
type HostList struct {
	Hosts []HostRow `json:"hosts"`
}

// ProductHost is a host that runs a product at a version.
type ProductHost struct {
	Name    string `json:"name"`
	Version string `json:"version"` // "" = version unknown
	State   string `json:"state"`
}

// dropAfter is how long a host may stay silent before it counts as dropped.
func (a *api) dropAfter() time.Duration {
	if a.d.HostDropAfter > 0 {
		return a.d.HostDropAfter
	}
	return defaultHostDropAfter
}

// hostState is a host's state at now: never without a report, dropped once silent for longer than dropAfter (the
// store still counts a host seen exactly dropAfter ago), stale once silent for inventory.StaleAfter, else ok.
func hostState(lastSeen *time.Time, now time.Time, dropAfter time.Duration) string {
	if lastSeen == nil {
		return hostNever
	}
	switch age := now.Sub(*lastSeen); {
	case age > dropAfter:
		return hostDropped
	case age >= inventory.StaleAfter:
		return hostStale
	default:
		return hostOK
	}
}

// hostRow builds a host's row from its images.
func (a *api) hostRow(h store.Host, images []store.HostImage, now time.Time) HostRow {
	row := HostRow{Name: h.Name, ReportedName: h.ReportedName, AgentVersion: h.AgentVersion,
		OS: strings.TrimSpace(h.OSID + " " + h.OSVersion), Arch: h.Arch, Error: h.CollectError,
		LastSeen: tsPtr(h.LastSeen), State: hostState(h.LastSeen, now, a.dropAfter()), Images: len(images)}
	for _, im := range images {
		if im.ProductID != "" {
			row.Assigned++
		} else {
			row.Unassigned++
		}
	}
	return row
}

// imageStatus is an image's assignment status.
func imageStatus(im store.HostImage) string {
	switch {
	case im.ProductID == "":
		return imageUnassigned
	case im.Version == "":
		return imageVersionUnknown
	default:
		return imageAssigned
	}
}

// productRef is the product of id, nil for "". A product the watchlist no longer has keeps its id as its name.
func productRef(id string, names map[string]string) *ProductRef {
	if id == "" {
		return nil
	}
	name, ok := names[id]
	if !ok {
		name = id
	}
	return &ProductRef{ID: id, Name: name}
}

// hosts answers GET /api/v1/hosts.
func (a *api) hosts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	hs, err := a.d.Store.Hosts(ctx)
	if err != nil {
		failed(w, r, err)
		return
	}
	images, err := a.d.Store.HostImages(ctx, 0)
	if err != nil {
		failed(w, r, err)
		return
	}
	byHost := map[int64][]store.HostImage{}
	for _, im := range images {
		byHost[im.HostID] = append(byHost[im.HostID], im)
	}
	now := a.now()
	out := HostList{Hosts: make([]HostRow, 0, len(hs))}
	for _, h := range hs {
		out.Hosts = append(out.Hosts, a.hostRow(h, byHost[h.ID], now))
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

// host answers GET /api/v1/hosts/{name}.
func (a *api) host(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	h, ok, err := a.d.Store.HostByName(ctx, r.PathValue("name"))
	if err != nil {
		failed(w, r, err)
		return
	}
	if !ok {
		notFound(w)
		return
	}
	images, err := a.d.Store.HostImages(ctx, h.ID)
	if err != nil {
		failed(w, r, err)
		return
	}
	pkgs, err := a.d.Store.HostPackages(ctx, h.ID)
	if err != nil {
		failed(w, r, err)
		return
	}
	prods, err := a.d.Store.Products(ctx)
	if err != nil {
		failed(w, r, err)
		return
	}
	names := map[string]string{}
	for _, p := range prods {
		names[p.ID] = p.Name
	}
	d := HostDetail{Host: a.hostRow(h, images, a.now()), Images: make([]HostImageRow, 0, len(images)),
		Packages: make([]HostPackageRow, 0, len(pkgs))}
	for _, im := range images {
		row := HostImageRow{Container: im.Container, Runtime: im.Runtime, Socket: im.Socket,
			Image: im.Image, Digest: im.Digest, VersionLabel: im.VersionLabel, Version: im.Version,
			VersionSource: im.VersionSource, Product: productRef(im.ProductID, names), Status: imageStatus(im), LastSeen: ts(im.LastSeen),
			ComposeProject: im.ComposeProject}
		for _, x := range im.Extra {
			row.Also = append(row.Also, AlsoRow{Product: *productRef(x.ProductID, names), Version: x.Version,
				VersionSource: x.VersionSource})
		}
		d.Images = append(d.Images, row)
	}
	for _, p := range pkgs {
		d.Packages = append(d.Packages, HostPackageRow{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version,
			Product: productRef(p.ProductID, names)})
	}
	httpx.WriteJSON(w, http.StatusOK, d)
}

// productHosts lists each (host, version) an image (as its primary or a further product) or package of a host
// assigns to the product, by host name then
// version, without duplicates.
func (a *api) productHosts(r *http.Request, productID string) ([]ProductHost, error) {
	ctx := r.Context()
	hs, err := a.d.Store.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	images, err := a.d.Store.HostImages(ctx, 0)
	if err != nil {
		return nil, err
	}
	pkgs, err := a.d.Store.HostPackages(ctx, 0)
	if err != nil {
		return nil, err
	}
	type key struct {
		host    int64
		version string
	}
	seen := map[key]bool{}
	for _, im := range images {
		if im.ProductID == productID {
			seen[key{im.HostID, im.Version}] = true
		}
		for _, x := range im.Extra {
			if x.ProductID == productID {
				seen[key{im.HostID, x.Version}] = true
			}
		}
	}
	for _, p := range pkgs {
		if p.ProductID == productID {
			seen[key{p.HostID, p.Version}] = true
		}
	}
	now := a.now()
	out := []ProductHost{}
	for _, h := range hs {
		state := hostState(h.LastSeen, now, a.dropAfter())
		for k := range seen {
			if k.host == h.ID {
				out = append(out, ProductHost{Name: h.Name, Version: k.version, State: state})
			}
		}
	}
	slices.SortFunc(out, func(x, y ProductHost) int {
		return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Version, y.Version))
	})
	return out, nil
}
