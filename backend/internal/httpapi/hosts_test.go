package httpapi

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/trick77/radar/internal/inventory"
	"github.com/trick77/radar/internal/store"
)

// seedHosts gives the fixture four hosts: web0 never reported; web1 (the enrolled fixture host) reported an hour
// ago with a litellm container, a Spring Boot container of unknown version, an unassigned container, litellm as a
// package and an unassigned package; web2 reported 5 hours ago (stale) running litellm 1.99.0; web3 reported 8 days
// ago (dropped) with PHP as a package.
func (fx *fixture) seedHosts(t *testing.T) {
	t.Helper()
	// Each report is stored as of its own time (a report expires rows older than the drop age before it); the
	// running versions are then recomputed as of now.
	const dropAfter = 7 * 24 * time.Hour
	put := func(h store.Host, at time.Time, rep store.HostReport) {
		t.Helper()
		_, err := fx.st.PutHostReport(ctx, h.ID, rep, at, time.Time{}, at.Add(-dropAfter))
		must(t, err)
	}
	defer func() {
		_, err := fx.st.RecomputeAgentRunning(ctx, now, now.Add(-dropAfter))
		must(t, err)
	}()
	_, err := fx.st.AddHost(ctx, "web0", []byte("hash-web0-0123456789abcdef"), now)
	must(t, err)
	put(fx.host, now.Add(-time.Hour), store.HostReport{AgentVersion: "0.2.0", ReportedName: "web1.example",
		OSID: "debian", OSVersion: "12", Arch: "amd64", CollectError: "podman: permission denied", HasImages: true,
		Images: []store.HostImage{
			{Socket: "/run/docker.sock", Container: "litellm", Runtime: "docker", Image: "ghcr.io/berriai/litellm:1.98.4",
				Digest: "sha256:aaa", ImageID: "sha256:111", VersionLabel: "1.98.4", ProductID: "litellm",
				Version: "1.98.4", VersionSource: "tag"},
			{Socket: "/run/docker.sock", Container: "api", Runtime: "docker", Image: "acme/api:latest",
				ProductID: "boot"},
			{Socket: "/run/docker.sock", Container: "redis", Runtime: "docker", Image: "redis:7"},
		},
		HasPackages: true, Packages: []store.HostPackage{
			{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4", ProductID: "litellm"},
			{Ecosystem: "PyPI", Name: "requests", Version: "2.32.0"},
		}})
	web2, err := fx.st.AddHost(ctx, "web2", []byte("hash-web2-0123456789abcdef"), now)
	must(t, err)
	put(web2, now.Add(-5*time.Hour), store.HostReport{AgentVersion: "0.2.0", OSID: "alpine", Arch: "arm64",
		HasImages: true, Images: []store.HostImage{{Socket: "/run/podman.sock", Container: "litellm",
			Runtime: "podman", Image: "litellm:1.99.0", ProductID: "litellm", Version: "1.99.0"}}})
	web3, err := fx.st.AddHost(ctx, "web3", []byte("hash-web3-0123456789abcdef"), now)
	must(t, err)
	put(web3, now.Add(-8*24*time.Hour), store.HostReport{AgentVersion: "0.1.0", HasPackages: true,
		Packages: []store.HostPackage{{Ecosystem: "php", Name: "php", Version: "8.1.2", ProductID: "php"}}})
}

func TestHosts_list(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	var got HostList
	fx.getJSON(t, "/api/v1/hosts", &got)
	seen := func(d time.Duration) *string { s := ts(now.Add(-d)); return &s }
	want := []HostRow{
		{Name: "web0", State: "never"},
		{Name: "web1", ReportedName: "web1.example", AgentVersion: "0.2.0", OS: "debian 12", Arch: "amd64",
			Error: "podman: permission denied", LastSeen: seen(time.Hour), State: "ok", Images: 3, Assigned: 2,
			Unassigned: 1},
		{Name: "web2", AgentVersion: "0.2.0", OS: "alpine", Arch: "arm64", LastSeen: seen(5 * time.Hour),
			State: "stale", Images: 1, Assigned: 1},
		{Name: "web3", AgentVersion: "0.1.0", LastSeen: seen(8 * 24 * time.Hour), State: "dropped"},
	}
	if !reflect.DeepEqual(got.Hosts, want) {
		t.Errorf("hosts = %+v\nwant %+v", got.Hosts, want)
	}
}

func TestHosts_emptyListIsArray(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.st.DeleteHost(ctx, "web1"))
	rec := fx.do(http.MethodGet, "/api/v1/hosts", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"hosts":[]}` {
		t.Errorf("empty hosts = %d %s", rec.Code, rec.Body.String())
	}
}

func TestHost_detail(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	var d HostDetail
	fx.getJSON(t, "/api/v1/hosts/web1", &d)
	if d.Host.Name != "web1" || d.Host.State != "ok" || d.Host.Images != 3 {
		t.Errorf("host = %+v", d.Host)
	}
	at := ts(now.Add(-time.Hour))
	wantImages := []HostImageRow{
		{Container: "api", Runtime: "docker", Socket: "/run/docker.sock", Image: "acme/api:latest",
			Product: &ProductRef{ID: "boot", Name: "Spring Boot"}, Status: "version-unknown", LastSeen: at},
		{Container: "litellm", Runtime: "docker", Socket: "/run/docker.sock", Image: "ghcr.io/berriai/litellm:1.98.4",
			Digest: "sha256:aaa", VersionLabel: "1.98.4", Version: "1.98.4", VersionSource: "tag",
			Product: &ProductRef{ID: "litellm", Name: "LiteLLM"}, Status: "assigned", LastSeen: at},
		{Container: "redis", Runtime: "docker", Socket: "/run/docker.sock", Image: "redis:7", Status: "unassigned",
			LastSeen: at},
	}
	if !reflect.DeepEqual(d.Images, wantImages) {
		t.Errorf("images = %+v\nwant %+v", d.Images, wantImages)
	}
	wantPkgs := []HostPackageRow{
		{Ecosystem: "PyPI", Name: "litellm", Version: "1.98.4", Product: &ProductRef{ID: "litellm", Name: "LiteLLM"}},
		{Ecosystem: "PyPI", Name: "requests", Version: "2.32.0"},
	}
	if !reflect.DeepEqual(d.Packages, wantPkgs) {
		t.Errorf("packages = %+v\nwant %+v", d.Packages, wantPkgs)
	}
	if body := fx.do(http.MethodGet, "/api/v1/hosts/web1", nil).Body.String(); !strings.Contains(body,
		`"versionSource":"tag"`) || !strings.Contains(body, `"versionSource":""`) {
		t.Errorf("detail JSON lacks versionSource: %s", body)
	}

	rec := fx.do(http.MethodGet, "/api/v1/hosts/web0", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"images":[]`) ||
		!strings.Contains(body, `"packages":[]`) || !strings.Contains(body, `"lastSeen":null`) {
		t.Errorf("never-reported host = %d %s", rec.Code, body)
	}

	wantError(t, fx.do(http.MethodGet, "/api/v1/hosts/nope", nil), http.StatusNotFound, "not found")
}

func TestHosts_tokenHashNeverServed(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	hs, err := fx.st.Hosts(ctx)
	must(t, err)
	paths := []string{"/api/v1/hosts"}
	for _, h := range hs {
		paths = append(paths, "/api/v1/hosts/"+h.Name)
	}
	for _, path := range paths {
		rec := fx.do(http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, rec.Code)
		}
		body := rec.Body.String()
		for _, h := range hs {
			for _, enc := range []string{hex.EncodeToString(h.TokenHash), base64.StdEncoding.EncodeToString(h.TokenHash),
				base64.RawURLEncoding.EncodeToString(h.TokenHash)} {
				if strings.Contains(body, enc) {
					t.Errorf("GET %s serves the token hash of %s: %s", path, h.Name, body)
				}
			}
		}
	}
}

func TestHosts_dropAfterFromDeps(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	h := New(Deps{Log: quiet(), Dist: built, Store: fx.st, Now: func() time.Time { return now },
		HostDropAfter: 4 * time.Hour, AdminToken: adminToken})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, asAdmin(httptest.NewRequest(http.MethodGet, "/api/v1/hosts/web2", nil)))
	var d HostDetail
	decode(t, rec, &d)
	if d.Host.State != "dropped" {
		t.Errorf("web2 state = %q, want dropped after 4h", d.Host.State)
	}
}

func TestHostState(t *testing.T) {
	at := func(d time.Duration) *time.Time { tm := now.Add(-d); return &tm }
	week := 7 * 24 * time.Hour
	cases := []struct {
		last *time.Time
		want string
	}{
		{nil, "never"},
		{at(0), "ok"},
		{at(inventory.StaleAfter - time.Second), "ok"},
		{at(inventory.StaleAfter), "stale"},
		{at(week - time.Second), "stale"},
		{at(week), "stale"},
		{at(week + time.Second), "dropped"},
	}
	for _, c := range cases {
		if got := hostState(c.last, now, week); got != c.want {
			t.Errorf("hostState(%v) = %q, want %q", c.last, got, c.want)
		}
	}
}

func TestProduct_hosts(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	cases := map[string][]ProductHost{
		"litellm": {{Name: "web1", Version: "1.98.4", State: "ok"}, {Name: "web2", Version: "1.99.0", State: "stale"}},
		"boot":    {{Name: "web1", Version: "", State: "ok"}},
		"php":     {{Name: "web3", Version: "8.1.2", State: "dropped"}},
		"quiet":   {},
	}
	for id, want := range cases {
		var d ProductDetail
		fx.getJSON(t, "/api/v1/products/"+id, &d)
		if !reflect.DeepEqual(d.Hosts, want) {
			t.Errorf("%s hosts = %+v, want %+v", id, d.Hosts, want)
		}
	}

	var lite ProductDetail
	fx.getJSON(t, "/api/v1/products/litellm", &lite)
	reported := map[string]bool{}
	for _, rv := range lite.Product.Running {
		reported[rv.Version] = rv.Reported
	}
	if want := map[string]bool{"1.99.0": true, "1.98.4": true}; !reflect.DeepEqual(reported, want) {
		t.Errorf("litellm reported = %v, want %v", reported, want)
	}
	// The dropped host's PHP version is no agent running version: both PHP versions stay watchlist-only.
	var php ProductDetail
	fx.getJSON(t, "/api/v1/products/php", &php)
	for _, rv := range php.Product.Running {
		if rv.Reported {
			t.Errorf("php %s reported, want watchlist only", rv.Version)
		}
	}
}

// A container feeding a further product lists it under also, and that product's hosts name the host.
func TestHost_alsoProducts(t *testing.T) {
	fx := newFixture(t)
	fx.seedHosts(t)
	web4, err := fx.st.AddHost(ctx, "web4", []byte("hash-web4-0123456789abcdef"), now)
	must(t, err)
	_, err = fx.st.PutHostReport(ctx, web4.ID, store.HostReport{HasImages: true, Images: []store.HostImage{{
		Socket: "/run/docker.sock", Container: "wp", Runtime: "docker", Image: "ghcr.io/berriai/litellm:1.98.4",
		ProductID: "litellm", Version: "1.98.4", VersionSource: "tag",
		Extra: []store.HostImageProduct{{ProductID: "php", Version: "8.3.37", VersionSource: "env"}},
	}}}, now, time.Time{}, now.Add(-7*24*time.Hour))
	must(t, err)

	var d HostDetail
	fx.getJSON(t, "/api/v1/hosts/web4", &d)
	want := []AlsoRow{{Product: ProductRef{ID: "php", Name: "PHP"}, Version: "8.3.37", VersionSource: "env"}}
	if len(d.Images) != 1 || !reflect.DeepEqual(d.Images[0].Also, want) || d.Images[0].Product.ID != "litellm" ||
		d.Images[0].Status != "assigned" {
		t.Errorf("images = %+v", d.Images)
	}
	if d.Host.Assigned != 1 || d.Host.Unassigned != 0 {
		t.Errorf("host counts = %+v, want the container counted once by its primary", d.Host)
	}
	if body := fx.do(http.MethodGet, "/api/v1/hosts/web1", nil).Body.String(); strings.Contains(body, `"also"`) {
		t.Errorf("a host without further products serves also: %s", body)
	}

	var pd ProductDetail
	fx.getJSON(t, "/api/v1/products/php", &pd)
	found := false
	for _, h := range pd.Hosts {
		if h.Name == "web4" && h.Version == "8.3.37" {
			found = true
		}
	}
	if !found {
		t.Errorf("php hosts = %+v, want web4 at 8.3.37", pd.Hosts)
	}
}
