package store

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"
)

const hostsWatchlist = `products:
  - id: litellm
    name: LiteLLM
    kind: pypi
    package: litellm
    running: ["1.0"]
  - id: php
    name: PHP
    kind: php
`

const hostsWatchlistNoLiteLLM = `products:
  - id: php
    name: PHP
    kind: php
`

var (
	hostT0 = time.Unix(1_700_000_000, 0).UTC()
	// hostOld is well before every report, so nothing is gone or dropped unless a test moves the cutoffs.
	hostOld = hostT0.Add(-24 * time.Hour)
)

func hostStore(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	if err := s.SyncWatchlist(t.Context(), load(t, hostsWatchlist), hostT0); err != nil {
		t.Fatal(err)
	}
	return s
}

func addHost(t *testing.T, s *Store, name string) Host {
	t.Helper()
	h, err := s.AddHost(t.Context(), name, []byte("hash-"+name), hostT0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func img(container, product, version string) HostImage {
	return HostImage{Socket: "/run/docker.sock", Container: container, Runtime: "docker",
		Image: "ghcr.io/x/" + container + ":" + version, ProductID: product, Version: version}
}

func put(t *testing.T, s *Store, hostID int64, r HostReport, now, goneBefore, dropBefore time.Time) bool {
	t.Helper()
	changed, err := s.PutHostReport(t.Context(), hostID, r, now, goneBefore, dropBefore)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

// agentRows is the agent running versions of a product as "version:hosts".
func agentRows(t *testing.T, s *Store, productID string) []string {
	t.Helper()
	out := []string{}
	for _, v := range running(t, s, productID) {
		if v.Source == SourceAgent {
			out = append(out, v.Version+":"+strconv.Itoa(v.Hosts))
		}
	}
	return out
}

func TestHosts_enrollment(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()

	h := addHost(t, s, "web1")
	if h.ID == 0 || h.Name != "web1" || !bytes.Equal(h.TokenHash, []byte("hash-web1")) || !h.CreatedAt.Equal(hostT0) ||
		h.LastSeen != nil {
		t.Errorf("added host = %+v", h)
	}
	if _, err := s.AddHost(ctx, "web1", []byte("other"), hostT0); !errors.Is(err, ErrHostExists) {
		t.Errorf("duplicate name: err = %v, want ErrHostExists", err)
	}
	addHost(t, s, "db1")

	hs, err := s.Hosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(hs, func(h Host) string { return h.Name }); !reflect.DeepEqual(got, []string{"db1", "web1"}) {
		t.Errorf("hosts = %v", got)
	}

	got, ok, err := s.HostByToken(ctx, []byte("hash-web1"))
	if err != nil || !ok || got.ID != h.ID {
		t.Errorf("by token = %+v, %v, %v", got, ok, err)
	}
	if _, ok, err := s.HostByToken(ctx, []byte("nope")); err != nil || ok {
		t.Errorf("unknown token: ok = %v, err = %v", ok, err)
	}
	if got, ok, err := s.HostByName(ctx, "web1"); err != nil || !ok || got.ID != h.ID {
		t.Errorf("by name = %+v, %v, %v", got, ok, err)
	}
	if _, ok, err := s.HostByName(ctx, "nope"); err != nil || ok {
		t.Errorf("unknown name: ok = %v, err = %v", ok, err)
	}

	if err := s.SetHostToken(ctx, "web1", []byte("rotated")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.HostByToken(ctx, []byte("hash-web1")); ok {
		t.Error("old token still valid after rotation")
	}
	if got, ok, _ := s.HostByToken(ctx, []byte("rotated")); !ok || got.ID != h.ID {
		t.Error("rotated token not found")
	}
	if err := s.SetHostToken(ctx, "nope", []byte("x")); !errors.Is(err, ErrNoHost) {
		t.Errorf("rotate unknown: err = %v, want ErrNoHost", err)
	}

	if _, err := s.PutHostReport(ctx, 9999, HostReport{}, hostT0, hostOld, hostOld); !errors.Is(err, ErrNoHost) {
		t.Errorf("report of unknown host: err = %v, want ErrNoHost", err)
	}

	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")}}, hostT0, hostOld,
		hostOld)
	if err := s.DeleteHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHost(ctx, "web1"); !errors.Is(err, ErrNoHost) {
		t.Errorf("delete twice: err = %v, want ErrNoHost", err)
	}
	if ims, _ := s.HostImages(ctx, 0); len(ims) != 0 {
		t.Errorf("images of a deleted host remain: %+v", ims)
	}
	// The running versions wait for the hub's recompute, which then reports the change.
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:1"}) {
		t.Errorf("agent rows right after delete = %v, want them left for the recompute", got)
	}
	changed, err := s.RecomputeAgentRunning(ctx, hostT0, hostOld)
	if err != nil {
		t.Fatal(err)
	}
	if got := agentRows(t, s, "litellm"); !changed || len(got) != 0 {
		t.Errorf("recompute after delete: changed %v, agent rows %v", changed, got)
	}
}

func TestPutHostReport_runningVersions(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	a, b := addHost(t, s, "a"), addHost(t, s, "b")

	r := HostReport{AgentVersion: "0.1", ReportedName: "a.lan", OSID: "debian", OSVersion: "13", Arch: "amd64",
		HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5"), img("other", "", "")}}
	if !put(t, s, a.ID, r, hostT0, hostOld, hostOld) {
		t.Error("first report: versionsChanged = false")
	}
	h, _, _ := s.HostByName(ctx, "a")
	if h.LastSeen == nil || !h.LastSeen.Equal(hostT0) || h.AgentVersion != "0.1" || h.ReportedName != "a.lan" ||
		h.OSID != "debian" || h.OSVersion != "13" || h.Arch != "amd64" {
		t.Errorf("host after report = %+v", h)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:1"}) {
		t.Errorf("agent rows = %v", got)
	}
	if rv := running(t, s, "litellm")["1.0/"+SourceFile]; rv.Hosts != 0 || !rv.Since.Equal(hostT0) {
		t.Errorf("file row = %+v", rv)
	}

	t1 := hostT0.Add(time.Hour)
	if put(t, s, b.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")}}, t1, hostOld,
		hostOld) {
		t.Error("second host on the same version: versionsChanged = true")
	}
	rv := running(t, s, "litellm")["1.5/"+SourceAgent]
	if rv.Hosts != 2 || !rv.Since.Equal(hostT0) {
		t.Errorf("agent row = %+v, want hosts 2 since t0", rv)
	}
	if rv := running(t, s, "litellm")["1.0/"+SourceFile]; rv.Hosts != 0 || !rv.Since.Equal(hostT0) {
		t.Errorf("file row touched: %+v", rv)
	}

	// Host a's container now runs another image: one call replaces a's version; b keeps 1.5 alive.
	t2 := t1.Add(time.Hour)
	if !put(t, s, a.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.6"),
		img("other", "", "")}}, t2, hostOld, hostOld) {
		t.Error("new version: versionsChanged = false")
	}
	if got := agentRows(t, s, "litellm"); !sameSet(got, []string{"1.5:1", "1.6:1"}) {
		t.Errorf("agent rows = %v", got)
	}
	ims, err := s.HostImages(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ims) != 2 || ims[0].Container != "llm" || ims[0].Version != "1.6" || ims[0].Image != "ghcr.io/x/llm:1.6" ||
		!ims[0].LastSeen.Equal(t2) || ims[1].ProductID != "" {
		t.Errorf("images of a = %+v", ims)
	}
	// b drops it too: 1.5 goes in the same call.
	if !put(t, s, b.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.6")}}, t2, hostOld,
		hostOld) {
		t.Error("version gone: versionsChanged = false")
	}
	rv = running(t, s, "litellm")["1.6/"+SourceAgent]
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.6:2"}) || !rv.Since.Equal(t2) {
		t.Errorf("agent rows = %v, 1.6 = %+v", got, rv)
	}

	// since survives later reports.
	t3 := t2.Add(time.Hour)
	put(t, s, a.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.6")}}, t3, hostOld, hostOld)
	if rv := running(t, s, "litellm")["1.6/"+SourceAgent]; !rv.Since.Equal(t2) {
		t.Errorf("since = %v, want %v", rv.Since, t2)
	}

	// Host id 0 lists every host's images, by host.
	all, err := s.HostImages(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := ids(all, func(im HostImage) string { return strconv.FormatInt(im.HostID, 10) + "/" + im.Container })
	want := []string{strconv.FormatInt(a.ID, 10) + "/llm", strconv.FormatInt(a.ID, 10) + "/other",
		strconv.FormatInt(b.ID, 10) + "/llm"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("all images = %v, want %v", got, want)
	}
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}

func TestPutHostReport_goneAndUntouched(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")

	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "deb", Name: "php8.3", Version: "8.3.1", ProductID: "php"}}},
		hostT0, hostOld, hostOld)

	// No container section, no package section: both stay as they are.
	t1 := hostT0.Add(time.Hour)
	if put(t, s, h.ID, HostReport{CollectError: "docker: permission denied"}, t1, t1, hostOld) {
		t.Error("report without sections: versionsChanged = true")
	}
	ims, _ := s.HostImages(ctx, h.ID)
	pkgs, _ := s.HostPackages(ctx, h.ID)
	if len(ims) != 1 || !ims[0].LastSeen.Equal(hostT0) || len(pkgs) != 1 || !pkgs[0].LastSeen.Equal(hostT0) {
		t.Errorf("untouched: images %+v, packages %+v", ims, pkgs)
	}
	if got, _, _ := s.HostByName(ctx, "a"); got.CollectError != "docker: permission denied" {
		t.Errorf("collect error = %q", got.CollectError)
	}

	// The container and the package are absent but not yet gone.
	t2 := t1.Add(time.Hour)
	if put(t, s, h.ID, HostReport{HasImages: true, HasPackages: true}, t2, hostT0, hostOld) {
		t.Error("absent but kept: versionsChanged = true")
	}
	ims, _ = s.HostImages(ctx, h.ID)
	pkgs, _ = s.HostPackages(ctx, h.ID)
	if len(ims) != 1 || len(pkgs) != 1 {
		t.Errorf("absent rows dropped early: images %+v, packages %+v", ims, pkgs)
	}
	if got := agentRows(t, s, "php"); !reflect.DeepEqual(got, []string{"8.3.1:1"}) {
		t.Errorf("php agent rows = %v", got)
	}

	// goneBefore passes their last_seen: both go, with their running versions.
	t3 := t2.Add(time.Hour)
	if !put(t, s, h.ID, HostReport{HasImages: true, HasPackages: true}, t3, t1, hostOld) {
		t.Error("gone: versionsChanged = false")
	}
	ims, _ = s.HostImages(ctx, h.ID)
	pkgs, _ = s.HostPackages(ctx, h.ID)
	if len(ims) != 0 || len(pkgs) != 0 {
		t.Errorf("gone rows kept: images %+v, packages %+v", ims, pkgs)
	}
	if got := append(agentRows(t, s, "litellm"), agentRows(t, s, "php")...); len(got) != 0 {
		t.Errorf("agent rows = %v", got)
	}
}

func TestRecomputeAgentRunning_dropsStaleHosts(t *testing.T) {
	s := hostStore(t)
	a, b := addHost(t, s, "a"), addHost(t, s, "b")
	r := HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")}}
	put(t, s, a.ID, r, hostT0, hostOld, hostOld)
	t1 := hostT0.Add(time.Hour)
	put(t, s, b.ID, r, t1, hostOld, hostOld)
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:2"}) {
		t.Fatalf("agent rows = %v", got)
	}

	// a was last seen before dropBefore: it stops counting.
	changed, err := s.RecomputeAgentRunning(t.Context(), t1, t1)
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Error("count change only: versionsChanged = true")
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:1"}) {
		t.Errorf("agent rows = %v", got)
	}
	changed, err = s.RecomputeAgentRunning(t.Context(), t1, t1.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("last host dropped: versionsChanged = false")
	}
	if got := agentRows(t, s, "litellm"); len(got) != 0 {
		t.Errorf("agent rows = %v", got)
	}
	if _, ok := running(t, s, "litellm")["1.0/"+SourceFile]; !ok {
		t.Error("file row removed")
	}
}

func TestHosts_productRemoved(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "PyPI", Name: "litellm", Version: "1.5",
			ProductID: "litellm"}}}, hostT0, hostOld, hostOld)

	if err := s.SyncWatchlist(ctx, load(t, hostsWatchlistNoLiteLLM), hostT0); err != nil {
		t.Fatal(err)
	}
	ims, _ := s.HostImages(ctx, h.ID)
	pkgs, _ := s.HostPackages(ctx, h.ID)
	if len(ims) != 1 || ims[0].ProductID != "" || ims[0].Version != "1.5" || len(pkgs) != 1 || pkgs[0].ProductID != "" {
		t.Errorf("after product removal: images %+v, packages %+v", ims, pkgs)
	}
	if _, err := s.RecomputeAgentRunning(ctx, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM running_version WHERE source = 'agent'`).
		Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d agent rows remain", n)
	}
}

func TestReassign(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "", "")},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "deb", Name: "php8.3", Version: "8.3.1"}}},
		hostT0, hostOld, hostOld)
	if got := append(agentRows(t, s, "litellm"), agentRows(t, s, "php")...); len(got) != 0 {
		t.Fatalf("unassigned rows counted: %v", got)
	}

	t1 := hostT0.Add(time.Hour)
	changed, err := s.Reassign(ctx,
		[]HostImage{{HostID: h.ID, Socket: "/run/docker.sock", Container: "llm", ProductID: "litellm", Version: "1.5"}},
		[]HostPackage{{HostID: h.ID, Ecosystem: "deb", Name: "php8.3", ProductID: "php", Version: "8.3.1"}}, t1, hostOld)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("assigned: versionsChanged = false")
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:1"}) {
		t.Errorf("litellm agent rows = %v", got)
	}
	if rv := running(t, s, "php")["8.3.1/"+SourceAgent]; rv.Hosts != 1 || !rv.Since.Equal(t1) {
		t.Errorf("php agent row = %+v", rv)
	}
	ims, _ := s.HostImages(ctx, h.ID)
	if len(ims) != 1 || ims[0].Image != "ghcr.io/x/llm:" || ims[0].ProductID != "litellm" {
		t.Errorf("images = %+v", ims)
	}

	// Unassigning ("" = NULL) drops the version again.
	changed, err = s.Reassign(ctx, []HostImage{{HostID: h.ID, Socket: "/run/docker.sock", Container: "llm"}}, nil,
		t1, hostOld)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Error("unassigned: versionsChanged = false")
	}
	if got := agentRows(t, s, "litellm"); len(got) != 0 {
		t.Errorf("litellm agent rows = %v", got)
	}
	var null int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM host_image WHERE product_id IS NULL`).
		Scan(&null); err != nil || null != 1 {
		t.Errorf("product_id NULL rows = %d, err = %v", null, err)
	}
}

func TestPutHostReport_keepSockets(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	podman := img("db", "php", "8.3.1")
	podman.Socket = "/run/podman.sock"
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5"), podman}},
		hostT0, hostOld, hostOld)

	// podman did not answer: its container stays although goneBefore passed it; docker's absent one goes.
	t1 := hostT0.Add(time.Hour)
	if !put(t, s, h.ID, HostReport{HasImages: true, KeepSockets: []string{"/run/podman.sock"}}, t1, t1, hostOld) {
		t.Error("litellm gone: versionsChanged = false")
	}
	ims, err := s.HostImages(ctx, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ims) != 1 || ims[0].Container != "db" {
		t.Errorf("images = %+v, want only the failed socket's", ims)
	}
	if got := agentRows(t, s, "php"); !reflect.DeepEqual(got, []string{"8.3.1:1"}) {
		t.Errorf("php agent rows = %v", got)
	}
}

func TestPutHostReport_dropAgeExpiresEverything(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	podman := img("db", "php", "8.3.1")
	podman.Socket = "/run/podman.sock"
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{podman},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "PyPI", Name: "litellm", Version: "1.5",
			ProductID: "litellm"}}}, hostT0, hostOld, hostOld)

	// Still inside the drop age: a failing socket and absent sections keep their rows.
	t1 := hostT0.Add(time.Hour)
	put(t, s, h.ID, HostReport{HasImages: true, KeepSockets: []string{"/run/podman.sock"}}, t1, t1, hostT0)
	if ims, _ := s.HostImages(ctx, h.ID); len(ims) != 1 {
		t.Fatalf("images inside the drop age = %+v", ims)
	}
	if pkgs, _ := s.HostPackages(ctx, h.ID); len(pkgs) != 1 {
		t.Fatalf("packages inside the drop age = %+v", pkgs)
	}

	// Past it: the failing socket's image and the never-again-reported package go.
	t2 := t1.Add(time.Hour)
	if !put(t, s, h.ID, HostReport{HasImages: true, KeepSockets: []string{"/run/podman.sock"}}, t2, t2, t1) {
		t.Error("expired: versionsChanged = false")
	}
	ims, _ := s.HostImages(ctx, h.ID)
	pkgs, _ := s.HostPackages(ctx, h.ID)
	if len(ims) != 0 || len(pkgs) != 0 {
		t.Errorf("past the drop age: images %+v, packages %+v", ims, pkgs)
	}
	if got := append(agentRows(t, s, "litellm"), agentRows(t, s, "php")...); len(got) != 0 {
		t.Errorf("agent rows = %v", got)
	}
}

func TestPutHostReport_ageOutKeepsAbsenceGrace(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	podman := img("db", "php", "8.3.1")
	podman.Socket = "/run/podman.sock"
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{podman}, HasPackages: true,
		Packages: []HostPackage{{Ecosystem: "PyPI", Name: "litellm", Version: "1.5", ProductID: "litellm"}}},
		hostT0, hostOld, hostOld)

	// A drop age shorter than the absence grace: dropBefore passes the rows, goneBefore does not; they stay.
	t1 := hostT0.Add(2 * time.Hour)
	put(t, s, h.ID, HostReport{HasImages: true, KeepSockets: []string{"/run/podman.sock"}}, t1,
		hostT0.Add(-time.Hour), t1)
	ims, _ := s.HostImages(ctx, h.ID)
	pkgs, _ := s.HostPackages(ctx, h.ID)
	if len(ims) != 1 || len(pkgs) != 1 {
		t.Errorf("inside the absence grace: images %+v, packages %+v", ims, pkgs)
	}
}

func TestHostImages_versionEnvRoundTrip(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	withEnv := img("web", "php", "8.3.30")
	withEnv.VersionEnv = map[string]string{"PHP_VERSION": "8.3.30", "NGINX_VERSION": "1.31.10"}
	withEnv.VersionSource = "env"
	plain := img("llm", "litellm", "1.5")
	plain.VersionSource = "tag"
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{withEnv, plain}}, hostT0, hostOld, hostOld)
	ims, err := s.HostImages(ctx, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ims) != 2 {
		t.Fatalf("images = %+v", ims)
	}
	byName := map[string]HostImage{ims[0].Container: ims[0], ims[1].Container: ims[1]}
	if got := byName["web"]; !reflect.DeepEqual(got.VersionEnv, withEnv.VersionEnv) || got.VersionSource != "env" {
		t.Errorf("web = %+v", got)
	}
	if got := byName["llm"]; got.VersionEnv != nil || got.VersionSource != "tag" {
		t.Errorf("llm = %+v, want no variables, source tag", got)
	}
	var raw string
	if err := s.DB().QueryRowContext(ctx, `SELECT version_env FROM host_image WHERE container = 'llm'`).
		Scan(&raw); err != nil || raw != "" {
		t.Errorf("version_env without variables = %q, %v; want ''", raw, err)
	}

	// Reassign sets the source; the variables stay.
	if _, err := s.Reassign(ctx, []HostImage{{HostID: h.ID, Socket: "/run/docker.sock", Container: "web",
		ProductID: "php", Version: "8.3.29", VersionSource: "label"}}, nil, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	ims, _ = s.HostImages(ctx, h.ID)
	for _, im := range ims {
		if im.Container == "web" && (im.VersionSource != "label" || im.Version != "8.3.29" ||
			!reflect.DeepEqual(im.VersionEnv, withEnv.VersionEnv)) {
			t.Errorf("web after reassign = %+v", im)
		}
	}

	// A broken stored value is an error, not a silent empty map.
	if _, err := s.DB().ExecContext(ctx, `UPDATE host_image SET version_env = '{' WHERE container = 'web'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.HostImages(ctx, h.ID); err == nil {
		t.Error("broken version_env: no error")
	}
}

// extraRows is every host_image_product row as "host/container/product/version".
func extraRows(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.DB().QueryContext(t.Context(), `SELECT host_id, container, product_id, version FROM host_image_product
		ORDER BY host_id, container, product_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	out := []string{}
	for rows.Next() {
		var (
			h                   int64
			c, product, version string
		)
		if err := rows.Scan(&h, &c, &product, &version); err != nil {
			t.Fatal(err)
		}
		out = append(out, strconv.FormatInt(h, 10)+"/"+c+"/"+product+"/"+version)
	}
	return out
}

// wpImage is a container whose primary product is php and that feeds litellm as a further product.
func wpImage(container, version string) HostImage {
	im := img(container, "php", "8.3.0")
	im.Extra = []HostImageProduct{{ProductID: "litellm", Version: version, VersionSource: "env"}}
	return im
}

func TestHostImageProduct_roundTripAndRunning(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	a, b := addHost(t, s, "web1"), addHost(t, s, "web2")
	if !put(t, s, a.ID, HostReport{HasImages: true, Images: []HostImage{wpImage("wp", "1.7.0")}}, hostT0, hostOld,
		hostOld) {
		t.Error("first further version: versionsChanged = false")
	}
	ims, err := s.HostImages(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []HostImageProduct{{ProductID: "litellm", Version: "1.7.0", VersionSource: "env"}}
	if len(ims) != 1 || ims[0].ProductID != "php" || !reflect.DeepEqual(ims[0].Extra, want) {
		t.Fatalf("images = %+v", ims)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.7.0:1"}) {
		t.Errorf("litellm agent rows = %v", got)
	}
	if got := agentRows(t, s, "php"); !reflect.DeepEqual(got, []string{"8.3.0:1"}) {
		t.Errorf("php agent rows = %v", got)
	}
	put(t, s, b.ID, HostReport{HasImages: true, Images: []HostImage{wpImage("wp", "1.7.0")}}, hostT0, hostOld, hostOld)
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.7.0:2"}) {
		t.Errorf("two hosts: litellm agent rows = %v", got)
	}

	// A report replaces the container's further products.
	none := img("wp", "php", "8.3.0")
	put(t, s, a.ID, HostReport{HasImages: true, Images: []HostImage{none}}, hostT0, hostOld, hostOld)
	if got := extraRows(t, s); !reflect.DeepEqual(got, []string{strconv.FormatInt(b.ID, 10) + "/wp/litellm/1.7.0"}) {
		t.Errorf("after a report without them = %v", got)
	}

	// Reassign replaces them as well.
	re := wpImage("wp", "1.8.0")
	re.HostID = b.ID
	if _, err := s.Reassign(ctx, []HostImage{re}, nil, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.8.0:1"}) {
		t.Errorf("after reassign: litellm agent rows = %v", got)
	}
}

func TestHostImageProduct_cascades(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "web1")
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{wpImage("wp", "1.7.0"), wpImage("gone", "1.7.0")}},
		hostT0, hostOld, hostOld)

	// The container "gone" ages out of the next report: its further products go with it.
	t1 := hostT0.Add(time.Hour)
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{wpImage("wp", "1.7.0")}}, t1, t1, hostOld)
	if got := extraRows(t, s); !reflect.DeepEqual(got, []string{strconv.FormatInt(h.ID, 10) + "/wp/litellm/1.7.0"}) {
		t.Errorf("after the container went = %v", got)
	}

	// The product leaves the watchlist: its rows go, the container keeps its primary product.
	if err := s.SyncWatchlist(ctx, load(t, hostsWatchlistNoLiteLLM), t1); err != nil {
		t.Fatal(err)
	}
	if got := extraRows(t, s); len(got) != 0 {
		t.Errorf("after the product went = %v", got)
	}
	ims, err := s.HostImages(ctx, h.ID)
	if err != nil || len(ims) != 1 || ims[0].ProductID != "php" || ims[0].Extra != nil {
		t.Errorf("images = %+v, %v", ims, err)
	}
}
