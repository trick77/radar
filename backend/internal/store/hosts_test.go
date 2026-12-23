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
	if _, err := s.SyncWatchlist(t.Context(), load(t, hostsWatchlist), hostT0); err != nil {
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

	if err := s.SetHostToken(ctx, "web1", []byte("rotated")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.HostByToken(ctx, []byte("hash-web1")); ok {
		t.Error("old token still valid after rotation")
	}
	if got, ok, _ := s.HostByToken(ctx, []byte("rotated")); !ok || got.ID != h.ID {
		t.Error("rotated token not found")
	}

	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")}}, hostT0, hostOld,
		hostOld)
	if err := s.DeleteHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutHostReport(ctx, h.ID, HostReport{}, hostT0, hostOld, hostOld); !errors.Is(err, ErrNoHost) {
		t.Errorf("report of a deleted host: err = %v, want ErrNoHost", err)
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

	r := HostReport{AgentVersion: "0.1", HasImages: true,
		Images: []HostImage{img("llm", "litellm", "1.5"), img("other", "", "")}}
	if !put(t, s, a.ID, r, hostT0, hostOld, hostOld) {
		t.Error("first report: versionsChanged = false")
	}
	h, _, _ := s.HostByName(ctx, "a")
	if h.LastSeen == nil || !h.LastSeen.Equal(hostT0) || h.AgentVersion != "0.1" {
		t.Errorf("host after report = %+v", h)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.5:1"}) {
		t.Errorf("agent rows = %v", got)
	}
	if rv := running(t, s, "litellm")["1.0/"+SourceManual]; rv.Hosts != 0 || !rv.Since.Equal(hostT0) {
		t.Errorf("manual row = %+v", rv)
	}

	if err := s.MarkJudged(ctx, "litellm", []string{"1.5"}, hostT0); err != nil {
		t.Fatal(err)
	}

	t1 := hostT0.Add(time.Hour)
	if put(t, s, b.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5")}}, t1, hostOld,
		hostOld) {
		t.Error("second host on the same version: versionsChanged = true")
	}
	rv := running(t, s, "litellm")["1.5/"+SourceAgent]
	if rv.Hosts != 2 || !rv.Since.Equal(hostT0) || rv.JudgedAt == nil || !rv.JudgedAt.Equal(hostT0) {
		t.Errorf("agent row = %+v, want hosts 2 since t0, still judged at t0", rv)
	}
	if rv := running(t, s, "litellm")["1.0/"+SourceManual]; rv.Hosts != 0 || !rv.Since.Equal(hostT0) {
		t.Errorf("manual row touched: %+v", rv)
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
	rvs := running(t, s, "litellm")
	if kept, added := rvs["1.5/"+SourceAgent], rvs["1.6/"+SourceAgent]; kept.JudgedAt == nil ||
		!kept.JudgedAt.Equal(hostT0) || added.JudgedAt != nil {
		t.Errorf("kept %+v, added %+v; want judged at t0 and not judged", kept, added)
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
	if _, ok := running(t, s, "litellm")["1.0/"+SourceManual]; !ok {
		t.Error("manual row removed")
	}
}

func TestReassign(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	llm := img("llm", "", "")
	env := map[string]string{"LITELLM_VERSION": "1.5"}
	llm.VersionEnv = env
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{llm},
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
	if ims, _ := s.HostImages(ctx, h.ID); len(ims) != 1 || !reflect.DeepEqual(ims[0].VersionEnv, env) {
		t.Errorf("images = %+v, want the reported variables kept", ims)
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
}

// A socket that did not answer keeps its containers while an answering socket's absent ones go; past the drop age
// everything goes.
func TestPutHostReport_keepSocketsUntilDropAge(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "a")
	podman := img("db", "php", "8.3.1")
	podman.Socket = "/run/podman.sock"
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5"), podman},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "PyPI", Name: "litellm", Version: "1.5",
			ProductID: "litellm"}}}, hostT0, hostOld, hostOld)

	t1 := hostT0.Add(time.Hour)
	put(t, s, h.ID, HostReport{HasImages: true, KeepSockets: []string{"/run/podman.sock"}}, t1, t1, hostT0)
	if ims, _ := s.HostImages(ctx, h.ID); len(ims) != 1 || ims[0].Container != "db" {
		t.Fatalf("images inside the drop age = %+v, want only the failed socket's", ims)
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
	put(t, s, b.ID, HostReport{HasImages: true, Images: []HostImage{wpImage("wp", "1.7.0")}}, hostT0, hostOld, hostOld)

	// A report replaces the container's further products, and so does Reassign.
	put(t, s, a.ID, HostReport{HasImages: true, Images: []HostImage{img("wp", "php", "8.3.0")}}, hostT0, hostOld, hostOld)
	re := wpImage("wp", "1.8.0")
	re.HostID = b.ID
	if _, err := s.Reassign(ctx, []HostImage{re}, nil, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.8.0:1"}) {
		t.Errorf("after reassign: litellm agent rows = %v", got)
	}
}

// A product leaving the watchlist keeps the host's images and packages, unassigned, and drops its further-product
// rows and running versions.
func TestHosts_productRemoved(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "web1")
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{img("llm", "litellm", "1.5"), wpImage("wp", "1.7.0")},
		HasPackages: true, Packages: []HostPackage{{Ecosystem: "PyPI", Name: "litellm", Version: "1.5",
			ProductID: "litellm"}}}, hostT0, hostOld, hostOld)

	if _, err := s.SyncWatchlist(ctx, load(t, hostsWatchlistNoLiteLLM), hostT0); err != nil {
		t.Fatal(err)
	}
	if got := extraRows(t, s); len(got) != 0 {
		t.Errorf("further products after the product went = %v", got)
	}
	ims, _ := s.HostImages(ctx, h.ID)
	pkgs, _ := s.HostPackages(ctx, h.ID)
	if len(ims) != 2 || ims[0].ProductID != "" || ims[0].Version != "1.5" || ims[1].ProductID != "php" ||
		ims[1].Extra != nil || len(pkgs) != 1 || pkgs[0].ProductID != "" {
		t.Errorf("after product removal: images %+v, packages %+v", ims, pkgs)
	}
	if _, err := s.RecomputeAgentRunning(ctx, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM running_version WHERE source = 'agent'
		AND product_id = 'litellm'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d litellm agent rows remain, %v", n, err)
	}
}
