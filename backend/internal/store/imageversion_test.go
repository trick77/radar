package store

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

const (
	ivRepo = "docker.io/library/wordpress"
	ivA    = "sha256:aaaa"
	ivB    = "sha256:bbbb"
)

func TestImageVersion_roundTrip(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	if _, ok, err := s.ImageVersionOf(ctx, ivRepo, ivA, "litellm"); err != nil || ok {
		t.Fatalf("never asked: ok = %v, err = %v", ok, err)
	}

	miss := ImageVersion{Repository: ivRepo, Digest: ivA, ProductID: "litellm", Searched: 25, CheckedAt: hostT0}
	if changed, err := s.PutImageVersion(ctx, miss, nil, hostT0, hostOld); err != nil || changed {
		t.Fatalf("miss: changed = %v, err = %v", changed, err)
	}
	got, ok, err := s.ImageVersionOf(ctx, ivRepo, ivA, "litellm")
	if err != nil || !ok || got != miss {
		t.Fatalf("miss read back = %+v, %v, %v", got, ok, err)
	}

	// The same digest under another product is an answer of its own.
	later := hostT0.Add(7 * time.Hour)
	phpHit := ImageVersion{Repository: ivRepo, Digest: ivA, ProductID: "php", Version: "8.3.30", CheckedAt: later}
	if _, err := s.PutImageVersion(ctx, phpHit, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	// A later answer replaces the product's own, a hit included.
	again := ImageVersion{Repository: ivRepo, Digest: ivA, ProductID: "litellm", Version: "1.0.0",
		CheckedAt: later.Add(time.Hour)}
	if _, err := s.PutImageVersion(ctx, again, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.ImageVersionOf(ctx, ivRepo, ivA, "litellm"); got != again {
		t.Errorf("after a later answer = %+v, want %+v", got, again)
	}
	if got, _, _ := s.ImageVersionOf(ctx, ivRepo, ivA, "php"); got != phpHit {
		t.Errorf("php's answer = %+v, want it untouched %+v", got, phpHit)
	}

	other := ImageVersion{Repository: "ghcr.io/a/b", Digest: ivB, ProductID: "litellm", CheckedAt: hostT0}
	if _, err := s.PutImageVersion(ctx, other, nil, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	all, err := s.ImageVersions(ctx)
	if err != nil || !reflect.DeepEqual(all, []ImageVersion{again, phpHit, other}) {
		t.Errorf("ImageVersions = %+v, %v", all, err)
	}

	// Removing the product from the watchlist removes its answers.
	if err := s.SyncWatchlist(ctx, load(t, hostsWatchlistNoLiteLLM), later); err != nil {
		t.Fatal(err)
	}
	if all, err := s.ImageVersions(ctx); err != nil || !reflect.DeepEqual(all, []ImageVersion{phpHit}) {
		t.Errorf("after litellm left the watchlist = %+v, %v", all, err)
	}
}

func TestPutImageVersion_setsImagesAndRunning(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "web1")
	unknown := img("app", "litellm", "")
	unknown.Digest = ivA
	tagged := img("tagged", "litellm", "1.0.0")
	tagged.Digest = ivA
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{unknown, tagged}}, hostT0, hostOld, hostOld)

	unknown.HostID, tagged.HostID = h.ID, h.ID
	unknown.Version, unknown.VersionSource = "1.2.3", "digest"
	tagged.Version, tagged.VersionSource = "1.2.3", "digest" // has a version already: untouched
	changed, err := s.PutImageVersion(ctx, ImageVersion{Repository: "ghcr.io/x/app", Digest: ivA, ProductID: "litellm",
		Version: "1.2.3", CheckedAt: hostT0}, []HostImage{unknown, tagged}, hostT0, hostOld)
	if err != nil || !changed {
		t.Fatalf("changed = %v, err = %v", changed, err)
	}
	ims, err := s.HostImages(ctx, h.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ims[0].Version != "1.2.3" || ims[0].VersionSource != "digest" || ims[1].Version != "1.0.0" {
		t.Errorf("images = %+v", ims)
	}
	got := agentRows(t, s, "litellm")
	slices.Sort(got) // agentRows walks a map
	if !reflect.DeepEqual(got, []string{"1.0.0:1", "1.2.3:1"}) {
		t.Errorf("agent rows = %v", got)
	}
}

// A report mapped before the resolver's answer landed carries no version; it must not wipe the registry version.
func TestPutImages_keepsDigestVersionOfAnEarlierMapping(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "web1")
	report := func(product, digest, version string) HostReport {
		im := img("app", product, version)
		im.Image, im.Digest = "ghcr.io/x/app:latest", digest
		return HostReport{HasImages: true, Images: []HostImage{im}}
	}
	resolved := func() {
		t.Helper()
		ims, err := s.HostImages(ctx, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		im := ims[0]
		im.Version, im.VersionSource = "1.2.3", "digest"
		if _, err := s.PutImageVersion(ctx, ImageVersion{Repository: "ghcr.io/x/app", Digest: ivA,
			ProductID: "litellm", Version: "1.2.3", CheckedAt: hostT0}, []HostImage{im}, hostT0, hostOld); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() (string, string) {
		t.Helper()
		ims, err := s.HostImages(ctx, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ims[0].Version, ims[0].VersionSource
	}

	put(t, s, h.ID, report("litellm", ivA, ""), hostT0, hostOld, hostOld)
	resolved()
	// The next report was mapped while the lookup ran: no version, same product and digest.
	put(t, s, h.ID, report("litellm", ivA, ""), hostT0.Add(time.Minute), hostOld, hostOld)
	if v, src := stored(); v != "1.2.3" || src != "digest" {
		t.Errorf("same product and digest = %q, %q; want the registry version kept", v, src)
	}
	if got := agentRows(t, s, "litellm"); !reflect.DeepEqual(got, []string{"1.2.3:1"}) {
		t.Errorf("agent rows = %v", got)
	}

	for _, tc := range []struct {
		name                     string
		product, digest, version string
		wantVersion, wantSource  string
	}{
		{"a version of its own", "litellm", ivA, "1.3.0", "1.3.0", ""},
		{"another digest", "litellm", ivB, "", "", ""},
		{"another product", "php", ivA, "", "", ""},
	} {
		put(t, s, h.ID, report("litellm", ivA, ""), hostT0, hostOld, hostOld)
		resolved()
		put(t, s, h.ID, report(tc.product, tc.digest, tc.version), hostT0.Add(time.Minute), hostOld, hostOld)
		if v, src := stored(); v != tc.wantVersion || src != tc.wantSource {
			t.Errorf("%s = %q, %q; want %q, %q", tc.name, v, src, tc.wantVersion, tc.wantSource)
		}
	}
}

func TestDeleteOrphanImageVersions(t *testing.T) {
	s := hostStore(t)
	ctx := t.Context()
	h := addHost(t, s, "web1")
	used := img("app", "litellm", "")
	used.Digest = ivA
	put(t, s, h.ID, HostReport{HasImages: true, Images: []HostImage{used}}, hostT0, hostOld, hostOld)
	// The used digest under the image's product stays; the same digest under another product and an unused digest go.
	for _, iv := range []ImageVersion{
		{Repository: ivRepo, Digest: ivA, ProductID: "litellm"},
		{Repository: ivRepo, Digest: ivA, ProductID: "php"},
		{Repository: ivRepo, Digest: ivB, ProductID: "litellm"},
	} {
		iv.CheckedAt = hostT0
		if _, err := s.PutImageVersion(ctx, iv, nil, hostT0, hostOld); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteOrphanImageVersions(ctx)
	if err != nil || n != 2 {
		t.Fatalf("deleted %d, %v; want 2", n, err)
	}
	all, err := s.ImageVersions(ctx)
	if err != nil || len(all) != 1 || all[0].Digest != ivA || all[0].ProductID != "litellm" {
		t.Errorf("left = %+v, %v; want only the used digest of litellm", all, err)
	}
	if err := s.DeleteHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteOrphanImageVersions(ctx); err != nil || n != 1 {
		t.Errorf("after the host went: deleted %d, %v; want 1", n, err)
	}
}
