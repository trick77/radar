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
	if _, ok, err := s.ImageVersionOf(ctx, ivRepo, ivA); err != nil || ok {
		t.Fatalf("never asked: ok = %v, err = %v", ok, err)
	}

	miss := ImageVersion{Repository: ivRepo, Digest: ivA, Searched: 25, CheckedAt: hostT0}
	if changed, err := s.PutImageVersion(ctx, miss, nil, hostT0, hostOld); err != nil || changed {
		t.Fatalf("miss: changed = %v, err = %v", changed, err)
	}
	got, ok, err := s.ImageVersionOf(ctx, ivRepo, ivA)
	if err != nil || !ok || got != miss {
		t.Fatalf("miss read back = %+v, %v, %v", got, ok, err)
	}

	// A miss after a hit replaces it: the resolver asks again only when the hit no longer fits the image's product.
	later := hostT0.Add(7 * time.Hour)
	if _, err := s.PutImageVersion(ctx, ImageVersion{Repository: ivRepo, Digest: ivA, Version: "6.9.1",
		CheckedAt: later}, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	again := ImageVersion{Repository: ivRepo, Digest: ivA, CheckedAt: later.Add(time.Hour)}
	if _, err := s.PutImageVersion(ctx, again, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.ImageVersionOf(ctx, ivRepo, ivA); got != again {
		t.Errorf("after a later miss = %+v, want %+v", got, again)
	}
	hit := ImageVersion{Repository: ivRepo, Digest: ivA, Version: "7.0.0", CheckedAt: later.Add(2 * time.Hour)}
	if _, err := s.PutImageVersion(ctx, hit, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}

	other := ImageVersion{Repository: "ghcr.io/a/b", Digest: ivB, CheckedAt: hostT0}
	if _, err := s.PutImageVersion(ctx, other, nil, hostT0, hostOld); err != nil {
		t.Fatal(err)
	}
	all, err := s.ImageVersions(ctx)
	if err != nil || !reflect.DeepEqual(all, []ImageVersion{hit, other}) {
		t.Errorf("ImageVersions = %+v, %v", all, err)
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
	changed, err := s.PutImageVersion(ctx, ImageVersion{Repository: "ghcr.io/x/app", Digest: ivA, Version: "1.2.3",
		CheckedAt: hostT0}, []HostImage{unknown, tagged}, hostT0, hostOld)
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
		if _, err := s.PutImageVersion(ctx, ImageVersion{Repository: "ghcr.io/x/app", Digest: ivA, Version: "1.2.3",
			CheckedAt: hostT0}, []HostImage{im}, hostT0, hostOld); err != nil {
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
	for _, d := range []string{ivA, ivB} {
		if _, err := s.PutImageVersion(ctx, ImageVersion{Repository: ivRepo, Digest: d, CheckedAt: hostT0}, nil,
			hostT0, hostOld); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteOrphanImageVersions(ctx)
	if err != nil || n != 1 {
		t.Fatalf("deleted %d, %v; want 1", n, err)
	}
	all, err := s.ImageVersions(ctx)
	if err != nil || len(all) != 1 || all[0].Digest != ivA {
		t.Errorf("left = %+v, %v; want only the used digest", all, err)
	}
	if err := s.DeleteHost(ctx, "web1"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.DeleteOrphanImageVersions(ctx); err != nil || n != 1 {
		t.Errorf("after the host went: deleted %d, %v; want 1", n, err)
	}
}
