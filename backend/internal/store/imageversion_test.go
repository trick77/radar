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

	miss := ImageVersion{Repository: ivRepo, Digest: ivA, CheckedAt: hostT0}
	if changed, err := s.PutImageVersion(ctx, miss, nil, hostT0, hostOld); err != nil || changed {
		t.Fatalf("miss: changed = %v, err = %v", changed, err)
	}
	got, ok, err := s.ImageVersionOf(ctx, ivRepo, ivA)
	if err != nil || !ok || got != miss {
		t.Fatalf("miss read back = %+v, %v, %v", got, ok, err)
	}

	later := hostT0.Add(7 * time.Hour)
	hit := ImageVersion{Repository: ivRepo, Digest: ivA, Version: "6.9.1", CheckedAt: later}
	if _, err := s.PutImageVersion(ctx, hit, nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	// A miss after a hit leaves the hit: the digest's content cannot have changed.
	if _, err := s.PutImageVersion(ctx, ImageVersion{Repository: ivRepo, Digest: ivA, CheckedAt: later.Add(time.Hour)},
		nil, later, hostOld); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.ImageVersionOf(ctx, ivRepo, ivA); got != hit {
		t.Errorf("after a later miss = %+v, want the hit %+v", got, hit)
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
