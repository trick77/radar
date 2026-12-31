package poll

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/registry"
	"github.com/trick77/radar/internal/sbom"
	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/repofile"
	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/vercmp"
)

// deploys is the release to deploy per component with an open finding of the own image.
func (e *env) deploys(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, f := range e.findings(t, store.FindingQuery{ProductID: ownID}) {
		out[f.Component] = f.Deploy
	}
	return out
}

// releaseImage is image with a version label.
func releaseImage(version, rev string, pkgs ...sbom.Package) ImageContent {
	c := image(rev, pkgs...)
	c.Labels[labelVersion] = version
	return c
}

// A finding names the newest release once that no longer has the vuln, also when no fixed version is known; not one the
// release still has, nor one it cannot tell. A release not read completely says nothing, until the slow pass reads it.
func TestOwnImageDeploy(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = releaseImage("1.0.0", rev1, baseSBOM...)
	e.src.npm["trick77/radar@"+rev1] = []repofile.Package{{Name: "left-pad", Version: "1.2.0"}}
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.src.latest = "sha256:d1"
	e.scan(t)
	none := map[string]string{"golang.org/x/net": "", "golang.org/x/text": "", "stdlib": "", "deb:openssl": "",
		"npm:left-pad": ""}
	if got := e.deploys(t); !maps.Equal(got, none) {
		t.Fatalf("nothing newer: deploys = %q", got)
	}

	e.src.mu.Lock()
	e.src.latest = "sha256:d2"
	e.src.content["sha256:d2"] = releaseImage("1.1.0", rev2, // x/text is gone
		sbom.Package{Ecosystem: "Go", Name: "golang.org/x/net", Version: "v0.23.0"},
		sbom.Package{Ecosystem: "Go", Name: "stdlib", Version: "1.22.2"},
		sbom.Package{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1"})
	e.src.npm["trick77/radar@"+rev2] = []repofile.Package{{Name: "left-pad", Version: "1.3.1"}}
	e.src.npmErr["trick77/radar@"+rev2] = errors.New("github: status 502")
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)
	if got := e.deploys(t); !maps.Equal(got, none) {
		t.Errorf("lockfile not read: deploys = %q", got)
	}

	e.src.mu.Lock()
	delete(e.src.npmErr, "trick77/radar@"+rev2)
	e.src.mu.Unlock()
	before, _, _ := e.src.counts()
	e.run(t, e.p.PassFast)
	if after, _, _ := e.src.counts(); after != before {
		t.Errorf("the fast pass read the failed release again")
	}
	e.run(t, e.p.PassSlow)
	want := map[string]string{"golang.org/x/net": "1.1.0", "golang.org/x/text": "1.1.0", "stdlib": "", "deb:openssl": "",
		"npm:left-pad": "1.1.0"}
	if got := e.deploys(t); !maps.Equal(got, want) {
		t.Errorf("deploys = %q\nwant      %q", got, want)
	}

	// A registry that fails leaves what is known; a release run again (another digest) is read again.
	e.src.mu.Lock()
	e.src.latestErr = errors.New("registry ghcr.io: status 503")
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)
	if got := e.deploys(t); !maps.Equal(got, want) {
		t.Errorf("registry down: deploys = %q", got)
	}
	e.src.mu.Lock()
	e.src.latest, e.src.latestErr = "sha256:d3", nil
	e.src.content["sha256:d3"] = releaseImage("1.1.0", rev2, baseSBOM[3])
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)
	if got := e.deploys(t); got["golang.org/x/net"] != "" || got["stdlib"] != "1.1.0" {
		t.Errorf("another digest: deploys = %q", got)
	}

	// Rolled back: latest is older than what runs.
	e.src.mu.Lock()
	e.src.latest = "sha256:d4"
	e.src.content["sha256:d4"] = releaseImage("0.9.0", rev2)
	e.src.mu.Unlock()
	e.run(t, e.p.PassFast)
	if got := e.deploys(t); !maps.Equal(got, none) {
		t.Errorf("latest is older: deploys = %q", got)
	}
}

// A release that stays unreadable is one failure of the registry, not one per slow pass with a healthy source between;
// a login lost after the scan fails it too.
func TestImageReleaseUnread(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = releaseImage("1.0.0", rev1, baseSBOM...)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.src.latest = "sha256:d2"
	e.src.inspectErr["sha256:d2"] = errors.New("registry ghcr.io: status 500")
	e.scan(t)
	for range 2 {
		e.run(t, e.p.PassSlow)
		e.run(t, e.p.PassFast)
		if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "status 500") {
			t.Errorf("registry state = %+v, want the failure", st)
		}
	}
	if as := e.activity(t, "source-error"); len(as) != 1 {
		t.Errorf("activity = %+v, want one failure", as)
	}

	e.src.mu.Lock()
	e.src.latestErr = fmt.Errorf("registry ghcr.io: %w", registry.ErrLoginRequired)
	e.src.mu.Unlock()
	e.run(t, e.p.PassSlow)
	if st := e.state(t, SrcRegistry); !strings.Contains(st.ErrText, "set BACKEND_REGISTRY_AUTH for ghcr.io") {
		t.Errorf("registry state = %+v, want the lost login", st)
	}
}

// The own copy and the one in programs from upstream are fixed apart, so a vuln in the other copy does not count, but
// only where the running version has it as a finding of its own.
func TestLeftInRelease(t *testing.T) {
	adv := bundledAdv("GO-1", source.SeverityHigh, goStd, vercmp.Range{Fixed: "1.27.5"})
	idx := recordIndex{goStd: {{vulnID: "GO-1", adv: adv}}}
	std := func(v, upstream string) store.Bundled {
		return store.Bundled{Component: "stdlib", Ecosystem: "Go", Name: "stdlib", Version: v, Upstream: upstream}
	}
	for _, tt := range []struct {
		name          string
		pkgs          []store.Bundled
		own, upstream bool // whether the vuln is left in that copy
	}{
		{"ours raised", []store.Bundled{std("1.27.5", ""), std("1.27.4", "cosign")}, false, true},
		{"upstream's raised", []store.Bundled{std("1.27.4", ""), std("1.27.5", "cosign")}, true, false},
		{"one of ours left", []store.Bundled{std("1.27.4", ""), std("1.27.5", "")}, true, false},
	} {
		for upstream, want := range map[bool]bool{false: tt.own, true: tt.upstream} {
			rel := store.ImageRelease{Packages: tt.pkgs}
			if left, known := leftInRelease(idx, rel, goStd, upstream, map[string]bool{"GO-1": true}); !known ||
				left["GO-1"] != want {
				t.Errorf("%s, upstream %v: left = %v, known %v; want left %v", tt.name, upstream, left, known, want)
			}
			// Running, one copy for both: what is left in either is left of it.
			if left, _ := leftInRelease(idx, rel, goStd, upstream, nil); !left["GO-1"] {
				t.Errorf("%s, upstream %v, shared before: left = %v", tt.name, upstream, left)
			}
		}
	}
}
