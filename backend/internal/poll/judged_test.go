package poll

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/bom"
	"github.com/trick77/radar/internal/store"
)

// judgedAt maps a product's running versions to when they were judged, nil while they were not.
func (e *env) judgedAt(t *testing.T, productID string) map[string]*time.Time {
	t.Helper()
	rs, err := e.st.Running(ctx, productID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*time.Time{}
	for _, r := range rs {
		out[r.Version] = r.JudgedAt
	}
	return out
}

// wantJudged checks that version is running and was judged at want; the zero time means not judged.
func (e *env) wantJudged(t *testing.T, productID, version string, want time.Time) {
	t.Helper()
	at, ok := e.judgedAt(t, productID)[version]
	switch {
	case !ok:
		t.Errorf("%s %s is not running", productID, version)
	case want.IsZero() && at != nil:
		t.Errorf("%s %s judged at %v, want not judged", productID, version, at)
	case !want.IsZero() && (at == nil || !at.Equal(want)):
		t.Errorf("%s %s judged at %v, want %v", productID, version, at, want)
	}
}

// midPass calls a hook during the fast advisory fetch of a product and during an image read.
type midPass struct {
	*fake
	advisories, inspect func()
}

func (m *midPass) Advisories(ctx context.Context, p store.Product, ts []Target, since time.Time) (map[string][]source.Advisory, error) {
	if since.IsZero() && m.advisories != nil {
		m.advisories()
	}
	return m.fake.Advisories(ctx, p, ts, since)
}

func (m *midPass) InspectImage(ctx context.Context, repository, digest, arch string) (ImageContent, error) {
	if m.inspect != nil {
		m.inspect()
	}
	return m.fake.InspectImage(ctx, repository, digest, arch)
}

func TestFastPassMarksJudged(t *testing.T) {
	e := newEnv(t, litellmProduct, javaProduct)
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	e.wantJudged(t, "litellm", "1.82.0", first)
	e.wantJudged(t, "java", "25.0.5", first)

	e.run(t, e.p.PassFast)
	e.wantJudged(t, "litellm", "1.82.0", first)
	e.wantJudged(t, "java", "25.0.5", first)
}

func TestFailedAdvisoriesAreNotJudged(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.src.advErr[SrcGHSA] = errors.New("status 502")
	e.run(t, e.p.PassFast)
	e.wantJudged(t, "litellm", "1.82.0", time.Time{})

	delete(e.src.advErr, SrcGHSA)
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	e.wantJudged(t, "litellm", "1.82.0", first)
}

// bootErr fails the BOM fetch of single Boot versions.
type bootErr struct {
	*fake
	errs map[string]error
}

func (b *bootErr) BootVersions(ctx context.Context, v string, ts []Target) (map[string]string, error) {
	if err := b.errs[v]; err != nil {
		return nil, err
	}
	return b.fake.BootVersions(ctx, v, ts)
}

// Without its BOM a Boot version's managed components were not judged; one that has no BOM upstream never will have
// one and must not wait forever.
func TestFailedBootBOMIsNotJudged(t *testing.T) {
	prod := bootProduct
	prod.Running = []string{"3.4.0", "3.4.1", "3.4.99"}
	e := newEnv(t, prod)
	src := &bootErr{fake: e.src, errs: map[string]error{
		"3.4.1":  errors.New("status 502"),
		"3.4.99": fmt.Errorf("boot 3.4.99: %w", bom.ErrNoRelease),
	}}
	e.p.o.Sources = src
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	e.wantJudged(t, "spring", "3.4.0", first)
	e.wantJudged(t, "spring", "3.4.1", time.Time{})
	e.wantJudged(t, "spring", "3.4.99", first)

	delete(src.errs, "3.4.1")
	e.run(t, e.p.PassFast)
	e.wantJudged(t, "spring", "3.4.0", first)
	e.wantJudged(t, "spring", "3.4.1", e.clk.Now())
}

// A version added while its product is being fetched was not part of the fetch: the next fast pass judges it.
func TestVersionAddedMidPassIsJudgedByTheNext(t *testing.T) {
	e := newEnv(t, litellmProduct)
	src := &midPass{fake: e.src}
	src.advisories = func() {
		if _, err := e.st.SetManualRunning(ctx, "litellm", "", "1.83.0", e.clk.Now()); err != nil {
			t.Error(err)
		}
	}
	e.p.o.Sources = src
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	e.wantJudged(t, "litellm", "1.82.0", first)
	e.wantJudged(t, "litellm", "1.83.0", time.Time{})

	src.advisories = nil
	before := e.changes.Load()
	e.run(t, e.p.PassFast)
	e.wantJudged(t, "litellm", "1.82.0", first)
	e.wantJudged(t, "litellm", "1.83.0", e.clk.Now())
	if n := e.changes.Load() - before; n != 1 {
		t.Errorf("OnChange calls of the pass that judged a version = %d, want 1", n)
	}
}

func TestOnlyTheFastPassMarksJudged(t *testing.T) {
	e := newEnv(t, litellmProduct)
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	e.wantJudged(t, "litellm", "1.82.0", time.Time{})

	// Nor after a fast pass that succeeded, for a version added since.
	e.run(t, e.p.PassFast)
	if _, err := e.st.SetManualRunning(ctx, "litellm", "", "1.83.0", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	e.run(t, e.p.PassSlow)
	e.run(t, e.p.PassDaily)
	e.wantJudged(t, "litellm", "1.83.0", time.Time{})
}

// An own image's version is judged once its content was read and the bundled advisories were fetched.
func TestOwnImageJudged(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	e.src.batchErr = errors.New("status 502")
	e.run(t, e.p.PassFast)
	e.wantJudged(t, ownID, "1.0.0", time.Time{})

	e.src.batchErr = nil
	e.run(t, e.p.PassFast)
	e.wantJudged(t, ownID, "1.0.0", e.clk.Now())
}

// An own-image version reported while the images are read has no content yet: the next fast pass judges it.
func TestOwnImageReportedMidPassIsJudgedByTheNext(t *testing.T) {
	e := newOwnEnv(t)
	e.src.content["sha256:d1"] = image(rev1, baseSBOM...)
	e.src.content["sha256:d2"] = image(rev2, baseSBOM...)
	e.reportOwn(t, "a", "amd64", map[string]string{"sha256:d1": "1.0.0"})
	src := &midPass{fake: e.src}
	src.inspect = func() { e.reportOwn(t, "b", "amd64", map[string]string{"sha256:d2": "1.1.0"}) }
	e.p.o.Sources = src
	e.run(t, e.p.PassFast)
	first := e.clk.Now()
	e.wantJudged(t, ownID, "1.0.0", first)
	e.wantJudged(t, ownID, "1.1.0", time.Time{})

	src.inspect = nil
	e.run(t, e.p.PassFast)
	e.wantJudged(t, ownID, "1.0.0", first)
	e.wantJudged(t, ownID, "1.1.0", e.clk.Now())
}
