package httpapi

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/trick77/radar/internal/store"
	"github.com/trick77/radar/internal/watch"
)

// setRunning posts a running-version change of product id.
func (fx *fixture) setRunning(id, from, to string) *httptest.ResponseRecorder {
	return fx.do(http.MethodPost, "/api/v1/products/"+id+"/running", map[string]string{"from": from, "to": to})
}

func versionsOf(p ProductRow) []string {
	out := []string{}
	for _, r := range p.Running {
		out = append(out, r.Version)
	}
	return out
}

// overviewRow is product id's row in GET /api/v1/overview.
func (fx *fixture) overviewRow(t *testing.T, id string) ProductRow {
	t.Helper()
	var ov Overview
	fx.getJSON(t, "/api/v1/overview", &ov)
	for _, p := range ov.Products {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no product %s in the overview", id)
	return ProductRow{}
}

func TestRunning_changes(t *testing.T) {
	for _, c := range []struct {
		name, id, from, to string
		want               []string
		first              bool
	}{
		{"replace", "boot", "3.4.1", "3.4.2", []string{"3.4.2"}, false},
		{"add", "boot", "", "3.5.0", []string{"3.5.0", "3.4.1"}, false},
		{"add the first", "quiet", "", "1.0.0", []string{"1.0.0"}, true},
		{"add a version there already", "boot", "", "3.4.1", []string{"3.4.1"}, false},
		{"remove", "php", "8.1.2", "", []string{"8.3.30"}, false},
		{"remove the last", "boot", "3.4.1", "", []string{}, false},
		{"never released", "boot", "3.4.1", "9.9.9-custom", []string{"9.9.9-custom"}, false},
		{"v stays outside go and github", "boot", "3.4.1", "v3.4.2", []string{"v3.4.2"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newFixture(t)
			changes, cancel, _ := fx.hub.h.Subscribe("")
			defer cancel()
			rec := fx.setRunning(c.id, c.from, c.to)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
			}
			var d ProductDetail
			decode(t, rec, &d)
			if got := versionsOf(d.Product); d.Product.ID != c.id || !reflect.DeepEqual(got, c.want) {
				t.Errorf("answer = %s %v, want %s %v", d.Product.ID, got, c.id, c.want)
			}
			if got := versionsOf(fx.overviewRow(t, c.id)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("overview = %v, want %v", got, c.want)
			}
			select {
			case <-changes:
			default:
				t.Error("no change published")
			}
			if !reflect.DeepEqual(fx.kicks, []bool{c.first}) {
				t.Errorf("kicks = %v, want one with %v", fx.kicks, c.first)
			}
		})
	}
}

// The first version by hand is not the product's first one when an agent reports another.
func TestRunning_agentVersionIsNotFirst(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.inv.Ingest(ctx, fx.host, reportOf("1.99.0")))
	for _, c := range [][2]string{{"1.98.4", ""}, {"", "2.0.0"}} {
		if rec := fx.setRunning("litellm", c[0], c[1]); rec.Code != http.StatusOK {
			t.Fatalf("%v = %d %s", c, rec.Code, rec.Body.String())
		}
	}
	if !reflect.DeepEqual(fx.kicks, []bool{false, false}) {
		t.Errorf("kicks = %v, want none full", fx.kicks)
	}
	// A version only an agent reports cannot be removed by hand.
	wantError(t, fx.setRunning("litellm", "1.99.0", ""), http.StatusConflict, "1.99.0 is not a version set by hand")
}

// goProducts replaces the fixture's watchlist by a go and a github product running 3.0.0.
func (fx *fixture) goProducts(t *testing.T) {
	t.Helper()
	_, err := fx.st.SyncWatchlist(ctx, watch.Watchlist{Products: []watch.Product{
		{ID: "gomod", Name: "Go module", Kind: watch.KindGo, Package: "example.org/mod", Running: []string{"3.0.0"}},
		{ID: "ghrel", Name: "GitHub app", Kind: watch.KindGitHub, Repo: "acme/app", Running: []string{"3.0.0"}},
	}}, now)
	must(t, err)
}

func TestRunning_goVersionPrefix(t *testing.T) {
	fx := newFixture(t)
	fx.goProducts(t)
	for _, id := range []string{"gomod", "ghrel"} {
		if rec := fx.setRunning(id, "v3.0.0", "v3.1.0"); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", id, rec.Code, rec.Body.String())
		}
		rvs, err := fx.st.Running(ctx, id)
		must(t, err)
		if len(rvs) != 1 || rvs[0].Version != "3.1.0" || rvs[0].Source != store.SourceManual {
			t.Errorf("%s stored = %+v, want 3.1.0", id, rvs)
		}
		wantError(t, fx.setRunning(id, "3.1.0", "V3.1.0"), http.StatusBadRequest, "from and to are the same version")
		wantError(t, fx.setRunning(id, "3.1.0", "v"), http.StatusBadRequest, "to is not a version")
		wantError(t, fx.setRunning(id, "3.1.0", "v 4"), http.StatusBadRequest, "to has surrounding whitespace")
	}
}

// from names a stored row whatever it looks like: exactly as sent first, then without the "v" the store drops.
func TestRunning_storedFrom(t *testing.T) {
	long := strings.Repeat("9", 65)
	for _, c := range []struct {
		name     string
		stored   []string
		from, to string
		want     []string
	}{
		{"remove a stored v", []string{"v4.5.15"}, "v4.5.15", "", []string{}},
		{"replace a stored v", []string{"v4.5.15"}, "v4.5.15", "v4.6.0", []string{"4.6.0"}},
		{"replace a stored v by the same without", []string{"v4.5.15"}, "v4.5.15", "4.5.15", []string{"4.5.15"}},
		{"the exact row goes first", []string{"4.5.15", "v4.5.15"}, "v4.5.15", "", []string{"4.5.15"}},
		{"else the trimmed one", []string{"4.5.15"}, "v4.5.15", "", []string{}},
		{"remove an over-long one", []string{long}, long, "", []string{}},
		{"remove one with a control character", []string{"3.4\x1b.2"}, "3.4\x1b.2", "", []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newFixture(t)
			fx.goProducts(t)
			for i, v := range c.stored {
				from := ""
				if i == 0 {
					from = "3.0.0"
				}
				_, err := fx.st.SetManualRunning(ctx, "ghrel", from, v, now)
				must(t, err)
			}
			if rec := fx.setRunning("ghrel", c.from, c.to); rec.Code != http.StatusOK {
				t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
			}
			rvs, err := fx.st.Running(ctx, "ghrel")
			must(t, err)
			got := []string{}
			for _, rv := range rvs {
				got = append(got, rv.Version)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("stored = %q, want %q", got, c.want)
			}
		})
	}

	fx := newFixture(t)
	fx.goProducts(t)
	wantError(t, fx.setRunning("ghrel", "v3.0.0", "v3.0.0"), http.StatusBadRequest, "from and to are the same version")
	// A bare "v" is no row, and must not turn into an add.
	wantError(t, fx.setRunning("ghrel", "v", "4.0.0"), http.StatusConflict, "v is not a version set by hand")
	wantError(t, fx.setRunning("ghrel", "v2.0.0", ""), http.StatusConflict, "v2.0.0 is not a version set by hand")
}

func TestRunning_refusals(t *testing.T) {
	fx := newFixture(t)
	fx.ownImages(t)
	before := dumpTables(t, fx.st)
	long := strings.Repeat("ü", 65)
	for _, c := range []struct {
		name, id, from, to string
		status             int
		msg                string
	}{
		{"own image", ownRadar, "", "1.5.0", http.StatusBadRequest, "versions of an own image come from its hosts"},
		{"unknown product", "nope", "", "1.0", http.StatusNotFound, "not found"},
		{"unknown product, bad body", "nope", "", "", http.StatusNotFound, "not found"},
		{"from not running", "boot", "3.3.0", "3.4.2", http.StatusConflict, "3.3.0 is not a version set by hand"},
		{"both empty", "boot", "", "", http.StatusBadRequest, "from and to are both empty"},
		{"same", "boot", "3.4.1", "3.4.1", http.StatusBadRequest, "from and to are the same version"},
		{"to whitespace", "boot", "", " 3.4.2", http.StatusBadRequest, "to has surrounding whitespace"},
		{"only whitespace", "boot", "3.4.1", " ", http.StatusBadRequest, "to has surrounding whitespace"},
		{"from whitespace", "boot", "3.4.1\n", "", http.StatusConflict, "3.4.1\n is not a version set by hand"},
		{"to too long", "boot", "", long, http.StatusBadRequest, "to is longer than 64 characters"},
		{"from too long", "boot", long, "", http.StatusConflict, long + " is not a version set by hand"},
		{"to control", "boot", "", "3.4\x00.2", http.StatusBadRequest, "to contains a control character"},
	} {
		t.Run(c.name, func(t *testing.T) {
			wantError(t, fx.setRunning(c.id, c.from, c.to), c.status, c.msg)
		})
	}
	wantError(t, fx.anon(http.MethodPost, "/api/v1/products/boot/running", map[string]string{"to": "3.4.2"}),
		http.StatusUnauthorized, "")
	if len(fx.kicks) != 0 {
		t.Errorf("kicks = %v, want none", fx.kicks)
	}
	if after := dumpTables(t, fx.st); after != before {
		t.Error("a refused request changed the store")
	}
	// The length counts characters, not bytes.
	if rec := fx.setRunning("boot", "", long[:len(long)-len("ü")]); rec.Code != http.StatusOK {
		t.Errorf("64 characters = %d %s", rec.Code, rec.Body.String())
	}
}

func TestRunningRow_manualAndPending(t *testing.T) {
	fx := newFixture(t)
	must(t, fx.inv.Ingest(ctx, fx.host, reportOf("1.99.0")))
	type flags struct{ Manual, Reported, Pending bool }
	check := func(when string, want map[string]flags) {
		t.Helper()
		var d ProductDetail
		fx.getJSON(t, "/api/v1/products/litellm", &d)
		for where, row := range map[string]ProductRow{"product": d.Product, "overview": fx.overviewRow(t, "litellm")} {
			got := map[string]flags{}
			for _, r := range row.Running {
				got[r.Version] = flags{r.Manual, r.Reported, r.Pending}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %s = %+v, want %+v", when, where, got, want)
			}
		}
	}
	check("unjudged", map[string]flags{"1.98.4": {true, false, true}, "1.99.0": {false, true, true}})
	must(t, fx.st.MarkJudged(ctx, "litellm", []string{"1.99.0"}, now))
	check("agent's judged", map[string]flags{"1.98.4": {true, false, true}, "1.99.0": {false, true, false}})

	// A judged row of any source settles the version: the manual one added now is not judged itself.
	if rec := fx.setRunning("litellm", "", "1.99.0"); rec.Code != http.StatusOK {
		t.Fatalf("add = %d %s", rec.Code, rec.Body.String())
	}
	check("both sources", map[string]flags{"1.98.4": {true, false, true}, "1.99.0": {true, true, false}})

	// Offline nothing is ever judged, so nothing waits; a change works without a poller too.
	fx.h = New(Deps{Log: quiet(), Dist: built, Store: fx.st, AdminToken: adminToken})
	check("offline", map[string]flags{"1.98.4": {true, false, false}, "1.99.0": {true, true, false}})
	if rec := fx.setRunning("litellm", "1.98.4", ""); rec.Code != http.StatusOK {
		t.Fatalf("offline remove = %d %s", rec.Code, rec.Body.String())
	}
	check("offline removed", map[string]flags{"1.99.0": {true, true, false}})
}
