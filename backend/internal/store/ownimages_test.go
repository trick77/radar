package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"
)

const ownImage = "ghcr.io/trick77/radar-agent"

// imageStore is a store with the watchlist product php and the image product trick77-radar-agent.
func imageStore(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	if _, err := s.SyncWatchlist(t.Context(), load(t, hostsWatchlistNoLiteLLM), t0); err != nil {
		t.Fatal(err)
	}
	addImageProduct(t, s, "trick77-radar-agent", ownImage)
	return s
}

func addImageProduct(t *testing.T, s *Store, id, image string) {
	t.Helper()
	name := image[strings.LastIndex(image, "/")+1:]
	if created, err := s.UpsertImageProduct(t.Context(), ImageProduct{ID: id, Name: name, Image: image}, t0); err != nil ||
		!created {
		t.Fatalf("upsert %s = %v, %v", id, created, err)
	}
}

// dump is every row of query, each as one line of its values joined by "|", NULL as "NULL".
func dump(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		line := make([]string, len(vals))
		for i, v := range vals {
			switch v := v.(type) {
			case nil:
				line[i] = "NULL"
			case []byte:
				line[i] = string(v)
			default:
				line[i] = fmt.Sprint(v)
			}
		}
		out = append(out, strings.Join(line, "|"))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// Migration 0015 rebuilds component for its new role and must keep every component, package, finding and baseline
// row with its id: dropping component cascades to component_package.
func TestMigration0015_keepsComponentRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "radar.db")
	db, err := sql.Open("sqlite3", sqlitex.DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	files, err := migrate.Files(Migrations())
	if err != nil {
		t.Fatal(err)
	}
	before := fstest.MapFS{}
	for _, f := range files {
		if f.Version >= 15 {
			continue
		}
		body, err := fs.ReadFile(Migrations(), f.Name)
		if err != nil {
			t.Fatal(err)
		}
		before[f.Name] = &fstest.MapFile{Data: body}
	}
	if len(before) != 14 {
		t.Fatalf("%d migrations before 0015, want 14", len(before))
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO product (id, name, kind, position, first_seen, baseline_at) VALUES ('boot', 'Boot', 'maven-boot', 0,
			1, 2), ('wp', 'WP', 'wordpress', 1, 1, NULL)`,
		`INSERT INTO component (id, product_id, name, role) VALUES (7, 'boot', 'spring-boot', 'self'),
			(9, 'boot', 'tomcat', 'managed'), (12, 'wp', 'wp', 'self'), (40, 'wp', 'elementor', 'plugin')`,
		`INSERT INTO component_package (component_id, ecosystem, name) VALUES (7, 'Maven', 'g:spring-boot'),
			(9, 'Maven', 'g:tomcat-core'), (9, 'Maven', 'g:tomcat-el'), (12, 'WordPress', 'core'),
			(40, 'WordPress-plugin', 'elementor')`,
		`INSERT INTO vuln (id, first_seen) VALUES ('CVE-2026-1', 1)`,
		`INSERT INTO finding (id, vuln_id, product_id, component, running, version, verdict, level, first_seen,
			last_seen) VALUES (5, 'CVE-2026-1', 'boot', 'tomcat', '3.4.0', '10.1', 'affected', 'now', 1, 1)`,
		`INSERT INTO mute (finding_id, muted_at, level) VALUES (5, 3, 'now')`,
		`INSERT INTO component_baseline (product_id, component, baseline_at) VALUES ('boot', 'spring-boot', 2),
			('boot', 'tomcat', 2)`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	queries := []string{
		`SELECT id, product_id, name, role FROM component ORDER BY id`,
		`SELECT component_id, ecosystem, name FROM component_package ORDER BY 1, 2, 3`,
		`SELECT id, vuln_id, product_id, component, level FROM finding ORDER BY id`,
		`SELECT finding_id, level FROM mute ORDER BY 1`,
		`SELECT product_id, component, baseline_at FROM component_baseline ORDER BY 1, 2`,
		`SELECT id, baseline_at FROM product ORDER BY id`,
	}
	want := make([][]string, len(queries))
	for i, q := range queries {
		want[i] = dump(t, db, q)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	for i, q := range queries {
		if got := dump(t, s.DB(), q); !reflect.DeepEqual(got, want[i]) {
			t.Errorf("%s after 0015 = %v, want %v", q, got, want[i])
		}
	}
	if got := dump(t, s.DB(), `SELECT name FROM sqlite_master WHERE name LIKE '%_copy'`); len(got) != 0 {
		t.Errorf("copies left: %v", got)
	}
	if got := dump(t, s.DB(), `SELECT id, origin, image FROM product ORDER BY id`); !reflect.DeepEqual(got,
		[]string{"boot|file|", "wp|file|"}) {
		t.Errorf("products after 0015 = %q", got)
	}
	// The rebuilt tables still enforce their constraints and the cascade.
	ctx := t.Context()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO component (product_id, name, role) VALUES ('wp', 'x', 'bundled')`); err != nil {
		t.Errorf("bundled role refused: %v", err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO component (product_id, name, role) VALUES ('wp', 'y', 'other')`); err == nil {
		t.Error("an unknown role was accepted")
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO component (product_id, name, role) VALUES ('wp', 'wp', 'self')`); err == nil {
		t.Error("a duplicate component name was accepted")
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO component_package (component_id, ecosystem, name)
		VALUES (999, 'Go', 'x')`); err == nil {
		t.Error("a package of a missing component was accepted")
	}
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM product WHERE id = 'boot'`); err != nil {
		t.Fatal(err)
	}
	if got := dump(t, s.DB(), `SELECT component_id FROM component_package WHERE component_id IN (7, 9)`); len(got) != 0 {
		t.Errorf("packages of a deleted product left: %v", got)
	}
}

func TestUpsertImageProduct(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(ps, func(p Product) string { return p.ID }); !reflect.DeepEqual(got, []string{"php", "trick77-radar-agent"}) {
		t.Fatalf("products = %v", got)
	}
	want := Product{ID: "trick77-radar-agent", Name: "radar-agent", Kind: KindImage, Origin: OriginImage, Image: ownImage,
		Position: imagePosition, FirstSeen: t0}
	if !reflect.DeepEqual(ps[1], want) {
		t.Errorf("image product = %+v\nwant %+v", ps[1], want)
	}
	if ps[0].Origin != OriginFile || ps[0].Image != "" {
		t.Errorf("watchlist product = %+v", ps[0])
	}

	if err := s.SetBaseline(ctx, "trick77-radar-agent", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	created, err := s.UpsertImageProduct(ctx, ImageProduct{ID: "trick77-radar-agent", Name: "Agent", Image: ownImage},
		t0.Add(time.Hour))
	if err != nil || created {
		t.Fatalf("second upsert = %v, %v", created, err)
	}
	ps, _ = s.Products(ctx)
	if p := ps[1]; p.Name != "Agent" || !p.FirstSeen.Equal(t0) || p.BaselineAt == nil ||
		!p.BaselineAt.Equal(t0.Add(time.Minute)) {
		t.Errorf("after second upsert = %+v", p)
	}

	for _, p := range []ImageProduct{
		{ID: "php", Name: "php", Image: "ghcr.io/trick77/php"},
		{ID: "trick77-radar-agent", Name: "radar-agent", Image: "ghcr.io/other/radar-agent"},
	} {
		if _, err := s.UpsertImageProduct(ctx, p, t0); !errors.Is(err, ErrProductTaken) {
			t.Errorf("upsert %+v = %v, want ErrProductTaken", p, err)
		}
	}
	ps, _ = s.Products(ctx)
	if ps[0].Kind != "php" || ps[0].Origin != OriginFile || ps[1].Image != ownImage {
		t.Errorf("a refused upsert changed a product: %+v", ps)
	}
}

func TestSetProductRepo(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	for _, id := range []string{"trick77-radar-agent", "php"} {
		if err := s.SetProductRepo(ctx, id, "trick77/radar"); err != nil {
			t.Fatal(err)
		}
	}
	ps, _ := s.Products(ctx)
	if ps[0].Repo != "" || ps[1].Repo != "trick77/radar" {
		t.Errorf("repos = %q, %q; want only the image product's set", ps[0].Repo, ps[1].Repo)
	}
}

// count is the single number query returns.
func count(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeleteUncoveredImageProducts(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	addImageProduct(t, s, "other-tool", "ghcr.io/other/tool")
	vulnID, _ := upsert(t, s, source.Advisory{Source: "osv", ID: "GO-2026-1"}, t0)
	for _, id := range []string{"trick77-radar-agent", "other-tool"} {
		if err := s.SetBundled(ctx, id, "1.0", PartSBOM, []Bundled{{Component: "golang.org/x/net", Ecosystem: "Go",
			Name: "golang.org/x/net", Version: "0.1.0"}}); err != nil {
			t.Fatal(err)
		}
		f := Finding{VulnID: vulnID, ProductID: id, Component: "golang.org/x/net", Running: "1.0", Version: "0.1.0",
			Verdict: VerdictAffected, Level: LevelSoon, FirstSeen: t0, LastSeen: t0}
		if _, _, err := s.SaveFinding(ctx, &f); err != nil {
			t.Fatal(err)
		}
		if err := s.PutImageScan(ctx, ImageScan{ProductID: id, Digest: "sha256:" + id, SBOMStatus: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	deleted, err := s.DeleteUncoveredImageProducts(ctx, func(image string) bool {
		asked = append(asked, image)
		return strings.HasPrefix(image, "ghcr.io/trick77/")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(deleted, []string{"other-tool"}) {
		t.Errorf("deleted = %v", deleted)
	}
	if !reflect.DeepEqual(asked, []string{"ghcr.io/other/tool", ownImage}) {
		t.Errorf("asked = %v, want only the image products", asked)
	}
	ps, _ := s.Products(ctx)
	if got := ids(ps, func(p Product) string { return p.ID }); !reflect.DeepEqual(got, []string{"php", "trick77-radar-agent"}) {
		t.Errorf("products = %v", got)
	}
	if n := count(t, s, `SELECT (SELECT count(*) FROM component WHERE product_id = 'other-tool') +
		(SELECT count(*) FROM component_package WHERE component_id NOT IN (SELECT id FROM component)) +
		(SELECT count(*) FROM component_version WHERE product_id = 'other-tool') +
		(SELECT count(*) FROM finding WHERE product_id = 'other-tool') +
		(SELECT count(*) FROM image_scan WHERE product_id = 'other-tool')`); n != 0 {
		t.Errorf("%d rows of the deleted product left", n)
	}
	if n := count(t, s, `SELECT count(*) FROM finding WHERE product_id = 'trick77-radar-agent'`); n != 1 {
		t.Errorf("covered product's findings = %d, want 1", n)
	}

	if deleted, err := s.DeleteUncoveredImageProducts(ctx, func(string) bool { return false }); err != nil ||
		!reflect.DeepEqual(deleted, []string{"trick77-radar-agent"}) {
		t.Errorf("nothing covered: deleted = %v, %v", deleted, err)
	}
	if ps, _ := s.Products(ctx); len(ps) != 1 || ps[0].ID != "php" {
		t.Errorf("the watchlist product went too: %v", ps)
	}
}

// bundledState is a product's bundled components as "name=id" and its component versions as
// "running/component=version".
func bundledState(t *testing.T, s *Store, productID string) (map[string]int64, []string) {
	t.Helper()
	cs, err := s.Components(t.Context(), productID)
	if err != nil {
		t.Fatal(err)
	}
	comps := map[string]int64{}
	for _, c := range cs {
		if c.Role != RoleBundled {
			t.Errorf("component %s has role %s", c.Name, c.Role)
		}
		comps[c.Name] = c.ID
	}
	cvs, err := s.ComponentVersions(t.Context(), productID)
	if err != nil {
		t.Fatal(err)
	}
	return comps, ids(cvs, func(v ComponentVersion) string { return v.Running + "/" + v.Component + "=" + v.Version })
}

func TestSetBundled(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	const pid = "trick77-radar-agent"
	set := func(running, part string, pkgs ...Bundled) {
		t.Helper()
		if err := s.SetBundled(ctx, pid, running, part, pkgs); err != nil {
			t.Fatal(err)
		}
	}
	net := func(v string) Bundled {
		return Bundled{Component: "golang.org/x/net", Ecosystem: "Go", Name: "golang.org/x/net", Version: v}
	}
	ssl := func(v string) Bundled {
		return Bundled{Component: "deb:openssl", Ecosystem: "Debian", Name: "openssl", Version: v}
	}
	react := func(v string) Bundled {
		return Bundled{Component: "npm:react", Ecosystem: "npm", Name: "react", Version: v}
	}

	set("1.0", PartSBOM, net("0.1.0"), ssl("3.0.1"))
	set("1.0", PartNPM, react("19.0.0"))
	first, cvs := bundledState(t, s, pid)
	if want := []string{"1.0/deb:openssl=3.0.1", "1.0/golang.org/x/net=0.1.0", "1.0/npm:react=19.0.0"}; !reflect.DeepEqual(cvs, want) {
		t.Fatalf("versions = %v, want %v", cvs, want)
	}
	if ps, err := s.Packages(ctx, first["deb:openssl"]); err != nil || len(ps) != 1 || ps[0].Ecosystem != "Debian" ||
		ps[0].Name != "openssl" {
		t.Errorf("openssl packages = %v, %v", ps, err)
	}
	if err := s.SetComponentBaseline(ctx, pid, "deb:openssl", t0); err != nil {
		t.Fatal(err)
	}

	// Same set again, then a version change: ids stay.
	set("1.0", PartSBOM, net("0.1.0"), ssl("3.0.1"))
	set("1.0", PartSBOM, net("0.2.0"), ssl("3.0.1"))
	got, cvs := bundledState(t, s, pid)
	if !reflect.DeepEqual(got, first) {
		t.Errorf("ids changed: %v, want %v", got, first)
	}
	if want := []string{"1.0/deb:openssl=3.0.1", "1.0/golang.org/x/net=0.2.0", "1.0/npm:react=19.0.0"}; !reflect.DeepEqual(cvs, want) {
		t.Errorf("after version change = %v, want %v", cvs, want)
	}

	// A second running version holds openssl; removing it from 1.0 keeps the component.
	set("2.0", PartSBOM, ssl("3.0.2"))
	set("1.0", PartSBOM, net("0.2.0"))
	got, cvs = bundledState(t, s, pid)
	if got["deb:openssl"] != first["deb:openssl"] {
		t.Errorf("openssl replaced while 2.0 holds it: %v", got)
	}
	if want := []string{"1.0/golang.org/x/net=0.2.0", "1.0/npm:react=19.0.0", "2.0/deb:openssl=3.0.2"}; !reflect.DeepEqual(cvs, want) {
		t.Errorf("after removal = %v, want %v", cvs, want)
	}

	// Gone from every running version: the component and its baseline go. The npm part stays.
	set("2.0", PartSBOM)
	got, cvs = bundledState(t, s, pid)
	if _, ok := got["deb:openssl"]; ok {
		t.Errorf("openssl kept with no version: %v", got)
	}
	if want := []string{"1.0/golang.org/x/net=0.2.0", "1.0/npm:react=19.0.0"}; !reflect.DeepEqual(cvs, want) {
		t.Errorf("after the last removal = %v, want %v", cvs, want)
	}
	if bs, _ := s.ComponentBaselines(ctx, pid); len(bs) != 0 {
		t.Errorf("baselines = %v, want openssl's gone", bs)
	}

	// The npm part replaced alone leaves the sbom part.
	set("1.0", PartNPM)
	got, cvs = bundledState(t, s, pid)
	if want := []string{"1.0/golang.org/x/net=0.2.0"}; !reflect.DeepEqual(cvs, want) || len(got) != 1 {
		t.Errorf("after an empty npm part = %v %v, want %v", got, cvs, want)
	}
	if n := count(t, s, `SELECT count(*) FROM component_package WHERE component_id NOT IN (SELECT id FROM component)`); n != 0 {
		t.Errorf("%d orphan packages", n)
	}

	for _, bad := range []struct {
		part string
		pkg  Bundled
	}{{PartSBOM, react("1")}, {PartNPM, net("1")}, {"other", net("1")}} {
		if err := s.SetBundled(ctx, pid, "1.0", bad.part, []Bundled{bad.pkg}); err == nil {
			t.Errorf("part %s with %s accepted", bad.part, bad.pkg.Component)
		}
	}
}

func TestPruneBundled(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	const pid = "trick77-radar-agent"
	for _, run := range []string{"1.0", "2.0"} {
		pkgs := []Bundled{{Component: "golang.org/x/net", Ecosystem: "Go", Name: "golang.org/x/net", Version: run}}
		if run == "1.0" {
			pkgs = append(pkgs, Bundled{Component: "deb:zlib", Ecosystem: "Debian", Name: "zlib", Version: "1"})
		}
		if err := s.SetBundled(ctx, pid, run, PartSBOM, pkgs); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := bundledState(t, s, pid)
	if err := s.PruneBundled(ctx, pid, []string{"2.0"}); err != nil {
		t.Fatal(err)
	}
	got, cvs := bundledState(t, s, pid)
	if want := []string{"2.0/golang.org/x/net=2.0"}; !reflect.DeepEqual(cvs, want) {
		t.Errorf("versions = %v, want %v", cvs, want)
	}
	if want := map[string]int64{"golang.org/x/net": before["golang.org/x/net"]}; !reflect.DeepEqual(got, want) {
		t.Errorf("components = %v, want %v", got, want)
	}
	if err := s.PruneBundled(ctx, pid, nil); err != nil {
		t.Fatal(err)
	}
	if got, cvs := bundledState(t, s, pid); len(got) != 0 || len(cvs) != 0 {
		t.Errorf("after pruning all = %v %v", got, cvs)
	}
}

func TestImageScans(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	addImageProduct(t, s, "trick77-flow", "ghcr.io/trick77/flow")
	at := t0.Add(time.Minute)
	scans := []ImageScan{
		{ProductID: "trick77-radar-agent", Digest: "sha256:b", Version: "1.1", Repo: "trick77/radar", Revision: "abc",
			SBOMStatus: "ok", SBOMAt: &at, NPMStatus: "error", NPMAt: &at, NPMError: "404"},
		{ProductID: "trick77-radar-agent", Digest: "sha256:a", Version: "1.2"},
		{ProductID: "trick77-flow", Digest: "sha256:c", SBOMStatus: "missing", SBOMAt: &at},
	}
	for _, sc := range scans {
		if err := s.PutImageScan(ctx, sc); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ImageScans(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []ImageScan{scans[2], scans[0], scans[1]}; !reflect.DeepEqual(all, want) {
		t.Errorf("all = %+v\nwant %+v", all, want)
	}
	upd := scans[1]
	upd.NPMStatus, upd.NPMAt = "none", &at
	if err := s.PutImageScan(ctx, upd); err != nil {
		t.Fatal(err)
	}
	one, _ := s.ImageScans(ctx, "trick77-radar-agent")
	if want := []ImageScan{scans[0], upd}; !reflect.DeepEqual(one, want) {
		t.Errorf("one product = %+v\nwant %+v", one, want)
	}
	if err := s.PruneImageScans(ctx, "trick77-radar-agent", []string{"sha256:a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneImageScans(ctx, "trick77-flow", nil); err != nil {
		t.Fatal(err)
	}
	all, _ = s.ImageScans(ctx, "")
	if want := []ImageScan{upd}; !reflect.DeepEqual(all, want) {
		t.Errorf("after prune = %+v\nwant %+v", all, want)
	}
	if err := s.PutImageScan(ctx, ImageScan{ProductID: "trick77-flow", Digest: "d", SBOMStatus: "bogus"}); err == nil {
		t.Error("an unknown status was accepted")
	}
}

func TestReportedOwnImages(t *testing.T) {
	s := imageStore(t)
	ctx := t.Context()
	const pid = "trick77-radar-agent"
	own := func(container, digest, version string) HostImage {
		return HostImage{Socket: "/run/docker.sock", Container: container, Runtime: "docker",
			Image: ownImage + ":" + version, Digest: digest, ProductID: pid, Version: version}
	}
	a, b := addHost(t, s, "a"), addHost(t, s, "b")
	put(t, s, a.ID, HostReport{Arch: "amd64", HasImages: true, Images: []HostImage{
		own("agent", "sha256:1", "1.0"),
		own("agent-old", "sha256:0", ""),
		own("nodigest", "", "0.9"),
		{Socket: "/run/docker.sock", Container: "php", Runtime: "docker", Image: "php:8", Digest: "sha256:9",
			ProductID: "php", Version: "8.3"},
	}}, hostT0, hostOld, hostOld)
	put(t, s, b.ID, HostReport{Arch: "arm64", HasImages: true, Images: []HostImage{
		own("agent", "sha256:1", "1.0"),
	}}, hostT0, hostOld, hostOld)
	got, err := s.ReportedOwnImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []ReportedImage{
		{ProductID: pid, Repository: ownImage, Digest: "sha256:0", Arch: "amd64"},
		{ProductID: pid, Repository: ownImage, Digest: "sha256:1", Version: "1.0", Arch: "arm64"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("reported = %+v\nwant %+v", got, want)
	}
}

// hookRows is every hook delivery as "alert id|payload|sent".
func hookRows(t *testing.T, s *Store) []string {
	t.Helper()
	return dump(t, s.DB(), `SELECT coalesce(alert_id, 0), payload, sent_at IS NOT NULL FROM hook_delivery ORDER BY id`)
}

func TestQueueAlertHook(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	a := Alert{ProductID: "p", Dedup: "f1:kev", Level: LevelNow, Title: "t", Body: "b", CreatedAt: t0}
	queued, err := s.QueueAlertHook(ctx, &a, []byte(`{"vuln":"CVE-1"}`), t0)
	if err != nil || !queued || a.ID == 0 {
		t.Fatalf("queue = %v, %v, id %d", queued, err, a.ID)
	}
	dup := Alert{Dedup: "f1:kev", Level: LevelNow, Title: "t", Body: "b", CreatedAt: t0}
	if queued, err := s.QueueAlertHook(ctx, &dup, []byte(`{"again":true}`), t0); err != nil || queued {
		t.Errorf("duplicate = %v, %v", queued, err)
	}
	plain := Alert{Dedup: "f2:kev", Level: LevelNow, Title: "t", Body: "b", CreatedAt: t0}
	if queued, err := s.QueueAlertHook(ctx, &plain, nil, t0); err != nil || !queued {
		t.Errorf("without payload = %v, %v", queued, err)
	}
	if got, want := hookRows(t, s), []string{fmt.Sprintf(`%d|{"vuln":"CVE-1"}|0`, a.ID)}; !reflect.DeepEqual(got, want) {
		t.Errorf("hooks = %v, want %v", got, want)
	}
	if pending, _ := s.PendingAlerts(ctx); len(pending) != 2 {
		t.Errorf("pending alerts = %v, want both", pending)
	}

	// Deleting the alert keeps the delivery.
	if _, err := s.DB().ExecContext(ctx, `DELETE FROM alert WHERE id = ?`, a.ID); err != nil {
		t.Fatal(err)
	}
	hooks, err := s.PendingHooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := []HookDelivery{{ID: hooks[0].ID, Payload: `{"vuln":"CVE-1"}`, CreatedAt: t0}}; !reflect.DeepEqual(hooks, want) {
		t.Errorf("after the alert went = %+v\nwant %+v", hooks, want)
	}
}

func TestQueueSummaryHook(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	sum := Alert{ProductID: "p", Dedup: "component:p:c:1", Level: LevelSoon, Title: "t", Body: "b", CreatedAt: t0}
	covered := []Alert{{FindingID: 0, ProductID: "p", Dedup: "c1", Level: LevelSoon, Title: "t", Body: "b", CreatedAt: t0}}
	queued, err := s.QueueSummaryHook(ctx, &sum, covered, []byte(`{"n":1}`), t0)
	if err != nil || !queued {
		t.Fatalf("summary = %v, %v", queued, err)
	}
	again := Alert{ProductID: "p", Dedup: "component:p:c:1", Level: LevelSoon, Title: "t", Body: "b", CreatedAt: t0}
	if queued, err := s.QueueSummaryHook(ctx, &again, []Alert{{Dedup: "c2", Level: LevelSoon, Title: "t", Body: "b",
		CreatedAt: t0}}, []byte(`{"n":2}`), t0); err != nil || queued {
		t.Errorf("duplicate summary = %v, %v", queued, err)
	}
	if got, want := hookRows(t, s), []string{fmt.Sprintf(`%d|{"n":1}|0`, sum.ID)}; !reflect.DeepEqual(got, want) {
		t.Errorf("hooks = %v, want %v", got, want)
	}
	if got := dump(t, s.DB(), `SELECT dedup, covered FROM alert ORDER BY dedup`); !reflect.DeepEqual(got,
		[]string{"c1|1", "component:p:c:1|0"}) {
		t.Errorf("alerts = %v", got)
	}
}

func TestHookDeliveries(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	var hookIDs []int64
	for i, at := range []time.Time{t0.Add(time.Minute), t0, t0.Add(2 * time.Minute)} {
		a := Alert{Dedup: fmt.Sprint("d", i), Level: LevelNow, Title: "t", Body: "b", CreatedAt: at}
		if _, err := s.QueueAlertHook(ctx, &a, []byte(fmt.Sprint(i)), at); err != nil {
			t.Fatal(err)
		}
	}
	hooks, err := s.PendingHooks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(hooks, func(h HookDelivery) string { return h.Payload }); !reflect.DeepEqual(got, []string{"1", "0", "2"}) {
		t.Fatalf("pending = %v, want oldest first", got)
	}
	for _, h := range hooks {
		hookIDs = append(hookIDs, h.ID)
	}
	if n, last, err := s.FailingHooks(ctx); err != nil || n != 0 || last != "" {
		t.Errorf("failing before a failure = %d, %q, %v", n, last, err)
	}
	if err := s.MarkHookFailed(ctx, hookIDs[0], "timeout", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkHookFailed(ctx, hookIDs[1], "503", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n, last, err := s.FailingHooks(ctx); err != nil || n != 2 || last != "503" {
		t.Errorf("failing = %d, %q, %v; want 2, the latest error", n, last, err)
	}
	if err := s.MarkHookSent(ctx, hookIDs[1], t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveUpHook(ctx, hookIDs[2], "too old", t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.GiveUpHook(ctx, hookIDs[2], "again", t0.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	hooks, _ = s.PendingHooks(ctx)
	last := t0.Add(time.Hour)
	if len(hooks) != 1 || hooks[0].ID != hookIDs[0] || hooks[0].Attempts != 1 || hooks[0].LastError != "timeout" ||
		!reflect.DeepEqual(hooks[0].LastAttempt, &last) || hooks[0].AlertID == nil {
		t.Errorf("pending = %+v", hooks)
	}
	if n, lastErr, _ := s.FailingHooks(ctx); n != 1 || lastErr != "timeout" {
		t.Errorf("failing after send and give-up = %d, %q", n, lastErr)
	}
	if got := dump(t, s.DB(), `SELECT gave_up_at, last_error FROM hook_delivery WHERE id = `+fmt.Sprint(hookIDs[2])); !reflect.DeepEqual(got,
		[]string{fmt.Sprintf("%d|too old", t0.Add(3*time.Hour).Unix())}) {
		t.Errorf("given up = %v, want the first give-up kept", got)
	}
}
