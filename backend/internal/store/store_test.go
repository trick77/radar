package store

import (
	"context"
	"database/sql"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/trick77/radar/internal/testdb"
	"github.com/trick77/radar/internal/watch"
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"
)

func open(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data", "radar.db")
	testdb.Seed(t, path, func(p string) (io.Closer, error) { return Open(context.Background(), p) })
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpen_migratesOnceAndEnforcesForeignKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "radar.db")
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(t.Context(), `INSERT INTO component (product_id, name, role)
		VALUES ('missing', 'x', 'self')`); err == nil {
		t.Error("a component of a missing product was accepted: foreign keys are off")
	}
	if _, err := s.DB().ExecContext(t.Context(), `INSERT INTO product (id, name, kind, position, first_seen)
		VALUES ('p', 'P', 'php', 'first', 0)`); err == nil {
		t.Error("text in an INTEGER column was accepted: the table is not STRICT")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(t.Context(), path)
	if err != nil {
		t.Fatalf("second open: %v", err)
	}
	_ = s.Close()
}

// Migration 0005 drops the digests still pending from before the digest was removed; sent ones and other alerts stay.
func TestMigration_dropsPendingDigests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "radar.db")
	db, err := sql.Open("sqlite3", sqlitex.DSN(path))
	if err != nil {
		t.Fatal(err)
	}
	before := fstest.MapFS{}
	for _, name := range []string{"0001_init.sql", "0002_vulns.sql", "0003_covered_component_baseline.sql",
		"0004_alert_retry_successor.sql"} {
		body, err := fs.ReadFile(Migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		before[name] = &fstest.MapFile{Data: body}
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), `INSERT INTO alert (dedup, level, title, body, created_at, sent_at,
		gave_up_at) VALUES ('digest:2026-W49', 'soon', 't', 'b', 1, NULL, NULL), ('digest:2026-W48', 'soon', 't', 'b',
		1, 2, NULL), ('digest:2026-W47', 'soon', 't', 'b', 1, NULL, 2), ('baseline:p', 'now', 't', 'b', 1, NULL, NULL)`,
	); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	rows, err := s.DB().QueryContext(t.Context(), `SELECT dedup FROM alert ORDER BY dedup`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		got = append(got, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"baseline:p", "digest:2026-W47", "digest:2026-W48"}; !reflect.DeepEqual(got, want) {
		t.Errorf("alerts = %v, want %v", got, want)
	}
}

// Migration 0017 turns the watchlist's rows into manual ones, not judged yet; since, agent rows and findings stay.
func TestMigration0017_fileRowsBecomeManual(t *testing.T) {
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
		if f.Version >= 17 {
			continue
		}
		body, err := fs.ReadFile(Migrations(), f.Name)
		if err != nil {
			t.Fatal(err)
		}
		before[f.Name] = &fstest.MapFile{Data: body}
	}
	if _, err := migrate.Up(t.Context(), db, before, migrate.Options{Dialect: migrate.SQLite}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO product (id, name, kind, position, first_seen) VALUES ('php', 'PHP', 'php', 0, 1)`,
		`INSERT INTO running_version (product_id, version, source, hosts, since) VALUES ('php', '8.3', 'file', 0, 5),
			('php', '8.3', 'agent', 2, 6)`,
		`INSERT INTO vuln (id, first_seen) VALUES ('CVE-2026-1', 1)`,
		`INSERT INTO finding (id, vuln_id, product_id, component, running, version, verdict, level, first_seen,
			last_seen) VALUES (5, 'CVE-2026-1', 'php', 'php', '8.3', '8.3', 'affected', 'now', 1, 1)`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const findings = `SELECT * FROM finding`
	want := dump(t, db, findings)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if got := dump(t, s.DB(), findings); len(got) != 1 || !reflect.DeepEqual(got, want) {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if got, want := dump(t, s.DB(), `SELECT version, source, hosts, since, judged_at FROM running_version
		ORDER BY source`), []string{"8.3|agent|2|6|NULL", "8.3|manual|0|5|NULL"}; !reflect.DeepEqual(got, want) {
		t.Errorf("running versions = %v, want %v", got, want)
	}
}

func load(t *testing.T, body string) watch.Watchlist {
	t.Helper()
	path := filepath.Join(t.TempDir(), "watchlist.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := watch.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

const first = `products:
  - id: litellm
    name: LiteLLM
    kind: pypi
    package: litellm
    repo: BerriAI/litellm
    running: ["1.0", "1.1"]
    note: proxy
  - id: java
    name: Java 25
    kind: jdk
    major: 25
    running: ["25.0.4"]
  - id: boot
    name: Spring Boot
    kind: maven-boot
    running: ["3.4.0"]
  - id: wp
    name: WordPress
    kind: wordpress
    plugins: ["elementor"]
  - id: php
    name: PHP
    kind: php
`

const second = `products:
  - id: boot
    name: Spring Boot
    kind: maven-boot
    icon: spring
    running: ["3.4.0"]
    components:
      - name: spring-boot
        packages: ["org.springframework.boot:spring-boot"]
      - name: tomcat
        packages: ["org.apache.tomcat.embed:tomcat-embed-core", "org.apache.tomcat.embed:tomcat-embed-core"]
  - id: litellm
    name: LiteLLM proxy
    kind: pypi
    package: litellm
    running: ["1.1", "1.2"]
  - id: java
    name: Java 25
    kind: jdk
    major: 25
    running: ["25.0.4"]
  - id: wp
    name: WordPress
    kind: wordpress
    plugins: ["elementor"]
`

func ids[T any](xs []T, f func(T) string) []string {
	out := []string{}
	for _, x := range xs {
		out = append(out, f(x))
	}
	return out
}

func running(t *testing.T, s *Store, productID string) map[string]RunningVersion {
	t.Helper()
	vs, err := s.Running(t.Context(), productID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]RunningVersion{}
	for _, v := range vs {
		out[v.Version+"/"+v.Source] = v
	}
	return out
}

type pkgView struct {
	name, role string
	pkgs       []string
}

func componentView(t *testing.T, s *Store, productID string) ([]pkgView, []int64) {
	t.Helper()
	cs, err := s.Components(t.Context(), productID)
	if err != nil {
		t.Fatal(err)
	}
	byName, err := s.ProductPackages(t.Context(), productID)
	if err != nil {
		t.Fatal(err)
	}
	var out []pkgView
	var idList []int64
	for _, c := range cs {
		if c.ProductID != productID {
			t.Errorf("component %d belongs to %s", c.ID, c.ProductID)
		}
		ps, err := s.Packages(t.Context(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(byName[c.Name], ps) {
			t.Errorf("packages of %s = %v by product, %v by component", c.Name, byName[c.Name], ps)
		}
		out = append(out, pkgView{c.Name, c.Role, ids(ps, func(p ComponentPackage) string { return p.Ecosystem + ":" + p.Name })})
		idList = append(idList, c.ID)
	}
	return out, idList
}

func TestSyncWatchlist(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	t0 := time.Unix(1_700_000_000, 0).UTC()
	t1 := t0.Add(time.Hour)

	if _, err := s.SyncWatchlist(ctx, load(t, first), t0); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(ps, func(p Product) string { return p.ID }), []string{"litellm", "java", "boot", "wp", "php"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("products = %v, want %v", got, want)
	}
	if p := ps[0]; p.Name != "LiteLLM" || p.Kind != "pypi" || p.Repo != "BerriAI/litellm" || p.Note != "proxy" ||
		p.Position != 0 || !p.FirstSeen.Equal(t0) || p.BaselineAt != nil {
		t.Errorf("litellm = %+v", p)
	}
	wantWP := []pkgView{{"elementor", RolePlugin, []string{"WordPress-plugin:elementor"}},
		{"wp", RoleSelf, []string{"WordPress:core"}}}
	if got, _ := componentView(t, s, "wp"); !reflect.DeepEqual(got, wantWP) {
		t.Errorf("wp components = %v, want %v", got, wantWP)
	}
	_, javaIDs := componentView(t, s, "java")

	// State the sync must keep: a baseline, an inventory version, and the litellm components (to see them dropped).
	if _, err := s.DB().ExecContext(ctx, `UPDATE product SET baseline_at = ? WHERE id = 'litellm'`, t0.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO running_version (product_id, version, source, hosts, since)
		VALUES ('litellm', '1.0', 'inventory', 3, ?)`, t0.Unix()); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SyncWatchlist(ctx, load(t, second), t1); err != nil {
		t.Fatal(err)
	}
	ps, err = s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(ps, func(p Product) string { return p.ID }), []string{"boot", "litellm", "java", "wp"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("products = %v, want %v", got, want)
	}
	if p := ps[1]; p.Name != "LiteLLM proxy" || p.Repo != "" || p.Note != "" || p.Position != 1 || !p.FirstSeen.Equal(t0) ||
		p.BaselineAt == nil || !p.BaselineAt.Equal(t0) {
		t.Errorf("litellm after resync = %+v", p)
	}

	rv := running(t, s, "litellm")
	if len(rv) != 3 {
		t.Errorf("litellm running = %v, want the seeded 1.0, 1.1 and 1.0 from the inventory", rv)
	}
	for _, k := range []string{"1.0/manual", "1.1/manual"} {
		if v := rv[k]; !v.Since.Equal(t0) || v.Hosts != 0 {
			t.Errorf("%s = %+v, want since %v", k, v, t0)
		}
	}
	if v := rv["1.0/inventory"]; v.Hosts != 3 || !v.Since.Equal(t0) {
		t.Errorf("inventory row = %+v, want it untouched", v)
	}

	wantBoot := []pkgView{
		{"spring-boot", RoleSelf, []string{"Maven:org.springframework.boot:spring-boot"}},
		{"tomcat", RoleManaged, []string{"Maven:org.apache.tomcat.embed:tomcat-embed-core"}},
	}
	if got, _ := componentView(t, s, "boot"); !reflect.DeepEqual(got, wantBoot) {
		t.Errorf("boot components = %v, want %v", got, wantBoot)
	}
	if _, got := componentView(t, s, "java"); !reflect.DeepEqual(got, javaIDs) {
		t.Errorf("unchanged java components were replaced: ids %v, want %v", got, javaIDs)
	}

	var orphans int
	if err := s.DB().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM component WHERE product_id = 'php') +
		(SELECT count(*) FROM running_version WHERE product_id = 'php') +
		(SELECT count(*) FROM component_package WHERE component_id NOT IN (SELECT id FROM component))`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Errorf("%d rows of removed products or components left", orphans)
	}
}

func TestSyncWatchlist_rollsBackOnError(t *testing.T) {
	s := open(t)
	// Not validated: two components of one name break UNIQUE (product_id, name) after php was written.
	bad := watch.Watchlist{Products: []watch.Product{
		{ID: "php", Name: "PHP", Kind: watch.KindPHP},
		{ID: "boot", Name: "Boot", Kind: watch.KindMavenBoot, Components: []watch.Component{
			{Name: "a", Packages: []string{"g:a"}}, {Name: "a", Packages: []string{"g:b"}},
		}},
	}}
	if _, err := s.SyncWatchlist(t.Context(), bad, time.Unix(1, 0)); err == nil || !strings.Contains(err.Error(), "product boot") {
		t.Fatalf("err = %v, want the duplicate component refused", err)
	}
	ps, err := s.Products(t.Context())
	if err != nil || len(ps) != 0 {
		t.Fatalf("products = %v, %v; want the failed sync rolled back", ps, err)
	}
}
