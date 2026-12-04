package store

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/trick77/radar/internal/watch"
	"github.com/trick77/ship/kit/migrate"
	"github.com/trick77/ship/kit/sqlitex"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "data", "radar.db"))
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

func TestOpen_faults(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), filepath.Join(blocker, "radar.db")); err == nil {
		t.Error("opened below a regular file")
	}
	notDB := filepath.Join(dir, "garbage.db")
	if err := os.WriteFile(notDB, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), notDB); err == nil || !strings.Contains(err.Error(), "migrate") {
		t.Errorf("err = %v, want a migrate error", err)
	}
}

func TestMigrations_embedded(t *testing.T) {
	if _, err := Migrations().Open("0001_init.sql"); err != nil {
		t.Fatal(err)
	}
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
  - id: moodle
    name: Moodle
    kind: packagist
    package: moodle/moodle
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

	if err := s.SyncWatchlist(ctx, load(t, first), t0); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Products(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ids(ps, func(p Product) string { return p.ID }), []string{"litellm", "java", "boot", "wp", "php", "moodle"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("products = %v, want %v", got, want)
	}
	if p := ps[0]; p.Name != "LiteLLM" || p.Kind != "pypi" || p.Repo != "BerriAI/litellm" || p.Note != "proxy" ||
		p.Position != 0 || !p.FirstSeen.Equal(t0) || p.BaselineAt != nil {
		t.Errorf("litellm = %+v", p)
	}
	for id, want := range map[string][]pkgView{
		"litellm": {{"litellm", RoleSelf, []string{"PyPI:litellm"}}},
		"java":    {{"java", RoleSelf, []string{"JDK:temurin-25"}}},
		"php":     {{"php", RoleSelf, []string{"PHP:php"}}},
		"moodle":  {{"moodle", RoleSelf, []string{"Packagist:moodle/moodle"}}},
		"wp":      {{"elementor", RolePlugin, []string{"WordPress-plugin:elementor"}}, {"wp", RoleSelf, []string{"WordPress:core"}}},
	} {
		if got, _ := componentView(t, s, id); !reflect.DeepEqual(got, want) {
			t.Errorf("%s components = %v, want %v", id, got, want)
		}
	}
	boot, _ := componentView(t, s, "boot")
	if len(boot) != len(watch.DefaultBootComponents()) {
		t.Errorf("boot components = %d, want the defaults", len(boot))
	}
	for _, c := range boot {
		if want := map[bool]string{true: RoleSelf, false: RoleManaged}[c.name == "spring-boot"]; c.role != want {
			t.Errorf("boot component %s role = %s, want %s", c.name, c.role, want)
		}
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

	if err := s.SyncWatchlist(ctx, load(t, second), t1); err != nil {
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
	if p := ps[0]; p.Icon != "spring" || !p.FirstSeen.Equal(t0) {
		t.Errorf("boot after resync = %+v", p)
	}

	rv := running(t, s, "litellm")
	if len(rv) != 3 {
		t.Errorf("litellm running = %v, want 1.1, 1.2 from the file and 1.0 from the inventory", rv)
	}
	if v := rv["1.1/file"]; !v.Since.Equal(t0) || v.Hosts != 0 {
		t.Errorf("kept version = %+v, want since %v", v, t0)
	}
	if v := rv["1.2/file"]; !v.Since.Equal(t1) {
		t.Errorf("new version = %+v, want since %v", v, t1)
	}
	if _, ok := rv["1.0/file"]; ok {
		t.Error("a version dropped from the file is still there")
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
		(SELECT count(*) FROM component WHERE product_id IN ('php', 'moodle')) +
		(SELECT count(*) FROM running_version WHERE product_id IN ('php', 'moodle')) +
		(SELECT count(*) FROM component_package WHERE component_id NOT IN (SELECT id FROM component))`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Errorf("%d rows of removed products or components left", orphans)
	}
}

func TestSyncWatchlist_emptyListRemovesEverything(t *testing.T) {
	s := open(t)
	if err := s.SyncWatchlist(t.Context(), load(t, first), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncWatchlist(t.Context(), watch.Watchlist{}, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	ps, err := s.Products(t.Context())
	if err != nil || len(ps) != 0 {
		t.Fatalf("products = %v, %v; want none", ps, err)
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
	if err := s.SyncWatchlist(t.Context(), bad, time.Unix(1, 0)); err == nil || !strings.Contains(err.Error(), "product boot") {
		t.Fatalf("err = %v, want the duplicate component refused", err)
	}
	ps, err := s.Products(t.Context())
	if err != nil || len(ps) != 0 {
		t.Fatalf("products = %v, %v; want the failed sync rolled back", ps, err)
	}
}

func TestQueries_closedStore(t *testing.T) {
	s := open(t)
	_ = s.Close()
	ctx := context.Background()
	if err := s.SyncWatchlist(ctx, watch.Watchlist{}, time.Now()); err == nil {
		t.Error("SyncWatchlist on a closed store succeeded")
	}
	if _, err := s.Products(ctx); err == nil {
		t.Error("Products on a closed store succeeded")
	}
	if _, err := s.Components(ctx, "x"); err == nil {
		t.Error("Components on a closed store succeeded")
	}
	if _, err := s.Packages(ctx, 1); err == nil {
		t.Error("Packages on a closed store succeeded")
	}
	if _, err := s.Running(ctx, "x"); err == nil {
		t.Error("Running on a closed store succeeded")
	}
}

// Rows written before file rows counted no host said 1; the start-up sync rewrites them to 0 and keeps since.
func TestSyncWatchlist_fileRowCountsNoHost(t *testing.T) {
	s := hostStore(t)
	if _, err := s.DB().ExecContext(t.Context(), `UPDATE running_version SET hosts = 1 WHERE source = 'file'`); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncWatchlist(t.Context(), load(t, hostsWatchlist), hostT0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if rv := running(t, s, "litellm")["1.0/"+SourceFile]; rv.Hosts != 0 || !rv.Since.Equal(hostT0) {
		t.Errorf("file row after sync = %+v, want 0 hosts since t0", rv)
	}
}
