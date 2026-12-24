package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/watch"
)

// SourceManual is the running_version source of the versions set by hand in the UI, seeded from the watchlist for a
// product new to Radar.
const SourceManual = "manual"

var (
	// ErrNotFound is returned when no product of that id exists.
	ErrNotFound = errors.New("store: no such product")
	// ErrNotManual is returned when the product takes no manual versions: an own image's come from the hosts.
	ErrNotManual = errors.New("store: product takes no manual versions")
	// ErrConflict is returned when the manual version to replace or remove is not there (any more).
	ErrConflict = errors.New("store: no such manual version")
)

// Component roles.
const (
	RoleSelf    = "self"
	RoleManaged = "managed"
	RolePlugin  = "plugin"
	RoleBundled = "bundled"
)

// Product origins: the watchlist, or a reported own image.
const (
	OriginFile  = "file"
	OriginImage = "image"
)

// KindImage is the kind of a product made from an own image.
const KindImage = "image"

// wantComponent is a component as the watchlist asks for it.
type wantComponent struct {
	name, role string
	pkgs       [][2]string // ecosystem, name
}

// components maps a watchlist product to its components and their packages.
func components(p watch.Product) []wantComponent {
	self := func(ecosystem, name string) []wantComponent {
		return []wantComponent{{name: p.ID, role: RoleSelf, pkgs: [][2]string{{ecosystem, name}}}}
	}
	switch p.Kind {
	case watch.KindPyPI:
		return self("PyPI", p.Package)
	case watch.KindPackagist:
		return self("Packagist", p.Package)
	case watch.KindGo:
		return self("Go", p.Package)
	case watch.KindGitHub:
		pkg := githubPackage(p.Repo)
		return self(pkg.Ecosystem, pkg.Name)
	case watch.KindJDK:
		return self("JDK", fmt.Sprintf("%s-%d", p.Distribution, p.Major))
	case watch.KindPHP:
		return self("PHP", "php")
	case watch.KindWordPress:
		out := self("WordPress", "core")
		for _, slug := range p.Plugins {
			out = append(out, wantComponent{name: slug, role: RolePlugin, pkgs: [][2]string{{"WordPress-plugin", slug}}})
		}
		return out
	case watch.KindMavenBoot:
		out := make([]wantComponent, 0, len(p.Components))
		for _, c := range p.Components {
			role := RoleManaged
			if c.Name == "spring-boot" {
				role = RoleSelf
			}
			wc := wantComponent{name: c.Name, role: role}
			for _, pkg := range c.Packages {
				wc.pkgs = append(wc.pkgs, [2]string{"Maven", pkg})
			}
			out = append(out, wc)
		}
		return out
	}
	return nil
}

// SelfPackages lists the (ecosystem, name) packages of a product's own component, the ones a reported
// package or image version speaks for.
func SelfPackages(p watch.Product) [][2]string {
	var out [][2]string
	for _, c := range components(p) {
		if c.role == RoleSelf {
			out = append(out, c.pkgs...)
		}
	}
	return out
}

// fingerprint is an order-independent text of a component set, to tell whether the stored one differs.
func fingerprint(cs []wantComponent) string {
	lines := make([]string, 0, len(cs))
	for _, c := range cs {
		pkgs := make([]string, 0, len(c.pkgs))
		for _, p := range c.pkgs {
			pkgs = append(pkgs, p[0]+"\x00"+p[1])
		}
		slices.Sort(pkgs)
		pkgs = slices.Compact(pkgs)
		lines = append(lines, c.name+"\x01"+c.role+"\x01"+strings.Join(pkgs, "\x02"))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// SyncWatchlist brings the product and component rows in step with w, in one transaction. An existing product keeps
// its first_seen, baseline_at and running versions: w's running versions are only the start value of a product new to
// Radar. ignored lists, in watchlist order, the known products whose running: differs from their manual versions. A
// watchlist product no longer listed goes with everything it owns. Image products stay; one whose id the watchlist now
// lists becomes that watchlist product (takeImageProduct).
func (s *Store) SyncWatchlist(ctx context.Context, w watch.Watchlist, now time.Time) (ignored []string, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		listed := make([]any, 0, len(w.Products))
		for i, p := range w.Products {
			differs, err := syncProduct(ctx, tx, p, i, now)
			if err != nil {
				return fmt.Errorf("product %s: %w", p.ID, err)
			}
			if differs {
				ignored = append(ignored, p.ID)
			}
			listed = append(listed, p.ID)
		}
		del := `DELETE FROM product WHERE origin = '` + OriginFile + `'`
		if len(listed) > 0 {
			del += ` AND id NOT IN (` + placeholders(len(listed)) + `)` //nolint:gosec // G202: only "?" placeholders are concatenated
		}
		_, err := tx.ExecContext(ctx, del, listed...)
		return err
	})
	if err != nil {
		return nil, err
	}
	return ignored, nil
}

// syncProduct writes one watchlist product. ignored: it was known before and its running: differs from what is stored.
func syncProduct(ctx context.Context, tx *sql.Tx, p watch.Product, position int, now time.Time) (ignored bool, err error) {
	var known bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM product WHERE id = ?)`, p.ID).Scan(&known); err != nil {
		return false, err
	}
	if err := writeProduct(ctx, tx, p, position, now); err != nil {
		return false, err
	}
	if known {
		return runningDiffers(ctx, tx, p)
	}
	for _, v := range p.Running {
		if err := insertManual(ctx, tx, p.ID, v, now); err != nil {
			return false, err
		}
	}
	return false, nil
}

func writeProduct(ctx context.Context, tx *sql.Tx, p watch.Product, position int, now time.Time) error {
	if err := takeImageProduct(ctx, tx, p.ID); err != nil {
		return err
	}
	if err := resetNVDOnPackageChange(ctx, tx, p); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO product (id, name, kind, repo, icon, note, eol, cpes, position,
		first_seen, origin, image) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, kind = excluded.kind, repo = excluded.repo,
			icon = excluded.icon, note = excluded.note, eol = excluded.eol, cpes = excluded.cpes,
			position = excluded.position, origin = excluded.origin, image = ''`,
		p.ID, p.Name, string(p.Kind), p.Repo, p.Icon, p.Note, p.EOL, strings.Join(p.CPEs, " "), position, now.Unix(),
		OriginFile)
	if err != nil {
		return err
	}
	return syncComponents(ctx, tx, p.ID, components(p))
}

// takeImageProduct turns an image product holding id into a watchlist product: origin file, no image, and its
// bundled components (with their baselines), component versions and image scans go. Its findings stay for the judge
// to resolve. Any other product is left as it is.
func takeImageProduct(ctx context.Context, tx *sql.Tx, id string) error {
	res, err := tx.ExecContext(ctx, `UPDATE product SET origin = ?, image = '' WHERE id = ? AND origin = ?`,
		OriginFile, id, OriginImage)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	for _, q := range []string{
		`DELETE FROM component_baseline WHERE product_id = ?1
			AND component IN (SELECT name FROM component WHERE product_id = ?1 AND role = 'bundled')`,
		`DELETE FROM component WHERE product_id = ? AND role = 'bundled'`,
		`DELETE FROM component_version WHERE product_id = ?`,
		`DELETE FROM image_scan WHERE product_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return clearJudged(ctx, tx, id)
}

// clearJudged makes every running version of a product wait for its judging again: the marks spoke for other packages.
func clearJudged(ctx context.Context, tx *sql.Tx, productID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE running_version SET judged_at = NULL WHERE product_id = ?`, productID)
	return err
}

// githubPackage is the self package of a github product of repo, as components names it.
func githubPackage(repo string) source.PackageRef {
	return source.PackageRef{Ecosystem: "GitHub", Name: strings.ToLower(repo)}
}

// resetNVDOnPackageChange forgets the NVD full fetch of a stored product whose kind or package the watchlist changes:
// the marker no longer describes what the CPEs were fetched for. A github product's old package also loses its NVD
// entries (resetNVD), so nothing fetched for it keeps matching.
func resetNVDOnPackageChange(ctx context.Context, tx *sql.Tx, p watch.Product) error {
	var kind, repo string
	err := tx.QueryRowContext(ctx, `SELECT kind, repo FROM product WHERE id = ?`, p.ID).Scan(&kind, &repo)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	}
	if kind == string(p.Kind) && strings.EqualFold(repo, p.Repo) {
		return nil
	}
	if kind == string(watch.KindGitHub) {
		if err := resetNVD(ctx, tx, githubPackage(repo)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE product SET nvd_cpes = '' WHERE id = ?`, p.ID)
	return err
}

// ResetNVD drops what NVD said about a github package before its CPE set is fetched anew: every NVD record loses its
// affected entry for pkg (records are merged, never pruned, so a removed CPE's CVEs would match forever), and every
// github product of that package forgets its full fetch, so a failed refetch is retried. One transaction; the judge
// then resolves the findings nothing matches any more.
func (s *Store) ResetNVD(ctx context.Context, pkg source.PackageRef) error {
	return s.inTx(ctx, func(tx *sql.Tx) error { return resetNVD(ctx, tx, pkg) })
}

func resetNVD(ctx context.Context, tx *sql.Tx, pkg source.PackageRef) error {
	if err := pruneAffected(ctx, tx, "nvd", pkg); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE product SET nvd_cpes = '' WHERE kind = ? AND lower(repo) = ?`,
		string(watch.KindGitHub), pkg.Name)
	return err
}

// ClearComponentBaseline makes a component of a baselined product wait for its baseline again, so the findings of a
// backfill are judged quietly and told in one component summary instead of a push each.
func (s *Store) ClearComponentBaseline(ctx context.Context, productID, component string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM component_baseline WHERE product_id = ? AND component = ?`,
		productID, component)
	return err
}

// storedComponents reads a product's components with their packages.
func storedComponents(ctx context.Context, tx *sql.Tx, productID string) ([]wantComponent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT c.id, c.name, c.role, p.ecosystem, p.name
		FROM component c LEFT JOIN component_package p ON p.component_id = c.id
		WHERE c.product_id = ? ORDER BY c.id`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []wantComponent
	last := int64(-1)
	for rows.Next() {
		var (
			id             int64
			name, role     string
			ecosystem, pkg sql.NullString
		)
		if err := rows.Scan(&id, &name, &role, &ecosystem, &pkg); err != nil {
			return nil, err
		}
		if id != last {
			out = append(out, wantComponent{name: name, role: role})
			last = id
		}
		if ecosystem.Valid {
			c := &out[len(out)-1]
			c.pkgs = append(c.pkgs, [2]string{ecosystem.String, pkg.String})
		}
	}
	return out, rows.Err()
}

func syncComponents(ctx context.Context, tx *sql.Tx, productID string, want []wantComponent) error {
	have, err := storedComponents(ctx, tx, productID)
	if err != nil {
		return err
	}
	if fingerprint(have) == fingerprint(want) {
		return nil
	}
	if err := clearJudged(ctx, tx, productID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM component WHERE product_id = ?`, productID); err != nil {
		return err
	}
	// A component taken off the list loses its baseline: listed again later, it is new again.
	keep := []any{productID}
	for _, c := range want {
		keep = append(keep, c.name)
	}
	//nolint:gosec // G202: only "?" placeholders are concatenated
	if _, err := tx.ExecContext(ctx, `DELETE FROM component_baseline WHERE product_id = ? AND component NOT IN (`+
		placeholders(len(want))+`)`, keep...); err != nil {
		return err
	}
	for _, c := range want {
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO component (product_id, name, role) VALUES (?, ?, ?) RETURNING id`,
			productID, c.name, c.role).Scan(&id)
		if err != nil {
			return err
		}
		for _, p := range c.pkgs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO component_package (component_id, ecosystem, name)
				VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, id, p[0], p[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// runningDiffers tells whether p names running versions and they are not, as a set, its stored manual ones.
func runningDiffers(ctx context.Context, tx *sql.Tx, p watch.Product) (bool, error) {
	if len(p.Running) == 0 {
		return false, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT version FROM running_version WHERE product_id = ? AND source = ?`,
		p.ID, SourceManual)
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	var have []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return false, err
		}
		have = append(have, v)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	slices.Sort(have)
	want := slices.Compact(slices.Sorted(slices.Values(p.Running)))
	return !slices.Equal(have, want), nil
}

// insertManual adds a manual version, 0 hosts since no host reports it; one already there stays as it is.
func insertManual(ctx context.Context, tx *sql.Tx, productID, version string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO running_version (product_id, version, source, hosts, since)
		VALUES (?, ?, ?, 0, ?) ON CONFLICT (product_id, version, source) DO NOTHING`,
		productID, version, SourceManual, now.Unix())
	return err
}

// SetManualRunning adds (from ""), replaces or removes (to "") a manual version of a watchlist product, in one
// transaction; adding one already there changes nothing. first: the product had no running version of any source
// before. ErrNotFound for an unknown product, ErrNotManual for an image product, ErrConflict when from is no manual
// version of the product or both are "".
func (s *Store) SetManualRunning(ctx context.Context, productID, from, to string, now time.Time) (first bool, err error) {
	if from == "" && to == "" {
		return false, ErrConflict
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var origin string
		var hasFrom bool
		err := tx.QueryRowContext(ctx, `SELECT origin,
			NOT EXISTS (SELECT 1 FROM running_version WHERE product_id = p.id),
			EXISTS (SELECT 1 FROM running_version WHERE product_id = p.id AND version = ? AND source = ?)
			FROM product p WHERE id = ?`, from, SourceManual, productID).Scan(&origin, &first, &hasFrom)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		case origin == OriginImage:
			return ErrNotManual
		case from != "" && !hasFrom:
			return ErrConflict
		}
		if to != "" {
			if err := insertManual(ctx, tx, productID, to, now); err != nil {
				return err
			}
		}
		if from == "" || from == to {
			return nil
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM running_version WHERE product_id = ? AND version = ? AND source = ?`,
			productID, from, SourceManual)
		return err
	})
	if err != nil {
		return false, err
	}
	return first, nil
}

// MarkJudged records that a pass has judged exactly these versions of a product, whatever their source; a version
// judged before keeps its time.
func (s *Store) MarkJudged(ctx context.Context, productID string, versions []string, now time.Time) error {
	if len(versions) == 0 {
		return nil
	}
	args := []any{now.Unix(), productID}
	for _, v := range versions {
		args = append(args, v)
	}
	//nolint:gosec // G202: only "?" placeholders are concatenated
	_, err := s.db.ExecContext(ctx, `UPDATE running_version SET judged_at = ? WHERE product_id = ? AND judged_at IS NULL
		AND version IN (`+placeholders(len(versions))+`)`, args...)
	return err
}

// Products lists every product in watchlist order, the image products after it by id.
func (s *Store) Products(ctx context.Context) ([]Product, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, kind, origin, image, eol, cpes, nvd_cpes, repo, icon, note,
		position, first_seen, baseline_at FROM product ORDER BY position, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Product
	for rows.Next() {
		var (
			p         Product
			cpes      string
			nvdCPEs   string
			firstSeen int64
			baseline  sql.NullInt64
		)
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Origin, &p.Image, &p.EOL, &cpes, &nvdCPEs, &p.Repo, &p.Icon,
			&p.Note, &p.Position, &firstSeen, &baseline); err != nil {
			return nil, err
		}
		if f := strings.Fields(cpes); len(f) > 0 {
			p.CPEs = f
		}
		if f := strings.Fields(nvdCPEs); len(f) > 0 {
			p.NVDCPEs = f
		}
		p.FirstSeen = time.Unix(firstSeen, 0).UTC()
		if baseline.Valid {
			t := time.Unix(baseline.Int64, 0).UTC()
			p.BaselineAt = &t
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetNVDCPEs records the CPE set NVD returned every CVE of for a product (stored sorted; nil clears it). An unknown
// product is not an error: it left the watchlist meanwhile.
func (s *Store) SetNVDCPEs(ctx context.Context, productID string, cpes []string) error {
	sorted := slices.Sorted(slices.Values(cpes))
	_, err := s.db.ExecContext(ctx, `UPDATE product SET nvd_cpes = ? WHERE id = ?`, strings.Join(sorted, " "),
		productID)
	return err
}

// Components lists a product's components by name.
func (s *Store) Components(ctx context.Context, productID string) ([]Component, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, product_id, name, role FROM component WHERE product_id = ?
		ORDER BY name`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Component
	for rows.Next() {
		var c Component
		if err := rows.Scan(&c.ID, &c.ProductID, &c.Name, &c.Role); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Packages lists a component's packages by ecosystem and name.
func (s *Store) Packages(ctx context.Context, componentID int64) ([]ComponentPackage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT component_id, ecosystem, name FROM component_package
		WHERE component_id = ? ORDER BY ecosystem, name`, componentID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ComponentPackage
	for rows.Next() {
		var p ComponentPackage
		if err := rows.Scan(&p.ComponentID, &p.Ecosystem, &p.Name); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ProductPackages maps the name of each of a product's components to its packages, by ecosystem and name; a component
// without one is absent.
func (s *Store) ProductPackages(ctx context.Context, productID string) (map[string][]ComponentPackage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT c.name, p.component_id, p.ecosystem, p.name FROM component c
		JOIN component_package p ON p.component_id = c.id WHERE c.product_id = ? ORDER BY c.id, p.ecosystem, p.name`,
		productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]ComponentPackage{}
	for rows.Next() {
		var (
			component string
			p         ComponentPackage
		)
		if err := rows.Scan(&component, &p.ComponentID, &p.Ecosystem, &p.Name); err != nil {
			return nil, err
		}
		out[component] = append(out[component], p)
	}
	return out, rows.Err()
}

// Running lists a product's running versions, of every source, by version and source.
func (s *Store) Running(ctx context.Context, productID string) ([]RunningVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, version, source, hosts, since, judged_at FROM running_version
		WHERE product_id = ? ORDER BY version, source`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RunningVersion
	for rows.Next() {
		var (
			v      RunningVersion
			since  int64
			judged sql.NullInt64
		)
		if err := rows.Scan(&v.ProductID, &v.Version, &v.Source, &v.Hosts, &since, &judged); err != nil {
			return nil, err
		}
		v.Since = time.Unix(since, 0).UTC()
		if judged.Valid {
			t := time.Unix(judged.Int64, 0).UTC()
			v.JudgedAt = &t
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
