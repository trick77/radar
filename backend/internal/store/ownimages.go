package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ImageProduct is a product made from a reported own image.
type ImageProduct struct{ ID, Name, Image string }

// ErrProductTaken is returned when an own image's product id is held by a watchlist product or by an image product
// of another image.
var ErrProductTaken = errors.New("store: product id taken by a watchlist product")

// imagePosition is the position of every image product: after any watchlist product.
const imagePosition = 1_000_000

// UpsertImageProduct creates the product for an own image (kind "image", origin "image") or leaves an existing one as
// it is (name and image refreshed, first_seen, baseline_at and findings untouched). ErrProductTaken when a watchlist
// product holds the id, or an image product with another image holds it.
func (s *Store) UpsertImageProduct(ctx context.Context, p ImageProduct, now time.Time) (created bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var origin, image string
		err := tx.QueryRowContext(ctx, `SELECT origin, image FROM product WHERE id = ?`, p.ID).Scan(&origin, &image)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			created = true
			_, err := tx.ExecContext(ctx, `INSERT INTO product (id, name, kind, origin, image, position, first_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, p.ID, p.Name, KindImage, OriginImage, p.Image, imagePosition, now.Unix())
			return err
		case err != nil:
			return err
		case origin != OriginImage || image != p.Image:
			return ErrProductTaken
		}
		_, err = tx.ExecContext(ctx, `UPDATE product SET name = ?, image = ? WHERE id = ?`, p.Name, p.Image, p.ID)
		return err
	})
	if err != nil {
		return false, err
	}
	return created, nil
}

// DeleteUncoveredImageProducts deletes the image products whose image covered no longer accepts, with everything
// they own (ON DELETE CASCADE); deleted are their ids, sorted. Watchlist products are never touched.
func (s *Store) DeleteUncoveredImageProducts(ctx context.Context, covered func(image string) bool) (deleted []string,
	err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, image FROM product WHERE origin = ? ORDER BY id`, OriginImage)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, image string
			if err := rows.Scan(&id, &image); err != nil {
				_ = rows.Close()
				return err
			}
			if !covered(image) {
				deleted = append(deleted, id)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()
		for _, id := range deleted {
			if _, err := tx.ExecContext(ctx, `DELETE FROM product WHERE id = ? AND origin = ?`, id,
				OriginImage); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return deleted, nil
}

// SetProductRepo stores the GitHub owner/name an image product's image config names; no-op when unchanged and for a
// watchlist product, whose repo is the watchlist's.
func (s *Store) SetProductRepo(ctx context.Context, productID, repo string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE product SET repo = ? WHERE id = ? AND origin = ? AND repo <> ?`, repo,
		productID, OriginImage, repo)
	return err
}

// Bundled is one package inside an own image.
type Bundled struct {
	// Component is the component name: the Go module path, "npm:<name>" or "deb:<name>".
	Component string
	Ecosystem string
	Name      string
	Version   string
}

// The parts of an own image's content, each read and stored on its own.
const (
	// PartSBOM is what the image's SBOM attestation lists: every component not prefixed "npm:".
	PartSBOM = "sbom"
	// PartNPM is what package-lock.json at the release commit lists: the "npm:" components.
	PartNPM = "npm"
)

// npmPrefix starts the component name of an npm package.
const npmPrefix = "npm:"

// partCond is the SQL condition on component.name selecting part's bundled components; ok is false for an unknown
// part.
func partCond(part string) (cond string, ok bool) {
	switch part {
	case PartSBOM:
		return `substr(name, 1, 4) <> '` + npmPrefix + `'`, true
	case PartNPM:
		return `substr(name, 1, 4) = '` + npmPrefix + `'`, true
	}
	return "", false
}

// SetBundled records the packages of one part (PartSBOM: every component not prefixed "npm:"; PartNPM: the "npm:"
// ones) for one running version, as a set diff: new components are inserted with role bundled and their (ecosystem,
// name) package, kept ones keep their id, component_version rows of this part and running are replaced, and a
// bundled component of this part that no running version references any more is deleted together with its
// component_baseline row. The other part and other running versions are untouched.
func (s *Store) SetBundled(ctx context.Context, productID, running, part string, pkgs []Bundled) error {
	cond, ok := partCond(part)
	if !ok {
		return fmt.Errorf("store: unknown bundled part %q", part)
	}
	for _, p := range pkgs {
		if strings.HasPrefix(p.Component, npmPrefix) != (part == PartNPM) {
			return fmt.Errorf("store: component %s is not of part %s", p.Component, part)
		}
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		//nolint:gosec // G202: cond is a constant
		if _, err := tx.ExecContext(ctx, `DELETE FROM component_version WHERE product_id = ?1 AND running = ?2
			AND component IN (SELECT name FROM component WHERE product_id = ?1 AND role = 'bundled' AND `+cond+`)`,
			productID, running); err != nil {
			return err
		}
		for _, p := range pkgs {
			if err := putBundled(ctx, tx, productID, running, p); err != nil {
				return fmt.Errorf("bundled %s: %w", p.Component, err)
			}
		}
		return deleteUnusedBundled(ctx, tx, productID, cond)
	})
}

// putBundled makes sure p's component (role bundled) and its package exist and stores its version for running. A
// kept component's other packages go: its package is the one the image names now.
func putBundled(ctx context.Context, tx *sql.Tx, productID, running string, p Bundled) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO component (product_id, name, role) VALUES (?, ?, 'bundled')
		ON CONFLICT (product_id, name) DO NOTHING`, productID, p.Component); err != nil {
		return err
	}
	var (
		id   int64
		role string
	)
	if err := tx.QueryRowContext(ctx, `SELECT id, role FROM component WHERE product_id = ? AND name = ?`, productID,
		p.Component).Scan(&id, &role); err != nil {
		return err
	}
	if role != RoleBundled {
		return fmt.Errorf("component has role %s", role)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM component_package WHERE component_id = ?
		AND (ecosystem, name) <> (?, ?)`, id, p.Ecosystem, p.Name); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO component_package (component_id, ecosystem, name) VALUES (?, ?, ?)
		ON CONFLICT DO NOTHING`, id, p.Ecosystem, p.Name); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO component_version (product_id, component, running, version)
		VALUES (?, ?, ?, ?) ON CONFLICT (product_id, component, running) DO UPDATE SET version = excluded.version`,
		productID, p.Component, running, p.Version)
	return err
}

// deleteUnusedBundled deletes a product's bundled components matching cond (a condition on component.name, "true"
// for all) that no component_version row references, with their component_baseline rows.
func deleteUnusedBundled(ctx context.Context, tx *sql.Tx, productID, cond string) error {
	unused := `SELECT name FROM component c WHERE c.product_id = ?1 AND c.role = 'bundled' AND ` + cond + `
		AND NOT EXISTS (SELECT 1 FROM component_version v WHERE v.product_id = ?1 AND v.component = c.name)`
	//nolint:gosec // G202: cond is a constant
	if _, err := tx.ExecContext(ctx, `DELETE FROM component_baseline WHERE product_id = ?1 AND component IN (`+
		unused+`)`, productID); err != nil {
		return err
	}
	//nolint:gosec // G202: cond is a constant
	_, err := tx.ExecContext(ctx, `DELETE FROM component WHERE product_id = ?1 AND name IN (`+unused+`)`, productID)
	return err
}

// PruneBundled drops the component_version rows of a product's bundled components for running versions not in
// running, then the bundled components nothing references any more (with their component_baseline rows).
func (s *Store) PruneBundled(ctx context.Context, productID string, running []string) error {
	keep, err := jsonList(running)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM component_version WHERE product_id = ?1
			AND running NOT IN (SELECT value FROM json_each(?2))
			AND component IN (SELECT name FROM component WHERE product_id = ?1 AND role = 'bundled')`,
			productID, keep); err != nil {
			return err
		}
		return deleteUnusedBundled(ctx, tx, productID, "true")
	})
}

// PutImageScan stores sc, replacing the row of its product and digest.
func (s *Store) PutImageScan(ctx context.Context, sc ImageScan) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO image_scan (product_id, digest, version, repo, revision, sbom_status,
			sbom_at, sbom_error, npm_status, npm_at, npm_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (product_id, digest) DO UPDATE SET version = excluded.version, repo = excluded.repo,
			revision = excluded.revision, sbom_status = excluded.sbom_status, sbom_at = excluded.sbom_at,
			sbom_error = excluded.sbom_error, npm_status = excluded.npm_status, npm_at = excluded.npm_at,
			npm_error = excluded.npm_error`,
		sc.ProductID, sc.Digest, sc.Version, sc.Repo, sc.Revision, sc.SBOMStatus, nullTimePtr(sc.SBOMAt), sc.SBOMError,
		sc.NPMStatus, nullTimePtr(sc.NPMAt), sc.NPMError)
	return err
}

// ImageScans lists a product's image scans, or every product's for productID "", by product, version and digest.
func (s *Store) ImageScans(ctx context.Context, productID string) ([]ImageScan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT product_id, digest, version, repo, revision, sbom_status, sbom_at,
		sbom_error, npm_status, npm_at, npm_error FROM image_scan WHERE ?1 = '' OR product_id = ?1
		ORDER BY product_id, version, digest`, productID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ImageScan
	for rows.Next() {
		var (
			sc          ImageScan
			sbomAt, npm sql.NullInt64
		)
		if err := rows.Scan(&sc.ProductID, &sc.Digest, &sc.Version, &sc.Repo, &sc.Revision, &sc.SBOMStatus, &sbomAt,
			&sc.SBOMError, &sc.NPMStatus, &npm, &sc.NPMError); err != nil {
			return nil, err
		}
		sc.SBOMAt, sc.NPMAt = ptrFromNull(sbomAt), ptrFromNull(npm)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// PruneImageScans deletes a product's image scans of digests not in keepDigests.
func (s *Store) PruneImageScans(ctx context.Context, productID string, keepDigests []string) error {
	keep, err := jsonList(keepDigests)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM image_scan WHERE product_id = ?
		AND digest NOT IN (SELECT value FROM json_each(?))`, productID, keep)
	return err
}

// ReportedOwnImages lists the image digests the stored containers of every image product carry, through the
// container's primary product or a further one, one row per product and digest, by product and digest. Containers
// without a digest are left out. Of several hosts or containers the highest version and architecture is taken (by
// text): one digest is one image, so they differ only by a version or architecture not reported.
func (s *Store) ReportedOwnImages(ctx context.Context) ([]ReportedImage, error) {
	rows, err := s.db.QueryContext(ctx, `WITH obs AS (
			SELECT product_id, digest, version, host_id FROM host_image
				WHERE product_id IS NOT NULL AND digest <> ''
			UNION
			SELECT x.product_id, i.digest, x.version, i.host_id FROM host_image_product x
				JOIN host_image i ON i.host_id = x.host_id AND i.socket = x.socket AND i.container = x.container
				WHERE i.digest <> ''
		)
		SELECT p.id, p.image, o.digest, max(o.version), coalesce(max(nullif(h.arch, '')), '')
		FROM obs o JOIN product p ON p.id = o.product_id JOIN host h ON h.id = o.host_id
		WHERE p.origin = ?
		GROUP BY p.id, o.digest ORDER BY p.id, o.digest`, OriginImage)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReportedImage
	for rows.Next() {
		var r ReportedImage
		if err := rows.Scan(&r.ProductID, &r.Repository, &r.Digest, &r.Version, &r.Arch); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// QueueAlertHook is QueueAlert with a hook delivery of payload queued in the same transaction, only when the alert
// was queued (its Dedup was new). An empty payload queues no delivery.
func (s *Store) QueueAlertHook(ctx context.Context, a *Alert, payload []byte, now time.Time) (queued bool, err error) {
	if len(payload) == 0 {
		return s.QueueAlert(ctx, a)
	}
	a.Covered, a.SentAt = false, nil
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if queued, err = insertAlert(ctx, tx, a); err != nil || !queued {
			return err
		}
		_, err := insertHook(ctx, tx, &a.ID, payload, now)
		return err
	})
	if err != nil {
		return false, err
	}
	return queued, nil
}

// QueueSummaryHook is QueueSummary with a hook delivery of payload queued in the same transaction, only when the
// summary was stored (its Dedup was new; a covered summary counts). An empty payload queues no delivery.
func (s *Store) QueueSummaryHook(ctx context.Context, summary *Alert, covered []Alert, payload []byte,
	now time.Time) (queued bool, err error) {
	if len(payload) == 0 {
		return s.QueueSummary(ctx, summary, covered)
	}
	if summary.Covered {
		asCovered(summary)
	} else {
		summary.SentAt = nil
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if queued, err = insertAlert(ctx, tx, summary); err != nil || !queued {
			return err
		}
		for i := range covered {
			asCovered(&covered[i])
			if _, err := insertAlert(ctx, tx, &covered[i]); err != nil {
				return err
			}
		}
		_, err := insertHook(ctx, tx, &summary.ID, payload, now)
		return err
	})
	if err != nil {
		return false, err
	}
	return queued, nil
}

// insertHook queues a delivery and returns its id; alertID nil = it goes with no alert.
func insertHook(ctx context.Context, tx *sql.Tx, alertID *int64, payload []byte, now time.Time) (id int64, err error) {
	err = tx.QueryRowContext(ctx, `INSERT INTO hook_delivery (alert_id, payload, created_at) VALUES (?, ?, ?)
		RETURNING id`, alertID, string(payload), now.Unix()).Scan(&id)
	return id, err
}

// UnsentHookTexts lists up to limit plain texts of vulns whose findings went to the hook (or are about to) and whose
// text, as it is now, is not on its way: never queued, rewritten since, given up, or queued before the vuln was
// pushed last (the receiver drops old texts, so a new push needs its text again). The findings' payloads say what was
// pushed; one given up does not count.
func (s *Store) UnsentHookTexts(ctx context.Context, limit int) ([]HookText, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH pushed AS (
			SELECT json_extract(f.value, '$.vuln_id') AS id, max(d.id) AS last
			FROM hook_delivery d, json_each(d.payload, '$.findings') f WHERE d.gave_up_at IS NULL GROUP BY 1)
		SELECT p.id, o.created_at, o.output FROM pushed p
			JOIN vuln_alias a ON a.alias = p.id
			JOIN llm_output o ON o.vuln_id = a.vuln_id AND o.kind = 'plain'
			LEFT JOIN hook_text t ON t.vuln_id = p.id
			LEFT JOIN hook_delivery d ON d.id = t.delivery_id
		WHERE t.vuln_id IS NULL OR t.written_at != o.created_at OR d.gave_up_at IS NOT NULL OR t.delivery_id < p.last
		ORDER BY p.id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HookText
	for rows.Next() {
		var t HookText
		var at int64
		if err := rows.Scan(&t.VulnID, &at, &t.Text); err != nil {
			return nil, err
		}
		t.WrittenAt = unixTime(at)
		out = append(out, t)
	}
	return out, rows.Err()
}

// QueueHookTexts queues a delivery of payload and marks the texts it carries as queued, in one transaction.
func (s *Store) QueueHookTexts(ctx context.Context, texts []HookText, payload []byte, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		id, err := insertHook(ctx, tx, nil, payload, now)
		if err != nil {
			return err
		}
		for _, t := range texts {
			if _, err := tx.ExecContext(ctx, `INSERT INTO hook_text (vuln_id, written_at, delivery_id) VALUES (?, ?, ?)
				ON CONFLICT (vuln_id) DO UPDATE SET written_at = excluded.written_at, delivery_id = excluded.delivery_id`,
				t.VulnID, t.WrittenAt.Unix(), id); err != nil {
				return err
			}
		}
		return nil
	})
}

// PendingHooks lists the hook deliveries neither sent nor given up, oldest first.
func (s *Store) PendingHooks(ctx context.Context) ([]HookDelivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, alert_id, payload, created_at, sent_at, attempts, last_error,
		last_attempt, gave_up_at FROM hook_delivery WHERE sent_at IS NULL AND gave_up_at IS NULL
		ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HookDelivery
	for rows.Next() {
		var (
			h                HookDelivery
			alertID          sql.NullInt64
			created          int64
			sent, last, gave sql.NullInt64
		)
		if err := rows.Scan(&h.ID, &alertID, &h.Payload, &created, &sent, &h.Attempts, &h.LastError, &last,
			&gave); err != nil {
			return nil, err
		}
		if alertID.Valid {
			h.AlertID = &alertID.Int64
		}
		h.CreatedAt, h.SentAt, h.LastAttempt, h.GaveUpAt = unixTime(created), ptrFromNull(sent), ptrFromNull(last),
			ptrFromNull(gave)
		out = append(out, h)
	}
	return out, rows.Err()
}

// MarkHookSent records a hook delivery as sent at at.
func (s *Store) MarkHookSent(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hook_delivery SET sent_at = ? WHERE id = ?`, at.Unix(), id)
	return err
}

// MarkHookFailed counts a failed attempt to deliver a hook at at and keeps its error.
func (s *Store) MarkHookFailed(ctx context.Context, id int64, errText string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hook_delivery SET attempts = attempts + 1, last_error = ?, last_attempt = ?
		WHERE id = ?`, errText, at.Unix(), id)
	return err
}

// GiveUpHook drops a hook delivery for good at at with text as its last error; one given up already keeps its time.
func (s *Store) GiveUpHook(ctx context.Context, id int64, text string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE hook_delivery SET gave_up_at = ?, last_error = ?
		WHERE id = ? AND gave_up_at IS NULL`, at.Unix(), text, id)
	return err
}

// FailingHooks counts the pending hook deliveries that failed at least once; lastError is the error of the latest
// failed attempt among them, "" when n is 0.
func (s *Store) FailingHooks(ctx context.Context) (n int, lastError string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT count(*), coalesce((SELECT last_error FROM hook_delivery
			WHERE sent_at IS NULL AND gave_up_at IS NULL AND attempts > 0 ORDER BY last_attempt DESC, id DESC LIMIT 1), '')
		FROM hook_delivery WHERE sent_at IS NULL AND gave_up_at IS NULL AND attempts > 0`).Scan(&n, &lastError)
	return n, lastError, err
}
