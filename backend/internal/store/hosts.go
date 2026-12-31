package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SourceAgent is the running_version source of the versions the host agents observed.
const SourceAgent = "agent"

var (
	// ErrHostExists is returned when a host of that name is already enrolled.
	ErrHostExists = errors.New("host exists")
	// ErrNoHost is returned when no host of that name or id is enrolled.
	ErrNoHost = errors.New("no such host")
)

// HostReport is one accepted agent report, already mapped to products.
type HostReport struct {
	AgentVersion, ReportedName, OSID, OSVersion, Arch, CollectError string
	// Images are the containers seen; HostID and LastSeen are ignored, set by PutHostReport. A stored container's
	// further products (Extra) are replaced by the report's.
	Images []HostImage
	// HasImages is false when the report carried no container section: stored images stay untouched.
	HasImages bool
	// KeepSockets are the sockets that did not answer: their stored images are not expired by goneBefore, as their
	// absence from the report says nothing about the containers.
	KeepSockets []string
	// Packages are the packages seen; HostID and LastSeen are ignored, set by PutHostReport.
	Packages []HostPackage
	// HasPackages is false when the report carried no package section: stored packages stay untouched.
	HasPackages bool
}

// encodeEnv is m as a JSON object for host_image.version_env; "" when m is empty.
func encodeEnv(m map[string]string) (string, error) {
	if len(m) == 0 {
		return "", nil
	}
	b, err := json.Marshal(m)
	return string(b), err
}

// decodeEnv reads host_image.version_env; nil for "".
func decodeEnv(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil, err
	}
	return m, nil
}

// nullString is s, NULL when empty.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

const hostCols = `id, name, token_hash, created_at, last_seen, agent_version, reported_name, os_id, os_version, arch,
	collect_error`

// scanHost reads a row of hostCols.
func scanHost(row interface{ Scan(dest ...any) error }) (Host, error) {
	var (
		h         Host
		created   int64
		lastSeen  sql.NullInt64
		tokenHash []byte
	)
	if err := row.Scan(&h.ID, &h.Name, &tokenHash, &created, &lastSeen, &h.AgentVersion, &h.ReportedName, &h.OSID,
		&h.OSVersion, &h.Arch, &h.CollectError); err != nil {
		return Host{}, err
	}
	h.TokenHash = append([]byte(nil), tokenHash...)
	h.CreatedAt = unixTime(created)
	h.LastSeen = ptrFromNull(lastSeen)
	return h, nil
}

// AddHost enrolls a host under name with its agent token's hash; ErrHostExists when the name is taken.
func (s *Store) AddHost(ctx context.Context, name string, tokenHash []byte, now time.Time) (Host, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx, `INSERT INTO host (name, token_hash, created_at) VALUES (?, ?, ?)
		ON CONFLICT (name) DO NOTHING RETURNING `+hostCols, name, tokenHash, now.Unix()))
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, ErrHostExists
	}
	return h, err
}

// SetHostToken replaces a host's token hash; ErrNoHost when the host is unknown.
func (s *Store) SetHostToken(ctx context.Context, name string, tokenHash []byte) error {
	res, err := s.db.ExecContext(ctx, `UPDATE host SET token_hash = ? WHERE name = ?`, tokenHash, name)
	if err != nil {
		return err
	}
	return noHostIfNone(res)
}

// noHostIfNone is ErrNoHost when res touched no row.
func noHostIfNone(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNoHost
	}
	return nil
}

// DeleteHost removes a host with everything its agent reported; ErrNoHost when the host is unknown. It leaves the
// agent running versions alone: the hub's next RecomputeAgentRunning sees the change, so it can publish it and
// kick the poller (a recompute here, in another process, would hide the change from the hub).
func (s *Store) DeleteHost(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM host WHERE name = ?`, name)
	if err != nil {
		return err
	}
	return noHostIfNone(res)
}

// Hosts lists every host by name.
func (s *Store) Hosts(ctx context.Context) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+hostCols+` FROM host ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// hostWhere reads the host a single-column condition selects; false when there is none.
func (s *Store) hostWhere(ctx context.Context, cond string, arg any) (Host, bool, error) {
	h, err := scanHost(s.db.QueryRowContext(ctx, `SELECT `+hostCols+` FROM host WHERE `+cond, arg)) //nolint:gosec // G202: cond is a constant
	if errors.Is(err, sql.ErrNoRows) {
		return Host{}, false, nil
	}
	if err != nil {
		return Host{}, false, err
	}
	return h, true, nil
}

// HostByName reads a host by its name; false when there is none.
func (s *Store) HostByName(ctx context.Context, name string) (Host, bool, error) {
	return s.hostWhere(ctx, `name = ?`, name)
}

// HostByToken reads the host a token hash belongs to; false when there is none.
func (s *Store) HostByToken(ctx context.Context, tokenHash []byte) (Host, bool, error) {
	return s.hostWhere(ctx, `token_hash = ?`, tokenHash)
}

// HostImages lists a host's images, or every host's for hostID 0, by host, socket and container.
func (s *Store) HostImages(ctx context.Context, hostID int64) ([]HostImage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, socket, container, runtime, image, digest, image_id,
		version_label, product_id, version, version_env, version_source, last_seen, compose_project FROM host_image
		WHERE ? = 0 OR host_id = ? ORDER BY host_id, socket, container`, hostID, hostID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HostImage
	for rows.Next() {
		var (
			im       HostImage
			product  sql.NullString
			env      string
			lastSeen int64
		)
		if err := rows.Scan(&im.HostID, &im.Socket, &im.Container, &im.Runtime, &im.Image, &im.Digest, &im.ImageID,
			&im.VersionLabel, &product, &im.Version, &env, &im.VersionSource, &lastSeen,
			&im.ComposeProject); err != nil {
			return nil, err
		}
		if im.VersionEnv, err = decodeEnv(env); err != nil {
			return nil, fmt.Errorf("host_image %d/%s/%s: version_env: %w", im.HostID, im.Socket, im.Container, err)
		}
		im.ProductID = product.String
		im.LastSeen = unixTime(lastSeen)
		out = append(out, im)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	return out, s.attachExtra(ctx, hostID, out)
}

// attachExtra fills the Extra of images (one host's, or every host's for hostID 0) from host_image_product.
func (s *Store) attachExtra(ctx context.Context, hostID int64, images []HostImage) error {
	type key struct {
		host              int64
		socket, container string
	}
	at := make(map[key]int, len(images))
	for i, im := range images {
		at[key{im.HostID, im.Socket, im.Container}] = i
	}
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, socket, container, product_id, version, version_source
		FROM host_image_product WHERE ? = 0 OR host_id = ? ORDER BY host_id, socket, container, product_id`,
		hostID, hostID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var (
			k key
			x HostImageProduct
		)
		if err := rows.Scan(&k.host, &k.socket, &k.container, &x.ProductID, &x.Version, &x.VersionSource); err != nil {
			return err
		}
		if i, ok := at[k]; ok {
			images[i].Extra = append(images[i].Extra, x)
		}
	}
	return rows.Err()
}

// putExtra replaces a container's further products with extra.
func putExtra(ctx context.Context, tx *sql.Tx, hostID int64, socket, container string, extra []HostImageProduct) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_image_product WHERE host_id = ? AND socket = ? AND container = ?`,
		hostID, socket, container); err != nil {
		return err
	}
	for _, x := range extra {
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_image_product (host_id, socket, container, product_id, version,
			version_source) VALUES (?, ?, ?, ?, ?, ?)`, hostID, socket, container, x.ProductID, x.Version,
			x.VersionSource); err != nil {
			return err
		}
	}
	return nil
}

// HostPackages lists a host's packages, or every host's for hostID 0, by host, ecosystem and name.
func (s *Store) HostPackages(ctx context.Context, hostID int64) ([]HostPackage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_id, ecosystem, name, version, product_id, last_seen
		FROM host_package WHERE ? = 0 OR host_id = ? ORDER BY host_id, ecosystem, name`, hostID, hostID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HostPackage
	for rows.Next() {
		var (
			p        HostPackage
			product  sql.NullString
			lastSeen int64
		)
		if err := rows.Scan(&p.HostID, &p.Ecosystem, &p.Name, &p.Version, &product, &lastSeen); err != nil {
			return nil, err
		}
		p.ProductID = product.String
		p.LastSeen = unixTime(lastSeen)
		out = append(out, p)
	}
	return out, rows.Err()
}

// PutHostReport stores an accepted report of a host in one transaction: the host's facts and last_seen, its images
// and packages when the report carried them, then the agent running versions are recomputed. A stored image or
// package the report no longer lists keeps its last_seen and goes once that is before goneBefore (an image of a
// KeepSockets socket excepted). Whatever the report carries, the host's images and packages last seen before
// dropBefore go, so a socket failing for good or a section never reported again does not freeze its rows.
// versionsChanged is true when an agent running version appeared or went. ErrNoHost when the host is unknown.
func (s *Store) PutHostReport(ctx context.Context, hostID int64, r HostReport, now, goneBefore,
	dropBefore time.Time) (versionsChanged bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE host SET last_seen = ?, agent_version = ?, reported_name = ?, os_id = ?,
			os_version = ?, arch = ?, collect_error = ? WHERE id = ?`, now.Unix(), r.AgentVersion, r.ReportedName, r.OSID,
			r.OSVersion, r.Arch, r.CollectError, hostID)
		if err != nil {
			return err
		}
		if err := noHostIfNone(res); err != nil {
			return err
		}
		if r.HasImages {
			if err := putImages(ctx, tx, hostID, r.Images, r.KeepSockets, now, goneBefore); err != nil {
				return err
			}
		}
		if r.HasPackages {
			if err := putPackages(ctx, tx, hostID, r.Packages, now, goneBefore); err != nil {
				return err
			}
		}
		// The age-out never undercuts the absence grace: a drop age shorter than it would otherwise delete a stopped
		// container's or a failing socket's rows that goneBefore keeps.
		ageOut := dropBefore
		if goneBefore.Before(ageOut) {
			ageOut = goneBefore
		}
		for _, q := range []string{
			`DELETE FROM host_image WHERE host_id = ? AND last_seen < ?`,
			`DELETE FROM host_package WHERE host_id = ? AND last_seen < ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, hostID, ageOut.Unix()); err != nil {
				return err
			}
		}
		versionsChanged, err = recomputeAgent(ctx, tx, now, dropBefore)
		return err
	})
	return versionsChanged, err
}

// keepDigestVersion is putImages' condition for keeping the stored version: the report has none, and the stored one
// came from the registry for the same product and digest.
const keepDigestVersion = `excluded.version = '' AND host_image.version_source = 'digest'
	AND host_image.product_id IS excluded.product_id AND host_image.digest = excluded.digest`

func putImages(ctx context.Context, tx *sql.Tx, hostID int64, images []HostImage, keepSockets []string, now,
	goneBefore time.Time) error {
	for _, im := range images {
		env, err := encodeEnv(im.VersionEnv)
		if err != nil {
			return err
		}
		// A report without a version keeps a registry version the resolver stored for the same product and digest
		// since the report was mapped: the report read the image_version table before the answer landed, and the
		// resolver does not ask again for a digest it has answered. Both CASEs read the row as it was.
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_image (host_id, socket, container, runtime, image, digest,
			image_id, version_label, product_id, version, version_env, version_source, last_seen, compose_project)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (host_id, socket, container) DO UPDATE SET runtime = excluded.runtime, image = excluded.image,
				digest = excluded.digest, image_id = excluded.image_id, version_label = excluded.version_label,
				product_id = excluded.product_id, version_env = excluded.version_env, last_seen = excluded.last_seen,
				compose_project = excluded.compose_project,
				version = CASE WHEN `+keepDigestVersion+` THEN host_image.version ELSE excluded.version END,
				version_source = CASE WHEN `+keepDigestVersion+` THEN host_image.version_source
					ELSE excluded.version_source END`,
			hostID, im.Socket, im.Container, im.Runtime, im.Image, im.Digest, im.ImageID, im.VersionLabel,
			nullString(im.ProductID), im.Version, env, im.VersionSource, now.Unix(), im.ComposeProject); err != nil {
			return err
		}
		if err := putExtra(ctx, tx, hostID, im.Socket, im.Container, im.Extra); err != nil {
			return err
		}
	}
	// "[]", never "null": json_each('null') yields one NULL row, and NOT IN with a NULL keeps every row.
	keep, err := json.Marshal(append([]string{}, keepSockets...))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM host_image WHERE host_id = ? AND last_seen < ?
		AND socket NOT IN (SELECT value FROM json_each(?))`, hostID, goneBefore.Unix(), string(keep))
	return err
}

func putPackages(ctx context.Context, tx *sql.Tx, hostID int64, pkgs []HostPackage, now, goneBefore time.Time) error {
	for _, p := range pkgs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO host_package (host_id, ecosystem, name, version, product_id,
			last_seen) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (host_id, ecosystem, name) DO UPDATE SET version = excluded.version,
				product_id = excluded.product_id, last_seen = excluded.last_seen`,
			hostID, p.Ecosystem, p.Name, p.Version, nullString(p.ProductID), now.Unix()); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM host_package WHERE host_id = ? AND last_seen < ?`, hostID,
		goneBefore.Unix())
	return err
}

// Reassign sets the product, version, version source and further products (Extra, replaced whole) of the given
// images and the product and version of the given packages, each found by its primary key, and recomputes the agent
// running versions, in one transaction.
func (s *Store) Reassign(ctx context.Context, images []HostImage, pkgs []HostPackage, now,
	dropBefore time.Time) (versionsChanged bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		for _, im := range images {
			if _, err := tx.ExecContext(ctx, `UPDATE host_image SET product_id = ?, version = ?, version_source = ?
				WHERE host_id = ? AND socket = ? AND container = ?`,
				nullString(im.ProductID), im.Version, im.VersionSource, im.HostID, im.Socket, im.Container); err != nil {
				return err
			}
			if err := putExtra(ctx, tx, im.HostID, im.Socket, im.Container, im.Extra); err != nil {
				return err
			}
		}
		for _, p := range pkgs {
			if _, err := tx.ExecContext(ctx, `UPDATE host_package SET product_id = ?, version = ?
				WHERE host_id = ? AND ecosystem = ? AND name = ?`,
				nullString(p.ProductID), p.Version, p.HostID, p.Ecosystem, p.Name); err != nil {
				return err
			}
		}
		versionsChanged, err = recomputeAgent(ctx, tx, now, dropBefore)
		return err
	})
	return versionsChanged, err
}

// RecomputeAgentRunning derives the agent running versions from the stored observations in its own transaction.
func (s *Store) RecomputeAgentRunning(ctx context.Context, now, dropBefore time.Time) (versionsChanged bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		versionsChanged, err = recomputeAgent(ctx, tx, now, dropBefore)
		return err
	})
	return versionsChanged, err
}

// liveAgent is the set of (product_id, version, hosts) the hosts seen since :drop_before observe, through a
// container's primary product, a further one (host_image_product) or a package.
const liveAgent = `WITH obs AS (
		SELECT product_id, version, host_id FROM host_image   WHERE product_id IS NOT NULL AND version <> ''
		UNION
		SELECT product_id, version, host_id FROM host_image_product WHERE version <> ''
		UNION
		SELECT product_id, version, host_id FROM host_package WHERE product_id IS NOT NULL AND version <> ''
	), live AS (
		SELECT o.product_id, o.version, COUNT(DISTINCT o.host_id) AS hosts
		FROM obs o JOIN host h ON h.id = o.host_id
		WHERE h.last_seen >= :drop_before
		GROUP BY o.product_id, o.version
	)`

// recomputeAgent brings the agent rows of running_version in step with the observations of the hosts seen since
// dropBefore: a new version is inserted with since = now, an existing one only gets its host count, a version no
// longer observed is deleted. Rows of other sources are never touched. versionsChanged is true when a row was
// inserted or deleted; a changed host count alone is not a change.
func recomputeAgent(ctx context.Context, tx *sql.Tx, now, dropBefore time.Time) (versionsChanged bool, err error) {
	dropArg := sql.Named("drop_before", dropBefore.Unix())
	res, err := tx.ExecContext(ctx, liveAgent+`
		DELETE FROM running_version WHERE source = 'agent'
			AND (product_id, version) NOT IN (SELECT product_id, version FROM live)`, dropArg)
	if err != nil {
		return false, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	var added int64
	if err := tx.QueryRowContext(ctx, liveAgent+`
		SELECT COUNT(*) FROM live l WHERE NOT EXISTS (SELECT 1 FROM running_version r
			WHERE r.product_id = l.product_id AND r.version = l.version AND r.source = 'agent')`,
		dropArg).Scan(&added); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, liveAgent+`
		INSERT INTO running_version (product_id, version, source, hosts, since)
		SELECT product_id, version, 'agent', hosts, :now FROM live WHERE true
		ON CONFLICT (product_id, version, source) DO UPDATE SET hosts = excluded.hosts`,
		dropArg, sql.Named("now", now.Unix())); err != nil {
		return false, err
	}
	return deleted > 0 || added > 0, nil
}
