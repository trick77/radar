package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
)

// inTx runs fn in a transaction, committed when fn returns nil.
func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// nullTime is t as unix seconds, NULL when zero.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

// nullTimePtr is *t as unix seconds, NULL when nil.
func nullTimePtr(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.Unix()
}

// fromNull is a nullable unix column as a time, zero when NULL.
func fromNull(n sql.NullInt64) time.Time {
	if !n.Valid {
		return time.Time{}
	}
	return time.Unix(n.Int64, 0).UTC()
}

// ptrFromNull is a nullable unix column as a time, nil when NULL.
func ptrFromNull(n sql.NullInt64) *time.Time {
	if !n.Valid {
		return nil
	}
	t := time.Unix(n.Int64, 0).UTC()
	return &t
}

// unixTime is a unix column as a UTC time.
func unixTime(n int64) time.Time { return time.Unix(n, 0).UTC() }

// boolInt is b as SQLite's 0 or 1.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// jsonList encodes a list column; nil is "[]".
func jsonList[T any](xs []T) (string, error) {
	if len(xs) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(xs)
	return string(b), err
}

// decodeList decodes a list column; an empty list stays nil.
func decodeList[T any](s string) ([]T, error) {
	if s == "" || s == "[]" {
		return nil, nil
	}
	var out []T
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// jsonStrings is xs as a JSON array, "[]" when empty: one parameter that json_each(?) unpacks into an IN list.
func jsonStrings(xs []string) string {
	if len(xs) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(xs) // strings always marshal
	return string(b)
}

// placeholders is n comma-separated "?".
func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

// normID is an advisory id as vuln and vuln_alias store it: trimmed, upper-case.
func normID(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

// cveKey parses "CVE-<year>-<number>".
func cveKey(id string) (year, num int, ok bool) {
	rest, found := strings.CutPrefix(id, "CVE-")
	if !found {
		return 0, 0, false
	}
	y, n, found := strings.Cut(rest, "-")
	if !found {
		return 0, 0, false
	}
	year, err1 := strconv.Atoi(y)
	num, err2 := strconv.Atoi(n)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return year, num, true
}

// canonicalID picks a vuln's id from its aliases: the lowest CVE id (year, then number), else the lowest GHSA id,
// else fallback.
func canonicalID(ids []string, fallback string) string {
	best, bestYear, bestNum := "", 0, 0
	for _, id := range ids {
		if y, n, ok := cveKey(id); ok && (best == "" || y < bestYear || y == bestYear && n < bestNum) {
			best, bestYear, bestNum = id, y, n
		}
	}
	if best != "" {
		return best
	}
	for _, id := range ids {
		if strings.HasPrefix(id, "GHSA-") && (best == "" || id < best) {
			best = id
		}
	}
	if best != "" {
		return best
	}
	return fallback
}

// sourceRank orders the sources whose summary and details win: ghsa, osv, nvd, openjdk, wpvuln, then any other.
func sourceRank(src string) int {
	if i := slices.Index([]string{"ghsa", "osv", "nvd", "openjdk", "wpvuln"}, src); i >= 0 {
		return i
	}
	return 99
}

// advisoryIDs is a's id and aliases, normalised, without duplicates or blanks.
func advisoryIDs(a source.Advisory) []string {
	out := []string{normID(a.ID)}
	for _, al := range a.Aliases {
		if id := normID(al); id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// sortedCopy is a sorted copy of xs without duplicates.
func sortedCopy(xs []string) []string {
	out := slices.Clone(xs)
	slices.Sort(out)
	return slices.Compact(out)
}

// UpsertAdvisory stores a as the record (a.Source, a.ID) and attaches it to a vuln: the vuln that already owns a.ID
// or any of a.Aliases, else a new one. When those ids belong to several vulns they are merged into one (records,
// aliases, signal, llm output and findings move; a finding that collides on its unique key keeps the older
// first_seen and the other row is deleted with its alerts and mute).
// The vuln's id is the canonical one of all its aliases: the lowest "CVE-…" (compared by year, then number,
// numerically), else the lowest "GHSA-…", else the id it was created with; when that changes the row is renamed
// (foreign keys follow by ON UPDATE CASCADE). Ids are matched and stored upper-case.
// The vuln's own columns are recomputed from its non-withdrawn records: severity and cvss = the highest; summary and
// details = the first non-empty in source order ghsa, osv, nvd, openjdk, wpvuln, or a text-only record's (PutText)
// when none has either; published = earliest, modified = latest; cwes = union, sorted.
// A text-only record under a's key becomes a full one.
// The record's affected list is merged into the stored one (mergeAffected), not replaced, unless a is withdrawn;
// the stored entries of a package in a.Complete are replaced by a's (none: the entry goes). An advisory with
// a.Complete set but no affected entry and no stored record is not stored at all (vulnID "").
// changed is false when the stored record was byte-identical in every column but fetched_at, after that merge.
func (s *Store) UpsertAdvisory(ctx context.Context, a source.Advisory, now time.Time) (vulnID string, changed bool, err error) {
	if a.Source == "" || normID(a.ID) == "" {
		return "", false, errors.New("store: advisory without source or id")
	}
	ids := advisoryIDs(a)
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if len(a.Affected) == 0 && len(a.Complete) > 0 {
			// A complete answer that names no tracked package only clears a stored record; with none, nothing to do.
			// A text-only record has nothing to clear, and must not get this record's severity.
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM source_record WHERE source = ? AND source_id = ?
				AND text_only = 0`, a.Source, a.ID).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return nil
			}
		}
		owners, err := owningVulns(ctx, tx, a, ids)
		if err != nil {
			return err
		}
		var target string
		if len(owners) == 0 {
			target = canonicalID(ids, ids[0])
			if _, err := tx.ExecContext(ctx, `INSERT INTO vuln (id, first_seen) VALUES (?, ?)`, target, now.Unix()); err != nil {
				return err
			}
		} else {
			target = owners[0]
			for _, o := range owners[1:] {
				if err := mergeVuln(ctx, tx, target, o); err != nil {
					return err
				}
			}
		}
		for _, id := range append([]string{target}, ids...) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO vuln_alias (alias, vuln_id) VALUES (?, ?)
				ON CONFLICT (alias) DO NOTHING`, id, target); err != nil {
				return err
			}
		}
		if target, err = renameVuln(ctx, tx, target); err != nil {
			return err
		}
		if changed, err = putRecord(ctx, tx, target, a, now); err != nil {
			return err
		}
		vulnID = target
		return recomputeVuln(ctx, tx, target)
	})
	if err != nil {
		return "", false, err
	}
	return vulnID, changed, nil
}

// owningVulns lists the vulns that own one of ids or the record (a.Source, a.ID), oldest first.
func owningVulns(ctx context.Context, tx *sql.Tx, a source.Advisory, ids []string) ([]string, error) {
	args := make([]any, 0, len(ids)+2)
	for _, id := range ids {
		args = append(args, id)
	}
	args = append(args, a.Source, a.ID)
	//nolint:gosec // G202: only "?" placeholders are concatenated
	rows, err := tx.QueryContext(ctx, `SELECT id FROM vuln
		WHERE id IN (SELECT vuln_id FROM vuln_alias WHERE alias IN (`+placeholders(len(ids))+`))
			OR id IN (SELECT vuln_id FROM source_record WHERE source = ? AND source_id = ?)
		ORDER BY first_seen, id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// mergeVuln moves everything of the vuln from into the vuln into and deletes from.
func mergeVuln(ctx context.Context, tx *sql.Tx, into, from string) error {
	for _, q := range []string{
		`UPDATE vuln_alias SET vuln_id = ? WHERE vuln_id = ?`,
		`UPDATE source_record SET vuln_id = ? WHERE vuln_id = ?`,
		`UPDATE OR IGNORE llm_output SET vuln_id = ? WHERE vuln_id = ?`,
		`UPDATE activity SET vuln_id = ? WHERE vuln_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, into, from); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM llm_output WHERE vuln_id = ?`, from); err != nil {
		return err
	}
	if err := mergeSignal(ctx, tx, into, from); err != nil {
		return err
	}
	if err := mergeFindings(ctx, tx, into, from); err != nil {
		return err
	}
	if err := moveHookComposes(ctx, tx, into, from); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vuln SET first_seen = min(first_seen,
		(SELECT first_seen FROM vuln WHERE id = ?)) WHERE id = ?`, from, into); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM vuln WHERE id = ?`, from)
	return err
}

// mergeSignal keeps the newer of the two vulns' signals, on into.
func mergeSignal(ctx context.Context, tx *sql.Tx, into, from string) error {
	at := func(id string) (sql.NullInt64, error) {
		var n sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT updated_at FROM signal WHERE vuln_id = ?`, id).Scan(&n)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return n, err
	}
	intoAt, err := at(into)
	if err != nil {
		return err
	}
	fromAt, err := at(from)
	if err != nil || !fromAt.Valid {
		return err
	}
	if intoAt.Valid && intoAt.Int64 >= fromAt.Int64 {
		_, err = tx.ExecContext(ctx, `DELETE FROM signal WHERE vuln_id = ?`, from)
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM signal WHERE vuln_id = ?`, into); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE signal SET vuln_id = ? WHERE vuln_id = ?`, into, from)
	return err
}

// mergeFindings moves from's findings to into; of two that collide the older (by first_seen) stays.
func mergeFindings(ctx context.Context, tx *sql.Tx, into, from string) error {
	type moving struct {
		id                          int64
		product, component, running string
		firstSeen                   int64
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, product_id, component, running, first_seen FROM finding
		WHERE vuln_id = ?`, from)
	if err != nil {
		return err
	}
	var ms []moving
	for rows.Next() {
		var m moving
		if err := rows.Scan(&m.id, &m.product, &m.component, &m.running, &m.firstSeen); err != nil {
			_ = rows.Close()
			return err
		}
		ms = append(ms, m)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, m := range ms {
		var otherID, otherSeen int64
		err := tx.QueryRowContext(ctx, `SELECT id, first_seen FROM finding
			WHERE vuln_id = ? AND product_id = ? AND component = ? AND running = ?`,
			into, m.product, m.component, m.running).Scan(&otherID, &otherSeen)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		case m.firstSeen < otherSeen:
			if err := moveHookFinding(ctx, tx, m.id, otherID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM finding WHERE id = ?`, otherID); err != nil {
				return err
			}
		default:
			if err := moveHookFinding(ctx, tx, otherID, m.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM finding WHERE id = ?`, m.id); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE finding SET vuln_id = ? WHERE id = ?`, into, m.id); err != nil {
			return err
		}
	}
	return nil
}

// renameVuln gives the vuln id its canonical id over all its aliases and returns it.
func renameVuln(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	aliases, err := queryStrings(ctx, tx, `SELECT alias FROM vuln_alias WHERE vuln_id = ?`, id)
	if err != nil {
		return "", err
	}
	want := canonicalID(aliases, id)
	if want == id {
		return id, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vuln SET id = ? WHERE id = ?`, want, id); err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE activity SET vuln_id = ? WHERE vuln_id = ?`, want, id); err != nil {
		return "", err
	}
	if err := moveHookComposes(ctx, tx, want, id); err != nil {
		return "", err
	}
	return want, nil
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// queryStrings reads a one-column query.
func queryStrings(ctx context.Context, q querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// putRecord upserts the record of a on vuln vulnID and reports whether a column other than fetched_at changed.
func putRecord(ctx context.Context, tx *sql.Tx, vulnID string, a source.Advisory, now time.Time) (bool, error) {
	type cols struct {
		vulnID, url, summary, details string
		severity                      int64
		score                         float64
		vector, cwes, aliases         string
		published, modified           sql.NullInt64
		withdrawn                     int64
		affected, raw                 string
		textOnly                      bool
	}
	cwes, err := jsonList(sortedCopy(a.CWEs))
	if err != nil {
		return false, err
	}
	aliases, err := jsonList(sortedCopy(a.Aliases))
	if err != nil {
		return false, err
	}
	var have cols
	err = tx.QueryRowContext(ctx, `SELECT vuln_id, url, summary, details, severity, cvss_score, cvss_vector, cwes,
		aliases, published, modified, withdrawn, affected, raw, text_only FROM source_record
		WHERE source = ? AND source_id = ?`,
		a.Source, a.ID).Scan(&have.vulnID, &have.url, &have.summary, &have.details, &have.severity, &have.score,
		&have.vector, &have.cwes, &have.aliases, &have.published, &have.modified, &have.withdrawn, &have.affected,
		&have.raw, &have.textOnly)
	found := true
	switch {
	case errors.Is(err, sql.ErrNoRows):
		found = false
	case err != nil:
		return false, err
	}
	merged := a.Affected
	if found && !a.Withdrawn {
		stored, err := decodeList[source.Affected](have.affected)
		if err != nil {
			return false, err
		}
		merged = replaceComplete(mergeAffected(clearComplete(stored, a.Complete), a.Affected), a)
	}
	affected, err := jsonList(merged)
	if err != nil {
		return false, err
	}
	nullable := func(t time.Time) sql.NullInt64 {
		if t.IsZero() {
			return sql.NullInt64{} // as a NULL column scans, so an unknown time compares equal
		}
		return sql.NullInt64{Int64: t.Unix(), Valid: true}
	}
	want := cols{vulnID, a.URL, a.Summary, a.Details, int64(a.Severity), a.CVSSScore, a.CVSSVector, cwes, aliases,
		nullable(a.Published), nullable(a.Modified), int64(boolInt(a.Withdrawn)), affected, string(a.Raw), false}
	_, err = tx.ExecContext(ctx, `INSERT INTO source_record (source, source_id, vuln_id, url, summary, details,
			severity, cvss_score, cvss_vector, cwes, aliases, published, modified, withdrawn, affected, raw, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source, source_id) DO UPDATE SET vuln_id = excluded.vuln_id, url = excluded.url,
			summary = excluded.summary, details = excluded.details, severity = excluded.severity,
			cvss_score = excluded.cvss_score, cvss_vector = excluded.cvss_vector, cwes = excluded.cwes,
			aliases = excluded.aliases, published = excluded.published, modified = excluded.modified,
			withdrawn = excluded.withdrawn, affected = excluded.affected, raw = excluded.raw,
			fetched_at = excluded.fetched_at, text_only = 0`,
		a.Source, a.ID, want.vulnID, want.url, want.summary, want.details, want.severity, want.score, want.vector,
		want.cwes, want.aliases, want.published, want.modified, want.withdrawn, want.affected, want.raw, now.Unix())
	if err != nil {
		return false, err
	}
	return have != want, nil
}

// pruneAffected removes pkg's affected entry from every record of src: the one way an entry mergeAffected kept goes
// again. The records stay (other packages, the vuln's text); a record left without entries matches nothing.
func pruneAffected(ctx context.Context, tx *sql.Tx, src string, pkg source.PackageRef) error {
	type rec struct{ id, affected string }
	rows, err := tx.QueryContext(ctx, `SELECT source_id, affected FROM source_record WHERE source = ?`, src)
	if err != nil {
		return err
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.id, &r.affected); err != nil {
			_ = rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, r := range recs {
		stored, err := decodeList[source.Affected](r.affected)
		if err != nil {
			return fmt.Errorf("store: %s record %s: %w", src, r.id, err)
		}
		kept := slices.DeleteFunc(slices.Clone(stored), func(e source.Affected) bool { return e.Package == pkg })
		if len(kept) == len(stored) {
			continue
		}
		affected, err := jsonList(kept)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE source_record SET affected = ? WHERE source = ? AND source_id = ?`,
			affected, src, r.id); err != nil {
			return err
		}
	}
	return nil
}

// mergeAffected is stored with incoming folded in, keyed by package: a package's ranges and versions are the union
// of both (stored first, then the new ones, without duplicates), a package only one side names is kept as it is.
// Adapters narrow a record to the one package and version they were asked about, so a pass that asks twice (two
// running versions, two JDK majors, two tracked packages of one advisory) must not keep only the last answer. The
// price: a package or range the source drops stays until the record is withdrawn, which replaces the list, or until
// an answer marks the package complete (source.Advisory.Complete), which replaces that package's entry.
func mergeAffected(stored, incoming []source.Affected) []source.Affected {
	out := make([]source.Affected, 0, len(stored)+len(incoming))
	index := map[source.PackageRef]int{}
	for _, list := range [][]source.Affected{stored, incoming} {
		for _, e := range list {
			i, ok := index[e.Package]
			if !ok {
				index[e.Package] = len(out)
				out = append(out, source.Affected{Package: e.Package})
				i = len(out) - 1
			}
			for _, r := range e.Ranges {
				if !slices.Contains(out[i].Ranges, r) {
					out[i].Ranges = append(out[i].Ranges, r)
				}
			}
			for _, v := range e.Versions {
				if !slices.Contains(out[i].Versions, v) {
					out[i].Versions = append(out[i].Versions, v)
				}
			}
		}
	}
	return out
}

// clearComplete empties the stored entries of the packages in complete, keeping their place, so the incoming
// entries refill them in order: a record that two products' fetches share does not swap its entries every pass.
func clearComplete(stored []source.Affected, complete []source.PackageRef) []source.Affected {
	if len(complete) == 0 {
		return stored
	}
	out := make([]source.Affected, len(stored))
	for i, e := range stored {
		if slices.Contains(complete, e.Package) {
			e = source.Affected{Package: e.Package}
		}
		out[i] = e
	}
	return out
}

// replaceComplete drops the entries of a.Complete's packages that a itself does not carry: what clearComplete left
// empty and no incoming entry refilled.
func replaceComplete(merged []source.Affected, a source.Advisory) []source.Affected {
	if len(a.Complete) == 0 {
		return merged
	}
	return slices.DeleteFunc(merged, func(e source.Affected) bool {
		return slices.Contains(a.Complete, e.Package) &&
			!slices.ContainsFunc(a.Affected, func(in source.Affected) bool { return in.Package == e.Package })
	})
}

// recomputeVuln derives the vuln's columns from its records that are not withdrawn.
func recomputeVuln(ctx context.Context, tx *sql.Tx, id string) error {
	type rec struct {
		source, sourceID, summary, details string
		severity                           int
		score                              float64
		vector, cwes                       string
		published, modified                sql.NullInt64
		textOnly                           bool
	}
	rows, err := tx.QueryContext(ctx, `SELECT source, source_id, summary, details, severity, cvss_score, cvss_vector,
		cwes, published, modified, text_only FROM source_record WHERE vuln_id = ? AND withdrawn = 0`, id)
	if err != nil {
		return err
	}
	var rs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.source, &r.sourceID, &r.summary, &r.details, &r.severity, &r.score, &r.vector,
			&r.cwes, &r.published, &r.modified, &r.textOnly); err != nil {
			_ = rows.Close()
			return err
		}
		rs = append(rs, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	slices.SortFunc(rs, func(a, b rec) int {
		return cmp.Or(cmp.Compare(boolInt(a.textOnly), boolInt(b.textOnly)),
			cmp.Compare(sourceRank(a.source), sourceRank(b.source)), strings.Compare(a.source, b.source),
			strings.Compare(a.sourceID, b.sourceID))
	})
	var (
		summary, details, vector string
		severity                 int
		score                    float64
		published, modified      sql.NullInt64
		cwes                     []string
	)
	for _, r := range rs {
		if r.textOnly { // sorted last: the full records had their say
			if strings.TrimSpace(summary+details) == "" {
				summary, details = r.summary, r.details
			}
			continue
		}
		if summary == "" {
			summary = r.summary
		}
		if details == "" {
			details = r.details
		}
		severity = max(severity, r.severity)
		if r.score > score {
			score, vector = r.score, r.vector
		} else if vector == "" && r.score == score {
			vector = r.vector
		}
		if r.published.Valid && (!published.Valid || r.published.Int64 < published.Int64) {
			published = r.published
		}
		if r.modified.Valid && (!modified.Valid || r.modified.Int64 > modified.Int64) {
			modified = r.modified
		}
		cs, err := decodeList[string](r.cwes)
		if err != nil {
			return err
		}
		cwes = append(cwes, cs...)
	}
	cwesJSON, err := jsonList(sortedCopy(cwes))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE vuln SET summary = ?, details = ?, published = ?, modified = ?, severity = ?,
		cvss_score = ?, cvss_vector = ?, cwes = ? WHERE id = ?`,
		summary, details, published, modified, severity, score, vector, cwesJSON, id)
	return err
}

// Text is what the vuln is about: its summary, or its details when no source wrote one (OSV records of distributions
// often have details only).
func (v Vuln) Text() string {
	if strings.TrimSpace(v.Summary) == "" {
		return v.Details
	}
	return v.Summary
}

// vulnColumns are the vuln columns scanVuln reads, in its order, on table alias v.
const vulnColumns = `v.id, v.summary, v.details, v.published, v.modified, v.severity, v.cvss_score, v.cvss_vector,
	v.cwes, v.first_seen`

// scanVuln reads a row of vulnColumns.
func scanVuln(scan func(dest ...any) error) (Vuln, error) {
	var (
		v                   Vuln
		published, modified sql.NullInt64
		cwes                string
		firstSeen           int64
	)
	if err := scan(&v.ID, &v.Summary, &v.Details, &published, &modified, &v.Severity, &v.CVSSScore, &v.CVSSVector,
		&cwes, &firstSeen); err != nil {
		return Vuln{}, err
	}
	v.Published, v.Modified, v.FirstSeen = fromNull(published), fromNull(modified), unixTime(firstSeen)
	var err error
	if v.CWEs, err = decodeList[string](cwes); err != nil {
		return Vuln{}, err
	}
	return v, nil
}

// Vuln reads a vuln by its id or any of its aliases.
func (s *Store) Vuln(ctx context.Context, id string) (v Vuln, ok bool, err error) {
	v, err = scanVuln(s.db.QueryRowContext(ctx, `SELECT `+vulnColumns+`
		FROM vuln_alias a JOIN vuln v ON v.id = a.vuln_id WHERE a.alias = ?`, normID(id)).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Vuln{}, false, nil
	}
	if err != nil {
		return Vuln{}, false, err
	}
	return v, true, nil
}

// VulnsByID reads the vulns whose own id is in ids, keyed by id; an alias is not resolved, so an id merged into
// another vuln is absent from the map.
func (s *Store) VulnsByID(ctx context.Context, ids []string) (map[string]Vuln, error) {
	out := map[string]Vuln{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+vulnColumns+` FROM vuln v
		WHERE v.id IN (SELECT value FROM json_each(?))`, jsonStrings(ids))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		v, err := scanVuln(rows.Scan)
		if err != nil {
			return nil, err
		}
		out[v.ID] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Aliases lists the other ids a vuln is known by, sorted, without its own id.
func (s *Store) Aliases(ctx context.Context, vulnID string) ([]string, error) {
	return queryStrings(ctx, s.db, `SELECT alias FROM vuln_alias WHERE vuln_id = ? AND alias != vuln_id
		ORDER BY alias`, vulnID)
}

// Records lists a vuln's source records, ordered by source and source id.
func (s *Store) Records(ctx context.Context, vulnID string) ([]SourceRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source, source_id, vuln_id, url, summary, details, severity,
		cvss_score, cvss_vector, cwes, aliases, published, modified, withdrawn, affected, raw, fetched_at,
		text_only FROM source_record WHERE vuln_id = ? ORDER BY source, source_id`, vulnID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SourceRecord
	for rows.Next() {
		var (
			r                            SourceRecord
			cwes, aliases, affected, raw string
			published, modified          sql.NullInt64
			fetchedAt                    int64
		)
		if err := rows.Scan(&r.Source, &r.SourceID, &r.VulnID, &r.URL, &r.Summary, &r.Details, &r.Severity,
			&r.CVSSScore, &r.CVSSVector, &cwes, &aliases, &published, &modified, &r.Withdrawn, &affected, &raw,
			&fetchedAt, &r.TextOnly); err != nil {
			return nil, err
		}
		if r.CWEs, err = decodeList[string](cwes); err != nil {
			return nil, err
		}
		if r.Aliases, err = decodeList[string](aliases); err != nil {
			return nil, err
		}
		if r.Affected, err = decodeList[source.Affected](affected); err != nil {
			return nil, err
		}
		if raw != "" {
			r.Raw = json.RawMessage(raw)
		}
		r.Published, r.Modified, r.FetchedAt = fromNull(published), fromNull(modified), unixTime(fetchedAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// VulnIDs lists every vuln id, sorted.
func (s *Store) VulnIDs(ctx context.Context) ([]string, error) {
	return queryStrings(ctx, s.db, `SELECT id FROM vuln ORDER BY id`)
}

// CVEAliases maps every "CVE-…" alias to the id of the vuln owning it.
func (s *Store) CVEAliases(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT alias, vuln_id FROM vuln_alias WHERE alias LIKE 'CVE-%'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var alias, id string
		if err := rows.Scan(&alias, &id); err != nil {
			return nil, err
		}
		out[alias] = id
	}
	return out, rows.Err()
}

// Signal reads a vuln's signal; the zero value with VulnID set when none is stored.
func (s *Store) Signal(ctx context.Context, vulnID string) (Signal, error) {
	sg := Signal{VulnID: vulnID}
	var (
		kevAdded, kevDue, epssDate, checked sql.NullInt64
		epss, pct                           sql.NullFloat64
		updated                             int64
	)
	err := s.db.QueryRowContext(ctx, `SELECT kev_added, kev_due, kev_ransomware, epss, epss_percentile, epss_date,
		exploit_ref, redhat_severity, redhat_score, redhat_checked, updated_at FROM signal WHERE vuln_id = ?`,
		vulnID).Scan(&kevAdded, &kevDue, &sg.KEVRansomware, &epss, &pct, &epssDate, &sg.ExploitRef,
		&sg.RedHatSeverity, &sg.RedHatScore, &checked, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Signal{VulnID: vulnID}, nil
	}
	if err != nil {
		return Signal{}, err
	}
	sg.KEVAdded, sg.KEVDue = ptrFromNull(kevAdded), fromNull(kevDue)
	sg.EPSS, sg.EPSSPercentile, sg.EPSSDate = epss.Float64, pct.Float64, fromNull(epssDate)
	sg.RedHatChecked, sg.UpdatedAt = fromNull(checked), unixTime(updated)
	return sg, nil
}

// PutSignal stores sg as the vuln's whole signal row, updated at now. EPSS and its percentile are stored NULL when
// EPSSDate is zero.
func (s *Store) PutSignal(ctx context.Context, sg Signal, now time.Time) error {
	var epss, pct any
	if !sg.EPSSDate.IsZero() {
		epss, pct = sg.EPSS, sg.EPSSPercentile
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO signal (vuln_id, kev_added, kev_due, kev_ransomware, epss,
			epss_percentile, epss_date, exploit_ref, redhat_severity, redhat_score, redhat_checked, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (vuln_id) DO UPDATE SET kev_added = excluded.kev_added, kev_due = excluded.kev_due,
			kev_ransomware = excluded.kev_ransomware, epss = excluded.epss, epss_percentile = excluded.epss_percentile,
			epss_date = excluded.epss_date, exploit_ref = excluded.exploit_ref,
			redhat_severity = excluded.redhat_severity, redhat_score = excluded.redhat_score,
			redhat_checked = excluded.redhat_checked, updated_at = excluded.updated_at`,
		sg.VulnID, nullTimePtr(sg.KEVAdded), nullTime(sg.KEVDue), boolInt(sg.KEVRansomware), epss, pct,
		nullTime(sg.EPSSDate), sg.ExploitRef, int(sg.RedHatSeverity), sg.RedHatScore, nullTime(sg.RedHatChecked),
		now.Unix())
	return err
}

// LLMOutput reads the stored output of kind for a vuln.
func (s *Store) LLMOutput(ctx context.Context, vulnID, kind string) (o LLMOutput, ok bool, err error) {
	var created int64
	err = s.db.QueryRowContext(ctx, `SELECT vuln_id, kind, model, input_hash, output, created_at FROM llm_output
		WHERE vuln_id = ? AND kind = ?`, vulnID, kind).Scan(&o.VulnID, &o.Kind, &o.Model, &o.InputHash, &o.Output,
		&created)
	if errors.Is(err, sql.ErrNoRows) {
		return LLMOutput{}, false, nil
	}
	if err != nil {
		return LLMOutput{}, false, err
	}
	o.CreatedAt = unixTime(created)
	return o, true, nil
}

// PutLLMOutput stores o, replacing the vuln's output of the same kind.
func (s *Store) PutLLMOutput(ctx context.Context, o LLMOutput) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO llm_output (vuln_id, kind, model, input_hash, output, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (vuln_id, kind) DO UPDATE SET model = excluded.model, input_hash = excluded.input_hash,
			output = excluded.output, created_at = excluded.created_at`,
		o.VulnID, o.Kind, o.Model, o.InputHash, o.Output, o.CreatedAt.Unix())
	return err
}
