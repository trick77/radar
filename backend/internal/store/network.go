package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Kinds of a network entry.
const (
	NetKindAddress = "address"
	NetKindDomain  = "domain"
	NetKindSubnet  = "subnet"
)

// ErrNetEntryExists is returned when a network entry with the same value exists.
var ErrNetEntryExists = errors.New("store: network entry exists")

// AddNetEntry adds an entry; value is normalised by the caller. It has no addresses until SetNetEntryAddresses, also
// for an address or subnet, whose only address is its value. ErrNetEntryExists when value is taken.
func (s *Store) AddNetEntry(ctx context.Context, kind, value, label string, at time.Time) (NetEntry, error) {
	e := NetEntry{Kind: kind, Value: value, Label: label, CreatedAt: unixTime(at.Unix())}
	err := s.db.QueryRowContext(ctx, `INSERT INTO net_entry (kind, value, label, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (value) DO NOTHING RETURNING id`, kind, value, label, at.Unix()).Scan(&e.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return NetEntry{}, ErrNetEntryExists
	}
	if err != nil {
		return NetEntry{}, err
	}
	return e, nil
}

// DeleteNetEntry deletes an entry with its addresses and reports whether it existed. Listings of subjects nothing
// watches any more stay open: the caller resolves them.
func (s *Store) DeleteNetEntry(ctx context.Context, id int64) (existed bool, err error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM net_entry WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// NetEntries lists every entry with its current and earlier addresses, oldest entry first.
func (s *Store) NetEntries(ctx context.Context) ([]NetEntry, error) {
	return s.netEntries(ctx, 0)
}

// NetEntry reads an entry by id, with its current and earlier addresses.
func (s *Store) NetEntry(ctx context.Context, id int64) (e NetEntry, ok bool, err error) {
	es, err := s.netEntries(ctx, id)
	if err != nil || len(es) == 0 {
		return NetEntry{}, false, err
	}
	return es[0], true, nil
}

// netEntries reads the entry id, or every entry for id 0.
func (s *Store) netEntries(ctx context.Context, id int64) ([]NetEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, value, label, created_at, last_checked, error FROM net_entry
		WHERE ?1 = 0 OR id = ?1 ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var (
		out   []NetEntry
		index = map[int64]int{}
	)
	for rows.Next() {
		var (
			e       NetEntry
			created int64
			checked sql.NullInt64
		)
		if err := rows.Scan(&e.ID, &e.Kind, &e.Value, &e.Label, &created, &checked, &e.Error); err != nil {
			return nil, err
		}
		e.CreatedAt, e.LastChecked = unixTime(created), ptrFromNull(checked)
		index[e.ID] = len(out)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	addrs, err := s.db.QueryContext(ctx, `SELECT entry_id, address, first_seen, until, drop_id, near FROM net_entry_address
		WHERE ?1 = 0 OR entry_id = ?1 ORDER BY until DESC, address, id`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = addrs.Close() }()
	for addrs.Next() {
		var (
			a     NetEntryAddress
			first int64
			until sql.NullInt64
			near  sql.NullInt64
		)
		if err := addrs.Scan(&a.EntryID, &a.Address, &first, &until, &a.DropID, &near); err != nil {
			return nil, err
		}
		if near.Valid {
			n := int(near.Int64)
			a.Near = &n
		}
		a.FirstSeen, a.Until = unixTime(first), ptrFromNull(until)
		i, ok := index[a.EntryID]
		if !ok {
			continue // added between the two reads
		}
		if a.Until == nil {
			out[i].Addresses = append(out[i].Addresses, a)
		} else {
			out[i].Earlier = append(out[i].Earlier, a)
		}
	}
	return out, addrs.Err()
}

// NetAddressGrace is how long an address stays current after the last answer that had it: a domain with rotating or
// partial DNS answers leaves some of its addresses out of each.
const NetAddressGrace = 24 * time.Hour

// SetNetEntryAddresses records that the entry leads to addrs at at: a new one is first seen at at, a current one last
// seen NetAddressGrace ago or longer ends when it was last seen and stays as history. It clears the entry's error.
// changed reports whether the current addresses are others now. An entry deleted meanwhile, value being its value, is
// no error: nothing is stored.
func (s *Store) SetNetEntryAddresses(ctx context.Context, entryID int64, value string, addrs []string,
	at time.Time) (changed bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE net_entry SET error = '' WHERE id = ? AND value = ?`, entryID, value)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		for _, addr := range addrs {
			added, err := inserted(tx.ExecContext(ctx, `INSERT INTO net_entry_address (entry_id, address, first_seen,
					last_seen)
				VALUES (?1, ?2, ?3, ?3) ON CONFLICT (entry_id, address) WHERE until IS NULL DO NOTHING`, entryID, addr,
				at.Unix()))
			if err != nil {
				return err
			}
			if added {
				changed = true
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE net_entry_address SET last_seen = ? WHERE entry_id = ?
				AND address = ? AND until IS NULL`, at.Unix(), entryID, addr); err != nil {
				return err
			}
		}
		res, err = tx.ExecContext(ctx, `UPDATE net_entry_address SET until = last_seen WHERE entry_id = ?
			AND until IS NULL AND last_seen <= ?`, entryID, at.Add(-NetAddressGrace).Unix())
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		changed = changed || n > 0
		return err
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}

// SetNetEntryError records why the entry's addresses could not be determined; the ones it has stay current. Like
// SetNetEntryAddresses it stores nothing for an entry deleted meanwhile.
func (s *Store) SetNetEntryError(ctx context.Context, entryID int64, value, text string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE net_entry SET error = ? WHERE id = ? AND value = ?`, text, entryID, value)
	return err
}

// SetNetEntriesChecked records that the entries ids were matched against at least one threat feed at at.
func (s *Store) SetNetEntriesChecked(ctx context.Context, ids []int64, at time.Time) error {
	list, err := jsonList(ids)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE net_entry SET last_checked = ?
		WHERE id IN (SELECT value FROM json_each(?))`, at.Unix(), list)
	return err
}

// SetNetAddressDrop sets the Spamhaus SBL id shown on a current address or subnet, of every entry leading to it; ""
// clears it.
func (s *Store) SetNetAddressDrop(ctx context.Context, address, dropID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE net_entry_address SET drop_id = ? WHERE address = ? AND until IS NULL
		AND drop_id <> ?`, dropID, address, dropID)
	return err
}

// SetNetAddressNear sets how many feed entries of others are around a current address or subnet, of every entry
// leading to it; nil for not counted. changed reports whether it was another number before.
func (s *Store) SetNetAddressNear(ctx context.Context, address string, near *int) (changed bool, err error) {
	return inserted(s.db.ExecContext(ctx, `UPDATE net_entry_address SET near = ?1 WHERE address = ?2 AND until IS NULL
		AND near IS NOT ?1`, near, address))
}

// NetWatched is one watched subject, an address or a CIDR, with the entries leading to it.
type NetWatched struct {
	Subject string
	// Entries are ordered by id, never empty.
	Entries []NetWatchedEntry
}

// NetWatched lists the current addresses and subnets of all entries, each once, by subject (as text).
func (s *Store) NetWatched(ctx context.Context) ([]NetWatched, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.address, e.id, e.kind, e.value, e.label
		FROM net_entry_address a JOIN net_entry e ON e.id = a.entry_id
		WHERE a.until IS NULL ORDER BY a.address, e.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NetWatched
	for rows.Next() {
		var (
			subject string
			e       NetWatchedEntry
		)
		if err := rows.Scan(&subject, &e.ID, &e.Kind, &e.Value, &e.Label); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].Subject != subject {
			out = append(out, NetWatched{Subject: subject})
		}
		last := &out[len(out)-1]
		last.Entries = append(last.Entries, e)
	}
	return out, rows.Err()
}

// PutNetListingFeed records that feed lists subject at at. It opens a listing when subject has no open one (newListing)
// and adds the feed to it or, when the episode has the feed already, updates its detail and last_seen and clears its
// gone_at. newFeed is true only for a feed this episode never had: one that left and returned is not new. The returned
// listing carries all its feeds.
func (s *Store) PutNetListingFeed(ctx context.Context, subject, feed, detail string, at time.Time) (listing NetListing,
	newListing, newFeed bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		// Every statement before the read writes: a transaction that reads first can fail to upgrade to a write.
		var err error
		if newListing, err = inserted(tx.ExecContext(ctx, `INSERT INTO net_listing (subject, first_seen, last_seen)
			VALUES (?1, ?2, ?2) ON CONFLICT (subject) WHERE resolved_at IS NULL DO NOTHING`, subject,
			at.Unix())); err != nil {
			return err
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `UPDATE net_listing SET last_seen = ? WHERE subject = ?
			AND resolved_at IS NULL RETURNING id`, at.Unix(), subject).Scan(&id); err != nil {
			return err
		}
		if newFeed, err = inserted(tx.ExecContext(ctx, `INSERT INTO net_listing_feed (listing_id, feed, detail,
				first_seen, last_seen)
			VALUES (?1, ?2, ?3, ?4, ?4) ON CONFLICT (listing_id, feed) DO NOTHING`, id, feed, detail,
			at.Unix())); err != nil {
			return err
		}
		if !newFeed {
			if _, err := tx.ExecContext(ctx, `UPDATE net_listing_feed SET detail = ?, last_seen = ?, gone_at = NULL
				WHERE listing_id = ? AND feed = ?`, detail, at.Unix(), id, feed); err != nil {
				return err
			}
		}
		ls, err := queryNetListings(ctx, tx, `WHERE id = ?`, id)
		if err != nil {
			return err
		}
		listing = ls[0]
		return nil
	})
	if err != nil {
		return NetListing{}, false, false, err
	}
	return listing, newListing, newFeed, nil
}

// inserted reports whether an INSERT ... DO NOTHING stored its row.
func inserted(res sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DropNetListingFeed records that feed stopped listing the listing's subject at at. When no feed lists it any more the
// listing resolves at at; resolved reports that this call did it. A feed already gone keeps its time.
func (s *Store) DropNetListingFeed(ctx context.Context, listingID int64, feed string, at time.Time) (resolved bool,
	err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE net_listing_feed SET gone_at = ?
			WHERE listing_id = ? AND feed = ? AND gone_at IS NULL`, at.Unix(), listingID, feed); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE net_listing SET resolved_at = ?1 WHERE id = ?2 AND resolved_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM net_listing_feed WHERE listing_id = ?2 AND gone_at IS NULL)`, at.Unix(),
			listingID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		resolved = n > 0
		return err
	})
	if err != nil {
		return false, err
	}
	return resolved, nil
}

// ResolveNetListing resolves a listing at at whatever its feeds say, for a subject no longer watched: its feeds are not
// marked gone, they may still list it. A listing already resolved keeps its time.
func (s *Store) ResolveNetListing(ctx context.Context, id int64, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE net_listing SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL`,
		at.Unix(), id)
	return err
}

// NetListingQuery filters NetListings; the zero value is every open listing.
type NetListingQuery struct {
	// IncludeResolved lists resolved listings too.
	IncludeResolved bool
}

// NetListings lists the listings q selects with their feeds, newest first.
func (s *Store) NetListings(ctx context.Context, q NetListingQuery) ([]NetListing, error) {
	return queryNetListings(ctx, s.db, `WHERE ? OR resolved_at IS NULL`, boolInt(q.IncludeResolved))
}

// NetListing reads a listing by id, open or resolved, with its feeds.
func (s *Store) NetListing(ctx context.Context, id int64) (l NetListing, ok bool, err error) {
	return firstNetListing(queryNetListings(ctx, s.db, `WHERE id = ?`, id))
}

// OpenNetListing reads the open listing of a subject with its feeds; ok is false when it has none.
func (s *Store) OpenNetListing(ctx context.Context, subject string) (l NetListing, ok bool, err error) {
	return firstNetListing(queryNetListings(ctx, s.db, `WHERE subject = ? AND resolved_at IS NULL`, subject))
}

// OpenNetListingsCovered lists the still open listings covered by a group's push, with their feeds. The covered rows
// are those stored with the push: with title, at at.
func (s *Store) OpenNetListingsCovered(ctx context.Context, title string, at time.Time) ([]NetListing, error) {
	return queryNetListings(ctx, s.db, `WHERE resolved_at IS NULL AND id IN (SELECT listing_id FROM alert
		WHERE covered = 1 AND title = ? AND created_at = ?)`, title, at.Unix())
}

// firstNetListing is the first of ls; ok is false when there is none.
func firstNetListing(ls []NetListing, err error) (NetListing, bool, error) {
	if err != nil || len(ls) == 0 {
		return NetListing{}, false, err
	}
	return ls[0], true, nil
}

// queryNetListings reads the listings where (a WHERE clause over net_listing) selects with their feeds, newest first.
func queryNetListings(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, where string, args ...any) ([]NetListing, error) {
	//nolint:gosec // G202: where is a constant of the callers
	rows, err := q.QueryContext(ctx, `SELECT id, subject, first_seen, last_seen, resolved_at FROM net_listing `+where+
		` ORDER BY first_seen DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var (
		out   []NetListing
		ids   []int64
		index = map[int64]int{}
	)
	for rows.Next() {
		var (
			l           NetListing
			first, last int64
			resolved    sql.NullInt64
		)
		if err := rows.Scan(&l.ID, &l.Subject, &first, &last, &resolved); err != nil {
			return nil, err
		}
		l.FirstSeen, l.LastSeen, l.ResolvedAt = unixTime(first), unixTime(last), ptrFromNull(resolved)
		index[l.ID] = len(out)
		out, ids = append(out, l), append(ids, l.ID)
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return nil, err
	}

	list, err := jsonList(ids)
	if err != nil {
		return nil, err
	}
	feeds, err := q.QueryContext(ctx, `SELECT listing_id, feed, detail, first_seen, last_seen, gone_at
		FROM net_listing_feed WHERE listing_id IN (SELECT value FROM json_each(?)) ORDER BY first_seen, feed`, list)
	if err != nil {
		return nil, err
	}
	defer func() { _ = feeds.Close() }()
	for feeds.Next() {
		var (
			f           NetListingFeed
			first, last int64
			gone        sql.NullInt64
		)
		if err := feeds.Scan(&f.ListingID, &f.Feed, &f.Detail, &first, &last, &gone); err != nil {
			return nil, err
		}
		f.FirstSeen, f.LastSeen, f.GoneAt = unixTime(first), unixTime(last), ptrFromNull(gone)
		l := &out[index[f.ListingID]]
		l.Feeds = append(l.Feeds, f)
	}
	return out, feeds.Err()
}

// PutNetNetworks replaces all announced networks with ns, in one transaction.
func (s *Store) PutNetNetworks(ctx context.Context, ns []NetNetwork) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM net_network`); err != nil {
			return err
		}
		for _, n := range ns {
			cells, err := jsonList(n.Cells)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO net_network (prefix, asn, as_name, listed, own, drop_id, cells,
					partial)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, n.Prefix, n.ASN, n.ASName, n.Listed, n.Own, n.DropID, cells,
				boolInt(n.Partial)); err != nil {
				return err
			}
		}
		return nil
	})
}

// NetNetworks lists the announced networks by prefix (as text).
func (s *Store) NetNetworks(ctx context.Context) ([]NetNetwork, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT prefix, asn, as_name, listed, own, drop_id, cells, partial
		FROM net_network ORDER BY prefix`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NetNetwork
	for rows.Next() {
		var (
			n     NetNetwork
			cells string
		)
		if err := rows.Scan(&n.Prefix, &n.ASN, &n.ASName, &n.Listed, &n.Own, &n.DropID, &cells, &n.Partial); err != nil {
			return nil, err
		}
		if n.Cells, err = decodeList[int](cells); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// NetNetworkDayKeep is how long a day's counts are kept.
const NetNetworkDayKeep = 90 * 24 * time.Hour

// PutNetNetworkDays stores the counts of ns as those of at's day, replacing earlier ones of that day, and forgets the
// days older than NetNetworkDayKeep. A network not counted yet (Listed below 0) is left out.
func (s *Store) PutNetNetworkDays(ctx context.Context, ns []NetNetwork, at time.Time) error {
	day := at.UTC().Format(time.DateOnly)
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, n := range ns {
			if n.Listed < 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO net_network_day (day, prefix, listed, own) VALUES (?, ?, ?, ?)
				ON CONFLICT (day, prefix) DO UPDATE SET listed = excluded.listed, own = excluded.own`, day, n.Prefix,
				n.Listed, n.Own); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM net_network_day WHERE day < ?`,
			at.UTC().Add(-NetNetworkDayKeep).Format(time.DateOnly))
		return err
	})
}

// NetNetworkDays lists the daily counts from fromDay on, by prefix (as text), then day.
func (s *Store) NetNetworkDays(ctx context.Context, fromDay string) ([]NetNetworkDay, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT day, prefix, listed, own FROM net_network_day WHERE day >= ?
		ORDER BY prefix, day`, fromDay)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []NetNetworkDay
	for rows.Next() {
		var d NetNetworkDay
		if err := rows.Scan(&d.Day, &d.Prefix, &d.Listed, &d.Own); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetNetMute mutes a subject, replacing an earlier mute.
func (s *Store) SetNetMute(ctx context.Context, m NetMute) error {
	feeds, err := jsonList(m.Feeds)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO net_mute (subject, muted_at, feeds, note) VALUES (?, ?, ?, ?)
		ON CONFLICT (subject) DO UPDATE SET muted_at = excluded.muted_at, feeds = excluded.feeds,
			note = excluded.note`, m.Subject, m.MutedAt.Unix(), feeds, m.Note)
	return err
}

// ClearNetMute unmutes a subject.
func (s *Store) ClearNetMute(ctx context.Context, subject string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM net_mute WHERE subject = ?`, subject)
	return err
}

// NetMute reads a subject's mute.
func (s *Store) NetMute(ctx context.Context, subject string) (m NetMute, ok bool, err error) {
	ms, err := s.netMutes(ctx, subject)
	if err != nil {
		return NetMute{}, false, err
	}
	m, ok = ms[subject]
	return m, ok, nil
}

// NetMutes maps every muted subject to its mute.
func (s *Store) NetMutes(ctx context.Context) (map[string]NetMute, error) {
	return s.netMutes(ctx, "")
}

// netMutes reads the mute of subject, or every mute for subject "", by subject.
func (s *Store) netMutes(ctx context.Context, subject string) (map[string]NetMute, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT subject, muted_at, feeds, note FROM net_mute
		WHERE ?1 = '' OR subject = ?1`, subject)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]NetMute{}
	for rows.Next() {
		var (
			m     NetMute
			at    int64
			feeds string
		)
		if err := rows.Scan(&m.Subject, &at, &feeds, &m.Note); err != nil {
			return nil, err
		}
		if m.Feeds, err = decodeList[string](feeds); err != nil {
			return nil, err
		}
		m.MutedAt = unixTime(at)
		out[m.Subject] = m
	}
	return out, rows.Err()
}
