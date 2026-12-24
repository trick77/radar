// Package ipfeed downloads the public IP threat feeds, caches them on disk and parses them.
package ipfeed

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/trick77/radar/internal/source"
)

// feedMax caps a download; the largest feed (ipsum) has about 2.5 MB.
const feedMax = 32 << 20

// Feed names, as stored with a listing.
const (
	BlocklistDE   = "blocklist_de"
	CINS          = "cins"
	IPsum         = "ipsum"
	ETCompromised = "et_compromised"
	DropV4        = "drop_v4"
	DropV6        = "drop_v6"
)

// Kind tells what an entry of a feed means.
type Kind int

const (
	// Listing feeds name misbehaving addresses: an entry on an own address is a listing.
	Listing Kind = iota
	// NetworkInfo feeds only describe networks (Spamhaus DROP): display, never a listing, never an alert.
	NetworkInfo
)

// Feed is one downloadable list.
type Feed struct {
	Name     string
	URL      string
	Kind     Kind
	Interval time.Duration // least age of the cached file before it is fetched again
	// RetryAfter is the least time between two requests when the last one failed; zero = the next Refresh asks again.
	RetryAfter time.Duration
	MinEntries int // fewer parsed entries = not the list but an error page

	parse func([]byte) []Entry
}

// Feeds returns every feed; the caller owns the slice.
func Feeds() []Feed {
	return []Feed{
		{Name: BlocklistDE, URL: "https://lists.blocklist.de/lists/all.txt",
			Interval: time.Hour, MinEntries: 1000, parse: parseIPLines},
		{Name: CINS, URL: "https://cinsscore.com/list/ci-badguys.txt",
			Interval: time.Hour, MinEntries: 1000, parse: parseIPLines},
		{Name: IPsum, URL: "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
			Interval: time.Hour, MinEntries: 1000, parse: parseIPsum},
		{Name: ETCompromised, URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
			Interval: time.Hour, MinEntries: 100, parse: parseIPLines},
		// Spamhaus blocks who asks more than once an hour, failed requests included.
		{Name: DropV4, URL: "https://www.spamhaus.org/drop/drop_v4.json", Kind: NetworkInfo,
			Interval: 24 * time.Hour, RetryAfter: 2 * time.Hour, MinEntries: 100, parse: parseDrop},
		{Name: DropV6, URL: "https://www.spamhaus.org/drop/drop_v6.json", Kind: NetworkInfo,
			Interval: 24 * time.Hour, RetryAfter: 2 * time.Hour, MinEntries: 10, parse: parseDrop},
	}
}

// ErrNotFetched is what Load returns for a feed that has no cached file yet.
var ErrNotFetched = errors.New("not fetched yet")

// Cache keeps the last valid download of each feed in Dir. Calls for the same feed must not run concurrently.
type Cache struct {
	HTTP *source.Client
	Dir  string            // <data dir>/feeds, created on the first download
	URLs map[string]string // by feed name; a missing or empty one means the feed's own URL
}

// Refresh downloads f when its cached file is missing or at least f.Interval old, and reports whether it replaced the
// file. A failed or invalid download is an error and keeps the old file.
func (c Cache) Refresh(ctx context.Context, f Feed, now time.Time) (bool, error) {
	path := c.path(f)
	if !Due(path, f.Interval, now) {
		return false, nil
	}
	if f.RetryAfter > 0 {
		asked := readStamp(path + askedSuffix)
		if fresh(asked, f.RetryAfter, now) {
			return false, fmt.Errorf("ipfeed: %s: request at %s failed, not asking again before %s", f.Name,
				asked.Format(time.RFC3339), asked.Add(f.RetryAfter).Format(time.RFC3339))
		}
		// Noted before the request, so that a failed one counts, also across a restart.
		if err := writeFile(path+askedSuffix, stamp(now)); err != nil {
			return false, fmt.Errorf("ipfeed: %s: %w", f.Name, err)
		}
	}
	url := c.URLs[f.Name]
	if url == "" {
		url = f.URL
	}
	body, err := c.HTTP.Get(ctx, url, feedMax)
	if err != nil {
		return false, fmt.Errorf("ipfeed: %s: %w", f.Name, err)
	}
	if n := len(f.parse(body)); n < f.MinEntries {
		return false, fmt.Errorf("ipfeed: %s: only %d entries in %d bytes, want at least %d", f.Name, n, len(body),
			f.MinEntries)
	}
	if err := Replace(path, body, now); err != nil {
		return false, fmt.Errorf("ipfeed: %s: %w", f.Name, err)
	}
	return true, nil
}

// Load parses the cached file of f, whatever its age; without one the error is ErrNotFetched.
func (c Cache) Load(f Feed) ([]Entry, error) {
	body, err := os.ReadFile(c.path(f))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("ipfeed: %s: %w", f.Name, ErrNotFetched)
	}
	if err != nil {
		return nil, fmt.Errorf("ipfeed: %s: %w", f.Name, err)
	}
	return f.parse(body), nil
}

func (c Cache) path(f Feed) string { return filepath.Join(c.Dir, f.Name+".txt") }

// Sidecar files hold a time as content: a file's own mtime does not survive a copy or a restored backup.
const (
	gotSuffix   = ".got"
	askedSuffix = ".asked"
)

// Due reports whether the download cached at path is missing or at least interval old, by its .got sidecar. A sidecar
// that is missing, unreadable or in the future counts as old.
func Due(path string, interval time.Duration, now time.Time) bool {
	if _, err := os.Stat(path); err != nil {
		return true
	}
	return !fresh(readStamp(path+gotSuffix), interval, now)
}

// Replace puts body at path in one step, creating the directory, and notes now as the time it was got.
func Replace(path string, body []byte, now time.Time) error {
	if err := writeFile(path, body); err != nil {
		return err
	}
	return writeFile(path+gotSuffix, stamp(now))
}

func fresh(at time.Time, d time.Duration, now time.Time) bool {
	return !at.After(now) && now.Sub(at) < d
}

func stamp(t time.Time) []byte { return []byte(t.UTC().Format(time.RFC3339Nano) + "\n") }

// readStamp returns the time in a sidecar file, zero when there is none.
func readStamp(path string) time.Time {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator's data dir
	if err != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(raw)))
	if err != nil {
		return time.Time{}
	}
	return t
}

func writeFile(path string, body []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
