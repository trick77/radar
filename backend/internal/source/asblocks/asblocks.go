// Package asblocks finds the announced networks around addresses in ipverse's daily archive of prefixes per AS.
package asblocks

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"github.com/trick77/radar/internal/source"
	"github.com/trick77/radar/internal/source/ipfeed"
)

const (
	defaultURL = "https://github.com/ipverse/as-ip-blocks/releases/download/latest/as-ip-blocks.tar.gz"

	// Interval is the least age of the cached archive before it is fetched again: ipverse builds one a day.
	Interval = 24 * time.Hour

	archiveName = "as-ip-blocks.tar.gz"
	jsonName    = "aggregated.json" // as/<asn>/aggregated.json, next to text files with the same prefixes
	archiveMax  = 64 << 20          // 17 MB in December 2026
	unpackedMax = 4 << 30
	jsonMax     = 8 << 20 // the largest had 126 kB
	minAS       = 1000    // an archive with fewer is broken; there were 97,788
)

// ErrNotFetched is what Source.Match returns when there is no cached archive yet.
var ErrNotFetched = errors.New("not fetched yet")

// Network is a prefix as one AS announces it, aggregated by ipverse.
type Network struct {
	Prefix netip.Prefix
	ASN    uint32
	Name   string // the AS's description, else its handle
}

// Source keeps the last valid archive in Dir. Refresh calls must not run concurrently.
type Source struct {
	HTTP *source.Client
	URL  string // https://github.com/ipverse/as-ip-blocks/releases/download/latest/as-ip-blocks.tar.gz
	Dir  string // <data dir>/feeds, created on the first download
}

// Refresh downloads the archive when the cached one is missing or at least Interval old, and reports whether it
// replaced it. A failed or invalid download is an error and keeps the old one.
func (s Source) Refresh(ctx context.Context, now time.Time) (bool, error) {
	if !ipfeed.Due(s.path(), Interval, now) {
		return false, nil
	}
	body, err := s.HTTP.Get(ctx, cmp.Or(s.URL, defaultURL), archiveMax)
	if err != nil {
		return false, fmt.Errorf("asblocks: %w", err)
	}
	n, err := walk(bytes.NewReader(body), func(asFile) {})
	if err != nil {
		return false, fmt.Errorf("asblocks: %w", err)
	}
	if n < minAS {
		return false, fmt.Errorf("asblocks: only %d AS in the archive, want at least %d", n, minAS)
	}
	if err := ipfeed.Replace(s.path(), body, now); err != nil {
		return false, fmt.Errorf("asblocks: %w", err)
	}
	return true, nil
}

// Match runs the package's Match on the cached archive; without one the error is ErrNotFetched.
func (s Source) Match(subjects []netip.Prefix) ([]Network, error) {
	f, err := os.Open(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("asblocks: %w", ErrNotFetched)
	}
	if err != nil {
		return nil, fmt.Errorf("asblocks: %w", err)
	}
	defer func() { _ = f.Close() }()
	return Match(f, subjects)
}

func (s Source) path() string { return filepath.Join(s.Dir, archiveName) }

// Match streams the tar.gz and returns every announced prefix that overlaps a subject: the ones that contain it, and
// for a subnet also the smaller ones inside it. A prefix announced by several AS comes once per AS. Sorted by prefix,
// then AS number. Best picks the one network of a subject.
func Match(r io.Reader, subjects []netip.Prefix) ([]Network, error) {
	var out []Network
	n, err := walk(r, func(as asFile) {
		for _, list := range [][]string{as.Prefixes.IPv4, as.Prefixes.IPv6} {
			for _, text := range list {
				p, err := netip.ParsePrefix(text)
				if err != nil || !slices.ContainsFunc(subjects, p.Overlaps) {
					continue
				}
				out = append(out, Network{Prefix: p.Masked(), ASN: as.ASN,
					Name: cmp.Or(as.Metadata.Description, as.Metadata.Handle)})
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("asblocks: %w", err)
	}
	if n == 0 {
		return nil, errors.New("asblocks: no AS in the archive")
	}
	slices.SortFunc(out, func(a, b Network) int {
		return cmp.Or(a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()),
			cmp.Compare(a.ASN, b.ASN))
	})
	return out, nil
}

// Best returns the most specific network that contains the whole subject, the lowest AS number on a tie. ok is false
// when none does, as for a subnet wider than what is announced of it.
func Best(networks []Network, subject netip.Prefix) (best Network, ok bool) {
	for _, n := range networks {
		if n.Prefix.Bits() > subject.Bits() || !n.Prefix.Contains(subject.Addr()) {
			continue
		}
		if !ok || n.Prefix.Bits() > best.Prefix.Bits() ||
			n.Prefix.Bits() == best.Prefix.Bits() && n.ASN < best.ASN {
			best, ok = n, true
		}
	}
	return best, ok
}

type asFile struct {
	ASN      uint32 `json:"asn"`
	Metadata struct {
		Handle      string `json:"handle"`
		Description string `json:"description"`
	} `json:"metadata"`
	Prefixes struct {
		IPv4 []string `json:"ipv4"`
		IPv6 []string `json:"ipv6"`
	} `json:"prefixes"`
}

// walk calls visit for every AS in the archive and returns their number. An AS whose file is no such JSON is left out;
// a damaged archive is an error.
func walk(r io.Reader, visit func(asFile)) (int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	unpacked := io.LimitReader(gz, unpackedMax)
	tr := tar.NewReader(unpacked)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return n, fmt.Errorf("read archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != jsonName || h.Size > jsonMax {
			continue
		}
		raw, err := io.ReadAll(tr) // at most h.Size bytes
		if err != nil {
			return n, fmt.Errorf("read archive: %s: %w", h.Name, err)
		}
		var as asFile
		if json.Unmarshal(raw, &as) != nil || as.ASN == 0 {
			continue
		}
		n++
		visit(as)
	}
	// The gzip checksum stands after the end of the tar.
	if _, err := io.Copy(io.Discard, unpacked); err != nil {
		return n, fmt.Errorf("read archive: %w", err)
	}
	return n, nil
}
