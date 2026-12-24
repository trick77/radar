package ipfeed

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
)

// Entry is one line of a feed; a single address is a /32 or /128.
type Entry struct {
	Prefix netip.Prefix
	Detail string // ipsum "on 3 lists", DROP the SBL number, else empty
}

// parseIPLines reads one address or prefix per line, as its first field.
func parseIPLines(data []byte) []Entry {
	return parseLines(data, func([]string) string { return "" })
}

// parseIPsum reads "address<TAB>number of lists".
func parseIPsum(data []byte) []Entry {
	return parseLines(data, func(rest []string) string {
		if len(rest) == 0 {
			return ""
		}
		n, err := strconv.Atoi(rest[0])
		switch {
		case err != nil || n < 1:
			return ""
		case n == 1:
			return "on 1 list"
		}
		return "on " + strconv.Itoa(n) + " lists"
	})
}

// parseLines skips every line that does not start with an address or prefix; detail gets the fields after it.
func parseLines(data []byte, detail func(rest []string) string) []Entry {
	var out []Entry
	for line := range bytes.Lines(data) {
		text, _, _ := strings.Cut(string(line), "#")
		fields := strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;", r) })
		if len(fields) == 0 {
			continue
		}
		if p, ok := parsePrefix(fields[0]); ok {
			out = append(out, Entry{Prefix: p, Detail: detail(fields[1:])})
		}
	}
	return out
}

// parseDrop reads the JSON lines of a Spamhaus DROP list; the last one, about the list itself, has no cidr.
func parseDrop(data []byte) []Entry {
	var out []Entry
	for line := range bytes.Lines(data) {
		var doc struct {
			CIDR  string `json:"cidr"`
			SBLID string `json:"sblid"`
		}
		if json.Unmarshal(line, &doc) != nil {
			continue
		}
		if p, ok := parsePrefix(doc.CIDR); ok {
			out = append(out, Entry{Prefix: p, Detail: doc.SBLID})
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}
