package hook

import (
	"strings"
	"unicode/utf8"
)

const (
	// MaxField is the longest text field the receiver takes, in runes.
	MaxField = 300
	// FindingsPerDelivery keeps a delivery of findings well under the 256 KiB the receiver takes: a finding is a few
	// hundred bytes, which leaves each more than 2.5 KiB.
	FindingsPerDelivery = 100
)

// Finding is one finding of a payload: identifiers and versions only, never advisory or LLM text.
type Finding struct {
	Repo      string   `json:"repo"`
	Image     string   `json:"image"`
	ProductID string   `json:"product_id"`
	VulnID    string   `json:"vuln_id"`
	Level     string   `json:"level"`
	Triggers  []string `json:"triggers"` // never nil: the receiver gets a list
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	FixedIn   string   `json:"fixed_in"`
	Running   string   `json:"running"`
	URL       string   `json:"url"`
}

// Payload is the JSON body of a delivery of findings.
type Payload struct {
	Schema   int       `json:"schema"`
	Findings []Finding `json:"findings"`
}

// Accepted reports whether the receiver takes each of fields, by its own rule: no control characters, MaxField runes
// at most. Images, repos and package names come from agents, image labels and SBOMs; one it refuses fails the whole
// delivery, so it must not get into one.
func Accepted(fields ...string) bool {
	for _, s := range fields {
		if utf8.RuneCountInString(s) > MaxField ||
			strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return false
		}
	}
	return true
}

// Batches splits items, ordered by repo, into deliveries: apart by repo, FindingsPerDelivery each at most.
func Batches[T any](items []T, repo func(T) string) [][]T {
	var out [][]T
	for i, it := range items {
		if last := len(out) - 1; i > 0 && repo(it) == repo(items[i-1]) && len(out[last]) < FindingsPerDelivery {
			out[last] = append(out[last], it)
			continue
		}
		out = append(out, []T{it})
	}
	return out
}
