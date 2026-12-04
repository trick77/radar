package source

import (
	"math"
	"strings"
)

// cvss3Weights are the CVSS 3.x base metric weights; PR is the scope-unchanged weight (see prChanged).
var cvss3Weights = map[string]map[string]float64{
	"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC": {"L": 0.77, "H": 0.44},
	"PR": {"N": 0.85, "L": 0.62, "H": 0.27},
	"UI": {"N": 0.85, "R": 0.62},
	"S":  {"U": 0, "C": 0},
	"C":  {"H": 0.56, "L": 0.22, "N": 0},
	"I":  {"H": 0.56, "L": 0.22, "N": 0},
	"A":  {"H": 0.56, "L": 0.22, "N": 0},
}

// prChanged is the PR weight when the scope changes.
var prChanged = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}

// CVSS3Score is the CVSS 3.0/3.1 base score of a vector ("CVSS:3.1/AV:N/AC:L/…", the prefix optional), by the
// specification's formula: scope change included, rounded up to one decimal the 3.1 way. ok is false when the vector
// is not CVSS 3.x or lacks or repeats a base metric; metrics beyond the base ones are ignored.
func CVSS3Score(vector string) (float64, bool) {
	parts := strings.Split(strings.TrimSpace(vector), "/")
	if len(parts) > 0 && strings.HasPrefix(parts[0], "CVSS:") {
		if parts[0] != "CVSS:3.0" && parts[0] != "CVSS:3.1" {
			return 0, false
		}
		parts = parts[1:]
	}
	m := map[string]string{}
	for _, p := range parts {
		k, v, ok := strings.Cut(p, ":")
		if !ok {
			return 0, false
		}
		w, base := cvss3Weights[k]
		if !base {
			continue
		}
		if _, dup := m[k]; dup {
			return 0, false
		}
		if _, valid := w[v]; !valid {
			return 0, false
		}
		m[k] = v
	}
	if len(m) != len(cvss3Weights) {
		return 0, false
	}
	changed := m["S"] == "C"
	pr := cvss3Weights["PR"][m["PR"]]
	if changed {
		pr = prChanged[m["PR"]]
	}
	iss := 1 - (1-cvss3Weights["C"][m["C"]])*(1-cvss3Weights["I"][m["I"]])*(1-cvss3Weights["A"][m["A"]])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * cvss3Weights["AV"][m["AV"]] * cvss3Weights["AC"][m["AC"]] * pr * cvss3Weights["UI"][m["UI"]]
	if changed {
		return roundUp(math.Min(1.08*(impact+expl), 10)), true
	}
	return roundUp(math.Min(impact+expl, 10)), true
}

// roundUp is CVSS 3.1's Roundup: the smallest number with one decimal at or above x, immune to float noise.
func roundUp(x float64) float64 {
	n := int64(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}
