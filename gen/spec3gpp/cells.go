package spec3gpp

import (
	"fmt"
	"strconv"
	"strings"
)

// Presence classes from the spec grammar tables. Only M changes
// generated-code behaviour (an encode-time and decode-time mandatory
// check); every other class maps to "optional", since the conditions
// are prose the generator cannot evaluate.
const (
	M = "M"
	C = "C"
	O = "O"
)

// Presence maps a presence cell to M, C or O.
func Presence(p string) string {
	p = strings.ToUpper(strings.TrimSpace(p))
	switch {
	case strings.HasPrefix(p, "M"):
		return M
	case strings.HasPrefix(p, "C"):
		return C
	default:
		return O
	}
}

// SingleType parses a registry type cell that must be one integer;
// ranges ("4 to 34", "6-7") and non-numeric cells yield ok=false.
func SingleType(s string) (uint16, bool) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 0xffff {
		return 0, false
	}
	return uint16(n), true
}

// Atoi parses an integer cell, 0 if it is not one.
func Atoi(s string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(s))
	return n
}

// HeaderRow finds the index of the row that contains all of want (as
// normalized substrings) — the grammar/registry column header.
func HeaderRow(rows [][]string, want ...string) int {
	for i, r := range rows {
		joined := Norm(strings.Join(r, "|"))
		ok := true
		for _, w := range want {
			if !strings.Contains(joined, w) {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

// ColIndex is the first header column whose normalized text contains want.
func ColIndex(header []string, want string) int {
	for i, c := range header {
		if strings.Contains(Norm(c), want) {
			return i
		}
	}
	return -1
}

// Cell is row[i], trimmed; "" when out of range.
func Cell(row []string, i int) string {
	if i >= 0 && i < len(row) {
		return strings.TrimSpace(row[i])
	}
	return ""
}

// Uniquify disambiguates repeated names in place: name, name_2, ...
// fallback replaces an empty name.
func Uniquify(names []*string, fallback string) {
	seen := map[string]int{}
	for _, s := range names {
		if *s == "" && fallback != "" {
			*s = fallback
		}
		n := seen[*s]
		seen[*s]++
		if n > 0 {
			*s = fmt.Sprintf("%s_%d", *s, n+1)
		}
	}
}
