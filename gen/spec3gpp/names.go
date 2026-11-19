package spec3gpp

import (
	"regexp"
	"strings"
)

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// Norm folds a name to a comparison key: lower-case, every run of
// non-alphanumerics collapsed to one space. So "IP-Address", "IP Address"
// and "F-TEID"/"F TEID" all compare equal.
func Norm(s string) string {
	return strings.Trim(nonAlnum.ReplaceAllString(strings.ToLower(s), " "), " ")
}

// ParenAbbrev returns the parenthetical of "Long Name (ABBR)" -> "ABBR".
func ParenAbbrev(s string) string {
	if i := strings.LastIndexByte(s, '('); i >= 0 {
		if j := strings.IndexByte(s[i:], ')'); j > 0 {
			return strings.TrimSpace(s[i+1 : i+j])
		}
	}
	return ""
}

// DropParen returns "Long Name (ABBR)" -> "Long Name".
func DropParen(s string) string {
	if i := strings.IndexByte(s, '('); i > 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

var nonIdent = regexp.MustCompile(`[^A-Za-z0-9]+`)

// CStem joins a name's alphanumeric words with underscores, upper-cased:
// "Serving Network" -> "SERVING_NETWORK", "F-TEID" -> "FTEID". A leading
// digit is escaped so the result is a legal C identifier.
func CStem(name string) string {
	name = strings.ReplaceAll(name, "-", "") // F-TEID -> FTEID
	var out []string
	for _, p := range nonIdent.Split(name, -1) {
		if p != "" {
			out = append(out, strings.ToUpper(p))
		}
	}
	s := strings.Join(out, "_")
	if s != "" && s[0] >= '0' && s[0] <= '9' {
		s = "_" + s // "3GPP..." -> "_3GPP..."
	}
	return s
}

// DropTrailingParen removes a trailing "(abbreviation)":
// "Recovery (Restart Counter)" -> "Recovery". A mid-string parenthetical
// like "H(e)NB ..." is left in place.
func DropTrailingParen(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, ")") {
		if i := strings.LastIndexByte(s, '('); i > 0 {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// DeriveCName turns a spec IE/message name into an upper-snake C enum
// stem: "Recovery (Restart Counter)" -> "RECOVERY".
func DeriveCName(name string) string { return CStem(DropTrailingParen(name)) }

// DeriveField is the lower-cased C struct field name for a grammar row,
// taken from its descriptive name. Any remaining parentheses (e.g. the
// "(e)" in "H(e)NB Local IP Address") become word separators.
func DeriveField(name string) string {
	name = strings.NewReplacer("(", " ", ")", " ").Replace(DropTrailingParen(name))
	return strings.ToLower(CStem(name))
}
