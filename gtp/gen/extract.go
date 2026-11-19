package main

// Spec extraction: turn the relevant tables into a *Spec.
// The docx is read into captioned tables by the shared spec3gpp
// package (gen/spec3gpp); the IE registry and the per-message grammars
// are picked out of them here. Nothing here is hand-curated: field
// names are derived from the spec's own descriptive names, IE/message
// types come straight from the registry tables.

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	s3 "pro2call/gen/spec3gpp"
)

// ---- helpers ----

var refRe = regexp.MustCompile(`\d+\.\d+(?:\.\d+)*`)

// sectionRef pulls the "7.7.32" out of a cell that may also carry the IE
// name, e.g. "GSN Address 7.7.32".
func sectionRef(s string) string { return refRe.FindString(s) }

// uniqueFields disambiguates repeated derived field names within one
// message (e.g. the four gtp1 "GSN Address" rows): field, field_2, ...
func uniqueFields(rows []*Row) {
	names := make([]*string, len(rows))
	for i, r := range rows {
		names[i] = &r.Field
	}
	s3.Uniquify(names, "field")
}

// uniqueCNames disambiguates colliding IE enum stems in the registry.
func uniqueCNames(ies []*IE) {
	names := make([]*string, len(ies))
	for i, ie := range ies {
		names[i] = &ie.CName
	}
	s3.Uniquify(names, "")
}

var grammarTitleRe = regexp.MustCompile(`(?i)^Information Elements?\s+in\s+(?:an?\s+|the\s+)?(.+?)\.?$`)

// ---- GTPv2 (TS 29.274) ----

func extractGTP2(ts *s3.Tables, ver string) (*Spec, error) {
	reg := ts.ID("8.1-1")
	if reg == nil {
		return nil, fmt.Errorf("IE registry Table 8.1-1 not found")
	}
	ies, lookup := gtp2Registry(reg)

	mtt := ts.ID("6.1-1")
	if mtt == nil {
		return nil, fmt.Errorf("message-type Table 6.1-1 not found")
	}
	names, byName := messageTypes(mtt, "message type", "message")

	spec := &Spec{IEs: ies}
	used := map[uint16]bool{}
	for i := range ts.All {
		t := &ts.All[i]
		m := grammarTitleRe.FindStringSubmatch(t.Title)
		if m == nil {
			continue
		}
		mt, ok := matchMessage(m[1], names, byName)
		if !ok {
			continue // a grouped-IE sub-table or an unlisted message
		}
		if used[mt.typ] {
			fmt.Fprintf(os.Stderr, "gtp2: %q: message type %d already has a grammar; skipping\n", t.Title, mt.typ)
			continue
		}
		used[mt.typ] = true
		msg := &Message{
			Name:    mt.name,
			Short:   s3.DeriveField(mt.name),
			Type:    mt.typ,
			Section: strings.SplitN(t.ID, "-", 2)[0],
			NoTeid:  mt.typ <= 3, // Echo Req/Rsp, Version Not Supported carry no TEID
			Rows:    gtp2Rows(t, lookup),
		}
		spec.Messages = append(spec.Messages, msg)
	}
	if len(spec.Messages) == 0 {
		return nil, fmt.Errorf("no GTPv2 message grammars extracted")
	}
	return spec, nil
}

func gtp2Registry(reg *s3.Table) ([]*IE, map[string]*IE) {
	var ies []*IE
	lookup := map[string]*IE{}
	add := func(key string, ie *IE) {
		if key = s3.Norm(key); key != "" {
			if _, ok := lookup[key]; !ok {
				lookup[key] = ie
			}
		}
	}
	for _, r := range reg.Rows[1:] {
		typ, ok := s3.SingleType(s3.Cell(r, 0))
		if !ok {
			continue
		}
		name := s3.Cell(r, 1)
		if name == "" || strings.HasPrefix(name, "Reserved") || strings.HasPrefix(name, "Spare") {
			continue
		}
		ie := &IE{Name: name, Type: typ, CName: s3.DeriveCName(name), Comment: s3.Cell(r, 2)}
		ies = append(ies, ie)
		add(name, ie)
		add(s3.DropParen(name), ie)
		add(s3.ParenAbbrev(name), ie)
	}
	return ies, lookup
}

func gtp2Rows(t *s3.Table, lookup map[string]*IE) []*Row {
	h := s3.HeaderRow(t.Rows, "ie type")
	if h < 0 {
		return nil
	}
	nameCol := 0
	pCol := s3.ColIndex(t.Rows[h], "p")
	ieCol := s3.ColIndex(t.Rows[h], "ie type")
	insCol := s3.ColIndex(t.Rows[h], "ins")

	var rows []*Row
	for _, r := range t.Rows[h+1:] {
		ieName := s3.Cell(r, ieCol)
		if ieName == "" {
			continue // continuation condition line for the row above
		}
		ie := lookup[s3.Norm(ieName)]
		if ie == nil {
			ie = lookup[s3.Norm(s3.DropParen(ieName))]
		}
		if ie == nil {
			// fall back to the abbreviation, robust against a mismatch
			// (or typo) in the registry's long name.
			ie = lookup[s3.Norm(s3.ParenAbbrev(ieName))]
		}
		if ie == nil {
			fmt.Fprintf(os.Stderr, "gtp2: %q: unknown IE %q; skipping row\n", t.Title, ieName)
			continue
		}
		disp := s3.Cell(r, nameCol)
		if disp == "" {
			disp = ie.Name
		}
		rows = append(rows, &Row{
			IE:       ie.Name,
			Field:    s3.DeriveField(disp),
			Presence: s3.Presence(s3.Cell(r, pCol)),
			Instance: s3.Atoi(s3.Cell(r, insCol)),
		})
	}
	uniqueFields(rows)
	return rows
}

// ---- GTPv1 (TS 29.060) ----

func extractGTP1(ts *s3.Tables, ver string) (*Spec, error) {
	reg := ts.ID("37")
	if reg == nil {
		return nil, fmt.Errorf("IE registry Table 37 not found")
	}
	ies, byRef, byName := gtp1Registry(reg)

	mtt := ts.ID("1")
	if mtt == nil {
		return nil, fmt.Errorf("message Table 1 not found")
	}
	names, byMsg := messageTypes(mtt, "message", "message")

	spec := &Spec{IEs: ies}
	used := map[uint16]bool{}
	for i := range ts.All {
		t := &ts.All[i]
		m := grammarTitleRe.FindStringSubmatch(t.Title)
		if m == nil {
			continue
		}
		mt, ok := matchMessage(m[1], names, byMsg)
		if !ok {
			continue
		}
		if used[mt.typ] {
			fmt.Fprintf(os.Stderr, "gtp1: %q: message type %d already has a grammar; skipping\n", t.Title, mt.typ)
			continue
		}
		used[mt.typ] = true
		sec := mt.section
		if !s3.IsClause(sec) || !strings.Contains(sec, ".") {
			sec = t.Section
		}
		msg := &Message{
			Name:    mt.name,
			Short:   s3.DeriveField(mt.name),
			Type:    mt.typ,
			Section: sec,
			Rows:    gtp1Rows(t, byRef, byName),
		}
		spec.Messages = append(spec.Messages, msg)
	}
	if len(spec.Messages) == 0 {
		return nil, fmt.Errorf("no GTPv1 message grammars extracted")
	}
	return spec, nil
}

func gtp1Registry(reg *s3.Table) (ies []*IE, byRef, byName map[string]*IE) {
	byRef = map[string]*IE{}
	byName = map[string]*IE{}
	for _, r := range reg.Rows[1:] {
		typ, ok := s3.SingleType(s3.Cell(r, 0))
		if !ok {
			continue
		}
		format := strings.ToUpper(s3.Cell(r, 1))
		name := s3.Cell(r, 2)
		if name == "" || strings.HasPrefix(name, "Reserved") || strings.HasPrefix(name, "Spare") {
			continue
		}
		ref := sectionRef(s3.Cell(r, 3))
		ie := &IE{Name: name, Type: typ, CName: s3.DeriveCName(name)}
		if ref != "" {
			ie.Comment = "§" + ref
		}
		if format == "TV" {
			ie.FixedLen = s3.Atoi(s3.Cell(r, 5))
		}
		ies = append(ies, ie)
		if k := s3.Norm(ref); k != "" {
			byRef[k] = ie
		}
		for _, key := range []string{name, s3.DropParen(name), s3.ParenAbbrev(name)} {
			if k := s3.Norm(key); k != "" {
				if _, dup := byName[k]; !dup {
					byName[k] = ie
				}
			}
		}
	}
	uniqueCNames(ies)
	return ies, byRef, byName
}

func gtp1Rows(t *s3.Table, byRef, byName map[string]*IE) []*Row {
	h := s3.HeaderRow(t.Rows, "presence")
	if h < 0 {
		h = 0
	}
	nameCol := 0
	pCol := s3.ColIndex(t.Rows[h], "presence")
	refCol := s3.ColIndex(t.Rows[h], "reference")

	var rows []*Row
	for _, r := range t.Rows[h+1:] {
		name := s3.Cell(r, nameCol)
		if name == "" || strings.HasPrefix(name, "NOTE") {
			continue
		}
		ref := sectionRef(s3.Cell(r, refCol))
		ie := byRef[s3.Norm(ref)]
		if ie == nil {
			ie = byName[s3.Norm(name)]
		}
		if ie == nil {
			ie = byName[s3.Norm(s3.DropParen(name))]
		}
		if ie == nil {
			fmt.Fprintf(os.Stderr, "gtp1: %q: unknown IE %q (ref %q); skipping row\n", t.Title, name, ref)
			continue
		}
		rows = append(rows, &Row{
			IE:       ie.Name,
			Field:    s3.DeriveField(name),
			Presence: s3.Presence(s3.Cell(r, pCol)),
		})
	}
	uniqueFields(rows)
	return rows
}

// ---- message-type registry (shared) ----

type msgType struct {
	name    string
	typ     uint16
	section string
}

// messageTypes reads a message-type registry table (gtp2 Table 6.1-1 /
// gtp1 Table 1) into an ordered list plus a normalized-name index. The
// third column, when it is a subclause reference, is kept as the section.
func messageTypes(t *s3.Table, headerKey, _ string) ([]msgType, map[string]*msgType) {
	h := s3.HeaderRow(t.Rows, headerKey)
	if h < 0 {
		h = 0
	}
	var list []msgType
	for _, r := range t.Rows[h+1:] {
		typ, ok := s3.SingleType(s3.Cell(r, 0))
		if !ok {
			continue
		}
		name := s3.Cell(r, 1)
		if name == "" || strings.HasPrefix(name, "Reserved") || strings.HasPrefix(name, "For future") {
			continue
		}
		sec := s3.Cell(r, 2)
		if !strings.Contains(sec, ".") {
			sec = ""
		}
		list = append(list, msgType{name: name, typ: typ, section: sec})
	}
	byName := make(map[string]*msgType, len(list))
	for i := range list {
		if k := s3.Norm(list[i].name); k != "" {
			if _, dup := byName[k]; !dup {
				byName[k] = &list[i]
			}
		}
	}
	return list, byName
}

// matchMessage resolves a grammar-table title's subject to a registered
// message: exact normalized name first, else the longest registered name
// that is a substring of the title (handles gtp1's "SGSN-Initiated
// Update PDP Context Request" -> "Update PDP Context Request").
func matchMessage(title string, list []msgType, byName map[string]*msgType) (*msgType, bool) {
	if mt, ok := byName[s3.Norm(title)]; ok {
		return mt, true
	}
	nt := s3.Norm(title)
	var best *msgType
	for i := range list {
		n := s3.Norm(list[i].name)
		if strings.Contains(nt, n) && (best == nil || len(n) > len(s3.Norm(best.name))) {
			best = &list[i]
		}
	}
	return best, best != nil
}
