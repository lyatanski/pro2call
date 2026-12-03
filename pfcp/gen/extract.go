package main

// Spec extraction: turn the relevant tables into a *Spec.
// The docx is read into captioned tables by the shared spec3gpp
// package (gen/spec3gpp, also used by gtp/gen); the IE registry, the
// message-type registry and the per-message grammars are picked out of
// them here. Nothing here is hand-curated: field names are derived from
// the spec's own descriptive names, IE/message types come straight from
// the registry tables.

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	s3 "pro2call/gen/spec3gpp"
)

// ---- helpers ----

// uniqueFields disambiguates repeated derived field names within one
// message: field, field_2, ...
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

// ---- PFCP (TS 29.244) ----

var (
	// tableRefRe pulls "7.5.2.2-1" out of a registry reference cell such
	// as "Extendable / Table 7.5.2.2-1" (a grouped IE's definition).
	tableRefRe = regexp.MustCompile(`Table\s+(\d+(?:\.\d+)*-\d+)`)
	// contextRe cuts the context off a grouped-IE caption or registry
	// name: "TSC Management Information IE within PFCP Session
	// Modification Request" -> "TSC Management Information".
	contextRe = regexp.MustCompile(`(?i)\s+(?:IE\s+)?(?:within|in)\s+.*$`)
	// multiRe is the spec's wording for a repeatable grammar row: usually
	// "Several IEs with(in) the same IE type may be present", but a few
	// rows (Created PDR in the Session Establishment Response) say
	// "There may be several instances of this IE" instead.
	multiRe = regexp.MustCompile(`(?i)(?:several|two) IEs with(?:in)? the same IE type|several instances of this IE`)
	// presRe is a grammar presence cell.
	presRe = regexp.MustCompile(`^(?:M|C|O|CO)$`)
)

// pfcpRegistry resolves grammar-row IE names to registry entries.
type pfcpRegistry struct {
	ies   []*IE
	full  map[string]*IE   // the registry name itself
	exact map[string][]*IE // name without "(…)", the "(…)" part, "/"-parts
	alias map[string][]*IE // context-free subject of a grouped IE
	ctx   map[*IE]string   // normalized registry name + caption, for disambiguation
}

func pfcpRegistryFrom(ts *s3.Tables, reg *s3.Table) *pfcpRegistry {
	r := &pfcpRegistry{full: map[string]*IE{}, exact: map[string][]*IE{},
		alias: map[string][]*IE{}, ctx: map[*IE]string{}}
	add := func(m map[string][]*IE, key string, ie *IE) {
		key = s3.Norm(key)
		if key == "" {
			return
		}
		for _, x := range m[key] {
			if x == ie {
				return
			}
		}
		m[key] = append(m[key], ie)
	}
	addExact := func(key string, ie *IE) { add(r.exact, key, ie) }
	addAlias := func(key string, ie *IE) { add(r.alias, key, ie) }
	h := s3.HeaderRow(reg.Rows, "ie type")
	for _, row := range reg.Rows[h+1:] {
		typ, ok := s3.SingleType(s3.Cell(row, 0))
		if !ok {
			continue
		}
		name := s3.Cell(row, 1)
		if name == "" || strings.HasPrefix(name, "Reserved") || strings.HasPrefix(name, "Spare") {
			continue
		}
		ref := s3.Cell(row, 2)
		ie := &IE{Name: name, Type: typ, CName: s3.DeriveCName(name), Comment: ref,
			Grouped: tableRefRe.MatchString(ref)}
		r.ies = append(r.ies, ie)
		ctx := s3.Norm(name)
		if _, dup := r.full[ctx]; !dup {
			r.full[ctx] = ie
		}
		addExact(s3.DropParen(name), ie)
		addExact(s3.ParenAbbrev(name), ie)
		if strings.Contains(name, "/") { // "APN/DNN" is named "DNN" in grammars
			for _, part := range strings.Split(name, "/") {
				addExact(part, ie)
			}
		}
		addAlias(contextRe.ReplaceAllString(s3.DropParen(name), ""), ie)
		// A grouped IE's defining table caption names it the way the
		// grammars do ("Redundant Transmission Detection Parameters IE in
		// PDI" defines "Redundant Transmission Parameters").
		for _, m := range tableRefRe.FindAllStringSubmatch(ref, -1) {
			if t := ts.ID(m[1]); t != nil {
				addAlias(contextRe.ReplaceAllString(t.Title, ""), ie)
				ctx += " | " + s3.Norm(t.Title)
			}
		}
		r.ctx[ie] = ctx
	}
	uniqueCNames(r.ies)
	return r
}

// resolve finds the registry IE a grammar names. context is the subject
// of the enclosing table (message or grouped IE name), used when several
// registry entries share one grammar name: the three "Usage Report"
// IEs, one per message, or the three "TSC Management Information" ones.
func (r *pfcpRegistry) resolve(name, context string) *IE {
	if ie := r.full[s3.Norm(name)]; ie != nil {
		return ie
	}
	for _, k := range []string{s3.DropParen(name), s3.ParenAbbrev(name)} {
		if ie := r.pick(r.exact[s3.Norm(k)], context); ie != nil {
			return ie
		}
	}
	return r.pick(r.alias[s3.Norm(contextRe.ReplaceAllString(s3.DropParen(name), ""))], context)
}

// pick returns the only candidate, or the one whose registry name or
// defining caption mentions the context; nil if that is not unique.
func (r *pfcpRegistry) pick(cands []*IE, context string) *IE {
	if len(cands) == 1 {
		return cands[0]
	}
	nc := s3.Norm(msgStem(context))
	var hit *IE
	for _, ie := range cands {
		if nc != "" && strings.Contains(r.ctx[ie], nc) {
			if hit != nil {
				return nil
			}
			hit = ie
		}
	}
	return hit
}

func extractPFCP(ts *s3.Tables, ver string) (*Spec, error) {
	reg := ts.ID("8.1.2-1")
	if reg == nil {
		return nil, fmt.Errorf("IE registry Table 8.1.2-1 not found")
	}
	r := pfcpRegistryFrom(ts, reg)

	mtt := ts.ID("7.3-1")
	if mtt == nil {
		return nil, fmt.Errorf("message-type Table 7.3-1 not found")
	}
	mts := pfcpMessageTypes(mtt)
	byName := map[string]*MsgType{}
	for _, mt := range mts {
		byName[s3.Norm(msgStem(mt.Name))] = mt
	}

	spec := &Spec{IEs: r.ies, MTs: mts}
	used := map[uint16]bool{}
	for i := range ts.All {
		t := &ts.All[i]
		m := grammarTitleRe.FindStringSubmatch(t.Title)
		if m == nil {
			continue
		}
		mt := byName[s3.Norm(msgStem(m[1]))]
		if mt == nil {
			mt = nearMessage(s3.Norm(msgStem(m[1])), mts)
			if mt == nil {
				continue // a grouped IE titled like a message ("Partial Failure Information")
			}
			// A typo in Table 7.3-1 ("Session Set Modifcation Response"):
			// the defining clause's spelling wins.
			fmt.Fprintf(os.Stderr, "pfcp: %q: matched message type %d %q by spelling; using the grammar's name\n",
				t.Title, mt.Type, mt.Name)
			mt.Name = "PFCP " + msgStem(m[1])
		}
		if used[mt.Type] {
			fmt.Fprintf(os.Stderr, "pfcp: %q: message type %d already has a grammar; skipping\n", t.Title, mt.Type)
			continue
		}
		used[mt.Type] = true
		// The heading is authoritative: caption ids are not unique (the
		// Session Set Modification Response table is captioned 7.4.2.2-1).
		sec := t.Section
		if sec == "" {
			sec = strings.SplitN(t.ID, "-", 2)[0]
		}
		spec.Messages = append(spec.Messages, &Message{
			Name:    mt.Name,
			Short:   s3.DeriveField(msgStem(mt.Name)),
			Type:    mt.Type,
			Section: sec,
			NoSeid:  mt.Node,
			Rows:    pfcpRows(t, r, mt),
		})
	}
	if len(spec.Messages) == 0 {
		return nil, fmt.Errorf("no PFCP message grammars extracted")
	}
	return spec, nil
}

// pfcpMessageTypes reads Table 7.3-1. Its group rows ("PFCP Node related
// messages", "PFCP Session related messages") decide whether a message
// carries a SEID.
func pfcpMessageTypes(t *s3.Table) []*MsgType {
	var list []*MsgType
	node := false
	for _, row := range t.Rows {
		name := s3.Cell(row, 1)
		typ, ok := s3.SingleType(s3.Cell(row, 0))
		if !ok {
			if s3.Cell(row, 0) == "" && strings.Contains(strings.ToLower(name), "related messages") {
				node = strings.Contains(strings.ToLower(name), "node")
			}
			continue
		}
		if name == "" || strings.HasPrefix(name, "Reserved") || strings.HasPrefix(name, "For future") {
			continue
		}
		list = append(list, &MsgType{Name: name, Type: typ, Node: node, Appl: applOf(row[2:])})
	}
	return list
}

// pfcpRows reads one grammar table. The IE type is the row's last
// non-empty cell (merged applicability columns make header indices
// unreliable); the descriptive name is the first cell.
func pfcpRows(t *s3.Table, r *pfcpRegistry, mt *MsgType) []*Row {
	context := mt.Name
	h := s3.HeaderRow(t.Rows, "ie type")
	if h < 0 {
		return nil
	}
	type occ struct {
		ie    *IE
		names []string
		pres  []string
		multi bool
		appl  Appl
	}
	var order []*occ
	byType := map[uint16]*occ{}
	for _, row := range t.Rows[h+1:] {
		disp := s3.Cell(row, 0)
		if disp == "" || strings.HasPrefix(disp, "NOTE") {
			continue // the "Sxa Sxb Sxc N4 N4mb" sub-header, notes
		}
		last := ""
		for i := len(row) - 1; i > 0; i-- {
			if s := s3.Cell(row, i); s != "" {
				last = s
				break
			}
		}
		ie := r.resolve(last, context)
		if ie == nil {
			ie = r.resolve(disp, context) // IE type cell empty or misspelt
		}
		if ie == nil {
			fmt.Fprintf(os.Stderr, "pfcp: %q: unknown IE %q (%q); skipping row\n", t.Title, last, disp)
			continue
		}
		p := O
		for i := 1; i <= 3; i++ {
			if s := s3.Cell(row, i); presRe.MatchString(s) {
				p = s3.Presence(s)
				break
			}
		}
		o := byType[ie.Type]
		if o == nil {
			o = &occ{ie: ie}
			byType[ie.Type] = o
			order = append(order, o)
		}
		a := applOf(row[1:])
		if a == (Appl{}) {
			a = mt.Appl // no applicability cells: assume the message's
		}
		// Mandatory only where the row applies: an "M" row that exists on
		// fewer reference points than its message (e.g. "MBS Session N4mb
		// Control Information", N4mb only) cannot be mandatory in a struct
		// shared by every reference point.
		if p == M && !a.covers(mt.Appl) {
			p = C
		}
		o.names = append(o.names, disp)
		o.pres = append(o.pres, p)
		for i := range a {
			o.appl[i] = o.appl[i] || a[i]
		}
		if multiRe.MatchString(strings.Join(row, " ")) {
			o.multi = true
		}
	}

	var rows []*Row
	for _, o := range order {
		row := &Row{IE: o.ie.Name, Field: s3.DeriveField(o.names[0]), Presence: strongest(o.pres), Multi: o.multi, Appl: o.appl}
		if len(o.names) > 1 {
			// Several rows of one IE type: PFCP has no instance field, so
			// they are one repeated field on the wire.
			row.Multi = true
			row.Field = s3.DeriveField(o.ie.Name)
			row.Comment = strings.Join(o.names, ", ")
		}
		rows = append(rows, row)
	}
	uniqueFields(rows)
	return rows
}

// applOf reads the five applicability marks ("X" / "-") of a table row,
// in column order. It returns the zero Appl when the row has no such
// marks (e.g. a grouped-IE preamble row).
func applOf(cells []string) Appl {
	var a Appl
	n := 0
	for _, c := range cells {
		switch strings.TrimSpace(c) {
		case "X":
			if n < len(a) {
				a[n] = true
			}
			n++
		case "-":
			n++
		}
	}
	if n != len(a) {
		return Appl{}
	}
	return a
}

// nearMessage finds the registered message within edit distance 2 of a
// grammar subject, if exactly one is that close.
func nearMessage(subject string, mts []*MsgType) *MsgType {
	var best *MsgType
	for _, mt := range mts {
		if d := editDistance(subject, s3.Norm(msgStem(mt.Name))); d <= 2 {
			if best != nil {
				return nil // ambiguous
			}
			best = mt
		}
	}
	return best
}

// editDistance is the Levenshtein distance between two strings.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// strongest is the most demanding presence among merged rows.
func strongest(ps []string) string {
	best := O
	for _, p := range ps {
		if p == M {
			return M
		}
		if p == C {
			best = C
		}
	}
	return best
}
