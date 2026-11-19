package main

import (
	"fmt"
	"sort"
	"strings"

	s3 "pro2call/gen/spec3gpp"
)

// Model is the fully resolved view of a Spec that templates render from.
// Every IE is a zero-copy "view" (opaque value bytes), grouped IEs
// included: the caller walks a grouped view with pfcp_view_iter(). The
// registry join, enum names, decode-dispatch grouping and the
// mandatory-check expressions are precomputed here so the templates stay
// declarative.
type Model struct {
	Spec *Spec
	P    string // C prefix, lower: "pfcp"
	U    string // C prefix, upper: "PFCP"

	Messages []*Msg
	IEs      []*IE // registry, sorted by type (IE enum)
	MTs      []MT  // message-type enum entries, from Table 7.3-1

	ies map[string]*IE
}

type MT struct {
	Enum string
	Val  uint16
	Node bool
}

// Msg is one message.
type Msg struct {
	M       *Message
	Stem    string // session_establishment_request
	CType   string // pfcp_session_establishment_request_t
	MTEnum  string // "PFCP_MT_SESSION_ESTABLISHMENT_REQUEST"
	NoSeid  bool
	Flds    []*Fld
	EncPre  []string // encode preconditions: C conditions yielding E_MISSING
	DecMiss string   // decode-time missing-mandatory condition ("" if none)
}

// Fld is one IE field resolved against the registry. P/U/V are baked in
// so template blocks can reference the C prefix and the enclosing struct
// variable ("m" when encoding, "out" when decoding).
type Fld struct {
	IE *IE

	P, U, V string // c prefix lower/upper; enclosing variable name
	W       string // wbuf expression: "&w" in messages

	Field    string
	IEEnum   string // "PFCP_IE_CREATE_PDR"
	IEName   string // registry name, for a comment
	Kind     string // "view" | "list"
	Presence string
	M        bool // mandatory
	Grouped  bool
	Appl     string // reference points, set only when narrower than the message's
	Comment  string
}

// build resolves a Spec into a Model.
func build(spec *Spec) (*Model, error) {
	m := &Model{
		Spec: spec,
		P:    spec.Protocol,
		U:    strings.ToUpper(spec.Protocol),
		ies:  make(map[string]*IE, len(spec.IEs)),
	}
	for _, ie := range spec.IEs {
		if ie.CName == "" {
			ie.CName = s3.DeriveCName(ie.Name)
		}
		m.ies[ie.Name] = ie
	}
	m.IEs = append(m.IEs, spec.IEs...)
	sort.Slice(m.IEs, func(i, j int) bool { return m.IEs[i].Type < m.IEs[j].Type })

	seen := map[uint16]bool{}
	for _, mt := range spec.MTs {
		if !seen[mt.Type] {
			seen[mt.Type] = true
			m.MTs = append(m.MTs, MT{m.mtEnum(mt.Name), mt.Type, mt.Node})
		}
	}

	for _, im := range spec.Messages {
		msg := &Msg{
			M:      im,
			Stem:   im.Short,
			CType:  fmt.Sprintf("%s_%s_t", m.P, im.Short),
			MTEnum: m.mtEnum(im.Name),
			NoSeid: im.NoSeid,
		}
		var mappl Appl
		for _, mt := range spec.MTs {
			if mt.Type == im.Type {
				mappl = mt.Appl
			}
		}
		for _, r := range im.Rows {
			f, err := m.buildFld(r)
			if err != nil {
				return nil, fmt.Errorf("message %s: %w", im.Name, err)
			}
			if r.Appl != (Appl{}) && r.Appl != mappl {
				f.Appl = r.Appl.String()
			}
			msg.Flds = append(msg.Flds, f)
		}
		msg.EncPre = encPre(msg.Flds)
		msg.DecMiss = decMiss(msg.Flds, "out")
		m.Messages = append(m.Messages, msg)
	}
	return m, nil
}

func (m *Model) mtEnum(name string) string {
	return fmt.Sprintf("%s_MT_%s", m.U, s3.DeriveCName(msgStem(name)))
}

func (m *Model) buildFld(r *Row) (*Fld, error) {
	ie := m.ies[r.IE]
	if ie == nil {
		return nil, fmt.Errorf("field %s: unknown ie %q", r.Field, r.IE)
	}
	kind := "view"
	if r.Multi {
		kind = "list"
	}
	return &Fld{
		IE:       ie,
		P:        m.P,
		U:        m.U,
		V:        "m",
		W:        "&w",
		Field:    r.Field,
		IEEnum:   fmt.Sprintf("%s_IE_%s", m.U, ie.CName),
		IEName:   ie.Name,
		Kind:     kind,
		Presence: r.Presence,
		M:        r.Presence == M,
		Grouped:  ie.Grouped,
		Comment:  r.Comment,
	}, nil
}

// present is the C expression for "field f is present" over variable v.
func present(f *Fld, v string) string {
	if f.Kind == "list" {
		return fmt.Sprintf("%s->n_%s", v, f.Field)
	}
	return fmt.Sprintf("%s->%s.data", v, f.Field)
}

// encPre returns encode-time precondition C expressions that yield
// E_MISSING when a mandatory IE is absent.
func encPre(flds []*Fld) []string {
	var out []string
	for _, f := range flds {
		if f.M {
			out = append(out, "!"+present(f, "m"))
		}
	}
	return out
}

// decMiss returns the decode-time missing-mandatory condition over the
// given output variable name.
func decMiss(flds []*Fld, v string) string {
	var terms []string
	for _, f := range flds {
		if f.M {
			terms = append(terms, "!"+present(f, v))
		}
	}
	return strings.Join(terms, " || ")
}
