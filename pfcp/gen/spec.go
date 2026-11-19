package main

import (
	"strings"

	s3 "pro2call/gen/spec3gpp"
)

// Presence classes from the spec grammar tables (see s3.Presence). Only
// M changes generated-code behaviour.
const (
	M = s3.M
	C = s3.C
	O = s3.O
)

// Spec is one protocol's machine-extracted description: the IE registry,
// the message-type registry and the message grammars, as read from the
// 3GPP spec tables by extract.go. Nothing here is hand-curated —
// regenerate from a newer docx to move to a newer release.
type Spec struct {
	Protocol string // "pfcp"; also the C prefix
	Doc      string // e.g. "3GPP TS 29.244"
	Release  string // e.g. "19.6.0", decoded from the version

	IEs      []*IE
	MTs      []*MsgType // every registered message type, grammar or not
	Messages []*Message
}

// IE is one registry entry (TS 29.244 Table 8.1.2-1).
type IE struct {
	Name    string // canonical spec name; the enum stem source
	CName   string // C enum stem, derived from Name
	Type    uint16 // IE type value
	Grouped bool   // defined by a clause-7 table rather than a §8.2 clause
	Comment string // "Extendable / Table 7.5.2.2-1" etc.
}

// MsgType is one message-type registry row (TS 29.244 Table 7.3-1).
type MsgType struct {
	Name string // "PFCP Heartbeat Request"
	Type uint16
	Node bool // in the "PFCP Node related messages" group: header has no SEID
	Appl Appl // reference points the message is used on
}

// Appl is a grammar's applicability columns: Sxa, Sxb, Sxc, N4, N4mb.
type Appl [5]bool

var applNames = [5]string{"Sxa", "Sxb", "Sxc", "N4", "N4mb"}

// covers reports whether a applies on every reference point b does.
func (a Appl) covers(b Appl) bool {
	for i := range a {
		if b[i] && !a[i] {
			return false
		}
	}
	return true
}

func (a Appl) String() string {
	var s []string
	for i, on := range a {
		if on {
			s = append(s, applNames[i])
		}
	}
	return strings.Join(s, " ")
}

// Message is one message grammar (a spec §7.4/§7.5 table).
type Message struct {
	Name    string // "PFCP Session Establishment Request"
	Short   string // C name stem, e.g. "session_establishment_request"
	Type    uint16 // message type value
	Section string // spec subclause, for the comment
	NoSeid  bool   // node message: header without SEID
	Comment string
	Rows    []*Row
}

// Row is one IE field within a message, in table order. PFCP has no
// instance field, so grammar rows sharing one IE type cannot be told
// apart on the wire; extract.go merges them into a single Multi row.
type Row struct {
	IE       string // registry name (join key)
	Field    string // C field name, derived from the row's display name
	Presence string // M|C|O
	Multi    bool   // the IE may repeat: decoded into an array
	Appl     Appl   // reference points the row applies on
	Comment  string
}

// msgStem drops the protocol prefix every PFCP message name carries:
// "PFCP Session Establishment Request" -> "Session Establishment Request".
func msgStem(name string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "PFCP "))
}
