package main

import s3 "pro2call/gen/spec3gpp"

// Presence classes from the spec grammar tables (see s3.Presence). Only
// M changes generated-code behaviour.
const (
	M = s3.M
	C = s3.C
	O = s3.O
)

// specData holds the extracted description of each protocol. The
// generated spec_<proto>.go files (written by the `fetch` sub-command,
// see emit.go) register into it from their init(); the render
// sub-command reads it back and resolves it into a Model. Keeping the
// facts as compiled-in Go — rather than a side file the render step must
// parse — means an ordinary build has no extra input format to read.
var specData = map[string]*Spec{}

// Spec is one protocol's machine-extracted description: the IE registry
// and the message grammars, as read from the 3GPP spec tables by the
// `fetch` sub-command (see extract.go). Nothing here is hand-curated —
// regenerate spec_<proto>.go with `go run . fetch <proto> <version>` to
// move to a newer release.
type Spec struct {
	Protocol string // "gtp1" | "gtp2"; also the C prefix
	Doc      string // e.g. "3GPP TS 29.274"
	Release  string // e.g. "17.6.0", decoded from the version

	IEs      []*IE
	Messages []*Message
}

// IE is one registry entry (TS 29.274 Table 8.1-1 / TS 29.060 Table 37).
type IE struct {
	Name     string // canonical spec name; the enum stem source
	CName    string // C enum stem, derived from Name
	Type     uint16 // IE type value
	FixedLen int    // gtp1: > 0 marks a TV IE with this value length
	Comment  string
}

// Message is one message grammar (a spec §7.x table).
type Message struct {
	Name    string // "Create Session Request"
	Short   string // C name stem, e.g. "create_session_request"
	Type    uint16 // message type value
	Section string // spec subclause, for the comment
	NoTeid  bool   // gtp2: header without TEID (echo/version)
	Comment string
	Rows    []*Row
}

// Row is one IE occurrence within a message, in wire order. Repeated
// occurrences of one IE type are separate rows distinguished (gtp2) by
// Instance or (gtp1) by their order of appearance.
type Row struct {
	IE       string // registry name (join key)
	Field    string // C field name, derived from the row's display name
	Presence string // M|C|O
	Instance int    // gtp2; default 0
	Comment  string
}
