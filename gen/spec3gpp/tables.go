package spec3gpp

// A .docx is a ZIP whose word/document.xml holds the body. Tables
// (<w:tbl>) carry the registries and grammars, and each table's caption
// lives in the paragraph just before it.

import (
	"bytes"
	"encoding/xml"
	"html"
	"io"
	"regexp"
	"strings"
)

// Table is one captioned table of the document.
type Table struct {
	ID      string     // caption id, e.g. "8.1-1" or "37"
	Title   string     // caption title text
	Section string     // enclosing heading number, e.g. "7.3.1"
	Rows    [][]string // cell text, row-major; merged cells expanded
}

// Tables is every table of a document, in document order.
type Tables struct {
	All  []Table
	byID map[string]*Table
}

// ID returns the first table captioned with id, or nil.
func (ts *Tables) ID(id string) *Table { return ts.byID[id] }

// XML shapes (WordprocessingML). Struct tags use local names, which
// encoding/xml matches regardless of the w: namespace prefix.
type xPStyle struct {
	Val string `xml:"val,attr"`
}
type xP struct {
	Style *xPStyle `xml:"pPr>pStyle"`
	Inner string   `xml:",innerxml"`
}
type xSpan struct {
	Val int `xml:"val,attr"`
}
type xTc struct {
	Span *xSpan `xml:"tcPr>gridSpan"`
	Ps   []xP   `xml:"p"`
}
type xTr struct {
	Tcs []xTc `xml:"tc"`
}
type xTbl struct {
	Trs []xTr `xml:"tr"`
}

var (
	captionRe = regexp.MustCompile(`^Table\s+([0-9][0-9A-Za-z.\-]*)\s*:\s*(.*)$`)
	headingRe = regexp.MustCompile(`^(\d+(?:\.\d+)*)\b`)
)

// wtRe matches a <w:t> text run (but not <w:tab>/<w:tbl>).
var wtRe = regexp.MustCompile(`(?s)<w:t(?: [^>]*)?>(.*?)</w:t>`)

// pText is all of a paragraph's text, gathering every <w:t> at any depth
// (runs are sometimes nested in <w:hyperlink>/<w:ins>/<w:smartTag>).
func pText(p *xP) string {
	var b strings.Builder
	for _, m := range wtRe.FindAllStringSubmatch(p.Inner, -1) {
		b.WriteString(m[1])
	}
	return strings.TrimSpace(html.UnescapeString(b.String()))
}

func cellText(tc *xTc) string {
	parts := make([]string, 0, len(tc.Ps))
	for i := range tc.Ps {
		if t := pText(&tc.Ps[i]); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, " ")
}

// tableRows flattens a table. A horizontally merged cell (gridSpan) is
// followed by empty cells so column indices line up across rows: a
// header that merges several columns ("Appl." over Sxa..N4mb in TS
// 29.244) matches its data rows.
func tableRows(t *xTbl) [][]string {
	rows := make([][]string, 0, len(t.Trs))
	for i := range t.Trs {
		cells := make([]string, 0, len(t.Trs[i].Tcs))
		for j := range t.Trs[i].Tcs {
			tc := &t.Trs[i].Tcs[j]
			cells = append(cells, cellText(tc))
			if tc.Span != nil {
				for k := 1; k < tc.Span.Val; k++ {
					cells = append(cells, "")
				}
			}
		}
		rows = append(rows, cells)
	}
	return rows
}

// Parse walks the body of word/document.xml in document order,
// associating each table with the caption paragraph preceding it and the
// most recent heading.
func Parse(doc []byte) (*Tables, error) {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	ts := &Tables{byID: map[string]*Table{}}
	var capID, capTitle, section string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "p":
			var p xP
			if err := dec.DecodeElement(&p, &se); err != nil {
				return nil, err
			}
			txt := pText(&p)
			if txt == "" {
				continue
			}
			if m := captionRe.FindStringSubmatch(txt); m != nil {
				capID, capTitle = m[1], strings.TrimSpace(m[2])
			}
			if p.Style != nil && strings.HasPrefix(p.Style.Val, "Heading") {
				if m := headingRe.FindStringSubmatch(txt); m != nil {
					section = m[1]
				}
			}
		case "tbl":
			var t xTbl
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, err
			}
			ts.All = append(ts.All, Table{ID: capID, Title: capTitle, Section: section,
				Rows: tableRows(&t)})
			capID, capTitle = "", "" // caption applies to one table only
		}
	}
	for i := range ts.All {
		if id := ts.All[i].ID; id != "" {
			if _, dup := ts.byID[id]; !dup {
				ts.byID[id] = &ts.All[i]
			}
		}
	}
	return ts, nil
}

// IsClause reports whether s starts with a clause number ("7.3.1").
func IsClause(s string) bool { return headingRe.MatchString(s) }
