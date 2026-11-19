// renders the GTP control-plane typed message layers from the
// protocol descriptions extracted from the 3GPP specifications.
// The C syntax lives entirely in templates/.
package main

import (
	"bytes"
	"embed"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"text/template"

	s3 "pro2call/gen/spec3gpp"
)

//go:embed templates
var templates embed.FS

// protoConfig names everything release-specific for one protocol: the
// spec number, the default 3GPP version code, and the extractor that
// reads that spec's table layout. This is the only place a spec/URL is
// named — bump defaultVer (or pass a version to `fetch`) to retarget.
type protoConfig struct {
	proto      string
	specNum    string // "29.274"
	defaultVer string // 3GPP version code, e.g. "h60" (Rel-17 v6.0.0)
	extract    func(ts *s3.Tables, ver string) (*Spec, error)
}

// doc is the spec's 3GPP archive location (URL, docx name, stored file).
func (c *protoConfig) doc() s3.Doc { return s3.Doc{Num: c.specNum} }

var protos = map[string]*protoConfig{
	"gtp1": {proto: "gtp1", specNum: "29.060", defaultVer: "j00", extract: extractGTP1},
	"gtp2": {proto: "gtp2", specNum: "29.274", defaultVer: "j00", extract: extractGTP2},
}

func main() {
	fetch := flag.Bool("fetch", false, "download the spec from 3gpp")
	version := flag.Int("version", 2, "GTP-C version")
	release := flag.String("release", "j00", "verdion to download")
	out := flag.String("out", "out", "output location")
	flag.Parse()

	v := fmt.Sprintf("gtp%d", *version)
	// With -fetch the spec is downloaded and stored as <stem>-<release>.docx
	// (the extracted document.xml); otherwise that stored file is read.
	doc, err := protos[v].doc().Load(*release, *fetch, "gtpgen")
	if err != nil {
		fmt.Fprintln(os.Stderr, "gtpgen:", err)
		os.Exit(1)
	}

	err = doParse(doc, protos[v], *release, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gtpgen:", err)
		os.Exit(1)
	}
}

func doParse(doc []byte, cfg *protoConfig, ver string, outDir string) error {
	ts, err := s3.Parse(doc)
	if err != nil {
		return err
	}

	spec, err := cfg.extract(ts, ver)
	if err != nil {
		return err
	}
	spec.Protocol = cfg.proto
	spec.Doc = cfg.specNum
	spec.Release = s3.DecodeVersion(ver)

	err = render(spec, outDir)
	if err != nil {
		return err
	}
	return nil
}

func render(spec *Spec, outDir string) error {
	model, err := build(spec)
	if err != nil {
		return err
	}

	root := template.New("gtpgen")
	root.Funcs(template.FuncMap{
		// dynamic dispatch: {{include (printf "%s_dec_%s" .P .Kind) .}}
		"include": func(name string, data any) (string, error) {
			t := root.Lookup(name)
			if t == nil {
				return "", fmt.Errorf("no template %q", name)
			}
			var b bytes.Buffer
			err := t.Execute(&b, data)
			return b.String(), err
		},
		// withvar re-binds the struct variable a field block renders
		// against ("m" in message functions, "out" in decode case bodies).
		"withvar": func(f *Fld, v string) *Fld {
			c := *f
			c.V = v
			return &c
		},
	})
	if _, err := root.ParseFS(templates, "templates/*.tmpl"); err != nil {
		return err
	}

	for _, out := range []struct{ tmpl, rel string }{
		{spec.Protocol + "_msg_h.tmpl", filepath.Join("inc", spec.Protocol+"_msg.h")},
		{spec.Protocol + "_msg_c.tmpl", filepath.Join("src", spec.Protocol+"_msg.c")},
	} {
		var b bytes.Buffer
		if err := root.ExecuteTemplate(&b, out.tmpl, model); err != nil {
			return fmt.Errorf("render %s: %w", out.tmpl, err)
		}
		path := filepath.Join(outDir, out.rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		src := append(bytes.TrimRight(b.Bytes(), "\n"), '\n')
		if err := os.WriteFile(path, src, 0o644); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "wrote", path)
	}
	return nil
}
