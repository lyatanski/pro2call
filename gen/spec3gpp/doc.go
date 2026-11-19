// Package spec3gpp is the spec-reading layer shared by the code
// generators (gtp/gen, pfcp/gen): fetching a 3GPP specification's Word
// source, reading its captioned tables, and deriving C names from the
// spec's own wording. Each generator keeps its protocol-specific
// extractor, model and templates.
package spec3gpp
