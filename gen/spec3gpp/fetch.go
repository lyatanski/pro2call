package spec3gpp

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// Doc names one 3GPP specification in the 3GPP archive.
type Doc struct {
	Num string // "29.274"
}

// FileStem is the spec number without the dot: "29.274" -> "29274".
func (d Doc) FileStem() string { return strings.Replace(d.Num, ".", "", 1) }

// Series is the leading number: "29.274" -> "29".
func (d Doc) Series() string {
	if i := strings.IndexByte(d.Num, '.'); i > 0 {
		return d.Num[:i]
	}
	return d.Num
}

// ZipURL is the 3GPP archive location of one version's ZIP.
func (d Doc) ZipURL(ver string) string {
	return fmt.Sprintf("https://www.3gpp.org/ftp/Specs/archive/%s_series/%s/%s-%s.zip",
		d.Series(), d.Num, d.FileStem(), ver)
}

// DocxName is the document inside that ZIP: "29274-j00.docx".
func (d Doc) DocxName(ver string) string {
	return fmt.Sprintf("%s-%s.docx", d.FileStem(), ver)
}

// Load returns word/document.xml for one release. With fetch it is
// downloaded and stored in the working directory as DocxName(ver) — the
// stored file is the extracted document.xml, which is what the
// generators keep checked in. Without fetch the stored file is read; a
// genuine .docx (a ZIP) is accepted too.
func (d Doc) Load(ver string, fetch bool, agent string) ([]byte, error) {
	name := d.DocxName(ver)
	if fetch {
		zipData, err := HTTPGet(d.ZipURL(ver), agent)
		if err != nil {
			return nil, err
		}
		doc, err := DocXML(zipData, name)
		if err != nil {
			return nil, err
		}
		return doc, os.WriteFile(name, doc, 0o644)
	}
	raw, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(raw, []byte("PK")) {
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		return readZipEntry(z, "word/document.xml")
	}
	return raw, nil
}

// DecodeVersion turns a 3GPP version code into a dotted release. Each
// character is one version field, base-36-ish: 0-9 then a-z for 10-35.
// "h60" -> "17.6.0", "j60" -> "19.6.0".
func DecodeVersion(ver string) string {
	var parts []string
	for _, r := range ver {
		switch {
		case r >= '0' && r <= '9':
			parts = append(parts, fmt.Sprintf("%d", r-'0'))
		case r >= 'a' && r <= 'z':
			parts = append(parts, fmt.Sprintf("%d", 10+(r-'a')))
		default:
			return ver // unrecognised; keep as-is
		}
	}
	return strings.Join(parts, ".")
}

// HTTPGet downloads url. 3GPP's CDN rejects the default Go user agent,
// so agent names the generator in a browser-like one.
func HTTPGet(url, agent string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) "+agent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(resp.Body)
}

// DocXML extracts word/document.xml from the named .docx inside the spec
// ZIP (a ZIP within a ZIP).
func DocXML(zipData []byte, docxName string) ([]byte, error) {
	outer, err := zip.NewReader(bytes.NewReader(zipData), int64(len(zipData)))
	if err != nil {
		return nil, err
	}
	docx, err := readZipEntry(outer, docxName)
	if err != nil {
		// fall back to the first .docx present
		for _, f := range outer.File {
			if strings.HasSuffix(f.Name, ".docx") {
				if docx, err = readFile(f); err == nil {
					break
				}
			}
		}
		if docx == nil {
			return nil, fmt.Errorf("no %s in spec ZIP", docxName)
		}
	}
	inner, err := zip.NewReader(bytes.NewReader(docx), int64(len(docx)))
	if err != nil {
		return nil, err
	}
	return readZipEntry(inner, "word/document.xml")
}

func readZipEntry(z *zip.Reader, name string) ([]byte, error) {
	for _, f := range z.File {
		if f.Name == name {
			return readFile(f)
		}
	}
	return nil, fmt.Errorf("%s not found in archive", name)
}

func readFile(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
