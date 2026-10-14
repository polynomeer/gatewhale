package corazaadapter

import (
	"fmt"
	"strings"
	"testing"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// benchSizes follows the body classes of docs/11 section 2.
var benchSizes = []int{0, 1 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20}

// benchText is a clean text value of up to ~4 KB, shorter for small bodies
// so each class is close to its nominal size.
func benchText(n int) string {
	chunk := strings.Repeat("the quick brown whale ", 186)
	if n < len(chunk) {
		chunk = chunk[:n*3/4]
	}
	return chunk
}

// benchForm builds a clean form body of about n bytes from text fields of
// up to ~4 KB, the shape the S1 integration budget test uses.
func benchForm(n int) []byte {
	chunk := benchText(n)
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		if i > 0 {
			b.WriteByte('&')
		}
		fmt.Fprintf(&b, "note%d=%s", i, strings.ReplaceAll(chunk, " ", "+"))
	}
	return []byte(b.String())
}

// benchJSON builds a clean JSON object of about n bytes with string
// members of up to ~4 KB.
func benchJSON(n int) []byte {
	chunk := benchText(n)
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; b.Len() < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q:%q", fmt.Sprintf("note%d", i), chunk)
	}
	b.WriteByte('}')
	return []byte(b.String())
}

// BenchmarkInspect measures one clean request through both phases with
// CRS PL1, per body class. S2-05 uses it to size the message budget and
// the body limit; run with `go test -tags no_fs_access -run x -bench .`.
func BenchmarkInspect(b *testing.B) {
	e, err := NewEngine(Config{MaxBodyBytes: 2 << 20, ParanoiaLevel: 1, InboundThreshold: 5})
	if err != nil {
		b.Fatal(err)
	}
	for _, kind := range []string{"form", "json"} {
		for _, size := range benchSizes {
			var body []byte
			ct := "application/x-www-form-urlencoded"
			if kind == "json" {
				ct = "application/json"
			}
			if size > 0 {
				if kind == "form" {
					body = benchForm(size)
				} else {
					body = benchJSON(size)
				}
			}
			b.Run(fmt.Sprintf("%s/%dB", kind, len(body)), func(b *testing.B) {
				req := httpReq("POST", "/api/orders", "content-type", ct)
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					insp := e.NewRequest()
					res, err := insp.InspectHeaders(bg, req)
					if err == nil && res.Outcome == inspection.OutcomePass && size > 0 {
						res, err = insp.InspectBody(bg, req, body)
					}
					if err != nil || res.Outcome != inspection.OutcomePass {
						b.Fatalf("result = %+v, %v; want pass", res, err)
					}
					if err := insp.Close(); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
