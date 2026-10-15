package coreruleset

import (
	"os"
	"testing"
)

// testsTreeSHA256 is TreeSHA256 of tests/, the CRS regression tests of the
// same commit (S5-04a), with paths relative to tests/. Each file was
// checked against its git blob hash in that commit when it was copied; this
// keeps the copy unchanged. Reproduce with:
// cd tests && find regression -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256
const testsTreeSHA256 = "68ecbe51df48af33b68aaef5be7eec8ccd717dcd881e7ee0ae2a1491efd4bb7f"

func TestRegressionTestsUnchanged(t *testing.T) {
	got, err := TreeSHA256(os.DirFS("tests"))
	if err != nil {
		t.Fatal(err)
	}
	if got != testsTreeSHA256 {
		t.Fatalf("tests tree hash %s, want %s", got, testsTreeSHA256)
	}
}
