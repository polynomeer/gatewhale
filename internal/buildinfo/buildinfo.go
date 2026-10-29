// Package buildinfo names the inspection engine and CRS release this
// binary is built with. Signed bundles name the engine and CRS they were
// validated with, and a node refuses a bundle built for others (docs/05
// section 5, INV05).
package buildinfo

// EngineVersion identifies the inspection engine module and version.
const EngineVersion = "github.com/corazawaf/coraza/v3@v3.8.1"

// CRSCommit is the commit of the embedded Core Rule Set.
const CRSCommit = "b9818c3718bc75b99403aed6c4b23773004c5412"

// Version is the GateWhale release this source builds (S6-11).
const Version = "0.1.0"

// String describes the build for -version output.
func String(binary string) string {
	return binary + " " + Version + " (" + EngineVersion + ", CRS " + CRSCommit[:12] + ")"
}
