// Package corazaadapter connects the inspection domain to the pinned Coraza v3
// engine and the embedded CRS (ADR002). The conformance tests in this package
// pin the engine behavior the adapter relies on, so a module upgrade that
// changes it fails here instead of silently changing verdicts.
package corazaadapter
