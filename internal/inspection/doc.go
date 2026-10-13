// Package inspection owns the per-request lifecycle, verdicts, and the
// Coraza adapter. It must not import the control plane or storage packages:
// the data path never calls the management API or PostgreSQL synchronously.
package inspection
