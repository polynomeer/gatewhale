package policy

import "fmt"

// SupportedParanoiaLevel is the only CRS paranoia level inside the v0.1
// support scope (ADR022). The policy format still describes level 2 so the
// development-only experiments (CRS regression runs, performance
// configuration E) can load it from a local policy directory, but the
// management API, gatewhalectl, deployment validation, and the production
// engine refuse it.
const SupportedParanoiaLevel = 1

// SupportedMaxBodyBytes is the largest limits.body_bytes inside the v0.1
// support scope. ADR022's rule applied to the S6-02 measurement on the
// approximated 4 CPU reference node left no supported cell at 4 KiB or
// more: CRS evaluation alone added more than 10 ms at p95. The format still
// allows up to 256 KiB for the development experiments.
const SupportedMaxBodyBytes = 2048

// CheckSupported reports whether a valid policy is inside the v0.1 support
// scope. It is applied on top of Validate on every operational path.
func (p Policy) CheckSupported() error {
	return CheckSupportedConfig(EngineConfig{ParanoiaLevel: p.CRS.ParanoiaLevel, MaxBodyBytes: p.Limits.BodyBytes})
}

// CheckSupportedConfig is the engine-side form of CheckSupported: the
// production engine refuses to compile an engine outside the scope, so a
// bundle signed before the scope changed cannot activate there either.
func CheckSupportedConfig(c EngineConfig) error {
	if c.ParanoiaLevel != SupportedParanoiaLevel {
		return fmt.Errorf("crs.paranoia_level %d is outside the v0.1 support scope; only %d is supported (ADR022)", c.ParanoiaLevel, SupportedParanoiaLevel)
	}
	if c.MaxBodyBytes > SupportedMaxBodyBytes {
		return fmt.Errorf("limits.body_bytes %d is outside the v0.1 support scope; at most %d is supported (ADR022)", c.MaxBodyBytes, SupportedMaxBodyBytes)
	}
	return nil
}
