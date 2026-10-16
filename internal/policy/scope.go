package policy

import "fmt"

// SupportedParanoiaLevel is the only CRS paranoia level inside the v0.1
// support scope (ADR022). The policy format still describes level 2 so the
// development-only experiments (CRS regression runs, performance
// configuration E) can load it from a local policy directory, but the
// management API, gatewhalectl, deployment validation, and the production
// engine refuse it.
const SupportedParanoiaLevel = 1

// CheckSupported reports whether a valid policy is inside the v0.1 support
// scope. It is applied on top of Validate on every operational path.
func (p Policy) CheckSupported() error {
	return CheckSupportedConfig(EngineConfig{ParanoiaLevel: p.CRS.ParanoiaLevel})
}

// CheckSupportedConfig is the engine-side form of CheckSupported: the
// production engine refuses to compile an engine outside the scope, so a
// bundle signed before the scope changed cannot activate there either.
func CheckSupportedConfig(c EngineConfig) error {
	if c.ParanoiaLevel != SupportedParanoiaLevel {
		return fmt.Errorf("crs.paranoia_level %d is outside the v0.1 support scope; only %d is supported (ADR022)", c.ParanoiaLevel, SupportedParanoiaLevel)
	}
	return nil
}
