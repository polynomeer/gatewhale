package extproc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"google.golang.org/grpc/metadata"

	"github.com/polynomeer/gatewhale/internal/inspection"
)

// Route identity keys. Envoy attaches them per route as gRPC initial
// metadata on the ext_proc stream (ExtProcPerRoute
// overrides.grpc_initial_metadata, ADR011). They describe the route the proxy
// selected; clients cannot set gRPC stream metadata, and request headers with
// the same names are ignored.
const (
	MetaSiteID          = "x-gatewhale-site-id"
	MetaRouteID         = "x-gatewhale-route-id"
	MetaProxyGeneration = "x-gatewhale-proxy-generation"
)

var (
	errRouteIdentity     = errors.New("route identity unavailable")
	errPolicyUnavailable = errors.New("policy unavailable")
	uuidPattern          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// routeIdentityFrom reads and validates the route identity from the stream
// metadata. Every key must be present exactly once and well formed.
func routeIdentityFrom(ctx context.Context) (inspection.RouteIdentity, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return inspection.RouteIdentity{}, fmt.Errorf("%w: no stream metadata", errRouteIdentity)
	}
	one := func(key string) (string, error) {
		v := md.Get(key)
		if len(v) != 1 {
			return "", fmt.Errorf("%w: %s present %d times", errRouteIdentity, key, len(v))
		}
		return v[0], nil
	}
	site, err := one(MetaSiteID)
	if err != nil {
		return inspection.RouteIdentity{}, err
	}
	route, err := one(MetaRouteID)
	if err != nil {
		return inspection.RouteIdentity{}, err
	}
	genText, err := one(MetaProxyGeneration)
	if err != nil {
		return inspection.RouteIdentity{}, err
	}
	if !uuidPattern.MatchString(site) || !uuidPattern.MatchString(route) {
		return inspection.RouteIdentity{}, fmt.Errorf("%w: malformed site or route id", errRouteIdentity)
	}
	gen, err := strconv.ParseUint(genText, 10, 64)
	if err != nil || gen == 0 {
		return inspection.RouteIdentity{}, fmt.Errorf("%w: malformed proxy generation", errRouteIdentity)
	}
	return inspection.RouteIdentity{SiteID: site, RouteID: route, ProxyGeneration: gen}, nil
}
